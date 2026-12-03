//! Access control rules for the SOCKS5 server.
//!
//! [`AccessControl`] holds CIDR allow/deny lists with the same precedence
//! semantics as allow/deny rule sets:
//!
//! - an allow entry beats a deny entry when it is more specific;
//! - a deny list alone only denies matching networks;
//! - an allow list alone denies everything not matched;
//! - with both lists, addresses outside every rule are allowed (the deny
//!   rules decide, and allow entries only rescue matched denies);
//! - no rules at all permits everything.
//!
//! IPv4-mapped IPv6 addresses (for example `::ffff:192.168.0.1`, as produced
//! by dual-stack listeners) are canonicalized before matching, so an IPv4
//! rule covers the mapped form too.

use std::net::IpAddr;

use ipnet::IpNet;

/// CIDR allow/deny rules evaluated against IP addresses.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct AccessControl {
    /// Networks denied unless a more specific allow entry matches.
    deny: Vec<IpNet>,
    /// Networks allowed even when a (less specific) deny entry matches.
    allow: Vec<IpNet>,
}

impl AccessControl {
    /// Adds networks to the deny list.
    ///
    /// Denying a network blocks it unless an allow entry covering the same
    /// address is more specific.
    pub fn insert_deny(&mut self, networks: impl IntoIterator<Item = IpNet>) {
        self.deny.extend(networks);
    }

    /// Adds networks to the allow list.
    ///
    /// Once the allow list has entries, addresses outside every allowed
    /// network are denied.
    pub fn insert_allow(&mut self, networks: impl IntoIterator<Item = IpNet>) {
        self.allow.extend(networks);
    }

    /// Evaluates `ip` against the configured rules.
    ///
    /// See the [module documentation](self) for the precedence semantics.
    #[must_use]
    pub fn permits(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let deny_len = self.longest_match(&self.deny, ip);
        let allow_len = self.longest_match(&self.allow, ip);

        match (deny_len, allow_len) {
            (Some(denied), Some(allowed)) => allowed > denied,
            (Some(_), None) => false,
            (None, Some(_)) => true,
            // No entry matched: with an allow list but no deny list only
            // listed addresses are permitted; once a deny list exists the
            // deny rules decide on their own and unmatched addresses are
            // allowed.
            (None, None) => !self.deny.is_empty() || self.allow.is_empty(),
        }
    }

    /// The prefix length of the most specific entry in `networks` containing `ip`.
    fn longest_match(&self, networks: &[IpNet], ip: IpAddr) -> Option<u8> {
        networks
            .iter()
            .filter(|network| network.contains(&ip))
            .map(IpNet::prefix_len)
            .max()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_rules_permits_everything() {
        let access = AccessControl::default();
        assert!(access.permits("192.168.1.1".parse().unwrap()));
        assert!(access.permits("fd00::1".parse().unwrap()));
    }

    #[test]
    fn allow_list_denies_everything_unlisted() {
        let mut access = AccessControl::default();
        access.insert_allow(["192.168.1.0/24".parse().unwrap()]);
        assert!(access.permits("192.168.1.1".parse().unwrap()));
        assert!(access.permits("192.168.1.255".parse().unwrap()));
        assert!(!access.permits("192.168.2.1".parse().unwrap()));
    }

    #[test]
    fn deny_list_denies_only_matching() {
        let mut access = AccessControl::default();
        access.insert_deny(["10.0.0.0/8".parse().unwrap()]);
        assert!(!access.permits("10.1.2.3".parse().unwrap()));
        assert!(access.permits("192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn specific_allow_overrides_broader_deny() {
        let mut access = AccessControl::default();
        access.insert_deny(["192.168.0.0/16".parse().unwrap()]);
        access.insert_allow(["192.168.1.0/24".parse().unwrap()]);

        assert!(access.permits("192.168.1.1".parse().unwrap()));
        assert!(!access.permits("192.168.2.1".parse().unwrap()));
        // Everything outside the deny list is still allowed.
        assert!(access.permits("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn v6_rules() {
        let mut access = AccessControl::default();
        access.insert_deny(["fd00::/120".parse().unwrap()]);
        assert!(!access.permits("fd00::1".parse().unwrap()));
        assert!(access.permits("fd00::1:1".parse().unwrap()));
    }

    #[test]
    fn v4_mapped_v6_matches_v4_rules() {
        // A dual-stack listener presents v4 clients as ::ffff:a.b.c.d; the
        // canonicalization makes v4 rules cover the mapped form.
        let mut access = AccessControl::default();
        access.insert_deny(["10.0.0.0/8".parse().unwrap()]);
        assert!(!access.permits("::ffff:10.2.3.4".parse().unwrap()));
        assert!(access.permits("::ffff:8.8.8.8".parse().unwrap()));

        // Allow overrides follow the same canonicalization.
        let mut access = AccessControl::default();
        access.insert_deny(["10.0.0.0/8".parse().unwrap()]);
        access.insert_allow(["10.1.2.3/32".parse().unwrap()]);
        assert!(access.permits("::ffff:10.1.2.3".parse().unwrap()));
        assert!(!access.permits("::ffff:10.2.3.4".parse().unwrap()));
    }
}
