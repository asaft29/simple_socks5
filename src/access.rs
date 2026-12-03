//! Access control rules for the SOCKS5 server.
//!
//! [`AccessControl`] holds CIDR allow/deny lists with the same precedence
//! semantics as allow/deny rule sets:
//!
//! - an allow entry beats a deny entry when it is more specific;
//! - a deny list alone only denies matching networks;
//! - an allow list alone denies everything not matched;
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
            // No entry matched: allowed unless an allow list exists at all.
            (None, None) => self.allow.is_empty(),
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
