//! Pluggable domain-name resolution for proxy targets.
//!
//! Domain targets ([`AddrPort::Domain`](crate::parse::AddrPort::Domain)) must
//! be turned into socket addresses before the server can dial them. The
//! [`Resolver`] trait decides how that happens; [`TokioResolver`] is the
//! default implementation. Applications needing caching, blocklists or a
//! specific resolver stack can plug in their own.

use std::net::SocketAddr;

use async_trait::async_trait;
use thiserror::Error;

/// Decides how domain targets are resolved into socket addresses.
///
/// Implementations must be `Send + Sync`: the resolver is shared by every
/// connection the server handles.
#[async_trait]
pub trait Resolver: Send + Sync {
    /// Resolves `name` (together with `port`) to one socket address.
    ///
    /// # Errors
    ///
    /// Returns a [`ResolveError`] when the name cannot be resolved to any
    /// address.
    async fn resolve(&self, name: &str, port: u16) -> Result<SocketAddr, ResolveError>;
}

/// The default [`Resolver`], backed by tokio's async DNS support
/// (`tokio::net::lookup_host`).
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct TokioResolver;

#[async_trait]
impl Resolver for TokioResolver {
    async fn resolve(&self, name: &str, port: u16) -> Result<SocketAddr, ResolveError> {
        tokio::net::lookup_host((name, port))
            .await?
            .next()
            .ok_or_else(|| ResolveError::NoAddresses {
                name: name.to_owned(),
            })
    }
}

/// Errors produced while resolving a domain target.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ResolveError {
    /// The underlying DNS lookup failed.
    #[error("failed to resolve name: {0}")]
    Io(#[from] std::io::Error),

    /// The name resolved but no address was returned.
    #[error("no addresses returned for {name:?}")]
    NoAddresses {
        /// The name that was looked up.
        name: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_addresses_displays_the_name() {
        let err = ResolveError::NoAddresses {
            name: "example.com".to_owned(),
        };
        assert_eq!(err.to_string(), "no addresses returned for \"example.com\"");
    }

    #[test]
    fn io_errors_convert() {
        let err = ResolveError::from(std::io::Error::new(std::io::ErrorKind::NotFound, "no dns"));
        assert!(err.to_string().contains("no dns"));
    }
}
