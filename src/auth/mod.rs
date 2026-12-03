//! SOCKS5 authentication methods (RFC 1928 section 3, RFC 1929).
//!
//! [`Authenticator`] implementations perform the method-specific
//! subnegotiation on the client stream once a method has been selected.
//! The library ships two implementations:
//!
//! - [`NoAuth`] — the `NO AUTHENTICATION REQUIRED` method (RFC 1928 `X'00'`).
//! - [`credentials::UserPass`] — the `USERNAME/PASSWORD` method (RFC 1929 `X'02'`).
//!
//! The message codecs for the RFC 1929 exchange live in [`request`] and
//! [`reply`].

pub mod credentials;
pub mod reply;
pub mod request;

use async_trait::async_trait;
use thiserror::Error;

use crate::error::SocksError;
use crate::msg::method::{FixedMethod, Method};
use crate::tcp::SocksStream;

/// Why an authentication exchange failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AuthError {
    /// The exchange completed but the client was rejected.
    #[error("authentication failed: {0}")]
    Failed(String),

    /// An I/O error occurred on the client stream.
    #[error("authentication I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The client violated the subnegotiation protocol.
    #[error("protocol violation during authentication: {0}")]
    Protocol(Box<SocksError>),
}

impl From<SocksError> for AuthError {
    fn from(err: SocksError) -> Self {
        Self::Protocol(Box::new(err))
    }
}

/// A server-side implementation of one SOCKS5 authentication method.
///
/// After method negotiation selects the method returned by
/// [`Authenticator::method`], the engine hands the client stream to
/// [`Authenticator::authenticate`] to run the method-specific
/// subnegotiation. Implementations must be `Send + Sync`: they are shared
/// by every connection the server handles, so per-connection state belongs
/// on the [`crate::handler::Socks5Handler`] context instead.
#[async_trait]
pub trait Authenticator: Send + Sync {
    /// The `METHOD` identifier this implementation offers to clients.
    fn method(&self) -> Method;

    /// Runs the subnegotiation for this method on the client stream.
    ///
    /// # Errors
    ///
    /// Returns an [`AuthError`] when the exchange fails or the client is
    /// rejected; the engine then terminates the connection.
    async fn authenticate(&self, stream: &mut dyn SocksStream) -> Result<(), AuthError>;
}

/// The `NO AUTHENTICATION REQUIRED` method (RFC 1928 `X'00'`).
///
/// The subnegotiation is a no-op: every client is accepted.
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct NoAuth;

#[async_trait]
impl Authenticator for NoAuth {
    fn method(&self) -> Method {
        Method::Fixed(FixedMethod::NoAuth)
    }

    async fn authenticate(&self, _stream: &mut dyn SocksStream) -> Result<(), AuthError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticator_remains_dyn_compatible() {
        // The registry holds `Arc<dyn Authenticator>`; this only compiles
        // while the trait stays dyn-compatible.
        fn assert_dyn(_: &(dyn Authenticator + Send + Sync)) {}
        assert_dyn(&NoAuth);
    }

    #[tokio::test]
    async fn no_auth_accepts_everyone() {
        let (_client, mut server) = tokio::io::duplex(64);
        NoAuth.authenticate(&mut server).await.unwrap();
    }

    #[tokio::test]
    async fn protocol_errors_convert_from_socks_errors() {
        let err = AuthError::from(SocksError::UnsupportedVersion(0x04));
        assert!(matches!(err, AuthError::Protocol(_)));
    }
}
