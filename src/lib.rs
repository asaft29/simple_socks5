//! A minimal asynchronous SOCKS5 proxy implementation using Tokio.
//!
//! This crate provides structures and helpers for handling the SOCKS5
//! protocol (RFC 1928) and optional username/password authentication
//! (RFC 1929). It supports TCP `CONNECT` and `UDP ASSOCIATE` commands,
//! with configurable authentication methods. `BIND` is answered with
//! "command not supported".
//!
//! UDP relaying follows RFC 1928 sections 6 and 7: datagrams carry the
//! section 7 header, only the associated client's datagrams are relayed,
//! and the association ends with its TCP connection.
//!
//! The server is generic over a [`Socks5Handler`], a
//! [pingora](https://github.com/cloudflare/pingora)-style set of
//! connection lifecycle phases with working defaults; [`DefaultHandler`]
//! composes an authenticator registry, access rules and a resolver.
//!
//! # Example
//!
//! ```
//! use std::sync::Arc;
//!
//! use simple_socks5::{DefaultHandler, Socks5, error::SocksError};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), SocksError> {
//!     let mut handler = DefaultHandler::new();
//!     handler.no_auth();
//!
//!     let server = Arc::new(Socks5::bind("127.0.0.1:0", handler).await?);
//!
//!     // Hand each accepted connection to the engine; see
//!     // examples/tcp_server.rs for the full accept loop.
//!     let _ = server.local_addr()?;
//!     Ok(())
//! }
//! ```

#![cfg_attr(
    test,
    allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )
)]

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};

pub mod access;
pub mod auth;
pub mod conn;
pub mod engine;
pub mod error;
pub mod handler;
pub mod msg;
pub mod parse;
pub mod resolver;
pub mod tcp;
pub mod udp;

pub use handler::{DefaultHandler, Socks5Handler};
pub use resolver::{Resolver, TokioResolver};

use crate::error::SocksError;

/// Represents an IPv4 address.
pub type V4 = Ipv4Addr;
/// Represents an IPv6 address.
pub type V6 = Ipv6Addr;

/// Represents the address type in SOCKS5 messages.
#[repr(u8)]
#[non_exhaustive]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ATYP {
    /// IPv4 address
    V4 = 0x01,
    /// Domain name
    DomainName = 0x03,
    /// IPv6 address
    V6 = 0x04,
}

impl fmt::Display for ATYP {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 => write!(f, "IPv4"),
            Self::V6 => write!(f, "IPv6"),
            Self::DomainName => write!(f, "Domain"),
        }
    }
}

/// The main SOCKS5 server.
///
/// Accepts TCP connections and hands each one to the connection engine,
/// which drives it through the phases of the configured
/// [`Socks5Handler`]: authentication (RFC 1928 section 3), the request
/// (section 4) and command dispatch (section 6).
pub struct Socks5<H: Socks5Handler = DefaultHandler> {
    listener: TcpListener,
    handler: Arc<H>,
}

impl<H> Socks5<H>
where
    H: Socks5Handler,
{
    /// Binds a new SOCKS5 server on `addr`, serving connections through
    /// `handler`.
    ///
    /// # Arguments
    ///
    /// * `addr` - The address to bind to, e.g. `"127.0.0.1:1080"`.
    /// * `handler` - The lifecycle handler; see [`DefaultHandler`] for the
    ///   batteries-included composition.
    ///
    /// # Errors
    ///
    /// Returns a [`SocksError`] if binding fails.
    pub async fn bind(addr: &str, handler: H) -> Result<Self, SocksError> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            handler: Arc::new(handler),
        })
    }

    /// Accepts the next client connection.
    ///
    /// # Errors
    ///
    /// Returns a [`SocksError`] if accepting fails.
    pub async fn accept(&self) -> Result<(TcpStream, SocketAddr), SocksError> {
        let (stream, addr) = self.listener.accept().await?;
        Ok((stream, addr))
    }

    /// The local address of the listener.
    ///
    /// # Errors
    ///
    /// Returns a [`SocksError`] if the address cannot be determined.
    pub fn local_addr(&self) -> Result<SocketAddr, SocksError> {
        Ok(self.listener.local_addr()?)
    }

    /// Handles one accepted connection end to end through the engine.
    ///
    /// The future drives the connection through the handler phases until
    /// either side closes; it is meant to be spawned per connection.
    ///
    /// # Errors
    ///
    /// Returns a [`SocksError`] when authentication or framing fails, or the
    /// data plane breaks; see [`engine::serve_connection`].
    pub async fn serve_connection(
        &self,
        stream: &mut TcpStream,
        client: SocketAddr,
    ) -> Result<(), SocksError> {
        let server = self.local_addr()?;
        engine::serve_connection(self.handler.as_ref(), stream, client, server).await
    }

    /// A shared handle to the handler, for inspecting its configuration.
    #[must_use]
    pub fn handler(&self) -> &Arc<H> {
        &self.handler
    }
}

#[cfg(test)]
mod tests {
    use super::ATYP;

    #[test]
    fn displays_all_address_types() {
        assert_eq!(ATYP::V4.to_string(), "IPv4");
        assert_eq!(ATYP::V6.to_string(), "IPv6");
        assert_eq!(ATYP::DomainName.to_string(), "Domain");
    }
}
