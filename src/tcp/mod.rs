//! The TCP side of the proxy: the control channel and the data plane.
//!
//! - [`handshake`] reads and writes the SOCKS5 control-channel messages
//!   and negotiates authentication.
//! - [`relay`] dials targets and copies bytes once a `CONNECT` succeeds.

pub mod handshake;
pub mod relay;

use tokio::io::{AsyncRead, AsyncWrite};

/// The client half of a proxied connection, as seen by code that works
/// without generics (authentication methods behind `dyn`).
///
/// A blanket implementation covers every `AsyncRead + AsyncWrite + Unpin +
/// Send` type — plain TCP, TLS, in-memory pipes — so implementations rarely
/// name a concrete stream type.
pub trait SocksStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> SocksStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}
