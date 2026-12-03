//! SOCKS5 handshake messages (RFC 1928 section 3).
//!
//! The version/method negotiation exchanged when a client first connects:
//! [`message::VersionMessage`] advertises the client's supported
//! authentication methods and [`message::MethodSelection`] is the server's
//! chosen method.

pub mod message;
pub mod method;
