//! SOCKS5 username/password authentication messages (RFC 1929).
//!
//! This module contains the client request and server reply exchanged during
//! the `USERNAME/PASSWORD` subnegotiation, which follows method negotiation
//! as described in [RFC 1929, section 2](https://www.rfc-editor.org/rfc/rfc1929#section-2).

pub mod reply;
pub mod request;
