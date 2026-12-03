//! The UDP side of the proxy: `UDP ASSOCIATE` datagram relaying
//! (RFC 1928 sections 6 and 7).
//!
//! - [`header`] decodes and encodes the section 7 datagram header.
//! - [`relay`] is the per-association relay: source filtering, forwarding
//!   and encapsulation.

pub mod header;
pub mod relay;
