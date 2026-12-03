//! SOCKS5 connection requests and replies (RFC 1928 sections 4 and 6).
//!
//! These messages are exchanged once authentication completes: the client
//! sends a [`request::ConnRequest`] naming a command (`CONNECT`, `BIND` or
//! `UDP ASSOCIATE`) and a destination, and the server answers with a
//! [`reply::ConnReply`].

pub mod reply;
pub mod request;
