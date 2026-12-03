//! A SOCKS5 proxy server focused on `UDP ASSOCIATE` (RFC 1928 sections 6
//! and 7).
//!
//! Run with `cargo run --example udp_server --release`. A SOCKS5 client
//! performs the usual handshake, then sends a `UDP ASSOCIATE` request; the
//! reply names the relay endpoint, after which datagrams flow both ways,
//! each carrying the section 7 header, until the TCP connection ends.
//!
//! See `tests/udp_associate.rs` for a complete programmatic client that
//! drives this flow end to end.

use std::sync::Arc;

use simple_socks5::{DefaultHandler, Socks5, error::SocksError};

#[tokio::main]
async fn main() -> Result<(), SocksError> {
    let mut handler = DefaultHandler::new();

    // No authentication required. Swap for username/password auth, or use a
    // custom Socks5Handler, as needed.
    handler.no_auth();

    let server = Arc::new(Socks5::bind("127.0.0.1:1080", handler).await?);

    println!(
        "SOCKS5 proxy for UDP ASSOCIATE listening on {}",
        server.local_addr()?
    );

    loop {
        let (mut client, addr) = server.accept().await?;
        let server = Arc::clone(&server);

        tokio::spawn(async move {
            if let Err(e) = server.serve_connection(&mut client, addr).await {
                eprintln!("client {addr}: {e}");
            }
        });
    }
}
