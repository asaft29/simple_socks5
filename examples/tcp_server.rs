//! A SOCKS5 proxy server focused on TCP `CONNECT` (RFC 1928).
//!
//! Run with `cargo run --example tcp_server --release`, then point a
//! SOCKS5-capable client at `127.0.0.1:1080`:
//!
//! ```bash
//! curl -x socks5h://127.0.0.1:1080 http://example.com
//! ```
//!
//! or configure a browser to use `127.0.0.1:1080` as its SOCKS5 proxy. The
//! engine answers `UDP ASSOCIATE` too; see `examples/udp_server.rs` for
//! that data plane.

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
        "SOCKS5 proxy for TCP CONNECT listening on {}",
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
