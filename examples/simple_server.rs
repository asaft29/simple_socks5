//! A minimal SOCKS5 proxy server using the `simple_socks5` library.
//!
//! Run with `cargo run --example simple_server --release`, then point a
//! SOCKS5-capable client (for example a browser) at `127.0.0.1:1080`.

use std::sync::Arc;

use simple_socks5::{DefaultHandler, Socks5, error::SocksError};
use tracing::{info, warn};

#[tokio::main]
async fn main() -> Result<(), SocksError> {
    tracing_subscriber::fmt()
        .with_target(false)
        .with_level(true)
        .compact()
        .init();

    let mut handler = DefaultHandler::new();

    // No authentication required. Swap for username/password auth, or use a
    // custom Socks5Handler, as needed.
    handler.no_auth();

    let server = Arc::new(Socks5::bind("127.0.0.1:1080", handler).await?);

    info!("SOCKS5 proxy listening on {}", server.local_addr()?);

    loop {
        let (mut client, addr) = server.accept().await?;
        let server = Arc::clone(&server);

        tokio::spawn(async move {
            if let Err(e) = server.serve_connection(&mut client, addr).await {
                warn!("client {addr}: {e}");
            }
        });
    }
}
