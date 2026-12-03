//! End-to-end method negotiation and RFC 1929 authentication.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

mod common;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use common::spawn_server;
use simple_socks5::DefaultHandler;

#[tokio::test]
async fn no_auth_handshake_succeeds() {
    let addr = spawn_server(common::no_auth_handler()).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();

    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection).await.unwrap();
    assert_eq!(selection, [0x05, 0x00]);
}

#[tokio::test]
async fn userpass_accepts_valid_credentials() {
    let mut handler = DefaultHandler::new();
    handler.userpass(|u: &str, p: &str| u == "alice" && p == "s3cret");
    let addr = spawn_server(handler).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut offer = vec![0x05, 0x01, 0x02];
    offer.extend_from_slice(&[0x01, 0x05]);
    offer.extend_from_slice(b"alice");
    offer.push(0x06);
    offer.extend_from_slice(b"s3cret");
    stream.write_all(&offer).await.unwrap();

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..2], &[0x05, 0x02]);
    assert_eq!(&reply[2..], &[0x01, 0x00]);
}

#[tokio::test]
async fn userpass_rejects_invalid_credentials() {
    let mut handler = DefaultHandler::new();
    handler.userpass(|u: &str, p: &str| u == "alice" && p == "s3cret");
    let addr = spawn_server(handler).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut offer = vec![0x05, 0x01, 0x02];
    offer.extend_from_slice(&[0x01, 0x03]);
    offer.extend_from_slice(b"bob");
    offer.push(0x05);
    offer.extend_from_slice(b"wrong");
    stream.write_all(&offer).await.unwrap();

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..2], &[0x05, 0x02]);
    assert_eq!(&reply[2..], &[0x01, 0x01]);

    // RFC 1929: on failure the server closes the connection.
    let mut leftover = [0u8; 8];
    let n = stream.read(&mut leftover).await.unwrap();
    assert_eq!(n, 0, "expected the server to close the connection");
}

#[tokio::test]
async fn no_matching_method_yields_ff_and_close() {
    // A handler with no registered methods refuses every offer.
    let addr = spawn_server(DefaultHandler::new()).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();

    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection).await.unwrap();
    assert_eq!(selection, [0x05, 0xFF]);

    let mut leftover = [0u8; 8];
    let n = stream.read(&mut leftover).await.unwrap();
    assert_eq!(n, 0, "expected the server to close the connection");
}
