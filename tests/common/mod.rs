//! Shared helpers for the integration tests.
//!
//! Each test binary includes this module; not every helper is used by every
//! binary, hence the `dead_code` allowance.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use simple_socks5::Socks5Handler;
use simple_socks5::{DefaultHandler, Socks5};

/// Spawns a `Socks5` server with `handler` on an ephemeral localhost port
/// and returns the address to connect to.
pub(crate) async fn spawn_server<H>(handler: H) -> SocketAddr
where
    H: Socks5Handler + 'static,
{
    let server = Arc::new(Socks5::bind("127.0.0.1:0", handler).await.unwrap());
    let addr = server.local_addr().unwrap();

    let acceptor = Arc::clone(&server);
    tokio::spawn(async move {
        loop {
            let Ok((mut client, peer)) = acceptor.accept().await else {
                break;
            };
            let acceptor = Arc::clone(&acceptor);
            tokio::spawn(async move {
                let _ = acceptor.serve_connection(&mut client, peer).await;
            });
        }
    });

    addr
}

/// A `DefaultHandler` with NO AUTH enabled.
pub(crate) fn no_auth_handler() -> DefaultHandler {
    let mut handler = DefaultHandler::new();
    handler.no_auth();
    handler
}

/// Performs the client side of a NO AUTH handshake on `stream`.
pub(crate) async fn handshake_no_auth(stream: &mut TcpStream) -> std::io::Result<()> {
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection).await?;
    if selection != [0x05, 0x00] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "method selection refused",
        ));
    }
    Ok(())
}

/// Sends a SOCKS5 request with an IPv4 destination.
pub(crate) async fn send_request_v4(
    stream: &mut TcpStream,
    cmd: u8,
    dst: SocketAddr,
) -> std::io::Result<()> {
    let SocketAddr::V4(dst) = dst else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the helper is IPv4 only",
        ));
    };

    let mut request = vec![0x05, cmd, 0x00, 0x01];
    request.extend_from_slice(&dst.ip().octets());
    request.extend_from_slice(&dst.port().to_be_bytes());
    stream.write_all(&request).await
}

/// Sends a SOCKS5 request with a domain destination.
pub(crate) async fn send_request_domain(
    stream: &mut TcpStream,
    cmd: u8,
    name: &str,
    port: u16,
) -> std::io::Result<()> {
    let mut request = vec![0x05, cmd, 0x00, 0x03, name.len() as u8];
    request.extend_from_slice(name.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await
}

/// Reads a SOCKS5 reply with an IPv4 bound address, returning the REP byte
/// and the bound address.
pub(crate) async fn read_reply(stream: &mut TcpStream) -> std::io::Result<(u8, SocketAddr)> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;

    if header[3] != 0x01 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "expected an IPv4 bound address",
        ));
    }

    let mut addr = [0u8; 6];
    stream.read_exact(&mut addr).await?;
    let ip = std::net::Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]);
    let port = u16::from_be_bytes([addr[4], addr[5]]);
    Ok((header[1], SocketAddr::from((ip, port))))
}

/// Spawns a TCP echo server on an ephemeral localhost port.
pub(crate) async fn spawn_echo() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });

    addr
}

/// Spawns a UDP echo server on an ephemeral localhost port.
pub(crate) async fn spawn_udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..len], peer).await;
        }
    });

    addr
}
