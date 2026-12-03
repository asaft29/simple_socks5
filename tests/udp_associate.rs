//! End-to-end `UDP ASSOCIATE` relaying (RFC 1928 sections 6 and 7).

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use common::{
    handshake_no_auth, no_auth_handler, read_reply, send_request_v4, spawn_server, spawn_udp_echo,
};
use simple_socks5::Socks5;
use simple_socks5::parse::AddrPort;
use simple_socks5::udp::header::UdpPacket;

/// Performs the client side of `UDP ASSOCIATE`, returning the client TCP
/// stream (which must be kept alive for the association to live), the relay
/// endpoint and the client UDP socket.
async fn associate(proxy: SocketAddr) -> (TcpStream, SocketAddr, UdpSocket) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    handshake_no_auth(&mut stream).await.unwrap();

    // RFC 1928 section 6: the client uses all zeroes when it does not know
    // its source endpoint yet.
    send_request_v4(&mut stream, 0x03, "0.0.0.0:0".parse().unwrap())
        .await
        .unwrap();

    let (rep, bnd) = read_reply(&mut stream).await.unwrap();
    assert_eq!(rep, 0x00, "UDP ASSOCIATE was refused");
    assert_ne!(bnd.port(), 0, "no relay port granted");

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(bnd).await.unwrap();

    (stream, bnd, client)
}

/// The section 7 header for a V4 datagram carrying `data`.
fn encapsulate(dst: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x00, 0x00, 0x00, 0x01];
    let SocketAddr::V4(addr) = dst else {
        panic!("the test helper is IPv4 only");
    };
    bytes.extend_from_slice(&addr.ip().octets());
    bytes.extend_from_slice(&addr.port().to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

#[tokio::test]
async fn relays_datagrams_both_ways() {
    let proxy = spawn_server(no_auth_handler()).await;
    let echo = spawn_udp_echo().await;

    let (_stream, _bnd, client) = associate(proxy).await;

    client.send(&encapsulate(echo, b"udp-hello")).await.unwrap();

    let mut buf = vec![0u8; 65_535];
    let len = client.recv(&mut buf).await.unwrap();

    let packet = UdpPacket::try_from(&buf[..len]).unwrap();
    assert_eq!(packet.dst, AddrPort::from(echo));
    assert_eq!(packet.data, b"udp-hello");
}

#[tokio::test]
async fn association_ends_with_the_tcp_connection() {
    let echo = spawn_udp_echo().await;
    let handler = no_auth_handler();

    // Drive serve_connection directly so the test can observe the engine
    // task ending with the TCP connection (RFC 1928 section 6).
    let server = Arc::new(Socks5::bind("127.0.0.1:0", handler).await.unwrap());
    let addr = server.local_addr().unwrap();

    let engine = Arc::clone(&server);
    let task = tokio::spawn(async move {
        let (mut conn, peer) = engine.accept().await.unwrap();
        let _ = engine.serve_connection(&mut conn, peer).await;
    });

    let mut stream = TcpStream::connect(addr).await.unwrap();
    handshake_no_auth(&mut stream).await.unwrap();
    send_request_v4(&mut stream, 0x03, "0.0.0.0:0".parse().unwrap())
        .await
        .unwrap();

    let (rep, bnd) = read_reply(&mut stream).await.unwrap();
    assert_eq!(rep, 0x00);

    // Exchange one datagram to confirm the association works.
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(bnd).await.unwrap();
    client.send(&encapsulate(echo, b"once")).await.unwrap();

    let mut buf = vec![0u8; 65_535];
    let len = client.recv(&mut buf).await.unwrap();
    let packet = UdpPacket::try_from(&buf[..len]).unwrap();
    assert_eq!(packet.data, b"once");

    // Closing the TCP connection ends the association: the engine task
    // finishes and further datagrams go unanswered.
    drop(stream);
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();

    client.send(&encapsulate(echo, b"ignored")).await.unwrap();
    match timeout(Duration::from_millis(200), client.recv(&mut buf)).await {
        // Silence, or the ICMP-derived error from the dead relay port: both
        // prove no datagram was relayed back. On Linux the connected socket
        // surfaces the error instead of timing out.
        Err(_) | Ok(Err(_)) => {}
        Ok(Ok(n)) => panic!("the relay answered with {n} bytes after the TCP close"),
    }
}
