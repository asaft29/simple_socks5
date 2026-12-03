//! End-to-end `CONNECT` relaying through the engine, including handler
//! overrides, access denials and error reply codes.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use common::{
    handshake_no_auth, no_auth_handler, read_reply, send_request_domain, send_request_v4,
    spawn_echo, spawn_server,
};
use simple_socks5::auth::{AuthError, Authenticator};
use simple_socks5::conn::reply::Rep;
use simple_socks5::parse::AddrPort;
use simple_socks5::resolver::ResolveError;
use simple_socks5::{Socks5, Socks5Handler};

#[tokio::test]
async fn relays_tcp_through_the_proxy() {
    let proxy = spawn_server(no_auth_handler()).await;
    let echo = spawn_echo().await;

    let mut stream = TcpStream::connect(proxy).await.unwrap();
    handshake_no_auth(&mut stream).await.unwrap();
    send_request_v4(&mut stream, 0x01, echo).await.unwrap();

    let (rep, bnd) = read_reply(&mut stream).await.unwrap();
    assert_eq!(rep, 0x00);
    assert!(bnd.ip().is_loopback());

    stream.write_all(b"hello through socks").await.unwrap();
    let mut got = [0u8; 19];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"hello through socks");
}

#[tokio::test]
async fn denied_target_receives_rep_02() {
    let mut handler = no_auth_handler();
    handler
        .target_access()
        .insert_deny(["127.0.0.0/8".parse().unwrap()]);
    let proxy = spawn_server(handler).await;
    let echo = spawn_echo().await;

    let mut stream = TcpStream::connect(proxy).await.unwrap();
    handshake_no_auth(&mut stream).await.unwrap();
    send_request_v4(&mut stream, 0x01, echo).await.unwrap();

    let (rep, _) = read_reply(&mut stream).await.unwrap();
    assert_eq!(rep, 0x02);
}

#[tokio::test]
async fn denied_client_receives_rep_02() {
    let mut handler = no_auth_handler();
    handler
        .client_access()
        .insert_allow(["10.0.0.0/8".parse().unwrap()]);
    let proxy = spawn_server(handler).await;
    let echo = spawn_echo().await;

    // The test client connects from 127.0.0.1, outside the allow list.
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    handshake_no_auth(&mut stream).await.unwrap();
    send_request_v4(&mut stream, 0x01, echo).await.unwrap();

    let (rep, _) = read_reply(&mut stream).await.unwrap();
    assert_eq!(rep, 0x02);
}

#[tokio::test]
async fn refused_target_receives_rep_05() {
    let proxy = spawn_server(no_auth_handler()).await;

    // Bind then drop a listener to obtain a refused port.
    let ghost = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ghost_addr = ghost.local_addr().unwrap();
    drop(ghost);

    let mut stream = TcpStream::connect(proxy).await.unwrap();
    handshake_no_auth(&mut stream).await.unwrap();
    send_request_v4(&mut stream, 0x01, ghost_addr)
        .await
        .unwrap();

    let (rep, _) = read_reply(&mut stream).await.unwrap();
    assert_eq!(rep, 0x05);
}

/// A handler proving the CTX pattern: `authenticate` records who connected,
/// `authorize` refuses anyone the earlier phase did not vouch for, and
/// `resolve` answers every domain with a fixed address.
struct AuthenticatedHandler {
    target: SocketAddr,
}

/// Per-connection state threaded through the phases.
struct ConnState {
    authenticated: bool,
}

#[async_trait]
impl Socks5Handler for AuthenticatedHandler {
    type CTX = ConnState;

    fn new_ctx(&self) -> ConnState {
        ConnState {
            authenticated: false,
        }
    }

    fn authenticators(&self) -> &[Arc<dyn Authenticator>] {
        &[]
    }

    async fn authenticate<S>(
        &self,
        stream: &mut S,
        ctx: &mut ConnState,
    ) -> Result<simple_socks5::msg::method::Method, AuthError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        // This test's client always offers exactly NO AUTH.
        let mut offer = [0u8; 3];
        stream.read_exact(&mut offer).await?;
        stream.write_all(&[0x05, 0x00]).await?;
        ctx.authenticated = true;
        Ok(simple_socks5::msg::method::Method::Fixed(
            simple_socks5::msg::method::FixedMethod::NoAuth,
        ))
    }

    async fn authorize(
        &self,
        _client: SocketAddr,
        _target: &AddrPort,
        ctx: &mut ConnState,
    ) -> Result<(), Rep> {
        if ctx.authenticated {
            Ok(())
        } else {
            Err(Rep::ConnectionNotAllowed)
        }
    }

    async fn resolve(
        &self,
        _name: &str,
        _port: u16,
        _ctx: &mut ConnState,
    ) -> Result<SocketAddr, ResolveError> {
        Ok(self.target)
    }
}

#[tokio::test]
async fn custom_handler_threads_ctx_and_resolves_domains() {
    let echo = spawn_echo().await;
    let handler = AuthenticatedHandler { target: echo };
    let proxy = spawn_server(handler).await;

    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();

    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection).await.unwrap();
    assert_eq!(selection, [0x05, 0x00]);

    // A domain target: the handler's resolve phase answers it with the
    // echo server.
    send_request_domain(&mut stream, 0x01, "echo.example", echo.port())
        .await
        .unwrap();
    let (rep, _) = read_reply(&mut stream).await.unwrap();

    // REP 0x00 here proves the CTX reached authorize: had authenticate's
    // note not arrived, the request would have been denied with 0x02.
    assert_eq!(rep, 0x00);

    stream.write_all(b"via custom handler").await.unwrap();
    let mut got = [0u8; 18];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"via custom handler");
}

#[tokio::test]
async fn bind_receives_rep_07() {
    let proxy = spawn_server(no_auth_handler()).await;

    let mut stream = TcpStream::connect(proxy).await.unwrap();
    handshake_no_auth(&mut stream).await.unwrap();
    send_request_v4(&mut stream, 0x02, "127.0.0.1:80".parse().unwrap())
        .await
        .unwrap();

    let (rep, _) = read_reply(&mut stream).await.unwrap();
    assert_eq!(rep, 0x07);
}

#[tokio::test]
async fn server_reports_its_listener_address() {
    let server = Socks5::bind("127.0.0.1:0", no_auth_handler())
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    assert!(addr.ip().is_loopback());
    assert_ne!(addr.port(), 0);
}
