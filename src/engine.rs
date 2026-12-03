//! The SOCKS5 connection engine.
//!
//! [`serve_connection`] drives one accepted connection through the phases
//! of a [`Socks5Handler`]: authentication, request parsing, policy, target
//! resolution and relaying. The engine owns the protocol state machine; the
//! handler only supplies the decisions.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use crate::ATYP;
use crate::conn::reply::Rep;
use crate::conn::request::CMD;
use crate::error::SocksError;
use crate::handler::Socks5Handler;
use crate::parse::AddrPort;
use crate::tcp::handshake;
use crate::tcp::relay;
use crate::udp::relay as udp_relay;
use crate::udp::relay::Received;

/// Handles one accepted client connection end to end.
///
/// The connection is driven through the handler phases: authentication
/// (RFC 1928 section 3), the request (section 4) and command dispatch
/// (section 6). `server` is the address the client reached the proxy on;
/// it is only used to report `BND.ADDR` for `UDP ASSOCIATE`.
///
/// Failures are returned for the caller to log; the engine never aborts
/// the server. Policy denials and unreachable targets are protocol-level
/// outcomes, not errors: the client receives the matching reply code and
/// the connection closes normally.
///
/// # Errors
///
/// Returns a [`SocksError`] when authentication or the framing fails, or
/// when the data plane breaks after a successful reply.
pub async fn serve_connection<H, S>(
    handler: &H,
    stream: &mut S,
    client: SocketAddr,
    server: SocketAddr,
) -> Result<(), SocksError>
where
    H: Socks5Handler,
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut ctx = handler.new_ctx();

    handler.authenticate(stream, &mut ctx).await?;

    let request = handshake::read_conn_request(stream).await?;

    match request.cmd {
        CMD::Connect => connect(handler, stream, client, &request.dst, &mut ctx).await,
        CMD::UdpAssociate => udp_associate(handler, stream, client, server, &mut ctx).await,
        // BIND is not implemented yet; it answers "command not supported"
        // (RFC 1928 section 6) and the connection closes.
        CMD::Bind => {
            handshake::send_conn_reply(stream, Rep::CommandNotSupported, ATYP::V4, unspec_addr())
                .await
        }
    }
}

/// The `CONNECT` flow: authorize, resolve, dial, reply, relay.
async fn connect<H, S>(
    handler: &H,
    stream: &mut S,
    client: SocketAddr,
    target: &AddrPort,
    ctx: &mut H::CTX,
) -> Result<(), SocksError>
where
    H: Socks5Handler,
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    if let Err(rep) = handler.authorize(client, target, ctx).await {
        handshake::send_conn_reply(stream, rep, ATYP::V4, unspec_addr()).await?;
        return Ok(());
    }

    let target_addr = match target {
        AddrPort::V4(ip, port) => SocketAddr::new(IpAddr::V4(*ip), *port),
        AddrPort::V6(ip, port) => SocketAddr::new(IpAddr::V6(*ip), *port),
        AddrPort::Domain(name, port) => handler.resolve(name, *port, ctx).await?,
    };

    let mut target_stream = match relay::connect(target_addr).await {
        Ok(stream) => stream,
        Err(err) => {
            handshake::send_conn_reply(stream, err.to_rep(), ATYP::V4, unspec_addr()).await?;
            return Ok(());
        }
    };

    // RFC 1928 section 6: BND.ADDR/BND.PORT are the local address of the
    // outgoing connection to the target.
    let local = target_stream.local_addr()?;
    let bnd = AddrPort::from(local);
    handshake::send_conn_reply(stream, Rep::Succeeded, bnd.atyp(), bnd).await?;

    relay::relay(stream, &mut target_stream).await?;
    Ok(())
}

/// The `UDP ASSOCIATE` flow (RFC 1928 sections 6 and 7).
///
/// The relay socket is bound on the wildcard matching the listener family
/// and reported to the client as `BND.ADDR` (the server's reachable IP)
/// plus `BND.PORT`. The association lives exactly as long as the TCP
/// connection it arrived on: datagrams from the client are authorized,
/// resolved and forwarded to their targets, replies from targets are
/// encapsulated back to the client, and everything that cannot be
/// relayed is dropped silently, as section 7 prescribes.
async fn udp_associate<H, S>(
    handler: &H,
    stream: &mut S,
    client: SocketAddr,
    server: SocketAddr,
    ctx: &mut H::CTX,
) -> Result<(), SocksError>
where
    H: Socks5Handler,
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let wildcard = match server.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let mut relay = udp_relay::UdpRelay::bind(wildcard, client.ip()).await?;
    let relay_port = relay.local_addr()?.port();
    let bnd = AddrPort::from(SocketAddr::new(server.ip(), relay_port));
    handshake::send_conn_reply(stream, Rep::Succeeded, bnd.atyp(), bnd).await?;

    let mut buf = vec![0u8; udp_relay::MAX_DATAGRAM];

    loop {
        tokio::select! {
            received = relay.recv(&mut buf) => match received? {
                Received::Client { packet, .. } => {
                    if handler.authorize(client, &packet.dst, ctx).await.is_err() {
                        // Policy denial: relay silently (RFC 1928 section 7).
                        continue;
                    }

                    let target = match packet.dst {
                        AddrPort::V4(ip, port) => SocketAddr::new(IpAddr::V4(ip), port),
                        AddrPort::V6(ip, port) => SocketAddr::new(IpAddr::V6(ip), port),
                        AddrPort::Domain(ref name, port) => {
                            match handler.resolve(name, port, ctx).await {
                                Ok(addr) => addr,
                                // Unresolvable: drop silently.
                                Err(_) => continue,
                            }
                        }
                    };
                    // Undeliverable datagrams are dropped silently too.
                    let _ = relay.forward(target, &packet.data).await;
                }
                Received::Target { src, data } => {
                    if let Some(destination) = relay.client_endpoint() {
                        // Encapsulated per RFC 1928 section 7.
                        let _ = relay.send_to_client(destination, src, &data).await;
                    }
                }
            },
            _ = tcp_gone(stream) => break,
        }
    }

    Ok(())
}

/// Whether the association's TCP channel is over.
///
/// RFC 1928 section 6: "a UDP association terminates when the TCP
/// connection that the UDP ASSOCIATE request arrived on terminates." The
/// read completing at all — EOF, an error, or an unexpected byte, since
/// the engine serves one command per connection — means it has.
async fn tcp_gone<S>(stream: &mut S) -> bool
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut byte = [0u8; 1];
    let _ = stream.read(&mut byte).await;
    true
}

/// The bound address reported alongside failure replies (RFC 1928 section 6
/// allows an unspecified address when no meaningful one exists).
fn unspec_addr() -> AddrPort {
    AddrPort::V4(Ipv4Addr::UNSPECIFIED, 0)
}
