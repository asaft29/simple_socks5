//! The SOCKS5 connection engine.
//!
//! [`serve_connection`] drives one accepted connection through the phases
//! of a [`Socks5Handler`]: authentication, request parsing, policy, target
//! resolution and relaying. The engine owns the protocol state machine; the
//! handler only supplies the decisions.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncWrite};

use crate::ATYP;
use crate::conn::reply::Rep;
use crate::conn::request::CMD;
use crate::error::SocksError;
use crate::handler::Socks5Handler;
use crate::parse::AddrPort;
use crate::tcp::handshake;
use crate::tcp::relay;

/// Handles one accepted client connection end to end.
///
/// The connection is driven through the handler phases: authentication
/// (RFC 1928 section 3), the request (section 4) and command dispatch
/// (section 6). Failures are returned for the caller to log; the engine
/// never aborts the server. Policy denials and unreachable targets are
/// protocol-level outcomes, not errors: the client receives the matching
/// reply code and the connection closes normally.
///
/// # Errors
///
/// Returns a [`SocksError`] when authentication or the framing fails, or
/// when the data plane breaks after a successful reply.
pub async fn serve_connection<H, S>(
    handler: &H,
    stream: &mut S,
    client: SocketAddr,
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
        // BIND and UDP ASSOCIATE are not implemented yet; both answer with
        // "command not supported" (RFC 1928 section 6) and the connection
        // closes.
        CMD::Bind | CMD::UdpAssociate => {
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
    let bnd = match local {
        SocketAddr::V4(addr) => AddrPort::V4(*addr.ip(), addr.port()),
        SocketAddr::V6(addr) => AddrPort::V6(*addr.ip(), addr.port()),
    };
    let atyp = match &bnd {
        AddrPort::V4(..) => ATYP::V4,
        AddrPort::V6(..) => ATYP::V6,
        AddrPort::Domain(..) => ATYP::DomainName,
    };

    handshake::send_conn_reply(stream, Rep::Succeeded, atyp, bnd).await?;

    relay::relay(stream, &mut target_stream).await?;
    Ok(())
}

/// The bound address reported alongside failure replies (RFC 1928 section 6
/// allows an unspecified address when no meaningful one exists).
fn unspec_addr() -> AddrPort {
    AddrPort::V4(Ipv4Addr::UNSPECIFIED, 0)
}
