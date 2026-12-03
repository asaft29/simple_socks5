//! Reading, writing and negotiating the SOCKS5 control-channel messages
//! (RFC 1928 sections 3 and 4, RFC 1929).
//!
//! Every function is generic over the stream type (`AsyncRead + AsyncWrite +
//! Unpin`), so the handshake works over plain TCP, TLS or in-memory pipes.
//! Messages are read with exact framing: the fixed header first, then
//! precisely as many bytes as it declares, so messages split across TCP
//! segments are reassembled instead of rejected.

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::ATYP;
use crate::auth::reply::{AuthReply, AuthStatus};
use crate::auth::request::AuthRequest;
use crate::auth::{AuthError, Authenticator};
use crate::conn::reply::{ConnReply, Rep};
use crate::conn::request::ConnRequest;
use crate::error::SocksError;
use crate::msg::message::{MethodSelection, VersionMessage};
use crate::msg::method::{FixedMethod, Method};
use crate::parse::AddrPort;

/// Reads the client's version/method message (RFC 1928 section 3).
///
/// The message is read with exact framing: the two-byte header first, then
/// precisely `NMETHODS` method bytes.
///
/// # Errors
///
/// Returns a [`SocksError`] on I/O failure or when the message violates the
/// protocol (wrong version, unknown method byte).
pub async fn read_version_message<S>(stream: &mut S) -> Result<VersionMessage, SocksError>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    let [ver, nmethods] = header;

    if ver != 0x05 {
        return Err(SocksError::UnsupportedVersion(ver));
    }

    let nmethods = usize::from(nmethods);
    let mut method_bytes = vec![0u8; nmethods];
    stream.read_exact(&mut method_bytes).await?;

    let mut methods = Vec::with_capacity(nmethods);
    for &byte in &method_bytes {
        methods.push(Method::from_u8(byte)?);
    }

    Ok(VersionMessage { ver, methods })
}

/// Sends the server's method selection (RFC 1928 section 3).
///
/// # Errors
///
/// Returns a [`SocksError`] on I/O failure.
pub async fn send_method_selection<S>(stream: &mut S, method: Method) -> Result<(), SocksError>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(&MethodSelection::new(method).to_bytes())
        .await?;
    Ok(())
}

/// Reads a `USERNAME/PASSWORD` authentication request (RFC 1929 section 2).
///
/// The message is read with exact framing: `VER`, `ULEN` and `UNAME` first,
/// then `PLEN` and `PASSWD`.
///
/// # Errors
///
/// Returns a [`SocksError`] on I/O failure, a wrong subnegotiation version,
/// or invalid UTF-8 in the username or password.
pub async fn read_auth_request<S>(stream: &mut S) -> Result<AuthRequest, SocksError>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    let [ver, ulen] = header;

    if ver != 0x01 {
        return Err(SocksError::UnsupportedAuthVersion(ver));
    }

    let mut uname_bytes = vec![0u8; usize::from(ulen)];
    stream.read_exact(&mut uname_bytes).await?;

    let mut plen_bytes = [0u8; 1];
    stream.read_exact(&mut plen_bytes).await?;
    let [plen] = plen_bytes;

    let mut passwd_bytes = vec![0u8; usize::from(plen)];
    stream.read_exact(&mut passwd_bytes).await?;

    let uname = String::from_utf8(uname_bytes)
        .map_err(|_| SocksError::AuthFailed("invalid UTF-8 in username".into()))?;
    let passwd = String::from_utf8(passwd_bytes)
        .map_err(|_| SocksError::AuthFailed("invalid UTF-8 in password".into()))?;

    Ok(AuthRequest { ver, uname, passwd })
}

/// Sends a `USERNAME/PASSWORD` authentication reply (RFC 1929 section 2).
///
/// # Errors
///
/// Returns a [`SocksError`] on I/O failure.
pub async fn send_auth_reply<S>(stream: &mut S, status: AuthStatus) -> Result<(), SocksError>
where
    S: AsyncWrite + Unpin + ?Sized,
{
    stream.write_all(&AuthReply::new(status).to_bytes()).await?;
    Ok(())
}

/// Reads a SOCKS5 connection request (RFC 1928 section 4).
///
/// The four-byte header is read first; the address field length follows
/// from `ATYP`, so the rest of the message is read in one exact chunk.
///
/// # Errors
///
/// Returns a [`SocksError`] on I/O failure, an unknown command or address
/// type, a truncated address, or invalid UTF-8 in a domain target.
pub async fn read_conn_request<S>(stream: &mut S) -> Result<ConnRequest, SocksError>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    let [.., atyp] = header;

    let addr_len = match atyp {
        0x01 => 6,
        0x04 => 18,
        0x03 => {
            let mut len_bytes = [0u8; 1];
            stream.read_exact(&mut len_bytes).await?;
            let [len] = len_bytes;
            usize::from(len) + 3
        }
        other => return Err(SocksError::InvalidAddressType(other)),
    };

    let mut rest = vec![0u8; addr_len];
    stream.read_exact(&mut rest).await?;

    let mut buf = Vec::with_capacity(header.len() + rest.len());
    buf.extend_from_slice(&header);
    buf.extend_from_slice(&rest);
    ConnRequest::try_from(buf.as_slice())
}

/// Sends a SOCKS5 connection reply (RFC 1928 section 6).
///
/// `bnd` is the bound address reported to the client (for `CONNECT` the
/// local address of the outgoing connection, per section 6).
///
/// # Errors
///
/// Returns a [`SocksError`] on I/O failure.
pub async fn send_conn_reply<S>(
    stream: &mut S,
    rep: Rep,
    atyp: ATYP,
    bnd: AddrPort,
) -> Result<(), SocksError>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(&ConnReply::new(0x05, rep, 0x00, atyp, bnd).to_bytes())
        .await?;
    Ok(())
}

/// Negotiates an authentication method and runs its subnegotiation
/// (RFC 1928 section 3).
///
/// The client's offered methods are matched against `authenticators` in
/// preference order; the first method supported by both sides is selected,
/// the selection is sent, and that method's
/// [`Authenticator::authenticate`] runs. When nothing matches, the client
/// is told `NO ACCEPTABLE METHODS` (`X'FF'`).
///
/// # Errors
///
/// Returns an [`AuthError`] when no method matches, the subnegotiation
/// fails, or the stream is unusable.
pub async fn negotiate<S>(
    stream: &mut S,
    authenticators: &[Arc<dyn Authenticator>],
) -> Result<Method, AuthError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let offered = read_version_message(stream).await?;

    for authenticator in authenticators {
        let method = authenticator.method();
        if offered.methods.contains(&method) {
            send_method_selection(stream, method).await?;
            authenticator.authenticate(stream).await?;
            return Ok(method);
        }
    }

    send_method_selection(stream, Method::Fixed(FixedMethod::NoAcceptable)).await?;
    Err(AuthError::Failed(
        "no acceptable authentication method".into(),
    ))
}
