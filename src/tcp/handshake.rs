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

    // For domains the length byte is read separately and replayed into the
    // reassembled buffer; `addr_len` then counts only the name and port.
    let (extra, addr_len) = match atyp {
        0x01 => (Vec::new(), 6),
        0x04 => (Vec::new(), 18),
        0x03 => {
            let mut len_bytes = [0u8; 1];
            stream.read_exact(&mut len_bytes).await?;
            let [len] = len_bytes;
            (len_bytes.to_vec(), usize::from(len) + 2)
        }
        other => return Err(SocksError::InvalidAddressType(other)),
    };

    let mut rest = vec![0u8; addr_len];
    stream.read_exact(&mut rest).await?;

    let mut buf = Vec::with_capacity(header.len() + extra.len() + rest.len());
    buf.extend_from_slice(&header);
    buf.extend_from_slice(&extra);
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    use super::*;
    use crate::auth::NoAuth;
    use crate::auth::credentials::UserPass;

    /// Writes `bytes` in `chunk`-sized pieces to prove the readers
    /// reassemble messages split across TCP segments.
    async fn write_chunked(stream: &mut DuplexStream, bytes: &[u8], chunk: usize) {
        for piece in bytes.chunks(chunk) {
            stream.write_all(piece).await.unwrap();
        }
    }

    #[tokio::test]
    async fn reads_version_message_split_across_segments() {
        let (mut client, mut server) = duplex(64);

        let bytes = [0x05u8, 0x02, 0x00, 0x02];
        write_chunked(&mut client, &bytes, 1).await;

        let msg = read_version_message(&mut server).await.unwrap();
        assert_eq!(
            msg.methods,
            vec![
                Method::Fixed(FixedMethod::NoAuth),
                Method::Fixed(FixedMethod::UsePass)
            ]
        );
    }

    #[tokio::test]
    async fn reads_auth_request_split_across_segments() {
        let (mut client, mut server) = duplex(64);

        let mut bytes = vec![0x01, 0x04];
        bytes.extend_from_slice(b"user");
        bytes.push(0x04);
        bytes.extend_from_slice(b"pass");
        write_chunked(&mut client, &bytes, 2).await;

        let request = read_auth_request(&mut server).await.unwrap();
        assert_eq!(request.uname, "user");
        assert_eq!(request.passwd, "pass");
    }

    #[tokio::test]
    async fn reads_conn_request_split_across_segments() {
        let (mut client, mut server) = duplex(64);

        let mut bytes = vec![0x05, 0x01, 0x00, 0x03, 11];
        bytes.extend_from_slice(b"example.com");
        bytes.extend_from_slice(&443u16.to_be_bytes());
        write_chunked(&mut client, &bytes, 3).await;

        let request = read_conn_request(&mut server).await.unwrap();
        assert!(matches!(request.dst, AddrPort::Domain(..)));
    }

    #[tokio::test]
    async fn negotiate_selects_first_registered_match() {
        let (mut client, mut server) = duplex(64);
        let authenticators: Vec<Arc<dyn Authenticator>> = vec![
            Arc::new(NoAuth),
            Arc::new(UserPass::new(|_: &str, _: &str| true)),
        ];

        // The client offers NO AUTH; the registry picks it.
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();

        let method = negotiate(&mut server, &authenticators).await.unwrap();
        assert_eq!(method.to_u8(), 0x00);

        let mut selection = [0u8; 2];
        client.read_exact(&mut selection).await.unwrap();
        assert_eq!(selection, [0x05, 0x00]);
    }

    #[tokio::test]
    async fn negotiate_runs_userpass_subnegotiation() {
        let (mut client, mut server) = duplex(64);
        let authenticators: Vec<Arc<dyn Authenticator>> =
            vec![Arc::new(UserPass::new(|u: &str, p: &str| {
                u == "u" && p == "p"
            }))];

        // Offer USERNAME/PASSWORD with valid credentials.
        let mut offer = vec![0x05, 0x01, 0x02];
        offer.extend_from_slice(&[0x01, 0x01, b'u', 0x01, b'p']);
        client.write_all(&offer).await.unwrap();

        let method = negotiate(&mut server, &authenticators).await.unwrap();
        assert_eq!(method.to_u8(), 0x02);

        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..2], &[0x05, 0x02]);
        assert_eq!(&reply[2..], &[0x01, 0x00]);
    }

    #[tokio::test]
    async fn negotiate_rejects_client_without_matching_method() {
        let (mut client, mut server) = duplex(64);
        let authenticators: Vec<Arc<dyn Authenticator>> = vec![Arc::new(NoAuth)];

        // The client insists on USERNAME/PASSWORD; the server only has
        // NO AUTH.
        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();

        let err = negotiate(&mut server, &authenticators).await.unwrap_err();
        assert!(matches!(err, AuthError::Failed(_)));

        let mut selection = [0u8; 2];
        client.read_exact(&mut selection).await.unwrap();
        assert_eq!(selection, [0x05, 0xFF]);
    }

    #[tokio::test]
    async fn negotiate_reports_rejected_credentials() {
        let (mut client, mut server) = duplex(64);
        let authenticators: Vec<Arc<dyn Authenticator>> =
            vec![Arc::new(UserPass::new(|_: &str, _: &str| false))];

        let mut offer = vec![0x05, 0x01, 0x02];
        offer.extend_from_slice(&[0x01, 0x01, b'u', 0x01, b'p']);
        client.write_all(&offer).await.unwrap();

        let err = negotiate(&mut server, &authenticators).await.unwrap_err();
        assert!(matches!(err, AuthError::Failed(_)));

        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..2], &[0x05, 0x02]);
        assert_eq!(&reply[2..], &[0x01, 0x01]);
    }
}
