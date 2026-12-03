//! The TCP data plane: dialing targets and relaying bytes.

use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional};
use tokio::net::TcpStream;

use crate::conn::reply::Rep;

/// Failures of the TCP data plane, kept separate from protocol parse
/// errors.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RelayError {
    /// Connecting to the target failed.
    #[error("failed to connect to target: {0}")]
    Connect(#[source] std::io::Error),

    /// The relayed connection failed while copying bytes.
    #[error("relay failed: {0}")]
    Relay(#[source] std::io::Error),
}

impl RelayError {
    /// Maps this error to the RFC 1928 reply code the client should
    /// receive.
    ///
    /// [`Rep::GeneralFailure`] covers everything without a more precise
    /// RFC 1928 section 6 code.
    #[must_use]
    pub fn to_rep(&self) -> Rep {
        match self {
            Self::Connect(err) => match err.kind() {
                std::io::ErrorKind::ConnectionRefused => Rep::ConnectionRefused,
                std::io::ErrorKind::HostUnreachable => Rep::HostUnreachable,
                std::io::ErrorKind::NetworkUnreachable => Rep::NetworkUnreachable,
                std::io::ErrorKind::TimedOut => Rep::TTLExpired,
                _ => Rep::GeneralFailure,
            },
            Self::Relay(_) => Rep::GeneralFailure,
        }
    }
}

/// Connects to `target` over TCP.
///
/// # Errors
///
/// Returns a [`RelayError::Connect`] wrapping the OS error.
pub async fn connect(target: std::net::SocketAddr) -> Result<TcpStream, RelayError> {
    TcpStream::connect(target)
        .await
        .map_err(RelayError::Connect)
}

/// Copies bytes bidirectionally between `client` and `target` until either
/// side closes the connection.
///
/// # Errors
///
/// Returns a [`RelayError::Relay`] wrapping the OS error. A clean close on
/// either side is `Ok`, carrying the byte counters of each direction.
pub async fn relay<S>(client: &mut S, target: &mut TcpStream) -> Result<(u64, u64), RelayError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    copy_bidirectional(client, target)
        .await
        .map_err(RelayError::Relay)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connect_error(kind: std::io::ErrorKind) -> RelayError {
        RelayError::Connect(std::io::Error::from(kind))
    }

    #[test]
    fn maps_connect_errors_to_rep_codes() {
        assert_eq!(
            connect_error(std::io::ErrorKind::ConnectionRefused).to_rep(),
            Rep::ConnectionRefused
        );
        assert_eq!(
            connect_error(std::io::ErrorKind::HostUnreachable).to_rep(),
            Rep::HostUnreachable
        );
        assert_eq!(
            connect_error(std::io::ErrorKind::NetworkUnreachable).to_rep(),
            Rep::NetworkUnreachable
        );
        assert_eq!(
            connect_error(std::io::ErrorKind::TimedOut).to_rep(),
            Rep::TTLExpired
        );
        assert_eq!(
            connect_error(std::io::ErrorKind::PermissionDenied).to_rep(),
            Rep::GeneralFailure
        );
        assert_eq!(
            connect_error(std::io::ErrorKind::Other).to_rep(),
            Rep::GeneralFailure
        );
    }

    #[test]
    fn relay_errors_are_general_failures() {
        let err = RelayError::Relay(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        assert_eq!(err.to_rep(), Rep::GeneralFailure);
    }
}
