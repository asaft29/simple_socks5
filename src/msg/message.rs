//! SOCKS5 handshake messages (RFC 1928).
//!
//! This module defines the messages exchanged during the initial
//! client–server handshake:
//!
//! - [`VersionMessage`] → sent by the client to advertise supported
//!   authentication methods.
//! - [`MethodSelection`] → sent by the server to choose one method.
//!
//! These are defined in [RFC 1928, section 3](https://www.rfc-editor.org/rfc/rfc1928#section-3).

use super::method::*;
use crate::error::SocksError;

/// Client's version/methods message.
///
/// This message is sent by the client immediately after establishing
/// a TCP connection, and lists the authentication methods it supports.
///
/// ```text
/// +----+----------+----------+
/// |VER | NMETHODS | METHODS  |
/// +----+----------+----------+
/// | 1  |    1     | 1 to 255 |
/// +----+----------+----------+
/// ```
///
/// - `VER`: SOCKS version (`0x05`).
/// - `NMETHODS`: number of methods that follow.
/// - `METHODS`: list of supported authentication methods.
///
/// Defined in RFC 1928, section 3.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VersionMessage {
    /// The SOCKS protocol version (must be `0x05`).
    pub ver: u8,
    /// The list of authentication methods supported by the client.
    pub methods: Vec<Method>,
}

impl VersionMessage {
    /// Creates a new [`VersionMessage`] with the given supported methods.
    ///
    /// # Example
    /// ```
    /// use simple_socks5::msg::message::VersionMessage;
    /// use simple_socks5::msg::method::{FixedMethod, Method};
    ///
    /// let msg = VersionMessage::new(vec![Method::Fixed(FixedMethod::NoAuth)]);
    /// assert_eq!(msg.ver, 0x05);
    /// ```
    pub fn new(methods: Vec<Method>) -> Self {
        Self { ver: 0x05, methods }
    }
}

impl TryFrom<&[u8]> for VersionMessage {
    type Error = SocksError;

    /// Attempts to parse a [`VersionMessage`] from raw bytes.
    ///
    /// Returns an error if:
    /// - the buffer is shorter than 2 bytes
    /// - the version is not `0x05`
    /// - the buffer does not contain the declared number of methods
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let (&ver, rest) = bytes
            .split_first()
            .ok_or(SocksError::VersionMessageTooShort)?;
        if ver != 0x05 {
            return Err(SocksError::UnsupportedVersion(ver));
        }

        let (&nmethods, rest) = rest
            .split_first()
            .ok_or(SocksError::VersionMessageTooShort)?;
        let nmethods = usize::from(nmethods);
        if rest.len() < nmethods {
            return Err(SocksError::IncompleteVersionMessage);
        }

        let mut methods = Vec::with_capacity(nmethods);
        for &byte in rest.iter().take(nmethods) {
            methods.push(Method::from_u8(byte)?);
        }

        Ok(Self { ver, methods })
    }
}

/// Server's method selection message.
///
/// This message is sent in response to a [`VersionMessage`],
/// informing the client which authentication method has been chosen.
///
/// ```text
/// +----+--------+
/// |VER | METHOD |
/// +----+--------+
/// | 1  |   1    |
/// +----+--------+
/// ```
///
/// - `VER`: SOCKS version (`0x05`).
/// - `METHOD`: one of the methods proposed by the client, or `0xFF`
///   if none are acceptable.
///
/// Defined in RFC 1928, section 3.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MethodSelection {
    /// The SOCKS protocol version (must be `0x05`).
    pub ver: u8,
    /// The authentication method selected by the server.
    pub method: Method,
}

impl MethodSelection {
    /// Creates a new [`MethodSelection`] with the given method.
    ///
    /// # Example
    /// ```
    /// use simple_socks5::msg::message::MethodSelection;
    /// use simple_socks5::msg::method::{FixedMethod, Method};
    ///
    /// let sel = MethodSelection::new(Method::Fixed(FixedMethod::NoAuth));
    /// assert_eq!(sel.to_bytes(), [0x05, 0x00]);
    /// ```
    pub fn new(method: Method) -> Self {
        Self { ver: 0x05, method }
    }

    /// Serializes this [`MethodSelection`] into a 2-byte array.
    pub fn to_bytes(&self) -> [u8; 2] {
        [self.ver, self.method.to_u8()]
    }
}

impl TryFrom<&[u8]> for MethodSelection {
    type Error = SocksError;

    /// Attempts to parse a [`MethodSelection`] from raw bytes.
    ///
    /// Returns an error if:
    /// - the buffer is shorter than 2 bytes
    /// - the version is not `0x05`
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let (&ver, rest) = bytes
            .split_first()
            .ok_or(SocksError::VersionMessageTooShort)?;
        if ver != 0x05 {
            return Err(SocksError::UnsupportedVersion(ver));
        }

        let (&method, _) = rest
            .split_first()
            .ok_or(SocksError::VersionMessageTooShort)?;

        Ok(Self {
            ver,
            method: Method::from_u8(method)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_message_parses_offered_methods() {
        let bytes = [0x05, 0x02, 0x00, 0x02];
        let msg = VersionMessage::try_from(&bytes[..]).unwrap();
        assert_eq!(msg.ver, 0x05);
        assert_eq!(
            msg.methods,
            vec![
                Method::Fixed(FixedMethod::NoAuth),
                Method::Fixed(FixedMethod::UsePass)
            ]
        );
    }

    #[test]
    fn version_message_rejects_wrong_version() {
        let bytes = [0x04, 0x01, 0x00];
        assert!(matches!(
            VersionMessage::try_from(&bytes[..]),
            Err(SocksError::UnsupportedVersion(0x04))
        ));
    }

    #[test]
    fn version_message_rejects_truncation() {
        let empty: [u8; 0] = [];
        assert!(matches!(
            VersionMessage::try_from(&empty[..]),
            Err(SocksError::VersionMessageTooShort)
        ));
        let bytes = [0x05];
        assert!(matches!(
            VersionMessage::try_from(&bytes[..]),
            Err(SocksError::VersionMessageTooShort)
        ));
    }

    #[test]
    fn version_message_rejects_missing_method_bytes() {
        // NMETHODS promises three methods but only one byte follows.
        let bytes = [0x05, 0x03, 0x00];
        assert!(matches!(
            VersionMessage::try_from(&bytes[..]),
            Err(SocksError::IncompleteVersionMessage)
        ));
    }

    #[test]
    fn version_message_ignores_trailing_bytes() {
        let bytes = [0x05, 0x01, 0x00, 0xAA];
        let msg = VersionMessage::try_from(&bytes[..]).unwrap();
        assert_eq!(msg.methods, vec![Method::Fixed(FixedMethod::NoAuth)]);
    }

    #[test]
    fn method_selection_serializes() {
        let selection = MethodSelection::new(Method::Fixed(FixedMethod::NoAcceptable));
        assert_eq!(selection.to_bytes(), [0x05, 0xFF]);
    }

    #[test]
    fn method_selection_parses() {
        let bytes = [0x05, 0x00];
        let selection = MethodSelection::try_from(&bytes[..]).unwrap();
        assert_eq!(selection.ver, 0x05);
        assert_eq!(selection.method, Method::Fixed(FixedMethod::NoAuth));
    }

    #[test]
    fn method_selection_rejects_bad_input() {
        let empty: [u8; 0] = [];
        assert!(matches!(
            MethodSelection::try_from(&empty[..]),
            Err(SocksError::VersionMessageTooShort)
        ));
        let bytes = [0x06, 0x00];
        assert!(matches!(
            MethodSelection::try_from(&bytes[..]),
            Err(SocksError::UnsupportedVersion(0x06))
        ));
    }
}
