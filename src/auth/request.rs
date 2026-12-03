//! Authentication request message for SOCKS5 username/password authentication.
//!
//! Defined in [RFC 1929, section 2](https://www.rfc-editor.org/rfc/rfc1929#section-2).
//!
//! After selecting username/password authentication during method negotiation
//! ([RFC 1928, section 3](https://www.rfc-editor.org/rfc/rfc1928#section-3)),
//! the client sends a request of the form:
//!
//! ```text
//! +----+------+----------+------+----------+
//! |VER | ULEN |  UNAME   | PLEN |  PASSWD  |
//! +----+------+----------+------+----------+
//! |  1 |  1   | 1–255    |  1   | 1–255    |
//! +----+------+----------+------+----------+
//!
//! o VER     - subnegotiation version (always 0x01)
//! o ULEN    - length of username in bytes
//! o UNAME   - username (1–255 bytes)
//! o PLEN    - length of password in bytes
//! o PASSWD  - password (1–255 bytes)
//! ```

use crate::error::SocksError;

/// Represents an authentication request from a client (RFC 1929 §2).
#[non_exhaustive]
pub struct AuthRequest {
    /// Authentication protocol version (`VER`), always `0x01`.
    pub ver: u8,
    /// The username (`UNAME`).
    pub uname: String,
    /// The password (`PASSWD`).
    pub passwd: String,
}

impl AuthRequest {
    /// Creates a new `AuthRequest`.
    ///
    /// # Arguments
    ///
    /// * `uname` - Username for authentication.
    /// * `passwd` - Password for authentication.
    pub fn new(uname: String, passwd: String) -> Self {
        Self {
            ver: 0x01,
            uname,
            passwd,
        }
    }
}

impl TryFrom<&[u8]> for AuthRequest {
    type Error = SocksError;

    /// Parses an authentication request from raw bytes.
    ///
    /// # Errors
    /// - [`SocksError::AuthMessageTooShort`] if the message is shorter than 2 bytes.
    /// - [`SocksError::UnsupportedAuthVersion`] if `VER != 0x01`.
    /// - [`SocksError::AuthFailed`] if the username or password are invalid UTF-8,
    ///   or the buffer is truncated before expected fields.
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let (&ver, rest) = bytes.split_first().ok_or(SocksError::AuthMessageTooShort)?;
        if ver != 0x01 {
            return Err(SocksError::UnsupportedAuthVersion(ver));
        }

        let (&ulen, rest) = rest.split_first().ok_or(SocksError::AuthMessageTooShort)?;
        let ulen = usize::from(ulen);

        // The username must be followed by at least the one-byte password length field.
        if rest.len() < ulen + 1 {
            return Err(SocksError::AuthFailed("truncated before username".into()));
        }
        let (uname_bytes, rest) = rest
            .split_at_checked(ulen)
            .ok_or_else(|| SocksError::AuthFailed("truncated before username".into()))?;

        let uname = String::from_utf8(uname_bytes.to_vec())
            .map_err(|_| SocksError::AuthFailed("invalid UTF-8 in username".into()))?;

        let (&plen, passwd_bytes) = rest
            .split_first()
            .ok_or_else(|| SocksError::AuthFailed("truncated before password".into()))?;
        let plen = usize::from(plen);

        let passwd_bytes = passwd_bytes
            .get(..plen)
            .ok_or_else(|| SocksError::AuthFailed("truncated before password".into()))?;

        let passwd = String::from_utf8(passwd_bytes.to_vec())
            .map_err(|_| SocksError::AuthFailed("invalid UTF-8 in password".into()))?;

        Ok(Self { ver, uname, passwd })
    }
}
