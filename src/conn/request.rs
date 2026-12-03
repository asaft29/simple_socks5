//! SOCKS5 client connection request (RFC 1928 §4).
//!
//! After negotiation, the client sends a request message:
//!
//! ```text
//! +----+-----+-------+------+----------+----------+
//! |VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
//! +----+-----+-------+------+----------+----------+
//! | 1  |  1  | X'00' |  1   | Variable |    2     |
//! +----+-----+-------+------+----------+----------+
//!
//! o VER      - protocol version: X'05'
//! o CMD      - command code:
//!                0x01 = CONNECT
//!                0x02 = BIND
//!                0x03 = UDP ASSOCIATE
//! o RSV      - reserved, must be 0x00
//! o ATYP     - address type of DST.ADDR
//!                0x01 = IPv4 address
//!                0x03 = Domain name
//!                0x04 = IPv6 address
//! o DST.ADDR - destination address
//! o DST.PORT - destination port in network byte order
//! ```

use crate::ATYP;
use crate::error::SocksError;
use crate::parse::{AddrPort, Parse};
use std::fmt;

/// The command (`CMD`) of a SOCKS5 request (RFC 1928 §4).
#[repr(u8)]
#[non_exhaustive]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum CMD {
    /// CONNECT command (0x01): establishes a TCP connection to the target host.
    Connect = 0x01,
    /// BIND command (0x02): used for inbound connections (rarely implemented).
    Bind = 0x02,
    /// UDP ASSOCIATE command (0x03): establishes a UDP relay.
    UdpAssociate = 0x03,
}

impl fmt::Display for CMD {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect => write!(f, "CONNECT"),
            Self::Bind => write!(f, "BIND"),
            Self::UdpAssociate => write!(f, "UDP_ASSOCIATE"),
        }
    }
}

/// Represents a SOCKS5 connection request (RFC 1928 §4).
#[derive(Debug)]
#[non_exhaustive]
pub struct ConnRequest {
    /// Protocol version (`VER`), must be 0x05.
    pub ver: u8,
    /// Command (`CMD`): CONNECT, BIND, or UDP ASSOCIATE.
    pub cmd: CMD,
    /// Reserved byte (`RSV`), must be 0x00.
    pub rsv: u8,
    /// Address type (`ATYP`): IPv4, IPv6, or domain name.
    pub atyp: ATYP,
    /// Destination address and port (`DST.ADDR`, `DST.PORT`).
    pub dst: AddrPort,
}

impl ConnRequest {
    /// Creates a new `ConnRequest`.
    pub fn new(ver: u8, cmd: CMD, rsv: u8, atyp: ATYP, dst: AddrPort) -> Self {
        Self {
            ver,
            cmd,
            rsv,
            atyp,
            dst,
        }
    }

    /// Serializes the request into the SOCKS5 wire format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = vec![self.ver, self.cmd as u8, self.rsv, self.atyp as u8];

        match &self.dst {
            AddrPort::V4(addr, port) => {
                buf.extend_from_slice(&addr.octets());
                buf.extend_from_slice(&port.to_be_bytes());
            }
            AddrPort::V6(addr, port) => {
                buf.extend_from_slice(&addr.octets());
                buf.extend_from_slice(&port.to_be_bytes());
            }
            AddrPort::Domain(name, port) => {
                buf.push(name.len() as u8);
                buf.extend_from_slice(name.as_bytes());
                buf.extend_from_slice(&port.to_be_bytes());
            }
        }

        buf
    }
}

impl fmt::Display for ConnRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "SOCKS5 Request {{")?;
        writeln!(f, "  CMD : {}", self.cmd)?;
        writeln!(f, "  ATYP: {}", self.atyp)?;
        writeln!(f, "  DST : {}", self.dst)?;
        writeln!(f, "  VER : {}", self.ver)?;
        writeln!(f, "  RSV : {}", self.rsv)?;
        write!(f, "}}")
    }
}

impl TryFrom<&[u8]> for ConnRequest {
    type Error = SocksError;

    /// Parses a SOCKS5 connection request from raw bytes.
    fn try_from(buf: &[u8]) -> Result<Self, Self::Error> {
        let (&ver, rest) = buf.split_first().ok_or(SocksError::ConnRequestTooShort)?;

        let (&cmd, rest) = rest.split_first().ok_or(SocksError::ConnRequestTooShort)?;
        let cmd = match cmd {
            0x01 => CMD::Connect,
            0x02 => CMD::Bind,
            0x03 => CMD::UdpAssociate,
            other => return Err(SocksError::UnsupportedCommand(other)),
        };

        let (&rsv, rest) = rest.split_first().ok_or(SocksError::ConnRequestTooShort)?;

        let (&atyp, rest) = rest.split_first().ok_or(SocksError::ConnRequestTooShort)?;
        let atyp = match atyp {
            0x01 => ATYP::V4,
            0x03 => ATYP::DomainName,
            0x04 => ATYP::V6,
            other => return Err(SocksError::InvalidAddressType(other)),
        };

        let dst = match atyp {
            ATYP::V4 => {
                let (ip_port, _) =
                    Parse::parse_ip_port(rest, 0x01).ok_or(SocksError::ConnRequestTooShort)?;
                match ip_port {
                    AddrPort::V4(..) => ip_port,
                    _ => return Err(SocksError::InvalidAddressType(0x01)),
                }
            }
            ATYP::V6 => {
                let (ip_port, _) =
                    Parse::parse_ip_port(rest, 0x04).ok_or(SocksError::ConnRequestTooShort)?;
                match ip_port {
                    AddrPort::V6(..) => ip_port,
                    _ => return Err(SocksError::InvalidAddressType(0x04)),
                }
            }
            ATYP::DomainName => {
                let (&len, rest) = rest.split_first().ok_or(SocksError::InvalidDomain)?;
                let (domain_bytes, port_rest) = rest
                    .split_at_checked(usize::from(len))
                    .ok_or(SocksError::InvalidDomain)?;
                let (port, _) = port_rest
                    .split_first_chunk::<2>()
                    .ok_or(SocksError::InvalidDomain)?;
                let domain = String::from_utf8(domain_bytes.to_vec())
                    .map_err(|_| SocksError::InvalidDomain)?;
                AddrPort::Domain(domain, u16::from_be_bytes(*port))
            }
        };

        Ok(Self {
            ver,
            cmd,
            rsv,
            atyp,
            dst,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_connect_to_ipv4() {
        let bytes = [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90];
        let request = ConnRequest::try_from(&bytes[..]).unwrap();
        assert_eq!(request.cmd, CMD::Connect);
        assert_eq!(request.atyp, ATYP::V4);
        assert_eq!(request.dst, AddrPort::V4(Ipv4Addr::new(127, 0, 0, 1), 8080));
    }

    #[test]
    fn parses_bind_and_udp_associate() {
        for (cmd, wire) in [(CMD::Bind, 0x02u8), (CMD::UdpAssociate, 0x03)] {
            let bytes = [0x05, wire, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
            let request = ConnRequest::try_from(&bytes[..]).unwrap();
            assert_eq!(request.cmd, cmd);
        }
    }

    #[test]
    fn parses_ipv6_target() {
        let mut bytes = vec![0x05, 0x01, 0x00, 0x04];
        bytes.extend_from_slice(&[0u8; 15]);
        bytes.push(1);
        bytes.extend_from_slice(&8080u16.to_be_bytes());
        let request = ConnRequest::try_from(&bytes[..]).unwrap();
        assert_eq!(request.atyp, ATYP::V6);
        assert_eq!(request.dst, AddrPort::V6(Ipv6Addr::LOCALHOST, 8080));
    }

    #[test]
    fn parses_domain_target() {
        let mut bytes = vec![0x05, 0x01, 0x00, 0x03, 11];
        bytes.extend_from_slice(b"example.com");
        bytes.extend_from_slice(&443u16.to_be_bytes());
        let request = ConnRequest::try_from(&bytes[..]).unwrap();
        assert_eq!(request.dst, AddrPort::Domain("example.com".to_owned(), 443));
    }

    #[test]
    fn rejects_unknown_command() {
        let bytes = [0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        assert!(matches!(
            ConnRequest::try_from(&bytes[..]),
            Err(SocksError::UnsupportedCommand(0x04))
        ));
    }

    #[test]
    fn rejects_unknown_address_type() {
        let bytes = [0x05, 0x01, 0x00, 0x02, 0, 0, 0, 0, 0, 0];
        assert!(matches!(
            ConnRequest::try_from(&bytes[..]),
            Err(SocksError::InvalidAddressType(0x02))
        ));
    }

    #[test]
    fn rejects_truncated_input() {
        let bytes = [0x05u8, 0x01, 0x00, 0x01];
        for len in 0..4 {
            assert!(matches!(
                ConnRequest::try_from(&bytes[..len]),
                Err(SocksError::ConnRequestTooShort)
            ));
        }

        // IPv4 target missing its port bytes.
        let bytes = [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        assert!(matches!(
            ConnRequest::try_from(&bytes[..]),
            Err(SocksError::ConnRequestTooShort)
        ));
    }

    #[test]
    fn rejects_truncated_domain() {
        let mut bytes = vec![0x05, 0x01, 0x00, 0x03, 11];
        bytes.extend_from_slice(b"example.");
        assert!(matches!(
            ConnRequest::try_from(&bytes[..]),
            Err(SocksError::InvalidDomain)
        ));
    }

    #[test]
    fn rejects_invalid_utf8_domain() {
        let mut bytes = vec![0x05, 0x01, 0x00, 0x03, 2, 0xFF, 0xFE];
        bytes.extend_from_slice(&80u16.to_be_bytes());
        assert!(matches!(
            ConnRequest::try_from(&bytes[..]),
            Err(SocksError::InvalidDomain)
        ));
    }

    #[test]
    fn serializes_and_parses_back() {
        let request = ConnRequest::new(
            0x05,
            CMD::Connect,
            0x00,
            ATYP::DomainName,
            AddrPort::Domain("example.com".to_owned(), 443),
        );
        let parsed = ConnRequest::try_from(request.to_bytes().as_slice()).unwrap();
        assert_eq!(parsed.cmd, request.cmd);
        assert_eq!(parsed.atyp, request.atyp);
        assert_eq!(parsed.dst, request.dst);
    }
}
