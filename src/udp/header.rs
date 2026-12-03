//! The UDP datagram header exchanged between SOCKS5 client and relay
//! (RFC 1928 section 7).
//!
//! Every datagram a client sends to the relay carries this header; every
//! datagram the relay returns to the client is encapsulated the same way,
//! with DST.ADDR/DST.PORT naming the target that produced the reply:
//!
//! ```text
//! +----+------+------+----------+----------+----------+
//! |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
//! +----+------+------+----------+----------+----------+
//! | 2  |  1   |  1   | Variable |    2     | Variable |
//! +----+------+------+----------+----------+----------+
//! ```

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::error::SocksError;
use crate::parse::AddrPort;

/// A UDP datagram as relayed between client and target (RFC 1928
/// section 7).
///
/// The header's reserved bytes must be `X'0000'` and the fragment field
/// `X'00'`: fragmentation is optional per the RFC, and this implementation
/// follows the RFC's requirement for non-fragmenting implementations by
/// rejecting such datagrams instead of reassembling them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UdpPacket {
    /// The destination address and port the datagram is addressed to.
    pub dst: AddrPort,
    /// The user data.
    pub data: Vec<u8>,
}

impl TryFrom<&[u8]> for UdpPacket {
    type Error = SocksError;

    /// Parses a relayed UDP datagram from raw bytes.
    ///
    /// # Errors
    ///
    /// - [`SocksError::UdpHeaderTooShort`] when the header is truncated.
    /// - [`SocksError::InvalidRsv`] when the reserved bytes are not
    ///   `X'0000'`.
    /// - [`SocksError::FragmentNotSupported`] when `FRAG` is not `X'00'`
    ///   (RFC 1928 section 7: non-fragmenting implementations MUST drop
    ///   such datagrams).
    /// - [`SocksError::InvalidAddressType`], [`SocksError::InvalidDomain`]
    ///   and the truncation errors shared with the request codec.
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let (rsv, rest) = bytes
            .split_first_chunk::<2>()
            .ok_or(SocksError::UdpHeaderTooShort)?;
        if *rsv != [0x00, 0x00] {
            return Err(SocksError::InvalidRsv(*rsv));
        }

        let (&frag, rest) = rest.split_first().ok_or(SocksError::UdpHeaderTooShort)?;
        if frag != 0x00 {
            return Err(SocksError::FragmentNotSupported(frag));
        }

        let (&atyp, rest) = rest.split_first().ok_or(SocksError::UdpHeaderTooShort)?;

        let (dst, data) = match atyp {
            0x01 => {
                let (ip, rest) = rest
                    .split_first_chunk::<4>()
                    .ok_or(SocksError::UdpHeaderTooShort)?;
                let (port, data) = rest
                    .split_first_chunk::<2>()
                    .ok_or(SocksError::UdpHeaderTooShort)?;
                (
                    AddrPort::V4(Ipv4Addr::from(*ip), u16::from_be_bytes(*port)),
                    data,
                )
            }
            0x04 => {
                let (ip, rest) = rest
                    .split_first_chunk::<16>()
                    .ok_or(SocksError::UdpHeaderTooShort)?;
                let (port, data) = rest
                    .split_first_chunk::<2>()
                    .ok_or(SocksError::UdpHeaderTooShort)?;
                (
                    AddrPort::V6(Ipv6Addr::from(*ip), u16::from_be_bytes(*port)),
                    data,
                )
            }
            0x03 => {
                let (&len, rest) = rest.split_first().ok_or(SocksError::UdpHeaderTooShort)?;
                let (name, rest) = rest
                    .split_at_checked(usize::from(len))
                    .ok_or(SocksError::UdpHeaderTooShort)?;
                let (port, data) = rest
                    .split_first_chunk::<2>()
                    .ok_or(SocksError::UdpHeaderTooShort)?;
                let name =
                    String::from_utf8(name.to_vec()).map_err(|_| SocksError::InvalidDomain)?;
                (AddrPort::Domain(name, u16::from_be_bytes(*port)), data)
            }
            other => return Err(SocksError::InvalidAddressType(other)),
        };

        Ok(Self {
            dst,
            data: data.to_vec(),
        })
    }
}

impl UdpPacket {
    /// Serializes the datagram into its RFC 1928 section 7 wire format.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(10 + self.dst_size() + self.data.len());
        // RSV (X'0000') and FRAG (X'00') are fixed for standalone datagrams.
        buf.extend_from_slice(&[0x00, 0x00, 0x00]);
        buf.push(self.dst.atyp() as u8);

        match &self.dst {
            AddrPort::V4(ip, port) => {
                buf.extend_from_slice(&ip.octets());
                buf.extend_from_slice(&port.to_be_bytes());
            }
            AddrPort::V6(ip, port) => {
                buf.extend_from_slice(&ip.octets());
                buf.extend_from_slice(&port.to_be_bytes());
            }
            AddrPort::Domain(name, port) => {
                buf.push(name.len() as u8);
                buf.extend_from_slice(name.as_bytes());
                buf.extend_from_slice(&port.to_be_bytes());
            }
        }
        buf.extend_from_slice(&self.data);
        buf
    }

    /// The encoded size of the address field.
    fn dst_size(&self) -> usize {
        match &self.dst {
            AddrPort::V4(..) => 4,
            AddrPort::V6(..) => 16,
            AddrPort::Domain(name, _) => 1 + name.len(),
        }
    }
}
