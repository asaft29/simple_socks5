//! The per-association UDP relay (RFC 1928 sections 6 and 7).

use std::net::{IpAddr, SocketAddr};

use tokio::net::UdpSocket;

use crate::error::SocksError;
use crate::parse::AddrPort;
use crate::udp::header::UdpPacket;

/// The largest datagram the relay will read; the UDP payload limit.
pub const MAX_DATAGRAM: usize = 65_535;

/// One datagram received by the relay, classified by source.
#[derive(Debug)]
#[non_exhaustive]
pub enum Received {
    /// A datagram from the associated client: its UDP endpoint plus the
    /// decoded packet.
    Client {
        /// Where the client sent this datagram from.
        src: SocketAddr,
        /// The decoded section 7 header and payload.
        packet: UdpPacket,
    },
    /// A raw reply datagram from a target: its address plus the data.
    Target {
        /// The target that produced the reply.
        src: SocketAddr,
        /// The raw payload.
        data: Vec<u8>,
    },
}

/// The per-association UDP relay (RFC 1928 sections 6 and 7).
///
/// The relay binds the socket the client sends datagrams to (the `BND`
/// address of the `UDP ASSOCIATE` reply) and only accepts datagrams from
/// the client's expected source IP, which the engine takes from the TCP
/// connection the association arrived on. Once the client's first
/// datagram has revealed its full endpoint (IP and port), client
/// datagrams are recognized by that endpoint and everything else is a
/// reply from a target. Datagrams that cannot be relayed are dropped
/// silently, as the RFC prescribes.
pub struct UdpRelay {
    socket: UdpSocket,
    expected_client_ip: IpAddr,
    client_udp: Option<SocketAddr>,
}

impl UdpRelay {
    /// Binds the relay socket on `addr` for a client expected at
    /// `expected_client_ip`.
    ///
    /// # Errors
    ///
    /// Returns a [`SocksError`] if binding fails.
    pub async fn bind(addr: SocketAddr, expected_client_ip: IpAddr) -> Result<Self, SocksError> {
        let socket = UdpSocket::bind(addr).await?;
        Ok(Self {
            socket,
            expected_client_ip,
            client_udp: None,
        })
    }

    /// The bound address (reported as `BND.ADDR`/`BND.PORT` to the client).
    ///
    /// # Errors
    ///
    /// Returns a [`SocksError`] if the address cannot be determined.
    pub fn local_addr(&self) -> Result<SocketAddr, SocksError> {
        Ok(self.socket.local_addr()?)
    }

    /// The client's UDP endpoint, learned from its first datagram.
    ///
    /// `None` until the client has sent something; target replies
    /// arriving before that are dropped.
    #[must_use]
    pub fn client_endpoint(&self) -> Option<SocketAddr> {
        self.client_udp
    }

    /// Receives the next relayable datagram.
    ///
    /// Client datagrams that cannot be relayed (an unparseable header,
    /// `FRAG` other than zero) are dropped without notification, per
    /// RFC 1928 section 7, and the relay keeps waiting for the next one.
    ///
    /// # Errors
    ///
    /// Returns a [`SocksError`] on a socket error, which ends the
    /// association.
    pub async fn recv(&mut self, buf: &mut [u8]) -> Result<Received, SocksError> {
        loop {
            let (len, src) = self.socket.recv_from(buf).await?;
            let (data, _) = buf.split_at(len);

            let from_client = match self.client_udp {
                Some(endpoint) => src == endpoint,
                // Before the client's first datagram nothing has been
                // forwarded, so no target can legitimately reply yet:
                // the section 7 source filter applies on its own.
                None => {
                    if src.ip() != self.expected_client_ip {
                        continue;
                    }
                    match UdpPacket::try_from(data) {
                        Ok(packet) => {
                            self.client_udp = Some(src);
                            return Ok(Received::Client { src, packet });
                        }
                        Err(_) => continue,
                    }
                }
            };

            if from_client {
                if let Ok(packet) = UdpPacket::try_from(data) {
                    return Ok(Received::Client { src, packet });
                }
            } else {
                return Ok(Received::Target {
                    src,
                    data: data.to_vec(),
                });
            }
        }
    }

    /// Sends `data` to `target`.
    ///
    /// # Errors
    ///
    /// Returns a [`SocksError`] on a socket error.
    pub async fn forward(&self, target: SocketAddr, data: &[u8]) -> Result<(), SocksError> {
        self.socket.send_to(data, target).await?;
        Ok(())
    }

    /// Encapsulates `data` as a reply from `target` and sends it to the
    /// client's UDP endpoint.
    ///
    /// This is the section 7 encapsulation the relay MUST apply to reply
    /// datagrams from remote hosts.
    ///
    /// # Errors
    ///
    /// Returns a [`SocksError`] on a socket error.
    pub async fn send_to_client(
        &self,
        client: SocketAddr,
        target: SocketAddr,
        data: &[u8],
    ) -> Result<(), SocksError> {
        let packet = UdpPacket {
            dst: AddrPort::from(target),
            data: data.to_vec(),
        };
        self.socket.send_to(&packet.to_bytes(), client).await?;
        Ok(())
    }
}
