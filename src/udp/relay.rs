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

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};
    use std::time::Duration;

    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    use super::*;

    /// The section 7 header for a V4 datagram carrying `data`.
    fn header_bytes(dst: SocketAddr, data: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0x00, 0x00, 0x00, 0x01];
        let SocketAddr::V4(addr) = dst else {
            panic!("the test helper is IPv4 only");
        };
        bytes.extend_from_slice(&addr.ip().octets());
        bytes.extend_from_slice(&addr.port().to_be_bytes());
        bytes.extend_from_slice(data);
        bytes
    }

    #[tokio::test]
    async fn learns_client_endpoint_and_relays_both_directions() {
        let mut relay = UdpRelay::bind(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            IpAddr::from([127, 0, 0, 1]),
        )
        .await
        .unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(relay.local_addr().unwrap()).await.unwrap();

        let echo_target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = echo_target.local_addr().unwrap();

        // First client datagram: reveals the endpoint and decodes the header.
        client
            .send(&header_bytes(target_addr, b"ping"))
            .await
            .unwrap();

        let mut buf = vec![0u8; MAX_DATAGRAM];
        match timeout(Duration::from_secs(2), relay.recv(&mut buf))
            .await
            .unwrap()
            .unwrap()
        {
            Received::Client { src, packet } => {
                assert_eq!(src, client.local_addr().unwrap());
                assert_eq!(packet.data, b"ping");
            }
            other => panic!("expected a client datagram, got {other:?}"),
        }
        assert_eq!(relay.client_endpoint(), Some(client.local_addr().unwrap()));

        // Forward to the target and have it reply; the reply must be
        // classified as coming from the target, not the client.
        relay.forward(target_addr, b"ping").await.unwrap();
        let len = echo_target.recv(&mut buf).await.unwrap();
        let (data, _) = buf.split_at(len);
        echo_target
            .send_to(data, relay.local_addr().unwrap())
            .await
            .unwrap();

        match timeout(Duration::from_secs(2), relay.recv(&mut buf))
            .await
            .unwrap()
            .unwrap()
        {
            Received::Target { src, data } => {
                assert_eq!(src, target_addr);
                assert_eq!(data, b"ping");
            }
            other => panic!("expected a target datagram, got {other:?}"),
        }

        // Encapsulate back to the client.
        relay
            .send_to_client(client.local_addr().unwrap(), target_addr, b"ping")
            .await
            .unwrap();

        let mut got = vec![0u8; MAX_DATAGRAM];
        let len = client.recv(&mut got).await.unwrap();
        let (data, _) = got.split_at(len);
        let parsed = UdpPacket::try_from(data).unwrap();
        assert_eq!(parsed.dst, AddrPort::from(target_addr));
        assert_eq!(parsed.data, b"ping");
    }

    #[tokio::test]
    async fn drops_early_datagrams_from_other_sources() {
        // The relay expects a client at 192.0.2.1 (RFC 1928 section 7: it
        // MUST drop datagrams from any other source IP).
        let mut relay = UdpRelay::bind(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            IpAddr::from([192, 0, 2, 1]),
        )
        .await
        .unwrap();

        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        stranger
            .send_to(
                &header_bytes(relay.local_addr().unwrap(), b"x"),
                relay.local_addr().unwrap(),
            )
            .await
            .unwrap();

        let mut buf = vec![0u8; MAX_DATAGRAM];
        let pending = timeout(Duration::from_millis(100), relay.recv(&mut buf)).await;
        assert!(
            pending.is_err(),
            "datagram from an unexpected IP was relayed"
        );
        assert_eq!(relay.client_endpoint(), None);
    }

    #[tokio::test]
    async fn drops_unrelayable_client_datagrams() {
        let mut relay = UdpRelay::bind(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            IpAddr::from([127, 0, 0, 1]),
        )
        .await
        .unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(relay.local_addr().unwrap()).await.unwrap();

        // A fragment: section 7 says drop it.
        let mut fragment = vec![0x00, 0x00, 0x02];
        fragment.extend_from_slice(&[127, 0, 0, 1, 0x00, 0x50]);
        client.send(&fragment).await.unwrap();

        let mut buf = vec![0u8; MAX_DATAGRAM];
        let pending = timeout(Duration::from_millis(100), relay.recv(&mut buf)).await;
        assert!(pending.is_err(), "fragmented datagram was relayed");
        assert_eq!(relay.client_endpoint(), None);

        // The relay keeps waiting and lets the next valid datagram through.
        client
            .send(&header_bytes(
                SocketAddr::from(([127, 0, 0, 1], 8080)),
                b"ok",
            ))
            .await
            .unwrap();

        match timeout(Duration::from_secs(2), relay.recv(&mut buf))
            .await
            .unwrap()
            .unwrap()
        {
            Received::Client { packet, .. } => assert_eq!(packet.data, b"ok"),
            other => panic!("expected a client datagram, got {other:?}"),
        }
    }
}
