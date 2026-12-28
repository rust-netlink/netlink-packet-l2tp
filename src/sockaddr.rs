// SPDX-License-Identifier: MIT

use std::{
    mem::size_of,
    net::{Ipv4Addr, Ipv6Addr},
};

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, Parseable, append_bytes,
};
use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned,
    byteorder::{
        native_endian::{U16 as NativeU16, U32 as NativeU32},
        network_endian::{U16 as NetworkU16, U32 as NetworkU32},
    },
};

use crate::L2tpTunnelId;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

#[derive(Debug, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C, packed)]
struct SockaddrL2tpIpBuffer {
    family: NativeU16,
    unused: NetworkU16,
    addr: [u8; 4],
    conn_id: NativeU32,
    _pad: [u8; 4],
}

#[derive(Debug, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C, packed)]
struct SockaddrL2tpIp6Buffer {
    family: NativeU16,
    unused: NetworkU16,
    flowinfo: NetworkU32,
    addr: [u8; 16],
    scope_id: NativeU32,
    conn_id: NativeU32,
}

/// L2TP-over-IPv4 socket address, `struct sockaddr_l2tpip` of the kernel.
///
/// The kernel's native-endian family and connection ID are represented by
/// this Rust type, and the unused port field and padding are emitted as
/// zero and ignored when parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct L2tpSockaddrIp {
    /// IPv4 tunnel address, emitted as network-order octets.
    pub addr: Ipv4Addr,
    /// Tunnel connection ID for the operation using this address.
    pub conn_id: L2tpTunnelId,
}

impl L2tpSockaddrIp {
    /// Length of the packed UAPI structure in bytes.
    pub const LEN: usize = size_of::<SockaddrL2tpIpBuffer>();

    /// Create a socket address with the given IPv4 address and tunnel ID.
    pub const fn new(addr: Ipv4Addr, conn_id: L2tpTunnelId) -> Self {
        Self { addr, conn_id }
    }
}

/// L2TP-over-IPv6 socket address, `struct sockaddr_l2tpip6` of the kernel.
///
/// `flowinfo` and `scope_id` use host byte order. The packed wire layout
/// stores `flowinfo` in network byte order and `scope_id` in native byte
/// order, matching the kernel UAPI. The unused port field is emitted as
/// zero and ignored when parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct L2tpSockaddrIp6 {
    /// IPv6 tunnel address, emitted as network-order octets.
    pub addr: Ipv6Addr,
    /// IPv6 flow information, host byte order.
    pub flowinfo: u32,
    /// IPv6 scope or bound interface ID, host byte order.
    pub scope_id: u32,
    /// Tunnel connection ID for the operation using this address.
    pub conn_id: L2tpTunnelId,
}

impl L2tpSockaddrIp6 {
    /// Length of the packed UAPI structure in bytes.
    pub const LEN: usize = size_of::<SockaddrL2tpIp6Buffer>();

    /// Create a socket address with zero flow information and scope ID.
    pub const fn new(addr: Ipv6Addr, conn_id: L2tpTunnelId) -> Self {
        Self {
            addr,
            flowinfo: 0,
            scope_id: 0,
            conn_id,
        }
    }

    /// Set explicit IPv6 flow information and scope ID.
    pub const fn with_flowinfo_and_scope(
        mut self,
        flowinfo: u32,
        scope_id: u32,
    ) -> Self {
        self.flowinfo = flowinfo;
        self.scope_id = scope_id;
        self
    }
}

impl Parseable<[u8]> for L2tpSockaddrIp {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let raw = SockaddrL2tpIpBuffer::ref_from_bytes(buf).map_err(|_| {
            DecodeError::from(format!(
                "invalid sockaddr_l2tpip length {}, expecting {}",
                buf.len(),
                Self::LEN
            ))
        })?;
        let family = raw.family.get();
        if family != AF_INET {
            return Err(DecodeError::from(format!(
                "invalid sockaddr_l2tpip address family {family}, expecting \
                 {AF_INET}"
            )));
        }
        Ok(Self {
            addr: Ipv4Addr::from(raw.addr),
            conn_id: L2tpTunnelId::new(raw.conn_id.get()),
        })
    }
}

impl TryFrom<&[u8]> for L2tpSockaddrIp {
    type Error = DecodeError;

    fn try_from(buf: &[u8]) -> Result<Self, Self::Error> {
        Self::parse(buf)
    }
}

impl Emitable for L2tpSockaddrIp {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = SockaddrL2tpIpBuffer {
            family: NativeU16::new(AF_INET),
            unused: NetworkU16::new(0),
            addr: self.addr.octets(),
            conn_id: NativeU32::new(self.conn_id.get()),
            _pad: [0; 4],
        };
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

impl Parseable<[u8]> for L2tpSockaddrIp6 {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let raw = SockaddrL2tpIp6Buffer::ref_from_bytes(buf).map_err(|_| {
            DecodeError::from(format!(
                "invalid sockaddr_l2tpip6 length {}, expecting {}",
                buf.len(),
                Self::LEN
            ))
        })?;
        let family = raw.family.get();
        if family != AF_INET6 {
            return Err(DecodeError::from(format!(
                "invalid sockaddr_l2tpip6 address family {family}, expecting \
                 {AF_INET6}"
            )));
        }
        Ok(Self {
            addr: Ipv6Addr::from(raw.addr),
            flowinfo: raw.flowinfo.get(),
            scope_id: raw.scope_id.get(),
            conn_id: L2tpTunnelId::new(raw.conn_id.get()),
        })
    }
}

impl TryFrom<&[u8]> for L2tpSockaddrIp6 {
    type Error = DecodeError;

    fn try_from(buf: &[u8]) -> Result<Self, Self::Error> {
        Self::parse(buf)
    }
}

impl Emitable for L2tpSockaddrIp6 {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = SockaddrL2tpIp6Buffer {
            family: NativeU16::new(AF_INET6),
            unused: NetworkU16::new(0),
            flowinfo: NetworkU32::new(self.flowinfo),
            addr: self.addr.octets(),
            scope_id: NativeU32::new(self.scope_id),
            conn_id: NativeU32::new(self.conn_id.get()),
        };
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use netlink_packet_core::{Emitable, Parseable};

    use super::*;

    #[test]
    fn ipv4_layout_and_round_trip() {
        let addr = L2tpSockaddrIp::new(
            Ipv4Addr::new(192, 0, 2, 1),
            L2tpTunnelId::new(0x0102_0304),
        );
        assert_eq!(addr.addr, Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(L2tpSockaddrIp::LEN, 16);

        let mut expected = Vec::new();
        expected.extend_from_slice(&AF_INET.to_ne_bytes());
        expected.extend_from_slice(&0u16.to_be_bytes());
        expected.extend_from_slice(&[192, 0, 2, 1]);
        expected.extend_from_slice(&0x0102_0304u32.to_ne_bytes());
        expected.extend_from_slice(&[0; 4]);

        let mut emitted = vec![0xa5];
        addr.emit(&mut emitted).unwrap();
        assert_eq!(&emitted[1..], expected);
        assert_eq!(L2tpSockaddrIp::parse(&emitted[1..]).unwrap(), addr);
        assert_eq!(
            L2tpSockaddrIp::try_from(expected.as_slice()).unwrap(),
            addr
        );
    }

    #[test]
    fn ipv6_layout_and_round_trip() {
        let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let addr = L2tpSockaddrIp6::new(ip, L2tpTunnelId::new(0x2122_2324))
            .with_flowinfo_and_scope(0x0102_0304, 0x1112_1314);
        assert_eq!(addr.addr, ip);
        assert_eq!(addr.flowinfo, 0x0102_0304);
        assert_eq!(addr.scope_id, 0x1112_1314);
        assert_eq!(L2tpSockaddrIp6::LEN, 32);

        let mut expected = Vec::new();
        expected.extend_from_slice(&AF_INET6.to_ne_bytes());
        expected.extend_from_slice(&0u16.to_be_bytes());
        expected.extend_from_slice(&0x0102_0304u32.to_be_bytes());
        expected.extend_from_slice(&ip.octets());
        expected.extend_from_slice(&0x1112_1314u32.to_ne_bytes());
        expected.extend_from_slice(&0x2122_2324u32.to_ne_bytes());

        let mut emitted = Vec::new();
        addr.emit(&mut emitted).unwrap();
        assert_eq!(emitted, expected);
        assert_eq!(L2tpSockaddrIp6::parse(&emitted).unwrap(), addr);
        assert_eq!(
            L2tpSockaddrIp6::try_from(emitted.as_slice()).unwrap(),
            addr
        );
    }

    #[test]
    fn v6_new_uses_zero_flow_and_scope() {
        let addr =
            L2tpSockaddrIp6::new(Ipv6Addr::LOCALHOST, L2tpTunnelId::new(7));
        assert_eq!(addr.flowinfo, 0);
        assert_eq!(addr.scope_id, 0);
    }

    #[test]
    fn rejects_wrong_lengths_and_families() {
        for len in [0, 8, 15, 17, 32] {
            assert!(L2tpSockaddrIp::parse(&vec![0; len]).is_err());
        }
        for len in [0, 16, 31, 33] {
            assert!(L2tpSockaddrIp6::parse(&vec![0; len]).is_err());
        }

        let ipv4 =
            L2tpSockaddrIp::new(Ipv4Addr::LOCALHOST, L2tpTunnelId::new(1));
        let mut raw_v4 = Vec::new();
        ipv4.emit(&mut raw_v4).unwrap();
        raw_v4[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        assert!(L2tpSockaddrIp::parse(&raw_v4).is_err());

        let ipv6 =
            L2tpSockaddrIp6::new(Ipv6Addr::LOCALHOST, L2tpTunnelId::new(1));
        let mut raw_v6 = Vec::new();
        ipv6.emit(&mut raw_v6).unwrap();
        raw_v6[..2].copy_from_slice(&AF_INET.to_ne_bytes());
        assert!(L2tpSockaddrIp6::parse(&raw_v6).is_err());
    }

    #[test]
    fn ignores_unused_port_and_padding_fields() {
        let addr =
            L2tpSockaddrIp::new(Ipv4Addr::LOCALHOST, L2tpTunnelId::new(1));
        let mut raw = Vec::new();
        addr.emit(&mut raw).unwrap();
        raw[2] = 0xaa;
        raw[3] = 0xbb;
        raw[12] = 0xcc;
        raw[13] = 0xdd;
        raw[14] = 0xee;
        raw[15] = 0xff;

        assert_eq!(L2tpSockaddrIp::parse(&raw).unwrap(), addr);
        let mut emitted = Vec::new();
        L2tpSockaddrIp::parse(&raw)
            .unwrap()
            .emit(&mut emitted)
            .unwrap();
        assert!(!emitted[2..4].iter().any(|byte| *byte != 0));
        assert!(!emitted[12..16].iter().any(|byte| *byte != 0));

        let ipv6 =
            L2tpSockaddrIp6::new(Ipv6Addr::LOCALHOST, L2tpTunnelId::new(1));
        let mut raw = Vec::new();
        ipv6.emit(&mut raw).unwrap();
        raw[2] = 0xaa;
        raw[3] = 0xbb;
        assert_eq!(L2tpSockaddrIp6::parse(&raw).unwrap(), ipv6);
        let mut emitted = Vec::new();
        L2tpSockaddrIp6::parse(&raw)
            .unwrap()
            .emit(&mut emitted)
            .unwrap();
        assert!(!emitted[2..4].iter().any(|byte| *byte != 0));
    }
}
