// SPDX-License-Identifier: MIT

use std::{
    borrow::Cow,
    net::{Ipv4Addr, Ipv6Addr},
};

use netlink_packet_core::{
    DefaultNla, Emitable, NLA_F_NESTED, NLA_F_NET_BYTEORDER, Nla, NlaBuffer,
    Parseable, ParseableParametrized,
};
use netlink_packet_generic::{GenlFamily, GenlHeader};
use pretty_assertions::assert_eq;

use crate::{
    L2tpAttribute, L2tpCmd, L2tpCookie, L2tpDebugFlags, L2tpEncapType,
    L2tpIfName, L2tpL2SpecType, L2tpLnsMode, L2tpMessage, L2tpPeerCookie,
    L2tpPeerSessionId, L2tpPeerTunnelId, L2tpProtoVersion, L2tpPwType,
    L2tpRecvSeq, L2tpSendSeq, L2tpSeqMode, L2tpSessionId, L2tpStatsAttribute,
    L2tpTunnelId, L2tpUdpCsum, L2tpUsingIpsec,
};

/// Parse `raw` (generic netlink header followed by attributes) and check
/// that emitting the parsed message reproduces `raw` byte for byte.
fn assert_parse_and_emit(raw: &[u8], expected: &L2tpMessage) {
    let header = GenlHeader::parse(raw).unwrap();
    assert_eq!(
        &L2tpMessage::parse_with_param(&raw[4..], header).unwrap(),
        expected
    );

    let mut buffer = Vec::new();
    header.emit(&mut buffer).unwrap();
    expected.emit(&mut buffer).unwrap();
    assert_eq!(&buffer, &raw);
}

#[cfg(not(target_endian = "big"))]
fn zero_stats() -> Vec<L2tpStatsAttribute> {
    vec![
        L2tpStatsAttribute::TxPackets(0),
        L2tpStatsAttribute::TxBytes(0),
        L2tpStatsAttribute::TxErrors(0),
        L2tpStatsAttribute::RxPackets(0),
        L2tpStatsAttribute::RxBytes(0),
        L2tpStatsAttribute::RxSeqDiscards(0),
        L2tpStatsAttribute::RxCookieDiscards(0),
        L2tpStatsAttribute::RxOosPackets(0),
        L2tpStatsAttribute::RxErrors(0),
        L2tpStatsAttribute::RxInvalid(0),
    ]
}

// Statistics of the session in `test_parse_session_dump_reply_nonzero_stats`
// after three pings crossed the tunnel.
#[cfg(not(target_endian = "big"))]
fn traffic_stats() -> Vec<L2tpStatsAttribute> {
    vec![
        L2tpStatsAttribute::TxPackets(9),
        L2tpStatsAttribute::TxBytes(870),
        L2tpStatsAttribute::TxErrors(0),
        L2tpStatsAttribute::RxPackets(10),
        L2tpStatsAttribute::RxBytes(972),
        L2tpStatsAttribute::RxSeqDiscards(0),
        L2tpStatsAttribute::RxCookieDiscards(0),
        L2tpStatsAttribute::RxOosPackets(0),
        L2tpStatsAttribute::RxErrors(0),
        L2tpStatsAttribute::RxInvalid(0),
    ]
}

// nlmon capture of the kernel dump reply to `ip l2tp show tunnel` in a
// network namespace holding the tunnel of `ip l2tp add tunnel tunnel_id
// 1000 peer_tunnel_id 2000 encap udp local 127.0.0.1 remote 127.0.0.2
// udp_sport 1701 udp_dport 1702`. The generic netlink header is the first
// 4 bytes, the netlink header of the message is purged.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_tunnel_dump_reply() {
    let raw: Vec<u8> = vec![
        0x04, 0x01, 0x00, 0x00, 0x05, 0x00, 0x07, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0xd0, 0x07, 0x00, 0x00, 0x08, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x1e, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x1a, 0x00,
        0xa5, 0x06, 0x00, 0x00, 0x06, 0x00, 0x1b, 0x00, 0xa6, 0x06, 0x00, 0x00,
        0x08, 0x00, 0x18, 0x00, 0x7f, 0x00, 0x00, 0x01, 0x08, 0x00, 0x19, 0x00,
        0x7f, 0x00, 0x00, 0x02,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::TunnelGet,
            attributes: vec![
                L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                L2tpAttribute::Debug(L2tpDebugFlags::empty()),
                L2tpAttribute::EncapType(L2tpEncapType::Udp),
                L2tpAttribute::Stats(zero_stats()),
                L2tpAttribute::UdpCsum(L2tpUdpCsum::Disabled),
                L2tpAttribute::UdpSport(1701),
                L2tpAttribute::UdpDport(1702),
                L2tpAttribute::IpSaddr(Ipv4Addr::new(127, 0, 0, 1)),
                L2tpAttribute::IpDaddr(Ipv4Addr::new(127, 0, 0, 2)),
            ],
        },
    );
}

// nlmon capture of the kernel dump reply to `ip l2tp show tunnel` for the
// tunnel of `ip l2tp add tunnel tunnel_id 1000 peer_tunnel_id 2000 encap udp
// local 127.0.0.1 remote 127.0.0.2 udp_sport 1701 udp_dport 1702 udp_csum
// on`.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_tunnel_dump_reply_udp_csum() {
    let raw: Vec<u8> = vec![
        0x04, 0x01, 0x00, 0x00, 0x05, 0x00, 0x07, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0xd0, 0x07, 0x00, 0x00, 0x08, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x1e, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x0d, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x1a, 0x00,
        0xa5, 0x06, 0x00, 0x00, 0x06, 0x00, 0x1b, 0x00, 0xa6, 0x06, 0x00, 0x00,
        0x08, 0x00, 0x18, 0x00, 0x7f, 0x00, 0x00, 0x01, 0x08, 0x00, 0x19, 0x00,
        0x7f, 0x00, 0x00, 0x02,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::TunnelGet,
            attributes: vec![
                L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                L2tpAttribute::Debug(L2tpDebugFlags::empty()),
                L2tpAttribute::EncapType(L2tpEncapType::Udp),
                L2tpAttribute::Stats(zero_stats()),
                L2tpAttribute::UdpCsum(L2tpUdpCsum::Enabled),
                L2tpAttribute::UdpSport(1701),
                L2tpAttribute::UdpDport(1702),
                L2tpAttribute::IpSaddr(Ipv4Addr::new(127, 0, 0, 1)),
                L2tpAttribute::IpDaddr(Ipv4Addr::new(127, 0, 0, 2)),
            ],
        },
    );
}

// nlmon capture of the kernel dump reply to `ip l2tp show tunnel` for the
// UDP tunnel of `ip l2tp add tunnel tunnel_id 3000 peer_tunnel_id 4000 encap
// udp local 2001:db8::1 remote 2001:db8::2 udp_sport 1701 udp_dport 1702
// udp6_csum_tx off udp6_csum_rx off`.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_tunnel_dump_reply_ipv6_udp_zero_csum() {
    let raw: Vec<u8> = vec![
        0x04, 0x01, 0x00, 0x00, 0x05, 0x00, 0x07, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x09, 0x00, 0xb8, 0x0b, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0xa0, 0x0f, 0x00, 0x00, 0x08, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x1e, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x21, 0x00, 0x04, 0x00, 0x22, 0x00, 0x06, 0x00, 0x1a, 0x00,
        0xa5, 0x06, 0x00, 0x00, 0x06, 0x00, 0x1b, 0x00, 0xa6, 0x06, 0x00, 0x00,
        0x14, 0x00, 0x1f, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x14, 0x00, 0x20, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x02,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::TunnelGet,
            attributes: vec![
                L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
                L2tpAttribute::TunnelId(L2tpTunnelId::new(3000)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(4000)),
                L2tpAttribute::Debug(L2tpDebugFlags::empty()),
                L2tpAttribute::EncapType(L2tpEncapType::Udp),
                L2tpAttribute::Stats(zero_stats()),
                L2tpAttribute::UdpZeroCsum6Tx,
                L2tpAttribute::UdpZeroCsum6Rx,
                L2tpAttribute::UdpSport(1701),
                L2tpAttribute::UdpDport(1702),
                L2tpAttribute::Ip6Saddr(Ipv6Addr::new(
                    0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
                )),
                L2tpAttribute::Ip6Daddr(Ipv6Addr::new(
                    0x2001, 0xdb8, 0, 0, 0, 0, 0, 2,
                )),
            ],
        },
    );
}

// nlmon capture of the kernel dump reply to `ip l2tp show tunnel` for the
// IP-encapsulated tunnel of `ip l2tp add tunnel tunnel_id 5000
// peer_tunnel_id 6000 encap ip local 2001:db8::1 remote 2001:db8::2`.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_tunnel_dump_reply_ipv6_ip_encap() {
    let raw: Vec<u8> = vec![
        0x04, 0x01, 0x00, 0x00, 0x05, 0x00, 0x07, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x09, 0x00, 0x88, 0x13, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0x70, 0x17, 0x00, 0x00, 0x08, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x1e, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x1f, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x14, 0x00, 0x20, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x02,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::TunnelGet,
            attributes: vec![
                L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
                L2tpAttribute::TunnelId(L2tpTunnelId::new(5000)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(6000)),
                L2tpAttribute::Debug(L2tpDebugFlags::empty()),
                L2tpAttribute::EncapType(L2tpEncapType::Ip),
                L2tpAttribute::Stats(zero_stats()),
                L2tpAttribute::Ip6Saddr(Ipv6Addr::new(
                    0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
                )),
                L2tpAttribute::Ip6Daddr(Ipv6Addr::new(
                    0x2001, 0xdb8, 0, 0, 0, 0, 0, 2,
                )),
            ],
        },
    );
}

// nlmon capture of the kernel dump reply to `ip l2tp show tunnel` for the
// IPv4 IP-encapsulated tunnel of `ip l2tp add tunnel tunnel_id 5000
// peer_tunnel_id 6000 encap ip local 127.0.0.1 remote 127.0.0.2`.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_tunnel_dump_reply_ipv4_ip_encap() {
    let raw: Vec<u8> = vec![
        0x04, 0x01, 0x00, 0x00, 0x05, 0x00, 0x07, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x09, 0x00, 0x88, 0x13, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0x70, 0x17, 0x00, 0x00, 0x08, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x1e, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x18, 0x00, 0x7f, 0x00, 0x00, 0x01, 0x08, 0x00, 0x19, 0x00,
        0x7f, 0x00, 0x00, 0x02,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::TunnelGet,
            attributes: vec![
                L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
                L2tpAttribute::TunnelId(L2tpTunnelId::new(5000)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(6000)),
                L2tpAttribute::Debug(L2tpDebugFlags::empty()),
                L2tpAttribute::EncapType(L2tpEncapType::Ip),
                L2tpAttribute::Stats(zero_stats()),
                L2tpAttribute::IpSaddr(Ipv4Addr::new(127, 0, 0, 1)),
                L2tpAttribute::IpDaddr(Ipv4Addr::new(127, 0, 0, 2)),
            ],
        },
    );
}

// nlmon capture from Linux 7.3.10 of the kernel dump reply to `ip l2tp show
// session` for the session of `ip l2tp add session name l2tpeth0 tunnel_id
// 1000 session_id 5 peer_session_id 6` after traffic crossed the tunnel.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_session_dump_reply_nonzero_stats() {
    let raw: Vec<u8> = vec![
        0x08, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
        0x08, 0x00, 0x0b, 0x00, 0x05, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0xd0, 0x07, 0x00, 0x00, 0x08, 0x00, 0x0c, 0x00, 0x06, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x08, 0x00, 0x6c, 0x32, 0x74, 0x70,
        0x65, 0x74, 0x68, 0x30, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x12, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x1e, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x66, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x04, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x05, 0x00, 0xcc, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::SessionGet,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::SessionId(L2tpSessionId::new(5)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                L2tpAttribute::PeerSessionId(L2tpPeerSessionId::new(6)),
                L2tpAttribute::Debug(L2tpDebugFlags::empty()),
                L2tpAttribute::PwType(L2tpPwType::Eth),
                L2tpAttribute::if_name("l2tpeth0").unwrap(),
                L2tpAttribute::RecvSeq(L2tpRecvSeq::Disabled),
                L2tpAttribute::SendSeq(L2tpSendSeq::Disabled),
                L2tpAttribute::LnsMode(L2tpLnsMode::Lac),
                L2tpAttribute::Stats(traffic_stats()),
            ],
        },
    );
}

// nlmon capture of the kernel dump reply to `ip l2tp show session` for the
// session of `ip l2tp add session name l2tpeth0 tunnel_id 1000 session_id 5
// peer_session_id 6`.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_session_dump_reply() {
    let raw: Vec<u8> = vec![
        0x08, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
        0x08, 0x00, 0x0b, 0x00, 0x05, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0xd0, 0x07, 0x00, 0x00, 0x08, 0x00, 0x0c, 0x00, 0x06, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x08, 0x00, 0x6c, 0x32, 0x74, 0x70,
        0x65, 0x74, 0x68, 0x30, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x12, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x1e, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::SessionGet,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::SessionId(L2tpSessionId::new(5)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                L2tpAttribute::PeerSessionId(L2tpPeerSessionId::new(6)),
                L2tpAttribute::Debug(L2tpDebugFlags::empty()),
                L2tpAttribute::PwType(L2tpPwType::Eth),
                L2tpAttribute::if_name("l2tpeth0").unwrap(),
                L2tpAttribute::RecvSeq(L2tpRecvSeq::Disabled),
                L2tpAttribute::SendSeq(L2tpSendSeq::Disabled),
                L2tpAttribute::LnsMode(L2tpLnsMode::Lac),
                L2tpAttribute::Stats(zero_stats()),
            ],
        },
    );
}

// nlmon capture of the kernel dump reply to `ip l2tp show session` for the
// session of `ip l2tp add session name l2tpeth0 tunnel_id 1000 session_id 5
// peer_session_id 6 cookie 01020304 peer_cookie 0102030405060708 seq both`.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_session_dump_reply_cookies() {
    let raw: Vec<u8> = vec![
        0x08, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
        0x08, 0x00, 0x0b, 0x00, 0x05, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0xd0, 0x07, 0x00, 0x00, 0x08, 0x00, 0x0c, 0x00, 0x06, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x08, 0x00, 0x6c, 0x32, 0x74, 0x70,
        0x65, 0x74, 0x68, 0x30, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0f, 0x00,
        0x01, 0x02, 0x03, 0x04, 0x0c, 0x00, 0x10, 0x00, 0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08, 0x05, 0x00, 0x12, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x13, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x14, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x1e, 0x00, 0x0c, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x06, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x0a, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x08, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x0b, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::SessionGet,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::SessionId(L2tpSessionId::new(5)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                L2tpAttribute::PeerSessionId(L2tpPeerSessionId::new(6)),
                L2tpAttribute::Debug(L2tpDebugFlags::empty()),
                L2tpAttribute::PwType(L2tpPwType::Eth),
                L2tpAttribute::if_name("l2tpeth0").unwrap(),
                L2tpAttribute::Cookie(L2tpCookie::from([1, 2, 3, 4])),
                L2tpAttribute::PeerCookie(L2tpPeerCookie::from([
                    1, 2, 3, 4, 5, 6, 7, 8,
                ])),
                L2tpAttribute::RecvSeq(L2tpRecvSeq::Enabled),
                L2tpAttribute::SendSeq(L2tpSendSeq::Enabled),
                L2tpAttribute::LnsMode(L2tpLnsMode::Lac),
                L2tpAttribute::Stats(zero_stats()),
            ],
        },
    );
}

#[test]
fn test_cookie_types_and_attribute_constructors_validate_length() {
    let empty = L2tpCookie::empty();
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.as_bytes(), []);
    assert_eq!(Vec::<u8>::from(empty), []);

    let four = L2tpCookie::new([1, 2, 3, 4]).unwrap();
    assert!(!four.is_empty());
    assert_eq!(four.len(), 4);
    assert_eq!(four.as_bytes(), [1, 2, 3, 4]);
    assert_eq!(four.as_ref(), [1, 2, 3, 4]);
    assert_eq!(Vec::<u8>::from(four), [1, 2, 3, 4]);

    let eight = L2tpPeerCookie::try_from(vec![1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    assert_eq!(eight.len(), 8);
    assert_eq!(eight.as_bytes(), [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(L2tpCookie::MAX_LEN, 8);

    assert!(L2tpAttribute::cookie(vec![]).is_ok());
    assert!(L2tpAttribute::cookie(vec![0; 4]).is_ok());
    assert!(L2tpAttribute::cookie(vec![0; 8]).is_ok());
    assert!(L2tpAttribute::peer_cookie(vec![]).is_ok());
    assert!(L2tpAttribute::peer_cookie(vec![0; 4]).is_ok());
    assert!(L2tpAttribute::peer_cookie(vec![0; 8]).is_ok());

    for len in [1, 2, 3, 5, 6, 7, 9] {
        assert!(L2tpCookie::new(vec![0; len]).is_err());
        assert!(L2tpPeerCookie::try_from(vec![0; len]).is_err());
        assert!(L2tpAttribute::cookie(vec![0; len]).is_err());
        assert!(L2tpAttribute::peer_cookie(vec![0; len]).is_err());
    }
}

#[test]
fn test_parse_cookie_validates_length() {
    for len in [0usize, 4, 8] {
        for kind in [15u16, 16] {
            let raw = emit_nla(kind, &vec![0; len]);
            let nla = NlaBuffer::new(&raw).unwrap();
            let parsed = L2tpAttribute::parse(&nla).unwrap();
            let cookie_bytes = match &parsed {
                L2tpAttribute::Cookie(cookie) => cookie.as_bytes(),
                L2tpAttribute::PeerCookie(cookie) => cookie.as_bytes(),
                other => panic!("unexpected attribute: {other:?}"),
            };
            assert_eq!(cookie_bytes, vec![0; len]);
        }
    }

    for len in [1usize, 2, 3, 5, 6, 7, 9] {
        for kind in [15u16, 16] {
            let raw = emit_nla(kind, &vec![0; len]);
            let nla = NlaBuffer::new(&raw).unwrap();
            assert!(L2tpAttribute::parse(&nla).is_err());
        }
    }
}

// nlmon capture of the kernel dump reply to `ip l2tp show session` for the
// session of `ip l2tp add session name l2tpeth6 tunnel_id 3000 session_id 7
// peer_session_id 8` on an IPv6 tunnel.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_session_dump_reply_ipv6() {
    let raw: Vec<u8> = vec![
        0x08, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xb8, 0x0b, 0x00, 0x00,
        0x08, 0x00, 0x0b, 0x00, 0x07, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0xa0, 0x0f, 0x00, 0x00, 0x08, 0x00, 0x0c, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x08, 0x00, 0x6c, 0x32, 0x74, 0x70,
        0x65, 0x74, 0x68, 0x36, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x12, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x1e, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::SessionGet,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(3000)),
                L2tpAttribute::SessionId(L2tpSessionId::new(7)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(4000)),
                L2tpAttribute::PeerSessionId(L2tpPeerSessionId::new(8)),
                L2tpAttribute::Debug(L2tpDebugFlags::empty()),
                L2tpAttribute::PwType(L2tpPwType::Eth),
                L2tpAttribute::if_name("l2tpeth6").unwrap(),
                L2tpAttribute::RecvSeq(L2tpRecvSeq::Disabled),
                L2tpAttribute::SendSeq(L2tpSendSeq::Disabled),
                L2tpAttribute::LnsMode(L2tpLnsMode::Lac),
                L2tpAttribute::Stats(zero_stats()),
            ],
        },
    );
}

#[test]
fn test_ifname_constructor_validate_length() {
    assert!(L2tpAttribute::if_name("x").is_ok());
    assert!(L2tpAttribute::if_name("x".repeat(15)).is_ok());
    assert!(L2tpAttribute::if_name("x".repeat(16)).is_err());
}

#[test]
fn test_parse_ifname_validates_length() {
    let mut value = "x".repeat(15).into_bytes();
    value.push(0);
    let raw = emit_nla(8, &value);
    let nla = NlaBuffer::new(&raw).unwrap();
    assert!(L2tpAttribute::parse(&nla).is_ok());

    let mut value = "x".repeat(16).into_bytes();
    value.push(0);
    let raw = emit_nla(8, &value);
    let nla = NlaBuffer::new(&raw).unwrap();
    assert!(L2tpAttribute::parse(&nla).is_err());
}

// nlmon capture of the request sent by `ip l2tp add tunnel tunnel_id 1000
// peer_tunnel_id 2000 encap udp local 127.0.0.1 remote 127.0.0.2 udp_sport
// 1701 udp_dport 1702`.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_tunnel_create_request() {
    let raw: Vec<u8> = vec![
        0x01, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
        0x08, 0x00, 0x0a, 0x00, 0xd0, 0x07, 0x00, 0x00, 0x05, 0x00, 0x07, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x18, 0x00, 0x7f, 0x00, 0x00, 0x01, 0x08, 0x00, 0x19, 0x00,
        0x7f, 0x00, 0x00, 0x02, 0x06, 0x00, 0x1a, 0x00, 0xa5, 0x06, 0x00, 0x00,
        0x06, 0x00, 0x1b, 0x00, 0xa6, 0x06, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::TunnelCreate,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
                L2tpAttribute::EncapType(L2tpEncapType::Udp),
                L2tpAttribute::IpSaddr(Ipv4Addr::new(127, 0, 0, 1)),
                L2tpAttribute::IpDaddr(Ipv4Addr::new(127, 0, 0, 2)),
                L2tpAttribute::UdpSport(1701),
                L2tpAttribute::UdpDport(1702),
            ],
        },
    );
}

// nlmon capture from Linux 7.3.10 of a managed tunnel create request. The
// UDP socket is owned by userspace and passed through `L2TP_ATTR_FD`;
// `iproute2` does not expose managed tunnels, so the request was sent by a
// raw generic-netlink client.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_managed_tunnel_create_request() {
    let raw: Vec<u8> = vec![
        0x01, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
        0x08, 0x00, 0x0a, 0x00, 0xd0, 0x07, 0x00, 0x00, 0x05, 0x00, 0x07, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x17, 0x00, 0x09, 0x00, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::TunnelCreate,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
                L2tpAttribute::EncapType(L2tpEncapType::Udp),
                L2tpAttribute::Fd(9),
            ],
        },
    );
}

// nlmon capture from Linux 7.3.10 of the L2TP multicast notification for the
// managed tunnel create request above. The address and checksum attributes
// come from the userspace UDP socket passed through `L2TP_ATTR_FD`.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_managed_tunnel_create_notification() {
    let raw: Vec<u8> = vec![
        0x01, 0x01, 0x00, 0x00, 0x05, 0x00, 0x07, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0xd0, 0x07, 0x00, 0x00, 0x08, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x1e, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x0d, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x1a, 0x00,
        0xa5, 0x06, 0x00, 0x00, 0x06, 0x00, 0x1b, 0x00, 0xa6, 0x06, 0x00, 0x00,
        0x08, 0x00, 0x18, 0x00, 0x7f, 0x00, 0x00, 0x01, 0x08, 0x00, 0x19, 0x00,
        0x7f, 0x00, 0x00, 0x02,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::TunnelCreate,
            attributes: vec![
                L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                L2tpAttribute::Debug(L2tpDebugFlags::empty()),
                L2tpAttribute::EncapType(L2tpEncapType::Udp),
                L2tpAttribute::Stats(zero_stats()),
                L2tpAttribute::UdpCsum(L2tpUdpCsum::Enabled),
                L2tpAttribute::UdpSport(1701),
                L2tpAttribute::UdpDport(1702),
                L2tpAttribute::IpSaddr(Ipv4Addr::new(127, 0, 0, 1)),
                L2tpAttribute::IpDaddr(Ipv4Addr::new(127, 0, 0, 2)),
            ],
        },
    );
}

// nlmon capture from Linux 7.3.10 of a `L2TP_CMD_TUNNEL_MODIFY` request.
// `iproute2` has no tunnel modify command, so the request was sent by a raw
// generic-netlink client.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_tunnel_modify_request() {
    let raw: Vec<u8> = vec![
        0x03, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::TunnelModify,
            attributes: vec![L2tpAttribute::TunnelId(L2tpTunnelId::new(1000))],
        },
    );
}

// nlmon capture from Linux 7.3.10 of the L2TP multicast notification
// generated by the `L2TP_CMD_TUNNEL_MODIFY` request above. A listener on the
// `l2tp` multicast group was present while capturing.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_tunnel_modify_notification() {
    let raw: Vec<u8> = vec![
        0x03, 0x01, 0x00, 0x00, 0x05, 0x00, 0x07, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0xd0, 0x07, 0x00, 0x00, 0x08, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x1e, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x1a, 0x00,
        0xa5, 0x06, 0x00, 0x00, 0x06, 0x00, 0x1b, 0x00, 0xa6, 0x06, 0x00, 0x00,
        0x08, 0x00, 0x18, 0x00, 0x7f, 0x00, 0x00, 0x01, 0x08, 0x00, 0x19, 0x00,
        0x7f, 0x00, 0x00, 0x02,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::TunnelModify,
            attributes: vec![
                L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                L2tpAttribute::Debug(L2tpDebugFlags::empty()),
                L2tpAttribute::EncapType(L2tpEncapType::Udp),
                L2tpAttribute::Stats(zero_stats()),
                L2tpAttribute::UdpCsum(L2tpUdpCsum::Disabled),
                L2tpAttribute::UdpSport(1701),
                L2tpAttribute::UdpDport(1702),
                L2tpAttribute::IpSaddr(Ipv4Addr::new(127, 0, 0, 1)),
                L2tpAttribute::IpDaddr(Ipv4Addr::new(127, 0, 0, 2)),
            ],
        },
    );
}

// nlmon capture of the request sent by `ip l2tp add session name l2tpeth0
// tunnel_id 1000 session_id 5 peer_session_id 6`.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_session_create_request() {
    let raw: Vec<u8> = vec![
        0x05, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
        0x08, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0b, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0c, 0x00, 0x06, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0x05, 0x00, 0x05, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x04, 0x00, 0x00, 0x00,
        0x0d, 0x00, 0x08, 0x00, 0x6c, 0x32, 0x74, 0x70, 0x65, 0x74, 0x68, 0x30,
        0x00, 0x00, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::SessionCreate,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(0)),
                L2tpAttribute::SessionId(L2tpSessionId::new(5)),
                L2tpAttribute::PeerSessionId(L2tpPeerSessionId::new(6)),
                L2tpAttribute::PwType(L2tpPwType::Eth),
                L2tpAttribute::L2SpecType(L2tpL2SpecType::Default),
                L2tpAttribute::L2SpecLen(4),
                L2tpAttribute::if_name("l2tpeth0").unwrap(),
            ],
        },
    );
}

// nlmon capture from Linux 7.3.10 of the unicast session get reply for a
// session whose managed tunnel socket has an XFRM socket policy attached.
// The kernel reports the XFRM state with `L2TP_ATTR_USING_IPSEC`; `iproute2`
// cannot create this setup, so it was generated with a raw generic-netlink
// client.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_xfrm_session_get_reply() {
    let raw: Vec<u8> = vec![
        0x08, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xb8, 0x0b, 0x00, 0x00,
        0x08, 0x00, 0x0b, 0x00, 0x07, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0xa0, 0x0f, 0x00, 0x00, 0x08, 0x00, 0x0c, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x08, 0x00, 0x6c, 0x32, 0x74, 0x70,
        0x65, 0x74, 0x68, 0x31, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x12, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x15, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x1e, 0x00, 0x0c, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x06, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x0a, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x08, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x0b, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::SessionGet,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(3000)),
                L2tpAttribute::SessionId(L2tpSessionId::new(7)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(4000)),
                L2tpAttribute::PeerSessionId(L2tpPeerSessionId::new(8)),
                L2tpAttribute::Debug(L2tpDebugFlags::empty()),
                L2tpAttribute::PwType(L2tpPwType::Eth),
                L2tpAttribute::if_name("l2tpeth1").unwrap(),
                L2tpAttribute::RecvSeq(L2tpRecvSeq::Disabled),
                L2tpAttribute::SendSeq(L2tpSendSeq::Disabled),
                L2tpAttribute::LnsMode(L2tpLnsMode::Lac),
                L2tpAttribute::UsingIpsec(L2tpUsingIpsec::Enabled),
                L2tpAttribute::Stats(zero_stats()),
            ],
        },
    );
}

// nlmon capture from Linux 7.3.10 of a `L2TP_CMD_SESSION_MODIFY` request
// enabling both `L2TP_ATTR_RECV_SEQ` and `L2TP_ATTR_SEND_SEQ`. `iproute2` has
// no session modify command, so the request was sent by a raw generic-netlink
// client.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_session_modify_seq_request() {
    let raw: Vec<u8> = vec![
        0x07, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
        0x08, 0x00, 0x0b, 0x00, 0x05, 0x00, 0x00, 0x00, 0x05, 0x00, 0x12, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x13, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::SessionModify,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::SessionId(L2tpSessionId::new(5)),
                L2tpAttribute::RecvSeq(L2tpRecvSeq::Enabled),
                L2tpAttribute::SendSeq(L2tpSendSeq::Enabled),
            ],
        },
    );
}

// nlmon capture from Linux 7.3.10 of the L2TP multicast notification
// generated by the `L2TP_CMD_SESSION_MODIFY` request above. The notification
// reports both sequence flags enabled.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_session_modify_seq_notification() {
    let raw: Vec<u8> = vec![
        0x07, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
        0x08, 0x00, 0x0b, 0x00, 0x05, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0xd0, 0x07, 0x00, 0x00, 0x08, 0x00, 0x0c, 0x00, 0x06, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x08, 0x00, 0x6c, 0x32, 0x74, 0x70,
        0x65, 0x74, 0x68, 0x30, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x12, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x13, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x1e, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::SessionModify,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::SessionId(L2tpSessionId::new(5)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                L2tpAttribute::PeerSessionId(L2tpPeerSessionId::new(6)),
                L2tpAttribute::Debug(L2tpDebugFlags::empty()),
                L2tpAttribute::PwType(L2tpPwType::Eth),
                L2tpAttribute::if_name("l2tpeth0").unwrap(),
                L2tpAttribute::RecvSeq(L2tpRecvSeq::Enabled),
                L2tpAttribute::SendSeq(L2tpSendSeq::Enabled),
                L2tpAttribute::LnsMode(L2tpLnsMode::Lac),
                L2tpAttribute::Stats(zero_stats()),
            ],
        },
    );
}

// nlmon capture from Linux 7.3.9 of `L2TP_CMD_SESSION_MODIFY` setting
// `L2TP_ATTR_RECV_TIMEOUT` to 250 ms. `iproute2` has no command that emits
// this attribute, so the request was sent by a raw generic-netlink client.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_session_modify_recv_timeout_request() {
    let raw: Vec<u8> = vec![
        0x07, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
        0x08, 0x00, 0x0b, 0x00, 0x05, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x16, 0x00,
        0xfa, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::SessionModify,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::SessionId(L2tpSessionId::new(5)),
                L2tpAttribute::RecvTimeout(250),
            ],
        },
    );
}

// L2TP_ATTR_DATA_SEQ is unused by the kernel and is therefore never
// present in an nlmon capture. The kernel netlink policy defines it as
// NLA_U8 (net/l2tp/l2tp_netlink.c), so the attribute is built by hand.
#[test]
fn test_parse_data_seq_u8() {
    let raw = session_modify_with_attr(4, &[2]);

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::SessionModify,
            attributes: vec![L2tpAttribute::DataSeq(L2tpSeqMode::All)],
        },
    );
}

#[test]
fn test_parse_data_seq_rejects_u16_payload() {
    let raw = session_modify_with_attr(4, &[1, 2]);

    let header = GenlHeader::parse(&raw).unwrap();
    assert!(L2tpMessage::parse_with_param(&raw[4..], header).is_err());
}

#[test]
fn test_seq_mode_mappings_and_unknown_round_trip() {
    for (raw, expected) in [
        (0, L2tpSeqMode::None),
        (1, L2tpSeqMode::Ip),
        (2, L2tpSeqMode::All),
        (0xfe, L2tpSeqMode::Other(0xfe)),
    ] {
        assert_eq!(L2tpSeqMode::from(raw), expected);
        assert_eq!(u8::from(expected), raw);

        let attribute = L2tpAttribute::DataSeq(expected);
        let mut emitted = Vec::new();
        attribute.emit(&mut emitted).unwrap();
        assert_eq!(emitted, emit_nla(4, &[raw]));
        assert_eq!(
            L2tpAttribute::parse(&NlaBuffer::new(&emitted).unwrap()).unwrap(),
            attribute
        );
    }
}

#[test]
fn test_debug_flags_preserve_known_and_unknown_bits() {
    assert_eq!(
        L2tpDebugFlags::all(),
        L2tpDebugFlags::Debug
            | L2tpDebugFlags::Control
            | L2tpDebugFlags::Seq
            | L2tpDebugFlags::Data
    );
    let flags = L2tpDebugFlags::Debug
        | L2tpDebugFlags::Seq
        | L2tpDebugFlags::from_bits_retain(1 << 31);
    assert_eq!(u32::from(flags), 0x8000_0005);
    assert_eq!(L2tpDebugFlags::from(0x8000_0005), flags);

    let attribute = L2tpAttribute::Debug(flags);
    let mut emitted = Vec::new();
    attribute.emit(&mut emitted).unwrap();
    assert_eq!(emitted, emit_nla(17, &0x8000_0005u32.to_ne_bytes()));
    assert_eq!(
        L2tpAttribute::parse(&NlaBuffer::new(&emitted).unwrap()).unwrap(),
        attribute
    );
}

#[test]
fn test_proto_version_mappings_and_unknown_round_trip() {
    for (raw, expected) in [
        (2, L2tpProtoVersion::V2),
        (3, L2tpProtoVersion::V3),
        (4, L2tpProtoVersion::Other(4)),
    ] {
        assert_eq!(L2tpProtoVersion::from(raw), expected);
        assert_eq!(u8::from(expected), raw);

        let attribute = L2tpAttribute::ProtoVersion(expected);
        let mut emitted = Vec::new();
        attribute.emit(&mut emitted).unwrap();
        assert_eq!(emitted, emit_nla(7, &[raw]));
        assert_eq!(
            L2tpAttribute::parse(&NlaBuffer::new(&emitted).unwrap()).unwrap(),
            attribute
        );
    }
}

#[test]
fn test_semantic_u8_modes_preserve_unknown_values() {
    let cases = [
        (13, 0, L2tpAttribute::UdpCsum(L2tpUdpCsum::Disabled)),
        (13, 1, L2tpAttribute::UdpCsum(L2tpUdpCsum::Enabled)),
        (13, 0xfe, L2tpAttribute::UdpCsum(L2tpUdpCsum::Other(0xfe))),
        (18, 0, L2tpAttribute::RecvSeq(L2tpRecvSeq::Disabled)),
        (18, 1, L2tpAttribute::RecvSeq(L2tpRecvSeq::Enabled)),
        (18, 0xfe, L2tpAttribute::RecvSeq(L2tpRecvSeq::Other(0xfe))),
        (19, 0, L2tpAttribute::SendSeq(L2tpSendSeq::Disabled)),
        (19, 1, L2tpAttribute::SendSeq(L2tpSendSeq::Enabled)),
        (19, 0xfe, L2tpAttribute::SendSeq(L2tpSendSeq::Other(0xfe))),
        (20, 0, L2tpAttribute::LnsMode(L2tpLnsMode::Lac)),
        (20, 1, L2tpAttribute::LnsMode(L2tpLnsMode::Lns)),
        (20, 0xfe, L2tpAttribute::LnsMode(L2tpLnsMode::Other(0xfe))),
        (21, 0, L2tpAttribute::UsingIpsec(L2tpUsingIpsec::Disabled)),
        (21, 1, L2tpAttribute::UsingIpsec(L2tpUsingIpsec::Enabled)),
        (
            21,
            0xfe,
            L2tpAttribute::UsingIpsec(L2tpUsingIpsec::Other(0xfe)),
        ),
    ];

    for (kind, raw, attribute) in cases {
        let mut emitted = Vec::new();
        attribute.emit(&mut emitted).unwrap();
        assert_eq!(emitted, emit_nla(kind, &[raw]));
        assert_eq!(
            L2tpAttribute::parse(&NlaBuffer::new(&emitted).unwrap()).unwrap(),
            attribute
        );
    }

    assert_eq!(L2tpUdpCsum::from(true), L2tpUdpCsum::Enabled);
    assert_eq!(L2tpRecvSeq::from(false), L2tpRecvSeq::Disabled);
    assert_eq!(L2tpSendSeq::from(true), L2tpSendSeq::Enabled);
    assert_eq!(L2tpLnsMode::from(true), L2tpLnsMode::Lns);
    assert_eq!(L2tpUsingIpsec::from(false), L2tpUsingIpsec::Disabled);
}

#[test]
fn test_id_types_preserve_values_and_attribute_roles() {
    let tunnel_id = L2tpTunnelId::new(0x0102_0304);
    let peer_tunnel_id = L2tpPeerTunnelId::from(0x1112_1314);
    let session_id = L2tpSessionId::new(0x2122_2324);
    let peer_session_id = L2tpPeerSessionId::from(0x3132_3334);

    assert_eq!(u32::from(tunnel_id), 0x0102_0304);
    assert_eq!(
        L2tpTunnelId::from(peer_tunnel_id),
        L2tpTunnelId::new(peer_tunnel_id.get())
    );
    assert_eq!(tunnel_id.get(), 0x0102_0304);
    assert_eq!(peer_tunnel_id.get(), 0x1112_1314);
    assert_eq!(session_id.get(), 0x2122_2324);
    assert_eq!(peer_session_id.get(), 0x3132_3334);
    assert_eq!(tunnel_id.to_string(), "16909060");

    let attributes = [
        (9, L2tpAttribute::TunnelId(tunnel_id)),
        (10, L2tpAttribute::PeerTunnelId(peer_tunnel_id)),
        (11, L2tpAttribute::SessionId(session_id)),
        (12, L2tpAttribute::PeerSessionId(peer_session_id)),
    ];
    for (kind, attribute) in attributes {
        let mut emitted = Vec::new();
        attribute.emit(&mut emitted).unwrap();
        let nla = NlaBuffer::new(&emitted).unwrap();
        assert_eq!(nla.kind_bare(), kind);
        assert_eq!(L2tpAttribute::parse(&nla).unwrap(), attribute);
    }
}

#[test]
fn test_l2spec_type_mappings_and_unknown_round_trip() {
    for (raw, expected) in [
        (0, L2tpL2SpecType::None),
        (1, L2tpL2SpecType::Default),
        (0xfe, L2tpL2SpecType::Other(0xfe)),
    ] {
        assert_eq!(L2tpL2SpecType::from(raw), expected);
        assert_eq!(u8::from(expected), raw);

        let attribute = L2tpAttribute::L2SpecType(expected);
        let mut emitted = Vec::new();
        attribute.emit(&mut emitted).unwrap();
        assert_eq!(emitted, emit_nla(5, &[raw]));
        assert_eq!(
            L2tpAttribute::parse(&NlaBuffer::new(&emitted).unwrap()).unwrap(),
            attribute
        );
    }
}

// The nlmon capture tests use little-endian native integer payloads. Keep
// explicit native-endian coverage for every payload width on all targets.
#[test]
fn test_native_endian_attribute_payloads() {
    let values = [
        (
            L2tpAttribute::PwType(L2tpPwType::Other(0x1234)),
            1,
            0x1234u16.to_ne_bytes().to_vec(),
        ),
        (
            L2tpAttribute::EncapType(L2tpEncapType::Other(0x1234)),
            2,
            0x1234u16.to_ne_bytes().to_vec(),
        ),
        (
            L2tpAttribute::Offset(0x1234),
            3,
            0x1234u16.to_ne_bytes().to_vec(),
        ),
        (L2tpAttribute::DataSeq(L2tpSeqMode::All), 4, vec![2]),
        (
            L2tpAttribute::L2SpecType(L2tpL2SpecType::Other(0xfe)),
            5,
            vec![0xfe],
        ),
        (
            L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
            7,
            vec![3],
        ),
        (
            L2tpAttribute::TunnelId(L2tpTunnelId::new(0x0102_0304)),
            9,
            0x0102_0304u32.to_ne_bytes().to_vec(),
        ),
        (
            L2tpAttribute::Debug(L2tpDebugFlags::from(0x0102_0304)),
            17,
            0x0102_0304u32.to_ne_bytes().to_vec(),
        ),
        (
            L2tpAttribute::RecvTimeout(0x0102_0304_0506_0708),
            22,
            0x0102_0304_0506_0708u64.to_ne_bytes().to_vec(),
        ),
        (L2tpAttribute::Fd(-2), 23, (-2i32).to_ne_bytes().to_vec()),
        (
            L2tpAttribute::IpSaddr(Ipv4Addr::new(127, 0, 0, 1)),
            24,
            vec![127, 0, 0, 1],
        ),
        (
            L2tpAttribute::Ip6Saddr(Ipv6Addr::LOCALHOST),
            31,
            Ipv6Addr::LOCALHOST.octets().to_vec(),
        ),
        (
            L2tpAttribute::Stats(vec![L2tpStatsAttribute::TxPackets(
                0x0102_0304_0506_0708,
            )]),
            30,
            emit_nla(1, &0x0102_0304_0506_0708u64.to_ne_bytes()),
        ),
    ];

    for (attribute, kind, payload) in values {
        let mut raw = Vec::new();
        attribute.emit(&mut raw).unwrap();
        assert_eq!(raw, emit_nla(kind, &payload), "{attribute:?}");

        let nla = NlaBuffer::new(&raw).unwrap();
        assert_eq!(nla.value(), payload.as_slice(), "{attribute:?}");
        assert_eq!(
            L2tpAttribute::parse(&nla).unwrap(),
            attribute,
            "failed to parse {attribute:?}"
        );
    }
}

// nlmon capture from Linux 7.3.9 of the dump reply to `ip l2tp show session`
// after the `L2TP_CMD_SESSION_MODIFY` request above. The kernel emits
// `L2TP_ATTR_RECV_TIMEOUT` as a native-endian `u64` before the stats list.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_session_dump_reply_recv_timeout() {
    let raw: Vec<u8> = vec![
        0x08, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
        0x08, 0x00, 0x0b, 0x00, 0x05, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0xd0, 0x07, 0x00, 0x00, 0x08, 0x00, 0x0c, 0x00, 0x06, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x08, 0x00, 0x6c, 0x32, 0x74, 0x70,
        0x65, 0x74, 0x68, 0x30, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x12, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x16, 0x00,
        0xfa, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x1e, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::SessionGet,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::SessionId(L2tpSessionId::new(5)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                L2tpAttribute::PeerSessionId(L2tpPeerSessionId::new(6)),
                L2tpAttribute::Debug(L2tpDebugFlags::empty()),
                L2tpAttribute::PwType(L2tpPwType::Eth),
                L2tpAttribute::if_name("l2tpeth0").unwrap(),
                L2tpAttribute::RecvSeq(L2tpRecvSeq::Disabled),
                L2tpAttribute::SendSeq(L2tpSendSeq::Disabled),
                L2tpAttribute::LnsMode(L2tpLnsMode::Lac),
                L2tpAttribute::RecvTimeout(250),
                L2tpAttribute::Stats(zero_stats()),
            ],
        },
    );
}

// Capture from Linux 7.4.0-rc7 on a 32-bit ARM926EJ-S kernel (QEMU
// versatilepb) of the session get reply for a session with an 8-byte cookie
// and a 250 ms receive timeout. ARMv5 lacks
// `CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS`, so `nla_put_64bit()` inserts an
// empty `L2TP_ATTR_PAD` attribute before `L2TP_ATTR_RECV_TIMEOUT` and empty
// `L2TP_ATTR_STATS_PAD` attributes between the nested statistics.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_session_get_reply_pad_attributes() {
    let raw: Vec<u8> = vec![
        0x08, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
        0x08, 0x00, 0x0b, 0x00, 0x05, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0xd0, 0x07, 0x00, 0x00, 0x08, 0x00, 0x0c, 0x00, 0x06, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x08, 0x00, 0x6c, 0x32, 0x74, 0x70,
        0x65, 0x74, 0x68, 0x30, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x0f, 0x00,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x05, 0x00, 0x12, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x23, 0x00,
        0x0c, 0x00, 0x16, 0x00, 0xfa, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xa0, 0x00, 0x1e, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x09, 0x00, 0x0c, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x09, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x09, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x09, 0x00, 0x0c, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x09, 0x00,
        0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x09, 0x00, 0x0c, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x09, 0x00, 0x0c, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x09, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x09, 0x00, 0x0c, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::SessionGet,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::SessionId(L2tpSessionId::new(5)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                L2tpAttribute::PeerSessionId(L2tpPeerSessionId::new(6)),
                L2tpAttribute::Debug(L2tpDebugFlags::empty()),
                L2tpAttribute::PwType(L2tpPwType::Eth),
                L2tpAttribute::if_name("l2tpeth0").unwrap(),
                L2tpAttribute::Cookie(L2tpCookie::from([
                    1, 2, 3, 4, 5, 6, 7, 8,
                ])),
                L2tpAttribute::RecvSeq(L2tpRecvSeq::Disabled),
                L2tpAttribute::SendSeq(L2tpSendSeq::Disabled),
                L2tpAttribute::LnsMode(L2tpLnsMode::Lac),
                L2tpAttribute::Pad,
                L2tpAttribute::RecvTimeout(250),
                L2tpAttribute::Stats(vec![
                    L2tpStatsAttribute::TxPackets(0),
                    L2tpStatsAttribute::Pad,
                    L2tpStatsAttribute::TxBytes(0),
                    L2tpStatsAttribute::Pad,
                    L2tpStatsAttribute::TxErrors(0),
                    L2tpStatsAttribute::Pad,
                    L2tpStatsAttribute::RxPackets(0),
                    L2tpStatsAttribute::Pad,
                    L2tpStatsAttribute::RxBytes(0),
                    L2tpStatsAttribute::Pad,
                    L2tpStatsAttribute::RxSeqDiscards(0),
                    L2tpStatsAttribute::Pad,
                    L2tpStatsAttribute::RxCookieDiscards(0),
                    L2tpStatsAttribute::Pad,
                    L2tpStatsAttribute::RxOosPackets(0),
                    L2tpStatsAttribute::Pad,
                    L2tpStatsAttribute::RxErrors(0),
                    L2tpStatsAttribute::Pad,
                    L2tpStatsAttribute::RxInvalid(0),
                ]),
            ],
        },
    );
}

// nlmon capture of the request sent by `ip l2tp show tunnel`; the netlink
// message header is purged.
#[test]
fn test_parse_tunnel_dump_request() {
    let raw: Vec<u8> = vec![0x04, 0x01, 0x00, 0x00];

    assert_parse_and_emit(&raw, &L2tpMessage::new(L2tpCmd::TunnelGet));
}

// nlmon capture of the request sent by `ip l2tp show session`; the netlink
// message header is purged.
#[test]
fn test_parse_session_dump_request() {
    let raw: Vec<u8> = vec![0x08, 0x01, 0x00, 0x00];

    assert_parse_and_emit(&raw, &L2tpMessage::new(L2tpCmd::SessionGet));
}

// nlmon capture of the unicast request sent by `ip l2tp show tunnel
// tunnel_id 1000`; the netlink message header is purged.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_tunnel_get_request() {
    let raw: Vec<u8> = vec![
        0x04, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::TunnelGet,
            attributes: vec![L2tpAttribute::TunnelId(L2tpTunnelId::new(1000))],
        },
    );
}

// nlmon capture of the unicast request sent by `ip l2tp show session
// tunnel_id 1000 session_id 5`; the netlink message header is purged.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_session_get_request() {
    let raw: Vec<u8> = vec![
        0x08, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
        0x08, 0x00, 0x0b, 0x00, 0x05, 0x00, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::SessionGet,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::SessionId(L2tpSessionId::new(5)),
            ],
        },
    );
}

// nlmon capture of the request sent by `ip l2tp del session tunnel_id 1000
// session_id 5`.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_session_delete_request() {
    let raw: Vec<u8> = vec![
        0x06, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
        0x08, 0x00, 0x0b, 0x00, 0x05, 0x00, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::SessionDelete,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::SessionId(L2tpSessionId::new(5)),
            ],
        },
    );
}

// nlmon capture of the request sent by `ip l2tp del tunnel tunnel_id 1000`.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parse_tunnel_delete_request() {
    let raw: Vec<u8> = vec![
        0x02, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0xe8, 0x03, 0x00, 0x00,
    ];

    assert_parse_and_emit(
        &raw,
        &L2tpMessage {
            cmd: L2tpCmd::TunnelDelete,
            attributes: vec![L2tpAttribute::TunnelId(L2tpTunnelId::new(1000))],
        },
    );
}

#[test]
fn test_family_name() {
    assert_eq!(L2tpMessage::family_name(), "l2tp");
    assert_eq!(L2tpMessage::outbound_version(), 1);
}

#[test]
fn test_default_values_match_kernel_zero_values() {
    assert_eq!(L2tpPwType::default(), L2tpPwType::None);
    assert_eq!(u16::from(L2tpPwType::default()), 0);
    assert_eq!(L2tpEncapType::default(), L2tpEncapType::Udp);
    assert_eq!(u16::from(L2tpEncapType::default()), 0);
    assert_eq!(L2tpL2SpecType::default(), L2tpL2SpecType::None);
    assert_eq!(u8::from(L2tpL2SpecType::default()), 0);
    assert_eq!(L2tpSeqMode::default(), L2tpSeqMode::None);
    assert_eq!(u8::from(L2tpSeqMode::default()), 0);
    assert_eq!(L2tpLnsMode::default(), L2tpLnsMode::Lac);
    assert_eq!(L2tpUdpCsum::default(), L2tpUdpCsum::Disabled);
    assert!(L2tpDebugFlags::default().is_empty());

    assert_eq!(L2tpCmd::default(), L2tpCmd::Noop);
    assert_eq!(L2tpMessage::default(), L2tpMessage::new(L2tpCmd::Noop));
}

#[test]
fn test_rejects_unsupported_generic_netlink_versions() {
    for version in [0, 2, u8::MAX] {
        let header = GenlHeader {
            cmd: L2tpCmd::Noop.into(),
            version,
        };
        assert!(
            L2tpMessage::parse_with_param(&[], header).is_err(),
            "accepted generic netlink version {version}"
        );
    }

    let header = GenlHeader {
        cmd: L2tpCmd::Noop.into(),
        version: 1,
    };
    assert_eq!(
        L2tpMessage::parse_with_param(&[], header).unwrap(),
        L2tpMessage::new(L2tpCmd::Noop)
    );
}

#[test]
fn test_ifname_rejects_nul_in_constructor() {
    for name in ["\0", "eth0\0suffix", "eth0\0"] {
        assert!(L2tpAttribute::if_name(name).is_err());
    }
}

#[test]
fn test_parse_ifname_reads_a_c_string() {
    // Keep accepting the unterminated strings supported in 0.3.0, and
    // count UTF-8 names in bytes rather than characters.
    for name in ["eth0", "éééééééx"] {
        for terminated in [false, true] {
            let mut payload = name.as_bytes().to_vec();
            if terminated {
                payload.push(0);
            }
            let raw = emit_nla(8, &payload);
            assert_eq!(
                L2tpAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
                L2tpAttribute::if_name(name).unwrap()
            );
        }
    }
    assert!(L2tpAttribute::if_name("é".repeat(8)).is_err());

    // Like the kernel, ignore everything after the first NUL.
    for (payload, name) in [
        (&b"eth0\0\0\0"[..], "eth0"),
        (&b"eth0\0suffix\0"[..], "eth0"),
        (&b"l2tpeth%d\0\0"[..], "l2tpeth%d"),
        (&b"eth0\0\0\0\0\0\0\0\0\0\0\0\0"[..], "eth0"),
        (&b"xxxxxxxxxxxxxxx\0"[..], "xxxxxxxxxxxxxxx"),
    ] {
        let raw = emit_nla(8, payload);
        assert_eq!(
            L2tpAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
            L2tpAttribute::if_name(name).unwrap(),
            "{}",
            payload.escape_ascii()
        );
    }
    // These payloads satisfy the kernel's NLA_NUL_STRING length policy, but
    // denote an empty C string that `dev_valid_name()` rejects.
    for payload in [&b"\0"[..], &b"\0\0"[..], b"\0suffix\0"] {
        let raw = emit_nla(8, payload);
        assert!(
            L2tpAttribute::parse(&NlaBuffer::new(&raw).unwrap()).is_err(),
            "{}",
            payload.escape_ascii()
        );
    }

    // The kernel's NLA_NUL_STRING policy limits the payload to IFNAMSIZ
    // bytes including one trailing NUL, whatever the name before it.
    for payload in [
        &b"xxxxxxxxxxxxxxxx"[..],
        &b"xxxxxxxxxxxxxxx\0\0"[..],
        &b"eth0\0\0\0\0\0\0\0\0\0\0\0\0\0"[..],
        &b"eth0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"[..],
    ] {
        let raw = emit_nla(8, payload);
        assert!(
            L2tpAttribute::parse(&NlaBuffer::new(&raw).unwrap()).is_err(),
            "{}",
            payload.escape_ascii()
        );
    }
}

#[test]
fn test_ifname_follows_kernel_dev_valid_name() {
    for name in ["eth0", "l2tpeth%d", "a.b", "...", "é", "-_+@"] {
        assert!(L2tpAttribute::if_name(name).is_ok(), "{name:?}");
    }
    for name in [
        "", ".", "..", "a/b", "a:b", "a b", "a\tb", "a\nb", "a\x0bb", "a\x0cb",
        "a\rb", "a\u{a0}b", "à",
    ] {
        assert!(L2tpAttribute::if_name(name).is_err(), "{name:?}");
        let raw = emit_nla(8, name.as_bytes());
        assert!(
            L2tpAttribute::parse(&NlaBuffer::new(&raw).unwrap()).is_err(),
            "{name:?}"
        );
    }
}

#[test]
fn test_ifname_supports_non_utf8_names() {
    let name = L2tpIfName::new(b"eth\xff").unwrap();
    assert_eq!(name.as_bytes(), b"eth\xff");
    assert!(name.to_str().is_err());
    assert_eq!(name.to_string(), "eth\u{fffd}");
    assert_eq!(format!("{name:?}"), r#"L2tpIfName("eth\xff")"#);

    let attribute = L2tpAttribute::IfName(name);
    let mut raw = Vec::new();
    attribute.emit(&mut raw).unwrap();
    assert_eq!(raw, emit_nla(8, b"eth\xff\0"));
    assert_eq!(
        L2tpAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        attribute
    );
}

#[test]
fn test_ifname_conversions() {
    let eth0 = L2tpIfName::new("eth0").unwrap();
    assert_eq!(eth0.as_bytes(), b"eth0");
    assert_eq!(eth0.to_str().unwrap(), "eth0");
    assert_eq!(eth0.as_array(), b"eth0\0\0\0\0\0\0\0\0\0\0\0\0");
    assert_eq!(<[u8; 16]>::from(eth0), *b"eth0\0\0\0\0\0\0\0\0\0\0\0\0");

    let string = "eth0".to_string();
    assert_eq!(L2tpIfName::try_from("eth0").unwrap(), eth0);
    assert_eq!(L2tpIfName::try_from(&string).unwrap(), eth0);
    assert_eq!(L2tpIfName::try_from(string.clone()).unwrap(), eth0);
    assert_eq!(L2tpIfName::try_from(&b"eth0"[..]).unwrap(), eth0);
    assert_eq!(L2tpIfName::try_from(b"eth0".to_vec()).unwrap(), eth0);
    assert_eq!("eth0".parse::<L2tpIfName>().unwrap(), eth0);
    assert_eq!(
        L2tpIfName::from_str_ref(Cow::Borrowed("eth0")).unwrap(),
        eth0
    );
    assert_eq!(
        L2tpIfName::from_str_ref(Box::<str>::from("eth0")).unwrap(),
        eth0
    );
    assert_eq!(L2tpIfName::from_string(string).unwrap(), eth0);
    assert_eq!(L2tpIfName::from_string('x').unwrap().as_bytes(), b"x");

    // Bytes after the first NUL are dropped, so equal names compare equal.
    let mut buffer = *b"eth0\0garbage\0\0\0\0";
    assert_eq!(L2tpIfName::try_from(buffer).unwrap(), eth0);
    buffer = [b'x'; 16];
    assert!(L2tpIfName::try_from(buffer).is_err());
    buffer[15] = 0;
    assert_eq!(L2tpIfName::try_from(buffer).unwrap().as_bytes(), [b'x'; 15]);
}

#[test]
fn test_invalid_public_variants_are_rejected_before_message_writes() {
    let invalid =
        vec![
            L2tpAttribute::Other(DefaultNla::new(100, vec![0; 65532])),
            L2tpAttribute::Stats(vec![L2tpStatsAttribute::Other(
                DefaultNla::new(100, vec![0; 65532]),
            )]),
            L2tpAttribute::Stats(vec![L2tpStatsAttribute::TxBytes(0); 5461]),
            // Raw variants cannot bypass validation of known types.
            L2tpAttribute::Other(DefaultNla::new(15, vec![0; 1])),
            L2tpAttribute::Other(DefaultNla::new(16, vec![0; 9])),
            L2tpAttribute::Other(DefaultNla::new(8, b"a:b\0".to_vec())),
            L2tpAttribute::Other(DefaultNla::new(
                8,
                b"xxxxxxxxxxxxxxx\0\0".to_vec(),
            )),
            L2tpAttribute::Other(DefaultNla::new(
                8,
                b"eth0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".to_vec(),
            )),
            L2tpAttribute::Stats(vec![L2tpStatsAttribute::Other(
                DefaultNla::new(1, vec![0; 1]),
            )]),
            L2tpAttribute::Other(DefaultNla::new(30, emit_nla(1, &[0]))),
        ];
    for attribute in invalid {
        let message = L2tpMessage {
            cmd: L2tpCmd::SessionCreate,
            attributes: vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1)),
                attribute,
            ],
        };
        let mut buffer = vec![0xa5; 70000];
        assert!(
            message.emit(&mut buffer).is_err(),
            "accepted invalid message: {message:?}"
        );
        assert!(buffer.iter().all(|byte| *byte == 0xa5));
    }
}

#[test]
fn test_direct_attribute_emission_rejects_invalid_raw_variants() {
    for attribute in [
        L2tpAttribute::Other(DefaultNla::new(15, vec![0; 3])),
        L2tpAttribute::Other(DefaultNla::new(16, vec![0; 5])),
    ] {
        assert!(attribute.emit(&mut Vec::new()).is_err());
    }
    let stat = L2tpStatsAttribute::Other(DefaultNla::new(9, vec![0]));
    assert!(stat.emit(&mut Vec::new()).is_err());
}

#[test]
fn test_attribute_length_limits_include_header_but_not_padding() {
    for len in [65530, 65531] {
        let attribute =
            L2tpAttribute::Other(DefaultNla::new(100, vec![42; len]));
        let mut raw = Vec::new();
        attribute.emit(&mut raw).unwrap();
        assert_eq!(raw.len(), 65536);
        assert_eq!(
            L2tpAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
            attribute
        );
        let stat =
            L2tpStatsAttribute::Other(DefaultNla::new(100, vec![42; len]));
        let mut raw = Vec::new();
        stat.emit(&mut raw).unwrap();
        assert_eq!(
            L2tpStatsAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
            stat
        );
    }
    for len in [65532, 65535, 65536] {
        let attribute =
            L2tpAttribute::Other(DefaultNla::new(100, vec![0; len]));
        assert!(attribute.emit(&mut Vec::new()).is_err());
        let stat =
            L2tpStatsAttribute::Other(DefaultNla::new(100, vec![0; len]));
        assert!(stat.emit(&mut Vec::new()).is_err());
    }
}

#[test]
fn test_stats_length_limit_includes_aligned_children() {
    for len in [65523, 65524, 65525, 65528] {
        let attribute = L2tpAttribute::Stats(vec![L2tpStatsAttribute::Other(
            DefaultNla::new(100, vec![42; len]),
        )]);
        let mut raw = Vec::new();
        let result = attribute.emit(&mut raw);
        if len <= 65524 {
            result.unwrap();
            assert_eq!(raw.len(), 65532);
            assert_eq!(
                L2tpAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
                attribute
            );
        } else {
            assert!(result.is_err());
        }
    }
}

#[test]
fn test_malformed_nla_headers_are_rejected_before_parsing() {
    let short_header = raw_nla_header(3, 1);
    let oversized_header = raw_nla_header(8, 1);
    for raw in [vec![], vec![0], vec![0; 3], short_header, oversized_header] {
        assert!(NlaBuffer::new(&raw).is_err());
    }
}

#[test]
fn test_flags_and_padding_reject_nonempty_payloads() {
    for kind in [33, 34, 35] {
        let raw = emit_nla(kind, &[0]);
        assert!(L2tpAttribute::parse(&NlaBuffer::new(&raw).unwrap()).is_err());
        let raw = emit_nla(kind, &[]);
        assert!(L2tpAttribute::parse(&NlaBuffer::new(&raw).unwrap()).is_ok());
    }
    let raw = emit_nla(9, &[0]);
    assert!(L2tpStatsAttribute::parse(&NlaBuffer::new(&raw).unwrap()).is_err());
    let raw = emit_nla(9, &[]);
    assert_eq!(
        L2tpStatsAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        L2tpStatsAttribute::Pad
    );
}

#[test]
fn test_attribute_type_flags() {
    // Dispatch on the bare type while accepting flag bits set by the peer.
    let stats = emit_nla(30 | NLA_F_NESTED, &emit_nla(1, &42u64.to_ne_bytes()));
    assert_eq!(
        L2tpAttribute::parse(&NlaBuffer::new(&stats).unwrap()).unwrap(),
        L2tpAttribute::Stats(vec![L2tpStatsAttribute::TxPackets(42)])
    );

    let sport = emit_nla(26 | NLA_F_NET_BYTEORDER, &1701u16.to_ne_bytes());
    assert_eq!(
        L2tpAttribute::parse(&NlaBuffer::new(&sport).unwrap()).unwrap(),
        L2tpAttribute::UdpSport(1701)
    );

    let stats = emit_nla(2 | NLA_F_NET_BYTEORDER, &42u64.to_ne_bytes());
    assert_eq!(
        L2tpStatsAttribute::parse(&NlaBuffer::new(&stats).unwrap()).unwrap(),
        L2tpStatsAttribute::TxBytes(42)
    );

    // Unknown raw attributes keep their type flags when emitted.
    let kind = NLA_F_NESTED | NLA_F_NET_BYTEORDER | 100;
    let attribute = L2tpAttribute::Other(DefaultNla::new(kind, vec![1, 2, 3]));
    assert_eq!(Nla::kind(&attribute), kind);
    assert_eq!(Nla::kind_bare(&attribute), 100);
    let mut raw = Vec::new();
    attribute.emit(&mut raw).unwrap();
    assert_eq!(NlaBuffer::new(&raw).unwrap().kind(), kind);

    // Validation of a raw known type also ignores the flag bits.
    let kind = NLA_F_NESTED | 8;
    let attribute =
        L2tpAttribute::Other(DefaultNla::new(kind, b"eth0\0".to_vec()));
    let mut raw = Vec::new();
    attribute.emit(&mut raw).unwrap();
    assert_eq!(NlaBuffer::new(&raw).unwrap().kind(), kind);
}

#[test]
fn test_valid_raw_known_attributes_and_future_values_still_emit() {
    for (kind, payload) in [
        (15, vec![1; 4]),
        (8, b"eth0\0".to_vec()),
        (8, b"xxxxxxxxxxxxxxx\0".to_vec()),
        (8, b"eth0\0\0\0\0\0\0\0\0\0\0\0\0".to_vec()),
        (18, vec![2]),
        (30, emit_nla(100, &[1, 2, 3])),
        (100, vec![1, 2, 3]),
    ] {
        let attribute =
            L2tpAttribute::Other(DefaultNla::new(kind, payload.clone()));
        let mut raw = Vec::new();
        attribute.emit(&mut raw).unwrap();
        assert_eq!(raw, emit_nla(kind, &payload));
    }
}

fn raw_nla_header(length: u16, kind: u16) -> Vec<u8> {
    [length.to_ne_bytes(), kind.to_ne_bytes()].concat()
}

fn session_modify_with_attr(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut raw = Vec::new();
    GenlHeader {
        cmd: L2tpCmd::SessionModify.into(),
        version: 1,
    }
    .emit(&mut raw)
    .unwrap();
    raw.extend(emit_nla(kind, value));
    raw
}

fn emit_nla(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut raw = Vec::new();
    DefaultNla::new(kind, value.to_vec())
        .emit(&mut raw)
        .unwrap();
    raw
}
