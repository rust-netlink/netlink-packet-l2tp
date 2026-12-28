// SPDX-License-Identifier: MIT

use std::net::{Ipv4Addr, Ipv6Addr};

use netlink_packet_l2tp::{
    L2tpAttribute, L2tpCmd, L2tpCookie, L2tpDebugFlags, L2tpEncapType,
    L2tpIfName, L2tpL2SpecType, L2tpLnsMode, L2tpMessage, L2tpPeerCookie,
    L2tpPeerSessionId, L2tpPeerTunnelId, L2tpProtoVersion, L2tpPwType,
    L2tpRecvSeq, L2tpSendSeq, L2tpSeqMode, L2tpSessionId, L2tpSockaddrIp,
    L2tpSockaddrIp6, L2tpStatsAttribute, L2tpTunnelId, L2tpUdpCsum,
    L2tpUsingIpsec,
};

#[test]
fn public_types_are_constructible() {
    let cookie = L2tpCookie::new([1, 2, 3, 4]).unwrap();
    let peer_cookie = L2tpPeerCookie::empty();
    let ifname = L2tpIfName::new("l2tp0").unwrap();

    let mut message = L2tpMessage::new(L2tpCmd::TunnelCreate);
    message.cmd = L2tpCmd::TunnelModify;
    message.attributes = vec![
        L2tpAttribute::PwType(L2tpPwType::Eth),
        L2tpAttribute::EncapType(L2tpEncapType::Udp),
        L2tpAttribute::DataSeq(L2tpSeqMode::All),
        L2tpAttribute::L2SpecType(L2tpL2SpecType::Default),
        L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
        L2tpAttribute::IfName(ifname),
        L2tpAttribute::TunnelId(L2tpTunnelId::new(1)),
        L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2)),
        L2tpAttribute::SessionId(L2tpSessionId::new(3)),
        L2tpAttribute::PeerSessionId(L2tpPeerSessionId::new(4)),
        L2tpAttribute::UdpCsum(L2tpUdpCsum::Enabled),
        L2tpAttribute::Cookie(cookie),
        L2tpAttribute::PeerCookie(peer_cookie),
        L2tpAttribute::Debug(L2tpDebugFlags::Control),
        L2tpAttribute::RecvSeq(L2tpRecvSeq::Disabled),
        L2tpAttribute::SendSeq(L2tpSendSeq::Enabled),
        L2tpAttribute::LnsMode(L2tpLnsMode::Lns),
        L2tpAttribute::UsingIpsec(L2tpUsingIpsec::Disabled),
        L2tpAttribute::IpSaddr(Ipv4Addr::LOCALHOST),
        L2tpAttribute::Ip6Saddr(Ipv6Addr::LOCALHOST),
        L2tpAttribute::Stats(vec![L2tpStatsAttribute::TxPackets(0)]),
    ];
    assert_eq!(message.cmd, L2tpCmd::TunnelModify);
    assert_eq!(message.attributes.len(), 21);

    let default_message = L2tpMessage::default();
    assert_eq!(default_message.cmd, L2tpCmd::Noop);
    assert!(default_message.attributes.is_empty());

    let ipv4 = L2tpSockaddrIp::new(Ipv4Addr::LOCALHOST, L2tpTunnelId::new(1));
    let ipv6 = L2tpSockaddrIp6::new(Ipv6Addr::LOCALHOST, L2tpTunnelId::new(2))
        .with_flowinfo_and_scope(0x0102_0304, 1);
    assert_eq!(ipv4.conn_id, L2tpTunnelId::new(1));
    assert_eq!(ipv6.flowinfo, 0x0102_0304);
}
