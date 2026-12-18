// SPDX-License-Identifier: MIT

use std::net::{Ipv4Addr, Ipv6Addr};

use bitflags::bitflags;
use netlink_packet_core::{
    DecodeError, DefaultNla, EmitWriter, Emitable, EncodeError, ErrorContext,
    Nla, NlaBuffer, NlasIterator, Parseable, append_bytes, append_i32,
    append_u16, append_u32, append_u64, parse_i32, parse_u8, parse_u16,
    parse_u32, parse_u64,
};

use crate::{
    L2tpIfName, L2tpPeerSessionId, L2tpPeerTunnelId, L2tpSessionId,
    L2tpTunnelId,
};

const L2TP_ATTR_PW_TYPE: u16 = 1;
const L2TP_ATTR_ENCAP_TYPE: u16 = 2;
const L2TP_ATTR_OFFSET: u16 = 3;
const L2TP_ATTR_DATA_SEQ: u16 = 4;
const L2TP_ATTR_L2SPEC_TYPE: u16 = 5;
const L2TP_ATTR_L2SPEC_LEN: u16 = 6;
const L2TP_ATTR_PROTO_VERSION: u16 = 7;
const L2TP_ATTR_IFNAME: u16 = 8;
const L2TP_ATTR_CONN_ID: u16 = 9;
const L2TP_ATTR_PEER_CONN_ID: u16 = 10;
const L2TP_ATTR_SESSION_ID: u16 = 11;
const L2TP_ATTR_PEER_SESSION_ID: u16 = 12;
const L2TP_ATTR_UDP_CSUM: u16 = 13;
const L2TP_ATTR_VLAN_ID: u16 = 14;
const L2TP_ATTR_COOKIE: u16 = 15;
const L2TP_ATTR_PEER_COOKIE: u16 = 16;
const L2TP_ATTR_DEBUG: u16 = 17;
const L2TP_ATTR_RECV_SEQ: u16 = 18;
const L2TP_ATTR_SEND_SEQ: u16 = 19;
const L2TP_ATTR_LNS_MODE: u16 = 20;
const L2TP_ATTR_USING_IPSEC: u16 = 21;
const L2TP_ATTR_RECV_TIMEOUT: u16 = 22;
const L2TP_ATTR_FD: u16 = 23;
const L2TP_ATTR_IP_SADDR: u16 = 24;
const L2TP_ATTR_IP_DADDR: u16 = 25;
const L2TP_ATTR_UDP_SPORT: u16 = 26;
const L2TP_ATTR_UDP_DPORT: u16 = 27;
const L2TP_ATTR_MTU: u16 = 28;
const L2TP_ATTR_MRU: u16 = 29;
const L2TP_ATTR_STATS: u16 = 30;
const L2TP_ATTR_IP6_SADDR: u16 = 31;
const L2TP_ATTR_IP6_DADDR: u16 = 32;
const L2TP_ATTR_UDP_ZERO_CSUM6_TX: u16 = 33;
const L2TP_ATTR_UDP_ZERO_CSUM6_RX: u16 = 34;
const L2TP_ATTR_PAD: u16 = 35;

const L2TP_ATTR_TX_PACKETS: u16 = 1;
const L2TP_ATTR_TX_BYTES: u16 = 2;
const L2TP_ATTR_TX_ERRORS: u16 = 3;
const L2TP_ATTR_RX_PACKETS: u16 = 4;
const L2TP_ATTR_RX_BYTES: u16 = 5;
const L2TP_ATTR_RX_SEQ_DISCARDS: u16 = 6;
const L2TP_ATTR_RX_OOS_PACKETS: u16 = 7;
const L2TP_ATTR_RX_ERRORS: u16 = 8;
const L2TP_ATTR_STATS_PAD: u16 = 9;
const L2TP_ATTR_RX_COOKIE_DISCARDS: u16 = 10;
const L2TP_ATTR_RX_INVALID: u16 = 11;

/// A cookie is either absent or 4 or 8 bytes long, see
/// `L2TP_ATTR_COOKIE` of the kernel.
const L2TP_COOKIE_MAX_LEN: usize = 8;

/// L2TP control connection over UDP, `L2TP_ENCAPTYPE_UDP` of the kernel.
/// Exposed through [L2tpEncapType::Udp], the raw value stays private.
const L2TP_ENCAPTYPE_UDP: u16 = 0;
/// L2TP control connection over IP (no UDP), `L2TP_ENCAPTYPE_IP` of the
/// kernel. Exposed through [L2tpEncapType::Ip], the raw value stays
/// private.
const L2TP_ENCAPTYPE_IP: u16 = 1;

const L2TP_PWTYPE_NONE: u16 = 0x0000;
const L2TP_PWTYPE_ETH_VLAN: u16 = 0x0004;
const L2TP_PWTYPE_ETH: u16 = 0x0005;
const L2TP_PWTYPE_PPP: u16 = 0x0007;
const L2TP_PWTYPE_PPP_AC: u16 = 0x0008;
const L2TP_PWTYPE_IP: u16 = 0x000b;

const L2TP_L2SPECTYPE_NONE: u8 = 0;
const L2TP_L2SPECTYPE_DEFAULT: u8 = 1;

const L2TP_SEQ_NONE: u8 = 0;
const L2TP_SEQ_IP: u8 = 1;
const L2TP_SEQ_ALL: u8 = 2;

const L2TP_PROTO_VERSION_2: u8 = 2;
const L2TP_PROTO_VERSION_3: u8 = 3;

const L2TP_MSG_DEBUG: u32 = 1 << 0;
const L2TP_MSG_CONTROL: u32 = 1 << 1;
const L2TP_MSG_SEQ: u32 = 1 << 2;
const L2TP_MSG_DATA: u32 = 1 << 3;

/// Pseudowire type of a session, see `L2TP_ATTR_PW_TYPE` and
/// `enum l2tp_pwtype` of the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum L2tpPwType {
    None,
    /// Ethernet pseudowire with VLAN.
    EthVlan,
    /// Ethernet pseudowire.
    Eth,
    Ppp,
    PppAc,
    Ip,
    Other(u16),
}

impl From<u16> for L2tpPwType {
    fn from(value: u16) -> Self {
        match value {
            L2TP_PWTYPE_NONE => Self::None,
            L2TP_PWTYPE_ETH_VLAN => Self::EthVlan,
            L2TP_PWTYPE_ETH => Self::Eth,
            L2TP_PWTYPE_PPP => Self::Ppp,
            L2TP_PWTYPE_PPP_AC => Self::PppAc,
            L2TP_PWTYPE_IP => Self::Ip,
            value => Self::Other(value),
        }
    }
}

impl From<L2tpPwType> for u16 {
    fn from(value: L2tpPwType) -> Self {
        match value {
            L2tpPwType::None => L2TP_PWTYPE_NONE,
            L2tpPwType::EthVlan => L2TP_PWTYPE_ETH_VLAN,
            L2tpPwType::Eth => L2TP_PWTYPE_ETH,
            L2tpPwType::Ppp => L2TP_PWTYPE_PPP,
            L2tpPwType::PppAc => L2TP_PWTYPE_PPP_AC,
            L2tpPwType::Ip => L2TP_PWTYPE_IP,
            L2tpPwType::Other(value) => value,
        }
    }
}

/// Encapsulation type of a tunnel, see `L2TP_ATTR_ENCAP_TYPE` of the
/// kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum L2tpEncapType {
    /// L2TP control connection over UDP.
    Udp,
    /// L2TP control connection over IP without UDP.
    Ip,
    Other(u16),
}

impl From<u16> for L2tpEncapType {
    fn from(value: u16) -> Self {
        match value {
            L2TP_ENCAPTYPE_UDP => Self::Udp,
            L2TP_ENCAPTYPE_IP => Self::Ip,
            value => Self::Other(value),
        }
    }
}

impl From<L2tpEncapType> for u16 {
    fn from(value: L2tpEncapType) -> Self {
        match value {
            L2tpEncapType::Udp => L2TP_ENCAPTYPE_UDP,
            L2tpEncapType::Ip => L2TP_ENCAPTYPE_IP,
            L2tpEncapType::Other(value) => value,
        }
    }
}

/// Layer 2 specific header type of a session, see `L2TP_ATTR_L2SPEC_TYPE`
/// and `enum l2tp_l2spec_type` of the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum L2tpL2SpecType {
    /// No layer 2 specific header.
    None,
    /// Default four-byte layer 2 specific header.
    Default,
    /// A value not known to this crate.
    Other(u8),
}

impl From<u8> for L2tpL2SpecType {
    fn from(value: u8) -> Self {
        match value {
            L2TP_L2SPECTYPE_NONE => Self::None,
            L2TP_L2SPECTYPE_DEFAULT => Self::Default,
            value => Self::Other(value),
        }
    }
}

impl From<L2tpL2SpecType> for u8 {
    fn from(value: L2tpL2SpecType) -> Self {
        match value {
            L2tpL2SpecType::None => L2TP_L2SPECTYPE_NONE,
            L2tpL2SpecType::Default => L2TP_L2SPECTYPE_DEFAULT,
            L2tpL2SpecType::Other(value) => value,
        }
    }
}

/// Sequence number mode of a session, see `L2TP_ATTR_DATA_SEQ` and
/// `enum l2tp_seqmode` of the kernel.
///
/// The UAPI documents this attribute as a `u16`, but the kernel netlink
/// policy requires an `NLA_U8` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum L2tpSeqMode {
    /// No sequence numbers.
    None,
    /// Sequence numbers for IP packets only.
    Ip,
    /// Sequence numbers for all packets.
    All,
    /// A value not known to this crate.
    Other(u8),
}

impl From<u8> for L2tpSeqMode {
    fn from(value: u8) -> Self {
        match value {
            L2TP_SEQ_NONE => Self::None,
            L2TP_SEQ_IP => Self::Ip,
            L2TP_SEQ_ALL => Self::All,
            value => Self::Other(value),
        }
    }
}

impl From<L2tpSeqMode> for u8 {
    fn from(value: L2tpSeqMode) -> Self {
        match value {
            L2tpSeqMode::None => L2TP_SEQ_NONE,
            L2tpSeqMode::Ip => L2TP_SEQ_IP,
            L2tpSeqMode::All => L2TP_SEQ_ALL,
            L2tpSeqMode::Other(value) => value,
        }
    }
}

/// L2TP protocol version of a tunnel, see `L2TP_ATTR_PROTO_VERSION` of the
/// kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum L2tpProtoVersion {
    /// L2TPv2.
    V2,
    /// L2TPv3.
    V3,
    /// A value not known to this crate.
    Other(u8),
}

impl From<u8> for L2tpProtoVersion {
    fn from(value: u8) -> Self {
        match value {
            L2TP_PROTO_VERSION_2 => Self::V2,
            L2TP_PROTO_VERSION_3 => Self::V3,
            value => Self::Other(value),
        }
    }
}

impl From<L2tpProtoVersion> for u8 {
    fn from(value: L2tpProtoVersion) -> Self {
        match value {
            L2tpProtoVersion::V2 => L2TP_PROTO_VERSION_2,
            L2tpProtoVersion::V3 => L2TP_PROTO_VERSION_3,
            L2tpProtoVersion::Other(value) => value,
        }
    }
}

macro_rules! l2tp_enabled {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum $name {
            /// The feature is disabled, wire value `0`.
            #[default]
            Disabled,
            /// The feature is enabled, wire value `1`.
            Enabled,
            /// A value not known to this crate.
            Other(u8),
        }

        impl $name {
            /// Return the wire value without losing noncanonical bytes.
            pub const fn as_u8(self) -> u8 {
                match self {
                    Self::Disabled => 0,
                    Self::Enabled => 1,
                    Self::Other(value) => value,
                }
            }
        }

        impl From<u8> for $name {
            fn from(value: u8) -> Self {
                match value {
                    0 => Self::Disabled,
                    1 => Self::Enabled,
                    value => Self::Other(value),
                }
            }
        }

        impl From<bool> for $name {
            fn from(value: bool) -> Self {
                if value {
                    Self::Enabled
                } else {
                    Self::Disabled
                }
            }
        }

        impl From<$name> for u8 {
            fn from(value: $name) -> Self {
                value.as_u8()
            }
        }
    };
}

l2tp_enabled! {
    /// UDP checksum state, see `L2TP_ATTR_UDP_CSUM` of the kernel.
    ///
    /// Kernel dump replies use `0` for disabled and `1` for enabled. When
    /// creating or modifying a tunnel, the kernel treats the presence of
    /// this attribute as enabling checksums, regardless of its payload.
    L2tpUdpCsum
}

l2tp_enabled! {
    /// Whether a session expects sequence numbers on receive, see
    /// `L2TP_ATTR_RECV_SEQ` of the kernel.
    L2tpRecvSeq
}

l2tp_enabled! {
    /// Whether a session sends sequence numbers, see `L2TP_ATTR_SEND_SEQ`
    /// of the kernel.
    L2tpSendSeq
}

l2tp_enabled! {
    /// Whether a session reports XFRM-backed IPsec, see
    /// `L2TP_ATTR_USING_IPSEC` of the kernel.
    L2tpUsingIpsec
}

/// Whether a session behaves as an LNS or LAC, see `L2TP_ATTR_LNS_MODE` of
/// the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum L2tpLnsMode {
    /// Act as an L2TP Access Concentrator, wire value `0`.
    #[default]
    Lac,
    /// Act as an L2TP Network Server, wire value `1`.
    Lns,
    /// A value not known to this crate.
    Other(u8),
}

impl L2tpLnsMode {
    /// Return the wire value without losing noncanonical bytes.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Lac => 0,
            Self::Lns => 1,
            Self::Other(value) => value,
        }
    }
}

impl From<u8> for L2tpLnsMode {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::Lac,
            1 => Self::Lns,
            value => Self::Other(value),
        }
    }
}

impl From<bool> for L2tpLnsMode {
    fn from(value: bool) -> Self {
        if value { Self::Lns } else { Self::Lac }
    }
}

impl From<L2tpLnsMode> for u8 {
    fn from(value: L2tpLnsMode) -> Self {
        value.as_u8()
    }
}

bitflags! {
    /// Debug message categories for tunnels and sessions, see
    /// `L2TP_ATTR_DEBUG` and `enum l2tp_debug_flags` of the kernel.
    ///
    /// Unknown bits are preserved when parsing and emission.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub struct L2tpDebugFlags: u32 {
        /// Verbose debug messages.
        const Debug = L2TP_MSG_DEBUG;
        /// Userspace to kernel control interface messages.
        const Control = L2TP_MSG_CONTROL;
        /// Sequence number messages.
        const Seq = L2TP_MSG_SEQ;
        /// Data packet messages.
        const Data = L2TP_MSG_DATA;
        const _ = !0;
    }
}

impl From<u32> for L2tpDebugFlags {
    fn from(value: u32) -> Self {
        Self::from_bits_retain(value)
    }
}

impl From<L2tpDebugFlags> for u32 {
    fn from(value: L2tpDebugFlags) -> Self {
        value.bits()
    }
}

/// An L2TP attribute.
///
/// Public variants allow unchecked construction. Emitting an invalid cookie
/// or an attribute exceeding the netlink length limit fails emission. Use
/// [`Self::cookie`] and [`Self::peer_cookie`] to check user input before
/// constructing these attributes. Interface names are always valid, see
/// [`L2tpIfName`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum L2tpAttribute {
    PwType(L2tpPwType),
    EncapType(L2tpEncapType),
    Offset(u16),
    DataSeq(L2tpSeqMode),
    L2SpecType(L2tpL2SpecType),
    L2SpecLen(u8),
    ProtoVersion(L2tpProtoVersion),
    IfName(L2tpIfName),
    /// Local tunnel ID, `L2TP_ATTR_CONN_ID`.
    ConnId(L2tpTunnelId),
    /// Peer tunnel ID, `L2TP_ATTR_PEER_CONN_ID`.
    PeerConnId(L2tpPeerTunnelId),
    /// Local session ID, `L2TP_ATTR_SESSION_ID`.
    SessionId(L2tpSessionId),
    /// Peer session ID, `L2TP_ATTR_PEER_SESSION_ID`.
    PeerSessionId(L2tpPeerSessionId),
    /// UDP checksum state, `L2TP_ATTR_UDP_CSUM`.
    ///
    /// The kernel treats this attribute as a flag when creating a tunnel:
    /// only its presence matters and any value, including 0, enables
    /// checksums. Only add this attribute when enabling checksums. In dump
    /// replies the kernel sends a u8 value of 0 or 1.
    UdpCsum(L2tpUdpCsum),
    VlanId(u16),
    Cookie(Vec<u8>),
    PeerCookie(Vec<u8>),
    Debug(L2tpDebugFlags),
    RecvSeq(L2tpRecvSeq),
    SendSeq(L2tpSendSeq),
    LnsMode(L2tpLnsMode),
    UsingIpsec(L2tpUsingIpsec),
    RecvTimeout(u64),
    /// File descriptor of a managed tunnel socket, `L2TP_ATTR_FD`.
    ///
    /// The kernel netlink policy is `NLA_U32`, while the UAPI documents the
    /// attribute as an `int`. The value is encoded as a 32-bit two's
    /// complement integer.
    Fd(i32),
    IpSaddr(Ipv4Addr),
    IpDaddr(Ipv4Addr),
    UdpSport(u16),
    UdpDport(u16),
    Mtu(u16),
    Mru(u16),
    Stats(Vec<L2tpStatsAttribute>),
    Ip6Saddr(Ipv6Addr),
    Ip6Daddr(Ipv6Addr),
    /// The tunnel uses zero UDP checksums on transmit for IPv6.
    UdpZeroCsum6Tx,
    /// The tunnel uses zero UDP checksums on receive for IPv6.
    UdpZeroCsum6Rx,
    Pad,
    Other(DefaultNla),
}

impl L2tpAttribute {
    pub(crate) fn validate(&self) -> Result<(), DecodeError> {
        match self {
            Self::Cookie(value) => {
                validate_cookie_len(value, "L2TP_ATTR_COOKIE")
            }
            Self::PeerCookie(value) => {
                validate_cookie_len(value, "L2TP_ATTR_PEER_COOKIE")
            }
            Self::Stats(stats) => {
                for stat in stats {
                    stat.validate()?;
                }
                Ok(())
            }
            Self::Other(attr) => {
                // A raw attribute using a known type must obey the same
                // validation as its typed counterpart.
                let kind = attr.kind_bare();
                if (1..=L2TP_ATTR_PAD).contains(&kind) {
                    let raw = raw_nla(attr)?;
                    Self::parse(&NlaBuffer::new(&raw)?)
                        .and_then(|attr| attr.validate())
                        .context(format!("invalid raw L2TP NLA type {kind}"))?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Create a `L2TP_ATTR_COOKIE` attribute after checking its length.
    pub fn cookie(value: Vec<u8>) -> Result<Self, DecodeError> {
        validate_cookie_len(&value, "L2TP_ATTR_COOKIE")?;
        Ok(Self::Cookie(value))
    }

    /// Create a `L2TP_ATTR_PEER_COOKIE` attribute after checking its length.
    pub fn peer_cookie(value: Vec<u8>) -> Result<Self, DecodeError> {
        validate_cookie_len(&value, "L2TP_ATTR_PEER_COOKIE")?;
        Ok(Self::PeerCookie(value))
    }

    /// Create a `L2TP_ATTR_IFNAME` attribute, see [`L2tpIfName::new`].
    pub fn if_name(name: impl AsRef<[u8]>) -> Result<Self, DecodeError> {
        Ok(Self::IfName(L2tpIfName::new(name)?))
    }
}

impl Nla for L2tpAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::PwType(_) => L2TP_ATTR_PW_TYPE,
            Self::EncapType(_) => L2TP_ATTR_ENCAP_TYPE,
            Self::Offset(_) => L2TP_ATTR_OFFSET,
            Self::DataSeq(_) => L2TP_ATTR_DATA_SEQ,
            Self::L2SpecType(_) => L2TP_ATTR_L2SPEC_TYPE,
            Self::L2SpecLen(_) => L2TP_ATTR_L2SPEC_LEN,
            Self::ProtoVersion(_) => L2TP_ATTR_PROTO_VERSION,
            Self::IfName(_) => L2TP_ATTR_IFNAME,
            Self::ConnId(_) => L2TP_ATTR_CONN_ID,
            Self::PeerConnId(_) => L2TP_ATTR_PEER_CONN_ID,
            Self::SessionId(_) => L2TP_ATTR_SESSION_ID,
            Self::PeerSessionId(_) => L2TP_ATTR_PEER_SESSION_ID,
            Self::UdpCsum(_) => L2TP_ATTR_UDP_CSUM,
            Self::VlanId(_) => L2TP_ATTR_VLAN_ID,
            Self::Cookie(_) => L2TP_ATTR_COOKIE,
            Self::PeerCookie(_) => L2TP_ATTR_PEER_COOKIE,
            Self::Debug(_) => L2TP_ATTR_DEBUG,
            Self::RecvSeq(_) => L2TP_ATTR_RECV_SEQ,
            Self::SendSeq(_) => L2TP_ATTR_SEND_SEQ,
            Self::LnsMode(_) => L2TP_ATTR_LNS_MODE,
            Self::UsingIpsec(_) => L2TP_ATTR_USING_IPSEC,
            Self::RecvTimeout(_) => L2TP_ATTR_RECV_TIMEOUT,
            Self::Fd(_) => L2TP_ATTR_FD,
            Self::IpSaddr(_) => L2TP_ATTR_IP_SADDR,
            Self::IpDaddr(_) => L2TP_ATTR_IP_DADDR,
            Self::UdpSport(_) => L2TP_ATTR_UDP_SPORT,
            Self::UdpDport(_) => L2TP_ATTR_UDP_DPORT,
            Self::Mtu(_) => L2TP_ATTR_MTU,
            Self::Mru(_) => L2TP_ATTR_MRU,
            Self::Stats(_) => L2TP_ATTR_STATS,
            Self::Ip6Saddr(_) => L2TP_ATTR_IP6_SADDR,
            Self::Ip6Daddr(_) => L2TP_ATTR_IP6_DADDR,
            Self::UdpZeroCsum6Tx => L2TP_ATTR_UDP_ZERO_CSUM6_TX,
            Self::UdpZeroCsum6Rx => L2TP_ATTR_UDP_ZERO_CSUM6_RX,
            Self::Pad => L2TP_ATTR_PAD,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.validate().map_err(decode_to_encode)?;
        match self {
            Self::Offset(value)
            | Self::VlanId(value)
            | Self::UdpSport(value)
            | Self::UdpDport(value)
            | Self::Mtu(value)
            | Self::Mru(value) => append_u16(out, *value),
            Self::PwType(value) => append_u16(out, (*value).into()),
            Self::EncapType(value) => append_u16(out, (*value).into()),
            Self::L2SpecLen(value) => out.push(*value),
            Self::DataSeq(value) => out.push((*value).into()),
            Self::L2SpecType(value) => out.push((*value).into()),
            Self::ProtoVersion(value) => out.push((*value).into()),
            Self::UdpCsum(value) => out.push((*value).into()),
            Self::RecvSeq(value) => out.push((*value).into()),
            Self::SendSeq(value) => out.push((*value).into()),
            Self::LnsMode(value) => out.push((*value).into()),
            Self::UsingIpsec(value) => out.push((*value).into()),
            Self::ConnId(value) => append_u32(out, value.get()),
            Self::PeerConnId(value) => append_u32(out, value.get()),
            Self::SessionId(value) => append_u32(out, value.get()),
            Self::PeerSessionId(value) => append_u32(out, value.get()),
            Self::Debug(value) => append_u32(out, value.bits()),
            Self::RecvTimeout(value) => append_u64(out, *value),
            Self::Fd(value) => append_i32(out, *value),
            Self::IpSaddr(value) | Self::IpDaddr(value) => {
                append_bytes(out, &value.octets());
            }
            Self::Ip6Saddr(value) | Self::Ip6Daddr(value) => {
                append_bytes(out, &value.octets());
            }
            Self::Cookie(cookie) | Self::PeerCookie(cookie) => {
                append_bytes(out, cookie);
            }
            Self::IfName(name) => name.append_to(out),
            Self::Stats(stats) => stats.as_slice().emit_nested(out)?,
            Self::UdpZeroCsum6Tx | Self::UdpZeroCsum6Rx | Self::Pad => (),
            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for L2tpAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            L2TP_ATTR_PW_TYPE => Self::PwType(
                parse_u16(payload)
                    .context("invalid L2TP_ATTR_PW_TYPE")?
                    .into(),
            ),
            L2TP_ATTR_ENCAP_TYPE => Self::EncapType(
                parse_u16(payload)
                    .context("invalid L2TP_ATTR_ENCAP_TYPE")?
                    .into(),
            ),
            L2TP_ATTR_OFFSET => Self::Offset(
                parse_u16(payload).context("invalid L2TP_ATTR_OFFSET")?,
            ),
            L2TP_ATTR_DATA_SEQ => Self::DataSeq(
                parse_u8(payload)
                    .context("invalid L2TP_ATTR_DATA_SEQ")?
                    .into(),
            ),
            L2TP_ATTR_L2SPEC_TYPE => Self::L2SpecType(
                parse_u8(payload)
                    .context("invalid L2TP_ATTR_L2SPEC_TYPE")?
                    .into(),
            ),
            L2TP_ATTR_L2SPEC_LEN => Self::L2SpecLen(
                parse_u8(payload).context("invalid L2TP_ATTR_L2SPEC_LEN")?,
            ),
            L2TP_ATTR_PROTO_VERSION => Self::ProtoVersion(
                parse_u8(payload)
                    .context("invalid L2TP_ATTR_PROTO_VERSION")?
                    .into(),
            ),
            L2TP_ATTR_IFNAME => Self::IfName(
                L2tpIfName::parse(payload)
                    .context("invalid L2TP_ATTR_IFNAME")?,
            ),
            L2TP_ATTR_CONN_ID => Self::ConnId(
                parse_u32(payload)
                    .context("invalid L2TP_ATTR_CONN_ID")?
                    .into(),
            ),
            L2TP_ATTR_PEER_CONN_ID => Self::PeerConnId(
                parse_u32(payload)
                    .context("invalid L2TP_ATTR_PEER_CONN_ID")?
                    .into(),
            ),
            L2TP_ATTR_SESSION_ID => Self::SessionId(
                parse_u32(payload)
                    .context("invalid L2TP_ATTR_SESSION_ID")?
                    .into(),
            ),
            L2TP_ATTR_PEER_SESSION_ID => Self::PeerSessionId(
                parse_u32(payload)
                    .context("invalid L2TP_ATTR_PEER_SESSION_ID")?
                    .into(),
            ),
            L2TP_ATTR_UDP_CSUM => Self::UdpCsum(
                parse_u8(payload)
                    .context("invalid L2TP_ATTR_UDP_CSUM")?
                    .into(),
            ),
            L2TP_ATTR_VLAN_ID => Self::VlanId(
                parse_u16(payload).context("invalid L2TP_ATTR_VLAN_ID")?,
            ),
            L2TP_ATTR_COOKIE => {
                Self::Cookie(parse_cookie(payload, "L2TP_ATTR_COOKIE")?)
            }
            L2TP_ATTR_PEER_COOKIE => Self::PeerCookie(parse_cookie(
                payload,
                "L2TP_ATTR_PEER_COOKIE",
            )?),
            L2TP_ATTR_DEBUG => Self::Debug(
                parse_u32(payload)
                    .context("invalid L2TP_ATTR_DEBUG")?
                    .into(),
            ),
            L2TP_ATTR_RECV_SEQ => Self::RecvSeq(
                parse_u8(payload)
                    .context("invalid L2TP_ATTR_RECV_SEQ")?
                    .into(),
            ),
            L2TP_ATTR_SEND_SEQ => Self::SendSeq(
                parse_u8(payload)
                    .context("invalid L2TP_ATTR_SEND_SEQ")?
                    .into(),
            ),
            L2TP_ATTR_LNS_MODE => Self::LnsMode(
                parse_u8(payload)
                    .context("invalid L2TP_ATTR_LNS_MODE")?
                    .into(),
            ),
            L2TP_ATTR_USING_IPSEC => Self::UsingIpsec(
                parse_u8(payload)
                    .context("invalid L2TP_ATTR_USING_IPSEC")?
                    .into(),
            ),
            L2TP_ATTR_RECV_TIMEOUT => Self::RecvTimeout(
                parse_u64(payload).context("invalid L2TP_ATTR_RECV_TIMEOUT")?,
            ),
            L2TP_ATTR_FD => {
                Self::Fd(parse_i32(payload).context("invalid L2TP_ATTR_FD")?)
            }
            L2TP_ATTR_IP_SADDR => Self::IpSaddr(
                parse_ipv4(payload).context("invalid L2TP_ATTR_IP_SADDR")?,
            ),
            L2TP_ATTR_IP_DADDR => Self::IpDaddr(
                parse_ipv4(payload).context("invalid L2TP_ATTR_IP_DADDR")?,
            ),
            L2TP_ATTR_UDP_SPORT => Self::UdpSport(
                parse_u16(payload).context("invalid L2TP_ATTR_UDP_SPORT")?,
            ),
            L2TP_ATTR_UDP_DPORT => Self::UdpDport(
                parse_u16(payload).context("invalid L2TP_ATTR_UDP_DPORT")?,
            ),
            L2TP_ATTR_MTU => {
                Self::Mtu(parse_u16(payload).context("invalid L2TP_ATTR_MTU")?)
            }
            L2TP_ATTR_MRU => {
                Self::Mru(parse_u16(payload).context("invalid L2TP_ATTR_MRU")?)
            }
            L2TP_ATTR_STATS => Self::Stats(parse_stats(payload)?),
            L2TP_ATTR_IP6_SADDR => Self::Ip6Saddr(
                parse_ipv6(payload).context("invalid L2TP_ATTR_IP6_SADDR")?,
            ),
            L2TP_ATTR_IP6_DADDR => Self::Ip6Daddr(
                parse_ipv6(payload).context("invalid L2TP_ATTR_IP6_DADDR")?,
            ),
            L2TP_ATTR_UDP_ZERO_CSUM6_TX => {
                validate_empty(payload, "L2TP_ATTR_UDP_ZERO_CSUM6_TX")?;
                Self::UdpZeroCsum6Tx
            }
            L2TP_ATTR_UDP_ZERO_CSUM6_RX => {
                validate_empty(payload, "L2TP_ATTR_UDP_ZERO_CSUM6_RX")?;
                Self::UdpZeroCsum6Rx
            }
            L2TP_ATTR_PAD => {
                validate_empty(payload, "L2TP_ATTR_PAD")?;
                Self::Pad
            }
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .context(format!("unknown L2TP NLA type {kind}"))?,
            ),
        })
    }
}

/// A counter of the nested `L2TP_ATTR_STATS` attribute.
///
/// Emitting raw attributes with an invalid known payload or an oversized
/// netlink length fails emission.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum L2tpStatsAttribute {
    TxPackets(u64),
    TxBytes(u64),
    TxErrors(u64),
    RxPackets(u64),
    RxBytes(u64),
    RxSeqDiscards(u64),
    RxOosPackets(u64),
    RxErrors(u64),
    RxCookieDiscards(u64),
    RxInvalid(u64),
    Pad,
    Other(DefaultNla),
}

impl L2tpStatsAttribute {
    fn validate(&self) -> Result<(), DecodeError> {
        if let Self::Other(attr) = self {
            let kind = attr.kind_bare();
            if (1..=L2TP_ATTR_RX_INVALID).contains(&kind) {
                let raw = raw_nla(attr)?;
                Self::parse(&NlaBuffer::new(&raw)?).context(format!(
                    "invalid raw L2TP stats NLA type {kind}"
                ))?;
            }
        }
        Ok(())
    }
}

impl Nla for L2tpStatsAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::TxPackets(_) => L2TP_ATTR_TX_PACKETS,
            Self::TxBytes(_) => L2TP_ATTR_TX_BYTES,
            Self::TxErrors(_) => L2TP_ATTR_TX_ERRORS,
            Self::RxPackets(_) => L2TP_ATTR_RX_PACKETS,
            Self::RxBytes(_) => L2TP_ATTR_RX_BYTES,
            Self::RxSeqDiscards(_) => L2TP_ATTR_RX_SEQ_DISCARDS,
            Self::RxOosPackets(_) => L2TP_ATTR_RX_OOS_PACKETS,
            Self::RxErrors(_) => L2TP_ATTR_RX_ERRORS,
            Self::RxCookieDiscards(_) => L2TP_ATTR_RX_COOKIE_DISCARDS,
            Self::RxInvalid(_) => L2TP_ATTR_RX_INVALID,
            Self::Pad => L2TP_ATTR_STATS_PAD,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.validate().map_err(decode_to_encode)?;
        match self {
            Self::TxPackets(value)
            | Self::TxBytes(value)
            | Self::TxErrors(value)
            | Self::RxPackets(value)
            | Self::RxBytes(value)
            | Self::RxSeqDiscards(value)
            | Self::RxOosPackets(value)
            | Self::RxErrors(value)
            | Self::RxCookieDiscards(value)
            | Self::RxInvalid(value) => append_u64(out, *value),
            Self::Pad => (),
            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for L2tpStatsAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            L2TP_ATTR_TX_PACKETS => Self::TxPackets(
                parse_u64(payload).context("invalid L2TP_ATTR_TX_PACKETS")?,
            ),
            L2TP_ATTR_TX_BYTES => Self::TxBytes(
                parse_u64(payload).context("invalid L2TP_ATTR_TX_BYTES")?,
            ),
            L2TP_ATTR_TX_ERRORS => Self::TxErrors(
                parse_u64(payload).context("invalid L2TP_ATTR_TX_ERRORS")?,
            ),
            L2TP_ATTR_RX_PACKETS => Self::RxPackets(
                parse_u64(payload).context("invalid L2TP_ATTR_RX_PACKETS")?,
            ),
            L2TP_ATTR_RX_BYTES => Self::RxBytes(
                parse_u64(payload).context("invalid L2TP_ATTR_RX_BYTES")?,
            ),
            L2TP_ATTR_RX_SEQ_DISCARDS => Self::RxSeqDiscards(
                parse_u64(payload)
                    .context("invalid L2TP_ATTR_RX_SEQ_DISCARDS")?,
            ),
            L2TP_ATTR_RX_OOS_PACKETS => Self::RxOosPackets(
                parse_u64(payload)
                    .context("invalid L2TP_ATTR_RX_OOS_PACKETS")?,
            ),
            L2TP_ATTR_RX_ERRORS => Self::RxErrors(
                parse_u64(payload).context("invalid L2TP_ATTR_RX_ERRORS")?,
            ),
            L2TP_ATTR_RX_COOKIE_DISCARDS => Self::RxCookieDiscards(
                parse_u64(payload)
                    .context("invalid L2TP_ATTR_RX_COOKIE_DISCARDS")?,
            ),
            L2TP_ATTR_RX_INVALID => Self::RxInvalid(
                parse_u64(payload).context("invalid L2TP_ATTR_RX_INVALID")?,
            ),
            L2TP_ATTR_STATS_PAD => {
                validate_empty(payload, "L2TP_ATTR_STATS_PAD")?;
                Self::Pad
            }
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .context(format!("unknown L2TP stats NLA type {kind}"))?,
            ),
        })
    }
}

fn validate_empty(payload: &[u8], name: &str) -> Result<(), DecodeError> {
    if payload.is_empty() {
        Ok(())
    } else {
        Err(DecodeError::from(format!(
            "{name} must have an empty payload"
        )))
    }
}

// Only called after checking the value length. Write the header explicitly
// so raw attributes with flags are validated without changing those flags.
fn raw_nla(attr: &DefaultNla) -> Result<Vec<u8>, DecodeError> {
    let mut raw = Vec::new();
    attr.emit(&mut raw)
        .map_err(|err| DecodeError::from(err.to_string()))?;
    Ok(raw)
}

fn decode_to_encode(err: DecodeError) -> EncodeError {
    EncodeError::new(
        netlink_packet_core::EncodeErrorKind::InvalidValue,
        err.to_string(),
    )
}

fn parse_cookie(
    payload: &[u8],
    attribute: &str,
) -> Result<Vec<u8>, DecodeError> {
    validate_cookie_len(payload, attribute)?;
    Ok(payload.to_vec())
}

fn validate_cookie_len(
    payload: &[u8],
    attribute: &str,
) -> Result<(), DecodeError> {
    match payload.len() {
        0 | 4 | L2TP_COOKIE_MAX_LEN => Ok(()),
        len => Err(DecodeError::from(format!(
            "{attribute} has invalid length {len}: must be 0, 4 or 8 bytes"
        ))),
    }
}

fn parse_stats(payload: &[u8]) -> Result<Vec<L2tpStatsAttribute>, DecodeError> {
    let mut stats = Vec::new();
    for nla in NlasIterator::new(payload)? {
        stats.push(
            L2tpStatsAttribute::parse(&nla)
                .context("failed to parse L2TP stats attributes")?,
        );
    }
    Ok(stats)
}

fn parse_ipv4(payload: &[u8]) -> Result<Ipv4Addr, DecodeError> {
    let octets: [u8; 4] =
        payload
            .try_into()
            .map_err(|e: std::array::TryFromSliceError| {
                DecodeError::from(e.to_string())
            })?;
    Ok(Ipv4Addr::from(octets))
}

fn parse_ipv6(payload: &[u8]) -> Result<Ipv6Addr, DecodeError> {
    let octets: [u8; 16] =
        payload
            .try_into()
            .map_err(|e: std::array::TryFromSliceError| {
                DecodeError::from(e.to_string())
            })?;
    Ok(Ipv6Addr::from(octets))
}
