// SPDX-License-Identifier: MIT

// Work around a rustc false positive in zerocopy-derived packed structs.
#![allow(uncommon_codepoints)]

//! The `netlink-packet-l2tp` crate parses and emits generic netlink packets
//! of the L2TP family and L2TP-over-IP socket address structures. The goal
//! of this crate is saving crate users from reading the kernel code.
//!
//! The L2TP generic netlink family is defined in
//! `include/uapi/linux/l2tp.h` of the Linux kernel.
//!
//! This crate only defines the packets. To talk to the kernel, use the
//! [`nl-l2tp`](https://crates.io/crates/nl-l2tp) crate, or the
//! [`l2tp`](https://crates.io/crates/l2tp) crate, a high-level facade over
//! this one that manages L2TP tunnels and sessions without exposing netlink
//! messages.
//!
//! ```no_run
//! use netlink_packet_l2tp::{
//!     L2tpAttribute, L2tpCmd, L2tpEncapType, L2tpMessage,
//!     L2tpPeerTunnelId, L2tpProtoVersion, L2tpTunnelId,
//! };
//!
//! let message = L2tpMessage {
//!     cmd: L2tpCmd::TunnelCreate,
//!     attributes: vec![
//!         L2tpAttribute::ConnId(L2tpTunnelId::new(1000)),
//!         L2tpAttribute::PeerConnId(L2tpPeerTunnelId::new(2000)),
//!         L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
//!         L2tpAttribute::EncapType(L2tpEncapType::Udp),
//!     ],
//! };
//! ```

mod attribute;
mod cookie;
mod id;
mod ifname;
mod message;
mod sockaddr;
#[cfg(test)]
mod test;

pub use attribute::{
    L2tpAttribute, L2tpDebugFlags, L2tpEncapType, L2tpL2SpecType, L2tpLnsMode,
    L2tpProtoVersion, L2tpPwType, L2tpRecvSeq, L2tpSendSeq, L2tpSeqMode,
    L2tpStatsAttribute, L2tpUdpCsum, L2tpUsingIpsec,
};
pub use cookie::{L2tpCookie, L2tpPeerCookie};
pub use id::{
    L2tpPeerSessionId, L2tpPeerTunnelId, L2tpSessionId, L2tpTunnelId,
};
pub use ifname::L2tpIfName;
pub use message::{L2tpCmd, L2tpMessage};
pub use sockaddr::{L2tpSockaddrIp, L2tpSockaddrIp6};
