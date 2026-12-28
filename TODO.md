# TODO

Open decisions found while cross-checking the crate against
`include/uapi/linux/l2tp.h` and `net/l2tp/l2tp_netlink.c` and while
aligning the public API with `netlink-packet-route`. These items change
the public API, require a compatibility policy choice, or need additional
kernel environments for capture coverage.

## Public API design

- [x] Replace `L2tpAttribute::L2SpecType(u8)` with
  `L2tpL2SpecType::{None, Default, Other(u8)}`. The kernel defines
  `enum l2tp_l2spec_type` and rejects values other than 0 and 1; `Other`
  preserves unknown values during parsing and emission.
- [x] Model `L2tpAttribute::DataSeq(u8)` as
  `L2tpSeqMode::{None, Ip, All, Other(u8)}`. The UAPI comment says `u16`,
  but the runtime netlink policy is `NLA_U8`, so the wire width remains
  one byte and unknown values are preserved.
- [x] Model `L2tpAttribute::Debug(u32)` as `L2tpDebugFlags` for the
  `L2TP_MSG_*` bits, preserving unknown bits for wire compatibility.
- [x] Replace `Cookie(Vec<u8>)` and `PeerCookie(Vec<u8>)` with validated
  role-specific `L2tpCookie` and `L2tpPeerCookie` types. A shared type
  could not prevent local and peer cookies from being swapped; these types
  enforce both the role and the 0, 4, or 8-byte length.
- [x] Replace the raw `u8` payloads of `UdpCsum`, `RecvSeq`, `SendSeq`,
  `LnsMode`, and `UsingIpsec` with semantic wrapper types. Each type
  preserves noncanonical values through `Other`; `UdpCsum` documents that
  tunnel creation treats attribute presence as enabling checksums.
- [x] Model `ProtoVersion(u8)` as `L2tpProtoVersion::{V2, V3, Other(u8)}`.
  The kernel stores the raw byte without validating it first, so `Other`
  preserves future values losslessly.
- [x] Add dedicated `L2tpTunnelId`, `L2tpPeerTunnelId`, `L2tpSessionId`,
  and `L2tpPeerSessionId` types to prevent mixing the four `u32`
  identifiers by position.
- [x] Make `L2tpMessage::parse_with_param()` reject a generic-netlink
  header version other than 1. Kernel replies always use family version
  1 even though request dispatch itself does not check the version.
- [x] Expose `struct sockaddr_l2tpip` and `struct sockaddr_l2tpip6` as
  non-exhaustive `L2tpSockaddrIp` and `L2tpSockaddrIp6`. Private packed
  `zerocopy` buffers preserve the exact UAPI layout with explicit native
  and network byte order, while parsing validates the length and address
  family.
- [x] Mark `L2tpMessage` as non-exhaustive and construct it through
  `L2tpMessage::new()` plus its public fields.
- [x] Limit `L2tpDebugFlags::all()` to named kernel flags while preserving
  unknown bits through `from_bits_retain()`.
- [x] Add `Default` implementations for `L2tpCmd`, `L2tpMessage`, and value
  enums whose kernel zero value is a named variant.
- [x] Add an external-crate public API integration test covering the
  constructors and exported types.

## API alignment decisions

- [ ] Decide whether emission-validation constructors (`L2tpIfName::new`,
  `L2tpCookie::new`, `L2tpPeerCookie::new`, and the `L2tpAttribute`
  convenience constructors) should return `EncodeError` like
  `netlink-packet-route`'s `LinkPhysId::new`, or keep returning
  `DecodeError` like `WireguardIfName::new`.
- [ ] Decide whether to rename `L2tpAttribute::ConnId` / `PeerConnId` to
  `TunnelId` / `PeerTunnelId` to match `L2tpTunnelId` /
  `L2tpPeerTunnelId`, or rename the newtypes to match the existing
  attribute names.
- [x] Preserve raw NLA flag bits on known attribute types supplied through
  `Other(DefaultNla)`, matching `netlink-packet-route`. Matching and
  validation use `kind_bare()` while emission keeps the original flags.

## Downstream integration

- [ ] Update `nl-l2tp` to use the typed attributes, identifier and cookie
  types, and semantic feature switches introduced above.

## Validation policy

- [x] Keep cookie lengths 1 through 7 invalid. `L2tpCookie` and
  `L2tpPeerCookie` accept only the UAPI-documented 0, 4, or 8 bytes even
  though the kernel policy also accepts other lengths up to 8.
- [x] Keep accepting unterminated `L2tpIfName` payloads shorter than
  `IFNAMSIZ`, matching `netlink-packet-core::parse_string` and
  `netlink-packet-route`. The kernel `NLA_NUL_STRING` policy requires a
  terminating NUL, but rejecting these payloads would break earlier crate
  releases and other userspace producers.
- [x] Do not enforce command-specific required attributes, duplicate
  attributes, or attribute combinations such as IPv4 versus IPv6 source
  and destination pairs in this low-level packet crate.

## Kernel capture coverage

- [ ] Add nlmon captures for `L2TP_CMD_TUNNEL_MODIFY`, session modify
  sequence flags, unicast tunnel/session get requests, an IPv4
  IP-encapsulated tunnel, and sessions with nonzero statistics.
- [ ] Capture `L2TP_ATTR_PAD` and `L2TP_ATTR_STATS_PAD` behavior on a
  32-bit kernel, where `nla_put_64bit()` may insert alignment attributes
  before `RECV_TIMEOUT` and nested statistics.
- [ ] Add captures for a managed tunnel using `L2TP_ATTR_FD` and an XFRM
  backed session using `L2TP_ATTR_USING_IPSEC`. Neither is exposed by
  current `iproute2`, so generating them requires raw netlink requests.
- [ ] Run the portable test suite under QEMU on a big-endian target. The
  little-endian nlmon fixtures are gated, and native-endian payload
  coverage cross-compiles for `s390x-unknown-linux-gnu`, but is not yet
  executed there.
