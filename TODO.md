# TODO

Open decisions found while cross-checking the crate against
`include/uapi/linux/l2tp.h` and `net/l2tp/l2tp_netlink.c`. These items
change the public API, require a compatibility policy choice, or need
additional kernel environments for capture coverage.

## Public API design

- [ ] Decide whether to replace `L2tpAttribute::L2SpecType(u8)` with
  `L2tpL2SpecType::{None, Default, Other(u8)}`. The kernel defines
  `enum l2tp_l2spec_type` and rejects values other than 0 and 1. This
  would match `L2tpPwType` and `L2tpEncapType`, but changes the public API
  and requires a coordinated `nl-l2tp` update.
- [ ] Decide whether to model `L2tpAttribute::DataSeq(u8)` as
  `L2tpSeqMode::{None, Ip, All, Other(u8)}`. The UAPI comment says `u16`,
  but the runtime netlink policy is `NLA_U8`, so the current wire width
  must remain unchanged.
- [ ] Decide whether to model `L2tpAttribute::Debug(u32)` as a bitflags
  type for `L2TP_MSG_*`, preserving unknown bits for wire compatibility.
- [ ] Wrap `Cookie(Vec<u8>)` and `PeerCookie(Vec<u8>)` in a validated
  shared `L2tpCookie` type so invalid lengths cannot be constructed and
  the two roles cannot be swapped. This is a breaking change for
  `nl-l2tp`, which currently exposes `Option<Vec<u8>>`.
- [ ] Decide whether `UdpCsum`, `RecvSeq`, `SendSeq`, `LnsMode`, and
  `UsingIpsec` should use semantic wrapper types instead of raw `u8`.
  `UdpCsum` is especially subtle: tunnel creation treats presence as a
  flag, while dump replies carry a 0 or 1 value. Any wrapper must preserve
  noncanonical values if parse and emit must remain lossless.
- [ ] Decide whether `ProtoVersion(u8)` should become a v2/v3 enum. The
  kernel stores the raw byte without validating it first.
- [ ] Consider dedicated tunnel and session ID types to prevent mixing the
  four `u32` identifiers by position, accepting that this is a broad API
  break for callers.
- [ ] Decide whether `L2tpMessage::parse_with_param()` should reject a
  generic-netlink header version other than 1. The kernel currently
  ignores the version during dispatch.
- [ ] Decide whether this crate should also expose
  `struct sockaddr_l2tpip` and `struct sockaddr_l2tpip6` from the same
  UAPI header. If added, parse and emit them as packed `zerocopy` structs
  with explicit native and network byte order. The current netlink
  attributes contain only `in_addr` and `in6_addr` byte arrays, so they do
  not need `zerocopy`.

## Validation policy

- [ ] Decide whether cookie lengths 1 through 7 should stay invalid. The
  UAPI documents only 0, 4, or 8 bytes, but the kernel policy accepts any
  length up to 8 and a raw request can create a session that kernel dumps
  this crate then rejects.
- [ ] Decide whether `L2tpIfName::parse()` should continue accepting
  unterminated strings for compatibility with earlier crate releases. The
  kernel `NLA_NUL_STRING` policy requires a terminating NUL within
  `IFNAMSIZ`.
- [ ] Decide whether this low-level packet crate should enforce
  command-specific required attributes, duplicate attributes, or
  combinations such as IPv4 versus IPv6 source and destination pairs.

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
