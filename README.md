# netlink-packet-l2tp

L2TP generic netlink and socket address definitions for the
[rust-netlink](https://github.com/rust-netlink) project.

This crate parses and emits the netlink payload of the `l2tp` generic
netlink family and the L2TP-over-IP socket address structures from
`include/uapi/linux/l2tp.h` in the Linux kernel. To talk to the kernel, use
the [`nl-l2tp`](https://crates.io/crates/nl-l2tp) crate, or the
[`l2tp`](https://crates.io/crates/l2tp) crate, a high-level facade over this
one that manages L2TP tunnels and sessions without exposing netlink messages.

```rust,no_run
use netlink_packet_l2tp::{
    L2tpAttribute, L2tpCmd, L2tpEncapType, L2tpMessage,
    L2tpPeerTunnelId, L2tpProtoVersion, L2tpTunnelId,
};

let mut message = L2tpMessage::new(L2tpCmd::TunnelCreate);
message.attributes = vec![
    L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
    L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
    L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
    L2tpAttribute::EncapType(L2tpEncapType::Udp),
];
```

## Typed attribute values

Known wire values use named Rust types such as `L2tpProtoVersion::V3`,
`L2tpSeqMode::All`, `L2tpDebugFlags::Control`, and `L2tpUdpCsum::Enabled`.
Each enum has an `Other` variant, and `L2tpDebugFlags` retains unknown
bits, so unrecognized values survive a parse/emit round trip.

Tunnel and session identifiers use `L2tpTunnelId`, `L2tpPeerTunnelId`,
`L2tpSessionId`, and `L2tpPeerSessionId` so local and peer IDs cannot be
swapped by position.

Cookies use the role-specific `L2tpCookie` and `L2tpPeerCookie` types.
Each accepts only the protocol-defined lengths of 0, 4, or 8 bytes and
preserves the local and peer roles at compile time.

## L2TP socket addresses

The UAPI socket addresses `struct sockaddr_l2tpip` and
`struct sockaddr_l2tpip6` are exposed as `L2tpSockaddrIp` and
`L2tpSockaddrIp6`. They store addresses and `L2tpTunnelId` values as Rust
types, with `flowinfo` and `scope_id` in host byte order for IPv6.

Both types implement `Emitable`, `Parseable<[u8]>`, and `TryFrom<&[u8]>`.
Their packed wire encodings use native byte order for the address family,
scope ID, and connection ID, network byte order for `flowinfo`, and exact
lengths of 16 and 32 bytes. The unused port field and IPv4 padding are
ignored when parsing and emitted as zero.

A socket address's `conn_id` carries whichever tunnel ID the bind or connect
operation needs, so it uses `L2tpTunnelId`; `L2tpPeerTunnelId` converts into
that type explicitly.

## Interface names

`L2tpAttribute::IfName` holds an `L2tpIfName`, stored like the kernel's
`char[IFNAMSIZ]`: up to 15 bytes followed by NUL padding. Linux interface names
are bytes, so names that are not valid UTF-8 are supported; use `as_bytes()`,
`to_str()` or `to_string_lossy()` to read one.

Create names with `L2tpIfName::new` (bytes), `from_str_ref` (anything
implementing `AsRef<str>`), `from_string` (anything implementing
`Into<String>`), `TryFrom` or `str::parse`, or with `L2tpAttribute::if_name`.
Every `L2tpIfName` satisfies the rules the kernel enforces: 1 to 15 bytes, not
`.` or `..`, and free of NUL, `/`, `:` and whitespace bytes, as checked by
`dev_valid_name()`. The kernel's `isspace()` also matches byte 0xa0, so names
containing characters such as `à` (UTF-8 `0xc3 0xa0`) are rejected too.

When parsing, the payload must fit `IFNAMSIZ` (16 bytes) including one
trailing NUL, as the kernel's netlink policy requires, and the name is the
part of it before the first NUL, as the kernel reads it. Unterminated names
are accepted for compatibility.

## Validation and unchecked values

Create cookies with `L2tpCookie::new` or `L2tpPeerCookie::new` (or their
`TryFrom` implementations), or with `L2tpAttribute::cookie` and
`L2tpAttribute::peer_cookie`. These constructors return an error for cookies
whose length is neither 0, 4, nor 8 bytes. The distinct cookie types keep
local and peer cookies from being swapped accidentally.

Known types supplied through `Other` are still checked during emission, which
returns `EncodeError` for invalid input. Their raw NLA flag bits are preserved
when emitting, matching `netlink-packet-route`.
Attributes must fit the 16-bit netlink length field, including their four-byte
header; statistics containers must also fit after accounting for the alignment
of their children. Oversized attributes fail emission rather than truncating
the length field.

The `Emitable` and `Nla` trait methods are fallible and transactional. On
error, the destination buffer is unchanged, including when
`L2tpMessage::emit` fails. Use the checked constructors for user-provided
values and propagate the error returned by emission.

Parsing rejects malformed attribute headers, invalid interface names,
nonempty flag or padding payloads, and cookies of lengths other than 0, 4,
or 8. `L2tpMessage::parse_with_param` also rejects generic-netlink versions
other than the kernel family version 1. Unknown attributes and enum values
remain supported; validation does not impose command-specific kernel policy
or check whether a socket file descriptor is open.

License: MIT
