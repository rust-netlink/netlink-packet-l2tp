// SPDX-License-Identifier: MIT

use std::fmt;

macro_rules! id_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(
            Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord,
        )]
        #[repr(transparent)]
        pub struct $name(u32);

        impl $name {
            /// Create an identifier from its wire value.
            pub const fn new(value: u32) -> Self {
                Self(value)
            }

            /// Return the identifier as its wire value.
            pub const fn get(self) -> u32 {
                self.0
            }
        }

        impl From<u32> for $name {
            fn from(value: u32) -> Self {
                Self::new(value)
            }
        }

        impl From<$name> for u32 {
            fn from(value: $name) -> Self {
                value.get()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

id_type! {
    /// An L2TP tunnel identifier, used by the local `L2TP_ATTR_CONN_ID`
    /// attribute and by L2TP socket addresses.
    L2tpTunnelId
}

id_type! {
    /// Peer L2TP tunnel identifier, `L2TP_ATTR_PEER_CONN_ID` of the kernel.
    L2tpPeerTunnelId
}

id_type! {
    /// Local L2TP session identifier, `L2TP_ATTR_SESSION_ID` of the kernel.
    L2tpSessionId
}

id_type! {
    /// Peer L2TP session identifier, `L2TP_ATTR_PEER_SESSION_ID` of the
    /// kernel.
    L2tpPeerSessionId
}

impl From<L2tpPeerTunnelId> for L2tpTunnelId {
    fn from(value: L2tpPeerTunnelId) -> Self {
        Self::new(value.get())
    }
}
