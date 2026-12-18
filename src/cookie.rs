// SPDX-License-Identifier: MIT

use netlink_packet_core::DecodeError;

const MAX_COOKIE_LEN: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum CookieBytes {
    #[default]
    Empty,
    Four([u8; 4]),
    Eight([u8; 8]),
}

impl CookieBytes {
    fn new(bytes: &[u8]) -> Result<Self, DecodeError> {
        match bytes.len() {
            0 => Ok(Self::Empty),
            4 => {
                let mut value = [0; 4];
                value.copy_from_slice(bytes);
                Ok(Self::Four(value))
            }
            MAX_COOKIE_LEN => {
                let mut value = [0; MAX_COOKIE_LEN];
                value.copy_from_slice(bytes);
                Ok(Self::Eight(value))
            }
            len => Err(DecodeError::from(format!(
                "invalid L2TP cookie length {len}: must be 0, 4 or 8 bytes"
            ))),
        }
    }

    const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Empty => &[],
            Self::Four(value) => value,
            Self::Eight(value) => value,
        }
    }

    const fn len(&self) -> usize {
        self.as_bytes().len()
    }

    const fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }
}

macro_rules! cookie_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
        pub struct $name(CookieBytes);

        impl $name {
            /// Maximum cookie length in bytes.
            pub const MAX_LEN: usize = MAX_COOKIE_LEN;

            /// Create a cookie from 0, 4, or 8 bytes.
            pub fn new(bytes: impl AsRef<[u8]>) -> Result<Self, DecodeError> {
                Ok(Self(CookieBytes::new(bytes.as_ref())?))
            }

            /// Create an empty cookie.
            pub const fn empty() -> Self {
                Self(CookieBytes::Empty)
            }

            /// Return the cookie bytes.
            pub const fn as_bytes(&self) -> &[u8] {
                self.0.as_bytes()
            }

            /// Return the cookie length in bytes.
            pub const fn len(&self) -> usize {
                self.0.len()
            }

            /// Return whether the cookie is empty.
            pub const fn is_empty(&self) -> bool {
                self.0.is_empty()
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                self.as_bytes()
            }
        }

        impl TryFrom<&[u8]> for $name {
            type Error = DecodeError;

            fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
                Self::new(bytes)
            }
        }

        impl TryFrom<Vec<u8>> for $name {
            type Error = DecodeError;

            fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
                Self::new(bytes)
            }
        }

        impl From<[u8; 0]> for $name {
            fn from(_: [u8; 0]) -> Self {
                Self::empty()
            }
        }

        impl From<[u8; 4]> for $name {
            fn from(bytes: [u8; 4]) -> Self {
                Self(CookieBytes::Four(bytes))
            }
        }

        impl From<[u8; 8]> for $name {
            fn from(bytes: [u8; 8]) -> Self {
                Self(CookieBytes::Eight(bytes))
            }
        }

        impl From<$name> for Vec<u8> {
            fn from(cookie: $name) -> Self {
                cookie.as_bytes().to_vec()
            }
        }
    };
}

cookie_type! {
    /// Local session cookie, `L2TP_ATTR_COOKIE` of the kernel.
    ///
    /// The L2TP protocol defines cookies of 0, 4, or 8 bytes; values of
    /// any other length cannot be constructed.
    L2tpCookie
}

cookie_type! {
    /// Peer session cookie, `L2TP_ATTR_PEER_COOKIE` of the kernel.
    ///
    /// The L2TP protocol defines cookies of 0, 4, or 8 bytes; values of
    /// any other length cannot be constructed.
    L2tpPeerCookie
}
