// SPDX-License-Identifier: Apache-2.0
//! The multiformats wire form of a [`Multisig`](crate::Multisig)
//!
//! The outer wire of a `Multisig` is the multiformats form of the crate:
//! the sigil, the signature codec, the length-prefixed message, the count
//! and varuint codes of the attributes, and each attribute as the
//! length-prefixed bytes of its value. On the wire, a payload attribute
//! carries the sigil, size, and body bytes of its payload form; in memory
//! and in this form the body alone is what the attribute helpers write.
//!
//! The conversions of the type carry the bytes: [`From<&Multisig> for
//! Vec<u8>`] and [`TryDecodeFrom`](multi_trait::TryDecodeFrom) write and
//! read the wrapped attributes, and the binary serde form of the
//! `multiformats` build goes through them.

/// The multiformats wire bytes of a `Multisig`, exactly as the binary serde
/// form writes them
#[cfg(feature = "serde")]
use crate::Multisig;

#[cfg(feature = "serde")]
pub(crate) fn to_wire(value: &Multisig) -> Vec<u8> {
    value.into()
}

/// The `Multisig` of one multiformats byte string, exactly as the binary
/// serde form reads it
///
/// # Errors
///
/// Returns the errors of [`TryDecodeFrom`](multi_trait::TryDecodeFrom): a
/// missing or foreign sigil, an attribute that does not decode, a payload
/// attribute that carries neither of its two wrapper forms, and the size
/// caps of the crate.
#[cfg(feature = "serde")]
pub(crate) fn from_wire(bytes: &[u8]) -> Result<Multisig, crate::Error> {
    Multisig::try_from(bytes)
}
