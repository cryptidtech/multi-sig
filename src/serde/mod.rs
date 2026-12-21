// SPDX-License-Identifier: Apache-2.0
//! The wire forms and the serde traits of [`crate::Multisig`] and the
//! threshold payload values
//!
//! Each wire form lives in its own module, behind its own feature:
//!
//! - `multiformats` (the `multiformats` feature): the multiformats outer
//!   wire of a [`Multisig`](crate::Multisig), and with it the sigil, size,
//!   and body wrappers of the payload attributes.
//! - `vbare` (the `vbare` feature): the sealed VBARE outer wire of a
//!   `Multisig` and of the payload values, with their `seal` and `open`.
//!
//! A build with `multiformats` and `vbare` together carries both wire
//! forms, but it carries no `serde` form: the `Serialize` and `Deserialize`
//! impls (the `serde` feature) need exactly one wire form, so a build with
//! `serde` and neither or both of `multiformats` and `vbare` does not
//! compile.
//!
//! Binary formats carry the bytes of the one wire form that the build
//! enables, and human-readable formats carry the name-readable struct of
//! the type. The `Multisig` attribute values are opaque byte strings in
//! every form, so the payload wrappers appear only in the outer wire forms
//! of the crate.

#[cfg(all(
    feature = "serde",
    not(any(feature = "multiformats", feature = "vbare"))
))]
compile_error!(
    "the `serde` feature needs one wire form: enable the `multiformats` or the `vbare` feature"
);

#[cfg(all(feature = "serde", feature = "multiformats", feature = "vbare"))]
compile_error!(
    "the `serde` feature takes one wire form: enable the `multiformats` or the `vbare` feature, not both"
);

/// The multiformats wire forms
#[cfg(feature = "multiformats")]
pub mod multiformats;

/// The sealed VBARE wire forms
#[cfg(feature = "vbare")]
pub mod vbare;

/// The one wire form of the binary serde form
#[cfg(all(feature = "serde", feature = "multiformats", not(feature = "vbare")))]
use self::multiformats as wire;

/// The one wire form of the binary serde form
#[cfg(all(feature = "serde", feature = "vbare", not(feature = "multiformats")))]
use self::vbare as wire;

#[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
mod de;

#[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
mod ser;
