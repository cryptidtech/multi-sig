// SPDX-License-Identifier: Apache-2.0
//! # multi-sig
//!
//! Self-describing digital signature implementation following the multisig specification.
//!
//! ## Overview
//!
//! This crate provides multisig functionality for creating and managing
//! self-describing digital signatures. A [`Multisig`] holds the signature
//! codec, an optional in-band message, and a set of attributes; views give
//! typed, per-scheme access to them. Signing and verifying live in the
//! companion `multi-key` crate.
//!
//! ## Supported Signature Schemes
//!
//! - **Classical:** Ed25519, secp256k1, NIST P-256/P-384/P-521, RSA-SHA256,
//!   BLS12-381 G1/G2
//! - **Post-quantum:** ML-DSA, FN-DSA, MAYO, SLH-DSA
//! - **Hash-based:** Lamport, Merkle-tree Lamport, XMSS
//! - **Hybrid:** Ed25519 or BLS12-381 G1 combined with a post-quantum scheme
//! - **Threshold:** BLS12-381, Lamport, and Merkle-Lamport signature shares
//!
//! [`SIG_CODECS`] and [`SIG_SHARE_CODECS`] list the codecs compiled in.
//!
//! ## Quick Start
//!
//! ### Creating a Signature
//!
//! ```rust
//! use multi_sig::Builder;
//! use multi_codec::Codec;
//!
//! // Wrap a 64-byte Ed25519 signature
//! let sig_data = vec![0u8; 64];
//! let multisig = Builder::new(Codec::EddsaMsig)
//!     .with_signature_bytes(&sig_data)
//!     .try_build()
//!     .unwrap();
//! ```
//!
//! ### Encoding and Decoding
//!
//! ```rust
//! use multi_sig::{Builder, Multisig};
//! use multi_codec::Codec;
//!
//! let sig_data = vec![0u8; 64];
//! let ms1 = Builder::new(Codec::EddsaMsig)
//!     .with_signature_bytes(&sig_data)
//!     .try_build()
//!     .unwrap();
//!
//! // Encode to bytes; encoding by reference does not clone the multisig
//! let bytes: Vec<u8> = (&ms1).into();
//!
//! // Decode from bytes
//! let ms2 = Multisig::try_from(bytes.as_ref()).unwrap();
//! assert_eq!(ms1, ms2);
//! ```
//!
//! ## Algorithm Policy
//!
//! The decoders of the crate accept a body in every signature codec the
//! codec table knows: the crate carries no global algorithm policy, because
//! the policy belongs to the verifier that runs it. The feature gates
//! (`pqc`, `fips`, `deprecated`, `legacy_chacha20_fallback`) change which
//! codecs compile in; they do not change which codecs a decode accepts. A
//! consumer that must restrict the signature codecs it accepts decodes
//! under an explicit allow-list with
//! [`Multisig::try_decode_allowed`](Multisig::try_decode_allowed), which
//! rejects every signing codec outside its list with
//! `Error::UnsupportedAlgorithm`.
//!
//! ## Signature Canonical Form
//!
//! The crate carries no signature length check and no canonical-form check:
//! the signature bytes an attribute carries reach the scheme views
//! verbatim. The consumer of a signature enforces the canonical form of the
//! scheme before it trusts a value; the scheme documentation of `multi-key`
//! states the canonical form per codec.
//!
//! ## Generated-Code Exception
//!
//! The generated VBARE modules (the `generated` module that the build
//! script writes from the schema folders, re-exported as
//! `multisig_v1` and friends) keep `#[allow(missing_docs, unsafe_code,
//! clippy::all, clippy::pedantic, clippy::nursery)]`: they carry no item
//! documents, clippy flags parts of them, and the `Wire` impls of the
//! `vbare` runtime are unsafe. The allow list is scoped to that one
//! module: the crate root additionally carries
//! `#![cfg_attr(not(feature = "vbare"), forbid(unsafe_code))]`, so the
//! default build forbids unsafe code outright, and the `vbare` build
//! keeps `unsafe_code` denied everywhere outside that allowance.
//!

//! ### Creating Views
//!
//! Views give type-safe access to the parts of a `Multisig`. Build them with
//! [`ViewBuilder`], which selects a view kind fluently and dispatches
//! built-in views by codec. See `views::builder` for local-codec factories
//! for custom signature schemes.
//!
//! ```rust
//! use multi_sig::prelude::*;
//!
//! let sig_data = vec![0u8; 64];
//! let ms = Builder::new(Codec::EddsaMsig)
//!     .with_signature_bytes(&sig_data)
//!     .try_build()
//!     .unwrap();
//!
//! // a data view reads the signature bytes. The example dispatches the
//! // Ed25519 scheme; under the `pqc` profile the classical schemes are
//! // rejected, so the views build only without it.
//! # #[cfg(not(feature = "pqc"))] {
//! let data = ViewBuilder::new(&ms).data().build().unwrap();
//! assert_eq!(data.sig_bytes().unwrap(), sig_data);
//!
//! // an attributes view reads the payload encoding and the scheme
//! let attrs = ViewBuilder::new(&ms).attr().build().unwrap();
//! assert_eq!(attrs.scheme().unwrap(), 0);
//! # }
//! ```
//!
//! ## Features
//!
//! Each crypto dependency sits behind its own feature, all enabled by
//! default. With `default-features = false` the crate provides only the
//! [`Multisig`] type, its attributes, the view traits, and the
//! [`ViewBuilder`], with no cryptographic crates.
//!
//! - **`bls12-381`** (default): BLS12-381 signature and share views, share
//!   combining, and the `Builder::new_from_bls_*` constructors (`blsful`)
//! - **`chacha20`** (default): ChaCha20-Poly1305 encryption of threshold
//!   metadata for the partial and fully confidential disclosure modes;
//!   without it those modes return `SharesError::MetaEncryption`
//! - **`lamport`** (default): Lamport and Merkle-Lamport signature views
//! - **`xmss`** (default): XMSS signature views
//! - **`pqc`** (no): The post-quantum build profile: view dispatch and the
//!   `SIG_CODECS`/`SIG_SHARE_CODECS` lists carry only the post-quantum
//!   schemes and the 384/512-bit hash-based families; the classical schemes,
//!   every classical+PQ hybrid, and the sub-384-bit rows reject with
//!   `UnsupportedCodec`. The profile forwards to the `pqc` feature of
//!   `multi-hash`.
//! - **`serde`** (default): Enables serde serialization support
//!
//! ## Thread Safety
//!
//! Most types are `Send + Sync`. A [`ViewBuilder`] is `Send + Sync` when its
//! registered factories are. The returned view trait objects carry no
//! `Send`/`Sync` supertrait.

// The `vbare` runtime needs the `unsafe impl` of the `Wire` trait in the
// generated schema modules, so a full `forbid` cannot compile on that
// feature. The default build forbids unsafe code outright; the `vbare`
// build keeps the manifest `deny` and its one generated allowance at
// `serde::vbare::generated`.
#![cfg_attr(not(feature = "vbare"), forbid(unsafe_code))]

/// Errors produced by this library
pub mod error;
pub use error::Error;

/// Attribute Ids
pub mod attrid;
pub use attrid::AttrId;

/// Multisig implementation
pub mod ms;
pub use ms::{
    Builder, EncodedMultisig, MAX_ATTRIBUTES, MAX_DECODED_SIZE, Multisig, SIG_CODECS,
    SIG_SHARE_CODECS,
};

/// Type-safe wrappers for signature components
pub mod types;
pub use types::{SignatureBytes, SignatureScheme};

/// Views on the multisig
pub mod views;
pub use views::threshold_meta_aad;
pub use views::{
    AttrView, ConvView, DataView, MAX_THRESHOLD_PARTICIPANTS, ThresholdAttrView,
    ThresholdDisclosure, ThresholdDisclosureView, ThresholdMetaCipher, ThresholdMetadata,
    ThresholdView,
};
#[cfg(feature = "chacha20")]
pub use views::{decrypt_threshold_meta, encrypt_threshold_meta, generate_meta_key};

/// Builder-pattern view creation
pub use views::builder::{
    AttrKind, ConvKind, DataKind, DisclosureKind, LocalAttrFn, LocalConvFn, LocalDataFn,
    LocalDisclosureFn, LocalThresholdAttrFn, LocalThresholdFn, ThresholdAttrKind, ThresholdKind,
    Unselected, ViewBuilder, ViewKind,
};

/// The multiformats and VBARE wire forms of the attribute payload values
pub(crate) mod payload;

/// Merkle-tree Lamport signature view
#[cfg(feature = "lamport")]
pub use views::lamport_merkle;

/// The wire forms and the serde traits of the signature values and payload
/// values
pub mod serde;

/// Commonly used items
///
/// ```
/// use multi_sig::prelude::*;
///
/// let sig_data = vec![0u8; 64];
/// let ms = Builder::new(Codec::EddsaMsig)
///     .with_signature_bytes(&sig_data)
///     .try_build()
///     .unwrap();
/// ```
pub mod prelude {
    pub use super::*;
    /// re-exports
    pub use multi_base::Base;
    pub use multi_codec::Codec;
    pub use multi_util::BaseEncoded;
}
