// SPDX-License-Identifier: Apache-2.0
//! The sealed VBARE wire forms of [`crate::Multisig`] and the payload
//! values
//!
//! Present only with the `vbare` feature. One sealed message is the schema
//! version as a little-endian `u16` of two bytes, and then the BARE body
//! that the schema of [`generated`] writes for the value. Every schema sits
//! at `v1.bare` alone, so one header carries the forms.
//!
//! On a `Multisig` the payload attributes stay sealed inside the sealed
//! message: the body of the `multisig` schema holds the attribute values,
//! and a payload body carries the schema version header and the body of its
//! own schema. The share collection of the `ThresholdData` attribute is the
//! exception: its attribute body rides the unpacked form of the
//! multiformats form inside the sealed message, and the sealed message of
//! the share map is the standalone [`seal`](VbareValue::seal) and
//! [`open`](VbareValue::open) of the value. In the one-form build (`vbare`
//! without `multiformats`) the
//! outer wire of [`crate::Multisig::try_decode_from`] and of the AEAD
//! plaintext carries the same sealed bytes, so one sealed message matches
//! the attribute of the outer form.
//!
//! The [`VbareValue`] trait gives the values their sealed forms:
//! [`seal`](VbareValue::seal) writes the bytes of [`SCHEMA_VERSION`] and
//! the body, and [`open`](VbareValue::open) reads them back.
//!
//! # Examples
//!
//! Sealing a threshold metadata value of `t = 2`, `n = 3`: the body carries
//! the presence byte and varuint of each field.
//!
//! ```
//! use multi_sig::{ThresholdDisclosure, ThresholdMetadata};
//! use multi_util::serde::vbare::VbareValue;
//!
//! let meta = ThresholdMetadata::new(2, 3);
//! let sealed = meta.seal().expect("the metadata seals");
//! // the schema version of two bytes, then the body
//! assert_eq!(sealed[0..2], [0x01, 0x00]);
//! let opened = ThresholdMetadata::open(&sealed).unwrap();
//! assert_eq!(opened, meta);
//!
//! let mode = ThresholdDisclosure::Partial;
//! assert_eq!(
//!     mode.seal().expect("the disclosure seals"),
//!     vec![0x01, 0x00, 0x01],
//!     "the schema version, then the varuint of the code"
//! );
//! ```

use ::vbare::{Bytes, DecodeError, Wire};
use anyhow::anyhow;
use multi_util::serde::vbare::VbareValue;

#[cfg(feature = "bls12-381")]
use crate::views::bls12381::ThresholdData;
use crate::{Multisig, ThresholdDisclosure, ThresholdMetaCipher, ThresholdMetadata};

pub use multi_util::serde::vbare::WireError;

mod versioned;

pub use versioned::{
    MultisigVersioned, ThresholdDataVersioned, ThresholdDisclosureVersioned,
    ThresholdMetaCipherVersioned, ThresholdMetadataVersioned,
};

/// The versioned-framing trait of the `vbare` runtime, re-exported because
/// the envelope methods on the five envelopes come from it
pub use ::vbare::Versioned;

/// The schema modules the build script writes into `OUT_DIR`, one module per
/// schema folder and version.
///
/// This one module carries an approved deviation from the crate lint rules:
/// the generated code carries no item documents, clippy flags parts of it,
/// and the `Wire` impls of the runtime are unsafe, so the allow list is
/// scoped to it.
#[allow(missing_docs, unsafe_code, clippy::all, clippy::pedantic, clippy::nursery)]
#[rustfmt::skip]
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/combined_imports.rs"));
}

/// The generated schema module of the `multisig` folder: the signature
/// value itself
pub use generated::multisig_v1;

/// The generated schema module of the `threshold_metadata` folder: the
/// encrypted threshold parameters
pub use generated::threshold_metadata_v1;

/// The generated schema module of the `threshold_meta_cipher` folder: the
/// AEAD cipher parameters
pub use generated::threshold_meta_cipher_v1;

/// The generated schema module of the `threshold_disclosure` folder: the
/// disclosure mode code
pub use generated::threshold_disclosure_v1;

/// The generated schema module of the `threshold_data` folder: the BLS
/// signature share map
pub use generated::threshold_data_v1;

/// The schema version of the sealed form: the `v1.bare` schema of every
/// folder
///
/// [`SCHEMA_VERSION`] names the same version the payload wrappers of
/// [`crate::payload`] carry.
pub const SCHEMA_VERSION: u16 = 1;

/// The BARE wire values of the schema bodies, from the domain values
pub(crate) mod wire_body {
    use ::vbare::Bytes;

    use super::generated;
    use crate::Multisig;
    #[cfg(feature = "bls12-381")]
    use crate::views::bls12381::ThresholdData;

    /// The [`generated::multisig_v1::Multisig`] of the domain value
    pub(crate) fn multisig(value: &Multisig) -> generated::multisig_v1::Multisig {
        let mut attributes = ::std::collections::BTreeMap::new();
        for (id, attr) in &value.attributes {
            let bytes = match crate::payload::attr_sigil(*id) {
                Some(_) => crate::payload::wrap_sealed(attr),
                None => attr.clone(),
            };
            attributes.insert(u64::from(id.code()), Bytes::copy_from_slice(&bytes));
        }
        generated::multisig_v1::Multisig {
            codec: u64::from(value.codec),
            message: Bytes::copy_from_slice(&value.message),
            attributes,
        }
    }

    /// The [`generated::threshold_metadata_v1::ThresholdMetadata`] of the
    /// domain value
    pub(crate) fn threshold_metadata(
        value: &crate::ThresholdMetadata,
    ) -> generated::threshold_metadata_v1::ThresholdMetadata {
        generated::threshold_metadata_v1::ThresholdMetadata {
            threshold: value.threshold.map(u64::from),
            limit: value.limit.map(u64::from),
        }
    }

    /// The [`generated::threshold_meta_cipher_v1::ThresholdMetaCipher`] of
    /// the domain value
    pub(crate) fn threshold_meta_cipher(
        value: &crate::ThresholdMetaCipher,
    ) -> generated::threshold_meta_cipher_v1::ThresholdMetaCipher {
        generated::threshold_meta_cipher_v1::ThresholdMetaCipher {
            cipher_codec: value.cipher_codec,
            nonce: Bytes::copy_from_slice(&value.nonce),
        }
    }

    /// The [`generated::threshold_data_v1::ThresholdData`] of the domain
    /// value: one entry of the share map per share, in the key order of
    /// the domain map
    ///
    /// The entry carries the share identifier as the key and the share
    /// payload bytes as the value, so the key and value concatenated are
    /// the share entry of the attribute body in the multiformats form:
    /// the share map of the schema carries the shares of the attribute
    /// body byte for byte, and the map framing adds the length prefixes of
    /// the two `data` fields around them.
    #[cfg(feature = "bls12-381")]
    pub(crate) fn threshold_data(
        value: &ThresholdData,
    ) -> generated::threshold_data_v1::ThresholdData {
        let shares = value
            .0
            .values()
            .map(|share| {
                // the identifier of the share is the 32-byte big-endian
                // prefix of the share entry, the share payload bytes the
                // rest of it
                let mut entry: Vec<u8> = share.clone().into();
                let value = entry.split_off(32);
                generated::threshold_data_v1::ShareEntry {
                    key: Bytes::copy_from_slice(&entry),
                    value: Bytes::from(value),
                }
            })
            .collect();
        generated::threshold_data_v1::ThresholdData { shares }
    }
}

/// The domain value of one generated body, in the error shape of the
/// sealed envelope
pub(crate) mod domain_body {
    use super::{WireError, generated, rejection};
    #[cfg(feature = "bls12-381")]
    use crate::views::bls12381::ThresholdData;
    use crate::{AttrId, Multisig, ThresholdDisclosure};
    use multi_codec::Codec;
    use multi_trait::TryDecodeFrom;

    /// The `Multisig` of one generated body
    ///
    /// # Errors
    ///
    /// Returns a rejection when an attribute code is above the range of
    /// `u8` or unknown to the crate, a payload attribute carries neither of
    /// its two wrapper forms, or a threshold or limit value is above the
    /// participant cap that the crate enforces. The payload decoder accepts
    /// the sealed form and the multiformats form, so a payload attribute of
    /// either form reads.
    pub(crate) fn multisig(body: generated::multisig_v1::Multisig) -> Result<Multisig, WireError> {
        let codec = Codec::try_from(body.codec)
            .map_err(|e| rejection(&format!("unknown signature codec {:#x}: {e}", body.codec)))?;

        let mut attributes = crate::ms::Attributes::new();
        for (code, value) in body.attributes {
            let code = u8::try_from(code)
                .map_err(|_| rejection("an attribute code is above the range of u8"))?;
            let id = AttrId::try_from(code).map_err(|e| rejection(&e.to_string()))?;
            let value = match crate::payload::attr_sigil(id) {
                Some(sigil) => crate::payload::unwrap_body(&value, sigil)
                    .map_err(|e| rejection(&e.to_string()))?
                    .to_vec(),
                None => value.to_vec(),
            };
            if attributes.insert(id, value).is_some() {
                return Err(rejection("a duplicate attribute code"));
            }
        }
        // the assembler of the map runs the shared decode caps a reader
        // enforces on every decode form
        crate::ms::validate_attributes(&attributes).map_err(|e| rejection(&e.to_string()))?;

        Ok(Multisig {
            codec,
            message: body.message.to_vec(),
            attributes,
        })
    }

    /// The [`crate::ThresholdMetadata`] of one generated body
    ///
    /// # Errors
    ///
    /// Returns a rejection when a present threshold or limit value is above
    /// the range of `u16`.
    pub(crate) fn threshold_metadata(
        body: &generated::threshold_metadata_v1::ThresholdMetadata,
    ) -> Result<crate::ThresholdMetadata, WireError> {
        Ok(crate::ThresholdMetadata {
            threshold: optional_u16("threshold", body.threshold)?,
            limit: optional_u16("limit", body.limit)?,
        })
    }

    /// The [`crate::ThresholdMetaCipher`] of one generated body
    ///
    /// # Errors
    ///
    /// Returns a rejection when the body does not carry a cipher codec the
    /// codec table knows, or a nonce that does not carry 12 octets.
    pub(crate) fn threshold_meta_cipher(
        body: &generated::threshold_meta_cipher_v1::ThresholdMetaCipher,
    ) -> Result<crate::ThresholdMetaCipher, WireError> {
        let value = crate::ThresholdMetaCipher {
            cipher_codec: body.cipher_codec,
            nonce: body.nonce.to_vec(),
        };
        value.validate().map_err(|e| rejection(&e.to_string()))?;
        Ok(value)
    }

    /// The [`crate::views::bls12381::ThresholdData`] of one generated body
    ///
    /// The attribute body of the crate carries the shares as the unpacked
    /// entries of the multiformats form, so the share map reads back
    /// through it: one body entry per map entry, the identifier and the
    /// share payload bytes the key and value carry, then the checks of the
    /// attribute decoder. The key of every entry is the identifier of its
    /// share by the framing, so the map carries one share per key of the
    /// domain map.
    ///
    /// # Errors
    ///
    /// Returns a rejection when a share map key is not a 32-byte
    /// identifier, and every rejection of the attribute body: a threshold
    /// or limit value above the participant cap, a share scheme the crate
    /// does not know, a share identifier that is not a valid scalar, and a
    /// truncated share entry.
    #[cfg(feature = "bls12-381")]
    pub(crate) fn threshold_data(
        body: &generated::threshold_data_v1::ThresholdData,
    ) -> Result<ThresholdData, WireError> {
        for entry in &body.shares {
            if entry.key.len() != 32 {
                return Err(rejection(&format!(
                    "a share map key of {} bytes is not a 32-byte identifier",
                    entry.key.len()
                )));
            }
        }

        // the attribute body, rebuilt from the share map: the entries of
        // the body in the order of the map
        let mut flat = Vec::with_capacity(1 + body.shares.len() * 64);
        let count: Vec<u8> = multi_util::Varuint(body.shares.len()).into();
        flat.extend_from_slice(&count);
        for entry in &body.shares {
            flat.extend_from_slice(&entry.key);
            flat.extend_from_slice(&entry.value);
        }
        let (data, rest) =
            ThresholdData::try_decode_from(&flat).map_err(|e| rejection(&e.to_string()))?;
        if !rest.is_empty() {
            return Err(rejection("trailing bytes behind the share entries"));
        }
        Ok(data)
    }

    /// The disclosure mode of one generated code
    ///
    /// # Errors
    ///
    /// Returns a rejection when the code is above the range of `u8` or
    /// unknown to the crate.
    pub(crate) fn threshold_disclosure(code: u64) -> Result<ThresholdDisclosure, WireError> {
        let code = u8::try_from(code)
            .map_err(|_| rejection(&format!("disclosure mode {code} is above the range of u8")))?;
        ThresholdDisclosure::try_from(code).map_err(|e| rejection(&e.to_string()))
    }

    /// One `u16` optional field, or the above-range rejection of the field
    fn optional_u16(field: &str, value: Option<u64>) -> Result<Option<u16>, WireError> {
        value
            .map(u16::try_from)
            .transpose()
            .map_err(|_| rejection(&format!("a {field} value is above the range of u16")))
    }
}

/// The rejection of a body the wire rules accept but the crate does not
fn rejection(message: &str) -> WireError {
    WireError::Decode(DecodeError::conversion(anyhow!("{message}")))
}

/// The sealed bytes of a [`Multisig`], exactly as the binary serde form
/// writes them
#[cfg(feature = "serde")]
pub(crate) fn to_wire(value: &Multisig) -> Result<Vec<u8>, WireError> {
    VbareValue::seal(value)
}

/// The [`Multisig`] of one sealed message, exactly as the binary serde form
/// reads it
///
/// # Errors
///
/// Returns the errors of [`VbareValue::open`].
#[cfg(feature = "serde")]
pub(crate) fn from_wire(bytes: &[u8]) -> Result<Multisig, crate::Error> {
    VbareValue::open(bytes).map_err(crate::Error::Wire)
}

impl VbareValue for Multisig {
    fn seal(&self) -> Result<Vec<u8>, WireError> {
        let value = wire_body::multisig(self);
        let mut sealed = Vec::with_capacity(MultisigVersioned::sealed_len(&value));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        // The encoding of every field of the schema cannot fail, so the
        // seal at the newest schema version cannot fail with it.
        <multisig_v1::MultisigWire as Wire>::encode(&value, &mut sealed);
        Ok(sealed)
    }

    /// Opens the sealed VBARE bytes of a `Multisig`
    ///
    /// # Errors
    ///
    /// Returns every rejection of the sealed framing: a truncated header,
    /// a version the framing does not support, trailing bytes, a body that
    /// breaks the rules of the schema, an unknown attribute code, and a
    /// payload attribute that carries neither of its two wrapper forms. The
    /// payload decoder accepts the sealed form and the multiformats form,
    /// so a payload attribute of either form reads.
    fn open(bytes: &[u8]) -> Result<Self, WireError> {
        let body = MultisigVersioned::decode(Bytes::copy_from_slice(bytes))?;
        domain_body::multisig(body)
    }
}

impl VbareValue for ThresholdMetadata {
    fn seal(&self) -> Result<Vec<u8>, WireError> {
        let value = wire_body::threshold_metadata(self);
        let mut sealed = Vec::with_capacity(ThresholdMetadataVersioned::sealed_len(&value));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        <threshold_metadata_v1::ThresholdMetadataWire as Wire>::encode(&value, &mut sealed);
        Ok(sealed)
    }

    /// Opens the sealed VBARE bytes of a threshold metadata value
    ///
    /// # Errors
    ///
    /// Returns every rejection of the sealed framing and a present
    /// threshold or limit value above the range of `u16`.
    fn open(bytes: &[u8]) -> Result<Self, WireError> {
        let body = ThresholdMetadataVersioned::decode(Bytes::copy_from_slice(bytes))?;
        domain_body::threshold_metadata(&body)
    }
}

impl VbareValue for ThresholdMetaCipher {
    fn seal(&self) -> Result<Vec<u8>, WireError> {
        let value = wire_body::threshold_meta_cipher(self);
        let mut sealed = Vec::with_capacity(ThresholdMetaCipherVersioned::sealed_len(&value));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        <threshold_meta_cipher_v1::ThresholdMetaCipherWire as Wire>::encode(&value, &mut sealed);
        Ok(sealed)
    }

    /// Opens the sealed VBARE bytes of a cipher parameter value
    ///
    /// # Errors
    ///
    /// Returns every rejection of the sealed framing, and every rejection
    /// of the body rules: a cipher codec the codec table does not know, or
    /// a nonce that does not carry 12 octets.
    fn open(bytes: &[u8]) -> Result<Self, WireError> {
        let body = ThresholdMetaCipherVersioned::decode(Bytes::copy_from_slice(bytes))?;
        domain_body::threshold_meta_cipher(&body)
    }
}

impl VbareValue for ThresholdDisclosure {
    fn seal(&self) -> Result<Vec<u8>, WireError> {
        let value = u64::from(u8::from(*self));
        let mut sealed = Vec::with_capacity(ThresholdDisclosureVersioned::sealed_len(&value));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        <threshold_disclosure_v1::ThresholdDisclosureWire as Wire>::encode(&value, &mut sealed);
        Ok(sealed)
    }

    /// Opens the sealed VBARE bytes of a disclosure mode
    ///
    /// # Errors
    ///
    /// Returns every rejection of the sealed framing and a code above the
    /// range of `u8` or unknown to the crate.
    fn open(bytes: &[u8]) -> Result<Self, WireError> {
        let code = ThresholdDisclosureVersioned::decode(Bytes::copy_from_slice(bytes))?;
        domain_body::threshold_disclosure(code)
    }
}

/// The sealed VBARE form of the BLS threshold share collection
///
/// The sealed message of the share map of the `v1.bare` schema: the schema
/// version header, then one map entry per share, the identifier of the
/// share as the key and the share payload bytes as the value. The key and
/// value of one entry concatenated are the share entry of the attribute
/// body the multiformats form carries, so the share map carries the
/// shares of the attribute body byte for byte. The attribute body itself
/// rides the unpacked form inside every outer wire form.
#[cfg(feature = "bls12-381")]
impl VbareValue for ThresholdData {
    fn seal(&self) -> Result<Vec<u8>, WireError> {
        let value = wire_body::threshold_data(self);
        let mut sealed = Vec::with_capacity(ThresholdDataVersioned::sealed_len(&value));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        <threshold_data_v1::ThresholdDataWire as Wire>::encode(&value, &mut sealed);
        Ok(sealed)
    }

    /// Opens the sealed VBARE bytes of a threshold share collection
    ///
    /// # Errors
    ///
    /// Returns every rejection of the sealed framing, a share map key that
    /// is not a 32-byte identifier, and the attribute-body rejections of
    /// [`domain_body::threshold_data`].
    fn open(bytes: &[u8]) -> Result<Self, WireError> {
        let body = ThresholdDataVersioned::decode(Bytes::copy_from_slice(bytes))?;
        domain_body::threshold_data(&body)
    }
}
