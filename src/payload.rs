// SPDX-License-Identifier: Apache-2.0
//! The wire forms of the attribute payload values
//!
//! Four values of a [`Multisig`](crate::Multisig) carry structured payloads,
//! and four multicodec sigils of the multi-codec table name them:
//!
//! | Value | Where it rides | Sigil |
//! |-------|----------------|-------|
//! | [`ThresholdMetadata`] | the AEAD plaintext of the `EncryptedThresholdMeta` attribute | `0xd04030` |
//! | [`ThresholdMetaCipher`] | the `ThresholdMetaCipher` attribute | `0xd04031` |
//! | [`ThresholdDisclosure`] | the `ThresholdDisclosure` attribute | `0xd04032` |
//! | [`ThresholdData`] | the `ThresholdData` attribute | `0xd04033` |
//!
//! A payload attribute always has the form of the value that holds it (the
//! rules R-payload-form records in the plan). The attribute bytes of a
//! `Multisig` in memory, and the body of every wire form the encoders write,
//! are the value's BARE body: the bytes that the `multiformats` form and the
//! VBARE schemas write in common, and the bytes the attribute helpers
//! (`From<ThresholdData> for Vec<u8>`, `ThresholdDisclosure::encode_into`)
//! already produced. The two outer forms differ only in the wrapper around
//! that body:
//!
//! - The multiformats payload form is the sigil as a varuint, then the body
//!   size as a varuint, then the body. The multiformats encoder of a
//!   `Multisig` writes every payload attribute in that form.
//! - The VBARE payload form is a sealed message of its schema: the schema
//!   version as a little-endian `u16`, then the body. The sealed VBARE
//!   encoder of a `Multisig` (`serde::vbare`) writes every payload attribute
//!   in that form, and the sealed form of a standalone payload value is
//!   behind its `seal` and `open` methods there.
//!
//! In a build with both forms (which selects no `serde` form), a payload
//! decoder accepts both payload forms: a VBARE payload starts with the
//! version header `01 00`, and a multiformats payload starts with a sigil
//! varuint whose first byte is `0x80` or more, because every sigil is
//! `0xd04030` or more. In a build with one form the decoder of the
//! [`Multisig`](crate::Multisig) and of the AEAD plaintext accepts both
//! forms as well, so the bytes of a value in one form read in every build
//! that has that form.
//!
//! The BARE bodies of the two numeric payload values also have hand-rolled
//! helpers here, because the attribute layer works in any build, with or
//! without a form feature. The sealed VBARE forms verify the same bodies a
//! second time through the compiled schemas of `schemas/vbare`.

use crate::{
    AttrId, Error,
    views::threshold_meta::{ThresholdMetaCipher, ThresholdMetadata},
};
use multi_trait::{EncodeInto, TryDecodeFrom};
use multi_util::{Varbytes, Varuint};

/// The sigil of the `ThresholdMetadata` payload, from the multi-codec table
pub(crate) const METADATA_SIGIL: u64 = 0x00d0_4030;

/// The sigil of the `ThresholdMetaCipher` payload, from the multi-codec table
pub(crate) const META_CIPHER_SIGIL: u64 = 0x00d0_4031;

/// The sigil of the `ThresholdDisclosure` payload, from the multi-codec table
pub(crate) const DISCLOSURE_SIGIL: u64 = 0x00d0_4032;

/// The sigil of the `ThresholdData` payload, from the multi-codec table
pub(crate) const THRESHOLD_DATA_SIGIL: u64 = 0x00d0_4033;

/// The sealed VBARE framing header at schema version 1: the schema version
/// as a little-endian `u16`
///
/// The `serde::vbare` module keeps its `SCHEMA_VERSION` at the same value;
/// a test keeps the two in sync.
pub(crate) const SEALED_HEADER: [u8; 2] = [0x01, 0x00];

/// The sigil of a payload attribute, or `None` for an attribute that carries
/// no payload value
pub(crate) fn attr_sigil(attr: AttrId) -> Option<u64> {
    match attr {
        AttrId::ThresholdData => Some(THRESHOLD_DATA_SIGIL),
        AttrId::ThresholdDisclosure => Some(DISCLOSURE_SIGIL),
        AttrId::ThresholdMetaCipher => Some(META_CIPHER_SIGIL),
        _ => None,
    }
}

/// The multiformats form of a payload attribute: the sigil as a varuint, the
/// body size as a varuint, then the body
///
/// Present in every build without the `vbare`-without-`multiformats`
/// feature set. In a build with the `vbare` feature and without the
/// `multiformats` feature the one wire form is the sealed form, so this
/// function is absent; in a build with neither form feature the attribute
/// writers carry this form too.
#[cfg(not(all(feature = "vbare", not(feature = "multiformats"))))]
pub(crate) fn wrap_multiformats(sigil: u64, body: &[u8]) -> Vec<u8> {
    let size = body.len().encode_into();
    let mut v = Vec::with_capacity(2 + sigil.encode_into().len() + size.len() + body.len());
    v.extend_from_slice(&sigil.encode_into());
    v.extend_from_slice(&size);
    v.extend_from_slice(body);
    v
}

/// The sealed VBARE form of a payload attribute: the schema version as a
/// little-endian `u16`, then the body
///
/// The body alone already carries no form marker, so no form check runs on
/// it; the schema compiler of every sealed encoder reads it once more.
#[cfg(feature = "vbare")]
pub(crate) fn wrap_sealed(body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(SEALED_HEADER.len() + body.len());
    v.extend_from_slice(&SEALED_HEADER);
    v.extend_from_slice(body);
    v
}

/// The payload form of the build: the wrapper that the outer encoders write
/// around a payload attribute body
///
/// In a build with `vbare` and without `multiformats` the sealed form is the
/// one wire form, so every outer form (`EncodeInto`, the AEAD plaintext of
/// `encrypt_threshold_meta`) wraps it sealed. Every other build wraps the
/// multiformats payload form; the sealed form is still available there
/// through the sealed encoders of `serde::vbare`.
#[cfg(all(feature = "vbare", not(feature = "multiformats")))]
pub(crate) fn wrap_payload(_sigil: u64, body: &[u8]) -> Vec<u8> {
    // the sigil is the form marker of the multiformats payload form; the
    // one wire form of this build is the sealed message
    wrap_sealed(body)
}

/// The active payload form of a payload body, in every other build
#[cfg(not(all(feature = "vbare", not(feature = "multiformats"))))]
pub(crate) fn wrap_payload(sigil: u64, body: &[u8]) -> Vec<u8> {
    wrap_multiformats(sigil, body)
}

/// The body of a payload attribute, from either wire form
///
/// The bytes carry exactly one form: the sealed VBARE form (the two-byte
/// schema version header, then the body) or the multiformats form (the sigil
/// varuint of `sigil`, the body size as a varuint, then exactly that many
/// body bytes). The returned slice borrows the body.
///
/// # Errors
///
/// Returns [`Error::PayloadForm`] when the bytes carry neither form, another
/// sigil, or a body size that truncates or trails bytes, and a decoding
/// error when a varuint does not decode.
pub(crate) fn unwrap_body(bytes: &[u8], sigil: u64) -> Result<&[u8], Error> {
    if bytes.len() >= SEALED_HEADER.len()
        && bytes[0] == SEALED_HEADER[0]
        && bytes[1] == SEALED_HEADER[1]
    {
        return Ok(&bytes[SEALED_HEADER.len()..]);
    }

    let (found, ptr) = Varuint::<u64>::try_decode_from(bytes)?;
    let found = *found;
    if found != sigil {
        return Err(Error::PayloadForm(format!(
            "payload sigil {found:#x} is not the expected {sigil:#x}"
        )));
    }
    let (size, ptr) = Varuint::<usize>::try_decode_from(ptr)?;
    let size = *size;
    if size > ptr.len() {
        return Err(Error::PayloadForm(format!(
            "payload body size {size} exceeds the remaining {} bytes",
            ptr.len()
        )));
    }
    if size < ptr.len() {
        return Err(Error::PayloadForm(format!(
            "payload body size {size} carries {} trailing bytes",
            ptr.len() - size
        )));
    }
    Ok(&ptr[..size])
}

/// One presence byte and varuint, the BARE encoding of an `optional<uint>`
fn encode_optional_varuint(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        None => out.push(0x00),
        Some(value) => {
            out.push(0x01);
            out.extend_from_slice(&value.encode_into());
        }
    }
}

/// One presence byte and varuint, from the BARE encoding of an
/// `optional<uint>`
///
/// # Errors
///
/// Returns [`Error::PayloadForm`] for a presence byte that is neither
/// `0x00` nor `0x01`, and a decoding error for a varuint that does not
/// decode.
fn decode_optional_varuint(bytes: &[u8]) -> Result<(Option<u64>, &[u8]), Error> {
    let Some((first, ptr)) = bytes.split_first() else {
        return Err(Error::PayloadForm(
            "an optional field is missing its presence byte".to_string(),
        ));
    };
    match *first {
        0x00 => Ok((None, ptr)),
        0x01 => {
            let (value, ptr) = Varuint::<u64>::try_decode_from(ptr)?;
            Ok((Some(*value), ptr))
        }
        byte => Err(Error::PayloadForm(format!(
            "the optional presence byte {byte:#x} is neither 0x00 nor 0x01"
        ))),
    }
}

/// One `u16` optional field of a metadata body, or the value-above-range
/// error of the field name
///
/// # Errors
///
/// Returns [`Error::FailedConversion`] when the field is present and its
/// value is above the range of `u16`.
fn decode_optional_u16<'a>(field: &str, bytes: &'a [u8]) -> Result<(Option<u16>, &'a [u8]), Error> {
    let (value, ptr) = decode_optional_varuint(bytes)?;
    let value = value
        .map(u16::try_from)
        .transpose()
        .map_err(|_| Error::FailedConversion(format!("{field} is above the range of u16")))?;
    Ok((value, ptr))
}

/// The body of a [`ThresholdMetadata`]: the presence byte and varuint of the
/// threshold, then the same for the limit, exactly as the BARE
/// `optional<uint>` fields of the schema write
pub(crate) fn metadata_body(meta: &ThresholdMetadata) -> Vec<u8> {
    let mut v = Vec::with_capacity(8);
    encode_optional_varuint(&mut v, meta.threshold.map(u64::from));
    encode_optional_varuint(&mut v, meta.limit.map(u64::from));
    v
}

/// A [`ThresholdMetadata`] value from its body, with the remaining bytes
///
/// # Errors
///
/// Returns [`Error::FailedConversion`] when a present value is above the
/// range of `u16`, and the errors of the fields themselves otherwise.
pub(crate) fn metadata_from_body(bytes: &[u8]) -> Result<(ThresholdMetadata, &[u8]), Error> {
    let (threshold, ptr) = decode_optional_u16("threshold", bytes)?;
    let (limit, ptr) = decode_optional_u16("limit", ptr)?;
    Ok((ThresholdMetadata { threshold, limit }, ptr))
}

/// The body of a [`ThresholdMetaCipher`]: the varuint of the cipher codec,
/// then the length-prefixed nonce bytes, exactly as the BARE fields of the
/// schema write
pub(crate) fn cipher_body(cipher: &ThresholdMetaCipher) -> Vec<u8> {
    let mut v = Vec::with_capacity(12 + cipher.nonce.len());
    v.extend_from_slice(&cipher.cipher_codec.encode_into());
    crate::ms::encode_varbytes_into(&mut v, &cipher.nonce);
    v
}

/// A [`ThresholdMetaCipher`] value from its body, with the remaining bytes
///
/// # Errors
///
/// Returns the decoding errors of the two fields.
pub(crate) fn cipher_from_body(bytes: &[u8]) -> Result<(ThresholdMetaCipher, &[u8]), Error> {
    let (codec, ptr) = Varuint::<u64>::try_decode_from(bytes)?;
    let (nonce, ptr) = Varbytes::try_decode_from(ptr)?;
    Ok((
        ThresholdMetaCipher {
            cipher_codec: *codec,
            nonce: nonce.to_inner(),
        },
        ptr,
    ))
}

/// The AEAD plaintext of a [`ThresholdMetadata`]: the active payload form of
/// the build
///
/// A build with `vbare` and without `multiformats` writes its one wire
/// form, the sealed message of the `threshold_metadata` schema; every other
/// build writes the multiformats payload form. The AEAD reader accepts both
/// forms, so the plaintext of either form reads in every build.
#[cfg(feature = "chacha20")]
pub(crate) fn metadata_plaintext(meta: &ThresholdMetadata) -> Vec<u8> {
    wrap_payload(METADATA_SIGIL, &metadata_body(meta))
}

/// The [`ThresholdMetadata`] of an AEAD plaintext, from either payload form
///
/// # Errors
///
/// Returns the errors of [`unwrap_body`](unwrap_body) and of the body
/// decoder.
#[cfg(feature = "chacha20")]
pub(crate) fn metadata_from_plaintext(plaintext: &[u8]) -> Result<ThresholdMetadata, Error> {
    let (meta, _) = metadata_from_body(unwrap_body(plaintext, METADATA_SIGIL)?)?;
    Ok(meta)
}

#[cfg(test)]
mod wire_tests {
    //! The wire bodies of the payload values, against the compiled schemas

    #[cfg(feature = "vbare")]
    mod vbare {
        use ::vbare::{Bytes, Versioned, Wire};

        use crate::{
            ThresholdMetaCipher, ThresholdMetadata,
            serde::vbare::{SCHEMA_VERSION, threshold_meta_cipher_v1, threshold_metadata_v1},
        };
        use multi_codec::Codec;

        /// The body of a metadata value is the body of its schema
        #[test]
        fn test_metadata_body_matches_schema() {
            for (threshold, limit) in [(Some(2u16), Some(3u16)), (None, None), (Some(1), None)] {
                let meta = ThresholdMetadata { threshold, limit };
                let body = crate::payload::metadata_body(&meta);

                let schema_body = threshold_metadata_v1::ThresholdMetadata {
                    threshold: threshold.map(u64::from),
                    limit: limit.map(u64::from),
                };
                let mut schema_bytes = Vec::new();
                <threshold_metadata_v1::ThresholdMetadataWire as Wire>::encode(
                    &schema_body,
                    &mut schema_bytes,
                );
                assert_eq!(
                    body, schema_bytes,
                    "the body carries one optional varuint of every field"
                );
            }
        }

        /// The body of a cipher value is the body of its schema
        #[test]
        fn test_cipher_body_matches_schema() {
            for codec in [Codec::Es256K, Codec::Bls12381G1Msig] {
                let cid = ThresholdMetaCipher::new(codec, vec![0x01, 0x02, 0x03]);
                let body = crate::payload::cipher_body(&cid);

                let schema_body = threshold_meta_cipher_v1::ThresholdMetaCipher {
                    cipher_codec: u64::from(codec),
                    nonce: Bytes::copy_from_slice(&[0x01, 0x02, 0x03]),
                };
                let mut schema_bytes = Vec::new();
                <threshold_meta_cipher_v1::ThresholdMetaCipherWire as Wire>::encode(
                    &schema_body,
                    &mut schema_bytes,
                );
                assert_eq!(
                    body, schema_bytes,
                    "the body carries the varuint of the codec and the varbytes of the nonce"
                );

                // the sealed form carries the version header, then the body
                assert_eq!(
                    crate::payload::wrap_sealed(&body)[0..2],
                    [0x01, 0x00],
                    "the sealed form carries the version header"
                );
                assert_eq!(
                    &crate::payload::wrap_sealed(&body)[2..],
                    &body[..],
                    "the sealed form carries the body"
                );
            }
        }

        /// The share list of the threshold payload is the body of its
        /// schema, in the key order of the domain map
        #[cfg(feature = "bls12-381")]
        #[test]
        fn test_threshold_data_body_matches_schema() {
            use std::collections::BTreeMap;

            use blsful::inner_types::Scalar;
            use blsful::vsss_rs::IdentifierPrimeField;

            use crate::{
                serde::vbare::{ThresholdDataVersioned, threshold_data_v1},
                views::bls12381::{SchemeTypeId, SigShare, ThresholdData},
            };

            /// one share identifier of 32 bytes
            fn identifier(high_byte: u8) -> Scalar {
                let mut bytes = [0u8; 32];
                bytes[0] = high_byte;
                Option::<Scalar>::from(Scalar::from_be_bytes(&bytes))
                    .unwrap_or_else(|| panic!("the identifier of {high_byte} is a valid scalar"))
            }

            let mut shares = BTreeMap::new();
            for (high_byte, value) in [(0x01u8, 0xa0u8), (0x02, 0xa1), (0x03, 0xa2)] {
                shares.insert(
                    IdentifierPrimeField(identifier(high_byte)),
                    SigShare(
                        IdentifierPrimeField(identifier(high_byte)),
                        2,
                        3,
                        SchemeTypeId::Basic,
                        vec![value; 4],
                    ),
                );
            }

            // the body of the attribute, the bytes the in-memory form has
            // carried since before this release
            let body: Vec<u8> = Vec::from(ThresholdData(shares.clone()));

            // the same bytes through the compiled schema of the share list
            let schema_body = threshold_data_v1::ThresholdData {
                shares: shares
                    .into_values()
                    .map(|share| threshold_data_v1::ThresholdShare {
                        identifier: share.0.0.to_be_bytes(),
                        threshold: share.1 as u64,
                        limit: share.2 as u64,
                        scheme_type: u8::from(share.3),
                        share: Bytes::copy_from_slice(&share.4),
                    })
                    .collect(),
            };
            let mut schema_bytes = Vec::new();
            <threshold_data_v1::ThresholdDataWire as Wire>::encode(&schema_body, &mut schema_bytes);
            assert_eq!(
                body, schema_bytes,
                "the share-list body of the attribute is the body of the schema"
            );

            // the sealed form carries the version header, then the body
            let sealed = ThresholdDataVersioned::seal_to_vec(&schema_body, SCHEMA_VERSION).unwrap();
            let (header, sealed_body) = sealed.split_at(2);
            assert_eq!(header, [0x01, 0x00], "the version header precedes the body");
            assert_eq!(
                sealed_body, schema_bytes,
                "the sealed body is the body of the schema"
            );

            // the sealed message of the share list decodes back
            let opened = ThresholdDataVersioned::decode(Bytes::copy_from_slice(&sealed)).unwrap();
            assert_eq!(opened, schema_body);
        }
    }
}
