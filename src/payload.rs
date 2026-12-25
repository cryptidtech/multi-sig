// SPDX-License-Identifier: Apache-2.0
//! The wire forms of the attribute payload values
//!
//! Four values of a [`Multisig`] carry structured payloads,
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
//! are the value's BARE body: the bytes that the attribute helpers
//! (`From<ThresholdData> for Vec<u8>`, `ThresholdDisclosure::encode_into`)
//! already produced, and for every payload value but the share collection
//! also the bytes that the `multiformats` form and the VBARE schemas write
//! in common. The share collection of `ThresholdData` rides the unpacked
//! body in both outer forms and carries the share map of its schema in the
//! standalone sealed form that
//! [`VbareValue`](multi_util::serde::vbare::VbareValue) seals and opens.
//! The two outer forms differ only in the wrapper around that body:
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
//! [`Multisig`] and of the AEAD plaintext accepts both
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
///
/// The readers of the sigil live behind the `serde` and `chacha20`
/// features; a build with neither carries the metadata type through the
/// other wire forms only.
#[cfg(any(feature = "serde", feature = "chacha20"))]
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
    let value = ThresholdMetaCipher {
        cipher_codec: *codec,
        nonce: nonce.to_inner(),
    };
    value.validate()?;
    Ok((value, ptr))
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
            serde::vbare::{threshold_meta_cipher_v1, threshold_metadata_v1},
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

        /// The share map of the threshold payload carries the shares of
        /// the attribute body byte for byte
        #[cfg(feature = "bls12-381")]
        #[test]
        fn test_threshold_data_body_matches_schema() {
            use std::collections::BTreeMap;

            use ::vbare::Bytes;
            use blsful::inner_types::Scalar;
            use blsful::vsss_rs::IdentifierPrimeField;
            use multi_util::serde::vbare::VbareValue;

            use crate::serde::vbare::ThresholdDataVersioned;
            use crate::views::bls12381::{SchemeTypeId, SigShare, ThresholdData};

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
            let data = ThresholdData(shares);

            // the attribute body, the bytes the in-memory form has carried
            // since before this release: the count, then the unpacked share
            // entry of every share, the identifier and the share payload
            // bytes
            let attribute_body: Vec<u8> = data.clone().into();

            // the sealed form of the value, one entry of the share map per
            // share in the key order of the domain map: the schema version
            // header, the count, then the key and value of every share, the
            // identifier and the share payload bytes
            let sealed = data.seal().expect("the sealed share map encodes");
            let (header, map_body) = sealed.split_at(2);
            assert_eq!(header, [0x01, 0x00], "the version header precedes the body");
            assert_eq!(
                hex::encode(map_body),
                "032003000000000000000000000000000000000000000000000000000000000000000802030004a2a2a2a22001000000000000000000000000000000000000000000000000000000000000000802030004a0a0a0a02002000000000000000000000000000000000000000000000000000000000000000802030004a1a1a1a1",
                "the share map is the count, then the key and value of every share"
            );

            // the share map carries the shares of the attribute body byte
            // for byte: the key and value of one entry, concatenated, are
            // the share entry of the attribute body, and the map framing
            // adds the length prefixes of the two data fields around them
            for i in 0..3usize {
                let attribute_entry = &attribute_body[1 + 40 * i..=40 * (i + 1)];
                let map_entry = &map_body[1 + 42 * i..=42 * (i + 1)];
                assert_eq!(map_entry[0], 0x20, "the key length prefix precedes the key");
                assert_eq!(
                    &map_entry[1..33],
                    &attribute_entry[..32],
                    "the key of the share map is the identifier of the attribute entry"
                );
                assert_eq!(
                    map_entry[33], 0x08,
                    "the value length prefix precedes the value"
                );
                assert_eq!(
                    &map_entry[34..],
                    &attribute_entry[32..],
                    "the value of the share map is the share payload bytes of the attribute entry"
                );
            }

            // the sealed message opens to the domain value: the attribute
            // body of the opened value is the body of the value
            let opened = ThresholdData::open(&sealed).unwrap();
            assert_eq!(
                Vec::<u8>::from(opened),
                attribute_body,
                "the share map reads back"
            );

            // the sealed message of the share map decodes through the
            // versioned envelope
            let opened = ThresholdDataVersioned::decode(Bytes::copy_from_slice(&sealed)).unwrap();
            assert_eq!(
                opened.shares.len(),
                3,
                "one entry of the share map per share"
            );
        }

        /// The share map rejects the broken framings and the broken keys
        #[cfg(feature = "bls12-381")]
        #[test]
        fn test_threshold_data_open_rejections() {
            use std::collections::BTreeMap;

            use blsful::inner_types::Scalar;
            use blsful::vsss_rs::IdentifierPrimeField;
            use multi_util::serde::vbare::VbareValue;

            use crate::views::bls12381::{SchemeTypeId, SigShare, ThresholdData};

            let identifier = || {
                let mut bytes = [0u8; 32];
                bytes[0] = 0x01;
                Option::<Scalar>::from(Scalar::from_be_bytes(&bytes)).unwrap()
            };
            let data = ThresholdData(BTreeMap::from([(
                IdentifierPrimeField(identifier()),
                SigShare(
                    IdentifierPrimeField(identifier()),
                    2,
                    3,
                    SchemeTypeId::Basic,
                    vec![0xa0; 4],
                ),
            )]));
            let sealed = data.seal().expect("the sealed share map encodes");

            // a truncated header
            assert!(ThresholdData::open(&[0x01]).is_err(), "one byte rejects");

            // a zero version and an unknown version
            assert!(
                ThresholdData::open(&[0x00, 0x00, 0x00]).is_err(),
                "version 0 rejects"
            );
            assert!(
                ThresholdData::open(&[0x02, 0x00, 0x00]).is_err(),
                "version 2 rejects"
            );

            // trailing bytes behind the body
            let mut trailing = sealed.clone();
            trailing.push(0x00);
            assert!(
                ThresholdData::open(&trailing).is_err(),
                "trailing bytes reject"
            );

            // a non-shortest varint of the share count
            let err = ThresholdData::open(&[0x01, 0x00, 0x80, 0x00])
                .map(|_| ())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("minimally encoded"),
                "a non-shortest varint rejects: {err}"
            );

            // an above-64-bit varint of the share count
            let mut over = vec![0x01, 0x00];
            over.extend_from_slice(&[0x80; 12]);
            over.push(0x01);
            let err = ThresholdData::open(&over)
                .map(|_| ())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("64 bits"),
                "an above-64-bit varint rejects: {err}"
            );

            // a share map key that is not a 32-byte identifier: one entry
            // with a short key and a full share value
            let short = [
                0x01, 0x00, 0x01, 0x04, 0x02, 0x03, 0x00, 0x04, 0x08, 0x02, 0x03, 0x00, 0x04, 0xa0,
                0xa0, 0xa0, 0xa0,
            ];
            let err = ThresholdData::open(&short)
                .map(|_| ())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("32-byte"),
                "a short share map key rejects: {err}"
            );

            // two entries of one identifier: the attribute body rejects the
            // duplicate share
            let mut duplicate = vec![0x01, 0x00, 0x02];
            duplicate.extend_from_slice(&sealed[3..45]);
            duplicate.extend_from_slice(&sealed[3..45]);
            let err = ThresholdData::open(&duplicate)
                .map(|_| ())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("Duplicate share identifier"),
                "a duplicate share rejects: {err}"
            );
        }
    }
}

#[cfg(test)]
mod sigil_tests {
    //! The hand-written payload sigils stay equal to the codes of their
    //! multi-codec table rows

    use multi_codec::Codec;

    use crate::payload::{
        DISCLOSURE_SIGIL, META_CIPHER_SIGIL, METADATA_SIGIL, THRESHOLD_DATA_SIGIL,
    };

    /// The metadata sigil is the code of the `threshold-metadata` row
    #[test]
    fn test_metadata_sigil_matches_table() {
        assert_eq!(
            METADATA_SIGIL,
            Codec::ThresholdMetadata.code(),
            "the metadata sigil must stay the code of the threshold-metadata row"
        );
    }

    /// The meta-cipher sigil is the code of the `threshold-meta-cipher` row
    #[test]
    fn test_meta_cipher_sigil_matches_table() {
        assert_eq!(
            META_CIPHER_SIGIL,
            Codec::ThresholdMetaCipher.code(),
            "the meta-cipher sigil must stay the code of the threshold-meta-cipher row"
        );
    }

    /// The disclosure sigil is the code of the `threshold-disclosure` row
    #[test]
    fn test_disclosure_sigil_matches_table() {
        assert_eq!(
            DISCLOSURE_SIGIL,
            Codec::ThresholdDisclosure.code(),
            "the disclosure sigil must stay the code of the threshold-disclosure row"
        );
    }

    /// The threshold-data sigil is the code of the
    /// `bls12_381-sig-threshold-data` row
    #[test]
    fn test_threshold_data_sigil_matches_table() {
        assert_eq!(
            THRESHOLD_DATA_SIGIL,
            Codec::Bls12381SigThresholdData.code(),
            "the threshold-data sigil must stay the code of the bls12_381-sig-threshold-data row"
        );
    }
}
