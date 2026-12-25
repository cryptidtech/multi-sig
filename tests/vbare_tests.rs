// SPDX-License-Identifier: Apache-2.0
//! The sealed VBARE forms without serde
//!
//! [`VbareValue::seal`] and [`VbareValue::open`] give a
//! [`Multisig`] and the payload values their sealed forms: the schema
//! version as a little-endian `u16`, then the BARE body of the schema of
//! `v1.bare`. The sealed framing rejects every truncated or unsupported
//! message. This target needs the `vbare` feature.

use multi_codec::Codec;
#[cfg(feature = "bls12-381")]
use multi_sig::EncodedMultisig;
use multi_sig::{Builder, Multisig, ThresholdDisclosure, ThresholdMetaCipher, ThresholdMetadata};
use multi_trait::{EncodeInto, Null};
use multi_util::serde::vbare::VbareValue;

/// the sealed framing is the schema version, then the BARE body
#[test]
fn test_seal_is_header_and_body() {
    let sealed = Multisig::null().seal().expect("the null multisig seals");
    assert_eq!(
        sealed[0..2],
        [0x01, 0x00],
        "the header carries the schema version as a little-endian u16"
    );
    assert_eq!(
        &sealed[2..],
        &[0x00, 0x00, 0x00],
        "the body carries the varuint of the codec, the message, and the attributes"
    );
}

/// every public value seals and opens to itself
#[test]
fn test_seal_open_round_trip() {
    let ms = Builder::new(Codec::Eddsa)
        .with_signature_bytes(&[0u8; 64])
        .try_build()
        .unwrap();
    assert_eq!(
        Multisig::open(&ms.seal().expect("the multisig seals")).unwrap(),
        ms,
        "the Multisig reads back"
    );

    let meta = ThresholdMetadata::new(2, 3);
    assert_eq!(
        ThresholdMetadata::open(&meta.seal().expect("the metadata seals")).unwrap(),
        meta,
        "the threshold metadata reads back"
    );

    let cid = ThresholdMetaCipher::new(
        Codec::Es256K,
        vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ],
    );
    assert_eq!(
        ThresholdMetaCipher::open(&cid.seal().expect("the cipher seals")).unwrap(),
        cid,
        "the cipher parameters read back"
    );

    for mode in [
        ThresholdDisclosure::Full,
        ThresholdDisclosure::Partial,
        ThresholdDisclosure::FullConfidential,
    ] {
        assert_eq!(
            ThresholdDisclosure::open(&mode.seal().expect("the disclosure seals")).unwrap(),
            mode,
            "the disclosure mode reads back"
        );
    }
}

#[cfg(feature = "bls12-381")]
#[test]
fn test_seal_open_round_trip_share() {
    let ms = EncodedMultisig::try_from(
        "hzr1ejjsyyayykybounzzo85hy3tfkhe19ro6k973bknezbqysqm4u9oax7yfx5t6wnuyz6rnfym7zttnrfajamxdoy91hyobyebonyaryrnykyeb",
    )
    .unwrap()
    .to_inner();
    assert_eq!(
        Multisig::open(&ms.seal().expect("the multisig seals")).unwrap(),
        ms,
        "the share reads back"
    );
}

/// the disclosed values of the threshold metadata match the schema
#[test]
fn test_sealed_bodies() {
    assert_eq!(
        ThresholdMetadata::new(2, 3)
            .seal()
            .expect("the metadata seals"),
        vec![0x01, 0x00, 0x01, 0x02, 0x01, 0x03],
        "the body carries the presence byte and varuint of every field"
    );
    assert_eq!(
        ThresholdMetadata::default()
            .seal()
            .expect("the metadata seals"),
        vec![0x01, 0x00, 0x00, 0x00],
        "the body carries an absent field as one zero byte"
    );
    assert_eq!(
        ThresholdDisclosure::Full
            .seal()
            .expect("the disclosure seals"),
        vec![0x01, 0x00, 0x00],
        "the body of a disclosure mode is one varint byte"
    );
}

/// `sealed_len` is the exact length of the sealed message
#[test]
fn test_sealed_len() {
    use ::vbare::Bytes;
    use multi_sig::serde::vbare::{MultisigVersioned, Versioned, generated};
    use std::collections::BTreeMap;

    let ms = Builder::new(Codec::Eddsa)
        .with_signature_bytes(&[0u8; 64])
        .try_build()
        .unwrap();

    // the BARE body of the same value, at the `v1.bare` schema: the codec
    // of the Eddsa scheme, an empty message, and the zero-byte signature
    // as the plain `sig-data` attribute
    let mut attributes = BTreeMap::new();
    attributes.insert(0u64, Bytes::copy_from_slice(&[0u8; 64]));
    let body = generated::multisig_v1::Multisig {
        codec: 53_485,
        message: Bytes::copy_from_slice(&[]),
        attributes,
    };

    assert_eq!(
        MultisigVersioned::sealed_len(&body),
        ms.seal().expect("the multisig seals").len(),
        "sealed_len is the exact length of the sealed message"
    );
    assert_eq!(
        MultisigVersioned::decode(::vbare::Bytes::copy_from_slice(
            &ms.seal().expect("the multisig seals")
        ))
        .unwrap(),
        body,
        "the sealed message of the value decodes to its BARE body"
    );
}

/// truncated and unknown-version messages reject
#[test]
fn test_open_rejections() {
    // a truncated header
    assert!(
        ThresholdMetadata::open(&[0x01]).is_err(),
        "one byte rejects"
    );

    // a zero version and an unknown version
    assert!(
        ThresholdMetadata::open(&[0x00, 0x00, 0x01, 0x02, 0x01, 0x03]).is_err(),
        "version 0 rejects"
    );
    assert!(
        ThresholdMetadata::open(&[0x02, 0x00, 0x01, 0x02, 0x01, 0x03]).is_err(),
        "version 2 rejects"
    );

    // trailing bytes behind a body reject
    let sealed = ThresholdMetadata::new(2, 3)
        .seal()
        .expect("the metadata seals");
    let mut trailing = sealed.clone();
    trailing.push(0x00);
    assert!(
        ThresholdMetadata::open(&trailing).is_err(),
        "trailing bytes reject"
    );

    // a shorter truncation of a body
    let mut truncated = sealed;
    truncated.pop();
    assert!(
        ThresholdMetadata::open(&truncated).is_err(),
        "a short body rejects"
    );
}

/// the body of the schema rejects values outside the domain ranges
#[test]
fn test_open_domain_rejections() {
    // a threshold value above the range of u16 rejects
    let over = [0x01, 0x00, 0x01, 0x80, 0x80, 0x04, 0x00];
    let err = ThresholdMetadata::open(&over).unwrap_err().to_string();
    assert!(
        err.contains("u16"),
        "a threshold above the range of u16 rejects through u16 in the message"
    );

    // a disclosure code outside the crate modes rejects
    let over = [0x01, 0x00, 0x63];
    let err = ThresholdDisclosure::open(&over).unwrap_err().to_string();
    assert!(
        err.contains("99") || err.contains("0x63") || err.contains("152"),
        "a disclosure code the crate does not know rejects: {err}"
    );
}

/// the sealed form of the share map of the threshold payload: the schema
/// version, then the count and the key and value of every share, one
/// entry per share
#[test]
fn test_threshold_data_share_map() {
    use ::vbare::Bytes;
    use multi_sig::serde::vbare::{SCHEMA_VERSION, ThresholdDataVersioned, Versioned, generated};

    let entry = |high: u8, value: u8| generated::threshold_data_v1::ShareEntry {
        key: {
            let mut key = Vec::with_capacity(32);
            key.push(high);
            key.resize(32, 0);
            Bytes::copy_from_slice(&key)
        },
        value: Bytes::copy_from_slice(&[0x02, 0x03, 0x00, 0x04, value, value, value, value]),
    };
    let body = generated::threshold_data_v1::ThresholdData {
        shares: vec![entry(0x03, 0xa2), entry(0x01, 0xa0), entry(0x02, 0xa1)],
    };

    let sealed = ThresholdDataVersioned::seal_to_vec(&body, SCHEMA_VERSION).unwrap();
    assert_eq!(
        hex::encode(&sealed),
        "0100032003000000000000000000000000000000000000000000000000000000000000000802030004a2a2a2a22001000000000000000000000000000000000000000000000000000000000000000802030004a0a0a0a02002000000000000000000000000000000000000000000000000000000000000000802030004a1a1a1a1",
        "the sealed share map is the header, the count, and the key and value of every share"
    );
    let opened = ThresholdDataVersioned::decode(Bytes::copy_from_slice(&sealed)).unwrap();
    assert_eq!(opened, body, "the share map reads back");
}

/// the sealed share map rejects the broken framings and the broken varints
#[test]
fn test_threshold_data_share_map_rejections() {
    use ::vbare::Bytes;
    use multi_sig::serde::vbare::{SCHEMA_VERSION, ThresholdDataVersioned, Versioned, generated};

    let decode = |bytes: &[u8]| ThresholdDataVersioned::decode(Bytes::copy_from_slice(bytes));

    // a truncated header
    assert!(decode(&[0x01]).is_err(), "one byte rejects");

    // a zero version and an unknown version
    assert!(decode(&[0x00, 0x00, 0x00]).is_err(), "version 0 rejects");
    assert!(decode(&[0x02, 0x00, 0x00]).is_err(), "version 2 rejects");

    // a non-shortest varint of the share count
    let err = decode(&[0x01, 0x00, 0x80, 0x00]).unwrap_err().to_string();
    assert!(
        err.contains("minimally encoded"),
        "a non-shortest varint rejects: {err}"
    );

    // an above-64-bit varint of the share count
    let mut over = vec![0x01, 0x00];
    over.extend_from_slice(&[0x80; 12]);
    over.push(0x01);
    let err = decode(&over).unwrap_err().to_string();
    assert!(
        err.contains("64 bits"),
        "an above-64-bit varint rejects: {err}"
    );

    // trailing bytes behind the body
    let body = ThresholdDataVersioned::seal_to_vec(
        &generated::threshold_data_v1::ThresholdData { shares: Vec::new() },
        SCHEMA_VERSION,
    )
    .unwrap();
    let mut trailing = body.clone();
    trailing.push(0x00);
    let err = decode(&trailing).unwrap_err().to_string();
    assert!(err.contains("trailing"), "trailing bytes reject: {err}");

    // a shorter truncation of a body
    let truncated = &body[..body.len() - 1];
    assert!(decode(truncated).is_err(), "a short body rejects");
}

/// the ciphertext attribute stays opaque through every form
#[test]
fn test_ciphertext_attr_stays_opaque() {
    let mut ms = Builder::new(Codec::Eddsa).try_build().unwrap();
    ms.attributes
        .insert(multi_sig::AttrId::EncryptedThresholdMeta, vec![0xde, 0xad]);

    let sealed = ms.seal().expect("the multisig seals");
    assert!(
        sealed.ends_with(&[0x08, 0x02, 0xde, 0xad]),
        "the ciphertext attribute carries no wrapper in the sealed body"
    );
    assert_eq!(
        Multisig::open(&sealed)
            .unwrap()
            .attributes
            .get(&multi_sig::AttrId::EncryptedThresholdMeta),
        Some(&vec![0xde, 0xad]),
        "the ciphertext attribute reads back as the plain bytes"
    );
}

/// a payload attribute opens from either wrapper form
#[test]
fn test_open_accepts_both_wrapper_forms() {
    let cid = ThresholdMetaCipher::new(
        Codec::Es256K,
        vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ],
    );
    let body = cid.encode_body();

    // the sealed message carries the attribute in the sealed form, and the
    // attribute reads back as its body
    let mut ms = Builder::new(Codec::Eddsa).try_build().unwrap();
    ms.attributes
        .insert(multi_sig::AttrId::ThresholdMetaCipher, body.clone());
    let sealed = ms.seal().expect("the multisig seals");
    let mut tail = vec![0x01, 0x00];
    tail.extend_from_slice(&body);
    assert!(
        sealed.ends_with(&tail),
        "the sealed message carries the attribute in the sealed form"
    );
    let opened = Multisig::open(&sealed).unwrap();
    assert_eq!(
        opened
            .attributes
            .get(&multi_sig::AttrId::ThresholdMetaCipher),
        Some(&body),
        "the sealed form of the attribute opens to its body"
    );

    // a wire that carries the attribute in the multiformats payload form
    // (the sigil varuint, the size of the body, then the body) also opens
    let mut value = 0x00d0_4031_u64.encode_into();
    value.extend_from_slice(&body.len().encode_into());
    value.extend_from_slice(&body);
    let entry_len = (value.len() as u64).encode_into();
    let mut wire = Vec::new();
    wire.extend_from_slice(&[0xb9, 0x24]); // the outer sigil varuint
    wire.extend_from_slice(&53_485_u64.encode_into()); // the Eddsa codec
    wire.push(0x00); // the empty message
    wire.push(0x01); // one attribute
    wire.push(multi_sig::AttrId::ThresholdMetaCipher.code());
    wire.extend_from_slice(&entry_len);
    wire.extend_from_slice(&value);
    let decoded = Multisig::try_from(wire.as_slice()).unwrap();
    assert_eq!(
        decoded
            .attributes
            .get(&multi_sig::AttrId::ThresholdMetaCipher),
        Some(&body),
        "the multiformats form of the attribute opens to its body"
    );
}

/// the schema of the sealed framing sits at version 1
#[test]
fn test_schema_version() {
    use multi_sig::serde::vbare::{MultisigVersioned, SCHEMA_VERSION, Versioned};

    assert_eq!(SCHEMA_VERSION, 1, "the schema sits at v1.bare");
    assert_eq!(
        MultisigVersioned::LATEST,
        1,
        "the newest Multisig schema is v1"
    );

    for (version, sealed) in [
        (0u8, vec![0x00, 0x00, 0x00, 0x00, 0x00]),
        (2u8, vec![0x02, 0x00, 0x00, 0x00, 0x00]),
    ] {
        let err = Multisig::open(&sealed).unwrap_err().to_string();
        assert!(
            err.contains(&version.to_string()),
            "a Multisig at version {version} rejects: {err}"
        );
    }
}
