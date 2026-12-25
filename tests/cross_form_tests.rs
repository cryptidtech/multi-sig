// SPDX-License-Identifier: Apache-2.0
//! The two wire forms of the same value
//!
//! A build with the `multiformats` and `vbare` features carries both wire
//! forms, and it carries no `serde` form. One [`Multisig`] then encodes
//! two ways: the multiformats outer wire, and the sealed message of the
//! `multisig` schema. The payload attributes switch with the outer form:
//! the multiformats encoder writes each payload attribute in the
//! multiformats payload form, and the sealed encoder writes it in the
//! sealed VBARE payload form. The decoders accept every payload form, so
//! the two encodings of one value read back through both. This target
//! needs the `multiformats` and `vbare` features.

use multi_codec::Codec;
use multi_sig::{
    AttrId, Builder, Multisig, ThresholdDisclosure, ThresholdMetaCipher, ThresholdMetadata,
};
use multi_trait::EncodeInto;
use multi_util::serde::vbare::VbareValue;

/// a `Multisig` with one of every payload attribute
fn payload_ms() -> Multisig {
    let mut ms = Builder::new(Codec::Eddsa).try_build().unwrap();
    let cid = ThresholdMetaCipher::new(
        Codec::Es256K,
        vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ],
    );
    ms.attributes
        .insert(AttrId::ThresholdMetaCipher, cid.encode_body());
    ms.attributes
        .insert(AttrId::ThresholdDisclosure, vec![0x01]);
    ms.attributes
        .insert(AttrId::EncryptedThresholdMeta, vec![0xde, 0xad]);
    ms.attributes
        .insert(AttrId::ThresholdData, threshold_data_body());
    ms
}

/// the attribute body of the share collection, the bytes the in-memory
/// form carries: the count, then the share entries, every entry the
/// 32-byte identifier and the share payload bytes
fn threshold_data_body() -> Vec<u8> {
    let mut body = vec![0x01];
    body.extend_from_slice(&[0x00; 30]);
    body.extend_from_slice(&[0x01, 0xa0]);
    body.extend_from_slice(&[0x02, 0x03, 0x02, 0x03, 0x01, 0x02, 0x03]);
    body
}

/// the bodies of the payload attributes, with their sigils
///
/// The ciphertext attribute carries no payload form, so it carries sigil 0
/// as its placeholder here.
fn payload_bodies() -> Vec<(AttrId, u64, Vec<u8>)> {
    let cid = ThresholdMetaCipher::new(
        Codec::Es256K,
        vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ],
    );
    vec![
        (AttrId::ThresholdDisclosure, 0x00d0_4032, vec![0x01]),
        (AttrId::ThresholdMetaCipher, 0x00d0_4031, cid.encode_body()),
        (AttrId::EncryptedThresholdMeta, 0, vec![0xde, 0xad]),
        (AttrId::ThresholdData, 0x00d0_4033, threshold_data_body()),
    ]
}

/// the value of one attribute of one wire
///
/// `prefix` is the framing head of the wire: the outer sigil varuint of
/// the multiformats wire, or the version header of the sealed message. The
/// attribute list of these values carries only single-byte varints: codes
/// at and below `0x7f`, and values at and below 63 bytes.
fn find_attr_value_bytes<'a>(wire: &'a [u8], prefix: &[u8], id: AttrId) -> Option<&'a [u8]> {
    if !wire.starts_with(prefix) {
        return None;
    }
    let mut ptr = &wire[prefix.len()..];
    // skip the codec varint
    while *ptr.first()? & 0x80 != 0 {
        ptr = ptr.get(1..)?;
    }
    ptr = ptr.get(1..)?;
    // skip the message varbytes
    let len = *ptr.first()? as usize;
    ptr = ptr.get(1 + len..)?;
    // the attribute list count
    let count = *ptr.first()?;
    ptr = ptr.get(1..)?;
    for _ in 0..count {
        let code = *ptr.first()?;
        ptr = ptr.get(1..)?;
        let len = *ptr.first()? as usize;
        ptr = ptr.get(1..)?;
        let (value, rest) = ptr.split_at_checked(len)?;
        if code == id.code() {
            return Some(value);
        }
        ptr = rest;
    }
    None
}

/// both wire forms of one value decode to the same value
#[test]
fn test_two_forms_decode_to_the_same_value() {
    let ms = payload_ms();

    let multiformats = Multisig::try_from(Vec::from(&ms).as_slice()).unwrap();
    let sealed = Multisig::open(&ms.seal().expect("the multisig seals")).unwrap();

    assert_eq!(multiformats, sealed, "both forms decode to the value");
    assert_eq!(multiformats, ms, "the value reads back");
}

/// the two wire forms write different bytes, and every payload attribute
/// carries the payload form of its outer encoder
#[test]
fn test_wires_differ_and_payload_attrs_switch_form() {
    let ms = payload_ms();

    let multiformats = Vec::from(&ms);
    let sealed = ms.seal().expect("the multisig seals");

    assert_eq!(
        &multiformats[0..2],
        &[0xb9, 0x24],
        "the multiformats wire carries the sigil varuint"
    );
    assert_eq!(
        &sealed[0..2],
        &[0x01, 0x00],
        "the sealed message carries the version header"
    );
    assert_ne!(multiformats, sealed, "the two forms write different bytes");
    assert_ne!(
        multiformats.len(),
        sealed.len(),
        "the two forms differ in shape"
    );

    // every payload attribute carries the payload form of its outer encoder
    for (id, sigil, body) in payload_bodies() {
        if sigil == 0 {
            continue;
        }
        // the multiformats form: the sigil varuint, the size of the body,
        // then the body
        let mut wrapped = sigil.encode_into();
        wrapped.extend_from_slice(&body.len().encode_into());
        wrapped.extend_from_slice(&body);
        assert_eq!(
            find_attr_value_bytes(&multiformats, &[0xb9, 0x24], id),
            Some(wrapped.as_slice()),
            "the multiformats wire carries the {} attribute in the multiformats payload form",
            id.as_str()
        );
        // the sealed message: the attribute value is the sealed form
        let mut sealed_form = vec![0x01, 0x00];
        sealed_form.extend_from_slice(&body);
        assert_eq!(
            find_attr_value_bytes(&sealed, &[0x01, 0x00], id),
            Some(sealed_form.as_slice()),
            "the sealed message carries the {} attribute in the sealed VBARE payload form",
            id.as_str()
        );
    }
}

/// every payload form of every payload attribute decodes
///
/// The decoder accepts either form of a payload attribute, so an outer
/// wire of the build whose attribute values carry either form reads: the
/// first bytes of an attribute value disambiguate the form, because every
/// payload sigil varuint starts above `0x80` and the sealed header is `01
/// 00`.
#[test]
fn test_decode_accepts_both_payload_forms() {
    let (id, sigil, body) = payload_bodies().remove(1);
    // the codec of the Eddsa scheme, an empty message, and one attribute
    let (codec, header): (&[u8], &[u8]) = (&[0xed, 0xa1, 0x03], &[0xb9, 0x24]);

    let multiformats = multiformats_wrap_value(sigil, &body);
    let sealed = {
        let mut v = vec![0x01, 0x00];
        v.extend_from_slice(&body);
        v
    };

    for (value, label) in [(&multiformats, "multiformats"), (&sealed, "sealed")] {
        // one wire of the build, whose attribute value carries the form
        let entry_len = (value.len() as u64).encode_into();
        let mut wire = Vec::new();
        wire.extend_from_slice(header);
        wire.extend_from_slice(codec);
        wire.push(0x00); // the empty message
        wire.push(0x01); // one attribute
        wire.push(id.code());
        wire.extend_from_slice(&entry_len);
        wire.extend_from_slice(value);
        let decoded = Multisig::try_from(wire.as_slice()).unwrap();
        assert_eq!(
            decoded.attributes.get(&id),
            Some(&body),
            "the {} form of the attribute value decodes to the body",
            label
        );
    }
}

/// the multiformats payload form of one attribute body
fn multiformats_wrap_value(sigil: u64, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&sigil.encode_into());
    v.extend_from_slice(&body.len().encode_into());
    v.extend_from_slice(body);
    v
}

/// the ciphertext attribute stays opaque in both forms
#[test]
fn test_ciphertext_attr_is_plain_in_both_forms() {
    let ms = payload_ms();

    // the wire and the sealed message carry no wrapper on it
    let wire = Vec::from(&ms);
    assert_eq!(
        find_attr_value_bytes(&wire, &[0xb9, 0x24], AttrId::EncryptedThresholdMeta),
        Some(&[0xde, 0xad][..]),
        "the multiformats wire carries the ciphertext as the plain bytes"
    );
    let sealed = ms.seal().expect("the multisig seals");
    assert_eq!(
        find_attr_value_bytes(&sealed, &[0x01, 0x00], AttrId::EncryptedThresholdMeta),
        Some(&[0xde, 0xad][..]),
        "the sealed message carries the ciphertext as the plain bytes"
    );
}

/// the disclosure mode keeps its one-varint body in both forms
#[test]
fn test_disclosure_body_is_form_independent() {
    let mode = ThresholdDisclosure::Partial;
    // the in-memory attribute value is one body in every form
    assert_eq!(
        mode.encode_into(),
        vec![0x01],
        "the body is one varint byte"
    );
    assert_eq!(
        mode.seal().expect("the disclosure seals"),
        vec![0x01, 0x00, 0x01],
        "the sealed body carries the header and the body"
    );
}

/// the body of a threshold metadata value rides the bytes every form writes
#[test]
fn test_standalone_payload_two_forms() {
    let meta = ThresholdMetadata::new(2, 3);

    // the sealed form
    assert_eq!(
        meta.seal().expect("the metadata seals"),
        vec![0x01, 0x00, 0x01, 0x02, 0x01, 0x03]
    );
    assert_eq!(
        ThresholdMetadata::open(&meta.seal().expect("the metadata seals")).unwrap(),
        meta,
        "the sealed form reads back"
    );

    // the body of the value, the bytes of the multiformats payload form
    assert_eq!(
        meta.encode_body(),
        vec![0x01, 0x02, 0x01, 0x03],
        "the body carries the presence byte and varuint of every field"
    );
}
