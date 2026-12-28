// SPDX-License-Identifier: Apache-2.0
//! The binary serde pass of the multiformats wire form
//!
//! Binary formats carry the bytes of the one wire form that the build
//! enables: a [`Multisig`] carries its multiformats outer wire, and a
//! payload value carries its multiformats payload form: the sigil varuint,
//! the body size varuint, and the body. This target needs the `serde` and
//! `multiformats` features.

use multi_codec::Codec;
#[cfg(feature = "bls12-381")]
use multi_sig::EncodedMultisig;
use multi_sig::{Builder, Multisig, ThresholdDisclosure, ThresholdMetaCipher, ThresholdMetadata};
use multi_trait::Null;
use serde_test::{Configure, Token, assert_tokens};

/// the sigil, codec, message, and attribute varints of an attribute wire
///
/// One wire of the `multisig` value with one payload attribute, byte for
/// byte: the outer wire carries the attribute in the multiformats payload
/// form, the sigil varuint, the body size varuint, and the body. The body of
/// the cipher attribute is the varuint of the codec, the varbytes length,
/// and the nonce.
#[test]
fn test_multisig_wire_wraps_payload_attrs() {
    let mut ms = Builder::new(Codec::Eddsa).try_build().unwrap();
    let cid = ThresholdMetaCipher::new(
        Codec::Es256K,
        vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ],
    );
    ms.attributes
        .insert(multi_sig::AttrId::ThresholdMetaCipher, cid.encode_body());

    assert_eq!(
        Vec::from(&ms),
        hex::decode("b924eda10300010915b180c10610e7a1030c0102030405060708090a0b0c").unwrap(),
        "the wire carries the cipher attribute in the multiformats payload form"
    );
}

/// the disclosure attribute of the wire carries its multiformats payload form
#[test]
fn test_multisig_wire_wraps_disclosure_attr() {
    let mut ms = Builder::new(Codec::Eddsa).try_build().unwrap();
    ms.attributes
        .insert(multi_sig::AttrId::ThresholdDisclosure, vec![0x01]);

    assert_eq!(
        Vec::from(&ms),
        hex::decode("b924eda10300010706b280c1060101").unwrap(),
        "the wire carries the disclosure attribute in the multiformats payload form"
    );
}

/// the AEAD ciphertext attribute stays opaque on the wire
///
/// The `EncryptedThresholdMeta` attribute is the ciphertext of a cipher, so
/// it reads and writes as the plain bytes with no payload wrapper.
#[test]
fn test_multisig_wire_keeps_ciphertext_attr_plain() {
    let mut ms = Builder::new(Codec::Eddsa).try_build().unwrap();
    ms.attributes
        .insert(multi_sig::AttrId::EncryptedThresholdMeta, vec![0xde, 0xad]);

    assert_eq!(
        Vec::from(&ms),
        hex::decode("b924eda10300010802dead").unwrap(),
        "the wire carries the ciphertext attribute as the plain bytes"
    );
}

/// every payload attribute of the outer wire decodes back to its BARE body
#[test]
fn test_attrs_decode_to_bare_bodies() {
    let mut ms = Builder::new(Codec::Eddsa).try_build().unwrap();
    let cid = ThresholdMetaCipher::new(
        Codec::Es256K,
        vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ],
    );
    ms.attributes
        .insert(multi_sig::AttrId::ThresholdMetaCipher, cid.encode_body());
    ms.attributes
        .insert(multi_sig::AttrId::ThresholdDisclosure, vec![0x01]);
    ms.attributes
        .insert(multi_sig::AttrId::EncryptedThresholdMeta, vec![0xde, 0xad]);

    let decoded = Multisig::try_from(Vec::from(&ms).as_slice()).unwrap();
    assert_eq!(
        decoded
            .attributes
            .get(&multi_sig::AttrId::ThresholdMetaCipher),
        Some(&cid.encode_body()),
        "the wrapped cipher attribute decodes to its body"
    );
    assert_eq!(
        decoded
            .attributes
            .get(&multi_sig::AttrId::ThresholdDisclosure),
        Some(&vec![0x01]),
        "the wrapped disclosure attribute decodes to its body"
    );
    assert_eq!(
        decoded
            .attributes
            .get(&multi_sig::AttrId::EncryptedThresholdMeta),
        Some(&vec![0xde, 0xad]),
        "the ciphertext attribute decodes to the plain bytes"
    );
}

/// the binary form of a payload value is its multiformats payload form
#[test]
fn test_threshold_metadata_serde_compact() {
    let meta = ThresholdMetadata::new(2, 3);

    assert_tokens(
        &meta.compact(),
        &[Token::BorrowedBytes(&[
            0xb0, 0x80, 0xc1, 0x06, 0x04, 0x01, 0x02, 0x01, 0x03,
        ])],
    );
}

#[test]
fn test_threshold_meta_cipher_serde_compact() {
    let cid = ThresholdMetaCipher::new(
        Codec::Es256K,
        vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ],
    );

    assert_tokens(
        &cid.compact(),
        &[Token::BorrowedBytes(&[
            0xb1, 0x80, 0xc1, 0x06, 0x10, 0xe7, 0xa1, 0x03, 0x0c, 0x01, 0x02, 0x03, 0x04, 0x05,
            0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ])],
    );
}

#[test]
fn test_threshold_disclosure_serde_compact() {
    assert_tokens(
        &ThresholdDisclosure::Partial.compact(),
        &[Token::BorrowedBytes(&[0xb2, 0x80, 0xc1, 0x06, 0x01, 0x01])],
    );
    assert_tokens(
        &ThresholdDisclosure::FullConfidential.compact(),
        &[Token::BorrowedBytes(&[0xb2, 0x80, 0xc1, 0x06, 0x01, 0x02])],
    );
}

#[test]
fn test_ed25519_serde_compact() {
    let ms = Builder::new(Codec::Eddsa)
        .with_signature_bytes(&[0u8; 64])
        .try_build()
        .unwrap();

    assert_tokens(
        &ms.compact(),
        &[Token::BorrowedBytes(&[
            185, 36, 237, 161, 3, 0, 1, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ])],
    )
}

#[test]
fn test_secp256k1_serde_compact() {
    let ms = Builder::new(Codec::Es256K)
        .with_signature_bytes(&[0u8; 64])
        .try_build()
        .unwrap();

    assert_tokens(
        &ms.compact(),
        &[Token::BorrowedBytes(&[
            185, 36, 231, 161, 3, 0, 1, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ])],
    )
}

#[cfg(feature = "bls12-381")]
#[test]
fn test_bls12381g1_serde_compact() {
    let ms = EncodedMultisig::try_from(
        "zvEpmKysTLofqideRPss5Rxttsnxkkom2xvwxZ3diG5NCWR3NZpE2qxvjyTBVAyo86smZ1sk3k6wvibxJhyU8LrsLR2x16cukcjSLF",
    )
    .unwrap()
    .to_inner();

    assert_tokens(
        &ms.compact(),
        &[Token::BorrowedBytes(&[
            185, 36, 129, 166, 192, 6, 0, 1, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ])],
    )
}

#[cfg(feature = "bls12-381")]
#[test]
fn test_bls12381g1_share_serde_compact() {
    let ms = EncodedMultisig::try_from(
        "hzr1ejjsyyayykybounzzo85hy3tfkhe19ro6k973bknezbqysqm4u9oax7yfx5t6wnuyz6rnfym7zttnrfajamxdoy91hyobyebonyaryrnykyeb",
    )
    .unwrap()
    .to_inner();

    // the pinned wire carries the codec varuint `84 a6 c0 06` of the
    // `bls12_381-g1-share-msig` code
    assert_tokens(
        &ms.compact(),
        &[Token::BorrowedBytes(&[
            185, 36, 132, 166, 192, 6, 0, 5, 0, 48, 152, 175, 120, 31, 124, 6, 98, 85, 113, 18,
            249, 33, 229, 127, 185, 10, 132, 139, 133, 192, 179, 151, 169, 254, 24, 127, 64, 87,
            238, 62, 160, 166, 11, 248, 130, 40, 23, 219, 198, 34, 33, 112, 156, 45, 227, 128, 63,
            46, 2, 1, 2, 3, 1, 3, 4, 1, 4, 5, 1, 1,
        ])],
    )
}

#[test]
fn test_null_multisig_serde_compact() {
    let ms = Multisig::null();
    assert_tokens(&ms.compact(), &[Token::BorrowedBytes(&[185, 36, 0, 0, 0])]);
}

#[test]
fn test_ed25519_cbor_round_trip() {
    let ms1 = Builder::new(Codec::Eddsa)
        .with_signature_bytes(&[0u8; 64])
        .try_build()
        .unwrap();
    let mut vec = Vec::new();
    ciborium::into_writer(&ms1, &mut vec).unwrap();
    let ms2: Multisig = ciborium::from_reader(vec.as_slice()).unwrap();
    assert_eq!(ms1, ms2);
}

#[test]
fn test_secp256k1_cbor_round_trip() {
    let ms1 = Builder::new(Codec::Es256K)
        .with_signature_bytes(&[0u8; 64])
        .try_build()
        .unwrap();
    let mut vec = Vec::new();
    ciborium::into_writer(&ms1, &mut vec).unwrap();
    let ms2: Multisig = ciborium::from_reader(vec.as_slice()).unwrap();
    assert_eq!(ms1, ms2);
}

#[cfg(feature = "bls12-381")]
#[test]
fn test_bls12381g1_cbor_round_trip() {
    let ms1 = Builder::new(Codec::Bls12381G1Msig)
        .with_signature_bytes(&[0u8; 64])
        .try_build()
        .unwrap();
    let mut vec = Vec::new();
    ciborium::into_writer(&ms1, &mut vec).unwrap();
    let ms2: Multisig = ciborium::from_reader(vec.as_slice()).unwrap();
    assert_eq!(ms1, ms2);
}

#[cfg(feature = "bls12-381")]
#[test]
fn test_bls12381g1_share_cbor_round_trip() {
    let ms1 = EncodedMultisig::try_from(
        "hzr1ejjsyyayykybounzzo85hy3tfkhe19ro6k973bknezbqysqm4u9oax7yfx5t6wnuyz6rnfym7zttnrfajamxdoy91hyobyebonyaryrnykyeb",
    )
    .unwrap()
    .to_inner();

    let mut vec = Vec::new();
    ciborium::into_writer(&ms1, &mut vec).unwrap();
    let ms2: Multisig = ciborium::from_reader(vec.as_slice()).unwrap();
    assert_eq!(ms1, ms2);
}

/// `AttrId` round-trips through ciborium: the non-readable serialize
/// carries the attr code, and the cbor integer decoder visits the widened
/// `u64`, so the `visit_u64` arm the fix adds narrows it back
#[test]
fn test_attrid_serde_ciborium() {
    use multi_sig::AttrId;

    let mut vec = Vec::new();
    ciborium::into_writer(&AttrId::Depth, &mut vec).unwrap();
    assert_eq!(vec, [0x0b]);
    let id: AttrId = ciborium::from_reader(vec.as_slice()).unwrap();
    assert!(id == AttrId::Depth);
}

/// a cbor integer above the attr-id space is a serde error, not a panic
///
/// The integer 267 truncates onto the code of `AttrId::Depth`, so a
/// narrowing that loses the high bits would decode it, and only the
/// checked `u8::try_from` rejects it
#[test]
fn test_attrid_serde_ciborium_rejects_code_above_255() {
    use multi_sig::AttrId;

    // the cbor integer 267: the major type 0 header with the two-byte body
    let raw = [0x19, 0x01, 0x0b];
    let decoded: Result<AttrId, _> = ciborium::from_reader(raw.as_slice());
    assert!(decoded.is_err());
}
