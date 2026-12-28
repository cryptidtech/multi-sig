// SPDX-License-Identifier: Apache-2.0
//! The binary serde pass of the sealed VBARE wire form
//!
//! Binary formats carry the sealed messages of the schemas: a
//! [`Multisig`] carries its sealed message, and a payload value carries
//! the sealed message of its own schema. The human-readable struct form is
//! the same in both wire forms. This target needs the `serde` and `vbare`
//! features.

use multi_codec::Codec;
#[cfg(feature = "bls12-381")]
use multi_sig::EncodedMultisig;
use multi_sig::{Builder, Multisig, ThresholdDisclosure, ThresholdMetaCipher, ThresholdMetadata};
use multi_trait::Null;
use multi_util::serde::vbare::VbareValue;
use postcard::{from_bytes, to_stdvec};
use serde_json::{from_str, to_string};
use serde_test::{Configure, Token, assert_tokens};

#[test]
fn test_null_multisig_serde_sealed() {
    let ms = Multisig::null();
    assert_tokens(&ms.compact(), &[Token::BorrowedBytes(&[1, 0, 0, 0, 0])]);
}

#[test]
fn test_ed25519_serde_sealed() {
    let ms = Builder::new(Codec::Eddsa)
        .with_signature_bytes(&[0u8; 64])
        .try_build()
        .unwrap();

    assert_tokens(
        &ms.compact(),
        &[Token::BorrowedBytes(&[
            1, 0, 237, 161, 3, 0, 1, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ])],
    );
}

#[cfg(feature = "bls12-381")]
#[test]
fn test_bls12381g1_serde_sealed() {
    let ms = EncodedMultisig::try_from(
        "zvEpmKysTLofqideRPss5Rxttsnxkkom2xvwxZ3diG5NCWR3NZpE2qxvjyTBVAyo86smZ1sk3k6wvibxJhyU8LrsLR2x16cukcjSLF",
    )
    .unwrap()
    .to_inner();

    assert_tokens(
        &ms.compact(),
        &[Token::BorrowedBytes(&[
            1, 0, 129, 166, 192, 6, 0, 1, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ])],
    );
}

#[cfg(feature = "bls12-381")]
#[test]
fn test_bls12381g1_share_serde_sealed() {
    let ms = EncodedMultisig::try_from(
        "hzr1ejjsyyayykybounzzo85hy3tfkhe19ro6k973bknezbqysqm4u9oax7yfx5t6wnuyz6rnfym7zttnrfajamxdoy91hyobyebonyaryrnykyeb",
    )
    .unwrap()
    .to_inner();

    // the codec rides in the pinned sealed body: the codec varuint bytes
    // `84 a6 c0 06` of the `bls12_381-g1-share-msig` code

    assert_tokens(
        &ms.compact(),
        &[Token::BorrowedBytes(&[
            1, 0, 132, 166, 192, 6, 0, 5, 0, 48, 152, 175, 120, 31, 124, 6, 98, 85, 113, 18, 249,
            33, 229, 127, 185, 10, 132, 139, 133, 192, 179, 151, 169, 254, 24, 127, 64, 87, 238,
            62, 160, 166, 11, 248, 130, 40, 23, 219, 198, 34, 33, 112, 156, 45, 227, 128, 63, 46,
            2, 1, 2, 3, 1, 3, 4, 1, 4, 5, 1, 1,
        ])],
    );
}

/// the binary form of a payload value is its sealed message
#[test]
fn test_threshold_metadata_serde_sealed() {
    let meta = ThresholdMetadata::new(2, 3);

    assert_tokens(
        &meta.compact(),
        &[Token::BorrowedBytes(&[0x01, 0x00, 0x01, 0x02, 0x01, 0x03])],
    );
}

#[test]
fn test_threshold_meta_cipher_serde_sealed() {
    let cid = ThresholdMetaCipher::new(
        Codec::Es256K,
        vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ],
    );

    assert_tokens(
        &cid.compact(),
        &[Token::BorrowedBytes(&[
            0x01, 0x00, 0xe7, 0xa1, 0x03, 0x0c, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x09, 0x0a, 0x0b, 0x0c,
        ])],
    );
}

#[test]
fn test_threshold_disclosure_serde_sealed() {
    assert_tokens(
        &ThresholdDisclosure::Partial.compact(),
        &[Token::BorrowedBytes(&[0x01, 0x00, 0x01])],
    );
    assert_tokens(
        &ThresholdDisclosure::FullConfidential.compact(),
        &[Token::BorrowedBytes(&[0x01, 0x00, 0x02])],
    );
}

/// the sealed body of a `Multisig` carries the payload attributes sealed
#[test]
fn test_sealed_body_wraps_payload_attrs() {
    let mut ms = Builder::new(Codec::Eddsa).try_build().unwrap();
    let cid = ThresholdMetaCipher::new(
        Codec::Es256K,
        vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ],
    );
    ms.attributes
        .insert(multi_sig::AttrId::ThresholdMetaCipher, cid.encode_body());

    // the outer wire of this build wraps the payload attribute sealed
    assert_eq!(
        Vec::from(&ms),
        hex::decode("b924eda103000109120100e7a1030c0102030405060708090a0b0c").unwrap(),
        "the wire carries the cipher attribute in the sealed VBARE payload form"
    );

    // the sealed message carries every payload attribute sealed
    assert_eq!(
        ms.seal().expect("the multisig seals"),
        hex::decode("0100eda103000109120100e7a1030c0102030405060708090a0b0c").unwrap(),
        "the sealed message carries the cipher attribute in the sealed VBARE payload form"
    );

    // the attribute reads back as the BARE body
    let opened = Multisig::open(&ms.seal().expect("the multisig seals")).unwrap();
    assert_eq!(
        opened
            .attributes
            .get(&multi_sig::AttrId::ThresholdMetaCipher),
        Some(&cid.encode_body()),
        "the sealed cipher attribute decodes to its body"
    );
}

/// the AEAD ciphertext attribute stays opaque in the sealed body
#[test]
fn test_sealed_body_keeps_ciphertext_attr_plain() {
    let mut ms = Builder::new(Codec::Eddsa).try_build().unwrap();
    ms.attributes
        .insert(multi_sig::AttrId::EncryptedThresholdMeta, vec![0xde, 0xad]);

    assert_eq!(
        ms.seal().expect("the multisig seals"),
        hex::decode("0100eda10300010802dead").unwrap(),
        "the sealed message carries the ciphertext attribute as the plain bytes"
    );
    let opened = Multisig::open(&ms.seal().expect("the multisig seals")).unwrap();
    assert_eq!(
        opened
            .attributes
            .get(&multi_sig::AttrId::EncryptedThresholdMeta),
        Some(&vec![0xde, 0xad]),
        "the ciphertext attribute decodes to the plain bytes"
    );
}

/// the sealed form round-trips through CBOR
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

/// the sealed form round-trips through postcard
#[test]
fn test_ed25519_serde_postcard() {
    let ms1 = Builder::new(Codec::Eddsa)
        .with_signature_bytes(&[0u8; 64])
        .try_build()
        .unwrap();
    let v = to_stdvec(&ms1).unwrap();
    let ms2: Multisig = from_bytes(&v).unwrap();
    assert_eq!(ms1, ms2);
}

#[test]
fn test_threshold_payload_serde_postcard() {
    let meta1 = ThresholdMetadata::new(2, 3);
    let v = to_stdvec(&meta1).unwrap();
    assert_eq!(meta1, from_bytes::<ThresholdMetadata>(&v).unwrap());

    let cid1 = ThresholdMetaCipher::new(
        Codec::Es256K,
        vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ],
    );
    let v = to_stdvec(&cid1).unwrap();
    assert_eq!(cid1, from_bytes::<ThresholdMetaCipher>(&v).unwrap());

    let mode1 = ThresholdDisclosure::FullConfidential;
    let v = to_stdvec(&mode1).unwrap();
    assert_eq!(mode1, from_bytes::<ThresholdDisclosure>(&v).unwrap());
}

/// the readable form is the same in the sealed form build
#[test]
fn test_ed25519_serde_json() {
    let ms1 = Builder::new(Codec::Eddsa)
        .with_signature_bytes(&[0u8; 64])
        .try_build()
        .unwrap();
    let s = to_string(&ms1).unwrap();
    let ms2: Multisig = from_str(&s).unwrap();
    assert_eq!(ms1, ms2);
}

#[test]
fn test_threshold_metadata_serde_json() {
    let meta1 = ThresholdMetadata::new(2, 3);
    let s = to_string(&meta1).unwrap();
    let meta2: ThresholdMetadata = from_str(&s).unwrap();
    assert_eq!(meta1, meta2);
}

/// `AttrId` round-trips through postcard: the non-readable serialize
/// carries the attr code as a plain `u8`, and the deserialize reads the
/// same wire back. `postcard` rejects `deserialize_any`, so before the
/// dispatch fix this decode failed outright
#[test]
fn test_attrid_serde_postcard() {
    use multi_sig::AttrId;

    let v = to_stdvec(&AttrId::Depth).unwrap();
    assert_eq!(v, [AttrId::Depth.code()]);
    let id: AttrId = from_bytes(&v).unwrap();
    assert!(id == AttrId::Depth);
}

/// a `Multisig` carrying payload attributes round-trips through postcard,
/// so the fix does not move the wire form of the crate
#[test]
fn test_multisig_with_attributes_serde_postcard() {
    let mut ms1 = Builder::new(Codec::Eddsa)
        .with_signature_bytes(&[0u8; 64])
        .try_build()
        .unwrap();
    ms1.attributes
        .insert(multi_sig::AttrId::ThresholdDisclosure, vec![0x01]);
    ms1.attributes
        .insert(multi_sig::AttrId::EncryptedThresholdMeta, vec![0xde, 0xad]);

    let v = to_stdvec(&ms1).unwrap();
    let ms2: Multisig = from_bytes(&v).unwrap();
    assert_eq!(ms1, ms2);
}

/// an attr code above the attr-id space is a serde error, not a panic
#[test]
fn test_attrid_serde_postcard_rejects_unknown_code() {
    use multi_sig::AttrId;

    assert!(from_bytes::<AttrId>(&[0xff]).is_err());
}
