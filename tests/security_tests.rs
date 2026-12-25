// SPDX-License-Identifier: Apache-2.0
//! Security-focused tests for multi-sig

use multi_codec::Codec;
use multi_sig::{Builder, Error, Multisig};
// The share-add pins build classical BLS rows, which the pqc profile
// rejects, so the BLS helpers and their imports ride the same gate.
#[cfg(not(feature = "pqc"))]
use multi_sig::{MAX_THRESHOLD_PARTICIPANTS, ViewBuilder};

/// MS-03: a multisig decode rejects bytes that trail the attribute list
#[test]
fn test_multisig_try_from_rejects_trailing_bytes() {
    let ms = Builder::new(Codec::Bls12381G1Msig)
        .with_signature_bytes(&[0u8; 96])
        .try_build()
        .unwrap();
    let mut wire = Vec::from(&ms);
    wire.push(0xaa);
    assert!(Multisig::try_from(wire.as_slice()).is_err());
}

/// A BLS12-381-G1 accumulator with the declared threshold and limit
#[cfg(not(feature = "pqc"))]
fn bls_accumulator() -> Multisig {
    Builder::new(Codec::Bls12381G1Msig)
        .with_message_bytes(b"the message")
        .with_threshold(2)
        .with_limit(3)
        .try_build()
        .unwrap()
}

/// One BLS12-381-G1 signature share with the claimed threshold and limit
#[cfg(not(feature = "pqc"))]
fn bls_share_with_codec(codec: Codec, threshold: usize, limit: usize, id_byte: u8) -> Multisig {
    let identifier = [id_byte; 32];
    Builder::new(codec)
        .with_message_bytes(b"the message")
        .with_signature_bytes(&[10u8; 48])
        .with_identifier(&identifier)
        .with_threshold(threshold)
        .with_limit(limit)
        .with_scheme(0)
        .try_build()
        .unwrap()
}

/// One BLS12-381-G1 signature share with the claimed threshold and limit
#[cfg(not(feature = "pqc"))]
fn bls_share(threshold: usize, limit: usize, id_byte: u8) -> Multisig {
    bls_share_with_codec(Codec::Bls12381G1ShareMsig, threshold, limit, id_byte)
}

/// Add a share to the accumulator under the threshold view
#[cfg(not(feature = "pqc"))]
fn add(accumulator: &Multisig, share: &Multisig) -> Result<Multisig, Error> {
    ViewBuilder::new(accumulator)
        .threshold()
        .build()?
        .add_share(share)
}

/// MS-04: the accumulator keeps its declared threshold, a share that claims
/// another threshold rejects
#[test]
#[cfg(not(feature = "pqc"))]
fn test_add_share_rejects_threshold_mismatch() {
    let acc = bls_accumulator();
    let share = bls_share(5, 3, 1);
    assert!(add(&acc, &share).is_err());
}

/// MS-04: the accumulator keeps its declared limit, a share that claims
/// another limit rejects
#[test]
#[cfg(not(feature = "pqc"))]
fn test_add_share_rejects_limit_mismatch() {
    let acc = bls_accumulator();
    let share = bls_share(2, 7, 1);
    assert!(add(&acc, &share).is_err());
}

/// MS-04: the accumulator keeps its first-share limits, a later share with
/// another claim rejects on a bare accumulator
#[test]
#[cfg(not(feature = "pqc"))]
fn test_add_share_rejects_first_share_limits_above_the_cap() {
    let acc = Builder::new(Codec::Bls12381G1Msig)
        .with_message_bytes(b"the message")
        .try_build()
        .unwrap();
    // t above n and a limit above the participant cap, both reject
    let share = bls_share(5, 3, 1);
    assert!(add(&acc, &share).is_err());
    let acc = Builder::new(Codec::Bls12381G1Msig)
        .with_message_bytes(b"the message")
        .try_build()
        .unwrap();
    let share = bls_share(2, MAX_THRESHOLD_PARTICIPANTS + 1, 1);
    assert!(add(&acc, &share).is_err());
}

/// MS-04: a share that signs another message rejects
#[test]
#[cfg(not(feature = "pqc"))]
fn test_add_share_rejects_foreign_message() {
    let acc = bls_accumulator();
    let mut share = bls_share(2, 3, 1);
    share.message = b"another message".to_vec();
    assert!(add(&acc, &share).is_err());
}

/// MS-04: a share of another signal family (a G2 share) rejects on a G1
/// accumulator: the accumulator codec maps to exactly one share codec
#[test]
#[cfg(not(feature = "pqc"))]
fn test_add_share_rejects_foreign_share_codec() {
    let acc = bls_accumulator();
    let share = bls_share_with_codec(Codec::Bls12381G2ShareMsig, 2, 3, 1);
    assert!(add(&acc, &share).is_err());
}

/// MS-04: a share whose payload encoding disagrees with the accumulator's
/// rejects
#[test]
#[cfg(not(feature = "pqc"))]
fn test_add_share_rejects_payload_encoding_mismatch() {
    let acc = Builder::new(Codec::Bls12381G1Msig)
        .with_message_bytes(b"the message")
        .with_threshold(2)
        .with_limit(3)
        .with_payload_encoding(Codec::Identity)
        .try_build()
        .unwrap();
    let share = Builder::new(Codec::Bls12381G1ShareMsig)
        .with_message_bytes(b"the message")
        .with_signature_bytes(&[10u8; 48])
        .with_identifier(&[1u8; 32])
        .with_threshold(2)
        .with_limit(3)
        .with_scheme(0)
        .with_payload_encoding(Codec::Raw)
        .try_build()
        .unwrap();
    assert!(add(&acc, &share).is_err());
}

/// MS-04: the accumulator enforces its declared limit on the share count
#[test]
#[cfg(not(feature = "pqc"))]
fn test_add_share_enforces_declared_limit() {
    let acc = bls_accumulator();
    // t = 2 and n = 3: the third share is fine, the fourth overflows the
    // declared limit
    let acc = add(&acc, &bls_share(2, 3, 1)).unwrap();
    let acc = add(&acc, &bls_share(2, 3, 2)).unwrap();
    let acc = add(&acc, &bls_share(2, 3, 3)).unwrap();
    let fourth = add(&acc, &bls_share(2, 3, 4));
    assert!(fourth.is_err());
}

/// MS-08: the readable decode enforces the total decoded-size cap the wire
/// decode enforces
///
/// The readable `Multisig` deserializer exists in exactly one build: the
/// `serde` and `multiformats` features without the `vbare` feature, which
/// gates this test the same way.
#[cfg(all(feature = "serde", feature = "multiformats", not(feature = "vbare")))]
#[test]
fn test_readable_decode_enforces_total_cap() {
    use multi_util::Varuint;

    // six attribute values of 2.8 MiB each: 16.8 MiB in total, above
    // MAX_DECODED_SIZE, but below the 16 MiB per-value cap of a Varbytes
    let chunk = vec![0u8; 2_800_000];
    let value = |chunk: &[u8]| -> String {
        let mut bytes: Vec<u8> = Varuint(chunk.len()).into();
        bytes.extend_from_slice(chunk);
        format!("f{}", hex::encode(bytes))
    };
    let json = format!(
        "{{\"codec\":\"eddsa-msig\",\"message\":\"f00\",\"attributes\":[{}]}}",
        [
            "sig-data",
            "scheme",
            "threshold",
            "limit",
            "share-identifier",
            "threshold-data",
        ]
        .map(|name| format!("[\"{name}\",\"{}\"]", value(&chunk)))
        .join(",")
    );
    let decoded: Result<Multisig, _> = serde_json::from_str(&json);
    assert!(
        decoded.is_err(),
        "the readable decode ran past the total cap"
    );
}

/// Test that unsupported codec creates builder
#[test]
fn test_builder_creation() {
    // Builder can be created with any codec
    let _builder = Builder::new(Codec::Ed25519Pub);
    // Success is creating the builder
}

/// Test that empty signature data is handled
#[test]
fn test_empty_data_handling() {
    let builder = Builder::new(Codec::Ed25519Pub);
    let result = builder.with_signature_bytes(&[]).try_build();
    // Should handle empty data gracefully
    let _ = result;
}

/// Test malformed multisig data
#[test]
fn test_malformed_data() {
    // Invalid varint
    let invalid = vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    let result = Multisig::try_from(invalid.as_ref());
    assert!(result.is_err());
}

/// Test truncated multisig
#[test]
fn test_truncated_data() {
    let truncated = vec![0xB9, 0x24]; // Multisig sigil 0x1239 as varuint, no payload
    let result = Multisig::try_from(truncated.as_ref());
    assert!(result.is_err());
}

/// Test empty bytes
#[test]
fn test_empty_bytes() {
    let empty: &[u8] = &[];
    let result = Multisig::try_from(empty);
    assert!(result.is_err());
}

/// Test concurrent signature creation
#[test]
fn test_concurrent_creation() {
    use std::sync::Arc;
    use std::thread;

    let data = Arc::new(b"concurrent test".to_vec());
    let mut handles = vec![];

    for _ in 0..4 {
        let data_clone = Arc::clone(&data);
        let handle = thread::spawn(move || {
            for _ in 0..5 {
                let builder = Builder::new(Codec::Ed25519Pub);
                let _ = builder
                    .with_signature_bytes(data_clone.as_ref())
                    .try_build();
            }
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }
}

/// Test error types are Send + Sync
#[test]
fn test_error_send_sync() {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    assert_send::<Error>();
    assert_sync::<Error>();
}
