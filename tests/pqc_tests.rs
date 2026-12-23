// SPDX-License-Identifier: Apache-2.0
//! The `pqc` profile tests: the excluded codecs reject on dispatch
//!
//! With the `pqc` feature, every view dispatch of a classical scheme, a
//! classical+PQ hybrid, or a sub-384-bit hash-based row rejects with
//! `AttributesError::UnsupportedCodec` before any view builds, while the
//! post-quantum schemes and the 384/512-bit hash-based families dispatch.
//! The codec lists carry exactly the profile's members. The whole excluded
//! list rejects on the data view; the msig-coded members also reject on the
//! threshold and attributes views, and the share-coded members on the
//! threshold-attribute view. This target carries its needed features
//! through `required-features`, and the inner attributes mirror them.
#![cfg(all(
    feature = "pqc",
    feature = "bls12-381",
    feature = "lamport",
    feature = "xmss"
))]

use multi_codec::Codec;
use multi_sig::error::AttributesError;
use multi_sig::{Builder, Error, Multisig, SIG_CODECS, SIG_SHARE_CODECS, ViewBuilder};

/// the exact members of `SIG_CODECS` under the profile: no classical scheme,
/// no hybrid, no BLS12-381 row, no 256-bit hash-based row, no SHAKE128, and
/// no XMSS row, with the BLAKE3-512 row of each family as the new member
#[test]
fn test_pqc_sig_codecs_shape() {
    assert_eq!(
        SIG_CODECS.as_slice(),
        &[
            Codec::SlhDsaSha2128FMsig,
            Codec::SlhDsaSha2128SMsig,
            Codec::SlhDsaSha2192FMsig,
            Codec::SlhDsaSha2192SMsig,
            Codec::SlhDsaSha2256FMsig,
            Codec::SlhDsaSha2256SMsig,
            Codec::SlhDsaShake128FMsig,
            Codec::SlhDsaShake128SMsig,
            Codec::SlhDsaShake192FMsig,
            Codec::SlhDsaShake192SMsig,
            Codec::SlhDsaShake256FMsig,
            Codec::SlhDsaShake256SMsig,
            Codec::MlDsa65Msig,
            Codec::MlDsa87Msig,
            Codec::FnDsa512Msig,
            Codec::FnDsa1024Msig,
            Codec::Mayo1Msig,
            Codec::Mayo2Msig,
            Codec::Mayo3Msig,
            Codec::Mayo5Msig,
            Codec::LamportMerkleSha3512Sig,
            Codec::LamportMerkleSha3384Sig,
            Codec::LamportMerkleSha2512Sig,
            Codec::LamportMerkleSha2384Sig,
            Codec::LamportMerkleBlake2B512Sig,
            Codec::LamportMerkleShake256Sig,
            Codec::LamportMerkleBlake3512Sig,
            Codec::LamportSha3512Sig,
            Codec::LamportSha3384Sig,
            Codec::LamportSha2512Sig,
            Codec::LamportSha2384Sig,
            Codec::LamportBlake2B512Sig,
            Codec::LamportShake256Sig,
            Codec::LamportBlake3512Sig,
        ][..]
    );

    for (index, codec) in SIG_CODECS.iter().enumerate() {
        assert!(
            !SIG_CODECS[..index].contains(codec),
            "{codec:?} appears more than once in SIG_CODECS"
        );
    }
}

/// the exact members of `SIG_SHARE_CODECS` under the profile: the
/// 384/512-bit Merkle-Lamport share rows and the BLAKE3-512 share row
#[test]
fn test_pqc_sig_share_codecs_shape() {
    assert_eq!(
        SIG_SHARE_CODECS.as_slice(),
        &[
            Codec::LamportMerkleSha3512SigShare,
            Codec::LamportMerkleSha3384SigShare,
            Codec::LamportMerkleSha2512SigShare,
            Codec::LamportMerkleSha2384SigShare,
            Codec::LamportMerkleBlake2B512SigShare,
            Codec::LamportMerkleShake256SigShare,
            Codec::LamportMerkleBlake3512SigShare,
        ][..]
    );
}

/// the codecs the profile rejects, in dispatch-table order: the classical
/// schemes, every classical+PQ hybrid, the 256-bit Lamport and
/// Merkle-Lamport rows with SHAKE128, and every XMSS row
const EXCLUDED: &[Codec] = &[
    Codec::EddsaMsig,
    Codec::XeddsaMsig,
    Codec::Es256KMsig,
    Codec::Es256Msig,
    Codec::Es384Msig,
    Codec::Es521Msig,
    Codec::Rs256Msig,
    Codec::Bls12381G1Msig,
    Codec::Bls12381G2Msig,
    Codec::Bls12381G1ShareMsig,
    Codec::Bls12381G2ShareMsig,
    Codec::Ed25519Mayo2Msig,
    Codec::Ed25519Mldsa65Msig,
    Codec::Ed25519Fndsa512Msig,
    Codec::Bls12381G1Mldsa65Msig,
    Codec::Bls12381G1Fndsa512Msig,
    Codec::Bls12381G1Mayo1Msig,
    Codec::Bls12381G1Mayo2Msig,
    Codec::LamportSha3256Sig,
    Codec::LamportSha3256SigShare,
    Codec::LamportSha2256Sig,
    Codec::LamportSha2256SigShare,
    Codec::LamportBlake2S256Sig,
    Codec::LamportBlake2S256SigShare,
    Codec::LamportBlake3256Sig,
    Codec::LamportBlake3256SigShare,
    Codec::LamportShake128Sig,
    Codec::LamportShake128SigShare,
    Codec::LamportMerkleSha3256Sig,
    Codec::LamportMerkleSha3256SigShare,
    Codec::LamportMerkleSha2256Sig,
    Codec::LamportMerkleSha2256SigShare,
    Codec::LamportMerkleBlake2S256Sig,
    Codec::LamportMerkleBlake2S256SigShare,
    Codec::LamportMerkleBlake3256Sig,
    Codec::LamportMerkleBlake3256SigShare,
    Codec::LamportMerkleShake128Sig,
    Codec::LamportMerkleShake128SigShare,
    Codec::XmssSha210256Msig,
    Codec::XmssSha216256Msig,
    Codec::XmssSha220256Msig,
];

/// the msig-coded entries of [`EXCLUDED`]: the rows whose threshold and
/// attributes dispatches exist too
const EXCLUDED_MSIG: &[Codec] = &[
    Codec::EddsaMsig,
    Codec::XeddsaMsig,
    Codec::Es256KMsig,
    Codec::Es256Msig,
    Codec::Es384Msig,
    Codec::Es521Msig,
    Codec::Rs256Msig,
    Codec::Bls12381G1Msig,
    Codec::Bls12381G2Msig,
    Codec::Ed25519Mayo2Msig,
    Codec::Ed25519Mldsa65Msig,
    Codec::Ed25519Fndsa512Msig,
    Codec::Bls12381G1Mldsa65Msig,
    Codec::Bls12381G1Fndsa512Msig,
    Codec::Bls12381G1Mayo1Msig,
    Codec::Bls12381G1Mayo2Msig,
    Codec::XmssSha210256Msig,
    Codec::XmssSha216256Msig,
    Codec::XmssSha220256Msig,
];

/// the share-coded entries of [`EXCLUDED`]: the rows whose
/// threshold-attribute dispatch exists too
const EXCLUDED_SHARES: &[Codec] = &[
    Codec::Bls12381G1ShareMsig,
    Codec::Bls12381G2ShareMsig,
    Codec::LamportSha3256SigShare,
    Codec::LamportSha2256SigShare,
    Codec::LamportBlake2S256SigShare,
    Codec::LamportBlake3256SigShare,
    Codec::LamportShake128SigShare,
    Codec::LamportMerkleSha3256SigShare,
    Codec::LamportMerkleSha2256SigShare,
    Codec::LamportMerkleBlake2S256SigShare,
    Codec::LamportMerkleBlake3256SigShare,
    Codec::LamportMerkleShake128SigShare,
];

/// a placeholder multisig per codec; the builder validates none of the
/// lengths, so one 64-octet signature fits every row
fn dummy(codec: Codec) -> Multisig {
    Builder::new(codec)
        .with_signature_bytes(&[0u8; 64])
        .try_build()
        .unwrap()
}

/// extract the error from a view-build result; view trait objects carry no
/// `Debug` bound, so `unwrap_err` is unavailable here
fn build_err<T>(result: Result<T, Error>) -> Error {
    match result {
        Ok(_) => panic!("expected an error, got Ok"),
        Err(err) => err,
    }
}

/// every excluded codec rejects on the data view with the codec named
#[test]
fn test_excluded_codecs_reject_data_dispatch() {
    for &codec in EXCLUDED {
        let ms = dummy(codec);
        let err = build_err(ViewBuilder::new(&ms).data().build());
        assert!(
            matches!(
                &err,
                Error::Attributes(AttributesError::UnsupportedCodec(c)) if *c == codec
            ),
            "the `pqc` profile does not reject {codec:?} on the data view: {err:?}"
        );
    }
}

/// every msig-coded excluded codec also rejects on the threshold view and
/// on the attributes view
#[test]
fn test_excluded_msig_codecs_reject_threshold_dispatch() {
    for &codec in EXCLUDED_MSIG {
        let ms = dummy(codec);
        let err = build_err(ViewBuilder::new(&ms).threshold().build());
        assert!(
            matches!(
                &err,
                Error::Attributes(AttributesError::UnsupportedCodec(c)) if *c == codec
            ),
            "the `pqc` profile does not reject {codec:?} on the threshold view: {err:?}"
        );
        let err = build_err(ViewBuilder::new(&ms).attr().build());
        assert!(
            matches!(
                &err,
                Error::Attributes(AttributesError::UnsupportedCodec(c)) if *c == codec
            ),
            "the `pqc` profile does not reject {codec:?} on the attributes view: {err:?}"
        );
    }
}

/// every share-coded excluded codec also rejects on the threshold-attribute
/// view
#[test]
fn test_excluded_share_codecs_reject_threshold_attr_dispatch() {
    for &codec in EXCLUDED_SHARES {
        let ms = dummy(codec);
        let err = build_err(ViewBuilder::new(&ms).threshold_attr().build());
        assert!(
            matches!(
                &err,
                Error::Attributes(AttributesError::UnsupportedCodec(c)) if *c == codec
            ),
            "the `pqc` profile does not reject {codec:?} on the threshold-attribute view: {err:?}"
        );
    }
}

/// the retained codec list dispatches: every `SIG_CODECS` member builds its
/// data view, every `SIG_SHARE_CODECS` member builds its
/// threshold-attribute view, and the BLAKE3-512 rows are among them
#[test]
fn test_retained_codecs_dispatch() {
    assert!(SIG_CODECS.contains(&Codec::LamportBlake3512Sig));
    assert!(SIG_CODECS.contains(&Codec::LamportMerkleBlake3512Sig));
    assert!(SIG_SHARE_CODECS.contains(&Codec::LamportMerkleBlake3512SigShare));

    for codec in &SIG_CODECS {
        let ms = dummy(*codec);
        let result = ViewBuilder::new(&ms).data().build();
        assert!(
            result.is_ok(),
            "SIG_CODECS entry {codec:?} does not dispatch a data view under `pqc` (error {err:?})",
            err = result.err().map(|e| e.to_string())
        );
    }

    for codec in &SIG_SHARE_CODECS {
        let ms = dummy(*codec);
        let result = ViewBuilder::new(&ms).threshold_attr().build();
        assert!(
            result.is_ok(),
            "SIG_SHARE_CODECS entry {codec:?} does not dispatch a threshold-attribute view under `pqc` (error {err:?})",
            err = result.err().map(|e| e.to_string())
        );
    }
}
