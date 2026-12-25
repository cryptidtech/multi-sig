// SPDX-License-Identifier: Apache-2.0
//! Lamport one-time hash-based signature multisig view (SHA3-256/384/512,
//! SHA2-256/384/512, BLAKE2b-512, BLAKE2s-256, BLAKE3-256, BLAKE3-512, and
//! SHAKE-128/256; the 512-bit BLAKE3 digest is the 64-octet XOF squeeze),
//! including threshold signature-share accumulation and combination.
//!
//! Threshold model: unlike BLS (scalar-identifier interpolation over the group),
//! `lamport_signature_plus` signature shares are opaque byte blobs that embed
//! their own GF(256) identifier and are combined internally. So the accumulator
//! is simply a length-prefixed list of share blobs stored in the multisig's
//! `ThresholdData`; [`combine`](ThresholdView::combine) hands them to
//! `lamport_signature_plus::Signature::<Digest>::combine`.

use crate::ms::encode_varbytes_into;
use crate::{
    AttrId, AttrView, Builder, ConvView, DataView, Error, MAX_THRESHOLD_PARTICIPANTS, Multisig,
    ThresholdAttrView, ThresholdView,
    error::{AttributesError, SharesError},
    views::{ThresholdDisclosure, dispatch::dispatch_data_view},
};
use blake2::{Blake2b512, Blake2s256};
use lamport_signature_plus::{
    LamportDigest, LamportExtendableDigest, LamportFixedDigest, Signature, SignatureShare,
};
use multi_codec::Codec;
use multi_trait::TryDecodeFrom;
use multi_util::{CodecInfo as _, Varbytes, Varuint};
use sha2::{Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Sha3_512};
use shake::{Shake128, Shake256};

pub(crate) type Sha3_256Digest = LamportFixedDigest<Sha3_256>;
pub(crate) type Sha3_384Digest = LamportFixedDigest<Sha3_384>;
pub(crate) type Sha3_512Digest = LamportFixedDigest<Sha3_512>;
pub(crate) type Sha2_256Digest = LamportFixedDigest<Sha256>;
pub(crate) type Sha2_384Digest = LamportFixedDigest<Sha384>;
pub(crate) type Sha2_512Digest = LamportFixedDigest<Sha512>;
pub(crate) type Blake2b512Digest = LamportFixedDigest<Blake2b512>;
pub(crate) type Blake2s256Digest = LamportFixedDigest<Blake2s256>;
pub(crate) type Shake128Digest = LamportExtendableDigest<Shake128>;
pub(crate) type Shake256Digest = LamportExtendableDigest<Shake256>;

/// BLAKE3 digest for Lamport (not a RustCrypto/hashes crate, so direct impl).
#[derive(Copy, Clone, Debug, Default)]
pub struct Blake3_256Digest;

impl LamportDigest for Blake3_256Digest {
    fn digest_size_in_bits() -> usize {
        256
    }

    fn digest(data: &[u8]) -> Vec<u8> {
        blake3::hash(data).as_bytes().to_vec()
    }
}

/// BLAKE3 512-bit digest for Lamport: the XOF squeeze of the default BLAKE3
/// hasher into 64 octets (not a RustCrypto/hashes crate, so direct impl).
#[derive(Copy, Clone, Debug, Default)]
pub struct Blake3_512Digest;

impl LamportDigest for Blake3_512Digest {
    fn digest_size_in_bits() -> usize {
        512
    }

    fn digest(data: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 64];
        blake3::Hasher::new()
            .update(data)
            .finalize_xof()
            .fill(&mut out);
        out
    }
}

pub(crate) struct View<'a> {
    ms: &'a Multisig,
}

impl<'a> TryFrom<&'a Multisig> for View<'a> {
    type Error = Error;

    fn try_from(ms: &'a Multisig) -> Result<Self, Self::Error> {
        Ok(Self { ms })
    }
}

/// Map a Lamport signature codec (the accumulator) to its signature-share codec.
fn share_codec(codec: Codec) -> Result<Codec, Error> {
    match codec {
        Codec::LamportSha3256Sig => Ok(Codec::LamportSha3256SigShare),
        Codec::LamportSha3384Sig => Ok(Codec::LamportSha3384SigShare),
        Codec::LamportSha3512Sig => Ok(Codec::LamportSha3512SigShare),
        Codec::LamportSha2256Sig => Ok(Codec::LamportSha2256SigShare),
        Codec::LamportSha2384Sig => Ok(Codec::LamportSha2384SigShare),
        Codec::LamportSha2512Sig => Ok(Codec::LamportSha2512SigShare),
        Codec::LamportBlake2B512Sig => Ok(Codec::LamportBlake2B512SigShare),
        Codec::LamportBlake2S256Sig => Ok(Codec::LamportBlake2S256SigShare),
        Codec::LamportBlake3256Sig => Ok(Codec::LamportBlake3256SigShare),
        Codec::LamportBlake3512Sig => Ok(Codec::LamportBlake3512SigShare),
        Codec::LamportShake128Sig => Ok(Codec::LamportShake128SigShare),
        Codec::LamportShake256Sig => Ok(Codec::LamportShake256SigShare),
        _ => Err(Error::UnsupportedAlgorithm(codec.to_string())),
    }
}

/// Generic combine: parse share blobs, call `Signature::<T>::combine`, return
/// the combined signature bytes.
fn combine_signatures<T: LamportDigest>(
    signature_share_bytes: &[Vec<u8>],
) -> Result<Vec<u8>, String> {
    let shares = signature_share_bytes
        .iter()
        .map(|b| SignatureShare::<T>::from_bytes(b))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(Signature::<T>::combine(&shares)
        .map_err(|e| e.to_string())?
        .to_bytes())
}

/// Combine Lamport signature-share blobs into a full signature under the given
/// accumulator codec.
fn combine_blobs(codec: Codec, blobs: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
    match codec {
        Codec::LamportSha3256Sig => combine_signatures::<Sha3_256Digest>(blobs),
        Codec::LamportSha3384Sig => combine_signatures::<Sha3_384Digest>(blobs),
        Codec::LamportSha3512Sig => combine_signatures::<Sha3_512Digest>(blobs),
        Codec::LamportSha2256Sig => combine_signatures::<Sha2_256Digest>(blobs),
        Codec::LamportSha2384Sig => combine_signatures::<Sha2_384Digest>(blobs),
        Codec::LamportSha2512Sig => combine_signatures::<Sha2_512Digest>(blobs),
        Codec::LamportBlake2B512Sig => combine_signatures::<Blake2b512Digest>(blobs),
        Codec::LamportBlake2S256Sig => combine_signatures::<Blake2s256Digest>(blobs),
        Codec::LamportBlake3256Sig => combine_signatures::<Blake3_256Digest>(blobs),
        Codec::LamportBlake3512Sig => combine_signatures::<Blake3_512Digest>(blobs),
        Codec::LamportShake128Sig => combine_signatures::<Shake128Digest>(blobs),
        Codec::LamportShake256Sig => combine_signatures::<Shake256Digest>(blobs),
        _ => return Err(Error::UnsupportedAlgorithm(codec.to_string())),
    }
    .map_err(|e| SharesError::ShareCombineFailed(e).into())
}

/// Encode a list of signature-share blobs: `Varuint(count) || Varbytes(blob)*`.
fn encode_shares(blobs: &[Vec<u8>]) -> Vec<u8> {
    let mut out: Vec<u8> = Varuint(blobs.len()).into();
    for blob in blobs {
        encode_varbytes_into(&mut out, blob);
    }
    out
}

/// Decode the share-blob list stored in `ThresholdData`.
fn decode_shares(data: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let (count, mut ptr) =
        Varuint::<usize>::try_decode_from(data).map_err(|_| SharesError::MissingShareData)?;
    let mut out = Vec::with_capacity(*count);
    for _ in 0..*count {
        let (blob, rest) =
            Varbytes::try_decode_from(ptr).map_err(|_| SharesError::MissingShareData)?;
        out.push(blob.to_inner());
        ptr = rest;
    }
    Ok(out)
}

/// Read the accumulated share blobs from this multisig's `ThresholdData`
/// (empty if none have been added yet).
fn accumulated(ms: &Multisig) -> Result<Vec<Vec<u8>>, Error> {
    match ms.attributes.get(&AttrId::ThresholdData) {
        Some(data) => decode_shares(data),
        None => Ok(Vec::new()),
    }
}

impl<'a> AttrView for View<'a> {
    fn payload_encoding(&self) -> Result<Codec, Error> {
        let v = self
            .ms
            .attributes
            .get(&AttrId::PayloadEncoding)
            .ok_or(AttributesError::MissingPayloadEncoding)?;
        crate::ms::codec_from_attr_bytes(v.as_slice())
    }
    fn scheme(&self) -> Result<u8, Error> {
        Ok(0)
    }
}

impl<'a> DataView for View<'a> {
    fn sig_bytes(&self) -> Result<Vec<u8>, Error> {
        let sig = self
            .ms
            .attributes
            .get(&AttrId::SigData)
            .ok_or(AttributesError::MissingSignature)?;
        Ok(sig.clone())
    }
}

impl<'a> ConvView for View<'a> {
    fn to_ssh_signature(&self) -> Result<ssh_key::Signature, Error> {
        Err(Error::UnsupportedAlgorithm(
            "Lamport not supported in SSH signature format".into(),
        ))
    }
}

impl<'a> ThresholdAttrView for View<'a> {
    fn threshold(&self) -> Result<usize, Error> {
        let v = self
            .ms
            .attributes
            .get(&AttrId::Threshold)
            .ok_or(AttributesError::MissingThreshold)?;
        Ok(*Varuint::<usize>::try_from(v.as_slice())?)
    }
    fn limit(&self) -> Result<usize, Error> {
        let v = self
            .ms
            .attributes
            .get(&AttrId::Limit)
            .ok_or(AttributesError::MissingLimit)?;
        Ok(*Varuint::<usize>::try_from(v.as_slice())?)
    }
    fn identifier(&self) -> Result<&[u8], Error> {
        Ok(self
            .ms
            .attributes
            .get(&AttrId::ShareIdentifier)
            .ok_or(AttributesError::MissingIdentifier)?
            .as_slice())
    }
    fn threshold_data(&self) -> Result<&[u8], Error> {
        Ok(self
            .ms
            .attributes
            .get(&AttrId::ThresholdData)
            .ok_or(AttributesError::MissingThresholdData)?
            .as_slice())
    }
}

impl<'a> ThresholdView for View<'a> {
    /// Rebuild the individual signature-share multisigs from the accumulator.
    fn shares(&self) -> Result<Vec<Multisig>, Error> {
        let share_codec = share_codec(self.ms.codec)?;
        accumulated(self.ms)?
            .into_iter()
            .map(|blob| {
                Builder::new(share_codec)
                    .with_message_bytes(&self.ms.message.as_slice())
                    .with_signature_bytes(&blob)
                    .try_build()
            })
            .collect()
    }

    /// Lamport shares do not use encrypted threshold params; delegate to
    /// [`shares`](Self::shares) and ignore the disclosure mode.
    fn shares_with_disclosure(
        &self,
        _mode: ThresholdDisclosure,
        _meta_key: Option<&[u8]>,
    ) -> Result<Vec<Multisig>, Error> {
        self.shares()
    }

    /// Add a Lamport signature share to the accumulator.
    fn add_share(&self, share: &Multisig) -> Result<Multisig, Error> {
        let share_codec = share_codec(self.ms.codec)?;
        if share.codec() != share_codec {
            return Err(SharesError::ShareTypeMismatch.into());
        }
        // the accumulator takes the share of its own message; a share that
        // carries no message rides the accumulator's message (a Lamport
        // share blob signs the message, while it carries none itself)
        if !share.message.is_empty() && share.message != self.ms.message {
            return Err(SharesError::MessageMismatch.into());
        }
        let blob = dispatch_data_view(share)?.sig_bytes()?;
        let blobs = accumulated(self.ms)?;
        // detect a duplicate share blob
        if blobs.contains(&blob) {
            return Err(SharesError::DuplicateShare.into());
        }
        // the accumulator keeps its declared limit on the share count, and
        // a bare accumulator stays within the participant cap
        if blobs.len() >= self.limit().ok().unwrap_or(MAX_THRESHOLD_PARTICIPANTS) {
            return Err(SharesError::TooManyShares.into());
        }
        let mut blobs = blobs;
        blobs.push(blob);
        let mut builder = Builder::new(self.ms.codec)
            .with_message_bytes(&self.ms.message.as_slice())
            .with_threshold_data(&encode_shares(&blobs));
        // the declared threshold and limit of the accumulator ride every
        // accumulated share
        if let Ok(declared) = self.threshold() {
            builder = builder.with_threshold(declared);
        }
        if let Ok(declared) = self.limit() {
            builder = builder.with_limit(declared);
        }
        builder.try_build()
    }

    /// Lamport shares do not use encrypted threshold params; delegate to
    /// [`add_share`](Self::add_share) and ignore the meta_key.
    fn add_share_with_meta(
        &self,
        share: &Multisig,
        _meta_key: Option<&[u8]>,
    ) -> Result<Multisig, Error> {
        self.add_share(share)
    }

    /// Combine the accumulated shares into a full Lamport signature.
    fn combine(&self) -> Result<Multisig, Error> {
        let blobs = accumulated(self.ms)?;
        if blobs.is_empty() {
            return Err(SharesError::NotEnoughShares.into());
        }
        let sig = combine_blobs(self.ms.codec, &blobs)?;
        Builder::new(self.ms.codec)
            .with_message_bytes(&self.ms.message.as_slice())
            .with_signature_bytes(&sig)
            .try_build()
    }

    /// Lamport does not use encrypted threshold params; delegate to
    /// [`combine`](Self::combine) and ignore the meta_key.
    fn combine_with_meta(&self, _meta_key: Option<&[u8]>) -> Result<Multisig, Error> {
        self.combine()
    }
}

#[cfg(all(test, feature = "lamport"))]
mod tests {
    use super::*;
    use crate::views::builder::ViewBuilder;

    /// MS-05: the one-time accumulator rejects the same share blob twice
    #[test]
    #[cfg(not(feature = "pqc"))]
    fn test_accumulator_rejects_duplicate_share() {
        let acc = Builder::new(Codec::LamportSha2256Sig)
            .with_message_bytes(b"the message")
            .with_threshold(1)
            .with_limit(2)
            .try_build()
            .unwrap();
        let next = ViewBuilder::new(&acc)
            .threshold()
            .build()
            .unwrap()
            .add_share(&share_of(b"same blob"))
            .unwrap();
        let second = ViewBuilder::new(&next)
            .threshold()
            .build()
            .unwrap()
            .add_share(&share_of(b"same blob"));
        assert!(second.is_err());
    }

    /// MS-05: the one-time accumulator rejects a share that signs another
    /// message
    #[test]
    #[cfg(not(feature = "pqc"))]
    fn test_accumulator_rejects_foreign_message() {
        let acc = Builder::new(Codec::LamportSha2256Sig)
            .with_message_bytes(b"the message")
            .with_threshold(1)
            .with_limit(2)
            .try_build()
            .unwrap();
        let mut share = share_of(b"the blob");
        share.message = b"another message".to_vec();
        let added = ViewBuilder::new(&acc)
            .threshold()
            .build()
            .unwrap()
            .add_share(&share);
        assert!(added.is_err());
    }

    /// MS-05: the one-time accumulator enforces its declared limit on the
    /// share count
    #[test]
    #[cfg(not(feature = "pqc"))]
    fn test_accumulator_enforces_declared_limit() {
        let acc = Builder::new(Codec::LamportSha2256Sig)
            .with_message_bytes(b"the message")
            .with_threshold(1)
            .with_limit(1)
            .try_build()
            .unwrap();
        let next = ViewBuilder::new(&acc)
            .threshold()
            .build()
            .unwrap()
            .add_share(&share_of(b"the first blob"))
            .unwrap();
        let second = ViewBuilder::new(&next)
            .threshold()
            .build()
            .unwrap()
            .add_share(&share_of(b"the second blob"));
        assert!(second.is_err());
    }

    /// One one-time-Lamport share of the test blob
    fn share_of(blob: &[u8]) -> Multisig {
        Builder::new(Codec::LamportSha2256SigShare)
            .with_message_bytes(b"the message")
            .with_signature_bytes(&[blob, &[0u8; 32]].concat())
            .try_build()
            .unwrap()
    }
}
