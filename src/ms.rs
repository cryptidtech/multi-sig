// SPDX-License-Identifier: Apache-2.0
#[cfg(feature = "bls12-381")]
use crate::views::bls12381::{self, SchemeTypeId};
use crate::{
    AttrId, Error,
    views::{ThresholdDisclosure, dispatch, secp256k1, threshold_meta},
};
#[cfg(feature = "bls12-381")]
use blsful::{
    Signature, SignatureShare,
    inner_types::{GroupEncoding, PrimeField},
    vsss_rs::Share,
};
use multi_base::Base;
use multi_codec::Codec;
use multi_trait::{EncodeInto, Null, TryDecodeFrom};
use multi_util::{BaseEncoded, CodecInfo, EncodingInfo, Varbytes, Varuint};
use std::{collections::BTreeMap, fmt};

/// the number of BLS12-381 codecs in each of [`SIG_CODECS`] (G1, G2) and
/// [`SIG_SHARE_CODECS`] (G1 share, G2 share)
#[cfg(not(feature = "pqc"))]
const BLS_CODEC_COUNT: usize = if cfg!(feature = "bls12-381") { 2 } else { 0 };

/// the number of XMSS codecs in [`SIG_CODECS`]
#[cfg(all(feature = "lamport", not(feature = "pqc")))]
const XMSS_CODEC_COUNT: usize = if cfg!(feature = "xmss") { 3 } else { 0 };

/// The optional `multi-hash` dependency serves the `pqc` profile through
/// feature forwarding alone (`pqc = ["multi-hash/pqc"]`), so a `pqc` build
/// of every family crate agrees on the digest policy. The crate-level
/// reference below pins the dependency for the dependency linter, which
/// otherwise sees no code use of the forwarded dependency.
#[cfg(feature = "pqc")]
#[allow(unused_imports)]
use multi_hash;

/// the number of hash-based codecs of [`SIG_CODECS`] under `pqc`: zero
/// without the `lamport` feature, or with it the six 384/512-bit Lamport
/// rows, the six 384/512-bit Merkle-Lamport rows, and the BLAKE3-512 pair of
/// each family
#[cfg(feature = "pqc")]
const PQC_SIG_LAMPORT_COUNT: usize = if cfg!(feature = "lamport") { 14 } else { 0 };

/// the number of hash-based codecs of [`SIG_SHARE_CODECS`] under `pqc`: zero
/// without the `lamport` feature, or with it the six 384/512-bit
/// Merkle-Lamport rows and the BLAKE3-512 row
#[cfg(feature = "pqc")]
const PQC_SIG_SHARE_LAMPORT_COUNT: usize = if cfg!(feature = "lamport") { 7 } else { 0 };

/// the list of signature codecs currently supported by the `pqc` profile:
/// the post-quantum schemes, and of the hash-based families the 384/512-bit
/// rows and BLAKE3-512. The classical schemes, every classical+PQ hybrid,
/// the 256-bit rows, SHAKE128, and XMSS are out.
#[cfg(feature = "pqc")]
pub const SIG_CODECS: [Codec; 20 + PQC_SIG_LAMPORT_COUNT] = [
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
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha3512Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha3384Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha2512Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha2384Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleBlake2B512Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleShake256Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleBlake3512Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportSha3512Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportSha3384Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportSha2512Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportSha2384Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportBlake2B512Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportShake256Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportBlake3512Sig,
];

/// the list of signature codecs currently supported
#[cfg(all(feature = "lamport", not(feature = "pqc")))]
pub const SIG_CODECS: [Codec; 55 + BLS_CODEC_COUNT + XMSS_CODEC_COUNT] = [
    #[cfg(feature = "bls12-381")]
    Codec::Bls12381G1Msig,
    #[cfg(feature = "bls12-381")]
    Codec::Bls12381G2Msig,
    Codec::EddsaMsig,
    Codec::Es256KMsig,
    Codec::Es256Msig,
    Codec::Es384Msig,
    Codec::Es521Msig,
    Codec::Rs256Msig,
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
    Codec::Ed25519Mayo2Msig,
    Codec::Ed25519Mldsa65Msig,
    Codec::Ed25519Fndsa512Msig,
    Codec::Bls12381G1Mldsa65Msig,
    Codec::Bls12381G1Fndsa512Msig,
    Codec::Bls12381G1Mayo1Msig,
    Codec::Bls12381G1Mayo2Msig,
    Codec::LamportMerkleSha3512Sig,
    Codec::LamportMerkleSha3384Sig,
    Codec::LamportMerkleSha3256Sig,
    Codec::LamportMerkleSha2512Sig,
    Codec::LamportMerkleSha2384Sig,
    Codec::LamportMerkleSha2256Sig,
    Codec::LamportMerkleBlake2B512Sig,
    Codec::LamportMerkleBlake2S256Sig,
    Codec::LamportMerkleBlake3256Sig,
    Codec::LamportMerkleShake128Sig,
    Codec::LamportMerkleShake256Sig,
    #[cfg(feature = "xmss")]
    Codec::XmssSha210256Msig,
    #[cfg(feature = "xmss")]
    Codec::XmssSha216256Msig,
    #[cfg(feature = "xmss")]
    Codec::XmssSha220256Msig,
    #[cfg(feature = "lamport")]
    Codec::LamportSha3512Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportSha3384Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportSha3256Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportSha2512Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportSha2384Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportSha2256Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportBlake2B512Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportBlake2S256Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportBlake3256Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportShake128Sig,
    #[cfg(feature = "lamport")]
    Codec::LamportShake256Sig,
];

/// the list of signature codecs currently supported
#[cfg(all(not(feature = "lamport"), not(feature = "pqc")))]
pub const SIG_CODECS: [Codec; 33 + BLS_CODEC_COUNT] = [
    #[cfg(feature = "bls12-381")]
    Codec::Bls12381G1Msig,
    #[cfg(feature = "bls12-381")]
    Codec::Bls12381G2Msig,
    Codec::EddsaMsig,
    Codec::Es256KMsig,
    Codec::Es256Msig,
    Codec::Es384Msig,
    Codec::Es521Msig,
    Codec::Rs256Msig,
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
    Codec::Ed25519Mayo2Msig,
    Codec::Ed25519Mldsa65Msig,
    Codec::Ed25519Fndsa512Msig,
    Codec::Bls12381G1Mldsa65Msig,
    Codec::Bls12381G1Fndsa512Msig,
    Codec::Bls12381G1Mayo1Msig,
    Codec::Bls12381G1Mayo2Msig,
];

/// the list of signature share codecs supported by the `pqc` profile: of the
/// hash-based families the 384/512-bit Merkle-Lamport rows and BLAKE3-512.
/// The BLS12-381 shares, the 256-bit rows, and SHAKE128 are out.
#[cfg(feature = "pqc")]
pub const SIG_SHARE_CODECS: [Codec; PQC_SIG_SHARE_LAMPORT_COUNT] = [
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha3512SigShare,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha3384SigShare,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha2512SigShare,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha2384SigShare,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleBlake2B512SigShare,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleShake256SigShare,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleBlake3512SigShare,
];

/// the list of signature share codecs supported
#[cfg(all(feature = "lamport", not(feature = "pqc")))]
pub const SIG_SHARE_CODECS: [Codec; 11 + BLS_CODEC_COUNT] = [
    #[cfg(feature = "bls12-381")]
    Codec::Bls12381G1ShareMsig,
    #[cfg(feature = "bls12-381")]
    Codec::Bls12381G2ShareMsig,
    Codec::LamportMerkleSha3512SigShare,
    Codec::LamportMerkleSha3384SigShare,
    Codec::LamportMerkleSha3256SigShare,
    Codec::LamportMerkleSha2512SigShare,
    Codec::LamportMerkleSha2384SigShare,
    Codec::LamportMerkleSha2256SigShare,
    Codec::LamportMerkleBlake2B512SigShare,
    Codec::LamportMerkleBlake2S256SigShare,
    Codec::LamportMerkleBlake3256SigShare,
    Codec::LamportMerkleShake128SigShare,
    Codec::LamportMerkleShake256SigShare,
];

/// the list of signature share codecs supported
#[cfg(all(not(feature = "lamport"), not(feature = "pqc")))]
pub const SIG_SHARE_CODECS: [Codec; BLS_CODEC_COUNT] = [
    #[cfg(feature = "bls12-381")]
    Codec::Bls12381G1ShareMsig,
    #[cfg(feature = "bls12-381")]
    Codec::Bls12381G2ShareMsig, //,
                                //Codec::LamportShareMsig,
];

/// the multisig sigil
pub const SIGIL: Codec = Codec::Multisig;

/// Maximum number of attributes a single decoded [`Multisig`] will accept.
///
/// Every legitimate multisig carries at most a handful of attributes (signature
/// data, threshold metadata, payload encoding, …). The 256 ceiling comfortably
/// covers every codec this crate emits while bounding the work a crafted input
/// can force the decoder to perform (mitigates CWE-400).
pub const MAX_ATTRIBUTES: usize = 256;

/// Maximum total decoded size (in bytes) a single [`Multisig`] will accept
/// when decoding from untrusted wire data.
///
/// The 16 MiB ceiling comfortably exceeds every legitimate multisig payload in
/// this stack while bounding the worst-case allocation an attacker can trigger
/// with a crafted length prefix. Each `Varbytes` attribute payload is also
/// individually capped by [`multi_util::varbytes::MAX_DECODED_SIZE`] via the
/// `Varbytes::try_decode_from` path. Mitigates CWE-400.
pub const MAX_DECODED_SIZE: usize = 16 * 1024 * 1024;

/// a base encoded varsig
pub type EncodedMultisig = BaseEncoded<Multisig>;

/// The multisig attributes type
pub type Attributes = BTreeMap<AttrId, Vec<u8>>;

/// Validate an assembled attribute map against the decode caps
///
/// Every reader that assembles `Attributes` from a decode form calls this
/// before it returns the value: the map carries at most [`MAX_ATTRIBUTES`]
/// entries and at most [`MAX_DECODED_SIZE`] octets of attribute value in
/// total, so a crafted body cannot ride an unbounded allocation or past
/// the caps the wire decoder enforces.
///
/// # Errors
///
/// Returns a count above [`MAX_ATTRIBUTES`] and a total above
/// [`MAX_DECODED_SIZE`].
pub(crate) fn validate_attributes(attributes: &Attributes) -> Result<(), Error> {
    if attributes.len() > MAX_ATTRIBUTES {
        return Err(Error::TooManyAttributes(attributes.len(), MAX_ATTRIBUTES));
    }
    let total = attributes
        .values()
        .fold(0usize, |acc, value| acc.saturating_add(value.len()));
    if total > MAX_DECODED_SIZE {
        return Err(Error::InputTooLarge {
            claimed: total,
            max: MAX_DECODED_SIZE,
        });
    }
    Ok(())
}

/// The multisig structure
#[derive(Clone, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct Multisig {
    /// signature codec
    pub(crate) codec: Codec,
    /// the message part of a combined signature
    pub message: Vec<u8>,
    /// signature specific attributes
    pub attributes: Attributes,
}

impl CodecInfo for Multisig {
    /// Return that we are a Multisig object
    fn preferred_codec() -> Codec {
        SIGIL
    }

    /// Return the signing codec for the Multisig
    fn codec(&self) -> Codec {
        self.codec
    }
}

impl EncodingInfo for Multisig {
    fn preferred_encoding() -> Base {
        Base::Base16Lower
    }

    /// return the payload encoding
    fn encoding(&self) -> Base {
        Self::preferred_encoding()
    }
}

impl From<Multisig> for Vec<u8> {
    fn from(val: Multisig) -> Self {
        Self::from(&val)
    }
}

/// Encode a borrowed multisig without cloning its message or attributes
impl From<&Multisig> for Vec<u8> {
    fn from(val: &Multisig) -> Self {
        // the payloads plus a generous allowance for the varint prefixes
        let payload: usize = val.attributes.values().map(|a| a.len() + 12).sum();
        let mut v = Self::with_capacity(32 + val.message.len() + payload);
        // add in the sigil
        v.append(&mut u64::from(SIGIL).encode_into());
        // add in the signature codec
        v.append(&mut u64::from(val.codec).encode_into());
        // add in the message
        encode_varbytes_into(&mut v, &val.message);
        // add in the number of attributes
        v.append(&mut Varuint(val.attributes.len()).into());
        // add in the attributes
        val.attributes.iter().for_each(|(id, attr)| {
            v.append(&mut (*id).into());
            // A payload attribute carries the wrapper of the payload form of
            // the build around its body; every other attribute carries its
            // bare bytes
            match crate::payload::attr_sigil(*id) {
                Some(sigil) => {
                    encode_varbytes_into(&mut v, &crate::payload::wrap_payload(sigil, attr));
                }
                None => encode_varbytes_into(&mut v, attr),
            }
        });
        v
    }
}

/// Append `data` in the `Varbytes` wire form (varint length, then the
/// bytes) without first copying it into a `Varbytes`
pub(crate) fn encode_varbytes_into(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&data.len().encode_into());
    out.extend_from_slice(data);
}

/// The value of a codec, from the exact varint of an attribute
///
/// The `PayloadEncoding` attribute carries the varint of the codec, the
/// wire bytes that carry no form. The conversion runs in every build.
///
/// # Errors
///
/// Returns the decoding error of a malformed varint, a code the table does
/// not know, and trailing bytes behind the varint.
pub(crate) fn codec_from_attr_bytes(bytes: &[u8]) -> Result<Codec, Error> {
    let (code, rest) = u64::try_decode_from(bytes).map_err(Error::Multitrait)?;
    if !rest.is_empty() {
        return Err(multi_util::Error::TrailingData {
            consumed: bytes.len() - rest.len(),
            remaining: rest.len(),
        }
        .into());
    }
    Codec::try_from(code).map_err(Error::Multicodec)
}

/// The bytes that trail the last field of a strict decoder reject
///
/// A whole-value decode (`TryFrom`) carries no stream after the value, so
/// the reader rejects the bytes a `TryDecodeFrom` prefix decoder returns
/// as unread.
pub(crate) fn reject_trailing(consumed: usize, rest: &[u8]) -> Result<(), Error> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(multi_util::Error::TrailingData {
            consumed: consumed - rest.len(),
            remaining: rest.len(),
        }
        .into())
    }
}

impl<'a> TryFrom<&'a [u8]> for Multisig {
    type Error = Error;

    fn try_from(s: &'a [u8]) -> Result<Self, Self::Error> {
        let (ms, rest) = Self::try_decode_from(s)?;
        reject_trailing(s.len(), rest)?;
        Ok(ms)
    }
}

impl<'a> TryDecodeFrom<'a> for Multisig {
    type Error = Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        // Track total consumed bytes to enforce MAX_DECODED_SIZE (CWE-400).
        let start_len = bytes.len();

        // decode the sigil and the signature codec: the varint of the code,
        // then the value of the code, the conversions that carry no wire
        // form
        let (sigil_code, ptr) = u64::try_decode_from(bytes).map_err(Error::Multitrait)?;
        let sigil = Codec::try_from(sigil_code).map_err(Error::Multicodec)?;
        if sigil != SIGIL {
            return Err(Error::MissingSigil);
        }
        // decode the signature codec
        let (codec_code, ptr) = u64::try_decode_from(ptr).map_err(Error::Multitrait)?;
        let codec = Codec::try_from(codec_code).map_err(Error::Multicodec)?;
        // decode the message
        let (message, ptr) = Varbytes::try_decode_from(ptr)?;
        let message = message.to_inner();
        // decode the number of signature-specific attributes
        let (num_attr, ptr) = Varuint::<usize>::try_decode_from(ptr)?;
        // reject attribute counts that exceed the configured maximum to bound
        // the work a crafted input can force the decoder to perform (CWE-400)
        if *num_attr > MAX_ATTRIBUTES {
            return Err(Error::TooManyAttributes(*num_attr, MAX_ATTRIBUTES));
        }
        // decode the signature-specific attributes
        let (attributes, ptr) = match *num_attr {
            0 => (Attributes::default(), ptr),
            _ => {
                let mut attributes = Attributes::new();
                let mut p = ptr;
                for _ in 0..*num_attr {
                    let (id, ptr) = AttrId::try_decode_from(p)?;
                    let (attr, ptr) = Varbytes::try_decode_from(ptr)?;
                    // Per-attribute size is already capped by Varbytes'
                    // MAX_DECODED_SIZE (16 MiB). The total decoded-size cap
                    // below provides a second layer of protection.
                    // A payload attribute holds one of its two wrapper
                    // forms around its body; strip the wrapper and keep the
                    // bare body in memory. Every other attribute keeps its
                    // bytes verbatim
                    let attr = match crate::payload::attr_sigil(id) {
                        Some(sigil) => {
                            crate::payload::unwrap_body(attr.as_bytes(), sigil)?.to_vec()
                        }
                        None => attr.to_inner(),
                    };
                    if attributes.insert(id, attr).is_some() {
                        return Err(Error::DuplicateAttribute(id.code()));
                    }
                    // Enforce total decoded size cap
                    let consumed = start_len - ptr.len();
                    if consumed > MAX_DECODED_SIZE {
                        return Err(Error::InputTooLarge {
                            claimed: consumed,
                            max: MAX_DECODED_SIZE,
                        });
                    }
                    p = ptr;
                }
                (attributes, p)
            }
        };
        // the assembler of the map runs the shared decode caps a reader
        // enforces on every decode form
        validate_attributes(&attributes)?;
        Ok((
            Self {
                codec,
                message,
                attributes,
            },
            ptr,
        ))
    }
}

impl Null for Multisig {
    fn null() -> Self {
        Self::default()
    }

    fn is_null(&self) -> bool {
        *self == Self::null()
    }
}

impl Multisig {
    /// Decode a multisig from the multiformats wire form under a codec
    /// allow-list
    ///
    /// The decoders of the crate accept a body in every signature codec the
    /// codec table knows; the crate carries no global algorithm policy,
    /// because the policy belongs to the verifier that runs it. A consumer
    /// that must restrict the signature codecs it accepts decodes here: the
    /// function rejects every wire form whose signing codec is outside
    /// `allowed` with [`Error::UnsupportedAlgorithm`] and otherwise behaves
    /// like `TryFrom<&[u8]>` (which rejects the bytes that trail the value).
    ///
    /// # Errors
    ///
    /// Returns every rejection of the wire decode and
    /// [`Error::UnsupportedAlgorithm`] when the signing codec is not in the
    /// allow-list.
    pub fn try_decode_allowed(bytes: &[u8], allowed: &[Codec]) -> Result<Self, Error> {
        let ms = Self::try_from(bytes)?;
        if !allowed.contains(&ms.codec) {
            return Err(Error::UnsupportedAlgorithm(ms.codec.to_string()));
        }
        Ok(ms)
    }

    /// Reads the [`AttrId::SigIndex`] attribute, decoding it as a u32 big-endian.
    /// Used by XMSS stateful signatures to track the consumed leaf index.
    pub fn sig_index(&self) -> Option<u32> {
        let bytes = self.attributes.get(&AttrId::SigIndex)?;
        if bytes.len() == 4 {
            let mut idx = [0u8; 4];
            idx.copy_from_slice(bytes);
            Some(u32::from_be_bytes(idx))
        } else {
            None
        }
    }

    /// Reads the [`AttrId::Depth`] attribute (one raw byte) for merkle-tree
    /// signature schemes. Returns `None` when absent or malformed.
    pub fn depth(&self) -> Option<u8> {
        let bytes = self.attributes.get(&AttrId::Depth)?;
        if bytes.len() == 1 {
            Some(bytes[0])
        } else {
            None
        }
    }
}

impl fmt::Debug for Multisig {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{:?} - {:?} - {}",
            SIGIL,
            self.codec(),
            if !self.message.is_empty() {
                "Combined"
            } else {
                "Detached"
            },
        )
    }
}

/// Builder for Multisigs
#[derive(Clone, Default)]
pub struct Builder {
    codec: Codec,
    message: Option<Vec<u8>>,
    base_encoding: Option<Base>,
    attributes: Option<BTreeMap<AttrId, Vec<u8>>>,
    shares: Option<Vec<Multisig>>,
}

impl Builder {
    /// create a new Multisig
    pub fn new(codec: Codec) -> Self {
        Self {
            codec,
            ..Default::default()
        }
    }

    /// create new multisig from ssh Signature
    pub fn new_from_ssh_signature(sig: &ssh_key::Signature) -> Result<Self, Error> {
        let mut attributes = BTreeMap::new();
        use ssh_key::Algorithm::*;
        match sig.algorithm() {
            Ed25519 => {
                attributes.insert(AttrId::SigData, sig.as_bytes().to_vec());
                Ok(Self {
                    codec: Codec::EddsaMsig,
                    attributes: Some(attributes),
                    ..Default::default()
                })
            }
            Other(name) => match name.as_str() {
                secp256k1::ALGORITHM_NAME => {
                    attributes.insert(AttrId::SigData, sig.as_bytes().to_vec());
                    Ok(Self {
                        codec: Codec::Es256KMsig,
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "bls12-381")]
                bls12381::ALGORITHM_NAME_G1 => {
                    let sig_combined = bls12381::SigCombined::try_from(sig.as_bytes())?;
                    attributes.insert(AttrId::Scheme, sig_combined.0.into());
                    attributes.insert(AttrId::SigData, sig_combined.1);
                    Ok(Self {
                        codec: Codec::Bls12381G1Msig,
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "bls12-381")]
                bls12381::ALGORITHM_NAME_G2 => {
                    let sig_combined = bls12381::SigCombined::try_from(sig.as_bytes())?;
                    attributes.insert(AttrId::Scheme, sig_combined.0.into());
                    attributes.insert(AttrId::SigData, sig_combined.1);
                    Ok(Self {
                        codec: Codec::Bls12381G2Msig,
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "bls12-381")]
                bls12381::ALGORITHM_NAME_G1_SHARE => {
                    let sig_share = bls12381::SigShare::try_from(sig.as_bytes())?;
                    attributes.insert(AttrId::ShareIdentifier, sig_share.0.0.to_be_bytes().into());
                    attributes.insert(AttrId::Threshold, Varuint(sig_share.1).into());
                    attributes.insert(AttrId::Limit, Varuint(sig_share.2).into());
                    attributes.insert(AttrId::Scheme, sig_share.3.into());
                    attributes.insert(AttrId::SigData, sig_share.4);
                    Ok(Self {
                        codec: Codec::Bls12381G1ShareMsig,
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "bls12-381")]
                bls12381::ALGORITHM_NAME_G2_SHARE => {
                    let sig_share = bls12381::SigShare::try_from(sig.as_bytes())?;
                    attributes.insert(AttrId::ShareIdentifier, sig_share.0.0.to_be_bytes().into());
                    attributes.insert(AttrId::Threshold, Varuint(sig_share.1).into());
                    attributes.insert(AttrId::Limit, Varuint(sig_share.2).into());
                    attributes.insert(AttrId::Scheme, sig_share.3.into());
                    attributes.insert(AttrId::SigData, sig_share.4);
                    Ok(Self {
                        codec: Codec::Bls12381G2ShareMsig,
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                _ => Err(Error::UnsupportedAlgorithm(name.as_str().to_string())),
            },
            _ => Err(Error::UnsupportedAlgorithm(sig.algorithm().to_string())),
        }
    }

    /// Create a new builder from a BLS signature with an explicit codec.
    ///
    /// The caller names the BLS12-381 codec (`Bls12381G1Msig` or
    /// `Bls12381G2Msig`) instead of having it inferred from the signature's
    /// byte length, which cannot bind the codec to the curve.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedAlgorithm`] if `codec` is not a BLS12-381
    /// signature codec.
    #[cfg(feature = "bls12-381")]
    pub fn new_from_bls_signature_with_codec<C>(
        codec: Codec,
        sig: &Signature<C>,
    ) -> Result<Self, Error>
    where
        C: blsful::BlsSignatureImpl,
    {
        match codec {
            Codec::Bls12381G1Msig | Codec::Bls12381G2Msig => {}
            _ => {
                return Err(Error::UnsupportedAlgorithm(format!(
                    "{codec:?} is not a BLS12-381 signature codec"
                )));
            }
        }
        let scheme_type_id = SchemeTypeId::from(sig);
        let sig_bytes: Vec<u8> = sig.as_raw_value().to_bytes().as_ref().to_vec();
        let mut attributes = BTreeMap::new();
        attributes.insert(AttrId::SigData, sig_bytes);
        attributes.insert(AttrId::Scheme, scheme_type_id.into());
        Ok(Self {
            codec,
            attributes: Some(attributes),
            ..Default::default()
        })
    }

    /// Create a new builder from a BLS signature share with an explicit codec.
    ///
    /// The caller names the BLS12-381 share codec (`Bls12381G1ShareMsig` or
    /// `Bls12381G2ShareMsig`) instead of having it inferred from the share's
    /// byte length.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedAlgorithm`] if `codec` is not a BLS12-381
    /// signature share codec.
    #[cfg(feature = "bls12-381")]
    pub fn new_from_bls_signature_share_with_codec<C>(
        codec: Codec,
        threshold: usize,
        limit: usize,
        sigshare: &SignatureShare<C>,
    ) -> Result<Self, Error>
    where
        C: blsful::BlsSignatureImpl,
    {
        match codec {
            Codec::Bls12381G1ShareMsig | Codec::Bls12381G2ShareMsig => {}
            _ => {
                return Err(Error::UnsupportedAlgorithm(format!(
                    "{codec:?} is not a BLS12-381 signature share codec"
                )));
            }
        }
        let scheme_type_id = SchemeTypeId::from(sigshare);
        let sigshare = sigshare.as_raw_value();
        let identifier = sigshare.identifier().0.to_repr().as_ref().to_vec();
        let value = sigshare.value().0.to_bytes().as_ref().to_vec();
        let mut attributes = BTreeMap::new();
        attributes.insert(AttrId::SigData, value);
        attributes.insert(AttrId::Threshold, Varuint(threshold).into());
        attributes.insert(AttrId::Limit, Varuint(limit).into());
        attributes.insert(AttrId::ShareIdentifier, identifier);
        attributes.insert(AttrId::Scheme, scheme_type_id.into());
        Ok(Self {
            codec,
            attributes: Some(attributes),
            ..Default::default()
        })
    }

    /// set the base encoding codec
    pub fn with_base_encoding(mut self, base: Base) -> Self {
        self.base_encoding = Some(base);
        self
    }

    /// add a message payload for a combined signature
    pub fn with_message_bytes(mut self, msg: &impl AsRef<[u8]>) -> Self {
        let m: Vec<u8> = msg.as_ref().into();
        self.message = Some(m);
        self
    }

    fn with_attribute(mut self, attr: AttrId, data: Vec<u8>) -> Self {
        let mut attributes = self.attributes.unwrap_or_default();
        attributes.insert(attr, data);
        self.attributes = Some(attributes);
        self
    }

    /// set the payload encoding codec
    pub fn with_payload_encoding(self, codec: Codec) -> Self {
        self.with_attribute(AttrId::PayloadEncoding, u64::from(codec).encode_into())
    }

    /// set the signing scheme
    pub fn with_scheme(self, scheme: u8) -> Self {
        self.with_attribute(AttrId::Scheme, Varuint(scheme).into())
    }

    /// add a signature payload
    pub fn with_signature_bytes(self, data: &impl AsRef<[u8]>) -> Self {
        self.with_attribute(AttrId::SigData, data.as_ref().to_vec())
    }

    /// add the threshold signature threshold
    pub fn with_threshold(self, threshold: usize) -> Self {
        self.with_attribute(AttrId::Threshold, Varuint(threshold).into())
    }

    /// add the threshold signature limit
    pub fn with_limit(self, limit: usize) -> Self {
        self.with_attribute(AttrId::Limit, Varuint(limit).into())
    }

    /// add the threshold signature identifier
    pub fn with_identifier(self, identifier: &impl AsRef<[u8]>) -> Self {
        self.with_attribute(AttrId::ShareIdentifier, identifier.as_ref().to_vec())
    }

    /// add the threshold data
    pub fn with_threshold_data(self, tdata: &impl AsRef<[u8]>) -> Self {
        self.with_attribute(AttrId::ThresholdData, tdata.as_ref().to_vec())
    }

    /// Set the XMSS leaf index for a stateful signature.
    pub fn with_sig_index(self, index: u32) -> Self {
        self.with_attribute(AttrId::SigIndex, index.to_be_bytes().to_vec())
    }

    /// Set the merkle-tree depth (one raw byte, 1..=3).
    pub fn with_depth(self, depth: u8) -> Self {
        self.with_attribute(AttrId::Depth, vec![depth])
    }

    /// Set the disclosure mode for a threshold sig share being built.
    ///
    /// In Full mode, t and n are plaintext. In Partial/FullConfidential,
    /// `meta_key` is required.
    ///
    /// # Errors
    ///
    /// Returns every rejection of the stamp: a threshold or limit above
    /// the participant cap, a missing meta key for an encrypted mode, and
    /// an AEAD seal failure.
    pub fn with_disclosure(
        self,
        mode: ThresholdDisclosure,
        meta_key: Option<&[u8]>,
        threshold: usize,
        limit: usize,
    ) -> Result<Self, Error> {
        let mut attributes = self.attributes.unwrap_or_default();
        threshold_meta::stamp_disclosure_attrs(
            &mut attributes,
            self.codec,
            mode,
            threshold,
            limit,
            meta_key,
        )?;
        Ok(Self {
            attributes: Some(attributes),
            ..self
        })
    }

    /// add a signature share
    pub fn add_signature_share(mut self, share: &Multisig) -> Self {
        let mut shares = self.shares.unwrap_or_default();
        shares.push(share.clone());
        self.shares = Some(shares);
        self
    }

    /// build a base encoded varsig
    pub fn try_build_encoded(self) -> Result<EncodedMultisig, Error> {
        BaseEncoded::new(
            self.base_encoding
                .unwrap_or_else(Multisig::preferred_encoding),
            self.try_build()?,
        )
        // the multi-util 4 encoder carries every rejection through its
        // own error type; a caller of the builder sees the crate error
        .map_err(multi_util::Error::from)
        .map_err(Error::from)
    }

    /// try to build it
    pub fn try_build(self) -> Result<Multisig, Error> {
        let codec = self.codec;
        let message = self.message.unwrap_or_default();
        let attributes = self.attributes.unwrap_or_default();
        let mut ms = Multisig {
            codec,
            message,
            attributes,
        };
        if let Some(shares) = self.shares {
            for share in &shares {
                ms = {
                    let tv = dispatch::dispatch_threshold_view(&ms)?;
                    tv.add_share(share)?
                };
            }
            Ok(ms)
        } else {
            Ok(ms)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ViewBuilder;

    #[test]
    fn test_encoded() {
        for codec in SIG_CODECS {
            let ms = Builder::new(codec)
                .with_signature_bytes(&[0u8; 64])
                .try_build_encoded()
                .unwrap();
            let s = ms.to_string();
            assert_eq!(ms, EncodedMultisig::try_from(s.as_str()).unwrap());
        }
    }

    #[test]
    fn test_default() {
        let ms1 = Builder::new(Codec::default())
            .with_signature_bytes(&Vec::default())
            .try_build_encoded()
            .unwrap();
        let s = ms1.to_string();
        let ms2 = EncodedMultisig::try_from(s.as_str()).unwrap();
        assert_eq!(ms1, ms2);
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_sig_codecs_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for codec in SIG_CODECS {
            assert!(
                seen.insert(codec),
                "duplicate codec in SIG_CODECS: {codec:?}"
            );
        }
    }

    #[test]
    fn test_sig_codecs_dispatch() {
        for codec in SIG_CODECS {
            let ms = Builder::new(codec)
                .with_signature_bytes(&[0u8; 64])
                .try_build()
                .unwrap();
            // Every listed codec must produce a working sign-data view. A
            // codec in SIG_CODECS that fails to dispatch here has drifted
            // from the view dispatch tables.
            let result = ViewBuilder::new(&ms).data().build();
            assert!(
                result.is_ok(),
                "SIG_CODECS entry {codec:?} does not dispatch to a data view (error kind {:?})",
                result.err().map(|e| e.to_string())
            );
        }
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_eddsa() {
        let ms = Builder::new(Codec::EddsaMsig)
            .with_signature_bytes(&[0u8; 64])
            .try_build()
            .unwrap();
        let v: Vec<u8> = ms.clone().into();
        assert_eq!(ms, Multisig::try_from(v.as_slice()).unwrap());
    }

    // MS-09: an allow-listed decode rejects a signing codec outside the list
    #[test]
    fn test_try_decode_allowed_rejects_a_codec_outside_the_list() {
        let ms = Builder::new(Codec::EddsaMsig)
            .with_signature_bytes(&[0u8; 64])
            .try_build()
            .unwrap();
        let encoded: Vec<u8> = (&ms).into();

        let allowed = Multisig::try_decode_allowed(&encoded, &[Codec::EddsaMsig]).unwrap();
        assert_eq!(allowed, ms);

        let rejected = Multisig::try_decode_allowed(&encoded, &[Codec::Es256KMsig]);
        assert!(
            matches!(rejected, Err(Error::UnsupportedAlgorithm(_))),
            "the decode outside the allow-list rejected: {rejected:?}"
        );
        // the strict decode of the allow-list carries the trailing reject
        let mut trailing_bytes: Vec<u8> = (&ms).into();
        trailing_bytes.push(0xff);
        let trailing = Multisig::try_decode_allowed(&trailing_bytes, &[Codec::EddsaMsig]);
        assert!(trailing.is_err());
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_es256k() {
        let ms = Builder::new(Codec::Es256KMsig)
            .with_signature_bytes(&[0u8; 64])
            .try_build()
            .unwrap();
        let v: Vec<u8> = ms.clone().into();
        assert_eq!(ms, Multisig::try_from(v.as_slice()).unwrap());
    }

    #[cfg(all(feature = "bls12-381", not(feature = "pqc")))]
    #[test]
    fn test_bls_signature() {
        let sk = blsful::Bls12381G2::new_secret_key();
        let sig = sk
            .sign(
                blsful::SignatureSchemes::ProofOfPossession,
                b"for great justice, move every zig!",
            )
            .unwrap();

        let ms = Builder::new_from_bls_signature_with_codec(Codec::Bls12381G2Msig, &sig)
            .unwrap()
            .try_build()
            .unwrap();

        let v: Vec<u8> = ms.clone().into();
        assert_eq!(ms, Multisig::try_from(v.as_slice()).unwrap());
    }

    #[cfg(all(feature = "bls12-381", not(feature = "pqc")))]
    #[test]
    fn test_bls_signature_combine() {
        let sk = blsful::Bls12381G2::new_secret_key();
        let sig = sk
            .sign(
                blsful::SignatureSchemes::ProofOfPossession,
                b"for great justice, move every zig!",
            )
            .unwrap();

        let ms1 = Builder::new_from_bls_signature_with_codec(Codec::Bls12381G2Msig, &sig)
            .unwrap()
            .with_payload_encoding(Codec::Raw)
            .try_build()
            .unwrap();

        let sk_shares = sk.split(3, 4).unwrap();

        let mut sigs = Vec::default();
        sk_shares.iter().for_each(|sk| {
            let sig = sk
                .sign(
                    blsful::SignatureSchemes::ProofOfPossession,
                    b"for great justice, move every zig!",
                )
                .unwrap();
            sigs.push(
                Builder::new_from_bls_signature_share_with_codec(
                    Codec::Bls12381G2ShareMsig,
                    3,
                    4,
                    &sig,
                )
                .unwrap()
                .with_payload_encoding(Codec::Raw)
                .try_build()
                .unwrap(),
            );
        });

        // build a new signature from the parts
        let mut builder = Builder::new(Codec::Bls12381G2Msig).with_payload_encoding(Codec::Raw);
        for sig in &sigs {
            builder = builder.add_signature_share(sig);
        }
        let ms2 = builder.try_build().unwrap();

        let av = ViewBuilder::new(&ms2).threshold_attr().build().unwrap();
        assert_eq!(3, av.threshold().unwrap());
        assert_eq!(4, av.limit().unwrap());

        let tv = ViewBuilder::new(&ms2).threshold().build().unwrap();
        let ms3 = tv.combine().unwrap();

        assert_eq!(ms1, ms3);
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_eddsa_ssh_roundtrip() {
        let ms1 = Builder::new(Codec::EddsaMsig)
            .with_signature_bytes(&[0u8; 64])
            .try_build()
            .unwrap();
        let cv = ViewBuilder::new(&ms1).conv().build().unwrap();
        let ms_ssh = cv.to_ssh_signature().unwrap();
        let ms2 = Builder::new_from_ssh_signature(&ms_ssh)
            .unwrap()
            .try_build()
            .unwrap();
        assert_eq!(ms1, ms2);
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_es256k_ssh_roundtrip() {
        let ms1 = Builder::new(Codec::Es256KMsig)
            .with_signature_bytes(&[0u8; 64])
            .try_build()
            .unwrap();
        let cv = ViewBuilder::new(&ms1).conv().build().unwrap();
        let ms_ssh = cv.to_ssh_signature().unwrap();
        let ms2 = Builder::new_from_ssh_signature(&ms_ssh)
            .unwrap()
            .try_build()
            .unwrap();
        assert_eq!(ms1, ms2);
    }

    #[cfg(all(feature = "bls12-381", not(feature = "pqc")))]
    #[test]
    fn test_bls_signature_ssh_roundtrip() {
        let sk = blsful::Bls12381G1::new_secret_key();
        let sig = sk
            .sign(
                blsful::SignatureSchemes::ProofOfPossession,
                b"for great justice, move every zig!",
            )
            .unwrap();

        let ms1 = Builder::new_from_bls_signature_with_codec(Codec::Bls12381G1Msig, &sig)
            .unwrap()
            .try_build()
            .unwrap();

        let cv = ViewBuilder::new(&ms1).conv().build().unwrap();
        let ssh_ms = cv.to_ssh_signature().unwrap();

        let ms2 = Builder::new_from_ssh_signature(&ssh_ms)
            .unwrap()
            .try_build()
            .unwrap();

        assert_eq!(ms1, ms2);
    }

    #[cfg(all(feature = "bls12-381", not(feature = "pqc")))]
    #[test]
    fn test_bls_signature_combine_ssh_roundtrip() {
        let sk = blsful::Bls12381G2::new_secret_key();
        let sig = sk
            .sign(
                blsful::SignatureSchemes::ProofOfPossession,
                b"for great justice, move every zig!",
            )
            .unwrap();

        let ms1 = Builder::new_from_bls_signature_with_codec(Codec::Bls12381G2Msig, &sig)
            .unwrap()
            .with_payload_encoding(Codec::Raw)
            .try_build()
            .unwrap();

        let sk_shares = sk.split(3, 4).unwrap();

        let mut sigs = Vec::default();
        sk_shares.iter().for_each(|sk| {
            let sig = sk
                .sign(
                    blsful::SignatureSchemes::ProofOfPossession,
                    b"for great justice, move every zig!",
                )
                .unwrap();
            sigs.push({
                let ms = Builder::new_from_bls_signature_share_with_codec(
                    Codec::Bls12381G2ShareMsig,
                    3,
                    4,
                    &sig,
                )
                .unwrap()
                .try_build()
                .unwrap();
                let sc = ViewBuilder::new(&ms).conv().build().unwrap();
                sc.to_ssh_signature().unwrap()
            });
        });

        // build a new signature from the parts
        let mut builder = Builder::new(Codec::Bls12381G2Msig).with_payload_encoding(Codec::Raw);
        for sig in &sigs {
            let ms = Builder::new_from_ssh_signature(sig)
                .unwrap()
                .try_build()
                .unwrap();
            builder = builder.add_signature_share(&ms);
        }
        let ms2 = builder.try_build().unwrap();

        let av = ViewBuilder::new(&ms2).threshold_attr().build().unwrap();
        assert_eq!(3, av.threshold().unwrap());
        assert_eq!(4, av.limit().unwrap());

        let tv = ViewBuilder::new(&ms2).threshold().build().unwrap();
        let ms3 = tv.combine().unwrap();

        assert_eq!(ms1, ms3);
    }

    #[test]
    fn test_null() {
        let ms1 = Multisig::null();
        assert!(ms1.is_null());
        let ms2 = Multisig::default();
        assert_eq!(ms1, ms2);
        assert!(ms2.is_null());
    }

    #[test]
    fn test_too_many_attributes_rejected() {
        use multi_trait::EncodeInto;
        // Craft a multisig that claims more than MAX_ATTRIBUTES attributes.
        // It should be rejected with TooManyAttributes, not panic.
        let mut bad = Vec::new();
        let sigil_bytes: Vec<u8> = Codec::Multisig.code().encode_into();
        bad.extend(sigil_bytes); // sigil
        let codec_bytes: Vec<u8> = Codec::EddsaMsig.code().encode_into();
        bad.extend(codec_bytes); // codec
        let msg = Varbytes::try_new(Vec::new()).expect("an empty message is within the cap");
        bad.extend(msg.encode_into()); // empty message
        bad.extend(Varuint(MAX_ATTRIBUTES + 1).encode_into()); // too many attrs

        let result = Multisig::try_from(bad.as_slice());
        assert!(result.is_err());
        match result.unwrap_err() {
            Error::TooManyAttributes(n, max) => {
                assert_eq!(n, MAX_ATTRIBUTES + 1);
                assert_eq!(max, MAX_ATTRIBUTES);
            }
            e => panic!("Expected TooManyAttributes, got: {e:?}"),
        }
    }

    #[test]
    fn test_valid_roundtrip_with_caps() {
        // Sanity: a well-formed multisig still round-trips with the caps in place.
        let ms = Builder::new(Codec::EddsaMsig)
            .with_signature_bytes(&[0u8; 64])
            .try_build()
            .unwrap();
        let v: Vec<u8> = ms.clone().into();
        let ms2 = Multisig::try_from(v.as_slice()).unwrap();
        assert_eq!(ms, ms2);
    }
}
