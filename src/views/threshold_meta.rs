// SPDX-License-Identifier: Apache-2.0
//! Threshold disclosure modes and encrypted metadata helpers.
//!
//! This module owns the pure crypto types and functions for configurable
//! confidentiality of threshold `t` and share-count `n` values on signature
//! shares. It deliberately depends only on the lower multiformats crates
//! (multi-codec, multi-trait, multi-util) plus `chacha20poly1305`/`getrandom`,
//! so that `multi-sig` does **not** need to depend on `multi-key`. Callers that
//! hold a `multi_key::Multikey` wrapping a symmetric key must extract the raw
//! 32-byte key (e.g. via `Multikey::data_view()?.key_bytes()`) before passing
//! it as the `meta_key: Option<&[u8]>` argument used here.
//!
//! Three disclosure modes are supported:
//!
//! - **[`ThresholdDisclosure::Full`]** — t and n are plaintext attributes (default).
//! - **[`ThresholdDisclosure::Partial`]** — n is plaintext, t is encrypted.
//! - **[`ThresholdDisclosure::FullConfidential`]** — both t and n are encrypted.

use crate::{AttrId, Error, Multisig, error::SharesError};
#[cfg(feature = "chacha20")]
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use multi_codec::Codec;
use multi_trait::{EncodeInto, TryDecodeFrom};
use multi_util::Varuint;
#[cfg(feature = "chacha20")]
use zeroize::Zeroizing;

/// Maximum number of threshold participants (t or n) accepted when decoding
/// from untrusted wire data. The 1024 ceiling comfortably exceeds every
/// legitimate threshold signature configuration while bounding the work a
/// crafted input can force the decoder to perform (mitigates CWE-400).
pub const MAX_THRESHOLD_PARTICIPANTS: usize = 1024;

/// Disclosure mode for threshold parameters (t and n).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub enum ThresholdDisclosure {
    /// t and n are plaintext attributes (default, backward-compatible).
    #[default]
    Full = 0,
    /// n is plaintext, t is encrypted (auditable n, hidden t).
    Partial = 1,
    /// Both t and n are encrypted.
    FullConfidential = 2,
}

impl ThresholdDisclosure {
    /// Get the human-readable name for this mode.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::FullConfidential => "full-confidential",
        }
    }
}

impl core::fmt::Display for ThresholdDisclosure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl From<ThresholdDisclosure> for u8 {
    fn from(val: ThresholdDisclosure) -> Self {
        val as u8
    }
}

impl TryFrom<u8> for ThresholdDisclosure {
    type Error = Error;

    fn try_from(code: u8) -> Result<Self, Self::Error> {
        match code {
            0 => Ok(Self::Full),
            1 => Ok(Self::Partial),
            2 => Ok(Self::FullConfidential),
            _ => Err(Error::Shares(SharesError::MetaEncryption(format!(
                "invalid disclosure mode: {code}"
            )))),
        }
    }
}

impl EncodeInto for ThresholdDisclosure {
    fn encode_into(&self) -> Vec<u8> {
        let v: u8 = (*self).into();
        v.encode_into()
    }
}

impl<'a> TryDecodeFrom<'a> for ThresholdDisclosure {
    type Error = Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        let (code, ptr) = u8::try_decode_from(bytes).map_err(Error::Multitrait)?;
        let mode = Self::try_from(code)?;
        Ok((mode, ptr))
    }
}

/// The threshold parameters that may be encrypted.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ThresholdMetadata {
    /// The threshold value `t`, or `None` if not stored in the encrypted blob.
    pub threshold: Option<u16>,
    /// The limit value `n`, or `None` if not stored in the encrypted blob.
    pub limit: Option<u16>,
}

impl ThresholdMetadata {
    /// Create metadata with both t and n.
    #[must_use]
    pub fn new(threshold: u16, limit: u16) -> Self {
        Self {
            threshold: Some(threshold),
            limit: Some(limit),
        }
    }

    /// Create metadata with only the threshold (for Partial mode).
    #[must_use]
    pub fn threshold_only(threshold: u16) -> Self {
        Self {
            threshold: Some(threshold),
            limit: None,
        }
    }

    /// The BARE body of the payload: the presence byte and varuint of `t`,
    /// then the same for `n`, with `0x00` for an absent field
    ///
    /// This is the body its two payload forms carry: the sigil, size, and
    /// body bytes of the multiformats payload form, and the sealed body of
    /// the VBARE form behind the two-byte schema version. The method takes
    /// no feature, so an attribute writer in any build carries the same
    /// body into the wrappers.
    #[must_use]
    pub fn encode_body(&self) -> Vec<u8> {
        crate::payload::metadata_body(self)
    }

    /// Decodes from the BARE body of the payload, exactly
    ///
    /// # Errors
    ///
    /// Returns [`Error::PayloadForm`] for a body with trailing bytes and
    /// the decoding errors of the fields: a presence byte that is neither
    /// `0x00` nor `0x01`, a varuint that does not decode, or a value above
    /// the range of `u16`.
    pub fn decode_body(bytes: &[u8]) -> Result<Self, Error> {
        let (value, rest) = crate::payload::metadata_from_body(bytes)?;
        if !rest.is_empty() {
            return Err(Error::PayloadForm(format!(
                "the metadata body carries {} trailing bytes",
                rest.len()
            )));
        }
        Ok(value)
    }
}

/// Cipher parameters for decrypting [`ThresholdMetadata`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ThresholdMetaCipher {
    /// The multicodec code of the AEAD cipher (e.g. `0x2000` for ChaCha20-Poly1305).
    pub cipher_codec: u64,
    /// The nonce bytes.
    pub nonce: Vec<u8>,
}

impl ThresholdMetaCipher {
    /// Create new cipher info from a codec and nonce.
    #[must_use]
    pub fn new(codec: Codec, nonce: Vec<u8>) -> Self {
        Self {
            cipher_codec: codec.into(),
            nonce,
        }
    }

    /// Get the codec as a [`Codec`].
    pub fn codec(&self) -> Result<Codec, Error> {
        Codec::try_from(self.cipher_codec)
            .map_err(|e| Error::Shares(SharesError::MetaEncryption(format!("invalid codec: {e}"))))
    }

    /// The BARE body of the payload: the varuint of the cipher codec, then
    /// the length-prefixed nonce bytes
    ///
    /// This is the body its two payload forms carry: the sigil, size, and
    /// body bytes of the multiformats payload form, and the sealed body of
    /// the VBARE form behind the two-byte schema version. The method takes
    /// no feature, so an attribute writer in any build carries the same
    /// body into the wrappers.
    ///
    /// The `ThresholdMetaCipher` attribute holds these bytes, in every
    /// build; the release that carried the `multiformats` forms first wrote
    /// them as CBOR, so bytes of that release do not read here.
    #[must_use]
    pub fn encode_body(&self) -> Vec<u8> {
        crate::payload::cipher_body(self)
    }

    /// Decodes from the BARE body of the payload, exactly
    ///
    /// # Errors
    ///
    /// Returns [`Error::PayloadForm`] for a body with trailing bytes and
    /// the decoding errors of the two fields.
    pub fn decode_body(bytes: &[u8]) -> Result<Self, Error> {
        let (value, rest) = crate::payload::cipher_from_body(bytes)?;
        if !rest.is_empty() {
            return Err(Error::PayloadForm(format!(
                "the cipher body carries {} trailing bytes",
                rest.len()
            )));
        }
        Ok(value)
    }

    /// The cipher parameters the body decoders accept: a cipher codec the
    /// codec table knows, and the 12-octet nonce the AEAD codecs of the
    /// table require
    ///
    /// # Errors
    ///
    /// Returns an unresolvable cipher codec, and a nonce that does not
    /// carry 12 octets.
    pub(crate) fn validate(&self) -> Result<(), Error> {
        self.codec()?;
        if <[u8; 12]>::try_from(self.nonce.as_slice()).is_err() {
            return Err(Error::Shares(SharesError::MetaEncryption(format!(
                "a metadata cipher nonce of {} octets is not 12 octets",
                self.nonce.len()
            ))));
        }
        Ok(())
    }
}

/// Derive the AAD that binds a threshold metadata ciphertext to its container
///
/// The stamp seals the encrypted metadata under `b"multi-sig threshold
/// metadata"` followed by the container's signing codec, its declared share
/// identifier (empty when absent), the disclosure mode, and, for a partial
/// disclosure, the plaintext limit attribute. A decrypt that presents any
/// other AAD fails, so a ciphertext cut from one container does not decrypt
/// in another.
///
/// Returns exactly the bytes to pass to
/// [`encrypt_threshold_meta`](encrypt_threshold_meta) and
/// [`decrypt_threshold_meta`](decrypt_threshold_meta).
pub fn threshold_meta_aad(
    codec: Codec,
    share_identifier: Option<&[u8]>,
    mode: ThresholdDisclosure,
    plaintext_limit: Option<usize>,
) -> Vec<u8> {
    const DOMAIN: &[u8] = b"multi-sig threshold metadata";
    let mut aad = Vec::with_capacity(DOMAIN.len() + 24);
    aad.extend_from_slice(DOMAIN);
    aad.extend_from_slice(&Varuint(u64::from(codec)).encode_into());
    crate::ms::encode_varbytes_into(&mut aad, share_identifier.unwrap_or(&[]));
    let mode = mode.encode_into();
    crate::ms::encode_varbytes_into(&mut aad, &mode);
    if let Some(limit) = plaintext_limit {
        let limit = Varuint(limit).encode_into();
        crate::ms::encode_varbytes_into(&mut aad, &limit);
    }
    aad
}

/// Encrypt threshold metadata using ChaCha20-Poly1305 AEAD.
///
/// `key` must be 32 bytes. A random nonce is generated and returned in the
/// [`ThresholdMetaCipher`]. The `aad` bytes bind the ciphertext to the
/// container it rides: the stamp computes them with
/// [`threshold_meta_aad`](threshold_meta_aad) from the container codec, the
/// declared share identifier, the disclosure mode, and the plaintext limit
/// attribute a partial disclosure carries.
///
/// # Errors
///
/// Returns a key length away from 32 octets, an RNG failure, and an AEAD
/// seal failure.
#[cfg(feature = "chacha20")]
#[allow(deprecated)]
pub fn encrypt_threshold_meta(
    meta: &ThresholdMetadata,
    key: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, ThresholdMetaCipher), Error> {
    if key.len() != 32 {
        return Err(Error::Shares(SharesError::MetaEncryption(format!(
            "invalid key length: expected 32, got {}",
            key.len()
        ))));
    }

    let plaintext = crate::payload::metadata_plaintext(meta);

    let mut nonce_bytes = vec![0u8; 12];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| Error::Shares(SharesError::MetaEncryption(format!("RNG failure: {e}"))))?;

    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| Error::Shares(SharesError::MetaEncryption(format!("AEAD key init: {e}"))))?;

    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad,
            },
        )
        .map_err(|e| Error::Shares(SharesError::MetaEncryption(format!("AEAD seal: {e}"))))?;

    let cipher_info = ThresholdMetaCipher::new(Codec::Chacha20Poly1305, nonce_bytes);
    Ok((ciphertext, cipher_info))
}

/// Decrypt threshold metadata using ChaCha20-Poly1305 AEAD.
#[cfg(feature = "chacha20")]
#[allow(deprecated)]
pub fn decrypt_threshold_meta(
    encrypted: &[u8],
    cipher_info: &ThresholdMetaCipher,
    key: &[u8],
    aad: &[u8],
) -> Result<ThresholdMetadata, Error> {
    if key.len() != 32 {
        return Err(Error::Shares(SharesError::MetaEncryption(format!(
            "invalid key length: expected 32, got {}",
            key.len()
        ))));
    }

    let codec = cipher_info.codec()?;
    match codec {
        Codec::Chacha20Poly1305 => {
            // the reader rejects a body that does not carry the nonce the
            // AEAD requires before it allocates a ciphertext buffer
            cipher_info.validate()?;
            let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|e| {
                Error::Shares(SharesError::MetaEncryption(format!("AEAD key init: {e}")))
            })?;

            let plaintext = cipher
                .decrypt(
                    Nonce::from_slice(&cipher_info.nonce),
                    Payload {
                        msg: encrypted,
                        aad,
                    },
                )
                .map_err(|e| {
                    Error::Shares(SharesError::MetaEncryption(format!("AEAD open: {e}")))
                })?;

            crate::payload::metadata_from_plaintext(&plaintext)
        }
        _ => Err(Error::Shares(SharesError::MetaEncryption(format!(
            "unsupported AEAD codec: {codec}"
        )))),
    }
}

/// Generate a random 32-byte ChaCha20-Poly1305 key.
///
/// The key material is returned as [`Zeroizing`], which wipes the buffer
/// on drop, so the key bytes do not live on after use.
///
/// # Errors
///
/// Returns `SharesError::MetaEncryption` when the random source fails,
/// the same mapping [`encrypt_threshold_meta`] applies to its nonce fill.
#[cfg(feature = "chacha20")]
pub fn generate_meta_key() -> Result<Zeroizing<Vec<u8>>, Error> {
    generate_meta_key_with(getrandom::fill)
}

/// `generate_meta_key` with the fill step injectable: `fill` writes the
/// 32-octet buffer and fails with the random-source error, which maps to
/// `SharesError::MetaEncryption` exactly as the nonce fill inside
/// [`encrypt_threshold_meta`] does.
#[cfg(feature = "chacha20")]
fn generate_meta_key_with(
    fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut key = Zeroizing::new(vec![0u8; 32]);
    fill(key.as_mut_slice())
        .map_err(|e| Error::Shares(SharesError::MetaEncryption(format!("RNG failure: {e}"))))?;
    Ok(key)
}

/// Fallback without the `chacha20` feature: no AEAD is compiled in, so the
/// partial and fully confidential disclosure modes fail instead of writing
/// threshold metadata.
#[cfg(not(feature = "chacha20"))]
fn encrypt_threshold_meta(
    _meta: &ThresholdMetadata,
    _key: &[u8],
    _aad: &[u8],
) -> Result<(Vec<u8>, ThresholdMetaCipher), Error> {
    Err(Error::Shares(SharesError::MetaEncryption(
        "threshold metadata encryption needs the `chacha20` feature".to_string(),
    )))
}

/// Fallback without the `chacha20` feature: no AEAD is compiled in, so
/// encrypted threshold metadata cannot be read.
#[cfg(not(feature = "chacha20"))]
fn decrypt_threshold_meta(
    _encrypted: &[u8],
    _cipher_info: &ThresholdMetaCipher,
    _key: &[u8],
    _aad: &[u8],
) -> Result<ThresholdMetadata, Error> {
    Err(Error::Shares(SharesError::MetaEncryption(
        "threshold metadata decryption needs the `chacha20` feature".to_string(),
    )))
}

/// Read the disclosure mode from a Multisig. Returns Full if no attribute is present.
pub fn disclosure_mode(ms: &Multisig) -> Result<ThresholdDisclosure, Error> {
    match ms.attributes.get(&AttrId::ThresholdDisclosure) {
        Some(v) => {
            let (mode, rest) = ThresholdDisclosure::try_decode_from(v.as_slice())
                .map_err(|e| Error::Shares(SharesError::MetaEncryption(e.to_string())))?;
            crate::ms::reject_trailing(v.len(), rest)
                .map_err(|e| Error::Shares(SharesError::MetaEncryption(e.to_string())))?;
            Ok(mode)
        }
        None => Ok(ThresholdDisclosure::Full),
    }
}

/// Read t and n from a Multisig, decrypting if necessary.
///
/// `meta_key` is the raw 32-byte symmetric key (extracted from a `Multikey` by
/// the caller); it is required for Partial/FullConfidential modes.
pub fn read_threshold_params(
    ms: &Multisig,
    meta_key: Option<&[u8]>,
) -> Result<(usize, usize), Error> {
    let mode = disclosure_mode(ms)?;
    match mode {
        ThresholdDisclosure::Full => {
            let t = ms
                .attributes
                .get(&AttrId::Threshold)
                .ok_or(crate::error::AttributesError::MissingThreshold)?;
            let n = ms
                .attributes
                .get(&AttrId::Limit)
                .ok_or(crate::error::AttributesError::MissingLimit)?;
            let t = Varuint::<usize>::try_from(t.as_slice())
                .map_err(Error::Multiutil)?
                .to_inner();
            let n = Varuint::<usize>::try_from(n.as_slice())
                .map_err(Error::Multiutil)?
                .to_inner();
            Ok((t, n))
        }
        ThresholdDisclosure::Partial => {
            let n = ms
                .attributes
                .get(&AttrId::Limit)
                .ok_or(crate::error::AttributesError::MissingLimit)?;
            let n = Varuint::<usize>::try_from(n.as_slice())
                .map_err(Error::Multiutil)?
                .to_inner();

            let encrypted = ms.attributes.get(&AttrId::EncryptedThresholdMeta).ok_or(
                SharesError::MetaEncryption("missing EncryptedThresholdMeta".to_string()),
            )?;
            let cipher_info_bytes = ms.attributes.get(&AttrId::ThresholdMetaCipher).ok_or(
                SharesError::MetaEncryption("missing ThresholdMetaCipher".to_string()),
            )?;
            let cipher_info = ThresholdMetaCipher::decode_body(cipher_info_bytes)
                .map_err(|e| Error::Shares(SharesError::MetaEncryption(e.to_string())))?;

            let meta_key = meta_key.ok_or(SharesError::MissingMetaKey)?;

            let aad = threshold_meta_aad(
                ms.codec,
                ms.attributes
                    .get(&AttrId::ShareIdentifier)
                    .map(Vec::as_slice),
                ThresholdDisclosure::Partial,
                Some(n),
            );
            let meta = decrypt_threshold_meta(encrypted, &cipher_info, meta_key, &aad)
                .map_err(|e| Error::Shares(SharesError::MetaEncryption(e.to_string())))?;
            let t = meta.threshold.ok_or(SharesError::MetaEncryption(
                "threshold not in encrypted metadata".to_string(),
            ))? as usize;
            Ok((t, n))
        }
        ThresholdDisclosure::FullConfidential => {
            let encrypted = ms.attributes.get(&AttrId::EncryptedThresholdMeta).ok_or(
                SharesError::MetaEncryption("missing EncryptedThresholdMeta".to_string()),
            )?;
            let cipher_info_bytes = ms.attributes.get(&AttrId::ThresholdMetaCipher).ok_or(
                SharesError::MetaEncryption("missing ThresholdMetaCipher".to_string()),
            )?;
            let cipher_info = ThresholdMetaCipher::decode_body(cipher_info_bytes)
                .map_err(|e| Error::Shares(SharesError::MetaEncryption(e.to_string())))?;

            let meta_key = meta_key.ok_or(SharesError::MissingMetaKey)?;

            let aad = threshold_meta_aad(
                ms.codec,
                ms.attributes
                    .get(&AttrId::ShareIdentifier)
                    .map(Vec::as_slice),
                ThresholdDisclosure::FullConfidential,
                None,
            );
            let meta = decrypt_threshold_meta(encrypted, &cipher_info, meta_key, &aad)
                .map_err(|e| Error::Shares(SharesError::MetaEncryption(e.to_string())))?;
            let t = meta.threshold.ok_or(SharesError::MetaEncryption(
                "threshold not in encrypted metadata".to_string(),
            ))? as usize;
            let n = meta.limit.ok_or(SharesError::MetaEncryption(
                "limit not in encrypted metadata".to_string(),
            ))? as usize;
            Ok((t, n))
        }
    }
}

/// Stamp disclosure attributes onto a Multisig's attribute map.
///
/// `codec` is the signing codec of the container the attributes ride, so the
/// stamp seals the encrypted metadata under the AAD of that container: the
/// declared share identifier of the map, the disclosure mode, and, for a
/// partial disclosure, the plaintext limit attribute. `meta_key` is the raw
/// 32-byte symmetric key (extracted from a `Multikey` by
/// the caller); required for Partial/FullConfidential modes.
///
/// # Errors
///
/// Returns every rejection of the stamp and of the AEAD seal.
pub fn stamp_disclosure_attrs(
    attributes: &mut std::collections::BTreeMap<AttrId, Vec<u8>>,
    codec: Codec,
    mode: ThresholdDisclosure,
    threshold: usize,
    limit: usize,
    meta_key: Option<&[u8]>,
) -> Result<(), Error> {
    use crate::error::SharesError;

    // the metadata carries the threshold and the limit in u16 octets, so a
    // value above the participant cap rejects instead of truncating: a
    // truncated claim would read back as another threshold
    if threshold > MAX_THRESHOLD_PARTICIPANTS {
        return Err(Error::TooManyParticipants(
            threshold,
            MAX_THRESHOLD_PARTICIPANTS,
        ));
    }
    if limit > MAX_THRESHOLD_PARTICIPANTS {
        return Err(Error::TooManyParticipants(
            limit,
            MAX_THRESHOLD_PARTICIPANTS,
        ));
    }

    attributes.remove(&AttrId::Threshold);
    attributes.remove(&AttrId::Limit);
    attributes.remove(&AttrId::EncryptedThresholdMeta);
    attributes.remove(&AttrId::ThresholdMetaCipher);
    attributes.remove(&AttrId::ThresholdDisclosure);
    let share_identifier = attributes.get(&AttrId::ShareIdentifier).cloned();

    match mode {
        ThresholdDisclosure::Full => {
            let t_bytes: Vec<u8> = Varuint(threshold).into();
            let n_bytes: Vec<u8> = Varuint(limit).into();
            attributes.insert(AttrId::Threshold, t_bytes);
            attributes.insert(AttrId::Limit, n_bytes);
            attributes.insert(AttrId::ThresholdDisclosure, mode.encode_into());
        }
        ThresholdDisclosure::Partial => {
            let meta_key = meta_key.ok_or(SharesError::MissingMetaKey)?;

            let n_bytes: Vec<u8> = Varuint(limit).into();
            attributes.insert(AttrId::Limit, n_bytes);

            let meta = ThresholdMetadata::threshold_only(threshold as u16);
            let aad = threshold_meta_aad(codec, share_identifier.as_deref(), mode, Some(limit));
            let (ciphertext, cipher_info) = encrypt_threshold_meta(&meta, meta_key, &aad)
                .map_err(|e| Error::Shares(SharesError::MetaEncryption(e.to_string())))?;
            attributes.insert(AttrId::EncryptedThresholdMeta, ciphertext);
            attributes.insert(AttrId::ThresholdMetaCipher, cipher_info.encode_body());
            attributes.insert(AttrId::ThresholdDisclosure, mode.encode_into());
        }
        ThresholdDisclosure::FullConfidential => {
            let meta_key = meta_key.ok_or(SharesError::MissingMetaKey)?;

            let meta = ThresholdMetadata::new(threshold as u16, limit as u16);
            let aad = threshold_meta_aad(codec, share_identifier.as_deref(), mode, None);
            let (ciphertext, cipher_info) = encrypt_threshold_meta(&meta, meta_key, &aad)
                .map_err(|e| Error::Shares(SharesError::MetaEncryption(e.to_string())))?;
            attributes.insert(AttrId::EncryptedThresholdMeta, ciphertext);
            attributes.insert(AttrId::ThresholdMetaCipher, cipher_info.encode_body());
            attributes.insert(AttrId::ThresholdDisclosure, mode.encode_into());
        }
    }
    Ok(())
}

/// The `ThresholdDisclosureView` implementation for BLS Multisig.
pub struct DisclosureView<'a> {
    ms: &'a Multisig,
}

impl<'a> DisclosureView<'a> {
    /// Create a disclosure view over a Multisig.
    pub fn new(ms: &'a Multisig) -> Self {
        Self { ms }
    }
}

impl<'a> crate::views::ThresholdDisclosureView for DisclosureView<'a> {
    fn disclosure_mode(&self) -> Result<ThresholdDisclosure, Error> {
        disclosure_mode(self.ms)
    }

    fn read_threshold_params(&self, meta_key: Option<&[u8]>) -> Result<(usize, usize), Error> {
        read_threshold_params(self.ms, meta_key)
    }

    fn to_disclosure(
        &self,
        target: ThresholdDisclosure,
        meta_key: Option<&[u8]>,
        current_meta_key: Option<&[u8]>,
    ) -> Result<Multisig, Error> {
        let (t, n) = read_threshold_params(self.ms, current_meta_key)?;
        let mut new_ms = self.ms.clone();
        stamp_disclosure_attrs(
            &mut new_ms.attributes,
            self.ms.codec,
            target,
            t,
            n,
            meta_key,
        )?;
        Ok(new_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Builder;
    use std::collections::BTreeMap;

    // MS-02

    /// a metadata cipher body rejects a nonce that is not 12 octets
    #[test]
    fn test_cipher_decode_rejects_wrong_nonce_length() {
        use multi_util::Varuint;
        for len in [0usize, 11, 13] {
            let mut body = Varuint(u64::from(Codec::Chacha20Poly1305)).encode_into();
            body.extend_from_slice(&Varuint(len).encode_into());
            body.extend_from_slice(&vec![0u8; len]);
            assert!(
                ThresholdMetaCipher::decode_body(&body).is_err(),
                "a nonce of {len} octets decodes"
            );
        }
    }

    // MS-03

    /// `disclosure_mode` rejects bytes that trail the mode code
    #[test]
    fn test_disclosure_mode_rejects_trailing_bytes() {
        let mut mode = ThresholdDisclosure::Partial.encode_into();
        mode.push(0x00);
        let ms = Multisig {
            codec: Codec::Bls12381G1ShareMsig,
            message: Vec::new(),
            attributes: BTreeMap::from([(AttrId::ThresholdDisclosure, mode)]),
        };
        assert!(disclosure_mode(&ms).is_err());
    }

    // MS-06

    /// a metadata ciphertext sealed with the retired constant AAD of 4.1.1
    /// must not decrypt: the stamp seals under the AAD of its container, so
    /// a body cut from one container decrypts nowhere else
    #[cfg(feature = "chacha20")]
    #[test]
    fn test_meta_decryption_binds_the_container_context() {
        let key = generate_meta_key().expect("the working random source of the test");
        let mut attributes = BTreeMap::new();
        stamp_disclosure_attrs(
            &mut attributes,
            Codec::Bls12381G1ShareMsig,
            ThresholdDisclosure::Partial,
            3,
            5,
            Some(key.as_slice()),
        )
        .unwrap();
        let ciphertext = attributes
            .get(&AttrId::EncryptedThresholdMeta)
            .unwrap()
            .clone();
        let cipher_info = ThresholdMetaCipher::decode_body(
            attributes
                .get(&AttrId::ThresholdMetaCipher)
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        assert!(
            !ciphertext.is_empty(),
            "the stamp wrote an encrypted metadata attribute"
        );
        assert!(
            decrypt_threshold_meta(&ciphertext, &cipher_info, key.as_slice(), b"threshold-meta")
                .is_err(),
            "the retired constant AAD of 4.1.1 does not open the container-sealed ciphertext"
        );
    }

    // MS-07

    /// a threshold or limit above the participant cap rejects, not truncates
    #[cfg(feature = "chacha20")]
    #[test]
    fn test_stamp_disclosure_rejects_values_above_participant_cap() {
        let key = [7u8; 32];
        let mut attributes = BTreeMap::new();
        let stamped = stamp_disclosure_attrs(
            &mut attributes,
            Codec::Bls12381G1ShareMsig,
            ThresholdDisclosure::FullConfidential,
            700_000,
            2_000,
            Some(&key),
        );
        assert!(stamped.is_err(), "the stamp truncated instead of rejecting");
    }

    /// a builder disclosure stamp of a threshold above the participant cap
    /// refuses to write metadata, so no truncated claim rides the share
    #[cfg(feature = "chacha20")]
    #[test]
    fn test_with_disclosure_rejects_values_above_participant_cap() {
        let key = [7u8; 32];
        let stamped = Builder::new(Codec::Bls12381G1ShareMsig).with_disclosure(
            ThresholdDisclosure::Partial,
            Some(&key),
            700_000,
            2_000,
        );
        assert!(
            stamped.is_err(),
            "the builder stamp truncated instead of rejecting"
        );
    }

    /// a partial-disclosure stamp encrypts t, keeps n plaintext, and reads
    /// back with the same key
    #[cfg(feature = "chacha20")]
    #[test]
    fn test_partial_disclosure_round_trip() {
        let key = generate_meta_key().expect("the working random source of the test");
        let mut attributes = BTreeMap::new();
        stamp_disclosure_attrs(
            &mut attributes,
            Codec::Bls12381G1ShareMsig,
            ThresholdDisclosure::Partial,
            3,
            5,
            Some(key.as_slice()),
        )
        .unwrap();
        assert!(!attributes.contains_key(&AttrId::Threshold));
        assert!(attributes.contains_key(&AttrId::EncryptedThresholdMeta));

        let ms = Multisig {
            codec: Codec::Bls12381G1ShareMsig,
            attributes,
            ..Default::default()
        };
        assert_eq!(
            read_threshold_params(&ms, Some(key.as_slice())).unwrap(),
            (3, 5)
        );
    }

    /// without the `chacha20` feature the encrypted disclosure modes fail and
    /// never write the confidential threshold in plaintext
    #[cfg(not(feature = "chacha20"))]
    #[test]
    fn test_encrypted_disclosure_needs_chacha20() {
        let key = [7u8; 32];
        for mode in [
            ThresholdDisclosure::Partial,
            ThresholdDisclosure::FullConfidential,
        ] {
            let mut attributes = BTreeMap::new();
            let result = stamp_disclosure_attrs(
                &mut attributes,
                Codec::Bls12381G1ShareMsig,
                mode,
                3,
                5,
                Some(&key),
            );
            assert!(
                matches!(
                    result,
                    Err(Error::Shares(crate::error::SharesError::MetaEncryption(_)))
                ),
                "{mode}: {result:?}"
            );
            assert!(!attributes.contains_key(&AttrId::Threshold), "{mode}");
            assert!(
                !attributes.contains_key(&AttrId::EncryptedThresholdMeta),
                "{mode}"
            );
        }
    }

    // MS-12

    /// `generate_meta_key` maps a failing random source to
    /// `SharesError::MetaEncryption` instead of panicking
    #[cfg(feature = "chacha20")]
    #[test]
    fn test_meta_key_generation_maps_rng_failure_to_error() {
        let err = generate_meta_key_with(|_| Err(getrandom::Error::new_custom(42)))
            .expect_err("the failing fill function must map to an error");
        assert!(
            matches!(
                err,
                Error::Shares(SharesError::MetaEncryption(ref msg)) if msg.contains("RNG failure")
            ),
            "the RNG failure must map to SharesError::MetaEncryption, got {err:?}"
        );
    }

    /// `generate_meta_key` returns the documented 32 octets as
    /// `Zeroizing<Vec<u8>>`, which wipes the buffer on drop
    #[cfg(feature = "chacha20")]
    #[test]
    fn test_meta_key_length_and_wipe_type() {
        let key = match generate_meta_key() {
            Ok(key) => key,
            Err(err) => panic!("the meta key generation failed: {err:?}"),
        };
        assert_eq!(key.len(), 32, "the documented output length");
        let wiped: Zeroizing<Vec<u8>> = key;
        assert_eq!(wiped.as_slice().len(), 32);
    }
}
