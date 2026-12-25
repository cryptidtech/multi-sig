// SPDX-License-Identifier: Apache-2.0
use crate::ms::encode_varbytes_into;
use crate::{
    AttrId, AttrView, Builder, ConvView, DataView, Error, Multisig, ThresholdAttrView,
    ThresholdView,
    error::{AttributesError, ConversionsError, SharesError},
    views::{
        dispatch::{
            dispatch_attr_view, dispatch_data_view, dispatch_disclosure_view,
            dispatch_threshold_attr_view,
        },
        threshold_meta::{self, ThresholdDisclosure},
    },
};
use blsful::{
    Bls12381G1Impl, Bls12381G2Impl, Signature, SignatureSchemes, SignatureShare,
    inner_types::{G1Projective, G2Projective, Scalar},
    vsss_rs::{IdentifierPrimeField, Share, ValueGroup},
};
use multi_codec::Codec;
use multi_trait::{EncodeInto, TryDecodeFrom};
use multi_util::{Varbytes, Varuint};
use std::{collections::BTreeMap, fmt};

/// the name used to identify these signatures in non-Multikey formats
pub const ALGORITHM_NAME_G1: &str = "bls12_381-g1@multisig";
/// the name used to identify these signatures in non-Multikey formats
pub const ALGORITHM_NAME_G1_SHARE: &str = "bls12_381-g1-share@multisig";
/// the name used to identify these signatures in non-Multikey formats
pub const ALGORITHM_NAME_G2: &str = "bls12_381-g2@multisig";
/// the name used to identify these signatures in non-Multikey formats
pub const ALGORITHM_NAME_G2_SHARE: &str = "bls12_381-g2-share@multisig";

/// The different signature scheme methods offered in the blsful BLS crate
#[repr(u8)]
#[derive(Clone, Copy, Default, Hash, Ord, PartialOrd, PartialEq, Eq)]
pub enum SchemeTypeId {
    /// Basic
    Basic,
    /// Message Augmentation
    MessageAugmentation,
    /// ProofOfPossession
    #[default]
    ProofOfPossession,
}

impl SchemeTypeId {
    /// Get the code for the attribute id
    pub fn code(&self) -> u8 {
        (*self).into()
    }

    /// Convert the attribute id to &str
    pub fn as_str(&self) -> &str {
        match self {
            Self::Basic => "basic",
            Self::MessageAugmentation => "message-augmentation",
            Self::ProofOfPossession => "proof-of-possession",
        }
    }
}

impl From<SchemeTypeId> for u8 {
    fn from(val: SchemeTypeId) -> Self {
        val as u8
    }
}

impl TryFrom<u8> for SchemeTypeId {
    type Error = Error;

    fn try_from(c: u8) -> Result<Self, Self::Error> {
        match c {
            0 => Ok(Self::Basic),
            1 => Ok(Self::MessageAugmentation),
            2 => Ok(Self::ProofOfPossession),
            _ => Err(SharesError::InvalidSchemeTypeId(c).into()),
        }
    }
}

impl From<SchemeTypeId> for SignatureSchemes {
    fn from(val: SchemeTypeId) -> Self {
        match val {
            SchemeTypeId::Basic => SignatureSchemes::Basic,
            SchemeTypeId::MessageAugmentation => SignatureSchemes::MessageAugmentation,
            SchemeTypeId::ProofOfPossession => SignatureSchemes::ProofOfPossession,
        }
    }
}

impl From<&SignatureSchemes> for SchemeTypeId {
    fn from(s: &SignatureSchemes) -> Self {
        match s {
            SignatureSchemes::Basic => SchemeTypeId::Basic,
            SignatureSchemes::MessageAugmentation => SchemeTypeId::MessageAugmentation,
            SignatureSchemes::ProofOfPossession => SchemeTypeId::ProofOfPossession,
        }
    }
}

impl<C> From<&Signature<C>> for SchemeTypeId
where
    C: blsful::BlsSignatureImpl,
{
    fn from(s: &Signature<C>) -> Self {
        match s {
            Signature::Basic(_) => SchemeTypeId::Basic,
            Signature::MessageAugmentation(_) => SchemeTypeId::MessageAugmentation,
            Signature::ProofOfPossession(_) => SchemeTypeId::ProofOfPossession,
        }
    }
}

impl<C> From<&SignatureShare<C>> for SchemeTypeId
where
    C: blsful::BlsSignatureImpl,
{
    fn from(s: &SignatureShare<C>) -> Self {
        match s {
            SignatureShare::Basic(_) => SchemeTypeId::Basic,
            SignatureShare::MessageAugmentation(_) => SchemeTypeId::MessageAugmentation,
            SignatureShare::ProofOfPossession(_) => SchemeTypeId::ProofOfPossession,
        }
    }
}

impl From<SchemeTypeId> for Vec<u8> {
    fn from(val: SchemeTypeId) -> Self {
        val.code().encode_into()
    }
}

impl<'a> TryFrom<&'a [u8]> for SchemeTypeId {
    type Error = Error;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let (id, rest) = Self::try_decode_from(bytes)?;
        crate::ms::reject_trailing(bytes.len(), rest)?;
        Ok(id)
    }
}

impl<'a> TryDecodeFrom<'a> for SchemeTypeId {
    type Error = Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        let (code, ptr) = u8::try_decode_from(bytes)?;
        Ok((Self::try_from(code)?, ptr))
    }
}

impl std::str::FromStr for SchemeTypeId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "basic" => Ok(Self::Basic),
            "message-augmentation" => Ok(Self::MessageAugmentation),
            "proof-of-possession" => Ok(Self::ProofOfPossession),
            _ => Err(SharesError::InvalidShareTypeName(s.to_string()).into()),
        }
    }
}

impl TryFrom<&str> for SchemeTypeId {
    type Error = Error;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl fmt::Display for SchemeTypeId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// tuple of combined signature data
#[derive(Clone)]
pub struct SigCombined(
    /// signature scheme
    pub SchemeTypeId,
    /// signature bytes
    pub Vec<u8>,
);

impl From<SigCombined> for Vec<u8> {
    fn from(val: SigCombined) -> Self {
        let mut v = Vec::default();
        // add in the signature type id
        v.append(&mut val.0.into());
        // add in the signature bytes
        encode_varbytes_into(&mut v, &val.1);
        v
    }
}

impl<'a> TryFrom<&'a [u8]> for SigCombined {
    type Error = Error;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let (sig, rest) = Self::try_decode_from(bytes)?;
        crate::ms::reject_trailing(bytes.len(), rest)?;
        Ok(sig)
    }
}

impl<'a> TryDecodeFrom<'a> for SigCombined {
    type Error = Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        // try to decode the signature type
        let (sig_type, ptr) = SchemeTypeId::try_decode_from(bytes)?;
        // try to decode the signature bytes
        let (sig_data, ptr) = Varbytes::try_decode_from(ptr)?;
        Ok((Self(sig_type, sig_data.to_inner()), ptr))
    }
}

/// tuple of signature share data with threshold attributes
#[derive(Clone)]
pub struct SigShare(
    /// identifier
    pub IdentifierPrimeField<Scalar>,
    /// threshold
    pub usize,
    /// limit
    pub usize,
    /// signature scheme
    pub SchemeTypeId,
    /// share bytes
    pub Vec<u8>,
);

impl From<SigShare> for Vec<u8> {
    fn from(val: SigShare) -> Self {
        let mut v = Vec::default();
        // add in the share identifier
        v.append(&mut val.0.0.to_be_bytes().into());
        // add in the share threshold
        v.append(&mut Varuint(val.1).into());
        // add in the share limit
        v.append(&mut Varuint(val.2).into());
        // add in the share type id
        v.append(&mut val.3.into());
        // add in the share data
        encode_varbytes_into(&mut v, &val.4);
        v
    }
}

impl<'a> TryFrom<&'a [u8]> for SigShare {
    type Error = Error;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let (share, rest) = Self::try_decode_from(bytes)?;
        crate::ms::reject_trailing(bytes.len(), rest)?;
        Ok(share)
    }
}

impl<'a> TryDecodeFrom<'a> for SigShare {
    type Error = Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        // try to decode the identifier
        let (id_bytes, ptr) = Varuint::<[u8; 32]>::try_decode_from(bytes)?;
        let id = Option::<Scalar>::from(Scalar::from_be_bytes(&id_bytes)).ok_or(
            Error::FailedConversion("Can't convert identifier to scalar".to_string()),
        )?;
        // try to decode the threshold
        let (threshold, ptr) = Varuint::<usize>::try_decode_from(ptr)?;
        // try to decode the limit
        let (limit, ptr) = Varuint::<usize>::try_decode_from(ptr)?;
        // enforce participant caps to bound work from crafted input (CWE-400)
        if *threshold > threshold_meta::MAX_THRESHOLD_PARTICIPANTS {
            return Err(Error::TooManyParticipants(
                *threshold,
                threshold_meta::MAX_THRESHOLD_PARTICIPANTS,
            ));
        }
        if *limit > threshold_meta::MAX_THRESHOLD_PARTICIPANTS {
            return Err(Error::TooManyParticipants(
                *limit,
                threshold_meta::MAX_THRESHOLD_PARTICIPANTS,
            ));
        }
        // try to decode the share type id
        let (share_type, ptr) = SchemeTypeId::try_decode_from(ptr)?;
        // try to decode the share data
        let (share_data, ptr) = Varbytes::try_decode_from(ptr)?;
        Ok((
            Self(
                IdentifierPrimeField(id),
                threshold.to_inner(),
                limit.to_inner(),
                share_type,
                share_data.to_inner(),
            ),
            ptr,
        ))
    }
}

#[derive(Clone, Default)]
pub(crate) struct ThresholdData(pub(crate) BTreeMap<IdentifierPrimeField<Scalar>, SigShare>);

impl From<ThresholdData> for Vec<u8> {
    fn from(val: ThresholdData) -> Self {
        let mut v = Vec::default();
        // add in the number of sig shares
        v.append(&mut Varuint(val.0.len()).into());
        // add in the sig shares
        val.0.into_values().for_each(|share| {
            v.append(&mut share.into());
        });
        v
    }
}

impl<'a> TryFrom<&'a [u8]> for ThresholdData {
    type Error = Error;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let (tdata, rest) = Self::try_decode_from(bytes)?;
        crate::ms::reject_trailing(bytes.len(), rest)?;
        Ok(tdata)
    }
}

impl<'a> TryDecodeFrom<'a> for ThresholdData {
    type Error = Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        // try to decode the number of shares
        let (num_shares, ptr) = Varuint::<usize>::try_decode_from(bytes)?;
        // decode the signature-specific attributes
        let (shares, ptr) = match *num_shares {
            0 => (BTreeMap::default(), ptr),
            _ => {
                let mut shares = BTreeMap::new();
                let mut p = ptr;
                for _ in 0..*num_shares {
                    let (share, ptr) = SigShare::try_decode_from(p)?;
                    if shares.insert(share.0, share).is_some() {
                        return Err(SharesError::DuplicateShare.into());
                    }
                    p = ptr;
                }
                (shares, p)
            }
        };

        Ok((Self(shares), ptr))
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

impl<'a> AttrView for View<'a> {
    /// for Bls Multisigs, the payload encoding is stored using the
    /// SchemeTypeId::PayloadEncoding attribute id.
    fn payload_encoding(&self) -> Result<Codec, Error> {
        let v = self
            .ms
            .attributes
            .get(&AttrId::PayloadEncoding)
            .ok_or(AttributesError::MissingPayloadEncoding)?;
        let encoding = crate::ms::codec_from_attr_bytes(v.as_slice())?;
        Ok(encoding)
    }
    /// Bls signatures have three different schemes which is needed
    /// for verifying the signatures
    fn scheme(&self) -> Result<u8, Error> {
        let v = self
            .ms
            .attributes
            .get(&AttrId::Scheme)
            .ok_or(AttributesError::MissingScheme)?;
        let scheme = Varuint::<u8>::try_from(v.as_slice())?;
        Ok(*scheme)
    }
}

impl<'a> DataView for View<'a> {
    /// For Bls Multisig values, the sig data is stored using the
    /// SchemeTypeId::SigData attribute id.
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
    /// convert to SSH signature format
    fn to_ssh_signature(&self) -> Result<ssh_key::Signature, Error> {
        // get the signature data
        let dv = dispatch_data_view(self.ms)?;
        let sig_bytes = dv.sig_bytes()?;

        // get the scheme
        let av = dispatch_attr_view(self.ms)?;
        let scheme_type = SchemeTypeId::try_from(av.scheme()?)?;

        match self.ms.codec {
            Codec::Bls12381G1Msig => {
                // create the combined sig tuple
                let sig_data: Vec<u8> = SigCombined(scheme_type, sig_bytes).into();

                Ok(ssh_key::Signature::new(
                    ssh_key::Algorithm::Other(
                        ssh_key::AlgorithmName::new(ALGORITHM_NAME_G1)
                            .map_err(|e| ConversionsError::Ssh(e.into()))?,
                    ),
                    sig_data,
                )
                .map_err(|e| ConversionsError::Ssh(e.into()))?)
            }
            Codec::Bls12381G2Msig => {
                // create the combined sig tuple
                let sig_data: Vec<u8> = SigCombined(scheme_type, sig_bytes).into();

                Ok(ssh_key::Signature::new(
                    ssh_key::Algorithm::Other(
                        ssh_key::AlgorithmName::new(ALGORITHM_NAME_G2)
                            .map_err(|e| ConversionsError::Ssh(e.into()))?,
                    ),
                    sig_data,
                )
                .map_err(|e| ConversionsError::Ssh(e.into()))?)
            }
            Codec::Bls12381G1ShareMsig => {
                // get the threshold attributes
                let av = dispatch_threshold_attr_view(self.ms)?;
                let threshold = av.threshold()?;
                let limit = av.limit()?;
                let identifier_bytes = av.identifier()?;
                if identifier_bytes.len() != 32 {
                    return Err(Error::FailedConversion(
                        "Insufficient identifier bytes".to_string(),
                    ));
                }
                let identifier_array = <[u8; 32]>::try_from(identifier_bytes)
                    .map_err(|_| Error::FailedConversion("Invalid bytes".to_string()))?;
                let id_scalar = Option::<Scalar>::from(Scalar::from_be_bytes(&identifier_array))
                    .ok_or(Error::FailedConversion(
                        "Invalid share identifier bytes".to_string(),
                    ))?;

                // create the sig share tuple
                let sig_data: Vec<u8> = SigShare(
                    IdentifierPrimeField(id_scalar),
                    threshold,
                    limit,
                    scheme_type,
                    sig_bytes,
                )
                .into();

                Ok(ssh_key::Signature::new(
                    ssh_key::Algorithm::Other(
                        ssh_key::AlgorithmName::new(ALGORITHM_NAME_G1_SHARE)
                            .map_err(|e| ConversionsError::Ssh(e.into()))?,
                    ),
                    sig_data,
                )
                .map_err(|e| ConversionsError::Ssh(e.into()))?)
            }
            Codec::Bls12381G2ShareMsig => {
                // get the threshold attributes
                let av = dispatch_threshold_attr_view(self.ms)?;
                let threshold = av.threshold()?;
                let limit = av.limit()?;
                let identifier_bytes = av.identifier()?;
                if identifier_bytes.len() != 32 {
                    return Err(Error::FailedConversion(
                        "Insufficient identifier bytes".to_string(),
                    ));
                }
                let identifier_array = <[u8; 32]>::try_from(identifier_bytes)
                    .map_err(|_| Error::FailedConversion("Invalid bytes".to_string()))?;
                let id_scalar = Option::<Scalar>::from(Scalar::from_be_bytes(&identifier_array))
                    .ok_or(Error::FailedConversion(
                        "Invalid share identifier bytes".to_string(),
                    ))?;

                // create the sig share tuple
                let sig_data: Vec<u8> = SigShare(
                    IdentifierPrimeField(id_scalar),
                    threshold,
                    limit,
                    scheme_type,
                    sig_bytes,
                )
                .into();

                Ok(ssh_key::Signature::new(
                    ssh_key::Algorithm::Other(
                        ssh_key::AlgorithmName::new(ALGORITHM_NAME_G2_SHARE)
                            .map_err(|e| ConversionsError::Ssh(e.into()))?,
                    ),
                    sig_data,
                )
                .map_err(|e| ConversionsError::Ssh(e.into()))?)
            }
            _ => Err(Error::UnsupportedAlgorithm(self.ms.codec.to_string())),
        }
    }
}

impl<'a> ThresholdAttrView for View<'a> {
    /// get the threshold value for this multisig
    fn threshold(&self) -> Result<usize, Error> {
        let threshold = self
            .ms
            .attributes
            .get(&AttrId::Threshold)
            .ok_or(AttributesError::MissingThreshold)?;
        Ok(Varuint::<usize>::try_from(threshold.as_slice())?.to_inner())
    }
    /// get the limit value for this multisig
    fn limit(&self) -> Result<usize, Error> {
        let limit = self
            .ms
            .attributes
            .get(&AttrId::Limit)
            .ok_or(AttributesError::MissingLimit)?;
        Ok(Varuint::<usize>::try_from(limit.as_slice())?.to_inner())
    }
    /// get the share identifier
    fn identifier(&self) -> Result<&[u8], Error> {
        match self.ms.codec {
            Codec::Bls12381G1ShareMsig | Codec::Bls12381G2ShareMsig => {
                let identifier = self
                    .ms
                    .attributes
                    .get(&AttrId::ShareIdentifier)
                    .ok_or(AttributesError::MissingIdentifier)?;
                Ok(identifier.as_slice())
            }
            _ => Err(SharesError::NotASignatureShare.into()),
        }
    }
    /// get the threshold data
    fn threshold_data(&self) -> Result<&[u8], Error> {
        let v = self
            .ms
            .attributes
            .get(&AttrId::ThresholdData)
            .ok_or(AttributesError::MissingThresholdData)?;
        Ok(v.as_slice())
    }
}

/// trait for accumulating shares to rebuild a threshold signature
impl<'a> ThresholdView for View<'a> {
    /// get the signature shares
    fn shares(&self) -> Result<Vec<Multisig>, Error> {
        // get the codec for the new share multisigs
        let codec = match self.ms.codec {
            Codec::Bls12381G1Msig => Codec::Bls12381G1ShareMsig,
            Codec::Bls12381G2Msig => Codec::Bls12381G2ShareMsig,
            Codec::Bls12381G1ShareMsig | Codec::Bls12381G2ShareMsig => {
                return Err(SharesError::IsASignatureShare.into());
            }
            _ => return Err(Error::UnsupportedAlgorithm(self.ms.codec.to_string())),
        };

        // current Multisig threshold data
        let threshold_data = {
            let av = dispatch_threshold_attr_view(self.ms)?;
            match av.threshold_data() {
                Ok(b) => ThresholdData::try_from(b)
                    .map_err(|e| SharesError::InvalidThresholdData(e.to_string()))?,
                Err(_) => ThresholdData::default(),
            }
        };

        // build the vec for the shares
        let mut shares = Vec::with_capacity(threshold_data.0.len());

        // build multisigs out of each share
        threshold_data
            .0
            .values()
            .try_for_each(|share| -> Result<(), Error> {
                let encoding = {
                    let av = dispatch_attr_view(self.ms)?;
                    av.payload_encoding()?
                };
                // build a multisig share out of the share, preserve the message
                // and the payload encoding value
                let share = Builder::new(codec)
                    .with_message_bytes(&self.ms.message.as_slice())
                    .with_identifier(&share.0.0.to_be_bytes())
                    .with_threshold(share.1)
                    .with_limit(share.2)
                    .with_signature_bytes(&share.4)
                    .with_payload_encoding(encoding)
                    .with_scheme(share.3.into())
                    .try_build()?;
                // add it to the list of shares
                shares.push(share);
                Ok(())
            })?;

        Ok(shares)
    }
    /// add a new share and return the Multisig with the share added
    fn add_share(&self, share: &Multisig) -> Result<Multisig, Error> {
        // check the codec is correct for this function
        match self.ms.codec {
            Codec::Bls12381G1Msig | Codec::Bls12381G2Msig => {}
            Codec::Bls12381G1ShareMsig | Codec::Bls12381G2ShareMsig => {
                return Err(SharesError::IsASignatureShare.into());
            }
            _ => return Err(Error::UnsupportedAlgorithm(self.ms.codec.to_string())),
        };

        // the accumulator takes the share of its one mapped share codec: a
        // G1 accumulator takes a G1 share, and a G2 accumulator takes a G2
        // share
        let share_codec = match self.ms.codec {
            Codec::Bls12381G1Msig => Codec::Bls12381G1ShareMsig,
            _ => Codec::Bls12381G2ShareMsig,
        };
        if share.codec != share_codec {
            return Err(SharesError::ShareTypeMismatch.into());
        }

        // the accumulator takes the share of its own message
        if share.message != self.ms.message {
            return Err(SharesError::MessageMismatch.into());
        }

        let (sdata, identifier, threshold, limit, encoding) = {
            // get the scheme
            let av = dispatch_attr_view(share)?;
            let scheme_type = SchemeTypeId::try_from(av.scheme()?)?;
            // get the share's attributes
            let av = dispatch_threshold_attr_view(share)?;
            let threshold = av.threshold()?;
            let limit = av.limit()?;
            let identifier_bytes = av.identifier()?;
            if identifier_bytes.len() != 32 {
                return Err(Error::FailedConversion(
                    "Insufficient number of identifier bytes".to_string(),
                ));
            }
            let identifier_array = <[u8; 32]>::try_from(identifier_bytes)
                .map_err(|_| Error::FailedConversion("Incorrect identifier bytes".to_string()))?;
            let identifier = IdentifierPrimeField(
                Option::<Scalar>::from(Scalar::from_be_bytes(&identifier_array)).ok_or(
                    Error::FailedConversion("Incorrect identifier bytes".to_string()),
                )?,
            );

            // get the share's signature data
            let dv = dispatch_data_view(share)?;
            let sig_bytes = dv.sig_bytes()?;

            // the payload encoding the share itself declares
            let encoding = {
                let av = dispatch_attr_view(share)?;
                av.payload_encoding().ok()
            };

            // create the sig share tuple
            (
                SigShare(identifier, threshold, limit, scheme_type, sig_bytes),
                identifier,
                threshold,
                limit,
                encoding,
            )
        };

        // the accumulator keeps the payload encoding it declares, and the
        // share that declares another encoding rejects instead of mixing
        let declared_encoding = {
            let av = dispatch_attr_view(self.ms)?;
            av.payload_encoding().ok()
        };
        match (declared_encoding, encoding) {
            (Some(declared), Some(claimed)) if declared != claimed => {
                return Err(SharesError::PayloadEncodingMismatch {
                    expected: declared.into(),
                    found: claimed.into(),
                }
                .into());
            }
            _ => {}
        }

        // the accumulator keeps its declared threshold and limit, and the
        // share that claims another value rejects; the first share of a
        // bare accumulator contributes its values, in range, with a
        // threshold at most the limit
        let av = dispatch_threshold_attr_view(self.ms)?;
        let declared_threshold = av.threshold().ok();
        let declared_limit = av.limit().ok();
        match declared_threshold {
            Some(declared) if declared != threshold => {
                return Err(SharesError::InvalidThresholdData(format!(
                    "the accumulator declares a threshold of {declared} and the share claims {threshold}",
                ))
                .into());
            }
            _ => {}
        }
        match declared_limit {
            Some(declared) if declared != limit => {
                return Err(SharesError::InvalidThresholdData(format!(
                    "the accumulator declares a limit of {declared} and the share claims {limit}",
                ))
                .into());
            }
            _ => {}
        }
        let limit = declared_limit.unwrap_or(limit);
        if limit == 0 || limit > threshold_meta::MAX_THRESHOLD_PARTICIPANTS {
            return Err(Error::TooManyParticipants(
                limit,
                threshold_meta::MAX_THRESHOLD_PARTICIPANTS,
            ));
        }
        if threshold == 0 || threshold > limit {
            return Err(SharesError::InvalidThresholdData(format!(
                "a threshold of {threshold} is outside 1..={limit}"
            ))
            .into());
        }

        // update the threshold data
        let threshold_data: Vec<u8> = {
            let av = dispatch_threshold_attr_view(self.ms)?;
            let mut tdata = match av.threshold_data() {
                Ok(b) => ThresholdData::try_from(b)
                    .map_err(|e| SharesError::InvalidThresholdData(e.to_string()))?,
                Err(_) => ThresholdData::default(),
            };
            // detect a duplicate share identifier and refuse to silently overwrite it
            if tdata.0.contains_key(&identifier) {
                return Err(SharesError::DuplicateShare.into());
            }
            // the share count stays within the declared limit
            if tdata.0.len() >= limit {
                return Err(SharesError::TooManyShares.into());
            }
            // insert the share data into the list of shares
            tdata.0.insert(identifier, sdata);
            tdata.into()
        };

        let builder = Builder::new(self.ms.codec)
            .with_message_bytes(&self.ms.message.as_slice())
            .with_threshold(declared_threshold.unwrap_or(threshold))
            .with_limit(limit)
            .with_threshold_data(&threshold_data);

        if let Some(encoding) = declared_encoding.or(encoding) {
            builder.with_payload_encoding(encoding).try_build()
        } else {
            builder.try_build()
        }
    }
    /// reconstruct the signature from the shares
    fn combine(&self) -> Result<Multisig, Error> {
        // current Multisig threshold data
        let threshold_data = {
            let av = dispatch_threshold_attr_view(self.ms)?;
            match av.threshold_data() {
                Ok(b) => ThresholdData::try_from(b)
                    .map_err(|e| SharesError::InvalidThresholdData(e.to_string()))?,
                Err(_) => ThresholdData::default(),
            }
        };

        // check that we have enough shares to combine
        let num_shares = threshold_data.0.len();
        let av = dispatch_threshold_attr_view(self.ms)?;
        if num_shares < av.threshold()? {
            return Err(SharesError::NotEnoughShares.into());
        }

        match self.ms.codec {
            Codec::Bls12381G1Msig => {
                let mut share_type_id: Option<SchemeTypeId> = None;
                let mut shares = Vec::default();
                threshold_data
                    .0
                    .iter()
                    .try_for_each(|(id, share)| -> Result<(), Error> {
                        let bytes: [u8; 48] = share.4.as_slice().try_into().map_err(|_| {
                            Error::FailedConversion("Invalid signature share bytes".to_string())
                        })?;
                        let inner = Option::from(G1Projective::from_compressed(&bytes)).ok_or(
                            Error::FailedConversion("Invalid signature share bytes".to_string()),
                        )?;
                        let vsss = Share::with_identifier_and_value(*id, ValueGroup(inner));
                        // check to make sure all shares are of the same type
                        if let Some(sti) = share_type_id {
                            if sti != share.3 {
                                return Err(SharesError::ShareTypeMismatch.into());
                            }
                        } else {
                            share_type_id = Some(share.3);
                        }
                        let s = match share.3 {
                            SchemeTypeId::Basic => SignatureShare::<Bls12381G1Impl>::Basic(vsss),
                            SchemeTypeId::MessageAugmentation => {
                                SignatureShare::<Bls12381G1Impl>::MessageAugmentation(vsss)
                            }
                            SchemeTypeId::ProofOfPossession => {
                                SignatureShare::<Bls12381G1Impl>::ProofOfPossession(vsss)
                            }
                        };
                        shares.push(s);
                        Ok(())
                    })?;

                let sig = Signature::from_shares(shares.as_slice())
                    .map_err(|e| SharesError::ShareCombineFailed(e.to_string()))?;
                let encoding = {
                    let av = dispatch_attr_view(self.ms)?;
                    av.payload_encoding()?
                };
                Builder::new_from_bls_signature_with_codec(self.ms.codec, &sig)?
                    .with_message_bytes(&self.ms.message.as_slice())
                    .with_payload_encoding(encoding)
                    .try_build()
            }
            Codec::Bls12381G2Msig => {
                let mut share_type_id: Option<SchemeTypeId> = None;
                let mut shares = Vec::default();
                threshold_data
                    .0
                    .iter()
                    .try_for_each(|(id, share)| -> Result<(), Error> {
                        let bytes: [u8; 96] = share.4.as_slice().try_into().map_err(|_| {
                            Error::FailedConversion("Invalid signature share bytes".to_string())
                        })?;
                        let inner = Option::from(G2Projective::from_compressed(&bytes)).ok_or(
                            Error::FailedConversion("Invalid signature share bytes".to_string()),
                        )?;
                        let vsss = Share::with_identifier_and_value(*id, ValueGroup(inner));
                        // check to make sure all shares are of the same type
                        if let Some(sti) = share_type_id {
                            if sti != share.3 {
                                return Err(SharesError::ShareTypeMismatch.into());
                            }
                        } else {
                            share_type_id = Some(share.3);
                        }
                        let s = match share.3 {
                            SchemeTypeId::Basic => SignatureShare::<Bls12381G2Impl>::Basic(vsss),
                            SchemeTypeId::MessageAugmentation => {
                                SignatureShare::<Bls12381G2Impl>::MessageAugmentation(vsss)
                            }
                            SchemeTypeId::ProofOfPossession => {
                                SignatureShare::<Bls12381G2Impl>::ProofOfPossession(vsss)
                            }
                        };
                        shares.push(s);
                        Ok(())
                    })?;

                let sig = Signature::from_shares(shares.as_slice())
                    .map_err(|e| SharesError::ShareCombineFailed(e.to_string()))?;
                let encoding = {
                    let av = dispatch_attr_view(self.ms)?;
                    av.payload_encoding()?
                };
                Builder::new_from_bls_signature_with_codec(self.ms.codec, &sig)?
                    .with_message_bytes(&self.ms.message.as_slice())
                    .with_payload_encoding(encoding)
                    .try_build()
            }
            _ => Err(Error::UnsupportedAlgorithm(self.ms.codec.to_string())),
        }
    }

    /// Get shares with a specific disclosure mode applied.
    fn shares_with_disclosure(
        &self,
        mode: ThresholdDisclosure,
        meta_key: Option<&[u8]>,
    ) -> Result<Vec<Multisig>, Error> {
        let shares = self.shares()?;
        shares
            .iter()
            .map(|s| dispatch_disclosure_view(s)?.to_disclosure(mode, meta_key, None))
            .collect()
    }

    /// Add a share with a meta_key for decrypting threshold params.
    fn add_share_with_meta(
        &self,
        share: &Multisig,
        meta_key: Option<&[u8]>,
    ) -> Result<Multisig, Error> {
        // check the codec is correct for this function
        match self.ms.codec {
            Codec::Bls12381G1Msig | Codec::Bls12381G2Msig => {}
            Codec::Bls12381G1ShareMsig | Codec::Bls12381G2ShareMsig => {
                return Err(SharesError::IsASignatureShare.into());
            }
            _ => return Err(Error::UnsupportedAlgorithm(self.ms.codec.to_string())),
        }

        // the accumulator takes the share of its one mapped share codec
        let share_codec = match self.ms.codec {
            Codec::Bls12381G1Msig => Codec::Bls12381G1ShareMsig,
            _ => Codec::Bls12381G2ShareMsig,
        };
        if share.codec != share_codec {
            return Err(SharesError::ShareTypeMismatch.into());
        }

        // the accumulator takes the share of its own message
        if share.message != self.ms.message {
            return Err(SharesError::MessageMismatch.into());
        }

        let (share_t, share_n) = threshold_meta::read_threshold_params(share, meta_key)?;

        let (sdata, identifier, encoding) = {
            let av = dispatch_attr_view(share)?;
            let scheme_type = SchemeTypeId::try_from(av.scheme()?)?;
            let tav = dispatch_threshold_attr_view(share)?;
            let identifier_bytes = tav.identifier()?;
            if identifier_bytes.len() != 32 {
                return Err(Error::FailedConversion(
                    "Insufficient number of identifier bytes".to_string(),
                ));
            }
            let identifier_array = <[u8; 32]>::try_from(identifier_bytes)
                .map_err(|_| Error::FailedConversion("Incorrect identifier bytes".to_string()))?;
            let identifier = IdentifierPrimeField(
                Option::<Scalar>::from(Scalar::from_be_bytes(&identifier_array)).ok_or(
                    Error::FailedConversion("Incorrect identifier bytes".to_string()),
                )?,
            );
            let dv = dispatch_data_view(share)?;
            let sig_bytes = dv.sig_bytes()?;
            let encoding = {
                let av = dispatch_attr_view(share)?;
                av.payload_encoding().ok()
            };
            (
                SigShare(identifier, share_t, share_n, scheme_type, sig_bytes),
                identifier,
                encoding,
            )
        };

        // the accumulator keeps the payload encoding it declares, and the
        // share that declares another encoding rejects instead of mixing
        let declared_encoding = {
            let av = dispatch_attr_view(self.ms)?;
            av.payload_encoding().ok()
        };
        match (declared_encoding, encoding) {
            (Some(declared), Some(claimed)) if declared != claimed => {
                return Err(SharesError::PayloadEncodingMismatch {
                    expected: declared.into(),
                    found: claimed.into(),
                }
                .into());
            }
            _ => {}
        }

        // the accumulator keeps its declared threshold and limit, and the
        // share that claims another value rejects; the first share of a
        // bare accumulator contributes its values, in range
        let declared = threshold_meta::read_threshold_params(self.ms, meta_key).ok();
        match declared {
            Some((declared_t, _)) if declared_t != share_t => {
                return Err(SharesError::InvalidThresholdData(format!(
                    "the accumulator declares a threshold of {declared_t} and the share claims {share_t}",
                ))
                .into());
            }
            Some((_, declared_n)) if declared_n != share_n => {
                return Err(SharesError::InvalidThresholdData(format!(
                    "the accumulator declares a limit of {declared_n} and the share claims {share_n}",
                ))
                .into());
            }
            _ => {}
        }
        let limit = declared.map_or(share_n, |(_, n)| n);
        if limit == 0 || limit > threshold_meta::MAX_THRESHOLD_PARTICIPANTS {
            return Err(Error::TooManyParticipants(
                limit,
                threshold_meta::MAX_THRESHOLD_PARTICIPANTS,
            ));
        }
        if share_t == 0 || share_t > limit {
            return Err(SharesError::InvalidThresholdData(format!(
                "a threshold of {share_t} is outside 1..={limit}"
            ))
            .into());
        }

        // update the threshold data
        let threshold_data: Vec<u8> = {
            let av = dispatch_threshold_attr_view(self.ms)?;
            let mut tdata = match av.threshold_data() {
                Ok(b) => ThresholdData::try_from(b)
                    .map_err(|e| SharesError::InvalidThresholdData(e.to_string()))?,
                Err(_) => ThresholdData::default(),
            };
            if tdata.0.contains_key(&identifier) {
                return Err(SharesError::DuplicateShare.into());
            }
            // the share count stays within the declared limit
            if tdata.0.len() >= limit {
                return Err(SharesError::TooManyShares.into());
            }
            tdata.0.insert(identifier, sdata);
            tdata.into()
        };

        let threshold = declared.map_or(share_t, |(t, _)| t);

        let builder = Builder::new(self.ms.codec)
            .with_message_bytes(&self.ms.message.as_slice())
            .with_threshold(threshold)
            .with_limit(limit)
            .with_threshold_data(&threshold_data);

        if let Some(encoding) = declared_encoding.or(encoding) {
            builder.with_payload_encoding(encoding).try_build()
        } else {
            builder.try_build()
        }
    }

    /// Combine with a meta_key for decrypting threshold params.
    fn combine_with_meta(&self, meta_key: Option<&[u8]>) -> Result<Multisig, Error> {
        let (threshold, _limit) = threshold_meta::read_threshold_params(self.ms, meta_key)?;

        let threshold_data = {
            let av = dispatch_threshold_attr_view(self.ms)?;
            match av.threshold_data() {
                Ok(b) => ThresholdData::try_from(b)
                    .map_err(|e| SharesError::InvalidThresholdData(e.to_string()))?,
                Err(_) => ThresholdData::default(),
            }
        };

        let num_shares = threshold_data.0.len();
        if num_shares < threshold {
            return Err(SharesError::NotEnoughShares.into());
        }

        match self.ms.codec {
            Codec::Bls12381G1Msig => {
                let mut share_type_id: Option<SchemeTypeId> = None;
                let mut shares = Vec::default();
                threshold_data
                    .0
                    .iter()
                    .try_for_each(|(id, share)| -> Result<(), Error> {
                        let bytes: [u8; 48] = share.4.as_slice().try_into().map_err(|_| {
                            Error::FailedConversion("Invalid signature share bytes".to_string())
                        })?;
                        let inner = Option::from(G1Projective::from_compressed(&bytes)).ok_or(
                            Error::FailedConversion("Invalid signature share bytes".to_string()),
                        )?;
                        let vsss = Share::with_identifier_and_value(*id, ValueGroup(inner));
                        if let Some(sti) = share_type_id {
                            if sti != share.3 {
                                return Err(SharesError::ShareTypeMismatch.into());
                            }
                        } else {
                            share_type_id = Some(share.3);
                        }
                        let s = match share.3 {
                            SchemeTypeId::Basic => SignatureShare::<Bls12381G1Impl>::Basic(vsss),
                            SchemeTypeId::MessageAugmentation => {
                                SignatureShare::<Bls12381G1Impl>::MessageAugmentation(vsss)
                            }
                            SchemeTypeId::ProofOfPossession => {
                                SignatureShare::<Bls12381G1Impl>::ProofOfPossession(vsss)
                            }
                        };
                        shares.push(s);
                        Ok(())
                    })?;

                let sig = Signature::from_shares(shares.as_slice())
                    .map_err(|e| SharesError::ShareCombineFailed(e.to_string()))?;
                let encoding = {
                    let av = dispatch_attr_view(self.ms)?;
                    av.payload_encoding()?
                };
                Builder::new_from_bls_signature_with_codec(self.ms.codec, &sig)?
                    .with_message_bytes(&self.ms.message.as_slice())
                    .with_payload_encoding(encoding)
                    .try_build()
            }
            Codec::Bls12381G2Msig => {
                let mut share_type_id: Option<SchemeTypeId> = None;
                let mut shares = Vec::default();
                threshold_data
                    .0
                    .iter()
                    .try_for_each(|(id, share)| -> Result<(), Error> {
                        let bytes: [u8; 96] = share.4.as_slice().try_into().map_err(|_| {
                            Error::FailedConversion("Invalid signature share bytes".to_string())
                        })?;
                        let inner = Option::from(G2Projective::from_compressed(&bytes)).ok_or(
                            Error::FailedConversion("Invalid signature share bytes".to_string()),
                        )?;
                        let vsss = Share::with_identifier_and_value(*id, ValueGroup(inner));
                        if let Some(sti) = share_type_id {
                            if sti != share.3 {
                                return Err(SharesError::ShareTypeMismatch.into());
                            }
                        } else {
                            share_type_id = Some(share.3);
                        }
                        let s = match share.3 {
                            SchemeTypeId::Basic => SignatureShare::<Bls12381G2Impl>::Basic(vsss),
                            SchemeTypeId::MessageAugmentation => {
                                SignatureShare::<Bls12381G2Impl>::MessageAugmentation(vsss)
                            }
                            SchemeTypeId::ProofOfPossession => {
                                SignatureShare::<Bls12381G2Impl>::ProofOfPossession(vsss)
                            }
                        };
                        shares.push(s);
                        Ok(())
                    })?;

                let sig = Signature::from_shares(shares.as_slice())
                    .map_err(|e| SharesError::ShareCombineFailed(e.to_string()))?;
                let encoding = {
                    let av = dispatch_attr_view(self.ms)?;
                    av.payload_encoding()?
                };
                Builder::new_from_bls_signature_with_codec(self.ms.codec, &sig)?
                    .with_message_bytes(&self.ms.message.as_slice())
                    .with_payload_encoding(encoding)
                    .try_build()
            }
            _ => Err(Error::UnsupportedAlgorithm(self.ms.codec.to_string())),
        }
    }
}

#[cfg(test)]
mod scheme_type_id_tests {
    use super::*;

    /// every scheme name parses back to its id through `FromStr` and the
    /// delegating `TryFrom<&str>`, and an unknown name is rejected
    #[test]
    fn test_from_str_round_trip() {
        for id in [
            SchemeTypeId::Basic,
            SchemeTypeId::MessageAugmentation,
            SchemeTypeId::ProofOfPossession,
        ] {
            assert!(id.as_str().parse::<SchemeTypeId>().unwrap() == id, "{id}");
            assert!(SchemeTypeId::try_from(id.as_str()).unwrap() == id, "{id}");
        }
        assert!(matches!(
            "no-such-scheme".parse::<SchemeTypeId>(),
            Err(Error::Shares(SharesError::InvalidShareTypeName(_)))
        ));
    }
}

#[cfg(test)]
mod try_decode_tests {
    use super::*;

    /// MS-03: `SigShare::try_from` rejects bytes behind the share
    #[test]
    fn test_sig_share_try_from_rejects_trailing_bytes() {
        let mut trailing = Vec::from(valid_share());
        trailing.push(0xaa);
        assert!(SigShare::try_from(trailing.as_slice()).is_err());
    }

    /// MS-03: `SigCombined::try_from` rejects bytes behind the signature
    #[test]
    fn test_sig_combined_try_from_rejects_trailing_bytes() {
        let mut trailing = Vec::from(SigCombined(SchemeTypeId::Basic, vec![7u8; 48]));
        trailing.push(0xaa);
        assert!(SigCombined::try_from(trailing.as_slice()).is_err());
    }

    /// MS-03: `SigCombined::try_from` rejects bytes behind the scheme
    #[test]
    fn test_scheme_type_id_try_from_rejects_trailing_bytes() {
        let mut trailing = Vec::from(SchemeTypeId::Basic);
        trailing.push(0xaa);
        assert!(SchemeTypeId::try_from(trailing.as_slice()).is_err());
    }

    /// MS-03: `ThresholdData::try_from` rejects bytes behind the share map
    #[test]
    fn test_threshold_data_try_from_rejects_trailing_bytes() {
        let mut trailing = Vec::from(ThresholdData::default());
        trailing.push(0xaa);
        assert!(ThresholdData::try_from(trailing.as_slice()).is_err());
    }

    /// One BLS-381-G1 signature share of a valid scalar identifier
    fn valid_share() -> SigShare {
        let identifier = IdentifierPrimeField(
            Option::<Scalar>::from(Scalar::from_be_bytes(&[1u8; 32])).unwrap(),
        );
        SigShare(identifier, 2, 3, SchemeTypeId::Basic, vec![10u8; 48])
    }
}
