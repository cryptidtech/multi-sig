// SPDX-License-Identifier: Apache-2.0
/// Errors created by this library
#[must_use]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Attributes error
    #[error(transparent)]
    Attributes(#[from] AttributesError),
    /// Shares error
    #[error(transparent)]
    Shares(#[from] SharesError),
    /// Conversions error
    #[error(transparent)]
    Conversions(#[from] ConversionsError),

    /// A multibase conversion error
    #[error(transparent)]
    Multibase(#[from] multi_base::Error),
    /// A multicodec decoding error
    #[error(transparent)]
    Multicodec(#[from] multi_codec::Error),
    /// A multitrait error
    #[error(transparent)]
    Multitrait(#[from] multi_trait::Error),
    /// A multiutil error
    #[error(transparent)]
    Multiutil(#[from] multi_util::Error),

    /// Formatting error
    #[error(transparent)]
    Fmt(#[from] std::fmt::Error),
    /// Utf8 error
    #[error(transparent)]
    Utf8(#[from] std::string::FromUtf8Error),
    /// Missing sigil 0x1239
    #[error("Missing Multisig sigil")]
    MissingSigil,
    /// Duplicate attribute error
    #[error("Duplicate Multikey attribute: {0}")]
    DuplicateAttribute(u8),
    /// Attribute count exceeds the configured maximum
    ///
    /// Returned by `Multisig::try_decode_from` when the number of
    /// attributes declared in the wire data exceeds
    /// [`crate::ms::MAX_ATTRIBUTES`]. Bounds the work a crafted input can
    /// force the decoder to perform and mitigates CWE-400.
    #[error("attribute count {0} exceeds maximum {1}")]
    TooManyAttributes(usize, usize),
    /// Decoded size exceeds the configured maximum
    ///
    /// Returned by `Multisig::try_decode_from` when the total
    /// decoded byte count exceeds [`crate::ms::MAX_DECODED_SIZE`]. Bounds the
    /// worst-case allocation for untrusted wire data and mitigates CWE-400
    /// (Uncontrolled Resource Consumption).
    #[error("decoded size {claimed} exceeds maximum {max}")]
    InputTooLarge {
        /// The number of bytes claimed by the wire data
        claimed: usize,
        /// The configured maximum decoded size
        max: usize,
    },
    /// Participant count exceeds the configured maximum
    ///
    /// Returned when a threshold or limit value decoded from a BLS share
    /// exceeds [`crate::views::threshold_meta::MAX_THRESHOLD_PARTICIPANTS`].
    #[error("participant count {0} exceeds maximum {1}")]
    TooManyParticipants(usize, usize),
    /// Failed Varsig conversion
    #[error("Failed Varsig conversion: {0}")]
    FailedConversion(String),
    /// Unsupported signature algorithm
    #[error("Unsupported signature codec: {0}")]
    UnsupportedAlgorithm(String),
    /// The bytes of a payload value do not carry one of its two payload
    /// forms, or a form field does not decode
    ///
    /// Returned by the payload attribute wrapper on the wire of
    /// [`Multisig`](crate::Multisig) and by the AEAD plaintext
    /// decoder when a payload attribute holds neither the multiformats
    /// payload form (sigil, size, body) nor the sealed VBARE form
    /// (schema version, body), or when the body itself does not decode.
    #[error("payload attributes do not carry one of the two payload forms: {0}")]
    PayloadForm(String),
    /// A sealed VBARE envelope or body failed to decode or encode
    #[cfg(feature = "vbare")]
    #[error(transparent)]
    Wire(#[from] multi_util::serde::vbare::WireError),
}

/// Attributes errors created by this library
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AttributesError {
    /// Unsupported signature algorithm
    #[error("Unsupported signature codec: {0}")]
    UnsupportedCodec(multi_codec::Codec),
    /// No key data attribute
    #[error("Signature data missing")]
    MissingSignature,
    /// No payload encoding
    #[error("Signature missing payload encoding")]
    MissingPayloadEncoding,
    /// No scheme
    #[error("Signature missing scheme")]
    MissingScheme,
    /// No threshold attribute
    #[error("Signature missing threshold")]
    MissingThreshold,
    /// No limit attribute
    #[error("Signature missing limit")]
    MissingLimit,
    /// No identifier attribute
    #[error("Signature missing identifier")]
    MissingIdentifier,
    /// No threshold data attribute
    #[error("Signature missing threshold data")]
    MissingThresholdData,
    /// Invalid attribute name
    #[error("Invalid attribute name {0}")]
    InvalidAttributeName(String),
    /// Invalid attribute value
    #[error("Invalid attribute value {0}")]
    InvalidAttributeValue(u8),
    /// A merkle-tree depth attribute does not match the depth byte embedded in
    /// the signature wire data.
    #[error("Depth mismatch: attribute says {expected}, wire data says {found}")]
    DepthMismatch {
        /// depth declared by the `depth` attribute
        expected: u8,
        /// depth byte embedded in the wire data
        found: u8,
    },
}

/// Shares errors created by this library
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SharesError {
    /// Too many shares
    #[error("Threshold signature has too many shares")]
    TooManyShares,
    /// Missing share data
    #[error("Missing share data")]
    MissingShareData,
    /// Missing share type id
    #[error("Missing share type")]
    MissingShareType,
    /// Invalid share type id
    #[error("Invalid signature scheme type id {0}")]
    InvalidSchemeTypeId(u8),
    /// Invalid share type name
    #[error("Invalid share type name {0}")]
    InvalidShareTypeName(String),
    /// Not a signature share
    #[error("Not a signature share")]
    NotASignatureShare,
    /// Is a signature share
    #[error("Is a signature share")]
    IsASignatureShare,
    /// Share type mismatch
    #[error("Signature share type mismatch")]
    ShareTypeMismatch,
    /// Share combine failed
    #[error("Signature share combine failed: {0}")]
    ShareCombineFailed(String),
    /// Not enough shares to reconstruct the siganture
    #[error("Not enough shares to reconstruct the signature")]
    NotEnoughShares,
    /// Threshold metadata encryption/decryption error
    #[error("Threshold metadata error: {0}")]
    MetaEncryption(String),
    /// Missing threshold metadata key for decrypting t/n
    #[error("Missing threshold metadata key")]
    MissingMetaKey,
    /// Threshold disclosure mode mismatch between shares
    #[error("Threshold disclosure mode mismatch: expected {expected}, found {found}")]
    DisclosureMismatch {
        /// Expected disclosure mode code
        expected: u8,
        /// Found disclosure mode code
        found: u8,
    },
    /// Duplicate share identifier
    #[error("Duplicate share identifier")]
    DuplicateShare,
    /// Share signs another message than the accumulator
    #[error("Share and accumulator sign different messages")]
    MessageMismatch,
    /// Share payload encoding differs from the accumulator
    #[error("Payload encoding mismatch: expected {expected}, found {found}")]
    PayloadEncodingMismatch {
        /// Expected payload encoding code
        expected: u64,
        /// Found payload encoding code
        found: u64,
    },
    /// Invalid or corrupted threshold data
    #[error("Invalid threshold data: {0}")]
    InvalidThresholdData(String),
}

/// Conversion errors
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConversionsError {
    /// Ssh conversion error
    #[error(transparent)]
    Ssh(#[from] SshError),
}

/// SSH Errors
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SshError {
    /// SSH Sig
    #[error("SSH Sig error: {0}")]
    Sig(#[from] ssh_key::Error),
    /// SSH Sig label
    #[error("SSH Sig label error: {0}")]
    SigLabel(#[from] ssh_encoding::LabelError),
}

impl Error {
    /// Get the error kind as a string
    #[must_use]
    pub fn kind(&self) -> &str {
        match self {
            Self::Attributes(_) => "Attributes",
            Self::Shares(_) => "Shares",
            Self::Conversions(_) => "Conversions",
            Self::Multibase(_) => "Multibase",
            Self::Multicodec(_) => "Multicodec",
            Self::Multitrait(_) => "Multitrait",
            Self::Multiutil(_) => "Multiutil",
            Self::Fmt(_) => "Fmt",
            Self::Utf8(_) => "Utf8",
            Self::MissingSigil => "MissingSigil",
            Self::DuplicateAttribute(_) => "DuplicateAttribute",
            Self::TooManyAttributes(_, _) => "TooManyAttributes",
            Self::InputTooLarge { .. } => "InputTooLarge",
            Self::TooManyParticipants(_, _) => "TooManyParticipants",
            Self::FailedConversion(_) => "FailedConversion",
            Self::UnsupportedAlgorithm(_) => "UnsupportedAlgorithm",
            Self::PayloadForm(_) => "PayloadForm",
            #[cfg(feature = "vbare")]
            Self::Wire(_) => "Wire",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_kind() {
        let err = Error::MissingSigil;
        assert_eq!(err.kind(), "MissingSigil");

        let err = Error::DuplicateAttribute(42);
        assert_eq!(err.kind(), "DuplicateAttribute");
    }

    #[test]
    fn test_error_display() {
        let err = Error::MissingSigil;
        assert!(err.to_string().contains("sigil"));

        let err = Error::UnsupportedAlgorithm("test".to_string());
        assert!(err.to_string().contains("test"));
    }

    #[test]
    fn test_error_is_send_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}

        assert_send::<Error>();
        assert_sync::<Error>();
    }
}
