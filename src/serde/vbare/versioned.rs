// SPDX-License-Identifier: Apache-2.0
//! The versioned envelopes of the multi-sig schemas: one enum per top-level
//! schema type, with one variant per schema version
//!
//! Every schema of the crate sits at `v1.bare` alone, so every envelope
//! carries one variant and rejects every other version, the way
//! multi-codec envelopes its codec. The sealed framing and the rejection
//! rules come from the [`Versioned`] trait.

use ::vbare::{Bytes, DecodeError, DecodeErrorKind, EncodeError, Sink, Versioned, Wire};

use super::generated::{
    multisig_v1, threshold_data_v1, threshold_disclosure_v1, threshold_meta_cipher_v1,
    threshold_metadata_v1,
};

/// The length of the little-endian version header of the sealed framing.
const HEADER_LEN: usize = 2;

/// The `Multisig` value, at one schema version.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MultisigVersioned {
    /// The value, as the `v1.bare` schema writes it.
    V1(multisig_v1::Multisig),
}

impl Versioned for MultisigVersioned {
    type Latest = multisig_v1::Multisig;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
        match self {
            Self::V1(body) => Ok(body),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }

    /// Decodes a body at `version`, with no header.
    fn decode_body(body: Bytes, version: u16) -> Result<Self::Latest, DecodeError> {
        if version != Self::LATEST {
            return Err(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                format!("version {version}, latest is {}", Self::LATEST),
            ));
        }
        vbare::decode::<multisig_v1::MultisigWire>(&body)
    }

    /// Encodes the value at `version`, with no header.
    fn encode_body<S: Sink>(
        value: &Self::Latest,
        version: u16,
        out: &mut S,
    ) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        <multisig_v1::MultisigWire as Wire>::encode(value, out);
        Ok(())
    }

    /// Writes the version header and the value at `version`.
    fn seal<S: Sink>(value: &Self::Latest, version: u16, out: &mut S) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        out.put_u16_le(version);
        <multisig_v1::MultisigWire as Wire>::encode(value, out);
        Ok(())
    }

    /// The exact length of the sealed form of `value` at the latest
    /// version: the header plus the body.
    fn sealed_len(value: &Self::Latest) -> usize {
        HEADER_LEN + <multisig_v1::MultisigWire as Wire>::encoded_len(value)
    }
}

/// The [`crate::ThresholdMetadata`] value, at one schema version.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ThresholdMetadataVersioned {
    /// The value, as the `v1.bare` schema writes it.
    V1(threshold_metadata_v1::ThresholdMetadata),
}

impl Versioned for ThresholdMetadataVersioned {
    type Latest = threshold_metadata_v1::ThresholdMetadata;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
        match self {
            Self::V1(body) => Ok(body),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }

    /// Decodes a body at `version`, with no header.
    fn decode_body(body: Bytes, version: u16) -> Result<Self::Latest, DecodeError> {
        if version != Self::LATEST {
            return Err(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                format!("version {version}, latest is {}", Self::LATEST),
            ));
        }
        vbare::decode::<threshold_metadata_v1::ThresholdMetadataWire>(&body)
    }

    /// Encodes the value at `version`, with no header.
    fn encode_body<S: Sink>(
        value: &Self::Latest,
        version: u16,
        out: &mut S,
    ) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        <threshold_metadata_v1::ThresholdMetadataWire as Wire>::encode(value, out);
        Ok(())
    }

    /// Writes the version header and the value at `version`.
    fn seal<S: Sink>(value: &Self::Latest, version: u16, out: &mut S) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        out.put_u16_le(version);
        <threshold_metadata_v1::ThresholdMetadataWire as Wire>::encode(value, out);
        Ok(())
    }

    /// The exact length of the sealed form of `value` at the latest
    /// version: the header plus the body.
    fn sealed_len(value: &Self::Latest) -> usize {
        HEADER_LEN + <threshold_metadata_v1::ThresholdMetadataWire as Wire>::encoded_len(value)
    }
}

/// The [`crate::ThresholdMetaCipher`] value, at one schema version.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ThresholdMetaCipherVersioned {
    /// The value, as the `v1.bare` schema writes it.
    V1(threshold_meta_cipher_v1::ThresholdMetaCipher),
}

impl Versioned for ThresholdMetaCipherVersioned {
    type Latest = threshold_meta_cipher_v1::ThresholdMetaCipher;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
        match self {
            Self::V1(body) => Ok(body),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }

    /// Decodes a body at `version`, with no header.
    fn decode_body(body: Bytes, version: u16) -> Result<Self::Latest, DecodeError> {
        if version != Self::LATEST {
            return Err(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                format!("version {version}, latest is {}", Self::LATEST),
            ));
        }
        vbare::decode::<threshold_meta_cipher_v1::ThresholdMetaCipherWire>(&body)
    }

    /// Encodes the value at `version`, with no header.
    fn encode_body<S: Sink>(
        value: &Self::Latest,
        version: u16,
        out: &mut S,
    ) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        <threshold_meta_cipher_v1::ThresholdMetaCipherWire as Wire>::encode(value, out);
        Ok(())
    }

    /// Writes the version header and the value at `version`.
    fn seal<S: Sink>(value: &Self::Latest, version: u16, out: &mut S) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        out.put_u16_le(version);
        <threshold_meta_cipher_v1::ThresholdMetaCipherWire as Wire>::encode(value, out);
        Ok(())
    }

    /// The exact length of the sealed form of `value` at the latest
    /// version: the header plus the body.
    fn sealed_len(value: &Self::Latest) -> usize {
        HEADER_LEN + <threshold_meta_cipher_v1::ThresholdMetaCipherWire as Wire>::encoded_len(value)
    }
}

/// The disclosure mode code, at one schema version.
///
/// The value is the code itself:
/// [`threshold_disclosure_v1::ThresholdDisclosure`] is the BARE `uint` of
/// the `v1.bare` schema. The envelope decodes and encodes the body through
/// the varint marker [`threshold_disclosure_v1::ThresholdDisclosureWire`],
/// because the runtime `Body` of `u64` would write the fixed 8-byte form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ThresholdDisclosureVersioned {
    /// The code, as the `v1.bare` schema writes it.
    V1(threshold_disclosure_v1::ThresholdDisclosure),
}

impl Versioned for ThresholdDisclosureVersioned {
    type Latest = threshold_disclosure_v1::ThresholdDisclosure;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
        match self {
            Self::V1(body) => Ok(body),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }

    /// Decodes a body at `version`, with no header.
    ///
    /// See [`ThresholdDisclosureVersioned`] for why the body goes through
    /// the varint marker.
    fn decode_body(body: Bytes, version: u16) -> Result<Self::Latest, DecodeError> {
        if version != Self::LATEST {
            return Err(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                format!("version {version}, latest is {}", Self::LATEST),
            ));
        }
        vbare::decode::<threshold_disclosure_v1::ThresholdDisclosureWire>(&body)
    }

    /// Encodes the value at `version`, with no header.
    ///
    /// See [`ThresholdDisclosureVersioned`] for why the body goes through
    /// the varint marker.
    fn encode_body<S: Sink>(
        value: &Self::Latest,
        version: u16,
        out: &mut S,
    ) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        <threshold_disclosure_v1::ThresholdDisclosureWire as Wire>::encode(value, out);
        Ok(())
    }

    /// Writes the version header and the value at `version`.
    ///
    /// See [`ThresholdDisclosureVersioned`] for why the body goes through
    /// the varint marker.
    fn seal<S: Sink>(value: &Self::Latest, version: u16, out: &mut S) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        out.put_u16_le(version);
        <threshold_disclosure_v1::ThresholdDisclosureWire as Wire>::encode(value, out);
        Ok(())
    }

    /// The exact length of the sealed form of `value` at the latest
    /// version: the header plus the varint of the code.
    fn sealed_len(value: &Self::Latest) -> usize {
        HEADER_LEN + <threshold_disclosure_v1::ThresholdDisclosureWire as Wire>::encoded_len(value)
    }
}

/// The share map of the BLS threshold payload, at one schema version.
///
/// The value is crate-internal: the standalone value seals and opens
/// through this envelope in its
/// [`VbareValue`](super::VbareValue) impl, and the `ThresholdData`
/// attribute of a `Multisig` rides the unpacked attribute body inside every
/// outer wire form. One entry of the share map carries the identifier of
/// the share as its key and the share payload bytes as its value, and the
/// key and value of one entry concatenated are the share entry of the
/// attribute body, so the share map and the attribute body carry the same
/// shares byte for byte.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ThresholdDataVersioned {
    /// The value, as the `v1.bare` schema writes it.
    V1(threshold_data_v1::ThresholdData),
}

impl Versioned for ThresholdDataVersioned {
    type Latest = threshold_data_v1::ThresholdData;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
        match self {
            Self::V1(body) => Ok(body),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }

    /// Decodes a body at `version`, with no header.
    fn decode_body(body: Bytes, version: u16) -> Result<Self::Latest, DecodeError> {
        if version != Self::LATEST {
            return Err(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                format!("version {version}, latest is {}", Self::LATEST),
            ));
        }
        vbare::decode::<threshold_data_v1::ThresholdDataWire>(&body)
    }

    /// Encodes the value at `version`, with no header.
    fn encode_body<S: Sink>(
        value: &Self::Latest,
        version: u16,
        out: &mut S,
    ) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        <threshold_data_v1::ThresholdDataWire as Wire>::encode(value, out);
        Ok(())
    }

    /// Writes the version header and the value at `version`.
    fn seal<S: Sink>(value: &Self::Latest, version: u16, out: &mut S) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        out.put_u16_le(version);
        <threshold_data_v1::ThresholdDataWire as Wire>::encode(value, out);
        Ok(())
    }

    /// The exact length of the sealed form of `value` at the latest
    /// version: the header plus the body.
    fn sealed_len(value: &Self::Latest) -> usize {
        HEADER_LEN + <threshold_data_v1::ThresholdDataWire as Wire>::encoded_len(value)
    }
}
