// SPDX-License-Identifier: Apache-2.0
//! The serde `Deserialize` impls of the multisig types
//!
//! Binary formats carry the bytes of the one wire form that the build
//! enables: a [`Multisig`] carries the outer wire of the
//! build, and a payload value the sigil, size, and body bytes of its
//! multiformats payload form, or the sealed message of its schema. Both
//! payload wrapper forms decode, so binary values of either wire form read
//! in every build. The human-readable forms carry the name-readable struct
//! of the type.

use crate::{
    AttrId, Multisig, ThresholdDisclosure, ThresholdMetaCipher, ThresholdMetadata,
    payload::{DISCLOSURE_SIGIL, META_CIPHER_SIGIL, METADATA_SIGIL},
};
use core::fmt;
use multi_codec::Codec;
use multi_trait::TryDecodeFrom;
use multi_util::EncodedVarbytes;
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, Visitor},
};

/// The `Multisig` of one outer wire byte string of the build
fn binary_from_bytes(bytes: &[u8]) -> Result<Multisig, crate::Error> {
    super::wire::from_wire(bytes)
}

/// The payload value of one active-form byte string: both wrapper forms
/// decode
fn payload_body(bytes: &[u8], sigil: u64) -> Result<&[u8], crate::Error> {
    crate::payload::unwrap_body(bytes, sigil)
}

/// Deserialize instance of [`crate::AttrId`]
impl<'de> Deserialize<'de> for AttrId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct AttrVisitor;

        impl<'de> Visitor<'de> for AttrVisitor {
            type Value = AttrId;

            fn expecting(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
                write!(fmt, "borrowed str, str, String, or u8")
            }

            fn visit_u8<E>(self, c: u8) -> Result<Self::Value, E>
            where
                E: Error,
            {
                AttrId::try_from(c).map_err(E::custom)
            }

            // formats that widen small integers (e.g. self-describing or
            // loosely-typed formats) call this instead of `visit_u8`
            fn visit_u64<E>(self, c: u64) -> Result<Self::Value, E>
            where
                E: Error,
            {
                let c = u8::try_from(c).map_err(E::custom)?;
                self.visit_u8(c)
            }

            // serde's default `visit_borrowed_str` and `visit_string`
            // forward here
            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
            where
                E: Error,
            {
                s.parse().map_err(E::custom)
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_str(AttrVisitor)
        } else {
            deserializer.deserialize_u8(AttrVisitor)
        }
    }
}

/// Deserialize instance of [`crate::Multisig`]
impl<'de> Deserialize<'de> for Multisig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &["codec", "message", "attributes"];

        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "lowercase")]
        enum Field {
            Codec,
            Message,
            Attributes,
        }

        struct MultisigVisitor;

        impl<'de> Visitor<'de> for MultisigVisitor {
            type Value = Multisig;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("struct Multisig")
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut codec = None;
                let mut message = None;
                let mut attributes = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        Field::Codec => {
                            if codec.is_some() {
                                return Err(Error::duplicate_field("codec"));
                            }
                            let c: Codec = map.next_value()?;
                            codec = Some(c);
                        }
                        Field::Message => {
                            if message.is_some() {
                                return Err(Error::duplicate_field("message"));
                            }
                            let m: EncodedVarbytes = map.next_value()?;
                            message = Some(m.to_inner().to_inner());
                        }
                        Field::Attributes => {
                            if attributes.is_some() {
                                return Err(Error::duplicate_field("attributes"));
                            }
                            let attr: Vec<(AttrId, EncodedVarbytes)> = map.next_value()?;
                            let mut a = crate::ms::Attributes::new();
                            attr.into_iter()
                                .try_for_each(|(i, attr)| -> Result<(), V::Error> {
                                    let v: Vec<u8> = attr.to_inner().to_inner();
                                    if a.insert(i, v).is_some() {
                                        return Err(Error::duplicate_field(
                                            "duplicate attribute id",
                                        ));
                                    }
                                    Ok(())
                                })?;
                            attributes = Some(a);
                        }
                    }
                }
                let codec = codec.ok_or_else(|| Error::missing_field("codec"))?;
                let message = message.ok_or_else(|| Error::missing_field("message"))?;
                let attributes = attributes.ok_or_else(|| Error::missing_field("attributes"))?;
                // the assembler of the map runs the shared decode caps a
                // reader enforces on every decode form
                crate::ms::validate_attributes(&attributes).map_err(Error::custom)?;

                Ok(Self::Value {
                    codec,
                    message,
                    attributes,
                })
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_struct(crate::ms::SIGIL.as_str(), FIELDS, MultisigVisitor)
        } else {
            // `deserialize_byte_buf` with a visitor that accepts both borrowed
            // and owned bytes works with `serde_test` (BorrowedBytes) and
            // reader-based decoders (owned) alike, such as `ciborium` and
            // `postcard`. Both paths decode straight from the input bytes.
            struct ByteBufVisitor;

            impl Visitor<'_> for ByteBufVisitor {
                type Value = Multisig;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("byte buffer")
                }

                fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    binary_from_bytes(v).map_err(|e| E::custom(e.to_string()))
                }

                fn visit_byte_buf<E: Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                    self.visit_bytes(v.as_slice())
                }
            }

            deserializer.deserialize_byte_buf(ByteBufVisitor)
        }
    }
}

/// Deserialize instance of [`crate::ThresholdMetadata`]
impl<'de> Deserialize<'de> for ThresholdMetadata {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &["threshold", "limit"];

        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "lowercase")]
        enum Field {
            Threshold,
            Limit,
        }

        struct MetadataVisitor;

        impl<'de> Visitor<'de> for MetadataVisitor {
            type Value = ThresholdMetadata;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("struct ThresholdMetadata")
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut threshold = None;
                let mut limit = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        Field::Threshold => {
                            if threshold.is_some() {
                                return Err(Error::duplicate_field("threshold"));
                            }
                            threshold = Some(map.next_value::<Option<u16>>()?);
                        }
                        Field::Limit => {
                            if limit.is_some() {
                                return Err(Error::duplicate_field("limit"));
                            }
                            limit = Some(map.next_value::<Option<u16>>()?);
                        }
                    }
                }
                let threshold = threshold.unwrap_or_default();
                let limit = limit.unwrap_or_default();

                Ok(Self::Value { threshold, limit })
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_struct("ThresholdMetadata", FIELDS, MetadataVisitor)
        } else {
            struct ByteBufVisitor;

            impl Visitor<'_> for ByteBufVisitor {
                type Value = ThresholdMetadata;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("byte buffer")
                }

                fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    let body = payload_body(v, METADATA_SIGIL).map_err(|e| E::custom(e))?;
                    ThresholdMetadata::decode_body(body).map_err(|e| E::custom(e.to_string()))
                }

                fn visit_byte_buf<E: Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                    self.visit_bytes(v.as_slice())
                }
            }

            deserializer.deserialize_byte_buf(ByteBufVisitor)
        }
    }
}

/// Deserialize instance of [`crate::ThresholdMetaCipher`]
impl<'de> Deserialize<'de> for ThresholdMetaCipher {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &["cipher_codec", "nonce"];

        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "lowercase")]
        enum Field {
            #[serde(rename = "cipher_codec")]
            Codec,
            Nonce,
        }

        struct CipherVisitor;

        impl<'de> Visitor<'de> for CipherVisitor {
            type Value = ThresholdMetaCipher;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("struct ThresholdMetaCipher")
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut cipher_codec = None;
                let mut nonce = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        Field::Codec => {
                            if cipher_codec.is_some() {
                                return Err(Error::duplicate_field("cipher_codec"));
                            }
                            cipher_codec = Some(map.next_value::<u64>()?);
                        }
                        Field::Nonce => {
                            if nonce.is_some() {
                                return Err(Error::duplicate_field("nonce"));
                            }
                            nonce = Some(map.next_value::<Vec<u8>>()?);
                        }
                    }
                }
                let cipher_codec =
                    cipher_codec.ok_or_else(|| Error::missing_field("cipher_codec"))?;
                let nonce = nonce.ok_or_else(|| Error::missing_field("nonce"))?;
                let value = Self::Value {
                    cipher_codec,
                    nonce,
                };
                value.validate().map_err(Error::custom)?;
                Ok(value)
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_struct("ThresholdMetaCipher", FIELDS, CipherVisitor)
        } else {
            struct ByteBufVisitor;

            impl Visitor<'_> for ByteBufVisitor {
                type Value = ThresholdMetaCipher;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("byte buffer")
                }

                fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    let body = payload_body(v, META_CIPHER_SIGIL).map_err(|e| E::custom(e))?;
                    ThresholdMetaCipher::decode_body(body).map_err(|e| E::custom(e.to_string()))
                }

                fn visit_byte_buf<E: Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                    self.visit_bytes(v.as_slice())
                }
            }

            deserializer.deserialize_byte_buf(ByteBufVisitor)
        }
    }
}

/// Deserialize instance of [`crate::ThresholdDisclosure`]
impl<'de> Deserialize<'de> for ThresholdDisclosure {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let code = u8::deserialize(deserializer)?;
            ThresholdDisclosure::try_from(code).map_err(Error::custom)
        } else {
            struct ByteBufVisitor;

            impl Visitor<'_> for ByteBufVisitor {
                type Value = ThresholdDisclosure;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("byte buffer")
                }

                fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    let body = payload_body(v, DISCLOSURE_SIGIL).map_err(|e| E::custom(e))?;
                    let (mode, rest) = ThresholdDisclosure::try_decode_from(body)
                        .map_err(|e| E::custom(e.to_string()))?;
                    if !rest.is_empty() {
                        return Err(E::custom("the disclosure body carries trailing bytes"));
                    }
                    Ok(mode)
                }

                fn visit_byte_buf<E: Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                    self.visit_bytes(v.as_slice())
                }
            }

            deserializer.deserialize_byte_buf(ByteBufVisitor)
        }
    }
}
