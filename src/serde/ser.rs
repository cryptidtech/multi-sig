// SPDX-License-Identifier: Apache-2.0
//! The serde `Serialize` impls of the multisig types
//!
//! Binary formats carry the bytes of the one wire form that the build
//! enables: a [`Multisig`] carries the outer wire of the
//! build, and a payload value the sigil, size, and body bytes of its
//! multiformats payload form, or the sealed message of its schema. The
//! human-readable forms carry the name-readable struct of the type.

use multi_trait::EncodeInto;
use multi_util::{EncodedVarbytes, EncodingInfo, Varbytes};
use serde::ser::{self, SerializeStruct};

use super::wire;
use crate::{
    AttrId, Multisig, ThresholdDisclosure, ThresholdMetaCipher, ThresholdMetadata,
    payload::{DISCLOSURE_SIGIL, META_CIPHER_SIGIL, METADATA_SIGIL},
};

/// The active payload form of a payload body, the one form of the build
fn payload_bytes(sigil: u64, body: &[u8]) -> Vec<u8> {
    crate::payload::wrap_payload(sigil, body)
}

/// Serialize instance of [`crate::AttrId`]
impl ser::Serialize for AttrId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(self.as_str())
        } else {
            serializer.serialize_u8(self.code())
        }
    }
}

/// Serialize instance of [`crate::Multisig`]
impl ser::Serialize for Multisig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let attributes: Vec<(String, EncodedVarbytes)> = self
                .attributes
                .iter()
                .map(|(id, attr)| {
                    Varbytes::encoded_new(self.encoding(), attr.clone())
                        // the wrapped-value cap of multi-util carries the
                        // rejection of an oversized attribute to the serde
                        // error of the serializer
                        .map_err(|e| ser::Error::custom(e.to_string()))
                        .map(|encoded| (id.to_string(), encoded))
                })
                .collect::<Result<Vec<(String, EncodedVarbytes)>, S::Error>>()?;
            let message = Varbytes::encoded_new(self.encoding(), self.message.clone())
                // the message carries the same wrapped-value cap, so the
                // same serde error path reports the rejection
                .map_err(|e| ser::Error::custom(e.to_string()))?;

            let mut ss = serializer.serialize_struct(crate::ms::SIGIL.as_str(), 3)?;
            ss.serialize_field("codec", &self.codec)?;
            ss.serialize_field("message", &message)?;
            ss.serialize_field("attributes", &attributes)?;
            ss.end()
        } else {
            // the multiformats wire of a multisig builds from encoding
            // alone; the sealed wire of the vbare build mirrors the
            // fallible shape of the seal and carries the rejection as the
            // serde error
            #[cfg(all(feature = "multiformats", not(feature = "vbare")))]
            let sealed = wire::to_wire(self);
            #[cfg(all(feature = "vbare", not(feature = "multiformats")))]
            let sealed = wire::to_wire(self).map_err(|e| ser::Error::custom(e.to_string()))?;
            serializer.serialize_bytes(sealed.as_slice())
        }
    }
}

/// Serialize instance of [`crate::ThresholdMetadata`]
impl ser::Serialize for ThresholdMetadata {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let mut ss = serializer.serialize_struct("ThresholdMetadata", 2)?;
            ss.serialize_field("threshold", &self.threshold)?;
            ss.serialize_field("limit", &self.limit)?;
            ss.end()
        } else {
            let body = self.encode_body();
            serializer.serialize_bytes(payload_bytes(METADATA_SIGIL, &body).as_slice())
        }
    }
}

/// Serialize instance of [`crate::ThresholdMetaCipher`]
impl ser::Serialize for ThresholdMetaCipher {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let mut ss = serializer.serialize_struct("ThresholdMetaCipher", 2)?;
            ss.serialize_field("cipher_codec", &self.cipher_codec)?;
            ss.serialize_field("nonce", &self.nonce)?;
            ss.end()
        } else {
            let body = self.encode_body();
            serializer.serialize_bytes(payload_bytes(META_CIPHER_SIGIL, &body).as_slice())
        }
    }
}

/// Serialize instance of [`crate::ThresholdDisclosure`]
impl ser::Serialize for ThresholdDisclosure {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_u8((*self).into())
        } else {
            let body = self.encode_into();
            serializer.serialize_bytes(payload_bytes(DISCLOSURE_SIGIL, &body).as_slice())
        }
    }
}
