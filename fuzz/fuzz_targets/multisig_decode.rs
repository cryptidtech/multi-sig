#![no_main]

use libfuzzer_sys::fuzz_target;
use multi_sig::{MAX_ATTRIBUTES, MAX_DECODED_SIZE, Multisig};

// The strict slice rule of the multiformats wire form: `TryFrom<&[u8]>`
// accepts exactly one multisig body — the sigil varint, the signing codec
// varint, the length-prefixed message, and the declared attributes within
// the count and decoded-size caps — and nothing else; every other input is
// a structured `Error`, never a panic. An accepted multisig re-encodes
// into wire bytes and re-decodes to the same multisig, and its attribute
// map never exceeds the count and total size the decode caps enforce.
fuzz_target!(|data: &[u8]| {
    if let Ok(ms) = Multisig::try_from(data) {
        assert!(ms.attributes.len() <= MAX_ATTRIBUTES);
        assert!(
            ms.attributes.values().map(Vec::len).sum::<usize>() <= MAX_DECODED_SIZE
        );
        let wire: Vec<u8> = Vec::from(&ms);
        let again = Multisig::try_from(wire.as_ref()).expect("wire re-encode re-decodes");
        assert_eq!(again, ms);
    }
});
