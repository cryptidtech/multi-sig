# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [6.0.0] - 2026-12-30

### Security

- MS-12: `generate_meta_key` returns `Result<Zeroizing<Vec<u8>>, Error>`
  instead of `Zeroizing<Vec<u8>>`; a failing RNG fill no longer panics
  and becomes `SharesError::MetaEncryption`, reported the same way
  `encrypt_threshold_meta` reports its own fill failure. The fill step
  lives in a private helper that takes the fill function as a
  parameter, and a test drives that helper with a failing fill. The
  `# Panics` doc section becomes `# Errors`, and the returned
  `Zeroizing` keeps its wipe-on-drop guarantee.
- X4: the CI toolchains are pinned explicitly. The MSRV job states
  `toolchain: 1.99.1` on the action snapshot, runs `cargo +1.99.1
  check`, and prints `rustc +1.99.1 --version`; the fuzz job states
  `toolchain: nightly`.
- XC-16: the audit workflow adds the license gate, running `cargo deny
  check advisories bans licenses sources` on the weekly cron; the
  `[licenses]` block allows the BSD-2-Clause carriers of the zerocopy
  tree.
- XC-15: unsafe code stays denied by the manifest lints, and the
  default build (without the `vbare` feature) forbids it at the crate
  root; the `vbare` build keeps its scoped generated-code allowance.
- XC-17: the postcard dev-dependency sets `default-features = false`,
  which drops heapless 0.7.17 and the unmaintained atomic-polyfill and
  their dependency chain from the lock.
- XC-11: SECURITY.md documents the CI trust model: the self-hosted
  runners execute code from branches of this repository, forked pull
  requests do not run, and the maintainers accept this risk.

## [5.0.1] - 2026-12-28

### Fixed

- `AttrId`'s `Deserialize` impl always called `deserialize_any`, which non-self-describing formats such as `postcard` reject. It now branches on `is_human_readable()` the same way its `Serialize` impl already did, calling `deserialize_str` for human-readable formats and `deserialize_u8` otherwise, and its visitor gained a `visit_u64` that narrows to `u8` for formats that widen small integers. The narrow is a checked `u8::try_from`, so a widened value above 255 rejects with a serde error instead of truncating onto a lower attr code; the unknown-name-string case keeps its existing error; and the wire form does not change. Round-trip tests pin the fix: postcard over a bare `AttrId`, over a `Multisig` with payload attributes, and over an unknown attr code, ciborium over the widened integer (the integer 267 carries the high bits of the `Depth` code and rejects through the checked narrow), and serde_json over a bare `AttrId`.

### Dependencies

- The `toml` dev-dependency moves from `0.9.12+spec-1.1.0` to `1.2.3+spec-1.1.0`.

### CI

- The `dtolnay/rust-toolchain` GitHub Action pin updates to `e3de266d830a87de7ef0d2a8fd0427848d6e58f1`.
- The `actions/checkout` GitHub Action moves from `4.4.0` to `7.0.1`.

## [5.0.0] - 2026-12-25

### Security

The release consumes the family releases — multi-base 2.0, multi-codec 5.0,
multi-hash 6.0 (dependency only, for the `pqc` profile's digest policy),
multi-trait 2.0, and multi-util 4.0 — and narrows the accepted decode,
build, and share surfaces as the security audit findings require. The
crate releases as 5.0.0, the lock file stays in the repository, and the
gitignore drops its `Cargo.lock` line.

- MS-01: the Lamport-Merkle share decode rejects share entries behind one
  share (the length prefix claims bytes the entry does not carry) with
  `SharesError::TrailingData` and bounds every share-entry read by its
  declared length instead of trusting the wire.
- MS-02: the threshold metadata cipher validates its nonce. A stored or
  decoded `ThresholdMetaCipher` whose nonce is not exactly 12 octets
  rejects with `Error::Shares(..)` (an invalid cipher argument) before
  every decrypt, instead of decrypting under a truncated nonce.
- MS-03: the whole-value decodes consume the whole slice.
  `Multisig`, `SigShare`, `SigCombined`, `SchemeTypeId`, and
  `ThresholdData` reject trailing bytes with `multi_util`'s
  `Error::TrailingData` instead of discarding them.
- MS-04: a BLS accumulator share-add is bound to the declared envelope. A
  share whose message is a non-empty foreign message rejects; the rebuilt
  accumulator carries the declared threshold and limit; and the share
  decode rejects duplicate share blobs.
- MS-05: the Lamport accumulator share-add carries the same envelope
  rule, and the Lamport share decode reuses it; both views reject with
  the new `SharesError::MessageMismatch` and
  `SharesError::PayloadEncodingMismatch { expected, found }`.
- MS-06: the threshold metadata AEAD binds the ciphertext to its
  container. `threshold_meta_aad` builds the additional authenticated
  data from the wire form (codec varuint, share identifier varbytes,
  mode varbytes, plaintext-limit varuint), the encrypt and decrypt paths
  take it, and the decrypt validates the nonce of the cipher before the
  AEAD runs. A re-rolled or relocated ciphertext no longer decrypts.
- MS-07: the disclosure stamp caps the threshold and the limit at
  `MAX_THRESHOLD_PARTICIPANTS` before the `u16` cast, and
  `Builder::with_disclosure` returns `Result<Self, Error>`:
  `Error::TooManyParticipants` instead of a silent truncation.
- MS-08: one shared `validate_attributes` backs all three decoders (the
  multiformats wire `TryDecodeFrom`, the sealed VBARE domain body, and
  the readable serde visitor) with the same `MAX_ATTRIBUTES` and
  `MAX_DECODED_SIZE` caps, so no assembler path skips them.
- MS-09, MS-10: the crate documents that the algorithm policy and the
  canonical signature form belong to the consumer. The new
  `Multisig::try_decode_allowed` decodes under an explicit allow-list of
  signing codecs and rejects the others with
  `Error::UnsupportedAlgorithm`; the crate docs state that the decoders
  accept a body in every codec the table knows, and carry no signature
  length or canonical-form check.
- MS-11: the crate documents the generated-code exception. The scoped
  allow list on the `generated` VBARE module (from the build script, with
  the runtime's unsafe `Wire` impls behind it) is the one deviation from
  the crate lint rules, and the hand-written code keeps `unsafe_code`
  denied.
- The multi-util 4 shapes carry the API ports: the base-encoded build is
  fallible (`BaseEncoded::new` rejections surface as the crate error),
  the readable serializer carries the wrapped-value encoding cap, the
  sealed `VbareValue::seal` impls return the seal result, and the binary
  serde form maps a seal rejection to the serde error.
- The fuzz surface joins the family standard: `fuzz/` carries the
  `multisig_decode` libfuzzer target run on a weekly schedule, and the
  workflows run least-privileged, SHA-pinned, and fork-guarded, with the
  new audit and fuzz jobs and the `pqc` profile job (XC-01, XC-02,
  XC-06, XC-07, XC-10).

## [4.1.1] - 2026-12-23

### Changed

- Pinned the four payload sigils (`METADATA_SIGIL`, `META_CIPHER_SIGIL`, `DISCLOSURE_SIGIL`, and `THRESHOLD_DATA_SIGIL`) to the multi-codec table with one unit test per sigil, so each hand-written literal must stay equal to the `code()` of its table row (`threshold-metadata`, `threshold-meta-cipher`, `threshold-disclosure`, and `bls12_381-sig-threshold-data`).

## [4.1.0] - 2026-12-22

### Added

- The `pqc` build profile. With the feature the view dispatch rejects the classical schemes (Ed25519 and XEdDSA, secp256k1, the NIST curves, RSA, and BLS12-381), every classical+PQ hybrid (Ed25519-MAYO2, Ed25519-ML-DSA-65, Ed25519-FN-DSA-512, and the BLS12-381 hybrids), and the sub-384-bit hash-based families (the 256-bit Lamport and Merkle-Lamport rows, SHAKE128, and every XMSS row) with `AttributesError::UnsupportedCodec`, the same error the fallthrough carries; the post-quantum schemes and the 384/512-bit hash-based families dispatch as before. The profile forwards to the `pqc` feature of a new optional `multi-hash` 5.1 dependency, so a `pqc` build of every family crate agrees on the digest policy, and it enables no algorithm feature of its own. The `SIG_CODECS` and `SIG_SHARE_CODECS` lists switch to PQ-only arrays under the feature: the post-quantum schemes, the 384/512-bit hash-based rows, and, new in both, the BLAKE3-512 pair of each family (`LamportBlake3512Sig` and `LamportMerkleBlake3512Sig` with their share codecs).
- The BLAKE3-512 Lamport rows: `LamportBlake3512Sig`, `LamportBlake3512SigShare`, `LamportMerkleBlake3512Sig`, and `LamportMerkleBlake3512SigShare` join the `lamport` feature's views and dispatch in both builds, with the digest the 64-octet XOF squeeze of the default BLAKE3 hasher, and a 2-of-3 Merkle-Lamport share flow over it exercises the row in the crate tests and runs under the profile and the default build alike.
- A dedicated `tests/pqc_tests.rs` target, feature-gated to the profile, that pins the exact PQ-only members of both codec lists and asserts the rejection of every excluded codec on the data, attributes, threshold, and threshold-attribute dispatches.

### Changed

- The classical-only crate tests and doc example gate themselves off under `pqc`, so the default build, each wire-form feature set, and every set with `pqc` added share one test surface.
- `multi-codec` moves from 4.1 to 4.2 for the new codec table rows.

## [4.0.1] - 2026-12-21

### Changed

- The `threshold_data` VBARE schema writes the BLS signature-share collection as the share map the value carries in the crate: `vbare-gen` 0.2.0 rejects `data` map keys, so `schemas/vbare/threshold_data/v1.bare` writes a list of `ShareEntry` pair structs whose `key` and `value` `data` fields carry, per entry, the 32-byte big-endian share identifier and the share payload bytes. The key and value of one entry concatenated are the share entry of the attribute body byte for byte, so the list of the pairs writes the same bytes the map of the same entries in the same order writes, and the share-map pins of the crate carry both. `schemas/vbare/README.md` records the two `vbare-gen` 0.2.0 restrictions the schema lives with: `data` map keys and dashed folder names both reject, so the folder names stay `threshold_data` and the like.
- The `ThresholdData` attribute of a `Multisig` rides the unpacked attribute body inside both outer wire forms, as before; the share map of `threshold_data/v1.bare` is the standalone sealed form of the value, and the docs of `src/payload.rs`, `src/serde/vbare/mod.rs`, and the `ThresholdDataVersioned` envelope record the split.
- README names the published line `multi-sig = "4.0"` in the intro and in the 1.x upgrade note, and carries a serde note with a `vbare` feature snippet: turn off the defaults to ride the sealed form, as multi-util and multi-hash document.
- The six CBOR round-trip tests drop the retired crate name from their identifiers and read `test_ed25519_cbor_round_trip` and the like, so `serde_cbor` no longer appears in the crate.

### Added

- `VbareValue` for `ThresholdData` behind the `vbare` and `bls12-381` features: `seal` writes the schema-version header and the share map of the `v1.bare` schema, and `open` rejects every sealed-framing error (a truncated header, a zero or unknown schema version, a non-shortest varint, an above-64-bit varint, and trailing bytes), a share map key that is not a 32-byte identifier, and every attribute-body rejection the crate carries (a threshold or limit above the participant cap, an unknown share scheme, a share identifier that is not a valid scalar, a duplicate share identifier, and a truncated share entry). The payload tests pin the sealed share map against compiled-schema bytes, `tests/vbare_tests.rs` pins the envelope and its rejection edges, and `tests/cross_form_tests.rs` carries the `ThresholdData` attribute body through both wire forms.

## [4.0.0] - 2026-12-21

### Added

- The sealed VBARE wire form behind the `vbare` feature. `seal` writes the schema version as a little-endian `u16` and then the BARE body of the value, exactly as the `vbare` crate and multi-util 3.0.0 carry it. `Multisig`, `ThresholdMetadata`, `ThresholdMetaCipher`, and `ThresholdDisclosure` all carry `seal` and `open`: `[0x01, 0x00]` is the schema-version header of the `v1.bare` schema of every value. Sealed pins: `Multisig::null()` seals as `01 00 00 00 00`, the empty-message sig-data `Multisig` as `01 00 ed a1 03 00 01 00 40` plus the 64 zero bytes, `ThresholdMetadata::new(2, 3)` as `01 00 01 02 01 03`, and `ThresholdDisclosure::Partial` as `01 00 01`. `open` rejects a truncated input, a zero or unknown version, trailing bytes behind the body, a body above the domain ranges of the crate, and an unknown signature codec.
- The `serde::vbare` module behind `vbare`: the `SCHEMA_VERSION` constant, the `MultisigVersioned`, `ThresholdMetadataVersioned`, `ThresholdMetaCipherVersioned`, `ThresholdDisclosureVersioned`, and `ThresholdDataVersioned` versioned envelopes, the public schema re-exports `multisig_v1`, `threshold_metadata_v1`, `threshold_meta_cipher_v1`, `threshold_disclosure_v1`, and `threshold_data_v1`, and the BARE schema sources under `schemas/vbare/`.
- With `serde` and `vbare`, binary formats carry the sealed message of the value, and human-readable formats carry the same name-readable struct as the multiformats build: the struct pins are the same in both wire forms.
- With `multiformats` (default), binary formats carry the multiformats wire of the value. A payload attribute carries the multiformats payload form of its sigil on the wire: the sigil varuint, the size of the body, and the body. The wire keeps every attribute of the pre-4.0 releases on values without payload attributes.
- The decoders accept both payload forms of a payload attribute in every build: a payload attribute on the wire carries either the sigil form or the sealed form, and `Multisig::try_from` and `Multisig::open` strip either form and keep the bare body in memory. The AEAD reader of the encrypted threshold metadata accepts both forms of a plaintext too.
- The `serde_multiformats_binary`, `serde_multiformats_readable`, `serde_vbare`, `vbare_tests`, and `cross_form_tests` integration test targets, which carry the pins and the edge cases of the two forms. The cross-form tests run in a build with `multiformats` and `vbare` and without `serde`: they pin both wire forms of one value and the payload form of every payload attribute behind either encoder.

### Changed

- BREAKING. The crate requires exactly one wire form behind `serde`: `serde` with neither or both of `multiformats` and `vbare` is a compile error. A default build carries `std`, `serde`, and `multiformats`, so the default wire bytes keep the multiformats form. To use serde over the sealed VBARE form: `default-features = false, features = ["std", "serde", "vbare"]`.
- BREAKING. The binary serde bytes of `ThresholdMetadata`, `ThresholdMetaCipher`, and `ThresholdDisclosure` changed from the bare body of the value to the payload form of the build: `ThresholdMetadata::new(2, 3)` carries `b0 80 c1 06 04 01 02 01 03` in the multiformats build (the sigil varuint of `0xd04030`, the size of the body, then the body) and `01 00 01 02 01 03` in the vbare build. The bare body bytes behind the sealed form of a value stay its compact body.
- BREAKING. The binary serde bytes of a `Multisig` that carries payload attributes changed: every payload attribute on the wire carries the payload form of the build around its body, for example the attribute `[0xd04031]` (the `ThresholdMetaCipher` sigil varuint) around the body `e7 a1 03 03 01 02 03` of the cipher `[Codec::Es256K, [1, 2, 3]]`. The sig-data, scheme, threshold, limit, share-identifier, and payload-encoding attributes carry no payload form and keep their bytes.
- BREAKING. In a build with `vbare` and without `multiformats`, the AEAD plaintext of `encrypt_threshold_meta` wraps the metadata schema body with the sealed header instead of the metadata sigil form. The AEAD reader accepts both forms, so the plaintext of every prior release reads.
- The readable serde pins of `Multisig` and of the payload values, the compact serde pins of a `Multisig` without payload attributes (the null, Ed25519, secp256k1, BLS, and BLS share values), the `AttrId` token tests, and the JSON round trips carry verbatim from the 3.x releases. The binary pins of the payload values and of a `Multisig` with payload attributes are the regenerated forms above.

### Fixed

- The build broke under a fresh dependency resolution once `ssh-key 0.7.1` released: it pairs with `ssh-encoding 0.4` while the crate required `ssh-encoding 0.3`, so the label error type of `SshError::SigLabel` was the `ssh-encoding 0.3` type while the label error the `ssh_key::AlgorithmName` constructors return was the `ssh-encoding 0.4` type. The `ssh-encoding` requirement rises to `0.4` so one label error type exists in every dependency resolution.

### CI

- The crate no longer builds with `--all-features`. The MSRV check, lint, build, and test steps run once per valid feature set: the multiformats build (the default), the vbare build, and both forms without serde. The macOS build job covers aarch64-apple-darwin and x86_64-apple-darwin on the self-hosted macOS runner pool.

## [3.0.0] - 2026-10-29

### Changed

- BREAKING. The `multi-codec` dependency moves from 1.6 to 2, and the `multi-util` dependency moves from 1.2 to 2.
- Version bumped from `2.0.0` to `3.0.0` (major: the crate consumes the two family majors). No other change ships in the release.

## [2.0.0] - 2026-10-14

### Added

- The `bls12-381` feature. It gates the `views::bls12381` module, the BLS12-381 view dispatch, the BLS ssh signature conversions in `Builder::new_from_ssh_signature`, and the `Builder::new_from_bls_*` constructors, and it pulls in `blsful`.
- The `chacha20` feature. It gates `encrypt_threshold_meta`, `decrypt_threshold_meta`, and `generate_meta_key`, and pulls in `chacha20poly1305`, `getrandom`, and `zeroize`.
- With `default-features = false` the crate depends on no signature or AEAD crate. It provides the `Multisig` type, its attributes, the view traits, `ViewBuilder`, the threshold metadata types, and the data-only views (Ed25519, secp256k1, NIST P, RSA, SLH-DSA, ML-DSA, FN-DSA, MAYO, and the hybrids).
- Tests for the partial-disclosure round trip and for the disclosure modes without `chacha20`.
- `FromStr` for `AttrId` and `SchemeTypeId`. The existing `TryFrom<&str>` impls now delegate to it, so `"sig-data".parse::<AttrId>()` works and the old calls are unchanged. This clears the `clippy::try_from_instead_of_from_str` errors that failed `cargo clippy -- -D warnings`.
- `impl From<&Multisig> for Vec<u8>` encodes without cloning. The owned `From<Multisig>` delegates to it, and binary serde serialization uses it instead of cloning the multisig.

### Changed

- **Breaking:** the default feature set is now `bls12-381`, `chacha20`, `lamport`, `serde`, and `xmss`. A build with `default-features = false` loses the BLS constructors, BLS views, and the threshold metadata encryption functions; add the features you use.
- **Breaking:** without `bls12-381`, the BLS12-381 combined and share codecs leave `SIG_CODECS` and `SIG_SHARE_CODECS`, so the arrays shrink by two entries each. This matches how the `lamport` and `xmss` codecs already behave.
- Without `chacha20`, `stamp_disclosure_attrs` and `read_threshold_params` return `SharesError::MetaEncryption` for the partial and fully confidential disclosure modes. The confidential threshold is never written in plaintext.
- The `xmss` feature no longer pulls in a crate. The XMSS views carry signature bytes only.
- Removed redundant copies on the encode and decode paths: message and attribute bytes are written straight into the output instead of being cloned into a `Varbytes` first, decoded attributes are moved instead of cloned, the `Builder` setters no longer copy each attribute twice, and binary serde deserialization decodes from the input bytes directly. In paired benchmarks against 1.6.0 on an idle machine, `multisig_to_bytes` is about 26% faster, `Builder` construction about 20% faster, and a full roundtrip 29–38% faster; decoding is unchanged within noise.
- Re-enabled `clippy::redundant_clone`.
- Fixed four redundant intra-doc link targets so `cargo doc` builds with `RUSTDOCFLAGS="-D warnings"`.
- Moved the crate-level lint settings from `lib.rs` into the `[lints]` table in `Cargo.toml`, so they now apply to tests and benches as well as the library. Fixed the one trivial cast in `tests/security_tests.rs` that this exposed.
- **Breaking:** renamed `ThresholdDisclosure::FullConfidentialial` to `ThresholdDisclosure::FullConfidential`, fixing the typo. The encoded value (2) is unchanged, so existing shares decode as before; `as_str()` and `Display` now return `full-confidential`.
- `ThresholdMetadata` and `ThresholdMetaCipher` CBOR encoding uses `serde_cbor_2` instead of `ciborium`. The bytes are identical: blobs written by 1.6.0 decode unchanged, and 1.6.0 decodes blobs written by 2.0.0.

### Removed

- **Breaking:** `Builder::new_from_bls_signature` and `Builder::new_from_bls_signature_share`, deprecated since 1.0.7. They inferred G1 or G2 from the byte length. Use `new_from_bls_signature_with_codec` and `new_from_bls_signature_share_with_codec`, which take the codec as their first argument.
- **Breaking:** the `Views` trait and `impl Views for Multisig`, deprecated since 1.5.0. Use `ViewBuilder` instead: `ms.attr_view()` becomes `ViewBuilder::new(&ms).attr().build()`, and likewise for `data`, `conv`, `threshold_attr`, `threshold`, and `disclosure`.

### Fixed

- Enabling `lamport` without `xmss` failed to compile, because `SIG_CODECS` had a fixed length of 60 while three entries were gated on `xmss`. The array lengths are now derived from the enabled features.

### Dependencies

- `blsful`, `chacha20poly1305`, `getrandom`, and `zeroize` are now optional.
- Removed the unused `elliptic-curve` and `xmss` dependencies.
- `ssh-key` now enables only `alloc`. The `ecdsa` and `ed25519` features were never used by this crate.
- Replaced `ciborium` with `serde_cbor_2`.
- Sorted the keys in every `Cargo.toml` section and dropped a stale comment about a local `multi-codec` build.

### Documentation

- README codec tables now use the real `Codec` variant names (`MlDsa65Msig`, `SlhDsaSha2128FMsig`, …) and multicodec names (`ml-dsa-65-msig`, `slh-dsa-sha2-128f-msig`, …). The old tables had both wrong.
- README now covers the 25 Lamport, Merkle-Lamport, and XMSS codecs, the 11 Merkle-Lamport share codecs, the `sig-index` and `depth` attributes, and Lamport and Merkle-Lamport threshold support. It previously described threshold signatures as BLS-only and counted 35 codecs; the default build has 60 signature and 13 share codecs.
- README lists the `_with_codec` BLS constructors, adds an "Upgrading from 1.x" section, and fixes the CI badge and multi-key links.
- The crate-level docs list every supported signature family instead of only Ed25519, secp256k1, and BLS12-381, and the examples build with `Codec::EddsaMsig` instead of the key codec `Codec::Ed25519Pub`.
- SECURITY.md reflects `blsful` 4.1.0 and the `[lints.rust]` `unsafe_code = "deny"` setting.

## [1.6.0] - 2026-10-08

### Changed

- Raised `rust-version` from 1.96 to 1.99. The CI MSRV job now installs Rust 1.99.0. No public API changes.
- Version bumped from `1.5.0` to `1.6.0` (minor: the MSRV raise is possibly breaking per the Cargo book rules).

## [1.5.0] - 2026-10-07

### Added

- `ViewBuilder` (`views::builder`): builder-pattern view creation with a fluent kind selector (`.attr()`, `.data()`, `.conv()`, `.threshold_attr()`, `.threshold()`, `.disclosure()`) and a `.build()` terminal, re-exported at the crate root and in the prelude. Standard codecs dispatch to the built-in views. Custom signature schemes (a codec outside `SIG_CODECS`, constructed through the existing public `Builder` setters) dispatch to caller-supplied local-codec factories on fallthrough, per issue #3 and cryptidtech/multi-key#6. Factories share the multi-key factory contract: HRTB, `Send + Sync + 'static`, last registration wins, and built-in views always win.

### Changed

- Version bumped from `1.4.0` to `1.5.0` (minor: new feature and deprecations, no removals). The view dispatch tables moved from `impl Views for Multisig` into the crate-internal `views::dispatch` functions shared by the shim and the new builder. Dispatch behavior is unchanged.

### Deprecated

- The `Views` extension trait and `impl Views for Multisig`. Source-compatible in this release. Use `ViewBuilder` instead. Both will be removed in the next major release. Note: `multi_key::Views` is a different, unrelated trait in the companion crate.

## [1.4.0] - 2026-09-03

### Added

- The three XMSS msig codecs (`XmssSha210256Msig`, `XmssSha216256Msig`, `XmssSha220256Msig`) and the eleven one-time Lamport sig codecs (SHA3-512/384/256, SHA2-512/384/256, BLAKE2b-512, BLAKE2s-256, BLAKE3-256, SHAKE-128/256) added to `SIG_CODECS`. All fourteen codecs were dispatched by the view tables but absent from the list.
- `SIG_CODECS` now has 60 entries with the `lamport` feature (up from 47) and 35 without (up from 34).
- Invariant tests `test_sig_codecs_unique` (no duplicate codecs in the list) and `test_sig_codecs_dispatch` (every listed codec dispatches to a data view).

### Fixed

- Removed the duplicate `SlhDsaSha2192FMsig` row from both `SIG_CODECS` variants (the codec was listed twice in each list).

## [1.3.1] - 2026-09-02

### Changed

- Removed the local-path `[patch.crates-io]` of `multi-codec`: the patch carried the unpublished `multi-codec` 1.3.0 from the `../multi-codec` workspace path until its crates.io release, and the dependency now reads the published release. No source change ships in the release.
- Version bumped from `1.3.0` to `1.3.1` (patch: the dependency patch removal).

## [1.3.0] - 2026-09-01

### Added

- Merkle-tree Lamport multisig view (`views::lamport_merkle`, behind the default `lamport` feature) wrapping the `lamport_signature_plus` 0.5.0 `Mt*` API: signature-share accumulation in `ThresholdData` and combination via `MtSignature::combine`, for 11 digest variants (SHA3-512/384/256, SHA2-512/384/256, BLAKE2b-512, BLAKE2s-256, BLAKE3-256, SHAKE-128/256) with the 22 new `LamportMerkle*Sig`/`*SigShare` codecs (codes `0x1a94`-`0x1aae`).
- `AttrId::Depth` attribute (code 11, name `depth`, one raw byte) for merkle-tree signature schemes, stamped on accumulators and combined signatures and cross-checked against the depth byte embedded in the share blobs; mismatches return `AttributesError::DepthMismatch`.
- `Builder::with_depth(depth)` and `Multisig::depth() -> Option<u8>`.
- The 11 `LamportMerkle*Sig` codecs added to `SIG_CODECS` (35→46 entries without the XMSS duplicate fix, 47 entries total) and the 11 `LamportMerkle*SigShare` codecs added to `SIG_SHARE_CODECS` (2→13).

### Changed

- Bumped `lamport_signature_plus` from `0.5.0-rc2` to `0.5.0`.
- Raised `rust-version` from `1.87` to `1.96` (required by `lamport_signature_plus` 0.5.0).
- `multi-codec` dependency raised to `1.3` (adds the `LamportMerkle*` codecs).

## [1.2.1] - 2026-08-18

### Fixed

- The `Verify MSRV` CI job now installs Rust 1.87 to match the declared `rust-version = "1.87"` in `Cargo.toml`. The job was previously titled `Verify MSRV (1.85)` and pinned `dtolnay/rust-toolchain@1.85.0`, which caused the check to fail with `rustc 1.85.0 is not supported by the following packages: blstrs_plus@0.9.0 requires rustc 1.87`. The MSRV was raised to 1.87 in 1.1.0 for `blsful 4.0.0` / `blstrs_plus 0.9.0`, but the CI job name and toolchain pin were not updated at that time. The job name is now `Verify MSRV (1.87)` and the toolchain pin is `dtolnay/rust-toolchain@1.87.0`.

### Changed

- Version bumped from `1.2.0` to `1.2.1` (patch: CI fix, no API or MSRV change).

## [1.2.0] - 2026-08-13

### Added

- `lamport` cargo feature (default-enabled). Adds Lamport one-time hash-based signature support for all 11 digest variants (SHA3-256/384/512, SHA2-256/384/512, BLAKE2b-512, BLAKE2s-256, BLAKE3-256, SHAKE-128/256). Each variant has `Sig` and `SigShare` codec entries. The view implements `AttrView`, `DataView`, `ConvView`, `ThresholdAttrView`, and `ThresholdView` for Lamport signature codecs. Threshold signature-share accumulation and combination is supported via `lamport_signature_plus::Signature::combine`.
- `xmss` cargo feature (default-enabled). Adds XMSS-SHA2_10/16/20_256 (RFC 8391) signature view. The view implements `AttrView`, `DataView`, and `ConvView` for XMSS multisig codecs (`XmssSha210256Msig`, `XmssSha216256Msig`, `XmssSha220256Msig`).
- `lamport_signature_plus = "0.5.0-rc2"`, `sha3 = "0.12"`, `sha2 = "0.11"`, `blake2 = "0.11.0-rc.6"`, `shake = "0.1"`, `blake3 = "1.8"` as optional dependencies gated by the `lamport` feature.
- `xmss = "0.1.0-pre.0"` as an optional dependency gated by the `xmss` feature.
- Lamport codec dispatch arms added to all five `Views` impl methods in `ms.rs`, gated by `#[cfg(feature = "lamport")]`.
- XMSS codec dispatch arms added to `attr_view`, `data_view`, and `conv_view` in `ms.rs`, gated by `#[cfg(feature = "xmss")]`.
- `lamport` and `xmss` modules added to `views.rs`, gated by their respective features.
- `multiple_crate_versions` clippy allow added to `[lints.clippy]` for dependency version conflicts.
- `multi-codec` dependency repointed to `bs-multicodec` workspace path dep via `package` rename, which has the full Lamport and XMSS codec variants.

### Changed

- Version bumped from `1.1.0` to `1.2.0` (minor: new feature, no breaking change).
- The `default` feature now includes `lamport` and `xmss` in addition to `serde`.
- `Codec` variant names updated to match `bs-multicodec` generated names: `SlhdsaSha*` → `SlhDsaSha*`, `Mldsa*Msig` → `MlDsa*Msig` (the standalone `multi-codec` and `bs-multicodec` use different casing in the generated enum).

### Notes

- The `lamport_signature_plus` combine logic (previously in the `bs-lamport` wrapper crate) is inlined into `src/views/lamport.rs` using `lamport_signature_plus::Signature::<Digest>::combine` directly. The `bs-lamport` crate is not published as a standalone crate.
- The XMSS view (`src/views/xmss.rs`) is a simple `AttrView`/`DataView`/`ConvView` impl. It does not implement `ThresholdView` because XMSS does not support threshold signing.
- The `ThresholdView` trait methods `shares_with_disclosure`, `add_share_with_meta`, and `combine_with_meta` (added in multi-sig 1.1.0) delegate to the base methods (`shares`, `add_share`, `combine`) because Lamport shares do not use encrypted threshold params.
- The `multi-codec`, `multi-trait`, `multi-util`, and `multi-base` dependencies currently point at the `bs-*` workspace path deps in `bettersign/crates/` via `package` rename. When the standalone `multi-codec` publishes the expanded codec table to crates.io, the path deps will switch to the crates.io versions.

## [1.1.0] - 2026-08-04

### Changed

- Removed the dead `Vsss(String)` error variant from the `Error` enum. The variant was never constructed in this crate. `Error` is `#[non_exhaustive]`, so downstream code must already have a wildcard arm. This is a minor semver bump, not a major bump. (R10)
- Bumped the `multi-codec` pin from `1.0` to `1.1` and the `multi-util` pin from `1.0` to `1.1` for traceability. The `multi-codec 1.1.0` release rejects trailing bytes in `TryFrom<&[u8]>`. All 11 `Codec::try_from(v.as_slice())` call sites in this crate read discrete `AttrId::PayloadEncoding` attribute blobs. Each blob holds one codec varint. No source change was required.
- Bumped `blsful` from `4.0.0-rc4` to `4.0.0` (stable) on both native and wasm targets. The `blsful 4.0.0` release requires `blstrs_plus 0.9.0`, which requires rustc 1.87.
- Bumped the MSRV from `1.85` to `1.87` to support `blsful 4.0.0` and `blstrs_plus 0.9.0`.
- Rewrote `README.md`, `SECURITY.md`, and `CHANGELOG.md` in ASD-STE100 strict mode. Removed marketing language, passive voice, and long sentences.

### Security

- Rewrote `SECURITY.md` with an expanded RC-dependency rationale. The `blsful` dependency is now on a stable release (`4.0.0`). The `ssh-key` dependency remains on `0.7.0-rc.11` (no stable release exists). The `vsss-rs` transitive dependency resolved to the stable `6.0.1`.

### Notes

- M6 (`multi-codec 1.1.0` `TrailingData` rejection). All 11 `Codec::try_from(v.as_slice())` call sites read discrete `AttrId::PayloadEncoding` attribute blobs. No source change was required.
- A2 (no_std). This crate is std-only by design. It depends on `std::collections::BTreeMap`, `std::fmt`, and `unsigned-varint` with the `std` feature. A `no_std` conversion is not planned. `SECURITY.md` documents this decision.

## [1.0.8] - 2026-07-16

### Security

- Removed the `rsa` crate from the dependency tree. The crate dropped the unnecessary `crypto` feature from `ssh-key` on native targets. The old config was `["crypto"]`. The new config is `["alloc", "ecdsa", "ed25519"]`. This matches the wasm target. `multi-sig` only uses `ssh_key::Signature`, `Algorithm`, and `AlgorithmName` (encoding types). The `crypto` feature pulled in `ssh-key`'s `rsa` feature, which dragged in the vulnerable `rsa 0.10.0-rc.18` (RUSTSEC-2023-0071, Marvin Attack). The RSA view uses `Algorithm::Other(...)`, not `Algorithm::Rsa`, so the `rsa` feature is not needed.
- Removed the unmaintained `serde_cbor` dev-dependency (RUSTSEC-2021-0127). Replaced it with `ciborium` (already a runtime dependency) in 4 CBOR round-trip tests.

### Changed

- `Multisig` non-human-readable `Deserialize` path now uses `deserialize_byte_buf` with a `ByteBufVisitor`. The visitor accepts borrowed bytes, owned bytes, and byte buffers. It is compatible with `serde_test`, `serde_cbor`, and `ciborium`. The previous `&'de [u8]` bound only worked with deserializers that lend borrowed slices.

### Dependencies

- `ssh-key` (native target). Changed `features = ["crypto"]` to `default-features = false, features = ["alloc", "ecdsa", "ed25519"]`.
- Removed the `serde_cbor = "0.11"` dev-dependency.
- The dependency count went from 233 to 221 crates.

## [1.0.7] - 2026-07-16

### Security

- Added `MAX_DECODED_SIZE = 16 MiB` total decoded-size cap to `Multisig::try_decode_from`. It tracks consumed bytes across the attribute decode loop and returns `Error::InputTooLarge`. Per-attribute payloads are also individually capped by `Varbytes` in `multi_util`. This mitigates CWE-400.
- Added `MAX_THRESHOLD_PARTICIPANTS = 1024` cap in `threshold_meta.rs`. It is enforced in `bls12381.rs` `SigShare::try_decode_from` where threshold and limit values are decoded. It returns `Error::TooManyParticipants`. This mitigates CWE-400.
- Added `new_from_bls_signature_with_codec(codec, sig)` and `new_from_bls_signature_share_with_codec(codec, threshold, limit, sigshare)`. These constructors take an explicit BLS12-381 codec. They avoid the length-based codec inference heuristic (48 bytes to G1, 96 bytes to G2).
- Deprecated `new_from_bls_signature` and `new_from_bls_signature_share` with `#[deprecated]` notes. The notes point to the explicit-codec constructors.
- Updated the internal `combine` method to use `new_from_bls_signature_with_codec`.

### Changed

- Upgraded to Edition 2024. Set `edition = "2024"` and `rust-version = "1.85"`.
- Added `[lints.clippy]` with `pedantic`, `nursery`, and `cargo` at `warn`. Added `[lints.rust] unsafe_code = "deny"` with targeted `#![allow(...)]` for stylistic lints.
- Added `Error::InputTooLarge { claimed, max }` and `Error::TooManyParticipants(usize, usize)` error variants.
- Exported `MAX_DECODED_SIZE` and `MAX_THRESHOLD_PARTICIPANTS` from the crate root.

### CI

- Expanded CI from build and test to include fmt check, clippy `-D warnings`, MSRV (1.85) check, and a cargo audit job.

### Documentation

- Added `SECURITY.md`. It documents std-only status, RC dependencies (`blsful`, `ssh-key`, `vsss-rs`), decoded-size caps, BLS codec inference, and memory safety properties.

### Tests

- Added `test_too_many_attributes_rejected` and `test_valid_roundtrip_with_caps`.

## [1.0.6] - 2026-07-16

### Changed

- Made `serde` a required dependency. The `threshold_meta` module always derives `Serialize` and `Deserialize` for its CBOR blob types. The `serde` feature flag is retained for backward compatibility. It controls only the public `serde` impl module.
- Upgraded `chacha20poly1305` from 0.10 to 0.11.
- Upgraded `getrandom` from 0.2 to 0.4.
- Simplified the `Error` type. Removed redundant variants.

## [1.0.5] - 2026-07-14

### Added

- Synced from the bettersign workspace. Added PQC signature views (ML-DSA, FN-DSA, MAYO, SLH-DSA, RSA, NIST-P), hybrid signature views (Ed25519+MAYO2, Ed25519+ML-DSA-65, Ed25519+FN-DSA-512), and the `types.rs` module with type-safe wrappers.
- Added threshold disclosure modes (`ThresholdDisclosure::Full`, `Partial`, `FullConfidentialial`) with ChaCha20-Poly1305 AEAD encryption of threshold metadata in `threshold_meta.rs`.
- Added `AttrId` variants: `ThresholdDisclosure`, `EncryptedThresholdMeta`, `ThresholdMetaCipher`.
- Added `DisclosureView` for threshold disclosure mode operations.
- Added a comprehensive test suite: `edge_case_tests.rs`, `proptest_tests.rs`, `security_tests.rs`.
- Added `Builder::with_disclosure` and `Builder::with_encrypted_threshold_meta`.
- Added `MAX_ATTRIBUTES = 256` cap on attribute count in `Multisig::try_decode_from`. It returns `Error::TooManyAttributes`.
- Added benchmarks in `multisig_bench.rs`.
- Added BLS threshold signing support with share combine and split.
- Added SSH signature conversion via `ConvView::to_ssh_signature`.
- Added `PayloadEncoding` attribute and `AttrView` trait.
- Added `Null` impl for `Multisig`.

### Changed

- Refactored `Multisig` to be attributes-based, like `Multikey`.
- Updated `README.md` with comprehensive documentation.
- Updated codec names for the multicodec table sync.
- Updated the `blsful` dependency.
- Set `ssh-key` `default-features = false` for `wasm32-*` targets.
- Put `ssh-*` behind a feature flag for non-wasm32 targets.

### Fixed

- Fixed wire serialization.
- Fixed codec updates.
- Fixed serde of `AttrId`.
- Fixed builder from BLS signature.
- Fixed clippy warnings.

## [1.0.4] - 2025-07-18

### Changed

- Simplified the `Deserialize` implementation for `Multisig`.
- Fixed clippy warnings.

## [1.0.3] - 2024-12-02

### Changed

- Updated the `blsful` crate version.

## [1.0.2] - 2024-08-27

### Added

- WASM support. Set `ssh-key` with `default-features = false` for `wasm32-*` targets.
- CI testing for all targets and features.

### Changed

- Updated codec names for the multicodec table sync.
- Updated the `LICENSE` file.
- Fixed the multibase dependency.
- Fixed codec updates.
- Fixed clippy warnings.

### Fixed

- Fixed tests for updated dependencies.

## [1.0.1] - 2026-07-13

### Fixed

- Fixed codec names after the multicodec table sync.

## [1.0.0] - 2026-07-13

### Changed

- Synced from the bettersign workspace (`bs-multisig` 0.7.0).
- Renamed the crate from `bs-multisig` to `multi-sig`.
- Added PQC signature views (ML-DSA, FN-DSA, MAYO, SLH-DSA, RSA, NIST-P).
- Added hybrid signature views (Ed25519+MAYO2, Ed25519+ML-DSA-65, Ed25519+FN-DSA-512).
- Added the `types.rs` module with type-safe wrappers.
- Added a comprehensive test suite for edge cases, proptests, and security.
- Initial published release on crates.io as `multi-sig`.
[1.6.0]: https://github.com/cryptidtech/multi-sig/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/cryptidtech/multi-sig/compare/v1.4.0...v1.5.0
[1.2.0]: https://github.com/cryptidtech/multi-sig/compare/v1.1.0...v1.2.0
