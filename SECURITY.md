# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 6.0.x   | :white_check_mark: |
| < 6.0   | :x: |

## Overview

The `multi-sig` crate gives self-describing digital signatures. It follows the multisig specification. This document outlines the security properties, threat model, and guarantees of this crate.

## std-only Status

This crate is std-only. It depends on `std::collections::BTreeMap`, `std::fmt`, and `unsigned-varint` with the `std` feature. The crypto dependency stack (`ssh-key`, plus `blsful` with the `bls12-381` feature and `chacha20poly1305` with the `chacha20` feature) also requires std. A `no_std` conversion is not planned for this crate.

## Release-Candidate Dependencies

This crate depends on the following release-candidate (RC) crate:

- `ssh-key = "0.7.0-rc.11"` — SSH key and signature encoding

The optional `blsful` dependency (`bls12-381` feature) is on a stable release (`4.1.0`). The `vsss-rs` crate is a transitive dependency via `blsful`. It resolved to the stable release `6.0.1` in this version.

The `ssh-key` crate is on an RC version. No stable release exists at the time of writing. The crate keeps it on RC for three reasons:

1. No stable release exists. The upstream maintainers of `ssh-key` have not published a stable (non-RC) release. The only alternatives are to vendor a fork (duplicating unaudited code) or to forgo the functionality. Neither is acceptable for this crate.
2. RC is the actively-maintained line. The RC versions receive bug fixes, security patches, and API feedback. Staying on the latest RC keeps this crate current with upstream corrections, including vulnerability fixes. It does not freeze on an older, unpatched revision.
3. The RC APIs this crate depends on are stable in practice. The surface area consumed (SSH key encoding) has not changed across the RC bumps this crate has tracked. Breaking changes are absorbed as part of routine maintenance.

This is a tracked acceptance. The RC version is reviewed on each upstream release. The crate is upgraded to the latest RC as they become available. It will migrate to stable when the upstream publishes one. Consumers should be aware that RC APIs may change before stabilisation.

## Decoded-Size Caps

The decoder enforces these caps on untrusted wire data to mitigate CWE-400 (Uncontrolled Resource Consumption):

- `MAX_ATTRIBUTES = 256` — maximum number of attributes per `Multisig`.
- `MAX_DECODED_SIZE = 16 MiB` — maximum total decoded bytes per `Multisig`. Tracked across the attribute decode loop.
- `MAX_THRESHOLD_PARTICIPANTS = 1024` — maximum threshold or limit value in a BLS signature share.
- Per-attribute `Varbytes` payloads are individually capped by `multi_util` (16 MiB).

Exceeding any cap returns a clean `Err` (`Error::TooManyAttributes`, `Error::InputTooLarge`, or `Error::TooManyParticipants`). The decoder never panics on oversized input, and the caps back every assembler of the crate: the multiformats wire `TryDecodeFrom`, the sealed VBARE domain body, and the readable serde visitor share one `validate_attributes`, so no decode path skips them.

The decoders consume the whole input. A `Multisig`, `SigShare`, `SigCombined`, `SchemeTypeId`, or `ThresholdData` decode rejects trailing bytes with `multi_util`'s `Error::TrailingData`, and every share entry of a threshold share body is read by its declared length, so bytes behind a share value never ride along.

## BLS12-381 Codec Inference

`Builder::new_from_bls_signature_with_codec` and `Builder::new_from_bls_signature_share_with_codec` take the BLS12-381 codec (G1 or G2) from the caller. The constructors that inferred it from the compressed-point byte length were removed in 2.0.0, because a length heuristic cannot bind the codec to the curve.

## Threshold Metadata AEAD

The partial and fully confidential disclosure modes encrypt the threshold metadata with ChaCha20-Poly1305. The ciphertext is bound to its container: the additional authenticated data comes from `threshold_meta_aad`, which encodes the wire form of the container (the codec varuint, the optional share identifier as varbytes, the disclosure mode as varbytes, and the optional plaintext limit as varuint) — an input re-rolled for another container, another codec, another share, another mode, or another limit does not decrypt. The decrypt path validates the stored nonce before the AEAD runs: a `ThresholdMetaCipher` whose nonce is not exactly 12 octets rejects, and it never decrypts under a truncated nonce. The accumulator share-adds bind a share to the envelope it is added to: a non-empty foreign message, a payload encoding that does not match the claimed one, or a duplicate share blob rejects with a structured `SharesError`, and the rebuilt accumulator carries the declared threshold and limit.

## Algorithm Policy and Signature Form

The decoders of the crate accept a body in every signature codec the codec table knows: the crate carries no global algorithm policy, because the policy belongs to the verifier that runs it. A build profile (`pqc`) gates which dispatch paths compile in, not which codecs a decode accepts. A verifier that must restrict the codecs accepts them under an explicit allow-list through `Multisig::try_decode_allowed`, which rejects every other signing codec with `Error::UnsupportedAlgorithm`.

The crate carries no signature length check and no canonical-form check: the signature bytes an attribute carries reach the scheme views verbatim. The verifier enforces the canonical form of the scheme before it trusts a value; the scheme documentation of `multi-key` states the canonical form per codec.

## Memory Safety

- Unsafe code is denied and, on the default build, forbidden. The manifest sets `unsafe_code = "deny"` in the `[lints.rust]` table of `Cargo.toml`, and without the `vbare` feature the crate root additionally uses `#![forbid(unsafe_code)]`. The one deviation is the `generated` VBARE schema module under `serde::vbare`, which carries a scoped allow list (missing docs, unsafe code, the clippy lints): the build script writes it with no item documents, the generated code trips parts of clippy, and the sealed framing of the `vbare` runtime reaches unsafe code behind it. The `vbare` build keeps the manifest `deny` and the allowance scoped to that module; hand-written modules carry no allowance.
- Input validation. All decode paths validate lengths, attribute counts, codec identifiers, and cipher nonces, and reject trailing bytes.

## Fuzzing

- `fuzz/fuzz_targets/multisig_decode.rs` drives the strict multiformats decode: every accepted input re-encodes to wire bytes and re-decodes to the same multisig, with the attribute count and total size within the decode caps. The `multisig_decode` target joins the fuzz targets of the family crates; the CI fuzzer workflow smokes it weekly (60 seconds per target), and local sessions run longer.

## Reporting Vulnerabilities

Report security issues via the project GitHub issue tracker or privately to the maintainers.

## CI Trust Model

The CI runs on self-hosted runners. Those runners execute code from
branches of this same repository, so a pushed branch builds on them
with repository-scoped permissions. The `if:` guards exclude forked
pull requests: a fork pull request never runs on the self-hosted pool.
The maintainers accept the remaining same-repository trust risk
(this records the accepted risk of audit finding XC-11).