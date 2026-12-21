# VBARE schemas

One folder holds one top-level schema type, and one `v<v>.bare` file holds
one version of that schema. The build script (the `vbare` feature) compiles
every schema in this directory tree into the `generated` module of
`src/serde/vbare/mod.rs`; `vbare_gen` turns each folder and version into one
Rust module named `<folder>_v<version>`.

The sealed VBARE wire form of a value is the schema version as a
little-endian `u16` of two bytes, then the BARE body that the schema writes
for the value. The payload folder names match the payload sigils that
multi-codec publishes in its multicodec table:

| Folder                      | Sigil      | Value                        |
|-----------------------------|-----------|-------------------------------|
| `multisig`                  | —         | the `Multisig` value itself   |
| `threshold_metadata`        | `0xd04030` | `ThresholdMetadata`          |
| `threshold_meta_cipher`     | `0xd04031` | `ThresholdMetaCipher`        |
| `threshold_disclosure`      | `0xd04032` | `ThresholdDisclosure`        |
| `threshold_data`            | `0xd04033` | `ThresholdData`              |

The folder names are the Rust modules the codegen writes: the folder name
turns into `<folder>_<v><version>`, so a folder name stays a valid Rust
module name and carries the underscore where a dashed name, as the payload
names spell in the payload table of the plan, cannot.

## The share map of `threshold_data`

The domain value carries the signature-share collection as a map keyed by
the 32-byte share identifier. `vbare-gen` 0.2.0 rejects `data` map keys
(`map key must be a primitive type other than f32, f64, data or void`, in
`vbare-gen/src/validate.rs`), and it rejects a folder name with a dash,
because the folder name turns into the module name of the codegen (`invalid
module name threshold-metadata_v1 ... unexpected token`), so the schema
writes the map as a list of pair structs instead:

```bare
type ShareEntry struct {
    key: data
    value: data
}

type ThresholdData struct {
    shares: list<ShareEntry>
}
```

The list of pair structs is byte for byte the map of the same entries in
the same order, because a BARE map is a count followed by key and value
bytes, and a BARE list is a count followed by element bytes.

The pair struct unpacks each map entry into the same two fields the map
writes byte for byte: the `key` is the 32-byte big-endian share identifier,
and the `value` is the rest of the share entry of the attribute body (the
`threshold` and `limit` varints, the one-byte scheme type, and the
length-prefixed share bytes). The byte-for-byte reconciliation is: the key
and value of one entry, concatenated, are the share entry of the attribute
body in the multiformats form, and the map framing adds the two length
prefixes of the `data` fields around them. The entry order is the key order
of the domain `BTreeMap`. A BARE map with the same entries in the same
order writes the same body.
