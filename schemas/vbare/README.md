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

| Folder                 | Sigil     | Value                  |
|------------------------|-----------|------------------------|
| `multisig`             | —         | the `Multisig` value itself |
| `threshold_metadata`   | `0xd04030` | `ThresholdMetadata`    |
| `threshold_meta_cipher`| `0xd04031` | `ThresholdMetaCipher`  |
| `threshold_disclosure` | `0xd04032` | `ThresholdDisclosure`  |
| `threshold_data`       | `0xd04033` | `ThresholdData`        |

## The share list of `threshold_data`

The plan for this change carries the signature-share collection as
`map<data><data>`. `vbare-gen` 0.2.0 rejects `data` map keys (`map key must be
a primitive type other than f32, f64, data or void`, in
`vbare-gen/src/validate.rs`), so the schema cannot compile as a map.

The compiled schema keeps the wire bytes of the map form: a BARE list of
pair structs whose elements carry the identifiers in key order is byte for
byte a map of the same entries in the same order, because a BARE map is a
count followed by key and value bytes, and a BARE list is a count followed by
element bytes.

The schema unpacks each entry into the same fields the attribute body
carries: a 32-byte big-endian share identifier (`data[32]`, with no length
prefix), the `threshold` and `limit` varints, the one-byte scheme type, and
the length-prefixed share bytes. The entry order is by identifier, which is
the iteration order of the domain `BTreeMap`. A BARE map with the same
entries in the same order writes the same body.
