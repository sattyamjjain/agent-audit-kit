# CycloneDX JSON schemas (1.5, 1.6, 1.7)

`tests/test_cbom.py` validates `aak sbom --format cbom` against these files, offline;
`tests/test_sbom.py` validates `--format cyclonedx` and `aibom` at each `--spec-version`
against the schema of that version, and `tests/test_release_sbom.py` the SBOM a release
attaches; `tests/_cyclonedx.py` builds the validator. `tests/test_crypto_assets.py` checks
the crypto vocabulary's spellings against `cryptography-defs.schema.json`. They are
unchanged copies of `schema/` in https://github.com/CycloneDX/specification (Apache-2.0),
and `tests/test_sbom.py` checks each file against the SHA-256 below:

| File | From | SHA-256 |
|---|---|---|
| `bom-1.5.schema.json` | tag `1.7.2` (349314a9, 17 Sep 2026); `master` is identical (6 Dec 2026) | `2d956c1d05c092695457a91f3b5c57c749793c013ec224a0935807cfc8ae4480` |
| `bom-1.6.schema.json` | tag `1.7.2`; `master` is identical (6 Dec 2026) | `18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d` |
| `bom-1.7.schema.json` | tag `1.7.2` (349314a9, 17 Sep 2026); `master` is identical | `73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce` |
| `spdx.schema.json` | tag `1.7.2`; `master` is identical | `4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359` |
| `jsf-0.82.schema.json` | tag `1.7.2`; `master` is identical | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |
| `cryptography-defs.schema.json` | `master` at 955c9cb2 (2 Dec 2026) | `0f551d632ed351ffdadfec6f3f4c0583d80f5d21fe9e7abeea310578f0fd3eb5` |

Each `bom-1.N.schema.json` refers to `spdx.schema.json` and `jsf-0.82.schema.json` (1.7
also to `cryptography-defs.schema.json`) by relative `$ref`, resolved against its `$id`.
The three versions share the one `spdx.schema.json` the 1.7.2 tag carries, as they do
in the specification repository, where one copy serves every version.

That `$id` is unversioned for `cryptography-defs.schema.json`, so a validator that
fetches it gets `master`. The `master` copy adds six algorithm families to tag 1.7.2's
(BIKE, Classic-McEliece, Composite-ML-DSA, Falcon, FrodoKEM, HQC); `tests/test_cbom.py`
checks that the CBOM emits none of them, so it validates against either copy.
