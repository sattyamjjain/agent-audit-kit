# CycloneDX 1.7 JSON schemas

`tests/test_cbom.py` validates `aak sbom --format cbom` against these files, offline, and
`tests/test_crypto_assets.py` checks the crypto vocabulary's spellings against
`cryptography-defs.schema.json`. They are unchanged copies of `schema/` in
https://github.com/CycloneDX/specification (Apache-2.0):

| File | From | SHA-256 |
|---|---|---|
| `bom-1.7.schema.json` | tag `1.7.2` (349314a9, 17 Sep 2026); `master` is identical | `73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce` |
| `spdx.schema.json` | tag `1.7.2`; `master` is identical | `4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359` |
| `jsf-0.82.schema.json` | tag `1.7.2`; `master` is identical | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |
| `cryptography-defs.schema.json` | `master` at 955c9cb2 (2 Dec 2026) | `0f551d632ed351ffdadfec6f3f4c0583d80f5d21fe9e7abeea310578f0fd3eb5` |

`bom-1.7.schema.json` refers to the other three by relative `$ref`, resolved against its
`$id`. That `$id` is unversioned for `cryptography-defs.schema.json`, so a validator that
fetches it gets `master`. The `master` copy adds six algorithm families to tag 1.7.2's
(BIKE, Classic-McEliece, Composite-ML-DSA, Falcon, FrodoKEM, HQC); `tests/test_cbom.py`
checks that the CBOM emits none of them, so it validates against either copy.
