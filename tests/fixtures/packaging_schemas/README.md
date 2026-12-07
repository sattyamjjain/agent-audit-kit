# Package-manager schemas

Copied unchanged, each with its project's licence beside it, so
`tests/test_packaging.py` validates what `scripts/render_packaging.py` renders,
and the aqua registry draft in `packaging/aqua/`, offline.

| File | Source | SHA-256 |
|---|---|---|
| `winget/manifest.version.1.12.0.json` | microsoft/winget-cli `schemas/JSON/manifests/v1.12.0/` at commit efcb928ba96d314bc8aee8682a1af3588bb8e3f1, fetched 2026-12-07 | 0cdf9c17a0d19221a3612980c95a47d120c4ce532157177aa6af4368a8a78273 |
| `winget/manifest.installer.1.12.0.json` | the same | 47de5aefdea4e7ccbc8ab4e32e8230671300054bd4f688cd7ca8bdebf459f006 |
| `winget/manifest.defaultLocale.1.12.0.json` | the same | b87eaa2252daf0bc9b2d495a3f7f5547b8b36236bdcc0543cf9f7403bd56707e |
| `scoop/schema.json` | ScoopInstaller/Scoop `schema.json` at commit 79669717fe3e53ba642ec073a45bbe53acb77b8e, fetched 2026-12-07 | 64ec829c70758d3fba2c8c168a5901a64408a6493efda25f172b0fe4505caac0 |
| `aqua/registry.json` | aquaproj/aqua `json-schema/registry.json` at tag v2.66.1 (commit 7c14783c6360b62e12cb784005cc8146976f1992), fetched 2026-12-07 | 9067845a92a1a4cac3a211368c8577c0d4387eb9ac1ce270f94bc95dd7f76f84 |

Licences: winget-cli MIT (Microsoft Corporation), Scoop the Unlicense or MIT,
aqua MIT (Shunsuke Suzuki); each `LICENSE` here is that repository's file at the
same commit.
