# A2A specification sample Agent Cards

Each `<tag>/.well-known/agent-card.json` is the JSON block of section 8.5,
"Sample Agent Card", of the A2A specification at that release tag, copied
byte for byte. It is specification text, so it is kept as published, including
the `security` field name its sample still uses where the 1.0 proto names the
field `securityRequirements`.

| Directory | Specification | Source |
|---|---|---|
| `v1.0.0/` | A2A 1.0.0, released 2026-03-12 | https://github.com/a2aproject/A2A/blob/v1.0.0/docs/specification.md#85-sample-agent-card |
| `v1.0.1/` | A2A 1.0.1, released 2026-05-28 | https://github.com/a2aproject/A2A/blob/v1.0.1/docs/specification.md#85-sample-agent-card |

The two differ in one line: 1.0.1 drops `"stateTransitionHistory": false` from
`capabilities`. The A2A repository is licensed Apache-2.0
(`tests/fixtures/LICENSES.md`).

`tests/test_a2a_protocol.py` scans both as negatives: a card the
specification publishes as its example must not be reported for missing
authentication (AAK-A2A-002), a missing skill `inputSchema` (AAK-A2A-003) or a
missing `id` (AAK-A2A-007), fields no A2A version defines. It is signed, over an
https `jku`, and declares the scheme its extended card requires, so none of the
A2A 1.0 card rules (AAK-A2A-013, -014 and -018, `tests/fixtures/a2a_v1/`)
reports it either.
