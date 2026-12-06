# A2A 1.0 rule fixtures (AAK-A2A-013 to -018)

`vulnerable/<rule>/` holds a minimal project each rule reports and
`negative/<rule>/` the same project fixed; `tests/test_a2a_protocol.py` (card
rules) and `tests/test_a2a_code.py` (code rules) scan them. What each rule
provably misses is under `tests/fixtures/limitations/<rule>/`. The A2A
specification's own sample card (`tests/fixtures/a2a_spec_cards/`) is reported by
none of them.

Every field name below was read from the A2A specification at tag v1.0.1
(`docs/specification.md` and `specification/a2a.proto` of a2aproject/A2A,
released 2026-05-28), and the pre-1.0 names from tag v0.3.0
(`types/src/types.ts`) and v0.2.5, on 2026-12-06.

| Rule | Field or call read | Where the specification defines it |
|---|---|---|
| AAK-A2A-013 | `signatures`, each entry's `protected` and `signature` | 1.0.1 section 8.4 "Agent Card Signing" and 8.4.2 "Signature Format"; `AgentCard.signatures` (field 13) and `AgentCardSignature` in the proto; 0.3.0 `AgentCard.signatures` |
| AAK-A2A-014 | `jku` in the decoded `protected` header and in the unprotected `header` (`x5u` too, from RFC 7515 section 4.1.5) | 1.0.1 section 8.4.2 (`jku`: "URL to JSON Web Key Set") and 8.4.3 ("Public keys SHOULD be retrieved over secure channels (HTTPS)"); RFC 7515 sections 4.1.2 and 4.1.5 require TLS |
| AAK-A2A-015 | `signature_verifier` on the a2a-sdk calls that fetch a card | 1.0.1 section 8.4.3 ("Clients SHOULD verify at least one signature before trusting an Agent Card"); the SDK calls are read from a2a-sdk 1.4.0 and 0.3.26 |
| AAK-A2A-016 | the webhook URL an agent posts to (`TaskPushNotificationConfig.url`) and the a2a-sdk's `push_url_validator` | 1.0.1 section 13.2 "Push Notification Security" ("Agents SHOULD validate webhook URLs to prevent SSRF"); section 3.1.7 says the agent POSTs to the configured URL; `push_url_validator` is in a2a-sdk from 1.1.4, default None |
| AAK-A2A-017 | `url`, `token` and `authentication` of `TaskPushNotificationConfig` (1.0), `PushNotificationConfig` (0.3) | 1.0.1 proto `TaskPushNotificationConfig` (fields 4 to 6) and `AuthenticationInfo` (`scheme`, `credentials`), section 4.3; section 13.2 asks clients to validate each notification and use HTTPS webhook URLs; 0.3.0 `PushNotificationConfig` and `PushNotificationAuthenticationInfo` (`schemes`, `credentials`) |
| AAK-A2A-018 | `capabilities.extendedAgentCard`, top-level `supportsAuthenticatedExtendedCard` and `supportsExtendedAgentCard`, and `securitySchemes` | 1.0.1 sections 3.1.11 and 13.3 (the extended card "MUST require authentication" with a scheme the public card declares); `AgentCapabilities.extended_agent_card` in the proto; Appendix A.2.2 names the pre-1.0 `supportsExtendedAgentCard`; 0.2.5 and 0.3.0 types name `supportsAuthenticatedExtendedCard` |

The signature values are the example from section 8.4.2 of the specification,
which do not verify against these cards: no rule here verifies a signature.
