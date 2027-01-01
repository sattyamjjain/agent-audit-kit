# Post-quantum readiness

AgentAuditKit checks the parts of post-quantum migration that a repository decides, inventories the cryptography
it can see, and says plainly what a file cannot tell it. This page lists what each check reads, what it never
claims, and how to check the rest yourself.

## Why key exchange comes first

A quantum computer large enough to run Shor's algorithm would break RSA, finite-field Diffie-Hellman and every
elliptic-curve scheme (ECDH, ECDSA, EdDSA, X25519). Traffic recorded today can be decrypted then, so key exchange
is the urgent half: that is "harvest now, decrypt later". Signatures matter later, when someone could forge them.
Symmetric ciphers and hashes are not in scope: Grover's algorithm only weakens them, and NIST IR 8547 uses AES-128
and SHA-256 as the yardsticks for its post-quantum security categories.

NIST IR 8547 (final, 27 October 2026) deprecates the quantum-vulnerable public-key algorithms after 2030 and
disallows them after 2035. The fix for key exchange already ships: the hybrid TLS group X25519MLKEM768 (RFC 10024)
combines ML-KEM-768 (FIPS 203) with X25519, and stays secure as long as either half holds. Go 1.24, OpenSSL 3.5,
Node.js 22.20 and 24.5, rustls with aws-lc-rs, OpenSSH 10 (mlkem768x25519-sha256) and the major browsers offer it
by default. On 5 December 2026 the Anthropic, OpenAI and Gemini APIs and most large remote MCP servers chose it
when a client offered it.

So for most agent projects the work is not "add post-quantum cryptography". It is: do not switch the default off,
do not run a runtime too old to have it, and know where your signatures come from.

### Dates the large providers have set

- AWS expects to finish post-quantum key exchange on all of its public service TLS endpoints, across all
  protocols, by March 2027. It also moved its goal for issuing post-quantum certificates in ACM up to
  31 December 2027 ([AWS Security Blog, 16 December 2026](https://aws.amazon.com/blogs/security/accelerating-pqc-migration-on-aws/)).
- Google Cloud's Application Load Balancers and proxy Network Load Balancers have used X25519MLKEM768 for
  client connections by default since October 2026, unless an SSL policy says otherwise. A policy can defer
  it until October 2027; after that it is always on
  ([Google Cloud documentation](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls)).
- Microsoft moved its deadline for shifting critical products and services to post-quantum cryptography,
  run alongside classical algorithms as hybrids, to the end of 2027
  ([CyberScoop, 18 December 2026](https://cyberscoop.com/microsoft-accelerates-post-quantum-cryptography-2027-linux-foundation/)).

A connection gets the hybrid only when both ends speak TLS 1.3 and offer the group. Client code capped at
TLS 1.2 (`AAK-PQC-KEX-003`) still gets classical key exchange from these endpoints after those dates. A
server or proxy of your own that is capped at TLS 1.2 (`AAK-PQC-KEX-003`), or configured with no hybrid
group or no TLS 1.3 (`AAK-PQC-KEX-004`), gives its clients classical key exchange however new they are.
`--probe-tls` (`AAK-PQC-PROBE-001`) shows which group a remote endpoint chose.

## What AAK checks

| Rule | Severity | What it reads |
|---|---|---|
| `AAK-PQC-KEX-001` | LOW | Code that pins TLS key exchange to groups with no ML-KEM hybrid: Python `set_ecdh_curve` and `set_groups`, Node `ecdhCurve` and `tls.DEFAULT_ECDH_CURVE`, Go `CurvePreferences`, rustls `kx_groups` and the ring provider |
| `AAK-PQC-KEX-002` | LOW | `GODEBUG=tlsmlkem=0` in a Dockerfile, compose file, MCP server `env` or workflow, and a Go main module whose go.mod `go` line is below 1.24 (Go then builds it with `tlsmlkem=0`) |
| `AAK-PQC-KEX-003` | LOW | TLS capped at version 1.2 in Python, Node (`maxVersion`, `--tls-max-v1.2`) or Go; every hybrid group is TLS 1.3 only |
| `AAK-PQC-KEX-004` | LOW | nginx, OpenSSL config, HAProxy, Caddy, Envoy, Istio and Traefik settings that leave no hybrid group or no TLS 1.3 |
| `AAK-PQC-KEX-005` | LOW | OpenSSH `KexAlgorithms` that leave no post-quantum method, read with OpenSSH's `+`, `-` and `^` rules |
| `AAK-PQC-RUNTIME-001` | INFO | A declared runtime older than the first release that prefers the hybrid by default (Node, Go images, Python images on OpenSSL 3.0 bases, Java, rustls, paramiko) |
| `AAK-PQC-JOSE-001` | INFO | An A2A Agent Card whose every public-key JOSE algorithm is quantum-vulnerable, with the curve named (ES256 is ECDSA on P-256) |
| `AAK-PQC-CERT-001` | INFO | A committed CA certificate whose key is ECDSA on P-256 or a smaller curve |
| `AAK-PQC-PROBE-001` | INFO | With `--probe-tls` only: a remote MCP or A2A endpoint that chose a classical group when offered X25519MLKEM768 |

LOW findings show in a default scan and cost two score points, but fail no build unless you set `--fail-on low`.
INFO findings stay hidden until you pass `--severity info`; they record evidence AAK cannot judge from the file
alone, or that the project does not control.

Each rule's page under [Per-rule pages](rules/index.md) lists its limitations, with a fixture for each one.

### Why P-256 shows up

In early December 2026 Mozilla described "a substantial advance in classical cryptanalysis of at least one widely
deployed public-key cryptosystem", Chrome announced it will stop trusting P-256 CA keys in publicly trusted chains
on 15 March 2027, and CERT-In advisory CIAD-2026-0063 told operators to move website and server keys off ECDSA
P-256. No break has been published. AAK names curves in its evidence so you can act on that guidance, and its
remediation never suggests P-256, X25519 or Ed25519 as a stronger fallback. It does not call any of them broken.

### What US guidance says to replace first

On 30 December 2026 the US government published
[follow-up guidance](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography)
naming the algorithms to move to post-quantum cryptography on a faster timeline. It is advice to the private
sector and sets no date. It covers signatures as well as key exchange, in two groups:

| Guidance | Algorithms | What AAK reads |
|---|---|---|
| Mitigate immediately | DSA | DSA key generation and DSA certificates are listed in the CBOM; no rule reports them |
| Mitigate immediately | Deprecated Diffie-Hellman groups, such as IKE groups 22, 23 and 24 | Not read: AAK does not parse IPsec or IKE settings |
| Mitigate immediately | Elliptic-curve pairing-based cryptography, such as BLS signatures | Not read |
| Transition quickly | Prime-field elliptic curves other than P-384 and P-521, such as P-256 and Ed25519 | Listed in the CBOM; `AAK-PQC-CERT-001` reports a committed CA certificate on P-256 or a smaller curve, and not one on Ed25519 |

A clean scan therefore does not show that a project avoids the first group. For high-value and internet-facing
systems, search for those algorithms yourself.

## The cryptographic bill of materials

`aak sbom --format cbom` writes a CycloneDX 1.7 CBOM: one `cryptographic-asset` component per algorithm,
protocol setting, certificate and key file AAK's readers saw, each with every file and line it was seen at, the
algorithm family, parameter set, curve and NIST quantum security level. It is fed by the same parse as the rules
above, plus an inventory of what no rule judges: JWT algorithm literals (PyJWT, python-jose, jwcrypto, Authlib,
jsonwebtoken, jose), key generation calls (pyca `cryptography`, Node `crypto`, Go), JWK Sets, OAuth and OpenID
metadata, and key and certificate files by path and label. It never reads key material into the output.

```bash
aak sbom . --format cbom -o cbom.cdx.json
```

The CBOM judges nothing. It lists what the static readers saw, marks completeness `unknown`, and makes no claim of
conformance to any CBOM profile. It is a starting point for the inventories that OMB M-26-15, the EU's PQC roadmap,
India's DST roadmap, MAS and PCI DSS 4.0 requirement 12.3.3 ask for. The default `--format cyclonedx` SBOM lists no
cryptographic assets. It is CycloneDX 1.7 too, and `--spec-version 1.6` or `1.5` applies to it, never to the CBOM.

## What AAK cannot see

- **The group a connection negotiates.** That depends on the peer and on the TLS library the runtime links, neither
  of which is in a file. AAK reports settings that remove the hybrid, never that a connection is classical.
- **Runtime values.** A group list or version cap built from a variable, an environment value or a config server
  is not read.
- **Signing keys you do not hold.** Identity providers, Sigstore and package registries choose their own algorithms.
  The CBOM lists what your code asks for; the issuer's key is outside the repository.
- **Data lifetimes.** Whether the traffic you send needs to stay secret past the 2030s is a judgement AAK cannot make.

## Check a live endpoint yourself

`aak scan --probe-tls` sends one hand-built TLS 1.3 ClientHello to each https remote MCP or A2A URL in the project,
offering X25519MLKEM768 and X25519. It reads the group the server picks, then closes before the handshake
completes. It probes at most 10 endpoints, 5 seconds each, skips loopback hosts, and sends nothing but the host
name. It runs only when you pass the flag: a scanned repository's `.agent-audit-kit.yml` cannot switch it on. A
result holds for that machine at that time.

With OpenSSL 3.5 or later installed you can check by hand:

```bash
openssl s_client -connect api.example.com:443 -groups X25519MLKEM768 </dev/null 2>/dev/null | grep -i "negotiated\|group"
```

Python 3.15 exposes the negotiated group as `SSLSocket.group()`; `curl --curves X25519MLKEM768` works on a curl
built against OpenSSL 3.5.

## What AAK's own releases are signed with

AAK's release assets are signed with Sigstore. The signing certificate holds an ECDSA P-256 key, valid for ten
minutes, issued by Sigstore's CA, and the digests are SHA-256. Moving that signature to a post-quantum algorithm
is Sigstore's change to make; its public-good instance plans post-quantum signing for mid-2027. The SHA-256 tool
pins `aak pin` writes are not affected.
