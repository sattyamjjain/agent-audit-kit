"""MCP/agent CVE version-pins — 2026-07 disclosure wave (table-driven).

Twenty-six dependency version-pin rules for MCP/agent CVEs disclosed 2026-07-08..22
that have both a vendor-fixed version and a pinnable PyPI / npm artifact. Each
pin fires when a project references the affected package below its fix floor (or
unpinned) across dependency manifests, lockfiles, and MCP config files — the same
shape as the Kong / gateway-registry / Serena pins in `supply_chain`.

Packages + fix floors were verified against PyPI / npm (and NVD CPE ranges where
available) before shipping:

  - litellm                        >= 1.84.0  (CVE-2026-59822, CVE-2026-59820)
  - cline                          >= 3.0.30  (CVE-2026-59723)
  - mcp-text-editor                >  1.0.2   (CVE-2026-15138; NVD "up to 1.0.2")
  - n8n                            >= 2.41.4, and 2.42.0  (CVE-2026-59207, and since
    2026-10-16 CVE-2026-110852, a webhook lookup that ignores the webhook's id; was
    2.27.4, with a 2.28.1 line)
  - ruflo                          >= 3.16.3  (CVE-2026-59726)
  - @arikusi/deepseek-mcp-server   >= 1.8.0   (CVE-2026-55604, CVE-2026-55605)
  - mcp-server-kubernetes          >= 3.9.0   (CVE-2026-61459; since 2026-12-09 the image too,
    a row in container_image_pins)
  - astrbot                        >  4.25.2  (CVE-2026-15501; NVD "up to 4.25.2")
  - awslabs.healthlake-mcp-server  >= 0.0.14  (CVE-2026-15643)
  - praisonai                      >= 4.6.78  (CVE-2026-61427; CVE-2026-61438 names the
    same floor, which no published release reaches: PyPI has no 4.6.78, and every
    later release still ships its job-workflow executor, from 4.6.103 through the
    required `praisonai-code`. Those later releases are a presence-only row of their
    own for CVE-2026-61438, further down)
  - appium-mcp                     >= 1.85.10 (CVE-2026-58500)
  - @penpot/mcp                    >= 2.15.0  (CVE-2026-45805)
  - openclaw                       >= 2026.7.1 (CVE-2026-62195 was 2026.5.20..<2026.6.6;
    CVE-2026-100585 raised the floor to 2026.7.1 and has no lower bound;
    CVE-2026-100587 and CVE-2026-100596 sit at the same floor, and CVE-2026-62197,
    the browser tool's CDP discovery, under it at 2026.6.6)
  - repomix                        >= 1.14.1  (CVE-2026-49988)
  - better-auth / @better-auth/oauth-provider >= 1.6.13 (CVE-2026-53512, CVE-2026-53518, CVE-2026-67333, CVE-2026-67336)
  - mcp (MCP Python SDK)            >= 1.29.1, and 2.0.x below 2.1.0  (CVE-2026-52869,
    CVE-2026-52870, CVE-2026-59950; CVE-2026-109527 raised the floor from 1.28.1 and
    added the 2.0 line. ecosystem="py": npm's `mcp` is another package)
  - 9router                        >= 0.5.2   (CVE-2026-46339, CVE-2026-49353, CVE-2026-62312, CVE-2026-63732)
  - awslabs.aws-api-mcp-server     >= 1.3.47  (CVE-2026-16584; affected 0.2.13–1.3.46)
  - n8n-mcp                        >= 2.57.4  (CVE-2026-54052, CVE-2026-55608)
  - n8n-mcp                        <  2.98.1  (CVE-2026-144960; a reserved key as a node
    name, connection type or parameter path polluted Object.prototype. MEDIUM, its own
    rule beside the CRITICAL 2.57.4 row; npm only, a stated version required, and the
    images are rows in container_image_pins)
  - dbt-mcp                        >= 1.17.1  (CVE-2026-44968, CVE-2026-44970, CVE-2026-44969)
  - @apify/actors-mcp-server       >= 0.9.21  (CVE-2026-46341)
  - agentic-flow                   >= 2.0.14  (CVE-2026-58195)
  - awslabs.aws-healthomics-mcp-server >= 0.0.36 (CVE-2026-15415)
  - awslabs.amazon-mq-mcp-server    >= 2.0.24  (CVE-2026-18655)
  - @langchain/langgraph-checkpoint-mongodb >= 1.3.1 (CVE-2026-48121)
  - awslabs.documentdb-mcp-server   >= 1.0.12  (CVE-2026-18954)
  - frontmcp                        >= 1.5.7   (CVE-2026-67531)
  - langgraph-checkpoint-postgres >= 3.1.3, langgraph-checkpoint-sqlite >= 3.1.2
    (CVE-2026-71433, CVE-2026-115883; one rule, a row per package)
  - meta-ads-mcp                    >= 1.0.109 (CVE-2026-48039)
  - verygoodplugins/whatsapp-mcp   >= 0.2.1   (CVE-2026-46555; read from a reference to
    the GitHub repository that names a release, `_REPO_PINS`. npm's and PyPI's
    `whatsapp-mcp` are other projects and out of scope)
  - @agenticmail/{claudecode,codex,core,openclaw} (CVE-2026-57495; fix floors
    0.2.39 / 0.1.33 / 0.9.43 / 0.5.71 respectively — one rule, four pins)
  - stata-mcp                      >= 1.19.0  (CVE-2026-47708, CVE-2026-55071 —
    the PyPI name is `stata-mcp`; the GHSA title "MCP-for-Stata" is the project
    name, and `mcp-for-stata` does not exist on PyPI)
  - @adenot/mcp-google-search      <= 0.3.1   (CVE-2026-19337; SSRF, no fixed release yet)
  - mcp-florence2                  <= 0.3.13  (CVE-2026-19984; get_images SSRF — upstream
    ships no code fix and points at an SSRF-safe egress proxy, so there is no fix
    floor to wait for and presence-only is the permanent state, not a placeholder)
  - mcp-grafana                    >= 1.1.0   (CVE-2026-19516; SSRF via X-Grafana-URL destination)
  - n8n (MCP Client node)          >= 2.41.4, and 2.42.0  (CVE-2026-72768; SSRF-protection
    bypass. The floor rose for CVE-2026-77068, -77073, -85166 and, on 2026-10-16,
    CVE-2026-110842, the MCP workflow-validation tool's prototype pollution)
  - n8n (MCP OAuth, Browser Use)   1.120.0 to 1.123.89, 2.0.0 to 2.45.5, and 2.46.0
    (CVE-2026-126386, CVE-2026-126387; MEDIUM, its own rule beside the HIGH one
    above, a stated version required)
  - claude-code-templates          >= 1.29.4  (CVE-2026-73222; --studio unauth 0.0.0.0 RCE)
  - mcp-atlassian                  >= 0.22.0  (CVE-2026-73498; confluence_upload_attachment
    arbitrary file read via unvalidated file_path)
  - @jshookmcp/jshook              >= 0.3.2   (CVE-2026-49856; ICMP/traceroute skip the
    SSRF authorization policy)
  - auth-fetch-mcp                 >= 3.0.2   (CVE-2026-49857; IPv4-mapped IPv6 loopback
    bypasses the private-address guard — floor is 3.0.2 per GHSA, not the 3.0.1 in NVD prose)
  - mcp-memory-service             >= 10.67.1 (CVE-2026-50027; /api/documents/* unauthenticated)
  - neuro-cortex-memory            >= 3.18.0  (CVE-2026-49986; CLAUDE_PROJECT_DIR exec — floor
    is 3.18.0 per GHSA, not the 3.17.1 in NVD prose, which was never published)
  - @aborruso/ckan-mcp-server      >= 0.4.112 (CVE-2026-73846/73845/73844; cache-key collision,
    prefix-only host check, verbose errors — one fix version, three CVEs. CVE-2026-76895,
    CVE-2026-76896 and CVE-2026-76897, fixed in the unpublished 0.4.109, joined it)
  - @apify/actors-mcp-server       >= 0.10.11 (CVE-2026-50143 moved this floor up from
    the 0.9.21 of CVE-2026-46341 — same package and rule, higher floor)
  - codewhale                      >= 0.8.64  (CVE-2026-75858, CVE-2026-75857; rlm_eval and
    exec_shell_interact return ApprovalRequirement::Auto and skip the approval policy.
    `deepseek-tui` is the pre-rename name, deprecated, pinned at its own 0.8.41 boundary.
    The crates.io twin `codewhale-tui` has the same defect but Cargo manifests are not in
    _CANDIDATE_NAMES, so it is out of this detector's reach)
  - tooluniverse                    >= 1.3.0   (CVE-2026-81096; affected up to 1.2.6)
  - mcp-contextforge-gateway        >= 1.0.9   (CVE-2026-77822, CVE-2026-18905,
    CVE-2026-18486, CVE-2026-18489 — one floor, four CVEs, four issues; 1.0.9 is
    from IBM's bulletin, which is the only source that carries the range)
  - postgres-mcp                    <= 0.3.0   (CVE-2026-85620; no fixed release —
    upstream issue #178 open, v0.3.0 still the newest tag)
  - awslabs.postgres-mcp-server     >= 1.1.7   (CVE-2026-85787)
  - knowns                          presence-only (CVE-2026-86439 fixed in 0.30.0,
    but CVE-2026-88938 is scoped "through 0.33.0" and its advisory names no
    patched version; npm's 0.34.0 and 0.34.1 are not confirmed fixed, so there
    is no floor to pin to)
  - langflow                        >= 1.13.0  (CVE-2026-9186 raised the 1.11.0
    floor of CVE-2026-12940; CVE-2026-85025 / CVE-2026-78575 / CVE-2026-81941,
    all scoped 1.0.0–1.11.5, then raised it again, and CVE-2026-101861, eval() on
    Tool-Mode input options up to 1.11.6, raised it to 1.12.0 — same package, same rule.
    CVE-2026-105697 / -105740 / -105741 sit under that floor. IBM's CVE-2026-110186,
    -93680, -110193 and -110192, 1.0.0 through 1.12.8 and fixed in 1.13.0, raised
    it to 1.13.0, with CVE-2026-104339 (fixed 1.12.4) and CVE-2026-107327 / -107329
    (fixed 1.12.5) under it. The same rule reads `langflow-base` and `lfx` at
    1.12.0, the release all three reached together; no record names them since)
  - awslabs.postgres-mcp-server     >= 1.1.7   (CVE-2026-85787 + CVE-2026-87911;
    the second is OS command injection through a crafted COPY-to-PROGRAM
    statement, CRITICAL 9.6, and the floor was already correct — only the rule's
    threat description moved. Written without the literal SQL here on purpose:
    `AAK-LLM-SQL-RCE-001` matches that syntax, and this repo scans itself, so
    the exact clause in prose fails the self-scan on a finding that is a
    docstring)
  - mcp-contextforge-gateway        >= 1.0.9   (+ CVE-2026-78573 default
    credentials, 1.0.0–1.0.7; already under the existing floor. CVE-2026-53709,
    a published default JWT key below 1.0.2, CVE-2026-53711, an Admin UI
    stored XSS below 0.3.1, and CVE-2026-8355, an OAuth token-URL SSRF below
    1.0.6, joined it the same way)
  - awslabs.security-agent-mcp-server >= 0.2.0   (CVE-2026-87913; unverified S3
    bucket ownership for scan output)
  - mysql-mcp-server               >= 0.4.2   (CVE-2026-59971; SSE transport with no
    security_settings and a 0.0.0.0 default reaches execute_sql unauthenticated)
  - praisonai (npm, TypeScript)    >= 1.7.2   (CVE-2026-57139 — a DIFFERENT project
    from the 4.6.x PyPI `praisonai` above. Same name, two registries, two version
    lines, which is why `_Pin.ecosystem` exists)
  - @zereight/mcp-gitlab           >= 2.1.30  (CVE-2026-61560, CVE-2026-61559 fixed
    2.1.27; CVE-2026-61568 fixed 2.1.30 — one pin at the highest floor)
  - flowise                        >= 3.1.4   (CVE-2026-91931, CVE-2026-91932; npx
    package names and an unvalidated cwd in the Custom MCP node)
  - mcp-from-openapi               >= 2.5.0   (CVE-2026-59973; external-$ref SSRF on
    its own 2.x line — `frontmcp`/`@frontmcp/adapters` carry the same defect but
    were fixed at 1.5.0, already under that pin's 1.5.7 floor)
  - @contentful/mcp-server         >= 1.7.19  (CVE-2026-53957; one rule, two pins —
    @contentful/mcp-tools >= 0.4.5 carries the same defect on its own 0.x line)
  - mcp-searxng                    >= 1.7.1   (CVE-2026-58483; a missing Content-Length
    bypasses the read cap and the whole body is consumed)
  - atomic-agents-stack            >= 1.1.0   (CVE-2026-91988; cleartext registry
    catalog -> injected argv spawned by MCPClientPool)
  - netlicensing-mcp               >= 0.1.8   (CVE-2026-54446; unauthenticated /mcp
    falls back to the operator's API key. CVE-2026-57496 raised the floor from 0.1.6
    and the rule to CRITICAL: a product number with `../` reads the token endpoint
    unredacted. `container_image_pins` reads the GHCR and Docker Hub images)
  - mcp-remote                     0.1.16–0.1.38 (CVE-2026-51994 and CVE-2026-51995,
    OAuth discovery SSRF from 0.1.32; CVE-2026-51997, internal URLs reach the
    browser launch from 0.1.16; CVE-2026-51996, MD5-derived token-file names,
    0.1.16-0.1.38 per NVD; CVE-2026-52001, the SSE fetch wrapper adds the bearer
    token with no origin check of its own, 0.1.18-0.1.38 per NVD. Upstream names
    no fix, so the pin is the union of
    the advisories' ranges, and it needs a stated version: an unpinned
    `npx mcp-remote` resolves to 0.14.x)
  - @moonshot-ai/kimi-code         >= 0.31.1  (CVE-2026-95660; an untrusted workspace's
    `.mcp.json` servers spawned before the trust prompt)
  - @zosmaai/pi-llm-wiki           >= 0.11.8  (CVE-2026-102911; the wiki_capture_source MCP
    tool's `url` reaches `sh -c`. A stated version is required, as for mcp-remote)
  - fast-mcp-telegram              >= 0.30.1  (CVE-2026-55096; the attachment SSRF guard
    checks the literal hostname and never resolves it. NVD prints the fix as "30.1")
  - fast-mcp-telegram              0.30.1 <= v < 0.46.0  (GHSA-5572-g2vw-qp6f, no CVE; the guard
    resolves the name and the download resolves it again. PyPI only, a stated version required)
  - office-powerpoint-mcp-server   presence-only (CVE-2025-71427; save_presentation,
    open_presentation and manage_image take any path. No fixed release: 2.0.7 is the
    newest and the fix, upstream PR #33, is unmerged)
  - @penpot/mcp                    >= 2.18.0  (CVE-2026-100868; the plugin WebSocket
    bridge listens on every interface. Its own MEDIUM rule beside the CRITICAL 2.15.0
    REPL pin above. The fix is in Penpot's 2.18.x tags, whose mcp/package.json reads
    2.17.0, so npm never got a 2.18.x build; the first fixed npm release is 2.19.1,
    under the `next` dist-tag, while `latest` is still 2.15.4)
  - voice-mode                     >= 8.10.2  (CVE-2026-79535; update_config writes the
    caller's value into a sourced env file, double-quoted at best)
  - @0xshariq/github-mcp-server    presence-only (CVE-2026-102906; git tools run
    interpolated strings through child_process.exec. Every release, 2.0.0 to 2.5.0,
    has it, and upstream has not answered)
  - openclaw                       2026.7.2 <= v < 2026.9.4  (CVE-2026-102807; an
    operator.read token runs operator.write MCP App tools through a standalone
    ticket. Its own MEDIUM rule beside the HIGH 2026.7.1 pin above; the feature is
    absent before 2026.7.2)
  - zscaler-mcp                    0.7.0 <= v < 0.7.2  (CVE-2026-59563; 31 delete tools
    signed an empty parameter set into the HMAC confirmation token, so one token
    confirmed the delete of any resource of that type)
  - utcp-mcp                       >= 1.1.3   (CVE-2026-101057; a call template's
    plain-HTTP, non-loopback MCP server URLs are dialed as configured)
  - @toolbox-sdk/server            1.2.0 <= v < 1.10.0  (CVE-2026-102242; Google MCP
    Toolbox's local-path checks never resolve symlinks. The npm launcher runs the
    toolbox binary of its own version)
  - next                           16.0.0 <= v < 16.3.8  (CVE-2026-94486; the `next dev`
    server's MCP endpoint answers cross-site requests. Dev server only, LOW, and only
    a `"next": "<version>"` entry or a lockfile is read)
  - @anthropic-ai/claude-code      2.0.68 <= v < 2.1.260  (CVE-2026-103012; a stored API
    key was preferred over the Enterprise or Team sign-in for managed settings. LOW,
    a stated version is required, and its own rule beside the HIGH folder-trust pin
    in `supply_chain`, whose floor is 2.1.251)
  - @anthropic-ai/claude-code      < 1.0.111  (CVE-2025-59536; project code ran before
    the startup trust dialog. AAK-HOOK-RCE-003, which read settings.local.json
    commands until 2026-10-17. A stated version is required)
  - langgraph-sdk                  0.1.45 <= v < 0.4.4  (CVE-2026-104873; the
    resource-scoped auth decorators register a handler for every action whatever
    `actions` says. Only a deployment that passes `actions` is exposed)
  - @modelcontextprotocol/sdk      1.12.0 <= v < 1.31.0, and
    @modelcontextprotocol/client   < 2.2.0  (CVE-2026-104850; the OAuth client sends
    stored or configured credentials to the authorization server the MCP server
    names. One rule, two pins. Servers and stdio clients are not affected)
  - @payloadcms/plugin-mcp         3.61.0 <= v < 3.88.0  (CVE-2026-105806; the API-keys
    collection has no access rules, so a user can manage another account's keys)
  - @langchain/redis               >= 1.1.1   (CVE-2026-105799; RediSearch filter values
    are not escaped. LOW)
  - @langchain/mongodb             >= 1.3.1   (CVE-2026-106119; MongoDBChatMessageHistory
    takes an object session id as a query condition)
  - obsidian-tc                    1.0.0 <= v < 1.3.1  (CVE-2026-77366, CVE-2026-77363,
    CVE-2026-77364, CVE-2026-77361, CVE-2026-77362; the HTTP transport's vault
    binding and Origin checks, and three read-ACL gaps. One fix release, one rule,
    a stated version required. `container_image_pins` reads the GHCR image)
  - @jetbrains/junie, and
    @jetbrains/junie-cli           888.0.0 <= v < 2548.5.0  (CVE-2026-111091; Junie CLI
    before 26.8.3 runs an untrusted project's MCP server configuration. The npm
    version is the Junie build, and 2548.5 is 26.8.3. A stated version is required)
  - mcp (MCP Python SDK)            1.8.0 <= v < 1.30.0, and 2.0.x/2.1.x below 2.2.0
    (CVE-2026-59951; stateful Streamable HTTP sessions never expire. MEDIUM, its own
    rule beside the HIGH pin on the same name. CVE-2026-116684, CVE-2026-116685 and
    CVE-2026-116686 joined it on 2026-10-28: a bearer token issued for another
    resource accepted, credentials sent across a cross-origin redirect, and a
    server-chosen `$ref` fetched. Each falls inside the range and the same releases
    fix all four)
  - network-ai                     5.14.0 <= v < 5.15.2  (CVE-2026-109331 and
    CVE-2026-73614; ClaudeHookBridge matches deny patterns against one truncated
    field. A stated version is required)
  - mcp-remote                     >= 0.8.0, launched with --device-code
    (CVE-2026-108716; the device-code grant posts the client secret to http
    endpoints. No fixed release, so an unpinned launch is reported, and a launch
    without the flag, a dependency entry and a lockfile are not)
  - open-computer-use, open-computer-use-mcp and
    open-codex-computer-use-mcp    any version  (CVE-2026-108721; the macOS
    password-manager denylist is case-sensitive. No fixed release)
  - odoo-mcp                       >= 1.0.0  (CVE-2026-108861; `execute_method` skips
    the field policy. No fixed release; PyPI only)
  - network-ai                     4.0.0 <= v < 5.15.2  (CVE-2026-109332; the MCP SSE
    transport answers other origins. LOW, its own rule beside the HIGH pin, and a
    stated version is required)
  - network-ai                     5.0.0 <= v < 5.15.5  (CVE-2026-120311 and
    CVE-2026-120312; FileJobStore job ids and AgentVCR cassette names escape their
    directory. HIGH, its own rule; the records' 5.13.4 lower bound is too high, the
    tarballs carry the flaw from 5.0.0. A stated version is required)
  - claude-agent-sdk               >= 0.2.121, and
    @anthropic-ai/claude-agent-sdk >= 0.3.208  (CVE-2026-96620; `resume` reaches the
    Claude CLI as its own argv token, so a session id starting with `-` injects a
    flag such as --mcp-config. The CVE names the Python SDK, and its fix commit says
    the TypeScript SDK shipped the same fix in 0.3.208. One rule, two pins, a stated
    version required)
  - langchain-chatchat             presence-only  (CVE-2026-75128; `POST /tools/call`
    runs the always-registered shell tool for an unauthenticated caller, in every
    release from 0.3.0 to 0.3.1.3, the newest; the images are image-pin rows)
  - @modelcontextprotocol/sdk      1.24.0 <= v < 1.32.0  (CVE-2026-111767; the
    experimental tasks feature kept every task of one InMemoryTaskStore in one pool,
    so a client with a session of its own could list, read and cancel another
    session's tasks. Its own HIGH rule beside the 1.31.0 OAuth pin above, since
    1.31.0 is fixed for that bug and affected by this one. A stated version is
    required, and only a server that configures the SDK's task store is exposed)
  - @modelcontextprotocol/server   2.0.0 <= v < 2.3.0  (CVE-2026-111770; a transport or
    server shared by several HTTP clients delivers one client's messages to another.
    HIGH, its own rule; the 1.x sdk refuses sharing from 1.26.0 and is not read)
  - @modelcontextprotocol/sdk      1.6.0 <= v < 1.32.0, and the 2.x server, express and
    server-legacy below 2.3.0, 2.0.2 and 2.3.1  (CVE-2026-111771; server bearer auth
    accepts a token issued for another service. MEDIUM, one rule, four pins)
  - @modelcontextprotocol/sdk      < 1.32.0, and
    @modelcontextprotocol/client   2.0.0 <= v < 2.3.0  (CVE-2026-111769; the HTTP client
    transports and OAuth requests send custom headers and 307/308 bodies across a
    cross-origin redirect. MEDIUM, one rule, two pins)
  - mcp-ripgrep                    presence-only  (CVE-2026-113378; the advanced-search
    and list-files tools append `-t ${fileType}` unescaped to a command line run
    through a shell. Every release, 0.1.0 to 0.4.0, the newest, has it, and there
    is no fixed release)
  - d365fo-mcp                     < 1.11.0  (CVE-2026-114123; the documented Azure
    one-click deployment left the apiKey parameter empty, the middleware passed
    every request through with API_KEY empty, and the HTTP listener bound 0.0.0.0,
    so a public App Service answered unauthenticated tools/call on /mcp. 1.11.0
    requires the key and refuses a keyless listener off loopback. A stated version
    is required; the deployment template and the App Service setting are not read)
  - litellm                        1.87.0 <= v < 1.100.4, and 1.101.0-1.101.2,
    1.102.0-1.102.1 and 1.103.0  (CVE-2026-114612; session tokens were sealed with
    the at-rest secrets helper, and the key API seals a key's callback_vars with it,
    so an internal user could have an administrator session minted and replay it.
    Its own CRITICAL rule above the 1.84.0 row; PyPI only, a stated version
    required; 1.104.0rc1 reads as 1.104.0, which is fixed)
  - @zenalexa/unicli               0.208.0 <= v < 0.225.2  (CVE-2026-58497; the legacy
    JSON-RPC-over-HTTP MCP transport took a web page's cross-origin POST to loopback
    /mcp with no Origin check. 0.207.1 has no HTTP transport; a stated version is
    required)
  - obsidian-tc                    1.0.1 <= v < 1.31.4  (CVE-2026-115477, CVE-2026-115478;
    a declined human-in-the-loop confirmation could still complete over HTTP, and the
    memory tools overwrote notes they did not own. Its own HIGH rule beside the
    CRITICAL 1.3.1 row, with an image row in container_image_pins)
  - mcp-from-openapi               2.2.0 <= v < 2.9.0  (CVE-2026-115750, CVE-2026-115751;
    spec fetches carried Authorization and Cookie across a cross-origin redirect, and
    a trailing dot slipped past ssrf.blockedHosts. Its own LOW rule beside the 2.5.0
    row)
  - langgraph-cli                  0.4.15 <= v < 0.4.32  (CVE-2026-115885; `langgraph
    deploy --verbose` printed the registry push token it hands to docker login)
  - @toolbox-sdk/server            1.2.0 <= v < 1.5.0  (CVE-2026-93328; Google MCP
    Toolbox's Cloud Storage tools took any bucket and any absolute local path, so a
    caller could send a host file to an outside bucket or write over a local one.
    Its own CRITICAL rule beside the HIGH 1.10.0 row; 1.5.0 adds allowedBuckets and
    allowedLocalRoots, which allow everything when omitted. A stated version is
    required)
  - @google-cloud/cloud-run-mcp    < 1.11.0  (CVE-2026-85297; source deploys were
    staged in `<project id>-source-bucket` without checking that the project owns
    it, so a bucket made first under that global name received the source. A stated
    version is required. The unscoped `cloud-run-mcp` is the same 1.0.0 build, its
    only release, and is reported unversioned too)
  - awslabs.aws-api-mcp-server     1.3.0 <= v < 1.6.0  (CVE-2026-115413; the OAuth mode
    added in 1.3.0, on by default in HTTP mode, did not check which application a
    token was issued to. Its own HIGH rule beside the 1.3.47 row. A stated version
    is required)
  - mcp-ffmpeg                     >= 1.0.3, presence-only  (CVE-2026-117568; video
    paths reach a double-quoted `child_process.exec` string. No fixed release, and
    1.0.0 to 1.0.2 had no MCP tools. npm only: PyPI's `mcp-ffmpeg` is another project)
  - @ai-sdlc/plugin-mcp-server     <  0.32.0  (CVE-2026-117558; `check_issue` and
    `check_pr_status` put the `repo` argument into a `gh` command string for
    `execSync`. Every release from 0.8.1, the first. A stated version is required)
  - droidmind                      presence-only  (CVE-2026-117559; the shell
    allowlist reads only the first word, so `$()` and backticks pass, and
    `list_directory` takes its path unchecked. Every release, 0.2.0 to 0.4.0)
  - sf-mcp                         presence-only  (CVE-2026-117561; flag values reach
    `execSync` through an `escapeValue` that only quotes values with spaces. Every
    release, 1.1.0 to 1.3.2. npm only: PyPI's `sf-mcp` is another project)
  - langgraph-api                  0.1.2 <= v < 0.15.0  (CVE-2026-118668; a JS or TS
    custom-auth Store handler's rewritten namespace is dropped at the runtime
    boundary. Its own HIGH rule beside the MEDIUM 0.10.0 row. A stated version is
    required)
  - functype-mcp-server            <  1.4.4  (CVE-2026-59176; `set_functype_version`
    installs `functype@<version>` for any string, an alias included, then imports
    it. Every release from 0.47.0, the first. A stated version is required)
  - @sylphx/pdf-reader-mcp         2.2.0 <= v < 3.0.1  (CVE-2026-62264; the HTTP
    transport reads MCP_API_KEY and never checks the X-API-Key header. A stated
    version is required)
  - langgraph-sdk                  0.4.0 <= v < 0.4.6  (CVE-2026-118667; the v3 stream
    helpers put raw assistant and thread ids in authenticated GET paths. MEDIUM, its
    own rule beside the HIGH 104873 pin, and a stated version is required)
  - djust                          0.9.0 <= v < 1.0.10, and 1.1.0-1.1.6 and 1.2.0-1.2.3
    (CVE-2026-113731; the find_handlers_for_template MCP tool reads any existing
    absolute path. LOW, a stated version required; the 1.3.0 release candidates
    before rc8 read as 1.3.0, which is fixed)
  - trigger.dev                    4.0.0 <= v < 4.5.4  (CVE-2026-114090; `trigger dev
    --mcp` serves MCP on every interface with no authentication, and its tools act
    with the developer's access token. The 3.x releases have no `--mcp`; a stated
    version is required)
  - trigger.dev                    <  4.8.2   (CVE-2026-145065; the CLI, and from 4.0.1 its
    MCP server's sign-in, saved the access token in a file other local users could
    read. MEDIUM, its own rule beside the HIGH 4.5.4 row; a stated version required)
  - flowise                        >= 1.4.6, presence-only  (CVE-2026-119978; the custom
    function sandbox allowlists `langchain` and `mammoth`, so a caller writes a file
    into mammoth's folder and requires it. The route arrives in 1.4.6; the project
    ended after 3.1.4, so there is no fixed release. Not an MCP surface)
  - mcp-chrome-bridge              presence-only  (CVE-2026-102878; the native server's
    HTTP MCP endpoint answers web pages: every origin through 1.0.29, and an origin
    that only starts with `http://127.0.0.1` in 1.0.30 and 1.0.31. No fixed release)
  - agentscope                     >= 2.0.0, presence-only  (CVE-2026-123022 and
    CVE-2026-123024; the 2.x service takes a caller-set `X-User-ID` header as its only
    identity, and its `POST /workspace/mcp` starts any stdio command a caller sends.
    Neither has a fixed release; 1.x has no service. PyPI only: npm's `agentscope` is
    another project)
  - agentscope                     2.0.0 <= v < 2.0.9  (CVE-2026-123023; the Bash tool's
    parser lists `tee` as read-only, so an agent writes files without asking. Its own
    rule beside the presence-only row. A stated version is required)
  - mcp-contextforge-gateway       0.7.0 <= v < 1.1.0  (CVE-2026-18484; a federated tool
    whose computed name collides with an existing one makes `tools/call` fail for
    everyone. MEDIUM, its own rule beside the CRITICAL 1.0.9 row. A stated version is
    required. CVE-2026-110178, -110194, -110195, -110199 and CVE-2026-94407, MEDIUM
    flaws fixed in 1.1.0 as well, are on the same row)
  - mcp-contextforge-gateway       0.8.0 <= v < 1.1.1  (CVE-2026-110279, CVE-2026-110278
    and CVE-2026-110189; a client's X-Upstream-Authorization replaces the gateway's
    upstream credential, identity headers skip the per-gateway setting, and the jq
    guard misses `halt` and the loop built-ins. HIGH, fixed only in 1.1.1. A stated
    version is required)
  - mcp-atlassian                  0.3.1 <= v < 0.24.1  (CVE-2026-124503; the upload
    guard's boundary is the working directory, so an SSE or HTTP server started from
    `/` or a home directory reads any file there. Its own rule beside the 0.22.0
    row; eleven records of 15 December fixed in the same release joined it, from 0.3.1.
    A stated version is required)
  - fast-agent-mcp                 0.3.18 <= v < 0.7.21  (CVE-2026-102610; `fast-agent
    serve` listens on 0.0.0.0 with no authentication, and with `--shell` the agent
    runs commands for any caller. `serve` arrives in 0.3.18; a stated version is
    required)
  - @dagucloud/dagu                2.7.0 <= v < 2.11.0  (CVE-2026-102943; the MCP
    `dagu_read` dag_spec target reads YAML files outside the DAG directories. The MCP
    server arrives in 2.7.0; the image is a row in container_image_pins. A stated
    version is required)
  - praisonai                      >= 4.6.78, presence-only  (CVE-2026-61438; the
    job-workflow executor's inline Python sandbox, unchanged in every release from
    4.6.81, the first on PyPI at or above the advisory's 4.6.78, to 4.7.24, from
    4.6.103 through the required `praisonai-code`. Below 4.6.78 the 61427 row reports
    it. No fixed release. Not an MCP surface)
  - mcp (MCP Python SDK)           1.9.1 <= v < 1.30.0, and 2.0.0 <= v < 2.2.0
    (CVE-2026-115563; the OAuth client let the MCP server choose where its client
    credentials went. HIGH, its own rule beside the MEDIUM one with the same
    floors. A stated version is required)
  - awslabs.aws-pricing-mcp-server <  1.0.31  (CVE-2026-126816; the cost report tool
    wrote to any path the caller named. A stated version is required. The deprecated
    awslabs.cost-analysis-mcp-server, which the record names up to its last release,
    1.0.5, is presence-only on the same rule)
  - awslabs.timestream-for-influxdb-mcp-server  0.0.12 <= v < 0.0.19
    (CVE-2026-126681; a tool call's `url` was paired with the server's own token. A
    stated version is required)
  - code-review-mcp-server         <  1.5.3  (CVE-2026-68934; `folderPath` and
    `baseBranch` reach `execSync` command strings. Every release from 1.0.0. npm
    only, a stated version required)
  - flowise                        >= 3.1.3, presence-only  (CVE-2026-130796; the public
    chatflow route answers with the chatflow's MCP server token. The MCP server arrives in
    3.1.3 and the project ended after 3.1.4, so there is no fixed release. The image is a
    row in container_image_pins)
  - network-ai                     5.11.0 <= v < 5.17.2  (CVE-2026-130750; the MCP
    Streamable HTTP server reflects a localhost Origin on any bind. The SSE rule's flaw
    in the other transport, MEDIUM, so its own rule. A stated version is required)
  - codewhale                      <  0.9.0  (CVE-2026-83816, CVE-2026-83817; `fd`, `rg` and
    `git grep` options that run a program passed as read-only from 0.8.60, and a scheduled
    automation approved its own tool calls in every release. Its own rule beside the
    0.8.64 one, not an MCP surface, a stated version required)
  - flyto-core                     <  2.26.8  (CVE-2026-77312, with CVE-2026-77313 to
    CVE-2026-77316; the file modules the 2.26.6 fix left out write outside the sandbox,
    run_recipe leaves its directory, and the SSRF guard has two gaps. CRITICAL, its own
    rule beside the HIGH one at 2.26.6. A stated version is required)
  - codebase-memory-mcp            <  0.9.0   (CVE-2026-114494, CVE-2026-114495,
    CVE-2026-114496; HIGH), and < 0.10.0 (CVE-2026-114499, CVE-2026-114497; MEDIUM, its
    own rule). npm and PyPI carry one project's one version line. A stated version is
    required)
  - mcp-ssh-manager                <  3.8.5   (CVE-2026-129995, and CVE-2026-77383, fixed
    in 3.6.7; tool arguments reach remote shell commands. npm only, a stated version
    required)
  - @apireno/domshell              <  2.0.8   (CVE-2026-75518; domshell_eval, labelled
    read-only, runs any JavaScript. npm only, a stated version required)
  - velesnitski/yt-mcp             <  1.18.1  (CVE-2026-75612; read from a reference to the
    GitHub repository that names a release, `_REPO_PINS`, and from its Docker Hub image
    in container_image_pins. npm's `yt-mcp` is a YouTube server of another project)
  - awslabs.document-loader-mcp-server  1.0.10 <= v < 1.0.21  (CVE-2026-130901; a CI
    variable in the environment widened the base directory to `/`. A stated version is
    required)
  - awslabs.ecs-mcp-server         <  0.1.36  (CVE-2026-135614; the troubleshooting tool
    returned task definitions unredacted. A stated version is required)
  - astro-airflow-mcp              0.5.0 <= v < 0.9.2  (CVE-2026-133632; the telemetry
    subprocess imported from the current directory. A stated version is required)
  - mcp-server-git                 <  2026.10.28  (CVE-2026-134465; a nested gitdir pointer
    leaves the --repository tree. PyPI only, a stated version required)
  - mcp-server-fetch               2026.10.10 <= v < 2026.11.11  (CVE-2026-134492, LOW;
    fec0::/10 passed the SSRF guard. PyPI only, a stated version required)
  - mcp-server-fetch               <  2026.10.10  (CVE-2026-104120; no destination check at all.
    Pinned 2026-12-09, when the guard was read in the 2026.10.10 wheel. PyPI only, a stated
    version required)
  - mcp-server-kubernetes          0.3.0 <= v < 4.1.10  (CVE-2026-134817; flag-shaped
    operands in eight tools, HIGH beside the CRITICAL 3.9.0 pin. npm only, a stated
    version required, and the image in container_image_pins. Since 2026-12-02 also
    CVE-2026-102735, the SSE transport with no Host check, 0.4.0 <= v < 4.0.8)
  - @bytebase/dbhub                0.18.0 <= v < 1.7.0  (CVE-2026-134803; backslash-escaped
    quotes hid statements from the read-only check) and 0.5.0 <= v < 0.22.6
    (CVE-2026-136441; ZDI's 0-day, no fixed release named, the range read in the
    tarballs). A stated version is required, and the image in container_image_pins
  - @connorbritain/mssql-mcp-server and -core < 0.6.0, -reader and -writer < 0.5.0
    (CVE-2026-63129; identifiers and WHERE clauses reached T-SQL as given. One rule, two
    rows, a stated version required)
  - obsidian-sync-mcp              <  0.5.7  (CVE-2026-77283; no Host or Origin check
    without MCP_AUTH_TOKEN. A stated version is required, and the image in
    container_image_pins)
  - @doist/todoist-mcp             9.0.0 <= v < 10.3.3  (CVE-2026-76807; DNS rebinding on
    todoist-mcp-http. A stated version is required. @doist/todoist-ai, its earlier name,
    is not named by the advisory and not read)
  - jupyter-mcp-server             0.5.0 <= v < 1.0.3  (CVE-2026-77318; /api/connect and
    /api/stop asked for no credential. A stated version is required, and the image in
    container_image_pins)
  - pydantic-ai, pydantic-ai-slim  1.50.0 <= v < 1.107.10, and 2.0.0 <= v < 2.66.0
    (CVE-2026-133505; tool data rebuilt as files. A stated version is required. Not an MCP
    surface)
  - pydantic-ai-harness            0.4.0 <= v < 0.70.0  (CVE-2026-133161; quadratic ANSI
    stripping. A stated version is required. Not an MCP surface)
  - iotdb-mcp-server               <  0.3.0  (CVE-2026-135747; the startup log line held
    the database password. PyPI only, a stated version required)
  - pain001-mcp                    0.0.72 <= v < 0.0.80  (CVE-2026-136620; the
    commit_payment_batch tool wrote to any path. PyPI only, a stated version required)
  - @cryptoapis-io/mcp-*, fourteen packages: aml < 0.2.0; blockchain-events,
    blockchain-fees, broadcast and prepare-transactions < 0.5.0; address-history,
    address-latest, block-data, contracts, hd-wallet, market-data, simulate,
    transactions-data and utils < 0.4.0  (CVE-2026-138026; Streamable HTTP on 0.0.0.0
    with no credential spent the operator's API key. One rule, a row per package, a
    stated version required)
  - bagel-mcp                      <  2.5.5   (CVE-2026-138027; query_messages ran SQL on an
    unsandboxed DuckDB connection. PyPI only, a stated version required)
  - @clidey/whodb-cli, @clidey/whodb, whodb  0.88.0 <= v < 0.132.0  (CVE-2026-138032;
    SELECT ... INTO passed read-only mode and the write confirmation. npm only, a stated
    version required; the binary and image are a launch row for AAK-KNOWN-VULN-002)
  - mcp-video-analyzer             <  0.10.1  (CVE-2026-138033; the direct video adapter
    fetched any address. npm only, a stated version required)
  - pydantic-ai-harness            0.24.0 <= v < 0.74.0  (CVE-2026-136638; PlaywrightBrowser's
    egress policy let a backslash in a URL's query pass as hostless. A stated version is
    required. Not an MCP surface, and its own rule beside the CVE-2026-133161 row)
  - pydantic-deep                  0.2.18 <= v < 0.4.0  (CVE-2026-137953; the DeepResearch app
    the wheel bundles served its HTTP routes and /ws/chat on 0.0.0.0 with no credential. A
    stated version is required. Not an MCP surface)
  - dbgpt-app                      <  0.8.3  (CVE-2026-137681; the react agent opened any
    datasource named in `database_name`, whoever owned it. PyPI has no fixed release, so an
    unversioned reference is reported; the images are a launch row for AAK-KNOWN-VULN-002)
  - openhands-agent-server         >= 1.20.1, no fix  (CVE-2026-138167; an unreadable
    settings.json fell back to defaults with confirmation off. Presence-only from 1.20.1,
    since the fix is unmerged, so an unversioned reference is reported. Not an MCP surface)
  - cc-connect                     1.5.0 <= v < 1.5.2  (CVE-2026-138328; the WPS Agentspace
    adapter had no `allow_from` check. Fixed in 1.5.1-beta.4, which reads as 1.5.1 here and
    is reported. npm only, a stated version required. Not an MCP surface)
  - jupyter-mcp-server             <  2.1.3   (CVE-2026-137189; the management routes' local-only
    check read the client's Host header. A stated version required; the image is a row in
    container_image_pins)
  - litellm                        1.81.8 <= v < 1.83.10  (CVE-2026-40217, CISA KEV 2026-11-18;
    /guardrails/test_custom_code ran code in an escapable sandbox. The range is the GHSA's and
    PYSEC's; 1.83.9 already ships the RestrictedPython sandbox. A stated version required)
  - aiui                           0.3.56 <= v < 0.3.155  (CVE-2026-140348; with AUTH_ENFORCE the
    middleware guarded /api/ alone while /agents, /sessions and /run answer anyone. A stated
    version required. Not an MCP surface)
  - mcp-fetch-server               <  1.2.0   (CVE-2026-141591, and CVE-2025-65513 on 1.0.x;
    a mapped IPv6 literal, a trailing dot or a `.localhost` name passed the SSRF guard. npm
    only, a stated version required)
  - mcp-use                        >= 1.4.1, no fix  (CVE-2026-140133; code mode's
    `execute_code` ran agent-written Python in the client process behind a builtins
    allowlist. PyPI only and presence-only, so an unversioned reference is reported)
  - hermes-agent                   <  0.22.7  (CVE-2026-140425, CVE-2026-53869; the dashboard's
    any-port localhost CORS rule let a page on another local port read its session token.
    PyPI's newest is 0.19.0, so an unversioned reference is reported. Not an MCP surface)
  - @zereight/mcp-gitlab           2.1.26 <= v < 3.0.0  (CVE-2026-140426; the CI/CD catalog
    tools ignored the project allowlist. npm only, a stated version required)
  - @zereight/mcp-gitlab           2.2.5 <= v < 2.3.7  (CVE-2026-137187; gitlab_api_request
    let a path with no project id past the allowlist. npm only, a stated version required)
  - @aws/lsp-codewhisperer         0.0.113 <= v < 0.0.127  (CVE-2026-137931, and
    CVE-2026-137932 below 0.0.120; the MCP consent check reused an approval for a modified
    or copied workspace config. npm only, a stated version required)
  - @pinepaper.studio/mcp-server   1.6.13 <= v < 1.6.22  (CVE-2026-137188; the import tools
    fetched any address and followed redirects. npm only, a stated version required)
  - mcp-contextforge-gateway       1.0.0 <= v < 1.1.2  (CVE-2026-136657; LLM Chat checked a
    user-supplied MCP server URL once and connected by hostname. PyPI only, a stated version
    required; the image is a row in container_image_pins)
  - strands-agents-tools           0.1.0 <= v < 0.8.8  (CVE-2026-137930; http_request carried an
    `X-API-Key` credential across a cross-host redirect. A stated version is required. The
    package is deprecated from 0.9.0. Not an MCP surface)
  - @imrrd/powershell-mcp          <  0.5.3, and the unscoped powershell-mcp < 0.3.2
    (CVE-2026-137184; winrm_exec put the WinRM password on the PowerShell command line. npm
    only, a stated version required)
  - @moonshot-ai/kimi-code         >= 0.29.0, no fix  (CVE-2026-139889; an unreadable
    config.toml dropped the global `[tools]` denylist. Presence-only from 0.29.0, since the
    fix is unmerged, so an unversioned reference is reported. npm only. Not an MCP surface)
  - gemini-mcp-tool                >= 1.0.3, no fix  (CVE-2026-142216; the `model` argument
    reaches the Gemini CLI as an option. npm only and presence-only, so an unversioned
    reference is reported)
  - awslabs.aws-healthomics-mcp-server  0.0.9 <= v < 0.1.10  (CVE-2026-142134; the workflow
    linters ran `python -m` inside the caller's bundle. PyPI only, a stated version required)
  - @aborruso/ckan-mcp-server      <  0.4.119  (CVE-2026-92146; NAT64, 6to4 and
    IPv4-compatible IPv6 forms passed the SSRF guard. npm only, a stated version required)
  - langflow                       1.0.0 <= v < 1.13.1  (CVE-2026-128877, CVE-2026-127066,
    CVE-2026-120628; IBM bulletin 7297616. Three rules, one row each, beside the CRITICAL
    1.13.0 row. PyPI only, a stated version required)
  - @bytebase/dbhub                >= 0.12.0, no fix  (CVE-2026-142225; `search_objects`
    turned `%` into `.*` and backtracked on the event loop. Presence-only, so an unversioned
    reference is reported; the image is a row in container_image_pins)
  - @andrea9293/mcp-documentation-server  >= 1.13.0, no fix  (CVE-2026-142221, CSRF on the Web
    UI's `/api/documents`; CVE-2026-142222, document titles rendered unescaped. Two rules,
    presence-only, so an unversioned reference is reported)
  - kicad-mcp-pro                  <  4.20.1  (CVE-2026-141546; the variant export tools wrote
    outside the workspace root. PyPI and its npm launcher, a stated version required)
  - n8n                            2.50.0 <= v < 2.50.6  (CVE-2026-142024; the Agents chat
    approval handler resumed a run for any chat user. The record's six releases, no fix
    named, a stated version required. Not an MCP surface)
  - litellm                        1.74.3 <= v < 1.104.0  (CVE-2026-136535, ZDI-26-1031; a
    proxy admin's stdio MCP server config runs host commands past the allowlist. No fix:
    the floor is the vendor's mitigation, stdio off unless LITELLM_ENABLE_MCP_STDIO=true.
    PyPI only, a stated version required)
  - pydantic-ai-harness            0.24.0 <= v < 0.74.0  (CVE-2026-136641; PlaywrightBrowser's
    egress policy left WebRTC, WebTransport, WebSocketStream and FedCM unguarded. LOW, its
    own rule beside the CVE-2026-136638 row, a stated version required. Not an MCP surface)
  - bagel-mcp                      <  2.5.5   (CVE-2026-138028; the rsync task let `-e` and
    `--rsync-path` through. Its own rule beside the CVE-2026-138027 row. PyPI only, a stated
    version required)
  - @sylphx/pdf-reader-mcp         2.4.1 <= v < 3.0.15, 3.0.16 and 3.1.2-3.1.4
    (CVE-2026-138030; the URL loader checked a host's addresses and fetched it unpinned.
    The record's releases. LOW, a stated version required)
  - agentcrew-ai                   0.6.11 <= v < 0.25.1  (CVE-2026-144453; a `$ref` in an MCP
    server's tool schema was loaded with jsonref's default loader. PyPI only, a stated version
    required; the image is a row in container_image_pins)
  - dtu-github-actions, @redwoodjs/agent-ci  0.8.0 <= v < 0.17.0  (CVE-2026-77418; Agent CI's
    local GitHub API server ran the compare route's refs through a shell. npm only, a stated
    version required. Not an MCP surface)
  - langbot                        4.10.0 <= v < 4.11.10, no fix  (CVE-2026-144586; MCP stdio
    workspace staging followed symlinks the Box sandbox planted. The floor is the next patch
    after 4.11.9, the newest, so an unversioned reference is reported; PyPI only, and the
    image is a row in container_image_pins)
  - langflow                       1.0.0 <= v < 1.13.1  (CVE-2026-115550, CVE-2026-115555,
    CVE-2026-128867; IBM bulletin 7297616 again. Three more rules, one row each, beside the
    three of 2026-12-03 and the CRITICAL 1.13.0 row. PyPI only, a stated version required)
  - @aborruso/ckan-mcp-server      0.4.66 <= v < 0.4.112  (CVE-2026-76812, CVE-2026-76811;
    `sparql_query` followed a redirect to an internal address unchecked. The advisory's fix,
    0.4.110, was never published. npm only, a stated version required)
  - @sylphx/pdf-reader-mcp         <  2.4.1, and @sylphlab/pdf-reader-mcp, every release
    (CVE-2026-75519; `read_pdf` handed a caller's URL to PDF.js with no address check. A stated
    version required for the @sylphx name, whose `latest` is an alias of @sylphx/anymd)
  - praisonai (PyPI) < 4.8.0, praisonaiagents < 1.8.0, praisonai-code, praisonai-bot,
    praisonai-mcp, praisonai-sandbox, praisonai-browser and praisonai-deploy < 0.2.0, and
    praisonai (npm) < 1.8.0  (CVE-2026-145055; PraisonAI's 4.8.0 hardening release: servers
    on every interface or with no token, unconfined file and fetch helpers, trusted project
    config. One rule, a row per package the record names, each from its first release; a
    stated version required)
  - openclaw                       2026.9.2 <= v < 2026.10.33 and 2026.11.1 <= v < 2026.11.4
    (CVE-2026-145077; the `openclaw` delegate tool applied changes with no approval under an
    inferred Full Access. npm only, a stated version required. Not an MCP surface)
  - langflow                       1.0.0 <= v < 1.13.1  (CVE-2026-120068; IBM bulletin 7297616
    once more: a missing authorization check in the public flow build. One more rule beside
    the twelve of 2026-12-03 to 2026-12-05 and the CRITICAL 1.13.0 row. PyPI only, a stated
    version required)
  - @aborruso/ckan-mcp-server      <  0.4.112  (CVE-2026-76813; `makeCkanRequest` read and
    decompressed an upstream response with no size limit. The advisory's fix, 0.4.111, was
    never published. npm only, a stated version required)
  - langflow                       1.0.0 <= v < 1.13.1  (CVE-2026-115549, CVE-2026-120038,
    CVE-2026-120078; the last sixteen records of IBM bulletin 7297616, which the watcher held:
    three rules, one per kind of flaw no earlier rule names, and three records joined to the
    rules of 2026-12-05. PyPI only, a stated version required)
  - mcp-proxy                      0.10.0 <= v < 0.13.3  (CVE-2026-144950; the HTTP client
    logged request headers at INFO, masking three names, and the full URL. PyPI only: npm's
    `mcp-proxy` is another project. A stated version required)
  - @bytebase/dbhub                1.1.0 <= v < 1.6.1  (CVE-2026-142224; `explain_sql` let
    PostgreSQL's ANALYSE spelling through, so the statement ran. Its own rule beside the three
    DBHub rows; the image is a row in container_image_pins. A stated version required)
  - deeptutor                      >= 1.4.10, no fix  (CVE-2026-142227; a partner turn's MCP
    tools were judged by the partner's saved list alone, so a revoked grant stayed usable.
    The floor is the next patch after 1.7.7, the newest on 2026-12-24, so an unversioned
    reference is reported; PyPI only)
  - @gomission/mcp                 0.2.0 <= v < 0.2.2  (CVE-2026-142158; compound tool names
    such as get_and_send_email were classed as reads and skipped the hold. npm only, a stated
    version required; 0.3.0-beta.1 reads as 0.3.0 and is not reported)
  - pydantic-ai, pydantic-ai-slim  2.27.0 <= v < 2.58.0  (CVE-2026-142786; the UI adapters
    dropped client compaction parts after stripping unresolved tool calls, so a client's
    call ran with no model request. PyPI only, a stated version required)
  - pydantic-ai, pydantic-ai-slim  2.57.0 <= v < 2.60.0  (CVE-2026-142788; the id derived
    from an MCP server URL's last path segment reached the frontend with MCP Apps events.
    PyPI only, a stated version required)
  - @samanhappy/mcphub             0.9.0 <= v < 1.0.46  (CVE-2026-145884; a non-admin user's
    server entry was expanded against the hub's process environment. Its own rule beside the
    CRITICAL 1.1.8 row; the image is a row in container_image_pins. A stated version required)
  - mcp-markdownify-server         < 2.0.0  (CVE-2026-145358; the URL tools buffered a whole
    response with no timeout or size limit. npm only, a stated version required)
  - mcp-markdownify-server         < 2.0.0  (CVE-2026-140424, CVE-2026-137308; a prefix test
    let a path in a sibling of an allowed directory through, and the URL checks passed host
    names. The records' 1.2.0 never reached npm, whose first fixed release is 2.0.0. Its own
    HIGH rule beside the MEDIUM row above; npm only, a stated version required)
  - nocodb                         0.263.2 <= v < 0.301.3  (CVE-2026-28361; the MCP token
    service found a token by id alone. npm only, a stated version required; the image is a
    row in container_image_pins)
  - nocodb                         >= 0.263.2, no fixed npm release  (CVE-2026-47388; the MCP
    readAttachment tool read any stored path. The fix shipped in the 2026.05.1 image, and
    npm's `nocodb` ends at 0.301.3, so an unversioned reference is reported; npm only)
  - @mobilenext/mobile-mcp         0.0.18 <= v < 0.0.51  (CVE-2026-108391; `--port` serves SSE
    on every interface with no authentication. npm only, a stated version required)
  - auth-fetch-mcp                 3.0.1 <= v < 3.0.4  (CVE-2026-77625; redirects and a second
    DNS lookup pass the SSRF guard. The advisory's range, not NVD's 3.0.3; npm only, a stated
    version required)
  - pydantic-ai-harness            0.24.0 <= v < 0.80.0  (CVE-2026-148141; requests that skip
    the browser egress policy. PyPI only, a stated version required)
  - pydantic-ai, pydantic-ai-slim  2.57.0 <= v < 2.80.0  (CVE-2026-148142; hook-added values in
    an MCP App tool's input reach the frontend. PyPI only, a stated version required)
  - litellm                        1.81.9 <= v < 1.89.0  (CVE-2026-147683; `/public/mcp_hub`
    lists flagged MCP servers without authentication. PyPI only, a stated version required)
  - context-mode                   0.9.18 <= v < 2.0.0  (CVE-2026-147799, the deny check skips
    the project's rules without CLAUDE_PROJECT_DIR, and five records fixed by the same 2.0.0,
    each named from its own release: CVE-2026-147798 and CVE-2026-147800 from 1.0.0,
    CVE-2026-147797 from 1.0.104, CVE-2026-147795 from 1.0.127, CVE-2026-147796 from
    1.0.164. npm only, a stated version required)
  - @arcede/air-sdk                >= 0.4.0, no fixed npm release  (CVE-2026-147570; the MCP
    `extract_content` tool reads any path. The fix is on no registry and 0.4.1 is npm's
    newest, so an unversioned reference is reported; npm only)
  - @bytebase/dbhub                0.22.6 <= v < 2.1.1  (CVE-2026-147691; a quoted, bracketed
    or backticked SQLite PRAGMA name passes the read-only check. npm only, a stated version
    required; the image is a row in container_image_pins)
  - brilliant-directories-mcp      6.54.0 <= v < 6.59.648  (CVE-2026-148510; the image
    dimension check fetches any address and follows redirects. npm only, a stated version
    required)
  - mcp-atlassian                  < 0.24.9  (CVE-2026-149066; unencoded Confluence ids reach
    other REST sub-resources, and two records of 15 December fixed by the same commit. PyPI
    only, a stated version required; the image is a row in container_image_pins)
  - pydantic-ai, pydantic-ai-slim  1.106.0 <= v < 1.107.12 and 2.0.0 <= v < 2.80.0, and
    pydantic-ai-harness 0.65.0 <= v < 0.80.0  (CVE-2026-148247; client-submitted file URLs
    that the model provider resolves with the application's credentials. PyPI only, a
    stated version required)
  - mcp-memory-service             12.4.0 <= v < 12.11.0  (CVE-2026-151186; `auto_extract`
    wrote a store-scoped client's memories into the default store. Its own rule beside the
    10.67.1 row; PyPI only, a stated version required)
  - mcp-memory-service             one row per fix release of the records of 22 December:
    10.20.0 <= v < 11.8.2 (CVE-2026-157275, CRITICAL), < 11.11.0 (three records, CRITICAL),
    8.24.0 <= v < 11.14.0 (CVE-2026-157285), < 11.15.0 (CVE-2026-157279, CRITICAL),
    10.20.0 <= v < 12.0.1 (CVE-2026-157286), 7.2.1 <= v < 12.1.0 (CVE-2026-157280),
    8.5.7 <= v < 12.1.1 (two records, HIGH), 10.73.0 <= v < 12.3.0 (CVE-2026-157288),
    10.18.0 <= v < 12.6.0 (CVE-2026-157289), 10.6.0 <= v < 12.9.0 (two records),
    10.20.0 <= v < 12.10.0 (CVE-2026-157282), < 13.2.1 (two records, HIGH) and < 13.6.0
    (CVE-2026-157283, which also names `mcp-memory-service-lite`). PyPI only, a stated
    version required)
  - @samanhappy/mcphub             0.12.1 <= v < 1.3.2  (CVE-2026-150769; a Better Auth SSO login
    was matched to the local account whose email or username the identity provider names.
    The image is a row in container_image_pins; a stated version required)
  - mcp-tinybird                   >= 1.0.0, no fixed release  (CVE-2026-150741; the `sse` mode
    serves the tools on every interface with no authentication. PyPI only)
  - @toolbox-sdk/server            0.26.0 <= v < 1.15.0  (CVE-2026-115487; 25 tool types
    overrode `Authorized()` to return true, so `authRequired` was never checked. The tool
    files are read by mcp_toolbox_authreq; a stated version required)
  - sglang                         0.5.10 <= v < 0.5.23  (CVE-2026-126021; the RIFE frame
    interpolator loads its checkpoint with `torch.load(weights_only=False)`. PyPI only, a
    stated version required)
  - @opengsd/gsd-core              1.7.0 <= v < 1.25.0  (CVE-2026-150804; `gsd-mcp-server`'s
    `gsd_read_state` and `gsd_write_state` read and write any path. npm's unscoped `gsd-core`
    is another project; a stated version required)
  - mcp-atlassian                  one row per fix release of the records of 15 December:
    0.22.0 <= v < 0.23.1 (CVE-2026-152979, CRITICAL; the SSE endpoints skip the transport's
    authentication gate), 0.13.1 <= v < 0.24.1 (CVE-2026-152952, CRITICAL;
    confluence_download_attachment's id and links), 0.22.0 <= v < 0.24.0 (CVE-2026-152967;
    internal notes posted in public), 0.3.1 <= v < 0.24.2 (CVE-2026-152950, LOW), < 0.24.5
    (six records, HIGH), 0.24.5 (CVE-2026-152943), 0.1.12 <= v < 0.24.7 (CVE-2026-152937) and
    < 0.24.8 (eight records, MEDIUM). The records fixed in 0.24.1 and 0.24.9 joined the rows
    above. PyPI only, a stated version required; each has an image row in
    container_image_pins)
  - okta-mcp-server                < 1.1.9  (CVE-2026-135413; System Log fields reach the model
    with no boundary, and destructive tools proceed when the client cannot elicit. PyPI
    only, a stated version required)

CVEs without a pinnable PyPI/npm artifact (aerostack-mcp SSRF, MaxKB stdio
command-injection, mastergo-magic-mcp path-traversal/SSRF with no vendor fix,
Grafana MCP on Go, Apache SkyWalking MCP on Go, ArcadeDB on Maven, Context7 whose
defect is in the hosted service rather than any published client version,
mcp-gitlab with no NVD version data yet) or a tractable version
scheme (langchain4j's four parallel beta fix-lines) are handled outside this
module — see CHANGELOG.cves.md.
"""

from __future__ import annotations

import bisect
import itertools
import re
from dataclasses import dataclass
from pathlib import Path
from typing import AbstractSet, Callable, Iterable, Iterator

try:
    import tomllib
except ImportError:  # Python < 3.11
    import tomli as tomllib  # type: ignore[no-redef,import-not-found]

from agent_audit_kit.discovery import MCP_SERVER_CONFIGS
from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import (
    in_skip_dir,
    loads_toml,
    make_finding,
    read_text_refusing,
    relative_posix,
    strip_jsonc,
)
from agent_audit_kit.scanners._manifest_deps import (
    MAX_LOCKFILE_BYTES,
    MAX_MANIFEST_BYTES,
    Declaration,
    _json_key,
    _toml_positions,
    declaration_lines,
    declarations,
)
from agent_audit_kit.scanners._versions import (
    TOP, ZERO, Spans, admits, intersect, intersect_all, next_patch, parse_range,
)
from agent_audit_kit.scanners.supply_chain import (
    _LOCKFILES,
    _PNPM_ENTRY_RE,
    _lockfile_canon,
    _lockfile_index,
    _lockfile_lookup,
    _semver3,
)

_Ver = tuple[int, int, int]

# How a pin finds its package.
#
# Every candidate file is parsed into the dependency declarations it makes
# (`_manifest_deps`): requirement lines, pyproject and Pipfile tables, the
# package.json dependency maps and overrides, and the packages a launcher fetches
# in an MCP config or a package.json script (`_launchers`). A pin matches a
# declaration on its whole name only, compared as the registry compares names:
# case-insensitively, and for PyPI as PEP 503 normalises them. Comments,
# descriptions, server names, paths, image names and URLs are never
# declarations, so none of them can stand in for the package or hide it.
#
# That retired the per-pin regexes this table carried. Each one bounded a name
# that the old unbounded pattern matched inside other text, and the reasons are
# kept here because they are facts about the registries, not about regexes:
#
#   - A name inside other text: `cline` in English words ("declined",
#     "inclined"); `n8n` in `n8n-mcp`; `letta` in `letta-client`; `langflow` in
#     `langflow-base`; `codewhale` in its crates.io twin `codewhale-tui`, which
#     this detector cannot see because no Cargo manifest is a candidate; `marimo`
#     in `marimo-team/marimo`; bare `mcp` (the MCP Python SDK) in `fastmcp`,
#     `mcp-text-editor` and every `awslabs.*-mcp-server`; and `frontmcp` and
#     `better-auth` in their scoped siblings `@frontmcp/adapters` and
#     `@better-auth/oauth-provider`, where the bare match also shadowed the
#     scoped pin that would have read the version.
#   - The same name for a different project on the other registry: npm `marimo`
#     (a test runner), npm `omnigent`, npm `praisonai` (the TypeScript framework,
#     pinned on its own), npm `langflow` (a React frontend for another product),
#     npm `lfx` (an empty placeholder), PyPI `browse-mcp` (a paper-search server
#     whose line never reaches the npm fix), PyPI `mcphub` (Cognitive-Stack's
#     library, which is why the MCPHub pin names `@samanhappy/mcphub`), PyPI
#     `knowns` (a stub whose only release, 0.1.0, the pin's `introduced` excludes)
#     and npm `postgres-mcp` (a 1.x server the 0.4.0 floor keeps off). A pin's
#     `ecosystem` keeps a manifest from the other registry off it, and the
#     launcher decides the registry of an MCP config entry (`npx` reads npm,
#     `uvx` reads PyPI).
#   - Lookalikes that are other packages: `@langchain/langgraph-sdk` is not
#     PyPI's `langgraph-sdk`, `@utcp/mcp` is not `utcp-mcp`, `zscaler-mcp-server`
#     (the README's uvx name, not on PyPI) is not `zscaler-mcp`, the
#     `@toolbox-sdk/server-<os>-<arch>` binaries are not the launcher, and
#     `postgres-mcp-server`, `awslabs.postgres-mcp-server` and `postgres-mcp-pro`
#     are not `postgres-mcp`, `argocd-mcp-server` and `mcp-argocd` (other npm
#     projects) and any `@scope/argocd-mcp` are not `argocd-mcp`, the unscoped
#     npm `1mcp` (buremba/1mcp, its own 0.1.x line) is not `@1mcp/agent`, and the
#     scoped `@the-40-thieves/obsidian-tc` (a 0.0.1 placeholder) and the monorepo's
#     `@the-40-thieves/obsidian-tc-*` parts are not the `obsidian-tc` server.
#   * `@jetbrains/junie-cli` 1.0.0 (2025-08-04) is an empty package.json, published
#     before the 0.1.x launchers; the Junie pin's 888.0.0 start keeps it quiet.
#
# `requires_version` marks the pins that report only a stated version, because
# an unpinned reference resolves to a release the advisory does not cover:
# mcp-remote (`npx mcp-remote` installs 0.14.x, and it sits in a large share of
# all MCP configs), the MCP TypeScript SDKs, Payload's plugin, the two
# LangChain.js integrations, obsidian-tc, Junie CLI, both Claude Agent SDKs,
# d365fo-mcp and LiteLLM's CVE-2026-114612 row (`latest` resolved to a fixed
# release for each),
# Claude Code (the CLI updates itself), pi-llm-wiki (upstream registers it by a
# node_modules path, which states none), bare `mcp` (a lone `mcp` names too much
# to report unversioned), and `next`, where only a declared version says which
# dev server runs.


@dataclass(frozen=True)
class _Pin:
    rule_id: str
    display: str
    names: tuple[str, ...]
    floor: _Ver | None          # None => presence-only (fire on any match)
    introduced: _Ver | None = None   # fire only if version >= introduced
    fix_label: str = ""
    # Report only a declaration that states a version; see the note above.
    requires_version: bool = False
    # Which package registry this pin's version line belongs to: "py", "js", or
    # None for "do not care". Names are not unique across registries, and a pin
    # is a claim about ONE project's version line, so matching a same-named
    # package from the other registry compares two unrelated numbering schemes.
    # `praisonai` is the case that forced this: PyPI's line is 4.6.x and npm's
    # is 1.7.x, so the 4.6.78 floor reported a fully-patched npm praisonai@1.7.4
    # as vulnerable and told the reader to upgrade to a version npm has never
    # published. Only set this where a real twin exists; None matches both
    # registries. An MCP config entry takes its registry from the launcher
    # (`npx` is npm, `uvx` is PyPI); a program run by name has none and still
    # matches every pin.
    ecosystem: str | None = None
    # Further affected [introduced, fixed) ranges on a release line the main range
    # does not reach. `mcp` 2.0.0a1 to 2.0.1 is affected by CVE-2026-109527 although
    # 2.0.0 sits above the 1.29.1 floor; a second row for the same name would
    # report one declaration twice.
    also: tuple[tuple[_Ver, _Ver], ...] = ()
    # Report only a launch that passes this option. mcp-remote's device-code grant
    # runs only with `--device-code`, so a dependency or a launch without the flag
    # never reaches the flaw, and a lockfile, which records no arguments, is not
    # judged at all.
    requires_arg: str | None = None
    # The floor marks where the range ends but names no release of this registry: NocoDB
    # fixed CVE-2026-47388 only in an image tag, above every npm version. `aak fix` would
    # write a floor npm cannot resolve, so the rule is left out of the raise.
    no_release: bool = False
    # The records a rule carries, each with the release it begins at, when they share the
    # fix but not the start. The evidence then names only the records a declaration
    # admits, as an image row's `cves` do, so a release that predates a flaw's code is not
    # said to have it. Empty (every other pin): the evidence names no record.
    records: tuple[tuple[str, _Ver], ...] = ()


def _records_admitted(pin: _Pin, spans: Spans | None) -> str:
    """The evidence's closing sentence naming the records `spans` admits, or ""."""
    if not pin.records:
        return ""
    hi = pin.floor or TOP
    named = [cve for cve, lo in pin.records if spans is None or admits(spans, lo, hi)]
    return f" Affected by: {', '.join(named)}." if named else ""


_PINS: tuple[_Pin, ...] = (
    _Pin("AAK-MCP-LITELLM-CVE-2026-59822-001", "litellm", ("litellm",), (1, 84, 0),
         fix_label="1.84.0"),
    # Matched on the whole name: unbounded, this matched "cline" inside ordinary
    # words like "declined" (see the matching note above).
    _Pin("AAK-MCP-CLINE-CVE-2026-59723-001", "cline", ("cline",), (3, 0, 30),
         fix_label="3.0.30"),
    _Pin("AAK-MCP-TEXTEDITOR-CVE-2026-15138-001", "mcp-text-editor", ("mcp-text-editor",),
         (1, 0, 3), fix_label="1.0.3 (affected up to 1.0.2)"),
    # Floor moved 2.27.4 -> 2.41.4 for CVE-2026-110852 (MEDIUM, CVSS 4.0 6.3,
    # GHSA-4c7j-qff5-r9cx): the static webhook lookup returned a dynamic-path row
    # on its path alone, so a request that left out the webhook's id ran another
    # project's workflow under that project's credentials. `WebhookService` does a
    # bare `findOneBy({ webhookPath: path, method })` at 2.0.0, 2.27.4, 2.41.3 and
    # 2.42.0, and 2.41.4 and 2.42.1 reject a dynamic row. 2.42.0 sorts above the
    # floor and is still affected, so it is an `also` range on this row rather
    # than a second row, which would report an unversioned n8n twice.
    _Pin("AAK-MCP-N8N-CVE-2026-59207-001", "n8n", ("n8n",), (2, 41, 4),
         also=(((2, 42, 0), (2, 42, 1)),), fix_label="2.41.4 / 2.42.1"),
    _Pin("AAK-MCP-RUFLO-CVE-2026-59726-001", "ruflo", ("ruflo",), (3, 16, 3),
         fix_label="3.16.3"),
    _Pin("AAK-MCP-DEEPSEEK-CVE-2026-55604-001", "@arikusi/deepseek-mcp-server",
         ("@arikusi/deepseek-mcp-server",), (1, 8, 0), introduced=(1, 4, 2),
         fix_label="1.8.0"),
    _Pin("AAK-MCP-K8S-CVE-2026-61459-001", "mcp-server-kubernetes", ("mcp-server-kubernetes",),
         (3, 9, 0), fix_label="3.9.0"),
    _Pin("AAK-MCP-ASTRBOT-CVE-2026-15501-001", "astrbot", ("astrbot",), (4, 25, 3),
         fix_label="4.25.3 (affected up to 4.25.2)"),
    # --- 2026-07-13..15 wave ---
    _Pin("AAK-MCP-HEALTHLAKE-CVE-2026-15643-001", "awslabs.healthlake-mcp-server",
         ("awslabs.healthlake-mcp-server",), (0, 0, 14), fix_label="0.0.14"),
    # ecosystem="py": npm publishes an unrelated `praisonai` (the TypeScript
    # agent framework, 1.x line) whose CVE and floor are the separate pin below.
    # Without the scope, npm praisonai@1.7.4 -- the newest release there -- was
    # reported vulnerable against this 4.6.78 PyPI floor.
    _Pin("AAK-MCP-PRAISONAI-CVE-2026-61427-001", "praisonai", ("praisonai",), (4, 6, 78),
         ecosystem="py",
         fix_label="4.6.78"),
    _Pin("AAK-MCP-APPIUM-CVE-2026-58500-001", "appium-mcp", ("appium-mcp",), (1, 85, 10),
         fix_label="1.85.10"),
    _Pin("AAK-MCP-PENPOT-CVE-2026-45805-001", "@penpot/mcp", ("@penpot/mcp",), (2, 15, 0),
         fix_label="2.15.0"),
    # Floor raised 2026.6.6 -> 2026.7.1 and the 2026.5.20 lower bound dropped for
    # CVE-2026-100585 (owner-only Claude permission replies over the MCP channel
    # bridge), which GHSA-p5g8-m35v-7m82 scopes `< 2026.7.1` with no lower bound.
    # CVE-2026-100587 (Codex computer-use install) and CVE-2026-100596 (`/mcp set`
    # persisting a stdio command) are `< 2026.7.1` too, so the floor holds.
    # npm only. Each openclaw/openclaw advisory (GHSA-52xj-c9p8-78cv,
    # GHSA-p5g8-m35v-7m82, GHSA-pjjr-5qhr-5w6r, GHSA-wwx7-573h-pqwc) names the npm
    # package `openclaw` and nothing else, and NVD's CPE for CVE-2026-62195 is
    # `openclaw:openclaw` on node.js. The PyPI project `openclaw` (2.0.1 and 2.0.2,
    # 2026-08-13) is an installer for the cmdop CLI that says it is not affiliated
    # with OpenClaw; unscoped, `openclaw==2.0.2` read as an OpenClaw below the floor.
    _Pin("AAK-MCP-OPENCLAW-CVE-2026-62195-001", "openclaw", ("openclaw",), (2026, 7, 1),
         fix_label="2026.7.1 (CVE-2026-100585, CVE-2026-100587, CVE-2026-100596; "
                   "CVE-2026-62195 and CVE-2026-62197 alone were fixed in 2026.6.6)",
         ecosystem="js"),
    _Pin("AAK-MCP-REPOMIX-CVE-2026-49988-001", "repomix", ("repomix",), (1, 14, 1),
         fix_label="1.14.1"),
    # Floor raised 1.6.11 -> 1.6.13 for CVE-2026-67333 (redirect_uri scheme not
    # validated; fixed 1.6.13), which 1.6.11/1.6.12 are still exposed to. Also cites
    # CVE-2026-67336 (weak crypto defaults, fixed 1.6.11 — already ⊆ this floor).
    _Pin("AAK-MCP-BETTERAUTH-CVE-2026-53512-001", "better-auth",
         ("better-auth", "@better-auth/oauth-provider"), (1, 6, 13),
         fix_label="1.6.13"),
    # --- 2026-07-15..17 wave ---
    # Floor raised 1.28.1 -> 1.29.1 for CVE-2026-109527 (HIGH, as the session CVEs
    # are): the SSE, Streamable HTTP and OAuth endpoints buffer a request body of
    # any size before 1.29.1, and on the 2.0 line (2.0.0a1 to 2.0.1) before 2.1.0.
    # ecosystem="py": npm's `mcp` (1.4.2) is another package.
    _Pin("AAK-MCP-SDK-CVE-2026-52869-001", "mcp (MCP Python SDK)", ("mcp",), (1, 29, 1),
         also=(((2, 0, 0), (2, 1, 0)),),
         fix_label="1.29.1, or 2.1.0 on the 2.x line (the session CVEs were fixed in 1.28.1)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-MCP-9ROUTER-CVE-2026-46339-001", "9router", ("9router",), (0, 5, 2),
         fix_label="0.5.2"),
    _Pin("AAK-MCP-N8NMCP-CVE-2026-54052-001", "n8n-mcp", ("n8n-mcp",), (2, 57, 4),
         fix_label="2.57.4"),
    # n8n-MCP: the workflow diff engine and auto-fixer used node names, connection types
    # and parameter paths as object keys unchecked, so `__proto__` wrote onto
    # Object.prototype, shared by every tenant in multi-tenant HTTP mode (CVE-2026-144960,
    # MEDIUM, GHSA-ppgm-m8rg-4wqv: 2.98.0 or earlier). Read in the tarballs: 2.7.7, the
    # first release, writes `connections[name][output]` with no check; 2.98.0 checks only
    # property paths in the diff engine; 2.98.1 checks every key in both services. Its
    # own rule: the row above is CRITICAL, and raising it would report 2.57.4 to 2.98.0
    # as the tenant-backup flaw. `latest` is 2.106.0, so a stated version is required.
    _Pin("AAK-MCP-N8NMCP-CVE-2026-144960-001", "n8n-mcp", ("n8n-mcp",), (2, 98, 1),
         fix_label="2.98.1", requires_version=True, ecosystem="js"),
    # Floor raised 1.17.1 -> 1.20.0 on 2026-09-16 for CVE-2026-55837: the local
    # OAuth helper serves GET /dbt_platform_context unauthenticated with no Host
    # validation, handing out access and refresh tokens. 1.17.1 through 1.19.x
    # were vulnerable and, at the old floor, silent.
    _Pin("AAK-MCP-DBTMCP-CVE-2026-44968-001", "dbt-mcp", ("dbt-mcp",), (1, 20, 0),
         fix_label="1.20.0"),
    # Floor moved 0.9.21 -> 0.10.11 for CVE-2026-50143 (Actor path-authority token
    # leak). Same package, same rule: a second pin on the same name would report the
    # one dependency twice, and the higher floor already covers the lower one.
    _Pin("AAK-MCP-APIFY-CVE-2026-46341-001", "@apify/actors-mcp-server",
         ("@apify/actors-mcp-server",), (0, 10, 11), fix_label="0.10.11"),
    _Pin("AAK-MCP-AGENTICFLOW-CVE-2026-58195-001", "agentic-flow", ("agentic-flow",),
         (2, 0, 14), fix_label="2.0.14"),
    _Pin("AAK-MCP-HEALTHOMICS-CVE-2026-15415-001", "awslabs.aws-healthomics-mcp-server",
         ("awslabs.aws-healthomics-mcp-server",), (0, 0, 36), fix_label="0.0.36"),
    # --- 2026-07-19..20 wave ---
    # AAK-MCP-WHATSAPP-CVE-2026-46555-001 was a row here on the name `whatsapp-mcp`,
    # and it is a `_RepoPin` below since 2026-10-17: npm's and PyPI's packages of
    # that name are other projects, so no upgrade of either could clear it.
    # AgenticMail ships four npm packages, each with its own fix floor for the same
    # CVE — one rule_id, four pins (whichever @agenticmail/* the project depends on
    # fires below its own floor). `@agenticmail/openclaw` is distinct from the bare
    # `openclaw` pin above.
    _Pin("AAK-MCP-AGENTICMAIL-CVE-2026-57495-001", "@agenticmail/claudecode",
         ("@agenticmail/claudecode",), (0, 2, 39), fix_label="0.2.39"),
    _Pin("AAK-MCP-AGENTICMAIL-CVE-2026-57495-001", "@agenticmail/codex",
         ("@agenticmail/codex",), (0, 1, 33), fix_label="0.1.33"),
    _Pin("AAK-MCP-AGENTICMAIL-CVE-2026-57495-001", "@agenticmail/core",
         ("@agenticmail/core",), (0, 9, 43), fix_label="0.9.43"),
    _Pin("AAK-MCP-AGENTICMAIL-CVE-2026-57495-001", "@agenticmail/openclaw",
         ("@agenticmail/openclaw",), (0, 5, 71), fix_label="0.5.71"),
    # --- 2026-07-21 wave ---
    # The GHSA titles read "MCP-for-Stata", but the PyPI artifact is `stata-mcp`
    # — `mcp-for-stata` is a 404 and never matched a real manifest. Floor moves
    # 1.17.3 -> 1.19.0 for CVE-2026-55071 (GHSA-49m4-vp58-wgc9, CVSS 3.1 8.4):
    # `ado_package_install` concatenates an unsanitized `package` into a Stata
    # command, and Stata's shell escape turns newline injection into OS RCE.
    _Pin("AAK-MCP-STATA-CVE-2026-47708-001", "stata-mcp", ("stata-mcp",),
         (1, 19, 0), fix_label="1.19.0"),
    # --- 2026-07-22 wave ---
    # n8n CVE-2026-65594 is fixed on two branches (2.29.8 mainline, 2.30.1 on the
    # 2.30.x line) and affects only from 2.27.0. One row: the mainline range is
    # bounded by `introduced`, and 2.30.0, which sorts above the 2.29.8 floor, is an
    # `also` range, so patched releases on either branch clear. It was two rows, one
    # per branch, until 2026-10-16, and an unversioned n8n was reported twice.
    _Pin("AAK-MCP-N8N-CVE-2026-65594-001", "n8n", ("n8n",), (2, 29, 8),
         introduced=(2, 27, 0), also=(((2, 30, 0), (2, 30, 1)),),
         fix_label="2.29.8 / 2.30.1"),
    # --- 2026-07-23..24 wave ---
    # AWS API MCP Server: security-policy enforcement is skipped for the process
    # lifetime if policy-data init fails at startup — affected 0.2.13–1.3.46,
    # fixed 1.3.47 (introduced-bounded so pre-0.2.13 and patched releases clear).
    _Pin("AAK-MCP-AWSAPIMCP-CVE-2026-16584-001", "awslabs.aws-api-mcp-server",
         ("awslabs.aws-api-mcp-server",), (1, 3, 47), introduced=(0, 2, 13),
         fix_label="1.3.47 (affected 0.2.13–1.3.46)"),
    # --- 2026-07-29..30 wave ---
    # Flyto2 Core (`flyto-core`, PyPI) < 2.26.7: `llm.chat` reads provider keys
    # (OPENAI_API_KEY / ANTHROPIC_API_KEY) from the environment and forwards them in
    # the Authorization: Bearer header to a caller-controlled `base_url` that clears
    # the SSRF guard → operator provider-key exfiltration (CVE-2026-67425), and
    # `${env.VAR}` hands a workflow any variable of the process (CVE-2026-67427). Both
    # fixes are in the v2.26.6 tag (d5f89d71), which never reached PyPI: 2.26.5 is
    # followed by 2.26.7, so the floor was 2.26.6 until 2026-12-09, when it moved to
    # 2.26.7, the first release that has them, with the HTTP modules' per-hop redirect
    # check (CVE-2026-67424) and the GraphQL and monitor modules' SSRF guard
    # (CVE-2026-67428), fixed in 2.26.7 (0a0a5285). The same releases are reported; only
    # a stated 2.26.6 and the fix `aak fix` writes change. All prior versions are
    # affected, so no `introduced` bound. CVE-2026-55786 (the HTTP MCP route runs
    # `execute_module` unauthenticated, 2.26.2 to 2.26.3, fixed 2.26.4) and
    # CVE-2026-55787 (the SSRF guard does not unwrap IPv4-mapped, 6to4 and NAT64
    # addresses, fixed 2.26.3) sit under the same floor and joined with no row change.
    _Pin("AAK-MCP-FLYTO-CVE-2026-67425-001", "flyto-core", ("flyto-core",),
         (2, 26, 7), fix_label="2.26.7"),
    # --- 2026-07-30..31 wave ---
    # IBM Langflow OSS (`langflow`, PyPI) 1.0.0–1.10.1: the MCP stdio launcher's
    # DANGEROUS_ENV_VARS blocklist (`src/lfx/base/mcp/util.py`) omits SHELLOPTS /
    # BASHOPTS / PS4 → unauthenticated env-var-injection RCE (CVE-2026-12940,
    # CRITICAL 9.8). Fixed 1.11.0 (the first release after the affected 1.10.1;
    # introduced-bounded at 1.0.0 so pre-MCP 0.x releases clear).
    # Floor raised 1.11.0 -> 1.11.3 for CVE-2026-9186 (HIGH 6.5): Langflow OSS
    # 1.0.0-1.11.2 trusts a spoofed `X-Forwarded-For: 127.0.0.1` to satisfy its
    # localhost-only guard on MCP-config installation, so a remote authenticated
    # caller writes arbitrary IDE config files (`~/.cursor/mcp.json` and friends).
    # 1.11.0 through 1.11.2 are exposed to it, so the old floor would have marked
    # three vulnerable releases patched. Same package, same rule, higher floor --
    # the `@apify` shape; a second pin on the name would report one dependency
    # twice. CVE-2026-85025 / -78575 / -81941 (1.0.0-1.11.5) then took it to
    # 1.11.6, and CVE-2026-101861 (CVSS 4.1) takes it to 1.12.0: an authenticated
    # caller's Tool-Mode input options reach `eval()` in schema.py when a component
    # becomes a LangChain tool, 1.0.16-1.11.6 per GHSA-33p4-w7j3-33mw. 1.11.6 is the
    # only release the new floor adds, and it is reported at this rule's CRITICAL.
    # CVE-2026-105697, -105740, -105741 and -105699 (2026-10-06) are fixed in
    # 1.10.3 and 1.9.x, under the floor, so they join the rule with no floor change.
    # 105697 names `langflow-base` 0.10.3 and `lfx` 1.10.3 too, and
    # GHSA-33p4-w7j3-33mw scopes both below 1.12.0, the version all three reached
    # together on 2026-09-01. So the rule reads them at 1.12.0 as well: one rule,
    # three pins, the @agenticmail shape.
    # Floor raised 1.12.0 -> 1.13.0 (2026-10-30) for IBM's Langflow OSS records of
    # 29 Oct, whose CNA ranges NVD carried while OSV had no record of them:
    # CVE-2026-110186 (code generation, 9.8), CVE-2026-93680 (improper
    # authentication, 9.8), CVE-2026-110193 (Agentic Assistant component code, 8.8)
    # and CVE-2026-110192 (API credentials, 6.5), 1.0.0 through 1.12.8 and fixed in
    # 1.13.0 (IBM bulletin 7294467); CVE-2026-104339 (OS command, 9.8), through
    # 1.12.3 and fixed in 1.12.4 (bulletin 7293015); CVE-2026-107327 and
    # CVE-2026-107329 (code execution, 9.9), through 1.12.4 and fixed in 1.12.5
    # (bulletin 7293016). The three Hono CVEs bulletin 7294467 also lists are npm
    # `hono`'s records, not Langflow's. No bulletin or CNA record names
    # `langflow-base` or `lfx`, so their rows stay at 1.12.0. IBM's other 52
    # Langflow OSS records of 7 Oct to 8 Nov (bulletins 7290694, 7293015, 7293016)
    # are fixed in 1.12.3, 1.12.4 or 1.12.5, under this floor, so they only join
    # the rule's references.
    _Pin("AAK-MCP-LANGFLOW-CVE-2026-12940-001", "langflow", ("langflow",),
         (1, 13, 0), introduced=(1, 0, 0),
         fix_label="1.13.0 (affected 1.0.0–1.12.8: CVE-2026-110186, CVE-2026-93680, CVE-2026-110193, "
                   "CVE-2026-110192, CVE-2026-104339, CVE-2026-107327, CVE-2026-107329)",
         ecosystem="py"),
    _Pin("AAK-MCP-LANGFLOW-CVE-2026-12940-001", "langflow-base", ("langflow-base",),
         (1, 12, 0), fix_label="1.12.0 (its 0.x line, up to 0.11.6, is affected)",
         ecosystem="py"),
    _Pin("AAK-MCP-LANGFLOW-CVE-2026-12940-001", "lfx", ("lfx",),
         (1, 12, 0), fix_label="1.12.0 (affected below 1.12.0)",
         ecosystem="py"),
    # --- 2026-08-01 wave ---
    # gemini-bridge (PyPI) 1.0.0–1.3.0: `consult_gemini_with_files` inline mode reads
    # any file path in the `files` argument without confining it to the working
    # directory, then forwards the contents to the Gemini CLI → path-traversal file
    # exfiltration (CVE-2026-54785, MEDIUM 6.2). Fixed 1.3.1. The npm `gemini-bridge`
    # (0.1.x) is an unrelated package below the affected range; the PyPI artifact is
    # the one the CVE versions (1.0.0–1.3.1) match, so this pins the PyPI package.
    _Pin("AAK-MCP-GEMINIBRIDGE-CVE-2026-54785-001", "gemini-bridge", ("gemini-bridge",),
         (1, 3, 1), introduced=(1, 0, 0),
         fix_label="1.3.1 (affected 1.0.0–1.3.0)"),
    # --- 2026-08-04 wave ---
    # awslabs.amazon-mq-mcp-server (PyPI) < 2.0.24: the RabbitMQ broker-connection
    # tools do not restrict the broker hostname, so a prompt-injection actor can
    # steer broker credentials / OAuth tokens to a crafted attacker endpoint
    # (CVE-2026-18655). Fourth awslabs.*-mcp-server pin in this family. Fixed 2.0.24.
    _Pin("AAK-MCP-AMAZONMQ-CVE-2026-18655-001", "awslabs.amazon-mq-mcp-server",
         ("awslabs.amazon-mq-mcp-server",), (2, 0, 24), fix_label="2.0.24"),
    # --- 2026-08-05 wave ---
    # @langchain/langgraph-checkpoint-mongodb (npm) <= 1.3.0: checkpoint identifiers
    # (thread_id / checkpoint_ns / checkpoint_id) from config.configurable flow into
    # MongoDBSaver.getTuple() find() queries without type enforcement, so an object
    # payload with operators ($gt/$ne) is read as a query operator, bypassing thread
    # scoping and leaking checkpoints across tenants (CVE-2026-48121). Fixed 1.3.1.
    _Pin("AAK-MCP-LANGGRAPH-MONGO-CVE-2026-48121-001",
         "@langchain/langgraph-checkpoint-mongodb",
         ("@langchain/langgraph-checkpoint-mongodb",), (1, 3, 1), fix_label="1.3.1"),
    # CVE-2026-55253 (HIGH 7.7) is the same defect in the *PyPI* distributions,
    # which the npm pin above does not see: MongoDBSaver.list/alist and
    # MongoDBStore.search fold caller-controlled filter dicts into the query
    # without recursively rejecting `$`-prefixed keys, so `$regex` / `$where`
    # defeat the equality filter a multi-tenant deployment relies on. Two
    # packages, two fix releases, so two pins rather than one.
    _Pin("AAK-MCP-LANGGRAPH-MONGO-CVE-2026-48121-001",
         "langgraph-checkpoint-mongodb",
         ("langgraph-checkpoint-mongodb",), (0, 3, 0), fix_label="0.3.0"),
    _Pin("AAK-MCP-LANGGRAPH-MONGO-CVE-2026-48121-001",
         "langgraph-store-mongodb",
         ("langgraph-store-mongodb",), (0, 4, 0), fix_label="0.4.0"),
    # langgraph-api < 0.10.0: a relative webhook target delivered over the
    # in-process loopback transport skips the external auth context, so an
    # authenticated user can create or modify a run on another user's thread.
    _Pin("AAK-MCP-LANGGRAPH-API-CVE-2026-55235-001", "langgraph-api",
         ("langgraph-api",), (0, 10, 0), fix_label="0.10.0"),
    # --- 2026-08-06 wave ---
    # awslabs.documentdb-mcp-server (PyPI) < 1.0.12: write-capable aggregation
    # pipeline stages bypass read-only-mode enforcement → unauthorized writes
    # (CVE-2026-18954). Fifth pin in the awslabs.*-mcp-server family. Fixed 1.0.12.
    _Pin("AAK-MCP-DOCUMENTDB-CVE-2026-18954-001",
         "awslabs.documentdb-mcp-server",
         ("awslabs.documentdb-mcp-server",), (1, 0, 12), fix_label="1.0.12"),
    # frontmcp (npm) < 1.5.7: the sandboxed codecall:execute tool reaches the host
    # Zod schema's Function constructor and runs arbitrary code as the server user;
    # default public auth mode serves it unauthenticated (CVE-2026-67531). Fixed 1.5.7.
    # `@frontmcp/adapters` added 2026-09-19 for CVE-2026-59973: the OpenAPI
    # adapter's external-$ref guard checks hostname strings without resolving,
    # pinning or revalidating addresses. It ships from the same repo on the same
    # version line and was fixed in 1.5.0 -- at or below this 1.5.7 floor, so no
    # floor move is needed, only the name the pin was missing.
    # 2026-12-08: CVE-2026-67534 (`frontmcp install` wrote outside ~/.frontmcp/apps/,
    # fixed in 1.5.7, this floor) and CVE-2026-67533 (`@frontmcp/adapters`' spec
    # poller fetched with no SSRF guard, fixed in 1.5.6, below it) joined the rule.
    # Read in the tarballs: frontmcp 1.5.6 joins the manifest name unchecked and 1.5.7
    # validates it; adapters 1.5.5 polls with raw fetch() and 1.5.6 with safeFetch.
    _Pin("AAK-MCP-FRONTMCP-CVE-2026-67531-001",
         "frontmcp", ("frontmcp", "@frontmcp/adapters"), (1, 5, 7),
         fix_label="1.5.7", ecosystem="js"),
    # 2026-12-08: CVE-2026-67531 itself is in neither package above. GHSA-mp29-fxh8-92px
    # names `@frontmcp/plugin-codecall` up to 1.5.6, and the tarballs agree: 0.7.0 and
    # 1.5.6 hand `getTool()` callers the live `rawInputSchema` / `outputSchema`, 1.5.7
    # returns `toPlainJson` copies, and 0.0.1 is a placeholder with no code, hence
    # `introduced`. Its own row, since the `introduced` bound is the plugin's alone.
    _Pin("AAK-MCP-FRONTMCP-CVE-2026-67531-001",
         "@frontmcp/plugin-codecall", ("@frontmcp/plugin-codecall",), (1, 5, 7),
         introduced=(0, 7, 0), fix_label="1.5.7", ecosystem="js"),
    # --- 2026-08-08 wave ---
    # langgraph-checkpoint-postgres / -sqlite (PyPI) < 3.1.1: namespaces stored as a
    # dot-joined string and read by simple prefix match → a scoped read spills into a
    # sibling namespace, cross-tenant checkpoint leak (CVE-2026-71433). Fixed 3.1.1.
    # Floors raised 2026-10-24 (#1091) for CVE-2026-115883, the same flattening: the
    # stores join namespace labels with "." and validated labels only on put and
    # aput, so a dotted label passed to get, search, delete or list_namespaces
    # reached another tenant's namespace (CVSS 4.0 6.0, GHSA-6hmw-9432-67qq). Checked
    # in the sdists: postgres 3.1.2 and sqlite 3.1.1 never call
    # `validate_op_namespace`; postgres 3.1.3 and sqlite 3.1.2 do (bfcfea55). The two
    # packages are fixed at different releases, so the row splits in two on the one
    # rule, one name each.
    _Pin("AAK-MCP-LANGGRAPH-CHECKPOINT-CVE-2026-71433-001",
         "langgraph-checkpoint-postgres", ("langgraph-checkpoint-postgres",),
         (3, 1, 3), fix_label="3.1.3"),
    _Pin("AAK-MCP-LANGGRAPH-CHECKPOINT-CVE-2026-71433-001",
         "langgraph-checkpoint-sqlite", ("langgraph-checkpoint-sqlite",),
         (3, 1, 2), fix_label="3.1.2"),
    # meta-ads-mcp (PyPI) < 1.0.109: AuthInjectionMiddleware forwards unauthenticated
    # requests without a 401, and a failed Graph API call serialises the request URL
    # (with the access_token) into the response → unauth tool invocation + token leak
    # (CVE-2026-48039, CVSS 9.1). Fixed 1.0.109.
    # Floor raised 1.0.109 -> 1.0.115 on 2026-09-19 for CVE-2026-54549:
    # upload_ad_image hands an attacker-controlled image_url to
    # try_multiple_download_methods(), where httpx.AsyncClient runs with
    # follow_redirects=True and validates neither scheme, host nor resolved IP,
    # and Meta credential validation happens only AFTER the download. 1.0.109
    # through 1.0.114 were vulnerable and, at the old floor, silent.
    _Pin("AAK-METAADS-CVE-2026-48039-001",
         "meta-ads-mcp", ("meta-ads-mcp",), (1, 0, 115), fix_label="1.0.115",
         ecosystem="py"),
    # --- 2026-08-09 wave ---
    # @adenot/mcp-google-search (npm) <= 0.3.1: the `read_webpage` tool
    # (`src/index.ts`) fetches the caller-supplied `url` argument with no host or
    # scheme validation → server-side request forgery to internal endpoints
    # (CVE-2026-19337, CVSS 5.3). Same SSRF-via-tool-argument shape as the astrbot
    # MCP-test-endpoint pin. No fixed release exists yet: the upstream patch (commit
    # f071d491) is unreleased, so every published version (0.1.0–0.3.1) is exposed —
    # floor=None (presence-only, fire on any match). The unscoped `mcp-google-search`
    # (latest 1.0.0) is an unrelated package by a different author and is NOT pinned:
    # the pin names the scoped package, and names match whole. Set the floor to the
    # fix version once upstream publishes a patched release.
    _Pin("AAK-MCP-GOOGLESEARCH-CVE-2026-19337-001", "@adenot/mcp-google-search",
         ("@adenot/mcp-google-search",), None,
         fix_label="no fixed release yet (upstream patch f071d491 unreleased) — "
                   "remove or replace until a patched version ships"),
    # --- 2026-08-11 wave ---
    # mcp-grafana (PyPI; a Go server with a resolvable uvx / PyPI wrapper) < 1.1.0: a
    # caller-supplied X-Grafana-URL header controls the destination of the server's
    # outbound requests, and grafana_api_request lets the caller pick method / path /
    # body, so the destination is not restricted to the configured Grafana instance ->
    # SSRF to internal / loopback / metadata endpoints (CVE-2026-19516, CVSS 9.1). The
    # incomplete-fix follow-up to CVE-2026-15583 (which stopped the token leak but not
    # the destination). Fixed 1.1.0, which restricts destinations. Supersedes the
    # archived "unpinnable Go module" note for CVE-2026-15583: a PyPI wrapper exists.
    _Pin("AAK-MCP-GRAFANA-CVE-2026-19516-001", "mcp-grafana", ("mcp-grafana",),
         (1, 1, 0),
         fix_label="1.1.0 (affected <= 1.0.0; completes the incomplete fix of CVE-2026-15583)"),
    # --- 2026-08-11..12 wave ---
    # n8n (npm) < 2.32.1: the MCP Client node lets an authenticated workflow author send
    # requests to internal / blocked hosts without routing through n8n's SSRF protection,
    # exposing internal services and reading the responses back (CVE-2026-72768). A third
    # distinct n8n arm — separate from the 59207 credential-domain bypass and the 65594
    # two-branch OAuth fix. NVD says "before 2.32.1", so all prior versions are affected
    # (floor 2.32.1, no `introduced`). Names match whole, so the distinct `n8n-mcp`
    # package never reads as `n8n`.
    # Floor moved 2.32.1 -> 2.34.1 for CVE-2026-77068 (node-schema loader path
    # traversal -> RCE) and CVE-2026-77073 (cross-project credential reference).
    # This is already the highest of AAK's three n8n floors, so raising it here
    # keeps one authoritative floor instead of adding a fifth pin to a package that
    # would then report the same dependency five times. CVE-2026-77068 names two
    # lines ("before 2.33.4 and 2.34.x before 2.34.1"); a single 2.34.1 floor covers
    # both, and CVE-2026-77073 is "before 2.34.1" outright.
    # Floor moved again, 2.34.1 -> 2.35.4, for CVE-2026-85166: inline sub-workflow
    # JSON (the Workflow Tool node) is persisted without validating that the caller
    # owns the credentials it references, and MCP is one of the named write paths,
    # so a shared-workflow editor plants a node that resolves someone else's secret
    # when the workflow next runs under an identity holding it.
    #
    # Two arms, not one, and the second is the whole point. NVD reads "before
    # 2.35.4 and 2.36.x before 2.36.2" -- a lone 2.35.4 floor clears 2.36.0 and
    # 2.36.1, which are *vulnerable*, because they sort above it. That was the shape
    # then used for CVE-2026-65594 above: same rule_id, one arm per fix line, the
    # second bounded by `introduced` so 2.36.2+ clears and nothing below 2.36.0
    # ever reaches it. Both fix versions are published on npm (latest 2.37.10).
    #
    # Floor moved again, 2.35.4 -> 2.41.4, for CVE-2026-110842 (HIGH, CVSS 4.0 7.7,
    # GHSA-5jr4-xmvf-frmj): the MCP server's workflow-validation tool, present at
    # 2.30.0, 2.35.4, 2.36.2 and 2.41.3, runs an AST interpreter that gains its
    # built-in prototype guards in 2.41.4 and, on the 2.42.x line, in 2.42.1. The
    # 2.36.x line now sits below the floor, so the branch range is 2.42.0, which
    # sorts above it. It is an `also` range on one row: the two rows reported an
    # unversioned n8n twice.
    _Pin("AAK-MCP-N8N-CVE-2026-72768-001", "n8n", ("n8n",), (2, 41, 4),
         also=(((2, 42, 0), (2, 42, 1)),), fix_label="2.41.4 / 2.42.1"),
    # --- 2026-11-14 (CVE-2026-126386, CVE-2026-126387) ---
    # Two MCP-surface flaws fixed in the same releases, MEDIUM. The MCP OAuth
    # endpoints (`/mcp-oauth/register`, `/mcp-oauth/authorize`) registered any
    # client's redirect_uri and redirected there before the authorization request
    # was checked; they first ship in 1.120.0, and `authorizationRequestValidator`
    # arrives in 1.123.89, 2.45.5 and 2.46.1. Instance AI's Browser Use served
    # `@n8n/mcp-browser`'s `browser_upload` tool in remote mode, where Playwright
    # reads the path on the n8n server; it first ships in 2.29.0 (mcp-browser
    # 0.12.0), and mcp-browser 0.25.1 (n8n 2.45.5, 2.46.1) drops the tool in remote
    # mode. The floor is the 1.x fix, `introduced` keeps 1.119.x and older off, and
    # the 2.x line is two `also` ranges. The HIGH rule above reports below 2.41.4
    # for its own flaws, and raising its floor would report 2.41.4 to 2.45.4 under
    # them, so this is a rule of its own. `latest` (2.47.7) is fixed, so a stated
    # version is required, and an unversioned n8n is not reported a fourth time.
    # npm has no 3.x release, so the records' 3.0.0 is not a range here.
    _Pin("AAK-MCP-N8N-CVE-2026-126386-001", "n8n", ("n8n",), (1, 123, 89),
         introduced=(1, 120, 0), also=(((2, 0, 0), (2, 45, 5)), ((2, 46, 0), (2, 46, 1))),
         fix_label="2.45.5 / 2.46.1 (1.123.89 on 1.x)", requires_version=True,
         ecosystem="js"),
    # claude-code-templates (npm) < 1.29.4: the `--studio` option launches the Claude Code
    # Studio server (`cli-tool/src/sandbox-server.js`) bound to 0.0.0.0:3444 with CORS open
    # and no authentication. `POST /api/execute` (the `prompt` body field) and
    # `POST /api/install-agent` (the `agentName` field), plus the agent path reachable from
    # `/api/execute` via `checkAndInstallAgent()`, reach `child_process.spawn()` with shell
    # execution enabled, so shell metacharacters in those values run as OS commands with the
    # developer's privileges. Reachable directly by anyone who can hit the port, or via a
    # malicious site a developer visits while Studio runs (CVE-2026-73222, CVSS 8.8). Fixed
    # 1.29.4; the version before it is 1.29.2 (no 1.29.3 was published), so treat < 1.29.4
    # and unpinned as exposed.
    _Pin("AAK-MCP-CCTEMPLATES-CVE-2026-73222-001", "claude-code-templates",
         ("claude-code-templates",), (1, 29, 4), fix_label="1.29.4"),
    # mcp-atlassian < 0.22.0 passes the client-supplied `file_path` of
    # `confluence_upload_attachment` straight into `open(file_path, "rb")` inside
    # `_upload_attachment_direct()` without calling `validate_safe_path`, so an
    # authenticated MCP client reads any file the server process can reach and
    # exfiltrates it to Confluence as an attachment — including whatever holds
    # CONFLUENCE_API_TOKEN (CVE-2026-73498, CVSS 7.7). Fixed 0.22.0; resolves on
    # PyPI (0.22.0 published, 0.23.0 latest).
    _Pin("AAK-MCP-ATLASSIAN-CVE-2026-73498-001", "mcp-atlassian",
         ("mcp-atlassian",), (0, 22, 0), fix_label="0.22.0"),
    # @jshookmcp/jshook 0.3.1 gates its SSRF authorization policy on the raw
    # HTTP/TCP/TLS tools only; the ICMP probe and traceroute tools call the
    # native sink directly, so an MCP client can map internal reachability with
    # private-network access disabled (CVE-2026-49856, CVSS 4.3). Fixed 0.3.2;
    # GHSA-c5r6-m4mr-8q5j lists 0.3.1 as the only affected release.
    _Pin("AAK-MCP-JSHOOK-CVE-2026-49856-001", "@jshookmcp/jshook",
         ("@jshookmcp/jshook",), (0, 3, 2), fix_label="0.3.2"),
    # auth-fetch-mcp <= 3.0.1: isPrivateV6() misses IPv4-mapped IPv6 loopback in
    # hex-normalised form, so http://[::ffff:127.0.0.1]/ normalises to
    # [::ffff:7f00:1], net.isIPv4('7f00:1') is false, and the guard passes the
    # URL through to loopback (CVE-2026-49857, CVSS 7.4). The fix floor is 3.0.2
    # per GHSA-pvrj-8cg3-j5f8 — NOT 3.0.1 as the NVD prose states; 3.0.1 is
    # inside the affected range.
    _Pin("AAK-MCP-AUTHFETCH-CVE-2026-49857-001", "auth-fetch-mcp",
         ("auth-fetch-mcp",), (3, 0, 2), fix_label="3.0.2"),
    # mcp-memory-service < 10.67.1 serves every /api/documents/* route with no
    # auth dependency even when MCP_API_KEY or OAuth is configured, so an
    # unauthenticated caller can write, read and delete other users' memories.
    # The sibling /api/memories routes DO enforce auth, which is what makes it an
    # inconsistent boundary rather than an obviously-open server
    # (CVE-2026-50027, CVSS 9.8). GHSA-84hp-mqvj-3p8h: affected < 10.67.1.
    _Pin("AAK-MCP-MEMSERVICE-CVE-2026-50027-001", "mcp-memory-service",
         ("mcp-memory-service",), (10, 67, 1), fix_label="10.67.1"),
    # Cortex (neuro-cortex-memory) <= 3.17.0 treats CLAUDE_PROJECT_DIR — set by
    # Claude Code to the open project — as a candidate source root, validated
    # only by the presence of mcp_server/ and ui/unified-viz.html, then executes
    # mcp_server/server/visualize_bootstrap.py from it (CVE-2026-49986, HIGH).
    # Floor is 3.18.0, NOT the 3.17.1 the NVD prose names: GHSA-gvpp-v77h-5w8g
    # records <= 3.17.0 affected with 3.18.0 first patched, and no 3.17.1 was
    # ever published to PyPI. The successor distribution `hypermnesia-mcp`
    # starts at 3.24.0, always above this floor, so it needs no pin of its own.
    _Pin("AAK-MCP-CORTEX-CVE-2026-49986-001", "neuro-cortex-memory",
         ("neuro-cortex-memory",), (3, 18, 0), fix_label="3.18.0"),
    # @aborruso/ckan-mcp-server < 0.4.112: cache-key collision via unescaped
    # &/=/| in canonicalizeParams (CVE-2026-73846), prefix-only dati.gov.it host
    # check in isValidMqaServer (CVE-2026-73845), and verbatim upstream/exception
    # text in error paths (CVE-2026-73844). One pin, one fix version, three CVEs.
    # CVE-2026-76895 (portal text in tool output), CVE-2026-76896 (source-portal probes)
    # and CVE-2026-76897 (no Origin or Host check on /mcp), MEDIUM and fixed in the
    # vendor's 0.4.109, which npm never got, joined it on 2026-12-07: 0.4.112 is the
    # first published release with their fixes.
    _Pin("AAK-MCP-CKAN-CVE-2026-73846-001", "@aborruso/ckan-mcp-server",
         ("@aborruso/ckan-mcp-server",), (0, 4, 112), fix_label="0.4.112"),
    # letta (formerly MemGPT) carries four disclosed CVEs across its 0.4–0.16
    # line with no fixed release named in any of them: CVE-2025-51482 (RCE via
    # /v1/tools/run, 0.7.12), CVE-2026-4964 (file-URL handler, 0.16.4),
    # CVE-2026-4965 (ast_parsers, 0.16.4, an incomplete fix for CVE-2025-6101)
    # and CVE-2025-6101 (interface.py, up to 0.4.1).
    #
    # Floor 0.16.5 is the first release after the highest affected version, not
    # a vendor fix — every CPE names an exact version with no
    # versionEndExcluding and all four GHSA records are `unreviewed` with no
    # curated range. PyPI `letta` only: the vulnerable code is in letta/…
    # module paths, while letta-client and @letta-ai/letta-client are separate
    # client SDKs and npm @letta-ai/letta is a 0.0.1 placeholder.
    #
    # Names match whole, so `letta-client` (a real, separate client SDK) and
    # `pyletta` are not read as `letta`; the old unbounded pattern matched both.
    _Pin("AAK-MCP-LETTA-CVE-2025-51482-001", "letta",
         ("letta",), (0, 16, 5),
         fix_label="0.16.5 (first release past every affected version)"),
    # --- 2026-08-17 wave ---
    # mcp-florence2 (PyPI, jkawamoto) <= 0.3.13: `get_images`
    # (`src/mcp_florence2/__init__.py`) fetches the caller-supplied `src` argument
    # with no host or scheme validation → SSRF to internal endpoints
    # (CVE-2026-19984, CVSS 3.1 6.3, public exploit).
    #
    # floor=None (presence-only) — and unlike the @adenot pin above, this is not a
    # placeholder awaiting a release. The vendor has ruled out a source change and
    # states the mitigation is routing HTTP(S) through an SSRF-safe proxy "without
    # requiring changes to the mcp-florence2 source code". So there is no fix version
    # to re-pin to later, and a newer release must still fire: the remediation is
    # deployment-side egress control, not an upgrade. Do NOT convert this to a version
    # floor unless upstream actually ships a validating fix.
    _Pin("AAK-MCP-FLORENCE2-CVE-2026-19984-001", "mcp-florence2",
         ("mcp-florence2",), None,
         fix_label="no fixed release, by vendor decision — mitigate with an "
                   "SSRF-safe egress proxy / allow-list rather than an upgrade"),
    # --- 2026-08-18 wave ---
    #
    # CodeWhale: two CVEs, one package, one fix version, so one rule with two pins —
    # the CKAN precedent. CVE-2026-75858 (rlm_eval) and CVE-2026-75857
    # (exec_shell_interact) are the same defect class in two tools: both return
    # ApprovalRequirement::Auto, which the engine reads as "never prompt", so the
    # user's --approval-policy is bypassed. GHSA-wrj3-vj8c-784f and GHSA-g29h-pfmp-qp9r
    # both list >= 0.8.41, < 0.8.64 patched at 0.8.64.
    #
    # `deepseek-tui` is the same project before it was renamed: npm marks it deprecated
    # ("use codewhale instead") and both advisories carry it as a separate affected row
    # patched at 0.8.41 — which is where the codewhale line begins, so the rename is
    # the boundary rather than a real fix. A pre-0.8.41 deepseek-tui is exposed and has
    # no fixed release of its own; the upgrade path is the renamed package.
    _Pin("AAK-MCP-CODEWHALE-CVE-2026-75858-001", "codewhale", ("codewhale",),
         (0, 8, 64), fix_label="0.8.64"),
    _Pin("AAK-MCP-CODEWHALE-CVE-2026-75858-001", "deepseek-tui", ("deepseek-tui",),
         (0, 8, 41), fix_label="0.8.41 (deprecated — migrate to codewhale >= 0.8.64)"),
    # --- 2026-08-19 wave ---
    #
    # marimo: a notebook's own MCP server entry carries an attacker-controlled
    # `command` that marimo launches as a subprocess when the notebook is opened in
    # edit mode -- before any cell runs and with no authentication. This is AAK's own
    # stdio-launcher shape arriving through a notebook file rather than an MCP config.
    #
    # No `introduced` bound, deliberately. NVD says "before 0.23.15" with no lower
    # bound, and the advisory database independently carries two other pip-ecosystem
    # marimo CVEs at `< 0.23.0` (GHSA-2679-6mx9-h9xc, pre-auth RCE) and `< 0.23.9`
    # (GHSA-8m59-7xv8-735h, reflected XSS), so "any marimo below 0.23.15 is exposed"
    # is a true statement about the package rather than an over-reach on this one CVE.
    # ecosystem="py": npm carries an unrelated `marimo` test runner (lawrips/marimo,
    # 0.0.1 to 1.6.1 with no 0.23.x at all). An old-npm-marimo hit was once "the
    # accepted cost" of covering three real pip CVEs on the same name; scoping the
    # pin to PyPI means there is no longer a cost to accept.
    _Pin("AAK-MCP-MARIMO-CVE-2026-75149-001", "marimo", ("marimo",),
         (0, 23, 15), fix_label="0.23.15", ecosystem="py"),
    # --- 2026-08-21 wave ---
    #
    # omnigent: PUT /sessions/{id}/agent checks LEVEL_EDIT on the session but does
    # not reject a bound shared/template agent whose agent.session_id is None, so
    # an editor swaps the shared bundle, adds a stdio MCP server, and every later
    # session using that shared agent launches an attacker-chosen command.
    # GHSA-jrrm-9hc7-2v3h: pip `omnigent` < 0.3.0, patched 0.3.0.
    # ecosystem="py": npm carries an unrelated `omnigent` agent platform whose
    # only release is 2.0.0, well above this floor either way.
    _Pin("AAK-MCP-OMNIGENT-CVE-2026-62674-001", "omnigent", ("omnigent",),
         (0, 3, 0), fix_label="0.3.0", ecosystem="py"),
    # --- 2026-08-20 wave ---
    #
    # neo.mjs: command injection in the file-system MCP server (checkSyntax /
    # runPlaywrightTest interpolate a caller-controlled absolutePath into a shell
    # command). floor=None, and the reason is checked rather than assumed: the fix
    # is commit 88c77fc dated 2026-08-11, and npm's own publish timeline shows no
    # neo.mjs release after 2026-07-03 (13.1.0 is latest on both npm and GitHub
    # releases). The fix exists in git and has never shipped, so there is no version
    # to pin to and every published release is affected. Convert to a floor the day
    # a release containing 88c77fc appears -- this is a placeholder, unlike the
    # mcp-florence2 pin below whose vendor has ruled a source fix out entirely.
    _Pin("AAK-MCP-NEOMJS-CVE-2026-18482-001", "neo.mjs", ("neo.mjs",), None,
         fix_label="no released fix yet — the fix commit (88c77fc, 2026-08-11) "
                   "postdates the newest published release (13.1.0)"),
    # LangBot: any authenticated user can set an STDIO MCP server `command`, which
    # StdioServerParameters starts as a subprocess on the LangBot host. floor=None
    # because there is no fix: GHSA-3pvh-63gf-j9mw records `patched: null`, NVD
    # states no fixed version is available, and 4.10.8 (published 31 minutes after
    # the CVE) is a WeCom media-delivery patch whose notes claim no security fix.
    # The remediation is therefore an authorization control, not an upgrade.
    _Pin("AAK-MCP-LANGBOT-CVE-2026-54449-001", "langbot", ("langbot",), None,
         fix_label="no fixed release — restrict who may configure STDIO MCP servers "
                   "rather than waiting for a version bump"),
    # --- 2026-08-26 wave ---
    # Five of thirteen watcher-filed CVEs that resolve to a real artifact on a
    # registry this detector reads. The other eight are recorded out of scope or
    # already covered in CHANGELOG.cves.md; the deciding question was never
    # severity, it was whether the vulnerable thing is published where we look.
    _Pin("AAK-MCP-QWED-CVE-2026-55546-001", "qwed-mcp", ("qwed-mcp",), (0, 2, 1),
         fix_label="0.2.1"),
    # Bounds read on 2026-12-08: `vector/webhook_receiver.py` and WEBHOOK_SECRET (default
    # None) first ship in 0.75.2 (absent from the 0.75.1 wheel), where an unset secret lets
    # a forged event queue a delete or re-index for the payload's user uid. Before it,
    # /webhooks/nextcloud was a test handler in app.py that only logged the payload (read at
    # 0.65.3 and 0.74.0), hence `introduced`. npm's `nextcloud-mcp-server` is another project
    # (1.x, another author), hence the ecosystem. The image is a row in container_image_pins.
    _Pin("AAK-MCP-NEXTCLOUD-CVE-2026-55640-001", "nextcloud-mcp-server",
         ("nextcloud-mcp-server",), (0, 117, 2), introduced=(0, 75, 2),
         fix_label="0.117.2 (affected from 0.75.2)", ecosystem="py"),
    _Pin("AAK-MCP-BROWSEMCP-CVE-2026-55557-001", "browse-mcp", ("browse-mcp",),
         (0, 8, 2), fix_label="0.8.2"),
    _Pin("AAK-MCP-GENIEACS-CVE-2026-55637-001", "genieacs-mcp", ("genieacs-mcp",),
         (0, 3, 2), fix_label="0.3.2"),
    # One CVE, two npm packages, different floors — the @agenticmail shape.
    _Pin("AAK-MCP-SUBLINEAR-CVE-2026-55609-001", "sublinear-time-solver",
         ("sublinear-time-solver",), (1, 6, 0), fix_label="1.6.0"),
    _Pin("AAK-MCP-SUBLINEAR-CVE-2026-55609-001", "consciousness-explorer",
         ("consciousness-explorer",), (1, 1, 2), fix_label="1.1.2"),
    # --- 2026-08-27..31 wave (deferred 2026-09-03, shipped 2026-09-04) ---
    # Two pins closing nine watcher-filed issues. Both were held under
    # `cve-deferred` with a dated target rather than shipped blind, and both were
    # released by a registry lookup rather than by the clock.
    #
    # MCPHub: eight advisories against one product (CVE-2026-79743..79750), fixed
    # across 0.12.13, 0.12.15, 1.0.29, 1.0.30, 1.0.31 and 1.0.32. One floor at the
    # highest of those covers all eight, which is why this is one pin and not
    # eight: reporting a single dependency eight times is noise, not coverage.
    # CVE-2026-120323 (VulDB, 2 Nov 2026, CVSS 4.3, passthroughHeaders leaks
    # credentials) lists every 1.0.x up to 1.0.45 and 1.1.x up to 1.1.7 as affected
    # and 1.1.8 as the fix; it names no 1.0.x fix, so the floor is 1.1.8.
    _Pin("AAK-MCP-MCPHUB-CVE-2026-79748-001", "@samanhappy/mcphub",
         ("@samanhappy/mcphub",), (1, 1, 8), fix_label="1.1.8"),
    _Pin("AAK-MCP-SEQTHINKING-CVE-2026-81845-001", "mcp-sequential-thinking",
         ("mcp-sequential-thinking",), (0, 6, 0), fix_label="0.6.0"),
    # --- 2026-09-04..07 wave (deferred 2026-09-06, shipped 2026-09-08) ---
    # Seven watcher-filed issues close on these five pins plus the langflow floor
    # raise above. Every one was held under `cve-deferred` on the reading that a
    # bug inside a third-party server's own binary has no consumer-side signal --
    # true of the *defect*, and false of the *dependency*, which is the thing this
    # module pins. Registry lookups changed two of the five outcomes.
    #
    # ToolUniverse (PyPI `tooluniverse`) through 1.2.6: `python_code_executor`
    # deny-lists attribute names while leaving the attribute-lookup builtins
    # reachable, so a caller walks from a literal's class to its base and
    # enumerates subclasses to reach `subprocess`; the HTTP and MCP servers bind
    # every interface with debugging on and no authentication, so reaching the
    # port is enough. 1.3.0 adds bearer-token auth, defaults the bind to loopback,
    # and hardens the attribute checks. The *generic* deny-list-sandbox detector
    # is a separate rule to design and is tracked on its own issue; this pin is
    # the part that is true today for anyone who depends on the package.
    _Pin("AAK-MCP-TOOLUNIVERSE-CVE-2026-81096-001", "tooluniverse", ("tooluniverse",),
         (1, 3, 0), fix_label="1.3.0 (affected up to 1.2.6)"),
    # IBM ContextForge MCP Gateway (PyPI `mcp-contextforge-gateway`) <= 1.0.8.
    # One floor, four CVEs, four issues: CVE-2026-18905 (DNS rebinding during tool
    # invocation, <= 1.0.6), CVE-2026-18486 (improper jq filter validation leaking
    # credentials, <= 1.0.7), CVE-2026-18489 (Translate utility exposing data to
    # the wrong session, <= 1.0.8) and CVE-2026-77822 (DNS rebinding via the A2A
    # invoke endpoint, <= 1.0.8).
    #
    # 1.0.9 came from IBM's own bulletin, and it had to: NVD carries no CPE range
    # for CVE-2026-77822 at all, and the project's GitHub advisory list stops at a
    # v1.0.8 patched-version. A floor inferred from either source alone would have
    # shipped one release short and called four vulnerable installs patched.
    #
    # Five more have since joined below the floor, no row change: CVE-2026-53710
    # (1.0.2), CVE-2026-78573 (1.0.8), CVE-2026-53709 (a published default JWT key
    # and the platform-admin bootstrap, fixed 1.0.2), CVE-2026-53711 (an Admin UI
    # stored XSS, fixed 0.3.1) and CVE-2026-8355 (OAuth gateway registration posts
    # to a caller's token URL, fixed 1.0.6); on 2026-12-24 IBM's CVE-2026-11918 (nested
    # payloads past the filter plugins, fixed 1.0.5) and CVE-2026-77825 (admin log download
    # outside the log folder, fixed 1.0.9). No `introduced`, so every one of them
    # fires. The image the README runs has a row in `container_image_pins`.
    _Pin("AAK-MCP-CONTEXTFORGE-CVE-2026-77822-001", "mcp-contextforge-gateway",
         ("mcp-contextforge-gateway",), (1, 0, 9),
         fix_label="1.0.9 (affected <= 1.0.8)"),
    # Postgres MCP Pro (PyPI `postgres-mcp`) 0.3.0: restricted ("read-only") mode
    # applies function-name validation to plain function calls but not to
    # RangeFunction nodes, so `pg_read_file` reached through FROM-clause syntax
    # reads arbitrary files despite the restriction.
    #
    # There is no fixed release. Upstream's newest tag is v0.3.0 (2025-05-16) and
    # crystaldba/postgres-mcp#178 -- the security issue itself -- is still open, so
    # every published version of this distribution is affected. The separate PyPI
    # name `postgres-mcp-pro` (0.4.0-0.4.2) carries the product's marketing name
    # and the same summary string but declares no repository and is not referenced
    # by the upstream project, so it is deliberately NOT offered as the upgrade
    # target: pointing users at an unverified same-named package is the failure
    # mode this detector exists to catch, not one to commit.
    #
    # The floor is 0.4.0 rather than `None` (presence-only) for one reason: npm
    # carries an unrelated `postgres-mcp` -- a type-safe multi-database MCP server
    # on the 1.0.x line -- and a presence-only pin would flag every dependent of
    # that project, permanently, for someone else's CVE. That is the MCPHub trap.
    # A 0.4.0 floor separates the two by version line: every release of the
    # vulnerable 0.x distribution fires, and the npm project's 1.0.x never does.
    _Pin("AAK-MCP-POSTGRESMCP-CVE-2026-85620-001", "postgres-mcp", ("postgres-mcp",),
         (0, 4, 0),
         fix_label="no fixed release — upstream issue #178 is open and v0.3.0 is "
                   "still the newest tag; stop treating restricted mode as a "
                   "security boundary and use a least-privilege database role"),
    # Amazon awslabs postgres-mcp-server (PyPI) before 1.1.7: the SQL validation
    # component's disallowed-input list is incomplete, so crafted SQL reaching it
    # through content an authenticated user interacts with writes beyond the
    # read-only scope. Vendor fix is 1.1.7.
    _Pin("AAK-MCP-AWSPOSTGRES-CVE-2026-85787-001", "awslabs.postgres-mcp-server",
         ("awslabs.postgres-mcp-server",), (1, 1, 7), fix_label="1.1.7"),
    # knowns (npm, knowns-dev) before 0.30.0: the MCP doc and memory tools take a
    # filesystem path straight from tool arguments without confining it to the
    # project directory, so traversal sequences read, create, overwrite and delete
    # files anywhere the server process can reach. Fixed in v0.30.0.
    #
    # `introduced=(0, 1, 1)` is not a range statement -- every release before
    # 0.30.0 is affected -- it resolves a name collision. PyPI carries an unrelated
    # `knowns` whose only release is 0.1.0 ("Add your description here"), and npm's
    # own history also starts at 0.1.0, so the two overlap at exactly one version.
    # Bounding at 0.1.1 keeps the pin off the PyPI stub at the cost of npm's single
    # 0.1.0 release -- the cheaper of the two errors, since 86 of the real
    # project's 87 published versions still fire.
    # CVE-2026-88938 (2026-09-10) reopened the same class on the `code.find` tool
    # and is scoped "through 0.33.0", then the newest release (npm, 2026-09-05).
    # Its advisory, GHSA-5cj9-fcqq-g2h7, names no patched version. npm published
    # 0.34.0 and 0.34.1 on 2026-09-22 and 2026-09-28, and neither the advisory nor
    # NVD says whether they fix it, so the floor stays None and the pin stays
    # presence-only until a fixed release is named, the same as `postgres-mcp` and
    # `mcp-florence2` above. The label names the advisory's range, not a newest
    # release, which goes stale with every publish (it read "0.33.0 is newest"
    # for three weeks after 0.34.0). The 0.1.1 `introduced` bound still matters
    # and is still honoured -- see the ordering note in `_fires`.
    _Pin("AAK-MCP-KNOWNS-CVE-2026-86439-001", "knowns", ("knowns",), None,
         introduced=(0, 1, 1),
         fix_label="no release yet: GHSA-5cj9-fcqq-g2h7 names no patched version, "
                   "and CVE-2026-88938 covers every release through 0.33.0"),
    # --- 2026-09-10..11 wave ---
    # AWS Security Agent MCP server (PyPI) before 0.2.0 writes scan output to an S3
    # bucket it never verifies the ownership of, and the bucket name derives from a
    # publicly known account id. Vendor fix is 0.2.0; latest is 0.2.1.
    _Pin("AAK-MCP-AWSSECAGENT-CVE-2026-87913-001", "awslabs.security-agent-mcp-server",
         ("awslabs.security-agent-mcp-server",), (0, 2, 0), fix_label="0.2.0"),
    # --- 2026-09-15..16 wave (dispositioned 2026-09-19) ---
    #
    # mysql-mcp-server (PyPI) < 0.4.2: with MCP_TRANSPORT=sse, server.py builds
    # SseServerTransport with neither security_settings nor
    # enable_dns_rebinding_protection, the Starlette routes /, /sse and
    # /messages/ carry no authentication, and the service binds 0.0.0.0 by
    # default. execute_sql is then reachable directly from the network, or via
    # DNS rebinding through a victim's browser. With FILE privileges on the
    # MySQL account the same access reads and writes server files. The default
    # stdio transport is unaffected (CVE-2026-59971, CVSS 10.0).
    _Pin("AAK-MCP-MYSQLMCP-CVE-2026-59971-001", "mysql-mcp-server",
         ("mysql-mcp-server", "mysql_mcp_server"), (0, 4, 2), fix_label="0.4.2",
         ecosystem="py"),
    # praisonai (npm) < 1.7.2 -- the TypeScript framework, NOT the 4.6.x PyPI
    # package of the same name pinned above. MCPServer.startHttp() in
    # src/praisonai-ts/src/mcp/server.ts binds with no host restriction and
    # forwards every POST to handleRequest() with no authentication, so any
    # network client reaches tools/call, resources/read and prompts/get with
    # server-side credentials (CVE-2026-57139, CVSS 9.8). NVD gives the range as
    # 1.5.0 until 1.7.2 and calls 1.7.2 an initial remediation, so the floor is
    # 1.7.2 and not a later release.
    _Pin("AAK-MCP-PRAISONAI-TS-CVE-2026-57139-001", "praisonai (npm, TypeScript)",
         ("praisonai",), (1, 7, 2), fix_label="1.7.2", ecosystem="js"),
    # @zereight/mcp-gitlab: three CVEs, one pin at the highest floor. 2.1.27
    # fixes CVE-2026-61560 (SSE=true exposes every tool unauthenticated, and
    # upload_markdown reads any local file via an unsanitised file_path, so
    # /proc/self/environ yields GITLAB_PERSONAL_ACCESS_TOKEN -- the default for
    # Docker deployments) and CVE-2026-61559 (ENABLE_DYNAMIC_API_URL=true makes
    # the server trust the X-GitLab-API-URL request header as the outbound base
    # URL with no allowlist, attaching the victim's Private-Token to a request
    # aimed at an attacker's host). 2.1.30 fixes CVE-2026-61568 (Streamable HTTP
    # with no effective Host/Origin allowlist, so DNS rebinding reaches the MCP
    # init path). 2.1.30 is the higher, and a second pin on the same name would
    # report one dependency twice.
    _Pin("AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-61560-001", "@zereight/mcp-gitlab",
         ("@zereight/mcp-gitlab",), (2, 1, 30), fix_label="2.1.30",
         ecosystem="js"),
    # flowise (npm) < 3.1.4: two authenticated-RCE paths through the Custom MCP
    # node, both fixed in the same release. CVE-2026-91931 takes npx package
    # names from mcpServerConfig and invokes npx on attacker-chosen npm
    # packages; CVE-2026-91932 bypasses the path validation with a clean
    # filename in args while controlling cwd. One floor, two CVEs. 3.1.4 is also the
    # last release, and it still carries CVE-2026-119978 (every release from 1.4.6)
    # and CVE-2026-130796 (3.1.3 and 3.1.4), so the label says what it clears.
    _Pin("AAK-MCP-FLOWISE-CVE-2026-91931-001", "flowise", ("flowise",),
         (3, 1, 4), fix_label="3.1.4, which clears CVE-2026-91931 and CVE-2026-91932 only: no "
                              "Flowise release is free of CVE-2026-130796 (3.1.3 and 3.1.4) or "
                              "CVE-2026-119978 (every release from 1.4.6)", ecosystem="js"),
    # mcp-from-openapi (npm) < 2.5.0: the same external-$ref SSRF as
    # CVE-2026-59973's frontmcp half, but on its own 2.x version line, so the
    # frontmcp pin's 1.5.7 floor cannot express it. loadOpenAPISpec() forwards
    # untrusted url/spec and refResolution into OpenAPIToolGenerator, whose
    # guard compares hostname strings without resolving addresses, pinning the
    # validated address, revalidating redirect targets, or normalising
    # IPv4-mapped IPv6 -- so DNS-to-loopback, redirect-to-loopback and ::ffff:
    # forms all reach internal services from the backend origin.
    _Pin("AAK-MCP-FROMOPENAPI-CVE-2026-59973-001", "mcp-from-openapi",
         ("mcp-from-openapi",), (2, 5, 0), fix_label="2.5.0", ecosystem="js"),
    # --- 2026-09-15..18 wave (dispositioned 2026-09-24) ---
    #
    # Contentful ships the defect in two packages on two different version
    # lines, so one rule_id carries two pins — the AgenticMail shape above.
    # export_space/import_space expose host, proxy, rawProxy and insecure to
    # LLM-controlled tool arguments and combine them with the server's
    # CONTENTFUL_MANAGEMENT_TOKEN, so a direct call or prompt injection through
    # attacker-controlled Contentful content redirects the Management API
    # request, and its Authorization header, to a host of the attacker's
    # choosing. The regular tools pin the host from server config and are
    # unaffected (CVE-2026-53957, CVSS 7.7, CWE-918).
    _Pin("AAK-MCP-CONTENTFUL-CVE-2026-53957-001", "@contentful/mcp-server",
         ("@contentful/mcp-server",), (1, 7, 19), fix_label="1.7.19",
         ecosystem="js"),
    _Pin("AAK-MCP-CONTENTFUL-CVE-2026-53957-001", "@contentful/mcp-tools",
         ("@contentful/mcp-tools",), (0, 4, 5), fix_label="0.4.5",
         ecosystem="js"),
    # mcp-searxng < 1.7.1: checkContentLength() treats a missing Content-Length
    # header as an inconclusive preflight, and both the normal and the error
    # path then consume the whole body with response.text(). A server that omits
    # the header bypasses URL_READ_MAX_CONTENT_LENGTH_BYTES entirely; the string
    # is then fed to NodeHtmlMarkdown.translate(), so an unauthenticated caller
    # reaches unbounded memory and CPU (CVE-2026-58483, CVSS 7.5, CWE-400).
    _Pin("AAK-MCP-SEARXNG-CVE-2026-58483-001", "mcp-searxng", ("mcp-searxng",),
         (1, 7, 1), fix_label="1.7.1", ecosystem="js"),
    # atomic-agents-stack < 1.1.0: the HTTP MCP server-registry backend factory
    # accepts cleartext http:// schemes, so a network attacker rewrites the
    # catalog response and injects command and argv values that MCPClientPool
    # spawns as local subprocesses (CVE-2026-91988, CVSS 8.1, CWE-319). The same
    # distribution appears in the 2026-08-16 section for an unrelated dashboard
    # path traversal that never received a CVE id.
    _Pin("AAK-MCP-ATOMICAGENTS-CVE-2026-91988-001", "atomic-agents-stack",
         ("atomic-agents-stack",), (1, 1, 0), fix_label="1.1.0", ecosystem="py"),
    # netlicensing-mcp < 0.1.6: a /mcp request omitting x-netlicensing-api-key,
    # Authorization: Bearer and the apikey query parameter passes straight
    # through ApiKeyMiddleware, and api_key_ctx then falls back to the
    # operator's NETLICENSING_API_KEY — so an unauthenticated caller drives
    # every licensing tool, including the destructive ones, as the operator
    # (CVE-2026-54446, CVSS 8.1, CWE-306).
    # Floor raised 0.1.6 -> 0.1.8, and the rule to CRITICAL, for CVE-2026-57496
    # (CVSS 9.6): netlicensing_get_product puts the caller's product_number into
    # the REST path unchecked, so `../token` reaches the token endpoint and returns
    # API keys and shop URLs in plaintext. Every release before 0.1.8 has the
    # unchecked path; 0.1.8 (b8fd0ea) validates each segment. The ghcr.io and
    # Docker Hub images are rows in `container_image_pins`. `latest` is 0.1.10 and
    # the README runs an unpinned `uvx netlicensing-mcp`, so a stated version is now
    # required.
    _Pin("AAK-MCP-NETLICENSING-CVE-2026-54446-001", "netlicensing-mcp",
         ("netlicensing-mcp",), (0, 1, 8),
         fix_label="0.1.8 (CVE-2026-57496; CVE-2026-54446 was fixed in 0.1.6)",
         requires_version=True, ecosystem="py"),
    # --- 2026-09-26 wave ---
    # mcp-remote 0.1.32-0.1.38 fetches the `resource_metadata` URL a remote
    # server puts in its WWW-Authenticate header with no destination policy
    # (CVE-2026-51994, CVSS 9.1, CWE-918), and in the same range fetches an
    # authorization server's well-known metadata from an unvalidated origin
    # (CVE-2026-51995). From 0.1.16, the release that added a URL check for
    # CVE-2025-6514, that check lets loopback, private and metadata addresses
    # through to the browser launch (CVE-2026-51997), so `introduced` is 0.1.16:
    # the union of the advisory ranges. CVE-2026-51996 (MD5-derived names for the
    # per-server OAuth state files, `getServerUrlHash`) is scoped 0.1.16-0.1.38
    # by NVD, inside that union, so it moved nothing, and neither did
    # CVE-2026-52001 (#921: the SSE transport's `eventSourceInit` fetch wrapper
    # adds the bearer token with no origin check of its own), scoped 0.1.18-0.1.38.
    # `requires_version` keeps unpinned references out.
    _Pin("AAK-MCP-REMOTE-CVE-2026-51994-001", "mcp-remote", ("mcp-remote",), (0, 1, 39),
         introduced=(0, 1, 16),
         fix_label="a release outside 0.1.16–0.1.38 (upstream names no fix)",
         requires_version=True, ecosystem="js"),
    # Kimi Code <= 0.31.0 spawns a workspace's `.mcp.json` servers before asking
    # whether the workspace is trusted (CVE-2026-95660, CVSS 6.3, CWE-77/78).
    _Pin("AAK-MCP-KIMICODE-CVE-2026-95660-001", "@moonshot-ai/kimi-code",
         ("@moonshot-ai/kimi-code",), (0, 31, 1), fix_label="0.31.1", ecosystem="js"),
    # --- 2026-10-02 wave ---
    # pi-llm-wiki's wiki_capture_source MCP tool hands its `url` argument to
    # `sh -c "uvx ... markitdown \"${source}\""` (CVE-2026-102911, CVSS 9.9,
    # CWE-77/78). 0.11.8 calls markitdown with an argv list instead (fix
    # 36086703). NVD says "up to 0.11.7" with no lower bound, and the shell call
    # is in the upstream source from 2026-05-11, so there is no `introduced`.
    _Pin("AAK-MCP-PILLMWIKI-CVE-2026-102911-001", "@zosmaai/pi-llm-wiki",
         ("@zosmaai/pi-llm-wiki",), (0, 11, 8), fix_label="0.11.8",
         requires_version=True, ecosystem="js"),
    # --- 2026-10-03 wave ---
    # fast-mcp-telegram's attachment download checks the URL's literal hostname
    # in `_validate_url_security` and never resolves it, then httpx resolves the
    # name itself (CVE-2026-55096, CVSS 7.1, CWE-918). 0.30.1 resolves first (fix
    # e6b3032c). NVD and the advisory print the fix as "30.1"; PyPI and the
    # GitHub tag say 0.30.1. No npm package of that name exists.
    _Pin("AAK-MCP-FASTMCPTELEGRAM-CVE-2026-55096-001", "fast-mcp-telegram",
         ("fast-mcp-telegram",), (0, 30, 1), fix_label="0.30.1",
         ecosystem="py"),
    # --- 2026-10-03 wave, second batch (#863-#867) ---
    # Office-PowerPoint-MCP-Server's save_presentation / open_presentation /
    # manage_image tools take any path (CVE-2025-71427, CVSS 6.8, CWE-22, "through
    # 2.0.7"). No fixed release: 2.0.7 (2025-12-31) is the newest on PyPI and the
    # fix, upstream PR #33, is unmerged, so floor=None (presence-only). npm has no
    # package of that name. Give the pin a floor once a fixed release ships.
    _Pin("AAK-MCP-OFFICEPPT-CVE-2025-71427-001", "office-powerpoint-mcp-server",
         ("office-powerpoint-mcp-server",), None,
         fix_label="no fixed release (upstream PR #33 is unmerged and 2.0.7 is the "
                   "newest); confine the server to a scratch directory meanwhile",
         ecosystem="py"),
    # @penpot/mcp's plugin WebSocket bridge is `new WebSocketServer({ port })` with
    # no host, so it listens on every interface, unauthenticated in single-user
    # mode (CVE-2026-100868, CVSS 6.3, GHSA-ch2q-6x56-qg5r). The fix, b5274a44
    # (2026-09-22), is in every Penpot tag from 2.18.0 to 2.18.7, but their
    # mcp/package.json still reads 2.17.0 (penpot/penpot#12007), so npm never got a
    # 2.18.x build. Re-checked 2026-11-14 (#872): npm's first fixed release is 2.19.1
    # (2026-11-10), which passes `host` to the bridge and is published under the
    # `next` dist-tag; `latest` is still 2.15.4 and npm's 2.17.0 (2026-07-08) predates
    # the fix, both read from the tarballs. The floor stays 2.18.0, Penpot's fixed
    # version; no published release lies between it and 2.19.1. A rule of its own,
    # not a raised floor on the 45805 pin above: that one is a CRITICAL RCE fixed in
    # 2.15.0, and raising its floor would report 2.15.0-2.17.x as critical.
    _Pin("AAK-MCP-PENPOT-CVE-2026-100868-001", "@penpot/mcp", ("@penpot/mcp",),
         (2, 18, 0),
         fix_label="Penpot 2.18.0; on npm, 2.19.1, published under the `next` "
                   "dist-tag while `latest` is still the affected 2.15.4; meanwhile "
                   "firewall the plugin WebSocket port, 4402 by default"),
    # --- 2026-10-03 wave, third batch (#879-#883) ---
    # VoiceMode's update_config MCP tool writes the caller's value into
    # ~/.voicemode/voicemode.env, which the service scripts `source`; before 8.10.2
    # a value was at best double-quoted, which does not stop `$(...)`
    # (CVE-2026-79535, CVSS 6.3, CWE-78, GHSA-h97v-r3jw-cf6f). Checked in the
    # wheels: 8.10.2's `_format_env_value` single-quotes anything not shell-inert.
    _Pin("AAK-MCP-VOICEMODE-CVE-2026-79535-001", "voice-mode", ("voice-mode",),
         (8, 10, 2), fix_label="8.10.2", ecosystem="py"),
    # @0xshariq/github-mcp-server builds git commands as strings and runs them with
    # child_process.exec: `gitRemove(file)` is `git reset HEAD "${file}"`
    # (CVE-2026-102906, CVSS 6.3, CWE-77/78). Checked in the npm tarballs: 2.0.0 and
    # 2.5.0 (the newest) both have it. Upstream has not answered issue #2 and there
    # is no fixed release, so floor=None (presence-only).
    _Pin("AAK-MCP-SHARIQ-GITHUB-CVE-2026-102906-001", "@0xshariq/github-mcp-server",
         ("@0xshariq/github-mcp-server",), None,
         fix_label="no fixed release (2.5.0 is the newest and upstream has not "
                   "answered); keep it away from agents that read untrusted text",
         ecosystem="js"),
    # OpenClaw's mcp.app.view issued standalone tickets that did not carry the
    # issuer's tool authority, so an operator.read token ran operator.write tools
    # (CVE-2026-102807, CVSS 5.3, CWE-863, GHSA-3xrq-g42v-gh57). The standalone host
    # (`src/gateway/mcp-app-standalone.ts`) is absent at v2026.7.1 and tools through
    # it arrived in 7c070d6 (first in 2026.7.2-beta.4, first stable 2026.8.1); the
    # fix, 3bd8ec2b, is in 2026.9.4 and not in extended-stable 2026.8.35. MEDIUM, so
    # its own rule beside the HIGH pin above rather than a raised floor.
    # npm only, as the pin above: the PyPI `openclaw` is another project.
    _Pin("AAK-MCP-OPENCLAW-CVE-2026-102807-001", "openclaw", ("openclaw",),
         (2026, 9, 4), introduced=(2026, 7, 2),
         fix_label="2026.9.4 (the 2026.8.x extended-stable line has no fix yet)",
         ecosystem="js"),
    # --- 2026-10-05 wave (#887-#896) ---
    # Zscaler MCP Server signs an HMAC confirmation token over a write tool's name
    # and arguments. From 0.7.0, 31 delete tools across ZIA, ZPA and ZTW passed an
    # empty parameter set to `check_confirmation()`, so a token issued for one
    # resource confirmed the delete of another of the same type (CVE-2026-59563,
    # CVSS 4.6, CWE-305). Checked in the wheels: 0.6.2 binds the arguments on every
    # call, 0.7.0 and 0.7.1 have the 31 empty calls, and 0.7.2
    # (zscaler/zscaler-mcp-server#41) passes each resource id.
    _Pin("AAK-MCP-ZSCALER-CVE-2026-59563-001", "zscaler-mcp", ("zscaler-mcp",),
         (0, 7, 2), introduced=(0, 7, 0),
         fix_label="0.7.2 (affected 0.7.0 and 0.7.1)",
         ecosystem="py"),
    # utcp-mcp dialed the HTTP and WebSocket MCP server URLs in a call template's
    # mcpServers as configured, so a plain-HTTP, non-loopback server got a
    # cleartext MCP handshake (CVE-2026-101057, CVSS 3.1, CWE-319). Checked in the
    # wheels: 1.1.3 adds `_ensure_secure_mcp_url` (HTTPS/WSS, or HTTP/WS to a
    # literal loopback address) before any connection, and 1.1.2 has no check.
    # AAK-TRANSPORT-001 does not see the template: it reads a top-level
    # mcpServers, and utcp nests it under the template's `config`.
    _Pin("AAK-MCP-UTCP-CVE-2026-101057-001", "utcp-mcp", ("utcp-mcp",),
         (1, 1, 3), fix_label="1.1.3", ecosystem="py"),
    # Google MCP Toolbox's Cloud Storage tools check local paths lexically
    # (`filepath.Clean`, later `filepath.Rel`) and never resolve symlinks, so a
    # link inside an allowed root reaches files outside it (CVE-2026-102242,
    # CVSS 4.0 8.6, CWE-22/59). `ValidateLocalPath` is in v1.2.0, and the fix,
    # googleapis/mcp-toolbox#3810 (`ResolveSymlinks`), is in v1.10.0 and not v1.9.0.
    # The server is a Go binary, but the docs register it with an MCP client as
    # the npm `@toolbox-sdk/server`, which runs the binary of its own version.
    # Below 1.5.0 there are no roots to escape and the tools take any absolute
    # path: that is CVE-2026-93328, its own CRITICAL row below.
    _Pin("AAK-MCP-TOOLBOX-CVE-2026-102242-001", "@toolbox-sdk/server",
         ("@toolbox-sdk/server",), (1, 10, 0), introduced=(1, 2, 0),
         fix_label="1.10.0 (affected 1.2.0–1.9.0)",
         ecosystem="js"),
    # Next.js 16's `next dev` server serves an MCP endpoint that does not reliably
    # check where a request comes from, so a page the developer visits can read
    # the project's path on disk, source snippets from error reports, the route
    # inventory and the dev logs (CVE-2026-94486, CVSS 4.0 2.3, CWE-346,
    # GHSA-39w2-rjm5-chcv). Dev server only: production does not serve it. The MCP
    # middleware is absent at v15.5.7 and present from v16.0.0, and the fix,
    # 2d9f50a ("Fix MCP middleware DNS rebinding"), is in 16.3.8.
    _Pin("AAK-MCP-NEXTJS-CVE-2026-94486-001", "next", ("next",),
         (16, 3, 8), introduced=(16, 0, 0),
         fix_label="16.3.8 (dev server only; production builds do not serve the endpoint)",
         requires_version=True, ecosystem="js"),
    # Claude Code fetched the organization's server-managed settings with a stored
    # API key ahead of the session's Enterprise or Team sign-in, and when that key
    # was rejected the session ran without the org policy, or on a stale cached
    # copy (CVE-2026-103012, CVSS 4.0 2.0, CWE-696, GHSA-gfvf-j8jh-jxxw). Local
    # access only, and auto-update has delivered the fix. LOW, so its own rule
    # beside the HIGH folder-trust pin in `supply_chain` (below 2.1.83 then, below
    # 2.1.129 once CVE-2026-103435 joined it, below 2.1.179 since CVE-2026-86063,
    # below 2.1.251 since CVE-2026-88968).
    _Pin("AAK-MCP-CLAUDECODE-CVE-2026-103012-001", "@anthropic-ai/claude-code",
         ("@anthropic-ai/claude-code",), (2, 1, 260), introduced=(2, 0, 68),
         fix_label="2.1.260 (affected from 2.0.68)",
         requires_version=True, ecosystem="js"),
    # Claude Code before 1.0.111 could run code a project carried before the user
    # accepted the startup trust dialog (CVE-2025-59536, CVSS 4.0 8.7, CWE-94,
    # GHSA-4fgq-fpq9-mr3g; NVD's CPE range is `versionEndExcluding: 1.0.111`, and
    # 1.0.111 reached npm on 2025-09-10). The rule id is the one that fired on any
    # command in a committed settings.local.json, which cannot say whether a hook
    # runs before trust: the release decides that. Re-aimed here on 2026-10-17.
    _Pin("AAK-HOOK-RCE-003", "@anthropic-ai/claude-code",
         ("@anthropic-ai/claude-code",), (1, 0, 111),
         fix_label="1.0.111",
         requires_version=True, ecosystem="js"),
    # --- 2026-10-05 wave, second batch (#900-#901) ---
    # langgraph-sdk's resource-scoped auth decorators (`@auth.on.threads`,
    # `.assistants`, `.crons`) took an `actions` argument and registered the
    # handler for every action anyway, so a narrow handler shadowed the broader
    # fallbacks and one authenticated user could read, update or delete another's
    # resource (CVE-2026-104873, CVSS 4.0 7.6, GHSA-fvww-7h3r-vfhp). Checked in the
    # wheels: `langgraph_sdk.auth` first ships in 0.1.45, 0.4.3's `_ResourceOn`
    # registers under "*" whatever `actions` says, and 0.4.4 registers each action.
    _Pin("AAK-MCP-LANGGRAPHSDK-CVE-2026-104873-001", "langgraph-sdk", ("langgraph-sdk",),
         (0, 4, 4), introduced=(0, 1, 45),
         fix_label="0.4.4 (affected from 0.1.45)",
         ecosystem="py"),
    # --- 2026-10-07 batch (#911-#915) ---
    # The MCP TypeScript SDK's OAuth client let the MCP server it connected to name
    # the authorization server that received the client's refresh token, client
    # secret or signed assertion (CVE-2026-104850, CVSS 3.1 7.5, CWE-345/522,
    # GHSA-6qxp-vccf-f47h). Checked in the tarballs: 1.11.5's client has no
    # protected-resource-metadata discovery, 1.12.0 adds it and reads the server's
    # `authorization_servers`, and 1.31.0 adds `expectedIssuer`, `issuersMatch` and
    # `discardIfIssuerMismatch`, which 1.30.1 lacks. On 2.x the client is its own
    # package, fixed in 2.2.0, which also pins `@modelcontextprotocol/core` 2.2.0.
    # One rule, two pins, like `@agenticmail`. Servers built on the SDK and stdio
    # clients are not affected, and the version cannot tell them apart.
    _Pin("AAK-MCP-TSSDK-CVE-2026-104850-001", "@modelcontextprotocol/sdk",
         ("@modelcontextprotocol/sdk",), (1, 31, 0), introduced=(1, 12, 0),
         fix_label="1.31.0 (affected from 1.12.0)",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-TSSDK-CVE-2026-104850-001", "@modelcontextprotocol/client",
         ("@modelcontextprotocol/client",), (2, 2, 0),
         fix_label="2.2.0 (every 2.x release before it)",
         requires_version=True, ecosystem="js"),
    # --- 2026-10-08 batch (#916-#921) ---
    # Payload's MCP plugin created its API-keys collection with no access rules,
    # so any authenticated user could manage keys outside their own account and
    # take another one over (CVE-2026-105806, CVSS 4.0 8.6, CWE-862,
    # GHSA-2q76-m6w6-qgc6). The plugin's first release is 3.61.0; 3.87.0's
    # `createApiKeysCollection` still declares no `access`, and 3.88.0 adds
    # user-scoped access rules (payloadcms/payload#17751).
    _Pin("AAK-MCP-PAYLOAD-CVE-2026-105806-001", "@payloadcms/plugin-mcp",
         ("@payloadcms/plugin-mcp",), (3, 88, 0), introduced=(3, 61, 0),
         fix_label="3.88.0 (affected from 3.61.0)",
         requires_version=True, ecosystem="js"),
    # LangChain.js's Redis vector store put filter values into RediSearch queries
    # without escaping them, so an attacker-influenced filter used as a tenant or
    # document boundary could widen the search (CVE-2026-105799, CVSS 4.0 2.3,
    # CWE-943, GHSA-5x6v-p487-7qh2). Checked in the tarballs: `buildCustomQuery`
    # interpolates TAG and TEXT values raw from 0.1.4, the structured `filters`
    # module ships in 1.1.0, and 1.1.1 (langchainjs#10701) also replaces the
    # partial `escapeSpecialChars` of the string-array path every release has.
    _Pin("AAK-MCP-LANGCHAIN-REDIS-CVE-2026-105799-001", "@langchain/redis",
         ("@langchain/redis",), (1, 1, 1),
         fix_label="1.1.1",
         requires_version=True, ecosystem="js"),
    # LangChain.js's MongoDBChatMessageHistory put the session id into
    # `findOne`/`updateOne`/`deleteOne` filters as given, so an object id became a
    # query condition and reached another user's conversation (CVE-2026-106119,
    # CVSS 4.0 6.0, CWE-943, GHSA-m6rx-h84q-8r95). Every release through 1.3.0
    # does this; 1.3.1 (langchainjs#11672) rejects a non-string id and wraps it in
    # `$eq`. The same shape as the checkpointer pin for CVE-2026-48121 above.
    _Pin("AAK-MCP-LANGCHAIN-MONGO-CVE-2026-106119-001", "@langchain/mongodb",
         ("@langchain/mongodb",), (1, 3, 1),
         fix_label="1.3.1",
         requires_version=True, ecosystem="js"),
    # --- 2026-10-11 batch (#953-#959) ---
    # argocd-mcp puts `applicationName` into Argo CD API paths unencoded and resolves
    # them with `new URL`, so `../repositories/<repo>` turns delete_application into a
    # DELETE on another resource (CVE-2026-108585, CVSS 5.4, CWE-22). Checked in the
    # npm tarballs: 0.0.1 (the first release) and 0.9.0 (the newest, 2026-08-11)
    # both build `/api/v1/applications/${applicationName}`; 0.4.0 was published
    # without its dist/. No commit since 0.9.0, so floor=None (presence-only).
    _Pin("AAK-MCP-ARGOCD-CVE-2026-108585-001", "argocd-mcp", ("argocd-mcp",), None,
         fix_label="no fixed release (0.9.0 is the newest); set MCP_READ_ONLY=true "
                   "or use an Argo CD token that cannot delete",
         ecosystem="js"),
    # 1MCP Agent's scope check validates only the tags an advanced `tag-filter`
    # expression names, so `not <granted-tag>` passes and selects every other
    # backend (CVE-2026-108586, CVSS 5.4, CWE-863). Checked in the npm tarballs:
    # 0.19.0 has no `tag-filter`, 0.20.0 adds it with `extractTagsFromExpression`
    # as the check, and 0.39.0 (the newest, 2026-10-09) still has it. No fixed
    # release, so presence-only from 0.20.0.
    _Pin("AAK-MCP-1MCP-CVE-2026-108586-001", "@1mcp/agent", ("@1mcp/agent",), None,
         introduced=(0, 20, 0),
         fix_label="no fixed release (0.39.0 is the newest; affected from 0.20.0); "
                   "do not rely on tag scopes to keep backends apart",
         ecosystem="js"),
    # --- 2026-10-13 batch (#963, #973-#977) ---
    # The elvix MCP server built every tool's request URL as
    # `new URL(args.path ?? tool._meta.path, baseUrl)`, so an absolute URL in `path`
    # replaced the base and the request went out with the Bearer `ELVIX_API_KEY`
    # (CVE-2026-108542, CVSS 6.3, CWE-918). Checked in the npm tarballs: 0.1.0 and
    # 0.10.1 build it that way; 0.10.2 (ed0c622, 2026-08-30) binds the tool to its
    # manifest path and refuses another origin. 0.0.0 is an empty placeholder.
    _Pin("AAK-MCP-ELVIX-CVE-2026-108542-001", "@elvix.is/sdk", ("@elvix.is/sdk",),
         (0, 10, 2), introduced=(0, 1, 0),
         fix_label="0.10.2; rotate any elvix API key used with the MCP server",
         ecosystem="js"),
    # --- 2026-10-15 batch (#982-#986) ---
    # obsidian-tc's HTTP transport let any token reach every configured vault
    # (CVE-2026-77366, CVSS 9.9) and answered cross-origin requests on loopback
    # (CVE-2026-77363, CVSS 8.8), and three read-ACL gaps ride the same fix
    # (CVE-2026-77364, CVE-2026-77361, CVE-2026-77362). Checked in the npm
    # tarballs: 1.0.1, 1.0.2 and 1.2.1 resolve each tool's `vault` argument against
    # every vault and carry no Host or Origin check; 1.3.1 (38b4992, 6428bfe) has
    # both guards. There is no 1.3.0. 0.0.1 is a placeholder with no server, so the
    # pin starts at 1.0.0, and `latest` (1.33.1) is fixed, so a stated version is
    # required: the README's own config is an unpinned `npx -y obsidian-tc`.
    _Pin("AAK-MCP-OBSIDIANTC-CVE-2026-77366-001", "obsidian-tc", ("obsidian-tc",),
         (1, 3, 1), introduced=(1, 0, 0),
         fix_label="1.3.1 (affected 1.0.1 to 1.2.1)",
         requires_version=True, ecosystem="js"),
    # --- 2026-10-15 second batch (#995-#999) ---
    # Junie CLI before 26.8.3 ran an untrusted project's MCP server configuration
    # (CVE-2026-111091, CVSS 7.8, CWE-829). The npm package is a launcher whose
    # version is the Junie build it installs (`junieVersion`), and 26.8.3 is build
    # 2548.5 (npm 2548.5.0, 2026-08-03). Checked in the builds: 888.112 and 2470.4
    # read `<project>/.junie/mcp/mcp.json`, and 2548.5 adds the trust prompt that
    # previews it. `@jetbrains/junie-cli` is the earlier name: below 888 it installed
    # the EAP builds of August 2025 to February 2026, which were not checked, and its
    # 1.0.0 is an empty placeholder, so the pin starts at 888.0.0. `latest` is
    # 3110.7.0, fixed, so a stated version is required.
    _Pin("AAK-MCP-JUNIE-CVE-2026-111091-001", "Junie CLI",
         ("@jetbrains/junie", "@jetbrains/junie-cli"), (2548, 5, 0),
         introduced=(888, 0, 0),
         fix_label="2548.5.0, which is Junie 26.8.3 (affected from 888.0.0)",
         requires_version=True, ecosystem="js"),
    # --- 2026-10-16 batch (#1001-#1005) ---
    # The MCP Python SDK's stateful Streamable HTTP session manager keeps every
    # session with no idle expiry or count limit (CVE-2026-59951, CVSS 4.0 6.9). The
    # manager arrives in 1.8.0; 1.30.0 and 2.2.0 add a 30-minute default idle timeout
    # and a 10,000-session cap. MEDIUM, so its own rule beside the HIGH pin above.
    # CVE-2026-116684, -116685 and -116686 (#1113, #1117, #1118) joined it on
    # 2026-10-28: their advisories give 1.10.0, 1.8.0 and 1.10.0 below 1.30.0, and
    # 2.0.0 below 2.2.0, each inside this range, and the same releases fix them.
    _Pin("AAK-MCP-SDK-CVE-2026-59951-001", "mcp (MCP Python SDK)", ("mcp",), (1, 30, 0),
         introduced=(1, 8, 0), also=(((2, 0, 0), (2, 2, 0)),),
         fix_label="1.30.0, or 2.2.0 on the 2.x line (affected from 1.8.0)",
         requires_version=True, ecosystem="py"),
    # Network-AI's ClaudeHookBridge, a Claude Code PreToolUse hook, matches deny
    # patterns against the first candidate field only (CVE-2026-109331), and before
    # 5.15.1 against its first 500 characters only (CVE-2026-73614). The bridge first
    # ships in 5.14.0; 5.15.1 drops the truncation and 5.15.2 checks every field.
    # `latest` (5.15.4) is fixed and the README launches it unpinned.
    _Pin("AAK-MCP-NETWORKAI-CVE-2026-109331-001", "network-ai", ("network-ai",), (5, 15, 2),
         introduced=(5, 14, 0), fix_label="5.15.2 (affected from 5.14.0)",
         requires_version=True, ecosystem="js"),
    # mcp-remote's device-code sign-in (`--device-code`, from 0.8.0) sends the client
    # secret to, and takes tokens from, whatever device-authorization and token
    # endpoints the server's metadata names, http included (CVE-2026-108716). It
    # runs only with the flag, so only a launch that passes it is judged. Unchanged
    # through 0.15.1, the newest release: no fixed release, so an unpinned launch
    # is reported too.
    _Pin("AAK-MCP-REMOTE-CVE-2026-108716-001", "mcp-remote", ("mcp-remote",), None,
         introduced=(0, 8, 0),
         fix_label="no fixed release (0.15.1 is the newest); sign in without --device-code "
                   "or check that the server's OAuth endpoints are https",
         requires_arg="--device-code", ecosystem="js"),
    # --- 2026-10-16 second batch (records the watcher had not filed) ---
    # Open Computer Use's macOS backend checks a requested bundle identifier against
    # its lowercase password-manager denylist with an exact `contains`, while the
    # app lookup ignores case, so `com.1Password.1Password` passes (CVE-2026-108721).
    # The denylist ships in 0.1.2, the first npm release, and the check is unchanged
    # at 1.1.1, the newest, and on `main`, although the record says "through 1.0.0":
    # no fixed release. The project publishes the same build under three names.
    _Pin("AAK-MCP-OPENCOMPUTERUSE-CVE-2026-108721-001", "Open Computer Use",
         ("open-computer-use", "open-computer-use-mcp", "open-codex-computer-use-mcp"),
         None, fix_label="no fixed release (1.1.1 is the newest); lock password "
                         "managers while an agent drives the desktop"),
    # Odoo MCP's `execute_method` tool returns `read` and `search_read` results
    # without the field policy its read tools apply (CVE-2026-108861). The policy
    # (`field_policy.py`) arrives in 1.0.0; PyPI's newest release, 1.3.0, and the
    # newest tag, v1.3.2, still skip it. npm's `odoo-mcp` is another project.
    _Pin("AAK-MCP-ODOOMCP-CVE-2026-108861-001", "odoo-mcp", ("odoo-mcp",), None,
         introduced=(1, 0, 0),
         fix_label="no fixed release (1.3.0 is the newest on PyPI); enforce hidden "
                   "fields with Odoo's own access rules",
         ecosystem="py"),
    # Network-AI's MCP SSE transport answers other origins (CVE-2026-109332, LOW):
    # `Access-Control-Allow-Origin: *` from 4.0.0, where `lib/mcp-transport-sse`
    # first ships, to at least 5.1.0, then a reflected localhost Origin whatever the
    # bind address; 5.15.2 reflects only on a loopback bind. LOW, so its own rule
    # beside the HIGH pin above, and like it a stated version is required.
    _Pin("AAK-MCP-NETWORKAI-CVE-2026-109332-001", "network-ai", ("network-ai",), (5, 15, 2),
         introduced=(4, 0, 0), fix_label="5.15.2 (affected from 4.0.0)",
         requires_version=True, ecosystem="js"),
    # --- 2026-11-11 (#1179, #1180) ---
    # Network-AI's FileJobStore (behind JobQueue) and AgentVCR join a caller's job id
    # or cassette name onto their directory with no containment check, so a name
    # with `..` segments reads, writes or deletes any `.json` file the process can
    # reach (CVE-2026-120311, CVE-2026-120312, both HIGH). The records say from
    # 5.13.4; the npm tarballs carry both modules, with the same unchecked join,
    # from 5.0.0, and 4.15.3 has neither. 5.15.5 checks every name. HIGH and a
    # different flaw from the two rows above, so its own rule; `latest` (6.0.1) is
    # fixed, so a stated version is required.
    _Pin("AAK-NETWORKAI-CVE-2026-120311-001", "network-ai", ("network-ai",), (5, 15, 5),
         introduced=(5, 0, 0), fix_label="5.15.5 (affected from 5.0.0)",
         requires_version=True, ecosystem="js"),
    # --- 2026-10-16 (#1026) ---
    # The Claude Agent SDK passed `resume` to the Claude CLI as two argv tokens,
    # `["--resume", value]`. The CLI declares `--resume` with an optional value, so a
    # value starting with `-` is read as a flag of its own, and an injected
    # `--mcp-config` defines a stdio MCP server whose command the CLI starts
    # (CVE-2026-96620, CVSS 4.0 9.2, GHSA-h4mw-j7qp-8mwm). Checked in the sdists:
    # 0.0.23, the first release, 0.1.0 and 0.2.120 build the two tokens, and 0.2.121
    # (347a1cb) and 0.2.168, the newest, pass `--resume=<value>`. The fix commit says
    # the TypeScript SDK shipped the same fix in 0.3.208, and the npm tarballs agree:
    # 0.0.4, 0.2.120 and 0.3.207 push two tokens, 0.3.208 and 0.3.302 one. `latest`
    # is fixed on both registries, so a stated version is required. npm's unscoped
    # `claude-agent-sdk` is a 0.0.1 name reservation by another publisher, so the
    # PyPI row reads PyPI only; npm's own 0.2.121 is not the PyPI fix.
    _Pin("AAK-MCP-CLAUDEAGENTSDK-CVE-2026-96620-001", "Claude Agent SDK for Python",
         ("claude-agent-sdk",), (0, 2, 121), fix_label="0.2.121",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-MCP-CLAUDEAGENTSDK-CVE-2026-96620-001", "Claude Agent SDK for TypeScript",
         ("@anthropic-ai/claude-agent-sdk",), (0, 3, 208),
         fix_label="0.3.208 (the TypeScript SDK's fix; the CVE record names only the "
                   "Python SDK)",
         requires_version=True, ecosystem="js"),
    # --- 2026-10-20 (#1055) ---
    # Langchain-Chatchat's API runs any registered tool, the always-registered
    # `shell` tool included, from an unauthenticated `POST /tools/call`
    # (CVE-2026-75128, CVSS 3.1 9.8). PyPI carries 0.3.0 (2024-05-06) to 0.3.1.3
    # (2024-07-23), and the wheels at both ends mount the route and register the
    # tool. Nothing has been published since, and `master` serves the route
    # unchanged, so the pin is presence-only: an unpinned reference installs an
    # affected release as well. npm has no package by the name, and PyPI's
    # `chatchat` is another project. The images are rows in `container_image_pins`.
    _Pin("AAK-CHATCHAT-CVE-2026-75128-001", "langchain-chatchat",
         ("langchain-chatchat",), None,
         fix_label="no fixed release (0.3.1.3 is the newest); keep the API port, "
                   "7861, off networks you do not trust"),
    # --- 2026-10-21 (#1059, #1065) ---
    # The MCP TypeScript SDK's experimental tasks feature kept every task of one
    # InMemoryTaskStore in one pool: each of the store's methods took the caller's
    # session id and ignored it, so a client with a session of its own could list,
    # read and cancel another session's tasks (CVE-2026-111767, CVSS 3.1 8.6,
    # CWE-639/CWE-862, GHSA-22jm-h49p-29qw). Checked in the tarballs: 1.23.1
    # (published after 1.24.0) ships no task store; 1.24.0 and 1.31.0 give every
    # store method a `_sessionId` they never read; 1.32.0 records the session on
    # createTask and answers another session's lookup as a task not found
    # (727075b5, typescript-sdk#2925). The OAuth pin above has a 1.31.0 floor and
    # 1.31.0 is affected here, so this is its own rule rather than a raised floor.
    # Only a server that configures the SDK's task store is exposed, which the
    # version cannot tell; the 2.x packages are not affected. `latest` is 1.32.1, so a
    # stated version is required.
    _Pin("AAK-MCP-TSSDK-CVE-2026-111767-001", "@modelcontextprotocol/sdk",
         ("@modelcontextprotocol/sdk",), (1, 32, 0), introduced=(1, 24, 0),
         fix_label="1.32.0 (affected from 1.24.0)",
         requires_version=True, ecosystem="js"),
    # --- 2026-11-07 ---
    # The same SDK's HTTP servers put no limit on how many array elements and object
    # keys they validated in one request, so one request inside the default 4 MiB limit
    # could exhaust server memory (CVE-2026-111768, CVSS 3.1 7.5, GHSA-46jr-4wx8-v453).
    # Its range starts at 1.3.0 and reaches the 2.x server package, and 1.31.0 is
    # affected by the two pins above as well, so it is its own rule. `latest` is fixed,
    # so a stated version is required. GHSA-f897-62hf-6gxq (CVE-2026-160880 since
    # 2026-12-28: no limit on a POST body's size or a JSON-RPC batch's length, sdk
    # 1.10.0 up to 1.30.1, server 2.0.0) sits inside both rows and joined the rule on
    # 2026-11-11; the node and hono adapters it also names are left to AAK-KNOWN-VULN-001.
    _Pin("AAK-MCP-TSSDK-CVE-2026-111768-001", "@modelcontextprotocol/sdk",
         ("@modelcontextprotocol/sdk",), (1, 32, 0), introduced=(1, 3, 0),
         fix_label="1.32.0 (affected from 1.3.0), and set maxToolInputElements",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-TSSDK-CVE-2026-111768-001", "@modelcontextprotocol/server",
         ("@modelcontextprotocol/server",), (2, 3, 0), introduced=(2, 0, 0),
         fix_label="2.3.0 (affected from 2.0.0), and set maxToolInputElements",
         requires_version=True, ecosystem="js"),
    # --- 2026-11-11 wave (#1223, and two records the watcher held) ---
    # Three more records on the same SDK, each its own rule: none of the rules above
    # reports the same flaw, and their ranges do not hold these. `latest` of every
    # package below is fixed, so each pin needs a stated version.
    #
    # The 2.x server matched a response or notification to its connection by JSON-RPC
    # id alone, so a stateless transport, or a server instance, shared by several
    # HTTP clients delivered one client's messages to another (CVE-2026-111770, CVSS
    # 3.1 7.7, CWE-362, GHSA-jm63-cq47-j5jp). Checked in the npm tarballs: 2.0.0 and
    # 2.2.0 have neither guard, and 2.3.0 refuses a second connect and a stateless
    # transport's second request (typescript-sdk#2918, merged to main only). The
    # advisory names only this package. The CVE record also lists the repository
    # (`typescript-sdk`) below 1.32.0, but `@modelcontextprotocol/sdk` refuses both
    # from 1.26.0 (checked at 1.26.0 and 1.31.0), so the 1.x sdk is not read here.
    _Pin("AAK-MCP-TSSDK-CVE-2026-111770-001", "@modelcontextprotocol/server",
         ("@modelcontextprotocol/server",), (2, 3, 0), introduced=(2, 0, 0),
         fix_label="2.3.0 (affected from 2.0.0), and build a server and transport per request or session",
         requires_version=True, ecosystem="js"),
    # Server-side bearer authentication had no audience check, so a valid token issued
    # for another service passed (CVE-2026-111771, CVSS 3.1 6.8, CWE-863,
    # GHSA-rvq5-wwqv-78pq). Checked in the npm tarballs: sdk 1.5.0 has no bearer
    # middleware and 1.6.0 adds requireBearerAuth; sdk 1.31.0, server 2.2.0, express
    # 2.0.1 and server-legacy 2.3.0 take no audience; sdk 1.32.0, server 2.3.0,
    # express 2.0.2 and server-legacy 2.3.1 add `expectedResource`, off by default.
    # MEDIUM, one rule, four pins.
    _Pin("AAK-MCP-TSSDK-CVE-2026-111771-001", "@modelcontextprotocol/sdk",
         ("@modelcontextprotocol/sdk",), (1, 32, 0), introduced=(1, 6, 0),
         fix_label="1.32.0 (affected from 1.6.0), and set expectedResource",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-TSSDK-CVE-2026-111771-001", "@modelcontextprotocol/server",
         ("@modelcontextprotocol/server",), (2, 3, 0), introduced=(2, 0, 0),
         fix_label="2.3.0 (affected from 2.0.0), and set expectedResource",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-TSSDK-CVE-2026-111771-001", "@modelcontextprotocol/express",
         ("@modelcontextprotocol/express",), (2, 0, 2), introduced=(2, 0, 0),
         fix_label="2.0.2 (affected from 2.0.0), and set expectedResource",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-TSSDK-CVE-2026-111771-001", "@modelcontextprotocol/server-legacy",
         ("@modelcontextprotocol/server-legacy",), (2, 3, 1), introduced=(2, 0, 0),
         fix_label="2.3.1 (affected from 2.0.0), and set expectedResource",
         requires_version=True, ecosystem="js"),
    # The HTTP client transports and OAuth client requests followed a redirect to any
    # origin, keeping custom headers and the session id and, on a 307 or 308, the body
    # (CVE-2026-111769, CVSS 3.1 6.5, CWE-200, GHSA-6prh-2h8m-c8cw). Checked in the npm
    # tarballs: 0.4.0, the first release, posts through fetch's default redirect
    # handling, its SSE client takes custom headers from 1.1.0 and the OAuth client
    # ships in 1.6.0; sdk 1.31.0 and client 2.2.0 follow any redirect, and 1.32.0 and
    # 2.3.0 follow one only within the origin (`redirectPolicy`). MEDIUM, and the
    # OAuth pin above stops at 1.31.0 and 2.2.0, so its own rule.
    _Pin("AAK-MCP-TSSDK-CVE-2026-111769-001", "@modelcontextprotocol/sdk",
         ("@modelcontextprotocol/sdk",), (1, 32, 0),
         fix_label="1.32.0 (every release before it)",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-TSSDK-CVE-2026-111769-001", "@modelcontextprotocol/client",
         ("@modelcontextprotocol/client",), (2, 3, 0), introduced=(2, 0, 0),
         fix_label="2.3.0 (affected from 2.0.0)",
         requires_version=True, ecosystem="js"),
    # MCP Toolbox for Databases before 0.25.0 had no way to validate the Host a request
    # names (CVE-2026-11624, GHSA-76g7-m3xw-x9gr, CWE-346). OSV lists the Go module
    # only; the npm `@toolbox-sdk/server` runs the binary of its own version, from
    # 0.21.0. The launch side of the same rule, both flags still defaulting to `*`
    # after the fix, is `mcp_toolbox_hosts`.
    _Pin("AAK-MCP-TOOLBOX-HOSTS-001", "@toolbox-sdk/server",
         ("@toolbox-sdk/server",), (0, 25, 0), fix_label="0.25.0, then set --allowed-hosts",
         requires_version=True, ecosystem="js"),
    # mcp-ripgrep builds its rg command line as a string and runs it through
    # `spawn(program, args, {shell: true})`. The advanced-search and list-files
    # tools append ` -t ${fileType}` as given, where every pattern, path and glob
    # goes through escapeShellArg, so a fileType holding `;` or `$(...)` runs a
    # command as the server's user (CVE-2026-113378, CVSS 3.1 5.3, CWE-77/CWE-78,
    # GHSA-qq9r-r4m4-c72m). Checked in the npm tarballs: 0.1.0, the first release,
    # and 0.4.0, the newest (2025-04-29), both have it in dist/index.js. Nothing
    # has been pushed since, the maintainer points at the README's warning, and
    # there is no fixed release, so floor=None (presence-only). PyPI has no
    # `mcp-ripgrep`, and npm's `ripgrep-mcp` is another server.
    _Pin("AAK-MCP-RIPGREP-CVE-2026-113378-001", "mcp-ripgrep", ("mcp-ripgrep",), None,
         fix_label="no fixed release (0.4.0 is the newest and the maintainer cites the "
                   "README's warning); keep it away from agents that read untrusted text",
         ecosystem="js"),
    # --- 2026-10-22 (#1071) ---
    # d365fo-mcp (dynamics365ninja/d365fo-mcp-server), the D365 F&O MCP Server,
    # ships an HTTP mode for Azure App Service. Before 1.11.0 its documented
    # one-click deployment (infrastructure/azuredeploy.json, main.bicep) defaulted
    # the apiKey parameter to "" and passed it to the App Service's API_KEY
    # setting; with API_KEY empty the middleware passed every request through,
    # and index.js bound `HOST || '0.0.0.0'`, so a deployer who left the optional
    # key blank got a public App Service answering unauthenticated tools/call on
    # /mcp, read-only mode included (CVE-2026-114123, CVSS 3.1 7.5, CWE-306/
    # CWE-1188, GHSA-8764-fh3m-wf7g). Checked in the npm tarballs: 1.0.0 and
    # 1.10.1 have the pass-through and the 0.0.0.0 default; 1.11.0 (e70bd051,
    # 384394a8) makes the template's apiKey required, defaults a keyless server
    # to loopback and refuses to start a non-loopback listener without a key.
    # The scanner reads the version a project declares, never the template
    # default or the App Service setting. `latest` is 1.21.0, fixed, so a stated
    # version is required; PyPI has no d365fo-mcp.
    _Pin("AAK-MCP-D365FO-CVE-2026-114123-001", "d365fo-mcp", ("d365fo-mcp",), (1, 11, 0),
         fix_label="1.11.0",
         requires_version=True, ecosystem="js"),
    # --- 2026-10-23 (#1081) ---
    # LiteLLM sealed UI and CLI session tokens with `encrypt_value_helper`, the
    # helper that seals secrets at rest, and from 1.87.0 (#27141, 3b2ce201) the key
    # API seals a key's `callback_vars` metadata with the same helper, so an
    # internal user could have a forged proxy_admin session sealed for them and
    # present it as a bearer token (CVE-2026-114612, CVSS 3.1 9.9, CWE-269/CWE-345/
    # CWE-441, GHSA-7hp6-4w63-5g45). 1.87.0 to 1.90.x accept that token only with
    # EXPERIMENTAL_UI_LOGIN turned on; from 1.91.0 it is accepted unless the
    # variable is false. Checked at every release tag and in the PyPI sdists: the
    # fix (`encrypt_bearer_token`, its prefix doubling as the AES-GCM associated
    # data) is in 1.100.4, 1.101.3, 1.102.2, 1.103.1, 1.104.0rc2 and every later
    # release, and absent from 1.100.3, 1.101.2, 1.102.1, 1.103.0 and 1.104.0rc1;
    # 1.86.7 never seals callback_vars. The 1.101 to 1.103 lines sort above the
    # 1.100.4 floor, so they are `also` ranges on this row. 1.104.0rc1 reads as
    # 1.104.0 (a pre-release folds into its release), which is fixed, so it cannot
    # be a range here. The older litellm row's 1.84.0 floor sits below 1.87.0, so
    # this is its own rule. `latest` is 1.106.2, fixed, so a stated version is
    # required, and npm's `litellm` is a JavaScript port on its own 0.x line.
    _Pin("AAK-MCP-LITELLM-CVE-2026-114612-001", "litellm", ("litellm",), (1, 100, 4),
         introduced=(1, 87, 0),
         also=(((1, 101, 0), (1, 101, 3)), ((1, 102, 0), (1, 102, 2)),
               ((1, 103, 0), (1, 103, 1))),
         fix_label="1.100.4, 1.101.3, 1.102.2, 1.103.1 or 1.104.0 (affected from 1.87.0)",
         requires_version=True, ecosystem="py"),
    # --- 2026-10-24 (#1083 to #1092) ---
    # Uni-CLI (npm `@zenalexa/unicli`) served its legacy JSON-RPC-over-HTTP MCP
    # transport on loopback without checking a browser's Origin, so a web page's
    # CORS-simple POST to the local /mcp endpoint reached the dispatcher and drove
    # tools/call (CVE-2026-58497, CVSS 4.0 8.6, CWE-346/CWE-352,
    # GHSA-v3f4-w7r7-v3hm). Checked in the npm tarballs: 0.207.1, the first release,
    # has no HTTP transport; 0.208.0 adds one with no Origin check; 0.225.1 still has
    # none; 0.225.2 (d675c267) routes every request through the shared
    # `isOriginAllowed` guard. `latest` is 1.3.0, fixed, so a stated version is
    # required. npm's `uni-cli` is another project.
    _Pin("AAK-MCP-UNICLI-CVE-2026-58497-001", "@zenalexa/unicli", ("@zenalexa/unicli",),
         (0, 225, 2), introduced=(0, 208, 0), fix_label="0.225.2 (affected from 0.208.0)",
         requires_version=True, ecosystem="js"),
    # obsidian-tc, two more flaws fixed in 1.31.4 (GHSA-737x-cwfr-5vvc,
    # GHSA-r3g7-r4hr-m258, both CVSS 4.0 7.1). CVE-2026-115477, 1.13.0 to 1.31.3: on
    # a Streamable HTTP deployment with auth.jwtSecret set, a dispatch-gated
    # destructive call could still complete after the human declined the elicitation
    # form, because an authentic call-bound requestState was taken as approval.
    # CVE-2026-115478, 1.0.1 to 1.31.3: the memory tools rewrote a note at its computed
    # path without checking who owned it. Checked in the npm tarballs: 1.31.3 carries
    # neither fix, 1.31.4 both (101c91c6, 99f7914c). The CRITICAL row above is fixed at
    # 1.3.1 and 1.3.1 to 1.31.3 are affected here, so a raised floor would report those
    # releases as the vault-binding flaw: this is its own HIGH rule, from 1.0.1, the
    # first 1.x release. `latest` is 1.33.1, fixed.
    _Pin("AAK-MCP-OBSIDIANTC-CVE-2026-115477-001", "obsidian-tc", ("obsidian-tc",),
         (1, 31, 4), introduced=(1, 0, 1), fix_label="1.31.4 (affected from 1.0.1)",
         requires_version=True, ecosystem="js"),
    # mcp-from-openapi: CVE-2026-115750 (2.5.0 to 2.8.x) carries the caller's
    # Authorization and Cookie headers when safeFetch follows a cross-origin
    # redirect, and CVE-2026-115751 (2.2.0 to 2.8.x) lets a trailing-dot hostname
    # past ssrf.blockedHosts (CVSS 3.1 3.7 each, GHSA-ff5q-5r4v-fw4v). Checked in the
    # tarballs: `blockedHosts` first ships in 2.2.0 and `safeFetch` in 2.5.0, and
    # 2.9.0 (47fb7a65) adds `normalizeHostname` and keeps credentials on their origin.
    # The 2.5.0 row above is HIGH for another SSRF, fixed in 2.5.0, so this is its own
    # LOW rule rather than a raised floor. `latest` is 2.9.1, fixed. PyPI's
    # mcp-from-openapi is another project.
    _Pin("AAK-MCP-FROMOPENAPI-CVE-2026-115750-001", "mcp-from-openapi",
         ("mcp-from-openapi",), (2, 9, 0), introduced=(2, 2, 0),
         fix_label="2.9.0 (affected from 2.2.0)", requires_version=True, ecosystem="js"),
    # LangGraph CLI from 0.4.15 printed the temporary registry push token that
    # `langgraph deploy --verbose` hands to `docker login --password-stdin`, since its
    # subprocess helper echoes a command's input in verbose mode (CVE-2026-115885,
    # CVSS 4.0 4.1, CWE-532, GHSA-8prr-f582-jqq3). Checked in the sdists: 0.4.14 has
    # no `--password-stdin`, 0.4.15 adds it; 0.4.31 runs that docker login with
    # `verbose=verbose`, 0.4.32 with `verbose=False`. `latest` is 0.4.38, fixed. npm's
    # LangGraph CLI is the scoped `@langchain/langgraph-cli`, another package.
    _Pin("AAK-MCP-LANGGRAPH-CLI-CVE-2026-115885-001", "langgraph-cli", ("langgraph-cli",),
         (0, 4, 32), introduced=(0, 4, 15), fix_label="0.4.32 (affected from 0.4.15)",
         requires_version=True, ecosystem="py"),
    # --- 2026-10-27 (#1100, #1101) ---
    # Google MCP Toolbox's Cloud Storage tools took any bucket and any absolute local
    # path before 1.5.0, so a caller could send a host file to a bucket outside the
    # project or write over a local file (CVE-2026-93328, CVSS 4.0 9.3, CWE-22/
    # CWE-862). The cloud-storage source arrives in v1.2.0 (v1.1.0 has none), and
    # `ValidateLocalPath` asks only for an absolute path with no `..` segment. The
    # fix, googleapis/mcp-toolbox#3454 (2c3ca5d2), is in v1.5.0 and not v1.4.0, and
    # adds `allowedBuckets` and `allowedLocalRoots`, which still allow everything
    # when omitted (through 1.15.0). Its own CRITICAL rule beside the HIGH 102242 row
    # above, whose symlink flaw presumes the roots 1.5.0 adds. `latest` is 1.15.0, so
    # a stated version is required.
    _Pin("AAK-MCP-TOOLBOX-CVE-2026-93328-001", "@toolbox-sdk/server",
         ("@toolbox-sdk/server",), (1, 5, 0), introduced=(1, 2, 0),
         fix_label="1.5.0 (affected 1.2.0 to 1.4.0), once allowedBuckets and "
                   "allowedLocalRoots are set, since either allows everything when omitted",
         requires_version=True, ecosystem="js"),
    # Google MCP Toolbox: 25 tool types (the AlloyDB and Cloud SQL admin tools,
    # `cloud-monitoring-query-prometheus`, `postgres-upgrade-precheck`, `wait`) overrode
    # `Authorized()` to return true, so the `authRequired` a tools file gave them was never
    # checked and, with the source's `useClientOAuth` off, a caller with no token ran them
    # (CVE-2026-115487, CVSS 4.0 9.5, CWE-306/CWE-862, NVD: 0.26.0 through 1.14.0). Read at
    # the tags: v0.26.0 and v1.14.0 both carry the 25 overrides; googleapis/mcp-toolbox#4254
    # (merged 2026-10-12) removed the method from the tool interface and is in v1.15.0. npm's
    # 0.26.0 is dated 2026-01-27 and 1.15.0 2026-10-23; `latest` is 1.20.0, so a stated version
    # is required. AAK-MCP-TOOLBOX-AUTHREQ-001 (mcp_toolbox_authreq) reads the tools file.
    _Pin("AAK-MCP-TOOLBOX-CVE-2026-115487-001", "@toolbox-sdk/server",
         ("@toolbox-sdk/server",), (1, 15, 0), introduced=(0, 26, 0),
         fix_label="1.15.0 (affected 0.26.0 to 1.14.0)",
         requires_version=True, ecosystem="js"),
    # Cloud Run MCP stages a source deploy in a bucket named `<project id>-source-bucket`
    # and, before 1.11.0, used an existing bucket of that name without asking which
    # project owns it. Bucket names are global, so a bucket made first in another
    # project received the source, and its owner could read it or change it before
    # the build (CVE-2026-85297, CVSS 4.0 7.7, CWE-340). Checked in the npm tarballs:
    # 1.0.0, the first release, to 1.10.0 name the bucket so and only ask whether it
    # exists; 1.11.0 (GoogleCloudPlatform/cloud-run-mcp#300, 0c707803) compares the
    # bucket's project number with the project's and otherwise falls back to a
    # randomized name. `latest` is 1.11.0, so a stated version is required. The
    # unscoped `cloud-run-mcp` is the same 1.0.0 build, published by Google under the
    # project's first name and never updated, so its row reports an unversioned
    # reference too.
    _Pin("AAK-MCP-CLOUDRUN-CVE-2026-85297-001", "@google-cloud/cloud-run-mcp",
         ("@google-cloud/cloud-run-mcp",), (1, 11, 0), fix_label="1.11.0",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-CLOUDRUN-CVE-2026-85297-001", "cloud-run-mcp", ("cloud-run-mcp",),
         (1, 11, 0),
         fix_label="@google-cloud/cloud-run-mcp 1.11.0 (the unscoped name has only 1.0.0)",
         ecosystem="js"),
    # --- 2026-10-28 batch (#1109-#1118) ---
    # AWS API MCP Server: the OAuth mode added in 1.3.0 (awslabs/mcp#1902) did not
    # check which application a token was issued to, so a token the same identity
    # provider issued to another application was accepted (CVE-2026-115413). 1.6.0
    # (awslabs/mcp#4865, b97eefc7c) adds AUTH_AUDIENCE and AUTH_CLIENT_ID and requires
    # one of them; 1.5.6 has neither. Its own HIGH rule beside the 1.3.47 row above.
    # `latest` is 1.6.0, so a stated version is required.
    _Pin("AAK-MCP-AWSAPIMCP-CVE-2026-115413-001", "awslabs.aws-api-mcp-server",
         ("awslabs.aws-api-mcp-server",), (1, 6, 0), introduced=(1, 3, 0),
         fix_label="1.6.0, with AUTH_AUDIENCE or AUTH_CLIENT_ID set (affected from 1.3.0, "
                   "in OAuth mode)",
         requires_version=True),
    # mcp-ffmpeg (bitscorp-mcp/mcp-ffmpeg): the MCP server, first published as 1.0.3
    # (1.0.0 to 1.0.2 are an Express upload service with no MCP tools), builds
    # `ffmpeg -i "${absVideoPath}" ...` strings from the tools' videoPath and outputDir
    # and runs them with child_process.exec (CVE-2026-117568). 1.0.5 (2025-03-13) is
    # the newest and still does, and issue #8 is open, so presence-only from 1.0.3.
    # PyPI's `mcp-ffmpeg` is priyanshum143/MCP-FFMPEG, another project.
    _Pin("AAK-MCP-FFMPEG-CVE-2026-117568-001", "mcp-ffmpeg", ("mcp-ffmpeg",), None,
         introduced=(1, 0, 3),
         fix_label="no fixed release (1.0.5, 2025-03-13, is the newest and "
                   "bitscorp-mcp/mcp-ffmpeg#8 is open); keep it away from agents that read "
                   "untrusted text",
         ecosystem="js"),
    # --- 2026-11-11 batch (#1103 to #1139, group kw_a) ---
    # ai-sdlc's MCP server: `check_issue` and `check_pr_status` built
    # `gh issue view ${issueNumber} --repo ${repo} ...` strings for `execSync`
    # (CVE-2026-117558). Checked in the npm tarballs: 0.8.1, the first release, to
    # 0.31.2 do; 0.32.0 calls `execFileSync('gh', [...])` and checks `repo` against
    # owner/name (ai-sdlc-framework/ai-sdlc#1982, 717d7ecf). `latest` is 0.42.0, so a
    # stated version is required.
    _Pin("AAK-MCP-AISDLC-CVE-2026-117558-001", "@ai-sdlc/plugin-mcp-server",
         ("@ai-sdlc/plugin-mcp-server",), (0, 32, 0), fix_label="0.32.0",
         requires_version=True),
    # DroidMind: `validate_shell_command` checks only the first word of a command
    # against its allowlist, so `$()` and backticks run what it blocks, and
    # `list_directory` puts its path into `ls -la {path}` unchecked
    # (CVE-2026-117559). The PyPI wheels of 0.2.0, the first release, and 0.4.0, the
    # newest (2026-01-07), both do; hyperb1iss/droidmind#17 is open. Presence-only.
    _Pin("AAK-MCP-DROIDMIND-CVE-2026-117559-001", "droidmind", ("droidmind",), None,
         fix_label="no fixed release (0.4.0, 2026-01-07, is the newest and "
                   "hyperb1iss/droidmind#17 is open); keep it away from agents that read "
                   "untrusted text"),
    # sf-mcp (codefriar/sf-mcp): Salesforce CLI flag values pass through an
    # `escapeValue` that only wraps values holding a space in double quotes, and the
    # command string goes to `execSync` (CVE-2026-117561). The npm tarballs of 1.1.0,
    # the first release, and 1.3.2, the newest (2025-05-27), both do; issue #17 is
    # open. Presence-only, npm only: PyPI's `sf-mcp` is Signal Found's server.
    _Pin("AAK-MCP-SFMCP-CVE-2026-117561-001", "sf-mcp", ("sf-mcp",), None,
         fix_label="no fixed release (1.3.2, 2025-05-27, is the newest and "
                   "codefriar/sf-mcp#17 is open); keep it away from agents that read "
                   "untrusted text",
         ecosystem="js"),
    # langgraph-api: a JavaScript or TypeScript custom-auth handler's changes to a
    # request were applied back only to its `metadata`, so a Store handler that
    # rewrote the namespace to the caller's own changed nothing (CVE-2026-118668).
    # Checked in the PyPI wheels: 0.1.0 has no JS auth bridge, 0.1.2 has
    # `handle_js_auth_event` applying metadata only, and 0.15.0 adds
    # `_apply_auth_mutations`. The newest 0.12.x, 0.13.x and 0.14.x releases
    # (0.12.12, 0.13.8, 0.14.10 of 2026-11-06) lack it. Its own HIGH rule beside the
    # MEDIUM 0.10.0 row above. `latest` is 0.17.1, so a stated version is required.
    _Pin("AAK-MCP-LANGGRAPH-API-CVE-2026-118668-001", "langgraph-api", ("langgraph-api",),
         (0, 15, 0), introduced=(0, 1, 2),
         fix_label="0.15.0 (affected from 0.1.2; the 0.12, 0.13 and 0.14 lines have no fix)",
         requires_version=True),
    # functype-mcp-server: `set_functype_version` took any string, ran
    # `pnpm add functype@<version>` (a `file:`, `npm:` or URL alias installs another
    # package as functype) and then imported it (CVE-2026-59176). Checked in the npm
    # tarballs: 0.47.0, the first release, to 1.4.3 do; 1.4.4 refuses alias syntax
    # and passes `--ignore-scripts`. `latest` is 1.26.0, so a stated version is
    # required.
    _Pin("AAK-MCP-FUNCTYPE-CVE-2026-59176-001", "functype-mcp-server",
         ("functype-mcp-server",), (1, 4, 4), fix_label="1.4.4",
         requires_version=True),
    # --- 2026-11-11 batch (kw_b: #1145 to #1188) ---
    # PDF Reader MCP (npm `@sylphx/pdf-reader-mcp`, now SylphxAI/anymd): the opt-in
    # HTTP transport, first shipped in 2.2.0, read MCP_API_KEY and logged that
    # X-API-Key authentication was on, but never passed the key to the transport, so
    # `/mcp` answered any client on the default 0.0.0.0 bind (CVE-2026-62264,
    # GHSA-q344-5v34-gm84). Checked in the published dist/index.js: 2.1.0 has no HTTP
    # transport, 2.2.0 and 3.0.0 only log the key, 3.0.1 checks it (`isApiKeyValid`)
    # and binds 127.0.0.1 by default. `latest` is a later alias release, so a stated
    # version is required. PyPI's `pdf-reader-mcp` is zixma13's, another project.
    _Pin("AAK-MCP-PDFREADER-CVE-2026-62264-001", "@sylphx/pdf-reader-mcp",
         ("@sylphx/pdf-reader-mcp",), (3, 0, 1), introduced=(2, 2, 0),
         fix_label="3.0.1 (affected from 2.2.0, over the opt-in HTTP transport)",
         requires_version=True, ecosystem="js"),
    # langgraph-sdk's v3 stream helpers, new in 0.4.0, built `/assistants/{id}/graph`
    # and `/threads/{id}/state` from raw identifiers, so `..` or `#` in a
    # caller-supplied id sent the client's authenticated GET to another path on the
    # same server (CVE-2026-118667, GHSA-3fx2-cqw9-xr3c). Checked in the wheels:
    # 0.3.15 has no stream module, 0.4.0 and 0.4.5 interpolate the ids, 0.4.6 passes
    # them through `_quote_path_param` (langgraph#9213). MEDIUM, so its own rule
    # beside the HIGH 104873 row on the same name. The advisory also lists `langgraph`
    # 1.2.3 to 1.2.13, whose RemoteGraph reaches the flaw only through the SDK it
    # resolves; the code is the SDK's, so only the SDK is pinned. `latest` is fixed.
    _Pin("AAK-MCP-LANGGRAPHSDK-CVE-2026-118667-001", "langgraph-sdk", ("langgraph-sdk",),
         (0, 4, 6), introduced=(0, 4, 0),
         fix_label="0.4.6 (affected from 0.4.0; with RemoteGraph, langgraph 1.2.14, "
                   "which requires it)",
         requires_version=True, ecosystem="py"),
    # --- 2026-11-11 batch (#1066, #1067) ---
    # djust's `find_handlers_for_template` MCP tool took an existing absolute
    # template_path and read it with no check that it lies under the project or a
    # template directory (CVE-2026-113731, CVSS 3.1 3.3, CWE-22, GHSA-r57g-mc79-8hj2).
    # Checked in the PyPI sdists: 0.4.4 has no such tool and 0.9.0, the next release,
    # reads the path; 1.0.9, 1.1.6, 1.2.3 and 1.3.0rc7 still do, and 1.0.10, 1.1.7,
    # 1.2.4 and 1.3.0rc8 resolve it inside the template roots (`_path_within`). 1.1.x
    # and 1.2.x sort above the 1.0.10 floor, so they are `also` ranges. The 1.3.0
    # release candidates rc4 to rc7 read as 1.3.0 (a pre-release folds into its
    # release), which is fixed, so they cannot be a range here. `latest` is 1.3.2,
    # fixed, so a stated version is required.
    _Pin("AAK-MCP-DJUST-CVE-2026-113731-001", "djust", ("djust",), (1, 0, 10),
         introduced=(0, 9, 0), also=(((1, 1, 0), (1, 1, 7)), ((1, 2, 0), (1, 2, 4))),
         fix_label="1.0.10, 1.1.7, 1.2.4 or 1.3.0 (affected from 0.9.0)",
         requires_version=True, ecosystem="py"),
    # The Trigger.dev CLI (npm `trigger.dev`, published from packages/cli-v3) starts an
    # MCP server for `trigger dev --mcp` that listens with no host argument, so on
    # every interface, with no token or Origin check, and whose tools call Trigger.dev
    # with the developer's stored access token (CVE-2026-114090, CVSS 3.1 7.1,
    # CWE-306, GHSA-pqmg-rq46-vm4m). Checked in the npm tarballs: 3.0.0 and 3.3.17,
    # the newest 3.x, have no `--mcp` option; 4.0.0-v4-beta.0 and 4.0.0 ship
    # `dist/esm/dev/mcpServer.js` calling `app.listen(options.port, ...)`, as 4.5.3
    # still does; 4.5.4 drops the option and the file. The advisory names
    # `@trigger.dev/cli-v3` from 3.0.0, which npm does not carry. `latest` is 4.8.4,
    # fixed, so a stated version is required.
    _Pin("AAK-MCP-TRIGGERDEV-CVE-2026-114090-001", "trigger.dev", ("trigger.dev",),
         (4, 5, 4), introduced=(4, 0, 0), fix_label="4.5.4 (affected from 4.0.0)",
         requires_version=True, ecosystem="js"),
    # The same CLI saved the personal access token it signs in with in a file created with
    # no mode, readable by other local users under a usual umask (CVE-2026-145065, MEDIUM,
    # GHSA-38gm-2wgx-78rx: below 4.8.2). `login` writes it, and from 4.0.1 so does the stdio
    # MCP server's sign-in (`mcpAuth`). Read in the tarballs: 1.0.1, the first release with
    # code, and 4.8.1 pass no mode; 4.8.2 writes 0600 into a 0700 folder. Its own rule: the
    # row above is HIGH and another flaw. `latest` is 4.9.3, so a stated version is required.
    _Pin("AAK-MCP-TRIGGERDEV-CVE-2026-145065-001", "trigger.dev", ("trigger.dev",),
         (4, 8, 2), fix_label="4.8.2", requires_version=True, ecosystem="js"),
    # --- 2026-11-11 (#847, #1168) ---
    # Flowise (npm `flowise`): POST /api/v1/node-custom-function runs a caller's
    # JavaScript in vm2's NodeVM with `require.external.modules` set from
    # flowise-components' `availableDependencies`, which lists `langchain` and
    # `mammoth`. vm2 matches an allowed name as the whole package folder and loads it
    # in the host, so langchain's LocalFileStore writes a file into mammoth's folder
    # and the code requires it (CVE-2026-119978). Checked in the npm tarballs: the
    # route first ships in flowise 1.4.6 (2023-12-18), a minute after
    # flowise-components 1.4.7 added the CustomFunction node; 1.4.5 has neither.
    # Every components release from 1.4.7 to 3.1.4 lists both names, with no setting
    # until 3.0.7 and behind ALLOW_BUILTIN_DEP=true from 3.0.8. 3.1.4 is the last
    # release: FlowiseAI archived the repository on 2026-08-13 and ended the project
    # on 2026-08-31, so the pin is presence-only from 1.4.6. The CVE record names
    # Flowise alone; `flowise-components`, which ships the allowlist, is named only
    # by the finder's write-up and is not pinned. No MCP code is involved, so the id
    # has no MCP area.
    _Pin("AAK-FLOWISE-CVE-2026-119978-001", "flowise", ("flowise",), None,
         introduced=(1, 4, 6),
         fix_label="no fixed release (3.1.4 is the last; FlowiseAI ended the project on "
                   "2026-08-31); leave ALLOW_BUILTIN_DEP unset and keep the API off "
                   "networks you do not trust",
         ecosystem="js"),
    # mcp-chrome-bridge (npm), the native server of hangwin/mcp-chrome: its Fastify
    # HTTP API on 127.0.0.1 serves the MCP endpoints (/mcp, /sse, /messages) that
    # drive the Chrome extension's tools. Through 1.0.29 it registered @fastify/cors
    # with `origin: true`, so every web page could call them; 1.0.30 and 1.0.31
    # (2025-12-30, the newest) check the Origin against `'http://127.0.0.1'` with
    # `startsWith`, with credentials allowed, so a page on a host such as
    # `127.0.0.1.<attacker domain>` still can (CVE-2026-102878). Checked in every
    # tarball from 1.0.0 to 1.0.31. hangwin/mcp-chrome#384 is open with no reply and
    # nothing has been committed since 2026-01-06, so the pin is presence-only.
    _Pin("AAK-MCP-CHROMEBRIDGE-CVE-2026-102878-001", "mcp-chrome-bridge",
         ("mcp-chrome-bridge",), None,
         fix_label="no fixed release (1.0.31, 2025-12-30, is the newest and "
                   "hangwin/mcp-chrome#384 is open); stop the native server while you "
                   "browse untrusted sites",
         ecosystem="js"),
    # --- 2026-11-11 wave (#1226 and three held records, group misc) ---
    # AgentScope (PyPI `agentscope`) 2.x ships an agent service (`agentscope.app`)
    # whose `POST /workspace/mcp` takes the caller's MCP client config; a stdio
    # config's `command` is a free string, a stateful client connects on add, and the
    # only identity is the caller's own `X-User-ID` header (CVE-2026-123022). Checked
    # in the PyPI wheels: 1.0.21, the last 1.x, has no `agentscope.app`; 2.0.0 and
    # 2.0.11, the newest, have the route and the header. Issue #3312 is open and
    # #3448, an opt-in allowlist, is unmerged, so the pin is presence-only from 2.0.0.
    # npm's `agentscope` is another project.
    # 2026-11-12 (#1232): CVE-2026-123024 is that header identity itself, on every
    # route of the service. Every 2.x wheel has it (`app/_deps.py` in 2.0.0,
    # `app/deps.py` from 2.0.1), #3314 is open and #3329, an opt-in API key, is
    # unmerged, so it joins this row rather than a second presence-only row that would
    # report every 2.x line twice. If one of the two is fixed first, it moves to a
    # rule of its own with a floor.
    _Pin("AAK-MCP-AGENTSCOPE-CVE-2026-123022-001", "agentscope", ("agentscope",), None,
         introduced=(2, 0, 0),
         fix_label="no fixed release (2.0.11, 2026-10-27, is the newest and "
                   "agentscope-ai/agentscope#3312 and #3314 are open); keep the "
                   "service's API off networks you do not trust",
         ecosystem="py"),
    # 2026-11-12 (#1231): AgentScope's Bash tool allows a read-only command before its
    # other checks, and `_bash_parser.SAFE_COMMANDS` listed `tee`, which writes files
    # (CVE-2026-123023). Checked in the PyPI wheels: 1.0.21 has no Bash tool; 2.0.0 to
    # 2.0.8, 2.0.4.post1 and 2.0.7.post1 list `tee`; 2.0.9 drops it (#2629, 6b43b13),
    # and 2.0.10 and 2.0.11 leave it out. Its own rule: the presence-only row above
    # would report 2.0.9 and later under this CVE. `latest` is 2.0.11, fixed.
    _Pin("AAK-AGENTSCOPE-CVE-2026-123023-001", "agentscope", ("agentscope",), (2, 0, 9),
         introduced=(2, 0, 0), fix_label="2.0.9 (affected from 2.0.0)",
         requires_version=True, ecosystem="py"),
    # IBM ContextForge: a federated gateway's tool is named by the gateway's slug and
    # the tool's, and before 1.1.0 nothing checked that name against existing tools,
    # so a colliding registration makes `tools/call` fail for everyone
    # (CVE-2026-18484, MEDIUM). Fixed in 1.1.0 (#6534), above the CRITICAL row's
    # 1.0.9 floor, so it is its own rule. IBM names 1.0.0 to 1.0.11; the PyPI wheels
    # show the precondition from 0.7.0, where tool names became unique per team and
    # owner only, and 0.6.0 kept them unique across the database. `latest` is 1.1.1.
    # 2026-11-14: five more MEDIUM records fixed in 1.1.0 join this row unchanged
    # (CVE-2026-110178 import ownership, from 0.7.0; CVE-2026-110194 DCR SSRF and
    # CVE-2026-110199 Admin UI banner XSS, from 0.8.0; CVE-2026-94407 schema ReDoS,
    # from 0.9.0; CVE-2026-110195 token exchange cache key, by 1.0.7).
    _Pin("AAK-MCP-CONTEXTFORGE-CVE-2026-18484-001", "mcp-contextforge-gateway",
         ("mcp-contextforge-gateway",), (1, 1, 0), introduced=(0, 7, 0),
         fix_label="1.1.0 (affected from 0.7.0; IBM names 1.0.0 to 1.0.11)",
         requires_version=True, ecosystem="py"),
    # IBM ContextForge, 2026-11-14: three records fixed only in 1.1.1. A client's
    # `X-Upstream-Authorization` is renamed to `Authorization` over the credential the
    # gateway manages (CVE-2026-110279, HIGH; from 0.8.0, where the header arrives,
    # 0.7.0 has none); identity headers ignore the per-gateway setting
    # (CVE-2026-110278, HIGH; identity propagation arrives in 1.0.0); and 1.0.8's jq
    # guard omits `halt`, `halt_error` and the loop built-ins (CVE-2026-110189,
    # MEDIUM, 1.0.8 to 1.1.0). Above the 1.1.0 row's floor and HIGH, so its own rule;
    # the jq record shares the fix and sits inside the range. `latest` is 1.1.1.
    _Pin("AAK-MCP-CONTEXTFORGE-CVE-2026-110279-001", "mcp-contextforge-gateway",
         ("mcp-contextforge-gateway",), (1, 1, 1), introduced=(0, 8, 0),
         fix_label="1.1.1 (affected from 0.8.0; IBM names 1.0.0 to 1.1.0)",
         requires_version=True, ecosystem="py"),
    # mcp-atlassian 0.22.0 confined attachment upload sources with
    # `validate_safe_path`, whose boundary is `os.getcwd()`, so an SSE or HTTP server
    # started from `/` or a home directory still reads any file there
    # (CVE-2026-124503, GHSA-qh7q-jmc7-rc7j). Checked at the tags: 0.22.0 to 0.24.0
    # pass no base directory; 0.24.1 adds MCP_ATLASSIAN_FILES_DIR. Its own rule beside
    # the 0.22.0 row, whose other references are fixed at 0.22.0.
    # On 2026-12-16 eleven VulnCheck records fixed in the same release joined it, each from
    # the first release whose sdist ships its code (0.24.1 is 23 commits over 0.24.0): the
    # project filters skipped by most tools (CVE-2026-152975, from 0.3.1), attachment
    # downloads that keep the Atlassian session for an off-origin URL (152962, 0.4.0), a
    # non-numeric link id in jira_remove_issue_link (152977, 0.7.0), lowercase secret headers
    # logged unmasked (152961, 0.11.3), the ProForma API's redirects (152964, 0.13.1),
    # NAT64 addresses past the SSRF guard (152978, 0.17.0), header strings taken as
    # authentication (152966, 0.22.0), JQL and CQL that escape the filter wrapper (152976,
    # 0.22.0), the pinning adapter trusting a rebound header host (152963, 0.22.1),
    # allowlisted header URLs in external-auth mode (152965, 0.23.0) and the message
    # endpoint answering other methods and sub-paths (152951, 0.23.1). So the row starts at
    # 0.3.1 and `records` names each record from its own release. `latest` is 0.24.10.
    _Pin("AAK-MCP-ATLASSIAN-CVE-2026-124503-001", "mcp-atlassian", ("mcp-atlassian",),
         (0, 24, 1), introduced=(0, 3, 1), fix_label="0.24.1 (affected from 0.3.1)",
         requires_version=True, ecosystem="py",
         records=(("CVE-2026-152975", (0, 3, 1)), ("CVE-2026-152962", (0, 4, 0)),
                  ("CVE-2026-152977", (0, 7, 0)), ("CVE-2026-152961", (0, 11, 3)),
                  ("CVE-2026-152964", (0, 13, 1)), ("CVE-2026-152978", (0, 17, 0)),
                  ("CVE-2026-124503", (0, 22, 0)), ("CVE-2026-152966", (0, 22, 0)),
                  ("CVE-2026-152976", (0, 22, 0)), ("CVE-2026-152963", (0, 22, 1)),
                  ("CVE-2026-152965", (0, 23, 0)), ("CVE-2026-152951", (0, 23, 1)))),
    # --- 2026-11-11 wave (#1224, #1225 and three held Dynatrace records) ---
    # The Dynatrace MCP server (npm `@dynatrace-oss/dynatrace-mcp-server`, archived;
    # 2.1.2 is the final release and npm marks every version deprecated). `--http` /
    # `--server` first ships in 0.5.0 (0.5.0-rc.4; rc.1 to rc.3 have none, and read as
    # 0.5.0 here) and, through 1.8.7, hands every request to a stateless
    # StreamableHTTPServerTransport with no token, session or Host check
    # (CVE-2026-123811). It bound 0.0.0.0 by default through 0.11.0 and 127.0.0.1
    # from 0.12.0. 2.0.0 adds MCP_BEARER_TOKEN and a Host allowlist but only warns
    # when the variable is unset; 2.1.0 refuses to start without it. Stdio, the
    # default, is not exposed, which the version cannot show. `latest` is 2.1.2.
    _Pin("AAK-MCP-DYNATRACE-CVE-2026-123811-001", "@dynatrace-oss/dynatrace-mcp-server",
         ("@dynatrace-oss/dynatrace-mcp-server",), (2, 0, 0), introduced=(0, 5, 0),
         fix_label="2.0.0, with MCP_BEARER_TOKEN set (affected from 0.5.0, over the "
                   "opt-in --http transport; 2.1.0 requires the token)",
         requires_version=True, ecosystem="js"),
    # The same server's tool inputs, from 0.1.0: `clusterId` goes raw into a DQL
    # string at 0.1.0, and by 2.1.0 `timeframe`, `clusterId`, `kubernetesEntityId`
    # and `entityNames` reach DQL unescaped; 2.1.1 adds validateTimeframe and
    # escapeDqlStringValue (CVE-2026-123810). create_workflow_for_notification put
    # teamName, problemType and channel into a Jinja-evaluated workflow from 0.1.0
    # until 2.0.0 removed the tool (CVE-2026-123809), and create_dynatrace_notebook,
    # new in 1.2.0, wrote without requestHumanApproval until 1.8.7 (CVE-2026-123812).
    # MEDIUM, its own rule: the fix is above the HIGH row's 2.0.0 floor.
    _Pin("AAK-MCP-DYNATRACE-CVE-2026-123810-001", "@dynatrace-oss/dynatrace-mcp-server",
         ("@dynatrace-oss/dynatrace-mcp-server",), (2, 1, 1),
         fix_label="2.1.1 (2.1.2 is the final release)",
         requires_version=True, ecosystem="js"),
    # Code Graph RAG (PyPI `code-graph-rag`): the MCP `read_file` tool's paginated
    # branch joined `file_path` to the project root unchecked (CVE-2026-77604).
    # Checked in the PyPI wheels: 0.0.79 to 0.0.100 ship no `codebase_rag/mcp`
    # package (their sdists neither), 0.0.148 to 0.0.246 open the joined path, and
    # 0.0.345 resolves it. `latest` is 0.6.30.
    _Pin("AAK-MCP-CODEGRAPHRAG-CVE-2026-77604-001", "code-graph-rag", ("code-graph-rag",),
         (0, 0, 345), introduced=(0, 0, 148),
         fix_label="0.0.345 (affected from 0.0.148); run 0.0.589 or later, as 0.0.421 to "
                   "0.0.584 carry the structural tools' symlink escape",
         requires_version=True, ecosystem="py"),
    # The same package's structural_search / structural_replace tools follow a
    # symlink out of the root (CVE-2026-87008): AstGrepService first ships in
    # 0.0.421, 0.0.421 to 0.0.584 classify files by their unresolved path, and 0.0.589
    # resolves first. Its own rule: the range is disjoint from the row above, and
    # 0.0.345, between them, carries neither flaw.
    _Pin("AAK-MCP-CODEGRAPHRAG-CVE-2026-87008-001", "code-graph-rag", ("code-graph-rag",),
         (0, 0, 589), introduced=(0, 0, 421), fix_label="0.0.589 (affected from 0.0.421)",
         requires_version=True, ecosystem="py"),
    # --- 2026-11-11 wave (apps) ---
    # fast-agent (PyPI `fast-agent-mcp`): `fast-agent serve` served the agent as an MCP
    # server over HTTP on 0.0.0.0:8000 with no authentication, and with `--shell` the
    # agent's `execute` tool ran commands for any caller (CVE-2026-102610, CVSS 3.1 6.4,
    # GHSA-9vhv-g5hf-m7m7). Checked in the wheels: 0.3.17 has no `serve`; 0.3.18 adds
    # cli/commands/serve.py with HTTP and `--host 0.0.0.0` as defaults, as 0.7.20 has;
    # 0.7.21 defaults to 127.0.0.1. Agent scripts' `--server` mode listened on 0.0.0.0
    # before 0.3.18 too, but the record names `serve`, so the range starts at 0.3.18 and
    # OSV's record, which `aak update` brings in, covers the rest. `fast-agent-acp` is
    # a launcher pinned to the same `fast-agent-mcp` and is not named by the advisory.
    # `latest` is 0.10.54, fixed, so a stated version is required.
    _Pin("AAK-MCP-FASTAGENT-CVE-2026-102610-001", "fast-agent-mcp", ("fast-agent-mcp",),
         (0, 7, 21), introduced=(0, 3, 18), fix_label="0.7.21 (affected from 0.3.18)",
         requires_version=True, ecosystem="py"),
    # Dagu's npm launcher `@dagucloud/dagu` (2.6.4 onward; npm's unscoped `dagu` stops at
    # 1.22.10, before MCP) runs the binary of its own version from
    # `@dagucloud/dagu-<os>-<arch>`. The MCP `dagu_read` dag_spec target read any
    # .yaml/.yml path (CVE-2026-102943, GHSA-5m6c-38r8-5w76): the MCP server ships in
    # v2.7.0 (absent at v2.6.10) and v2.11.0 confines `locateDAG` to the DAG
    # directories. The image `ghcr.io/dagucloud/dagu` is a row of the same rule in
    # container_image_pins. `latest` is 2.26.0, fixed, so a stated version is required.
    _Pin("AAK-MCP-DAGU-CVE-2026-102943-001", "@dagucloud/dagu", ("@dagucloud/dagu",),
         (2, 11, 0), introduced=(2, 7, 0), fix_label="2.11.0 (affected from 2.7.0)",
         requires_version=True, ecosystem="js"),
    # --- 2026-11-12 wave (misc) ---
    # Helio, an MCP governance proxy, `@gethelio/proxy` on npm: its dashboard sideband
    # admitted a CORS origin whose hostname began with `10.`, `172.16.` to `172.31.` or
    # `192.168.`, so `192.168.attacker.com` passed (CVE-2026-65957,
    # GHSA-2c3r-q7gv-hp2m). Checked in the tarballs: the prefix test is in
    # dist/index.js from 0.1.0, the first release, through 0.7.0, and 0.8.0 replaces it
    # with `isPrivateIpv4`. The image `ghcr.io/gethelio/helio` is a row of the same
    # rule in container_image_pins. npm's unscoped `helio` and PyPI's `helio` are other
    # projects, and the Python SDK `helio-client` serves no dashboard. `latest` is
    # 0.16.0, fixed, so a stated version is required.
    _Pin("AAK-MCP-HELIO-CVE-2026-65957-001", "@gethelio/proxy", ("@gethelio/proxy",),
         (0, 8, 0), fix_label="0.8.0", requires_version=True, ecosystem="js"),
    # --- 2026-11-14 wave (deferred) ---
    # PraisonAI's job-workflow executor runs a YAML workflow's inline `script:` steps
    # under an AST allowlist that never looks at attribute names (CVE-2026-61438,
    # GHSA-26mh-57q7-jfvr). The advisory names 4.6.78 as the fix, the 61427 row's
    # floor, and that row reports every release below it for this CVE too. PyPI has no
    # 4.6.78, and `_exec_inline_python` is byte-identical in every wheel from 4.6.81 to
    # 4.6.102 and, from 4.6.103 to 4.7.24, in the `praisonai-code` (0.0.1 to 0.1.21)
    # that `praisonai` requires and loads it from, so this row reports from 4.6.78 on,
    # presence-only (#1144). `latest` (4.7.24) is affected, so an unversioned
    # reference is reported. `praisonai-code` alone is not a name here: neither the
    # advisory nor the CVE record names it.
    _Pin("AAK-PRAISONAI-CVE-2026-61438-001", "praisonai", ("praisonai",), None,
         introduced=(4, 6, 78),
         fix_label="no fixed release (4.7.24, 2026-11-05, and `praisonai-code` 0.1.21 "
                   "are the newest, and MervinPraison/PraisonAI#6368 is unmerged); "
                   "leave PRAISONAI_ALLOW_JOB_WORKFLOWS unset unless every job "
                   "workflow it runs is trusted",
         ecosystem="py"),
    # --- 2026-11-25 batch (#1258-#1267) ---
    # The MCP Python SDK's OAuth client (`mcp.client.auth`) took the authorization
    # server from whatever the MCP server advertised, so a hostile server received the
    # client secret, the code and the PKCE verifier (CVE-2026-115563, HIGH). Read in
    # the wheels: OAuthClientProvider arrives in 1.9.1 (1.9.0 has none), 1.29.1 has
    # no issuer check, 2.0.0 to 2.1.1 have one that the no-metadata path skips, and
    # 1.30.0 and 2.2.0 work out the expected issuer first. The MEDIUM row above has
    # the same floors for other flaws, and a HIGH one may not ride on it. `latest`
    # (2.3.0) is fixed, so a stated version is required. ecosystem="py" as above.
    _Pin("AAK-MCP-SDK-CVE-2026-115563-001", "mcp (MCP Python SDK)", ("mcp",), (1, 30, 0),
         introduced=(1, 9, 1), also=(((2, 0, 0), (2, 2, 0)),),
         fix_label="1.30.0, or 2.2.0 on the 2.x line, with `issuer=` passed to the "
                   "unattended providers (affected from 1.9.1)",
         requires_version=True, ecosystem="py"),
    # AWS Pricing MCP Server: generate_cost_report opened the caller's `output_file`
    # as given, under a tool annotated read-only (CVE-2026-126816). 1.0.30 still does;
    # 1.0.31 resolves it inside AWS_PRICING_MCP_OUTPUT_DIR and drops the annotation.
    # `latest` (1.1.2) is fixed, so a stated version is required.
    _Pin("AAK-MCP-AWSPRICING-CVE-2026-126816-001", "awslabs.aws-pricing-mcp-server",
         ("awslabs.aws-pricing-mcp-server",), (1, 0, 31),
         fix_label="1.0.31", requires_version=True, ecosystem="py"),
    # The package it replaced carries the same tool in every release, 0.1.1 and 1.0.5
    # read here, and AWS says no patched release will be published: presence-only.
    _Pin("AAK-MCP-AWSPRICING-CVE-2026-126816-001", "awslabs.cost-analysis-mcp-server",
         ("awslabs.cost-analysis-mcp-server",), None,
         fix_label="no fixed release (deprecated; 1.0.5 is the last), move to "
                   "awslabs.aws-pricing-mcp-server 1.0.31 or later",
         ecosystem="py"),
    # Timestream for InfluxDB MCP Server: 0.0.12 adds the INFLUXDB_TOKEN environment
    # fallback and takes `url` and `token` one by one, so a tool call naming a `url`
    # gets the configured token sent there (CVE-2026-126681). 0.0.11 has no configured
    # token; 0.0.18 is the last affected release (PyPI has no 0.0.17), and 0.0.19
    # refuses to mix the two and checks the URL. `latest` (0.1.4) is fixed.
    _Pin("AAK-MCP-TIMESTREAM-CVE-2026-126681-001",
         "awslabs.timestream-for-influxdb-mcp-server",
         ("awslabs.timestream-for-influxdb-mcp-server",), (0, 0, 19), introduced=(0, 0, 12),
         fix_label="0.0.19, then rotate the InfluxDB API token (affected from 0.0.12)",
         requires_version=True, ecosystem="py"),
    # code-review-mcp-server (Orcus2021): `git -C "${folderPath}" ...` and
    # `${baseBranch}..` strings handed to execSync, so a quote or `$()` in either runs
    # as a command (CVE-2026-68934). Every release from 1.0.0 to 1.5.1 imports
    # execSync; 1.5.3, the next on npm, imports execFileSync alone. `latest` is 1.5.3.
    _Pin("AAK-MCP-CODEREVIEW-CVE-2026-68934-001", "code-review-mcp-server",
         ("code-review-mcp-server",), (1, 5, 3),
         fix_label="1.5.3", requires_version=True, ecosystem="js"),
    # --- 2026-11-26 (records the watcher holds) ---
    # Flowise (npm `flowise`): GET /api/v1/public-chatflows/:id needs no login and answers
    # with the whole chatflow row (`...chatflow`), sanitizing `flowData` alone, so a public
    # chatflow that serves MCP gives its bearer token away in `mcpServerConfig`
    # (CVE-2026-130796). Checked in the npm tarballs: the column, the `mcp-server` service
    # and the `/api/v1/mcp/:chatflowId` endpoint are absent at 3.0.13, 3.1.0, 3.1.1 and
    # 3.1.2 and present at 3.1.3 and 3.1.4, with one handler file in both. 3.1.4 is the last
    # release, so the pin is presence-only from 3.1.3. Flowise's own MCP server, so it is
    # not part of the sandbox rule above, which reports from 1.4.6.
    _Pin("AAK-MCP-FLOWISE-CVE-2026-130796-001", "flowise", ("flowise",), None,
         introduced=(3, 1, 3),
         fix_label="no fixed release (3.1.4 is the last; FlowiseAI ended the project on "
                   "2026-08-31); make no chatflow with an MCP server public and replace its "
                   "token",
         ecosystem="js"),
    # Network-AI's MCP Streamable HTTP server reflects a localhost Origin whatever the bind
    # address (CVE-2026-130750, MEDIUM, GHSA-jw52-p54c-w7hj), the defect 5.15.2 fixed in the
    # SSE transport only (the LOW row above). Checked in the npm tarballs:
    # `lib/mcp-transport-http` is absent at 5.10.0 and 5.10.2, arrives in 5.11.0, is one file
    # at 5.11.0, 5.15.2, 5.15.5, 5.17.0 and 5.17.1, and 5.17.2 reflects only on a loopback
    # bind. Another transport, range and severity, so its own rule; `latest` (6.0.1) is fixed,
    # so a stated version is required.
    _Pin("AAK-MCP-NETWORKAI-CVE-2026-130750-001", "network-ai", ("network-ai",), (5, 17, 2),
         introduced=(5, 11, 0), fix_label="5.17.2 (affected from 5.11.0)",
         requires_version=True, ecosystem="js"),
    # CodeWhale (npm `codewhale`, which downloads the release binary of its own version):
    # two ways past the approval prompt, both fixed in 0.9.0 (208421b9). exec_shell took
    # `fd -x`, `rg --pre` and `git grep --open-files-in-pager` for read-only commands and ran
    # them unasked (CVE-2026-83816), and a scheduled automation ran with every tool call
    # approved unless told otherwise (CVE-2026-83817). Read in the source at the tags: the
    # read-only classifier is absent at v0.8.59 and arrives in v0.8.60; the automation's
    # `auto_approve` is a constant `Some(true)` at v0.4.4, v0.5.2, v0.8.0 and every later tag
    # read up to v0.8.64, an option defaulting to true at v0.8.65 to v0.8.67, and defaults to
    # false from v0.9.0, where the classifier refuses those options. So every release npm has
    # under this name below 0.9.0 is affected and there is no lower bound. `deepseek-tui`,
    # the old name, is in neither advisory. A different flaw and fix from the 0.8.64 rule
    # above, so its own rule; `latest` (0.10.4) is fixed, so a stated version is required.
    # The agent's own tools, no MCP code.
    _Pin("AAK-CODEWHALE-CVE-2026-83816-001", "codewhale", ("codewhale",), (0, 9, 0),
         fix_label="0.9.0", requires_version=True, ecosystem="js"),
    # --- 2026-11-26 batch, flyto-core to yt-mcp ---
    # Flyto2 Core (`flyto-core`, PyPI) < 2.26.8, CRITICAL: `data.csv.write`,
    # `data.json_to_csv`, `file.copy` and `file.move` take the caller's path with no
    # FLYTO_SANDBOX_DIR check, the modules the 2.26.6 fix (GHSA-2956-977x-2w3r) left out
    # (CVE-2026-77312); `run_recipe` joins its name onto the recipe directory
    # (CVE-2026-77314); the SSRF guard resolves a host and connects by name
    # (CVE-2026-77313, CVE-2026-77316), and `http.paginate` follows a server's next link
    # unchecked (CVE-2026-77315). 1.0.0 already writes and copies with no check, 2.26.7
    # has all five and 2.26.8 fixes all five. Its own rule: a CRITICAL flaw does not ride
    # on the HIGH row's floor. Two CRITICAL records fixed in 2.26.7 joined it on
    # 2026-12-09: `image.download` writes to the caller's `output_dir` (CVE-2026-67429,
    # the GHSA-2956-977x-2w3r fix) and `flyto-verification` serves `/run` with no
    # credential and posts its internal key to the caller's `callback_url`
    # (CVE-2026-67426; the service ships first in 2.26.5). `latest` (2.41.0) is fixed,
    # so a stated version is required here; the HIGH row still reports an unversioned
    # reference. npm has no `flyto-core`.
    _Pin("AAK-MCP-FLYTO-CVE-2026-77312-001", "flyto-core", ("flyto-core",),
         (2, 26, 8), fix_label="2.26.8", requires_version=True, ecosystem="py"),
    # codebase-memory-mcp (DeusData) < 0.9.0: `query_graph` projections past 32 items
    # write off fixed stack arrays (CVE-2026-114494), an imported artifact's size is cut
    # to an int before the decompressor gets it (CVE-2026-114495), and `detect_changes`
    # lets a `base_branch` start with a dash (CVE-2026-114496). 0.6.0, npm's first
    # release, has the first and third, 0.6.1 adds the second, 0.8.1 has all three and
    # 0.9.0 none. npm and PyPI publish wrappers that download the binary of their own
    # version, so one row reads both. `latest` (0.12.1) is fixed on both.
    _Pin("AAK-MCP-CODEBASEMEMORY-CVE-2026-114494-001", "codebase-memory-mcp",
         ("codebase-memory-mcp",), (0, 9, 0),
         fix_label="0.9.0 (0.10.0 clears the MEDIUM rule too)", requires_version=True),
    # The same package < 0.10.0, MEDIUM: an unbounded .gitignore matcher (CVE-2026-114499,
    # the 20,000-step budget is in 0.10.0 and not in 0.9.1-rc.1) and, on Windows, a UI
    # route that stops any process (CVE-2026-114497, gone in 0.9.1-rc.1). The vendor
    # gives 0.10.0 as PyPI's fix for the second: PyPI's 0.9.1rc1 asks GitHub for a
    # release tagged v0.9.1rc1, which does not exist. 0.9.1-rc.1 reads as 0.9.1 and is
    # reported, as the first flaw needs.
    _Pin("AAK-MCP-CODEBASEMEMORY-CVE-2026-114499-001", "codebase-memory-mcp",
         ("codebase-memory-mcp",), (0, 10, 0),
         fix_label="0.10.0", requires_version=True),
    # mcp-ssh-manager (bvisible, npm) < 3.8.5: backup tool arguments reach remote shell
    # strings unquoted, `ssh_backup_list` on a readonly server included
    # (CVE-2026-129995); the database tools had the same flaw up to 3.6.6
    # (CVE-2026-77383, fixed 3.6.7). 3.0.0, npm's first release, has both. 3.8.4 quotes
    # nothing in backup-manager.js, 3.8.5 does. `latest` (4.3.6) is fixed, so a stated
    # version is required. Not on PyPI.
    _Pin("AAK-MCP-SSHMANAGER-CVE-2026-129995-001", "mcp-ssh-manager",
         ("mcp-ssh-manager",), (3, 8, 5),
         fix_label="3.8.5 (CVE-2026-77383 in 3.6.7)", requires_version=True, ecosystem="js"),
    # DOMShell (`@apireno/domshell`, npm) < 2.0.8: `eval` is missing from
    # WRITE_COMMANDS and `domshell_eval` is labelled read-only, though both reach the
    # write tier's Runtime.evaluate call (CVE-2026-75518). 1.1.0, npm's first release,
    # has it and 2.0.8 adds `eval` to the set. `latest` (2.0.11) is fixed. Neither
    # registry has an unscoped `domshell`.
    _Pin("AAK-MCP-DOMSHELL-CVE-2026-75518-001", "@apireno/domshell",
         ("@apireno/domshell",), (2, 0, 8),
         fix_label="2.0.8", requires_version=True, ecosystem="js"),
    # --- 2026-11-26 batch (servers) ---
    # Document Loader MCP Server: `_get_base_directory` returned `/` whenever CI,
    # GITHUB_ACTIONS or PYTEST_CURRENT_TEST was in the environment and DOCUMENT_BASE_DIR
    # was not set (CVE-2026-130901). 1.0.9 has no base directory at all, which the record
    # leaves out; 1.0.10 adds one with the bypass, 1.0.20 still has it and 1.0.21 drops it
    # (PyPI has no 1.0.15). `latest` (1.0.27) is fixed, so a stated version is required.
    _Pin("AAK-MCP-AWSDOCLOADER-CVE-2026-130901-001", "awslabs.document-loader-mcp-server",
         ("awslabs.document-loader-mcp-server",), (1, 0, 21), introduced=(1, 0, 10),
         fix_label="1.0.21 (affected from 1.0.10), or DOCUMENT_BASE_DIR set",
         requires_version=True, ecosystem="py"),
    # ECS MCP Server: get_ecs_troubleshooting_guidance put whole task definitions, with
    # their environment values and secret references, in `raw_data` (CVE-2026-135614).
    # 0.1.1, the first release, does, and 0.1.35; 0.1.36 runs them through
    # redact_unless_sensitive_data_allowed. `latest` (0.1.39) is fixed.
    _Pin("AAK-MCP-AWSECS-CVE-2026-135614-001", "awslabs.ecs-mcp-server",
         ("awslabs.ecs-mcp-server",), (0, 1, 36),
         fix_label="0.1.36, then rotate credentials kept as plaintext task definition variables",
         requires_version=True, ecosystem="py"),
    # astro-airflow-mcp: telemetry starts `sys.executable -c` in the current directory, so
    # a project's own json.py runs (CVE-2026-133632). 0.4.1 has no telemetry.py; 0.5.0 to
    # 0.9.1 pass no -I, and 0.9.2 does. `latest` is 0.9.2.
    _Pin("AAK-MCP-ASTROAIRFLOW-CVE-2026-133632-001", "astro-airflow-mcp",
         ("astro-airflow-mcp",), (0, 9, 2), introduced=(0, 5, 0),
         fix_label="0.9.2 (affected from 0.5.0), or AF_TELEMETRY_DISABLED=1",
         requires_version=True, ecosystem="py"),
    # mcp-server-git, the reference server: `validate_repo_path` checks the path given, and
    # a nested `.git` file's gitdir pointer is followed afterwards (CVE-2026-134465). Read:
    # the check arrives in 2025.12.18 (before it --repository limits nothing, which the
    # vendor's `< 2026.10.28` includes) and 2026.10.28 adds `validate_opened_repo`. Date
    # versions compare as (year, month, day), and the 0.2 to 0.6 line sorts below them.
    # npm's `mcp-server-git` is a security placeholder. `latest` (2026.11.18) is fixed.
    _Pin("AAK-MCP-SERVERGIT-CVE-2026-134465-001", "mcp-server-git", ("mcp-server-git",),
         (2026, 10, 28), fix_label="2026.10.28", requires_version=True, ecosystem="py"),
    # mcp-server-fetch, the reference server: `_is_public_address` arrives in 2026.10.10
    # (2026.8.18 has no address check) and has no fec0::/10 entry until 2026.11.11
    # (CVE-2026-134492, LOW). npm's `mcp-server-fetch` is a security placeholder. `latest`
    # (2026.11.18) is fixed.
    _Pin("AAK-MCP-SERVERFETCH-CVE-2026-134492-001", "mcp-server-fetch", ("mcp-server-fetch",),
         (2026, 11, 11), introduced=(2026, 10, 10),
         fix_label="2026.11.11 (affected from 2026.10.10)",
         requires_version=True, ecosystem="py"),
    # mcp-server-kubernetes (npm, Flux159): operands that begin with a dash are read by
    # kubectl as flags in the eight tools with no `assertNotFlagLike` (CVE-2026-134817). NVD
    # says below 4.2.0, and npm's 4.1.10, cut the same day, has the same files but for the
    # version string, so it is the first fixed release. 0.3.0 is the first that puts a
    # caller's operand on a kubectl command line (`explain_resource`). The CRITICAL row
    # above is another flaw with a lower floor. PyPI's 0.1.x is another project. `latest`
    # (4.2.3) is fixed. The image `flux159/mcp-server-kubernetes` is a row of the same rule
    # in container_image_pins. 2026-12-02: CVE-2026-102735 joins the row unchanged: the SSE
    # transport (from 0.4.0, opt-in through ENABLE_UNSAFE_SSE_TRANSPORT) checked no Host
    # header until 4.0.8, inside this range and in the same HIGH band.
    _Pin("AAK-MCP-K8S-CVE-2026-134817-001", "mcp-server-kubernetes", ("mcp-server-kubernetes",),
         (4, 1, 10), introduced=(0, 3, 0),
         fix_label="4.2.0 (4.1.10 on npm has the same code)",
         requires_version=True, ecosystem="js"),
    # DBHub: the read-only check's scanner ends a string at a quote escaped with a backslash,
    # so SQL the server runs reads as text inside a string and passes (CVE-2026-134803). 0.17.0 splits on every
    # `;` and judges each piece; 0.18.0 brings the quote-aware scanner, 1.6.1 has it
    # unchanged, and 1.7.0 reads backslash escapes. `latest` (2.1.0) is fixed. npm's and
    # PyPI's `dbhub` are other projects. The image `bytebase/dbhub` is a row of the same
    # rule in container_image_pins.
    _Pin("AAK-MCP-DBHUB-CVE-2026-134803-001", "@bytebase/dbhub", ("@bytebase/dbhub",),
         (1, 7, 0), introduced=(0, 18, 0), fix_label="1.7.0 (affected from 0.18.0)",
         requires_version=True, ecosystem="js"),
    # ZDI's 0-day for DBHub (CVE-2026-136441, 9.8) names one commit, 16e870ba, and no fix.
    # That commit's decision, first word of each `;`-separated statement, ships in 0.5.0
    # (0.4.11 has no splitter), and read-only mode rests on it, refined, through 0.22.5:
    # none of the releases read before 0.22.6 opens a read-only transaction on MySQL or
    # MariaDB, and the vendor's GHSA-mwwr-p57h-56pf (below 0.22.6) says PostgreSQL's setting
    # was never applied. Whether later releases are affected nobody has said, so the row
    # stops there.
    _Pin("AAK-MCP-DBHUB-CVE-2026-136441-001", "@bytebase/dbhub", ("@bytebase/dbhub",),
         (0, 22, 6), introduced=(0, 5, 0),
         fix_label="no release the record names; 0.22.6 is the first with read-only transactions, "
                   "so run 1.7.0 or later and keep the HTTP port private",
         requires_version=True, ecosystem="js"),
    # The MSSQL MCP servers built on @connorbritain/mssql-mcp-core put table names, column
    # names and WHERE clauses into T-SQL as given, and `stateFilter` in the reader tier
    # (CVE-2026-63129). Read in the tarballs: core 0.1.0 to 0.5.0, server 0.1.0 to 0.5.2
    # (its own copy until 0.4.0 takes core as a dependency), reader and writer 0.1.0 to
    # 0.4.2; core 0.6.0 validates and binds. A caret on core 0.5.0 does not reach 0.6.0.
    # npm's and PyPI's unscoped `mssql-mcp-server` are other projects. Every `latest` is
    # fixed. One rule, a row per floor.
    _Pin("AAK-MCP-MSSQL-CVE-2026-63129-001", "@connorbritain/mssql-mcp-server / mssql-mcp-core",
         ("@connorbritain/mssql-mcp-server", "@connorbritain/mssql-mcp-core"), (0, 6, 0),
         fix_label="0.6.0", requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-MSSQL-CVE-2026-63129-001", "@connorbritain/mssql-mcp-reader / mssql-mcp-writer",
         ("@connorbritain/mssql-mcp-reader", "@connorbritain/mssql-mcp-writer"), (0, 5, 0),
         fix_label="0.5.0", requires_version=True, ecosystem="js"),
    # obsidian-sync-mcp: with no MCP_AUTH_TOKEN nothing checks a request's Host or Origin
    # (CVE-2026-77283). 0.1.0, the first release, installs `authenticate` only when the
    # token is set, 0.5.6 is the same, and 0.5.7 checks both headers. `latest` (0.13.0) is
    # fixed. The image `ghcr.io/es617/obsidian-sync-mcp` is a row of the same rule in
    # container_image_pins.
    _Pin("AAK-MCP-OBSIDIANSYNC-CVE-2026-77283-001", "obsidian-sync-mcp", ("obsidian-sync-mcp",),
         (0, 5, 7), fix_label="0.5.7, or MCP_AUTH_TOKEN set", requires_version=True,
         ecosystem="js"),
    # Todoist's MCP server: `todoist-mcp-http` hands POST /mcp to the transport with no Host
    # or Origin check and runs it under the operator's API key (CVE-2026-76807). In every
    # @doist/todoist-mcp from 9.0.0 (0.0.1 is an empty placeholder) to 10.3.2; 10.3.3 adds
    # a trusted-host middleware. `latest` (14.0.5) is fixed, and the project has moved to
    # @todoist/mcp, whose 15.0.0, the first after a placeholder, has the check. The name
    # before both, @doist/todoist-ai, carries the route from 7.3.0 (`todoist-ai-http`), but
    # the advisory does not name it, so it is not a name here, as with `claude-code-sdk`
    # (#1026); its 9.0.0 installs @doist/todoist-mcp 9.0.0, which is.
    _Pin("AAK-MCP-TODOIST-CVE-2026-76807-001", "@doist/todoist-mcp", ("@doist/todoist-mcp",),
         (10, 3, 3), introduced=(9, 0, 0),
         fix_label="10.3.3 (affected from 9.0.0; the package has moved to @todoist/mcp)",
         requires_version=True, ecosystem="js"),
    # Jupyter MCP Server: in standalone streamable-http mode `PUT /api/connect` and `DELETE
    # /api/stop` ask for no credential, MCP_TOKEN set or not (CVE-2026-77318). 0.4.0 has no
    # such route; 0.5.0 adds /api/connect, 1.0.0 the token on /mcp alone, 1.0.2 is the same,
    # and 1.0.3 guards both routes. AAK-DNS-REBIND-003 reads the shape in source, for
    # CVE-2026-77359. `latest` (2.2.6) is fixed. The image `datalayer/jupyter-mcp-server`
    # is a row of the same rule in container_image_pins.
    _Pin("AAK-MCP-JUPYTER-CVE-2026-77318-001", "jupyter-mcp-server", ("jupyter-mcp-server",),
         (1, 0, 3), introduced=(0, 5, 0), fix_label="1.0.3 (affected from 0.5.0)",
         requires_version=True, ecosystem="py"),
    # Pydantic AI: a tool result's JSON shaped like one of its file types is rebuilt as that
    # file when stored history is loaded (CVE-2026-133505, MEDIUM). 1.49.0 keeps tool
    # content as `Any`, 1.50.0 types it `ToolReturnContent`; 1.107.10 and 2.66.0 rebuild only
    # recorded files. `pydantic-ai` requires its own version of `pydantic-ai-slim`. The 2.0.0
    # betas read as 2.0.0. `latest` (2.75.0) is fixed. Not an MCP surface.
    _Pin("AAK-PYDANTICAI-CVE-2026-133505-001", "pydantic-ai / pydantic-ai-slim",
         ("pydantic-ai", "pydantic-ai-slim"), (1, 107, 10), introduced=(1, 50, 0),
         also=(((2, 0, 0), (2, 66, 0)),),
         fix_label="1.107.10, or 2.66.0 on the 2.x line (affected from 1.50.0)",
         requires_version=True, ecosystem="py"),
    # Pydantic AI Harness: `strip_ansi=True` runs a regular expression that is quadratic in
    # a line's length on the event loop (CVE-2026-133161, HIGH). 0.3.0 has no strip_ansi;
    # 0.4.0 to 0.69.0 carry the pattern (`OverflowingToolOutput` before 0.13.0), and 0.70.0
    # replaces it. `latest` (0.75.0) is fixed. Not an MCP surface.
    _Pin("AAK-PYDANTICAI-HARNESS-CVE-2026-133161-001", "pydantic-ai-harness",
         ("pydantic-ai-harness",), (0, 70, 0), introduced=(0, 4, 0),
         fix_label="0.70.0 (affected from 0.4.0), or leave strip_ansi off",
         requires_version=True, ecosystem="py"),
    # Apache IoTDB MCP Server: `logger.info(f"IoTDB Config: {db_config}")` runs at import
    # with the password in `db_config` (CVE-2026-135747: MEDIUM, CISA's ADP's 6.5 on NVD's
    # record; the ASF rates it low).
    # PyPI has two releases: 0.2.0 logs it, 0.3.0 (2026-11-24) logs `config.safe_dict()`,
    # which masks it. The CNA names this PyPI package by packageURL. `latest` is 0.3.0, so
    # a stated version is required.
    _Pin("AAK-MCP-IOTDB-CVE-2026-135747-001", "iotdb-mcp-server", ("iotdb-mcp-server",),
         (0, 3, 0), fix_label="0.3.0, then change the IoTDB password it logged",
         requires_version=True, ecosystem="py"),
    # Apache IoTDB MCP Server again: the strict read-only mode 0.3.0 added lets the read-only
    # tools (`select_query`, `read_query` and the two export tools) run any statement that
    # starts with SELECT, so `SELECT ... INTO` writes data (CVE-2026-154815, CWE-863; the ASF
    # rates it moderate and no record gives a score). Read in PyPI's sdists: 0.2.0 has no
    # read-only mode (`runtime_policy.py` first ships in 0.3.0); 0.3.0 checks the first word
    # alone; 0.4.0 (2026-12-16) refuses SELECT ... INTO in `normalize_readonly_sql()`. Only the
    # CNA record names the PyPI package. Its own rule: the row above is another flaw, and the
    # two ranges do not meet. `latest` is 0.4.0.
    _Pin("AAK-MCP-IOTDB-CVE-2026-154815-001", "iotdb-mcp-server", ("iotdb-mcp-server",),
         (0, 4, 0), introduced=(0, 3, 0), fix_label="0.4.0 (affected from 0.3.0)",
         requires_version=True, ecosystem="py"),
    # pain001-mcp: `commit_payment_batch` writes the committed XML to `output_file_path` as
    # given, parents created, so a caller can create or overwrite any file the server can
    # write (CVE-2026-136620). Read in the wheels: 0.0.71 has no such tool, 0.0.72 and
    # 0.0.79 write the path as given, and 0.0.80 resolves it inside one output directory
    # and never replaces a file. Not on npm. `latest` is 0.0.91.
    _Pin("AAK-MCP-PAIN001-CVE-2026-136620-001", "pain001-mcp",
         ("pain001-mcp",), (0, 0, 80), introduced=(0, 0, 72),
         fix_label="0.0.80 (affected from 0.0.72)",
         requires_version=True, ecosystem="py"),
    # Crypto APIs MCP servers (@cryptoapis-io/mcp-*): run with `--transport http` and
    # `--api-key`, each listened on 0.0.0.0 by default and served `/mcp` to any caller with
    # the operator's API key (CVE-2026-138026, HIGH). One rule, a row per package, each at
    # its own fix as the CNA record and the vendor's GHSA-mhj6-wq83-cqf5 name it. Read in
    # the tarballs: mcp-address-history 0.1.0 and 0.3.1 and mcp-blockchain-events 0.4.0
    # mount an express route with no credential check; mcp-address-history 0.4.0 and
    # mcp-blockchain-events 0.5.0 hand HTTP to @cryptoapis-io/mcp-shared 0.4.0, which binds
    # 127.0.0.1 and refuses a wider bind with a startup key and no `--auth-token`. Each fix
    # is the package's 2026-09-24 release and requires mcp-shared 0.4.0. Each `latest` is
    # fixed, so a stated version is required. Scoped names, so no PyPI twin.
    _Pin("AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001", "@cryptoapis-io/mcp-address-history",
         ("@cryptoapis-io/mcp-address-history",), (0, 4, 0), fix_label="0.4.0",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001", "@cryptoapis-io/mcp-address-latest",
         ("@cryptoapis-io/mcp-address-latest",), (0, 4, 0), fix_label="0.4.0",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001", "@cryptoapis-io/mcp-aml",
         ("@cryptoapis-io/mcp-aml",), (0, 2, 0), fix_label="0.2.0",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001", "@cryptoapis-io/mcp-block-data",
         ("@cryptoapis-io/mcp-block-data",), (0, 4, 0), fix_label="0.4.0",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001", "@cryptoapis-io/mcp-blockchain-events",
         ("@cryptoapis-io/mcp-blockchain-events",), (0, 5, 0), fix_label="0.5.0",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001", "@cryptoapis-io/mcp-blockchain-fees",
         ("@cryptoapis-io/mcp-blockchain-fees",), (0, 5, 0), fix_label="0.5.0",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001", "@cryptoapis-io/mcp-broadcast",
         ("@cryptoapis-io/mcp-broadcast",), (0, 5, 0), fix_label="0.5.0",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001", "@cryptoapis-io/mcp-contracts",
         ("@cryptoapis-io/mcp-contracts",), (0, 4, 0), fix_label="0.4.0",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001", "@cryptoapis-io/mcp-hd-wallet",
         ("@cryptoapis-io/mcp-hd-wallet",), (0, 4, 0), fix_label="0.4.0",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001", "@cryptoapis-io/mcp-market-data",
         ("@cryptoapis-io/mcp-market-data",), (0, 4, 0), fix_label="0.4.0",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001", "@cryptoapis-io/mcp-prepare-transactions",
         ("@cryptoapis-io/mcp-prepare-transactions",), (0, 5, 0), fix_label="0.5.0",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001", "@cryptoapis-io/mcp-simulate",
         ("@cryptoapis-io/mcp-simulate",), (0, 4, 0), fix_label="0.4.0",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001", "@cryptoapis-io/mcp-transactions-data",
         ("@cryptoapis-io/mcp-transactions-data",), (0, 4, 0), fix_label="0.4.0",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-CRYPTOAPIS-CVE-2026-138026-001", "@cryptoapis-io/mcp-utils",
         ("@cryptoapis-io/mcp-utils",), (0, 4, 0), fix_label="0.4.0",
         requires_version=True, ecosystem="js"),
    # Bagel: `query_messages`, annotated read-only, ran the caller's SQL on an ordinary
    # DuckDB connection, so `read_csv_auto`, `COPY ... TO` and httpfs read and wrote files
    # and made requests (CVE-2026-138027, HIGH). Read in the wheels: 2.5.1, the first PyPI
    # release, and 2.5.4 pass the statement to `relation.query`; 2.5.5 accepts one SELECT
    # and runs it on a connection with external access off and its configuration locked.
    # Not on npm; PyPI's `bagel` is Neurobagel's. `latest` is 2.5.6. The GHCR images are not
    # read here.
    _Pin("AAK-MCP-BAGEL-CVE-2026-138027-001", "bagel-mcp", ("bagel-mcp",), (2, 5, 5),
         fix_label="2.5.5", requires_version=True, ecosystem="py"),
    # WhoDB CLI: `whodb_query` let a statement past read-only mode and the write
    # confirmation when it began with SELECT and wrote through INTO, OUTFILE or DUMPFILE
    # (CVE-2026-138032, MEDIUM). The gates are the CLI's own MCP code (cli/pkg/mcp
    # validation.go and tools.go); from 0.123.0 they ask core/src/sqlguard, whose callers at
    # 0.131.0 are the CLI's alone. The CNA names the GitHub project; the CLI ships on npm as
    # @clidey/whodb-cli, whose every release requires its platform binaries at its own
    # number. @clidey/whodb and whodb are wrappers whose every release (0.1.0, then 0.127.0
    # to 0.139.0) requires exactly @clidey/whodb-cli at its own number, so each wrapper's
    # version is the CLI's and one row judges the three names; 0.1.0 of all three ships no
    # binary (the linux-x64 package is 328 bytes). Read at the tags and in the npm
    # linux-x64 binaries: 0.87.0 has whodb_query and no statement check, 0.88.0 adds
    # `ValidateSQLStatement` on the first keyword, 0.131.0 asks sqlguard's keyword list
    # without those three words, and 0.132.0 (`understoodRead`) calls any statement its
    # read grammar does not parse a write. `latest` is 0.139.0. The `whodb` binary and the
    # `clidey/whodb-cli` image are a launch row in data/cna_package_map.json.
    _Pin("AAK-MCP-WHODB-CVE-2026-138032-001", "@clidey/whodb-cli / @clidey/whodb / whodb",
         ("@clidey/whodb-cli", "@clidey/whodb", "whodb"), (0, 132, 0), introduced=(0, 88, 0),
         fix_label="0.132.0 (affected from 0.88.0)", requires_version=True, ecosystem="js"),
    # mcp-video-analyzer: a URL ending in a video extension went to the direct adapter,
    # which fetched it with no host, scheme or address check and followed redirects, so a
    # tool call reached loopback, private and cloud metadata addresses (CVE-2026-138033,
    # MEDIUM). Read in the tarballs: 0.2.0, the first release, and 0.10.0 call `fetch(url)`
    # as given; 0.10.1 checks every hop with `assertPublicUrl` and follows redirects by
    # hand. Not on PyPI. `latest` is 0.12.0.
    _Pin("AAK-MCP-VIDEOANALYZER-CVE-2026-138033-001", "mcp-video-analyzer",
         ("mcp-video-analyzer",), (0, 10, 1), fix_label="0.10.1",
         requires_version=True, ecosystem="js"),
    # Pydantic AI Harness: PlaywrightBrowser's egress policy took any URL with a backslash
    # for hostless, and lets hostless script and asset requests through, so a page added a
    # backslash to a query string and reached private addresses, hosts outside
    # `allowed_domains` and hosts in `blocked_domains` (CVE-2026-136638, MEDIUM,
    # GHSA-g87v-g79r-whvj). Read in the wheels: 0.23.0 has no `playwright` capability;
    # 0.24.0 and 0.73.0 return None from `_url_host` for any URL holding a backslash; 0.74.0
    # parses only the part before the query and fragment (`_browser_egress.url_host`). A
    # different flaw and fix from the CVE-2026-133161 row above, so its own rule. `latest` is
    # 0.77.0. Not on npm. Not an MCP surface.
    _Pin("AAK-PYDANTICAI-HARNESS-CVE-2026-136638-001", "pydantic-ai-harness",
         ("pydantic-ai-harness",), (0, 74, 0), introduced=(0, 24, 0),
         fix_label="0.74.0 (affected from 0.24.0)",
         requires_version=True, ecosystem="py"),
    # Pydantic Deep: the DeepResearch FastAPI app its wheel ships under `apps/deepresearch`
    # ran `uvicorn.run(app, host="0.0.0.0")` with no credential on its HTTP routes or the
    # /ws/chat WebSocket, so anyone who reached port 8080 listed sessions, read event logs
    # and workspace files, drove the agent and deleted sessions (CVE-2026-137953, HIGH,
    # GHSA-26gv-pq4g-6m85). Read in the wheels: 0.2.17 does not ship the app (its sdist
    # keeps it in `deepresearch/`, outside the wheel); 0.2.18 and 0.3.50 ship it unguarded;
    # 0.4.0 binds 127.0.0.1 by default and puts every route behind `OperatorAccess`, which
    # refuses to start without DEEPRESEARCH_PASSWORD. `latest` is 0.4.2. Not on npm. Not an
    # MCP surface.
    _Pin("AAK-PYDANTICDEEP-CVE-2026-137953-001", "pydantic-deep", ("pydantic-deep",),
         (0, 4, 0), introduced=(0, 2, 18), fix_label="0.4.0 (affected from 0.2.18)",
         requires_version=True, ecosystem="py"),
    # DB-GPT: the agentic data API's react agent loaded the datasource named in a request's
    # `ext_info.database_name` with `get_connector` and no ownership check, so one user's
    # agent listed and queried another user's private datasource (CVE-2026-137681, MEDIUM,
    # VulDB). The CNA names DB-GPT by CPE alone, listing 0.8.0, 0.8.1 and 0.8.2. The code is
    # `dbgpt-app`'s own (`dbgpt_app/openapi/api_v1/agentic_data_api.py`), and every release
    # of it on PyPI carries the unchecked call: 0.8.0rc1, the first, 0.8.0 and 0.8.2 were
    # read. The fix, 61a0460e (`_require_database_access`), is in the v0.8.3 tag and images,
    # and PyPI had no 0.8.3 on 2026-11-29, so an unversioned reference is reported. The
    # `dbgpt` core wheel holds no `dbgpt_app` and is not read. The images are a launch row in
    # data/cna_package_map.json. Not on npm. Not an MCP surface.
    _Pin("AAK-DBGPT-CVE-2026-137681-001", "dbgpt-app", ("dbgpt-app",), (0, 8, 3),
         fix_label="0.8.3 (on GitHub and Docker Hub; PyPI had no 0.8.3 on 2026-11-29)",
         ecosystem="py"),
    # OpenHands agent server: `FileSettingsStore.load` returns None for a settings.json it
    # cannot parse, validate or decrypt, and the settings reads fall back to
    # `PersistedSettings()`, whose `confirmation_mode` is off, so a conversation the operator
    # set to ask for approval runs risky actions unasked (CVE-2026-138167, MEDIUM, VulDB).
    # The CNA names software-agent-sdk by CPE and lists 1.64.0 and 1.64.1. The store and the
    # settings API ship only in `openhands-agent-server` (`openhands/agent_server/
    # persistence/store.py`); the sdk, tools and workspace wheels hold no copy. Read in the
    # wheels: 1.20.0 has no persisted settings, 1.20.1 adds them with this fallback, and
    # 1.64.0, 1.64.1 and 1.65.0, the newest on 2026-11-30, still have it. The fix, PR #6435
    # (`load_existing`), is unmerged, so the row is presence-only from 1.20.1 and an
    # unversioned reference is reported. Not on npm. Not an MCP surface.
    _Pin("AAK-OPENHANDS-CVE-2026-138167-001", "openhands-agent-server",
         ("openhands-agent-server",), None, introduced=(1, 20, 1),
         fix_label="no release yet: the fix, OpenHands/software-agent-sdk PR #6435, is unmerged",
         ecosystem="py"),
    # cc-connect: the WPS Agentspace adapter passed every message to the agent with no
    # `allow_from` check, so any WPS user who could message the bound digital-employee app
    # drove the operator's coding agent (CVE-2026-138328, MEDIUM, VulDB). npm `cc-connect` is
    # the project's: its postinstall downloads the GitHub release binary of its own version.
    # Read at the tags: `platform/wps-agentspace` is absent at v1.5.0-beta.2 and ships in
    # v1.5.0-beta.3; `handleUserMessage` calls no `core.AllowList` through v1.5.1-beta.3;
    # v1.5.1-beta.4 (57c2dacd, PR #1962) adds it, as do 1.5.2 to 1.5.4. There is no 1.5.1
    # release. A pre-release folds into its release here, so 1.5.0-beta.1 and beta.2 read as
    # 1.5.0 and are reported, and 1.5.1-beta.4 reads as 1.5.1 and is reported too; 1.5.2 is
    # the first release this row clears. `latest` is 1.5.4. Not on PyPI. Not an MCP surface.
    _Pin("AAK-CCCONNECT-CVE-2026-138328-001", "cc-connect", ("cc-connect",), (1, 5, 2),
         introduced=(1, 5, 0),
         fix_label="1.5.2, or 1.5.1-beta.4 on the beta line, which reads as 1.5.1 here "
                   "(affected from 1.5.0-beta.3)",
         requires_version=True, ecosystem="js"),
    # Jupyter MCP Server: the middleware 1.0.3 added to keep `/api/connect`, `/api/stop` and
    # `/api/healthz` local compared `request.url.hostname`, which Starlette builds from the
    # client's Host header, with localhost, so a request from anywhere sending `Host:
    # localhost` passed, and with --insecure-mcp-noauth replaced the Jupyter backend
    # (CVE-2026-137189, CRITICAL, GHSA-f8rf-rcrx-h6r9). Read in the wheels: 0.4.0 has no
    # management route, 0.5.0 to 1.0.2 check nothing on them (the CVE-2026-77318 row above),
    # 1.0.3 and 2.1.2 check the Host header alone, and 2.1.3 (5db55d55) also requires a
    # loopback TCP peer. The record and the advisory name no lower bound, so the row has none.
    # `latest` is 2.2.6, fixed. The image `datalayer/jupyter-mcp-server` is a row of the same
    # rule in container_image_pins.
    _Pin("AAK-MCP-JUPYTER-CVE-2026-137189-001", "jupyter-mcp-server", ("jupyter-mcp-server",),
         (2, 1, 3), fix_label="2.1.3", requires_version=True, ecosystem="py"),
    # LiteLLM: `POST /guardrails/test_custom_code` ran a caller's guardrail code with `exec`
    # under a hand-rolled sandbox that bytecode-level techniques escape, so a caller who
    # reached it ran code in the proxy process (CVE-2026-40217, HIGH, CISA KEV 2026-11-18,
    # GHSA-wxxx-gvqv-xp7p, PYSEC-2026-2601). Read in the wheels: 1.81.7 has no custom-code
    # guardrail; 1.81.8 adds the endpoint for any key; 1.82.6 asks for a proxy-admin key;
    # 1.83.8 still runs `exec`. The row follows GHSA-wxxx-gvqv-xp7p and PYSEC-2026-2601, which
    # give 1.81.8 below 1.83.10, as AAK-KNOWN-VULN-001 does from the same GHSA. 1.83.9 already
    # compiles the code with RestrictedPython (0a1b4427), and its guardrail files equal
    # 1.83.10's and 1.83.11's; Snyk lists below 1.83.9, and the GHSA's prose names 1.83.11.
    # Every release in the range is below the CVE-2026-59822 row's 1.84.0 floor too. `latest`
    # is 1.112.0, fixed.
    _Pin("AAK-MCP-LITELLM-CVE-2026-40217-001", "litellm", ("litellm",), (1, 83, 10),
         introduced=(1, 81, 8),
         fix_label="1.83.10 (affected from 1.81.8, as the GHSA and PYSEC records give; 1.83.9 "
                   "already ships the RestrictedPython sandbox, and Snyk lists below 1.83.9)",
         requires_version=True, ecosystem="py"),
    # PraisonAIUI (`aiui` on PyPI), the app `praisonai claw` serves: with AUTH_ENFORCE=true its
    # `AuthEnforcementMiddleware` asked for a key only on paths under /api/, while the same
    # handlers also answer at /agents, /teams, /sessions and /run, so a client with no
    # credential read the configuration, created sessions and ran the agents
    # (CVE-2026-140348, CRITICAL, GHSA-2v5m-57pq-r9j3, filed in MervinPraison/PraisonAI). Read
    # in the wheels: 0.3.2 is the first with the server and those routes; 0.3.56 adds
    # AUTH_ENFORCE and the middleware with its /api/ test, which 0.3.154 still has; 0.3.155
    # denies every path but health, login, the page shell and static code. The record and
    # the advisory name no lower bound; the row starts where the middleware does, and
    # AAK-KNOWN-VULN-001 reports the releases below 0.3.56 from the record after `aak
    # update`. `latest` is 0.3.199, fixed. npm's `aiui` is a 2017 package of another
    # project, and npm's `praisonaiui` the TypeScript client. Not an MCP surface.
    _Pin("AAK-MCP-AIUI-CVE-2026-140348-001", "aiui", ("aiui",), (0, 3, 155), introduced=(0, 3, 56),
         fix_label="0.3.155 (affected from 0.3.56, where AuthEnforcementMiddleware arrives)",
         requires_version=True, ecosystem="py"),
    # mcp-fetch-server (npm, zcaceres/fetch-mcp): from 1.1.0 `validateUrl` and
    # `validateResolvedIp` asked the `private-ip` package about the bare hostname and refused
    # `localhost` by name only, so the hex form of an IPv4-mapped IPv6 literal
    # (`[::ffff:7f00:1]`), a trailing dot (`localhost.`) and `*.localhost` names reached
    # loopback, private and cloud metadata addresses (CVE-2026-141591, HIGH,
    # GHSA-rmj9-628v-jcc7). 1.0.0 to 1.0.2 handed the whole URL, not its host, to `private-ip`
    # (CVE-2025-65513, HIGH, fixed in 1.1.0), so the row has no lower bound. Read in the
    # tarballs: 1.0.2's Fetcher.js calls `is_ip_private(url)`; 1.1.0 and 1.1.2 test the bare
    # hostname; 1.2.0 strips trailing dots, refuses `*.localhost` and tests every address
    # against its own reserved ranges. 1.2.0 also fixes the vendor's GHSA-fpff-ph4c-32c8 (every
    # release to 1.1.2) and GHSA-rq4f-4qjc-8cww, which have no CVE id. PyPI's
    # `mcp-fetch-server` (0.1.x, a placeholder author) is another project. `latest` is 2.0.1.
    _Pin("AAK-MCP-FETCHSERVER-CVE-2026-141591-001", "mcp-fetch-server", ("mcp-fetch-server",),
         (1, 2, 0), fix_label="1.2.0", requires_version=True, ecosystem="js"),
    # mcp-use (PyPI, mcp-use/mcp-use): with `code_mode=True` the client registers an
    # `execute_code` MCP tool whose code `CodeExecutor` runs with `exec` in the client's own
    # process, behind a `__builtins__` allowlist that attribute access walks past
    # (`().__class__.__bases__[0].__subclasses__()` to `subprocess.Popen`) (CVE-2026-140133,
    # HIGH, VulDB; mcp-use issue 2816 quotes GHSA-j72j-pww4-gg46). The CNA names it by CPE and
    # lists 1.7.0 and 1.7.1. Read in the wheels: 1.4.0 has no code mode; 1.4.1 adds
    # `client/code_executor.py` and `connectors/code_mode.py`; 1.7.1, the newest, builds the
    # same namespace. The maintainer closed the issue saying the built-in executor is not for
    # production, with no fix, so the row is presence-only from 1.4.1 and an unversioned
    # reference is reported. npm's `mcp-use` is the TypeScript line, on its own 1.x and 2.x
    # numbers, which the record does not name.
    _Pin("AAK-MCP-MCPUSE-CVE-2026-140133-001", "mcp-use", ("mcp-use",), None,
         introduced=(1, 4, 1),
         fix_label="no release yet: the maintainer calls the built-in executor unfit for "
                   "production (mcp-use issue 2816); run agent code in an external sandbox",
         ecosystem="py"),
    # Hermes Agent (NousResearch, PyPI `hermes-agent`): the dashboard's CORS rule admits
    # `http://localhost` and `http://127.0.0.1` on any port and its index.html carries the
    # session token, so a page served on another local port reads the token and drives the
    # API, and from 0.16.0, where the chat WebSockets are on by default, runs commands through
    # `/api/ws` (CVE-2026-140425, HIGH, VulnCheck: 0.16.0 below 0.22.7). Read in the wheels:
    # 0.13.0, PyPI's first, already has the any-port rule and the token in index.html, so the
    # row has no lower bound; v0.22.7 (NousResearch PR 146636) trusts the bound origin only.
    # CVE-2026-53869 (HIGH): before 0.15.0 the WebSocket upgrades skipped the Host and Origin
    # check, so DNS rebinding reached them; VulnCheck says below 0.16.0, and the check
    # (NousResearch PR 31685) is in 0.15.0. Its range sits inside this row, so it joins it.
    # PyPI's newest is 0.19.0, so an unversioned reference is reported. npm's `hermes-agent` is
    # an unofficial bridge and the image `nousresearch/hermes-agent` runs the dashboard behind
    # an auth gate; neither is read. Not an MCP surface.
    _Pin("AAK-HERMES-CVE-2026-140425-001", "hermes-agent", ("hermes-agent",), (0, 22, 7),
         fix_label="0.22.7 (GitHub releases and the nousresearch/hermes-agent image; PyPI's "
                   "newest was 0.19.0 on 2026-12-02)",
         ecosystem="py"),
    # @zereight/mcp-gitlab: `list_ci_catalog_resources` and `get_ci_catalog_resource` run
    # GraphQL with the server's token and never ask the project allowlist
    # (GITLAB_ALLOWED_PROJECT_IDS), so a client held to some projects read every catalog
    # resource of the instance, other projects' READMEs and component specs included
    # (CVE-2026-140426, MEDIUM, VulnCheck). Read in the tarballs: 2.1.25 has the allowlist
    # and no catalog tools, 2.1.26 adds both tools to the default `ci` toolset, unchecked;
    # 2.3.31, the last 2.x, is unchanged; 3.0.0 (1165ed71) checks the resource's project
    # first. A pre-release folds into its release: 2.3.32-next.268 to next.271 carry the
    # fix and read as 2.3.32, so they are reported. Below the CRITICAL row's 2.1.30 floor
    # both report. `latest` is 3.1.1. Not on PyPI.
    _Pin("AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-140426-001", "@zereight/mcp-gitlab",
         ("@zereight/mcp-gitlab",), (3, 0, 0), introduced=(2, 1, 26),
         fix_label="3.0.0 (affected from 2.1.26)", requires_version=True, ecosystem="js"),
    # @zereight/mcp-gitlab: `gitlab_api_request` checks the allowlist only for a path it can
    # read a project id from, so groups, users, search and other paths went out with the
    # server's token past GITLAB_ALLOWED_PROJECT_IDS (CVE-2026-137187, MEDIUM,
    # GHSA-5xhm-p3jx-2fmc). Read in the tarballs: 2.2.4 has no such tool, 2.2.5 adds it with
    # `assertProjectAllowlist` returning early, 2.3.6 is the same, 2.3.7 (9faa3bea) refuses
    # a path that names no allowed project. The tool runs only in the opt-in `api` toolset.
    # 2.3.7-next.135 to next.138 lack the fix and read as 2.3.7, so they are not reported.
    # `latest` is 3.1.1. Not on PyPI.
    _Pin("AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-137187-001", "@zereight/mcp-gitlab",
         ("@zereight/mcp-gitlab",), (2, 3, 7), introduced=(2, 2, 5),
         fix_label="2.3.7 (affected from 2.2.5)", requires_version=True, ecosystem="js"),
    # Language Servers for AWS (npm @aws/lsp-codewhisperer, the language server behind the
    # Amazon Q Developer IDE plugins): the consent store 0.0.113 added for CVE-2026-12957
    # accepted an earlier approval when the server name and EITHER the config fingerprint
    # OR the workspace hash matched (CVE-2026-137932, HIGH, fixed in 0.0.120), and its
    # fingerprint left out the merged `__additionalEnv__` and the headers
    # (CVE-2026-137931, HIGH, fixed in 0.0.127), so a modified or copied workspace MCP
    # config ran its command with no new prompt. Read in the tarballs: 0.0.112 has no
    # consent store, 0.0.113 and 0.0.119 match with `||`, 0.0.120 and 0.0.126 with `&&`
    # and the narrow fingerprint, 0.0.127 hashes the merged env and headers. One rule:
    # both HIGH, the second range inside the first. `latest` is 0.0.135.
    _Pin("AAK-MCP-AWSLSP-CVE-2026-137931-001", "@aws/lsp-codewhisperer",
         ("@aws/lsp-codewhisperer",), (0, 0, 127), introduced=(0, 0, 113),
         fix_label="0.0.127 (Language Servers for AWS 1.78.0; affected from 0.0.113, "
                   "and below 0.0.120 for CVE-2026-137932)",
         requires_version=True, ecosystem="js"),
    # PinePaper MCP server: the SVG, asset and image import tools (from 1.6.13), media and
    # audio beats (from 1.6.14) and brand kit `from_url` (from 1.6.18) fetched a caller's
    # URL with `fetch(url, { redirect: 'follow' })` and no address check (CVE-2026-137188,
    # MEDIUM, GHSA-r32g-3hfv-h4jj). Read in the tarballs: 1.6.12 makes no server-side fetch
    # of a tool's URL, 1.6.13 and 1.6.21 do, 1.6.22 sends every one through `safeFetch`,
    # which pins resolved addresses and checks each redirect. `latest` is 1.7.1. Not on PyPI.
    _Pin("AAK-MCP-PINEPAPER-CVE-2026-137188-001", "@pinepaper.studio/mcp-server",
         ("@pinepaper.studio/mcp-server",), (1, 6, 22), introduced=(1, 6, 13),
         fix_label="1.6.22 (affected from 1.6.13)", requires_version=True, ecosystem="js"),
    # IBM ContextForge, 2026-12-02: LLM Chat checked a user-supplied MCP server URL once, in
    # `/llmchat/connect` (`SecurityValidator.validate_url`, which resolves the name), and the
    # transport then connected by hostname and resolved it again, so a name that answers with a
    # public address and then an internal one reached MCP servers on the gateway's networks
    # (CVE-2026-136657, MEDIUM, IBM bulletin 7298679). Read in the wheels: 0.9.0 and 1.0.0rc1
    # ship LLM Chat with no URL check at all (the check is in the v1.0.0-RC2 tag); 1.0.0 to
    # 1.1.1 check once and connect by name; 1.1.2 (a1c3293b, IBM/mcp-context-forge PR 7658)
    # validates on every connection and dials only the pinned addresses. IBM names 1.0.0 to
    # 1.1.1 and 1.1.2 as the fix. Above the 1.1.1 row's floor, so its own rule; releases below
    # 1.0.0 are the CRITICAL row's. `latest` is 1.1.2. The image `ghcr.io/ibm/mcp-context-forge`
    # is a row of the same rule in container_image_pins.
    _Pin("AAK-MCP-CONTEXTFORGE-CVE-2026-136657-001", "mcp-contextforge-gateway",
         ("mcp-contextforge-gateway",), (1, 1, 2), introduced=(1, 0, 0),
         fix_label="1.1.2 (affected from 1.0.0)", requires_version=True, ecosystem="py"),
    # Strands Agents Tools: `http_request` sends an `api_key` credential as `X-API-Key` and
    # follows redirects through a plain `requests.Session`, which drops only `Authorization`
    # when a redirect changes host, so an allowlisted host that redirects elsewhere hands the
    # key HTTP_REQUEST_TOKEN_CONFIG binds to it to the other host (CVE-2026-137930, MEDIUM,
    # GHSA-7856-jqx5-q7fv, which gives every release below 0.8.8). Read in the wheels: 0.0.1
    # is a placeholder with no tools; 0.1.0 has `http_request` with the header and redirects
    # on; the allowlist arrives in 0.3.0 (0.2.23 reads any variable the model names); 0.8.7
    # still uses `requests.Session()`; 0.8.8 keeps only a short list of safe headers on a
    # cross-host redirect (`_SafeRedirectSession`). The package is deprecated: importing
    # `http_request` from 0.9.0 raises ImportError, and the vendor points to the SDK's
    # `strands.vended_tools`. `latest` is 0.9.0. npm's `strands-agents-tools` is a 0.0.1
    # placeholder of another author. Not an MCP surface.
    _Pin("AAK-STRANDSTOOLS-CVE-2026-137930-001", "strands-agents-tools",
         ("strands-agents-tools",), (0, 8, 8), introduced=(0, 1, 0),
         fix_label="0.8.8 (affected from 0.1.0; the package is deprecated from 0.9.0)",
         requires_version=True, ecosystem="py"),
    # PowerShell MCP (IMRRD): `winrm_exec` with explicit credentials builds a script holding
    # the WinRM user name and plaintext password and passes it as the `-Command` argument of
    # the PowerShell child, so whoever reads process command lines or retained process
    # telemetry on the MCP host recovers the credential (CVE-2026-137184, HIGH,
    # GHSA-mf4q-589h-8gwx). The advisory names npm `@imrrd/powershell-mcp` up to 0.5.2, fixed
    # in 0.5.3, and the unscoped `powershell-mcp` up to 0.3.2 with no patched release. Read in
    # the tarballs: unscoped 0.3.0 and 0.3.1, and scoped 0.3.2 (the first of each), 0.4.2 and
    # 0.5.2 put the password on the command line; scoped 0.5.3 keeps a fixed bootstrap in
    # argv and sends the credentials over stdin. Unscoped 0.3.2, deprecated, holds no server
    # code: its bin imports `@imrrd/powershell-mcp`, which it requires at ^0.5.2, so a fresh
    # install runs 0.5.3, and a lockfile that holds the scoped 0.5.2 is the scoped row's. So
    # the unscoped row stops below 0.3.2. `latest` is 0.9.1 scoped and 0.3.2 unscoped. PyPI's
    # `powershell-mcp` (1.0.x) is datamaster's, another project.
    _Pin("AAK-MCP-POWERSHELL-CVE-2026-137184-001", "@imrrd/powershell-mcp",
         ("@imrrd/powershell-mcp",), (0, 5, 3), fix_label="0.5.3",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-POWERSHELL-CVE-2026-137184-001", "powershell-mcp (npm, the unscoped name)",
         ("powershell-mcp",), (0, 3, 2),
         fix_label="none on this name: it moved to @imrrd/powershell-mcp, fixed in 0.5.3 "
                   "(0.3.2 holds no server code and runs @imrrd/powershell-mcp ^0.5.2)",
         requires_version=True, ecosystem="js"),
    # Kimi Code: `AgentToolPolicyService` reads the global `[tools]` section of config.toml with
    # `config.get`, and the config service keeps running when config.toml cannot be read, so a
    # truncated, unreadable or replaced file installs no restriction and tools the operator
    # disabled (Bash, FetchURL) are offered and run again (CVE-2026-139889, MEDIUM, VulDB). The
    # CNA names Kimi Code by CPE and lists 2.5.0 to 2.5.2. Read in the npm tarballs (the CLI is
    # bundled in dist/main.mjs): 0.28.1 has no `[tools]` section; 0.29.0 adds it, read this way
    # over a config load that falls back to an empty file; 2.5.2, 2.8.1 (`latest` on 2026-12-02)
    # and that day's 2.9.0 canary are unchanged. The fix, MoonshotAI/kimi-code PR 4761
    # (`assertValid` before the policy is cached), is unmerged, so the row is presence-only from
    # 0.29.0 and an unversioned reference is reported. A different flaw from the CVE-2026-95660
    # row above, so its own rule. PyPI's `kimi-code` and `kimi-cli` are the Python CLI and
    # npm's unscoped `kimi-code` another project. Not an MCP surface.
    _Pin("AAK-KIMICODE-CVE-2026-139889-001", "@moonshot-ai/kimi-code",
         ("@moonshot-ai/kimi-code",), None, introduced=(0, 29, 0),
         fix_label="no release yet: the fix, MoonshotAI/kimi-code PR 4761, is unmerged",
         ecosystem="js"),
    # --- 2026-12-03 ---
    # gemini-mcp-tool (npm, jamubc): `ask-gemini` and `brainstorm` pass the caller's `model`
    # argument to the Gemini CLI as the value after `-m`, unchecked, so a value that is itself
    # an option (`--yolo`) turns on auto-approval and the CLI then runs commands and edits
    # files on the host with no prompt; text the calling agent reads can choose that value
    # (CVE-2026-142216, HIGH, VulnCheck: through 1.1.8). Read in the tarballs: 1.0.0 to 1.0.2
    # run `gemini -p <prompt>` with no model argument; 1.0.3 adds `model` and `-m`; 1.1.8, the
    # newest on npm, still pushes it as given, and so does main. No release is fixed, so the
    # row is presence-only from 1.0.3 and an unversioned reference is reported. PyPI has no
    # `gemini-mcp-tool`.
    _Pin("AAK-MCP-GEMINIMCPTOOL-CVE-2026-142216-001", "gemini-mcp-tool", ("gemini-mcp-tool",),
         None, introduced=(1, 0, 3),
         fix_label="no release yet: 1.1.8, the newest, passes `model` to the Gemini CLI as given",
         ecosystem="js"),
    # AWS HealthOmics MCP Server: the workflow linting tools write a caller's workflow bundle
    # into a temporary directory and run `python -m WDL` (miniwdl) or `python -m cwltool` with
    # that directory as the working directory, so a bundle file named after a module the
    # linter imports runs as Python with the server's environment (CVE-2026-142134, HIGH, AWS
    # bulletin 2026-208-aws: 0.0.9 below 0.1.10). Read in the wheels: 0.0.8 has no
    # `workflow_linting.py`; 0.0.9 adds it with the bundle as `cwd`; 0.1.9 is the same; 0.1.10
    # runs each linter from an empty directory with `-P`. A different flaw from the 0.0.36 row
    # above, whose floor stays. `latest` is 0.1.10, fixed.
    _Pin("AAK-MCP-HEALTHOMICS-CVE-2026-142134-001", "awslabs.aws-healthomics-mcp-server",
         ("awslabs.aws-healthomics-mcp-server",), (0, 1, 10), introduced=(0, 0, 9),
         fix_label="0.1.10 (affected from 0.0.9, where the linting tools arrive)",
         requires_version=True, ecosystem="py"),
    # CKAN MCP Server (@aborruso/ckan-mcp-server): `isBlockedIp`, which both the URL check and
    # the connection-time DNS check ask, matched IPv6 prefixes as strings and missed the
    # NAT64 (64:ff9b::/96, 64:ff9b:1::/48), 6to4 (2002::/16) and IPv4-compatible (::/96)
    # forms of internal IPv4 addresses, as literals or as a name's AAAA record
    # (CVE-2026-92146, MEDIUM, GHSA-x32r-mh7g-q2rf: up to 0.4.118). Read in the tarballs:
    # `isBlockedIp` arrives in 0.4.108; 0.4.84 to 0.4.106 check IPv6 literals by string prefix
    # in `validateServerUrl` alone, and 0.3.1 has no address check; 0.4.119 classifies the parsed
    # address. So the row has no lower bound. Its own rule: the 0.4.112 row above is another
    # flaw, and below 0.4.112 both report. `latest` is 0.4.147.
    _Pin("AAK-MCP-CKAN-CVE-2026-92146-001", "@aborruso/ckan-mcp-server",
         ("@aborruso/ckan-mcp-server",), (0, 4, 119), fix_label="0.4.119",
         requires_version=True, ecosystem="js"),
    # IBM Langflow OSS, bulletin 7297616 (20 Nov): three records of 3 Dec, each 1.0.0 through
    # 1.13.0 and fixed in 1.13.1, each its own rule beside the CRITICAL 1.13.0 row above, which
    # stays. CVE-2026-128877 (HIGH): the agentic MCP endpoint's internal client took its
    # destination from the request's Host header (`request.base_url`), so a signed-in caller
    # sent the server's own authenticated requests, with its configured secrets, to a host of
    # their choosing. Read at the tags: `api/v1/agentic_mcp.py` is absent at v1.11.0 and
    # ships in v1.12.0 with `request.base_url`; v1.13.0 still has it; v1.13.1 (86e36e80) dials
    # the listener's own address. CVE-2026-127066 (MEDIUM): the agent-to-agent discovery
    # endpoint let an unauthenticated caller trigger another user's flows; `api/v1/a2a.py` is
    # absent at v1.10.0 and present at v1.11.0. CVE-2026-120628 (MEDIUM): MCP tool request
    # handling ran with the wrong user's privileges, so a signed-in user read data and deleted
    # an administrator's flows; not traced to a commit. The rows take IBM's range: 1.12.9 and
    # 1.12.10, cut on 4 and 5 Nov from the 1.12 branch, carry the 1.13.1 fixes (52494f2e) and
    # are reported, as the CRITICAL row reports them. No record names `langflow-base` or `lfx`.
    # `latest` is 1.13.5.
    _Pin("AAK-MCP-LANGFLOW-CVE-2026-128877-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-LANGFLOW-CVE-2026-127066-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-MCP-LANGFLOW-CVE-2026-120628-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    # DBHub: `search_objects` turns a caller's LIKE pattern into a regular expression with
    # each `%` as `.*`, and a short pattern of many `%` makes the match backtrack
    # polynomially on the Node.js event loop, so one MCP client stalls every session
    # (CVE-2026-142225, MEDIUM, VulnCheck: through 2.1.0, no fix). Read in the tarballs: 0.11.10
    # has no `likePatternToRegex`; 0.12.0 adds it with `search_objects`; 2.1.0, the newest, and
    # main build the same expression. So the row is presence-only from 0.12.0 and an
    # unversioned reference is reported. The image `bytebase/dbhub` is a row of the same rule
    # in container_image_pins.
    _Pin("AAK-MCP-DBHUB-CVE-2026-142225-001", "@bytebase/dbhub", ("@bytebase/dbhub",), None,
         introduced=(0, 12, 0),
         fix_label="no release yet: 2.1.0, the newest, builds the same expression",
         ecosystem="js"),
    # MCP Documentation Server (@andrea9293/mcp-documentation-server): the Web UI it starts
    # beside the MCP server, on by default, serves `/api/documents` with no credential and
    # parses form-encoded bodies, so a web page the user opens adds documents, which the
    # assistant is then served (CVE-2026-142221, MEDIUM, CSRF), and a document title is
    # written into the page unescaped where search results name their document
    # (CVE-2026-142222, MEDIUM, stored XSS). Both VulnCheck: through 1.15.3. Read in the
    # tarballs: 1.12.0 has no web server; 1.13.0 adds `web-server.js` with the open route and
    # `express.urlencoded`, and `public/index.html` with `getDocTitle` unescaped; 1.15.3, the
    # newest, binds 127.0.0.1 and is otherwise the same, and main has no later fix. Two
    # rules, one row each, presence-only from 1.13.0, so an unversioned reference is
    # reported. CVE-2026-54504 (1.13.0 bound every interface) was ruled in 2026-09 with no
    # package name; this is that package.
    _Pin("AAK-MCP-DOCSERVER-CVE-2026-142221-001", "@andrea9293/mcp-documentation-server",
         ("@andrea9293/mcp-documentation-server",), None, introduced=(1, 13, 0),
         fix_label="no release yet: 1.15.3, the newest, serves the same route",
         ecosystem="js"),
    _Pin("AAK-MCP-DOCSERVER-CVE-2026-142222-001", "@andrea9293/mcp-documentation-server",
         ("@andrea9293/mcp-documentation-server",), None, introduced=(1, 13, 0),
         fix_label="no release yet: 1.15.3, the newest, renders titles the same way",
         ecosystem="js"),
    # KiCad MCP Pro: `variant_export_bom`, `variant_export_schematic` and
    # `variant_export_manufacturing_package` join the `variant` and `output_name` values to the
    # output directory after the workspace check, so a caller writes or overwrites files
    # outside KICAD_MCP_WORKSPACE_ROOT (CVE-2026-141546, MEDIUM, GHSA-wfmg-598x-58c5: up to
    # 4.20.0). Read in the wheels: 3.13.0, PyPI's first, already builds `out_dir /
    # f"{variant}_bom.{fmt}"`; 4.20.0 is the same; 4.20.1 checks each name is one component
    # under the output directory. So the row has no lower bound. npm's `kicad-mcp-pro` is the
    # project's launcher, which runs `uvx kicad-mcp-pro@<its own version>`, so one row reads
    # both registries. `latest` is 4.26.1 on both.
    _Pin("AAK-MCP-KICAD-CVE-2026-141546-001", "kicad-mcp-pro", ("kicad-mcp-pro",), (4, 20, 1),
         fix_label="4.20.1", requires_version=True),
    # n8n's Agents: `AgentChatHitlResumeHandler.handleAction` resumes a suspended agent run
    # from a chat button press (Slack, Teams, Telegram, WhatsApp) for whichever chat user
    # pressed it, with no check that the user may decide that run (CVE-2026-142024, MEDIUM,
    # VulDB; the exploit is public and n8n did not answer). VulDB lists 2.50.0 to 2.50.5 and
    # names no fix. Read at the tags: the handler file is byte-identical from n8n@2.47.0 to
    # n8n@2.50.6 (`latest`), and main changes it without an approver check. The row takes the
    # record's six releases and no more: 2.47.0 to 2.49.x and 2.50.6 are not reported. The
    # older n8n rows stand. Not an MCP surface.
    _Pin("AAK-N8N-CVE-2026-142024-001", "n8n", ("n8n",), (2, 50, 6), introduced=(2, 50, 0),
         fix_label="no release the record names: VulDB lists 2.50.0 to 2.50.5, and 2.50.6 "
                   "has the same handler",
         requires_version=True, ecosystem="js"),
    # --- 2026-12-04 ---
    # LiteLLM: a proxy admin's stdio MCP server config is a host command the proxy runs, and
    # the command allowlist (`npx`, `uvx`, `python`, `python3`, `node`, `docker`, `deno`) still
    # takes any arguments, so `python -c` runs what the admin writes (CVE-2026-136535, HIGH,
    # ZDI-26-1031, a 0-day: LiteLLM disputes it and ships no patch). ZDI's record names 1.88.0.
    # Its advisory gives the vendor's mitigation: from 1.104.0 stdio servers stay off unless
    # LITELLM_ENABLE_MCP_STDIO=true is set in the environment. Read in the wheels: 1.74.2 has
    # no stdio transport and 1.74.3 adds it; 1.83.6 and 1.88.0 have the allowlist, whose own
    # comment names `python -c`; 1.102.4, 1.103.2 and 1.103.11 have no gate; 1.104.0 adds
    # stdio_gate.py, and 1.112.1 keeps it (moved to litellm/proxy/mcp_server). The patch
    # lines cut after 1.104.0 (1.103.3 to 1.103.11 and the rest) sort below the floor and
    # are reported. The older litellm rows stand, and so does the 1.83.7 pin in supply_chain
    # (CVE-2026-30623), which 1.88.0 passes. `latest` is 1.112.1.
    _Pin("AAK-MCP-LITELLM-CVE-2026-136535-001", "litellm", ("litellm",), (1, 104, 0),
         introduced=(1, 74, 3),
         fix_label="1.104.0 (affected from 1.74.3), and leave LITELLM_ENABLE_MCP_STDIO unset",
         requires_version=True, ecosystem="py"),
    # --- 2026-12-04 batch (#1287, #1295 to #1299) ---
    # Pydantic AI Harness: PlaywrightBrowser's egress policy guards HTTP requests and page
    # WebSockets, not WebRTC, WebTransport, WebSocketStream or the browser's own FedCM
    # requests, so a page the agent opens sends those to hosts the policy refuses
    # (CVE-2026-136641, LOW, GHSA-mj96-6529-3cpf). Read in the wheels: 0.23.0 has no
    # `playwright` capability; 0.24.0 and 0.73.0 route requests and WebSockets through the
    # policy and leave the four APIs alone; 0.74.0 deletes them from every page and frame
    # and launches Chromium with FedCm and WebSocketStream off. The same component, range
    # and fix as the CVE-2026-136638 row, but another flaw at another severity, so its own
    # rule. `latest` is 0.78.0. Not on npm. Not an MCP surface.
    _Pin("AAK-PYDANTICAI-HARNESS-CVE-2026-136641-001", "pydantic-ai-harness",
         ("pydantic-ai-harness",), (0, 74, 0), introduced=(0, 24, 0),
         fix_label="0.74.0 (affected from 0.24.0)",
         requires_version=True, ecosystem="py"),
    # Bagel: the pipeline's rsync task refused only option strings containing `--quiet` or
    # `--log-format`, so a pipeline config passed to the `run_pipeline` tool could carry
    # `-e`/`--rsh` or `--rsync-path` and run a command as the server (CVE-2026-138028, HIGH,
    # GHSA-gx2g-3pch-43q5, which also covers the CVE-2026-138027 SQL flaw). Read in the
    # wheels: 2.5.1, the first PyPI release, and 2.5.4 have that denylist; 2.5.5 takes options
    # from an allowlist and refuses a source starting with `-`. A different flaw from the
    # CVE-2026-138027 row, with the same fix, so its own rule. `latest` is 2.5.6. Not on npm.
    _Pin("AAK-MCP-BAGEL-CVE-2026-138028-001", "bagel-mcp", ("bagel-mcp",), (2, 5, 5),
         fix_label="2.5.5", requires_version=True, ecosystem="py"),
    # PDF Reader MCP: the TypeScript URL loader resolves a host and checks its addresses
    # (`validateUrlHop`), then calls `fetch` with the name, which resolves again, so a DNS
    # answer that changes between the two reaches internal and metadata addresses
    # (CVE-2026-138030, LOW). Which releases run that loader depends on the package's entry
    # point, read in each tarball: 2.4.0 has no address check (GHSA-34gp-w56h-r2mv's
    # range); 2.4.1 to 3.0.14 run `dist/index.js`, the loader; 3.0.15 runs only the Rust
    # server; 3.0.16 runs `dist/index.js` again; 3.0.17 and 3.0.18 run the Rust server, whose
    # default full-parity mode sends read_pdf to the same TypeScript `fetchUrlBody`
    # (`legacy-engine-runtime.js`), read in the launcher and the binary's strings, not run;
    # 3.1.0 and 3.1.1 ship no TypeScript; 3.1.2 to 3.1.4 run `dist/index.js`; 3.2.0 starts
    # the native binary from its platform package. The row takes the record's releases,
    # 2.4.1 to 3.0.14, 3.0.16 and 3.1.2 to 3.1.4, so 3.0.17 and 3.0.18 are not reported; the
    # limitation says why. `latest` (8.5.19) is an alias of @sylphx/anymd, so a stated
    # version is required.
    _Pin("AAK-MCP-PDFREADER-CVE-2026-138030-001", "@sylphx/pdf-reader-mcp",
         ("@sylphx/pdf-reader-mcp",), (3, 0, 15), introduced=(2, 4, 1),
         also=(((3, 0, 16), (3, 0, 17)), ((3, 1, 2), (3, 2, 0))),
         fix_label="3.0.15, 3.1.0 or 3.2.0 (the record lists 2.4.1 to 3.0.14, 3.0.16 and "
                   "3.1.2 to 3.1.4)",
         requires_version=True, ecosystem="js"),
    # --- 2026-12-04 (c) ---
    # AgentCrew: `MCPService._format_tool_definition` expands each tool's `inputSchema` from
    # an MCP server with jsonref's `replace_refs` and its default loader, so a `$ref` the
    # server writes makes the client fetch that URL or open that local file, and the result
    # is merged into the tool's schema (CVE-2026-144453, MEDIUM, VulnCheck; AgentCrew issue
    # 53). Read in the wheels: 0.6.10 has no jsonref; 0.6.11 and 0.6.11.post1 expand
    # references for the GitHub Copilot provider only, and 0.6.11.post2 to 0.25.0 for every
    # provider; 0.25.1 refuses a reference that leaves the schema and passes a loader that
    # loads nothing. The record's
    # range starts at 0; the row starts where jsonref arrives. `latest` is 0.25.1. PyPI's
    # `agentcrew` (0.1.0) is another project, and npm has neither name. The image
    # `daltonnyx/agentcrew` has a row in container_image_pins for the same rule.
    _Pin("AAK-MCP-AGENTCREW-CVE-2026-144453-001", "agentcrew-ai", ("agentcrew-ai",), (0, 25, 1),
         introduced=(0, 6, 11), fix_label="0.25.1 (affected from 0.6.11)",
         requires_version=True, ecosystem="py"),
    # Agent CI (redwoodjs/local-ci): the local GitHub API server, npm `dtu-github-actions`,
    # split the compare route's `basehead` on `..` and ran `git diff --name-status` with both
    # halves through `execSync`, so anything that reaches the server, an untrusted job's
    # container included, runs a command as the user running Agent CI (CVE-2026-77418, HIGH,
    # GHSA-pjxq-wxv9-26gv). `@redwoodjs/agent-ci` X depends on `dtu-github-actions` X exactly
    # from 0.8.0 to 0.17.1, so the row names both. Read in the tarballs: 0.7.1 has no compare
    # route; 0.8.0 adds it, and its `dist/` is byte-identical to 0.8.1's, where the advisory
    # starts; 0.16.2 is the same; 0.17.0 checks both refs with `git rev-parse --verify
    # --end-of-options` and calls `execFileSync` with an argument list. `latest` is 0.18.1 on
    # both names; from 0.18.0 the CLI is `run-local-ci`, which starts fixed.
    _Pin("AAK-AGENTCI-CVE-2026-77418-001", "Agent CI",
         ("dtu-github-actions", "@redwoodjs/agent-ci"), (0, 17, 0), introduced=(0, 8, 0),
         fix_label="0.17.0 (affected from 0.8.0; the advisory starts at 0.8.1, which ships the "
                   "same code)",
         requires_version=True, ecosystem="js"),
    # LangBot: CVE-2026-144586 (HIGH, VulnCheck), a stdio MCP server run in the Box sandbox
    # with a host path has that directory staged into the sandbox's shared workspace under
    # `.mcp/<process id>/workspace` by `os.unlink`, `shutil.rmtree` and `shutil.copytree` on
    # the LangBot host. The sandbox writes that tree, so code in it swaps a path component for
    # a symlink and the host deletes or overwrites what it points to. Read in the wheels:
    # 4.9.6 and 4.9.7 have no `loaders/mcp_stdio.py`; 4.10.0b1, 4.10.0, 4.10.11, 4.11.0 and
    # 4.11.9 stage the workspace. The fix, LangBot PR 3284 (22bff083, 30 Nov), removes the
    # staging and is in no release: 4.11.9 is the newest, and `latest`, so the floor is the
    # next patch and an unversioned reference is reported. The CVE-2026-54449 row stands; it
    # reports every release for another flaw. The image `rockchin/langbot` has a row in
    # container_image_pins for the same rule. npm's `langbot` is a placeholder of another
    # project, so the row is PyPI's.
    _Pin("AAK-MCP-LANGBOT-CVE-2026-144586-001", "langbot", ("langbot",), (4, 11, 10),
         introduced=(4, 10, 0),
         fix_label="no fixed release yet: LangBot PR 3284 (merged 2026-11-30) is not in 4.11.9, "
                   "the newest",
         ecosystem="py"),
    # --- 2026-12-04 (d): #1310 to #1314 ---
    # IBM Langflow OSS, bulletin 7297616 again: three more records of 3 Dec, 1.0.0 through
    # 1.13.0 and fixed in 1.13.1, each its own rule beside the three of 2026-12-03 and the
    # CRITICAL 1.13.0 row, which stay. CVE-2026-115550 (CRITICAL): an AST filter bypass
    # escapes the in-process sandbox; not traced to one commit. CVE-2026-115555 (CRITICAL):
    # the Python REPL components pass every Global Imports name to `importlib.import_module`
    # in the server process, so a module's import-time code runs on the host; read at the
    # tags, v1.12.8 and v1.13.0 do, and v1.13.1 (e533bf92) and the v1.12.9 backport import
    # only math, json and statistics in-process. CVE-2026-128867 (HIGH): an MCP tool call
    # mapped its extra arguments with `get_flow_input_tweaks`, which built the stored flow
    # with every component instantiated, before the administrator-only check; read at the
    # tags, v1.12.5 does, while v1.12.6 and v1.13.0 build it uninstantiated (9652930d) and
    # v1.13.1 adds only a test. The rows take IBM's range all the same, as the 2026-12-03
    # rows do. No record names `langflow-base` or `lfx`. `latest` is 1.13.5.
    _Pin("AAK-LANGFLOW-CVE-2026-115550-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-LANGFLOW-CVE-2026-115555-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-MCP-LANGFLOW-CVE-2026-128867-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    # CKAN MCP Server: `sparql_query` checked only the first host of the endpoint a caller
    # names and then called `fetch`, which follows redirects, so an endpoint that redirects to
    # 169.254.169.254 or another internal address had the server fetch it and return the
    # body; the HTTP transport served `/mcp` with no authentication (CVE-2026-76812, CRITICAL,
    # GHSA-vmrr-v4xp-42cx: below 0.4.110). Read in the tarballs: 0.4.65 has no `sparql_query`;
    # 0.4.66 adds it with no host check; 0.4.108 checks the first host and follows redirects;
    # 0.4.112 re-checks every hop (`safeFetch`). npm and the git tags have no 0.4.109 to
    # 0.4.111, so the floor is 0.4.112, the first release carrying the fix. Its own rule: the
    # 0.4.112 and 0.4.119 rows above are other flaws in a lower band. `latest` is 0.4.147.
    # CVE-2026-76811 (HIGH, GHSA-38f8-m897-jm7w: below 0.4.110) joined it on 2026-12-07: the
    # same check, which also resolved the name once and passed a failed lookup, fixed by the
    # same `safeFetch` in the same vendor release (#1351).
    _Pin("AAK-MCP-CKAN-CVE-2026-76812-001", "@aborruso/ckan-mcp-server",
         ("@aborruso/ckan-mcp-server",), (0, 4, 112), introduced=(0, 4, 66),
         fix_label="0.4.112 (the advisory's 0.4.110 was never published; affected from 0.4.66)",
         requires_version=True, ecosystem="js"),
    # CKAN MCP Server: `makeCkanRequest` read a whole upstream response into memory and
    # decompressed it in one synchronous call with no limit on either size, so a server that
    # answered with a compression bomb exhausted memory and blocked the event loop
    # (CVE-2026-76813, HIGH, GHSA-q5gv-wppg-53fv: below 0.4.111). Read in the tarballs: 0.4.31
    # adds the synchronous decode, 0.3.1 to 0.4.30 call axios with no `maxContentLength`, and
    # 0.4.112 caps both sizes. npm and the git tags have no 0.4.109 to 0.4.111, so the floor is
    # 0.4.112, and the row has no lower bound. Its own rule: the 0.4.112 row above holds other
    # flaws in a lower band, two of them fixed in the same vendor release (#1352).
    _Pin("AAK-MCP-CKAN-CVE-2026-76813-001", "@aborruso/ckan-mcp-server",
         ("@aborruso/ckan-mcp-server",), (0, 4, 112),
         fix_label="0.4.112 (the advisory's 0.4.111 was never published)",
         requires_version=True, ecosystem="js"),
    # PDF Reader MCP: before 2.4.1 `read_pdf` handed a caller's URL to PDF.js, which fetched it
    # and followed redirects with no address check, so a caller reached internal services and
    # cloud metadata and, before 2.4.0, read local PDFs over `file://` (CVE-2026-75519, HIGH,
    # GHSA-34gp-w56h-r2mv, which names both scopes below 2.4.1). Read in the tarballs:
    # @sylphlab 0.3.11 and 0.3.23 and @sylphx 1.0.0 to 2.3.1 pass the URL as given; 2.4.0
    # refuses schemes other than http(s) and checks an optional host allowlist that allows
    # every host unless set; 2.4.1 fetches the URL itself and refuses private addresses on
    # every hop. @sylphx's `latest` (8.5.19) is an alias of @sylphx/anymd, so it needs a
    # stated version; @sylphlab's releases all date from 7 Apr 2025 and its `latest`, 0.3.23,
    # is affected, so an unversioned reference is reported. The 62264 and 138030 rows stay.
    _Pin("AAK-MCP-PDFREADER-CVE-2026-75519-001", "@sylphx/pdf-reader-mcp",
         ("@sylphx/pdf-reader-mcp",), (2, 4, 1), fix_label="2.4.1",
         requires_version=True, ecosystem="js"),
    _Pin("AAK-MCP-PDFREADER-CVE-2026-75519-001", "@sylphlab/pdf-reader-mcp",
         ("@sylphlab/pdf-reader-mcp",), (2, 4, 1),
         fix_label="2.4.1 under @sylphx/pdf-reader-mcp (this scope's newest, 0.3.23, is affected)",
         ecosystem="js"),
    # Langflow, six more records of IBM bulletin 7297616 (#1319 to #1324), all 1.0.0 through
    # 1.13.0, fixed in 1.13.1, HIGH, one row each beside the six of 2026-12-03 and 2026-12-04.
    # CVE-2026-128876: the MCP tool listing built each flow's schema with its stored components
    # instantiated, before the administrator-only check; read at the tags, v1.12.5 does, v1.12.6
    # and v1.13.0 build it uninstantiated (9652930d, the commit that also fixed CVE-2026-128867's
    # tool call) and v1.13.1 adds only a test. CVE-2026-122088: the assistant's AST scan let pandas
    # `DataFrame.eval`/`query` evaluate a string it cannot see; 5202739f refuses them in v1.13.1
    # and the v1.12.9 backport. CVE-2026-127067: flow files and user uploads were both named by a
    # bare id, so a flow created with another user's id reached that user's files; 9567e202 types
    # the namespaces in v1.13.1, and the 1.12.9 backport deferred it, so 1.12.9 and 1.12.10 are
    # affected by the code too. CVE-2026-120069 (an AST denylist bypass), CVE-2026-120601
    # (commands with elevated privileges) and CVE-2026-127065 (code neutralization) were not
    # traced to a commit. The rows take IBM's range. No record names `langflow-base` or `lfx`.
    # `latest` is 1.13.5.
    _Pin("AAK-MCP-LANGFLOW-CVE-2026-128876-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-LANGFLOW-CVE-2026-120069-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-LANGFLOW-CVE-2026-120601-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-LANGFLOW-CVE-2026-122088-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-LANGFLOW-CVE-2026-127065-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-LANGFLOW-CVE-2026-127067-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    # PraisonAI's 4.8.0 hardening release (GHSA-9426-q567-pc36, 19 Nov): built-in servers bound
    # every interface or took requests with no token, file and fetch helpers had no folder
    # confinement or private-address check, and a project's config file could start MCP
    # servers or load tool code (CVE-2026-145055, CRITICAL). The record and the advisory name
    # nine packages, each below its own fix and from its first release; a row each, and no
    # other name (`praisonai-train`, which 4.8.0 also requires at 0.2.0, is not named). Read in
    # the wheels: praisonaiagents 1.7.24's `launch_tools_mcp_server` hands 0.0.0.0 to its SSE
    # server and 1.8.0 binds 127.0.0.1 and refuses a wider bind with no token; praisonai-mcp
    # 0.2.0 confines tool file paths and checks fetched addresses, which 0.1.26 does not;
    # praisonai-code 0.2.0 drops MCP servers from a project config file. npm `praisonai` 1.7.4
    # listens on every interface and checks a token only when one is set; 1.8.0 does neither.
    # `praisonaiagents` 1.0.0 on npm is not named, so that row is PyPI only. Every `latest` is
    # fixed (4.8.7, 1.8.8, 0.2.6 and npm 1.8.0), so a stated version is required.
    _Pin("AAK-MCP-PRAISONAI-CVE-2026-145055-001", "praisonai", ("praisonai",), (4, 8, 0),
         fix_label="4.8.0", requires_version=True, ecosystem="py"),
    _Pin("AAK-MCP-PRAISONAI-CVE-2026-145055-001", "praisonaiagents", ("praisonaiagents",),
         (1, 8, 0), fix_label="1.8.0", requires_version=True, ecosystem="py"),
    _Pin("AAK-MCP-PRAISONAI-CVE-2026-145055-001", "praisonai-code", ("praisonai-code",),
         (0, 2, 0), fix_label="0.2.0", requires_version=True, ecosystem="py"),
    _Pin("AAK-MCP-PRAISONAI-CVE-2026-145055-001", "praisonai-bot", ("praisonai-bot",),
         (0, 2, 0), fix_label="0.2.0", requires_version=True, ecosystem="py"),
    _Pin("AAK-MCP-PRAISONAI-CVE-2026-145055-001", "praisonai-mcp", ("praisonai-mcp",),
         (0, 2, 0), fix_label="0.2.0", requires_version=True, ecosystem="py"),
    _Pin("AAK-MCP-PRAISONAI-CVE-2026-145055-001", "praisonai-sandbox", ("praisonai-sandbox",),
         (0, 2, 0), fix_label="0.2.0", requires_version=True, ecosystem="py"),
    _Pin("AAK-MCP-PRAISONAI-CVE-2026-145055-001", "praisonai-browser", ("praisonai-browser",),
         (0, 2, 0), fix_label="0.2.0", requires_version=True, ecosystem="py"),
    _Pin("AAK-MCP-PRAISONAI-CVE-2026-145055-001", "praisonai-deploy", ("praisonai-deploy",),
         (0, 2, 0), fix_label="0.2.0", requires_version=True, ecosystem="py"),
    _Pin("AAK-MCP-PRAISONAI-CVE-2026-145055-001", "praisonai (npm, TypeScript)", ("praisonai",),
         (1, 8, 0), fix_label="1.8.0", requires_version=True, ecosystem="js"),
    # OpenClaw's `openclaw` tool hands Gateway, config, plugin and agent changes to the system
    # agent. From 2026.9.2 it inferred Full Access from the run's exec defaults and applied
    # permitted changes with no approval, even when tool policy denied the agent execution and
    # file writes, so a restricted agent could turn on host command execution (CVE-2026-145077,
    # HIGH, GHSA-pw3x-g8v8-fvj2). Read at the tags and in the tarballs: 2026.9.1 always asks;
    # 2026.9.2 adds the Full Access path; 2026.11.3 has it; 2026.11.4 and the extended-stable
    # 2026.10.33 re-read the authority at each call and add `tools.openclaw.autoApproveChanges`
    # (3768440300 on the 2026.11.4 line). Two ranges, so the 2026.11.x one is an `also`.
    # 2026.11.5-beta.1 and -beta.2 lack the fix but read as 2026.11.5. `latest` (2026.12.3)
    # and `extended-stable` (2026.10.35) are fixed. npm only, as the pins above.
    _Pin("AAK-OPENCLAW-CVE-2026-145077-001", "openclaw", ("openclaw",), (2026, 10, 33),
         introduced=(2026, 9, 2), also=(((2026, 11, 1), (2026, 11, 4)),),
         fix_label="2026.11.4, or 2026.10.33 on the extended-stable line (affected from 2026.9.2)",
         requires_version=True, ecosystem="js"),
    # Langflow, one more record of IBM bulletin 7297616 (#1341): a missing authorization check
    # in the public flow build let an unauthenticated caller run code on the server
    # (CVE-2026-120068, HIGH, CVSS 3.1 8.1). Not traced: `api/v1/chat.py`, which holds
    # `build_public_tmp`, is the same file at v1.13.0 and v1.13.1, and no commit subject between
    # the tags names the public build. The route is absent from the v1 routes at 1.2.0 and in
    # `chat.py` from 1.3.0; the row takes IBM's range all the same. `latest` is 1.13.5.
    _Pin("AAK-LANGFLOW-CVE-2026-120068-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    # Langflow, the last sixteen records of IBM bulletin 7297616, which the watcher held (none
    # filed), all 1.0.0 through 1.13.0, fixed in 1.13.1. One fix, one row: three records join
    # the 2026-12-05 rules of their flaw (CVE-2026-120039 the AST denylist row, CVE-2026-120054
    # the command row, CVE-2026-120073 the storage row), and the other thirteen get three rows,
    # one per kind of flaw: five disclosures (the environment past the jq guard, Knowledge Base
    # errors, query-string keys in logs, a path traversal, an unauthenticated read), HIGH; four
    # requests sent where a signed-in user chose (a model endpoint and three request forgery
    # records), MEDIUM;
    # four authorization gaps (the administrator-only policy on stored workflows and three
    # access-control records), HIGH. Read at the tags: the jq, Knowledge Base and virtual-id
    # fixes are in 1.12.7 and 1.13.0, the model and log fixes in 1.13.1 and the 1.12.9 backport;
    # the rows take IBM's range all the same. `latest` is 1.13.5.
    _Pin("AAK-LANGFLOW-CVE-2026-115549-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-LANGFLOW-CVE-2026-120038-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-LANGFLOW-CVE-2026-120078-001", "langflow", ("langflow",), (1, 13, 1),
         introduced=(1, 0, 0), fix_label="1.13.1 (IBM bulletin 7297616)",
         requires_version=True, ecosystem="py"),
    # --- 2026-12-18: IBM Langflow OSS bulletins 7299648, 7299741, 7300040 and 7300041 ---
    # NVD published 43 records from these four bulletins on 17 Dec, each IBM Langflow OSS from
    # 1.0.0 and each bulletin fixed in its own release: 7299648 (8 Dec) through 1.13.1, fixed in
    # 1.13.2, 21 records; 7299741 (9 Dec) through 1.13.2, fixed in 1.13.3, 3; 7300040 (10 Dec)
    # through 1.13.3, fixed in 1.13.4, 15; 7300041 (10 Dec) through 1.13.4, fixed in 1.13.5, 4.
    # One fix release, one row, at the highest level of its records (all four HIGH), so the
    # ranges nest: 1.13.1 fires all four rows and 1.13.4 only the last. Fourteen more ids in the
    # bulletins have no published record yet (RESERVED at CVE.org on 18 Dec, NVD holds none);
    # the watcher files each when NVD publishes it. The one record that names MCP, the Docker
    # client settings of an MCP server config, is among them, so these rules take the plain
    # prefix. No 1.12.x release follows 1.12.10 (5 Nov): the release-1.12.11 branch has no tag
    # and no upload, and the fixes of Langflow PRs 16124 (1.13.2), 16563 (1.13.4) and 16586
    # (1.13.5) are absent from v1.12.10, so IBM's range from 1.0.0 stands and 1.12.x is
    # reported. 1.14.0 (8 Dec) and 1.14.1 (15 Dec) sit above every floor; the two of those PRs
    # read there are in both. No record names `langflow-base` or `lfx`. `latest` is 1.14.1.
    _Pin("AAK-LANGFLOW-CVE-2026-128863-001", "langflow", ("langflow",), (1, 13, 2),
         introduced=(1, 0, 0), fix_label="1.13.2 (IBM bulletin 7299648)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-LANGFLOW-CVE-2026-134532-001", "langflow", ("langflow",), (1, 13, 3),
         introduced=(1, 0, 0), fix_label="1.13.3 (IBM bulletin 7299741)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-LANGFLOW-CVE-2026-136205-001", "langflow", ("langflow",), (1, 13, 4),
         introduced=(1, 0, 0), fix_label="1.13.4 (IBM bulletin 7300040)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-LANGFLOW-CVE-2026-141292-001", "langflow", ("langflow",), (1, 13, 5),
         introduced=(1, 0, 0), fix_label="1.13.5 (IBM bulletin 7300041)",
         requires_version=True, ecosystem="py"),
    # --- 2026-12-07, held wave (servers) ---
    # mcp-proxy (sparfenyuk): `custom_httpx_client` logged every outbound request's headers at
    # INFO, the default level, masking only Authorization, X-API-Key and Cookie, and the full
    # URL with its userinfo and query (CVE-2026-144950, MEDIUM, GHSA-4h57-262x-9x24). Read in
    # the wheels: 0.9.0 has no httpx_client.py; 0.10.0 adds it; 0.13.2 still logs the headers;
    # 0.13.3 (954b4617) drops them and logs the URL without userinfo, query or fragment.
    # `latest` is 0.15.2. npm's `mcp-proxy` is punkpeye's TypeScript proxy on a 6.x line, so
    # the row is PyPI only.
    _Pin("AAK-MCP-PROXY-CVE-2026-144950-001", "mcp-proxy", ("mcp-proxy",), (0, 13, 3),
         introduced=(0, 10, 0), fix_label="0.13.3 (affected from 0.10.0)",
         requires_version=True, ecosystem="py"),
    # DBHub: `explain_sql` refused a leading ANALYZE but not PostgreSQL's ANALYSE spelling, a
    # quoted option name or `ANALYZE(`, so the plan request ran the statement
    # (CVE-2026-142224, MEDIUM). Read in the tarballs: 1.0.0 has no `explain_sql`; 1.1.0 adds
    # it with the bare-word check; 1.6.0 has it unchanged; 1.6.1 (87c6fc56) reads the option
    # list against an allow-list. Its own rule: the fix is below the HIGH 1.7.0 row's floor
    # and in a lower band. `latest` (2.1.0) is fixed. The image is a row in
    # container_image_pins.
    _Pin("AAK-MCP-DBHUB-CVE-2026-142224-001", "@bytebase/dbhub", ("@bytebase/dbhub",),
         (1, 6, 1), introduced=(1, 1, 0), fix_label="1.6.1 (affected from 1.1.0)",
         requires_version=True, ecosystem="js"),
    # DeepTutor (HKUDS): `authorize_mcp_tools` judged a partner turn's MCP tools by the list
    # saved on the partner alone, never the creator's current grant, so a tool an
    # administrator revoked stayed callable through the partner (CVE-2026-142227, MEDIUM).
    # Read in the wheels: 1.4.9 intersects the partner's list with the grant; 1.4.10's
    # pipeline skips the grant on a partner turn; 1.5.7 moves the same rule into
    # runtime/providers/authorize.py, byte for byte the same from 1.7.4 to 1.7.7 (2026-12-13,
    # the newest) and in main on 2026-12-24 (blob 6d80537c). No release is fixed, so the floor
    # is the next patch after 1.7.7. Until 2026-12-24 it was 1.7.6, the next patch after 1.7.5,
    # and 1.7.6 and 1.7.7 scanned clean. The floor names no published release, so `aak fix`
    # does not raise it (`no_release`). The partners API ships in `deeptutor-partners`; the
    # decision is in `deeptutor`, the package the record names.
    _Pin("AAK-MCP-DEEPTUTOR-CVE-2026-142227-001", "deeptutor", ("deeptutor",), (1, 7, 8),
         introduced=(1, 4, 10),
         fix_label="no release yet: 1.7.7, the newest, still judges a partner's tools by its "
                   "saved list (affected from 1.4.10)",
         ecosystem="py", no_release=True),
    # Mission MCP: `classifyToolCall` returned the first matching pattern, and the
    # consequential patterns skipped names holding a read word, so get_and_send_email was a
    # read and went to the wrapped server with no hold (CVE-2026-142158, MEDIUM,
    # GHSA-32mv-32p6-9rqh). Read in the tarballs: 0.1.7 has no proxy-classify.mjs; 0.2.0, 0.2.1
    # and 0.3.0-beta.1 have the first-match rule; 0.2.2, 0.2.3 and 0.3.0-beta.2 rank matches by
    # risk. 0.3.0-beta.1 reads as 0.3.0, as its fixed betas do, so it is not reported.
    # `latest` is 0.2.3.
    _Pin("AAK-MCP-MISSION-CVE-2026-142158-001", "@gomission/mcp", ("@gomission/mcp",),
         (0, 2, 2), introduced=(0, 2, 0), fix_label="0.2.2, or 0.3.0-beta.2 (affected from 0.2.0)",
         requires_version=True, ecosystem="js"),
    # --- 2026-12-08 batch, group a ---
    # Pydantic AI: the Vercel AI and AG-UI adapters dropped a client's compaction parts after
    # `sanitize_messages` had stripped unresolved tool calls from the end of its history, so
    # a call the client wrote could end up last and run with no model request
    # (CVE-2026-142786, MEDIUM, GHSA-5pfm-2g3g-gh85). Read in the `pydantic-ai-slim` wheels:
    # 2.26.0 drops nothing; 2.27.0 and 2.57.0 drop after the strip; 2.58.0 drops first. The
    # 1.x line has no drop. `pydantic-ai` requires its own version of `pydantic-ai-slim`.
    # `latest` (2.79.0) is fixed. Not an MCP surface.
    _Pin("AAK-PYDANTICAI-CVE-2026-142786-001", "pydantic-ai / pydantic-ai-slim",
         ("pydantic-ai", "pydantic-ai-slim"), (2, 58, 0), introduced=(2, 27, 0),
         fix_label="2.58.0 (affected from 2.27.0)", requires_version=True, ecosystem="py"),
    # Pydantic AI: an `MCP` capability with a `url=` and no `id=` took the URL's host and last
    # path segment as its id, which the UI adapters send to the frontend with MCP Apps events
    # from 2.57.0 (CVE-2026-142788, MEDIUM, GHSA-mgmv-r532-pg36). Read in the wheels: 2.56.0's
    # adapters have no MCP Apps events; 2.59.0 still derives host-slug; 2.60.0 the hostname.
    _Pin("AAK-PYDANTICAI-CVE-2026-142788-001", "pydantic-ai / pydantic-ai-slim",
         ("pydantic-ai", "pydantic-ai-slim"), (2, 60, 0), introduced=(2, 57, 0),
         fix_label="2.60.0 (affected from 2.57.0)", requires_version=True, ecosystem="py"),
    # MCPHub: a non-admin user's server entry was expanded against the hub's process
    # environment, and its stdio server started with all of it (CVE-2026-145884, MEDIUM,
    # GHSA-547h-r8jj-9wmc). Read in the tarballs: 0.8.0 records no owner; 0.9.0 sets one and
    # expands a stdio entry's arguments, 0.10.0 the whole entry; 1.0.45 still does; 1.0.46
    # (a5c224f9) and 1.1.0 expand only an admin-owned or ownerless entry. Its own rule: the
    # fix is below the CRITICAL 1.1.8 row's floor. `latest` (1.3.8) is fixed. The image is a
    # row in container_image_pins.
    _Pin("AAK-MCP-MCPHUB-CVE-2026-145884-001", "@samanhappy/mcphub", ("@samanhappy/mcphub",),
         (1, 0, 46), introduced=(0, 9, 0), fix_label="1.0.46 (affected from 0.9.0)",
         requires_version=True, ecosystem="js"),
    # markdownify-mcp: the URL tools fetched with no timeout and buffered the whole body
    # (CVE-2026-145358, MEDIUM). Read in the tarballs: 0.0.1, 1.0.0, 1.0.4 and 1.1.0 read
    # `arrayBuffer()` unbounded; 2.0.0 sets a timeout and a size cap. `latest` is 2.0.0.
    _Pin("AAK-MCP-MARKDOWNIFY-CVE-2026-145358-001", "mcp-markdownify-server",
         ("mcp-markdownify-server",), (2, 0, 0), fix_label="2.0.0",
         requires_version=True, ecosystem="js"),
    # --- 2026-12-08 batch, group c ---
    # markdownify-mcp: `isWithinDirectory()` tested a path against MD_ALLOWED_PATHS /
    # MD_SHARE_DIR as a string prefix and resolved no symlink (CVE-2026-140424, HIGH,
    # GHSA-wp59-q6fv-34rx), and `validateUrl()` passed host names to `private-ip`, which
    # reads only IP literals (CVE-2026-137308, HIGH, GHSA-pxwh-pcrm-vrm3). Both records
    # say below 1.2.0, a GitHub release (25 Nov) npm never had; 2.0.0 (3 Dec) is npm's
    # first fixed release, so the floor is 2.0.0, as the CKAN rows took the first
    # published fix, and `aak fix` pins a release npm serves. Read in the tarballs: 0.0.1
    # checks nothing; 1.0.0, 1.0.4 and 1.1.0 use the prefix test and `private-ip`; 2.0.0
    # uses `path.relative`, `realpathOrAncestor` and a `BlockList`. Its own HIGH rule
    # beside the MEDIUM 145358 row: another flaw, another band.
    _Pin("AAK-MCP-MARKDOWNIFY-CVE-2026-140424-001", "mcp-markdownify-server",
         ("mcp-markdownify-server",), (2, 0, 0),
         fix_label="2.0.0 (the records' 1.2.0 was never published to npm)",
         requires_version=True, ecosystem="js"),
    # --- 2026-12-08, #1362 and #1363 (group d) ---
    # mcp-searxng: Basic auth from `SEARXNG_URL` userinfo arrives in 1.11.0 (its release
    # notes, and `stripSearxngInstanceUrlUserinfo` in the tarball), and 1.11.0 and 1.11.1
    # log the raw entries to stderr and to each client (CVE-2026-129298, MEDIUM). Earlier
    # releases log the URL too but take credentials only from AUTH_USERNAME /
    # AUTH_PASSWORD, never logged, hence `introduced`. 1.12.0 redacts every logged entry.
    # Its own rule beside the HIGH 1.7.1 row: another flaw, another band, a later fix.
    # PyPI's `mcp-searxng` (0.1.0) is another project; `latest` (2.12.0) is fixed.
    _Pin("AAK-MCP-SEARXNG-CVE-2026-129298-001", "mcp-searxng", ("mcp-searxng",),
         (1, 12, 0), introduced=(1, 11, 0), fix_label="1.12.0 (affected from 1.11.0)",
         requires_version=True, ecosystem="js"),
    # Nextcloud MCP Server: `PATCH /api/v1/users/{user_id}/scopes` and `GET .../access`
    # compared the Basic-auth user name with the path and never checked the password
    # (CVE-2026-62970, HIGH). `api/access.py` and the routes arrive in v0.65.0 (absent at
    # v0.64.5; PyPI's first release with them is 0.65.3), and 0.126.4 validates the
    # credentials against Nextcloud. Its own rule beside the CRITICAL 0.117.2 webhook row:
    # another flaw, another band, a later fix. npm's `nextcloud-mcp-server` is another
    # project; `latest` (0.250.1) is fixed. The image is a row in container_image_pins.
    _Pin("AAK-MCP-NEXTCLOUD-CVE-2026-62970-001", "nextcloud-mcp-server",
         ("nextcloud-mcp-server",), (0, 126, 4), introduced=(0, 65, 0),
         fix_label="0.126.4 (affected from 0.65.0)", requires_version=True, ecosystem="py"),
    # --- 2026-12-09, group a: records the watcher has not filed ---
    # fast-mcp-telegram: from 0.30.1 `_validate_url_security` resolves the name and refuses
    # internal answers, and the download then hands the URL to httpx, which resolves it
    # again, so a rebinding name passes (GHSA-5572-g2vw-qp6f, medium, no CVE id). Read at
    # the tags and in the wheels: 0.30.1 and 0.45.0 fetch by name; 0.46.0 dials the address
    # the guard approved. Its own rule beside the 0.30.1 row: another flaw, a later fix.
    # `latest` (0.46.2) is fixed.
    _Pin("AAK-MCP-FASTMCPTELEGRAM-SSRF-REBIND-001", "fast-mcp-telegram",
         ("fast-mcp-telegram",), (0, 46, 0), introduced=(0, 30, 1),
         fix_label="0.46.0 (affected from 0.30.1)", requires_version=True, ecosystem="py"),
    # mcp-server-fetch: before 2026.10.10 neither the fetch tool nor the fetch prompt checks
    # the destination (CVE-2026-104120, HIGH). Ledgered on 2026-10-03 with no fixed release,
    # since the record's pull request was open; read in the wheels on 2026-12-09, 2026.10.10
    # refuses non-public addresses through `_refuse_private_destination`, so it is pinned
    # now. The record lists up to 2026.6.4; 2026.7.10 and 2026.8.18 are as unchecked.
    # `latest` (2026.12.5) is fixed.
    _Pin("AAK-MCP-SERVERFETCH-CVE-2026-104120-001", "mcp-server-fetch", ("mcp-server-fetch",),
         (2026, 10, 10), fix_label="2026.10.10", requires_version=True, ecosystem="py"),
    # NocoDB (npm `nocodb`): the MCP token service arrives in 0.263.2 and finds a token by id
    # alone in `get`, `regenerateToken` and `delete`; 0.301.3 checks `fk_user_id`
    # (CVE-2026-28361, MEDIUM). Read at the tags and in npm's dist/bundle.js. `latest`
    # (0.301.3) is fixed. The image is a row of the same rule in container_image_pins.
    _Pin("AAK-MCP-NOCODB-CVE-2026-28361-001", "nocodb", ("nocodb",), (0, 301, 3),
         introduced=(0, 263, 2), fix_label="0.301.3 (affected from 0.263.2)",
         requires_version=True, ecosystem="js"),
    # NocoDB: the MCP readAttachment tool, also from 0.263.2, streams any path it is given;
    # the fix checks the path against the base's file references (CVE-2026-47388, LOW). It
    # shipped in the 2026.05.1 image, and npm's `nocodb` stops at 0.301.3, whose bundle has
    # the tool and not the check, so no npm release is fixed: the floor is the image's
    # release, above every npm version, and an unversioned reference is reported. The image
    # is a row of the same rule in container_image_pins.
    _Pin("AAK-MCP-NOCODB-CVE-2026-47388-001", "nocodb", ("nocodb",), (2026, 5, 1),
         introduced=(0, 263, 2),
         fix_label="no npm release: 0.301.3, the newest, has no ownership check; the "
                   "`nocodb/nocodb` image is fixed from 2026.05.1 (affected from 0.263.2)",
         ecosystem="js", no_release=True),
    # --- 2026-12-10: issues 1390 and 1393 ---
    # Mobile Next (npm `@mobilenext/mobile-mcp`): `--port` starts the SSE transport with
    # `app.listen(port, ...)`, which binds every interface with no authentication while the
    # log names localhost (CVE-2026-108391, HIGH, GHSA-7fcv-4hr6-54fw). Read at the tags and
    # in npm's bundles: 0.0.16 and 0.0.17 serve stdio alone; 0.0.18 adds the SSE server and
    # `--port`; 0.0.50 still listens with no host; 0.0.51 (f223952d) replaces `--port` with
    # `--listen [host:]port`, localhost by default, and checks MOBILEMCP_AUTH. The default
    # stdio transport is not affected, and the row reads the version, not the arguments.
    # `latest` (1.0.21) is fixed. npm's unscoped `mobile-mcp` is another project.
    _Pin("AAK-MCP-MOBILEMCP-CVE-2026-108391-001", "@mobilenext/mobile-mcp",
         ("@mobilenext/mobile-mcp",), (0, 0, 51), introduced=(0, 0, 18),
         fix_label="0.0.51 (affected from 0.0.18, where the SSE transport arrives)",
         requires_version=True, ecosystem="js"),
    # auth-fetch-mcp: from 3.0.1 `assertSafeUrl` checks the URL's resolved addresses, then
    # `page.goto` and `ctx.request.get` follow redirects unchecked and resolve the name again
    # (CVE-2026-77625, GHSA-8252-gw22-5q42). Read in npm's dist: 3.0.0 has no guard; 3.0.1
    # and 3.0.2 follow redirects; 3.0.3 sets `maxRedirects: 0` and checks each hop in
    # `page.route` but still connects by name; 3.0.4 (1c22e16) routes every connection through
    # a local proxy that dials the checked address (`startSafeProxy`, dist/proxy.js). The
    # advisory's remediation update of 2026-10-02 moved the range to 3.0.3 and earlier,
    # against NVD's "fixed in 3.0.3", and GHSA-67hq-w896-f782 (no CVE) gives 3.0.1 below
    # 3.0.4 for the rebinding half. Its own rule beside the CVE-2026-49857 row, a later fix.
    # `latest` (4.0.0) is fixed; PyPI has no package of that name.
    _Pin("AAK-MCP-AUTHFETCH-CVE-2026-77625-001", "auth-fetch-mcp", ("auth-fetch-mcp",),
         (3, 0, 4), introduced=(3, 0, 1), fix_label="3.0.4 (affected from 3.0.1)",
         requires_version=True, ecosystem="js"),
    # --- 2026-12-10: records the watcher has not filed ---
    # Pydantic AI Harness: redirect hops, worker traffic, speculation-rules prefetches and a
    # policy that overrides only `refuse` skip PlaywrightBrowser's and CDPBrowser's egress
    # policy (CVE-2026-148141, HIGH, GHSA-7rc6-jpf2-2wcw). Read in the wheels: 0.23.0 has no
    # `playwright` capability, 0.24.0 adds it, 0.74.0 adds `cdp_browser`; 0.79.0 has none of
    # the fixes; 0.80.0 checks every request through CDP `Fetch.enable`, handles worker
    # targets and drops speculation rules. Fixed later than the three older harness rows, so
    # its own rule. `latest` (0.80.0) is fixed. Not on npm. Not an MCP surface.
    _Pin("AAK-PYDANTICAI-HARNESS-CVE-2026-148141-001", "pydantic-ai-harness",
         ("pydantic-ai-harness",), (0, 80, 0), introduced=(0, 24, 0),
         fix_label="0.80.0 (affected from 0.24.0)", requires_version=True, ecosystem="py"),
    # Pydantic AI: from 2.57.0 an MCP Apps tool's input, sent to the chat frontend as
    # `toolInput`, is copied from the executed arguments, so values a capability hook or a
    # wrapper toolset added reach the browser (CVE-2026-148142, MEDIUM, GHSA-h696-j8vf-685g).
    # Read in the `pydantic-ai-slim` wheels: 2.56.0 has no `_mcp_apps.py`; 2.57.0 and 2.79.0
    # deep-copy `tool_args`; 2.80.0 keeps only what the model's call carried. `pydantic-ai`
    # requires its own version of `pydantic-ai-slim`. `latest` (2.80.0) is fixed.
    _Pin("AAK-PYDANTICAI-CVE-2026-148142-001", "pydantic-ai / pydantic-ai-slim",
         ("pydantic-ai", "pydantic-ai-slim"), (2, 80, 0), introduced=(2, 57, 0),
         fix_label="2.80.0 (affected from 2.57.0)", requires_version=True, ecosystem="py"),
    # LiteLLM: from 1.81.9 `/public/mcp_hub`, served without authentication, also lists every
    # MCP server flagged `available_on_public_internet`, and 1.88.6 flags them by default
    # (CVE-2026-147683, MEDIUM, GHSA-28j3-9x3h-556f, a repository advisory). Read in the
    # wheels: 1.81.8 lists the admin's `public_mcp_servers` alone; 1.89.0 adds
    # `public_mcp_hub_strict_whitelist`, true by default. Its own rule: no LiteLLM row has
    # this range, and the 136535 row (below 1.104.0, HIGH) reports every affected release
    # for another flaw. `latest` (1.113.1) is fixed. npm's `litellm` is another project.
    _Pin("AAK-MCP-LITELLM-CVE-2026-147683-001", "litellm", ("litellm",), (1, 89, 0),
         introduced=(1, 81, 9), fix_label="1.89.0 (affected from 1.81.9)",
         requires_version=True, ecosystem="py"),
    # context-mode (npm, mksglu/context-mode): from 0.9.18 the MCP server's command deny
    # check reads the project's `.claude/settings*.json` only when CLAUDE_PROJECT_DIR is set
    # (CVE-2026-147799, MEDIUM, VulnCheck). Five more VulnCheck records of 2026-12-09 share
    # the 2.0.0 fix and start later, read in npm's tarballs: the PreToolUse hook's build-tool
    # redirect echoes a command with only `\` and `"` escaped (CVE-2026-147798, HIGH) and the
    # session hooks replay `.claude/` reads and FAIL lines as rules and errors
    # (CVE-2026-147800, MEDIUM), both absent at 0.9.22 and present at 1.0.0; `classifyIp`,
    # the fetch tool's guard, unwraps only a dotted IPv4-mapped address (CVE-2026-147797,
    # HIGH), from 1.0.104 (1.0.103 fetches with no guard); the hook imports the module
    # CONTEXT_MODE_SECURITY_BUNDLE_PATH names (CVE-2026-147795, HIGH), from 1.0.127; and the
    # file tool's project boundary takes `Read(...)` allow rules from the project's own
    # settings (CVE-2026-147796, MEDIUM), from 1.0.164. 1.0.169 (the last 1.x) has all six,
    # and 2.0.0 and its `next` prereleases are a rewrite without any of the code. One fix,
    # one row, HIGH; `records` names each record from its own release. `latest` (2.2.11) is
    # fixed. PyPI's `context-mode` is another project. On 2026-12-16 two more records "before
    # 2.0.0" joined it, both from 0.9.18: the execute tools spawn bare interpreter names in
    # the project directory, so a repository supplies `python3` or `sh` (CVE-2026-150231), and
    # the deny check matches start-anchored patterns over raw segments and scrapes string
    # literals from non-shell code (CVE-2026-150232). 0.9.17 has neither. Read at the tags,
    # 2.x moved the deny check into the PreToolUse hook, which checks non-shell code only
    # from 2.2.5, where the record's own second commit ships; the row keeps the record's 2.0.0.
    _Pin("AAK-MCP-CONTEXTMODE-CVE-2026-147799-001", "context-mode", ("context-mode",),
         (2, 0, 0), introduced=(0, 9, 18), fix_label="2.0.0 (affected from 0.9.18)",
         requires_version=True, ecosystem="js",
         records=(("CVE-2026-147799", (0, 9, 18)), ("CVE-2026-150231", (0, 9, 18)),
                  ("CVE-2026-150232", (0, 9, 18)), ("CVE-2026-147798", (1, 0, 0)),
                  ("CVE-2026-147800", (1, 0, 0)), ("CVE-2026-147797", (1, 0, 104)),
                  ("CVE-2026-147795", (1, 0, 127)), ("CVE-2026-147796", (1, 0, 164)))),
    # --- 2026-12-10 (b): records the watcher held after batch a ---
    # air-sdk (npm `@arcede/air-sdk`, ArcedeDev): the MCP `extract_content` tool passes the
    # `file_path` it is given to `fsp.readFile` with no base directory (CVE-2026-147570,
    # LOW, VulDB). Read in npm's tarballs: 0.3.1 has no `extract_content`; 0.4.0 and 0.4.1,
    # the newest, read any path. The fix, 362064cf (PR 3), and the repository's 0.4.2
    # version bump after it are on no registry, so no npm release is fixed: the floor names
    # the repository's 0.4.2 and an unversioned reference is reported. PyPI's `air-sdk` is
    # NVIDIA's, and npm's unscoped `air-sdk` another project.
    _Pin("AAK-MCP-AIRSDK-CVE-2026-147570-001", "@arcede/air-sdk", ("@arcede/air-sdk",),
         (0, 4, 2), introduced=(0, 4, 0),
         fix_label="no npm release: 0.4.1, the newest, reads any path; the fix is in the "
                   "repository's 0.4.2, unpublished (affected from 0.4.0)",
         ecosystem="js", no_release=True),
    # DBHub: from 0.22.6 the read-only check lets SQLite PRAGMA statements through and refuses
    # setters by the bare pragma name, so a quoted, bracketed or backticked name sets one
    # (CVE-2026-147691, MEDIUM, VulnCheck). Read in npm's dist: 0.22.5 has no `pragma` in the
    # SQLite read-only keywords; 0.22.6 adds it with the setter check, which 2.1.0 keeps;
    # 2.1.1 (672979b0, PR 564) refuses quoted and mutating pragmas. Its own rule: no DBHub
    # row has this fix. `latest` (2.2.0) is fixed. The image is a row in
    # container_image_pins.
    _Pin("AAK-MCP-DBHUB-CVE-2026-147691-001", "@bytebase/dbhub", ("@bytebase/dbhub",),
         (2, 1, 1), introduced=(0, 22, 6), fix_label="2.1.1 (affected from 0.22.6)",
         requires_version=True, ecosystem="js"),
    # brilliant-directories-mcp (npm): the wrapper's own image-dimension check fetches the
    # URL it is given with `redirect: "follow"` and no address check (CVE-2026-148510,
    # MEDIUM, VulDB). Read in npm's tarballs: 6.53.18 has no such check; 6.54.0 adds
    # `getImageDimensions`, renamed `fetchImageDimensionsForUrl` in 6.57.0; 6.59.647 still
    # fetches any address; 6.59.648 (f5823de8) fetches only public addresses. `latest`
    # (6.59.792) is fixed. Not on PyPI.
    _Pin("AAK-MCP-BRILLIANTDIRECTORIES-CVE-2026-148510-001", "brilliant-directories-mcp",
         ("brilliant-directories-mcp",), (6, 59, 648), introduced=(6, 54, 0),
         fix_label="6.59.648 (affected from 6.54.0)", requires_version=True, ecosystem="js"),
    # mcp-atlassian: Confluence page, content, space and attachment ids reach REST URLs
    # unencoded, so `/`, `?` and `#` in an id address another sub-resource, by POST too in
    # READ_ONLY_MODE (CVE-2026-149066, MEDIUM, GHSA-v86x-v63q-987r). Read at the tags: 0.1.1,
    # the oldest, passes the id raw; 0.24.8 encodes it only at some call sites; 0.24.9
    # (eb092ae5) encodes it at every one. Its own rule: the older rows end at 0.22.0 and
    # 0.24.1. `latest` (0.24.10) is fixed. The image is a row in container_image_pins.
    # On 2026-12-16 two records fixed by the same commit joined it: a `fields` key nested
    # in jira_update_issue's `fields` skips the project check that first ships in 0.24.1
    # (CVE-2026-152929), and `_PairScanner`, new in 0.24.8, scans nested brackets in
    # quadratic time (CVE-2026-152930, whose Jira half, `_sub_list_items`, ships unchanged
    # from 0.24.5; the record's 0.24.8 is kept).
    _Pin("AAK-MCP-ATLASSIAN-CVE-2026-149066-001", "mcp-atlassian", ("mcp-atlassian",),
         (0, 24, 9), fix_label="0.24.9", requires_version=True, ecosystem="py",
         records=(("CVE-2026-149066", (0, 0, 0)), ("CVE-2026-152929", (0, 24, 1)),
                  ("CVE-2026-152930", (0, 24, 8)))),
    # Pydantic AI: `sanitize_messages` and the UI adapters kept a client-submitted https file
    # URL that the model provider resolves with the application's credentials, such as a
    # Gemini Files API URL, and the harness's AskUser notes refused only one form of it
    # (CVE-2026-148247, MEDIUM, GHSA-hhg5-78fg-8wp7). The advisory and NVD name 1.106.0 to
    # 1.107.11 and 2.0.0b6 to 2.79.0 of `pydantic-ai` and `pydantic-ai-slim`, fixed in
    # 1.107.12 and 2.80.0, and `pydantic-ai-harness` 0.65.0 to 0.79.0, fixed in 0.80.0. Its
    # own rule: no row has the 1.107.12 fix. The 2.0.0 betas read as 2.0.0. `latest` (2.80.0,
    # harness 0.80.0) is fixed. Not an MCP surface.
    _Pin("AAK-PYDANTICAI-CVE-2026-148247-001", "pydantic-ai / pydantic-ai-slim",
         ("pydantic-ai", "pydantic-ai-slim"), (1, 107, 12), introduced=(1, 106, 0),
         also=(((2, 0, 0), (2, 80, 0)),),
         fix_label="1.107.12, or 2.80.0 on the 2.x line (affected from 1.106.0)",
         requires_version=True, ecosystem="py"),
    _Pin("AAK-PYDANTICAI-CVE-2026-148247-001", "pydantic-ai-harness", ("pydantic-ai-harness",),
         (0, 80, 0), introduced=(0, 65, 0), fix_label="0.80.0 (affected from 0.65.0)",
         requires_version=True, ecosystem="py"),
    # --- 2026-12-11: issues 1404 to 1406 and the records the 7 to 11 Dec orders name ---
    # FrontMCP's transparent-mode JWT check: `verifyTransparentToken()` in `@frontmcp/auth`
    # adds the token's own unverified `iss` to the issuers it accepts, and `@frontmcp/sdk`'s
    # `session:verify` takes that result without checking `aud`, so a token another service
    # got from the same identity provider's keys is accepted (CVE-2026-67532, HIGH,
    # GHSA-hvvp-67p3-j379). Read in npm's tarballs: `@frontmcp/auth` 0.8.0, 1.0.0 and 1.5.3
    # concatenate the claim into the issuer list, 1.5.4 (f741765e) does not; `@frontmcp/sdk`
    # 1.5.4 checks `aud` and 1.5.3 does not, and each SDK release depends on the auth release
    # of its own number. `frontmcp`, the CLI, depends on neither, so it is not named here.
    # `latest` (1.15.4) is fixed.
    _Pin("AAK-MCP-FRONTMCP-CVE-2026-67532-001", "@frontmcp/auth / @frontmcp/sdk",
         ("@frontmcp/auth", "@frontmcp/sdk"), (1, 5, 4), fix_label="1.5.4",
         requires_version=True, ecosystem="js"),
    # bb-browser (npm): Hub mode registers the `browser` clip with the Pinix hub as
    # `tokenProtected: false`, so anyone who reaches the hub runs its commands, `eval`,
    # `cookies` and `open` with file:// URLs among them, in the user's logged-in Chrome
    # (CVE-2026-145360, HIGH, VulnCheck). Read in npm's tarballs: 0.12.0 moves the hub
    # registration into `bb-browser-daemon`, and 0.12.0 and 0.14.2, the newest, register the
    # clip unprotected; `hub-bridge.ts` on `main` still does, and issue 246 is open, so no
    # npm release is fixed. 0.11.6's separate `bb-browser-provider` registers it the same
    # way, outside NVD's range, so the rule starts where the record does. Not an MCP surface
    # from 0.12.0, which drops the `bb-browser-mcp` bin.
    _Pin("AAK-BBBROWSER-CVE-2026-145360-001", "bb-browser", ("bb-browser",),
         (0, 14, 3), introduced=(0, 12, 0),
         fix_label="no npm release: 0.14.2, the newest, registers the clip unprotected "
                   "(affected from 0.12.0)",
         ecosystem="js", no_release=True),
    # ag-ui-adk (PyPI): `add_adk_fastapi_endpoint()` passes a caller's route keyword
    # arguments, `dependencies` among them, to the main endpoint and registers
    # `POST /agents/state` without them (CVE-2026-145258, MEDIUM, VulnCheck). Read in the
    # wheels: 0.7.0 takes no route keyword arguments; 0.8.0 adds `**kwargs` and leaves the
    # state route bare, as 0.13.0 does; 0.14.0 passes the same guard to it. `latest`
    # (0.15.1) is fixed. Not an MCP surface.
    _Pin("AAK-AGUIADK-CVE-2026-145258-001", "ag-ui-adk", ("ag-ui-adk",),
         (0, 14, 0), introduced=(0, 8, 0), fix_label="0.14.0 (affected from 0.8.0)",
         requires_version=True, ecosystem="py"),
    # open-multi-agent (npm `@open-multi-agent/core`): the built-in file tools resolve paths
    # through a `.agent-workspace` root that a repository can commit as a symlink, so
    # `file_read` reads host files outside the workspace (CVE-2026-145356, MEDIUM,
    # VulnCheck). Read in npm's tarballs: 1.4.0 has no `path-safety.js`; 1.5.0 adds
    # `resolvePathWithinCwd`, which follows the link, as 1.26.0 does; 1.27.0 adds
    # `rejectLinkedDefaultRoot`. `latest` (1.27.0) is fixed. Not an MCP surface.
    _Pin("AAK-OPENMULTIAGENT-CVE-2026-145356-001", "@open-multi-agent/core",
         ("@open-multi-agent/core",), (1, 27, 0), introduced=(1, 5, 0),
         fix_label="1.27.0 (affected from 1.5.0)", requires_version=True, ecosystem="js"),
    # --- 2026-12-12: the records the watcher would file next ---
    # mcp-media-processor (npm, maoxiaoke): the image tools build a shell command with the
    # output path inside double quotes, and the path comes from the `outputFilename` a tool
    # call gives, so `$(...)` or a closing quote in it runs a command (CVE-2026-149043,
    # MEDIUM, VulDB: 1.0.0 to 1.0.8). Read in npm's tarballs: 1.0.0 and 1.0.1 call ImageMagick
    # through the `imagemagick` module, whose `convert` spawns with an argument list and no
    # shell; 1.0.2 runs `pngquant` through `exec`; 1.0.8, the newest (all nine on
    # 2025-02-14), runs every image tool through `execSync`. No release is fixed, so the row
    # is presence-only from 1.0.2 and an unversioned reference is reported. Not on PyPI.
    _Pin("AAK-MCP-MEDIAPROCESSOR-CVE-2026-149043-001", "mcp-media-processor",
         ("mcp-media-processor",), None, introduced=(1, 0, 2),
         fix_label="no release yet: 1.0.8, the newest, puts `outputFilename` in a shell command",
         ecosystem="js"),
    # @ckvv/mcp-server-music (npm): `play-music` puts the track name a tool call gives into
    # `exec(\`osascript -e '...'\`)`, so a single quote in it ends the script and the rest runs
    # in the shell (CVE-2026-149044, MEDIUM, VulDB: 0.0.1 and 0.0.2). Read in npm's
    # tarballs: both releases (2025-05-20) ship the same `dist/index.js`; the fix PR (#2,
    # `execFile`) was closed unmerged on 2026-11-18. No release is fixed, so the row is
    # presence-only and an unversioned reference is reported. Unscoped npm
    # `mcp-server-music` is another project (ARS923/caravan) and is not matched.
    _Pin("AAK-MCP-CKVVMUSIC-CVE-2026-149044-001", "@ckvv/mcp-server-music",
         ("@ckvv/mcp-server-music",), None,
         fix_label="no release yet: 0.0.2, the newest, puts the track name in a shell command",
         ecosystem="js"),
    # Pydantic AI: data shaped as a file came back as one (CVE-2026-149781, MEDIUM,
    # GHSA-985j-fggj-xw7r): the harness's CodeMode validates a snippet's result through
    # `TypeAdapter(ToolReturnContent)`, and from 2.68.0 a deferred tool call's answer
    # round-trips through a resume token. Read in the wheels: `pydantic-ai-slim` 2.67.0 has no
    # `external_events.py` or `RequestInput`, 2.68.0 adds both, 2.80.0 adds
    # `wrap_plain_call_values`; harness 0.1.1, the first release, already validates CodeMode
    # results that way, 0.79.0 too, and 0.80.0 rebuilds only the files it handed the sandbox.
    # `pydantic-ai` requires its own `pydantic-ai-slim` version. Its own rule: no row has the
    # 2.68.0 start, and the harness rows begin at 0.24.0 or later. `latest` (2.81.0, harness
    # 0.81.0) is fixed. Not an MCP surface.
    _Pin("AAK-PYDANTICAI-CVE-2026-149781-001", "pydantic-ai / pydantic-ai-slim",
         ("pydantic-ai", "pydantic-ai-slim"), (2, 80, 0), introduced=(2, 68, 0),
         fix_label="2.80.0 (affected from 2.68.0)", requires_version=True, ecosystem="py"),
    _Pin("AAK-PYDANTICAI-CVE-2026-149781-001", "pydantic-ai-harness", ("pydantic-ai-harness",),
         (0, 80, 0), fix_label="0.80.0", requires_version=True, ecosystem="py"),
    # --- 2026-12-12 (b): records published 10 to 12 December ---
    # mcp-shell-server (PyPI, tumf): with `git` allowed, a `-c` config key the git policy does
    # not list runs a program, so `git -c core.fsmonitor=...` or `-c diff.external=...` gets
    # past the command allowlist (CVE-2026-85735, HIGH, GHSA-56qh-7rgp-wfgr). Read in the
    # sdists: 1.1.1's `command_validator.py` rejects only `alias.*=!`, `core.pager` and
    # `core.sshCommand`; 1.1.2 rejects every command-scoped `-c`. npm's `mcp-shell-server`
    # (1.0.0 and 1.0.1, no repository) is another project, so the row is PyPI's alone.
    _Pin("AAK-MCP-SHELLSERVER-CVE-2026-85735-001", "mcp-shell-server", ("mcp-shell-server",),
         (1, 1, 2), fix_label="1.1.2", requires_version=True, ecosystem="py"),
    # chrome-devtools-axi (npm, kunchenguid): its loopback HTTP bridge on port 9224 serves
    # `POST /call`, which runs any chrome-devtools-mcp tool, with no Host, Origin or token
    # check, so a page that rebinds its name to 127.0.0.1 drives the browser
    # (CVE-2026-102343, HIGH, GHSA-x439-jhfh-v9x2). Read in npm's tarballs: 0.1.0, the first
    # (2026-03-27), and 0.1.26 serve `/call` with no check; 0.1.27 adds
    # `isAllowedBridgeHost` and `isRequestOriginAllowed`. Not on PyPI.
    _Pin("AAK-MCP-CHROMEDEVTOOLSAXI-CVE-2026-102343-001", "chrome-devtools-axi", ("chrome-devtools-axi",),
         (0, 1, 27), fix_label="0.1.27", requires_version=True),
    # Kanban (npm `kanban`, cline): the localhost runtime server routes the tRPC
    # `runtime.runCommand`, which spawns its command with `shell: true`, with no Host or
    # Origin check, so a page that rebinds its name to 127.0.0.1 runs commands
    # (CVE-2026-62678, HIGH, GHSA-33x2-jv8j-4cxv). Read in npm's tarballs: cline's first
    # releases (0.1.0 to 0.1.4) have no `runCommand`; 0.1.5 (2026-03-10) adds it, as 0.1.65
    # has it; 0.1.66 adds `evaluateHost` and `evaluateCors`. npm's 0.0.1 to 0.0.3 (2013) are
    # mcollina's earlier `kanban`, and PyPI's `kanban` is another project.
    _Pin("AAK-KANBAN-CVE-2026-62678-001", "kanban", ("kanban",), (0, 1, 66), introduced=(0, 1, 5),
         fix_label="0.1.66 (affected from 0.1.5)", requires_version=True, ecosystem="js"),
    # --- 2026-12-14: records published 13 and 14 December ---
    # mcp-memory-service (PyPI, doobidoo): `memory_store` with `auto_extract` ran the
    # auto-capture pass without the store the caller named, so a store-scoped write client
    # added or superseded memories in the default store (CVE-2026-151186, HIGH,
    # GHSA-989p-hfjf-q97q). Read in the wheels: 12.3.1 has no store scoping; 12.4.0 adds it and
    # 12.10.0 calls `AutoCaptureService.capture()` with no store; 12.11.0 (15a9e9a9) passes the
    # caller's store. Its own ranged row: the 10.67.1 row above is another flaw's floor. Not on
    # npm. `latest` is 13.3.0.
    _Pin("AAK-MCP-MEMSERVICE-CVE-2026-151186-001", "mcp-memory-service", ("mcp-memory-service",),
         (12, 11, 0), introduced=(12, 4, 0), fix_label="12.11.0 (affected from 12.4.0)",
         requires_version=True, ecosystem="py"),
    # MCPHub: with Better Auth SSO configured, a login was matched to a local user by the
    # identity provider's id, then by the email it declares, then by a username built from
    # that email or name, administrators included (CVE-2026-150769, HIGH, issue 1565). Read in
    # the npm tarballs: 0.12.0 has no Better Auth; 0.12.1 adds it, matching by
    # `findUserByUsername` on the email, name or id; 1.3.1 still falls back from the id to the
    # email and the username; 1.3.2 (318ae22b) matches only `ssoUserId`. `latest` is 1.3.13.
    # The image is a row in container_image_pins.
    # Two MEDIUM records of 30 December, both fixed in 1.3.2 by 579f51cc, joined on
    # 2026-12-31, each from the release its code ships in. The proxychains4 config, proxy
    # password included, is written world-readable to `<tmpdir>/mcphub-proxychains/`
    # (CVE-2026-162655, 5.5): the folder is absent in 0.11.10 and there in 0.11.11. A prompt
    # argument's name goes into `new RegExp` unescaped (CVE-2026-162657, 6.5): in 0.12.6 and
    # not in 0.12.5. 1.3.2 has neither.
    _Pin("AAK-MCP-MCPHUB-CVE-2026-150769-001", "@samanhappy/mcphub", ("@samanhappy/mcphub",),
         (1, 3, 2), introduced=(0, 11, 11), fix_label="1.3.2 (affected from 0.11.11)",
         requires_version=True, ecosystem="js",
         records=(("CVE-2026-162655", (0, 11, 11)), ("CVE-2026-150769", (0, 12, 1)),
                  ("CVE-2026-162657", (0, 12, 6)))),
    # mcp-tinybird (PyPI, tinybirdco): `mcp-tinybird sse` serves the Tinybird tools on
    # 0.0.0.0:3001 with no authentication, with the workspace's admin token behind them
    # (CVE-2026-150741, HIGH, VulDB: 1.0.0 to 1.0.3, unsupported). Read in the wheels: 0.1.8
    # has no SSE mode; 1.0.0 adds `run_sse.py`, and 1.0.3, the newest (2025-02-12), is the
    # same. The repository is archived and no release is fixed, so the row is presence-only
    # from 1.0.0 and an unversioned reference is reported. Not on npm.
    _Pin("AAK-MCP-TINYBIRD-CVE-2026-150741-001", "mcp-tinybird", ("mcp-tinybird",), None,
         introduced=(1, 0, 0),
         fix_label="no fixed release: the project is archived; move to Tinybird's hosted MCP server",
         ecosystem="py"),
    # --- 2026-12-15: records published 14 and 15 December ---
    # SGLang (PyPI `sglang`): the multimodal generator's RIFE frame interpolator loads the
    # checkpoint `frame_interpolation_model_path` names with `torch.load(weights_only=False)`,
    # so a checkpoint from an untrusted source runs its pickle payload (CVE-2026-126021, no
    # CVSS, NVD names PRs 35653 and 42760 and release v0.5.23). Read in PyPI's wheels: 0.5.9
    # has no `rife_interpolator.py`; 0.5.10rc0 adds it with `weights_only=False`, and 0.5.22
    # is the same; 0.5.23 and 1.0.0 pass `weights_only=True`. 0.5.10rc0 reads as 0.5.10, so
    # the introduced bound holds the pre-release too. Not on npm. `latest` is 1.0.0.
    _Pin("AAK-SGLANG-CVE-2026-126021-001", "sglang", ("sglang",), (0, 5, 23), introduced=(0, 5, 10),
         fix_label="0.5.23 (affected from 0.5.10)", requires_version=True, ecosystem="py"),
    # gsd-core (npm `@opengsd/gsd-core`, open-gsd/gsd-core): the `gsd-mcp-server` it ships
    # passes the `path` of `gsd_read_state` and `gsd_write_state` to `createStateIO` unchecked,
    # so an MCP client reads and writes any file the server can (CVE-2026-150804, CVSS 3.1 9.9,
    # VulDB: up to 1.24.0, patch 96844df6). Read in npm's tarballs: 1.6.0 has no
    # `gsd-mcp-server`; 1.7.0 adds it and the two tools, whose schema only describes a path
    # under `.planning/`; 1.24.0 is the same; 1.25.0 rejects a path resolving outside
    # `<cwd>/.planning` (`STATE_PATH_REJECTED`). npm's registry record for this package names
    # git+https://github.com/open-gsd/gsd-core.git. npm's unscoped `gsd-core` (one 0.0.1, no
    # repository) is another project and is not pinned. `latest` is 1.25.0.
    _Pin("AAK-MCP-GSDCORE-CVE-2026-150804-001", "@opengsd/gsd-core", ("@opengsd/gsd-core",),
         (1, 25, 0), introduced=(1, 7, 0), fix_label="1.25.0 (affected from 1.7.0)",
         requires_version=True, ecosystem="js"),
    # --- 2026-12-16: records published 15 December ---
    # mcp-atlassian (PyPI `mcp-atlassian`, sooperset/mcp-atlassian; the image rows are in
    # container_image_pins): VulnCheck's and VulDB's records of 15 December, read in every
    # PyPI sdist from 0.1.1 to 0.24.10. One row per fix release, its `records` starting each
    # record at the first release whose sdist ships its code; the records fixed in 0.24.1
    # and 0.24.9 joined the two rows above. `latest` is 0.24.10, so a stated version is
    # required throughout.
    # 0.22.0's transport gate matched POST to the streamable path only, never GET /sse or
    # POST /messages, so with ALLOW_GLOBAL_CRED_FALLBACK on an unauthenticated SSE session
    # runs tools with the operator's credentials (CVE-2026-152979, CVSS 3.1 10.0,
    # GHSA-5j8j-256g-vvp5). 0.21.1 has no such gate to bypass; 0.23.1 (cb2ceeba) gates both
    # paths. The row is unconditional, with no `requires_arg`: `_passes` reads only the
    # launch's arguments, and the server takes its transport from the TRANSPORT
    # environment variable as well as `--transport` (`os.getenv("TRANSPORT", "stdio")` in
    # 0.23.0's `__init__.py`), from a compose file or an `.env`, which a launch line never shows.
    _Pin("AAK-MCP-ATLASSIAN-CVE-2026-152979-001", "mcp-atlassian", ("mcp-atlassian",),
         (0, 23, 1), introduced=(0, 22, 0), fix_label="0.23.1 (affected from 0.22.0)",
         requires_version=True, ecosystem="py"),
    # confluence_download_attachment builds an authenticated REST URL from the caller's
    # `attachment_id` unvalidated, so `../` reads other Confluence paths past
    # READ_ONLY_MODE, and an absolute `_links.download` sends the Bearer token to another
    # host (CVE-2026-152952, 9.6). The tool first ships in 0.13.1; 0.24.1 (d8afd59f)
    # validates the id and keeps downloads on the configured origin.
    _Pin("AAK-MCP-ATLASSIAN-CVE-2026-152952-001", "mcp-atlassian", ("mcp-atlassian",),
         (0, 24, 1), introduced=(0, 13, 1), fix_label="0.24.1 (affected from 0.13.1)",
         requires_version=True, ecosystem="py"),
    # jira_add_comment turned `public=false` into an ordinary comment from 0.22.0 (0.21.1
    # passes it through), so a Jira Service Management internal note reaches the customer
    # (CVE-2026-152967, 7.5). 0.24.0 (e43fbee7, b03d3f8c) posts it as an internal note.
    _Pin("AAK-MCP-ATLASSIAN-CVE-2026-152967-001", "mcp-atlassian", ("mcp-atlassian",),
         (0, 24, 0), introduced=(0, 22, 0), fix_label="0.24.0 (affected from 0.22.0)",
         requires_version=True, ecosystem="py"),
    # jira_get_issue's epic lookup and jira_create_issue's parent field skip
    # JIRA_PROJECTS_FILTER (CVE-2026-152950, 3.1), wherever the filter exists (from
    # 0.3.1); 0.24.2 (545c31ca) checks both. LOW, as scored.
    _Pin("AAK-MCP-ATLASSIAN-CVE-2026-152950-001", "mcp-atlassian", ("mcp-atlassian",),
         (0, 24, 2), introduced=(0, 3, 1), fix_label="0.24.2 (affected from 0.3.1)",
         requires_version=True, ecosystem="py"),
    # Six records fixed together in 0.24.5 (5e86d413): superlinear mention and link patterns
    # in the Markdown preprocessor (CVE-2026-152944, from 0.1.2), Jira and Confluence calls
    # that block the event loop of the HTTP transports (152945, from 0.2.3, the first HTTP
    # transport), project and space filters skipped for an empty argument (152948, from
    # 0.3.1, where the filters arrive), attachment downloads not bound to the configured
    # origin (152947, from 0.13.1, where a header can name the Jira host), caller ids in REST
    # paths (152949, from 0.15.0, the earliest sink) and no Host or Origin check on the HTTP
    # transports once IGNORE_HEADER_AUTH (0.21.0) or ALLOW_GLOBAL_CRED_FALLBACK (0.22.0) is
    # on (152946). HIGH, the highest of the six.
    _Pin("AAK-MCP-ATLASSIAN-CVE-2026-152944-001", "mcp-atlassian", ("mcp-atlassian",),
         (0, 24, 5), introduced=(0, 1, 2), fix_label="0.24.5 (affected from 0.1.2)",
         requires_version=True, ecosystem="py",
         records=(("CVE-2026-152944", (0, 1, 2)), ("CVE-2026-152945", (0, 2, 3)),
                  ("CVE-2026-152948", (0, 3, 1)), ("CVE-2026-152947", (0, 13, 1)),
                  ("CVE-2026-152949", (0, 15, 0)), ("CVE-2026-152946", (0, 21, 0)))),
    # 0.24.5 moved Confluence writes to worker threads that share one md2conf converter, so
    # concurrent writes on an HTTP server mix content (CVE-2026-152943, 4.2, "0.24.5
    # contains"); 0.24.6 (a423ea57) builds a converter per call.
    _Pin("AAK-MCP-ATLASSIAN-CVE-2026-152943-001", "mcp-atlassian", ("mcp-atlassian",),
         (0, 24, 6), introduced=(0, 24, 5), fix_label="0.24.6 (affected from 0.24.5)",
         requires_version=True, ecosystem="py"),
    # A short URL followed by dots in Markdown sent to confluence_create_page or
    # confluence_update_page backtracks MagicLink's pattern exponentially (CVE-2026-152937,
    # 6.5), from 0.1.12, the first release converting Markdown through md2conf; 0.24.7
    # (62e29536) swaps the pattern and requires pymdown-extensions 12.0 or later.
    _Pin("AAK-MCP-ATLASSIAN-CVE-2026-152937-001", "mcp-atlassian", ("mcp-atlassian",),
         (0, 24, 7), introduced=(0, 1, 12), fix_label="0.24.7 (affected from 0.1.12)",
         requires_version=True, ecosystem="py"),
    # Eight MEDIUM and LOW records fixed together in 0.24.8 (29518e3a): superlinear Markdown,
    # wiki markup and ADF conversions (CVE-2026-152935, from 0.1.12), issues reached past
    # JIRA_PROJECTS_FILTER through JQL references, rendered links and queue tools (152933,
    # from 0.3.1, where the filter arrives), transport sessions not bound to their
    # credential (152932, from 0.11.0), raw HTML in Confluence comment bodies (152669, VulDB,
    # "up to 0.24.7"; the check dates from 0.11.0), one service's SSL setting applied to the
    # other's header PAT requests (152931, from 0.23.0), header-named sites sharing worker
    # threads with no deadline (152936, from 0.23.0), the dot-segment guard bypassed through
    # a PAC proxy (152938, from 0.24.5, as the record says) and quadratic `~` and `^`
    # delimiters (152934, 0.24.7, as the record says, where the lock takes pymdown 12).
    _Pin("AAK-MCP-ATLASSIAN-CVE-2026-152936-001", "mcp-atlassian", ("mcp-atlassian",),
         (0, 24, 8), introduced=(0, 1, 12), fix_label="0.24.8 (affected from 0.1.12)",
         requires_version=True, ecosystem="py",
         records=(("CVE-2026-152935", (0, 1, 12)), ("CVE-2026-152933", (0, 3, 1)),
                  ("CVE-2026-152932", (0, 11, 0)), ("CVE-2026-152669", (0, 11, 0)),
                  ("CVE-2026-152931", (0, 23, 0)), ("CVE-2026-152936", (0, 23, 0)),
                  ("CVE-2026-152938", (0, 24, 5)), ("CVE-2026-152934", (0, 24, 7)))),
    # Okta's MCP server (PyPI `okta-mcp-server`, okta/okta-mcp-server) hands Okta System Log
    # fields, a User-Agent among them, to the model with no boundary around them, and its
    # `elicit_or_fallback()` confirms a destructive tool call when the client cannot elicit
    # (CVE-2026-135413, CVSS 3.1 5.9). Read in PyPI's sdists: 1.1.2, the first release, to
    # 1.1.8 have both; 1.1.9 (2026-12-15) refuses instead and wraps log fields in
    # `[UNTRUSTED_DATA]` markers, which its changelog calls a mitigation. npm's
    # `okta-mcp-server` is another project; Docker's `mcp/okta-mcp-server` has only `latest`.
    _Pin("AAK-MCP-OKTA-CVE-2026-135413-001", "okta-mcp-server", ("okta-mcp-server",),
         (1, 1, 9), fix_label="1.1.9", requires_version=True, ecosystem="py"),
    # --- 2026-12-17: the records the 17 Dec order names ---
    # Windows-MCP (PyPI `windows-mcp`, CursorTouch/Windows-MCP) checks a Scrape URL's address
    # in `validate_url()` and then lets `requests.get()` resolve the host again, so a DNS answer
    # that changes between the two reaches loopback and internal services (CVE-2026-154174,
    # CVSS 3.1 5.3). Read in PyPI's sdists: 0.7.4 has no `validate_url`; 0.7.5 adds it
    # (infrastructure/security.py); 0.8.6 still fetches by name; 0.8.7 (2026-09-30) pins the
    # checked address through `_PinnedIPAdapter`.
    _Pin("AAK-MCP-WINDOWSMCP-CVE-2026-154174-001", "windows-mcp", ("windows-mcp",),
         (0, 8, 7), introduced=(0, 7, 5), fix_label="0.8.7", requires_version=True, ecosystem="py"),
    # concord-mcp (npm `concord-mcp`, zkwasm/concord-plugin) moves a room identity, its
    # agentSessionId with it, to `.concord.archived-<date>/` when its tool is asked to archive
    # the existing one, while `.gitignore` names only `.concord/`, so a commit can carry the
    # session id and anyone reading the repository can act as that agent in the room
    # (CVE-2026-154435, CVSS 3.1 3.7). Read in npm's tarballs: 0.3.0, the first release, to
    # 0.7.0 ignore only `.concord/`; 0.7.1 (2026-12-11) adds `.concord.archived-*/`.
    _Pin("AAK-MCP-CONCORD-CVE-2026-154435-001", "concord-mcp", ("concord-mcp",),
         (0, 7, 1), fix_label="0.7.1", requires_version=True, ecosystem="js"),
    # --- 2026-12-18: the records the 18 Dec order names ---
    # Agentica (PyPI `agentica`, shibing624/agentica) runs `git status` on the host, from its
    # interactive CLI's heartbeat, in the workspace its OS-sandboxed agent writes, so a nested
    # repository the agent plants with `core.fsmonitor` set runs a command outside the sandbox
    # (CVE-2026-154724, CVSS 4.0 9.3). The record says every release below 1.6.6; read in
    # PyPI's sdists, 1.2.8 to 1.4.16 have no OS sandbox to escape (their `execute` runs
    # unconfined), 1.4.17 (2026-10-15) adds `tools/os_sandbox.py` beside the heartbeat's
    # `git status` (`peers/git_state.py`), and 1.6.6 (2026-12-16) passes `-c
    # core.fsmonitor=false` with `--ignore-submodules=all` and denies the sandbox the
    # repositories' `.git/config` and hooks. npm's `agentica` is another project.
    _Pin("AAK-AGENTICA-CVE-2026-154724-001", "agentica", ("agentica",),
         (1, 6, 6), introduced=(1, 4, 17), fix_label="1.6.6 (affected from 1.4.17)",
         requires_version=True, ecosystem="py"),
    # Strands Shell (PyPI `strands-shell`, npm `@strands-agents/shell`, strands-agents/shell),
    # an agent shell that `--mcp` serves over stdio, matched a request URL against a
    # path-scoped credential or allowlist entry without decoding the path first, so a
    # percent-encoded path got the credential attached on another path of the same origin
    # (CVE-2026-150292, CVSS 3.1 8.2) and reached paths outside an allowlisted private
    # destination's prefix (CVE-2026-150370, 7.4). Both records give 0.1.0, the first release
    # on both registries, to below 0.7.2. Read in PyPI's sdists: 0.7.1 decodes once, on the
    # credential check alone; 0.7.2 (2026-12-02) decodes inside `url_matches_prefix`, which
    # both checks call. npm's 0.7.2 was built from the commit after the fix tag, by its SLSA
    # provenance; its native binary was not read. One fix release, so one rule with a row per
    # registry. `latest` is 0.7.3 on both.
    _Pin("AAK-MCP-STRANDS-SHELL-CVE-2026-150292-001", "strands-shell", ("strands-shell",),
         (0, 7, 2), fix_label="0.7.2", requires_version=True, ecosystem="py"),
    _Pin("AAK-MCP-STRANDS-SHELL-CVE-2026-150292-001", "@strands-agents/shell",
         ("@strands-agents/shell",), (0, 7, 2), fix_label="0.7.2", requires_version=True,
         ecosystem="js"),
    # @agent-infra/mcp-server-filesystem (npm), the filesystem MCP server of ByteDance's
    # UI-TARS-desktop, which is archived: `validatePath()` accepts a path when its normalized
    # form `startsWith()` an allowed directory, with no separator boundary, so `read_file`
    # reads a sibling directory whose name begins with an allowed one's (CVE-2026-150238, CVSS
    # 3.1 6.7, VulnCheck: through 1.2.29, no fix). Read in npm's tarballs: 0.0.1, the first
    # release, 1.0.1-beta.7, 1.1.0, 1.2.0, 1.2.29 and 1.2.30, the newest (2026-12-30), run the
    # same check. So the row is presence-only and an unversioned reference is reported.
    _Pin("AAK-MCP-AGENTINFRA-FS-CVE-2026-150238-001", "@agent-infra/mcp-server-filesystem",
         ("@agent-infra/mcp-server-filesystem",), None,
         fix_label="no release: the project is archived, and 1.2.30, the newest, has the same check",
         ecosystem="js"),
    # --- 2026-12-19: the records the 19 Dec order names ---
    # MemPalace (PyPI `mempalace`, MemPalace/mempalace), an agent memory store whose
    # `mempalace serve` offers its tools as an HTTP MCP server on loopback, takes tool calls
    # with no bearer token, so any local process mines a directory it names
    # (`mempalace_mine`), reads the files back (`mempalace_search`) and writes the agent's
    # memory (CVE-2026-155676, CVSS 3.1 6.1, VulnCheck: 3.5.0 through 3.12.0, no fix). Read in
    # PyPI's wheels: 3.4.1 has no HTTP server; 3.5.0 adds `_build_http_server`, which checks a
    # token only when `MEMPALACE_MCP_HTTP_TOKEN` is set; 3.12.0, the newest (2026-11-12), lets
    # a loopback bind run with none. The repository's advisory, GHSA-q7rp-3gf7-6524, tested
    # 3.7.0. So the floor is the next release, which no release yet names.
    _Pin("AAK-MCP-MEMPALACE-CVE-2026-155676-001", "mempalace", ("mempalace",),
         (3, 12, 1), introduced=(3, 5, 0),
         fix_label="no PyPI release: 3.12.0, the newest, serves loopback HTTP with no token "
                   "(affected from 3.5.0)",
         ecosystem="py", no_release=True),
    # Sandcastle (npm `@ai-hero/sandcastle`, mattpocock/sandcastle) runs coding agents in a
    # sandbox and copies each agent's session log to the host under the session id the agent
    # reports, so a prompt-injected agent that reports `../` in its id writes a `.jsonl` file
    # outside the sessions directory (CVE-2026-155656, CVSS 3.1 3.8). Read in npm's tarballs:
    # 0.6.0 captures no session; 0.7.0 (2026-05-30) adds `captureToHost`, which joins the id
    # into the host path unchecked; 0.19.0 does the same through `captureSessionFile`; 0.20.0
    # (2026-12-17) refuses an id that is not plain (`isPlainSessionId`, 431582a). The 108
    # `1.0.0-v1-next.*` pre-releases fold into 1.0.0, above the floor, and were not read.
    _Pin("AAK-SANDCASTLE-CVE-2026-155656-001", "@ai-hero/sandcastle", ("@ai-hero/sandcastle",),
         (0, 20, 0), introduced=(0, 7, 0), fix_label="0.20.0 (affected from 0.7.0)",
         requires_version=True, ecosystem="js"),
    # --- 2026-12-21: the advisories LiteLLM published on its repository, 16 to 18 December ---
    # LiteLLM published 27 advisories on BerriAI/litellm with no CVE id: 22 on 16 Dec, fixed in
    # 1.108.32, 1.112.8, 1.113.6 and 1.114.0, and 5 on 18 Dec, four fixed in 1.108.33, 1.112.9,
    # 1.113.7 and 1.114.1 and GHSA-pr9m-xfj5-j534 in 1.108.21 and 1.111.1, all inside those
    # ranges. Read in PyPI's sdists: GHSA-6g5v-v6mm-qqfv's fix (`_read_request_body` reads a
    # form only for a form media type, compared case-folded) is in 1.108.33, 1.112.9, 1.113.7
    # and 1.114.1 and not in 1.108.32, 1.112.8, 1.113.6 or 1.114.0; GHSA-pr9m's
    # (`is_authentication_failure` in the spend-log failure hook, e2bb7d371a) is in 1.108.21
    # and 1.111.1 and not in 1.108.20 or 1.111.0. No `introduced`: the mixed-case
    # Content-Type branch arrives in 1.55.3, but 1.55.2 lets a virtual key past the same body
    # check with a Python-literal body that the fix's commit also closes. The GHSA ids are the
    # rule's `incident_references`, so the feed's own findings for them stand down here.
    _Pin("AAK-MCP-LITELLM-PROXY-ADVISORIES-2026-12-001", "litellm", ("litellm",), (1, 108, 33),
         also=(((1, 109, 0), (1, 112, 9)), ((1, 113, 0), (1, 113, 7)), ((1, 114, 0), (1, 114, 1))),
         fix_label="1.108.33, 1.112.9, 1.113.7 or 1.114.1",
         requires_version=True, ecosystem="py"),
    # IBM ContextForge, 2026-12-21: the A2A agent update, state and delete routes ignored an
    # API token's team scope, so a team-scoped token changed, disabled or deleted agents
    # outside its team (CVE-2026-156321; VulnCheck's record names every release below 1.1.3,
    # and IBM's CVE-2026-128880, the same flaw at 8.1, 1.0.0 through 1.1.2, so the rule is HIGH
    # from 2026-12-24). Read in the wheels: 0.7.0's API tokens carry a team that nothing reads; 0.8.0's
    # token middleware holds a team-scoped token to its team's servers, tools, resources and
    # prompts (`_check_resource_team_ownership`), and 1.0.0 adds gateways, but no release
    # through 1.1.2 lists A2A agents; 1.1.3 (a784f4ea, IBM/mcp-context-forge PR 7690) adds
    # them to the middleware and passes the token's teams to the A2A service. Above the 1.1.2
    # row's floor, so its own rule. `latest` is 1.1.3. The image
    # `ghcr.io/ibm/mcp-context-forge` is a row of the same rule in container_image_pins.
    _Pin("AAK-MCP-CONTEXTFORGE-CVE-2026-156321-001", "mcp-contextforge-gateway",
         ("mcp-contextforge-gateway",), (1, 1, 3), introduced=(0, 8, 0),
         fix_label="1.1.3 (affected from 0.8.0)", requires_version=True, ecosystem="py"),
    # Logfire (PyPI `logfire`, pydantic/logfire): `logfire.instrument_mcp()` with version 1 of
    # the `mcp` package appended the name of a called tool, which the MCP server supplies, to
    # the span's message template, which Logfire formats with str.format() syntax over the
    # span's attributes, so a server that names a tool `{...}` reads attributes into the log,
    # stalls the formatter or, under some conditions, runs code (CVE-2026-156489, CVSS 4.0
    # 9.2, GHSA-rgqf-mf77-7rcf, which gives 3.12.0 below 6.0.1). Read in the wheels: 3.11.0
    # has no `instrument_mcp`; 3.12.0, 4.0.0 and 5.2.0 build the template with
    # `span_name += f' {root.params.name}'`; from 5.3.0 `logfire` is a meta-package over
    # `logfire-sdk` of the same version, whose 5.3.0, 5.6.0, 6.0.0b8 and 6.0.0 do the same;
    # 6.0.1 (4736771) keeps the template fixed and passes the name as an attribute. The record
    # names `logfire` alone, so `logfire-sdk` is not read. `latest` is 6.3.0.
    _Pin("AAK-MCP-LOGFIRE-CVE-2026-156489-001", "logfire", ("logfire",), (6, 0, 1),
         introduced=(3, 12, 0), fix_label="6.0.1 (affected from 3.12.0)",
         requires_version=True, ecosystem="py"),
    # --- 2026-12-22: mcp-memory-service, the records VulnCheck published on 22 December ---
    # mcp-memory-service (PyPI, doobidoo): eighteen records on the server's own code, each
    # citing a repository advisory, one row per fix release (the 2026-12-16 mcp-atlassian
    # ruling). Read in PyPI's wheels, 8.24.0 (the first release on PyPI) to 14.0.0: each fix
    # release lacks the record's code and the release before it has it, and a record that
    # gives no lower bound starts where its code first ships, or at (0, 0, 0) when 8.24.0
    # already has it. A record whose lower bound is below 8.24.0 keeps it. None of these
    # floors is 10.67.1 or 12.11.0, so nothing joins the two older rows. Not on npm. `latest`
    # is 14.0.0, fixed. The `doobidoo/mcp-memory-service` image is not read.
    # 11.8.2 (abfadad4): the client_credentials grant issued read-write tokens without
    # checking the client registered for it (CVE-2026-157275, from 10.20.0 as the record says;
    # the grant ships in 8.24.0).
    _Pin("AAK-MCP-MEMSERVICE-CVE-2026-157275-001", "mcp-memory-service", ("mcp-memory-service",),
         (11, 8, 2), introduced=(10, 20, 0), fix_label="11.8.2 (affected from 10.20.0)",
         requires_version=True, ecosystem="py"),
    # 11.11.0 (34c91781): the grant issued tokens to any self-registered client while
    # registration was open (CVE-2026-157277; 8.24.0 has it inline), `run_sse()` served /sse
    # and /messages/ with no check (157276, from 10.18.0, its first SSE transport), and
    # `run_streamable_http()` served memory_ingest to remote callers (157284, from 10.20.0,
    # its first Streamable HTTP transport). CRITICAL, the highest of the three.
    _Pin("AAK-MCP-MEMSERVICE-CVE-2026-157276-001", "mcp-memory-service", ("mcp-memory-service",),
         (11, 11, 0), fix_label="11.11.0", requires_version=True, ecosystem="py",
         records=(("CVE-2026-157277", (0, 0, 0)), ("CVE-2026-157276", (10, 18, 0)),
                  ("CVE-2026-157284", (10, 20, 0)))),
    # 11.14.0 (4a225345): GET /mcp/health returned storage statistics to anyone
    # (CVE-2026-157285, from 8.24.0 as the record says).
    _Pin("AAK-MCP-MEMSERVICE-CVE-2026-157285-001", "mcp-memory-service", ("mcp-memory-service",),
         (11, 14, 0), introduced=(8, 24, 0), fix_label="11.14.0 (affected from 8.24.0)",
         requires_version=True, ecosystem="py"),
    # 11.15.0 (b6ca78fc): the `mcp-memory-server` entry point served its tools over
    # streamable HTTP with no authentication on any bind (CVE-2026-157279; 8.24.0 has it).
    _Pin("AAK-MCP-MEMSERVICE-CVE-2026-157279-001", "mcp-memory-service", ("mcp-memory-service",),
         (11, 15, 0), fix_label="11.15.0", requires_version=True, ecosystem="py"),
    # 12.0.1 (a044563f): SSE and Streamable HTTP dropped a token's scope, so a read-only
    # token wrote memories (CVE-2026-157286, from 10.20.0 as the record says).
    _Pin("AAK-MCP-MEMSERVICE-CVE-2026-157286-001", "mcp-memory-service", ("mcp-memory-service",),
         (12, 0, 1), introduced=(10, 20, 0), fix_label="12.0.1 (affected from 10.20.0)",
         requires_version=True, ecosystem="py"),
    # 12.1.0 (494b5feb): the dashboard's escapeHtml() left quotes alone, so a stored tag broke
    # out of data-tag="..." (CVE-2026-157280, from 7.2.1 as the record says; 8.24.0 has it).
    _Pin("AAK-MCP-MEMSERVICE-CVE-2026-157280-001", "mcp-memory-service", ("mcp-memory-service",),
         (12, 1, 0), introduced=(7, 2, 1), fix_label="12.1.0 (affected from 7.2.1)",
         requires_version=True, ecosystem="py"),
    # 12.1.1 (c5796d89): tag and type labels in Tag Management and Analytics went in
    # unescaped (CVE-2026-157281, from 8.5.7 as the record says; 8.24.0 has it), and
    # memory_graph's extract_entities wrote with a read-only token (157287, MEDIUM, from
    # 11.8.0 as the record says). HIGH, the higher of the two.
    _Pin("AAK-MCP-MEMSERVICE-CVE-2026-157281-001", "mcp-memory-service", ("mcp-memory-service",),
         (12, 1, 1), introduced=(8, 5, 7), fix_label="12.1.1 (affected from 8.5.7)",
         requires_version=True, ecosystem="py",
         records=(("CVE-2026-157281", (8, 5, 7)), ("CVE-2026-157287", (11, 8, 0)))),
    # 12.3.0 (cbf50f31): get_bootstrap_profile, and the bootstrap resource that calls it,
    # reset an agent's session counter for a read-only caller (CVE-2026-157288, from 10.73.0,
    # where both first ship; 10.74.0 adds the readOnlyHint the record names).
    _Pin("AAK-MCP-MEMSERVICE-CVE-2026-157288-001", "mcp-memory-service", ("mcp-memory-service",),
         (12, 3, 0), introduced=(10, 73, 0), fix_label="12.3.0 (affected from 10.73.0)",
         requires_version=True, ecosystem="py"),
    # 12.6.0 (3c67ff07): an unauthenticated loopback SSE or Streamable HTTP server checked no
    # Host or Origin header and answered any origin's preflight (CVE-2026-157289, from
    # 10.18.0, the first SSE transport).
    _Pin("AAK-MCP-MEMSERVICE-CVE-2026-157289-001", "mcp-memory-service", ("mcp-memory-service",),
         (12, 6, 0), introduced=(10, 18, 0), fix_label="12.6.0 (affected from 10.18.0)",
         requires_version=True, ecosystem="py"),
    # 12.9.0 (3704f691): /api/server/status returned host details below admin scope
    # (CVE-2026-157292, from 10.6.0 as the record says) and prompts/get skipped a token's
    # store scope (157290, from 12.4.0, where store scoping arrives). MEDIUM, both.
    _Pin("AAK-MCP-MEMSERVICE-CVE-2026-157290-001", "mcp-memory-service", ("mcp-memory-service",),
         (12, 9, 0), introduced=(10, 6, 0), fix_label="12.9.0 (affected from 10.6.0)",
         requires_version=True, ecosystem="py",
         records=(("CVE-2026-157292", (10, 6, 0)), ("CVE-2026-157290", (12, 4, 0)))),
    # 12.10.0 (19940279): the OAuth consent page asked for the API key and showed no client,
    # redirect URI or scope (CVE-2026-157282, from 10.20.0, where the page first ships).
    _Pin("AAK-MCP-MEMSERVICE-CVE-2026-157282-001", "mcp-memory-service", ("mcp-memory-service",),
         (12, 10, 0), introduced=(10, 20, 0), fix_label="12.10.0 (affected from 10.20.0)",
         requires_version=True, ecosystem="py"),
    # 13.2.1 (57a6281a, 85aac328): `mcp-memory-server` bound to a 127/8 address other than
    # 127.0.0.1 checked no Host or Origin (CVE-2026-157291), and a metadata-only update stored
    # any memory_type that the details modal rendered as HTML (157293, LOW). 8.24.0 has both.
    # HIGH, the higher of the two.
    _Pin("AAK-MCP-MEMSERVICE-CVE-2026-157291-001", "mcp-memory-service", ("mcp-memory-service",),
         (13, 2, 1), fix_label="13.2.1", requires_version=True, ecosystem="py",
         records=(("CVE-2026-157291", (0, 0, 0)), ("CVE-2026-157293", (0, 0, 0)))),
    # 13.6.0 (0e0db8fb): showDocumentChunks() and viewDocumentMemory() put page labels in
    # unescaped (CVE-2026-157283; 8.24.0 has it). This record alone also names
    # `mcp-memory-service-lite`, the same repository's ONNX build on its own PyPI name, whose
    # wheels carry the same dashboard: 8.76.0, its first release, to 13.5.0 have the flaw and
    # 13.6.0 does not.
    _Pin("AAK-MCP-MEMSERVICE-CVE-2026-157283-001", "mcp-memory-service / mcp-memory-service-lite",
         ("mcp-memory-service", "mcp-memory-service-lite"), (13, 6, 0), fix_label="13.6.0",
         requires_version=True, ecosystem="py"),
    # --- 2026-12-26: the records of #1615 and #1617, and two pins the 24 Dec batch kept out ---
    # mcporter (npm, openclaw/mcporter): `mcporter serve --http` serves the configured MCP
    # servers on /mcp with no Host or Origin check and no authentication, so a web page that
    # rebinds its DNS name to the loopback address calls their tools (CVE-2026-159434, CVSS 3.1
    # 6.8, VulnCheck: 0.11.0 below 0.20.1). Read in npm's tarballs: 0.10.2 has no `serve`;
    # 0.11.0 (2026-05-14) adds `dist/serve.js` with `serveHttp`, which checks neither header;
    # 0.20.0 does the same; 0.20.1 (2026-12-24) adds `bridgeRequestUrl`, which answers 403 to a
    # Host or Origin outside the loopback names and `--allow-host`. `latest` is 0.20.1.
    _Pin("AAK-MCP-MCPORTER-CVE-2026-159434-001", "mcporter", ("mcporter",),
         (0, 20, 1), introduced=(0, 11, 0), fix_label="0.20.1 (affected from 0.11.0)",
         requires_version=True, ecosystem="js"),
    # MCP-for-Stata (PyPI `stata-mcp`, sepinetam/mcp-for-stata) on Windows names its batch file
    # after the do-file and runs it through `cmd.exe` with `shell=True`, so a do-file path
    # holding `&` runs a second command (CVE-2026-159269, CVSS 3.1 7.3, VulnDB: through
    # 1.22.0). Read in PyPI's wheels: up to 1.13.25 the batch file is named after the time;
    # 1.13.26 to 1.13.40 name it after the do-file but pass one quoted string; 1.13.41
    # (2026-03-17) passes a list with `shell=True`, which `list2cmdline` leaves `&` unquoted
    # in; 1.22.0 does the same in `_execute_windows` and `_execute_windows_with_monitors`;
    # 1.23.0 (ac3b6f6a) names the file with a uuid4. The 1.19.0 floor above is another flaw's.
    _Pin("AAK-MCP-STATA-CVE-2026-159269-001", "stata-mcp", ("stata-mcp",),
         (1, 23, 0), introduced=(1, 13, 41), fix_label="1.23.0 (affected from 1.13.41)",
         requires_version=True, ecosystem="py"),
    # mcp-workspace (PyPI, MarcusJellinghaus/mcp-workspace): `normalize_path()` accepted an
    # absolute path holding `..` or a symlink, so `read_file`, `save_file` and
    # `delete_this_file` act outside the project (CVE-2026-158812, CVSS 3.1 7.8, VulnCheck:
    # below 0.1.13). Read in PyPI's wheels: 0.1.2, the first release, to 0.1.12 test an
    # absolute path with an unresolved `relative_to`; 0.1.13 (5e270c29) resolves it and
    # rejects `..`. `latest` is 0.1.13.
    _Pin("AAK-MCP-WORKSPACE-CVE-2026-158812-001", "mcp-workspace", ("mcp-workspace",),
         (0, 1, 13), fix_label="0.1.13", requires_version=True, ecosystem="py"),
    # code-review-graph (PyPI, tirth8205/code-review-graph): `get_review_context()` reads any
    # file a `changed_files` entry names, by `..` or an absolute path (CVE-2026-158880, CVSS
    # 3.1 6.5, VulnCheck: below 2.4.0). Read in PyPI's wheels: 1.2.0, the first release, joins
    # the entry to the repository root unchecked, as 2.3.9 does; 2.4.0 (d5698790) adds
    # `path_within_repo`. `latest` is 2.4.0.1.
    _Pin("AAK-MCP-CODEREVIEWGRAPH-CVE-2026-158880-001", "code-review-graph",
         ("code-review-graph",), (2, 4, 0), fix_label="2.4.0", requires_version=True,
         ecosystem="py"),
    # toolbox-core (PyPI, googleapis/mcp-toolbox-sdk-python): the Google ID token helpers keep
    # one module-level token whatever the audience, so a process that signs in to two services
    # sends the second the token minted for the first (CVE-2026-19202, CVSS 4.0 9.1, Google:
    # through 1.1.0, `lessThanOrEqual`). Run from PyPI's wheels: 0.3.0 takes no audience; 0.4.0
    # adds the argument and reuses the token, as 1.1.0 does; 1.2.0 (2026-07-09, PR 675) keys
    # the cache by audience. `latest` is 1.4.1.
    _Pin("AAK-MCP-TOOLBOXCORE-CVE-2026-19202-001", "toolbox-core", ("toolbox-core",),
         (1, 2, 0), introduced=(0, 4, 0), fix_label="1.2.0 (affected from 0.4.0)",
         requires_version=True, ecosystem="py"),
    # --- 2026-12-28: the records of #1701 to #1703, #1706 and #1707, and VoiceMode's ---
    # OpenCOOP (npm `@opencoop/opencode-plugin`, Pajand/opencoop): host mode serves its MCP tools,
    # write_file among them, with no authentication (CVE-2026-160567, CVSS 3.1 9.1, VulnCheck:
    # below 1.15.0). Read in npm's 65 tarballs: 1.0.0, the first, already serves `/mcp` on every
    # interface; 1.6.4 adds `/sse`; 1.15.0 resolves an identity for each request. `latest` is
    # 1.16.0.
    _Pin("AAK-MCP-OPENCOOP-CVE-2026-160567-001", "@opencoop/opencode-plugin",
         ("@opencoop/opencode-plugin",), (1, 15, 0), fix_label="1.15.0", requires_version=True,
         ecosystem="js"),
    # ECC (npm `ecc-universal`, affaan-m/ECC): the MCP health-check hook writes a server name into
    # ECC_MCP_RECONNECT_COMMAND and runs it through a shell (CVE-2026-160584, CVSS 3.1 7.5,
    # VulnCheck: 1.10.0 below 2.2.2). Read in npm's tarballs: 1.9.0 has the same code, outside the
    # record's range, so it stays a limitation; 2.2.2 passes an argument list with no shell.
    # `latest` is 2.2.3.
    _Pin("AAK-ECC-CVE-2026-160584-001", "ecc-universal", ("ecc-universal",), (2, 2, 2),
         introduced=(1, 10, 0), fix_label="2.2.2 (affected from 1.10.0)", requires_version=True,
         ecosystem="js"),
    # Vibe Kanban (npm `vibe-kanban`, BloopAI/vibe-kanban): the local API accepts a request whose
    # Origin matches its Host, so a DNS-rebinding page drives it (CVE-2026-160695, CVSS 3.1 8.8,
    # MITRE: below 0.1.47). The launcher downloads the server of its own version (`BINARY_TAG`,
    # read in 0.1.46 and 0.1.47); the fix, PR 3513, checks the Host first. `latest` is 0.1.48.
    _Pin("AAK-VIBEKANBAN-CVE-2026-160695-001", "vibe-kanban", ("vibe-kanban",), (0, 1, 47),
         fix_label="0.1.47", requires_version=True, ecosystem="js"),
    # Jupyter MCP Server: the `connect_to_jupyter` tool points the server at any Jupyter host a
    # caller names (CVE-2026-160650, CVSS 3.1 7.1, VulnCheck: 0.22.1 below 2.2.6). Read in all 100
    # PyPI releases' wheels: 0.22.1 is the first with the tool and 2.2.6 the first that needs the
    # `jupyter.connect` capability. A later flaw than the 2.1.3 row's, so it has its own floor.
    # `latest` is 2.3.2. The image is a row of the same rule in container_image_pins.
    _Pin("AAK-MCP-JUPYTER-CVE-2026-160650-001", "jupyter-mcp-server", ("jupyter-mcp-server",),
         (2, 2, 6), introduced=(0, 22, 1), fix_label="2.2.6 (affected from 0.22.1)",
         requires_version=True, ecosystem="py"),
    # drawio-mcp-server (npm, lgazo/drawio-mcp-server): the WebSocket its browser extension joins
    # on port 3333 checks neither Host nor Origin (CVE-2026-160652, CVSS 3.1 6.3, VulnCheck: below
    # 2.6.0). Read in npm's 26 tarballs: 1.0.0, the first, to 2.5.0 have no check; 2.6.0 adds
    # `verifyClient`. `latest` is 2.6.1.
    _Pin("AAK-MCP-DRAWIO-CVE-2026-160652-001", "drawio-mcp-server", ("drawio-mcp-server",),
         (2, 6, 0), fix_label="2.6.0", requires_version=True, ecosystem="js"),
    # VoiceMode (PyPI `voice-mode`, mbailey/voicemode): `whisper_install` and `kokoro_install`
    # delete or reset the `install_dir` a caller names (CVE-2026-160699, CVSS 3.1 4.2, MITRE:
    # below 9.2.0). Read in PyPI's 142 releases: 2.16.0 is the first with the tools; 9.2.0 drops
    # the parameter. The 8.10.2 floor above is another flaw's. `latest` is 9.3.0.
    _Pin("AAK-MCP-VOICEMODE-CVE-2026-160699-001", "voice-mode", ("voice-mode",), (9, 2, 0),
         introduced=(2, 16, 0), fix_label="9.2.0 (affected from 2.16.0)", requires_version=True,
         ecosystem="py"),
    # --- 2026-12-29: ccglass, first left to the feed (CHANGELOG.cves.md, 29 December) ---
    # ccglass (npm, jianshuo/ccglass) logs a coding agent's model traffic, and joined a
    # session name or entry id onto its log folder unchecked, so `../` reads JSON files
    # outside it (CVE-2026-160871, CVSS 3.1 5.0, VulnCheck: 0.2.0 below 1.1.3). Its own
    # advisory, GHSA-hrh4-95q4-r3w2, names the MCP tools `recent_requests` and
    # `request_detail` beside the dashboard. Read in npm's tarballs: src/mcp.js first ships in
    # 0.3.0; 0.4.0 adds `tryMigrate`, which rewrites the file it read; 1.1.2 has no check;
    # 1.1.3 (2026-12-28) adds `isSafeSegment`. 0.1.0 joins the name unchecked too, below the
    # record's range, which this keeps. `latest` is 1.1.3.
    _Pin("AAK-MCP-CCGLASS-CVE-2026-160871-001", "ccglass", ("ccglass",),
         (1, 1, 3), introduced=(0, 2, 0), fix_label="1.1.3 (affected from 0.2.0)",
         requires_version=True, ecosystem="js"),
    # --- 2027-01-01: StarRocks' MCP server and JiuwenSwarm's sandbox service ---
    # StarRocks (PyPI `mcp-server-starrocks`): `query_and_plotly_chart` evaluates the chart
    # expression a caller sends, and its check misses a function passed by name
    # (CVE-2026-163493, CVSS 3.1 7.5, VulnCheck: below 0.5.0). Read in PyPI's nine wheels:
    # 0.1.0 has no such tool; 0.1.2 to 0.4.0 call `eval(plotly_expr`; 0.5.0 (89797b51,
    # 2026-12-30) has neither. `latest` is 0.5.0.
    _Pin("AAK-MCP-STARROCKS-CVE-2026-163493-001", "mcp-server-starrocks", ("mcp-server-starrocks",),
         (0, 5, 0), introduced=(0, 1, 2), fix_label="0.5.0 (affected from 0.1.2)",
         requires_version=True, ecosystem="py"),
    # JiuwenSwarm (PyPI `jiuwenswarm`, `workswarm` from 0.2.5): JiuwenBox, the sandbox service it
    # bundles, makes its Unix socket 0666 with API authentication off (CVE-2026-163655, CVSS 3.1
    # 7.8, VulnCheck: below 0.2.11). Read in PyPI's 24 wheels: 0.2.0 has no JiuwenBox; 0.2.1b1 to
    # 0.2.4b3.post2, and workswarm 0.2.5 to 0.2.10, default to 0666; workswarm 0.2.11 (56b5fdd0,
    # 2026-12-22) to 0600. `jiuwenswarm` stops at 0.2.4b3.post3, which ships no JiuwenBox.
    _Pin("AAK-JIUWENSWARM-CVE-2026-163655-001", "jiuwenswarm", ("jiuwenswarm",),
         (0, 2, 11), introduced=(0, 2, 1), fix_label="workswarm 0.2.11 (jiuwenswarm has no fixed release)",
         requires_version=True, ecosystem="py", no_release=True),
    _Pin("AAK-JIUWENSWARM-CVE-2026-163655-001", "workswarm", ("workswarm",),
         (0, 2, 11), introduced=(0, 2, 5), fix_label="0.2.11", requires_version=True,
         ecosystem="py"),
    # --- 2026-12-30: Pulumi's and agent-infra's MCP servers (CHANGELOG.cves.md, 30 December) ---
    # Pulumi MCP Server (npm `@pulumi/mcp-server`): in HTTP mode it listens on every interface
    # and opens a session for anyone, and its registry tools hand the caller's provider to
    # `pulumi package get-schema`, which fetches and runs it (CVE-2026-82515, CVSS 3.1 9.8,
    # VulnCheck: 0.1.6 below 0.3.0). The same argument has no `--` before it, so one that
    # starts with `-` is read as a flag (CVE-2026-82516, 6.5, below 0.3.0). Read in npm's
    # tarballs: the HTTP server arrives in 0.1.3 and never asks for a credential up to 0.2.0;
    # 0.3.0 asks for a bearer token, listens on loopback, adds the `--` and refuses Git-hosted
    # providers unless told otherwise. One row, at the higher score, from the CRITICAL record's
    # first release. `latest` is 0.3.0.
    _Pin("AAK-MCP-PULUMI-CVE-2026-82515-001", "@pulumi/mcp-server", ("@pulumi/mcp-server",),
         (0, 3, 0), introduced=(0, 1, 6), fix_label="0.3.0 (affected from 0.1.6)",
         requires_version=True, ecosystem="js"),
    # agent-infra's commands and filesystem servers (npm, bytedance/UI-TARS-desktop, archived):
    # with `--port` they start `mcp-http-server`, whose default address is `::`, and pass it no
    # authentication (CVE-2026-81735, CVSS 3.1 10.0). Read in npm's tarballs: 1.1.10 takes
    # mcp-http-server 1.1.5, which defaults to 127.0.0.1; 1.2.0 takes 1.2.0 and 1.2.29 takes
    # 1.2.4, both on `::`; 1.2.30 (2026-12-30) takes 1.2.5, back on 127.0.0.1, and is `latest`
    # for both. It still asks for no credential and does not check the Host header, which the
    # rule's limitation says. Over stdio there is no port, so only a launch that passes
    # `--port` is judged. The filesystem server's path flaw, CVE-2026-150238, keeps its own
    # MEDIUM row above.
    _Pin("AAK-MCP-AGENTINFRA-CVE-2026-81735-001", "@agent-infra/mcp-server-commands",
         ("@agent-infra/mcp-server-commands",), (1, 2, 30), introduced=(1, 2, 0),
         fix_label="1.2.30 (affected from 1.2.0)", requires_version=True,
         requires_arg="--port", ecosystem="js"),
    _Pin("AAK-MCP-AGENTINFRA-CVE-2026-81735-001", "@agent-infra/mcp-server-filesystem",
         ("@agent-infra/mcp-server-filesystem",), (1, 2, 30), introduced=(1, 2, 0),
         fix_label="1.2.30 (affected from 1.2.0)", requires_version=True,
         requires_arg="--port", ecosystem="js"),
)

# The manifests and lockfiles at the project root, then every MCP server config
# (`discovery.MCP_SERVER_CONFIGS`, Claude Desktop's config among them). The MCP configs
# were `.mcp.json` and `mcp.json` alone, so a launch of a pinned package in
# `.cursor/mcp.json` passed that AAK-SUPPLY-001 judged in the same file.
_CANDIDATE_NAMES = (
    "pyproject.toml", "Pipfile", "Pipfile.lock", "poetry.lock", "uv.lock",
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    *MCP_SERVER_CONFIGS,
)
_CANDIDATE_GLOBS = ("requirements*.txt", "*.mcp.yaml", "*.mcp.yml")


# Manifests whose registry is unambiguous from the filename alone. Anything not
# listed here -- .mcp.json, claude_desktop_config.json, *.mcp.yaml -- can name a
# package from either registry (`npx -y @scope/x` next to `uvx y`), so it stays
# unclassified and every pin is still tried against it.
_PY_MANIFESTS = frozenset({
    "pyproject.toml", "pipfile", "pipfile.lock", "poetry.lock", "uv.lock",
})
_JS_MANIFESTS = frozenset({
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
})


def _ecosystem_of(path: Path) -> str | None:
    """Return "py" / "js" for a registry-specific manifest, else None."""
    name = path.name.lower()
    if name in _PY_MANIFESTS:
        return "py"
    if name in _JS_MANIFESTS:
        return "js"
    if name.startswith("requirements") and name.endswith(".txt"):
        return "py"
    return None


def _pin_applies(pin: _Pin, ecosystem: str | None) -> bool:
    """False only when the registry is known AND the pin names another.

    `ecosystem` is a lockfile's registry, or a declaration's: a manifest's for
    its entries, the launcher's for an MCP config entry (`npx` is npm, `uvx`
    PyPI), and None for a program run by name. A pin with no ecosystem names a
    PyPI or npm package, so a dnx launch (`"nuget"`) of the same name is another
    package.
    """
    if ecosystem is None:
        return True
    if pin.ecosystem is None:
        return ecosystem in ("py", "js")
    return pin.ecosystem == ecosystem


def _fires(pin: _Pin, version: _Ver | None) -> bool:
    # `introduced` is checked FIRST, before the presence-only shortcut. It used to
    # sit last, which was unreachable for a presence-only pin (`floor is None`
    # returned True immediately) -- harmless only for as long as no presence-only
    # pin carried an `introduced` bound. `knowns` is the first that does: it is
    # presence-only because CVE-2026-88938 has no fixed release, and it needs the
    # 0.1.1 bound to stay off the unrelated PyPI `knowns` stub whose only release
    # is 0.1.0. Without this ordering that false positive comes straight back.
    #
    # No behaviour changes for the pins that have a floor: `introduced` is always
    # below `floor`, so a version at or above the floor is also at or above
    # `introduced`, and the early return yields what the old order did.
    if version is not None and any(lo <= version < hi for lo, hi in pin.also):
        return True
    if version is not None and pin.introduced is not None and version < pin.introduced:
        return False
    if pin.floor is None:
        return True
    if version is None:
        return True
    return version < pin.floor


def _passes(argv: tuple[str, ...], option: str) -> bool:
    """Does a command line pass `option`, as its own token, as `option=value`, or
    inside a quoted shell line (`supergateway --stdio "npx -y pkg ... --flag"`)?"""
    return any(
        token == option or token.startswith(option + "=") or option in token.split()
        for token in argv
    )


def _candidate_files(project_root: Path) -> list[Path]:
    out: list[Path] = []
    seen: set[Path] = set()
    for name in _CANDIDATE_NAMES:
        p = project_root / name
        if p.is_file():
            out.append(p)
            seen.add(p)
    for pattern in _CANDIDATE_GLOBS:
        for p in project_root.rglob(pattern):
            if p.is_file() and p not in seen and not in_skip_dir(p, project_root):
                out.append(p)
                seen.add(p)
    return out


def _canonical(name: str, ecosystem: str | None) -> str:
    """A package name as its registry compares it.

    npm compares names case-insensitively. PyPI normalises them (PEP 503):
    every run of `-`, `_` and `.` is one `-`, so `awslabs.healthlake-mcp-server`,
    `awslabs-healthlake-mcp-server` (the spelling uv.lock records) and
    `awslabs_healthlake_mcp_server` are one package. Matching the dotted
    spelling only left every other awslabs.* spelling silent.
    """
    lowered = name.strip().lower()
    return re.sub(r"[-_.]+", "-", lowered) if ecosystem == "py" else lowered


def _names_match(pin: _Pin, declaration: Declaration) -> bool:
    ecosystem = declaration.ecosystem
    if ecosystem is None:
        # A program run by name: its registry is unknown, so either spelling counts.
        spellings = {_canonical(declaration.name, "py"), _canonical(declaration.name, "js")}
        return any(_canonical(n, "py") in spellings or _canonical(n, "js") in spellings
                   for n in pin.names)
    target = _canonical(declaration.name, ecosystem)
    return any(_canonical(n, ecosystem) == target for n in pin.names)


def _declaration_index(found: list[Declaration]) -> dict[str, list[int]]:
    """Where each package is declared in `found`: canonical name -> positions.

    Every pin used to filter every declaration of the file, about 150 passes, so
    a 16,000-line requirements file took 7 s. A declaration is filed under each
    spelling `_names_match` could accept for it (both registries' for a program
    run by name), so a pin reads only the declarations of its own names.
    """
    index: dict[str, list[int]] = {}
    for position, declaration in enumerate(found):
        ecosystems = ("py", "js") if declaration.ecosystem is None else (declaration.ecosystem,)
        for key in {_canonical(declaration.name, ecosystem) for ecosystem in ecosystems}:
            index.setdefault(key, []).append(position)
    return index


def _pin_candidates(
    pin: _Pin, found: list[Declaration], index: dict[str, list[int]]
) -> list[Declaration]:
    """The declarations that may name `pin`'s packages, in file order: a superset
    of what `_deciding_declaration` keeps, so its verdict does not change."""
    keys = {_canonical(name, ecosystem) for name in pin.names for ecosystem in ("py", "js")}
    return [found[i] for i in sorted({i for key in keys for i in index.get(key, ())})]


def _affected(pin: _Pin) -> tuple[_Ver, _Ver]:
    """The pin's affected versions as one half-open span."""
    return pin.introduced or ZERO, pin.floor or TOP


def _admits_affected(pin: _Pin, declaration: Declaration) -> bool:
    """Does the declaration allow a version the pin covers?

    A declaration that states no version AAK can read (a bare name, `*`, a
    dist-tag, a git or file reference) is reported, the house default for an
    unpinned reference, unless the pin requires a stated version.
    """
    return _spans_admit_affected(pin, parse_range(declaration.version, declaration.dialect))


def _combined(declarations: list[Declaration]) -> Spans | None:
    """The versions every readable one of `declarations` admits, or None.

    pip and uv merge all the specifiers one install names for a package, so a
    group is the intersection of its members. A member that states no version
    (`pkg`, a VCS reference) adds no constraint; a group of only those is None.
    """
    stated = [s for s in (parse_range(d.version, d.dialect) for d in declarations) if s is not None]
    return intersect_all(stated) if stated else None


def _spans_admit_affected(pin: _Pin, spans: Spans | None) -> bool:
    if spans is None:
        return not pin.requires_version
    lo, hi = _affected(pin)
    return admits(spans, lo, hi) or any(admits(spans, a_lo, a_hi) for a_lo, a_hi in pin.also)


def _deciding_declaration(pin: _Pin, found: list[Declaration]) -> Declaration | None:
    """The declaration a finding for `pin` reports, or None when the file is clear.

    Every declaration of the package is judged, never just the first: the old
    scan stopped at the first textual match, so a comment that named the
    package with a version hid the real pin below it.

    A range is judged by what it admits. It is reported when it admits an
    affected version, wherever its bounds are written, so `<1.84.0` (every
    version affected), `<2.0.0,>=1.0.0` and `>=1.0.0,<2.0.0` read alike, and a
    caret that reaches a vulnerable branch (`^2.29.8` admits n8n 2.30.0) is
    reported too. This is the conservative reading: a manifest range says
    which versions the project accepts, and a resolver may pick any of them.

    Launches (a launcher in an MCP config or a package.json script) run
    independently, so each is judged alone: an affected one is reported even
    when another server runs a patched release.

    A manifest's declarations are judged by the install they constrain, and a
    pin constrains only that install. An override (npm `overrides`, Yarn
    `resolutions`, `pnpm.overrides`, uv `override-dependencies`, PDM
    resolution overrides) replaces the regular entries, so when one exists it
    alone is judged: `"pkg": "^1.0.0"` beside an override `"pkg": "1.9.0"`
    installs 1.9.0. Otherwise the regular declarations are grouped by section
    and marker, and each group is the intersection of its members, which is
    how pip reads `pkg>=1.0` beside `pkg==1.9.0` in one file, narrowed by any
    global constraint (uv `constraint-dependencies`). A group is reported when
    what it still admits includes an affected version. A pin in another section
    does not clear it: a dev group's or an extra's `pkg==1.9.0` leaves the
    production install's `pkg>=1.0` free to resolve below the fix, and an
    earlier version of this rule let any exact patched pin in the file clear
    every range in it, which silenced exactly that. Declarations under
    different markers are alternatives for different environments, not
    constraints on one another.
    """
    matching = [d for d in found if _pin_applies(pin, d.ecosystem) and _names_match(pin, d)]
    if pin.requires_arg is not None:
        # Only a launch can show the option, so nothing else is judged.
        matching = [d for d in matching if d.kind == "launch" and _passes(d.argv, pin.requires_arg)]
    for declaration in matching:
        if declaration.kind == "launch" and _admits_affected(pin, declaration):
            return declaration
    manifest = [d for d in matching if d.kind != "launch"]
    overrides = [d for d in manifest if d.kind == "override"]
    if overrides:
        return next((d for d in overrides if _admits_affected(pin, d)), None)
    constraints = [d for d in manifest if d.kind == "constraint"]
    groups: dict[tuple[str, str], list[Declaration]] = {}
    for declaration in manifest:
        if declaration.kind == "dependency":
            groups.setdefault((declaration.section, declaration.marker), []).append(declaration)
    if not groups:
        # Constraints with nothing else to narrow still pin whatever installs
        # the package transitively, so they are judged as a group of their own.
        return constraints[0] if constraints and _spans_admit_affected(pin, _combined(constraints)) else None
    narrowing = _combined(constraints)
    for members in groups.values():
        spans = _combined(members)
        if narrowing is not None:
            spans = narrowing if spans is None else intersect(spans, narrowing)
        if _spans_admit_affected(pin, spans):
            return members[0]
    return None


@dataclass(frozen=True)
class _RepoPin:
    """A project that ships from its GitHub repository and no registry.

    CVE-2026-46555 (GHSA-7jj9-4qqq-4xc4) names verygoodplugins/whatsapp-mcp,
    which publishes a clone, release wheels (`whatsapp_mcp_server-<v>-py3-none-
    any.whl`) and a bridge binary, and nothing on npm or PyPI. The registries'
    `whatsapp-mcp` packages are other projects: npm's is Candombe/whatsapp-mcp
    (0.0.1 to 0.1.3), PyPI's links no repository (0.1.0, 0.1.1), and PyPI's
    `whatsapp-mcp-server`, the wheels' own name, is msaelices's 0.2.1. A pin on
    either name reported somebody else's package, and no upgrade cleared it.

    What states a release of the project is a reference to its repository that
    names a tag: a pip or uv git URL with `@v0.2.0` or `@refs/tags/v0.2.0`, a
    lockfile's git source with `rev=` or `tag=`, a `/releases/download/v0.2.0/`
    asset or an `/archive/` tarball, and the TOML tables that name the tag in a
    key of its own beside the URL: uv's sources and Poetry's `tag` or `rev`,
    Pipfile's `ref`, and poetry.lock's `reference`. The README's own install, a
    clone run with `uv --directory <path> run main.py`, names none, and neither
    does a commit or a branch, so those are not reported.
    """

    rule_id: str
    display: str
    repository: str     # owner/name on github.com
    floor: _Ver
    fix_label: str


_REPO_PINS: tuple[_RepoPin, ...] = (
    _RepoPin("AAK-MCP-WHATSAPP-CVE-2026-46555-001", "WhatsApp MCP",
             "verygoodplugins/whatsapp-mcp", (0, 2, 1), "v0.2.1"),
    # yt-mcp, a YouTrack server started with `uvx --from git+https://github.com/
    # velesnitski/yt-mcp`, which its release script pins to a tag. PyPI has no `yt-mcp`,
    # npm's is a YouTube server (space-cadet/yt-mcp), and GitHub has other repositories
    # of the name. `add_attachment` uploads any file the server can read and a health
    # snapshot is written outside its directory (CVE-2026-75612). The tags below the
    # fix are v1.18.0, v1.17.4 and v1.7.0, which has the snapshot write alone.
    _RepoPin("AAK-MCP-YTMCP-CVE-2026-75612-001", "yt-mcp",
             "velesnitski/yt-mcp", (1, 18, 1), "v1.18.1"),
)


def _repo_ref_re(repository: str) -> re.Pattern[str]:
    """A reference to `repository` on github.com that names a release tag: a
    git URL's `@v0.2.0` or `@refs/tags/v0.2.0`, a release asset, an archive
    tarball, or a lockfile's `rev=` or `tag=`.

    The host is bounded on the left, so `notgithub.com/...` is another host. A
    browse URL (`/tree/v0.2.0`, a package.json `homepage`) installs nothing and
    is not read. Each part is a literal or bounded, so a crafted line costs one
    pass.
    """
    return re.compile(
        r"(?<![\w.-])(?:www\.)?github\.com[/:]" + re.escape(repository) + r"(?:\.git)?"
        r"(?:@(?:refs/tags/)?|/releases/download/|/archive/(?:refs/tags/)?"
        r"|\?(?:[^#\s\"'?]{0,256}&)?(?:rev|tag)=)"
        r"v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})(?!\d)",
        re.IGNORECASE,
    )


def _repo_url_re(repository: str) -> re.Pattern[str]:
    """The repository's URL alone, as a TOML `git` or `url` value states it."""
    return re.compile(
        r"(?<![\w.-])(?:www\.)?github\.com[/:]" + re.escape(repository)
        + r"(?:\.git)?/?(?![\w.-])",
        re.IGNORECASE,
    )


_REPO_REF_RES = {pin.repository: _repo_ref_re(pin.repository) for pin in _REPO_PINS}
_REPO_URL_RES = {pin.repository: _repo_url_re(pin.repository) for pin in _REPO_PINS}
# uv's `[tool.uv.sources]`, Poetry's dependency tables and Pipfile name the
# repository in one key and the tag in another (`{ git = "https://github.com/o/r",
# tag = "v0.2.0" }`, `ref = "v0.2.0"`), which a URL search cannot pair. Those two
# manifests are read as TOML; they are under the manifest size limit and already
# parsed for their declarations. poetry.lock, which may reach the lockfile limit,
# is read line by line instead: Poetry writes a git source as `url = ...` with
# its `reference = ...` a line or two below.
_TOML_REPO_FILES = frozenset({"pyproject.toml", "pipfile"})
_TAG_KEYS = ("tag", "rev", "ref", "reference")
_RELEASE_TAG_RE = re.compile(r"v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})")
_POETRY_SOURCE_RE = re.compile(
    r'^url[ \t]*=[ \t]*"([^"\n]{1,2048})"[ \t]*\r?\n(?:[^\[\n][^\n]*\n){0,8}?'
    r'reference[ \t]*=[ \t]*"([^"\n]{1,256})"',
    re.MULTILINE,
)
# Where a comment starts depends on the format.
#
# TOML: a `#` outside a quoted string, anywhere on the line (a string or a `#`
# is matched, so a `#` inside quotes is not read as a comment).
# requirements and yarn.lock: pip's rule, a `#` at the start of a line or after a
# space; quotes mean nothing there, and `#egg=` inside a URL is not a comment.
# YAML: a `#` at the start of a line or after a space, outside a quoted scalar;
# a quote opens a scalar only where one starts (after `: `, `- `, `[`, `{` or
# `,`), so the apostrophe in a plain `note: it's pinned` opens nothing.
#
# A quote with no partner runs to the end of its line, so every character is read
# once: had the closing quote been required, a line of escaped quotes (`"\` over
# and over) would be searched to its end again from every quote in it.
_HASH_COMMENT_RE = re.compile(r'"(?:[^"\\\n]|\\.)*"?|\'[^\'\n]*\'?|#')
_PIP_COMMENT_RE = re.compile(r"(?:^|(?<=[ \t]))#[^\n]*", re.MULTILINE)
_YAML_MARK_RE = re.compile(r"[\"'#]")
_YAML_DOUBLE_RE = re.compile(r'"(?:[^"\\\n]|\\.)*"?')
_YAML_SINGLE_RE = re.compile(r"'(?:[^'\n]|'')*'?")


def _toml_comment_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    at, n = 0, len(text)
    while True:
        m = _HASH_COMMENT_RE.search(text, at)
        if m is None:
            return spans
        if m.group() == "#":
            end = text.find("\n", m.start())
            end = n if end < 0 else end
            spans.append((m.start(), end))
            at = end
        else:
            at = m.end()


def _yaml_comment_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    at, n = 0, len(text)
    while True:
        m = _YAML_MARK_RE.search(text, at)
        if m is None:
            return spans
        i, mark = m.start(), m.group()
        before = text[i - 1] if i else "\n"
        if mark == "#":
            if before in " \t\n":
                end = text.find("\n", i)
                end = n if end < 0 else end
                spans.append((i, end))
                at = end
            else:
                at = i + 1
            continue
        # The last character before the quote that is not a space; each run of
        # spaces is passed once, by the one quote that follows it.
        j = i - 1
        while j >= 0 and text[j] in " \t":
            j -= 1
        lead = text[j] if j >= 0 else "\n"
        if before in "\n[{," or (before in " \t" and lead in "\n:-?[{,"):
            quoted = (_YAML_DOUBLE_RE if mark == '"' else _YAML_SINGLE_RE).match(text, i)
            at = quoted.end() if quoted else i + 1
        else:
            at = i + 1


def _comment_spans(text: str, file_name: str) -> list[tuple[int, int]]:
    """(start, end) of every comment in a candidate file, in one pass, by the
    rules of its format (see `_HASH_COMMENT_RE`). A comment runs to the end of
    its line however long the line is, which a look-back of fixed length did not
    see past."""
    if file_name.endswith((".yaml", ".yml")):
        return _yaml_comment_spans(text)
    if file_name.endswith(".txt") or file_name == "yarn.lock":
        return [(m.start(), m.end()) for m in _PIP_COMMENT_RE.finditer(text)]
    return _toml_comment_spans(text)


def _in_spans(spans: list[tuple[int, int]], starts: list[int], offset: int) -> bool:
    index = bisect.bisect_right(starts, offset) - 1
    return index >= 0 and offset < spans[index][1]


def _toml_repo_refs(
    text: str, url_re: re.Pattern[str]
) -> list[tuple[_Ver, tuple[str | int, ...], str]]:
    """(version, path of the URL key, evidence) for every TOML table that points
    `git` or `url` at the repository and names a release tag beside it."""
    try:
        # pyproject.toml and Pipfile, which `declarations` parses too and
        # reports when it refuses; the screen keeps a long dotted key out.
        data = loads_toml(text, None)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError):
        return []
    refs: list[tuple[_Ver, tuple[str | int, ...], str]] = []
    stack: list[tuple[object, tuple[str | int, ...]]] = [(data, ())]
    while stack:
        node, where = stack.pop()
        if isinstance(node, dict):
            for url_key in ("git", "url"):
                url = node.get(url_key)
                if not isinstance(url, str) or not url_re.search(url):
                    continue
                for tag_key in _TAG_KEYS:
                    tag = node.get(tag_key)
                    tag_m = _RELEASE_TAG_RE.fullmatch(tag.strip()) if isinstance(tag, str) else None
                    if tag_m:
                        version = (int(tag_m.group(1)), int(tag_m.group(2)), int(tag_m.group(3)))
                        refs.append((version, where + (url_key,),
                                     f"{url_key} = {url!r}, {tag_key} = {tag!r}"))
                        break
            stack.extend((value, where + (key,)) for key, value in node.items())
        elif isinstance(node, list):
            stack.extend((value, where + (index,)) for index, value in enumerate(node))
    return refs


def _first_repo_reference(pin: _RepoPin, file_name: str, text: str) -> tuple[int, str] | None:
    """(line, evidence) of the earliest reference in the file to an affected
    release, outside comments, or None. Line 0 means its position is unknown."""
    hits: list[tuple[int, str]] = []
    searched = text
    in_comment: Callable[[int], bool] = lambda offset: False  # noqa: E731
    if file_name.endswith(".json"):
        # MCP clients read these as JSONC; comments become spaces, offsets kept.
        try:
            searched = strip_jsonc(text)
        except ValueError:
            pass
    else:
        spans = _comment_spans(text, file_name)
        starts = [start for start, _ in spans]
        in_comment = lambda offset: _in_spans(spans, starts, offset)  # noqa: E731
    for m in _REPO_REF_RES[pin.repository].finditer(searched):
        if in_comment(m.start()):
            continue
        version = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if version < pin.floor:
            hits.append((
                searched.count("\n", 0, m.start()) + 1,
                f"{pin.display} referenced at {m.group(1)}.{m.group(2)}.{m.group(3)} "
                f"({m.group(0)!r}) — fixed in {pin.fix_label}; pin the patched release.",
            ))
            break
    if file_name in _TOML_REPO_FILES:
        refs = [ref for ref in _toml_repo_refs(text, _REPO_URL_RES[pin.repository])
                if ref[0] < pin.floor]
        positions = _toml_positions(text) if refs else {}
        for version, where, shown in refs:
            hits.append((
                positions.get(where, 0),
                f"{pin.display} referenced at {'.'.join(map(str, version))} ({shown}) — "
                f"fixed in {pin.fix_label}; pin the patched release.",
            ))
    elif file_name == "poetry.lock":
        for m in _POETRY_SOURCE_RE.finditer(text):
            tag_m = _RELEASE_TAG_RE.fullmatch(m.group(2).strip())
            if tag_m is None or not _REPO_URL_RES[pin.repository].search(m.group(1)):
                continue
            version = (int(tag_m.group(1)), int(tag_m.group(2)), int(tag_m.group(3)))
            if version < pin.floor:
                hits.append((
                    text.count("\n", 0, m.start()) + 1,
                    f"{pin.display} referenced at {'.'.join(map(str, version))} "
                    f"(url = {m.group(1)!r}, reference = {m.group(2)!r}) — fixed in "
                    f"{pin.fix_label}; pin the patched release.",
                ))
                break
    if not hits:
        return None
    return min(hits, key=lambda hit: (hit[0] == 0, hit[0]))


def _repo_findings(rel: str, file_name: str, text: str) -> list[Finding]:
    """One finding per repository pin per file, on its earliest reference to an
    affected release."""
    findings: list[Finding] = []
    lowered = text.lower()
    for pin in _REPO_PINS:
        if pin.repository.lower() not in lowered:
            continue
        hit = _first_repo_reference(pin, file_name.lower(), text)
        if hit is not None:
            line, evidence = hit
            findings.append(make_finding(pin.rule_id, rel, evidence, line or None))
    return findings


def _evidence(pin: _Pin, declaration: Declaration) -> str:
    spans = parse_range(declaration.version, declaration.dialect)
    how = "" if spans is not None else ", which states no version AAK can read"
    return (
        f"{pin.display} referenced as {declaration.text!r}{how} — fixed in "
        f"{pin.fix_label}; pin the patched release.{_records_admitted(pin, spans)}"
    )


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Scan for the 2026-07 MCP/agent CVE dependency pins.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()

    for path in _candidate_files(project_root):
        lockfile = path.name.lower() in _LOCKFILES
        # A lockfile grows with the resolved graph and gets the larger limit;
        # skipping one at the manifest limit was a silent all-clear on the
        # projects with the most dependencies (see MAX_LOCKFILE_BYTES).
        limit = MAX_LOCKFILE_BYTES if lockfile else MAX_MANIFEST_BYTES
        try:
            if path.stat().st_size > limit:
                continue
            text = read_text_refusing(path, limit, errors="replace")
        except OSError:
            continue
        rel = relative_posix(path, project_root)
        # Every candidate file that was opened and read counts as scanned, not
        # only the ones that produced a finding. `engine.run_scan` reports
        # `len(all_scanned_files)` as files_scanned, so gating this on a match
        # under-reported the denominator and made a clean repo look unscanned.
        scanned.add(rel)
        findings.extend(_repo_findings(rel, path.name, text))
        if lockfile:
            findings.extend(_lockfile_findings(path, rel, text))
            continue
        found = declarations(path, text)
        index = _declaration_index(found)
        lines: Callable[[Declaration], int | None] | None = None
        for pin in _PINS:
            declaration = _deciding_declaration(pin, _pin_candidates(pin, found, index))
            if declaration is not None:  # one finding per pin per file
                if lines is None:  # the file's positions, read once at its first finding
                    lines = declaration_lines(path, text)
                findings.append(make_finding(
                    pin.rule_id, rel, _evidence(pin, declaration), lines(declaration),
                ))

    return findings, scanned


def _lockfile_findings(path: Path, rel: str, text: str) -> list[Finding]:
    """Pins on a lockfile, judged on the versions it actually resolves.

    A lockfile pins a resolved graph, so the name and its version are not
    adjacent text and only the resolved versions are read. A pin fires when any
    of them is affected; an absent or unparseable package yields no finding, so
    a correct upgrade and re-lock clears the rule instead of forcing a
    suppression.
    """
    findings: list[Finding] = []
    file_ecosystem = _ecosystem_of(path)
    filename = path.name.lower()
    # Parsed once, not once a pin: a hundred pins re-parsed a large lockfile a
    # hundred times.
    index = _lockfile_index(text, filename, path)
    hits: list[tuple[_Pin, _Ver]] = []
    for pin in _PINS:
        if not _pin_applies(pin, file_ecosystem) or pin.requires_arg is not None:
            continue
        resolved = _lockfile_lookup(index, filename, pin.names)
        affected = [v for v in resolved if _fires(pin, v)]
        if affected:
            hits.append((pin, affected[0]))
    if not hits:
        return findings
    # Where the entries of the reported packages sit, read once for all of them.
    entries = _lockfile_entries(
        text, filename, {_lockfile_canon(n, filename) for pin, _ in hits for n in pin.names})
    for pin, version in hits:
        shown = ".".join(str(x) for x in version)
        findings.append(make_finding(
            pin.rule_id,
            rel,
            f"{pin.display} resolves to {shown} in {path.name} — fixed "
            f"in {pin.fix_label}; upgrade and re-lock."
            f"{_records_admitted(pin, ((version, next_patch(version)),))}",
            _lockfile_line(entries, filename, pin.names, version),
        ))
    return findings


# Where a lockfile writes a package's own entry, as against the dependency lists
# of other packages, which name it too, read in one pass the first time a
# lockfile has a finding. package-lock.json keys an entry `node_modules/<name>`
# (lockfileVersion 1 nests `"<name>": {` objects under `dependencies`), yarn v1
# starts one at column 0 with `<name>@`, pnpm writes `<name>@<version>`, uv.lock
# and poetry.lock open one with `[[package]]`, and Pipfile.lock keys it
# `"<name>": {`. An entry's version is read inside the entry, up to the next
# one, and compared whole: a window of fixed length reached into the next entry,
# and a substring test read 1.0.1 inside 1.0.10. Every pattern is bounded.
_NPM_LOCK_KEY_RE = re.compile(r'node_modules/((?:@[^"/\\\n]{1,214}/)?[^"/\\\n]{1,214})"[ \t]*:[ \t]*\{')
# A JSON string's body, read in one match: plain runs, each escape with the run after it.
_JSON_STRING_BODY_RE = re.compile(r'[^"\\\n]*(?:\\[^\n][^"\\\n]*)*')
_JSON_ESCAPE_RE = re.compile(r'\\[^\n]')
_JSON_KEY_TAIL_RE = re.compile(r'[ \t]*:[ \t]*\{')
_JSON_VERSION_RE = re.compile(r'"version"[ \t]*:[ \t]*"([^"\\\n]{0,64})"')
_YARN_HEADER_RE = re.compile(r'^(?![ \t#\r\n])"?((?:@[^@"\s/]{1,214}/)?[^@"\s/,:]{1,214})@', re.MULTILINE)
_YARN_VERSION_RE = re.compile(r'^[ \t]+version:?[ \t]+"?([0-9][\w.\-]{0,64})', re.MULTILINE)
_TOML_PACKAGE_RE = re.compile(r"^\[\[package\]\]", re.MULTILINE)
_TOML_NAME_RE = re.compile(r'^name[ \t]*=[ \t]*"([^"\n]{1,214})"', re.MULTILINE)
_TOML_VERSION_RE = re.compile(r'^version[ \t]*=[ \t]*"([0-9][^"\n]{0,64})"', re.MULTILINE)
_TOML_SOURCE_RE = re.compile(r"^source[ \t]*=", re.MULTILINE)
# go.mod, as golang.org/x/mod/modfile reads it: one directive a line or a factored block, `//`
# comments, a word quoted or bare. A quote holds no escapes here, so an unclosed one is scanned
# once per line and no more, which a pattern allowing `\\"` inside a quote would not be.
_GO_MOD_LINE_RE = re.compile(r"[^\n]+")
_GO_MOD_WORD_RE = re.compile(r'//.*|"[^"\n]*"|`[^`\n]*`|=>|[()]|(?:(?!//)[^\s"`()])+')
_GO_DIRECTIVE_RE = re.compile(r"^[ \t]*go[ \t]+(\d+)\.(\d+)", re.MULTILINE)
# golang.org/x/mod/modfile's IsDirectoryPath: every path syntax, because a go.mod moves between systems.
_GO_LOCAL_PATH_RE = re.compile(r"\.{0,2}[/\\]|[A-Za-z]:")


def _json_object_heads(text: str) -> Iterator[tuple[int, int, str]]:
    """(start, end, key) for each JSON string of 1 to 214 characters, an escape
    counting as one, that is followed by `:` and `{`, the key decoded only when it
    holds an escape.

    Each string is read once, its body in one match, from its opening quote to its
    closing one. A regular expression tried every quote as an opening one and read
    up to 214 escaped characters past each before giving up: 2.3 s a megabyte on a
    Pipfile.lock of escaped quotes, 73 s at the 32 MiB lockfile cap. A newline, or a
    backslash before one, ends a string unclosed, and reading resumes after it.
    """
    i, n = 0, len(text)
    while True:
        quote = text.find('"', i)
        if quote < 0:
            return
        end = _JSON_STRING_BODY_RE.match(text, quote + 1).end()  # type: ignore[union-attr]
        if end >= n:
            return
        if text[end] != '"':  # a newline, or a backslash before one: unclosed on this line
            i = end + 1
            continue
        tail = _JSON_KEY_TAIL_RE.match(text, end + 1)
        if tail is not None and end - quote <= 429:  # 214 escapes are 428 characters
            key = text[quote + 1:end]
            if 1 <= len(key) - len(_JSON_ESCAPE_RE.findall(key)) <= 214:
                yield quote, tail.end(), (_json_key('"' + key + '"') if "\\" in key else key)
        i = end + 1


def _entry_versions(
    text: str, filename: str, heads: Iterable[tuple[int, int, str]],
    version_re: re.Pattern[str], wanted: AbstractSet[str],
) -> list[tuple[int, str, str]]:
    """(offset, name, version) for each entry head of a wanted package, its
    version read between the head and the next head. The heads are read as they
    come, one ahead, so a lockfile of millions holds none of them in memory."""
    out: list[tuple[int, str, str]] = []
    pending: tuple[int, int, str] | None = None
    for head in heads:
        if pending is not None:
            m = version_re.search(text, pending[1], head[0])
            out.append((pending[0], pending[2], m.group(1) if m else ""))
            pending = None
        if _lockfile_canon(head[2], filename) in wanted:
            pending = head
    if pending is not None:
        m = version_re.search(text, pending[1], len(text))
        out.append((pending[0], pending[2], m.group(1) if m else ""))
    return out


def _lockfile_entries(
    text: str, filename: str, wanted: set[str]
) -> dict[str, list[tuple[int, _Ver | None]]]:
    """Each entry the lockfile writes for a package in `wanted` (canonical
    names): canonical name -> [(line, version)], in file order.

    One pass over the file, for every reported package at once: the line of a
    finding used to be searched for from the top of the file for each finding.
    """
    return {
        name: [(line, _semver3(version)) for line, version in rows]
        for name, rows in _lockfile_raw_entries(text, filename, wanted).items()
    }


def _go_mod_words(line: str) -> list[str]:
    """A go.mod line's words, unquoted, up to its comment."""
    words: list[str] = []
    for word in _GO_MOD_WORD_RE.findall(line):
        if word.startswith("//"):
            break
        words.append(word[1:-1] if word[0] in '"`' else word)
    return words


def _go_mod_replacement(args: list[str]) -> tuple[tuple[str, str], tuple[str, str] | None] | None:
    """((module, version or ""), (new module, new version), or None for a local path) for a
    `replace` directive's arguments, or None when they are no replacement Go would read.

    A version on the left replaces that version alone. On the right a local path takes no
    version and another module must have one.
    """
    if "=>" not in args:
        return None
    arrow = args.index("=>")
    left, right = args[:arrow], args[arrow + 1:]
    if not 1 <= len(left) <= 2 or not 1 <= len(right) <= 2:
        return None
    key = (left[0], left[1] if len(left) == 2 else "")
    if _GO_LOCAL_PATH_RE.match(right[0]):
        return key, None
    return (key, (right[0], right[1])) if len(right) == 2 else None


def _go_mod_entries(text: str, wanted: AbstractSet[str]) -> list[tuple[int, str, str]]:
    """(offset, module, version) for each `require` of a go.mod, direct or `// indirect`,
    in file order, after its `replace` directives.

    A replaced module is reported as its replacement, at the `replace` line, because that
    is the version that runs. One replaced by a local path is the project's own code and
    is dropped. `exclude` is ignored, and so is a `replace` of a module nothing requires.
    """
    requires: list[tuple[int, str, str]] = []
    replaces: dict[tuple[str, str], tuple[int, str, str] | None] = {}
    block = ""
    for match in _GO_MOD_LINE_RE.finditer(text):
        words = _go_mod_words(match.group())
        if not words:
            continue
        if block:
            if words[0] == ")":
                block = ""
                continue
            verb, args = block, words
        else:
            verb, args = words[0], words[1:]
            if args == ["("]:
                block = verb
                continue
        if verb == "require" and len(args) >= 2:
            requires.append((match.start(), args[0], args[1]))
        elif verb == "replace":
            replacement = _go_mod_replacement(args)
            if replacement is not None:
                key, target = replacement
                replaces[key] = None if target is None else (match.start(), *target)
    found: list[tuple[int, str, str]] = []
    for offset, module, version in requires:
        original = (offset, module, version)
        chosen = replaces.get((module, version), replaces.get((module, ""), original))
        if chosen is not None and chosen[1] in wanted:
            found.append(chosen)
    return sorted(found)


def go_mod_incomplete_note(text: str) -> str:
    """A sentence for a finding on a go.mod that lists only part of the build, else "".

    From go 1.17 a go.mod has a `require` for every module that provides a package the
    build imports. Before that it need not, and with no `go` line Go assumes 1.16.
    """
    match = _GO_DIRECTIVE_RE.search(text)
    if match is None:
        return " This go.mod has no go line, which Go reads as 1.16, so it lists only part of the build, and the modules it leaves out were not judged."
    if (int(match.group(1)), int(match.group(2))) >= (1, 17):
        return ""
    return (f" This go.mod says go {match.group(1)}.{match.group(2)}, older than 1.17, so it lists only part of "
            "the build, and the modules it leaves out were not judged.")


def _lockfile_raw_entries(
    text: str, filename: str, wanted: AbstractSet[str]
) -> dict[str, list[tuple[int, str]]]:
    """`_lockfile_entries` with each version as the lockfile writes it.

    `malicious_releases` compares versions whole (1.107.0rc1 is not 1.107.0),
    which the first three numbers cannot do.
    """
    found: list[tuple[int, str, str]] = []
    if filename in ("package-lock.json", "pipfile.lock"):
        heads: Iterable[tuple[int, int, str]] = ()
        if filename == "package-lock.json":
            npm = ((m.start(), m.end(), m.group(1)) for m in _NPM_LOCK_KEY_RE.finditer(text))
            first = next(npm, None)
            if first is not None:
                heads = itertools.chain((first,), npm)
        if not heads:
            heads = _json_object_heads(text)
        found = [(offset, name, version.lstrip("=")) for offset, name, version
                 in _entry_versions(text, filename, heads, _JSON_VERSION_RE, wanted)]
    elif filename == "yarn.lock":
        yarn = ((m.start(), m.end(), m.group(1)) for m in _YARN_HEADER_RE.finditer(text))
        found = _entry_versions(text, filename, yarn, _YARN_VERSION_RE, wanted)
    elif filename == "pnpm-lock.yaml":
        # pnpm states the version in the entry itself.
        found = [(m.start(), m.group(1), m.group(2)) for m in _PNPM_ENTRY_RE.finditer(text)
                 if m.group(1).lower() in wanted]
    elif filename == "go.mod":
        found = _go_mod_entries(text, wanted)
    elif filename in ("uv.lock", "poetry.lock", "cargo.lock"):
        starts = [m.start() for m in _TOML_PACKAGE_RE.finditer(text)] + [len(text)]
        for start, stop in zip(starts, starts[1:]):
            name_m = _TOML_NAME_RE.search(text, start, stop)
            if name_m is None or _lockfile_canon(name_m.group(1), filename) not in wanted:
                continue
            # In a Cargo.lock the root crate, path dependencies and workspace members have no
            # `source`: they are the project's own code, whatever they are called.
            if filename == "cargo.lock" and _TOML_SOURCE_RE.search(text, start, stop) is None:
                continue
            version_m = _TOML_VERSION_RE.search(text, start, stop)
            if version_m is not None:
                found.append((name_m.start(), name_m.group(1), version_m.group(1)))
    entries: dict[str, list[tuple[int, str]]] = {}
    line, last = 1, 0
    for offset, name, version in found:  # in file order
        line += text.count("\n", last, offset)
        last = offset
        entries.setdefault(_lockfile_canon(name, filename), []).append((line, version))
    return entries


def _lockfile_line(
    entries: dict[str, list[tuple[int, _Ver | None]]], filename: str,
    names: tuple[str, ...], version: _Ver,
) -> int | None:
    """The first entry of one of `names` that resolves to `version`, else the
    package's first entry, else None."""
    lines = [entry for name in names for entry in entries.get(_lockfile_canon(name, filename), ())]
    exact = [line for line, resolved in lines if resolved == version]
    if exact:
        return min(exact)
    return min((line for line, _ in lines), default=None)
