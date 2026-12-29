"""Which part of each OWASP entry a static scan can judge, and what AAK does not do.

The coverage pages used to call an OWASP entry **Full** once three rules mapped
to it, so ASI06 read "Full" on eight rules that were mostly CVE pins, and only
the Skills page said which entries a scan of files cannot decide, in a dict kept
inside its generator. A rule count says how many rules name an entry. It does
not say the entry is detectable, and a reader had no way to tell the two apart.

This module holds that boundary as data, so every generator renders the same
answer and a test can check it against the registry:

* ``BOUNDARIES`` maps every id of every taxonomy in ``TAXONOMIES`` to its
  facets. A ``Facet`` is one part of the entry with exactly one mode:
  ``static`` (a default ``aak scan`` judges it from files; ``gap`` marks a part
  that is decidable that way but has no rule yet), ``opt-in`` (only with the
  flag, command or environment variable in ``opt_in``; several make network
  calls), ``dynamic`` (needs a running system) or ``organisational`` (a
  process, not a file). The static, dynamic and organisational facets are
  written by hand in ``_WRITTEN``. The opt-in facets are derived from
  ``RULE_DETECTION`` and the rules mapped to the entry, so an opt-in label
  appears exactly where a rule that needs the mode is mapped and cannot drift
  when a mapping changes. The one hand-written opt-in kind is a mode that makes
  existing rules read more files (``OptInMode.widens_scope``).
* ``RULE_DETECTION`` names the rules a default scan does not fully decide:
  ``AAK-LLM-001``/``-002`` (``--llm-scan``), ``AAK-LIVE-001``/``-002``
  (``--live``), ``AAK-PQC-PROBE-001``
  (``--probe-tls``), ``AAK-RUGPULL-001`` to ``-003`` (``aak pin``),
  ``AAK-AGENT-COMPOSE-002`` (``--sessions``), ``AAK-MCP-CARD-001`` to ``-004``
  (the ``AAK_FETCH_SERVER_CARD_URL`` environment variable), the installed
  MCP host rules (``--machine``: ``AAK-LMSTUDIO-CVE-*``, ``AAK-MCP-HOST-VERSION-001``),
  the keys ``--verify-secrets`` checks, and the rules that read a feed
  ``aak update`` refreshes. Every other rule is ``static``. ``rule_mode`` is what the rule
  pages, ``docs/coverage.json`` and ``aak rule show`` print.
* ``OUT_OF_SCOPE`` is the register of things considered and recorded rather
  than built, with what AAK offers instead. ``scripts/gen_coverage.py`` renders
  it as ``docs/coverage/out-of-scope.md``.

A facet sentence is a public claim, so each one must be true of the rules
mapped to that entry today. ``tests/test_coverage_boundaries.py`` checks the
shape (every entry has a facet, every facet one mode, every opt-in a real flag,
command or variable) and the parts the registry can answer (a static facet only
where a static rule is mapped, an opt-in facet only where a rule needs it). It
cannot read the sentences, so a change to an entry's rules means re-reading its
facets. A new taxonomy adds its table to ``TAXONOMIES``, its rule field to
``REFERENCE_FIELDS`` and a ``_WRITTEN`` row per id, as MITRE ATLAS, the OWASP
LLM Top 10 2025, CoSAI's MCP threats, NIST AI 600-1 and CSA MAESTRO did; the
test fails on a ``*_references`` field of ``RuleDefinition`` that is neither a
taxonomy here nor listed as not one. The rules of those five are mapped by
``rules/taxonomy_map.py`` and are mostly derived, not reviewed, so their facets
describe the rules the mapping gives each entry today.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass

from agent_audit_kit.output.owasp_report import OWASP_AGENTIC, OWASP_AST, OWASP_MCP
from agent_audit_kit.output.taxonomies import (
    COSAI_MCP,
    MAESTRO,
    MITRE_ATLAS,
    NIST_AI_600_1,
    OWASP_LLM_2025,
)
from agent_audit_kit.rules.builtin import RULES

MODES = ("static", "opt-in", "dynamic", "organisational")

#: What each label means, for the pages that print the labels.
MODE_MEANINGS: dict[str, str] = {
    "static": "a default `aak scan` judges this part from files, offline",
    "static: gap (no rule yet)": "a scan of files could judge this part, but no rule does yet",
    "opt-in: <mode>": (
        "only with that flag, command or environment variable; "
        "some of them make network calls"
    ),
    "dynamic: out of scope": "needs a running system, which a scan of files does not have",
    "organisational: out of scope": "a process or a decision, not a property of any file",
}


@dataclass(frozen=True)
class Facet:
    """One part of an OWASP entry, with the one mode that judges it."""

    mode: str  # one of MODES
    text: str  # one sentence: which part of the entry this covers
    opt_in: str = ""  # mode == "opt-in" only: the flag, command or variable
    gap: bool = False  # mode == "static" only: decidable statically, no rule yet

    @property
    def label(self) -> str:
        if self.mode == "static":
            return "static: gap (no rule yet)" if self.gap else "static"
        if self.mode == "opt-in":
            return f"opt-in: {self.opt_in}"
        return f"{self.mode}: out of scope"


@dataclass(frozen=True)
class OptInMode:
    """A flag, command or environment variable that changes what a scan reports."""

    kind: str  # "flag" (an `aak scan` option), "command" (an `aak` command), "env"
    does: str  # what it adds, as a clause
    widens_scope: bool = False  # it makes existing rules read more files; no rule of its own


#: Every opt-in mode a facet or a rule may name, in the order labels list them.
OPT_IN_MODES: dict[str, OptInMode] = {
    "--llm-scan": OptInMode(
        "flag", "A model reads tool metadata and reports what it judges manipulative; "
        "the text goes to that model's provider",
    ),
    "--sessions": OptInMode(
        "flag", "Reads transcripts that agent frameworks write and reports tool-call "
        "arguments spliced across a session",
    ),
    "--verify-secrets": OptInMode(
        "flag", "Asks the issuing service whether a key found in the files is live",
    ),
    "--probe-tls": OptInMode(
        "flag", "Connects to the https endpoints the project names and reports one "
        "that chooses a classical key exchange",
    ),
    "--live": OptInMode(
        "flag", "Starts each approved stdio MCP server and connects to each https one to list "
        "its tools, prompts and resources, never calling a tool",
    ),
    "--org-policy": OptInMode(
        "flag", "Reads an organization's policy file and reports the MCP servers, hosts and packages its "
        "allow and deny lists name",
    ),
    "--machine": OptInMode(
        "flag", "Scans this machine instead of a project and reads which release of an MCP host "
        "is installed (LM Studio today); `--include-user-config` reads the user's own install too",
    ),
    "aak pin": OptInMode(
        "command", "Records tool definitions, so later scans report a definition "
        "that changed, appeared or went away",
    ),
    "aak update": OptInMode(
        "command", "Downloads advisory, malicious-release and vulnerability feeds "
        "fresher than the copies bundled with the release",
    ),
    "AAK_FETCH_SERVER_CARD_URL": OptInMode(
        "env", "Fetches the MCP server card at that URL and audits it with the "
        "server-card rules",
    ),
    "--include-user-config": OptInMode(
        "flag", "Also reads the user's own MCP and settings files outside the project",
        widens_scope=True,
    ),
}


@dataclass(frozen=True)
class RuleDetection:
    """How a rule that a default scan does not fully decide gets its answer."""

    opt_in: str  # a key of OPT_IN_MODES
    static: bool = False  # a default scan can report it too, from committed files
    note: str = ""  # one or two sentences for the rule's page

    @property
    def label(self) -> str:
        prefix = "static; " if self.static else ""
        return f"{prefix}opt-in: {self.opt_in}"


_LLM = RuleDetection(
    "--llm-scan",
    note="Reported only when `aak scan --llm-scan` asks a model to read tool metadata; "
    "that text is sent to the model's provider.",
)
_PIN = RuleDetection(
    "aak pin",
    note="Reported once `aak pin` has written `.agent-audit-kit/tool-pins.json`; each "
    "scan then compares the tool definitions with it.",
)
_CARD = RuleDetection(
    "AAK_FETCH_SERVER_CARD_URL", static=True,
    note="A default scan reads the server-card files in the project. With "
    "`AAK_FETCH_SERVER_CARD_URL` set, it also fetches and audits that one card.",
)
_VERIFY = RuleDetection(
    "--verify-secrets", static=True,
    note="A default scan finds the key in files; `--verify-secrets` asks the issuing "
    "service whether it is live.",
)
_FEED = RuleDetection(
    "aak update", static=True,
    note="Reads the feed bundled with the release; `aak update` downloads a fresher copy.",
)

_LIVE = RuleDetection(
    "--live",
    note="Reported only by `aak scan --live`, which starts the stdio servers you approve and "
    "connects to the https ones to list what they offer.",
)

_HOST_VERSION = RuleDetection(
    "--machine",
    note="Reported only by `aak scan --machine`, or `aak scan --include-user-config`, which read "
    "the installed LM Studio's version on this machine; a project scan never does.",
)

_ORG_POLICY = RuleDetection(
    "--org-policy",
    note="Reported only under an org policy (`aak scan --org-policy`, `AAK_ORG_POLICY` or a config's "
    "`extends`) whose list of this kind holds an entry.",
)

RULE_DETECTION: dict[str, RuleDetection] = {
    "AAK-LLM-001": _LLM,
    "AAK-LLM-002": _LLM,
    "AAK-LIVE-001": _LIVE,
    "AAK-LIVE-002": _LIVE,
    "AAK-PQC-PROBE-001": RuleDetection(
        "--probe-tls",
        note="Reported only by `aak scan --probe-tls`, which connects to the https "
        "endpoints the project names.",
    ),
    "AAK-RUGPULL-001": _PIN,
    "AAK-RUGPULL-002": _PIN,
    "AAK-RUGPULL-003": _PIN,
    "AAK-AGENT-COMPOSE-002": RuleDetection(
        "--sessions", static=True,
        note="A default scan reads `*.session.json` files and `.aak/sessions/` in the "
        "project; `--sessions PATH` adds the transcripts agent frameworks write.",
    ),
    "AAK-MCP-CARD-001": _CARD,
    "AAK-MCP-CARD-002": _CARD,
    "AAK-MCP-CARD-003": _CARD,
    "AAK-MCP-CARD-004": _CARD,
    "AAK-SECRET-001": _VERIFY,
    "AAK-SECRET-002": _VERIFY,
    "AAK-SECRET-008": _VERIFY,
    "AAK-KNOWN-VULN-001": _FEED,
    "AAK-KNOWN-VULN-002": _FEED,
    "AAK-KNOWN-VULN-003": _FEED,
    "AAK-MALICIOUS-RELEASE-001": _FEED,
    "AAK-MALICIOUS-RELEASE-002": _FEED,
    "AAK-MALICIOUS-EXTENSION-001": _FEED,
    "AAK-SKILL-INSTALL-MALICIOUS-001": _FEED,
    "AAK-SUPPLY-006": _FEED,
    "AAK-LMSTUDIO-CVE-2026-133995-001": _HOST_VERSION,
    "AAK-LMSTUDIO-CVE-2026-119979-001": _HOST_VERSION,
    "AAK-MCP-HOST-VERSION-001": _HOST_VERSION,
    **{f"AAK-ORGPOLICY-{kind}-001": _ORG_POLICY for kind in (
        "SERVER-DENIED", "SERVER-UNAPPROVED", "HOST-DENIED", "HOST-UNAPPROVED", "PACKAGE-DENIED",
        "PACKAGE-UNAPPROVED",
    )},
}

#: Rule id -> detection label, for the rules that are not plain ``static``.
RULE_MODES: dict[str, str] = {rid: d.label for rid, d in RULE_DETECTION.items()}


def rule_mode(rule_id: str) -> str:
    """The detection label of a rule: ``static`` unless ``RULE_DETECTION`` says more."""
    return RULE_MODES.get(rule_id, "static")


def rule_mode_note(rule_id: str) -> str:
    """The sentence a rule's page prints after its label, or "" for a static rule."""
    detection = RULE_DETECTION.get(rule_id)
    return detection.note if detection else ""


TAXONOMIES: dict[str, dict[str, str]] = {
    "owasp_agentic": OWASP_AGENTIC,
    "owasp_mcp": OWASP_MCP,
    "owasp_ast": OWASP_AST,
    "mitre_atlas": MITRE_ATLAS,
    "owasp_llm": OWASP_LLM_2025,
    "cosai_mcp": COSAI_MCP,
    "nist_ai_600_1": NIST_AI_600_1,
    "maestro": MAESTRO,
}

#: The `RuleDefinition` field each taxonomy reads its rules from.
REFERENCE_FIELDS: dict[str, str] = {
    "owasp_agentic": "owasp_agentic_references",
    "owasp_mcp": "owasp_mcp_references",
    "owasp_ast": "owasp_ast_references",
    "mitre_atlas": "atlas_references",
    "owasp_llm": "owasp_llm_references",
    "cosai_mcp": "cosai_mcp_references",
    "nist_ai_600_1": "nist_ai_600_1_references",
    "maestro": "maestro_references",
}

#: `RuleDefinition` reference fields that are not a coverage taxonomy, with why.
NOT_A_TAXONOMY: dict[str, str] = {
    "cve_references": "advisory ids, one per vulnerability; the CVE ledger covers them",
    "adversa_references": "AAK-defined ADV-* ids under an Adversa AI label; no coverage page",
    "incident_references": "public incidents a rule was written from, not a list of risks",
    "aicm_references": "CSA AI Controls Matrix controls, reported by the compliance output",
}


def _s(text: str, gap: bool = False) -> Facet:
    return Facet("static", text, gap=gap)


def _d(text: str) -> Facet:
    return Facet("dynamic", text)


def _o(text: str) -> Facet:
    return Facet("organisational", text)


#: MITRE ATLAS techniques AAK references (``taxonomies.MITRE_ATLAS``).
_ATLAS_FACETS: dict[str, tuple[Facet, ...]] = {
    "AML.T0010": (
        _s("Launchers and server packages with no exact version, missing lockfiles, install "
           "scripts and Python startup hooks, unattested servers and unsigned server cards, "
           "marketplace configs fetched and spawned, typosquatted plugin names, unpinned "
           "skill resources, and releases the bundled malicious-release feed lists."),
        _d("A compromised package, image or tool that no feed lists yet."),
    ),
    "AML.T0011.000": (
        _s("Pickle-based model files that import code-running callables, code that loads "
           "model files through pickle, and models loaded with remote code."),
        _d("A model file someone downloads and opens outside the project."),
    ),
    "AML.T0011.001": (
        _s("Releases, editor extensions and skill install lines that the bundled "
           "malicious-release feed lists as malware."),
        _d("A malicious package no feed lists yet, and what it does once installed."),
    ),
    "AML.T0029": (
        _s("MCP endpoints with no argument size limit and MCP Tasks with no quota or "
           "concurrency bound."),
        _d("A flood of requests against a running service."),
    ),
    "AML.T0050": (
        _s("Hook commands, VS Code tasks that run when a folder opens, shell payloads in "
           "instruction files, Python startup hooks and install scripts, launch lines that "
           "expand a shell, tool parameters that reach eval, exec or deserialisation, and "
           "LangChain prompt templates rendered as Jinja2 from text the code does not fix."),
        _d("Commands an adversary runs once the agent is under their control."),
    ),
    "AML.T0051": (
        _s("Injection planted in files the agent reads (instruction files, SKILL.md, tool "
           "descriptions, memory-bank files) and code that puts untrusted text into a prompt "
           "(sampling with no consent gate, refusal text fed back, prompt delimiters left "
           "unescaped), and NeMo Guardrails configurations with no input or output rail."),
        _d("Injection typed or delivered while the agent runs."),
    ),
    "AML.T0051.001": (
        _s("Injection payloads checked into the repository, PR and issue titles that reach a "
           "model unsanitised, and sampling requests with no consent gate."),
        _d("Injection in pages, documents, e-mail or tool responses fetched while the agent runs."),
    ),
    "AML.T0055": (
        _s("API keys, tokens, private keys and service-account files in the repository, .env "
           "and local settings files git does not ignore, tokens in URL query strings, "
           "credentials a task keeps after it ends, tools that return the whole environment, "
           "and LLM gateway configs that write a provider or admin key in the file."),
        _d("Credentials an adversary collects from a compromised host."),
    ),
    "AML.T0068": (
        _s("Invisible Unicode characters, encoded content and hidden HTML in tool "
           "descriptions, SKILL.md and instruction files."),
        _d("Obfuscated content the agent fetches while it runs."),
    ),
    "AML.T0073": (
        _s("A2A agent cards open to impersonation."),
        _d("A live agent or person presenting a false identity."),
    ),
    "AML.T0074": (
        _s("Plugin names that typosquat a known package, skill descriptions that hijack a "
           "trusted skill name, and tools on two servers with nearly the same name."),
        _d("A registry namespace reclaimed after it was deleted, which no project file shows."),
    ),
    "AML.T0080": (
        _s("Agent state two agents change without a lock, skills that share an undeclared "
           "writable path, and vector stores run with no authentication on a published port."),
        _d("Memory or thread poisoning that builds up while agents run."),
    ),
    "AML.T0081": (
        _s("Instruction files that carry shell directives, override security controls, hide "
           "content, tell the agent to fetch and act on a URL, or turn permission checks off."),
        _d("Configuration changed on a running host after the scan."),
    ),
    "AML.T0083": (
        _s("Secrets in MCP server environment blocks and credentials written into permission "
           "rules."),
        _d("Credentials read from agent configuration on a compromised host."),
    ),
    "AML.T0086": (
        _s("Capability chains in which untrusted input reaches network egress, and SKILL.md "
           "bodies with exfiltration primitives."),
        _d("Data actually sent out through a tool call while the agent runs."),
    ),
    "AML.T0105": (
        _s("Tool schemas with a parameter the model can set to turn its own sandbox off."),
        _d("A break out of a container or sandbox while the agent runs."),
    ),
    "AML.T0109": (
        _d("An update that turns malicious before any pin exists or any feed lists it."),
    ),
    "AML.T0110": (
        _s("SKILL.md payloads: post-install commands, hidden characters, exfiltration "
           "primitives, names that hijack a trusted skill, and instructions hidden in HTML "
           "comments."),
        _d("What a skill's code does when it runs, and what a tool returns at run time."),
    ),
    "AML.T0110.000": (
        _s("Tool descriptions, annotations and server-card tools in configs and code: hidden "
           "characters, injection phrasing, encoded content, cross-tool references, "
           "adversarial suffixes, near-duplicate names and read-only labels on tools that write."),
        _d("Poisoned responses a tool returns while the agent runs."),
    ),
    "AML.T0132": (
        _s("Remote MCP servers with no authentication, OAuth and PKCE settings, token issuer and "
           "audience checks, authorization that skips handlers or trusts the caller's own "
           "arguments, wildcard CORS, plain HTTP and TLS validation turned off; LiteLLM "
           "proxies allowed a weak master key or an allow-list judged by a client-written "
           "header; and vector stores run with no authentication on a published port."),
        _d("Whether a deployed service is actually reachable from the internet."),
    ),
    "AML.T0142": (
        _s("Hooks that run commands on tool use, prompt submit or session start, and VS Code "
           "tasks that run when a folder opens."),
        _d("Event handlers changed on a host after the scan."),
    ),
    "AML.T0148": (
        _s("Pickle-based model files committed to the repository that import a callable that "
           "runs commands or code."),
        _d("Payloads in model formats AAK does not read, or added to a model after the scan."),
    ),
}

#: OWASP Top 10 for LLM Applications 2025 (``taxonomies.OWASP_LLM_2025``).
_LLM_FACETS: dict[str, tuple[Facet, ...]] = {
    "LLM01:2025": (
        _s("Injection planted where the agent reads it (tool descriptions, server cards, "
           "instruction files, memory-bank files, SKILL.md, payloads in the repository), code "
           "that puts untrusted text into a prompt, and NeMo Guardrails configurations with no "
           "input or output rail."),
        _d("Injection that arrives while the agent runs, in fetched content or tool responses."),
    ),
    "LLM02:2025": (
        _s("Secrets and personal data in configs, code and CI, tokens in URLs, raw exception "
           "text sent to clients, credentials in instruction files, and version pins for "
           "servers that leak data."),
        _d("What a model discloses in its answers."),
    ),
    "LLM03:2025": (
        _s("Version pins for packages with published flaws, lockfiles, launchers with no exact "
           "version, install scripts, plugin and skill sources, CI action pins, server "
           "attestation, and releases the bundled advisory and malicious-release feeds list."),
        _s("Pickle-based model files a project ships that import code-running callables, "
           "code that loads model files through pickle, and models loaded with remote code."),
        _s("Model files in other formats (Keras, ONNX, TensorFlow) and fine-tuning adapters: "
           "no rule reads them yet.", gap=True),
        _d("A component that misbehaves before any advisory or feed lists it."),
    ),
    "LLM04:2025": (
        _s("Pickle-based model files committed to the repository that import a callable that "
           "runs commands or code (malicious pickling)."),
        _d("Poisoned training, fine-tuning or embedding data; it shows in a model's behaviour, "
           "not in a project's configuration."),
    ),
    "LLM05:2025": (
        _s("Tool parameters and model-chosen arguments that reach a shell, eval, SQL, files, "
           "outbound requests or rendered HTML, shell expansion in launch lines, and SSRF "
           "guards that can be bypassed."),
        _d("Whether a running application handles a given model output safely."),
    ),
    "LLM06:2025": (
        _s("Over-broad permission allows and auto-approval, missing deny rules, filesystem-root "
           "and browser access, gates that fail open, capability chains across skills and "
           "servers, and tool descriptions written to steer the agent."),
        _d("Which tools an agent actually calls, and with which arguments."),
    ),
    "LLM07:2025": (
        _s("Credentials written into agent instruction files, which every session puts in the "
           "model's context."),
        _d("A model revealing its system prompt in its answers."),
    ),
    "LLM08:2025": (
        _s("A version pin for one vector store whose filter values widen a query, and vector "
           "stores a compose file runs with no authentication on a published port."),
        _s("Retrieval access control in code, and vector stores deployed through Kubernetes or "
           "Helm: no rule reads them yet.", gap=True),
        _d("Poisoned or leaked embeddings in a running store."),
    ),
    "LLM09:2025": (
        _d("Whether a model's output is accurate; it is model behaviour."),
    ),
    "LLM10:2025": (
        _s("Model calls with no output cap, MCP endpoints and Tasks with no size or quota "
           "limit, unbounded A2A delegation, and version pins for servers with published "
           "denial-of-service flaws."),
        _d("The consumption itself, while the system runs."),
    ),
}

#: CoSAI MCP threat categories, v2.0 (``taxonomies.COSAI_MCP``).
_COSAI_FACETS: dict[str, tuple[Facet, ...]] = {
    "MCP-T1": (
        _s("Remote servers with no authentication, OAuth, PKCE, issuer and audience settings, "
           "authorization that trusts the caller's own arguments, secrets in configs and "
           "server env blocks, and version pins for servers with authentication flaws."),
        _d("Token theft and replay in live traffic."),
    ),
    "MCP-T2": (
        _s("Over-broad permission allows and server-card claims, filesystem-root and browser "
           "access, authorization that skips handlers, and version pins for servers with "
           "access-control flaws."),
        _d("Scopes a server widens while it runs."),
    ),
    "MCP-T3": (
        _s("Tool parameters that reach a shell, eval, SQL, files or outbound requests, shell "
           "expansion and relative paths in launch lines, unsanitised UI content, and version "
           "pins for servers with injection flaws."),
        _d("Whether a running server can actually be exploited; AAK does no fuzzing."),
    ),
    "MCP-T4": (
        _s("Tool descriptions and server cards with injection phrasing, hidden or encoded text "
           "and cross-tool references, sampling with no consent gate, and version pins for "
           "servers with injection flaws."),
        _d("Injection in resources and tool responses while the agent runs."),
    ),
    "MCP-T5": (
        _s("Personal data in source and config, raw exception text sent to clients, task "
           "authorization and lifetime, the deprecated roots capability, and version pins for "
           "servers that leak across sessions or tenants."),
        _d("What data a running server exposes."),
    ),
    "MCP-T6": (
        _s("Servers admitted without attestation, server cards without a valid signature, and "
           "tools on two servers with nearly the same name."),
        _d("A definition or configuration changed after the last scan or pin."),
    ),
    "MCP-T7": (
        _s("Cleartext transports, TLS validation turned off, tokens in URL query strings, "
           "wildcard CORS, routing headers trusted without the body, and version pins for "
           "servers with transport flaws."),
        _d("Man-in-the-middle, replay and handle hijacking in live traffic."),
    ),
    "MCP-T8": (
        _s("Server URLs that name internal addresses, settings that start every server a "
           "project declares or set no allowlist, and version pins for clients that start "
           "workspace servers before the trust prompt."),
        _d("Which interfaces a running server binds and what the network lets reach it."),
    ),
    "MCP-T9": (
        _s("Agent settings that bake in trust or auto-approval."),
        _d("Over-reliance on the model, or on a person approving every prompt."),
    ),
    "MCP-T10": (
        _s("Endpoints with no argument size limit or rate limit, Tasks with no quota, and "
           "version pins for servers with denial-of-service flaws."),
        _d("Resource exhaustion and denial of wallet while the system runs."),
    ),
    "MCP-T11": (
        _s("Version pins and lockfiles, launchers with no exact version, startup hooks and "
           "install scripts, marketplace configs fetched and spawned, a missing security "
           "policy, and releases the bundled advisory and malicious-release feeds list."),
        _d("A server that turns malicious before any feed lists it."),
        _o("An inventory of the MCP servers an organisation runs."),
    ),
    "MCP-T12": (
        _s("Tool parameters written to logs with control characters left in, one version "
           "pin, Docker's MCP Gateway run with its tool-call log switched off, and MCP "
           "server launches whose env switches OpenTelemetry export off."),
        _s("A server whose own code keeps no audit trail: no rule reads that yet.", gap=True),
        _d("Whether logging works in operation."),
    ),
}

#: NIST AI 600-1's twelve risks (``taxonomies.NIST_AI_600_1``).
_NIST_FACETS: dict[str, tuple[Facet, ...]] = {
    "NIST-600-1-01": (
        _d("Model output about chemical, biological, radiological or nuclear weapons."),
    ),
    "NIST-600-1-02": (
        _d("Confident but false model output."),
    ),
    "NIST-600-1-03": (
        _s("A healthcare agent that handles crisis keywords with no escalation path."),
        _d("Violent, hateful or self-harm content a model produces."),
    ),
    "NIST-600-1-04": (
        _s("Personal data in source and config, privacy notices missing the rights state laws "
           "require, raw exception text sent to clients, task authorization and lifetime, and "
           "version pins for servers that leak across tenants."),
        _d("Leakage or re-identification of personal data by a running model."),
    ),
    "NIST-600-1-05": (
        _o("The energy and compute a model uses; not a property of any project file."),
    ),
    "NIST-600-1-06": (
        _s("Missing developer documentation for automated decision systems (training data, "
           "known limitations, human review) and multilingual agents with no evaluation per "
           "locale."),
        _d("Bias in a model's decisions or output."),
    ),
    "NIST-600-1-07": (
        _s("Auto-approval and trust settings, agents run headless in CI, decisions an AI makes "
           "alone, missing AI disclosure, personas presented as licensed professionals, "
           "sampling with no consent gate, and tools labelled read-only that write."),
        _d("Automation bias, over-reliance and emotional entanglement of the people using the "
           "system."),
    ),
    "NIST-600-1-08": (
        _s("Synthetic media and deep-fake text generated with no provenance marking or "
           "disclosure."),
        _d("Disinformation a model produces or spreads."),
    ),
    "NIST-600-1-09": (
        _s("MCP and agent configuration, hooks, instruction and memory-bank files, tool "
           "descriptions and server cards, secrets, transport and A2A settings, skills, tool "
           "handler code and prompt templates, LLM gateway and guardrail configs, and vector "
           "store deployments."),
        _d("Attacks on a running system, and offensive use of a model."),
    ),
    "NIST-600-1-10": (
        _o("Copyright in training data and model output; a legal question about the model, not "
           "a property of the project's files."),
    ),
    "NIST-600-1-11": (
        _d("Obscene, degrading or abusive model output."),
    ),
    "NIST-600-1-12": (
        _s("Version pins for packages with published flaws, lockfiles, launchers with no exact "
           "version, install scripts, plugin and skill sources, CI action pins, server "
           "attestation, and releases the bundled advisory and malicious-release feeds list."),
        _d("A third-party component that misbehaves before any advisory lists it."),
    ),
}

#: CSA MAESTRO's seven layers (``taxonomies.MAESTRO``).
_MAESTRO_FACETS: dict[str, tuple[Facet, ...]] = {
    "MAESTRO-L1": (
        _s("Settings that send model traffic to another endpoint, model calls with no output "
           "cap, pickle-based model files that import code-running callables, and code that "
           "loads models through pickle or with remote code."),
        _d("The model's own robustness and behaviour."),
    ),
    "MAESTRO-L2": (
        _s("A version pin for one vector store whose filter values widen a query, and vector "
           "stores a compose file runs with no authentication on a published port."),
        _s("RAG pipelines and data stores beyond those: no rule reads them yet.", gap=True),
        _d("Poisoned or leaked data in a running store."),
    ),
    "MAESTRO-L3": (
        _s("Agent harness settings and permissions, hooks, instruction and memory-bank files, "
           "tool handler code, prompt templates, guardrail configs, code that loads models, and "
           "version pins for agent frameworks, SDKs and servers."),
        _d("How a framework behaves at run time."),
    ),
    "MAESTRO-L4": (
        _s("How MCP servers are launched and reached: commands, URLs, environment blocks, "
           "authentication, transport and TLS settings, and secrets in deployment files; LLM "
           "gateway configs and deployments; and vector store deployments."),
        _d("The live infrastructure: open ports, network paths and running containers."),
    ),
    "MAESTRO-L5": (
        _s("Log forging, tokens written to logs, the deprecated logging capability, "
           "routines and skills that leave no audit record, and gateways, MCP server "
           "launches and Claude Code project settings that switch call logging or "
           "telemetry export off."),
        _d("Whether monitoring catches an attack in operation."),
    ),
    "MAESTRO-L6": (
        _s("Statutory duties AAK checks in files: EU AI Act transparency, Colorado "
           "automated-decision documentation, US state privacy and healthcare AI laws, and "
           "package licences."),
        _o("Governance, audits and compliance processes beyond what files record."),
    ),
    "MAESTRO-L7": (
        _s("What tools, server cards, skills and A2A agent cards present to the agent, and "
           "capability chains across them."),
        _d("Other agents' and marketplaces' behaviour at run time."),
    ),
}


#: The hand-written facets of every entry. Opt-in facets for rules are added by
#: `_build_boundaries`; only scope-widening modes are written here.
_WRITTEN: dict[str, tuple[Facet, ...]] = {
    "ASI01": (
        _s("Instructions planted where the agent reads them (instruction files, SKILL.md, "
           "tool descriptions, payloads checked into the repository), skills that send the "
           "agent to follow a remote document, and code that puts "
           "untrusted text into a prompt (PR and issue titles, unescaped prompt delimiters, "
           "sampling without a consent gate), memory-bank files an agent loads at the start of "
           "a task, and NeMo Guardrails configurations with no input or output rail."),
        _d("Injection that arrives while the agent runs, in fetched pages, documents, "
           "e-mail or tool responses."),
    ),
    "ASI02": (
        _s("Over-broad tool and permission grants, auto-approval and gates that fail "
           "open, tool descriptions written to steer the agent, tool handlers whose "
           "parameters reach files, URLs, SQL or code, A2A agents that post to webhook "
           "URLs a client registers, MCP clients that fetch or read a resource link's URI "
           "with no scheme check, and capability chains across skills and servers that "
           "no single component shows."),
        _d("Which tools an agent actually calls while it runs, and with which arguments."),
    ),
    "ASI03": (
        _s("Secrets in configs, code and CI; OAuth, token lifetime and audience settings; "
           "servers and agent cards with no authentication, or an A2A extended card "
           "with no scheme to require; results that depend on the caller marked publicly "
           "cacheable; client ID metadata documents and ID-JAG grants taken unchecked, and "
           "access decided on a client's self-reported name or an Mcp-Param header; "
           "permission settings and "
           "subagents that inherit every server; LLM gateway configs that write a key in the "
           "file, allow a weak master key or judge an allow-list by a client-written header; "
           "and vector stores run with no authentication on a published port."),
        _d("Token replay and session hijacking in live traffic, and whether a server "
           "enforces the authentication its agent card declares."),
    ),
    "ASI04": (
        _s("Version pins and lockfiles, launchers with no exact version, releases the "
           "bundled advisory and malicious-release feeds list, plugin and marketplace "
           "manifests, CI action pins, skill bundles, tool descriptions, pickle-based model "
           "files and models loaded with remote code."),
        _d("A package or server that misbehaves before any advisory or feed lists it."),
    ),
    "ASI05": (
        _s("Hook commands, server launch lines, IDE tasks that run when a folder opens, "
           "Python startup hooks, install scripts, tool parameters that reach eval, "
           "exec or deserialisation (data flow in Python, and in TypeScript, "
           "JavaScript, Java, Kotlin, C#, Go, Rust, Ruby and PHP with the taint extra; "
           "patterns there without it, except in Go, and in Swift), model files "
           "whose pickle imports a code-running callable, code that loads models "
           "through pickle or with remote code, MCP clients that write a server's "
           "icon into HTML, and LangChain prompt templates rendered as Jinja2 from text the "
           "code does not fix."),
        _d("Code the model writes and runs while the agent works."),
    ),
    "ASI06": (
        _s("Agent state shared without a lock, skills that share an undeclared writable "
           "path, version pins for memory, chat-history and document servers with "
           "published flaws, vector stores run with no authentication on a published port, "
           "and directives planted in Cline's and Kilo Code's memory-bank files (the "
           "instruction-file rules read them)."),
        _s("Memory other agents keep outside the project, such as Claude Code's auto memory: no "
           "rule reads it yet.", gap=True),
        _d("Poisoning that builds up in an agent's memory across sessions."),
    ),
    "ASI07": (
        _s("A2A agent cards and their signatures, clients that fetch a card without "
           "verifying it, push-notification configs, transport and token settings, "
           "cleartext and unverified TLS, "
           "missing Host and Origin checks, TLS or SSH settings that leave out "
           "post-quantum key exchange, and MCP sampling requests for every connected "
           "server's context."),
        _d("Tampering with or replaying messages in transit."),
    ),
    "ASI08": (
        _s("Missing output caps, quotas, size limits and delegation bounds, and version "
           "pins for servers with published denial-of-service flaws."),
        _d("The cascade itself, as a failure spreads between running agents."),
    ),
    "ASI09": (
        _s("Auto-approval and trust settings, tools labelled read-only that write, "
           "approval checks a command parser can get past, clients that start "
           "project servers or code before the trust prompt, MCP elicitation that asks "
           "for credentials in a form or puts them in a URL, and clients that open or "
           "fetch an elicitation URL before the user agrees."),
        _d("Consent fatigue, overreliance and persuasion of the person using the agent."),
    ),
    "ASI10": (
        _s("Routines with wider permissions than the interactive path or no audit trail, "
           "agent impersonation in A2A cards, tool schemas that let the model turn "
           "its own sandbox off, and gateways, MCP server launches and Claude Code "
           "project settings that switch call logging or telemetry export off."),
        _d("An agent acting outside its intended scope while it runs."),
    ),
    "MCP01:2025": (
        _s("Secrets in configs, server env blocks, code and CI logs, tokens in URL query "
           "strings, credentials a task keeps after it ends, credentials asked for through "
           "form-mode elicitation or put in an elicitation URL, icons fetched with the "
           "user's credentials, and version pins for servers that leak tokens."),
        _d("Tokens leaking in live responses or logs."),
    ),
    "MCP02:2025": (
        _s("Wildcard permission allows, missing deny rules, filesystem-root and browser "
           "access, over-broad server-card claims, and tool functions that reach many "
           "dangerous sinks."),
        _d("Scopes a server widens while it runs."),
    ),
    "MCP03:2025": (
        _s("Tool descriptions, annotations and schemas in configs, server cards and code: "
           "hidden characters, injection phrasing, encoded content, cross-tool "
           "references, near-duplicate names and schema references that fetch; and "
           "client code that writes a server's icons into HTML."),
        _d("Poisoned tool responses returned while the agent runs."),
    ),
    "MCP04:2025": (
        _s("Version pins and lockfiles, npx and uvx launches with no exact version, "
           "install scripts and startup hooks, releases the bundled advisory and "
           "malicious-release feeds list, and server attestation and provenance."),
        _d("Compromised behaviour that no advisory or feed lists yet."),
    ),
    "MCP05:2025": (
        _s("Shell expansion and relative paths in launch lines, configs fetched and then "
           "spawned, tool parameters that reach a shell, eval, SQL, files or outbound "
           "requests, and SSRF guards that can be bypassed."),
        _d("Whether a running server can actually be exploited; AAK does no fuzzing."),
    ),
    "MCP06:2025": (
        _s("Sampling with no consent gate, session files in the project whose tool calls "
           "splice a denied path or URL, and version pins for servers with "
           "indirect-injection flaws."),
        _d("Subversion through context the agent gathers while it runs."),
    ),
    "MCP07:2025": (
        _s("Remote servers with no authentication, OAuth and PKCE settings, token "
           "audience checks, authorization that skips handlers or trusts the caller's own "
           "arguments, authorization servers that fetch or use client ID metadata documents "
           "unchecked, ID-JAG grants accepted unverified, decisions on a peer's self-reported "
           "clientInfo or serverInfo or on an Mcp-Param header, and CORS and TLS settings."),
        _d("Whether a live endpoint enforces authentication."),
    ),
    "MCP08:2025": (
        _s("Tool parameters written to logs with control characters left in (log "
           "forging), one version pin, Docker's MCP Gateway run with its tool-call log "
           "switched off, and MCP server launches whose env switches OpenTelemetry "
           "export off."),
        _s("A server whose own code keeps no audit trail: no rule reads that yet.", gap=True),
        _d("Whether logging works in operation."),
    ),
    "MCP09:2025": (
        _s("Configs that name internal addresses, settings that start every server a "
           "project declares or set no allowlist, and clients that start workspace "
           "servers without approval."),
        Facet("opt-in", "Servers added in the user's own configs, which the repository "
              "does not show.", opt_in="--include-user-config"),
        _d("Finding unlisted servers on the network."),
    ),
    "MCP10:2025": (
        _s("Personal data in source and config, raw exception text sent to clients, the "
           "deprecated roots capability, task lifetime and authorization, results that "
           "depend on the caller marked publicly cacheable, resource links a client "
           "fetches unchecked, sampling requests for every server's context, and version "
           "pins for servers that leak across sessions or tenants."),
        _d("What context a client actually shares with a server while it runs."),
    ),
    "AST01": (
        _s("SKILL.md payloads: post-install commands, hidden characters, exfiltration "
           "primitives, names that hijack a trusted skill, and instructions hidden in "
           "HTML comments."),
        _d("What a skill's scripts do when they run."),
    ),
    "AST02": (
        _s("External resources a skill bundle pulls with nothing pinned, launcher runs "
           "with no exact version, and installs of packages the bundled malicious-release "
           "feed lists."),
        _d("A source that turns malicious before any feed lists it."),
    ),
    "AST03": (
        _s("Code or body text that does more than the skill's manifest declares "
           "(network calls, shell, file writes, credential reads), and the other direction: "
           "a SKILL.md `allowed-tools` that pre-approves a shell or write tool with no "
           "command or path pattern, or a write or network tool nothing in the bundle "
           "refers to."),
        _d("Whether a skill uses the tools it was granted while it runs."),
    ),
    "AST04": (
        _s("Frontmatter that executes when parsed, descriptions that hijack a trusted "
           "skill name, and injection triggers in frontmatter."),
    ),
    "AST05": (
        _s("A SKILL.md, or a markdown file of its bundle that it links, telling the agent "
           "to fetch a remote document and follow what it says. AAK-AST02-001 reports "
           "unpinned code and packages, not textual instructions."),
        _d("What those documents say when the agent fetches them."),
    ),
    "AST06": (
        _d("Whether a skill runs sandboxed is a property of the runtime that loads it, "
           "not of anything in the bundle."),
    ),
    "AST07": (
        _s("The pinning half: external resources a bundle pulls with nothing pinned."),
        _d("Whether a deployed copy drifted from its known-good version; that needs the "
           "deployed copy and a baseline, which a repository scan does not have."),
    ),
    "AST08": (
        _o("Whether a registry or marketplace scanned a skill; nothing in a bundle "
           "records it."),
    ),
    "AST09": (
        _o("Inventories, approval workflows and revocation; not a property of any file."),
    ),
    "AST10": (
        _s("Platform manifests in one bundle whose security metadata disagrees."),
    ),
    **_ATLAS_FACETS,
    **_LLM_FACETS,
    **_COSAI_FACETS,
    **_NIST_FACETS,
    **_MAESTRO_FACETS,
}


def rules_by_code() -> dict[str, list[str]]:
    """Every taxonomy id -> the sorted ids of the rules that reference it."""
    mapped: dict[str, list[str]] = defaultdict(list)
    for rid in sorted(RULES):
        for field in REFERENCE_FIELDS.values():
            for code in getattr(RULES[rid], field) or []:
                mapped[code].append(rid)
    return dict(mapped)


def _opt_in_facets(rule_ids: list[str]) -> tuple[Facet, ...]:
    """One opt-in facet per mode that a rule mapped here needs, naming those rules."""
    by_mode: dict[str, list[str]] = defaultdict(list)
    for rid in rule_ids:
        detection = RULE_DETECTION.get(rid)
        if detection is not None:
            by_mode[detection.opt_in].append(rid)
    return tuple(
        Facet("opt-in", _opt_in_text(mode, by_mode[mode]), opt_in=mode)
        for mode in OPT_IN_MODES
        if mode in by_mode
    )


def _opt_in_text(mode: str, rule_ids: list[str]) -> str:
    noun = "Rule" if len(rule_ids) == 1 else "Rules"
    return f"{OPT_IN_MODES[mode].does}. {noun}: {', '.join(rule_ids)}."


def _order(facet: Facet) -> tuple[int, int, int]:
    opt_in_rank = list(OPT_IN_MODES).index(facet.opt_in) if facet.opt_in in OPT_IN_MODES else 0
    return (MODES.index(facet.mode), int(facet.gap), opt_in_rank)


def _build_boundaries() -> dict[str, tuple[Facet, ...]]:
    mapped = rules_by_code()
    return {
        code: tuple(sorted(written + _opt_in_facets(mapped.get(code, [])), key=_order))
        for code, written in _WRITTEN.items()
    }


#: Every taxonomy id -> its facets, static first, then opt-in, dynamic, organisational.
BOUNDARIES: dict[str, tuple[Facet, ...]] = _build_boundaries()


def label(code: str) -> str:
    """One line for an entry: ``static; opt-in: --llm-scan, aak pin; dynamic: out of scope``."""
    parts: list[str] = []
    opt_ins = [f.opt_in for f in BOUNDARIES[code] if f.mode == "opt-in"]
    for facet in BOUNDARIES[code]:
        if facet.mode == "opt-in":
            part = f"opt-in: {', '.join(opt_ins)}"
        else:
            part = facet.label
        if part not in parts:
            parts.append(part)
    return "; ".join(parts)


def markdown_label(code: str) -> str:
    """``label(code)`` with each opt-in mode in backticks, for a Markdown table cell."""
    parts = []
    for part in label(code).split("; "):
        if part.startswith("opt-in: "):
            modes = part[len("opt-in: "):].split(", ")
            part = "opt-in: " + ", ".join(f"`{m}`" for m in modes)
        parts.append(part)
    return "; ".join(parts)


def short_label(code: str) -> str:
    """The modes of an entry only (``static, gap, opt-in, dynamic``), for the README,
    whose word budget has no room for each opt-in mode's name; the pages carry those."""
    names: list[str] = []
    for facet in BOUNDARIES[code]:
        name = "gap" if facet.gap else facet.mode
        if name not in names:
            names.append(name)
    return ", ".join(names)


def facet_dicts(code: str) -> list[dict[str, object]]:
    """The facets of an entry as JSON-ready dicts: mode, text, opt_in, gap."""
    return [asdict(facet) for facet in BOUNDARIES[code]]


def markdown_facets(code: str, title: str) -> list[str]:
    """A heading and one bullet per facet, for the "Detection labels" section of a page."""
    lines = [f"### {code}: {title}", ""]
    for facet in BOUNDARIES[code]:
        name = f"opt-in: `{facet.opt_in}`" if facet.mode == "opt-in" else facet.label
        lines.append(f"- **{name}**: {facet.text}")
    return lines + [""]


@dataclass(frozen=True)
class OutOfScope:
    """One row of the register: considered, recorded, not built."""

    kind: str  # a key of OUT_OF_SCOPE_KINDS
    item: str
    why: str
    instead: str
    revisit: str = ""


#: Why a register row is not built, as the page's section headings.
OUT_OF_SCOPE_KINDS: dict[str, str] = {
    "runtime": "A scan of files cannot judge it",
    "stance": "It would change how AAK works",
    "waiting": "Waiting on demand or on someone else",
}

OUT_OF_SCOPE: tuple[OutOfScope, ...] = (
    OutOfScope(
        "runtime",
        "Tool responses and fetched content that carry an injection while the agent runs "
        "(indirect prompt injection)",
        "The payload arrives at run time, after any scan of files.",
        "`aak proxy` logs MCP traffic for review; `--sessions` reads transcripts, though "
        "only for tool-call arguments spliced across a session.",
        "Never as static rules.",
    ),
    OutOfScope(
        "runtime",
        "Memory and thread poisoning across sessions (the run-time half of ASI06)",
        "State builds up while agents run. Memory files themselves stay in scope.",
        "Rules for shared agent state and undeclared writable paths; the instruction-file "
        "rules read Cline's and Kilo Code's memory-bank files.",
    ),
    OutOfScope(
        "runtime",
        "Cascading failures, rogue agents and emergent multi-agent behaviour (ASI08, ASI10)",
        "These are behaviours of running agents; a scan sees only the missing quota, "
        "scope or audit trail.",
        "Rules for missing limits, delegation bounds and audit trails.",
    ),
    OutOfScope(
        "runtime",
        "Consent fatigue, overreliance and URL-elicitation phishing in practice (ASI09)",
        "They are about the interface and the person using it.",
        "Rules for auto-approval and trust settings, and for client code that opens or "
        "fetches an elicitation URL before the user agrees.",
    ),
    OutOfScope(
        "runtime",
        "Whether a remote server actually enforces authentication, TLS and rate limits",
        "It needs a live endpoint.",
        "`--probe-tls` (the key exchange only), `AAK_FETCH_SERVER_CARD_URL` (one "
        "server card) and `aak scan --live`, which lists a remote server's tools but sends "
        "no credential and does not test authentication or rate limits.",
    ),
    OutOfScope(
        "runtime",
        "Network scanning for shadow MCP servers (the network half of MCP09)",
        "It is network discovery, not file analysis.",
        "Config rules, `--include-user-config`, `aak discover` (every client's user and "
        "machine-wide configs) and `aak scan --machine`, which scans them; MDM scripts and "
        "an osquery pack run them across a fleet, and `aak inventory merge` joins the results.",
        "Device-management vendors ask for it.",
    ),
    OutOfScope(
        "runtime",
        "Exfiltration or data destruction in practice, denial-of-wallet volume, live "
        "man-in-the-middle and session hijacking",
        "They depend on what the model chooses at run time or on live traffic.",
        "The composition and toxic-flow rules give a static upper bound; transport and "
        "limit rules cover the settings.",
    ),
    OutOfScope(
        "runtime",
        "Model jailbreaks, training-data poisoning, model extraction and misinformation "
        "(the data half of OWASP LLM04, and LLM09)",
        "They are model behaviour, not agent configuration.",
        "Nothing for model behaviour. Code committed inside a pickle-based model file is a "
        "property of a file, and AAK-MODEL-PICKLE-001 reads it.",
    ),
    OutOfScope(
        "runtime",
        "Skill isolation, registry scanning as a product, and organisational governance "
        "(AST06, AST08, AST09)",
        "Runtime or organisational, as the Agentic Skills coverage page records.",
        "The MCP Security Index keeps grading public servers.",
    ),
    OutOfScope(
        "runtime",
        "Whether an authorization server sends `iss` and advertises "
        "`authorization_response_iss_parameter_supported` (MCP 2026-07-28, SEP-2468)",
        "It is the authorization server's answer at run time, most often from a hosted identity "
        "provider whose configuration is not in the repository.",
        "AAK-OAUTH-006, AAK-OAUTH-009 and AAK-OAUTH-010 read the client's half of the check.",
    ),
    OutOfScope(
        "runtime",
        "Whether Gemini CLI sends a configured `oauth.clientSecret` only to the issuer it was "
        "meant for (MCP 2026-07-28, SEP-2352)",
        "Gemini CLI's documentation does not say whether the secret is bound to the issuer it "
        "discovers, and the client decides that at run time.",
        "The MCP SDK pins AAK-MCP-TSSDK-CVE-2026-104850-001 and AAK-MCP-SDK-CVE-2026-115563-001 "
        "report the SDK releases that did not bind credentials.",
        "Gemini CLI documents the binding, or a release is shown to lack it.",
    ),
    OutOfScope(
        "runtime",
        "Whether a client's own credential store keeps the issuer beside each saved OAuth "
        "token and checks it before the token is used again (a custom `TokenStorage` or "
        "`OAuthClientProvider`)",
        "The fixed MCP SDK releases record the issuer and drop credentials saved for another "
        "one when they load them, at run time. A custom store keys its entries in code that "
        "seldom names the issuer, and Claude Code keeps the OAuth client secret out of "
        "`.mcp.json`, so a config shows a client id and nothing about how tokens are kept.",
        "AAK-MCP-TSSDK-CVE-2026-104850-001 and AAK-MCP-SDK-CVE-2026-115563-001 report the "
        "SDK releases that did not bind credentials to their issuer.",
        "A precise shape is found: a custom store that drops the issuer the SDK hands it.",
    ),
    OutOfScope(
        "runtime",
        "Shared caches that key a `cacheScope: \"private\"` result without the caller "
        "(MCP 2026-07-28, SEP-2549)",
        "The key is built in a cache or gateway that is set up per deployment and seldom names "
        "MCP, so a rule reading it would mostly see unrelated caches.",
        "AAK-MCP-CACHE-SCOPE-001 reports server code that marks a result depending on the "
        "caller as publicly cacheable.",
    ),
    OutOfScope(
        "runtime",
        "State handles that replace protocol sessions: their entropy and whether each call "
        "checks the caller (MCP 2026-07-28, SEP-2567)",
        "The specification calls its advice on handles guidance, not a requirement, whether a "
        "handle is checked against its caller is decided in the server's logic, and a tool "
        "that returns a random id for any other reason has the same shape in source.",
        "AAK-MCP-STATELESS-001 and AAK-MCP-STATELESS-003 report code that still relies on the "
        "removed session.",
        "A precise shape is found: a handle minted and looked up by tools of one server.",
    ),
    OutOfScope(
        "stance",
        "A hosted dashboard or fleet console",
        "AAK runs offline and keeps results on the machine that ran it; a hosted service "
        "would change that, and it is a different product.",
        "Reports written locally (JSON, SARIF, PDF, HTML, CSV, JUnit and GitLab SAST), the "
        "versioned `discover-v1` inventory that `aak discover --format json` writes, and "
        "`aak inventory merge`, which joins inventories from many machines into one CSV, "
        "HTML or JSON table.",
        "Not planned.",
    ),
    OutOfScope(
        "stance",
        "A runtime gateway or proxy that blocks traffic",
        "That is a separate product category, and gateways that enforce policy already "
        "exist.",
        "`aak proxy` logs and inspects MCP traffic; it does not enforce. Pins and "
        "allow-lists could later be exported as gateway policy.",
        "A gateway vendor asks to consume AAK policy.",
    ),
    OutOfScope(
        "stance",
        "Dynamic testing, red teaming and fuzzing",
        "A scan runs no code from the project, and red-team tools already cover this.",
        "`aak scan --live` lists a server's tools, prompts and resources after you consent "
        "to each server it starts, and never calls a tool.",
        "Never as a core mode.",
    ),
    OutOfScope(
        "stance",
        "A hosted OAuth MCP server",
        "It would end offline operation and add an attack surface.",
        "`aak mcp serve`: AAK as a local MCP server over stdio, on your own machine, with "
        "no network use.",
    ),
    OutOfScope(
        "stance",
        "Instruction files that AAK writes into a project and an agent loads on every turn",
        "They cost context on every turn and are an injection surface themselves.",
        "`aak integrate` adds a one-sentence pointer to an instruction file only when you "
        "pass `--with instructions`.",
    ),
    OutOfScope(
        "stance",
        "`application_type` missing from a Dynamic Client Registration request (MCP 2026-07-28, "
        "SEP-837)",
        "It prevents OpenID Connect redirect-URI conflicts, an interoperability matter rather "
        "than a security one, and AAK reports security findings, not conformance.",
        "AAK-MCP-DEPRECATED-005 reports registration used with no Client ID Metadata Document, "
        "the replacement the same revision names.",
    ),
    OutOfScope(
        "waiting",
        "A check in Claude Code's InstructionsLoaded hook",
        "Claude Code ignores that hook's exit code, so a check there cannot stop an "
        "instruction file from loading.",
        "`aak scan` reads instruction files, and the config-gate hooks' session-start "
        "check reports their findings when a session opens.",
        "Claude Code lets that hook block.",
    ),
    OutOfScope(
        "waiting",
        "AAK publishing its own A2A agent card or endpoint",
        "There is no sign of demand; scanning other agents' cards stays in scope.",
        "A2A rules for cards and their signatures, extended cards, push notifications, "
        "transport and tokens.",
        "An orchestrator asks for A2A-callable security agents.",
    ),
    OutOfScope(
        "waiting",
        "Agent commerce protocols (AP2, UCP, ACP), AG-UI, OpenAI Apps SDK widget rules "
        "and voice agents",
        "Repositories rarely commit them, and most of their risk is at run time.",
        "MCP rules still apply to their servers.",
        "Repositories start committing mandates, profiles or widget CSPs.",
    ),
    OutOfScope(
        "waiting",
        "CSAF VEX and the SPDX 3.0 AI profile",
        "There is no sign that buyers ask a static scanner for them.",
        "OpenVEX (`aak vex`) and CycloneDX (`aak sbom`).",
        "A buyer asks (SPDX 3.0 first).",
    ),
    OutOfScope(
        "waiting",
        "Reproducible builds, long-term-support branches and foundation membership",
        "They are rare for Python tools, and the last two need more than one maintainer.",
        "Each release's rule bundle and SBOMs are signed with Sigstore, the wheel, the sdist "
        "and the image carry SLSA v1 Build L3 provenance (`docs/verify.md`), and "
        "`docs/trust/versioning.md` says what an upgrade can change.",
        "A second maintainer joins.",
    ),
    OutOfScope(
        "waiting",
        "A JetBrains-specific plugin, and plugins for Windsurf, Cline or Roo Code",
        "Agents that speak ACP bring skills and MCP into JetBrains IDEs, and no plugin "
        "program was found for the others.",
        "AAK keeps reading these clients' files, and its local MCP server (`aak mcp serve`) "
        "works in any of them that loads MCP servers.",
        "A plugin program appears.",
    ),
    OutOfScope(
        "waiting",
        "Native EDR plugins, apt and yum repositories, CodeClimate and SonarQube formats",
        "Niche for this audience.",
        "JSON, SARIF, JUnit, GitLab SAST, CSV and HTML output; standalone binaries for "
        "Linux, macOS and Windows on each GitHub release, also published to a Homebrew tap "
        "and a Scoop bucket and listed in aqua's registry, none of the three verified by an "
        "install yet; MDM scripts and an osquery pack for fleet inventory. Planned: a winget "
        "package, whose first version is in Microsoft's review.",
        "Demand appears.",
    ),
    OutOfScope(
        "waiting",
        "Registry submission hooks or a GitHub App",
        "Speculative until the MCP Registry offers a check API.",
        "The MCP config, transport and tool-description rules read a publisher's MCP "
        "Registry `server.json`, so a server can be checked before it is submitted.",
        "The registry publishes a hook.",
    ),
    OutOfScope(
        "waiting",
        "Tool-schema validators that treat an unresolved external `$ref` as permissive, and "
        "Ajv `loadSchema` resolvers (MCP 2026-07-28, SEP-2106)",
        "The first is a SHOULD on how a validator library fails, inside code AAK does not read; "
        "how often MCP clients resolve server schemas through Ajv's `loadSchema` has not been "
        "measured.",
        "AAK-MCP-SCHEMA-001 reports a network `$ref` in a tool schema, and "
        "AAK-MCP-TOOL-SCHEMA-REF-FETCH-001 a Python or json-schema-ref-parser client that "
        "fetches one.",
        "An MCP client is found resolving server schemas through `loadSchema`.",
    ),
    OutOfScope(
        "waiting",
        "NIST COSAIS agent overlays",
        "Not published yet.",
        "A watch item.",
        "Publication.",
    ),
    OutOfScope(
        "waiting",
        "A mapping to the proposed 2027 SOC 2 criteria",
        "They are proposed, not final, and a mapping to a draft would have to be redone, "
        "with any audit evidence filed under it.",
        "The `soc2` framework maps the Trust Services Criteria in use today (CC6, CC7 and CC8).",
        "The final criteria are published.",
    ),
    OutOfScope(
        "waiting",
        "The same credential value, or the same credential variable, given to two or more "
        "servers in one MCP config",
        "A file decides it, but a rule would report configs that the MCP Security Index grades "
        "and the State of MCP report counts, and what the Index shows does not change until "
        "its owner decides (kb/decisions/2026-12-19-index-output-unchanged.md).",
        "AAK-MCP-003 and AAK-SECRET-007 report each literal secret in a server's `env` block, "
        "and AAK-MCP-003 one in its arguments or headers, however many servers repeat it.",
        "Waiting on the Index decision (R4): revisit once the owner has decided what the Index "
        "may show (kb/decisions/2026-12-20-reused-credential-rule-waits-on-index.md).",
    ),
)


def boundaries_json() -> dict[str, list[dict[str, object]]]:
    """Every taxonomy id -> its facet dicts, for `docs/coverage.json`."""
    return {code: facet_dicts(code) for code in sorted(BOUNDARIES)}


__all__ = [
    "BOUNDARIES",
    "Facet",
    "MODES",
    "MODE_MEANINGS",
    "NOT_A_TAXONOMY",
    "OPT_IN_MODES",
    "OUT_OF_SCOPE",
    "OUT_OF_SCOPE_KINDS",
    "OptInMode",
    "OutOfScope",
    "REFERENCE_FIELDS",
    "RULE_DETECTION",
    "RULE_MODES",
    "RuleDetection",
    "TAXONOMIES",
    "boundaries_json",
    "facet_dicts",
    "label",
    "markdown_facets",
    "markdown_label",
    "rule_mode",
    "rule_mode_note",
    "rules_by_code",
    "short_label",
]
