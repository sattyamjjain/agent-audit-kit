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
  ``AAK-LLM-001``/``-002`` (``--llm-scan``), ``AAK-PQC-PROBE-001``
  (``--probe-tls``), ``AAK-RUGPULL-001`` to ``-003`` (``aak pin``),
  ``AAK-AGENT-COMPOSE-002`` (``--sessions``), ``AAK-MCP-CARD-001`` to ``-004``
  (the ``AAK_FETCH_SERVER_CARD_URL`` environment variable), the keys
  ``--verify-secrets`` checks, and the rules that read a feed ``aak update``
  refreshes. Every other rule is ``static``. ``rule_mode`` is what the rule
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
facets. A new taxonomy (MITRE ATLAS, OWASP LLM Top 10) adds its table to
``TAXONOMIES``, its rule field to ``REFERENCE_FIELDS`` and a ``_WRITTEN`` row
per id; the test fails on a ``*_references`` field of ``RuleDefinition`` that is
neither a taxonomy here nor listed as not one.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass

from agent_audit_kit.output.owasp_report import OWASP_AGENTIC, OWASP_AST, OWASP_MCP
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

RULE_DETECTION: dict[str, RuleDetection] = {
    "AAK-LLM-001": _LLM,
    "AAK-LLM-002": _LLM,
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
}

#: The `RuleDefinition` field each taxonomy reads its rules from.
REFERENCE_FIELDS: dict[str, str] = {
    "owasp_agentic": "owasp_agentic_references",
    "owasp_mcp": "owasp_mcp_references",
    "owasp_ast": "owasp_ast_references",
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


#: The hand-written facets of every entry. Opt-in facets for rules are added by
#: `_build_boundaries`; only scope-widening modes are written here.
_WRITTEN: dict[str, tuple[Facet, ...]] = {
    "ASI01": (
        _s("Instructions planted where the agent reads them (instruction files, SKILL.md, "
           "tool descriptions, payloads checked into the repository) and code that puts "
           "untrusted text into a prompt (PR and issue titles, unescaped prompt delimiters, "
           "sampling without a consent gate)."),
        _d("Injection that arrives while the agent runs, in fetched pages, documents, "
           "e-mail or tool responses."),
    ),
    "ASI02": (
        _s("Over-broad tool and permission grants, auto-approval and gates that fail "
           "open, tool descriptions written to steer the agent, tool handlers whose "
           "parameters reach files, URLs, SQL or code, A2A agents that post to webhook "
           "URLs a client registers, and capability chains across skills and servers that "
           "no single component shows."),
        _d("Which tools an agent actually calls while it runs, and with which arguments."),
    ),
    "ASI03": (
        _s("Secrets in configs, code and CI; OAuth, token lifetime and audience settings; "
           "servers and agent cards with no authentication, or an A2A extended card "
           "with no scheme to require; permission settings and "
           "subagents that inherit every server."),
        _d("Token replay and session hijacking in live traffic, and whether a server "
           "enforces the authentication its agent card declares."),
    ),
    "ASI04": (
        _s("Version pins and lockfiles, launchers with no exact version, releases the "
           "bundled advisory and malicious-release feeds list, plugin and marketplace "
           "manifests, CI action pins, skill bundles and tool descriptions."),
        _d("A package or server that misbehaves before any advisory or feed lists it."),
    ),
    "ASI05": (
        _s("Hook commands, server launch lines, IDE tasks that run when a folder opens, "
           "Python startup hooks, install scripts, and tool parameters that reach eval, "
           "exec or deserialisation (data flow in Python, patterns in TypeScript and "
           "JavaScript)."),
        _d("Code the model writes and runs while the agent works."),
    ),
    "ASI06": (
        _s("Agent state shared without a lock, skills that share an undeclared writable "
           "path, and version pins for memory, chat-history and document servers with "
           "published flaws."),
        _s("Memory files an agent writes and reads back: no rule reads them yet.", gap=True),
        _d("Poisoning that builds up in an agent's memory across sessions."),
    ),
    "ASI07": (
        _s("A2A agent cards and their signatures, clients that fetch a card without "
           "verifying it, push-notification configs, transport and token settings, "
           "cleartext and unverified TLS, "
           "missing Host and Origin checks, and TLS or SSH settings that leave out "
           "post-quantum key exchange."),
        _d("Tampering with or replaying messages in transit."),
    ),
    "ASI08": (
        _s("Missing output caps, quotas, size limits and delegation bounds, and version "
           "pins for servers with published denial-of-service flaws."),
        _d("The cascade itself, as a failure spreads between running agents."),
    ),
    "ASI09": (
        _s("Auto-approval and trust settings, tools labelled read-only that write, "
           "approval checks a command parser can get past, and clients that start "
           "project servers or code before the trust prompt."),
        _d("Consent fatigue, overreliance and persuasion of the person using the agent."),
    ),
    "ASI10": (
        _s("Routines with wider permissions than the interactive path or no audit trail, "
           "agent impersonation in A2A cards, and tool schemas that let the model turn "
           "its own sandbox off."),
        _d("An agent acting outside its intended scope while it runs."),
    ),
    "MCP01:2025": (
        _s("Secrets in configs, server env blocks, code and CI logs, tokens in URL query "
           "strings, credentials a task keeps after it ends, and version pins for servers "
           "that leak tokens."),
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
           "references, near-duplicate names and schema references that fetch."),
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
           "arguments, and CORS and TLS settings."),
        _d("Whether a live endpoint enforces authentication."),
    ),
    "MCP08:2025": (
        _s("Tool parameters written to logs with control characters left in (log "
           "forging), and one version pin."),
        _s("An MCP server with no audit trail: no rule detects it yet.", gap=True),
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
           "deprecated roots capability, task lifetime and authorization, and version "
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
           "(network calls, shell, file writes, credential reads)."),
        _s("A declared grant wider than the skill needs, such as broad allowed-tools: "
           "no rule judges it yet.", gap=True),
    ),
    "AST04": (
        _s("Frontmatter that executes when parsed, descriptions that hijack a trusted "
           "skill name, and injection triggers in frontmatter."),
    ),
    "AST05": (
        _s("The external documents a skill tells the agent to load: no rule reads those "
           "instructions yet. AAK-AST02-001 reports unpinned code and packages, not "
           "textual instructions.", gap=True),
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
        "Rules for shared agent state and undeclared writable paths. Planned: rules "
        "that read memory files.",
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
        "Rules for auto-approval and trust settings. Planned: a rule for code that opens "
        "elicitation URLs on its own.",
    ),
    OutOfScope(
        "runtime",
        "Whether a remote server actually enforces authentication, TLS and rate limits",
        "It needs a live endpoint.",
        "`--probe-tls` (the key exchange only) and `AAK_FETCH_SERVER_CARD_URL` (one "
        "server card). Planned: `aak scan --live`, which lists a server's tools.",
    ),
    OutOfScope(
        "runtime",
        "Network scanning for shadow MCP servers (the network half of MCP09)",
        "It is network discovery, not file analysis.",
        "Config rules, `--include-user-config` and `aak discover` for the user's own "
        "configs. Planned: machine-wide discovery.",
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
        "(OWASP LLM04, LLM09)",
        "They are model behaviour, not agent configuration.",
        "Nothing; out of scope by design.",
    ),
    OutOfScope(
        "runtime",
        "Skill isolation, registry scanning as a product, and organisational governance "
        "(AST06, AST08, AST09)",
        "Runtime or organisational, as the Agentic Skills coverage page records.",
        "The MCP Security Index keeps grading public servers.",
    ),
    OutOfScope(
        "stance",
        "A hosted dashboard or fleet console",
        "AAK runs offline and keeps results on the machine that ran it; a hosted service "
        "would change that, and it is a different product.",
        "Reports written locally (JSON, SARIF, PDF) and `aak discover --format json`. "
        "Planned: an HTML report, a versioned inventory format and a command that merges "
        "inventories from many machines.",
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
        "Planned: `aak scan --live` lists a server's tools after you consent to each "
        "server it starts, and never calls a tool.",
        "Never as a core mode.",
    ),
    OutOfScope(
        "stance",
        "A hosted OAuth MCP server",
        "It would end offline operation and add an attack surface.",
        "Planned: AAK as a local MCP server over stdio, on your own machine.",
    ),
    OutOfScope(
        "stance",
        "Instruction files that AAK writes into a project and an agent loads on every turn",
        "They cost context on every turn and are an injection surface themselves.",
        "Planned: short pointers that AAK adds to an instruction file only when you ask.",
    ),
    OutOfScope(
        "waiting",
        "A check in Claude Code's InstructionsLoaded hook",
        "Claude Code ignores that hook's exit code, so a check there cannot stop an "
        "instruction file from loading.",
        "`aak scan` reads instruction files. Planned: a check at session start in the "
        "config-gate hooks.",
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
        "Each release's rule bundle and SBOMs are signed with Sigstore. Planned: a "
        "versioning policy and SLSA level 3 provenance.",
        "A second maintainer joins.",
    ),
    OutOfScope(
        "waiting",
        "A JetBrains-specific plugin, and plugins for Windsurf, Cline or Roo Code",
        "Agents that speak ACP bring skills and MCP into JetBrains IDEs, and no plugin "
        "program was found for the others.",
        "AAK keeps reading these clients' files. Planned: an MCP server and agent skills "
        "any of them can load.",
        "A plugin program appears.",
    ),
    OutOfScope(
        "waiting",
        "Native EDR plugins, apt and yum repositories, CodeClimate and SonarQube formats",
        "Niche for this audience.",
        "JSON and SARIF output. Planned: standalone binaries and Homebrew.",
        "Demand appears.",
    ),
    OutOfScope(
        "waiting",
        "Registry submission hooks or a GitHub App",
        "Speculative until the MCP Registry offers a check API.",
        "Planned: rules for the registry's `server.json`.",
        "The registry publishes a hook.",
    ),
    OutOfScope(
        "waiting",
        "NIST COSAIS agent overlays",
        "Not published yet.",
        "A watch item.",
        "Publication.",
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
