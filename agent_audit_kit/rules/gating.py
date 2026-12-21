"""Rules that report at their severity but do not fail a build yet.

The 2026-09-25 post "My Precision Badge Was Right About the Wrong Files"
promised a benign slice for instruction files (``CLAUDE.md``, ``AGENTS.md`` and
the like), built and published like the MCP one, before any rule that reads them
is allowed to fail a build at HIGH. The slice exists
(``benchmarks/false_positive/instruction_files/``) but is not adjudicated, so
``benchmarks/false_positive/RESULTS.md`` says "There is no number for
instruction files". The rules held here read those files at HIGH or above.
From v0.6.8, the release the post went out with, to v0.6.36 three of them
failed ``--ci``, the GitHub Action (``fail-on: high``) and the pre-commit hook
(which runs ``--ci``): AAK-AGENT-001 (CRITICAL), AAK-AGENT-003 and
AAK-AGENT-006 (both HIGH). AAK-AGENT-TRUST-012 (HIGH), which reads `CLAUDE.md`,
`AGENTS.md` and `.claude/commands/` for a bypass launch, joined the set in the
release that added it, so it has never failed a build. AAK-PERM-ASK-BYPASS-001
(HIGH) also reads `CLAUDE.md`, `AGENTS.md` and `README.md`, for a launch that
leaves bypass mode available beside a `permissions.ask` list, and is not held:
it failed builds as AAK-HOOK-FAILOPEN-001's ask arm before it had an id of its
own, and holding it would change what those builds do. AAK-AST05-001 (MEDIUM)
reads `SKILL.md` and the markdown files it links for a fetch-and-follow
directive, with AAK-AGENT-006's matcher; no slice of skill files has measured
it, so it joined the set in the release that added it and fails no
`--fail-on medium` build until one does. AAK-AST03-001 (MEDIUM) and
AAK-AST03-002 (LOW) read the same files for what `allowed-tools` pre-approves
and whether the bundle refers to it, and joined the set the same way: a bare
`Bash` grant is common in public skills, and no slice says how often the
finding is one a maintainer would act on. AAK-POISON-007 (MEDIUM) reads a
server's `instructions`, prose written for the model as an instruction file is,
with the AAK-POISON phrase patterns; it joined the set in the release that added
it, since no slice has measured those patterns on instructions. AAK-POISON-008
(HIGH) reads the same instructions, and tool descriptions and MCP server source,
for a request to send back the host's identity; it joined the set the same way.
AAK-CUSTOMER-AI-001 (LOW) and AAK-CUSTOMER-AI-002 (MEDIUM) read the persona,
system-prompt and agent-card files AAK-AIACT50-001 reads, for an AI disclosure
with no limitation beside it and with no way to reach a person; no slice of
those files has a number for them, so they joined the set in the release that
added them and fail no `--fail-on low` or `--fail-on medium` build until one does.

Their severities are unchanged, so scores, SARIF levels and existing
code-scanning alerts are unchanged too. Only the gates change: ``scan
--fail-on`` (and ``--ci``, which sets it) and ``aak diff --fail-on-new`` skip
these findings and list them under "Reported, not gating", so a passing build
says why it passed.

Exit criterion: an instruction-file section with a number in RESULTS.md.
Publish it and empty this set in the same change. ``tests/test_gating.py``
fails while the two disagree, and also when a HIGH or CRITICAL rule in
``scanners/agent_config.py`` is missing from the set, so a new instruction-file
rule cannot start failing builds unmeasured.

A set here rather than a ``RuleDefinition`` field: the state is temporary and
covers few rules. A field would add a key to every entry in ``rules.json`` and
every generated surface for a condition meant to disappear, and lifting it would
touch each definition instead of one line.

A second reason holds rules since the Java, Kotlin and C# data-flow arms: a rule
for a language new to data flow (AAK-TAINT-JVM-*, AAK-TAINT-CSHARP-*,
AAK-TAINT-GO-*, AAK-TAINT-RUBY-*, AAK-TAINT-PHP-*, and AAK-TAINT-SWIFT-*, whose
only arm is a pattern one) reports
but does not gate until ``benchmarks/taint_polyglot/RESULTS.md`` publishes its
precision from 30 or more adjudicated findings with a Wilson lower bound of at
least 60%, and leaves ``HELD`` in the change that publishes it.
``tests/test_gating.py`` couples each reason's rules to its page.

A third holds AAK-SETTINGS-HELPER-002 (CRITICAL), which judges the commands a
settings file makes an agent client run (``apiKeyHelper``, ``statusLine``,
Codex's ``notify``). ``benchmarks/settings_helpers/RESULTS.md`` now publishes its
number under the pre-registered rule written there, from AI-rated verdicts: 0
of 1, below the rule's 80% bar, so it stays held until the test that misfired
is narrowed and the same sample re-measured (item 3 of that rule).

A fourth holds a config rule that the real-configs precision study
(``benchmarks/neutral/real_configs/RESULTS.md``: AI-rated verdicts on HIGH and
CRITICAL findings from MCP configs in public repositories, drawn after the rules
were frozen) measured below its pre-registered bar: 10 or more judged rows and a
point precision under 80%. Item 8 of that study's plan moves such a rule here in
a change made after the result merged, until it is fixed and the same sample
re-measured with before and after counts. AAK-MCP-003 (HIGH) is the one: 13 of
31, twelve of its 17 false positives `AWS_REGION` and `AWS_PROFILE` values its
`AWS_` name test took for secrets. It was narrowed (no `AWS_` name test, no whole
`%VAR%` value, no path under a `_PATH`, `_FILE` or `_DIR` name) and the same
sample re-measured at 13 of 15 (``remeasure.json`` beside the page), a figure
tuned on the rated sample, not held out. A rule leaves this set only on a
measurement of the fix on a sample it was not tuned on, so it stays held. Its
findings still report. A held rule's finding stands down only held findings
(``engine._Cover``), so AAK-SECRET-007 (MEDIUM) reports, and gates, on each env
literal AAK-MCP-003 reports where it reads that file.

``MEASURING`` is a different hold, kept beside these: it lowers severity rather
than skipping a gate. AAK-AGENT-001 to -006 read scoped rule, command and agent
files (``.cursor/rules/*.mdc``, ``.github/instructions/``, ``.claude/commands/``,
``GEMINI.md``, prompt hooks and the rest of the ``scoped-instructions`` rows of
``surfaces.CLIENTS``) and report there at INFO until
``benchmarks/false_positive/instruction_files/RESULTS.md`` publishes each rule's
precision on them. A rule leaves its family's set in the change that publishes
its number; ``tests/test_gating.py`` holds the set and the page together.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Hold:
    """Why a rule reports but does not gate, and where its number will be."""

    reason: str
    results_page: str


INSTRUCTION_FILES = Hold(
    "instruction-file rules whose precision is not published yet",
    "benchmarks/false_positive/RESULTS.md",
)
UNMEASURED_CODE_FLOW = Hold(
    "code-flow rules for a language new to data flow, whose precision is not published yet",
    "benchmarks/taint_polyglot/RESULTS.md",
)

BELOW_BAR_ON_REAL_CONFIGS = Hold(
    "config rules below the 80% precision bar on real MCP configs (AI-rated verdicts), held until a fix "
    "is measured on a sample it was not tuned on",
    "benchmarks/neutral/real_configs/RESULTS.md",
)

SETTINGS_BELOW_BAR = Hold(
    "settings-helper rules below their precision bar, held until narrowed and re-measured",
    "benchmarks/settings_helpers/RESULTS.md",
)

HELD: dict[str, Hold] = {
    "AAK-AGENT-001": INSTRUCTION_FILES,
    "AAK-AGENT-003": INSTRUCTION_FILES,
    "AAK-AGENT-006": INSTRUCTION_FILES,
    "AAK-AGENT-REPO-SCRIPT-001": INSTRUCTION_FILES,
    "AAK-AGENT-TRUST-012": INSTRUCTION_FILES,
    "AAK-AST03-001": INSTRUCTION_FILES,
    "AAK-AST03-002": INSTRUCTION_FILES,
    "AAK-AST05-001": INSTRUCTION_FILES,
    "AAK-CUSTOMER-AI-001": INSTRUCTION_FILES,
    "AAK-CUSTOMER-AI-002": INSTRUCTION_FILES,
    "AAK-POISON-007": INSTRUCTION_FILES,
    "AAK-POISON-008": INSTRUCTION_FILES,
    "AAK-TAINT-JVM-001": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-JVM-003": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-JVM-004": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-JVM-005": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-JVM-006": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-CSHARP-001": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-CSHARP-003": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-CSHARP-004": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-CSHARP-005": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-CSHARP-006": UNMEASURED_CODE_FLOW,
    "AAK-SETTINGS-HELPER-002": SETTINGS_BELOW_BAR,
    "AAK-MCP-003": BELOW_BAR_ON_REAL_CONFIGS,
    "AAK-TAINT-GO-001": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-GO-003": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-GO-004": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-GO-005": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-RUBY-001": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-RUBY-002": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-RUBY-003": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-RUBY-004": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-RUBY-005": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-PHP-001": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-PHP-002": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-PHP-003": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-PHP-004": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-PHP-005": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-SWIFT-001": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-SWIFT-002": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-SWIFT-003": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-SWIFT-004": UNMEASURED_CODE_FLOW,
    "AAK-TAINT-SWIFT-005": UNMEASURED_CODE_FLOW,
}

NOT_GATING: frozenset[str] = frozenset(HELD)

#: The instruction-file rules alone: an `aak-ignore` comment cannot silence them.
INSTRUCTION_FILE_HELD: frozenset[str] = frozenset(
    rule_id for rule_id, hold in HELD.items() if hold is INSTRUCTION_FILES
)

#: Printed with the findings a gate skips, so the log says why they did not count.
NOT_GATING_REASON = (
    f"{INSTRUCTION_FILES.reason} ({INSTRUCTION_FILES.results_page})"
)


#: Where the scoped-instruction precision will be published.
SCOPED_RESULTS_PAGE = "benchmarks/false_positive/instruction_files/RESULTS.md"

#: Instruction-file families whose AAK-AGENT-* findings report at INFO until
#: `SCOPED_RESULTS_PAGE` states their precision (`surfaces.Surface.family`).
MEASURING: dict[str, frozenset[str]] = {
    "scoped-instructions": frozenset({
        "AAK-AGENT-001", "AAK-AGENT-002", "AAK-AGENT-003", "AAK-AGENT-004", "AAK-AGENT-005", "AAK-AGENT-006",
    }),
}


def reports_at_info(family: str, rule_id: str) -> bool:
    """Whether a finding of `rule_id` on a file of `family` reports at INFO while it is measured."""
    return rule_id in MEASURING.get(family, frozenset())


#: Why a custom rule whose rule file sets `gating: false` does not gate.
CUSTOM_NOT_GATING_REASON = "custom rules whose rule file sets gating: false"


def _custom_held(rule_id: str) -> bool:
    """A custom rule of the running scan whose rule file sets `gating: false`."""
    from agent_audit_kit.rules.lookup import custom_rule

    custom = custom_rule(rule_id)
    return custom is not None and not custom.gating


def reason(rule_id: str) -> str:
    """Why `rule_id` does not gate, with the page its number will be on; "" when it gates."""
    hold = HELD.get(rule_id)
    if hold is not None:
        return f"{hold.reason} ({hold.results_page})"
    return CUSTOM_NOT_GATING_REASON if _custom_held(rule_id) else ""


def reasons(rule_ids: list[str] | set[str] | frozenset[str]) -> str:
    """One phrase for the held rules among `rule_ids`, every reason joined once."""
    found: list[str] = []
    for rule_id in sorted(rule_ids):
        text = reason(rule_id)
        if text and text not in found:
            found.append(text)
    return " and ".join(found)


def gates_build(rule_id: str) -> bool:
    """Return whether a finding from ``rule_id`` may fail a build.

    Args:
        rule_id: The finding's rule identifier.

    Returns:
        False for the rules in ``NOT_GATING`` and for a custom rule of the
        running scan whose rule file sets ``gating: false``, True for every
        other rule.
    """
    return rule_id not in NOT_GATING and not _custom_held(rule_id)
