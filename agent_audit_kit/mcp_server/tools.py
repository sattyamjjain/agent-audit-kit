"""The MCP server's tools: what each is called, says, takes and returns, and its handler.

Every handler runs code `aak` itself runs, so a tool and its command never disagree:

| Tool | Runs |
|---|---|
| `aak_scan_project` | `engine.run_scan`, the root's config, org policy and suppressions, `rules.tiers.hide_advisory`, `output.compact` |
| `aak_check_config` | `commands.check_file.configured_check` (so `fastpath.check_file` and the advisory tier) |
| `aak_vet_install` | `vet.vet_command`, `vet.vet_package`, `vet.vet_dir` |
| `aak_explain_rule`, `aak_list_rules` | the registry and `rules.explain` |
| `aak_suggest_fix` | the findings as above, then `fix.fix_findings(dry_run=True, unsafe_fixes=True)` and `fix.action_diff`, each fix with its safety |
| `aak_pin_verify` | `pinning.pin_changes` |
| `aak_feed_status` | `engine._data_feeds` |
| `aak_apply_fix` (`--allow-write`) | `fix.fix_findings`, safe fixes only, which writes through `fix._write_inside_project` |
| `aak_pin_write` (`--allow-write`) | `pinning.write_pins` |

Rules every handler keeps:

- Nothing reads the network: no handler takes a network flag, the server-card fetch
  is off while a scan runs (`fastpath._no_card_fetch`), and nothing imports
  `verification`, `llm_scan`, `pq_probe`, `advisories` or `live`.
- Every `path` resolves inside the root (`ToolContext.resolve`), a symlink out of it
  included, unless the server was started with `--allow-outside-root`.
- A bad argument or a refusal raises `ToolError`, which the protocol turns into a
  tool result with `isError: true`, so the model can correct its call. Its text is
  AAK's own sentence; an unexpected exception's text never reaches the client.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from agent_audit_kit.mcp_server import schemas

__all__ = ["READ_ONLY", "TOOLS", "ToolContext", "ToolError", "ToolSpec", "enabled_tools"]


class ToolError(Exception):
    """A tool execution error the model can act on: a bad argument, a path outside
    the root, a permission the server was not started with, a refused write."""


@dataclass(frozen=True)
class ToolContext:
    """What the server was started with."""

    root: Path
    allow_write: bool = False
    allow_user_config: bool = False
    allow_outside_root: bool = False
    #: Why the server reads no project, or "" when `root` is the project:
    #: `mcp_server.plugin_without_project` explains the one case.
    no_project: str = ""

    def project(self) -> Path:
        """The project root.

        Raises:
            ToolError: the server knows no project (`no_project`).
        """
        if self.no_project:
            raise ToolError(self.no_project)
        return self.root

    def resolve(self, value: str, *, kind: str = "any", must_exist: bool = True) -> Path:
        """`value` (relative to the root, or absolute) resolved, symlinks followed.

        Raises:
            ToolError: the server knows no project, `value` resolves outside the root
                (without `--allow-outside-root`), does not exist when it must, or
                is not the `kind` ("file", "dir") asked for.
        """
        self.project()
        candidate = Path(value)
        if not candidate.is_absolute():
            candidate = self.root / candidate
        resolved = candidate.resolve()
        if not self.allow_outside_root and not (resolved == self.root or self.root in resolved.parents):
            raise ToolError(f"{value} is outside the project root; the server reads only inside it")
        if must_exist and not resolved.exists():
            raise ToolError(f"{value} does not exist")
        if must_exist and kind == "file" and not resolved.is_file():
            raise ToolError(f"{value} is not a file")
        if must_exist and kind == "dir" and not resolved.is_dir():
            raise ToolError(f"{value} is not a directory")
        return resolved

    def shown(self, path: Path) -> str:
        """`path` relative to the root, POSIX, or as given when outside it."""
        try:
            return path.relative_to(self.root).as_posix() or "."
        except ValueError:
            return path.as_posix()


Handler = Callable[[ToolContext, dict[str, Any]], dict[str, Any]]


@dataclass(frozen=True)
class ToolSpec:
    """One tool: its `tools/list` entry and its handler.

    `trim` names the list in the result that is cut from its tail, and counted in
    `omitted`, when the result is over the server's `--max-result-bytes`.
    """

    name: str
    title: str
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    annotations: dict[str, Any]
    handler: Handler
    writes: bool = False
    trim: tuple[str, ...] = ()


READ_ONLY: dict[str, Any] = {
    "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False,
}


# ---- Shared steps -----------------------------------------------------------------------


def _config(root: Path) -> dict[str, Any]:
    from agent_audit_kit.commands._common import _load_config

    try:
        return _load_config(None, root)
    except Exception as exc:  # noqa: BLE001 - a malformed config is the model's to report, not a crash
        raise ToolError(f"the project's .agent-audit-kit.yml cannot be read ({type(exc).__name__})") from exc


def _config_list(config: dict[str, Any], key: str) -> list[str] | None:
    from agent_audit_kit.commands._common import _to_list

    return _to_list(config.get(key))


def _feed_age(config: dict[str, Any]) -> int:
    from agent_audit_kit.commands._common import _max_feed_age

    try:
        return _max_feed_age(None, config)
    except ValueError as exc:
        raise ToolError("max-feed-age in the project's .agent-audit-kit.yml is not a whole number of days") from exc


def _policy(target: Path, config: dict[str, Any]) -> Any:
    """The org policy `aak scan` would run `target` under (`AAK_ORG_POLICY`, else the
    config's `extends`; `commands._policy_scan.for_project`), never downloaded."""
    from agent_audit_kit.commands import _policy_scan

    try:
        return _policy_scan.for_project(target, config, echo=None)
    except ValueError as exc:
        raise ToolError(f"the org policy cannot be used ({exc})") from exc


def _project_scan(ctx: ToolContext, target: Path, include_user_config: bool = False) -> Any:
    """`aak scan`'s result for `target`: its config's rule and path filters, its
    feed age, its suppressions, its org policy, its nested configs, its advisory
    tier and severity overrides (`commands._policy_scan.settle`), and never the
    server-card fetch."""
    from agent_audit_kit.commands import _policy_scan
    from agent_audit_kit.engine import run_scan
    from agent_audit_kit.fastpath import _no_card_fetch
    from agent_audit_kit.policy.merge import layered_config

    config = _config(target)
    policy_run = _policy(target, config)
    layered = layered_config(config, policy_run.policy)
    rules, excludes, ignores = _policy_scan.clamp_lists(
        policy_run, _config_list(layered, "rules"), _config_list(layered, "exclude-rules"),
        _config_list(layered, "ignore-paths"),
    )
    try:
        _policy_scan.walk_tree(policy_run, target, config, ignore=ignores or [])
    except ValueError as exc:
        raise ToolError(f"a nested .agent-audit-kit.yml cannot be read ({exc})") from exc
    with _no_card_fetch():
        result = run_scan(
            target,
            include_user_config=include_user_config,
            ignore_paths=ignores,
            rules=rules,
            exclude_rules=excludes,
            max_feed_age_days=_feed_age(layered),
            org_policy=policy_run.policy,
            drop=_policy_scan.drop_filter(policy_run),
        )
    try:
        _policy_scan.settle(policy_run, result, target, config, rules=rules)
    except ValueError as exc:
        raise ToolError("the project's suppression settings cannot be read") from exc
    return result


def _file_check(ctx: ToolContext, target: Path, content: bytes | None) -> Any:
    from agent_audit_kit.commands.check_file import configured_check
    from agent_audit_kit.fastpath import FileCheckError

    inside = target == ctx.root or ctx.root in target.parents
    try:
        check, _floor, _fail_on = configured_check(
            target,
            content=content,
            project_root=ctx.root if inside else None,
            # A proposed edit cannot silence the findings on itself (R36): the
            # committed waivers and baseline apply, its own comments do not.
            inline_suppressions=content is None,
        )
    except FileCheckError as exc:
        raise ToolError(f"the file cannot be checked: {exc}") from exc
    except ValueError as exc:
        raise ToolError("the project's .agent-audit-kit.yml cannot be read") from exc
    return check


def _severity(value: str) -> Any:
    from agent_audit_kit.models import Severity

    return Severity(value)


# ---- Handlers ---------------------------------------------------------------------------


def scan_project(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from agent_audit_kit.output.compact import compact_report

    if args.get("include_user_config") and not ctx.allow_user_config:
        raise ToolError("include_user_config needs the server started with --allow-user-config")
    target = ctx.resolve(args.get("path", "."), kind="dir")
    result = _project_scan(ctx, target, include_user_config=bool(args.get("include_user_config")))
    doc = compact_report(result, min_severity=_severity(args.get("severity", "medium")),
                         max_findings=int(args.get("max_findings", 25)))
    doc["root"] = target.as_posix()
    return doc


def check_config(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from agent_audit_kit.output.compact import compact_report

    content = args.get("content")
    data = content.encode("utf-8") if isinstance(content, str) else None
    if data is not None and len(data) > 1_048_576:
        raise ToolError("content is larger than 1 MiB")
    target = ctx.resolve(args["path"], kind="file", must_exist=data is None)
    check = _file_check(ctx, target, data)
    doc = compact_report(check.result, min_severity=_severity(args.get("severity", "medium")),
                         max_findings=int(args.get("max_findings", 25)))
    doc.update({
        "file": ctx.shown(target),
        "kind": check.kind,
        "checked": check.checked,
        "reason": check.reason,
        "contextFiles": list(check.context),
        "crossFileRulesNotRun": list(check.cross_file_rules),
    })
    return doc


def vet_install(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from agent_audit_kit import vet

    given = [key for key in ("command", "package", "path") if key in args]
    if len(given) != 1:
        raise ToolError("give exactly one of command, package and path")
    age = _feed_age(_config(ctx.root))
    try:
        if "command" in args:
            result = vet.vet_command(args["command"], max_feed_age_days=age)
        elif "package" in args:
            result = vet.vet_package(args["package"], max_feed_age_days=age)
        else:
            result = vet.vet_dir(ctx.resolve(args["path"], kind="dir"), max_feed_age_days=age)
    except vet.VetError as exc:
        raise ToolError(f"cannot vet it: {exc}") from exc
    doc = result.to_dict()
    doc["omitted"] = 0
    return doc


def _references(rule: Any) -> dict[str, list[str]]:
    return {
        "cve": list(rule.cve_references),
        "owaspMcp": list(rule.owasp_mcp_references),
        "owaspAgentic": list(rule.owasp_agentic_references),
        "owaspAst": list(rule.owasp_ast_references),
        "adversa": list(rule.adversa_references),
        "incidents": list(rule.incident_references),
        "aicm": list(rule.aicm_references),
    }


def explain_rule(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from agent_audit_kit.rules import explain
    from agent_audit_kit.rules.builtin import RETIRED_RULE_IDS, RULES
    from agent_audit_kit.rules.links import help_uri

    wanted = args["rule_id"].strip().upper()
    rule = RULES.get(wanted)
    if rule is not None:
        return {
            "ruleId": rule.rule_id,
            "title": rule.title,
            "severity": rule.severity.value,
            "category": rule.category.value,
            "description": rule.description,
            "remediation": rule.remediation,
            "limitations": rule.limitations,
            "autoFixable": rule.auto_fixable,
            "references": _references(rule),
            "docs": help_uri(rule.rule_id),
        }
    retired = RETIRED_RULE_IDS.get(wanted)
    if retired is not None:
        return {
            "ruleId": wanted,
            "title": retired.title,
            "docs": help_uri(wanted),
            "retired": {"lastRelease": retired.last_release, "reason": retired.reason,
                        "replacement": retired.replacement},
        }
    close = explain.close_matches(wanted, [*RULES, *RETIRED_RULE_IDS])
    hint = f"; close ids: {', '.join(close)}" if close else "; aak_list_rules with a query finds rules by text"
    raise ToolError(f"no rule {wanted}{hint}")


def list_rules(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from agent_audit_kit.rules import explain
    from agent_audit_kit.rules.builtin import RULES

    kept = explain.filter_rules(
        RULES.values(),
        categories=[args["category"]] if "category" in args else (),
        severities=[args["severity"]] if "severity" in args else (),
        search=args.get("query") or None,
    )
    offset = int(args.get("offset", 0))
    limit = int(args.get("limit", 50))
    page = kept[offset:offset + limit]
    return {
        "total": len(kept),
        "offset": offset,
        "rules": [
            {"ruleId": r.rule_id, "title": r.title, "severity": r.severity.value, "category": r.category.value}
            for r in page
        ],
    }


def _findings_for(ctx: ToolContext, args: dict[str, Any]) -> tuple[list[Any], Path | None]:
    if args.get("path"):
        target = ctx.resolve(args["path"], kind="file")
        if ctx.root not in target.parents:
            raise ToolError("a fix is planned only for a file inside the project root")
        findings = list(_file_check(ctx, target, None).result.findings)
    else:
        target = None
        findings = list(_project_scan(ctx, ctx.project()).findings)
    rule_id = (args.get("rule_id") or "").strip().upper()
    if rule_id:
        findings = [f for f in findings if f.rule_id == rule_id]
    return findings, target


def suggest_fix(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from agent_audit_kit.fix import action_diff, fix_findings
    from agent_audit_kit.rules.builtin import RULES

    findings, _target = _findings_for(ctx, args)
    # Every fix is planned, unsafe ones too, each with its safety, so the model can
    # say which ones `aak_apply_fix` (safe fixes only) will apply.
    plan = fix_findings(ctx.root, findings, dry_run=True, unsafe_fixes=True)
    fixes: list[dict[str, Any]] = []
    answered: set[tuple[str, str]] = set()
    for action in plan.actions:
        name = ctx.shown(Path(action.file_path)) if os.path.isabs(action.file_path) else action.file_path
        if not action.writes:
            continue
        answered.add((action.rule_id, name))
        fixes.append({"ruleId": action.rule_id, "file": name, "description": action.description,
                      "safety": action.safety, "diff": action_diff(ctx.root, action)})
    manual = []
    seen: set[tuple[str, str, int | None]] = set()
    for finding in sorted(findings, key=lambda f: (f.file_path, f.line_number or 0, f.rule_id)):
        if (finding.rule_id, finding.file_path) in answered or finding.rule_id not in RULES:
            continue
        key = (finding.rule_id, finding.file_path, finding.line_number)
        if key in seen:
            continue
        seen.add(key)
        manual.append({"ruleId": finding.rule_id, "file": finding.file_path, "line": finding.line_number,
                       "remediation": RULES[finding.rule_id].remediation})
    return {"fixes": fixes, "manual": manual, "omitted": 0}


def pin_verify(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from agent_audit_kit.pinning import PIN_FILE, PinFileError, pin_changes

    if not (ctx.project() / PIN_FILE).is_file():
        return {"pinFile": "missing", "changes": [], "ok": False,
                "reason": "no pin file; aak pin records one"}
    try:
        changes = pin_changes(ctx.root)
    except PinFileError:
        return {"pinFile": "unreadable", "changes": [], "ok": False,
                "reason": "the pin file is not a readable map of pins, so nothing was compared"}
    return {
        "pinFile": "present",
        "changes": [{"ruleId": c.rule_id, "kind": c.kind, "name": c.name, "change": c.change} for c in changes],
        "ok": not changes,
    }


def feed_status(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from agent_audit_kit.engine import _data_feeds

    age = _feed_age(_config(ctx.root))
    return {"feeds": _data_feeds(age), "maxAgeDays": age, "refresh": "aak update (network)"}


def apply_fix(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from agent_audit_kit.fix import action_diff, fix_findings

    if not ctx.allow_write:  # never listed without the flag; a call by name is refused too
        raise ToolError("the server was not started with --allow-write")
    target = ctx.resolve(args["path"], kind="file")
    if ctx.root not in target.parents:
        raise ToolError("a fix is applied only to a file inside the project root")
    rule_id = args["rule_id"].strip().upper()
    findings = [f for f in _file_check(ctx, target, None).result.findings if f.rule_id == rule_id]
    # Safe fixes only: a fix that can change what runs is the user's call, made with
    # `aak fix --unsafe-fixes`, never the model's.
    applied_plan = fix_findings(ctx.root, findings, dry_run=False, rule_ids=[rule_id])
    applied: list[dict[str, Any]] = []
    refused: list[dict[str, str]] = []
    for action in applied_plan.actions:
        name = ctx.shown(Path(action.file_path)) if os.path.isabs(action.file_path) else action.file_path
        if action.applied and action.writes:
            applied.append({"ruleId": action.rule_id, "file": name, "diff": action_diff(ctx.root, action)})
        elif not action.applied:
            refused.append({"file": name, "reason": action.description})
    for action in applied_plan.skipped:
        name = ctx.shown(Path(action.file_path)) if os.path.isabs(action.file_path) else action.file_path
        refused.append({"file": name, "reason": (
            f"an unsafe fix, which can change what runs ({action.description}); the user applies it with "
            f"`aak fix --unsafe-fixes --rule {action.rule_id} --file {name}`")})
    if not findings:
        refused.append({"file": ctx.shown(target), "reason": f"no {rule_id} finding in this file"})
    return {"applied": applied, "refused": refused}


def pin_write(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    from agent_audit_kit.pinning import PinWriteError, write_pins

    if not ctx.allow_write:
        raise ToolError("the server was not started with --allow-write")
    try:
        counts = write_pins(ctx.project())
    except PinWriteError as exc:
        raise ToolError(f"the pin file was not written: {exc}") from exc
    return {"tools": counts.tools, "servers": counts.servers}


# ---- The table --------------------------------------------------------------------------

TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        "aak_scan_project", "Scan a project",
        "Scan a project directory with agent-audit-kit and return finding counts by severity and the most "
        "severe findings, each with its rule id, file, line and a one-line fix. Runs offline and only reads files.",
        schemas.SCAN_PROJECT_IN, schemas.SCAN_PROJECT_OUT, READ_ONLY, scan_project, trim=("findings",),
    ),
    ToolSpec(
        "aak_check_config", "Check one agent config file",
        "Check one agent configuration file, such as an MCP server list, agent settings, a hook file, a skill, "
        "a plugin manifest or an instruction file, and report the findings for that file alone. Pass proposed "
        "content to check an edit before it is written.",
        schemas.CHECK_CONFIG_IN, schemas.CHECK_CONFIG_OUT, READ_ONLY, check_config, trim=("findings",),
    ),
    ToolSpec(
        "aak_vet_install", "Vet a package or launch command",
        "Check a package or a launch command such as npx, uvx, pip install, npm install or docker run against the "
        "offline malicious-release and advisory feeds, and say whether to block, warn or allow it. The command is "
        "never run.",
        schemas.VET_INSTALL_IN, schemas.VET_INSTALL_OUT, READ_ONLY, vet_install, trim=("reasons",),
    ),
    ToolSpec(
        "aak_explain_rule", "Explain a rule",
        "Explain one agent-audit-kit rule by its id: what it detects, why it matters, how to fix it, what it does "
        "not detect, and the standards it maps to.",
        schemas.EXPLAIN_RULE_IN, schemas.EXPLAIN_RULE_OUT, READ_ONLY, explain_rule,
    ),
    ToolSpec(
        "aak_list_rules", "List rules",
        "List agent-audit-kit rules filtered by category, severity or a text query, with each rule's id, title "
        "and severity.",
        schemas.LIST_RULES_IN, schemas.LIST_RULES_OUT, READ_ONLY, list_rules,
    ),
    ToolSpec(
        "aak_suggest_fix", "Suggest fixes",
        "Propose fixes for the findings in one file or a whole project without changing anything: a unified diff "
        "and its safety (safe: cannot change what runs; unsafe: can) where an automatic fix exists, and the "
        "written remediation where it does not.",
        schemas.SUGGEST_FIX_IN, schemas.SUGGEST_FIX_OUT, READ_ONLY, suggest_fix, trim=("manual", "fixes"),
    ),
    ToolSpec(
        "aak_pin_verify", "Verify tool pins",
        "Compare the MCP tool definitions and server launch lines in this project with the pins recorded earlier, "
        "and report any tool or server that changed, appeared or disappeared.",
        schemas.NO_ARGS_IN, schemas.PIN_VERIFY_OUT, READ_ONLY, pin_verify,
    ),
    ToolSpec(
        "aak_feed_status", "Feed status",
        "Report which copy of each offline vulnerability and malicious-release feed agent-audit-kit reads, when it "
        "was built, and whether it is older than the staleness limit. Nothing is downloaded.",
        schemas.NO_ARGS_IN, schemas.FEED_STATUS_OUT, READ_ONLY, feed_status,
    ),
    ToolSpec(
        "aak_apply_fix", "Apply a fix",
        "Apply the safe automatic fixes (ones that cannot change what runs) for one rule in one file, writing only "
        "inside the project root, and return the diff that was applied; an unsafe fix is refused with the command "
        "the user runs to apply it.",
        schemas.APPLY_FIX_IN, schemas.APPLY_FIX_OUT,
        {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
        apply_fix, writes=True,
    ),
    ToolSpec(
        "aak_pin_write", "Record tool pins",
        "Record the current MCP tool definitions and server launch lines as pins for later comparison, replacing "
        "the existing pin file.",
        schemas.NO_ARGS_IN, schemas.PIN_WRITE_OUT,
        {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
        pin_write, writes=True,
    ),
)


def enabled_tools(allow_write: bool) -> tuple[ToolSpec, ...]:
    """The tools a server lists: the eight read-only ones, and the two that write
    only with `--allow-write`."""
    return tuple(t for t in TOOLS if allow_write or not t.writes)
