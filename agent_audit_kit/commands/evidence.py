"""`aak evidence`: one archive of what a scan produced, and the check an auditor runs on it.

`create` runs one scan with the project's config (its custom rules, waivers,
baseline and advisory tier, as `aak scan` applies them) and files what AAK's
other commands already write, each through its own writer: the scan's json-v1,
SARIF and HTML reports (`SCAN_REPORTS`), `aak sbom`'s SBOM, AI-BOM and CBOM, `aak
vex`'s OpenVEX document, each framework's `aak scan --compliance` report, `aak
export-rules`' rule bundle, the pins `aak verify` compares, and the feed
provenance a scan records. `output/auditor_index.py` adds `auditor-index.md`, the
bundle sorted by the five records an auditor asks for, and
`agent_audit_kit/evidence.py` adds the manifest and packs the zip;
`docs/evidence.md` lists the contents.

It is offline: `verify-secrets` and `llm-scan` in an org policy's defaults are not run. `--sign`
is the one network use (Sigstore, as `aak update --export --sign` signs), and
`verify --signature` refreshes Sigstore's trust root unless `--offline`.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import json
import sys
import tempfile
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any, NamedTuple

import click

from agent_audit_kit._output_file import write_output
from agent_audit_kit import __version__
from agent_audit_kit.commands import _policy_scan, _suppress
from agent_audit_kit.commands._common import (
    EXIT_ERROR,
    EXIT_FINDINGS,
    _apply_config_defaults,
    _load_config,
    _to_list,
)
from agent_audit_kit.commands._config_keys import config_warnings
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import ScanResult, Severity
from agent_audit_kit.output.frameworks import FRAMEWORK_KEYS
from agent_audit_kit.policy.merge import layered_config, operator_settings
from agent_audit_kit.rules import lookup
from agent_audit_kit.sarif.fingerprints import LineCache

__all__ = ["DEFAULT_OUTPUT", "SCAN_REPORTS", "evidence_cmd"]

#: Where `create` writes without `--output`: the current directory, through
#: `fix._write_inside_project`, as `aak report` writes its PDF.
DEFAULT_OUTPUT = "aak-evidence.zip"

#: The settings `create` records, by config key and `aak scan` parameter.
_SETTINGS = (
    ("include-user-config", "include_user_config"), ("ignore-paths", "ignore_paths"), ("rules", "rules"),
    ("exclude-rules", "exclude_rules"), ("include-advisory", "include_advisory"), ("baseline", "baseline"),
    ("max-feed-age", "max_feed_age"), ("sarif-suppressed", "sarif_suppressed"), ("fail-on", "fail_on"),
)


class _Setup(NamedTuple):
    """The project's config as `aak scan` reads it."""

    config_file: Path | None
    config_named: bool
    custom: Any  # custom_rules.loader.Loaded
    merged: dict[str, Any]
    suppression: Any  # suppression.SuppressionSettings
    rules: list[str] | None
    exclude_rules: list[str] | None
    policy: Any  # commands._policy_scan.PolicyRun
    ignore_paths: list[str] | None


#: The scan's reports in the bundle: each member's name and the `aak scan --format`
#: value whose writer (`output.FORMATTERS`) writes it, at every severity. Another
#: format is one row here.
SCAN_REPORTS: tuple[tuple[str, str], ...] = (
    ("scan.json", "json-v1"),
    ("scan.sarif", "sarif"),
    ("scan.html", "html"),
)


def _scan_reports(result: ScanResult, project: Path, setup: _Setup, cache: LineCache,
                  created: datetime) -> dict[str, bytes]:
    """`SCAN_REPORTS`, from one `ReportContext` as `aak scan --extra-report` shares one.

    The HTML report says which findings the project's own `fail-on` (else the
    default) fails; its time is `createdAt`, so the same tree gives the same page.
    """
    from agent_audit_kit.output import ReportContext, render

    ctx = ReportContext(
        min_severity=Severity.INFO, project_root=project, line_cache=cache, fail_on=setup.merged["fail_on"],
        started=created, finished=created, include_suppressed=setup.merged["sarif_suppressed"] == "include",
    )
    return {name: render(fmt, result, ctx).encode("utf-8") for name, fmt in SCAN_REPORTS}


@click.group("evidence")
@click.version_option(version=__version__)
def evidence_cmd() -> None:
    """Bundle a scan's reports, SBOMs and provenance into one archive, and check one."""


@evidence_cmd.command("create")
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, resolve_path=True))
@click.option("--output", "-o", "output_file", type=click.Path(dir_okay=False), default=None,
              help=f"Write the archive here, as given. Default: {DEFAULT_OUTPUT} in the current directory, "
                   "refused when that name is a link or anything but a regular file.")
@click.option("--config", "config_path", type=click.Path(exists=True, dir_okay=False), default=None,
              help="The config to scan with, instead of PATH/.agent-audit-kit.yml; it is filed in the archive.")
@click.option("--framework", "frameworks", multiple=True, type=click.Choice(FRAMEWORK_KEYS),
              help="File this framework's report (repeatable). Default: every framework.")
@click.option("--predicate", "predicate_file", type=click.Path(dir_okay=False), default=None,
              help="Also write an in-toto predicate about the scan here, for actions/attest with the "
                   "archive as its subject (docs/evidence.md).")
@click.option("--sign/--no-sign", "sign", default=False,
              help="Sign manifest.json with Sigstore, keyless, into manifest.json.sigstore.json inside the "
                   "archive (network: Sigstore's Fulcio, Rekor and TUF services, and an OIDC identity: the CI "
                   "job's, else a browser sign-in when stdin and stdout are a terminal; with neither it exits 2 "
                   'before the scan). Needs pip install "agent-audit-kit[verify]". Default: not signed.')
@click.option("--include-host", "include_host", is_flag=True, default=False,
              help="Record this host's and user's names in the manifest. Default: left out.")
def evidence_create_cmd(path: str, output_file: str | None, config_path: str | None, frameworks: tuple[str, ...],
                        predicate_file: str | None, sign: bool, include_host: bool) -> None:
    """Scan PATH and write its reports, SBOMs, rule bundle and pins into one deterministic zip.

    Exits 0 when written, 1 when written but the scan or the CBOM did not read
    everything (the manifest says what), and 2 when nothing was written: a bad
    config, a refused output, a malformed SOURCE_DATE_EPOCH or a failed signature.
    """
    from agent_audit_kit import evidence

    project = Path(path)
    created = _created_at()
    if sign:
        _require_signing()
    target =Path(output_file) if output_file else Path(DEFAULT_OUTPUT)
    written = [target] + ([Path(predicate_file)] if predicate_file else [])
    with lookup.scope():
        setup = _setup(project, config_path)
        try:
            result = run_scan(
                project_root=project, include_user_config=bool(setup.merged["include_user_config"]),
                ignore_paths=setup.ignore_paths, rules=setup.rules,
                exclude_rules=setup.exclude_rules, max_feed_age_days=setup.merged["max_feed_age"],
                custom_rules=setup.custom.rules, org_policy=setup.policy.policy,
                drop=_policy_scan.drop_filter(setup.policy),
            )
            cache = _settle(result, project, setup)
            members, facts = _collect(result, project, setup, cache, created, frameworks or FRAMEWORK_KEYS)
        except Exception as exc:  # noqa: BLE001 -- as `aak scan`: an error, never a traceback
            click.echo(f"Error: {exc}", err=True)
            sys.exit(EXIT_ERROR)
    facts["project"] = {"name": project.name, "git": evidence.git_state(project, written)}
    if include_host:
        facts["host"] = evidence.host_identity()
    facts["invocation"] = _invocation(setup, frameworks, sign, include_host)
    members["README.txt"] = evidence.readme(created).encode("utf-8")
    _add_auditor_index(members, facts, result, signed=sign)
    manifest = evidence.manifest_for(facts, members, created)
    blob = evidence.manifest_bytes(manifest)
    signed = {evidence.SIGNATURE_NAME: _sign(blob)} if sign else {}
    data = evidence.pack({**members, evidence.MANIFEST_NAME: blob, **signed}, created)
    _write(target, data, project, named=output_file is not None)
    _report(target, data, manifest, signed=bool(signed))
    if predicate_file:
        _write_predicate(Path(predicate_file), evidence.predicate(manifest, blob), project)
    _exit_incomplete(facts)


def _created_at() -> datetime:
    from agent_audit_kit import evidence

    try:
        return evidence.created_at()
    except ValueError as exc:
        click.echo(f"Error: {exc}. Nothing was written.", err=True)
        sys.exit(EXIT_ERROR)


def _sigstore_installed() -> bool:
    return importlib.util.find_spec("sigstore") is not None


def _require_signing() -> None:
    """Exit 2 before the scan when --sign cannot sign: no sigstore, or no identity
    and no terminal to ask for one (`feed_bundle.check_signing_identity`), so a
    headless job stops at once instead of waiting on a browser sign-in."""
    if not _sigstore_installed():
        click.echo('--sign needs sigstore: pip install "agent-audit-kit[verify]". Nothing was written.', err=True)
        sys.exit(EXIT_ERROR)
    from agent_audit_kit.feed_bundle import NoSigningIdentity, check_signing_identity

    try:
        check_signing_identity()
    except NoSigningIdentity as exc:
        click.echo(f"{exc}. Nothing was written.", err=True)
        sys.exit(EXIT_ERROR)


def _setup(project: Path, config_path: str | None) -> _Setup:
    """Load the config, its custom rules and its suppressions as `aak scan` does; exit 2 on a bad one."""
    import yaml

    from agent_audit_kit.commands.scan import _load_custom_rules

    try:
        config = _load_config(config_path, project)
        for line in config_warnings(config, config_path or ".agent-audit-kit.yml"):
            click.echo(f"Warning: {line}", err=True)
        custom = _load_custom_rules(config, project, config_path=config_path, cli_entries=())
        # The org policy, as `aak scan` runs under it (`_policy_scan`): its defaults
        # under the config, its floor on the settings, the lists and the suppressions.
        policy_run = _policy_scan.for_project(project, config, config_path=config_path)
        layered = layered_config(config, policy_run.policy)
        merged_from: dict[str, str] = {}
        merged = _apply_config_defaults(
            layered, output_format="json", min_severity="low", fail_on=None, output_file=None,
            include_user_config=False, ignore_paths=None, rules=None, exclude_rules=None, verbose=False,
            show_score=False, owasp_report=False, compliance=None, verify_secrets=False, diff_base=None,
            llm_scan=False, sources=merged_from,
        )
        _policy_scan.clamp_settings(policy_run, config, merged, merged_from, allow_scanner_failure=False)
        prepared = _suppress.prepare(
            layered, project, merged, config_path=config_path, create_baseline=None, no_suppressions=False,
        )
        rules, excludes, ignores = _policy_scan.clamp_lists(
            policy_run, _to_list(merged["rules"]), _to_list(merged["exclude_rules"]), _to_list(merged["ignore_paths"]),
        )
        # The nested configs below the root, as `aak scan` reads them: their custom
        # rules join the root's, and their waivers the suppressions.
        _policy_scan.walk_tree(policy_run, project, config, ignore=ignores or [], config_path=config_path)
        if policy_run.tree is not None:
            from agent_audit_kit.config_tree import load_custom
            from agent_audit_kit.rules import lookup

            lookup.hold(load_custom(policy_run.tree, custom).rules)
        suppression = _policy_scan.clamp_suppressions(policy_run, prepared)
    except (ValueError, OSError, yaml.YAMLError) as exc:
        click.echo(f"Error: {exc}. Nothing was written.", err=True)
        sys.exit(EXIT_ERROR)
    skipped = sorted(key for key, value in operator_settings(policy_run.policy).items() if value is True)
    if skipped:
        click.echo(f"Note: {' and '.join(skipped)} in the org policy are not run; the evidence scan is offline.",
                   err=True)
    default_file = project / ".agent-audit-kit.yml"
    config_file = Path(config_path) if config_path else (default_file if default_file.is_file() else None)
    return _Setup(config_file, config_path is not None, custom, merged, suppression, rules, excludes,
                  policy_run, ignores)


def _settle(result: ScanResult, project: Path, setup: _Setup) -> LineCache:
    """What `aak scan` does between the scan and its report: refused rule files,
    suppressions, the advisory tier, the score. The scan's duration is zeroed, so
    two bundles of the same tree carry the same reports."""
    from agent_audit_kit.scoring import compute_score

    if setup.custom.refused:
        from agent_audit_kit.custom_rules.evaluate import SCANNER_NAME
        from agent_audit_kit.engine import _refused_file_findings

        result.findings.extend(_refused_file_findings(SCANNER_NAME, setup.custom.refused, project))
    result.findings.extend(_policy_scan.refused_findings(setup.policy, project))
    cache = LineCache(project)
    _suppress.apply(result, project, setup.suppression, cache, narrowed=bool(setup.rules or setup.exclude_rules),
                    verbose=False, create_baseline=None)
    _policy_scan.hide(setup.policy, result, {"include-advisory": bool(setup.merged["include_advisory"])},
                      rules=setup.rules)
    _policy_scan.apply(setup.policy, result)
    compute_score(result)
    result.scan_duration_ms = 0.0
    return cache


def _collect(result: ScanResult, project: Path, setup: _Setup, cache: LineCache, created: datetime,
             frameworks: Sequence[str]) -> tuple[dict[str, bytes], dict[str, Any]]:
    """Every member but the README and the manifest, and what the manifest says about them."""
    from agent_audit_kit.bundle import BUNDLE_SCHEMA_PREFIX, bundle_bytes
    from agent_audit_kit.models import SCHEMA_VERSION
    from agent_audit_kit.output.compliance import format_results as framework_report
    from agent_audit_kit.rules.builtin import RULES

    members = _scan_reports(result, project, setup, cache, created)
    rules_blob = bundle_bytes()
    rules_sha = hashlib.sha256(rules_blob).hexdigest()
    members["rules.json"] = rules_blob
    boms, cbom = _boms(result, project, created, rules_sha)
    members.update(boms)
    members.update({f"frameworks/{key}.txt": framework_report(result, key).encode("utf-8") for key in frameworks})
    pin_members, pins = _pins(project)
    config_members, config = _config_files(project, setup)
    feed_members, feeds = _feeds(result)
    members.update({**pin_members, **config_members, **feed_members})
    facts: dict[str, Any] = {
        "scan": _scan_facts(result, setup),
        "ruleBundle": {"path": "rules.json", "sha256": rules_sha, "rules": len(RULES),
                       "schema": f"{BUNDLE_SCHEMA_PREFIX}{SCHEMA_VERSION}"},
        "cbom": cbom, "pins": pins, "config": config, "feeds": feeds,
        "dataFeeds": result.data_feeds, "analysis": result.analysis,
    }
    return members, facts


def _scan_facts(result: ScanResult, setup: _Setup) -> dict[str, Any]:
    return {
        "complete": not result.incomplete,
        "summary": {
            "critical": result.critical_count, "high": result.high_count, "medium": result.medium_count,
            "low": result.low_count, "info": result.info_count, "total": len(result.findings),
        },
        "suppressed": len(result.suppressed),
        "advisoryHidden": result.advisory_hidden,
        "filesScanned": result.files_scanned,
        "agentSurfaceFiles": result.agent_surface_files,
        "rulesEvaluated": result.rules_evaluated,
        "scannerFailures": len(result.scanner_failures),
        "score": result.score,
        "grade": result.grade,
        "customRules": sorted(rule.rule_id for rule in setup.custom.rules),
        # The org policy the scan ran under, as scan.json's `policy` names it; null without one.
        "policy": result.policy,
        "settings": {key: _setting(setup.merged[param]) for key, param in _SETTINGS},
    }


def _setting(value: object) -> object:
    """A setting as the manifest records it: a comma string from the config as its list."""
    return _to_list(value) if isinstance(value, str) and "," in value else value


def _boms(result: ScanResult, project: Path, created: datetime,
          rules_sha: str) -> tuple[dict[str, bytes], dict[str, Any]]:
    """`aak sbom`'s SBOM, AI-BOM and CBOM and `aak vex`'s document, each from its own emitter."""
    from agent_audit_kit.output.cbom import emit_cbom
    from agent_audit_kit.output.sbom import emit_cyclonedx
    from agent_audit_kit.output.vex import emit_openvex

    cbom = emit_cbom(project)
    # `aak vex` reads every finding of its scan: a waiver accepts a risk, it does not
    # make a package unaffected, so a suppressed finding still names its CVE here.
    vex_view = dataclasses.replace(result, findings=[*result.findings, *result.suppressed])
    texts = {
        "sbom.cdx.json": emit_cyclonedx(project, timestamp=created),
        "aibom.cdx.json": emit_cyclonedx(project, aibom=True, rule_bundle_sha256=rules_sha, timestamp=created),
        "cbom.cdx.json": cbom.text,
        "openvex.json": emit_openvex(project, vex_view, timestamp=created),
    }
    facts = {
        "complete": not cbom.incomplete,
        "notRead": [f"{p}: {reason}" for p, reason in cbom.not_read],
        "readerFailed": [f"{source}: {error}" for source, error in cbom.failed],
    }
    return {name: text.encode("utf-8") for name, text in texts.items()}, facts


def _json_member(doc: object) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _inside(path: Path, root: Path) -> bool:
    try:
        resolved, base = path.resolve(), root.resolve()
    except (OSError, RuntimeError):
        return False
    return resolved == base or base in resolved.parents


def _copy(path: Path, fence: Path) -> bytes | str:
    """The bytes of `path` for the archive, or why they are left out. A file that
    resolves outside `fence` is never copied, whatever the scan read, so a link
    in the project cannot put a file from elsewhere on the machine in a bundle
    meant to be handed on."""
    from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES, read_bytes_capped

    if not _inside(path, fence):
        return "it resolves outside the project"
    try:
        return read_bytes_capped(path, CONFIG_MAX_BYTES)
    except OSError as exc:
        return f"it cannot be read ({exc.strerror or exc})"


def _pins(project: Path) -> tuple[dict[str, bytes], dict[str, Any]]:
    """The pin file and what `aak verify` finds comparing it with the configs."""
    from agent_audit_kit.pinning import PIN_FILE, PinFileError, pin_changes

    pin_file = project / PIN_FILE
    if not pin_file.is_file():
        return {}, {"pinFile": "missing"}
    try:
        found = [{"ruleId": c.rule_id, "kind": c.kind, "name": c.name, "change": c.change}
                 for c in pin_changes(project)]
        status: dict[str, Any] = {"pinFile": "present", "changes": found, "ok": not found}
    except PinFileError as exc:
        status = {"pinFile": "unreadable", "reason": str(exc), "changes": [], "ok": False}
    members = {"pins/verify.json": _json_member(status)}
    copied = _copy(pin_file, project)
    facts = {"pinFile": status["pinFile"], "changes": len(status["changes"]), "ok": status["ok"]}
    if isinstance(copied, bytes):
        members["pins/tool-pins.json"] = copied
    else:
        facts["notCopied"] = copied
    return members, facts


def _config_files(project: Path, setup: _Setup) -> tuple[dict[str, bytes], dict[str, Any]]:
    """The config the scan read and each custom rule file it loaded."""
    members: dict[str, bytes] = {}
    facts: dict[str, Any] = {"file": None, "customRuleFiles": []}
    if setup.config_file is not None:
        source = "--config" if setup.config_named else ".agent-audit-kit.yml"
        # A config named with --config is the user's choice wherever it is; the project's own stays inside it.
        fence = setup.config_file.resolve().parent if setup.config_named else project
        copied = _copy(setup.config_file, fence)
        facts["file"] = {"source": source}
        if isinstance(copied, bytes):
            members["config/agent-audit-kit.yml"] = copied
            facts["file"]["path"] = "config/agent-audit-kit.yml"
        else:
            facts["file"]["notCopied"] = copied
    for index, rule_file in enumerate(setup.custom.files, start=1):
        name = f"config/custom-rules/{index:02d}-{rule_file.name}"
        ids = sorted(rule.rule_id for rule in setup.custom.rules if rule.file == rule_file)
        # `load_for_scan` read it only inside the project, or beside a --config named outside it.
        copied = _copy(rule_file, project if _inside(rule_file, project) else rule_file.resolve().parent)
        row: dict[str, Any] = {"ruleIds": ids}
        if isinstance(copied, bytes):
            members[name] = copied
            row["path"] = name
        else:
            row["notCopied"] = copied
        facts["customRuleFiles"].append(row)
    return members, facts


def _feeds(result: ScanResult) -> tuple[dict[str, bytes], dict[str, Any]]:
    """The cached feeds' manifest, as `aak update --export` writes it, when the scan
    read any feed from the cache; the bundled feeds are the release's own."""
    from agent_audit_kit.feed_bundle import BundleError, cache_manifest, manifest_bytes

    if not any(feed.get("origin") == "cached" for feed in result.data_feeds.values()):
        return {}, {"feedBundleManifest": None}
    try:
        manifest = cache_manifest()
    except (BundleError, OSError) as exc:
        return {}, {"feedBundleManifest": None, "notRecorded": str(exc)}
    name = "feeds/feed-bundle-manifest.json"
    return {name: manifest_bytes(manifest)}, {"feedBundleManifest": name}


def _add_auditor_index(members: dict[str, bytes], facts: dict[str, Any], result: ScanResult, *,
                       signed: bool) -> None:
    """`auditor-index.md` and the manifest's `auditorIndex`, from the settled scan
    and the names the bundle will hold (the page, the manifest and any signature
    included), so the page lists only files that are in it."""
    from agent_audit_kit import evidence
    from agent_audit_kit.output import auditor_index

    names = {*members, auditor_index.INDEX_NAME, evidence.MANIFEST_NAME}
    if signed:
        names.add(evidence.SIGNATURE_NAME)
    members[auditor_index.INDEX_NAME] = auditor_index.render(result, names, __version__).encode("utf-8")
    facts["auditorIndex"] = auditor_index.summary(result, names)


def _invocation(setup: _Setup, frameworks: tuple[str, ...], sign: bool, include_host: bool) -> dict[str, Any]:
    """The options this bundle was made with; no path, so the manifest names no directory."""
    config = None
    if setup.config_file is not None:
        config = "--config" if setup.config_named else ".agent-audit-kit.yml"
    return {
        "command": "aak evidence create",
        "config": config,
        "frameworks": sorted(set(frameworks)) if frameworks else "all",
        "signed": sign,
        "includeHost": include_host,
    }


def _sign(blob: bytes) -> bytes:
    from agent_audit_kit import feed_bundle

    try:
        return feed_bundle.sign_blob(blob).encode("utf-8")
    except feed_bundle.NoSigningIdentity as exc:  # the identity went away after the check before the scan
        click.echo(f"{exc}. Nothing was written.", err=True)
        sys.exit(EXIT_ERROR)
    except Exception as exc:  # noqa: BLE001 -- a signing failure in sigstore, which raises its own types
        click.echo(f"Signing failed: {type(exc).__name__}: {exc}. Nothing was written.", err=True)
        sys.exit(EXIT_ERROR)


def _write(target: Path, data: bytes, project: Path, *, named: bool) -> None:
    """A named `--output` goes through `_output_file.write_output`, which checks it
    inside the current directory and `project`; the default goes through
    `fix._write_inside_project`, which refuses a link, a FIFO or anything else but a
    regular file under that name in the current directory."""
    if named:
        try:
            write_output(target, data, project)
        except OSError as exc:
            click.echo(f"Cannot write {target}: {exc.strerror or exc}.", err=True)
            sys.exit(EXIT_ERROR)
        return
    from agent_audit_kit.fix import _PartlyWritten, _write_inside_project

    refused = _write_inside_project(target, data, Path("."))
    if refused is not None:
        tail = "" if isinstance(refused, _PartlyWritten) else f" {target} was not changed."
        click.echo(f"Cannot write the evidence bundle: {refused}.{tail}", err=True)
        sys.exit(EXIT_ERROR)


def _report(target: Path, data: bytes, manifest: dict[str, Any], *, signed: bool) -> None:
    from agent_audit_kit import evidence

    click.echo(f"Evidence bundle written to {target}: {len(manifest['files'])} files, created "
               f"{manifest['createdAt']}, SHA-256 {hashlib.sha256(data).hexdigest()}.")
    if signed:
        click.echo(f"Signed with Sigstore: {evidence.SIGNATURE_NAME} inside the archive.")


def _write_predicate(path: Path, doc: dict[str, Any], project: Path) -> None:
    from agent_audit_kit import evidence

    try:
        write_output(path, _json_member(doc), project)
    except OSError as exc:
        click.echo(f"Cannot write the predicate {path}: {exc.strerror or exc}. The bundle was written.", err=True)
        sys.exit(EXIT_ERROR)
    click.echo(f"In-toto predicate written to {path} (predicate-type {evidence.PREDICATE_TYPE}).")


def _exit_incomplete(facts: dict[str, Any]) -> None:
    """Exit 1 after writing when the scan or the CBOM did not read everything."""
    gaps = []
    if not facts["scan"]["complete"]:
        gaps.append(f"{facts['scan']['scannerFailures']} scanner failure(s) or refused file(s) (see scan.json)")
    if not facts["cbom"]["complete"]:
        gaps.append("the CBOM did not read every file (see manifest.json's cbom)")
    if gaps:
        click.echo(f"INCOMPLETE: the bundle was written, and {'; '.join(gaps)}.", err=True)
        sys.exit(EXIT_FINDINGS)


# ---- verify ------------------------------------------------------------------------------


@evidence_cmd.command("verify")
@click.argument("bundle_path", metavar="BUNDLE", type=click.Path(exists=True, dir_okay=False))
@click.option("--signature", "check_signature", is_flag=True, default=False,
              help="Also check manifest.json.sigstore.json, with --signer-identity and --signer-issuer naming "
                   'who must have signed it. Needs pip install "agent-audit-kit[verify]".')
@click.option("--signer-identity", "signer_identity", default=None, metavar="ID",
              help="With --signature: the identity the signing certificate must carry (an email address, or "
                   "a workflow URL at a ref).")
@click.option("--signer-issuer", "signer_issuer", default=None, metavar="URL",
              help="With --signature: the OIDC issuer of that identity.")
@click.option("--offline", is_flag=True, default=False,
              help="With --signature: use the trust root bundled with sigstore instead of refreshing it.")
def evidence_verify_cmd(bundle_path: str, check_signature: bool, signer_identity: str | None,
                        signer_issuer: str | None, offline: bool) -> None:
    """Check every file of an evidence bundle against its manifest, and its signature with --signature.

    Exits 0 when everything matches, 1 when a file or the signature does not, and
    2 when the file cannot be read as an evidence bundle or the signature cannot
    be checked.
    """
    from agent_audit_kit.evidence import EvidenceError, check_archive

    if (signer_identity or signer_issuer) and not check_signature:
        raise click.UsageError("--signer-identity and --signer-issuer say who signed it; add --signature")
    if check_signature and not (signer_identity and signer_issuer):
        raise click.UsageError("--signature needs --signer-identity and --signer-issuer: who must have signed it")
    try:
        checked = check_archive(Path(bundle_path))
    except EvidenceError as exc:
        click.echo(f"Cannot verify: {exc}.", err=True)
        sys.exit(EXIT_ERROR)
    if checked.problems:
        click.echo(f"FAILED: {len(checked.problems)} problem(s) in {bundle_path}:", err=True)
        for problem in checked.problems:
            click.echo(f"  {problem}", err=True)
        sys.exit(EXIT_FINDINGS)
    manifest = checked.manifest
    git = (manifest.get("project") or {}).get("git") or {}
    commit = f", commit {git['commit']}{' (dirty)' if git.get('dirty') else ''}" if git.get("commit") else ""
    click.echo(f"Verified {checked.files} file(s) against manifest.json: created {manifest.get('createdAt')} "
               f"by AgentAuditKit {manifest.get('aakVersion')}{commit}.")
    if check_signature:
        _verify_signature(checked, signer_identity or "", signer_issuer or "", offline)
    elif checked.signature is not None:
        click.echo("Signed (manifest.json.sigstore.json); --signature with --signer-identity and --signer-issuer "
                   "checks who signed it.")


def _verify_signature(checked: Any, identity: str, issuer: str, offline: bool) -> None:
    from agent_audit_kit import bundle as release_bundle

    if checked.signature is None:
        click.echo("FAILED: the bundle holds no manifest.json.sigstore.json, so nothing signed it.", err=True)
        sys.exit(EXIT_FINDINGS)
    if not _sigstore_installed():
        click.echo('Cannot check the signature: pip install "agent-audit-kit[verify]".', err=True)
        sys.exit(EXIT_ERROR)
    with tempfile.TemporaryDirectory(prefix="aak-evidence-") as scratch:
        signature = Path(scratch) / "manifest.json.sigstore.json"
        signature.write_bytes(checked.signature)
        ok, message = release_bundle.verify_file(
            checked.manifest_blob, signature, lambda: release_bundle.identity_policy(identity, issuer),
            offline=offline,
        )
    if not ok:
        click.echo(f"FAILED: {message}.", err=True)
        sys.exit(EXIT_FINDINGS)
    click.echo(f"Signature: {message}.")
