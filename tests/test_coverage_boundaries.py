"""Every coverage item carries one detection label, and the labels match the registry.

The coverage pages called an OWASP entry "Full" at three mapped rules, which read
as "fully detectable" (P0-16). `agent_audit_kit/output/coverage_boundaries.py`
now splits every entry into facets, each with one mode, and every generator reads
it. These tests hold the data to its shape, hold the opt-in and static facets to
the rules actually mapped, and hold every generated surface (the coverage pages,
the Agentic page, the README block, the public JSON, `docs/coverage.json`, the
site page and the console report) to the same labels.
"""

from __future__ import annotations

import ast
import dataclasses
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from agent_audit_kit import engine
from agent_audit_kit.cli import cli
from agent_audit_kit.models import LLM_INCOMPLETE_RULE_ID, ScanResult
from agent_audit_kit.output import coverage_boundaries as cb
from agent_audit_kit.output import coverage_map
from agent_audit_kit.output.owasp_report import format_results
from agent_audit_kit.rules.builtin import RULES, RuleDefinition

REPO = Path(__file__).resolve().parent.parent
PACKAGE = REPO / "agent_audit_kit"

#: Every label a facet may render. An opt-in label names one key of OPT_IN_MODES.
_FIXED_LABELS = {
    "static",
    "static: gap (no rule yet)",
    "dynamic: out of scope",
    "organisational: out of scope",
}


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _all_codes() -> set[str]:
    return {code for table in cb.TAXONOMIES.values() for code in table}


def _is_static_rule(rule_id: str) -> bool:
    detection = cb.RULE_DETECTION.get(rule_id)
    return detection is None or detection.static


# ---------------------------------------------------------------------------
# Shape: one label per facet, one or more facets per entry
# ---------------------------------------------------------------------------


def test_every_taxonomy_id_has_at_least_one_facet() -> None:
    assert set(cb.BOUNDARIES) == _all_codes()
    assert set(cb._WRITTEN) == _all_codes()
    empty = [code for code, facets in cb.BOUNDARIES.items() if not facets]
    assert not empty, f"entries with no facet: {empty}"


def test_every_facet_carries_exactly_one_label() -> None:
    for code, facets in cb.BOUNDARIES.items():
        for facet in facets:
            assert facet.mode in cb.MODES, (code, facet)
            assert facet.text.strip(), (code, facet)
            assert bool(facet.opt_in) == (facet.mode == "opt-in"), (code, facet)
            assert not facet.gap or facet.mode == "static", (code, facet)
            if facet.mode == "opt-in":
                assert facet.opt_in in cb.OPT_IN_MODES, (code, facet)
                assert facet.label == f"opt-in: {facet.opt_in}"
            else:
                assert facet.label in _FIXED_LABELS, (code, facet)


def test_an_entry_label_is_its_facet_labels_in_order() -> None:
    for code in cb.BOUNDARIES:
        parts = cb.label(code).split("; ")
        assert len(parts) == len(set(parts)), code
        for part in parts:
            if part.startswith("opt-in: "):
                modes = part[len("opt-in: "):].split(", ")
                assert all(m in cb.OPT_IN_MODES for m in modes), (code, part)
            else:
                assert part in _FIXED_LABELS, (code, part)
        ranks = [cb.MODES.index("opt-in" if p.startswith("opt-in") else p.split(":")[0]) for p in parts]
        assert ranks == sorted(ranks), code


def test_the_word_full_is_not_a_label() -> None:
    for code in cb.BOUNDARIES:
        assert "full" not in cb.label(code).lower()


# ---------------------------------------------------------------------------
# Truth against the registry
# ---------------------------------------------------------------------------


def test_a_static_facet_appears_only_where_a_static_rule_is_mapped() -> None:
    """A `static` part with no rule behind it would claim detection that does not exist;
    an entry with static rules and no `static` part would hide them."""
    mapped = cb.rules_by_code()
    for code, facets in cb.BOUNDARIES.items():
        has_static_rule = any(_is_static_rule(r) for r in mapped.get(code, []))
        has_static_facet = any(f.mode == "static" and not f.gap for f in facets)
        assert has_static_facet == has_static_rule, code


def test_rule_opt_in_facets_are_exactly_the_modes_mapped_rules_need() -> None:
    mapped = cb.rules_by_code()
    for code, facets in cb.BOUNDARIES.items():
        needed = {cb.RULE_DETECTION[r].opt_in for r in mapped.get(code, []) if r in cb.RULE_DETECTION}
        shown = {
            f.opt_in for f in facets
            if f.mode == "opt-in" and not cb.OPT_IN_MODES[f.opt_in].widens_scope
        }
        assert shown == needed, code
        for facet in facets:
            if facet.mode == "opt-in" and not cb.OPT_IN_MODES[facet.opt_in].widens_scope:
                named = re.findall(r"AAK-[A-Z0-9-]+", facet.text)
                assert named and all(cb.RULE_DETECTION[r].opt_in == facet.opt_in for r in named)


def test_hand_written_facets_name_only_scope_widening_modes() -> None:
    for code, facets in cb._WRITTEN.items():
        for facet in facets:
            if facet.mode == "opt-in":
                assert cb.OPT_IN_MODES[facet.opt_in].widens_scope, (code, facet)


def test_a_scope_widening_facet_sits_on_an_entry_its_readers_report() -> None:
    """`--include-user-config` makes existing rules read the user's own files, so an
    entry may carry it only when a rule mapped there comes from a scanner that takes
    `include_user_config`."""
    modules = {
        sys.modules[reg.scan_fn.__module__]
        for reg in engine._get_registry()
        if "include_user_config" in reg.kwargs_keys
    }
    emitted = {rid for module in modules for rid in _rule_literals(Path(module.__file__))}
    mapped = cb.rules_by_code()
    for code, facets in cb.BOUNDARIES.items():
        if any(f.mode == "opt-in" and cb.OPT_IN_MODES[f.opt_in].widens_scope for f in facets):
            assert set(mapped.get(code, [])) & emitted, code


def test_rule_detection_names_registered_rules_and_known_modes() -> None:
    for rule_id, detection in cb.RULE_DETECTION.items():
        assert rule_id in RULES, rule_id
        assert detection.opt_in in cb.OPT_IN_MODES, rule_id
        assert not cb.OPT_IN_MODES[detection.opt_in].widens_scope, rule_id
        assert detection.note.strip(), rule_id
    assert cb.RULE_MODES == {r: d.label for r, d in cb.RULE_DETECTION.items()}


def _rule_literals(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {
        node.value for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
        and re.fullmatch(r"AAK-[A-Z0-9-]+", node.value)
    }


@pytest.mark.parametrize(
    ("relative", "mode"),
    [
        ("llm_scan.py", "--llm-scan"),
        ("pq_probe.py", "--probe-tls"),
        ("scanners/pin_drift.py", "aak pin"),
        ("scanners/session_splice.py", "--sessions"),
        ("scanners/mcp_server_card.py", "AAK_FETCH_SERVER_CARD_URL"),
        ("scanners/known_vulns.py", "aak update"),
        ("scanners/known_vulns_launch.py", "aak update"),
        ("scanners/malicious_releases.py", "aak update"),
        ("scanners/malicious_extensions.py", "aak update"),
        ("scanners/host_versions.py", "--machine"),
    ],
)
def test_every_rule_an_opt_in_module_emits_has_its_mode(relative: str, mode: str) -> None:
    literals = _rule_literals(PACKAGE / relative)
    assert literals, relative
    for rule_id in literals:
        assert cb.RULE_DETECTION[rule_id].opt_in == mode, (relative, rule_id)


def test_llm_scan_gap_rule_has_its_mode() -> None:
    """AAK-LLM-002's id lives in models.py, not in llm_scan.py's literals."""
    assert cb.rule_mode(LLM_INCOMPLETE_RULE_ID) == "opt-in: --llm-scan"


def test_verify_secrets_rules_are_the_ones_verification_checks() -> None:
    literals = _rule_literals(PACKAGE / "verification.py")
    verified = {r for r, d in cb.RULE_DETECTION.items() if d.opt_in == "--verify-secrets"}
    assert verified <= literals


def test_rule_mode_labels() -> None:
    assert cb.rule_mode("AAK-MCP-001") == "static"
    assert cb.rule_mode("AAK-LLM-001") == "opt-in: --llm-scan"
    assert cb.rule_mode("AAK-RUGPULL-002") == "opt-in: aak pin"
    assert cb.rule_mode("AAK-PQC-PROBE-001") == "opt-in: --probe-tls"
    assert cb.rule_mode("AAK-AGENT-COMPOSE-002") == "static; opt-in: --sessions"
    assert cb.rule_mode("AAK-MCP-CARD-003") == "static; opt-in: AAK_FETCH_SERVER_CARD_URL"
    assert cb.rule_mode_note("AAK-MCP-001") == ""


# ---------------------------------------------------------------------------
# Every opt-in mode is real
# ---------------------------------------------------------------------------


def test_every_opt_in_mode_exists() -> None:
    scan_options = {opt for param in cli.commands["scan"].params for opt in getattr(param, "opts", [])}
    sources = "\n".join(p.read_text(encoding="utf-8") for p in PACKAGE.rglob("*.py"))
    for name, mode in cb.OPT_IN_MODES.items():
        if mode.kind == "flag":
            assert name in scan_options, name
        elif mode.kind == "command":
            assert name.startswith("aak ") and name[4:] in cli.commands, name
        else:
            assert mode.kind == "env", name
            assert re.search(r"environ\.get\(\s*[\"']" + re.escape(name), sources), name


def test_every_reference_field_is_a_taxonomy_or_says_why_not() -> None:
    """A new framework field (atlas_references, ...) must add its table and rows here."""
    fields = {f.name for f in dataclasses.fields(RuleDefinition) if f.name.endswith("_references")}
    assert set(cb.REFERENCE_FIELDS) == set(cb.TAXONOMIES)
    assert fields == set(cb.REFERENCE_FIELDS.values()) | set(cb.NOT_A_TAXONOMY)


# ---------------------------------------------------------------------------
# The out-of-scope register
# ---------------------------------------------------------------------------


def test_out_of_scope_register_rows_are_complete() -> None:
    rows = cb.OUT_OF_SCOPE
    assert len(rows) >= 22
    assert len({row.item for row in rows}) == len(rows)
    for row in rows:
        assert row.kind in cb.OUT_OF_SCOPE_KINDS, row.item
        assert row.item.strip() and row.why.strip() and row.instead.strip(), row.item
        # The register is copied without the report's links to other vendors' sites.
        for text in (row.item, row.why, row.instead, row.revisit):
            assert "http" not in text and "](" not in text, row.item


def test_out_of_scope_page_lists_every_row_and_is_linked() -> None:
    page = (REPO / "docs" / "coverage" / "out-of-scope.md").read_text(encoding="utf-8")
    for row in cb.OUT_OF_SCOPE:
        assert f"| {row.item} |" in page, row.item
    for linking in (
        "docs/coverage/owasp-agentic-top10.md",
        "docs/coverage/owasp-mcp-top10.md",
        "docs/coverage/owasp-agentic-skills-top10.md",
    ):
        assert "](./out-of-scope.md)" in (REPO / linking).read_text(encoding="utf-8"), linking
    assert "](./coverage/out-of-scope.md)" in (REPO / "docs" / "roadmap.md").read_text(encoding="utf-8")
    assert "](./coverage/out-of-scope.md)" in (REPO / "docs" / "owasp-agentic-coverage.md").read_text(
        encoding="utf-8"
    )
    nav = (REPO / "mkdocs.yml").read_text(encoding="utf-8")
    for page_path in (
        "coverage/out-of-scope.md",
        "coverage/owasp-agentic-top10.md",
        "coverage/owasp-mcp-top10.md",
        "coverage/owasp-agentic-skills-top10.md",
    ):
        assert page_path in nav, page_path


# ---------------------------------------------------------------------------
# Every generated surface carries the same labels
# ---------------------------------------------------------------------------


def test_coverage_pages_show_the_label_beside_every_rule_count() -> None:
    gen = _load_script("gen_coverage")
    for render, table in (
        (gen.render_agentic, cb.TAXONOMIES["owasp_agentic"]),
        (gen.render_mcp, cb.TAXONOMIES["owasp_mcp"]),
        (gen.render_ast, cb.TAXONOMIES["owasp_ast"]),
    ):
        text = render()
        assert "| Full |" not in text and "Partial" not in text
        for code in table:
            row = next(line for line in text.splitlines() if line.startswith(f"| **{code}** |"))
            assert f"| {cb.markdown_label(code)} |" in row, code
            assert f"### {code}: " in text, code


def test_owasp_agentic_page_and_readme_block_match_the_generator() -> None:
    gen = _load_script("gen_owasp_coverage")
    coverage = gen.build_coverage()
    page = (REPO / "docs" / "owasp-agentic-coverage.md").read_text(encoding="utf-8")
    assert page == gen.render_markdown(coverage), "run python scripts/gen_owasp_coverage.py"
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    block = readme.split("<!-- owasp-coverage:start -->\n", 1)[1].split("\n<!-- owasp-coverage:end -->", 1)[0]
    assert block == gen.render_readme_snippet(coverage), "run python scripts/gen_owasp_coverage.py"
    for code in cb.TAXONOMIES["owasp_agentic"]:
        assert f"| {cb.short_label(code)} |" in block, code
        assert f"| {cb.markdown_label(code)} |" in page, code


def test_short_label_names_each_mode_once() -> None:
    assert cb.short_label("ASI06") == "static, gap, dynamic"
    assert cb.short_label("ASI02") == "static, opt-in, dynamic"
    assert cb.short_label("AST09") == "organisational"


def test_public_json_carries_each_entry_s_facets() -> None:
    payload = json.loads((REPO / "public" / "owasp-agentic-coverage.json").read_text(encoding="utf-8"))
    assert payload["schema_version"] == "1"
    for row in payload["coverage"]:
        assert row["detection"] == cb.facet_dicts(row["asi_id"]), row["asi_id"]


def test_coverage_json_carries_boundaries_and_rule_modes() -> None:
    committed = json.loads((REPO / "docs" / "coverage.json").read_text(encoding="utf-8"))
    assert committed["boundaries"] == json.loads(json.dumps(cb.boundaries_json()))
    rows = {row["rule_id"]: row for row in committed["rules"]}
    assert rows["AAK-LLM-001"]["detection"] == "opt-in: --llm-scan"
    assert rows["AAK-MCP-001"]["detection"] == "static"
    assert "Detection" in coverage_map.render_markdown()


def test_site_page_labels_runtime_only_rows_dynamic() -> None:
    page = _load_script("build_coverage_page")
    mark, detection = page._airs_status({"status": "runtime-only", "aak_rule_ids": []})
    assert detection == "dynamic: out of scope" and "runtime-only" not in mark
    _mark, detection = page._airs_status({"status": "covered", "aak_rule_ids": ["AAK-MCP-001"]})
    assert detection == "static"
    html = (REPO / "site" / "coverage" / "index.html").read_text(encoding="utf-8")
    assert ">runtime-only<" not in html and "dynamic: out of scope" in html
    assert page.OUT_OF_SCOPE_URL in html


def test_console_owasp_report_shows_the_label_beside_the_count() -> None:
    text = format_results(ScanResult())
    for code in ("ASI01", "ASI06", "MCP03:2025"):
        line = next(line for line in text.splitlines() if line.strip().startswith(code + " "))
        assert f"[{cb.label(code)}]" in line, line
