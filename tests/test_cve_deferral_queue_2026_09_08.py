"""The seven CVEs that sat under ``cve-deferred`` until 2026-09-08.

Five new pins plus one raised floor, closing #656, #690, #691, #692, #695,
#696, #697, #698 and #703. Every one of them had been dispositioned as "a bug
inside a third-party server's binary, no consumer-side signal" — which is true
of the *defect* and false of the *dependency*. What actually released them was
checking the registries, and in three cases the check changed the fix:

* **postgres-mcp CVE-2026-85620** has no fixed release at all. Upstream's newest
  tag is v0.3.0 and the security issue (#178) is still open, so the deferral's
  "version floor to 0.3.1+" pointed at a version that does not exist. npm also
  carries an unrelated ``postgres-mcp`` on 1.0.x, so presence-only would flag
  that project's dependents forever — the MCPHub trap. The 0.4.0 floor separates
  the two by version line and is asserted here in both directions.
* **ContextForge CVE-2026-77822** has no CPE range in NVD and no GitHub advisory;
  the project's advisory list stops at a v1.0.8 patched-version. IBM's own
  bulletin says affected ``<= v1.0.8``, fixed ``v1.0.9``. A floor taken from
  either open source alone ships one release short, so 1.0.8 is asserted to fire.
* **langflow CVE-2026-9186** affects 1.0.0–1.11.2, and the rule already carried a
  1.11.0 floor for CVE-2026-12940. Left alone it would have called 1.11.0, 1.11.1
  and 1.11.2 patched. The regression is stated below in the form it would have
  shipped in, so a later "simplification" back to 1.11.0 fails loudly.

``knowns`` is the control that is nearly simple: its only wrinkle is a one-version
name collision with a PyPI stub, resolved by an ``introduced`` bound.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import mcp_cve_pins_2026_07 as pins

TOOLUNIVERSE = "AAK-MCP-TOOLUNIVERSE-CVE-2026-81096-001"
CONTEXTFORGE = "AAK-MCP-CONTEXTFORGE-CVE-2026-77822-001"
POSTGRES_MCP = "AAK-MCP-POSTGRESMCP-CVE-2026-85620-001"
AWS_POSTGRES = "AAK-MCP-AWSPOSTGRES-CVE-2026-85787-001"
KNOWNS = "AAK-MCP-KNOWNS-CVE-2026-86439-001"
LANGFLOW = "AAK-MCP-LANGFLOW-CVE-2026-12940-001"

AWS_SEC_AGENT = "AAK-MCP-AWSSECAGENT-CVE-2026-87913-001"
WAVE = (TOOLUNIVERSE, CONTEXTFORGE, POSTGRES_MCP, AWS_POSTGRES, KNOWNS)


def _fired(tmp_path: Path) -> set[str]:
    return {f.rule_id for f in pins.scan(tmp_path)[0]}


def _npm(tmp_path: Path, **deps: str) -> set[str]:
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": deps}), encoding="utf-8"
    )
    return _fired(tmp_path)


def _pypi(tmp_path: Path, line: str) -> set[str]:
    (tmp_path / "requirements.txt").write_text(line + "\n", encoding="utf-8")
    return _fired(tmp_path)


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("rule_id", WAVE)
def test_rule_is_registered(rule_id: str) -> None:
    assert rule_id in RULES, f"{rule_id} pinned but never registered"


@pytest.mark.parametrize("rule_id", WAVE)
def test_rule_cites_its_cve(rule_id: str) -> None:
    assert RULES[rule_id].cve_references, f"{rule_id} cites no CVE"


def test_contextforge_rule_cites_all_five_cves() -> None:
    """One floor closes five issues; the rule has to say so, or four of the
    five disclosures have no rule that names them.

    CVE-2026-78573 (default credentials, 1.0.0-1.0.7, CRITICAL 9.8) arrived on
    2026-09-11 already below the 1.0.9 floor, so no version logic changed -- only
    the rule text and its severity, which rose to CRITICAL.
    """
    cves = set(RULES[CONTEXTFORGE].cve_references)
    assert cves == {
        "CVE-2026-77822", "CVE-2026-18905", "CVE-2026-18486", "CVE-2026-18489",
        "CVE-2026-78573",
        # 2026-09-19: CVE-2026-53710 (python_sandbox_server sandbox escape to
        # subprocess.Popen, CRITICAL 10.0) is fixed at 1.0.2, below the 1.0.9
        # floor, so it joined the same rule rather than gaining a pin.
        "CVE-2026-53710",
        # 2026-10-15: CVE-2026-53709 (the published default JWT key, CRITICAL 9.8,
        # fixed 1.0.2) and CVE-2026-53711 (Admin UI stored XSS, fixed 0.3.1), both
        # below the floor. tests/test_cve_triage_2026_10_15.py holds their proof.
        "CVE-2026-53709",
        "CVE-2026-53711",
        # 2026-10-20: CVE-2026-8355 (an OAuth token-URL SSRF, fixed 1.0.6), below
        # the floor too. tests/test_cve_triage_2026_10_20.py holds its proof.
        "CVE-2026-8355",
        # 2026-12-24: IBM's September records CVE-2026-11918 (fixed 1.0.5) and
        # CVE-2026-77825 (fixed 1.0.9), mapped by the ContextForge CNA row.
        # tests/test_cve_batch_2026_12_24.py holds their proof.
        "CVE-2026-11918",
        "CVE-2026-77825",
    }


# ---------------------------------------------------------------------------
# ToolUniverse — CVE-2026-81096 (the CRITICAL 10.0 that opened the queue)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("version,fires", [
    ("1.2.6", True),    # the newest affected release
    ("1.2.1", True),
    ("1.0.0", True),
    ("1.3.0", False),   # bearer auth + loopback bind + hardened attribute checks
    ("1.4.1", False),
])
def test_tooluniverse_floor(tmp_path: Path, version: str, fires: bool) -> None:
    assert (TOOLUNIVERSE in _pypi(tmp_path, f"tooluniverse=={version}")) is fires


def test_tooluniverse_unpinned_fires(tmp_path: Path) -> None:
    assert TOOLUNIVERSE in _pypi(tmp_path, "tooluniverse")


def test_tooluniverse_rule_is_critical() -> None:
    assert RULES[TOOLUNIVERSE].severity.value == "critical"


def test_tooluniverse_rule_states_it_is_a_pin_not_a_sandbox_detector() -> None:
    """The pin closes the CVE; it does not detect deny-list sandboxes. Saying so
    in `limitations` is what keeps the coverage claim honest."""
    assert "sandbox-escape pattern" in RULES[TOOLUNIVERSE].limitations


# ---------------------------------------------------------------------------
# ContextForge — the floor NVD and GitHub both under-report
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("version,fires,why", [
    ("1.0.6", True, "CVE-2026-18905 range"),
    ("1.0.7", True, "CVE-2026-18486 range"),
    ("1.0.8", True, "CVE-2026-77822 / CVE-2026-18489 — the release the GitHub "
                    "advisory list would have made us call patched"),
    ("1.0.9", False, "IBM's stated fix"),
    ("1.0.10", False, "above the fix"),
])
def test_contextforge_floor(tmp_path: Path, version: str, fires: bool, why: str) -> None:
    assert (CONTEXTFORGE in _pypi(
        tmp_path, f"mcp-contextforge-gateway=={version}")) is fires, why


# ---------------------------------------------------------------------------
# postgres-mcp — no fix upstream, and a same-name project on npm
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("version", ["0.1.0", "0.2.1", "0.3.0"])
def test_every_published_postgres_mcp_release_fires(tmp_path: Path, version: str) -> None:
    """There is no patched release: upstream issue #178 is open and v0.3.0 is
    still the newest tag, so the whole published 0.x line is affected."""
    assert POSTGRES_MCP in _pypi(tmp_path, f"postgres-mcp=={version}")


@pytest.mark.parametrize("version", ["1.0.0", "1.0.4"])
def test_unrelated_npm_postgres_mcp_never_fires(tmp_path: Path, version: str) -> None:
    """npm `postgres-mcp` is a different project — a type-safe multi-database MCP
    server on the 1.0.x line. A presence-only pin would flag its dependents
    permanently for someone else's CVE. This is the MCPHub failure mode."""
    assert POSTGRES_MCP not in _npm(tmp_path, **{"postgres-mcp": version})


def test_postgres_mcp_does_not_fire_on_the_server_packages(tmp_path: Path) -> None:
    """`postgres-mcp-server` and `awslabs.postgres-mcp-server` are distinct
    packages that merely share a prefix."""
    fired = _pypi(tmp_path, "awslabs.postgres-mcp-server==1.1.7")
    assert POSTGRES_MCP not in fired


def test_postgres_mcp_remediation_does_not_recommend_the_unverified_twin() -> None:
    """PyPI `postgres-mcp-pro` (0.4.0-0.4.2) shares the product's marketing name
    and summary but declares no repository and is not referenced upstream.
    Recommending it would be recommending a package we have not identified —
    the exact failure this scanner exists to catch."""
    rule = RULES[POSTGRES_MCP]
    assert "postgres-mcp-pro" not in rule.remediation
    assert "least-privilege" in rule.remediation


# ---------------------------------------------------------------------------
# awslabs postgres-mcp-server — the straightforward one
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("version,fires", [
    ("1.1.6", True), ("1.1.2", True), ("1.1.7", False), ("1.2.0", False),
])
def test_awslabs_postgres_floor(tmp_path: Path, version: str, fires: bool) -> None:
    assert (AWS_POSTGRES in _pypi(
        tmp_path, f"awslabs.postgres-mcp-server=={version}")) is fires


# ---------------------------------------------------------------------------
# knowns — the one-version name collision, and the floor that went away
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("version,fires", [
    ("0.29.1", True),   # the release CVE-2026-86439 cites
    ("0.8.3", True),
    ("0.1.1", True),    # lowest npm release the introduced bound still covers
    ("0.30.0", True),   # CVE-2026-86439's fix, but CVE-2026-88938 still applies
    ("0.33.0", True),   # the last release CVE-2026-88938 names
    ("0.34.1", True),   # newer, and not confirmed fixed by the advisory or NVD
])
def test_knowns_fires_on_every_published_version(
    tmp_path: Path, version: str, fires: bool
) -> None:
    """0.30.0 and 0.33.0 used to be asserted NOT to fire.

    CVE-2026-88938 (2026-09-10) is scoped "through 0.33.0", and its advisory
    (GHSA-5cj9-fcqq-g2h7) names no patched version. npm has published 0.34.0 and
    0.34.1 since, and neither source says they fix it, so no version clears the
    rule. The pin is presence-only and this test says so rather than being
    deleted: if a fix is confirmed and someone restores a floor, the patched
    version belongs here as a False.
    """
    assert (KNOWNS in _npm(tmp_path, knowns=version)) is fires


def test_knowns_evidence_names_no_newest_release(tmp_path: Path) -> None:
    """The evidence said "0.33.0 is newest and affected" after npm published
    0.34.0 and 0.34.1 (2026-09-22, 2026-09-28). A newest version goes stale with
    every release, so the text names the advisory's range instead."""
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"knowns": "0.34.1"}}), encoding="utf-8"
    )
    evidence = [f.evidence for f in pins.scan(tmp_path)[0] if f.rule_id == KNOWNS]
    assert len(evidence) == 1
    assert "newest" not in evidence[0]
    assert "through 0.33.0" in evidence[0]
    rule = RULES[KNOWNS]
    assert "newest" not in rule.description and "newest" not in rule.remediation


def test_knowns_pin_is_presence_only_because_no_fix_exists() -> None:
    """The floor is None deliberately, not by omission."""
    from agent_audit_kit.scanners.mcp_cve_pins_2026_07 import _PINS

    pin = next(p for p in _PINS if p.rule_id == KNOWNS)
    assert pin.floor is None
    assert pin.introduced == (0, 1, 1), "the PyPI-stub bound must survive"


def test_presence_only_pin_still_honours_its_introduced_bound() -> None:
    """`_fires` returned True on `floor is None` before checking `introduced`.

    That was unreachable while no presence-only pin carried the bound. `knowns`
    is the first that does, and without the reordering the PyPI stub at 0.1.0
    starts being flagged again for someone else's CVE.
    """
    from agent_audit_kit.scanners.mcp_cve_pins_2026_07 import _PINS, _fires

    pin = next(p for p in _PINS if p.rule_id == KNOWNS)
    assert _fires(pin, (0, 33, 0)) is True
    assert _fires(pin, (0, 1, 0)) is False


def test_knowns_does_not_fire_on_the_pypi_stub(tmp_path: Path) -> None:
    """PyPI `knowns` has exactly one release, 0.1.0, described "Add your
    description here". npm's history starts at 0.1.0 too, so the two identities
    overlap at exactly one version; `introduced=(0, 1, 1)` trades npm's single
    0.1.0 release for never flagging the stub."""
    assert KNOWNS not in _pypi(tmp_path, "knowns==0.1.0")


def test_knowns_stays_off_prefixed_siblings(tmp_path: Path) -> None:
    assert KNOWNS not in _npm(tmp_path, **{"knowns-cli": "0.1.0"})


# ---------------------------------------------------------------------------
# langflow — the raised floor, stated as the regression it prevents
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("version", ["1.11.0", "1.11.1", "1.11.2"])
def test_langflow_versions_the_old_floor_called_patched(tmp_path: Path, version: str) -> None:
    """CVE-2026-9186 affects 1.0.0-1.11.2. The rule's previous 1.11.0 floor —
    correct for CVE-2026-12940 — marks all three of these patched. If anyone
    lowers the floor back to 1.11.0 to "simplify", this fails rather than
    going quiet."""
    assert LANGFLOW in _pypi(tmp_path, f"langflow=={version}")


@pytest.mark.parametrize("version,fires", [
    # 1.11.3 was the floor until 2026-09-11. CVE-2026-85025 / CVE-2026-78575 /
    # CVE-2026-81941 are all scoped 1.0.0-1.11.5, which made 1.11.6 the release
    # that cleared the rule until 2026-10-05, when CVE-2026-101861 (1.0.16-1.11.6)
    # moved the floor to 1.12.0, and on 2026-10-30 IBM's CVE-2026-110186 and its
    # batch (1.0.0-1.12.8) moved it to 1.13.0.
    ("1.10.1", True), ("1.11.3", True), ("1.11.5", True),
    ("1.11.6", True), ("1.12.0", True), ("1.12.8", True), ("1.13.0", False), ("0.9.9", False),
])
def test_langflow_floor_bounds(tmp_path: Path, version: str, fires: bool) -> None:
    assert (LANGFLOW in _pypi(tmp_path, f"langflow=={version}")) is fires


def test_langflow_rule_cites_the_new_cve() -> None:
    assert "CVE-2026-9186" in RULES[LANGFLOW].cve_references


# ---------------------------------------------------------------------------
# Cross-cutting: a clean project stays clean
# ---------------------------------------------------------------------------

def test_no_wave_rule_fires_on_a_patched_project(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(
        "tooluniverse==1.4.1\n"
        "mcp-contextforge-gateway==1.0.10\n"
        "awslabs.postgres-mcp-server==1.2.0\n"
        "langflow==1.13.0\n"
        "awslabs.security-agent-mcp-server==0.2.1\n",
        encoding="utf-8",
    )
    # `knowns` is deliberately absent. It used to be pinned at 0.33.0 here as the
    # patched version; CVE-2026-88938 covers through 0.33.0 with no fixed release,
    # so no pin of it belongs in a "fully patched" fixture. Putting one back would
    # make this test assert that a presence-only pin does not fire, which is the
    # opposite of what that pin means.
    patched = set(WAVE) | {LANGFLOW, AWS_SEC_AGENT}
    patched.discard(KNOWNS)
    assert not (_fired(tmp_path) & patched)


# ---------------------------------------------------------------------------
# Threat-shape fidelity: the rule text must not outrun the advisory
# ---------------------------------------------------------------------------

def test_knowns_description_does_not_outrun_nvd() -> None:
    """Shipped in v0.3.96 saying the traversal reaches files "anywhere the server
    process can reach". NVD does not say that. It says the traversal reads,
    creates, overwrites and deletes files *outside the project directory*, and
    then scopes the reach to "arbitrary Markdown files accessible to the server
    process" — which follows from the defect sitting in two Markdown-backed
    stores.

    The gap is small and the direction is what matters: a rule that overstates its
    own CVE is a rule a reader cannot check against the advisory, and this scanner's
    whole claim is that its findings trace to something real. Caught by re-reading
    NVD after shipping, which is why the assertion exists rather than a comment.
    """
    d = RULES[KNOWNS].description
    assert "anywhere the server process can reach" not in d
    assert "outside the project directory" in d
    assert "arbitrary Markdown files accessible to the server process" in d


def test_tooluniverse_pin_does_not_claim_to_detect_the_defect() -> None:
    """A pin says "this dependency is at a vulnerable version". It does not say
    "we detect the sandbox escape". Where the two could be confused, the rule has
    to say which one it is."""
    r = RULES[TOOLUNIVERSE]
    assert "detects" not in (r.description + r.remediation)
    assert "Dependency-level detection only" in r.limitations
    assert "not on the sandbox-escape pattern itself" in r.limitations


def test_postgres_mcp_names_the_twin_only_to_exclude_it() -> None:
    """`postgres-mcp-pro` appears in the description on purpose — a reader who
    finds a same-named package on PyPI at a higher version needs to be told why
    it is not the upgrade target. The failure mode is naming it in the
    *remediation*, where it reads as advice."""
    r = RULES[POSTGRES_MCP]
    assert "postgres-mcp-pro" in r.description
    assert "not treated here as a verified upgrade target" in r.description
    assert "postgres-mcp-pro" not in r.remediation


# ---------------------------------------------------------------------------
# AWS Security Agent MCP server — CVE-2026-87913 (2026-09-10 wave)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("version,fires", [
    ("0.1.0", True), ("0.1.5", True),   # every pre-fix release
    ("0.2.0", False),                   # the vendor fix
    ("0.2.1", False),                   # newest at triage time
])
def test_aws_security_agent_floor(tmp_path: Path, version: str, fires: bool) -> None:
    assert (AWS_SEC_AGENT in _pypi(
        tmp_path, f"awslabs.security-agent-mcp-server=={version}")) is fires


def test_aws_security_agent_fixtures_behave(tmp_path: Path) -> None:
    root = Path(__file__).parent / "fixtures" / "cves" / "cve-2026-87913-aws-security-agent-mcp"
    assert AWS_SEC_AGENT in _fired(root / "vulnerable")
    assert AWS_SEC_AGENT not in _fired(root / "patched")


def test_aws_security_agent_remediation_says_upgrading_is_not_enough() -> None:
    """NVD is explicit that the fix does not release a bucket name someone else
    already registered. A remediation that stops at "upgrade" would leave the
    reader exposed to exactly the disclosed attack."""
    r = RULES[AWS_SEC_AGENT].remediation
    assert "owned by your account" in r
    assert "0.2.0" in r
