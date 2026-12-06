"""Where a rule's documentation lives, for every report that links to it.

SARIF puts `help_uri(rule_id)` in each rule's `helpUri`, and the JSON report in
each finding's `helpUri`. Keep the URLs stable: SARIF ingesters cache `helpUri`
and follow it from GitHub's Security tab.
"""

from __future__ import annotations

__all__ = ["DOCS_URL", "HELP_URI_BASE", "help_uri", "rule_help_uri"]

#: The documentation site's root, served from the gh-pages branch.
DOCS_URL = "https://sattyamjjain.github.io/agent-audit-kit/docs/"

# Public rule-doc URL per finding.
#
# This pointed at agent-audit-kit.dev until 2026-09-05, on a domain that has
# never been registered (NXDOMAIN: no NS, A or MX), so every "more info" link
# the Security tab offered was dead. It now points at the published docs site,
# which is served from the gh-pages branch and resolves.
#
# Every rule links to its own page, `<base>/<rule id>/`. The page exists for
# every registered rule because the docs build generates it from the registry:
# scripts/rule_pages.py renders one per rule and scripts/mkdocs_hooks.py adds
# them to the build, and a rule with a hand-written docs/rules/<id>.md keeps that
# text on its page.
#
# This used to link only the rules that had a hand-written page (13 of 388) and
# send the rest to the rules index, because a per-rule URL with no page behind it
# is a 404. A frozen set in this package recorded which rules had one. The set is
# gone: "which rules have a page" can no longer differ from "which rules exist".
# tests/test_rule_pages.py builds the site and fails unless each registered
# rule's page sits exactly where this URL points.
#
# A rule's page is published when the docs are rebuilt, which is why
# mcp-security-index.yml also deploys on a change to agent_audit_kit/: a rule
# merged on a Tuesday must not 404 from its own "more info" link until Monday.
HELP_URI_BASE = DOCS_URL + "rules"


def help_uri(rule_id: str) -> str:
    """The rule's own help page.

    The trailing slash matters: the docs site is MkDocs with directory URLs, so
    `/rules/AAK-FOO-001` redirects and `/rules/AAK-FOO-001/` is the canonical
    address an ingester should cache.
    """
    return f"{HELP_URI_BASE}/{rule_id}/"


def rule_help_uri(rule_id: str) -> str | None:
    """Where a report links a finding of `rule_id`: AAK's page for its own rule, a
    custom rule's `help-uri` (None when it sets none), and None for an id no rule has.

    A custom rule is found while the scan that loaded it runs (`rules.lookup`).
    """
    from agent_audit_kit.rules.lookup import lookup

    rule = lookup(rule_id)
    if rule is None:
        return None
    if getattr(rule, "origin", "") == "custom":
        return getattr(rule, "help_uri", "") or None
    return help_uri(rule_id)
