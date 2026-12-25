"""The advisories an AAK-KNOWN-VULN-001 or -003 finding names, each at its own level.

Since 25 Dec 2026 one feed finding names every advisory of a release in one place and
carries the highest level among them (`known_vulns`, "One finding per release and
place"). A test that states each advisory's severity reads it here, from the finding's
`FeedGroup`, not from the finding's severity, which is the highest of them.
"""

from __future__ import annotations

from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.scanners import known_vulns


def advisories(finding: Finding) -> list[tuple[str, Severity]]:
    """(the text naming one advisory, the level the finding carries for it), for each
    advisory the finding names; a finding with no group (AAK-KNOWN-VULN-002's, or any
    other rule's) is one advisory, its evidence at its severity."""
    group = known_vulns.feed_group(finding)
    if group is None:
        return [(finding.evidence, finding.severity)]
    return [(part.text, Severity[part.level]) for part in group.parts]
