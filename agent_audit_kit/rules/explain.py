"""Text that explains a rule to a reader, rendered from the registry and the code.

So far one piece: how to suppress a finding of a rule, which each rule's help
page shows under "Suppress a finding" (`scripts/rule_pages.py`). Whether an
`aak-ignore` comment can suppress the rule comes from
`suppression.policy.inline_allowed`, the same test the scan applies, so the page
cannot promise a comment the scan would refuse.
"""

from __future__ import annotations

from agent_audit_kit.suppression.policy import inline_allowed

__all__ = ["HOW_TO_PATH", "suppress_text"]

#: The how-to page, from the docs root.
HOW_TO_PATH = "how-to/suppress-and-baseline.md"

_FENCE = "`" * 3


def _waiver_yaml(rule_id: str) -> list[str]:
    return [
        f"{_FENCE}yaml",
        "# .agent-audit-kit.yml",
        "waivers:",
        f"  - rule: {rule_id}",
        "    path: path/to/the/file",
        "    reason: why this finding is accepted",
        "    owner: team@example.com",
        "    expires: 2027-12-31",
        _FENCE,
    ]


def suppress_text(rule_id: str, *, docs_prefix: str = "../") -> str:
    """Markdown for the "Suppress a finding" section of `rule_id`'s page.

    ``docs_prefix`` is the path from the page to the docs root, so the link to
    the how-to page resolves from where the page is built (`rules/<ID>.md`).
    """
    how_to = f"[Suppress findings and adopt a baseline]({docs_prefix}{HOW_TO_PATH})"
    if inline_allowed(rule_id):
        lines = [
            "To accept one finding, add an `aak-ignore` comment on the flagged line, or in the "
            "comment block just above it, naming the rule and saying why:",
            "",
            f"{_FENCE}text",
            f"# aak-ignore: {rule_id} the reason this finding is accepted",
            _FENCE,
            "",
            "Use the comment marker of the file (`#`, `//` or `--`). JSON and Markdown have none "
            "AAK reads, so a finding there takes a waiver in `.agent-audit-kit.yml`, with an owner "
            "and an end date:",
        ]
    else:
        lines = [
            "This rule judges text an agent reads, or a release a malware feed lists, and that text "
            "could carry a comment of its own, so an `aak-ignore` comment does not suppress it. "
            "Accept a finding with a waiver in `.agent-audit-kit.yml`, with an owner and an end date:",
        ]
    lines += [""] + _waiver_yaml(rule_id) + [
        "",
        "`path` and `fingerprint` (a prefix of the finding's fingerprint, which `aak scan -v` "
        f"prints) narrow the waiver to one file or one line. {how_to} covers waivers, the "
        "baseline and what each report shows.",
    ]
    return "\n".join(lines)
