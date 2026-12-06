"""Add the OpenSSF Best Practices badge to README.md once the project has a number.

bestpractices.dev assigns a project number at sign-up, and the badge URL needs
it. Until then the README carries no Best Practices badge at all, rather than
one pointing at a project that does not exist. With the number:

    python scripts/add_best_practices_badge.py 12345

puts the badge on the line after the OpenSSF Scorecard badge. A README that
already has a Best Practices badge is left as it is.

Exit codes: 0 when the badge was added or was already there, 2 when the README
has no Scorecard badge line to put it after.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

README = Path(__file__).resolve().parent.parent / "README.md"

#: The Scorecard badge's own line, which the new badge follows.
SCORECARD_LINE = re.compile(
    r'^(?P<indent>[ \t]*)<a href="https://scorecard\.dev/viewer/\?uri='
    r'github\.com/sattyamjjain/agent-audit-kit">.*$',
    re.MULTILINE,
)

#: Any Best Practices badge, whatever its number.
EXISTING_BADGE = re.compile(r"bestpractices\.dev/(?:en/)?projects/")


def badge_html(project: int) -> str:
    """The badge for bestpractices.dev project ``project``."""
    url = f"https://www.bestpractices.dev/projects/{project}"
    return f'<a href="{url}"><img src="{url}/badge" alt="OpenSSF Best Practices"></a>'


def add_badge(text: str, project: int) -> str:
    """Return ``text`` with the badge after the Scorecard badge.

    Raises:
        ValueError: ``project`` is not a positive number, or ``text`` has no
            Scorecard badge line.
    """
    if project < 1:
        raise ValueError(f"project number must be positive, got {project}")
    if EXISTING_BADGE.search(text):
        return text
    match = SCORECARD_LINE.search(text)
    if match is None:
        raise ValueError("README.md has no OpenSSF Scorecard badge line")
    line = f"\n{match.group('indent')}{badge_html(project)}"
    return text[: match.end()] + line + text[match.end():]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("project", type=int, help="the number bestpractices.dev assigned")
    parser.add_argument("--readme", type=Path, default=README, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    text = args.readme.read_text(encoding="utf-8")
    try:
        new = add_badge(text, args.project)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if new == text:
        print("README.md already has a Best Practices badge; nothing changed.")
        return 0
    args.readme.write_text(new, encoding="utf-8")
    print(f"Added the Best Practices badge for project {args.project} to README.md.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
