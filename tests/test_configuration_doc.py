"""docs/reference/configuration.md lists every key in the config-key registry, and only those.

The registry (`agent_audit_kit/commands/_config_keys.py`) is held to the code by
`tests/test_config_keys.py`, which fails on a key read from a config without a
row; this file holds the page to the registry, row by row, so a key nobody can
find and a row for a key nothing reads are both caught. Until the registry
existed this test read the keys out of `_common.py` and `suppression/` with a
regex, so the `gate:` keys, read in `gate/settings.py`, could not be documented.
"""

from __future__ import annotations

import re
from pathlib import Path

from agent_audit_kit.commands._config_keys import CONFIG_KEYS

REPO = Path(__file__).resolve().parent.parent
PAGE = REPO / "docs" / "reference" / "configuration.md"
_ROW_RE = re.compile(r"^\| `([a-z_-]+)` \|", re.M)
_FLAG_RE = re.compile(r"^\| (?:`-\w`, )?`(--[a-z0-9-]+)", re.M)


def _region(name: str) -> str:
    text = PAGE.read_text(encoding="utf-8")
    return text.split(f"<!-- {name}:begin -->", 1)[1].split(f"<!-- {name}:end -->", 1)[0]


def test_every_file_key_has_a_row_and_every_row_is_a_key() -> None:
    expected = [k.name for k in CONFIG_KEYS if k.repo_settable and "." not in k.name]
    assert _ROW_RE.findall(_region("config-keys")) == expected
    assert {"waivers", "baseline", "inline-suppressions", "sarif-suppressed", "gate"} <= set(expected)


def test_the_gate_keys_have_rows() -> None:
    expected = [k.name.split(".", 1)[1] for k in CONFIG_KEYS if k.name.startswith("gate.")]
    assert _ROW_RE.findall(_region("config-gate")) == expected == ["fail-on", "on-failure", "shell"]


def test_every_command_line_only_setting_has_a_row() -> None:
    expected = [k.flag for k in CONFIG_KEYS if not k.repo_settable]
    assert _FLAG_RE.findall(_region("config-cli-only")) == expected
    assert "--output" in expected
