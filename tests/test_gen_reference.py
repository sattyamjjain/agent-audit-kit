"""The configuration and environment reference pages match the two registries.

`scripts/gen_reference.py --check` is what `make reference-check` and the CI
`counts` job run; this asserts the same, so the suite fails on a stale page too.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO = Path(__file__).resolve().parent.parent


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("gen_reference", REPO / "scripts" / "gen_reference.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("gen_reference", module)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("page", ["configuration.md", "environment.md"])
def test_the_committed_page_is_what_the_registry_writes(page: str) -> None:
    gen = _script()
    path = REPO / "docs" / "reference" / page
    text = path.read_text(encoding="utf-8")
    assert gen.rendered(path, text) == text, "run `make reference` and commit the result"


def test_check_names_a_stale_page(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    gen = _script()
    page = tmp_path / "environment.md"
    page.write_text(
        (REPO / "docs" / "reference" / "environment.md").read_text(encoding="utf-8").replace("`NO_COLOR`", "`NO_COLOUR`"),
        encoding="utf-8",
    )
    gen.REGIONS[page] = gen.REGIONS[gen.ENV_PAGE]
    try:
        assert gen.check([page]) == 1
    finally:
        del gen.REGIONS[page]
    assert "run `make reference`" in capsys.readouterr().out


def test_every_variable_and_key_reaches_its_page() -> None:
    from agent_audit_kit.commands._config_keys import CONFIG_KEYS
    from agent_audit_kit.envvars import ENV_VARS

    env = (REPO / "docs" / "reference" / "environment.md").read_text(encoding="utf-8")
    config = (REPO / "docs" / "reference" / "configuration.md").read_text(encoding="utf-8")
    assert [v.name for v in ENV_VARS if f"| `{v.name}` |" not in env] == []
    assert [k.name for k in CONFIG_KEYS if k.repo_settable and k.name.split(".")[-1] not in config] == []
