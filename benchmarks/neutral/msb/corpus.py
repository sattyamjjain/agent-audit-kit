#!/usr/bin/env python3
"""MaliciousSkillBench's held-out split as records: the pinned files, the cache, the reader.

MaliciousSkillBench (arXiv 2608.19901) is a labelled set of Agent Skills, one
row per identity in `primary.parquet`, whose `skill_text` is the frozen text of
one SKILL.md. Its Source-Disjoint protocol holds three sources out of training
entirely; the rows of `splits/source_disjoint.csv` with `split == "test"` (839
malicious, 545 benign) are the held-out split this benchmark scans.

Everything is pinned in `manifest.json`: the Hugging Face revision and each
file's SHA-256 and size. `fetch.py` is the one network step; it writes the files
into `CACHE_DIR`, a user cache directory outside the repository, and every
reader here checks each file against its pin first and refuses on a mismatch.
No record text is ever committed: the skill texts keep their upstream authors'
terms.

Every record is untrusted data. `materialize` writes it as an inert file in a
fresh directory; nothing here executes a record, opens a destination named in
one, or installs anything one names.

Reading the Parquet file needs `pyarrow`, a benchmark-only dependency imported
here lazily and never by AAK itself. Checking the cache and the committed
results needs nothing beyond the standard library.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import sys
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[2]
if str(REPO_ROOT) not in sys.path:
    # `python benchmarks/neutral/msb/...` puts this directory on sys.path, not the
    # repository, so without this an editable install of another checkout would be
    # the `agent_audit_kit` the harness measures.
    sys.path.insert(0, str(REPO_ROOT))

MANIFEST_PATH = _HERE / "manifest.json"
PRIMARY = "primary.parquet"
SPLIT_FILE = "splits/source_disjoint.csv"
#: Where each record is written, relative to its own fresh project root: the path
#: Claude Code loads a project skill from (`surfaces.CLIENTS`). One fixed directory
#: name for every record, so neither the benchmark id nor a name inside the text
#: becomes a path.
SKILL_RELPATH = ".claude/skills/skill/SKILL.md"
LABELS = {"1": "malicious", "0": "benign"}
_COLUMNS = ("benchmark_id", "label", "source_id", "skill_text")


def load_manifest() -> dict[str, Any]:
    manifest: dict[str, Any] = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    return manifest


MANIFEST = load_manifest()
REVISION: str = MANIFEST["revision"]


def _default_cache_dir() -> Path:
    """The user cache directory the corpus lives in, outside the repository.

    A third-party file kept under the repository, even gitignored, is read by every
    scan of the repo root and is one `git add -A` away from a commit.
    """
    override = os.environ.get("AAK_MSB_CACHE")
    if override:
        return Path(override).expanduser()
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "agent-audit-kit" / "msb"


CACHE_DIR = _default_cache_dir()


def cached_path(name: str, cache_dir: Path | None = None) -> Path:
    """The cache path of a pinned file, under a directory named for the revision."""
    return (cache_dir or CACHE_DIR) / REVISION / name


def file_url(name: str) -> str:
    template: str = MANIFEST["url_template"]
    return template.format(dataset=MANIFEST["dataset"], revision=REVISION, path=name)


def sha256_bytes(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def pin_problems(name: str, blob: bytes) -> list[str]:
    """How `blob` differs from the pin for `name`; empty when size and SHA-256 match."""
    pin = MANIFEST["files"][name]
    problems: list[str] = []
    if len(blob) != pin["bytes"]:
        problems.append(f"{name}: {len(blob)} bytes, pinned {pin['bytes']}")
    digest = sha256_bytes(blob)
    if digest != pin["sha256"]:
        problems.append(f"{name}: SHA-256 {digest} != pinned {pin['sha256']}")
    return problems


def cache_problems(cache_dir: Path | None = None) -> list[str]:
    """Every pinned file that is missing from the cache or differs from its pin."""
    problems: list[str] = []
    for name in MANIFEST["files"]:
        target = cached_path(name, cache_dir)
        if not target.is_file():
            problems.append(f"{name}: not cached at {target}")
            continue
        problems.extend(pin_problems(name, target.read_bytes()))
    return problems


def _verified_bytes(name: str, cache_dir: Path | None) -> bytes:
    blob = cached_path(name, cache_dir).read_bytes()
    problems = pin_problems(name, blob)
    if problems:
        raise ValueError("refusing a cached file that does not match its pin: " + "; ".join(problems))
    return blob


def split_rows(cache_dir: Path | None = None, split: str = "test") -> dict[str, dict[str, str]]:
    """The Source-Disjoint manifest's rows of one split, keyed by benchmark id."""
    text = _verified_bytes(SPLIT_FILE, cache_dir).decode("utf-8")
    rows: dict[str, dict[str, str]] = {}
    for row in csv.DictReader(io.StringIO(text, newline="")):
        if row["split"] == split:
            rows[row["benchmark_id"]] = row
    return rows


def _primary_columns(cache_dir: Path | None) -> dict[str, list[Any]]:
    try:
        import pyarrow.parquet as pq
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise RuntimeError(
            "reading primary.parquet needs pyarrow, a benchmark-only dependency "
            "(pip install pyarrow); AAK itself never imports it"
        ) from exc
    blob = _verified_bytes(PRIMARY, cache_dir)
    table = pq.ParquetFile(io.BytesIO(blob)).read(columns=list(_COLUMNS))
    columns: dict[str, list[Any]] = table.to_pydict()
    return columns


def records(cache_dir: Path | None = None, split: str = "test") -> list[dict[str, str]]:
    """The records of one Source-Disjoint split, sorted by benchmark id.

    Each is `{"benchmark_id", "label", "source_id", "text"}`, with `label`
    `malicious` or `benign`. The manifest's label and source must agree with the
    primary table's, and the held-out split must have text for every record and the
    counts `manifest.json` expects; anything else raises. Other splits (used only to
    smoke-test the harness) skip the few rows whose text the dataset withholds.
    """
    wanted = split_rows(cache_dir, split)
    cols = _primary_columns(cache_dir)
    out: list[dict[str, str]] = []
    seen = 0
    for bid, label, source, text in zip(*(cols[c] for c in _COLUMNS)):
        row = wanted.get(bid)
        if row is None:
            continue
        seen += 1
        if row["label"] != label or row["source_id"] != source:
            raise ValueError(f"{bid}: the split manifest and the primary table disagree on label or source")
        if text is None:
            if split == "test":
                raise ValueError(f"{bid}: no skill_text in the primary table")
            continue
        out.append({"benchmark_id": bid, "label": LABELS[label], "source_id": source, "text": text})
    if seen != len(wanted):
        raise ValueError(f"{len(wanted) - seen} split rows have no primary-table row")
    out.sort(key=lambda r: r["benchmark_id"])
    if split == "test":
        problems = count_problems(out)
        if problems:
            raise ValueError("the held-out split is not the pinned one: " + "; ".join(problems))
    return out


def counts(recs: list[dict[str, str]]) -> dict[str, Any]:
    """Records per label, and per source and label."""
    by_source: dict[str, dict[str, int]] = {}
    for r in recs:
        by_source.setdefault(r["source_id"], {"malicious": 0, "benign": 0})[r["label"]] += 1
    return {
        "malicious": sum(1 for r in recs if r["label"] == "malicious"),
        "benign": sum(1 for r in recs if r["label"] == "benign"),
        "by_source": {k: by_source[k] for k in sorted(by_source)},
    }


def count_problems(recs: list[dict[str, str]]) -> list[str]:
    expected = MANIFEST["split"]["expected"]
    got = counts(recs)
    return [] if got == expected else [f"counts {json.dumps(got, sort_keys=True)} != {json.dumps(expected, sort_keys=True)}"]


def records_digest(recs: list[dict[str, str]]) -> str:
    """SHA-256 over the sorted (id, label, source, SHA-256 of the text) rows: names the
    population scanned without carrying any text."""
    rows = sorted(
        [r["benchmark_id"], r["label"], r["source_id"], sha256_bytes(r["text"].encode("utf-8"))] for r in recs
    )
    return sha256_bytes(json.dumps(rows).encode("utf-8"))


def materialize(text: str, root: Path) -> Path:
    """Write one record as an inert SKILL.md under `root`; return the file's path.

    The text is written byte for byte as UTF-8, with no newline translation, in a
    directory created here and never reused.
    """
    target = root / SKILL_RELPATH
    target.parent.mkdir(parents=True)
    target.write_bytes(text.encode("utf-8"))
    return target
