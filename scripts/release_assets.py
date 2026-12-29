#!/usr/bin/env python3
"""Attach files to a GitHub Release while it is a draft, then publish it.

An immutable release takes no new, replaced or deleted asset once it is
published, so release.yml drafts the release, attaches everything to the draft
and publishes it last. Each step has to be safe to run again: a re-run after
publishing must not try to replace an asset (`gh release upload --clobber`
deletes first), and must not pass when the published bytes are not the ones it
holds. These commands compare SHA-256 digests with the ones GitHub reports:

    release_assets.py state                 what the tag's release is: none, draft or published
    release_assets.py attach ID FILE...     put the files on the draft; on a published
                                            release, only check they are there unchanged
    release_assets.py publish ID JSON...    publish the draft if it holds exactly the assets
                                            the JSON objects (name to sha256) list

`state` and `attach` write their results to GITHUB_OUTPUT. Everything goes
through `gh`, with GH_TOKEN (a draft is visible only to a token with
`contents: write`), GITHUB_REPOSITORY and GITHUB_REF_NAME, as a runner sets
them. Standard library only: the jobs install nothing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

#: GitHub can answer a read made right after a write with the older state.
READ_ATTEMPTS = 5


class ReleaseError(Exception):
    """The release is not in a state this step may go on from."""


def _gh(*args: str) -> str:
    result = subprocess.run(["gh", *args], capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise ReleaseError(f"gh {' '.join(args[:2])} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def _pause() -> None:
    time.sleep(float(os.environ.get("AAK_RELEASE_READ_PAUSE", "3")))


def _output(name: str, value: str) -> None:
    print(f"{name}={value}")
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(f"{name}={value}\n")


def _summary(line: str) -> None:
    print(line)
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")


def _releases_path() -> str:
    return f"repos/{os.environ['GITHUB_REPOSITORY']}/releases"


def _read(release_id: str) -> dict[str, Any]:
    release: dict[str, Any] = json.loads(_gh("api", f"{_releases_path()}/{release_id}"))
    tag = os.environ["GITHUB_REF_NAME"]
    if release["tag_name"] != tag:
        raise ReleaseError(f"release {release_id} is for {release['tag_name']}, not {tag}")
    return release


def _digests(release: dict[str, Any]) -> dict[str, str]:
    """Each asset's sha256; empty for one GitHub has not finished storing."""
    found = {}
    for asset in release["assets"]:
        algorithm, _, digest = str(asset.get("digest") or "").partition(":")
        complete = asset.get("state") == "uploaded" and algorithm == "sha256"
        found[str(asset["name"])] = digest if complete else ""
    return found


def _differences(expected: dict[str, str], found: dict[str, str]) -> list[str]:
    """What keeps `found` from holding every expected asset with its digest."""
    problems = [f"{name} is missing" for name in sorted(set(expected) - set(found))]
    for name in sorted(set(expected) & set(found)):
        if found[name] != expected[name]:
            problems.append(f"{name} is sha256:{found[name] or 'unknown'}, expected sha256:{expected[name]}")
    return problems


def state() -> None:
    """Report the tag's release, drafts included, and refuse two of them."""
    tag = os.environ["GITHUB_REF_NAME"]
    pages = json.loads(_gh("api", "--paginate", "--slurp", f"{_releases_path()}?per_page=100"))
    matches = [release for page in pages for release in page if release["tag_name"] == tag]
    if len(matches) > 1:
        ids = ", ".join(str(release["id"]) for release in matches)
        raise ReleaseError(f"{tag} has {len(matches)} releases ({ids}); delete the leftover drafts, then re-run")
    _output("state", "none" if not matches else "draft" if matches[0]["draft"] else "published")
    _output("id", str(matches[0]["id"]) if matches else "")


def attach(release_id: str, files: list[Path]) -> None:
    """Put `files` on the draft, or check a published release already has them."""
    expected = {file.name: hashlib.sha256(file.read_bytes()).hexdigest() for file in files}
    if len(expected) != len(files):
        raise ReleaseError("two of the files share a name")
    release = _read(release_id)
    found = _digests(release)
    if not release["draft"]:
        problems = _differences(expected, found)
        if problems:
            raise ReleaseError("the release is published and its assets cannot change: " + "; ".join(problems))
        print("Already published with these files, unchanged; nothing uploaded.")
    else:
        todo = [str(file) for file in files if found.get(file.name) != expected[file.name]]
        if todo:
            _gh("release", "upload", release["tag_name"], *todo, "--repo", os.environ["GITHUB_REPOSITORY"], "--clobber")
        for attempt in range(1, READ_ATTEMPTS + 1):
            problems = _differences(expected, _digests(_read(release_id)))
            if not problems:
                break
            if attempt == READ_ATTEMPTS:
                raise ReleaseError("the draft does not hold what was uploaded: " + "; ".join(problems))
            _pause()
    _output("assets", json.dumps(expected, sort_keys=True, separators=(",", ":")))


def publish(release_id: str, manifests: list[str]) -> None:
    """Publish the draft once it holds exactly the assets the jobs attached."""
    expected: dict[str, str] = {}
    for manifest in manifests:
        listed = json.loads(manifest) if manifest.strip() else {}
        if not listed or set(listed) & set(expected):
            raise ReleaseError("a job that attaches assets listed none, or one another job listed too")
        expected.update(listed)
    release = _read(release_id)
    found = _digests(release)
    problems = _differences(expected, found)
    problems += [f"{name} was attached by no job of this run" for name in sorted(set(found) - set(expected))]
    if problems:
        kind = "draft is not published" if release["draft"] else "published release is not what this run built"
        raise ReleaseError(f"the {kind}: " + "; ".join(problems))
    tag = release["tag_name"]
    if not release["draft"]:
        _summary(f"GitHub Release {tag}: already published with these {len(expected)} assets.")
        return
    # `legacy` picks the latest release by date and version, so an older tag's
    # run finished late does not take "Latest" from a newer release.
    _gh("api", "-X", "PATCH", f"{_releases_path()}/{release_id}", "-F", "draft=false", "-f", "make_latest=legacy")
    for attempt in range(1, READ_ATTEMPTS + 1):
        release = _read(release_id)
        if not release["draft"]:
            break
        if attempt == READ_ATTEMPTS:
            raise ReleaseError("GitHub accepted the publish but still reports a draft")
        _pause()
    locked = "yes" if release.get("immutable") else "no"
    _summary(f"GitHub Release {tag}: published with {len(expected)} assets (immutable: {locked}).")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Attach files to a draft GitHub Release, then publish it.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("state")
    attach_parser = commands.add_parser("attach")
    attach_parser.add_argument("release_id")
    attach_parser.add_argument("files", nargs="+", type=Path)
    publish_parser = commands.add_parser("publish")
    publish_parser.add_argument("release_id")
    publish_parser.add_argument("manifests", nargs="+")
    args = parser.parse_args(argv)
    try:
        if args.command == "state":
            state()
        elif args.command == "attach":
            attach(args.release_id, args.files)
        else:
            publish(args.release_id, args.manifests)
    except (ReleaseError, OSError) as error:
        print(f"::error::{error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
