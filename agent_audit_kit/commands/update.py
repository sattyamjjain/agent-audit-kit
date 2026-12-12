"""The ``update`` command: the vulnerability database and the two OSV feeds.

Moved out of ``cli.py`` (issue #701) when it learned to rebuild the malicious-release
feed, which took ``cli.py`` past the 1,300 lines ``tests/test_cli_scan_extraction.py``
holds it under. ``cli`` registers it with ``add_command``, as it does ``scan``. The
advisory feed AAK-KNOWN-VULN-001 reads is built from the same OSV exports, in the
same pass, so each is downloaded once.

It also reads CISA's Known Exploited Vulnerabilities catalog with one GET into
``kev.json`` beside the advisory feed (``advisory_feed``, "Known exploited"); on a
failure the cached or bundled copy stays and the command says so and exits 2, as
for the other feeds.

``--export`` and ``--import`` move the feeds to a host with no network
(``agent_audit_kit/feed_bundle.py``): an import reads no network, and an export
reads none beyond the update it runs first (none with ``--no-refresh``) and the
signing ``--sign`` asks for.
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

import click

from agent_audit_kit import __version__
from agent_audit_kit.commands._common import EXIT_ERROR

if TYPE_CHECKING:
    from agent_audit_kit.advisory_feed import Collector
    from agent_audit_kit.nvd_feed import Tally

__all__ = ["update_cmd"]


def _github_token() -> str | None:
    """The token `--github-malware` pages GitHub with: GITHUB_TOKEN, else GH_TOKEN."""
    import os

    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        value = os.environ.get(name)
        if value:
            return value
    return None


def _nvd_api_key() -> str | None:
    """NVD_API_KEY, which raises NVD's rate limit; None reads without one."""
    import os

    return os.environ.get("NVD_API_KEY") or None


def _kept(collector: Collector) -> str:
    """Keep the NVD entries scans read now, and say which."""
    kept = collector.keep_cached_nvd()
    lists = [(kind, count, origin) for kind, count, origin in (("NVD", kept.nvd, kept.nvd_origin),
                                                                 ("launch", kept.launch, kept.launch_origin)) if origin]
    if not lists:
        return "no NVD entries, as neither the cached nor the bundled feed lists any"
    if len(lists) == 2 and lists[0][2] == lists[1][2]:
        return f"the {kept.nvd:,} NVD and {kept.launch:,} launch entries of the {kept.nvd_origin} feed"
    return " and ".join(f"the {count:,} {kind} entries of the {origin} feed" for kind, count, origin in lists)


#: How many of the CNA (vendor, product) pairs that mapped to nothing `aak update` prints,
#: and how many repositories with several candidate packages.
_UNMAPPED_SHOWN = 10
#: `--registry-lookups`' default, `nvd_feed.REGISTRY_LOOKUPS` (a test holds them equal;
#: the decorator cannot import the module without slowing every command's start).
_REGISTRY_LOOKUPS = 100

#: The registries `--ecosystems` names, as OSV does, and the names it also accepts.
_ECOSYSTEM_NAMES = ("PyPI", "npm", "crates.io", "Go", "Maven", "NuGet", "RubyGems", "Packagist", "SwiftURL")
_ECOSYSTEM_ALIASES = {"pip": "PyPI", "cargo": "crates.io", "rust": "crates.io", "golang": "Go", "gem": "RubyGems",
                      "composer": "Packagist", "swift": "SwiftURL"}


def _parse_ecosystems(ctx: click.Context, param: click.Parameter, value: str | None) -> tuple[str, ...]:
    """`--ecosystems`: a comma-separated list of OSV registry names, any case; every
    registry when it is not given."""
    if value is None or not value.strip():
        return _ECOSYSTEM_NAMES
    by_lower = {name.lower(): name for name in _ECOSYSTEM_NAMES}
    by_lower.update(_ECOSYSTEM_ALIASES)
    chosen: list[str] = []
    for part in value.split(","):
        word = part.strip()
        if not word:
            continue
        name = by_lower.get(word.lower())
        if name is None:
            raise click.BadParameter(f"{word!r} is not one of {', '.join(_ECOSYSTEM_NAMES)}", ctx, param)
        chosen.append(name)
    if not chosen:
        raise click.BadParameter("name at least one registry", ctx, param)
    return tuple(name for name in _ECOSYSTEM_NAMES if name in chosen)


def _unmapped_line(pairs: Counter[tuple[str, str]],
                   label: str = "The CNA (vendor, product) pairs most often mapped to nothing") -> str:
    """The most frequent CNA (vendor, product) pairs no row mapped, so the map can
    grow from what NVD actually carries."""
    top = sorted(pairs.items(), key=lambda item: (-item[1], item[0]))[:_UNMAPPED_SHOWN]
    shown = "; ".join(f"{vendor or '?'} / {product or '?'} ({count:,})" for (vendor, product), count in top)
    more = len(pairs) - len(top)
    return f"{label}: {shown}{f'; {more:,} more' if more > 0 else ''}."


def _registry_lines(tally: Tally) -> list[str]:
    """What step 4 did, GitHub's unmapped pairs on their own line (all CNAs' line is
    mostly operating systems, so an agent repository never reaches it), then the
    repositories with several candidate packages, for a reviewed row."""
    lines: list[str] = []
    found = tally.registry
    if found is not None and found.records + found.osv_listed:
        lines.append(
            f"GitHub's CNA: {found.records + found.osv_listed:,} records name a repository and no package that "
            f"maps. OSV lists {found.osv_listed:,} of them; for the other {found.records:,}, npm and PyPI were "
            f"asked about {found.pairs:,} repositories: {found.cached:,} answered from the cache, {found.read:,} "
            f"read in {found.requests:,} requests, {found.failed:,} could not be read and {found.deferred:,} wait "
            "for the next update (--registry-lookups)."
        )
        lines.append(
            f"Of those {found.records:,} records, {found.mapped:,} map to the one package whose own metadata names "
            f"the repository's root, or a folder named as the package and the record's product, and has a release "
            f"in the range (registry-repo, registry-repo-folder), {found.review:,} have several such packages or "
            f"one in another folder of the repository, {found.unverifiable:,} find only packages that "
            f"name no repository (unverifiable) and {found.unread:,} wait for their repository to be read."
        )
        if found.cache_error:
            lines.append(f"The registry answers could not be cached ({found.cache_error}); the next update asks again.")
    if tally.github_unmapped_pairs:
        lines.append(_unmapped_line(tally.github_unmapped_pairs,
                                    "GitHub's CNA (vendor, product) pairs mapped to nothing, OSV's CVEs aside"))
    if found is not None and found.reviews:
        lines.append("Repositories no package maps alone (several name them and have a release in the range, or "
                     "one does from a folder not named as the record's product), for a reviewed row in "
                     "data/cna_package_map.json:")
        reviews = sorted(found.reviews.items(), key=lambda item: (-len(item[1].cves), item[0]))
        for (vendor, product), review in reviews[:_UNMAPPED_SHOWN]:
            names = [f"{ecosystem} {name}" + (f" (in {folder})" if folder else "")
                     for ecosystem, name, folder in review.candidates]
            names += [f"{ecosystem} {name} (not read)" for ecosystem, name in review.unread]
            lines.append(f"  {vendor} / {product} ({', '.join(review.cves)}): {', '.join(names)}")
        if len(reviews) > _UNMAPPED_SHOWN:
            lines.append(f"  and {len(reviews) - _UNMAPPED_SHOWN:,} more repositories.")
    return lines


def _read_nvd(collector: Collector, nvd_days: int, registry_lookups: int = _REGISTRY_LOOKUPS) -> bool:
    """Read NVD's CNA records into `collector`; False when the read failed.

    A failed or skipped read keeps the NVD entries scans read now
    (`Collector.keep_cached_nvd`), so it costs neither the OSV half nor them. A
    registry that cannot be read (`--registry-lookups`) costs only its repositories.
    """
    from agent_audit_kit import nvd_feed

    if nvd_days == 0:
        click.echo(f"NVD not read (--nvd-days 0): the advisory feed keeps {_kept(collector)}.")
        return True
    api_key = _nvd_api_key()
    click.echo(
        f"Reading NVD's records modified in the last {nvd_days} days for CNA version data "
        f"(2,000 a page{', with NVD_API_KEY' if api_key else '; set NVD_API_KEY to raise its rate limit'})..."
    )

    def progress(done: int, expected: int) -> None:
        if done % 10 == 0 or done == expected:
            click.echo(f"  NVD: page {done:,} of {expected:,}")

    def registry_progress(done: int, expected: int) -> None:
        if done == 0:
            click.echo(f"Asking npm and PyPI about {expected:,} repositories GitHub's CNA names with no package "
                       "(one request a second)...")
        elif done % 25 == 0 or done == expected:
            click.echo(f"  registries: {done:,} of {expected:,} repositories")

    try:
        fetched = nvd_feed.fetch(nvd_days, api_key=api_key, progress=progress, known=collector.osv_ids(),
                                 registry_lookups=registry_lookups, registry_progress=registry_progress)
    except nvd_feed.NvdUpdateError as exc:
        click.echo(f"NVD read failed: {exc}. The advisory feed is rebuilt from OSV and keeps "
                   f"{_kept(collector)}.", err=True)
        return False
    collector.add_nvd(fetched.entries, fetched.window)
    tally = fetched.tally
    launch = sum(1 for entry in fetched.entries if "match" in entry)
    click.echo(
        f"NVD: {tally.records:,} records modified {fetched.window['start'][:10]} to {fetched.window['end'][:10]}. "
        f"{tally.with_cna:,} carry CNA version data: {tally.mapped:,} name a package on a registry the feed reads or software a "
        f"launch row lists ({len(fetched.entries) - launch:,} package and {launch:,} launch entries), "
        f"{tally.unmapped:,} name none that maps and are dropped, "
        f"{tally.no_range:,} map but state no version range that can be read. {tally.no_cna:,} carry none "
        f"(NVD's CPE data alone is not read), and {tally.rejected:,} are rejected."
    )
    if tally.unmapped_pairs:
        click.echo(_unmapped_line(tally.unmapped_pairs))
    for line in _registry_lines(tally):
        click.echo(line)
    return True


def _read_kev(collector: Collector) -> bool:
    """Read CISA's KEV catalog into `kev.json` in AAK_HOME and hand it to `collector`;
    False when the read failed, which keeps the copy scans read now and says which."""
    from agent_audit_kit import advisory_feed

    try:
        written = advisory_feed.write_kev(advisory_feed.fetch_kev())
    except (advisory_feed.KevUpdateError, OSError, ValueError) as exc:
        kept = advisory_feed.load_kev()
        collector.kev = kept if kept.catalog_version else None
        using = (f"the {kept.origin} copy, catalog {kept.catalog_version}" if kept.catalog_version
                 else f"no catalog ({kept.problem})")
        click.echo(f"CISA KEV catalog read failed: {type(exc).__name__}: {exc}. Scans keep using {using}.", err=True)
        return False
    collector.kev = written
    click.echo(f"CISA KEV catalog updated: {written.entries:,} entries, catalog {written.catalog_version} "
               f"released {written.date_released[:10]}, written to {written.path}.")
    return True


def _refresh(github_malware: bool, nvd_days: int, ecosystems: tuple[str, ...],
             registry_lookups: int = _REGISTRY_LOOKUPS) -> bool:
    """Everything `aak update` did before it could export and import: download the
    database, rebuild both feeds and read NVD. False when any part failed (each
    failure keeps what was cached before and says so)."""
    from agent_audit_kit import advisory_feed, malicious_feed
    from agent_audit_kit.vuln_db import update_database

    token = _github_token()
    failed = False
    count = update_database()
    if count >= 0:
        click.echo(f"Vulnerability database updated: {count} entries.")
    else:
        click.echo("Update failed. Using bundled database.", err=True)
        failed = True
    listed = ", ".join(ecosystems[:-1]) + (" and " if len(ecosystems) > 1 else "") + ecosystems[-1]
    click.echo(f"Rebuilding the malicious-release and advisory feeds from OSV's {listed} "
               f"export{'s' if len(ecosystems) > 1 else ''} (about {malicious_feed.download_mb(ecosystems)} MB)...")
    collector = advisory_feed.Collector()
    if not _read_kev(collector):
        failed = True
    skipped = [name for name in malicious_feed.ECOSYSTEMS if name not in ecosystems]
    try:
        done = malicious_feed.refresh(github_token=token if github_malware else None, on_record=collector.add,
                                      ecosystems=ecosystems)
    except malicious_feed.FeedUpdateError as exc:
        kept = "the cached feed" if malicious_feed.cache_path().is_file() else "the bundled feed"
        kept_advisories = "the cached feed" if advisory_feed.cache_path().is_file() else "the bundled copy"
        click.echo(f"Malicious-release feed update failed: {exc}. Scans keep using {kept}.", err=True)
        click.echo(f"Advisory feed not rebuilt: it is read from the same downloads. Scans keep using "
                   f"{kept_advisories}.", err=True)
        return False
    counts = ", ".join(f"{source} {n:,}" for source, n in done.counts.items())
    click.echo(
        f"Malicious-release feed updated: {sum(done.counts.values()):,} entries ({counts}), "
        f"generated {done.generated_at}, written to {done.path}. GitHub: {done.github}."
    )
    if skipped:
        carried = collector.keep_bundled_entries(skipped)
        click.echo(f"Not downloaded (--ecosystems): {', '.join(skipped)}. The advisory feed keeps the "
                   f"{carried:,} bundled entries for them, and the malicious-release feed its bundled entries.")
    if not _read_nvd(collector, nvd_days, registry_lookups):
        failed = True
    return _write_advisories(collector) and not failed


def _write_advisories(collector: Collector) -> bool:
    from agent_audit_kit import advisory_feed

    try:
        written = collector.write()
    except (OSError, ValueError) as exc:
        kept = "the cached feed" if advisory_feed.cache_path().is_file() else "the bundled copy"
        click.echo(f"Advisory feed update failed: {type(exc).__name__}: {exc}. Scans keep using {kept}.", err=True)
        return False
    per_registry = ", ".join(f"{registry} {n:,}" for registry, n in written.counts.items())
    click.echo(
        f"Advisory feed updated: {sum(written.counts.values()):,} entries for {written.packages:,} "
        f"packages ({per_registry}), {written.size / 1e6:.1f} MB, generated {written.generated_at}, "
        f"written to {written.path}. NVD CNA records: {written.nvd:,} package and {written.launch:,} launch "
        f"entries, "
        f"{written.nvd_twins:,} more dropped because OSV already lists their CVE."
    )
    if written.severity_floor:
        click.echo(
            f"The full advisory feed was {written.full_size / 1e6:.1f} MB, over the "
            f"{advisory_feed.MAX_FEED_BYTES / 1e6:.0f} MB limit, so it keeps only HIGH and CRITICAL "
            "advisories: a MEDIUM one is not reported."
        )
    return True


#: Options only `--import` reads, and only `--export` reads, by parameter name.
_IMPORT_ONLY = ("to", "sha256", "signature", "release_tag", "signer_identity", "signer_issuer",
                "require_signature", "allow_older")
_EXPORT_ONLY = ("no_refresh", "sign")
_REFRESH = ("github_malware", "nvd_days", "ecosystems", "registry_lookups")


def _given(ctx: click.Context, names: tuple[str, ...]) -> list[str]:
    """The options among `names` the command line (or an environment default) set."""
    from click.core import ParameterSource

    by_name = {p.name: p for p in ctx.command.params}
    return ["/".join([*by_name[n].opts, *by_name[n].secondary_opts]) for n in names
            if ctx.get_parameter_source(n) not in (None, ParameterSource.DEFAULT)]


def _check_modes(ctx: click.Context, export_path: str | None, import_path: str | None, no_refresh: bool) -> None:
    """Refuse a combination that would do something other than what it says (exit 2)."""
    if export_path and import_path:
        raise click.UsageError("--export and --import are separate runs: export on the connected host, "
                               "import on the other")
    if import_path:
        stray = _given(ctx, _REFRESH + _EXPORT_ONLY)
        if stray:
            raise click.UsageError(f"--import reads no network and refreshes nothing: drop {', '.join(stray)}")
    else:
        stray = _given(ctx, _IMPORT_ONLY)
        if stray:
            raise click.UsageError(f"{', '.join(stray)}: used only with --import")
    if not export_path and _given(ctx, _EXPORT_ONLY):
        raise click.UsageError(f"{', '.join(_given(ctx, _EXPORT_ONLY))}: used only with --export")
    if export_path and no_refresh and _given(ctx, _REFRESH):
        raise click.UsageError(f"--no-refresh exports the cache as it is: drop {', '.join(_given(ctx, _REFRESH))}")
    params = ctx.params
    if params.get("release_tag") and (params.get("signer_identity") or params.get("signer_issuer")):
        raise click.UsageError("--release-tag checks this project's release signature; --signer-identity "
                               "and --signer-issuer check someone else's. Give one or the other")
    if bool(params.get("signer_identity")) != bool(params.get("signer_issuer")):
        raise click.UsageError("--signer-identity and --signer-issuer go together")
    if (params.get("release_tag") or params.get("signer_identity")) and not params.get("signature"):
        raise click.UsageError("--release-tag and --signer-identity say who signed the --signature; give it")


@click.command("update")
@click.version_option(version=__version__)
@click.option(
    "--github-malware",
    is_flag=True,
    help="Also add GitHub's malware advisories for the registries read (npm, pip, rust, go, maven, "
         "nuget, rubygems, composer and swift) to the feed. Needs GITHUB_TOKEN or GH_TOKEN, and takes "
         "about 1,200 API requests.",
)
@click.option(
    "--ecosystems",
    "ecosystems",
    default=None,
    callback=_parse_ecosystems,
    metavar="LIST",
    help="Comma-separated OSV registries to download: PyPI, npm, crates.io, Go, Maven, NuGet, "
         "RubyGems, Packagist, SwiftURL (also gem, composer, swift; default: all nine, about 300 MB, "
         "of which npm is about 220 MB). A registry left out keeps the entries bundled with this release.",
)
@click.option(
    "--nvd-days",
    type=click.IntRange(0, 120),
    default=120,
    show_default=True,
    help="Also read the CNA version data of NVD records modified in the last N days into the "
         "advisory feed, for CVEs OSV has no package record of (at most 120, NVD's window; about "
         "20 minutes and 200 MB for 120 days). 0 keeps the NVD entries cached before. Uses "
         "NVD_API_KEY when it is set.",
)
@click.option(
    "--registry-lookups",
    type=click.IntRange(0, 1000),
    default=_REGISTRY_LOOKUPS,
    show_default=True,
    help="With --nvd-days: for records of GitHub's CNA that name a repository (vendor = owner, product = "
         "name) and no package that maps, ask npm (registry.npmjs.org, its search included) and PyPI "
         "(pypi.org) about at most N repositories, the most severe and newest records first, one request a "
         "second; answers are kept in AAK_HOME for 30 days. A record maps to a package only when it is the "
         "one package whose own metadata names the repository's root, or the one named as the record's product "
         "in a folder of that name (npm's vite in packages/vite), and has a release in the record's range; "
         "several, or another in a folder of the repository, are printed for review. 0 skips the lookup.",
)
@click.option(
    "--export",
    "export_path",
    type=click.Path(dir_okay=False),
    default=None,
    metavar="BUNDLE",
    help="After the update, pack the feeds in AAK_HOME into BUNDLE (a deterministic .tar.gz) for a host "
         "with no network, and write BUNDLE.sha256 beside it. A failed update exports nothing.",
)
@click.option(
    "--no-refresh",
    is_flag=True,
    default=False,
    help="With --export: pack the feeds already in AAK_HOME without updating them first (no network).",
)
@click.option(
    "--sign/--no-sign",
    "sign",
    default=False,
    help="With --export: also sign BUNDLE with Sigstore, keyless, into BUNDLE.sigstore.json (network: "
         "Sigstore's Fulcio, Rekor and TUF services, and an OIDC identity: the CI job's, else a browser "
         "sign-in when stdin and stdout are a terminal; with neither it exits 2 before the update). "
         'Needs pip install "agent-audit-kit[verify]". Default: not signed.',
)
@click.option(
    "--import",
    "import_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    metavar="BUNDLE",
    help="Install the feeds from a bundle --export wrote, with no network. Checks its SHA-256 (--sha256, "
         "else BUNDLE.sha256 beside it) or its --signature, then every file against the bundle's manifest, "
         "and replaces the cached feeds only when all of it passes.",
)
@click.option("--to", "to", type=click.Path(file_okay=False), default=None, metavar="DIR",
              help="With --import: install into DIR instead of AAK_HOME (~/.agent-audit-kit); scan with "
                   "AAK_HOME=DIR to read them.")
@click.option("--sha256", "sha256", default=None, metavar="HEX",
              help="With --import: the bundle's SHA-256, from a source you trust; else BUNDLE.sha256 is read.")
@click.option("--signature", "signature", type=click.Path(exists=True, dir_okay=False), default=None,
              metavar="PATH",
              help="With --import: the bundle's Sigstore signature (BUNDLE.sigstore.json), checked offline "
                   'against the trust root sigstore ships. Needs pip install "agent-audit-kit[verify]".')
@click.option("--release-tag", "release_tag", default=None, metavar="TAG",
              help="With --signature: the signer must be this project's release workflow at TAG (vX.Y.Z). "
                   "Without it, or --signer-identity, the release workflow at any version tag is accepted.")
@click.option("--signer-identity", "signer_identity", default=None, metavar="ID",
              help="With --signature: the signer a bundle your organisation signed must carry (the "
                   "certificate's identity: an email address or a workflow URL at a ref).")
@click.option("--signer-issuer", "signer_issuer", default=None, metavar="URL",
              help="With --signer-identity: the OIDC issuer that identity comes from.")
@click.option("--require-signature", "require_signature", is_flag=True, default=False,
              help="With --import: refuse a bundle without --signature.")
@click.option("--allow-older", "allow_older", is_flag=True, default=False,
              help="With --import: install a feed even when it was generated before the copy it replaces.")
@click.pass_context
def update_cmd(ctx: click.Context, github_malware: bool, nvd_days: int, ecosystems: tuple[str, ...],
               registry_lookups: int, export_path: str | None, no_refresh: bool, sign: bool, import_path: str | None,
               to: str | None, sha256: str | None, signature: str | None, release_tag: str | None,
               signer_identity: str | None, signer_issuer: str | None, require_signature: bool,
               allow_older: bool) -> None:
    """Update the vulnerability database, the malicious-release feed and the advisory feed.

    Both feeds are rebuilt from OSV's exports for PyPI, npm, crates.io, Go, Maven,
    NuGet, RubyGems, Packagist and SwiftURL (--ecosystems picks fewer; each export is
    downloaded once): the
    malicious-package records, plus GitHub's malware advisories with
    --github-malware, and every other advisory record. The advisory feed also reads
    NVD's records of CNA version data for CVEs OSV has no package record of
    (--nvd-days), and CISA's Known Exploited Vulnerabilities catalog, which makes a
    finding on a listed flaw CRITICAL. Scans never fetch them; they read the copies this writes, in
    AAK_HOME (~/.agent-audit-kit by default), else the bundled ones. Any failure
    keeps what was cached before and exits non-zero.

    For a host with no network, --export packs the feeds into one bundle on a host
    that has one, and --import installs it on the other (docs/how-to/air-gapped-ci.md).
    """
    _check_modes(ctx, export_path, import_path, no_refresh)
    if import_path:
        _import(Path(import_path), to, sha256, signature, release_tag, signer_identity, signer_issuer,
                require_signature, allow_older)
        return
    if export_path and sign:
        _require_sigstore()
    if not (export_path and no_refresh):
        if github_malware and _github_token() is None:
            click.echo("--github-malware needs GITHUB_TOKEN or GH_TOKEN: GitHub allows 60 "
                       "unauthenticated requests an hour, too few to page its malware advisories.", err=True)
            sys.exit(EXIT_ERROR)
        if not _refresh(github_malware, nvd_days, ecosystems, registry_lookups):
            if export_path:
                click.echo(f"Not exported: the update failed, and {export_path} would carry stale feeds.", err=True)
            sys.exit(EXIT_ERROR)
    if export_path:
        _export(Path(export_path), sign)


def _require_sigstore() -> None:
    """Exit 2 before any download when --sign cannot sign: no sigstore, or no
    identity to sign with and no terminal to ask for one
    (`feed_bundle.check_signing_identity`), which a headless job would otherwise
    find out only after the download, waiting on a browser sign-in."""
    import importlib.util

    if importlib.util.find_spec("sigstore") is None:
        click.echo('--sign needs sigstore: pip install "agent-audit-kit[verify]". Nothing was exported.', err=True)
        sys.exit(EXIT_ERROR)
    from agent_audit_kit.feed_bundle import NoSigningIdentity, check_signing_identity

    try:
        check_signing_identity()
    except NoSigningIdentity as exc:
        click.echo(f"{exc}. Nothing was exported.", err=True)
        sys.exit(EXIT_ERROR)


def _export(target: Path, sign: bool) -> None:
    from agent_audit_kit.feed_bundle import BundleError, export_bundle
    from agent_audit_kit.paths import aak_home

    try:
        done = export_bundle(target, sign=sign)
    except (BundleError, OSError) as exc:
        click.echo(f"Export failed: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    except Exception as exc:  # noqa: BLE001 -- a signing failure in sigstore, which raises its own types
        click.echo(f"Export failed while signing: {type(exc).__name__}: {exc}. Nothing was written.", err=True)
        sys.exit(EXIT_ERROR)
    click.echo(f"Exported the feeds in {aak_home()} to {done.path} ({done.size / 1e6:.1f} MB), "
               f"created {done.manifest['createdAt']}:")
    for row in done.manifest["files"]:
        click.echo(f"  {row['name']}: {row['entries']:,} entries, generated {row['generatedAt'] or 'at no stated time'}")
    click.echo(f"SHA-256 {done.sha256}, written to {done.path.name}.sha256.")
    if done.signature is not None:
        click.echo(f"Signed with Sigstore: {done.signature}.")
    else:
        click.echo("Not signed (--sign signs it with Sigstore). The .sha256 file shows only that the bundle "
                   "was not damaged on the way; hand the digest over separately, or sign it.")
        if done.removed_signature:
            click.echo(f"Removed {done.path.name}.sigstore.json, left by an earlier export: it signed other bytes.")


def _import(bundle: Path, to: str | None, sha256: str | None, signature: str | None, release_tag: str | None,
            signer_identity: str | None, signer_issuer: str | None, require_signature: bool,
            allow_older: bool) -> None:
    from agent_audit_kit import bundle as release_bundle
    from agent_audit_kit.feed_bundle import AGE_CHECKED, BundleError, PartialInstall, import_bundle
    from agent_audit_kit.malicious_feed import DEFAULT_MAX_FEED_AGE_DAYS, feed_staleness
    from agent_audit_kit.paths import aak_home

    policy: Callable[[], Any] | None = None
    if signer_identity and signer_issuer:
        identity, issuer = signer_identity, signer_issuer
        policy = lambda: release_bundle.identity_policy(identity, issuer)  # noqa: E731
    elif release_tag:
        tag = release_tag
        policy = lambda: release_bundle._release_policy(tag)  # noqa: E731
    try:
        done = import_bundle(bundle, to=Path(to) if to else None, sha256=sha256,
                             signature=Path(signature) if signature else None, policy=policy,
                             require_signature=require_signature, allow_older=allow_older)
    except PartialInstall as exc:
        click.echo(f"Import failed part way: {exc}.", err=True)
        sys.exit(EXIT_ERROR)
    except (BundleError, OSError) as exc:
        click.echo(f"Import refused: {exc}. Nothing was installed; the feeds in "
                   f"{Path(to) if to else aak_home()} are as they were.", err=True)
        sys.exit(EXIT_ERROR)
    click.echo(f"Checked {bundle.name}: {done.checked}.")
    if signature is None:
        click.echo("A digest that travelled with the bundle shows only that it was not damaged on the way; "
                   "--signature also shows who made it.")
    click.echo(f"Installed into {done.directory}:")
    for item in done.files:
        age = feed_staleness({"generatedAt": item.info.generated_at}, DEFAULT_MAX_FEED_AGE_DAYS)
        when = (f"generated {item.info.generated_at}, {age['ageDays']} days old"
                if item.info.generated_at else "no generation time recorded")
        stale = (f" (over {DEFAULT_MAX_FEED_AGE_DAYS} days: a scan calls it stale)"
                 if item.name in AGE_CHECKED and age["stale"] == "true" else "")
        click.echo(f"  {item.name}: {item.info.entries:,} entries, {when}{stale}"
                   f"{'' if item.replaced else ', new'}")
