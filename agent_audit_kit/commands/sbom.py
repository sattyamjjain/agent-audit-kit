"""The ``sbom`` command: CycloneDX 1.7 and SPDX 2.3 SBOMs, the AI-BOM and the CBOM.

Moved out of ``cli.py`` (issue #701) when ``--format cbom`` took ``cli.py`` past the
1,300 lines ``tests/test_cli_scan_extraction.py`` holds it under. ``cli`` registers it
with ``add_command``, as it does ``scan`` and ``update``.
"""

from __future__ import annotations

import sys
from pathlib import Path

import click
from click.core import ParameterSource

from agent_audit_kit import __version__
from agent_audit_kit.commands._common import EXIT_ERROR, EXIT_FINDINGS

__all__ = ["SPEC_VERSION_CHOICES", "sbom_cmd"]

#: `--spec-version` values, the same as `output.sbom.SPEC_VERSIONS` (a test
#: holds them equal); written out so loading the CLI does not import the emitter.
SPEC_VERSION_CHOICES = ("1.5", "1.6", "1.7")


@click.command("sbom")
@click.version_option(version=__version__)
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, resolve_path=True))
@click.option(
    "--format",
    "sbom_format",
    type=click.Choice(["cyclonedx", "spdx", "aibom", "cbom"]),
    default="cyclonedx",
    help=(
        "SBOM format. `cyclonedx` + `spdx` are standard SBOMs; `aibom` "
        "emits a CycloneDX AI/ML-BOM with machine-learning-model "
        "components, detected agent-platform SDKs, and rule-bundle "
        "provenance properties. `cbom` emits a CycloneDX 1.7 cryptographic "
        "bill of materials: the algorithms, protocol settings, certificates "
        "and key files (by path and PEM label, never their contents) that "
        "AAK's static readers saw, with each place they were seen; it is not "
        "a complete inventory and judges nothing. The companion "
        "exploitability document comes from `agent-audit-kit vex` and joins "
        "to the SBOM on purl."
    ),
)
@click.option(
    "--spec-version",
    "spec_version",
    type=click.Choice(SPEC_VERSION_CHOICES),
    default="1.7",
    help=(
        "CycloneDX version for `cyclonedx` and `aibom`, for an ingester that "
        "does not read 1.7 yet. 1.6 lists the tool as 1.7 does; 1.5 writes the "
        "document AAK wrote before 1.7 became the default (the legacy "
        "`metadata.tools` array, no `$schema`). The CBOM is 1.7 only and SPDX "
        "is 2.3, so naming another version with `cbom`, or any with `spdx`, "
        "is a usage error (exit 2)."
    ),
)
@click.option("--output", "-o", "output_file", type=click.Path(), default=None,
              help="Write SBOM to file (defaults to stdout).")
def sbom_cmd(path: str, sbom_format: str, spec_version: str, output_file: str | None) -> None:
    """Emit a CycloneDX 1.7 SBOM or AI-BOM (`--format aibom`), an SPDX 2.3 SBOM,
    or a CycloneDX 1.7 CBOM (`--format cbom`).

    `--spec-version 1.6` or `1.5` writes the SBOM and AI-BOM in that older
    CycloneDX version instead, with the same components.

    The companion exploitability document comes from `agent-audit-kit vex`,
    which emits OpenVEX statements keyed by the same purls this SBOM uses, so
    the two join on purl without a mapping table.

    The CBOM is offline and deterministic: no timestamp unless
    `SOURCE_DATE_EPOCH` is set, and a serial number derived from its content.
    When a reader fails or refuses a file, the CBOM still prints, names what
    was not read in its metadata, and the command exits 1 as INCOMPLETE.
    """
    from agent_audit_kit.output.sbom import emit_cyclonedx, emit_spdx

    _check_spec_version(sbom_format, spec_version)
    project = Path(path)
    if sbom_format == "cbom":
        _emit_cbom(project, output_file)
        return
    if sbom_format == "spdx":
        payload = emit_spdx(project)
    elif sbom_format == "aibom":
        # Best-effort: pull the shipped rule-bundle hash if the user has
        # the file committed locally; don't fail the emit if it's absent.
        sha256_path = project / "rules.json.sha256"
        rule_hash: str | None = None
        if sha256_path.is_file():
            try:
                rule_hash = sha256_path.read_text(encoding="utf-8").split()[0]
            except OSError:
                rule_hash = None
        payload = emit_cyclonedx(project, aibom=True, rule_bundle_sha256=rule_hash, spec_version=spec_version)
    else:
        payload = emit_cyclonedx(project, spec_version=spec_version)
    if output_file:
        Path(output_file).write_text(payload, encoding="utf-8")
        click.echo(f"SBOM written to {output_file}", err=True)
    else:
        click.echo(payload)


def _check_spec_version(sbom_format: str, spec_version: str) -> None:
    """Refuse a `--spec-version` the chosen format cannot honour.

    Only a version the user named is checked: the 1.7 default applies to every
    CycloneDX format and is never an error. A silently ignored version would
    hand an ingester that asked for 1.5 a document it cannot read.
    """
    ctx = click.get_current_context()
    if ctx.get_parameter_source("spec_version") in (None, ParameterSource.DEFAULT):
        return
    if sbom_format == "spdx":
        raise click.UsageError("--spec-version picks a CycloneDX version; --format spdx writes SPDX 2.3.")
    if sbom_format == "cbom" and spec_version != "1.7":
        raise click.UsageError(
            f"--format cbom writes CycloneDX 1.7 only (it uses fields {spec_version} lacks); "
            "--spec-version applies to cyclonedx and aibom.")


def _emit_cbom(project: Path, output_file: str | None) -> None:
    """`sbom --format cbom`: write the CBOM, then exit 1 if it is incomplete."""
    from agent_audit_kit.output.cbom import emit_cbom

    try:
        cbom = emit_cbom(project)
    except ValueError as exc:  # a malformed SOURCE_DATE_EPOCH
        click.echo(f"Error: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    if output_file:
        Path(output_file).write_text(cbom.text, encoding="utf-8")
        click.echo(f"CBOM written to {output_file}", err=True)
    else:
        click.echo(cbom.text)
    if cbom.incomplete:
        parts = [f"{path} not read ({reason})" for path, reason in cbom.not_read]
        parts += [f"reader {source} failed ({error})" for source, error in cbom.failed]
        click.echo("INCOMPLETE CBOM: " + "; ".join(parts), err=True)
        sys.exit(EXIT_FINDINGS)
