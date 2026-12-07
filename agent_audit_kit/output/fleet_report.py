"""The CSV and HTML forms of `aak inventory merge`'s fleet-v1 document.

CSV is one row per fleet-v1 row, its columns fixed (`COLUMNS`; a later column is
only ever appended), each cell through `csv_report.neutralise`: host, server and
package names come from the machines' config files, and a spreadsheet runs a cell
that starts with `=` as a formula.

HTML is one self-contained page built from the scan report's parts
(`html_report.page_head`, `table_region`): the same Content-Security-Policy that
lets nothing load or run, the same palettes and focus ring, and each wide table
in a keyboard-reachable scroll region named by its caption, with column
headers. Every value is escaped, and each one a machine supplied (host, user,
path, server, launcher, package, remote host) sits in `<code>`, which wraps
anywhere, so a long name cannot widen its column. A count the merge does not
know (no scan report for that machine, or a severity below the scan's floor)
reads "not scanned", never blank.
"""

from __future__ import annotations

import csv
import html
import io
from datetime import datetime, timezone
from typing import Any

from agent_audit_kit import __version__
from agent_audit_kit.fleet import SEVERITIES
from agent_audit_kit.output.csv_report import neutralise
from agent_audit_kit.output.html_report import BY_CAPTION, page_head, table_region, time_element

__all__ = ["COLUMNS", "to_csv", "to_html"]

#: How the hosts table names each OS.
_OS_NAMES = {"darwin": "macOS", "linux": "Linux", "win32": "Windows"}

#: The CSV header and the fleet-v1 row key each column holds, in order.
COLUMNS: tuple[tuple[str, str], ...] = (
    ("host", "host"), ("os", "os"), ("user", "user"), ("client", "client"), ("client_name", "clientName"),
    ("scope", "scope"), ("kind", "kind"), ("path", "path"), ("parse", "parse"), ("server", "server"),
    ("transport", "transport"), ("launcher", "launcher"), ("package", "package"), ("remote_host", "remoteHost"),
    ("disabled", "disabled"), ("scan", "scan"), ("critical", "critical"), ("high", "high"),
    ("medium", "medium"), ("low", "low"), ("inventory_at", "inventoryAt"),
)


def _cell(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def to_csv(doc: dict[str, Any]) -> str:
    """The rows as CSV: the header, then one line per row."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow([name for name, _key in COLUMNS])
    for row in doc["rows"]:
        writer.writerow([neutralise(_cell(row[key])) for _name, key in COLUMNS])
    return out.getvalue()


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _code(value: object) -> str:
    """An untrusted name or path, escaped, in `<code>` so a long one wraps (`td code, th code`)."""
    return f"<code>{_e(value)}</code>"


def _plural(count: int, singular: str, plural: str = "") -> str:
    return f"{count} {singular if count == 1 else (plural or singular + 's')}"


def _count(value: object) -> str:
    return "not scanned" if value is None else _e(value)


def _os(name: str, version: str) -> str:
    return " ".join(p for p in (_OS_NAMES.get(name, name), version) if p)


def _host_rows(doc: dict[str, Any]) -> list[str]:
    rows = []
    for host in doc["hosts"]:
        known = host["scan"] != "none"
        counts = "".join(f"<td>{_count(host[s] if known else None)}</td>" for s in SEVERITIES)
        users = ", ".join(_code(u) for u in host["users"]) or "none"
        rows.append(
            f'<tr><th scope="row">{_code(host["name"])}</th>'
            f'<td>{_e(_os(host["os"], host["osVersion"]))}</td><td>{users}</td>'
            f'<td>{_e(host["inventories"])}</td><td>{_e(host["scan"])}</td><td>{_e(host["servers"])}</td>'
            + counts + "</tr>"
        )
    return rows


def _launch(row: dict[str, Any]) -> str:
    """The server's transport, launcher, package and remote host, or "none" on a row for a file."""
    if not row["server"]:
        return "none"
    parts = [_e(row["transport"])] + [_code(row[k]) for k in ("launcher", "package", "remoteHost") if row[k]]
    return " ".join(parts) + (" (disabled)" if row["disabled"] else "")


def _detail_rows(doc: dict[str, Any]) -> list[str]:
    rows = []
    for row in doc["rows"]:
        client = _e(row["clientName"]) if row["clientName"] else "none (a file only the scan read)"
        user = _code(row["user"]) if row["user"] else "machine-wide"
        server = _code(row["server"]) if row["server"] else "none"
        rows.append(
            f'<tr><th scope="row">{_code(row["host"])}</th><td>{user}</td><td>{client}</td>'
            f'<td>{_e(row["scope"] or "unknown")}</td><td>{_code(row["path"])}</td><td>{server}</td>'
            f'<td>{_launch(row)}</td><td>{_e(row["scan"])}</td>'
            + "".join(f"<td>{_count(row[s])}</td>" for s in SEVERITIES) + "</tr>"
        )
    return rows


def _summary(doc: dict[str, Any]) -> str:
    s = doc["summary"]
    items = [
        f'{_plural(s["hosts"], "host")}, {_plural(s["inventories"], "inventory", "inventories")} '
        f'({s["duplicatesDropped"]} older {"copy" if s["duplicatesDropped"] == 1 else "copies"} left out)',
        f'{_plural(s["scanned"], "inventory", "inventories")} with a machine scan, '
        f'{s["incompleteScans"]} of them incomplete',
        f'{_plural(s["servers"], "MCP server")} in {_plural(s["rows"], "row")}',
        "Findings: " + ", ".join(f"{s[sev]} {sev}" for sev in SEVERITIES),
    ]
    return "<ul>\n" + "\n".join(f"<li>{_e(i)}</li>" for i in items) + "\n</ul>"


def _merged_at(stamp: str) -> str:
    """The merge time as a `<time>` the way the scan report shows its own; the text as given if unparsed."""
    try:
        moment = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return _e(stamp)
    return time_element(moment)


def to_html(doc: dict[str, Any]) -> str:
    """The document as one self-contained HTML page."""
    hosts, rows = doc["summary"]["hosts"], doc["summary"]["rows"]
    sev_head = tuple(s.capitalize() for s in SEVERITIES)
    parts = [
        page_head("AgentAuditKit fleet inventory"),
        "<body>",
        '<a class="skip-link" href="#main">Skip to main content</a>',
        "<header>",
        f'<p class="tool">AgentAuditKit {_e(__version__)}</p>',
        f"<h1>Agent configs on {_e(_plural(hosts, 'host'))}</h1>",
        f'<p class="meta">Merged {_merged_at(doc["generatedAt"])}'
        + (", host and user names hashed" if doc["redacted"] else "") + ".</p>",
        "</header>",
        '<main id="main" tabindex="-1">',
        '<section aria-labelledby="summary-heading">',
        '<h2 id="summary-heading">Summary</h2>',
        _summary(doc),
        "</section>",
        '<section aria-labelledby="hosts-heading">',
        '<h2 id="hosts-heading">Hosts</h2>',
        table_region("hosts-table", BY_CAPTION, f"{_plural(hosts, 'host')} and their findings",
                     ("Host", "OS", "Users", "Inventories", "Scan", "MCP servers", *sev_head), _host_rows(doc)),
        "</section>",
        '<section aria-labelledby="rows-heading">',
        '<h2 id="rows-heading">Agent configs and MCP servers</h2>',
        "<p>Each count is the machine scan's findings in the file that declares the server, so servers "
        "in one file share their counts.</p>",
        table_region("rows-table", BY_CAPTION, f"Agent configs and MCP servers, {_plural(rows, 'row')}",
                     ("Host", "User", "Client", "Scope", "File", "MCP server", "Launch", "Scan", *sev_head),
                     _detail_rows(doc)),
        "</section>",
        "</main>",
        "<footer>",
        f"<p>Written by AgentAuditKit {_e(__version__)} from the inventories given. This file loads nothing "
        "and runs no script.</p>",
        "</footer>",
        "</body>",
        "</html>",
    ]
    return "\n".join(parts) + "\n"
