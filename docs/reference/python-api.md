# Python API

AgentAuditKit can be used as a library: run a scan from Python, read the
findings as dataclasses, and write the same JSON or SARIF report the CLI writes.

```bash
pip install agent-audit-kit
```

```python
from pathlib import Path
from agent_audit_kit import Severity, format_json, run_scan

result = run_scan(Path("."))
for f in result.findings_at_or_above(Severity.HIGH):
    print(f.rule_id, f.file_path, f.line_number)
print(format_json(result, Severity.LOW, project_root=Path(".")))
```

The package ships `py.typed`, so mypy and pyright check calls against its
annotations. It supports Python 3.9 and later.

## What is public

These names, importable from `agent_audit_kit`, are the public API:

| Name | What it is |
|---|---|
| `run_scan(project_root, include_user_config=False, ignore_paths=None, rules=None, exclude_rules=None, verbose_callback=None, strict_loading=False, max_feed_age_days=None, only_modules=None, scope="project", custom_rules=())` | Runs every scanner over `project_root` and returns a `ScanResult`; `scope="machine"` reads this user's and the machine-wide agent configs instead (`aak scan --machine`) |
| `ScanResult` | The scan: `findings`, `files_scanned`, `rules_evaluated`, `scan_duration_ms`, `score`, `grade`, `data_feeds`, `agent_surface_files`, `suppressed` (findings a suppression moved out of `findings`), `notices` (about the suppressions themselves), `baseline_file`, `analysis` (per language, whether data flow or the pattern fallback decided the code-flow rules; the JSON report's `analysis`), `scope` (`project` or `machine`), and helpers such as `findings_at_or_above(severity)`, `exceeds_threshold(severity)`, `incomplete`, `scanner_failures` and the per-severity counts |
| `Finding` | One finding: `rule_id`, `title`, `description`, `severity`, `category`, `file_path`, `line_number`, `evidence`, `remediation`, and the reference lists `cve_references`, `owasp_mcp_references`, `owasp_agentic_references`, `adversa_references`, `incident_references`, `aicm_references`, `owasp_ast_references`, plus `related_locations` and `suppression` (set by `agent_audit_kit.suppression`; None on a finding nothing suppressed) |
| `Severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, ordered so `>=` compares them |
| `Category` | The category of a rule, such as `Category.MCP_CONFIG` |
| `format_json(result, min_severity=Severity.LOW, project_root=None, *, line_cache=None, file_check=None)` | The [JSON report](json-report.md) as a string |
| `format_sarif(result, min_severity=Severity.LOW, project_root=None, fingerprint_strategy="auto", *, line_cache=None, include_suppressed=True)` | The [SARIF report](sarif.md) as a string |
| `__version__`, `RULE_COUNT`, `SCANNER_COUNT`, `CORPUS_N` | The release and the figures it ships with |

`run_scan`'s arguments mean what the matching `aak scan` options mean:
`include_user_config` is `--include-user-config`, `ignore_paths`, `rules` and
`exclude_rules` take lists where the options take comma-separated text,
`verbose_callback` receives the progress lines `--verbose` prints,
`strict_loading` raises `ScannerLoadError` when an optional scanner cannot be
imported instead of skipping it, and `max_feed_age_days` is `--max-feed-age`.
`only_modules` runs only the scanner modules named (the `module` values of
`aak scanners --json`) and imports no other, as [`aak check-file`](../check-file.md)
does; None runs them all. `format_json`'s `file_check` is the `fileCheck` object
`aak check-file` adds. `scope="machine"` is `--machine` (`project_root` is then the
home directory). `custom_rules` takes `CustomRule` objects, the `rules` of what
`agent_audit_kit.custom_rules.load_files` or `load_for_scan` returns
([custom rules](../custom-rules.md)); wrap the scan and the formatting in
`agent_audit_kit.rules.lookup.active(rules)` so the reports can describe them.

Pass `project_root` to the formatters: it is where each finding's file is read
to fingerprint its line. Without it the path is read relative to the working
directory. Leave `line_cache` out: it lets `aak scan` share one reader of those
lines between steps, and its type is internal.

## What `run_scan` does not do

`run_scan` is the engine `aak scan` calls. The CLI does more around it, and a
library caller does those steps itself if it wants them:

- It does not read `.agent-audit-kit.yml`. Pass the settings as arguments.
- It does not apply the `--severity` floor. Use
  `result.findings_at_or_above(...)`, or pass `min_severity` to a formatter.
- It does not score. `result.score` and `result.grade` stay `None`.
- It does not run the network options (`--verify-secrets`, `--llm-scan`,
  `--probe-tls`, `--advisories`), `--diff` or `--sessions`.
- It does not decide an exit code. Check `result.incomplete` (a scanner crashed
  or refused a file) and `result.exceeds_threshold(Severity.HIGH)`, or the
  threshold you gate on.

A scanner that raises does not raise out of `run_scan`: it becomes an
`AAK-INTERNAL-SCANNER-FAIL` finding and `result.incomplete` is true. Only
`strict_loading=True` raises, and only when a scanner cannot be imported.

## Stability

Public means: within a minor series (all of 0.6.x, all of 0.7.x) none of the
names above is removed or renamed, no parameter of `run_scan` or the
formatters is removed or renamed, no field of `Finding` or `ScanResult` is
removed or renamed, and no member of `Severity` or `Category` is removed or
renamed. A new parameter arrives with a default, and a new field with a
default, so code written against an earlier release of the same series keeps
working. Members may be added to `Category`. A removal or rename happens only
in a new minor release, and the CHANGELOG lists it.
`tests/test_public_api.py` pins all of this, so a change to it fails the
build until it is made on purpose. The [versioning policy](../trust/versioning.md)
holds the same promise beside the ones for the CLI, the reports and rule ids.

Everything else is internal and can change in any release: the scanner modules,
the rule registry's layout, `agent_audit_kit.commands`, the output modules
except the two formatters above, and every name starting with `_`. Rule ids
are not part of this API: they follow the [rule-id policy](../trust/versioning.md#rule-ids)
(a retired id is never reused, and its page stays where old reports link to).

The JSON report has its own promise, the [json-v1 contract](json-report.md#the-v1-promise).

## Using the results in a test

```python
from pathlib import Path
from agent_audit_kit import Severity, run_scan


def test_agent_config_has_no_high_findings() -> None:
    result = run_scan(Path(__file__).parent.parent)
    assert not result.incomplete
    assert result.findings_at_or_above(Severity.HIGH) == []
```

## See also

- [JSON report](json-report.md) and [SARIF output](sarif.md): what the two
  formatters write.
- [CLI reference](../cli.md): the same scan from the command line.
