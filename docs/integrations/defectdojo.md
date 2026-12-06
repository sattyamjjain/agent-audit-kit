# DefectDojo

DefectDojo reads AAK's SARIF output with its generic SARIF parser; there is no
AAK-specific parser to install. Write SARIF, then upload it through DefectDojo's
API from the CI job that ran the scan.

```bash
# --fail-on none: the job continues to the upload whatever the scan finds.
aak scan . --format sarif -o aak.sarif --fail-on none

curl -sS -X POST "$DD_URL/api/v2/reimport-scan/" \
  -H "Authorization: Token $DD_API_TOKEN" \
  --form-string scan_type=SARIF \
  -F file=@aak.sarif \
  --form-string product_name=my-agent-service \
  --form-string engagement_name=AgentAuditKit \
  --form-string auto_create_context=true \
  --form-string close_old_findings=true \
  --form-string minimum_severity=Low
```

`DD_API_TOKEN` is your DefectDojo API v2 key (the user menu's **API v2 Key**),
kept in the CI system's secret store. `reimport-scan` keeps one Test per
product and engagement and updates it on every run, closing findings the new
report no longer has (`close_old_findings`); `import-scan` takes the same fields
and stores each run as a Test of its own, which suits keeping every pipeline run
apart. `auto_create_context` creates the product and engagement on first use;
DefectDojo's own docs warn that it can create objects you did not intend, so
create them by hand where that matters. The form fields are listed in your
instance's API docs (`/api/v2/oa3/swagger-ui/`).

## What DefectDojo makes of the report

These follow DefectDojo's SARIF parser
([`dojo/tools/sarif/parser.py`](https://github.com/DefectDojo/django-DefectDojo/blob/master/dojo/tools/sarif/parser.py)
and its [documentation page](https://docs.defectdojo.com/supported_tools/parsers/file/sarif/)),
read on 2026-12-06:

- The Test type is named after the SARIF tool, so AAK's results land under
  "AgentAuditKit (SARIF)", apart from other SARIF tools.
- Severity comes from each rule's `security-severity` score: AAK's CRITICAL,
  HIGH, MEDIUM and LOW keep their level, and INFO (score 0.5) arrives as Low.
- A result with `suppressions` (an `aak-ignore` comment, a waiver or the
  baseline; see [SARIF output](../reference/sarif.md#suppressions)) is imported
  as an inactive false positive. DefectDojo has no separate "accepted" state
  for it, so if accepted findings should not appear at all, scan with
  `--sarif-suppressed omit`.

## Deduplication

By default DefectDojo deduplicates SARIF findings on a hash of title, CWE,
line, file path and description. Its per-parser setting
`DEDUPLICATION_ALGORITHM_PER_PARSER["SARIF"] = DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL_OR_HASH_CODE`
switches to the tool's own id, which the parser takes from the result's
`fingerprints` before `partialFingerprints`: for AAK that is
`primaryLocationFingerprint`, a hash of rule, path, line number and title
([SARIF output](../reference/sarif.md#fingerprints)).

Either way, a DefectDojo finding is tied to its line number. When code above a
flagged line moves, the next reimport closes the old finding and opens a new
one, where GitHub code scanning, an AAK baseline and the Jira sink of
[`aak notify`](notify.md) keep the same identity, because they match on
`primaryLocationLineHash`, which follows the line's text. Triage notes on a
DefectDojo finding therefore do not follow a moved line; record a decision that
must survive edits as an AAK [waiver](../how-to/suppress-and-baseline.md)
instead.
