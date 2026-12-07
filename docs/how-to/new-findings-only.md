# Gate pull requests on new findings only

On a repository that already has findings, a gate that fails on all of them fails
every pull request. Three ways keep it to the new ones. Pick by what "new" should
mean for you.

| Way | A finding counts as new when | Needs |
|---|---|---|
| `--baseline FILE` | it is not in a file you committed | one `--create-baseline` run |
| `--diff BASE_REF` | it sits in a file the change touched | git history back to `BASE_REF` |
| `aak diff --fail-on-new` | it is in this run's SARIF and not in an earlier run's | two SARIF files |

## A committed baseline

Record what you accept today, commit it, and gate on the rest:

```bash
aak scan . --create-baseline .aak-baseline.json
git add .aak-baseline.json
aak scan . --baseline .aak-baseline.json --fail-on high
```

A finding matches on its rule, its path and a hash of the flagged line, not the line
number, so code added above it does not bring it back. Editing the flagged line does.
This is the way to start with: the accepted findings are reviewable in the file, and
`baseline:` in `.agent-audit-kit.yml` or the Action's `baseline` input applies it on
every run. [Suppress findings and adopt a baseline](suppress-and-baseline.md#adopt-aak-on-an-existing-repository)
has the matching rules and the file format.

## Only the files a change touched

```bash
aak scan . --diff origin/main --fail-on high
```

`--diff` keeps the findings in files that changed since `origin/main`, untracked files
included. A finding in a file the change did not touch is not reported, even when it
is new because a rule was added in this release. When git cannot answer (not a
repository, an unknown ref), the scan drops no finding and reports them all. In
GitHub Actions, check out with `fetch-depth: 0`, or fetch the base branch, so the
ref resolves.

## Compare two runs

Scan the base branch and the change, both as SARIF, then compare:

```bash
aak diff --baseline main.sarif --current pr.sarif --fail-on-new -o diff.sarif
```

Each result is tagged `newly_introduced`, `newly_resolved` or `still_present`, and
`--fail-on-new` exits 1 on any `newly_introduced` one. Results match on rule, file,
line and fingerprint, so a finding that moved to another line counts as new. Rules
that do not gate builds yet are reported and not counted.

## Related

- [Exit codes](../reference/exit-codes.md) for each command.
- An [org policy](org-policy.md)'s floor can hold `fail-on` for every repository, and
  `aak diff` honours it.
