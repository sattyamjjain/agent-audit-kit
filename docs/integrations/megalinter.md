# MegaLinter

A [MegaLinter plugin](https://megalinter.io/latest/plugins/) runs AAK beside your
other linters and adds its findings to MegaLinter's report and SARIF file. The
plugin is one descriptor file in this repository. MegaLinter's own catalog does not
list it.

## Turn it on

Add the plugin to `.mega-linter.yml` at the root of your repository:

```yaml
PLUGINS:
  - https://raw.githubusercontent.com/sattyamjjain/agent-audit-kit/<commit>/integrations/megalinter/mega-linter-plugin-agent-audit-kit/agent-audit-kit.megalinter-descriptor.yml
SARIF_REPORTER: true
```

Replace `<commit>` with the full hash of a commit on `main` that you have read. A
plugin can run any command in the job, so do not point at a branch, which can
change under you. The descriptor installs one released version of AAK from PyPI,
named in the file, in a virtual environment of its own.

If your configuration has an `ENABLE_LINTERS` list, add `AGENT_AUDIT_KIT` to it.

## What it does

- It scans the whole project once with `aak scan .`, which reads your
  `.agent-audit-kit.yml` as usual.
- The job fails on a CRITICAL finding, the default of `aak scan`. To change that,
  set `fail-on` in `.agent-audit-kit.yml` ([configuration](../reference/configuration.md)),
  or pass a flag from `.mega-linter.yml`:

    ```yaml
    AGENT_AUDIT_KIT_ARGUMENTS: "--fail-on high"
    ```

- With `SARIF_REPORTER: true` the findings are in
  `megalinter-reports/megalinter-report.sarif`. MegaLinter counts CRITICAL and HIGH
  findings as errors and MEDIUM and LOW as warnings.
- To report without failing the job, set `AGENT_AUDIT_KIT_DISABLE_ERRORS: true`.

The scan is offline. Installing the plugin is not: MegaLinter fetches the descriptor
from GitHub and AAK from PyPI at the start of each run.

Checked on 2026-12-28 with MegaLinter 10.2.0, its `ci_light` image on Linux x86_64.
MegaLinter's native mode, without Docker, does not run a plugin's install steps, so
the plugin does not work there.
