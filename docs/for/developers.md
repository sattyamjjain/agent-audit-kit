# For developers

You use an AI coding assistant, it reads MCP servers, hooks, skills and instruction
files from your repository, and you want to know none of them hands it something
dangerous. This is the shortest path.

1. [Install](../install.md) `aak`, or run it once with `uvx agent-audit-kit scan .`.
2. Follow the [tutorial](../tutorials/first-scan.md): one bad config, scanned, read,
   fixed, pinned and gated in about ten minutes.
3. Open the quickstart for your assistant: [Claude Code](../quickstart/claude-code.md),
   [Codex](../quickstart/codex.md), [Cursor](../quickstart/cursor.md),
   [Copilot](../quickstart/copilot.md), [Gemini CLI](../quickstart/gemini-cli.md),
   [OpenCode](../quickstart/opencode.md) or [Kiro](../quickstart/kiro.md).
   Each lists the files a scan reads for it and how to put AAK inside it.
4. Add the scan to CI with the [CI quickstart](../quickstart/ci.md).

## While you work

- [Check one file](../check-file.md) in a fraction of a scan's time, or content not
  written yet.
- [Editors and the language server](../editors.md) show findings as you type.
- [Config-gate hooks](../config-gate.md) stop your agent writing a config with a
  CRITICAL or HIGH finding.
- [Vet a package or launch command](../vet.md) before you install it.

## When the scan finds something

- `aak rule show <ID>` explains the rule, its fix and its limits, offline. Every rule
  also has a [page](../rules/index.md).
- [Fix findings](../fix.md) applies the mechanical fixes; `--dry-run` shows each diff
  first.
- [Suppress, waive or baseline](../how-to/suppress-and-baseline.md) a finding you
  accept, with a reason.
- The [FAQ](../faq.md) covers the usual surprises: an exit 1, a stale feed, a folder
  with no findings.
