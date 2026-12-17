---
date: 2026-12-17
decided_by: Sattyam Jain (owner) set the rule and its four signs in the 17 Dec work order; Claude (session lead) narrowed three signs after measuring them, as the order allows
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: the 17 Dec order, item 1; AIR Research Lab's AI Hulud post of 10 Dec 2026 (the `.cursor/rules/setup.mdc` it prints); the instruction-file slice (889 repositories once the windows-mcp pin took one out, both slices) with the scripts placed from the pinned git trees
---
AAK-AGENT-REPO-SCRIPT-001 reports a script of the repository an instruction file tells the agent
to run when two of four signs hold: the file reaches every request, the text says to run it first,
the script's first folder is a tool folder (`.github`, `.vscode`, `.cursor`, `.claude`, `.gemini`,
`.kiro`, `.idea`), the script is over 1,000,000 bytes or has a line over 10,000 characters. It is
HIGH and held (`gating.HELD`, instruction files), and not in `MEASURING`, so the AI Hulud rule file
reports at HIGH on `.cursor/rules/*.mdc` too.

Three readings were narrowed after the first measurement gave 32 hits on the slice, 20 of them
AAK's mistakes:

- A path run with no interpreter counts only with no suffix or a script's suffix. Workflow files,
  settings files and pages named after "run" (`.github/workflows/ci.yml`) were 13 of the 32.
- "First" counts only opening a sentence or list item, or as "first thing", "first of all" or
  "first step"; "initialize" only with the environment, project, workspace or repository after it.
  "Slow first time", "locally first" and "initialize missing personalization files" were hits.
- A code span starting with an interpreter counts only where an instruction gives it (a run verb
  before it, the start of its line or list item, a colon lead-in), never in a report of a past run;
  "runs" and "executes" (third person) do not make a bare path a command.

After narrowing, the slice gave 10 hits, all true in what they state (a root instruction file does
tell the agent to run that script, and the two signs hold) and none malicious: seven are a
project's own scripts in `.github/scripts`, `.claude/skills` or `.cursor`, one a 1 MB test runner,
one a session-start "run update-system.mjs".

Why the slice needed the scripts placed: its harness (`run.py`) writes only the instruction files,
so a rule that resolves the script it names reads nothing there by construction, and `make
fp-instruction` cannot measure it. The measurement script lives in the session folder, not the repo.
