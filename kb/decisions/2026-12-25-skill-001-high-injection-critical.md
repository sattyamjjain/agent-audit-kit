---
date: 2026-12-25
decided_by: Claude (fix-prose agent); approved by Sattyam Jain (owner), in session on 25 Dec 2026: asked "Merge the 15 green PRs? The four severity changes?", he answered "do all, keep doing things, dont wait for my approval"
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: adoption review of 25 Dec 2026 (the 16 pinned vendor MCP server repositories, PyPI 0.7.16); the PR fix(rules): report a skill's install command at HIGH
---
AAK-SKILL-001 is HIGH, where it was CRITICAL. A command in Claude Code's dynamic context injection
(`!` before a backticked command at a line start or after whitespace, or a line of a block opened
with three or more backticks and `!`) stays CRITICAL, raised in `skill_poisoning`, and one such
command is reported before any other in the file.

Why: a command in a skill's text is an instruction the agent runs through its shell tool, behind the
client's permission prompt. On the 16 repositories all 13 CRITICAL findings were install steps for a
published CLI (a package manager's in one, the skill vendor's own in the rest), 8 of them after an instruction to ask
the user first. The rule's risk, an unpinned script that can change after review, is real, so it
still reports and fails `--fail-on high` and the Action's default gate, but it no longer fails the
CLI's default `--fail-on critical` on its own. AAK-AST02-001, which reads commands in skills too, is HIGH. Claude Code runs an injected command
when the skill is invoked, before the model reads it, and prompts for none (its skills page: "Injected
commands never prompt for permission while the skill renders"), so that shape keeps CRITICAL and no
guardrail in the prose lowers it.

Not done: a vendor-domain, checksum or "user runs it by hand" exemption. The skill's author writes the
name, the URL and the prose, so a malicious skill meets any of them; a checksummed download is already
the stated two-step blind spot. Byte-identical copies of one SKILL.md stay one finding each: each copy
is a file a different client loads, and `ignore_paths`, `--diff`, nested configs and `aak-ignore`
act per file.
