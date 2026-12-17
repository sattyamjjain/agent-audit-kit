---
date: 2026-12-17
decided_by: Sattyam Jain (owner), in the 17 Dec work order, item 2
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: the 17 Dec order; CVE-2026-152905 (NVD 16 Dec 2026, AWS bulletin 2026-221-aws, Kiro CLI 2.18.1); GNU tar's Option Summary, macOS find(1), rsync.1 (download.samba.org), Info-ZIP zip(1) and kiro.dev's permissions, built-in tools and agent configuration pages, read 2026-12-17
---
AAK-PERM-AUTOAPPROVE-001 treats tar, find, rsync and zip as it treats a shell: an approval that
names one with only options after it (or a wildcard, in a dialect where `*` is one) approves any
command, since each has a documented option that starts another program (`tar --to-command`,
`--checkpoint-action=exec`, `-I`, `--rsh-command`, `-F`; `find -exec`, `-execdir`, `-ok`,
`-okdir`; `rsync -e`, `--rsync-path`; `zip -TT`). The set is `_permission_dialects.RUNS_VIA_OPTION`,
each option quoted from its manual in a comment; a program joins only after its manual is read. A
rule that spells a full command line (`tar -czf dist.tgz dist`) stays AAK-PERM-AUTOAPPROVE-002.
The evidence names the option.

Before 0.7.9 an approval of `tar` was 002, the same as `ls`. Kiro CLI shipped exactly that gap
until 2.18.1 (CVE-2026-152905), and its permissions page now says `tar --use-compress-program`
and `tar --to-command` need approval even when `tar` is trusted.

The same change reads Kiro CLI agent files, `.kiro/agents/*.json` (a `surfaces.CLIENTS` row,
loaded once the workspace is trusted): `allowedTools` naming the shell tool, the shell tool's 2.x
`toolsSettings` `allowedCommands` under `shell`, `execute_bash` or `execute_cmd` (regexes Kiro
anchors at both ends), and V3 `permissions.rules` with `capability: shell` and `effect: allow`
(globs). The 2.x keys are `legacy` in `KEY_LOADED`, one level lower, since CLI V3 does not read
them. The per-user V3 `permissions.yaml` files live outside the repository, so a clone cannot
carry them and they are not read; nor is a Markdown agent file.
