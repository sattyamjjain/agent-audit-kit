---
date: 2026-12-10
decided_by: Claude (session lead), under Sattyam's "you run and create things, dont ask me"
recorded_by: sattyamjjain
area: integrations
status: accepted
source: plugin mirror setup, 10 Dec 2026; plan owner action O3-1 (mirror repo, built by default)
---
The agent plugin is distributed from a separate mirror repository that `release.yml` pushes to at each
release with a deploy key, not from manifests at this repository's root. The mirror is a plain
repository: Apache-2.0, topics only, no rulesets and no templates. The Anthropic plugin directory
submission goes from the mirror.

Why: a ruleset on the mirror's `main` would block the release job's deploy key. The main repository is
over the Anthropic directory's 10,000-file limit, and root-level manifests would clutter this
repository for every host.
