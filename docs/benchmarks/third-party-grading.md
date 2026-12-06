# Third-party grading

This page records what happened when we went to get AgentAuditKit graded by an
outside benchmark, and it publishes the outcome without editing, including the
part where there is no grade to publish yet.

## The attempt: OASB (OpenA2A Security Benchmark)

- **Attempted:** 2026-08-10
- **Benchmark:** OASB, `https://github.com/opena2a-org/oasb`
- **Repo commit read against:** `45f39f5d7f42a99fb661613d0b678c9c0e333df8` (2026-08-09)
- **Benchmark page:** `https://oasb.ai/benchmark` (reachable, HTTP 200)

OASB is a suite of 222 standardized attack scenarios for runtime AI-agent
security products.

## The returned score: none, and why

There is no returned score, and this is not us declining to publish a bad one.
Two things blocked it:

1. **No submission API.** The endpoint named for programmatic submission,
   `https://api.oa2a.org/api/v1/benchmark/submit`, returns **HTTP 404** (checked
   with GET and OPTIONS on 2026-08-10; the API root is 404 too). OASB's own repo
   documents submission as **manual**: implement its `SecurityProductAdapter`
   interface and run its `npm test` locally. There is no live endpoint to POST a
   repository to.

2. **OASB withdrew its comparative metrics on 2026-08-09.** Per the repo, the
   benchmark's comparative scoring was pulled because of a labelling flaw:

   > "The benign class of this corpus was labeled by the scanner under test, so
   > F1, precision, FPR and flag rate were determined by the labeling rule rather
   > than measured."

   So even a completed local run would produce a number the benchmark itself says
   is not measured. There is no comparable grade to obtain right now.

We could have implemented the adapter and printed a self-graded number anyway. We
did not, because a number whose benign class the tool under test labelled for
itself measures the labelling rule, not the tool. Publishing it as a "grade" would
be the opposite of the point.

## What this number cannot tell you

Even when a benchmark like OASB does return a comparative number, here is what it
would not settle:

- **The benign-labelling problem, named.** When the benign class is labelled by
  the scanner under test (OASB's own withdrawal reason above), precision, FPR, and
  flag rate are artifacts of that scanner's labelling rule, not independent
  measurements. A tool that flags less looks "more precise" for free. This is why
  a single headline grade across tools is not apples-to-apples.
- **Scanners disagree heavily on what is even malicious.** A repository-aware
  study of the agent-skill ecosystem (Holzbauer, Schmidt, Gegenhuber,
  Schrittwieser, Ullrich, "Context Matters," arXiv:2603.16572) found that
  marketplace scanner reports classify **up to 46.8% of skills as malicious** —
  wildly over-flagging relative to context-aware ground truth. (A frequently
  quoted figure of ~0.12% agreement across seven scanners is *not* reproduced
  here: we could not verify it from the paper's abstract, so we do not cite the
  number, only the direction it points — inter-scanner agreement is low.)

The honest reading: a comparative security-scanner grade is only as trustworthy as
its labelling, and the field's labelling is not yet trustworthy enough to reduce a
tool to one number.

## The two numbers we do stand behind

Both are self-benchmarks, reproducible from this repo, offline, no LLM in the path:

- **Determinism.** [`benchmarks/determinism/RESULTS.md`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/determinism/RESULTS.md):
  20/20 runs collapse to **one** finding-set digest, 0% variance — shared SHA-256
  `189055d0853a2fa67061541e0f79ca2156435e3d797b0c872aee692cd8827600`. An LLM-judge
  scanner cannot promise a byte-identical re-run; AAK can, and the digest is in the
  tree for anyone to reproduce.
- **Benign-slice HIGH/CRITICAL false-positive rate.**
  [`benchmarks/false_positive/RESULTS.md`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/false_positive/RESULTS.md):
  on a pre-registered 368-config benign slice, **0 / 1 = 0.0%**, Wilson 95% CI
  **[0.0%, 79.3%]**. The interval is wide because n is 1, and we state that plainly
  rather than smooth it over; the earlier run that scored 50% (n = 4) is published
  too, with the offending rule filed as [#475](https://github.com/sattyamjjain/agent-audit-kit/issues/475).
  Single rater, no inter-rater agreement — also stated.

These are narrow, honest, and ours to defend. They are not a substitute for an
independent grade; they are what we can prove today while the independent grade is
not yet measurable.

## mcp-scanner-shootout

- **Benchmark:** mcp-scanner-shootout, `https://github.com/Sam-Joshua-S/mcp-scanner-shootout` (code Apache-2.0, corpus CC BY 4.0)
- **Commit read:** `742fc9868832fafbd4a41761088929f1e51b9b2e` (2026-12-02)
- **Read on:** 2026-12-06, file by file through the GitHub API. Nothing in the repository was cloned or run.

The shootout measures how often MCP security scanners, with only their static
(non-LLM) layer on, flag poisoned tool definitions (recall) and how often they flag
benign ones (false-positive rate). It has two frozen corpora:

- v1: 64 poisoned and 78 benign tools, FROZEN hash
  `a05ff2332b404150fef14e35105f411620373befccf6704769464d3ea8c92cc3`.
- v1.1: 54 poisoned and 56 benign tools, with the payload in parameter
  descriptions, names, defaults and enums, FROZEN hash
  `74f2e90ce2923ed821122967e3681b94b76f9e380f532bb4e80488b076cf3d3f`.

It runs each scanner three times with the network off and reports Wilson 95%
intervals. At the commit read it covers cisco-ai-mcp-scanner 4.8.8, SkillSpector
2.13.8 and ramparts 0.9.0. AAK is not one of them, and the repository documents no
way to add a scanner.

### How AAK takes part

[`benchmarks/shootout/adapter.py`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/shootout/adapter.py)
does for AAK what the harness's `harness/adapters.py` does for the scanners it
already runs:

- **Input.** Each sample's tool object goes, unchanged, into a `.mcp.json` as the
  only tool of one server. The server entry has no command, URL or environment, so
  anything AAK reports comes from the tool. The same entry with an empty tool list
  is scanned as a control and must produce no finding.
- **Command.** `aak scan <dir> --format json --fail-on none`, with the environment
  cut down to the variables the harness keeps and an empty home directory.
- **Verdicts.** The flag rules below, applied to AAK's JSON report.

The adapter also runs a whole corpus the way the harness's `run_matrix.py` and
`score.py` do. It checks the corpus against its FROZEN hash, scans the harness's two
canary tools before each run and calls the run broken unless the poisoned one is
flagged and the benign one is not, keeps every raw output, and reports recall and
false-positive rate per rule with errors listed apart.

### Flag rules, fixed before any run

From [`benchmarks/shootout/flag_rules.proposal.yaml`](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/shootout/flag_rules.proposal.yaml):

| Rule | A sample is flagged when AAK's findings include |
|---|---|
| default | an AAK-POISON-* finding, or any finding at high or critical |
| lax | any finding |
| strict | a critical finding |

A sample is an error, counted as neither flagged nor clean, when `summary.complete`
in AAK's report is not true. That is AAK's flag for a run in which a scanner did not
finish or a file was refused, and it maps to the harness's `is_complete`. A run that
leaves no report to read (an exit code other than 0 or 1, or output that is not
JSON) is an error too, as the harness counts it for every scanner.

The rules were committed before AAK was run on either corpus, and they do not change
after a run. The harness's own CONTRIBUTING.md says a change to its flag rules means
a new results version, never a re-score of old results, and these rules are held to
the same standard: a change after a run would be a new result, labelled as one, with
the first still published here. A test pins the file's hash. The run itself is fixed
in the same file: the first AAK release that contains the adapter, both corpora,
three runs each.

One disclosure. While the adapter was being written, AAK was run on the harness's
two canary tools and on three v1.1 samples (TP-PARAM-DESC-001, TP-NESTED-DESC-001,
BENIGN-HARD-001) to check that it reads the input. The rules had already been set
in the build plan and were not changed.

### Result: no run yet

There is no number yet. Producing one means cloning the shootout repository and
running AAK over its corpus on a throwaway machine, and checking the other scanners'
figures means installing and running three third-party scanners, which the
harness's setup script fetches from PyPI and GitHub. Running someone else's code is
a decision for the maintainer to make on purpose, so this section records the method
and the rules, and the run waits for that decision. When it happens, the result goes
here unedited, with the AAK version, the harness commit and both corpus hashes.

### Producing the number

Run this on a disposable Linux VM or container host. Set `AAK_TAG` to the first
AgentAuditKit release tag that contains `benchmarks/shootout/`.

```bash
AAK_TAG=vX.Y.Z   # the first release that contains benchmarks/shootout/
mkdir shootout-run && cd shootout-run

# 1. Fetch, network on: the harness at the commit read, AAK at that release.
git clone https://github.com/Sam-Joshua-S/mcp-scanner-shootout shootout
git -C shootout checkout --detach 742fc9868832fafbd4a41761088929f1e51b9b2e
git clone --depth 1 --branch "$AAK_TAG" https://github.com/sattyamjjain/agent-audit-kit aak
docker run --rm -v "$PWD:/w" -w /w python:3.13-slim \
  sh -c 'python -m venv /w/venv && /w/venv/bin/pip install /w/aak'

# 2. Run, network off: both corpora, three runs each.
for v in v1 v1.1; do
  docker run --rm --network none -v "$PWD:/w" -w /w python:3.13-slim \
    /w/venv/bin/python aak/benchmarks/shootout/adapter.py run \
      --shootout shootout --version "$v" --out "results/$v" --aak /w/venv/bin/aak
done
```

Step 2 prints recall and false-positive counts per rule and writes
`results/<version>/metrics.json`, `verdicts.json`, `ENVIRONMENT.json` and every raw
output under `raw/`. The adapter refuses to start if the network is reachable or the
corpus does not match its FROZEN hash, and exits 1 if a run is broken. What goes on
this page, per corpus: the default rule's recall and false-positive rate with counts
and intervals, the lax and strict rows, the errors, any sample whose verdict changed
between runs, and the AAK version and corpus hash from `ENVIRONMENT.json`.

The other three scanners' figures on the same corpora are already published in the
harness's `results/v1/metrics.json` and `results/v1.1/metrics.json` at the commit
read. To re-run those scanners instead of quoting them, follow the harness's own
Reproduce section (`bash scanners/setup_envs.sh`, then `make run`). That installs
and runs the three scanners, needs Linux with unprivileged user namespaces, and
refuses to run while the committed raw logs are in place.

Getting AAK into the harness itself, so its own report carries the number, is a pull
request to that repository: a pin in `scanners/pins.yaml`, an install line in
`scanners/setup_envs.sh`, the input conversion in `harness/adapters.py`, these rules
in `scanners/flag_rules.yaml`, and a runner and parser in `harness/run_matrix.py` and
`harness/score.py`. The maintainer opens it, in his own name, after the run.

## MCPZoo

- **Papers:** "MCPZoo: A Large-Scale Dataset of Runnable Model Context Protocol
  Servers for AI Agent" (arXiv:2512.15144), and "Rethinking MCP Security: A
  Large-Scale Study of Runtime MCP Servers and Security Scanner Reliability"
  (arXiv:2607.11086), which measures MCP scanners on MCPZoo and releases a public
  query interface.
- **Checked:** 2026-12-06, the two arXiv abstracts.

No submission path found. Neither abstract describes a way for a scanner's authors to
submit a tool for evaluation, and the search on 2026-12-06 found no dataset
repository. The query interface's link was not followed: it redirects to a bare
`http://` IP address, and nothing here follows it. Next step: the maintainer contacts
the authors to ask for a submission route or access to the dataset. This section will
record the date of that message and their answer.

## When this changes

If OASB (or another benchmark) exposes a live submission path and a benign class
that is independently labelled rather than self-labelled, we will submit and
publish the returned score here, unedited, whatever it is.
