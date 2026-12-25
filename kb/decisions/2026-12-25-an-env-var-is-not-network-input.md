---
date: 2026-12-25
decided_by: Claude (session lead), on Sattyam's 25 Dec order to fix overstated CRITICAL findings; approved by Sattyam Jain (owner), in session on 25 Dec 2026: asked "Should I merge #1645 (an environment variable no longer counts as attacker input) and #1647 (a Registry package's URL is built from its defaults) once they're rebased and green?", he answered "yes"
recorded_by: sattyamjjain
area: scanners
status: accepted
source: 25 Dec adoption-plan order relayed by his ForMe session; PR #1645, fix(scanners): stop reading an env var as network input
---
AAK-MCP-STDIO-CMD-INJ-001 and -002 no longer read the process environment (`os.environ`,
`process.env`) as network input. An environment read counts only in a file that also writes the
environment from one of the rules' sources:

- Python (001): `os.environ[k] = v`, `+=`, `.update()` or `.setdefault()` whose value is a request,
  HTTP-client, `json.loads` or `yaml.load` expression, a parameter named as network input, or a local
  its own function assigns from one.
- TypeScript and JavaScript with the grammar (002): `process.env.X = v` or `process.env[k] = v` with
  any assignment operator, or `Object.assign(process.env, v)`, where the data flow carries a source
  into the value.
- Without the grammar (002): the value the file stores in the environment, read from its `=` (or
  `Object.assign`'s comma) to the end of its statement or line, at most 1,024 characters and never
  past the next write, must hold one of the rule's sources.

What is lost: a variable that a deployment, a CI job or another program sets from a request is not
seen. Both rules' limitations say so, with a blind-spot fixture each.

Why: whoever deploys or runs the program sets its environment, not a request. On the 16 vendor MCP
server repos pinned on 25 Dec, every CRITICAL these rules gave on main from an environment read,
before this change, launched a program the repo builds itself: four 001 findings reading a command
from a variable with a default path, one 002 finding on a dev harness's override of its binary's
path, and, with the grammar, one more 002 finding on a test fixture that runs the repo's own dev
image, where the variable read is a debug switch.
