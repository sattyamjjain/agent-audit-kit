# Contributing to AgentAuditKit

Thank you for your interest in making AI agent pipelines safer. This guide covers everything you need to start contributing.

## Development Setup

**Prerequisites:** Python 3.9+ and Git.

```bash
git clone https://github.com/sattyamjjain/agent-audit-kit.git
cd agent-audit-kit
pip install -e ".[dev]"
```

This installs AgentAuditKit in editable mode along with testing, linting, and type-checking tools.

Verify the install:

```bash
agent-audit-kit scan .
```

## Running Tests

```bash
pytest -v
```

With coverage:

```bash
pytest -v --cov=agent_audit_kit --cov-report=term-missing
```

The readers that parse a scanned project's files are also fuzzed (`fuzz/`, run
by ClusterFuzzLite in CI); the [threat model](docs/trust/threat-model.md#fuzzing)
says what each target checks and how to run one locally.

## Linting

```bash
ruff check .
```

Auto-fix issues:

```bash
ruff check . --fix
```

## Type Checking

```bash
mypy agent_audit_kit
```

## Code Conventions

- **Python 3.9+** compatibility is required. Do not use features exclusive to 3.10+.
- Add `from __future__ import annotations` at the top of every module.
- Use **type hints** on all function signatures and return types.
- Keep functions under 50 lines. Extract helpers if longer.
- Use `click` for CLI commands, `pyyaml` for config parsing.
- No hardcoded secrets, tokens, or API keys in source code.

## Adding a New Rule

1. Create the rule in the appropriate scanner module under `agent_audit_kit/`.
2. Assign a unique rule ID following the pattern `AAK-<CATEGORY>-<NNN>`.
3. Include `severity`, `message`, `remediation`, and `owasp_ref` fields.
4. Add tests in `tests/` that cover both detection and non-detection cases.
   `tests/test_every_rule_is_tested.py` fails on a new rule that no test names, or that
   no test function names beside an assertion that it stays quiet (`not in`, `== []`).
5. Regenerate the docs, do not hand-edit them: `python scripts/sync_rule_count.py`
   rewrites the rule table in `docs/rules.md` between its `BEGIN/END rules-summary`
   markers, and the counts in `README.md` and `__init__.py`. Editing that table by
   hand works until the next sync overwrites it.
6. Write nothing for the rule's help page. It is generated from the registry when the
   docs are built (`scripts/rule_pages.py`), and it is where the finding's "more info"
   link in GitHub code scanning lands. For a long-form write-up, add
   `docs/rules/<RULE-ID>.md`: it is shown on the rule's page exactly as written, with
   the registry reference appended. `python scripts/rule_pages.py <RULE-ID>` prints the
   page as it will be published.

## Pull Request Process

1. **Fork** the repository and create a branch from `main`:
   - `feature/<short-description>` for new features
   - `fix/<short-description>` for bug fixes
   - `chore/<short-description>` for maintenance
2. Make your changes. Ensure all checks pass:
   ```bash
   pytest -v
   ruff check .
   mypy agent_audit_kit
   ```
3. Write a clear commit message in imperative mood (e.g., "Add taint analysis for pickle.loads sink").
4. Open a pull request against `main`. Fill out the PR template completely.
5. A maintainer will review your PR. Address feedback promptly.

## What Makes a Good PR

- Solves one problem. Keep the diff focused.
- Includes tests that prove the change works.
- Updates documentation if user-facing behavior changes.
- Does not introduce secret values, `.env` files, or credentials.

## Knowledge base

The maintainer's rulings, the reasons behind them and who decided live in [`kb/`](kb/INDEX.md), next to
the code. Read the page for the area you are changing before you start, and update it in the same PR
when your change makes it wrong. [`kb/README.md`](kb/README.md) says what goes where.

## Path to maintainer

A contributor can become a maintainer, and later get release rights.
[MAINTAINERS.md](MAINTAINERS.md) has the bar for each step and what release
rights involve; [GOVERNANCE.md](GOVERNANCE.md) has how decisions are made.
Good first areas: a CVE pin with its fixtures, a rule limitation written down
with a fixture that proves it, or a docs page.

## Release checklist

- **When `RULE_COUNT` changes, update the GitHub repo description.** It is not written from code (that needs repo-admin rights a CI token does not have), so run `python scripts/render_repo_metadata.py` and paste its output into repo Settings → Description. `tests/test_repo_metadata_matches_code.py` fails the build if the rendered string ever carries a different number than the code, and `make count-check` fails when the live description differs from the rendered one (it skips when gh is not authenticated). On a branch that changes `RULE_COUNT` that comparison fails until the description is updated.

## Reporting Issues

Use [GitHub Issues](https://github.com/sattyamjjain/agent-audit-kit/issues) for bugs and feature requests. For security vulnerabilities, see [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE), including its patent grant (§3).
