"""LLM-generated-SQL → privileged-executor RCE scanner — CVE-2026-25879 class.

An agent / LLM application that feeds **model-generated SQL** straight into a
database executor becomes a remote-code-execution surface when the connection
role holds code-execution / filesystem privileges. The DBMS itself provides the
escalation primitive once arbitrary SQL runs:

  * PostgreSQL — ``COPY ... FROM PROGRAM`` / ``COPY ... TO PROGRAM`` and the
    ``pg_execute_server_program`` / ``pg_read_server_files`` /
    ``pg_write_server_files`` roles (shell + filesystem).
  * MySQL / MariaDB — the ``FILE`` privilege: ``LOAD_FILE()``,
    ``INTO OUTFILE`` / ``INTO DUMPFILE``, ``LOAD DATA INFILE``.
  * MS SQL Server — ``xp_cmdshell`` / ``sp_OACreate``.

CVE-2026-25879 is the documented instance (a text-to-SQL "chat with your
database" agent ran LLM output on a superuser connection; a prompt-injected
``COPY ... FROM PROGRAM`` yielded shell). This is **CWE-94 (Code Injection)** /
**CWE-89 (SQL Injection)** chained to **CWE-78 (OS Command Injection)** via an
over-privileged DB role.

Two detection arms (both emit ``AAK-LLM-SQL-RCE-001``):

  (a) **Flow** — an LLM-output value reaches a SQL-execution sink
      (``cursor.execute`` / ``conn.execute`` / SQLAlchemy ``text(...)``) as the
      *query itself* (not a bound parameter), with no allow-list /
      query-validation step in the file. Python is analysed with stdlib
      ``ast`` (taint fixpoint over assignments); TS/JS uses guarded regex.

  (b) **Privilege** — a DB connection string / role that grants the dangerous
      primitives above (superuser connection account, or a literal
      ``FROM PROGRAM`` / ``xp_cmdshell`` / ``GRANT ... FILE`` in the source),
      inside a file that also carries LLM / agent context. It reads the code
      and its string literals, never its comments, and passes over a construct
      a sentence names rather than writes: a tool description telling the
      model "Never ... (e.g. ``COPY ... FROM PROGRAM``)" is the opposite of a
      privileged role, and a code comment saying "Grant all available access"
      is English, not SQL.

FP guards: a parameterised query (LLM value only in the params tuple), a
validated / allow-listed flow (``sqlglot`` / ``sqlparse`` / explicit SELECT
guard), a least-privilege connection role, and non-agent DB-admin scripts all
PASS. This rule is deliberately distinct from ``AAK-TAINT-005`` (tool *parameter*
→ SQL string-format injection) — here the tainted source is *LLM output* and the
sink role is *RCE-capable*.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from pathlib import Path

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import (
    blank_js_comments,
    blank_py_comments,
    in_skip_dir,
    make_finding,
    parse_python,
    read_text_refusing,
    refusing_overflow,
    relative_posix,
    sub_up_to_last,
    unparse,
    walk_nodes,
)

_RULE_ID = "AAK-LLM-SQL-RCE-001"

# --- LLM-output seeds -------------------------------------------------------
# Specific provider/framework APIs that return model text directly.
_LLM_API_RE = re.compile(
    r"chat\.completions\.create"
    r"|\.responses\.create"
    r"|messages\.create"
    r"|\.choices\b"
    r"|generate_sql|text2sql|nl2sql|natural_language_to_sql"
    r"|SQLDatabaseChain|create_sql_query_chain",
    re.IGNORECASE,
)
# Generic "object that looks like an LLM" + "generation verb" — both required
# together so a plain ``db.run(...)`` or ``q.call(...)`` does not seed taint.
_LLM_OBJ_RE = re.compile(
    r"\bllm\b|\bmodel\b|\bchain\b|openai|anthropic|\bgpt\b|claude|gemini"
    r"|\bchat\b|\bagent\b|completion|\bclient\b",
    re.IGNORECASE,
)
_GEN_VERB_RE = re.compile(
    r"\b(invoke|ainvoke|predict|apredict|generate|agenerate|complete|acomplete"
    r"|run|arun|ask|chat|query|create|completions|call)\s*\(",
    re.IGNORECASE,
)

# --- SQL execution sinks (Python attribute names) ---------------------------
_SQL_EXEC_ATTRS = {"execute", "executescript", "executemany", "exec_driver_sql"}

# --- Allow-list / query-validation markers (suppress arm (a) for the file) --
_VALIDATION_RE = re.compile(
    r"sqlglot|sqlparse"
    r"|allow[_-]?list|allowlist|whitelist"
    r"|is_select_only|only_select|validate_sql|assert_select|guard_sql"
    r"|ALLOWED_(?:STATEMENTS|QUERIES|TABLES)",
    re.IGNORECASE,
)

# --- Arm (b): dangerous DB privileges / RCE primitives ----------------------
#: The tokens arm (b) reads, in one pass over the file. A `COPY` and its
#: `FROM PROGRAM` / `TO PROGRAM` clause, and an `ALTER USER|ROLE` and its
#: `SUPERUSER`, are two tokens the reader joins (the nearest opener since the
#: last `;`, each opener used once), not one pattern with a lazy `[^;]*?`
#: between them. That span re-read the rest of the file from every `COPY` with
#: no `;` after it, so 56 KB of `COPY x ` took 6 s and the time grew with the
#: square of the file; it also ran from a file's first `COPY` to any later
#: `PROGRAM`, and its `SUPERUSER` matched `NOSUPERUSER`, which takes the
#: attribute away. `GRANT` counts only in SQL's shape, `GRANT ALL [PRIVILEGES]`,
#: `GRANT FILE` or `GRANT SUPERUSER` followed by `ON` or `TO`: "Grant all access"
#: in a CLI's help text is English. `LOAD_FILE(` must start a word, so
#: `upload_file(` is not MySQL's `LOAD_FILE()`.
#: A word starts after a non-word character or after a `\n`, `\t` or `\r`
#: escape, since SQL in a string literal is often split that way
#: (`"SELECT 1;\nCOPY t ..."`), and words are apart by whitespace or those
#: escapes.
_W = r"(?:(?<!\w)|(?<=\\[nrt]))"
_SP = r"(?:\s|\\[nrt])+"
_PRIV_TOKEN_RE = re.compile(
    r"(?P<end>;)"
    r"|(?P<copy>" + _W + r"COPY\b)"
    r"|(?P<program>" + _W + r"(?:FROM|TO)" + _SP + r"PROGRAM\b)"
    r"|(?P<alter>" + _W + r"ALTER" + _SP + r"(?:USER|ROLE)\b)"
    r"|(?P<superuser>(?:" + _W + r"WITH" + _SP + r")?" + _W + r"SUPERUSER\b)"
    r"|(?P<single>pg_execute_server_program|pg_read_server_files|pg_write_server_files"
    r"|xp_cmdshell|sp_OACreate"
    r"|INTO" + _SP + r"OUTFILE|INTO" + _SP + r"DUMPFILE"
    r"|" + _W + r"LOAD_FILE\s*\(|LOAD" + _SP + r"DATA" + _SP + r"INFILE"
    r"|" + _W + r"GRANT" + _SP + r"(?:ALL(?:" + _SP + r"PRIVILEGES)?|FILE|SUPERUSER)" + _SP + r"(?:ON|TO)\b)",
    re.IGNORECASE,
)
#: A cheap screen before a file's comments are blanked: every token of a
#: candidate holds one of these words.
_PRIV_SCREEN_RE = re.compile(
    r"PROGRAM|SUPERUSER|_server_|xp_cmdshell|sp_OACreate|OUTFILE|DUMPFILE|LOAD_FILE|INFILE|GRANT",
    re.IGNORECASE,
)
#: A construct named in prose rather than written as SQL: a sentence that
#: forbids it ("Never read server-side files or run OS commands via SQL (e.g.
#: `COPY ... FROM PROGRAM`)" is a tool description telling the model not to).
#: Bare `not` and `no` are left out: both are SQL keywords.
_FORBIDS_RE = re.compile(
    r"\b(?:never|cannot|avoid(?:s|ing)?|forbid(?:s|den)?|prohibit(?:s|ed)?|disallow(?:s|ed)?"
    r"|(?:do|does|did|must|should|shall|may|can|will)\s+not"
    r"|(?:do|does|did|must|should|ca|wo)n['\u2019]t)\b",
    re.IGNORECASE,
)
_ABBREVIATION_RE = re.compile(r"\b(?:e\.g|i\.e|etc|cf|vs)\.", re.IGNORECASE)
_SENTENCE_END_RE = re.compile(r"[.!?;](?=\s)")
#: How far before a construct its sentence is read for a negation.
_NEAR = 160
# A connection URI authenticating as a known superuser account.
_SUPERUSER_CONN_RE = re.compile(
    r"(?:postgres(?:ql)?|mysql|mariadb|mssql|sqlserver|jdbc:[a-z]+)://"
    r"(?:postgres|root|sa|admin|superuser)(?::[^@/\s]*)?@",
    re.IGNORECASE,
)
# LLM / agent context required for arm (b) to fire (keeps it off plain
# DB-admin scripts that legitimately manage server-program roles).
_AGENT_CTX_RE = re.compile(
    r"\bllm\b|langchain|langgraph|llama_?index|openai|anthropic|\bagent\b"
    r"|chat.?bot|text2sql|nl2sql|\.invoke\s*\(|completions|messages\.create"
    r"|SQLDatabase|prompt",
    re.IGNORECASE,
)


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


# ---------------------------------------------------------------------------
# Python (AST) — arm (a)
# ---------------------------------------------------------------------------


def _is_llm_output(rhs_src: str) -> bool:
    if _LLM_API_RE.search(rhs_src):
        return True
    return bool(_LLM_OBJ_RE.search(rhs_src) and _GEN_VERB_RE.search(rhs_src))


def _target_names(target: ast.expr) -> list[str]:
    out: list[str] = []
    if isinstance(target, ast.Name):
        out.append(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            out.extend(_target_names(elt))
    return out


def _has_validation_py(tree: ast.AST) -> bool:
    """True if the module references a SQL allow-list / validation marker as
    real code (identifier, attribute, or string literal). AST-based so a
    comment like ``# no allowlist here`` cannot suppress the rule."""
    for node in walk_nodes(tree):
        if isinstance(node, ast.Name) and _VALIDATION_RE.search(node.id):
            return True
        if isinstance(node, ast.Attribute) and _VALIDATION_RE.search(node.attr):
            return True
        if isinstance(node, ast.alias):
            target = node.asname or node.name
            if _VALIDATION_RE.search(target):
                return True
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _VALIDATION_RE.search(node.value):
                return True
    return False


def _collect_tainted(tree: ast.AST) -> set[str]:
    """Names bound (directly or transitively) to LLM-generated output."""
    assigns: list[ast.Assign | ast.AnnAssign] = [
        n for n in walk_nodes(tree) if isinstance(n, (ast.Assign, ast.AnnAssign))
    ]
    tainted: set[str] = set()
    for _ in range(6):  # fixpoint, bounded against pathological inputs
        changed = False
        for node in assigns:
            value = node.value
            if value is None:
                continue
            targets: list[str] = []
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    targets.extend(_target_names(t))
            else:
                targets.extend(_target_names(node.target))
            if not targets:
                continue
            rhs_src = unparse(value)
            refs_tainted = any(
                isinstance(x, ast.Name) and x.id in tainted
                for x in walk_nodes(value)
            )
            if _is_llm_output(rhs_src) or refs_tainted:
                for name in targets:
                    if name not in tainted:
                        tainted.add(name)
                        changed = True
        if not changed:
            break
    return tainted


def _arm_a_python(text: str, path: Path) -> int | None:
    """Return the line of the first LLM-tainted SQL execution, else None."""
    try:
        tree = parse_python(text, path)
    except SyntaxError:
        return None
    if _has_validation_py(tree):
        return None
    tainted = _collect_tainted(tree)
    if not tainted:
        return None
    for node in walk_nodes(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        func = node.func
        attr = func.attr if isinstance(func, ast.Attribute) else ""
        if attr.lower() not in _SQL_EXEC_ATTRS:
            continue
        query_arg = node.args[0]  # the query itself, not the params tuple
        if any(
            isinstance(x, ast.Name) and x.id in tainted
            for x in walk_nodes(query_arg)
        ):
            return node.lineno
    return None


# ---------------------------------------------------------------------------
# TS / JS — arm (a) (guarded regex)
# ---------------------------------------------------------------------------

_TS_LLM_ASSIGN_RE = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?([^;\n]+)",
)
_TS_EXEC_RE = re.compile(
    r"\.(?:query|execute|raw|unsafe)\s*\(\s*([^,;)]+)",
    re.IGNORECASE,
)


_TS_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_TS_LINE_COMMENT_RE = re.compile(r"//[^\n]*")


def _strip_ts_comments(text: str) -> str:
    # Preserve newline count so reported line numbers stay accurate.
    text = sub_up_to_last(_TS_BLOCK_COMMENT_RE, lambda m: "\n" * m.group(0).count("\n"), text, "*/")
    return _TS_LINE_COMMENT_RE.sub("", text)


def _arm_a_ts(text: str) -> int | None:
    text = _strip_ts_comments(text)
    if _VALIDATION_RE.search(text):
        return None
    tainted: set[str] = set()
    for m in _TS_LLM_ASSIGN_RE.finditer(text):
        name, rhs = m.group(1), m.group(2)
        if _is_llm_output(rhs) or any(t in rhs for t in tainted):
            tainted.add(name)
    if not tainted:
        return None
    for m in _TS_EXEC_RE.finditer(text):
        arg = m.group(1)
        if any(re.search(rf"\b{re.escape(t)}\b", arg) for t in tainted):
            return _line_of(text, m.start())
    return None


# ---------------------------------------------------------------------------
# Arm (b) — dangerous privilege / role (Python + TS/JS, text regex)
# ---------------------------------------------------------------------------


def _privilege_spans(code: str) -> Iterator[tuple[int, int]]:
    """``(start, end)`` of each dangerous construct in ``code``, in order."""
    copy_at: int | None = None
    alter_at: int | None = None
    for m in _PRIV_TOKEN_RE.finditer(code):
        kind = m.lastgroup
        if kind == "end":
            copy_at = alter_at = None
        elif kind == "copy":
            copy_at = m.start()
        elif kind == "alter":
            alter_at = m.start()
        elif kind == "program":
            if copy_at is not None:
                yield copy_at, m.end()
                copy_at = None
        elif kind == "superuser":
            if alter_at is not None:
                yield alter_at, m.end()
                alter_at = None
            elif m.group()[:4].upper() == "WITH":
                yield m.start(), m.end()
        else:
            yield m.start(), m.end()


def _named_not_written(code: str, start: int, end: int) -> bool:
    """True when the construct at ``code[start:end]`` is named, not written as SQL.

    Two shapes: a `...` placeholder inside it (`COPY ... FROM PROGRAM`, which no
    database parses), and a negation earlier in its sentence, at most `_NEAR`
    characters back ("Never ... (e.g. `COPY ... FROM PROGRAM`)", "do not use
    `xp_cmdshell`"). The negation is not tied to a verb: "if the file cannot be
    read, run COPY ..." reads as forbidden too, which the limitation states.
    """
    span = code[start:end]
    if "..." in span or "\u2026" in span:
        return True
    prefix = _ABBREVIATION_RE.sub(" ", code[max(0, start - _NEAR):start])
    return bool(_FORBIDS_RE.search(_SENTENCE_END_RE.split(prefix)[-1]))


def _shown(span: str) -> str:
    """A construct for the evidence: whitespace runs as one space, the middle of
    a long one cut."""
    shown = " ".join(span.split())
    return shown if len(shown) <= 120 else shown[:56] + " ... " + shown[-56:]


def _arm_b(text: str, python: bool) -> tuple[int, str] | None:
    """``(line, construct)`` of the first dangerous construct written as code or
    in a string, outside comments and prose, in a file with agent context."""
    if not _AGENT_CTX_RE.search(text):
        return None
    if not (_PRIV_SCREEN_RE.search(text) or _SUPERUSER_CONN_RE.search(text)):
        return None
    code = blank_py_comments(text) if python else blank_js_comments(text)
    for start, end in _privilege_spans(code):
        if not _named_not_written(code, start, end):
            return _line_of(code, start), _shown(code[start:end])
    for m in _SUPERUSER_CONN_RE.finditer(code):
        if not _named_not_written(code, m.start(), m.end()):
            return _line_of(code, m.start()), m.group(0).strip()
    return None


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

_PY_SUFFIXES = (".py",)
_TS_SUFFIXES = (".ts", ".tsx", ".js", ".mjs", ".cjs")


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Scan for LLM-generated-SQL → privileged-executor RCE (CVE-2026-25879).

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned_files: set[str] = set()

    for path in project_root.rglob("*"):
        if path.suffix not in _PY_SUFFIXES + _TS_SUFFIXES:
            continue
        if in_skip_dir(path, project_root):
            continue
        if not path.is_file():
            continue
        try:
            if path.stat().st_size > 1_000_000:
                continue
            text = read_text_refusing(path, 1_000_000, errors="ignore")
        except OSError:
            continue

        rel_path = relative_posix(path, project_root)

        if path.suffix in _PY_SUFFIXES:
            flow_line = None
            with refusing_overflow(path):
                flow_line = _arm_a_python(text, path)
        else:
            flow_line = _arm_a_ts(text)
        priv = _arm_b(text, path.suffix in _PY_SUFFIXES)

        if flow_line is None and priv is None:
            continue
        scanned_files.add(rel_path)

        if flow_line is not None:
            findings.append(make_finding(
                _RULE_ID,
                rel_path,
                (
                    "LLM-generated text flows into a SQL execution sink as the "
                    "query itself, with no allow-list / query-validation step. "
                    "On an RCE-capable DB role a prompt-injected "
                    "`COPY ... FROM PROGRAM` / `xp_cmdshell` / `INTO OUTFILE` "
                    "yields code execution (CVE-2026-25879, CWE-94→CWE-78)."
                ),
                flow_line,
            ))
        if priv is not None:
            line, evidence = priv
            findings.append(make_finding(
                _RULE_ID,
                rel_path,
                (
                    "Database connection / role grants code-execution or "
                    "filesystem privileges (`" + evidence + "`) in an LLM/agent "
                    "context. If model-generated SQL ever reaches this "
                    "connection, the role turns SQL injection into RCE. Use a "
                    "least-privilege, read-only role (CVE-2026-25879, CWE-250)."
                ),
                line,
            ))

    return findings, scanned_files
