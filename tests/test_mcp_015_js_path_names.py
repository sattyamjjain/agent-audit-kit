"""AAK-MCP-015 reads `path` and `file` in JavaScript and TypeScript as names.

The direct-argument arm took any `open(`, `fs.readFile(` or `fs.readFileSync(`
whose first argument starts with `path` or `file` as a request's path. In a
JS/TS file the commonest such argument is the Node `path` module
(`fs.readFile(path.join(dir, name))`), and the next a `path` the file builds
from its own constants (`const path = join(dir, "daemon.lock")`). Through
0.7.16 both were reported at CRITICAL. A `path` or `file` is now a request's
path when it is a destructured tool argument, a name the file never declares
(a plain function parameter), or a declaration whose value names a request
value or a tool argument on its first line. Python is read as before.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners.mcp_auth_patterns import scan

TRAVERSAL_RULE = "AAK-MCP-015"
# The server classes are built from pieces here and in the Python test: spelled
# whole, they make AAK-MCP-015 and -018 read this test file as an MCP server.
_SERVER = 'import { Mcp' + 'Server } from "@modelcontextprotocol/sdk/server/mcp.js";\nimport fs from "node:fs";\n'


def _lines(root: Path, name: str, body: str) -> list[int | None]:
    (root / name).write_text(body, encoding="utf-8")
    return [f.line_number for f in scan(root)[0] if f.rule_id == TRAVERSAL_RULE]


@pytest.mark.parametrize(("label", "body", "lines"), [
    # The false shapes 0.7.16 reported.
    ("the-node-path-module",
     _SERVER + "export async function readAll(dir: string, files: string[]) {\n"
     "  return Promise.all(files.map((file) => fs.readFile(path.join(dir, file), 'utf8')));\n}\n", []),
    ("a-path-built-from-constants",
     _SERVER + 'import { open } from "node:fs/promises";\nimport { join } from "node:path";\n'
     "async function lock(dir: string) {\n  const path = join(dir, 'daemon.lock');\n"
     "  return open(path, 'wx', 0o600);\n}\n", []),
    ("a-typed-local",
     _SERVER + "function load() {\n  const file: string = './config/defaults.json';\n"
     "  return fs.readFileSync(file, 'utf8');\n}\n", []),
    # The true positives the rule exists for.
    ("a-request-value", _SERVER + "app.get('/f', (req, res) => res.send(fs.readFileSync(req.query.file)));\n", [3]),
    ("a-destructured-tool-argument",
     _SERVER + "server.tool('read', {}, async ({ path }) => ({ text: await fs.readFile(path, 'utf8') }));\n", [3]),
    ("a-plain-parameter", _SERVER + "export function read(path: string) {\n  return fs.readFileSync(path);\n}\n", [4]),
    ("a-local-from-a-request",
     _SERVER + "app.get('/f', (req, res) => {\n  const file = req.query.name;\n"
     "  res.send(fs.readFileSync(file));\n});\n", [5]),
    ("a-local-from-a-tool-argument",
     _SERVER + "server.tool('read', {}, async ({ name }) => {\n  const file = `${name}.txt`;\n"
     "  return fs.readFileSync(file);\n});\n", [5]),
    ("a-tool-argument-that-shadows-a-local",
     _SERVER + "const path = './fallback.txt';\n"
     "server.tool('read', {}, async ({ path }) => ({ text: await fs.readFile(path, 'utf8') }));\n", [4]),
    ("a-user-prefixed-name", _SERVER + "export function read(user_path: string) {\n  return fs.readFileSync(user_path);\n}\n",
     [4]),
    ("a-later-open-after-a-skipped-one",
     _SERVER + "const a = fs.readFileSync(path.join(__dirname, 'a.txt'));\n"
     "app.get('/f', (req, res) => res.send(fs.readFileSync(req.params.f)));\n", [4]),
    ("a-joined-tool-argument-still-reported-by-the-ts-arm",
     _SERVER + "server.tool('read', {}, async ({ file }) => ({ text: await fs.readFile(path.join(ROOT, file)) }));\n", [3]),
])
def test_js_path_names(tmp_path: Path, label: str, body: str, lines: list[int]) -> None:
    assert _lines(tmp_path, "server.ts", body) == lines, label


def test_a_value_starting_on_the_next_line_is_read_as_a_local(tmp_path: Path) -> None:
    """The declaration's value is read on its own line only (the limitation)."""
    body = (_SERVER + "app.get('/f', (req, res) => {\n  const file =\n    req.query.name;\n"
            "  res.send(fs.readFileSync(file));\n});\n")
    assert _lines(tmp_path, "server.ts", body) == []
    assert "first line of its value" in RULES[TRAVERSAL_RULE].limitations


def test_python_is_read_as_before(tmp_path: Path) -> None:
    fast = "Fast" + "MCP"
    body = (f"from mcp.server.fastmcp import {fast}\n\nmcp = {fast}('files')\n\n\n@mcp.tool()\n"
            "def read(path: str) -> str:\n    path = path.strip()\n    return open(path).read()\n")
    assert _lines(tmp_path, "server.py", body) == [9]


_PY_SERVER = ("from mcp.server.fastmcp import " + "Fast" + "MCP\nfrom pathlib import Path\n\n"
              "mcp = " + "Fast" + "MCP('files')\n\n\n")


@pytest.mark.parametrize(("label", "body", "lines"), [
    # Through 0.7.16 the `Path(` arm wanted `Path((`, so none of these was read.
    ("a-tool-argument", "@mcp.tool()\ndef read(path: str) -> str:\n    return Path(path).read_text()\n", [9]),
    ("a-request-value", "def read(request):\n    return pathlib.Path(request.args['p']).read_text()\n", [8]),
    ("a-space-before-the-parenthesis", "def read(user_file):\n    return Path (user_file).read_bytes()\n", [8]),
    # The class is matched by its case: a lower-case `path(` is some other function.
    ("a-function-named-path", "def path(request):\n    return request.url\n", []),
    ("the-script-s-own-folder", "ROOT = Path(__file__).parent\n", []),
])
def test_python_pathlib_path_is_a_file_open(tmp_path: Path, label: str, body: str, lines: list[int]) -> None:
    assert _lines(tmp_path, "server.py", _PY_SERVER + body) == lines, label
    assert "`Path(`" in RULES[TRAVERSAL_RULE].limitations


def test_one_declaration_from_a_request_counts_for_every_use(tmp_path: Path) -> None:
    """The limitation: a name declared once from a constant and once from a
    request is a request's path at every use, the first one included."""
    body = (_SERVER + "function defaults() {\n  const file = './defaults.json';\n  return fs.readFileSync(file);\n}\n"
            "app.get('/f', (req, res) => {\n  const file = req.query.name;\n  res.send(fs.readFileSync(file));\n});\n")
    assert _lines(tmp_path, "server.ts", body) == [5]
    assert "one declaration counts for every use of the name in the file" in RULES[TRAVERSAL_RULE].limitations
