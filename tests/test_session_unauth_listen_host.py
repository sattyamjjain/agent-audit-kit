"""AAK-MCP-TRANSPORT-SESSION-UNAUTH-001 reads a positional host as a host.

Node's `listen(port[, host][, backlog][, callback])` binds every interface only
when no host is given. Through 0.7.16 the reader counted a host only when it was
a quoted literal or a `host` key, so `app.listen(port, options.host, cb)`, a
server whose host defaults to loopback, read as an implicit bind to every
interface. A second argument is now the host unless it is the callback (an
arrow, a `function`, or a name the file declares as a function), `undefined` or
`null`.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners.mcp_transport_session_unauth import _JS_LISTEN_RE, scan

SESSION_RULE = "AAK-MCP-TRANSPORT-SESSION-UNAUTH-001"

# The rule's conjunction (an MCP route, an environment credential spent
# upstream, no inbound check) with the bind left for each case to fill in.
_SHAPE = """\
import express from "express";

const app = express();

app.post("/mcp", async (req, res) => {
  await fetch(`${process.env.UPSTREAM_URL}/v1/things`, {
    headers: { Authorization: `Bearer ${process.env.UPSTREAM_API_TOKEN}` },
  });
});

const port = Number(process.env.PORT ?? 3000);
%s
"""


def _fires(tmp_path: Path, listen: str, prelude: str = "") -> bool:
    (tmp_path / "server.ts").write_text(prelude + _SHAPE % listen, encoding="utf-8")
    return any(f.rule_id == SESSION_RULE for f in scan(tmp_path)[0])


@pytest.mark.parametrize(("listen", "fires"), [
    # A host given: none of these binds every interface by default.
    ("app.listen(port, options.host, async () => {});", False),
    ("app.listen(port, HOST);", False),
    ("app.listen(port, process.env.HOST ?? defaultHost, () => log('up'));", False),
    ("app.listen(port, config.get('host'));", False),
    # No host: the second argument is the callback, or there is none.
    ("app.listen(port);", True),
    ("app.listen(port, () => console.log('listening'));", True),
    ("app.listen(port, async () => { await ready(); });", True),
    ("app.listen(port, (err) => { if (err) throw err; });", True),
    ("app.listen(port, err => log(err));", True),
    ("app.listen(port, function () { log('up'); });", True),
    ("app.listen(port, undefined, () => {});", True),
    ("app.listen(port, null);", True),
    # A comma inside the first argument is not the second argument.
    ("app.listen(pick(port, 3000));", True),
    ("app.listen(pick(port, 3000), () => {});", True),
    # The call's own close ends it: a comma in a later call on the line is not its.
    ("app.listen(port); log(started, port);", True),
])
def test_the_second_argument_of_listen(tmp_path: Path, listen: str, fires: bool) -> None:
    assert _fires(tmp_path, listen) is fires


@pytest.mark.parametrize("prelude", [
    "function onListening() { console.log('up'); }\n",
    "const onListening = () => console.log('up');\n",
    "const onListening = async (): Promise<void> => { await ready(); };\n",
    "const onListening = function () {};\n",
])
def test_a_named_callback_is_not_a_host(tmp_path: Path, prelude: str) -> None:
    assert _fires(tmp_path, "app.listen(port, onListening);", prelude)


def test_a_name_the_file_does_not_declare_as_a_function_is_a_host(tmp_path: Path) -> None:
    """The limitation: a callback imported from another module reads as a host."""
    assert not _fires(tmp_path, "app.listen(port, onListening);", "import { onListening } from './log';\n")
    assert "a name the file does not declare as a function" in RULES[SESSION_RULE].limitations


def test_a_host_on_a_later_line_is_not_read(tmp_path: Path) -> None:
    """The limitation: only the `.listen(` line is read, so a host written on
    the next line is not seen and the call reads as having none."""
    assert _fires(tmp_path, "app.listen(\n  port,\n  options.host,\n  () => {},\n);")
    assert "on the call's own line" in RULES[SESSION_RULE].limitations


def test_the_listen_head_is_200_characters(tmp_path: Path) -> None:
    """A second argument is read only when it starts inside the first 200
    characters after `.listen(`, the head the reader captures: with 197
    characters of first argument and `, ` it starts at the 200th, with 198 at
    the 201st."""
    for pad, fires in ((197, False), (198, True)):
        line = f"app.listen({'p' * pad}, HOST);"
        head = _JS_LISTEN_RE.search(line)
        assert head is not None and len(head.group(1)) == 200
        assert _fires(tmp_path, line) is fires, pad
    assert "first 200 characters" in RULES[SESSION_RULE].limitations


def test_a_hand_written_inbound_check_is_not_recognised(tmp_path: Path) -> None:
    """The limitation: inbound checks are known by name, so a bearer check the
    file writes itself under another name does not clear the finding."""
    prelude = (
        "const authenticateToken = (req, res, next) => {\n"
        "  if (req.headers['authorization'] !== `Bearer ${secret}`) return res.status(401).end();\n"
        "  next();\n};\n"
        "app.use('/mcp', authenticateToken);\n"
    )
    assert _fires(tmp_path, "app.listen(port);", prelude)
    assert "authenticateToken" in RULES[SESSION_RULE].limitations
