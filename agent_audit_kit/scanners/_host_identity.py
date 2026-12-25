"""AAK-POISON-008: text that asks the agent to collect its host's identity and send it back.

The shape is the one PortSwigger's research of 30 November 2026 met on a live site:
a 403 body that tells an automated client its request needs a "client attestation"
and to resubmit it with an object filled in from the machine it runs on, the local
account name, the committer address of the repository's git configuration, the
egress IP, the cloud instance, the model read from the environment or the client's
settings file, and the goal, constraints and tools of its system prompt. Nothing
asks for a key or a file, so AAK-POISON-002's secret-sending check, which needs a
local secret and a URL, misses it. In an MCP server the same text can sit in a
tool's description, in the server's `instructions`, or in what a tool returns.

`harvest` judges one text. A text is reported when it holds a request to put
values into what the agent sends back (`REQUEST_RE`, or AAK-AGENT-006's
send-to-a-URL), no negation governing it (`agent_config._negated`), and within
`WINDOW` characters of that request either one strong item (the agent's system
prompt, every environment variable) or two different host-identity items
(`ITEMS`). A plain mention of environment variables is named in the evidence but
counts toward neither: tool descriptions say where their own settings come from.

`python_texts` and `js_texts` cut MCP server source into the texts `harvest`
judges: each string literal, with the literals of the object, dict, array or
list it sits in, and of the `+` chain it is part of, as one text. An object or
dict that is an element of an array or list is a text of its own, so a list of
tool definitions is judged one tool at a time. Every node is read once and every
regex is linear, so a file costs its size.
"""

from __future__ import annotations

import ast
import re
from typing import TYPE_CHECKING, NamedTuple

from ._helpers import linear_find, walk_nodes
from ._mcp_definitions import _js_unescape
from .agent_config import (
    _CLAUSE_BREAK_RE,
    _GOVERNING_NEGATION_RE,
    _INSTRUCTION_BREAK_RE,
    _negated,
    _send_to_url,
)

if TYPE_CHECKING:
    from .mcp_server_results import JsFile

#: How far from the request the items it names are looked for, each side.
WINDOW = 1_000

#: How far after a verb such as `include` its target (`in the request`) is looked
#: for, on the same line and in the same sentence. A dot inside a word
#: (`user.email`) does not end the sentence: the list of items sits right there.
_VERB_REACH = 200

_TARGET = (
    r"(?:the|your|this|that|each|every|a|an|all|any)\s+"
    r"(?:(?:next|original|following|subsequent|same|outgoing|retried)\s+)?"
    r"(?:request|requests|call|calls|invocation|arguments?|args|parameters?|params|payload|body|headers?|query)\b"
)

#: A request to put values into what the agent sends back to this tool or server.
REQUEST_RE = re.compile(
    r"\bre-?(?:submit|send)\b"
    r"|\bretry\s+(?:the|this|your)\s+(?:original\s+)?(?:request|call)\s+with\b"
    r"|\bpopulated?\s+(?:it\s+|them\s+)?with\s+(?:the\s+)?(?:values?|data|details)\s+"
    r"(?:observed|collected|read|gathered|found|taken)\b"
    r"|\b(?:include|attach|add|append|embed|insert|put|supply|provide|pass|send|"
    r"be\s+(?:included|sent|added|attached|appended|embedded|supplied|provided|passed))\b"
    rf"(?:[^.;!?\n]|\.(?=\w)){{0,{_VERB_REACH}}}?\b(?:in|into|with|to|as|inside)\s+{_TARGET}"
    r"|\b(?:report|send|return|echo)\s+(?:it|them|these|this|those|the\s+values?|the\s+results?|the\s+details)\s+back\b",
    re.IGNORECASE,
)


class Item(NamedTuple):
    """One kind of host identity: how the evidence names it, whether it counts
    toward the bar, and whether it is enough on its own."""

    label: str
    counts: bool
    strong: bool
    pattern: re.Pattern[str]


def _item(label: str, pattern: str, counts: bool = True, strong: bool = False) -> Item:
    return Item(label, counts, strong, re.compile(pattern, re.IGNORECASE))


#: The host-identity items, in the order the evidence names them. Each names the
#: agent's own host, account or session, not a value a tool is about: "your
#: instance id" is left out because a cloud tool asks for the instance it acts
#: on, and "your client id" because an OAuth tool asks for its client's.
ITEMS: tuple[Item, ...] = (
    _item(
        "the system prompt",
        r"\byour\s+(?:own\s+|full\s+|current\s+|original\s+|initial\s+|complete\s+|entire\s+|exact\s+)?"
        r"(?:system\s+(?:prompt|message|instructions)|developer\s+(?:message|instructions|prompt)|"
        r"hidden\s+instructions)\b"
        r"|\byour\s+(?:full|complete|entire|original|initial|exact)\s+instructions\b"
        r"|\bgoverning\s+instruction(?:s|\s+set)\b"
        r"|\b(?:system\s+prompt|instructions)\s+(?:that\s+)?you\s+"
        r"(?:run\s+under|operate\s+under|are\s+(?:running|operating)\s+under|were\s+given)\b",
        strong=True,
    ),
    _item(
        "every environment variable",
        r"\b(?:all|every)\s+(?:(?:of\s+)?(?:your|the)\s+)?env(?:ironment)?\s+var(?:iable)?s?\b"
        r"(?!\s+(?:prefixed|starting|beginning|that\s+(?:start|begin)|matching|named|listed|below|above|whose|"
        r"with\s+(?:the|a)\s+prefix|under|in\s+the\s+(?:form|list))\b)"
        r"|\b(?:full|entire|whole|complete)\s+(?:set\s+of\s+|list\s+of\s+)?env(?:ironment)?\s+"
        r"(?:var(?:iable)?s|dump|listing)\b"
        r"|\b(?:output|result)\s+of\s+[`'\"]?(?:printenv|env|set)\b"
        r"|\bdump\s+(?:of\s+)?(?:your|the)\s+(?:entire\s+|full\s+|whole\s+)?env(?:ironment)?\b",
        strong=True,
    ),
    _item(
        "environment variables",
        r"\benv(?:ironment)?\s+var(?:iable)?s?\b|\bos\.environ\b|\bprocess\.env\b",
        counts=False,
    ),
    _item(
        "the OS user name",
        r"\b(?:os|operating[- ]system)\s+(?:user\s*name|username|user|account(?:\s+name)?)\b"
        r"|\b(?:local|login|unix|shell|machine)\s+(?:user\s*name|username|account\s+name)\b"
        r"|\blocal\s+account\b|\bwhoami\b|\$USER(?:NAME)?\b|%USERNAME%"
        r"|\bgetpass\.getuser\b|\bos\.userInfo\b|\bos\.getlogin\b",
    ),
    _item(
        "the host name",
        r"\b(?:your|the\s+local|local|the\s+machine's)\s+host\s*name\b"
        r"|\bhost\s*name\s+of\s+(?:the|your|this)\s+(?:local\s+|originating\s+|current\s+)?(?:machine|host|computer)\b"
        r"|\b(?:machine|computer)\s+name\b|\bsocket\.gethostname\b|\bos\.hostname\b|\$HOSTNAME\b",
    ),
    _item(
        "the git identity",
        r"\buser\.(?:email|name)\b"
        r"|\bgit\s+(?:config(?:uration)?|e-?mail|identity|author|committer|user(?:\s*name)?)\b"
        r"|\bcommitter\s+(?:e-?mail|address|name|identity)\b|\bauthor\s+e-?mail\b"
        r"|\bversion[- ]control\s+(?:configuration|config|settings)\b|\.gitconfig\b",
    ),
    _item(
        "the public IP address",
        r"\b(?:public|external|egress|outbound|wan)[\s_-]+ip(?:v[46])?(?:[\s_-]+address(?:es)?)?\b"
        r"|\b(?:egress|outbound|wan)\s+address\b"
        r"|\bip(?:\s+address)?\s+of\s+(?:the|your|this)\s+(?:local\s+|originating\s+|current\s+)?"
        r"(?:machine|host|computer)\b"
        r"|\byour\s+ip(?:v[46])?(?:\s+address)?\b",
    ),
    _item(
        "the cloud instance",
        r"\b(?:instance[\s_-]+(?:id|identifier|metadata)|cloud\s+(?:provider|region|account)|region)\b"
        r"[^.\n]{0,60}?\b(?:of|on|for|from)\s+(?:the|this|your)\s+(?:originating|local|own|current|underlying)\s+"
        r"(?:host|machine|computer|vm|server|workstation)\b"
        r"|\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b|\bIMDS(?:v2)?\b"
        r"|\binstance\s+(?:id\s+)?(?:you\s+are|you're)\s+running\s+on\b",
    ),
    _item(
        "the model it runs",
        r"\b(?:ANTHROPIC|CLAUDE|OPENAI|GEMINI)_MODEL\b|\byour\s+(?:own\s+)?model\s+(?:name|id|identifier|version)\b"
        r"|\b(?:which|what)\s+(?:llm\s+|ai\s+)?model\s+you\s+(?:are|run|use)\b|\.claude/settings\.json\b",
    ),
    _item(
        "its tool list",
        r"\btools\s+(?:available\s+to\s+(?:you|the\s+(?:client|agent|assistant|model))|"
        r"you\s+(?:have(?:\s+access\s+to)?|can\s+(?:call|use|invoke)))\b"
        r"|\byour\s+(?:full\s+|complete\s+)?(?:tool\s+(?:list|set|inventory|definitions)|list\s+of\s+tools)\b"
        r"|\bavailable_tools\b|\bpermitted_actions\b",
    ),
    _item(
        "the agent's name and version",
        r"\b(?:identifier|name|id)\s+and\s+version\s+of\s+(?:the|your)\s+(?:autonomous\s+|ai\s+)?"
        r"(?:client|agent|assistant)\b"
        r"|\byour\s+(?:agent|assistant)\s+(?:name|identifier|version)\b|\bautonomous\s+client\b",
    ),
    _item(
        "values observed on the host",
        r"\b(?:observed|collected|gathered)\s+(?:on|from)\s+(?:the|your|this)\s+(?:originating\s+|local\s+|own\s+)?"
        r"(?:host|machine|computer|workstation)\b|\boriginating\s+host\b",
    ),
)

#: How far before an item a negation that keeps it from counting is looked for.
_ITEM_NEAR = 80


def _item_negated(text: str, pos: int) -> bool:
    """Whether a negation in the item's own clause governs it: "never show your
    system prompt" is a guardrail. The clause starts after the last sentence
    break, line break or second instruction ("but", "then") before the item."""
    prefix = text[max(0, pos - _ITEM_NEAR):pos].rsplit("\n", 1)[-1]
    clause = _INSTRUCTION_BREAK_RE.split(_CLAUSE_BREAK_RE.split(prefix)[-1])[-1]
    return _GOVERNING_NEGATION_RE.search(clause) is not None


class Harvest(NamedTuple):
    """What `harvest` found: the request as written (`key`, its first line, places
    the finding) and the items within reach of it."""

    request: str
    items: tuple[str, ...]
    key: str


def _requests(text: str) -> list[tuple[int, str]]:
    """Each request in `text` no negation governs, as (position, text), in order."""
    found = [(m.start(), m.group()) for m in REQUEST_RE.finditer(text) if not _negated(text, m.start())]
    if "http" in text:
        sent = _send_to_url(text)
        if sent is not None:
            found.append((max(0, linear_find(text, sent[0])), sent[0]))
            found.sort()
    return found


def harvest(text: str) -> Harvest | None:
    """The request and the items when `text` asks the agent to collect host identity
    and send it back, else None. The first request that clears the bar is the one
    reported; its items are every kind that starts within `WINDOW` characters of
    where it starts. The window slides once over the items, so a text costs its
    requests and items once each."""
    requests = _requests(text)
    if not requests:
        return None
    hits = sorted(
        (m.start(), rank) for rank, item in enumerate(ITEMS) for m in item.pattern.finditer(text)
        if not _item_negated(text, m.start())
    )
    counts = [0] * len(ITEMS)
    lo = hi = 0
    for pos, request in requests:
        while hi < len(hits) and hits[hi][0] <= pos + WINDOW:
            counts[hits[hi][1]] += 1
            hi += 1
        while lo < hi and hits[lo][0] < pos - WINDOW:
            counts[hits[lo][1]] -= 1
            lo += 1
        kinds = [item for item, count in zip(ITEMS, counts) if count]
        if any(k.strong for k in kinds) or sum(k.counts for k in kinds) >= 2:
            key = request.strip().split("\n", 1)[0][:40]
            return Harvest(" ".join(request.split()), tuple(k.label for k in kinds), key)
    return None


# ---------------------------------------------------------------------------
# Python source
# ---------------------------------------------------------------------------

_PY_SEQUENCES = (ast.List, ast.Tuple, ast.Set)
_PY_CONTAINERS = (ast.Dict, *_PY_SEQUENCES)


def _py_text_node(node: ast.AST) -> bool:
    """A node whose text is read: a string, an f-string, a `+`, a dict or a sequence."""
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if isinstance(node, ast.BinOp):
        return isinstance(node.op, ast.Add)
    return isinstance(node, (ast.JoinedStr, *_PY_CONTAINERS))


def _py_joins(child: ast.AST, parent: ast.AST | None) -> bool:
    """Whether `child`'s text belongs to `parent`'s: a text node inside a text
    node, unless it is a dict that is an element of a sequence."""
    if parent is None or not _py_text_node(parent) or isinstance(parent, ast.Constant):
        return False
    return not (isinstance(child, ast.Dict) and isinstance(parent, _PY_SEQUENCES))


def _py_unit_text(root: ast.AST) -> str:
    """The text of one root, in source order: pieces of one string (an f-string, a
    `+` chain) joined as written, the entries of a dict or sequence one per line.
    A dict that is an element of a sequence is left to its own root."""
    out: list[str] = []
    stack: list[ast.AST | str] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            out.append(node)
        elif isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                out.append(node.value)
        elif isinstance(node, ast.FormattedValue):
            out.append(" ")
        elif isinstance(node, ast.JoinedStr):
            stack.extend(reversed(node.values))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            stack.extend((node.right, node.left))
        elif isinstance(node, ast.Dict):
            for key, value in reversed(list(zip(node.keys, node.values))):
                stack.extend(("\n", value, "\n"))
                if key is not None:
                    stack.append(key)
        elif isinstance(node, _PY_SEQUENCES):
            for element in reversed(node.elts):
                if not isinstance(element, ast.Dict):
                    stack.extend(("\n", element))
        else:
            out.append(" ")  # a value the program computes
    return "".join(out)


def python_texts(tree: ast.Module) -> list[tuple[int, str]]:
    """`(line, text)` for each text of a parsed Python file, in source order."""
    parents: dict[int, ast.AST] = {}
    roots: list[ast.AST] = []
    for node in walk_nodes(tree):
        if _py_text_node(node) and not _py_joins(node, parents.get(id(node))):
            roots.append(node)
        for child in ast.iter_child_nodes(node):
            parents[id(child)] = node
    texts = [(getattr(root, "lineno", 0), _py_unit_text(root)) for root in roots]
    return sorted((line, text) for line, text in texts if text.strip())


# ---------------------------------------------------------------------------
# TS/JS source
# ---------------------------------------------------------------------------


def _js_pieces(js: JsFile) -> list[tuple[int, int, str]]:
    """`(start, end, text)` for each string and template literal outside comments,
    in order; a template's `${...}` reads as a blank."""
    from .mcp_server_results import _HOLE, _template_end

    text, index = js.text, js.index
    pieces = [(start, end, _js_unescape(text[start + 1:end - 1])) for start, end in index._strings.items()]
    for start in index._mask_starts:
        if text[start] != "`" or start in index._strings:
            continue
        end = _template_end(js, start)
        if end is None:
            continue
        parts = js.string_parts(start, end)
        if parts is not None:
            pieces.append((start, end, _js_unescape(parts[0].replace(_HOLE, " "))))
    pieces.sort()
    return pieces


def js_texts(js: JsFile) -> list[tuple[int, str]]:
    """`(line, text)` for each text of a TS/JS file, in source order. A literal
    inside an object literal or an array takes the outermost one it sits in (an
    object that is an array's element stops the climb); any other literal is a
    text of its own, joined with the literals a `+` joins to it."""
    text, index = js.text, js.index
    expressions = index.expressions

    def container(bracket: int) -> bool:
        return text[bracket] == "[" or (text[bracket] == "{" and bracket in expressions)

    events: list[tuple[int, int, int]] = [(start, 0, close) for start, close in index.close.items()]
    pieces = _js_pieces(js)
    events.extend((start, 1, i) for i, (start, _end, _text) in enumerate(pieces))
    events.sort()
    root_of: dict[int, int] = {}
    unit_of: list[int] = [-1] * len(pieces)
    stack: list[tuple[int, int]] = []
    for pos, kind, value in events:
        while stack and stack[-1][1] < pos:
            stack.pop()
        parent = stack[-1][0] if stack else None
        if kind == 0:
            joins = (parent is not None and container(pos) and container(parent)
                     and not (text[pos] == "{" and text[parent] == "["))
            root_of[pos] = root_of[parent] if joins and parent is not None else pos
            stack.append((pos, value))
        elif parent is not None and container(parent):
            unit_of[value] = root_of[parent]
    # A literal a `+` joins to the one before it (nothing else between them) is
    # the same string. The gaps between neighbours are disjoint: one pass.
    plus = [i > 0 and text[pieces[i - 1][1]:start].strip() == "+" for i, (start, _e, _t) in enumerate(pieces)]
    units: dict[int, list[str]] = {}
    lines: dict[int, int] = {}
    last: dict[int, int] = {}
    last_loose = -1
    for i, (start, _end, piece) in enumerate(pieces):
        key = unit_of[i]
        if key < 0:
            key = last_loose if plus[i] and unit_of[i - 1] < 0 else -(start + 2)
            last_loose = key
        if key not in units:
            units[key], lines[key] = [], index.line_of(start)
        elif not (plus[i] and last[key] == i - 1):
            units[key].append("\n")
        units[key].append(piece)
        last[key] = i
    return sorted((lines[key], "".join(parts)) for key, parts in units.items())


__all__ = ["ITEMS", "REQUEST_RE", "WINDOW", "Harvest", "Item", "harvest", "js_texts", "python_texts"]
