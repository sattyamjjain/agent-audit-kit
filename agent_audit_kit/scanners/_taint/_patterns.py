"""The pattern fallback for Java, Kotlin and C# tool handlers, without a grammar.

When the `taint` extra's grammar for a language is not installed, `jvm_taint`
and `csharp_taint` read a file with regular expressions instead: they find the
tool handlers the data-flow arm recognises (an annotated method, a registration
lambda), take each handler's body by matching its braces, and report a line in
that body that calls a sink and names one of the handler's parameters, or a
local assigned from one on an earlier line. Nothing further is followed: a
value copied twice, passed to a helper or built on another line is missed.

Linear in the file: one tokenizing pass finds every comment, string and
bracket pair; each handler's signature is read within a fixed window after its
annotation; bodies nested in a body already read are not read again.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._core import MAX_ENTRY_POINTS

# Comments and strings (each runs to the end of the file when unterminated, so
# one is read once), single characters, and the brackets the structure needs.
_TOKEN_RE = re.compile(
    r'//[^\n]*'
    r'|/\*(?:[^*]|\*(?!/))*(?:\*/|\Z)'
    r'|"""(?:[^"]|"(?!""))*(?:"""|\Z)'
    r'|@"(?:[^"]|"")*(?:"|\Z)'
    r'|"(?:[^"\\\n]|\\.)*(?:"|$)'
    r"|'(?:[^'\\\n]|\\.){1,8}'"
    r"|[{}()]",
    re.M,
)
_WINDOW = 2_000
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "catch", "return", "new", "throw", "synchronized", "when",
    "fun", "public", "private", "protected", "static", "final", "async", "override", "suspend",
    "internal", "open", "virtual", "abstract", "sealed", "partial", "Task", "void",
})
# Matched against one line at a time, so DOTALL changes nothing at run time; it lets `.`
# take a newline should a caller ever pass more, which CodeQL asks of a pattern with `<>`.
_ASSIGN_RE = re.compile(r"^\s*(?:[\w<>\[\],.?]+\s+)*([A-Za-z_]\w*)\s*(?::\s*[\w<>?,.\s]+)?=(?!=)(.*)$", re.DOTALL)
_PARAM_ANNOTATION_RE = re.compile(r"@[\w.]+(?:\s*\([^()]*\))?|\[[^\]]*\]")

JVM_ANNOTATION_RE = re.compile(r"@(?:[\w.]*\.)?(Tool|McpTool)\b")
CS_ATTRIBUTE_RE = re.compile(r"\b(McpServerTool|KernelFunction)(?:Attribute)?\b")
_KOTLIN_ADD_TOOL_RE = re.compile(r"\baddTool\b")
_JAVA_LAMBDA_HANDLER_RE = re.compile(r"\b(?:callHandler|SyncToolSpecification|AsyncToolSpecification)\b")
_LAMBDA_TWO_RE = re.compile(r"\(\s*([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s*\)\s*->\s*\{")
_KOTLIN_LAMBDA_RE = re.compile(r"\{\s*(?:([A-Za-z_]\w*)\s*->)?")
_CS_HANDLER_RE = re.compile(r"\bWithCallToolHandler\s*\(\s*(?:async\s*)?\(\s*([A-Za-z_]\w*)\s*,[^)]*\)\s*=>\s*\{")
_SIGNATURE_RE = re.compile(r"([A-Za-z_]\w*)\s*(?:<[^<>()]*>)?\s*\(")
_BODY_RE = re.compile(r"\{|=>|;|=(?!=)")


@dataclass
class Handler:
    framework: str
    shape: str
    line: int
    start: int
    end: int
    params: list[str]


@dataclass
class _Structure:
    code: str
    close: dict[int, int]


def structure(text: str) -> _Structure:
    """The text with comments blanked, and each `{` and `(` mapped to its closer."""
    pieces: list[str] = []
    close: dict[int, int] = {}
    stack: list[tuple[str, int]] = []
    last = 0
    for match in _TOKEN_RE.finditer(text):
        token = match.group()
        if token.startswith(("//", "/*")):
            pieces.append(text[last:match.start()])
            pieces.append(re.sub(r"[^\n]", " ", token))
            last = match.end()
        elif token in "{(":
            stack.append((token, match.start()))
        elif token in "})":
            want = "{" if token == "}" else "("
            while stack and stack[-1][0] != want:
                stack.pop()
            if stack:
                close[stack.pop()[1]] = match.start()
    pieces.append(text[last:])
    return _Structure("".join(pieces), close)


def _line(text: str, offset: int, starts: list[int]) -> int:
    from bisect import bisect_right

    return bisect_right(starts, offset)


def _params(text: str, injected: frozenset[str], kotlin: bool) -> list[str]:
    """Parameter names from a parameter list's text, injected types left out."""
    text = _PARAM_ANNOTATION_RE.sub(" ", text)
    out: list[str] = []
    depth = 0
    current: list[str] = []
    pieces: list[str] = []
    for char in text:
        if char in "<([":
            depth += 1
        elif char in ">)]":
            depth -= 1
        if char == "," and depth == 0:
            pieces.append("".join(current))
            current = []
        else:
            current.append(char)
    pieces.append("".join(current))
    for piece in pieces:
        piece = piece.split("=", 1)[0].strip()
        if not piece:
            continue
        if kotlin and ":" in piece:
            name, kind = piece.split(":", 1)
            names = _IDENT_RE.findall(name)
            kinds = _IDENT_RE.findall(kind.split("<", 1)[0])
        else:
            names = _IDENT_RE.findall(piece)
            kinds = _IDENT_RE.findall(piece.split("<", 1)[0])[:-1] if len(names) > 1 else []
            names = names[-1:]
        if not names or (kinds and kinds[-1] in injected):
            continue
        out.append(names[-1])
    return out


def _after_annotation(st: _Structure, pos: int) -> int:
    """Past an annotation's or attribute's own argument list, if it has one."""
    code = st.code
    while pos < len(code) and code[pos] in " \t":
        pos += 1
    if pos < len(code) and code[pos] == "(" and pos in st.close:
        return st.close[pos] + 1
    return pos


class _Search:
    """Where the signature searches have looked: an annotation inside a stretch
    an earlier search read finds what that search found (or nothing), so
    stacked or dense annotations cost one read of the text, not one window each."""

    def __init__(self) -> None:
        self.until = -1
        self.found: tuple[int, int, int, list[str]] | None = None


def _method(
    st: _Structure, pos: int, injected: frozenset[str], kotlin: bool, search: _Search | None = None,
) -> tuple[int, int, list[str]] | None:
    """The method declared after `pos`: its body's braces and parameter names."""
    code = st.code
    limit = min(len(code), pos + _WINDOW)
    if search is not None:
        if search.found is not None and pos <= search.found[0]:
            return search.found[1:]  # type: ignore[return-value]
        if pos < search.until:
            pos = search.until
    result = _signature(st, code, pos, limit, injected, kotlin)
    if search is not None:
        if result is None:
            search.until = max(search.until, limit)
        else:
            search.found = result
            search.until = result[0]
    return None if result is None else result[1:]  # type: ignore[return-value]


def _signature(
    st: _Structure, code: str, pos: int, limit: int, injected: frozenset[str], kotlin: bool,
) -> tuple[int, int, int, list[str]] | None:
    """(signature position, body start, body end, parameter names), or None."""
    for match in _SIGNATURE_RE.finditer(code, pos, limit):
        if match.group(1) in _KEYWORDS:
            continue
        open_paren = match.end() - 1
        close_paren = st.close.get(open_paren)
        if close_paren is None:
            return None
        if code[match.start() - 1: match.start()] == "@" or code[max(0, match.start() - 1)] == ".":
            continue
        params = _params(code[open_paren + 1:close_paren], injected, kotlin)
        opener = _BODY_RE.search(code, close_paren + 1, min(len(code), close_paren + 400))
        if opener is None or opener.group() == ";":
            return None
        if opener.group() == "{":
            end = st.close.get(opener.start())
            return (open_paren, opener.start(), end, params) if end is not None else None
        # An expression body: `=> expr;` in C#, `= expr` to the end of the line in Kotlin.
        end = code.find(";" if opener.group() == "=>" else "\n", opener.end())
        return open_paren, opener.start(), end if end >= 0 else len(code), params
    return None


def jvm_handlers(text: str, st: _Structure, kotlin: bool, injected: frozenset[str]) -> list[Handler]:
    code = st.code
    starts = _line_starts(code)
    out: list[Handler] = []
    # `@Tool` counts only in a file that names Spring AI's or LangChain4j's package.
    tool_known = "org.springframework.ai.tool.annotation" in text or "dev.langchain4j.agent.tool" in text
    search = _Search()
    for match in JVM_ANNOTATION_RE.finditer(code):
        if len(out) >= MAX_ENTRY_POINTS:
            break
        if match.group(1) == "Tool" and not tool_known:
            continue
        found = _method(st, _after_annotation(st, match.end()), injected, kotlin, search)
        if found is None:
            continue
        start, end, params = found
        framework = "spring-ai-mcp" if match.group(1) == "McpTool" else "tool annotation"
        out.append(Handler(framework, f"@{match.group(1)}", _line(code, match.start(), starts), start, end, params))
    regex = _KOTLIN_ADD_TOOL_RE if kotlin else _JAVA_LAMBDA_HANDLER_RE
    if kotlin and "io.modelcontextprotocol.kotlin" not in text:
        return out
    lambda_until = -1
    for match in regex.finditer(code):
        if len(out) >= MAX_ENTRY_POINTS:
            break
        if kotlin:
            pos = _after_annotation(st, match.end())
            lam = _KOTLIN_LAMBDA_RE.match(code, _skip_space(code, pos))
            if lam is None or lam.start() not in st.close:
                continue
            params = [lam.group(1) or "it"]
            out.append(Handler("mcp-kotlin-sdk", "addTool", _line(code, match.start(), starts), lam.start(), st.close[lam.start()], params))
        else:
            if match.end() < lambda_until:
                continue
            lam = _LAMBDA_TWO_RE.search(code, match.end(), min(len(code), match.end() + _WINDOW))
            lambda_until = lam.end() if lam is not None else min(len(code), match.end() + _WINDOW)
            if lam is None:
                continue
            brace = lam.end() - 1
            if brace not in st.close:
                continue
            out.append(Handler("mcp-java-sdk", match.group(), _line(code, match.start(), starts), brace, st.close[brace], [lam.group(2)]))
    return out


def csharp_handlers(text: str, st: _Structure, injected: frozenset[str]) -> list[Handler]:
    code = st.code
    starts = _line_starts(code)
    out: list[Handler] = []
    search = _Search()
    for match in CS_ATTRIBUTE_RE.finditer(code):
        if len(out) >= MAX_ENTRY_POINTS:
            break
        before = code[max(0, match.start() - 200):match.start()]
        if before.rfind("[") <= max(before.rfind("]"), before.rfind(";"), before.rfind("{"), before.rfind("}")):
            continue
        close = code.find("]", match.end(), min(len(code), match.end() + _WINDOW))
        if close < 0:
            continue
        found = _method(st, close + 1, injected, False, search)
        if found is None:
            continue
        start, end, params = found
        framework = "mcp-csharp-sdk" if match.group(1) == "McpServerTool" else "semantic-kernel"
        out.append(Handler(framework, f"[{match.group(1)}]", _line(code, match.start(), starts), start, end, params))
    for match in _CS_HANDLER_RE.finditer(code):
        brace = match.end() - 1
        if brace in st.close and len(out) < MAX_ENTRY_POINTS:
            out.append(Handler("mcp-csharp-sdk", "WithCallToolHandler", _line(code, match.start(), starts), brace, st.close[brace], [match.group(1)]))
    return out


def _skip_space(code: str, pos: int) -> int:
    while pos < len(code) and code[pos] in " \t\r\n":
        pos += 1
    return pos


def _line_starts(code: str) -> list[int]:
    starts = [0]
    starts.extend(m.end() for m in re.finditer(r"\n", code))
    return starts


def matches(
    code: str,
    handlers: list[Handler],
    sinks: list[tuple[re.Pattern[str], str, re.Pattern[str] | None]],
) -> list[tuple[str, int, Handler]]:
    """(rule, line, handler) for each body line that calls a sink and names a
    parameter, or a local assigned from one on an earlier line. A body inside a
    body already read is not read again; its parameters join the outer one's."""
    starts = _line_starts(code)
    ordered = sorted(handlers, key=lambda h: (h.start, -h.end))
    groups: list[tuple[Handler, set[str]]] = []
    for handler in ordered:
        if groups and handler.end <= groups[-1][0].end:
            groups[-1][1].update(handler.params)
        else:
            groups.append((handler, set(handler.params)))
    out: list[tuple[str, int, Handler]] = []
    for handler, params in groups:
        tainted = set(params)
        first = _line(code, handler.start, starts)
        last = _line(code, handler.end, starts)
        for number in range(first, last + 1):
            begin = max(starts[number - 1], handler.start)
            finish = min(starts[number] - 1 if number < len(starts) else len(code), handler.end + 1)
            text = code[begin:finish]
            names = set(_IDENT_RE.findall(text))
            assigned = _ASSIGN_RE.match(text)
            if assigned is not None and set(_IDENT_RE.findall(assigned.group(2))) & params:
                tainted.add(assigned.group(1))
            if not names & tainted:
                continue
            for pattern, rule, needs in sinks:
                if needs is not None and not needs.search(text):
                    continue
                for found in pattern.finditer(text):
                    # A pattern naming an `arg` group reports only when that
                    # argument is itself a parameter or a local holding one.
                    if "arg" not in pattern.groupindex or found.group("arg") in tainted:
                        out.append((rule, number, handler))
                        break
    return out
