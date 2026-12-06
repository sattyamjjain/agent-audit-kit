"""The pattern arm for Ruby, PHP and Swift tool handlers.

Ruby and PHP have a data-flow arm (`_ruby.py`, `_php.py`) when the `taint`
extra's grammar is installed; this is their fallback without it. Swift has no
data-flow arm: no Swift grammar on PyPI loads in the py-tree-sitter release
Python 3.9 gets, so this is the only arm that reads Swift.

It finds the tool handlers the data-flow arms recognise (and the MCP Swift
SDK's `withMethodHandler(CallTool.self) { params in ... }`), takes each body (by
matching braces in PHP and Swift, by counting `def`/`do`/`end` keywords in
Ruby), and walks the body's lines in order. A line that names a tool argument
taints the names it assigns, so a value is followed through any number of
assignments in source order; a line that calls a sink and names a tainted
value is reported. Nothing else is followed: a value passed to a helper, built
over several lines or kept in a field is missed, and no guard or sanitizer is
seen.

Linear in the file: one tokenizing pass maps every bracket (or keyword) to its
closer, each handler search reads a stretch of text once whatever number of
markers sits in it, and a body nested in a body already read is not read again.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass

from ._core import ALL, EVAL, HTTP, MAX_ENTRY_POINTS, PATH, SHELL, SQL

_WINDOW = 2_000


@dataclass
class Handler:
    framework: str
    shape: str
    line: int
    start: int
    end: int
    params: list[str]
    #: A parameter whose `.arguments` is the tool's input (Swift's `params`).
    source: str | None = None


@dataclass
class Structure:
    code: str
    close: dict[int, int]


@dataclass(frozen=True)
class Language:
    ident: re.Pattern[str]
    assign: re.Pattern[str]
    loop: re.Pattern[str] | None
    built: re.Pattern[str]
    sinks: tuple[tuple[re.Pattern[str], int, bool], ...]


# A URL literal whose scheme and host are fixed before what follows it.
_FIXED_URL_RE = re.compile(r"[\"'][A-Za-z][A-Za-z0-9+.-]*://[^/\"'\s?#\\$]+[/?#]")


def _line_starts(code: str) -> list[int]:
    starts = [0]
    starts.extend(m.end() for m in re.finditer(r"\n", code))
    return starts


def _blank(token: str) -> str:
    return re.sub(r"[^\n]", " ", token)


def _skip_heredoc(text: str, pos: int, ident: str, exact: bool) -> int:
    """The end of the line that closes a heredoc whose body starts at `pos`:
    a line holding only its identifier (Ruby), or starting with it (PHP's `SQL;`)."""
    while pos < len(text):
        end = text.find("\n", pos)
        end = len(text) if end < 0 else end
        line = text[pos:end].strip()
        rest = line[len(ident):len(ident) + 1]
        if line == ident or (not exact and line.startswith(ident) and not (rest.isalnum() or rest == "_")):
            return end
        pos = end + 1
    return len(text)


# -- PHP and Swift: brackets ----------------------------------------------------

_PHP_TOKEN_RE = re.compile(
    r"(?P<comment>//[^\n]*|#(?!\[)[^\n]*|/\*(?:[^*]|\*(?!/))*(?:\*/|\Z))"
    r"|(?P<heredoc><<<[ \t]*[\"']?(?P<ident>[A-Za-z_]\w*)[\"']?[ \t]*\r?\n)"
    r"|'(?:[^'\\]|\\.)*(?:'|\Z)"
    r'|"(?:[^"\\]|\\.)*(?:"|\Z)'
    r"|`(?:[^`\\]|\\.)*(?:`|\Z)"
    r"|[{}()\[\]]",
)
_SWIFT_TOKEN_RE = re.compile(
    r"(?P<comment>//[^\n]*|/\*(?:[^*]|\*(?!/))*(?:\*/|\Z))"
    r'|#*"""(?:[^"]|"(?!""))*(?:"""#*|\Z)'
    r'|#*"(?:[^"\\\n]|\\.)*(?:"#*|$)'
    r"|[{}()\[\]]",
    re.M,
)
_PAIRS = {"}": "{", ")": "(", "]": "["}


def brackets(text: str, token_re: re.Pattern[str]) -> Structure:
    """The text with comments blanked, and each `{`, `(` and `[` mapped to its closer."""
    pieces: list[str] = []
    close: dict[int, int] = {}
    stack: list[tuple[str, int]] = []
    last = pos = 0
    while True:
        match = token_re.search(text, pos)
        if match is None:
            break
        token = match.group()
        pos = match.end()
        if match.lastgroup == "comment":
            pieces.append(text[last:match.start()])
            pieces.append(_blank(token))
            last = pos
        elif match.lastgroup == "heredoc":
            pos = _skip_heredoc(text, pos, match.group("ident"), False)
        elif token in "{([":
            stack.append((token, match.start()))
        elif token in "})]":
            want = _PAIRS[token]
            while stack and stack[-1][0] != want:
                stack.pop()
            if stack:
                close[stack.pop()[1]] = match.start()
    pieces.append(text[last:])
    return Structure("".join(pieces), close)


def php_structure(text: str) -> Structure:
    return brackets(text, _PHP_TOKEN_RE)


def swift_structure(text: str) -> Structure:
    return brackets(text, _SWIFT_TOKEN_RE)


# -- Ruby: keywords and braces --------------------------------------------------

_RUBY_TOKEN_RE = re.compile(
    r"(?P<comment>#[^\n]*|^=begin\b(?:.|\n)*?(?:^=end\b[^\n]*|\Z))"
    r"|(?P<heredoc><<[~-](?P<quote>[\"'`]?)(?P<ident>[A-Za-z_]\w*)(?P=quote))"
    r'|"(?:[^"\\]|\\.)*(?:"|\Z)'
    r"|'(?:[^'\\]|\\.)*(?:'|\Z)"
    r"|`(?:[^`\\]|\\.)*(?:`|\Z)"
    r"|%[qQwWiIxrs]?(?:\((?:[^)\\]|\\.)*(?:\)|\Z)|\[(?:[^\]\\]|\\.)*(?:\]|\Z)|\{(?:[^}\\]|\\.)*(?:\}|\Z)|<(?:[^>\\]|\\.)*(?:>|\Z))"
    r"|(?P<word>\b(?:def|class|module|do|begin|if|unless|while|until|case|for|end)\b)"
    r"|[{}]",
    re.M,
)
_ENDLESS_DEF_RE = re.compile(r"[ \t]+(?:self[ \t]*\.[ \t]*)?[A-Za-z_]\w*[?!]?[ \t]*(?:\([^()\n]*\))?[ \t]*=(?![=~>])")
_STATEMENT_START = frozenset("=;(,[{|&!")
_LEADS = ("then", "else", "do", "begin")
# How far back a keyword looks for what starts its statement: a fixed window,
# so a long line of keywords costs each one the same.
_LOOKBACK = 256


def _opens(code: str, start: int, word: str) -> bool:
    """Whether a keyword at `start` opens a block that `end` closes."""
    before = code[start - 1:start] if start else ""
    after = code[start + len(word):start + len(word) + 2]
    if before in (".", ":") or (after[:1] in ("?", "!", ":") and after != "::"):
        return False
    if word == "def":
        return _ENDLESS_DEF_RE.match(code, start + 3) is None
    if word in ("if", "unless", "while", "until"):
        window = code[max(0, start - _LOOKBACK):start]
        lead = window[window.rfind("\n") + 1:].rstrip()
        return not lead or lead[-1] in _STATEMENT_START or lead.endswith(_LEADS)
    return True


class _LineEnds:
    """The end of the line holding a position, found once per line."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.end = -1

    def after(self, pos: int) -> int:
        if pos > self.end:
            found = self.text.find("\n", pos)
            self.end = len(self.text) if found < 0 else found
        return self.end


def ruby_structure(text: str) -> Structure:
    """The text with comments blanked, and each keyword that opens a block
    (`def`, `class`, `do`, a statement `if`, ...) and each `{` mapped to the
    `end` or `}` that closes it."""
    pieces: list[str] = []
    close: dict[int, int] = {}
    stack: list[tuple[str, int]] = []
    last = pos = 0
    pending: list[str] = []
    line_end = -1
    loop_line = -1
    ends = _LineEnds(text)
    while True:
        match = _RUBY_TOKEN_RE.search(text, pos)
        if pending and (match is None or match.start() > line_end):
            pos = line_end + 1
            for ident in pending:
                pos = _skip_heredoc(text, pos, ident, True) + 1
            pending = []
            continue
        if match is None:
            break
        token = match.group()
        pos = match.end()
        kind = match.lastgroup
        if kind == "comment":
            pieces.append(text[last:match.start()])
            pieces.append(_blank(token))
            last = pos
        elif kind == "heredoc":
            pending.append(match.group("ident"))
            line_end = ends.after(pos)
        elif kind == "word":
            if token == "end":
                while stack and stack[-1][0] != "kw":
                    stack.pop()
                if stack:
                    close[stack.pop()[1]] = match.start()
            elif token == "do" and match.start() <= loop_line:
                continue  # `while x do`: the loop's own `do`
            elif _opens(text, match.start(), token):
                stack.append(("kw", match.start()))
                if token in ("while", "until", "for"):
                    loop_line = ends.after(pos)
        elif token == "{":
            stack.append(("{", match.start()))
        elif token == "}":
            while stack and stack[-1][0] != "{":
                stack.pop()
            if stack:
                close[stack.pop()[1]] = match.start()
    pieces.append(text[last:])
    return Structure("".join(pieces), close)


# -- handlers -------------------------------------------------------------------


class _Search:
    """How far a window search has read: a marker inside a stretch an earlier
    search read starts after it, and one before the declaration that search
    found has been answered already, so dense or stacked markers cost one read
    of the text."""

    def __init__(self) -> None:
        self.until = -1
        self.found = -1

    def start(self, pos: int) -> int:
        return max(pos, self.until)


def _line(starts: list[int], offset: int) -> int:
    return bisect_right(starts, offset)


_RUBY_CLASS_RE = re.compile(
    r"\bclass\s+([A-Z][\w:]*)\s*<\s*(?:::)?(MCP::Tool|FastMcp::Tool|ActionTool::Base|ApplicationTool)\b"
)
_RUBY_DEF_CALL_RE = re.compile(r"\bdef\s+(?:self\s*\.\s*)?call\b[ \t]*(\([^()]*\)|[^\n;]*)")
_RUBY_DEFINE_RE = re.compile(r"\bdefine_tool\b|\bMCP::Tool\s*\.\s*define\b")
_RUBY_BLOCK_RE = re.compile(r"(\bdo\b|\{)\s*\|([^|\n]*)\|")
_RUBY_FRAMEWORKS = {"MCP::Tool": "mcp-ruby-sdk"}


def _ruby_params(text: str) -> list[str]:
    """Parameter names from a `def` or block parameter list: every one but
    `server_context:` and a `&block`."""
    out = []
    for piece in text.strip().strip("()|").split(","):
        piece = piece.strip()
        if piece.startswith("&"):
            continue
        name = piece.lstrip("*").split("=", 1)[0].split(":", 1)[0].strip()
        if re.fullmatch(r"[a-z_]\w*", name) and name != "server_context":
            out.append(name)
    return out


def ruby_handlers(st: Structure) -> list[Handler]:
    code = st.code
    starts = _line_starts(code)
    out: list[Handler] = []
    read_until = -1
    for match in _RUBY_CLASS_RE.finditer(code):
        start = match.start()
        end = st.close.get(start)
        if end is None:
            continue
        framework = _RUBY_FRAMEWORKS.get(match.group(2), "fast-mcp")
        for found in _RUBY_DEF_CALL_RE.finditer(code, max(match.end(), read_until), end):
            body_end = st.close.get(found.start())
            if body_end is None or len(out) >= MAX_ENTRY_POINTS:
                continue
            out.append(Handler(framework, f"{match.group(2)} subclass", _line(starts, found.start()), found.end(), body_end, _ruby_params(found.group(1))))
        read_until = max(read_until, end)
    search = _Search()
    for match in _RUBY_DEFINE_RE.finditer(code):
        if len(out) >= MAX_ENTRY_POINTS:
            break
        pos = search.start(match.end())
        limit = min(len(code), match.end() + _WINDOW)
        block = _RUBY_BLOCK_RE.search(code, pos, limit) if pos < limit else None
        search.until = block.end() if block is not None else limit
        if block is None or block.start() not in st.close:
            continue
        shape = "define_tool" if match.group().startswith("define_tool") else "MCP::Tool.define"
        out.append(Handler("mcp-ruby-sdk", shape, _line(starts, match.start()), block.end(), st.close[block.start()], _ruby_params(block.group(2))))
    return out


_PHP_ATTRIBUTE_RE = re.compile(r"#\[\s*\\?(?:[\w\\]*\\)?McpTool\b")
_PHP_FUNCTION_RE = re.compile(r"\bfunction\s+&?\s*([A-Za-z_]\w*)\s*\(")
_PHP_CLASS_RE = re.compile(r"\bclass\s+([A-Za-z_]\w*)")
_PHP_ADD_TOOL_RE = re.compile(r"->\s*(?:addTool|withTool)\s*\(\s*(?:handler\s*:\s*)?(?:static\s+)?(function|fn)\s*\(")
_PHP_LARAVEL_RE = re.compile(r"\bclass\s+[A-Za-z_]\w*\s+extends\s+\\?([\w\\]+)")
_PHP_HANDLE_RE = re.compile(r"\bfunction\s+handle\s*\(")
_PHP_INVOKE_RE = re.compile(r"\bfunction\s+__invoke\s*\(")
_PHP_INJECTED = frozenset({"RequestContext", "ClientGateway", "SessionInterface", "MessageFactory"})
_PHP_SCALARS = frozenset({"int", "float", "bool", "true", "false"})
_PHP_BODY_RE = re.compile(r"\{|=>|;")


def _php_params(text: str, request_only: bool) -> list[str]:
    out = []
    depth = 0
    piece: list[str] = []
    pieces = []
    for char in text:
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
        if char == "," and depth == 0:
            pieces.append("".join(piece))
            piece = []
        else:
            piece.append(char)
    pieces.append("".join(piece))
    for part in pieces:
        part = re.sub(r"#\[[^\]]*\]", " ", part).split("=", 1)[0]
        name = re.search(r"\$([A-Za-z_]\w*)", part)
        if name is None:
            continue
        kind = part[:name.start()].replace("...", " ").replace("&", " ").split()
        simple = kind[-1].lstrip("?\\").rsplit("\\", 1)[-1] if kind else ""
        if request_only and simple != "Request":
            continue
        if simple in _PHP_INJECTED or simple.lower() in _PHP_SCALARS:
            continue
        out.append("$" + name.group(1))
    return out


def _php_function(st: Structure, pos: int, limit: int, request_only: bool = False, regex: re.Pattern[str] = _PHP_FUNCTION_RE) -> tuple[int, int, int, list[str]] | None:
    """(declaration, body start, body end, parameters) of the function declared after `pos`."""
    code = st.code
    found = regex.search(code, pos, limit)
    if found is None:
        return None
    open_paren = found.end() - 1
    close_paren = st.close.get(open_paren)
    if close_paren is None:
        return None
    opener = _PHP_BODY_RE.search(code, close_paren + 1, min(len(code), close_paren + 400))
    if opener is None or opener.group() != "{" or opener.start() not in st.close:
        return None
    return found.start(), opener.end(), st.close[opener.start()], _php_params(code[open_paren + 1:close_paren], request_only)


def php_handlers(text: str, st: Structure) -> list[Handler]:
    code = st.code
    starts = _line_starts(code)
    out: list[Handler] = []
    search = _Search()
    for match in _PHP_ATTRIBUTE_RE.finditer(code):
        if len(out) >= MAX_ENTRY_POINTS:
            break
        if match.start() < search.found:
            continue  # a second attribute over a declaration already read
        pos = search.start(match.end())
        limit = min(len(code), match.end() + _WINDOW)
        if pos >= limit:
            continue
        cls = _PHP_CLASS_RE.search(code, pos, limit)
        fn = _php_function(st, pos, limit)
        if cls is not None and (fn is None or cls.start() < fn[0]):
            # `#[McpTool]` on an invokable class: its `__invoke`.
            brace = code.find("{", cls.end(), limit)
            end = st.close.get(brace, -1)
            fn = _php_function(st, cls.end(), end, regex=_PHP_INVOKE_RE) if end > 0 else None
        search.until = fn[1] if fn is not None else limit
        if fn is not None:
            search.found = fn[0]
            out.append(Handler("mcp-php-sdk", "#[McpTool]", _line(starts, match.start()), fn[1], fn[2], fn[3]))
    for match in _PHP_ADD_TOOL_RE.finditer(code):
        if len(out) >= MAX_ENTRY_POINTS:
            break
        open_paren = match.end() - 1
        close_paren = st.close.get(open_paren)
        call_paren = code.find("(", match.start())
        call_end = st.close.get(call_paren)
        if close_paren is None or call_end is None:
            continue
        params = _php_params(code[open_paren + 1:close_paren], False)
        if match.group(1) == "fn":
            arrow = code.find("=>", close_paren, call_end)
            if arrow < 0:
                continue
            body = (arrow + 2, call_end)
        else:
            brace = code.find("{", close_paren, call_end)
            if brace < 0 or brace not in st.close:
                continue
            body = (brace + 1, st.close[brace])
        out.append(Handler("mcp-php-sdk", "->addTool()", _line(starts, match.start()), body[0], body[1], params))
    if "Laravel\\Mcp\\Server\\Tool" in text:
        aliases = set(re.findall(r"use\s+\\?Laravel\\Mcp\\Server\\Tool(?:\s+as\s+(\w+))?\s*;", text))
        names = {alias or "Tool" for alias in aliases} | {"Laravel\\Mcp\\Server\\Tool"}
        for match in _PHP_LARAVEL_RE.finditer(code):
            if match.group(1) not in names or len(out) >= MAX_ENTRY_POINTS:
                continue
            brace = code.find("{", match.end(), match.end() + _WINDOW)
            end = st.close.get(brace, -1)
            fn = _php_function(st, brace, end, True, _PHP_HANDLE_RE) if end > 0 else None
            if fn is not None:
                out.append(Handler("laravel-mcp", "Tool::handle", _line(starts, fn[0]), fn[1], fn[2], fn[3]))
    return out


_SWIFT_HANDLER_RE = re.compile(r"\bwithMethodHandler\s*\(\s*CallTool\s*\.\s*self\s*(?:\)|,\s*handler\s*:)\s*\{")
_SWIFT_PARAM_RE = re.compile(
    r"\s*(?:\[[^\]\n]*\]\s*)?\(?\s*([A-Za-z_]\w*)\s*(?::\s*[\w.]+\s*)?\)?\s*(?:async\s+)?(?:throws\s+)?(?:->\s*[\w.<>?\[\] ]+?\s*)?\bin\b"
)


def swift_handlers(st: Structure) -> list[Handler]:
    code = st.code
    starts = _line_starts(code)
    out: list[Handler] = []
    for match in _SWIFT_HANDLER_RE.finditer(code):
        brace = match.end() - 1
        if brace not in st.close or len(out) >= MAX_ENTRY_POINTS:
            continue
        param = _SWIFT_PARAM_RE.match(code, match.end())
        name = param.group(1) if param is not None and param.group(1) != "_" else "$0"
        out.append(Handler("mcp-swift-sdk", "withMethodHandler(CallTool.self)", _line(starts, match.start()), match.end(), st.close[brace], [], name))
    return out


# `<parameter>.arguments`: the tool's input, read through whichever handler
# parameter the name belongs to (one search per line, whatever number of
# handlers are nested).
_ARGUMENTS_RE = re.compile(r"(\$0|(?<![\w$.])[A-Za-z_]\w*)\s*\.\s*arguments\b")


# -- what each language's lines look like ----------------------------------------

_RUBY_COMMAND = (
    r"(?:(?<![.\w:])(?:system|exec|spawn)|\b(?:Open3\s*\.\s*\w+|IO\s*\.\s*popen|PTY\s*\.\s*spawn"
    r"|Kernel\s*\.\s*(?:system|exec|spawn)|Process\s*\.\s*spawn))\b\s*\(?\s*"
)
_SHELL_DASH_C = r"\[?\s*[\"'](?:/bin/|/usr/bin/)?(?:ba|z)?sh[\"']\s*,\s*[\"']-l?c[\"']"

RUBY = Language(
    ident=re.compile(r"[A-Za-z_]\w*[?!]?"),
    assign=re.compile(r"^\s*([a-z_]\w*)\s*(?:\+=|<<|\|\|=|=(?![=~>]))"),
    loop=re.compile(r"\bfor\s+([a-z_]\w*)\s+in\s+|\.\s*(?:each|map|each_with_index|flat_map|select|filter_map)\s*(?:\{|\bdo\b)\s*\|\s*([a-z_]\w*)"),
    built=re.compile(r"#\{|[\"']\s*\+|\+\s*[\"']|[\"']\s*%\s*[\[\w]|\b(?:format|sprintf)\s*\("),
    sinks=(
        (re.compile(_RUBY_COMMAND + r"(?P<arg>[a-z_]\w*)\b"), SHELL, False),
        (re.compile(_RUBY_COMMAND + r"\"[^\"\n]*#\{"), SHELL, False),
        (re.compile(_RUBY_COMMAND + _SHELL_DASH_C), SHELL, False),
        (re.compile(r"`[^`\n]*#\{|%x[({\[<|!][^\n]{0,200}#\{"), SHELL, False),
        (re.compile(r"(?<![.\w:])eval\b|\b(?:instance_eval|class_eval|module_eval)\s*\(|\.\s*eval\s*\("), EVAL, False),
        (re.compile(r"(?<![.\w:])(?:load|require|require_relative)\b\s*\(?\s*(?![\"'][^\"'#]*[\"'])"), EVAL, False),
        (re.compile(r"(?:\.\s*|(?<![.\w:]))(?:send|public_send|__send__)\s*\(\s*(?P<arg>[a-z_]\w*)"), EVAL, False),
        (re.compile(
            r"\b(?:File|IO)\s*\.\s*(?:read|readlines|write|binread|binwrite|open|new|foreach|delete|unlink|truncate"
            r"|rename|symlink|link|copy_stream)\b|\bFileUtils\s*\.\s*\w+|\bDir\s*\.\s*(?:glob|entries|children|each_child"
            r"|foreach|mkdir|rmdir|delete|unlink|open|new)\b|(?<![.\w:])open\s*\(|\b(?:Pathname|Rails\s*\.\s*root)\b[^\n]{0,200}"
            r"\.\s*(?:read|write|binread|binwrite|readlines|delete|unlink|rmtree|open)\b"
        ), PATH, False),
        (re.compile(
            r"\bNet::HTTP\s*\.\s*(?:get|get_response|get_print|post|post_form|start|new)\b|\bURI\s*\.\s*open\b"
            r"|\bURI\s*(?:\.\s*parse)?\s*\([^\n]{0,200}?\)\s*\.\s*(?:open|read)\b"
            r"|\b(?:HTTParty|Faraday|RestClient|HTTP|Excon|Typhoeus)\s*\.\s*(?:get|post|put|patch|delete|head|options|new)\b"
        ), HTTP, False),
        (re.compile(
            r"\.\s*(?:execute|exec|exec_query|exec_params|query|select_all|select_one|select_value|select_values"
            r"|select_rows|find_by_sql|count_by_sql|where|order|reorder|group|having|joins|pluck|from|update_all"
            r"|delete_all|prepare|execute_batch)\s*\("
        ), SQL, True),
    ),
)

_PHP_BARE = r"(?<![\w>:$\\])"
PHP = Language(
    ident=re.compile(r"\$[A-Za-z_]\w*"),
    assign=re.compile(r"^\s*(\$[A-Za-z_]\w*)\s*(?:\.=|\?\?=|=(?![=>]))"),
    loop=re.compile(r"\bforeach\s*\(\s*\$[A-Za-z_]\w*[^)\n]{0,200}?\bas\s+(?:\$\w+\s*=>\s*)?(\$[A-Za-z_]\w*)()"),
    built=re.compile(r"\"[^\"\n]*\$|[\"']\s*\.|\.\s*[\"']|\$\w+\s*\.\s*\$|\b(?:sprintf|vsprintf|implode|join)\s*\("),
    sinks=(
        (re.compile(_PHP_BARE + r"(?:exec|shell_exec|system|passthru|popen)\s*\("), SHELL, False),
        (re.compile(_PHP_BARE + r"(?:proc_open|pcntl_exec)\s*\(\s*(?P<arg>\$\w+)"), SHELL, False),
        (re.compile(r"(?:proc_open|pcntl_exec|new\s+\\?(?:[\w\\]*\\)?Process)\s*\(\s*" + _SHELL_DASH_C), SHELL, False),
        (re.compile(r"\bnew\s+\\?(?:[\w\\]*\\)?Process\s*\(\s*(?P<arg>\$\w+)"), SHELL, False),
        (re.compile(r"\bProcess::fromShellCommandline\s*\(|`[^`\n]*\$"), SHELL, False),
        (re.compile(_PHP_BARE + r"(?:eval|assert|create_function)\s*\(|(?<![\w$>])(?:include|require)(?:_once)?\b"), EVAL, False),
        (re.compile(_PHP_BARE + r"call_user_func(?:_array)?\s*\(\s*(?P<arg>\$\w+)|(?<![\w>:\\])(?P<arg2>\$\w+)\s*\("), EVAL, False),
        (re.compile(
            _PHP_BARE + r"(?:file_get_contents|file_put_contents|fopen|file|readfile|unlink|rmdir|mkdir|touch|scandir"
            r"|opendir|glob|chmod|chown|copy|rename|symlink|link|move_uploaded_file|parse_ini_file|highlight_file"
            r"|show_source)\s*\(|\bnew\s+\\?(?:SplFileObject|DirectoryIterator|RecursiveDirectoryIterator"
            r"|FilesystemIterator)\s*\(|\bFile::(?:get|put|append|prepend|delete|copy|move|lines)\s*\("
        ), PATH, False),
        (re.compile(
            _PHP_BARE + r"(?:curl_init|get_headers|fsockopen)\s*\(|\bcurl_setopt\s*\([^,\n]{0,200},\s*CURLOPT_URL\b"
            r"|->\s*(?:request|requestAsync)\s*\(\s*['\"][A-Za-z]+['\"]\s*,|\bHttp::(?:get|post|put|patch|delete|head)\s*\("
            r"|['\"]base_uri['\"]\s*=>"
        ), HTTP, False),
        (re.compile(
            _PHP_BARE + r"(?:mysqli_query|mysqli_multi_query|mysqli_real_query|pg_query|pg_send_query|mysql_query"
            r"|sqlsrv_query|oci_parse|odbc_exec)\s*\(|->\s*(?:query|exec|prepare|multi_query|real_query|executeQuery"
            r"|executeStatement|createQuery|createNativeQuery|querySingle|get_results|get_var|get_row|get_col|whereRaw"
            r"|orWhereRaw|selectRaw|orderByRaw|havingRaw|groupByRaw|fromRaw)\s*\(|\bDB::(?:select|selectOne|statement"
            r"|unprepared|insert|update|delete|raw)\s*\("
        ), SQL, True),
    ),
)

SWIFT = Language(
    ident=re.compile(r"[A-Za-z_]\w*"),
    assign=re.compile(r"^\s*(?:(?:if|guard|while)\s+)?(?:let|var)\s+([A-Za-z_]\w*)|^\s*([A-Za-z_]\w*)\s*(?:\+=|=(?!=))"),
    loop=re.compile(r"\bfor\s+(?:case\s+let\s+)?([A-Za-z_]\w*)\s+in\s+()"),
    built=re.compile(r"\\\(|\"\s*\+|\+\s*\"|\bString\s*\(\s*format\s*:"),
    sinks=(
        (re.compile(
            r"\.\s*(?:executableURL|launchPath)\s*=(?!=)|\bProcess\s*\.\s*run\s*\(|(?<![.\w])(?:system|popen|posix_spawnp?"
            r"|execv[pe]?|execl)\s*\("
        ), SHELL, False),
        (re.compile(r"\.\s*arguments\s*=(?!=)[^\n]{0,200}[\"'](?:-c|/c|-lc)[\"']"), SHELL, False),
        (re.compile(r"\bNSExpression\s*\(\s*format\s*:|\.\s*evaluateScript\s*\(|(?<![.\w])dlopen\s*\("), EVAL, False),
        (re.compile(
            r"\.\s*(?:createFile|contents|removeItem|moveItem|copyItem|createDirectory|contentsOfDirectory"
            r"|createSymbolicLink|linkItem|replaceItemAt|subpathsOfDirectory|enumerator)\s*\(\s*(?:at|atPath|from|to"
            r"|fromPath|toPath|atURL|ofItemAt|withDestinationPath)?\s*:|\b(?:String|Data|NSString|NSData)\s*\(\s*contentsOf(?:File|URL)?\s*:"
            r"|\.\s*write\s*\(\s*(?:to|toFile)\s*:|\bFileHandle\s*\(\s*for(?:Reading|Writing|Updating)(?:AtPath|From|To)?\s*:"
        ), PATH, False),
        (re.compile(
            r"\.\s*(?:data|dataTask|download|downloadTask|upload|uploadTask|bytes)\s*\(\s*(?:from|with|for)\s*:"
            r"|\bURLRequest\s*\(\s*url\s*:|\bAF\s*\.\s*(?:request|download|upload)\s*\(|\bHTTPClientRequest\s*\(\s*url\s*:"
        ), HTTP, False),
        (re.compile(
            r"(?<![.\w])sqlite3_(?:exec|prepare(?:_v2|_v3)?)\s*\(|\.\s*execute\s*\(\s*sql\s*:|\bfetch(?:All|One|Cursor)\s*\([^\n]{0,200}?\bsql\s*:"
            r"|\.\s*(?:run|prepare|scalar)\s*\(\s*\""
        ), SQL, True),
    ),
)


def matches(code: str, handlers: list[Handler], lang: Language) -> list[tuple[int, int, Handler]]:
    """(bit, line, handler) for each body line that calls a sink and names a
    tool argument, or a name assigned from one on an earlier line of the body.
    A body inside a body already read is not read again; its arguments join
    the outer one's."""
    starts = _line_starts(code)
    ordered = sorted(handlers, key=lambda h: (h.start, -h.end))
    groups: list[tuple[Handler, set[str], set[str]]] = []
    for handler in ordered:
        if groups and handler.end <= groups[-1][0].end:
            groups[-1][1].update(handler.params)
            if handler.source is not None:
                groups[-1][2].add(handler.source)
        else:
            groups.append((handler, set(handler.params), {handler.source} if handler.source is not None else set()))
    out: list[tuple[int, int, Handler]] = []
    for handler, params, sources in groups:
        tainted: dict[str, int] = {name: ALL for name in params}
        built: set[str] = set()
        first = _line(starts, handler.start)
        last = _line(starts, handler.end)
        for number in range(first, last + 1):
            begin = max(starts[number - 1], handler.start)
            finish = min(starts[number] - 1 if number < len(starts) else len(code), handler.end)
            text = code[begin:finish]
            mask, at = _mask(text, lang, tainted, sources)
            if not mask:
                continue
            if at >= 0 and _FIXED_URL_RE.search(text, 0, at):
                mask &= ~HTTP
            built_here = lang.built.search(text) is not None
            for name in _assigned(text, lang):
                tainted[name] = tainted.get(name, 0) | mask
                if built_here:
                    built.add(name)
            for pattern, bit, needs_built in lang.sinks:
                if not mask & bit:
                    continue
                if needs_built and not (built_here or any(name in built for name in lang.ident.findall(text))):
                    continue
                for found in pattern.finditer(text):
                    # A pattern naming an `arg` group reports only when that
                    # argument is itself a tainted name.
                    captured = found.groupdict()
                    arg = captured.get("arg") or captured.get("arg2")
                    if arg is not None and not tainted.get(arg, 0) & bit:
                        continue
                    out.append((bit, number, handler))
                    break
    return out


def _mask(text: str, lang: Language, tainted: dict[str, int], sources: set[str]) -> tuple[int, int]:
    """The sink classes the line's tainted values carry, and where the first sits."""
    mask = 0
    at = -1
    if sources:
        for found in _ARGUMENTS_RE.finditer(text):
            if found.group(1) in sources:
                mask = ALL
                at = found.start()
                break
    for found in lang.ident.finditer(text):
        bits = tainted.get(found.group())
        # A member written after a dot (`params.name`) is not the local of that name.
        if bits and text[found.start() - 1:found.start()] != ".":
            mask |= bits
            at = found.start() if at < 0 else min(at, found.start())
    return mask, at


def _assigned(text: str, lang: Language) -> list[str]:
    names: list[str] = []
    found = lang.assign.match(text)
    if found is not None:
        names.extend(g for g in found.groups() if g)
    if lang is SWIFT:
        names.extend(m.group(1) for m in re.finditer(r"\b(?:let|var)\s+([A-Za-z_]\w*)", text))
    if lang.loop is not None:
        for loop in lang.loop.finditer(text):
            names.extend(g for g in loop.groups() if g)
    return names
