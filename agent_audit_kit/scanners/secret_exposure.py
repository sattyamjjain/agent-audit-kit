from __future__ import annotations

import functools
import json
import math
import re
from bisect import bisect_right
from pathlib import Path
from typing import Any

from agent_audit_kit import surfaces
from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._agent_permission_secrets import (
    RulePlaces,
    command_credentials,
    is_permission_file,
    permission_rules,
)
from agent_audit_kit.scanners._helpers import (
    FileNotRead,
    find_line_number,
    in_skip_dir,
    iter_mcp_servers,
    loads_jsonc,
    make_finding,
    placed,
    placed_at,
    read_bytes_capped,
    read_text_capped,
    relative_posix,
    server_field_offsets,
    strip_jsonc,
)
from agent_audit_kit.scanners._mcp_dialects import (
    bare_reference,
    parse as parse_mcp_config,
    reference_fallback,
    server_maps,
)

# API key patterns
ANTHROPIC_KEY = re.compile(r"sk-ant-[a-zA-Z0-9_-]{20,}")
# OpenAI issues two families of key, and both are read here (#951).
#
# - Legacy user keys: ``sk-`` and alphanumerics only.
# - Project (``sk-proj-``), service-account (``sk-svcacct-``) and admin
#   (``sk-admin-``) keys, the formats issued since 2024. Their bodies carry ``-``
#   and ``_``, so the legacy branch stops at the first hyphen and never matched
#   one. gitleaks' ``openai-api-key`` rule and OpenRouter's secret-format
#   guardrail docs both list these three prefixes.
#
# The look-behind on the prefixed branch keeps a word that merely ends in "sk"
# ("task-admin-dashboard-settings", "disk-proj-...") from reading as a key. The
# legacy branch had none through 0.6.36, so "Our desk-abcdefghijklmnopqrstuvwxyz
# booking flow" in a README was a CRITICAL OpenAI key. Its look-behind also refuses
# a `-` before the `sk`, the way the redaction pattern for the same shape does
# (redaction.py, `_TOKEN_FORMATS`), so a hyphenated word holding `-sk-` and twenty
# letters is no key either. Both branches are a look-behind, a literal and one
# unbounded class with nothing after it, so a scan stays linear.
#
# Secret scanners usually also require the ``T3BlbkFJ`` marker (base64 for
# "OpenAI") that real keys carry mid-body. This does not: like the legacy branch
# and ``ANTHROPIC_KEY``, it asks a key for nothing beyond a prefix and a length, so
# a key OpenAI re-shapes stays detectable. The price is that a placeholder of 20 or
# more URL-safe characters after a family prefix is reported.
OPENAI_KEY = re.compile(
    r"(?<![A-Za-z0-9])sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}"
    r"|(?<![A-Za-z0-9-])sk-[a-zA-Z0-9]{20,}"
)
AWS_ACCESS_KEY = re.compile(r"AKIA[0-9A-Z]{16}")
AWS_SECRET_KEY = re.compile(r"aws_secret_access_key\s*=\s*[A-Za-z0-9/+=]{40}")
# GitHub prefixes every token with its type (docs.github.com, "About
# authentication to GitHub"): ``ghp_`` is a personal access token (classic) and
# ``github_pat_`` a fine-grained one, 22 characters, an underscore, then 59 more
# (gitleaks ``github-fine-grained-pat`` reads the same shape as ``\w{82}``).
# ``gho_``, ``ghu_``, ``ghs_`` and ``ghr_`` are OAuth, GitHub App and refresh
# tokens, not personal access tokens, and are not read here.
GITHUB_TOKEN = re.compile(
    r"ghp_[a-zA-Z0-9]{36}"
    r"|github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}"
)
GITLAB_TOKEN = re.compile(r"glpat-[a-zA-Z0-9\-_]{20,}")
GCP_SERVICE_ACCOUNT = re.compile(r'"type"\s*:\s*"service_account"')

# Secret key name patterns
SECRET_KEY_NAMES = re.compile(
    r"(SECRET|PASSWORD|TOKEN|KEY|CREDENTIAL|API_KEY)", re.IGNORECASE
)

# AAK-SECRET-005 by name. A keystore or a PuTTY key is a private key by its extension:
# PKCS#12 encrypts its entries, so nothing short of the password says what they are.
# A Java keystore lists its entry types in the clear, and one that holds only trusted
# certificates (a trust store) is not reported (`_keystore_holds_key`).
KEYSTORE_EXTENSIONS = frozenset({".p12", ".pfx", ".jks", ".keystore", ".jceks", ".ppk"})
_JAVA_KEYSTORE_EXTENSIONS = frozenset({".jks", ".keystore", ".jceks"})
# ssh-keygen's default private key names, the FIDO (`-sk`) ones included.
PRIVATE_KEY_FILENAMES = frozenset({"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "id_ecdsa_sk", "id_ed25519_sk"})
# Files that are a key or a certificate by name, where a private-key header is enough.
# `.pem`, `.key` and `.p8` are keys unless the PEM text inside says otherwise.
PEM_KEY_EXTENSIONS = frozenset({".pem", ".key", ".p8"})
CERTIFICATE_EXTENSIONS = frozenset({".crt", ".cer"})
# Files that hold no text, so no pasted key: never read for one.
_BINARY_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tif", ".tiff", ".psd",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".pdf", ".mp3", ".mp4", ".m4a", ".mov",
    ".avi", ".wav", ".flac", ".ogg", ".webm", ".zip", ".gz", ".tgz", ".bz2", ".xz",
    ".zst", ".7z", ".rar", ".jar", ".war", ".whl", ".so", ".dylib", ".dll", ".exe",
    ".o", ".a", ".class", ".pyc", ".wasm", ".sqlite", ".db", ".parquet", ".npy",
    ".pt", ".onnx", ".safetensors",
})
# A PEM private-key header: RFC 7468's PRIVATE KEY and ENCRYPTED PRIVATE KEY, the
# algorithm forms OpenSSL and OpenSSH write (RSA, EC, DSA, OPENSSH) and OpenPGP's
# PRIVATE KEY BLOCK. At most three words come before PRIVATE, so a read is bounded.
PRIVATE_KEY_HEADER = re.compile(r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----")
_PRIVATE_KEY_END = re.compile(r"-----END (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----")
# Any PEM header: a certificate, a public key, a request or parameters.
_PEM_HEADER = re.compile(r"-----BEGIN [A-Z0-9 ]{1,40}-----")
# What may sit between a private-key header and its END marker in a key that is
# written out: base64 lines, the RFC 1421 and OpenPGP armor headers (`Proc-Type:`,
# `DEK-Info:`, `Version:`), blank lines and line breaks, escaped as in a JSON string.
_ARMOR_HEADER = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,40}: ")
# PEM is standard base64: `-` and `_` never occur in a key line, while placeholders
# such as `PRIVATE_KEY_CONTENT_GOES_HERE` and `NOT-A-REAL-KEY-DO-NOT-USE` have them.
_KEY_LINE = re.compile(r"[A-Za-z0-9+/=]+")
# The shortest body a private key has in PEM, Ed25519 in PKCS#8: 64 base64 characters.
# Only a body shorter than that is read for a placeholder word, since a real key's
# base64 spells one now and then: 5 of 1,307 freshly generated RSA-2048 keys held "your".
_SHORTEST_KEY_BODY = 64
_ESCAPED_BREAK = re.compile(r"\\r\\n|\\n|\\r")
# A key is a few KB of text (an RSA-4096 key 3.2 KB); a block longer than this is
# not read, which also bounds the work one header can cost.
_MAX_KEY_BLOCK = 16_384
_MAX_FILE_BYTES = 1_000_000

# MCP server env secret patterns (for non-mcp config files)
MCP_ENV_SECRET_KEYS = re.compile(
    r"(KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|API_KEY|ANTHROPIC|OPENAI|AWS_)", re.IGNORECASE
)

# Directories to skip: the shared `_helpers.SKIP_DIRS`, tested below the
# project root by `in_skip_dir`. This module used to keep a private copy of
# the same set, which only invited the two to drift.

# File extensions to scan for secrets. `.mjs`, `.cjs`, `.jsx` and `.tsx` were missing
# beside `.js` and `.ts`, so a token in `src/config.mjs` or `app/page.tsx` was never
# read while the same line in `config.js` was reported.
#
# Markdown is read by the prefix rules alone (AAK-SECRET-001, -002, -003 and -008),
# behind a stand-in filter (`_is_placeholder`), on a measurement: on 1,909 README and
# docs files from 1,883 public MCP repositories (2026-10-17) they found nothing, and
# the filter removed one stand-in, AWS's example key. AAK-SECRET-004 does not read
# Markdown: it found 16 values there, and at most 9 of them (56%) had a credential's
# shape; the rest were URLs and prose. AAK-SECRET-005 reads Markdown too, for a
# private key written out whole (`_check_private_key_files`).
SCANNABLE_EXTENSIONS = frozenset({
    ".env", ".json", ".yml", ".yaml", ".toml", ".cfg",
    ".ini", ".conf", ".xml", ".properties", ".sh", ".bash",
    ".zsh", ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".rb", ".go", ".rs", ".java", ".kt", ".swift", ".dockerfile", ".tf", ".hcl",
    ".md",
})

# What documentation writes where a key goes: REPLACE, YOUR, EXAMPLE, PLACEHOLDER,
# CHANGEME or a run of four `x`, in any case.
_PLACEHOLDER_WORDS = re.compile(r"replace|your|example|placeholder|changeme|x{4}", re.IGNORECASE)
# The full example values a provider documents for the keys these rules read, skipped
# in every file. They hold EXAMPLE as well; listing them says where they come from.
# Anthropic, OpenAI, GitHub and GitLab document a prefix, never a whole value.
_DOCUMENTED_EXAMPLES = frozenset({
    # Two adjacent literals, one value, so a secret scanner reading this file does not
    # take the access key IDs for keys.
    #
    # The pair in the AWS IAM User Guide ("Manage access keys for IAM users") and in the
    # AWS CLI User Guide's `[default]` profile ("Configuration and credential file
    # settings in the AWS CLI").
    "AKIA" "IOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    # The AWS CLI User Guide's second profile, `[user1]`, on the same page; the IAM User
    # Guide also uses the key ID ("How an IAM administrator can manage IAM user access keys").
    "AKIA" "I44QH8DHBEXAMPLE",
    "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY",
})
_KEY_PREFIX = re.compile(
    r"sk-ant-(?:api|admin)\d\d-|sk-ant-|sk-(?:proj|svcacct|admin)-|sk-|github_pat_|ghp_|glpat-|AKIA"
)
# The longest unit a filler body repeats (`_is_filler`): `x`, `0`, `ab`, `abc`, `test`.
# A longer repeated word (`FIXTUREFIXTURE...`, which AAK's own fixtures use) is reported.
_FILLER_UNIT = 4
_COUNTED = re.compile(r"[a-z0-9]*")
_COUNTED_RUN = re.compile(r"[a-z]+|[0-9]+")
_NEXT = str.maketrans("abcdefghijklmnopqrstuvwxyz0123456789", "bcdefghijklmnopqrstuvwxyza1234567890")


def _counts_up(body: str) -> bool:
    """Whether a lower-case body is runs of letters and runs of digits that each count
    up one at a time (`abc123def456`, `xyz123def456`, `1234567890`; `z` goes on to `a`
    and `9` to `0`), every run but the last at least two long.

    One regex pass cuts the runs, each run is compared with its successor string in one
    C-level step, and the first run that breaks the count ends the test, so a real key
    stops within a few characters and a counting body costs one pass over it.
    """
    if not _COUNTED.fullmatch(body):
        return False
    previous = ""
    for match in _COUNTED_RUN.finditer(body):
        run = match.group()
        if previous and len(previous) < 2:
            return False
        if run[1:] != run[:-1].translate(_NEXT):
            return False
        previous = run
    return True


def _is_filler(value: str) -> bool:
    """Whether a key-shaped value's whole secret part is filler, which no provider
    issues: a documented example (`_DOCUMENTED_EXAMPLES`), or a body after the provider's
    prefix (case and `-`/`_` separators ignored) that repeats one unit of up to
    `_FILLER_UNIT` characters at least twice (`xxxx`, `0000`, `abab`, `abcabc`) or counts
    up (`_counts_up`).

    The whole body must be filler, never a part of it: a real key that happens to hold
    `xxxx` or `abc123` is still reported, and so is a real key with filler written
    straight after it, which the key patterns read as one longer value. A provider's key
    is random: of a million random keys in each shape these rules read (the shortest
    bodies they accept among them), none was filler (25 Dec 2026).
    """
    if value in _DOCUMENTED_EXAMPLES:
        return True
    prefix = _KEY_PREFIX.match(value)
    body = (value[prefix.end():] if prefix else value).lower().replace("-", "").replace("_", "")
    if any(len(body) >= 2 * unit and body[unit:] == body[:-unit] for unit in range(1, _FILLER_UNIT + 1)):
        return True
    return _counts_up(body)


#: The shortest fallback read as a key: AAK-SECRET-004's floor for a high-entropy value.
FALLBACK_KEY_MIN = 16
# One token of the characters keys are written in: no space, `:` or `<`, so a URL, a
# `host:port`, a sentence and a `<your-key>` are not one.
_ONE_WORD_RE = re.compile(r"[A-Za-z0-9_+/=.~-]+")
_HAS_LETTER_RE = re.compile(r"[A-Za-z]")
_HAS_DIGIT_RE = re.compile(r"[0-9]")
_PATH_START_RE = re.compile(r"~?/|\.\.?/")
# AAK-MCP-003's demo markers (`mcp_config._DEMO_MARKERS`), which mark a dummy under 40
# characters; `tests/test_secret_exposure.py` holds the two tuples equal.
_FALLBACK_DUMMY_MARKERS = ("test", "demo", "password", "1234", "abcd")


def fallback_evidence(server_name: str, key: str) -> str:
    """The evidence AAK-SECRET-007 and AAK-MCP-003 give a key written as a fallback;
    the same text from both, so the engine stands AAK-SECRET-007 down on it."""
    return f"Server '{server_name}' env.{key} = (hardcoded fallback key)"


def key_fallback(value: str) -> tuple[str, str] | None:
    """`(NAME, default)` when `value` is wholly one `${NAME:-default}` whose default
    reads as a real key, else None.

    The default is in the file whether or not the client expands it (Claude Code and
    Gemini CLI use it whenever NAME is unset), so AAK-SECRET-007 and AAK-MCP-003 read
    it as a literal, at a higher bar than a literal: a stand-in is far more common in a
    fallback (`${KEY:-changeme}`, `${PW:-xxx}`, `${MEILI_KEY:-masterKey}`). It is read
    as a key when it is at least `FALLBACK_KEY_MIN` characters of one token of key
    characters, holds a letter and a digit, does not start as a path, is not filler or
    a placeholder (`_is_filler`, `_is_placeholder`: the tests the prefix rules skip a
    stand-in by) and, under 40 characters, holds none of AAK-MCP-003's demo markers.
    """
    found = reference_fallback(value)
    return found if found is not None and reads_as_key(found[1]) else None


def reads_as_key(value: str) -> bool:
    """Whether a value reads as a generated key rather than a word, a path, a reference
    or a stand-in: the bar `key_fallback` states. AAK-MCP-003 also holds a literal in a
    server's arguments and headers to it."""
    if len(value) < FALLBACK_KEY_MIN or not _ONE_WORD_RE.fullmatch(value):
        return False
    if not (_HAS_LETTER_RE.search(value) and _HAS_DIGIT_RE.search(value)) or _PATH_START_RE.match(value):
        return False
    if _is_filler(value) or _is_placeholder(value):
        return False
    return not (len(value) < 40 and any(marker in value.lower() for marker in _FALLBACK_DUMMY_MARKERS))


def _is_placeholder(value: str) -> bool:
    """Whether a key-shaped value is a documentation stand-in: a documented example, a
    placeholder word or a run of `x` in it, or one repeated character after its
    provider's prefix (case and `-`/`_` separators ignored, so `github_pat_AAAA_aaaa`
    counts)."""
    if value in _DOCUMENTED_EXAMPLES or _PLACEHOLDER_WORDS.search(value):
        return True
    prefix = _KEY_PREFIX.match(value)
    body = value[prefix.end():] if prefix else value
    return len({c for c in body.lower() if c not in "-_"}) <= 1

def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


_find_line_number = find_line_number
_make_finding = make_finding

# The separators ``str.splitlines`` splits on, so a line number taken from a match
# offset agrees with ``find_line_number`` and with the per-line entropy walk
# below wherever a key is not repeated.
_LINE_BREAK = re.compile(r"\r\n|[\n\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")


class LineIndex:
    """1-based line numbers for offsets into one file's text.

    A regex finding used to locate its line by searching the file for the first 12
    characters of its own match, which lands on the first line containing them. Every
    Anthropic key starts ``sk-ant-api03``, so a file holding several reported them
    all on one line, and GitHub code scanning folds findings that share a rule and a
    line into one alert (#951; ``agent_config`` moved to match offsets for the same
    reason in #792).

    The line starts are indexed once, on first use, and each lookup is a bisect: a
    file full of matches costs one pass over the text, not one per match.
    """

    def __init__(self, text: str) -> None:
        self._text = text
        self._starts: list[int] | None = None

    def at(self, offset: int) -> int:
        if self._starts is None:
            self._starts = [0] + [m.end() for m in _LINE_BREAK.finditer(self._text)]
        return bisect_right(self._starts, offset)


# AAK-SECRET-004 reads two shapes, each a secret-looking name followed by a value:
#
#   "NAME": "value"  or  NAME = 'value'    a quoted value after ":" or "=" (either quote
#                                          may close it), the name optionally quoted
#   NAME=value                             everything up to the next whitespace
#
# where NAME is a run of word characters that contains SECRET, PASSWORD, TOKEN, KEY,
# CREDENTIAL or API_KEY in any case (``SECRET_KEY_NAMES``).
#
# YAML's unquoted `NAME: value` is not a shape, on a measurement: read as a third one,
# it found 13 values in 1,527 YAML files with secret-named keys from 927 public MCP
# repositories (2026-10-17), and 3 were credentials; most of the rest were SOPS-encrypted
# values (`ENC[AES256_GCM,...]`) and lockfile entries.
#
# These were two ``re.findall`` patterns that opened ``\w*(?:SECRET|...)\w*``. Run from
# every start position along a long stretch of word characters with no "=" after it,
# the leading ``\w*`` reached the end of the stretch and backed off one character at a
# time looking for a keyword, so the time grew with the square of the line: 3.4 s for
# a 10 KB line, 13.7 s for 20 KB, 54 s for 40 KB, and hours at the 1 MB file limit. Any
# repository under scan could stall a run with one crafted line.
#
# Nothing in the grammar needs that backtracking. A name is a whole run of word
# characters (a keyword can sit anywhere in it, and the character after it is never a
# word character), and every step after it is a class that cannot overlap the next
# token: whitespace, then "=" or ":", then whitespace, then a quote or a non-space.
# So the line is cut into word runs once, each run is tested for a keyword, and what
# follows is read with a class that always matches and so cannot backtrack. The
# patterns below are single classes for that reason; none is followed by a token that
# could make it give characters back. Like ``findall``, a read resumes where the last
# one ended, so a name inside an earlier value is not read again.
_WORD_RUN = re.compile(r"\w+")
_SPACE_RUN = re.compile(r"\s*")
_NON_SPACE_RUN = re.compile(r"\S*")
_NON_QUOTE_RUN = re.compile(r"""[^"']*""")
_QUOTES = frozenset("\"'")
_ASSIGNERS = frozenset(":=")


def _run_end(pattern: re.Pattern[str], line: str, at: int) -> int:
    """Where the run ``pattern`` reads from ``at`` ends. Each pattern passed in is one class
    followed by ``*``, so it always matches, if only the empty run."""
    match = pattern.match(line, at)
    return match.end() if match else at


def _bare_value(line: str, at: int) -> tuple[str, int] | None:
    """``\\s*=\\s*(\\S+)`` read at ``at``: the value and where it ends, or None."""
    i = _run_end(_SPACE_RUN, line, at)
    if line[i : i + 1] != "=":
        return None
    start = _run_end(_SPACE_RUN, line, i + 1)
    end = _run_end(_NON_SPACE_RUN, line, start)
    return (line[start:end], end) if end > start else None


def _quoted_value(line: str, at: int) -> tuple[str, int] | None:
    """``["']?\\s*[:=]\\s*["']([^"']+)["']`` read at ``at``: the value and where it ends, or None."""
    i = at + 1 if line[at : at + 1] in _QUOTES else at
    i = _run_end(_SPACE_RUN, line, i)
    if line[i : i + 1] not in _ASSIGNERS:
        return None
    i = _run_end(_SPACE_RUN, line, i + 1)
    if line[i : i + 1] not in _QUOTES:
        return None
    close = _run_end(_NON_QUOTE_RUN, line, i + 1)
    # Empty, or no quote left on the line to close it
    if close == i + 1 or close >= len(line):
        return None
    return line[i + 1 : close], close + 1


#: Languages in which a string is always quoted, so an unquoted value is an expression.
_EXPRESSION_SUFFIXES = frozenset({".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"})
# A call or an index: a dotted name, then `(` or `[`. No generated key holds either
# bracket. A dotted name alone is not enough: some keys are written with dots.
_CALL_OR_INDEX = re.compile(r"[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*[(\[]")
# A quoted run of key characters among a call's arguments: `SecretStr("q7Zp...")`.
_KEY_ARGUMENT = re.compile(r"""["'`]([\w+/=.\-]{16,})["'`]""")


def _secret_assignments(line: str, code: bool = False) -> list[tuple[str, str]]:
    """``(name, value)`` for each secret-looking assignment on one line.

    With ``code``, a bare value that calls or indexes something stands for the strings
    it is given: ``httpToken = parseHttpToken(env["HTTP_TOKEN"])`` reads a token and
    holds none, ``api_key = SecretStr("...")`` can hold one.

    The quoted shape comes first, then the bare one, each in line order: the order the
    two patterns this replaces were applied in. A line can yield the same assignment
    in both shapes (``SECRET_KEY="..."`` is quoted and also runs to the next space).
    """
    quoted: list[tuple[str, str]] = []
    bare: list[tuple[str, str]] = []
    quoted_from = bare_from = 0
    for word in _WORD_RUN.finditer(line):
        start, end = word.span()
        if not SECRET_KEY_NAMES.search(line, start, end):
            continue
        if start >= quoted_from:
            found = _quoted_value(line, end)
            if found is not None:
                quoted.append((word.group(), found[0]))
                quoted_from = found[1]
        if start >= bare_from:
            found = _bare_value(line, end)
            if found is not None:
                values = [found[0]]
                if code and _CALL_OR_INDEX.match(found[0]):
                    values = _KEY_ARGUMENT.findall(found[0])
                bare.extend((word.group(), value) for value in values)
                bare_from = found[1]
    return quoted + bare


# AAK-SECRET-004's second arm: the password in a database, cache or broker URL
# (`postgresql://app:<password>@db.example.com/app`). The variable holding one is
# `DATABASE_URL` or `REDIS_DSN`, which names no secret, and a password is too short for
# the entropy bar, so no such URL was reported. The URL's own shape is the evidence here,
# so the variable's name is not read. Every part is a bounded class that stops at the
# character the next part starts with, so a crafted line costs its length.
_CONNECTION_URL = re.compile(
    r"(?<![\w+.-])(postgres|postgresql|cockroachdb|mysql|mariadb|mssql|oracle|clickhouse|mongodb|redis|rediss|amqp|amqps)"
    r"(?:\+\w{1,32})?://([^\s:/@\"'`<>]{0,256}):([^\s/@\"'`]{1,256})@([^\s/\"'`?#:,;)]{1,256})",
    re.IGNORECASE,
)
#: The shortest password reported: the usual minimum a database or a cloud console sets.
_URL_PASSWORD_MIN = 8
# A password the program or the reader fills in: `${DB_PASS}`, `{password}`, `%s`,
# `%(pw)s`, `<password>`, `[PASSWORD]`, `*****`, `...`.
_FILLED_IN = re.compile(r"[{}<>\[\]*]|^\$|%s|%\(|\.\.\.")
_NOT_A_LETTER = re.compile(r"[^a-z]+")
# What local databases, tutorials and compose files set, compared with a password's
# letters alone, so `Postgres123!` is one and a random password is not.
_DEV_PASSWORDS = frozenset({
    "postgres", "postgresql", "mysql", "mariadb", "mongo", "mongodb", "redis", "rabbitmq", "guest", "root",
    "admin", "administrator", "user", "username", "pass", "passwd", "pwd", "mypass", "userpass", "dbpass",
    "dbuser", "secret", "mysecret", "supersecret", "dev", "devpass", "development", "local", "localdev",
    "docker", "database", "letmein", "welcome", "qwerty", "foobar", "sa", "dbpwd", "redacted", "dummy", "sample",
})
# A host this machine or its own container network resolves: loopback, and any name with
# no dot, which is a compose service (`@postgres:5432`) or a stand-in (`host`). On a
# sample of public files (2026-12-29) those were half the findings and all of them
# development passwords.
_LOCAL_HOST = re.compile(
    r"[^.]*|.*\.localhost|127\..*|0\.0\.0\.0|\[.*|host\.docker\.internal|.*[{}<>$].*", re.IGNORECASE,
)


def _url_password_is_literal(user: str, password: str, host: str) -> bool:
    """Whether a connection URL's password is a literal credential for another machine.

    Quiet on a reference, a placeholder, a password of letters in one case only (a word),
    the user's own name, a tutorial's default (`_DEV_PASSWORDS`, and the demo markers
    `key_fallback` uses) and a host with no dot in its name (`_LOCAL_HOST`)."""
    if len(password) < _URL_PASSWORD_MIN or _FILLED_IN.search(password) or _LOCAL_HOST.fullmatch(host):
        return False
    lowered = password.lower()
    if password in (lowered, password.upper()) and password.isalpha():
        return False
    if _is_filler(password) or _is_placeholder(password):
        return False
    letters = _NOT_A_LETTER.sub("", lowered)
    if letters in _DEV_PASSWORDS or letters == _NOT_A_LETTER.sub("", user.lower()):
        return False
    return not (len(password) < 40 and any(marker in lowered for marker in _FALLBACK_DUMMY_MARKERS))


def _connection_url_findings(
    content: str, rel_path: str, lines: LineIndex, reported: list[Finding],
) -> list[Finding]:
    """AAK-SECRET-004 on each line with a connection URL that carries a literal password.

    One finding a line, and none on a line the entropy arm has reported already. The
    evidence names the scheme, never the user, the password or the host."""
    seen = {f.line_number for f in reported if f.rule_id == "AAK-SECRET-004"}
    found: list[Finding] = []
    for match in _CONNECTION_URL.finditer(content):
        if not _url_password_is_literal(match.group(2), match.group(3), match.group(4)):
            continue
        line = lines.at(match.start())
        if line not in seen:
            seen.add(line)
            found.append(_make_finding(
                "AAK-SECRET-004", rel_path, f"{match.group(1).lower()} connection URL holds a literal password", line,
            ))
    return found


def _should_scan_file(path: Path) -> bool:
    name = path.name
    suffix = path.suffix.lower()
    # Always scan .env files
    if name.startswith(".env") or name.endswith(".env"):
        return True
    if suffix in SCANNABLE_EXTENSIONS:
        return True
    if "mcp" in name.lower() and suffix == ".json":
        return True
    if name.lower().startswith("dockerfile"):
        return True
    if name.lower().startswith("docker-compose"):
        return True
    return False


def _scan_file_for_secrets(file_path: Path, project_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    rel_path = relative_posix(file_path, project_root)

    # The cap is enforced by the read itself, not by a stat before it: a file whose
    # reported size is under the cap but whose bytes are not is refused, where a
    # stat-then-read read it in full (#1060). `FileNotRead` is an OSError.
    try:
        content = read_text_capped(file_path, _MAX_FILE_BYTES, errors="ignore")
    except OSError:
        return findings

    # Each regex finding below takes its line from where its match sits, never from a
    # search for its own prefix, which is the first line holding it (#951).
    lines = LineIndex(content)
    # The walker chose this file by its lower-cased suffix, so every rule below reads
    # it the same way: `KEY.JSON` is a JSON file.
    suffix = file_path.suffix.lower()
    docs = suffix == ".md"

    def stand_in(value: str) -> bool:
        """A stand-in the prefix rules skip: a value whose whole secret part is filler,
        in any file, and in Markdown a documentation stand-in as well (a placeholder
        word or a run of `x` anywhere in it), where that looser test was measured."""
        return _is_filler(value) or (docs and _is_placeholder(value))

    # AAK-SECRET-001: Anthropic API key
    for match in ANTHROPIC_KEY.finditer(content):
        if stand_in(match.group()):
            continue
        findings.append(_make_finding(
            "AAK-SECRET-001", rel_path,
            f"Found Anthropic API key: {match.group()[:12]}...",
            lines.at(match.start()),
        ))

    # AAK-SECRET-002: OpenAI API key (exclude Anthropic keys)
    for match in OPENAI_KEY.finditer(content):
        if not match.group().startswith("sk-ant-") and not stand_in(match.group()):
            findings.append(_make_finding(
                "AAK-SECRET-002", rel_path,
                f"Found OpenAI API key: {match.group()[:12]}...",
                lines.at(match.start()),
            ))

    # AAK-SECRET-003: AWS credentials
    for match in AWS_ACCESS_KEY.finditer(content):
        if stand_in(match.group()):
            continue
        findings.append(_make_finding(
            "AAK-SECRET-003", rel_path,
            f"Found AWS access key: {match.group()[:8]}...",
            lines.at(match.start()),
        ))
    for match in AWS_SECRET_KEY.finditer(content):
        if stand_in(match.group()[-40:]):  # the 40-character key after the `=`
            continue
        findings.append(_make_finding(
            "AAK-SECRET-003", rel_path,
            "Found AWS secret access key assignment",
            lines.at(match.start()),
        ))

    # AAK-SECRET-008: GitHub/GitLab personal access tokens
    for match in GITHUB_TOKEN.finditer(content):
        token = match.group()
        if stand_in(token):
            continue
        # The evidence shows the prefix and 4 characters after it: 8 for ``ghp_``, 15
        # for ``github_pat_``. `--verify-secrets` reads the prefix back from it.
        shown = token[:15] if token.startswith("github_pat_") else token[:8]
        findings.append(_make_finding(
            "AAK-SECRET-008", rel_path,
            f"Found GitHub token: {shown}...",
            lines.at(match.start()),
        ))
    for match in GITLAB_TOKEN.finditer(content):
        if stand_in(match.group()):
            continue
        findings.append(_make_finding(
            "AAK-SECRET-008", rel_path,
            f"Found GitLab token: {match.group()[:10]}...",
            lines.at(match.start()),
        ))

    # AAK-SECRET-009: Google Cloud service account key
    if GCP_SERVICE_ACCOUNT.search(content) and suffix == ".json":
        findings.append(_make_finding(
            "AAK-SECRET-009", rel_path,
            "Google Cloud service account key JSON file",
            _find_line_number(content, "service_account"),
        ))

    # AAK-SECRET-004: Generic high-entropy secrets. Not in Markdown, where it measured
    # at most 56% precision (see SCANNABLE_EXTENSIONS).
    for line_num, line in enumerate([] if docs else content.splitlines(), 1):
        # Most lines name nothing secret-looking; one pass tells them apart
        if not SECRET_KEY_NAMES.search(line):
            continue
        # Look for KEY=VALUE or "KEY": "VALUE" patterns
        for key, value in _secret_assignments(line, code=suffix in _EXPRESSION_SUFFIXES):
            # Skip variable references and short values
            if value.startswith("${") or value.startswith("$") or len(value) < 16:
                continue
            # Skip common non-secret values
            if value.lower() in ("true", "false", "null", "none", "undefined"):
                continue
            entropy = _shannon_entropy(value)
            # A counting body (`abc123def456...`) and a documented example clear the
            # entropy bar. The bare shape keeps a value's quotes and a closing `;` or `,`
            # (`KEY = "...";`), which the filler test reads past.
            if entropy > 4.5 and not _is_filler(value.strip("\"'`;,")):
                findings.append(_make_finding(
                    "AAK-SECRET-004", rel_path,
                    f"{key} = (high entropy value, Shannon entropy: {entropy:.2f})",
                    line_num,
                ))

    # AAK-SECRET-004: a password in a connection URL, whatever the variable is called.
    url_findings = [] if docs else _connection_url_findings(content, rel_path, lines, findings)

    # AAK-SECRET-007: Secret in MCP server environment block (for non-.mcp.json files).
    # Both server maps: VS Code keeps its servers under `servers` in
    # .vscode/mcp.json, and reading `mcpServers` alone passed every literal there.
    data: Any = None
    # Skips `.mcp.json` by name, as the rule text says (AAK-MCP-003 reports its env literals). The
    # other MCP configs keep this rule, and with it the `aak fix` rewrite AAK-MCP-003 does not offer.
    if suffix == ".json" and file_path.name != ".mcp.json":
        # Gemini CLI reads a bare `$NAME` in its files as it reads `${NAME}` (`bare_reference`).
        dialect = surfaces.mcp_dialect_of(rel_path)
        data, servers = _json_servers(content, file_path, rel_path)
        unplaced: list[tuple[Finding, str, str, str]] = []
        for server_name, server_cfg in servers:
            env = server_cfg.get("env", {})
            if not isinstance(env, dict):
                continue
            for key, value in env.items():
                if MCP_ENV_SECRET_KEYS.search(key) and isinstance(value, str):
                    if key_fallback(value) is not None:
                        # A `${NAME:-default}` whose default reads as a key: the key is in the file.
                        unplaced.append((_make_finding(
                            "AAK-SECRET-007", rel_path, fallback_evidence(server_name, key),
                        ), server_name, key, value))
                    elif not re.match(r"^\$\{.+\}$", value) and value and not bare_reference(value, dialect):
                        unplaced.append((_make_finding(
                            "AAK-SECRET-007", rel_path,
                            f"Server '{server_name}' env.{key} = (hardcoded value)",
                        ), server_name, key, value))
        findings.extend(_placed_env_literals(content, unplaced))

    # AAK-SECRET-010: a credential Claude Code saved inside a permission rule.
    if data is not None and is_permission_file(file_path):
        rule_findings = _permission_rule_findings(data, content, rel_path, lines, findings)
        findings.extend(rule_findings)
        # A URL inside a permission rule is AAK-SECRET-010's, which says where it sits.
        in_rules = {f.line_number for f in rule_findings}
        url_findings = [f for f in url_findings if f.line_number not in in_rules]

    return findings + url_findings


#: The MCP dialects a `.json` file is read in as it was before the dialect reader.
_READ_AS_BEFORE = frozenset({"mcp-json", "zcode", "gemini-settings"})


def _json_servers(content: str, file_path: Path, rel_path: str) -> tuple[Any, list[tuple[str, dict[str, Any]]]]:
    """The parsed JSON file and its MCP servers for AAK-SECRET-007: `mcpServers` and
    VS Code's `servers`, or, in another client's file, its own map in the `.mcp.json`
    shape (`_mcp_dialects`): Zed's `context_servers`, OpenCode's `environment`, an
    MCPB manifest's `mcp_config`, a Registry package's `environmentVariables`. The
    document is None when the file does not parse."""
    dialect = surfaces.mcp_dialect_of(rel_path)
    if dialect is not None and dialect not in _READ_AS_BEFORE:
        try:
            data = parse_mcp_config(content, file_path, dialect)
        except ValueError:
            return None, []
        maps = server_maps(data, file_path, dialect, content)
        servers = [(name, server) for smap in maps for name, server in smap.servers.items()]
        # A `manifest.json` or `server.json` that is no MCP one is read as any JSON file.
        if maps or dialect not in surfaces.PUBLISHER_DIALECTS:
            return data, [(name, server) for name, server in servers if isinstance(server, dict)]
    try:
        data = loads_jsonc(content, file_path)
    except json.JSONDecodeError:
        return None, []
    return data, list(iter_mcp_servers(data))


def _placed_env_literals(content: str, unplaced: list[tuple[Finding, str, str, str]]) -> list[Finding]:
    """The AAK-SECRET-007 findings, each `(finding, server, variable, value)`, each on
    the line of its own variable in its own server's `env`.

    Each was placed by a search for its variable's name, so every server holding
    the same variable, as two servers with an `API_KEY` each, was reported at the
    line of the first. The value is part of the key, so of two maps naming one
    server only the one whose literal is reported gives a line. Where the text holds
    the same variable more often than it is reported, as a server written twice in
    one map, of which a JSON reader keeps the last, the last ones are taken. A
    variable not found that way (a server whose own key is not its name, as an MCPB
    manifest's, or a value the reader rewrote) is placed by its name, as before.
    """
    if not unplaced:
        return []
    # The file parsed, so its strings close and `strip_jsonc` cannot raise here.
    spots: list[tuple[Finding, tuple[str, ...]]] = [
        (finding, ("env", server, key, value)) for finding, server, key, value in unplaced
    ]
    offsets = server_field_offsets(strip_jsonc(content), {spot for _finding, spot in spots})
    # Every variable placed by name in one pass over the file, not one search per variable.
    placed(content, [(unplaced[i][0], unplaced[i][2]) for i in placed_at(content, offsets, spots)])
    return [finding for finding, *_ in unplaced]


# The prefix rules' patterns: a value one of them matches is already reported in this
# file (the file is a `.json` one, which those rules always read), so AAK-SECRET-010
# leaves it alone. AAK-SECRET-009 reads a whole service-account file, never a value.
_PREFIX_RULE_PATTERNS = (ANTHROPIC_KEY, OPENAI_KEY, AWS_ACCESS_KEY, GITHUB_TOKEN, GITLAB_TOKEN)


def _shown(value: str) -> str:
    """At most a value's first two characters, and none of a value of four or fewer."""
    return f" (value starts `{value[:2]}`)" if len(value) > 4 else ""


def _permission_rule_findings(
    data: Any, content: str, rel_path: str, lines: LineIndex, reported: list[Finding]
) -> list[Finding]:
    """AAK-SECRET-010: every literal credential in a Claude Code settings file's
    `permissions.allow`, `.ask` and `.deny` rules (`_agent_permission_secrets`).

    No length or entropy gate: a typed password is short and plain, and a permission
    rule holding one is the leak Apiiro measured. A placeholder as `_is_placeholder`
    reads one (a placeholder word, a run of `x`, or one repeated character, so
    `PGPASSWORD=x` and `MYSQL_PWD=0000` are skipped), a
    value a prefix rule already reports (a `ghp_` token, an `sk-` key) and one that
    AAK-SECRET-004 reports on the same line are left out, so a value is reported once.
    The finding sits on the rule's own line and shows at most two characters of it.
    """
    places = RulePlaces(content)
    entropy_lines = {f.line_number for f in reported if f.rule_id == "AAK-SECRET-004"}
    found: list[Finding] = []
    for rule_list, rule in permission_rules(data):
        credentials = [
            (shape, value) for shape, value in command_credentials(rule)
            if not _is_placeholder(value) and not any(p.search(value) for p in _PREFIX_RULE_PATTERNS)
        ]
        if not credentials:
            continue
        offset = places.offset(rule)
        line = None if offset is None else lines.at(offset)
        for shape, value in credentials:
            if line in entropy_lines and len(value) >= 16 and _shannon_entropy(value) > 4.5:
                continue
            found.append(_make_finding(
                "AAK-SECRET-010", rel_path, f"{shape} in permissions.{rule_list}{_shown(value)}", line,
            ))
    return found


def _is_key_body(body: str) -> bool:
    """Whether the text between a private-key header and its END marker is a key.

    Every line must be base64 (or an armor header, or blank), with at least 16
    characters of it and more than one distinct character, and a body shorter than any
    real key (`_SHORTEST_KEY_BODY`) must hold no placeholder word. So documentation that
    shows where a key goes (`...`, `<paste your key here>`, `MIIEowIBAAKCAQEA...`,
    `PRIVATE_KEY_CONTENT_GOES_HERE`, `REPLACEWITHYOURKEY`, a run of `x`) is not a key,
    and neither is a parser's pair of marker constants, whose "body" is the code
    between them.
    """
    material: list[str] = []
    for raw in _ESCAPED_BREAK.sub("\n", body).splitlines():
        line = raw.strip()
        if not line or _ARMOR_HEADER.match(line):
            continue
        if not _KEY_LINE.fullmatch(line):
            return False
        material.append(line)
    text = "".join(material)
    if len(text) < 16 or len(set(text.lower())) < 2:
        return False
    return len(text) >= _SHORTEST_KEY_BODY or not _PLACEHOLDER_WORDS.search(text)


def _private_key_offsets(text: str, written_out: bool) -> list[int]:
    """Offsets of the private-key headers in ``text`` that start a key.

    In a file named as a key or a certificate (``written_out`` False) the header is
    enough. Anywhere else a key must be written out in full: an END marker within
    ``_MAX_KEY_BLOCK`` characters and a body ``_is_key_body`` accepts, so a header that
    only names a key (a parser's constant, a placeholder in a README) is not one.

    The END marker is looked up once and reused until a header lies past it, so a file
    of headers with no END costs one pass, not one search per header.
    """
    offsets: list[int] = []
    end_at = -1
    for header in PRIVATE_KEY_HEADER.finditer(text):
        if not written_out:
            offsets.append(header.start())
            continue
        if end_at < header.end():
            end_at = text.find("-----END ", header.end())
            if end_at < 0:
                break
        if (
            end_at - header.end() <= _MAX_KEY_BLOCK
            and _PRIVATE_KEY_END.match(text, end_at)
            and _is_key_body(text[header.end():end_at])
        ):
            offsets.append(header.start())
    return offsets


def _keystore_holds_key(data: bytes) -> bool:
    """Whether a Java keystore may hold a private or secret key.

    JKS and JCEKS write each entry's type in the clear (sun.security.provider's
    JavaKeyStore): a tag of 1 is a private key, 2 a trusted certificate, 3 a secret key.
    A store whose every entry is a trusted certificate, a trust store such as
    `truststore.jks`, holds no key. Anything else, a store that does not parse and a
    PKCS#12 one included, is taken to hold one.
    """
    if data[:4] not in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
        return True
    version = int.from_bytes(data[4:8], "big")
    count = int.from_bytes(data[8:12], "big")
    pos = 12
    for _ in range(count):
        if int.from_bytes(data[pos : pos + 4], "big") != 2:
            return True
        pos += 4
        pos += 2 + int.from_bytes(data[pos : pos + 2], "big") + 8  # alias, then the date
        if version == 2:
            pos += 2 + int.from_bytes(data[pos : pos + 2], "big")  # certificate type
        pos += 4 + int.from_bytes(data[pos : pos + 4], "big")  # the certificate
        if pos > len(data):
            return True
    return False


def _check_private_key_files(project_root: Path) -> list[Finding]:
    """AAK-SECRET-005: a private key by its name, or by what a file holds.

    It used to decide by name alone (`.pem`, `.key`, `.p12`, `.pfx`, exactly `id_rsa`
    and three more) and read a PEM header only in the first 200 characters of a `.crt`
    or `.cer`. So the same key as `server-key.txt`, `id_rsa_work`, `deploy_key`, an
    Apple `.p8`, a Java keystore, a PuTTY `.ppk` or a block in a YAML deploy config was
    missed, and a `.pem` holding only a public certificate was reported, because the
    extension decided before the header was read. Now:

    - a keystore (`KEYSTORE_EXTENSIONS`) or an ssh-keygen default name is reported by
      name, a Java trust store excepted;
    - a `.pem`, `.key` or `.p8` is reported for each private-key header it holds, not
      at all when its PEM text is only a certificate, a public key or a request, and
      by name when it holds no PEM text (a DER key);
    - a `.crt` or `.cer` is reported for each private-key header it holds;
    - every other file under 1 MB that can hold text is reported for each private key
      written out in it in full (`_private_key_offsets`).
    """
    findings: list[Finding] = []
    for path in project_root.rglob("*"):
        if in_skip_dir(path, project_root):
            continue
        if not path.is_file():
            continue
        name = path.name
        suffix = path.suffix.lower()
        rel_path = relative_posix(path, project_root)
        by_name = f"Private key file: {name}"

        if name in PRIVATE_KEY_FILENAMES:
            findings.append(_make_finding("AAK-SECRET-005", rel_path, by_name))
            continue
        if suffix in _BINARY_EXTENSIONS:
            continue
        # A keystore or PEM-named file the capped read refuses (over the cap, or not a
        # regular file) is still reported by its name, as the stat-then-read it
        # replaced reported one over the cap (#1060).
        try:
            data = read_bytes_capped(path, _MAX_FILE_BYTES)
        except FileNotRead:
            if suffix in KEYSTORE_EXTENSIONS or suffix in PEM_KEY_EXTENSIONS:
                findings.append(_make_finding("AAK-SECRET-005", rel_path, by_name))
            continue
        except OSError:
            continue

        if suffix in KEYSTORE_EXTENSIONS:
            if suffix not in _JAVA_KEYSTORE_EXTENSIONS or _keystore_holds_key(data):
                findings.append(_make_finding("AAK-SECRET-005", rel_path, by_name))
            continue
        if b"PRIVATE KEY" not in data:
            if suffix in PEM_KEY_EXTENSIONS and b"-----BEGIN " not in data:
                findings.append(_make_finding("AAK-SECRET-005", rel_path, by_name))
            continue
        text = data.decode("utf-8", errors="ignore")
        named = suffix in PEM_KEY_EXTENSIONS or suffix in CERTIFICATE_EXTENSIONS
        offsets = _private_key_offsets(text, written_out=not named)
        if not offsets and suffix in PEM_KEY_EXTENSIONS and not _PEM_HEADER.search(text):
            findings.append(_make_finding("AAK-SECRET-005", rel_path, by_name))
            continue
        lines = LineIndex(text)
        for offset in offsets:
            findings.append(_make_finding(
                "AAK-SECRET-005", rel_path,
                "File contains PEM private key header",
                lines.at(offset),
            ))
    return findings


# Env files a project is meant to commit: a template that lists the variables, with no
# values, for each developer to copy (`.env.example`, `.env.sample`, `.env.template`
# and Symfony's `.env.dist`).
_ENV_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")


# A `.gitignore` is read up to this many bytes. A matcher is either the literal name a
# pattern spells or a compiled regex for a glob.
_GITIGNORE_MAX_BYTES = 1_000_000
_GLOB_CHARS = frozenset("*?[\\")


def _trim_trailing_spaces(line: str) -> str:
    """``line`` without its trailing spaces, except one escaped with a backslash (git's
    trim_trailing_spaces): tabs and leading whitespace are part of the pattern.

    One strip, and one count of the backslashes before the run: counting them again for
    each trailing space sliced the line twice per space, so 999,990 spaces took 45 s.
    """
    stripped = line.rstrip(" ")
    if len(stripped) == len(line):
        return line
    backslashes = len(stripped) - len(stripped.rstrip("\\"))
    return stripped + " " if backslashes % 2 else stripped


# POSIX classes inside a bracket expression, as git's wildmatch reads them: ASCII only,
# and `space` is git's own four characters (sane_ctype), without C's \v and \f.
_POSIX_CLASSES = {
    "alnum": "a-zA-Z0-9", "alpha": "a-zA-Z", "blank": " \\t", "cntrl": "\\x00-\\x1f\\x7f",
    "digit": "0-9", "graph": "!-~", "lower": "a-z", "print": " -~", "punct": "!-/:-@\\[-`{-~",
    "space": " \\t\\n\\r", "upper": "A-Z", "xdigit": "0-9A-Fa-f",
}


def _bracket(glob: str, at: int) -> tuple[str, int] | None:
    """The bracket expression opening at ``glob[at]`` as a regex class, and the index after
    it, read as git's wildmatch reads one; None when the pattern can never match.

    `!` or `^` first negates it; the first member, even `]`, is literal; `a-z` is a range
    (a reversed one matches nothing more); `[:alpha:]` and the other POSIX names are
    classes, and an unknown name, like a bracket that never closes, means the whole
    pattern matches nothing. A backslash makes the next character literal.

    Like git, a `[:` looks ahead for the first `]`; every `[:` before that `]` shares it,
    so it is looked for once: looking again for each one, `[` with 499,990 `[:` in it
    took 7.7 s.
    """
    i = at + 1
    negated = glob[i : i + 1] in ("!", "^")
    i += negated
    members: list[str] = []
    previous: str | None = None
    first = True
    close = -1
    while True:
        if i >= len(glob):
            return None
        ch = glob[i]
        if ch == "]" and not first:
            break
        first = False
        if ch == "\\":
            i += 1
            if i >= len(glob):
                return None
            ch = glob[i]
        elif ch == "-" and previous is not None and i + 1 < len(glob) and glob[i + 1] != "]":
            high = glob[i + 1]
            i += 2
            if high == "\\":
                if i >= len(glob):
                    return None
                high = glob[i]
                i += 1
            if previous <= high:
                members.append(re.escape(previous) + "-" + re.escape(high))
            previous = None
            continue
        elif ch == "[" and glob[i + 1 : i + 2] == ":":
            if close <= i:
                close = glob.find("]", i + 2)
            if close < 0:
                return None
            if close - 1 > i + 1 and glob[close - 1] == ":":
                name = glob[i + 2 : close - 1]
                if name not in _POSIX_CLASSES:
                    return None
                members.append(_POSIX_CLASSES[name])
                previous = None
                i = close + 1
                continue
            # No `:]`: the `[` is an ordinary member.
        members.append(re.escape(ch))
        previous = ch
        i += 1
    return ("[^" if negated else "[") + "".join(members) + "]" if members else ("." if negated else "(?!)"), i + 1


def _glob_segments(glob: str) -> list[tuple[re.Pattern[str], int]] | None:
    """A gitignore glob for a root name cut at its `*` runs into star-free segments, each
    compiled to a fixed-length regex with its width; None when it can never match one.

    A segment holds only literal characters, `?` and classes, each one character wide, so
    no regex here has a quantifier to backtrack through. A glob translated whole, with
    each `*` as `.*`, took 3.9 s for `*a*a*a*a*a*a*a*b` against a 65-character name and
    over 300 s with one more `a*`. A `/` outside a class, escaped or not, puts the pattern
    below the root; inside one (`.env[!/]*`) git still reads the pattern against a root
    name, where the class never meets a `/`.
    """
    segments: list[list[str]] = [[]]
    i = 0
    while i < len(glob):
        ch = glob[i]
        if ch == "*":
            while i < len(glob) and glob[i] == "*":
                i += 1
            segments.append([])
            continue
        if ch == "/":
            return None
        if ch == "\\":
            if i + 1 >= len(glob):
                return None  # a trailing backslash matches nothing, as in git
            if glob[i + 1] == "/":
                return None
            segments[-1].append(re.escape(glob[i + 1]))
            i += 2
        elif ch == "?":
            segments[-1].append(".")
            i += 1
        elif ch == "[":
            bracket = _bracket(glob, i)
            if bracket is None:
                return None
            segments[-1].append(bracket[0])
            i = bracket[1]
        else:
            segments[-1].append(re.escape(ch))
            i += 1
    try:
        return [(re.compile("".join(segment), re.DOTALL), len(segment)) for segment in segments]
    except re.error:
        return None


def _glob_matches(segments: list[tuple[re.Pattern[str], int]], name: str) -> bool:
    """Whether ``name`` matches a glob cut into ``segments`` (`_glob_segments`).

    The first segment is matched at the start and the last at the end; each one between
    is placed at its leftmost match after the one before. Every segment is a fixed width
    and a `*` takes any run, so the leftmost place never rules out a match a later one
    would allow, and the whole test is one pass of C-level searches.
    """
    if len(segments) == 1:
        return segments[0][0].fullmatch(name) is not None
    first = segments[0][0].match(name)
    if first is None:
        return False
    pos = first.end()
    for segment, _width in segments[1:-1]:
        found = segment.search(name, pos)
        if found is None:
            return False
        pos = found.end()
    last, width = segments[-1]
    return len(name) - width >= pos and last.fullmatch(name, len(name) - width) is not None


def _byte_chars(text: str) -> str:
    """``text`` with each of its UTF-8 bytes as one character. git's wildmatch matches
    bytes, so `?` or a class takes one byte: `.env.?` does not match `.env.` and an
    e-acute, which is two bytes, and matched on code points it did. Undecodable bytes
    come back through ``surrogateescape``, as the reader and the file system give them."""
    return text.encode("utf-8", "surrogateescape").decode("latin-1")


def _gitignore_rules(text: str) -> list[tuple[bool, str | list[tuple[re.Pattern[str], int]]]]:
    """The patterns of a root `.gitignore` that can match a root env file, each compiled
    once, in order: ``(negated, matcher)``, over bytes (`_byte_chars`).

    Read as git reads them (gitignore(5), and `git check-ignore` in the tests): the
    caller drops a UTF-8 BOM; a line loses a trailing `\\r` and its trailing spaces
    unless one is escaped, and keeps its leading whitespace and tabs; `#` opens a comment
    and `!` a negation unless a backslash escapes them; a trailing `/` matches
    directories only; a leading `/` and leading `**/` segments still match the root,
    while any other `/` outside a class puts the pattern below it. Only a pattern that
    can match a name starting with `.` is kept, so a file of unrelated patterns costs one
    pass and no compile. A run of leading `**/` is cut in one slice: cut one at a time,
    each copied the rest of the line, and 333,320 of them took 5.2 s.
    """
    rules: list[tuple[bool, str | list[tuple[re.Pattern[str], int]]]] = []
    for raw in _byte_chars(text).split("\n"):
        line = _trim_trailing_spaces(raw[:-1] if raw.endswith("\r") else raw)
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:]
        if not line or line.endswith("/"):
            continue
        start = 1 if line.startswith("/") else 0
        while line.startswith("**/", start):
            start += 3
        line = line[start:]
        if not line or line[0] not in ".*?[\\":
            continue
        if not _GLOB_CHARS & set(line):
            if "/" not in line:
                rules.append((negated, line))
            continue
        segments = _glob_segments(line)
        if segments is not None:
            rules.append((negated, segments))
    return rules


def _gitignore_ignores(
    rules: list[tuple[bool, str | list[tuple[re.Pattern[str], int]]]], name: str
) -> bool:
    """Whether the rules of a root `.gitignore` (`_gitignore_rules`) ignore the root file
    ``name``: the last rule that matches decides, so `!` takes a file back out."""
    name = _byte_chars(name)
    ignored = False
    for negated, matcher in rules:
        if matcher == name if isinstance(matcher, str) else _glob_matches(matcher, name):
            ignored = not negated
    return ignored


def _read_gitignore(project_root: Path) -> str | None:
    """The root `.gitignore` up to the last line that ends within its first
    ``_GITIGNORE_MAX_BYTES``, or None if absent or unreadable. Read as UTF-8 without a
    BOM, as git skips one, with undecodable bytes kept (``surrogateescape``).

    A line the limit cuts in two is dropped: read as its head it is another pattern, and
    `.env.local` cut to `.env` ignored `.env`, or `!.env.example` cut to `!.env` took it
    back after `.env*`.
    """
    gitignore = project_root / ".gitignore"
    if not gitignore.is_file():
        return None
    try:
        with gitignore.open("rb") as handle:
            data = handle.read(_GITIGNORE_MAX_BYTES + 1)
    except OSError:
        return None
    return gitignore_text(data)


def gitignore_text(data: bytes) -> str:
    """A `.gitignore`'s bytes as `_read_gitignore` reads them, for `aak fix --dry-run`,
    which reads the file as a fix earlier in the run would have left it."""
    if len(data) > _GITIGNORE_MAX_BYTES:
        data = data[: data.rfind(b"\n", 0, _GITIGNORE_MAX_BYTES) + 1]
    return data.decode("utf-8-sig", errors="surrogateescape")


def _root_env_files(project_root: Path) -> list[Path]:
    """The root's `.env` and `.env.*` files, the committed templates left out."""
    return [
        path for path in sorted(list(project_root.glob(".env")) + list(project_root.glob(".env.*")))
        if path.is_file() and not path.name.lower().endswith(_ENV_TEMPLATE_SUFFIXES)
    ]


def _check_env_gitignore(project_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    env_files = _root_env_files(project_root)
    if not env_files:
        return findings

    if not (project_root / ".gitignore").is_file():
        for env_file in env_files:
            rel_path = relative_posix(env_file, project_root)
            findings.append(_make_finding(
                "AAK-SECRET-006", rel_path,
                f"{env_file.name} exists but no .gitignore found",
            ))
        return findings

    text = _read_gitignore(project_root)
    if text is None:
        return findings
    rules = _gitignore_rules(text)

    for env_file in env_files:
        if _gitignore_ignores(rules, env_file.name):
            continue
        rel_path = relative_posix(env_file, project_root)
        findings.append(_make_finding(
            "AAK-SECRET-006", rel_path,
            f"{env_file.name} exists but .gitignore does not ignore it",
        ))

    return findings


# AAK-SECRET-011: Claude Code's per-user settings file, which its "don't ask again"
# rules write commands into, secrets included.
_SETTINGS_LOCAL = (".claude", "settings.local.json")


def _glob_head_and_tail(glob: str) -> tuple[str, str | None]:
    """The literal text a glob's matches must start with, and the text after its last `*`
    when that is literal (else None): two string tests that reject most patterns without
    compiling them."""
    first = min((i for i, ch in enumerate(glob) if ch in _GLOB_CHARS), default=len(glob))
    star = glob.rfind("*")
    tail = glob[star + 1:] if star >= 0 and not _GLOB_CHARS & set(glob[star + 1:]) else None
    return glob[:first], tail


@functools.lru_cache(maxsize=256)
def _component_segments(glob: str) -> tuple[tuple[re.Pattern[str], int], ...] | None:
    segments = _glob_segments(glob)
    return None if segments is None else tuple(segments)


def _component_matches(glob: str, name: str) -> bool:
    """Whether a gitignore glob with no `/` matches one path component, as git's
    wildmatch does (`_glob_segments`, `_glob_matches`)."""
    if not _GLOB_CHARS & set(glob):
        return glob == name
    head, tail = _glob_head_and_tail(glob)
    if not name.startswith(head) or (tail is not None and not name.endswith(tail)):
        return False
    segments = _component_segments(glob)
    return segments is not None and _glob_matches(list(segments), name)


def _components_match(globs: list[str], names: list[str]) -> bool:
    """Whether an anchored pattern's `/`-separated globs match the whole path `names`. A
    `**` takes any number of components, one or more when it ends the pattern (git:
    `a/**` matches what is inside `a`, not `a` itself)."""
    if sum(1 for g in globs if g != "**") > len(names):
        return False
    reach = {0}
    last = len(globs) - 1
    for i, glob in enumerate(globs):
        if glob == "**":
            low = 1 if i == last else 0
            reach = {k for j in reach for k in range(j + low, len(names) + 1)}
        else:
            reach = {j + 1 for j in reach if j < len(names) and _component_matches(glob, names[j])}
        if not reach:
            return False
    return len(names) in reach


def _gitignore_path_states(text: str, parts: tuple[str, ...]) -> list[bool | None]:
    """What one `.gitignore` says about each leading part of a path below its folder: for
    `(".claude", "settings.local.json")`, the folder and then the file. Each state is the
    last matching pattern's verdict (True: ignored), or None when no pattern matches.

    Patterns are read as `_gitignore_rules` reads them (comments, `!`, escapes, trailing
    spaces), and placed as git places them: a pattern with no `/` but a trailing one
    matches a name at any depth, a trailing `/` matches folders only, and any other `/`
    anchors the pattern to the `.gitignore`'s folder, with `**` for any number of folders.
    """
    names = [_byte_chars(part) for part in parts]
    states: list[bool | None] = [None] * len(names)
    for raw in _byte_chars(text).split("\n"):
        line = _trim_trailing_spaces(raw[:-1] if raw.endswith("\r") else raw)
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:]
        folder_only = line.endswith("/")
        if folder_only:
            line = line[:-1]
        if not line:
            continue
        anchored = "/" in line
        globs = (line[1:] if line.startswith("/") else line).split("/")
        for depth in range(1, len(names) + 1):
            if folder_only and depth == len(names):
                continue
            if anchored:
                hit = _components_match(globs, names[:depth])
            else:
                hit = _component_matches(line, names[depth - 1])
            if hit:
                states[depth - 1] = not negated
    return states


def _settings_local_ignored(root_text: str | None, folder_text: str | None) -> bool:
    """Whether git ignores `.claude/settings.local.json` by the root `.gitignore` and the
    one in `.claude/`. A file inside an ignored folder stays ignored whatever a later `!`
    says, as git cannot re-include it; otherwise the deepest `.gitignore` that matches the
    file decides."""
    folder, file = _gitignore_path_states(root_text, _SETTINGS_LOCAL) if root_text is not None else [None, None]
    if folder:
        return True
    if folder_text is not None:
        (inner,) = _gitignore_path_states(folder_text, _SETTINGS_LOCAL[1:])
        if inner is not None:
            file = inner
    return bool(file)


def _check_settings_local_gitignore(project_root: Path) -> list[Finding]:
    """AAK-SECRET-011: `.claude/settings.local.json` exists at the root and neither the
    root `.gitignore` nor `.claude/.gitignore` ignores it."""
    settings = project_root.joinpath(*_SETTINGS_LOCAL)
    if not settings.is_file():
        return []
    rel_path = relative_posix(settings, project_root)
    root_has, folder_has = (project_root / ".gitignore").is_file(), (project_root / ".claude" / ".gitignore").is_file()
    if not root_has and not folder_has:
        return [_make_finding("AAK-SECRET-011", rel_path, f"{rel_path} exists but no .gitignore found")]
    if _settings_local_ignored(_read_gitignore(project_root), _read_gitignore(project_root / ".claude")):
        return []
    return [_make_finding("AAK-SECRET-011", rel_path, f"{rel_path} exists but .gitignore does not ignore it")]


def scan(project_root: Path, ignore_paths: list[str] | None = None) -> tuple[list[Finding], set[str]]:
    findings: list[Finding] = []
    scanned_files: set[str] = set()
    ignore_set = set(ignore_paths or [])

    # Scan files for secret patterns
    for path in project_root.rglob("*"):
        if in_skip_dir(path, project_root):
            continue
        if not path.is_file():
            continue
        rel = relative_posix(path, project_root)
        if any(rel.startswith(ip) for ip in ignore_set):
            continue
        if _should_scan_file(path):
            scanned_files.add(rel)
            findings.extend(_scan_file_for_secrets(path, project_root))

    # Check for private key files
    findings.extend(_check_private_key_files(project_root))

    # Check .env + .gitignore
    gitignore = project_root / ".gitignore"
    if gitignore.is_file():
        scanned_files.add(".gitignore")
    findings.extend(_check_env_gitignore(project_root))
    findings.extend(_check_settings_local_gitignore(project_root))

    return findings, scanned_files
