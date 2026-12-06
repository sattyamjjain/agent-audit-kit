"""The JSON Schemas of the MCP server's tools, and the validator their arguments go through.

Every schema is a dict literal in JSON Schema 2020-12 (MCP's default dialect, so
no `$schema` key). Inputs are closed (`additionalProperties: false`) and use only
what `validate` reads: `type` (a name or a list of names), `enum`, `const`,
`required`, `properties`, `additionalProperties: false`, `minimum`, `maximum`,
`maxLength`, `pattern` and `items`. Outputs are the shape each handler returns,
checked against a real validator in the tests (`jsonschema`, a dev dependency),
never at run time.

Descriptions here are read by a model as part of the tool, and by AAK's own
tool-poisoning rules in `tests/test_mcp_server_dogfood.py`: no path-like text,
no URL, nothing that reads as an instruction to the model.
"""

from __future__ import annotations

import re
from typing import Any

__all__ = [
    "SEVERITIES",
    "validate",
]

SEVERITIES = ["critical", "high", "medium", "low", "info"]

# ---- Inputs -----------------------------------------------------------------------------

_SEVERITY_IN = {
    "type": "string", "enum": SEVERITIES, "default": "medium",
    "description": "The lowest severity listed; findings below it are only counted.",
}
_MAX_FINDINGS_IN = {
    "type": "integer", "minimum": 1, "maximum": 200, "default": 25,
    "description": "The most findings listed; the rest are counted in omitted.",
}

SCAN_PROJECT_IN: dict[str, Any] = {
    "type": "object",
    "properties": {
        "path": {
            "type": "string", "default": ".", "maxLength": 4096,
            "description": "The directory to scan, relative to the project root. Default: the root.",
        },
        "severity": _SEVERITY_IN,
        "max_findings": _MAX_FINDINGS_IN,
        "include_user_config": {
            "type": "boolean", "default": False,
            "description": "Also read the agent configs in the user's home directory. Needs the server "
                           "started with that permission.",
        },
    },
    "additionalProperties": False,
}

CHECK_CONFIG_IN: dict[str, Any] = {
    "type": "object",
    "properties": {
        "path": {
            "type": "string", "maxLength": 4096,
            "description": "The file, relative to the project root. It need not exist when content is given.",
        },
        "content": {
            "type": "string", "maxLength": 1_048_576,
            "description": "The proposed content, checked as that file would hold it. At most 1 MiB.",
        },
        "severity": _SEVERITY_IN,
        "max_findings": _MAX_FINDINGS_IN,
    },
    "required": ["path"],
    "additionalProperties": False,
}

VET_INSTALL_IN: dict[str, Any] = {
    "type": "object",
    "properties": {
        "command": {
            "type": "string", "maxLength": 4096,
            "description": "A launch or install command line, such as npx -y name@1.2.3. It is read, never run.",
        },
        "package": {
            "type": "string", "maxLength": 512,
            "description": "One package: npm:name@1.2.3 or pypi:name==1.2.3.",
        },
        "path": {
            "type": "string", "maxLength": 4096,
            "description": "A downloaded skill, plugin or server directory inside the project root.",
        },
    },
    "additionalProperties": False,
}

EXPLAIN_RULE_IN: dict[str, Any] = {
    "type": "object",
    "properties": {
        "rule_id": {
            "type": "string", "pattern": "^AAK-[A-Z0-9-]+$", "maxLength": 120,
            "description": "The rule id, such as AAK-MCP-001.",
        },
    },
    "required": ["rule_id"],
    "additionalProperties": False,
}

LIST_RULES_IN: dict[str, Any] = {
    "type": "object",
    "properties": {
        "category": {"type": "string", "enum": [], "description": "Only rules in this category."},
        "severity": {"type": "string", "enum": SEVERITIES, "description": "Only rules of this severity."},
        "query": {
            "type": "string", "maxLength": 100,
            "description": "Only rules whose id, title or description holds this text, in any case.",
        },
        "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50,
                  "description": "The most rules returned."},
        "offset": {"type": "integer", "minimum": 0, "default": 0,
                   "description": "How many matching rules to skip, for the next page."},
    },
    "additionalProperties": False,
}

SUGGEST_FIX_IN: dict[str, Any] = {
    "type": "object",
    "properties": {
        "path": {
            "type": "string", "maxLength": 4096,
            "description": "One file, relative to the project root. Default: the whole project.",
        },
        "rule_id": {
            "type": "string", "pattern": "^AAK-[A-Z0-9-]+$", "maxLength": 120,
            "description": "Only this rule's findings.",
        },
    },
    "additionalProperties": False,
}

NO_ARGS_IN: dict[str, Any] = {"type": "object", "properties": {}, "additionalProperties": False}

APPLY_FIX_IN: dict[str, Any] = {
    "type": "object",
    "properties": {
        "path": {"type": "string", "maxLength": 4096, "description": "The file, relative to the project root."},
        "rule_id": {
            "type": "string", "pattern": "^AAK-[A-Z0-9-]+$", "maxLength": 120,
            "description": "The rule whose automatic fix is applied.",
        },
    },
    "required": ["path", "rule_id"],
    "additionalProperties": False,
}


def _set_categories() -> None:
    from agent_audit_kit.models import Category

    LIST_RULES_IN["properties"]["category"]["enum"] = [c.value for c in Category]


_set_categories()

# ---- Outputs ----------------------------------------------------------------------------

_STR = {"type": "string"}
_INT = {"type": "integer"}
_BOOL = {"type": "boolean"}
_STRS = {"type": "array", "items": _STR}
_FEED = {"type": "object", "additionalProperties": _STR}

_COMPACT_FINDING = {
    "type": "object",
    "properties": {
        "ruleId": _STR,
        "severity": {"type": "string", "enum": SEVERITIES},
        "file": _STR,
        "line": {"type": ["integer", "null"]},
        "title": _STR,
        "evidence": _STR,
        "fix": _STR,
        "docs": {"type": ["string", "null"]},
    },
    "required": ["ruleId", "severity", "file", "line", "title", "evidence", "fix", "docs"],
}

_COMPACT_PROPERTIES: dict[str, Any] = {
    "schemaVersion": {"type": "string", "const": "compact-v1"},
    "version": _STR,
    "complete": _BOOL,
    "counts": {
        "type": "object",
        "properties": {s: _INT for s in SEVERITIES},
        "required": list(SEVERITIES),
    },
    "shown": _INT,
    "omitted": _INT,
    "findings": {"type": "array", "items": _COMPACT_FINDING},
    "byRule": {
        "type": "array",
        "items": {"type": "object", "properties": {"ruleId": _STR, "count": _INT}, "required": ["ruleId", "count"]},
    },
    "feeds": {
        "type": "object",
        "additionalProperties": {"type": "object", "properties": {"ageDays": _STR, "stale": _STR}},
    },
    "notes": _STRS,
}
_COMPACT_REQUIRED = ["schemaVersion", "version", "complete", "counts", "shown", "omitted", "findings", "byRule",
                     "feeds", "notes"]

SCAN_PROJECT_OUT: dict[str, Any] = {
    "type": "object",
    "properties": {**_COMPACT_PROPERTIES, "root": _STR},
    "required": [*_COMPACT_REQUIRED, "root"],
}

CHECK_CONFIG_OUT: dict[str, Any] = {
    "type": "object",
    "properties": {
        **_COMPACT_PROPERTIES,
        "file": _STR,
        "kind": _STR,
        "checked": _BOOL,
        "reason": _STR,
        "contextFiles": _STRS,
        "crossFileRulesNotRun": _STRS,
    },
    "required": [*_COMPACT_REQUIRED, "file", "kind", "checked", "reason", "contextFiles", "crossFileRulesNotRun"],
}

VET_INSTALL_OUT: dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["block", "warn", "ok"]},
        "reasons": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "ruleId": _STR,
                    "severity": {"type": "string", "enum": SEVERITIES},
                    "package": _STR,
                    "ecosystem": _STR,
                    "version": _STR,
                    "title": _STR,
                    "detail": _STR,
                    "file": _STR,
                    "line": {"type": ["integer", "null"]},
                },
                "required": ["ruleId", "severity", "package", "ecosystem", "version", "detail"],
            },
        },
        "feeds": {"type": "object", "additionalProperties": _FEED},
        "notes": _STRS,
        "complete": _BOOL,
        "omitted": _INT,
    },
    "required": ["verdict", "reasons", "feeds", "notes"],
}

_REFS = {"type": "array", "items": _STR}

EXPLAIN_RULE_OUT: dict[str, Any] = {
    "type": "object",
    "properties": {
        "ruleId": _STR,
        "title": _STR,
        "severity": {"type": "string", "enum": SEVERITIES},
        "category": _STR,
        "description": _STR,
        "remediation": _STR,
        "limitations": _STR,
        "autoFixable": _BOOL,
        "references": {
            "type": "object",
            "properties": {k: _REFS for k in ("cve", "owaspMcp", "owaspAgentic", "owaspAst", "adversa", "incidents",
                                               "aicm")},
        },
        "docs": _STR,
        "retired": {
            "type": "object",
            "properties": {"lastRelease": _STR, "reason": _STR, "replacement": _STR},
            "required": ["lastRelease", "reason", "replacement"],
        },
    },
    "required": ["ruleId", "title", "docs"],
}

LIST_RULES_OUT: dict[str, Any] = {
    "type": "object",
    "properties": {
        "total": _INT,
        "offset": _INT,
        "rules": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"ruleId": _STR, "title": _STR, "severity": {"type": "string", "enum": SEVERITIES},
                               "category": _STR},
                "required": ["ruleId", "title", "severity", "category"],
            },
        },
    },
    "required": ["total", "offset", "rules"],
}

SUGGEST_FIX_OUT: dict[str, Any] = {
    "type": "object",
    "properties": {
        "fixes": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"ruleId": _STR, "file": _STR, "description": _STR,
                               "safety": {"type": "string", "enum": ["safe", "unsafe"]}, "diff": _STR},
                "required": ["ruleId", "file", "description", "safety", "diff"],
            },
        },
        "manual": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"ruleId": _STR, "file": _STR, "line": {"type": ["integer", "null"]},
                               "remediation": _STR},
                "required": ["ruleId", "file", "line", "remediation"],
            },
        },
        "omitted": _INT,
    },
    "required": ["fixes", "manual"],
}

PIN_VERIFY_OUT: dict[str, Any] = {
    "type": "object",
    "properties": {
        "pinFile": {"type": "string", "enum": ["present", "missing", "unreadable"]},
        "changes": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "ruleId": _STR,
                    "kind": {"type": "string", "enum": ["tool", "server"]},
                    "name": _STR,
                    "change": {"type": "string", "enum": ["changed", "added", "removed"]},
                },
                "required": ["ruleId", "kind", "name", "change"],
            },
        },
        "ok": _BOOL,
        "reason": _STR,
    },
    "required": ["pinFile", "changes", "ok"],
}

FEED_STATUS_OUT: dict[str, Any] = {
    "type": "object",
    "properties": {
        "feeds": {
            "type": "object",
            "properties": {k: _FEED for k in ("maliciousReleases", "knownVulnerabilities", "runtimeAdvisories")},
            "required": ["maliciousReleases", "knownVulnerabilities", "runtimeAdvisories"],
        },
        "maxAgeDays": _INT,
        "refresh": _STR,
    },
    "required": ["feeds", "maxAgeDays", "refresh"],
}

APPLY_FIX_OUT: dict[str, Any] = {
    "type": "object",
    "properties": {
        "applied": {
            "type": "array",
            "items": {"type": "object", "properties": {"ruleId": _STR, "file": _STR, "diff": _STR},
                      "required": ["ruleId", "file", "diff"]},
        },
        "refused": {
            "type": "array",
            "items": {"type": "object", "properties": {"file": _STR, "reason": _STR}, "required": ["file", "reason"]},
        },
    },
    "required": ["applied", "refused"],
}

PIN_WRITE_OUT: dict[str, Any] = {
    "type": "object",
    "properties": {"tools": _INT, "servers": _INT},
    "required": ["tools", "servers"],
}

# ---- The validator ----------------------------------------------------------------------

_TYPES: dict[str, tuple[type, ...]] = {
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "object": (dict,),
    "array": (list,),
    "null": (type(None),),
}


def _is(value: Any, name: str) -> bool:
    if name in ("integer", "number") and isinstance(value, bool):
        return False
    return isinstance(value, _TYPES[name])


def validate(value: Any, schema: dict[str, Any], where: str = "arguments") -> list[str]:
    """What is wrong with `value` under `schema`, one sentence each; empty when it is valid.

    Reads the keywords the input schemas above use and no others, so a schema that
    needs another keyword must add it here first.
    """
    problems: list[str] = []
    expected = schema.get("type")
    if expected is not None:
        names = expected if isinstance(expected, list) else [expected]
        if not any(_is(value, n) for n in names):
            return [f"{where} must be {' or '.join(names)}"]
    if "const" in schema and value != schema["const"]:
        problems.append(f"{where} must be {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        problems.append(f"{where} must be one of {', '.join(map(str, schema['enum']))}")
    if isinstance(value, str):
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            problems.append(f"{where} is longer than {schema['maxLength']:,} characters")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            problems.append(f"{where} does not match {schema['pattern']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            problems.append(f"{where} must be at least {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            problems.append(f"{where} must be at most {schema['maximum']}")
    if isinstance(value, list) and "items" in schema:
        for i, item in enumerate(value):
            problems.extend(validate(item, schema["items"], f"{where}[{i}]"))
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        for key in schema.get("required", []):
            if key not in value:
                problems.append(f"{where}.{key} is required")
        if schema.get("additionalProperties") is False:
            extra = sorted(k for k in value if k not in properties)
            if extra:
                problems.append(f"{where} has no property {', '.join(map(str, extra))}")
        for key, sub in properties.items():
            if key in value:
                problems.extend(validate(value[key], sub, f"{where}.{key}"))
    return problems
