"""Resolves a schema's $refs with jsonref's default loader."""

import jsonref


def flatten(schema: dict) -> dict:
    return jsonref.replace_refs(schema)
