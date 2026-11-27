"""Minimal JSON-Schema validator -- standard library only.

Supports the subset of draft-07 the hso schemas use: type, required, properties,
additionalProperties (bool), items, enum, const, pattern, minimum, minItems.
Returns a list of human-readable error strings; empty list means valid.

ponytail: deliberately a subset, not a full draft-07 engine. Upgrade only if a
schema needs a keyword not listed above.
"""
from __future__ import annotations

import re

_TYPE_MAP = {
    "object": dict,
    "array": list,
    "string": str,
    "integer": int,
    "number": (int, float),
    "boolean": bool,
    "null": type(None),
}


def _type_ok(value, type_name):
    # bool is a subclass of int in Python; keep them distinct for schema purposes.
    if type_name in ("integer", "number") and isinstance(value, bool):
        return False
    if type_name == "boolean":
        return isinstance(value, bool)
    py = _TYPE_MAP.get(type_name)
    if py is None:
        return True  # unknown type keyword -> don't fail
    return isinstance(value, py)


def _check(value, schema, path, errors):
    # type
    t = schema.get("type")
    if t is not None:
        types = t if isinstance(t, list) else [t]
        if not any(_type_ok(value, tn) for tn in types):
            errors.append("%s: expected type %s, got %s" % (path, "/".join(types), type(value).__name__))
            return  # further checks assume the type held

    if "const" in schema and value != schema["const"]:
        errors.append("%s: must equal %r" % (path, schema["const"]))

    if "enum" in schema and value not in schema["enum"]:
        errors.append("%s: %r not in %r" % (path, value, schema["enum"]))

    if isinstance(value, str):
        pat = schema.get("pattern")
        if pat is not None and re.search(pat, value) is None:
            errors.append("%s: %r does not match /%s/" % (path, value, pat))

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        mn = schema.get("minimum")
        if mn is not None and value < mn:
            errors.append("%s: %r < minimum %r" % (path, value, mn))

    if isinstance(value, dict):
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in value:
                errors.append("%s: missing required field %r" % (path, req))
        add = schema.get("additionalProperties", True)
        for k, v in value.items():
            if k in props:
                _check(v, props[k], "%s.%s" % (path, k), errors)
            elif add is False:
                errors.append("%s: unexpected field %r" % (path, k))

    if isinstance(value, list):
        mi = schema.get("minItems")
        if mi is not None and len(value) < mi:
            errors.append("%s: has %d items, minItems %d" % (path, len(value), mi))
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for i, item in enumerate(value):
                _check(item, item_schema, "%s[%d]" % (path, i), errors)


def validate(instance, schema):
    """Return a list of error strings; empty means the instance is valid."""
    errors = []
    _check(instance, schema, "$", errors)
    return errors


def demo():
    schema = {
        "type": "object",
        "required": ["id", "slot"],
        "properties": {
            "id": {"type": "string"},
            "slot": {"type": "string", "enum": ["cve", "wildcard"]},
            "round": {"type": "integer", "minimum": 1},
        },
    }
    assert validate({"id": "x", "slot": "cve", "round": 2}, schema) == []
    assert validate({"id": "x", "slot": "bad"}, schema)  # bad enum
    assert validate({"slot": "cve"}, schema)  # missing id
    assert validate({"id": 3, "slot": "cve"}, schema)  # wrong type
    assert validate({"id": "x", "slot": "cve", "round": 0}, schema)  # minimum
    assert validate({"id": "x", "slot": "cve", "round": True}, schema)  # bool is not int
    print("jsonschema.demo OK")


if __name__ == "__main__":
    demo()
