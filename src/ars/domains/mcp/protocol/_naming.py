"""Shared naming rules for MCP extension keys from frozen core/schema.ts."""

from __future__ import annotations

import re

_LABEL = r"[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_EXTENSION_KEY = re.compile(rf"(?:{_LABEL}\.)+{_LABEL}/{_NAME}\Z")
_RESERVED_SECOND_LABELS = frozenset({"mcp", "modelcontextprotocol"})


def is_extension_key(key: object) -> bool:
    """Return whether an identifier follows MetaObject's mandatory-prefix rules."""

    return isinstance(key, str) and _EXTENSION_KEY.fullmatch(key) is not None


def is_free_form_extension_key(key: object) -> bool:
    """Require a named extension outside namespaces reserved for MCP."""

    if not is_extension_key(key):
        return False
    assert isinstance(key, str)
    second_label = key.split("/", 1)[0].split(".")[1]
    return second_label not in _RESERVED_SECOND_LABELS
