"""有界、无活动 YAML 构造的 Skill frontmatter 规范化。"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import NoReturn

from .artifact_errors import InvalidRequest

MAX_FRONTMATTER_BYTES = 4096
MAX_FRONTMATTER_FIELDS = 64
MAX_FRONTMATTER_VALUE_CHARS = 1024
_ACTIVE_YAML = frozenset("&*!|>#@%`,]}")
_YAML_KEY_FORBIDDEN = frozenset(":\"'#[]{}&*!|>%@`,")
_IMPLICIT = frozenset(
    ("~", "null", "true", "false", "yes", "no", "on", "off", ".nan", ".inf")
    + ("+.nan", "-.nan", "+.inf", "-.inf")
)
_AMBIGUOUS = re.compile(
    r"[-+]?(?:\d[\d_]*(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?"
    r"|\d{4}-\d{2}-\d{2}(?:[Tt ].*)?"
    r"|[-+]?0[xX][0-9a-fA-F_]+|[-+]?0[oO][0-7_]+|[-+]?0[bB][01_]+"
    r"|[-+]?\d[\d_]*(?::[0-5]?\d)+(?:\.\d*)?"
)
_MIN_QUOTED = 2


def _reject(reason: str, *, limit: int | None = None, actual: int | None = None) -> NoReturn:
    details: dict[str, object] = {"field": "frontmatter", "reason": reason}
    if limit is not None:
        details["limit"] = limit
    if actual is not None:
        details["actual"] = actual
    raise InvalidRequest(details=details)


def _encoded(value: str) -> bytes:
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        _reject("frontmatter_invalid_unicode")


def _safe_text(value: str) -> str:
    _encoded(value)
    if not value.isprintable():
        _reject("frontmatter_invalid_character")
    return value


def _decode(source: str | bytes) -> str:
    if isinstance(source, bytes):
        try:
            text = source.decode("utf-8")
        except UnicodeDecodeError:
            _reject("frontmatter_invalid_utf8")
    else:
        text = source
    _encoded(text)
    return text


def _extract(text: str) -> tuple[str, str]:
    if not text.startswith("---"):
        if text.startswith((" ", "\t")):
            _reject("malformed_frontmatter")
        _reject("frontmatter_missing")
    if not text.startswith("---\n"):
        _reject("malformed_frontmatter")
    if text[4:].startswith("---"):
        closing = 4
    else:
        marker = text.find("\n---", 4)
        if marker < 0:
            _reject("frontmatter_missing")
        closing = marker + 1
    trailing = text[closing + 3 :]
    if trailing and not trailing.startswith("\n"):
        _reject("malformed_frontmatter")
    payload = text[4:closing]
    if payload.endswith("\n"):
        payload = payload[:-1]
    actual = len(payload.encode("utf-8"))
    if actual > MAX_FRONTMATTER_BYTES:
        _reject("frontmatter_too_large", limit=MAX_FRONTMATTER_BYTES, actual=actual)
    return payload, trailing[1:]


def _mapping_entry(line: str, *, top_level: bool) -> tuple[str, str]:
    colon = line.find(":")
    if colon <= 0:
        _reject("malformed_frontmatter")
    key = _field_key(line[:colon], top_level=top_level)
    tail = line[colon + 1 :]
    if tail and not tail.startswith(" "):
        _reject("malformed_frontmatter")
    return key, tail[1:] if tail else ""


def _field_key(raw_key: object, *, top_level: bool) -> str:
    if not isinstance(raw_key, str) or not raw_key or raw_key != raw_key.strip():
        _reject("malformed_frontmatter")
    key = _safe_text(unicodedata.normalize("NFC", raw_key))
    if top_level and key.startswith("---"):
        _reject("malformed_frontmatter")
    if _ambiguous(key):
        _reject("unsupported_frontmatter_type")
    if any(char.isspace() or char in _YAML_KEY_FORBIDDEN for char in key):
        _reject("malformed_frontmatter")
    return key


def _string_value(value: object) -> str:
    if not isinstance(value, str):
        _reject("unsupported_frontmatter_type")
    _safe_text(value)
    if len(value) > MAX_FRONTMATTER_VALUE_CHARS:
        _reject(
            "frontmatter_value_too_large",
            limit=MAX_FRONTMATTER_VALUE_CHARS,
            actual=len(value),
        )
    return value


def _quoted(raw: str) -> str:
    if raw.startswith('"'):
        try:
            value = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            _reject("malformed_frontmatter")
        return value
    if len(raw) < _MIN_QUOTED or not raw.endswith("'") or "'" in raw[1:-1].replace("''", ""):
        _reject("malformed_frontmatter")
    return raw[1:-1].replace("''", "'")


def _plain(raw: str) -> str:
    if raw[0] in _ACTIVE_YAML or raw in {"-", "?"} or raw.startswith(("- ", "? ")):
        _reject("unsupported_frontmatter_syntax")
    if raw.startswith(("[", "{")):
        _reject("unsupported_frontmatter_type")
    if raw.endswith(":") or " #" in raw or ": " in raw:
        _reject("unsupported_frontmatter_syntax")
    if _ambiguous(raw):
        _reject("unsupported_frontmatter_type")
    return raw


def _ambiguous(raw: str) -> bool:
    return raw.lower() in _IMPLICIT or _AMBIGUOUS.fullmatch(raw) is not None


def _scalar(raw: str) -> str:
    if not raw or raw != raw.strip():
        _reject("malformed_frontmatter")
    value = _quoted(raw) if raw.startswith(('"', "'")) else _plain(raw)
    return _string_value(value)


class _Parser:
    def __init__(self) -> None:
        self.fields: dict[str, object] = {}
        self.metadata: dict[str, str] | None = None

    def _metadata_line(self, line: str) -> None:
        if self.metadata is None:
            _reject("malformed_frontmatter")
        key, raw_value = _mapping_entry(line[2:], top_level=False)
        if not raw_value:
            _reject("unsupported_frontmatter_syntax")
        if key in self.metadata:
            _reject("duplicate_frontmatter_key")
        self.metadata[key] = _scalar(raw_value)

    def _top_line(self, line: str) -> None:
        if line.startswith(" "):
            _reject("malformed_frontmatter")
        key, raw_value = _mapping_entry(line, top_level=True)
        if key in self.fields:
            _reject("duplicate_frontmatter_key")
        self.metadata = None
        if key == "metadata":
            if raw_value:
                _reject("unsupported_frontmatter_type")
            self.metadata = {}
            self.fields[key] = self.metadata
        else:
            if not raw_value:
                _reject("unsupported_frontmatter_type")
            self.fields[key] = _scalar(raw_value)

    def parse(self, payload: str) -> dict[str, object]:
        if not payload:
            _reject("malformed_frontmatter")
        for line in payload.split("\n"):
            if not line or line.startswith("    "):
                _reject("unsupported_frontmatter_syntax")
            if line.startswith("\t"):
                _reject("malformed_frontmatter")
            if line.startswith("  "):
                self._metadata_line(line)
            else:
                self._top_line(line)
        return self.fields


def _render(fields: Mapping[str, object], body: str) -> str:
    lines = ["---"]
    for key, value in fields.items():
        if isinstance(value, Mapping):
            lines.append(f"{key}:")
            for child_key, child_value in value.items():
                lines.append(f"  {child_key}: {json.dumps(child_value, ensure_ascii=False)}")
        else:
            lines.append(f"{key}: {json.dumps(value, ensure_ascii=False)}")
    lines.extend(("---", ""))
    return "\n".join(lines) + body


def _freeze_fields(raw_fields: object) -> MappingProxyType[str, object]:
    if not isinstance(raw_fields, Mapping) or not raw_fields:
        _reject("malformed_frontmatter")
    fields: dict[str, object] = {}
    for raw_key, raw_value in raw_fields.items():
        key = _field_key(raw_key, top_level=True)
        if key in fields:
            _reject("duplicate_frontmatter_key")
        if isinstance(raw_value, Mapping):
            if key != "metadata":
                _reject("unsupported_frontmatter_syntax")
            nested: dict[str, str] = {}
            for child_key, child_value in raw_value.items():
                child = _field_key(child_key, top_level=False)
                if child in nested:
                    _reject("duplicate_frontmatter_key")
                nested[child] = _string_value(child_value)
            fields[key] = MappingProxyType(nested)
        else:
            if key == "metadata":
                _reject("unsupported_frontmatter_type")
            fields[key] = _string_value(raw_value)
    count = len(fields) + sum(len(value) for value in fields.values() if isinstance(value, Mapping))
    if count > MAX_FRONTMATTER_FIELDS:
        _reject("frontmatter_too_many_fields", limit=MAX_FRONTMATTER_FIELDS, actual=count)
    return MappingProxyType(fields)


@dataclass(frozen=True, slots=True)
class NormalizedFrontmatter:
    fields: Mapping[str, object]
    body: str

    def __post_init__(self) -> None:
        if not isinstance(self.body, str):
            _reject("malformed_frontmatter")
        _encoded(self.body)
        fields = _freeze_fields(self.fields)
        payload = _render(fields, "").split("---\n", 1)[1].rsplit("\n---\n", 1)[0]
        actual = len(payload.encode("utf-8"))
        if actual > MAX_FRONTMATTER_BYTES:
            _reject("frontmatter_too_large", limit=MAX_FRONTMATTER_BYTES, actual=actual)
        object.__setattr__(self, "fields", fields)

    def render(self) -> str:
        return _render(self.fields, self.body)


def normalize_frontmatter(source: str | bytes) -> NormalizedFrontmatter:
    text = _decode(source)
    payload, body = _extract(text)
    raw_fields = _Parser().parse(payload)
    return NormalizedFrontmatter(raw_fields, body)


__all__ = [
    "MAX_FRONTMATTER_BYTES",
    "MAX_FRONTMATTER_FIELDS",
    "MAX_FRONTMATTER_VALUE_CHARS",
    "NormalizedFrontmatter",
    "normalize_frontmatter",
]
