"""Pure-stdlib validation for frozen MCP ClientCapabilities."""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any

from ._naming import is_extension_key

_CAPABILITY_KEYS = frozenset({"elicitation", "experimental", "extensions", "roots", "sampling"})
_SAMPLING_KEYS = frozenset({"context", "tools"})
_ELICITATION_KEYS = frozenset({"form", "url"})


class ClientCapabilitiesError(ValueError):
    """A malformed or unknown ClientCapabilities field."""


def _json_value(value: Any, field: str) -> None:
    if value is None or type(value) in {str, bool, int}:
        return
    if type(value) is float and math.isfinite(value):
        return
    if isinstance(value, list):
        for child in value:
            _json_value(child, field)
        return
    if isinstance(value, Mapping):
        for key, child in value.items():
            if type(key) is not str:
                raise ClientCapabilitiesError(f"{field} contains a non-string JSON key")
            _json_value(child, field)
        return
    raise ClientCapabilitiesError(f"{field} contains a non-JSON value")


def _json_object(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ClientCapabilitiesError(f"{field} must be an object")
    _json_value(value, field)
    return value


def _closed_object(value: Any, field: str, allowed: frozenset[str]) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ClientCapabilitiesError(f"{field} must be an object")
    unknown = [key for key in value if key not in allowed]
    if unknown:
        raise ClientCapabilitiesError(f"{field} contains unknown core field: {unknown[0]!r}")
    return value


def _settings_object(value: Any, field: str) -> None:
    _json_object(value, field)


def _validate_settings_map(value: Any, field: str) -> None:
    for name, settings in _json_object(value, field).items():
        _settings_object(settings, f"{field}[{name!r}]")


def _validate_extensions(value: Any) -> None:
    field = "clientCapabilities.extensions"
    for key, settings in _json_object(value, field).items():
        if not is_extension_key(key):
            raise ClientCapabilitiesError(f"invalid capability extension key: {key!r}")
        _settings_object(settings, f"{field}[{key!r}]")


def _validate_closed_settings(value: Any, field: str, allowed: frozenset[str]) -> None:
    for key, settings in _closed_object(value, field, allowed).items():
        _settings_object(settings, f"{field}[{key!r}]")


def validate_client_capabilities(value: Any) -> Mapping[str, Any]:
    """Validate a closed capability object while preserving valid extensions as raw JSON."""
    if not isinstance(value, Mapping):
        raise ClientCapabilitiesError("clientCapabilities must be an object")
    unknown = [key for key in value if key not in _CAPABILITY_KEYS]
    if unknown:
        raise ClientCapabilitiesError(
            f"clientCapabilities contains unknown core field: {unknown[0]!r}"
        )
    if "experimental" in value:
        _validate_settings_map(value["experimental"], "clientCapabilities.experimental")
    if "extensions" in value:
        _validate_extensions(value["extensions"])
    if "roots" in value:
        _closed_object(value["roots"], "clientCapabilities.roots", frozenset())
    if "sampling" in value:
        _validate_closed_settings(value["sampling"], "clientCapabilities.sampling", _SAMPLING_KEYS)
    if "elicitation" in value:
        _validate_closed_settings(
            value["elicitation"], "clientCapabilities.elicitation", _ELICITATION_KEYS
        )
    return value
