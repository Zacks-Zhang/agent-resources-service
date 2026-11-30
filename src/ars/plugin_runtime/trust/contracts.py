from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from ars.contracts.canonicalization import canonical_bytes
from ars.contracts.plugin_trust import validate_policy as validate_policy_history
from ars.contracts.schema import ContractValidationError, validate_contract

SCHEMA_ROOT = Path(__file__).resolve().parents[4] / "contracts" / "plugin-trust"


class TrustContractError(ValueError):
    """A rejected contract value without an untrusted value in its message."""

    def __init__(self, kind: str) -> None:
        self.kind = kind
        super().__init__(f"{kind} rejected")


@lru_cache(maxsize=16)
def schema(name: str) -> dict[str, Any]:
    value = json.loads((SCHEMA_ROOT / f"{name}.schema.json").read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise TrustContractError(name)
    return value


def validate_named(kind: str, value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise TrustContractError(kind)
    try:
        validate_contract(value, schema(kind))
    except (ContractValidationError, KeyError, OSError, ValueError):
        raise TrustContractError(kind) from None
    return value


def validate_policy(value: Any) -> dict[str, Any]:
    policy = validate_named("plugin-trust-policy", value)
    try:
        validate_policy_history(policy)
    except ValueError:
        raise TrustContractError("plugin-trust-policy") from None
    return policy


def validate_anchor(value: Any) -> dict[str, Any]:
    return validate_named("plugin-trust-anchor", value)


def validate_revocation(value: Any) -> dict[str, Any]:
    return validate_named("plugin-artifact-revocation", value)


def validate_event(value: Any) -> dict[str, Any]:
    return validate_named("plugin-trust-event", value)


def validate_view(value: Any) -> dict[str, Any]:
    return validate_named("plugin-trust-view", value)


def validate_envelope(value: Any) -> dict[str, Any]:
    return validate_named("plugin-artifact-envelope", value)


def digest_value(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(value)).hexdigest()
