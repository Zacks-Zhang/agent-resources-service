from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import cast

from ars.contracts.canonicalization import canonical_bytes

from ._models import (
    CLOCK_SKEW_SECONDS,
    CONTRACT_SCHEMA_VERSION,
    DOMAIN,
    MAX_AGE_SECONDS,
    FenceRejected,
    FenceRequirement,
    FenceSnapshot,
    FenceUnavailable,
)
from ._revocations import (
    find_fact,
    normalize_revoked_delegations,
    require_snapshot_scope,
    session_was_rotated,
    validate_delegation_order,
    validate_revocation_chain,
)
from ._validation import (
    aware_utc,
    positive_integer,
    scope_set_digest,
)
from .errors import IdentityVerificationError
from .facts import FactState, lifecycle_is_usable
from .jws import public_key_fingerprint
from .models import ActorSource
from .primitives import AuthenticatedCaller
from .repository import delegation_fact


def _names(value: str) -> frozenset[str]:
    return frozenset(value.split(","))


_TOP_KEYS = _names(
    "schema_version,contract_schema_version,tenant_id,caller_id,requested_client_id,"
    "client,clients,issuer_scopes,signing_keys,sessions,delegations,"
    "revoked_delegations,revocations,fence"
)
_CLIENT_KEYS = _names(
    "tenant_id,caller_id,client_id,scopes,scope_digest,state,revision,"
    "revocation_revision,created_at,updated_at,revoked_at"
)


def _object(value: object, keys: frozenset[str] | None = None) -> dict[str, object]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise FenceUnavailable() from None
    result = cast(dict[str, object], dict(value))
    if keys is not None and set(result) != keys:
        raise FenceUnavailable() from None
    return result


def _text(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise FenceUnavailable() from None
    return value


def _strings(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise FenceUnavailable() from None
    return tuple(cast(list[str], value))


def _time(value: object) -> datetime:
    if not isinstance(value, str):
        raise FenceUnavailable() from None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise FenceUnavailable() from None
    return aware_utc(parsed, "fence timestamp")


def _sort_scopes(fact: dict[str, object]) -> dict[str, object]:
    for name in _names(
        "scopes,allowed_scopes,allowed_client_ids,allowed_audiences,allowed_workspaces,"
        "allowed_end_user_issuers,allowed_agent_ids,allowed_agent_scopes,"
        "allowed_session_issuers"
    ):
        if name in fact:
            values = fact[name]
            if not isinstance(values, list) or any(not isinstance(item, str) for item in values):
                raise FenceUnavailable() from None
            fact[name] = sorted(set(cast(list[str], values)))
    return fact


def _normalize(payload: Mapping[str, object]) -> dict[str, object]:
    raw = _object(dict(payload))
    digest = raw.pop("snapshot_digest", None)
    if digest is not None and not isinstance(digest, str):
        raise FenceUnavailable() from None
    if set(raw) != _TOP_KEYS:
        raise FenceUnavailable() from None
    result = dict(raw)
    tenant_id = _text(raw["tenant_id"])
    caller_id = _text(raw["caller_id"])
    client = _sort_scopes(_object(raw["client"], _CLIENT_KEYS))
    require_snapshot_scope(client, tenant_id=tenant_id, caller_id=caller_id)
    result["client"] = client
    for name, sort_key in (
        ("clients", lambda item: item["client_id"]),
        ("issuer_scopes", lambda item: item["issuer"]),
        ("signing_keys", lambda item: (item["issuer"], item["key_id"])),
        ("sessions", lambda item: (item["session"]["issuer"], item["session"]["id"])),
        ("delegations", lambda item: item["grant_ref"]),
        ("revoked_delegations", lambda item: (item["issuer"], item["grant_ref"])),
        ("revocations", lambda item: (item["fence_epoch"], item["revocation_id"])),
    ):
        raw_values = raw[name]
        if not isinstance(raw_values, list):
            raise FenceUnavailable() from None
        values = [
            _sort_scopes(_object(item, _CLIENT_KEYS if name == "clients" else None))
            for item in raw_values
        ]
        for item in values:
            require_snapshot_scope(item, tenant_id=tenant_id, caller_id=caller_id)
        if name == "sessions":
            for item in values:
                _object(item["session"], frozenset({"issuer", "id", "epoch"}))
        if name == "revoked_delegations":
            result[name] = normalize_revoked_delegations(values)
            continue
        result[name] = values if name == "delegations" else sorted(values, key=sort_key)
    clients = cast(list[dict[str, object]], result["clients"])
    matching_clients = [item for item in clients if item["client_id"] == client["client_id"]]
    if len(matching_clients) != 1 or matching_clients[0] != client:
        raise FenceUnavailable() from None
    result["fence"] = _object(
        raw["fence"], frozenset({"fence_epoch", "last_revocation_id", "updated_at"})
    )
    return result


def _snapshot_digest(payload: Mapping[str, object]) -> str:
    return "sha256:" + hashlib.sha256(DOMAIN + canonical_bytes(payload)).hexdigest()


def seal_snapshot_payload(payload: Mapping[str, object]) -> dict[str, object]:
    normalized = _normalize(payload)
    normalized["snapshot_digest"] = _snapshot_digest(normalized)
    return normalized


def _facts(
    payload: Mapping[str, object], name: str, caller: AuthenticatedCaller
) -> list[dict[str, object]]:
    facts: list[dict[str, object]] = []
    for value in cast(list[object], payload[name]):
        item = _object(value)
        require_snapshot_scope(item, tenant_id=caller.tenant_id, caller_id=caller.caller_id)
        facts.append(item)
    return facts


def _require_usable(
    item: Mapping[str, object], now: datetime, expiry: datetime, *, require_not_before: bool = True
) -> None:
    try:
        state = FactState(_text(item.get("state")))
    except ValueError:
        raise FenceUnavailable() from None
    if state is FactState.REVOKED:
        raise FenceRejected() from None
    not_after = _time(item["not_after"]) if item.get("not_after") else None
    not_before = item.get("not_before")
    if require_not_before and not_before is None:
        raise FenceUnavailable() from None
    if not_before is not None and not lifecycle_is_usable(state, _time(not_before), not_after, now):
        raise FenceRejected() from None
    if expiry <= now:
        raise FenceRejected() from None


def _common_required(
    requirement: FenceRequirement, payload: Mapping[str, object], now: datetime
) -> bool:
    caller = requirement.caller
    context = requirement.actor_context
    if caller.not_after <= now or context.authenticated_client_id != caller.client_id:
        raise FenceRejected() from None
    observed = requirement.policy_observed_at
    skew = timedelta(seconds=CLOCK_SKEW_SECONDS)
    if observed > now + skew or now - observed > timedelta(seconds=MAX_AGE_SECONDS):
        raise FenceUnavailable() from None
    client = _object(payload["client"])
    client_scopes = _strings(client["scopes"])
    if (
        client["state"] != "ACTIVE"
        or client["scope_digest"] != scope_set_digest(client_scopes)
        or not set(requirement.effective_scopes) <= set(client_scopes)
    ):
        raise FenceRejected() from None
    if context.source is not ActorSource.CALLER_ONLY:
        return False
    populated = (
        context.actor_issuer,
        context.actor_subject,
        context.end_user,
        context.agent,
        context.session,
        context.delegation_chain,
        context.assertion_key_id,
    )
    if any(populated):
        raise FenceUnavailable() from None
    return True


def _delegation_refs(
    requirement: FenceRequirement, payload: Mapping[str, object], now: datetime
) -> tuple[str, ...]:
    refs: list[str] = []
    delegations = _facts(payload, "delegations", requirement.caller)
    chain = requirement.actor_context.delegation_chain
    for entry, grant in zip(chain, delegations, strict=True):
        try:
            verification_key_state = FactState(_text(grant["verification_key_state"]))
        except ValueError:
            raise FenceUnavailable() from None
        if verification_key_state is FactState.REVOKED:
            raise FenceRejected() from None
        if grant.get("client_id") != requirement.caller.client_id:
            raise FenceRejected() from None
        if not delegation_fact(grant).matches(entry):
            raise FenceRejected() from None
        if not set(requirement.effective_scopes) <= set(_strings(grant["allowed_scopes"])):
            raise FenceRejected() from None
        _require_usable(grant, now, entry.expires_at, require_not_before=False)
        refs.append(f"delegation:{entry.grant_ref}")
    return tuple(refs)


@dataclass(frozen=True, slots=True)
class _SelectedFacts:
    key: Mapping[str, object]
    issuer: Mapping[str, object]
    session: Mapping[str, object]
    actor_not_after: datetime


def _validate_selected_key(
    requirement: FenceRequirement,
    selected: _SelectedFacts,
    now: datetime,
) -> None:
    key = selected.key
    issuer = selected.issuer
    session = selected.session
    context = requirement.actor_context
    actor_not_after = selected.actor_not_after
    caller = requirement.caller
    try:
        computed_fingerprint = public_key_fingerprint(_text(key["public_key"]))
    except IdentityVerificationError:
        raise FenceUnavailable() from None
    if computed_fingerprint != key.get("key_fingerprint"):
        raise FenceUnavailable() from None
    if session.get("client_id") != caller.client_id:
        raise FenceRejected() from None
    if (
        key["key_fingerprint"] != context.assertion_key_fingerprint
        or caller.client_id not in _strings(key["allowed_client_ids"])
        or key["alg"] != "EdDSA"
        or not set(requirement.effective_scopes) <= set(_strings(key["allowed_agent_scopes"]))
        or not set(requirement.effective_scopes) <= set(_strings(issuer["allowed_scopes"]))
    ):
        raise FenceRejected() from None
    _require_usable(key, now, actor_not_after)
    _require_usable(issuer, now, actor_not_after)
    _require_usable(session, now, actor_not_after)


def _required(
    requirement: FenceRequirement, payload: Mapping[str, object], now: datetime
) -> tuple[str, ...]:
    caller = requirement.caller
    context = requirement.actor_context
    if _common_required(requirement, payload, now):
        return (f"client:{caller.client_id}",)
    if (
        context.actor_issuer is None
        or context.actor_subject is None
        or context.assertion_key_id is None
        or context.assertion_key_fingerprint is None
        or context.assertion_scope_digest is None
        or context.session is None
        or context.actor_context_not_after is None
    ):
        raise FenceUnavailable() from None
    if context.source is ActorSource.CALLER_ASSERTION and (
        context.end_user is None or context.agent is None
    ):
        raise FenceUnavailable() from None
    session_identity = context.session
    actor_not_after = context.actor_context_not_after
    if actor_not_after <= now:
        raise FenceRejected() from None
    if context.assertion_scope_digest != scope_set_digest(requirement.effective_scopes):
        raise FenceRejected() from None
    keys = _facts(payload, "signing_keys", caller)
    issuers = _facts(payload, "issuer_scopes", caller)
    sessions = _facts(payload, "sessions", caller)
    key = find_fact(keys, issuer=context.actor_issuer, key_id=context.assertion_key_id)
    issuer = find_fact(issuers, issuer=context.actor_issuer)
    session = find_fact(
        sessions,
        session={
            "issuer": session_identity.issuer,
            "id": session_identity.id,
            "epoch": session_identity.epoch,
        },
    )
    if session is None and session_was_rotated(payload, caller, session_identity):
        raise FenceRejected() from None
    if key is None or issuer is None or session is None:
        raise FenceUnavailable() from None
    _validate_selected_key(
        requirement,
        _SelectedFacts(key, issuer, session, actor_not_after),
        now,
    )
    return (
        f"client:{caller.client_id}",
        f"issuer:{context.actor_issuer}",
        f"key:{context.actor_issuer}/{context.assertion_key_id}",
        f"session:{session_identity.issuer}/{session_identity.id}/{session_identity.epoch}",
        *_delegation_refs(requirement, payload, now),
    )


def snapshot_from_payload(
    payload: Mapping[str, object],
    requirement: FenceRequirement,
    *,
    now: datetime | None = None,
) -> FenceSnapshot:
    read_at = aware_utc(datetime.now(UTC) if now is None else now, "now")
    normalized = _normalize(payload)
    provided = payload.get("snapshot_digest")
    if not isinstance(provided, str):
        raise FenceUnavailable() from None
    computed = _snapshot_digest(normalized)
    if provided != computed:
        raise FenceUnavailable() from None
    caller = requirement.caller
    try:
        validate_revocation_chain(normalized, caller)
    except ValueError:
        raise FenceUnavailable() from None
    if (
        normalized["schema_version"] != 1
        or normalized["contract_schema_version"] != CONTRACT_SCHEMA_VERSION
        or normalized["tenant_id"] != caller.tenant_id
        or normalized["caller_id"] != caller.caller_id
        or normalized["requested_client_id"] != caller.client_id
        or _object(normalized["client"])["tenant_id"] != caller.tenant_id
        or _object(normalized["client"])["caller_id"] != caller.caller_id
        or _object(normalized["client"])["client_id"] != caller.client_id
    ):
        raise FenceUnavailable() from None
    try:
        validate_delegation_order(
            normalized,
            caller,
            requirement.actor_context.delegation_chain,
        )
    except ValueError:
        raise FenceUnavailable() from None
    required = _required(requirement, normalized, read_at)
    fence = cast(Mapping[str, object], normalized["fence"])
    return FenceSnapshot(
        caller.tenant_id,
        caller.caller_id,
        caller.client_id,
        CONTRACT_SCHEMA_VERSION,
        positive_integer(fence["fence_epoch"], "fence_epoch", allow_zero=False),
        cast(str | None, fence["last_revocation_id"]),
        _time(fence["updated_at"]),
        computed,
        required,
        MappingProxyType(normalized),
    )
