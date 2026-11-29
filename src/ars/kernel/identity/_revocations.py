from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from uuid import UUID

from ._models import FenceUnavailable
from ._validation import aware_utc, ensure_digest, positive_integer
from .primitives import AuthenticatedCaller, DelegationEntry, SessionIdentity


def _object(value: object, keys: frozenset[str] | None = None) -> dict[str, object]:
    if not isinstance(value, dict) or (keys is not None and set(value) != keys):
        raise ValueError("invalid snapshot object")
    return dict(value)


def _text(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("invalid snapshot text")
    return value


def _time(value: object) -> datetime:
    if not isinstance(value, str):
        raise ValueError("invalid snapshot time")
    try:
        return aware_utc(datetime.fromisoformat(value.replace("Z", "+00:00")), "revocation")
    except ValueError as error:
        raise ValueError("invalid snapshot time") from error


def require_snapshot_scope(fact: Mapping[str, object], *, tenant_id: str, caller_id: str) -> None:
    if fact.get("tenant_id") != tenant_id or fact.get("caller_id") != caller_id:
        raise FenceUnavailable() from None


def normalize_revoked_delegations(
    values: list[dict[str, object]],
) -> list[dict[str, object]]:
    keys = [(item.get("issuer"), item.get("grant_ref")) for item in values]
    if len(keys) != len(set(keys)) or any(item.get("state") != "REVOKED" for item in values):
        raise FenceUnavailable() from None
    return sorted(values, key=lambda item: (item["issuer"], item["grant_ref"]))


def _facts(
    payload: Mapping[str, object], name: str, caller: AuthenticatedCaller
) -> list[dict[str, object]]:
    values = payload.get(name)
    if not isinstance(values, list):
        raise ValueError("invalid snapshot facts")
    result: list[dict[str, object]] = []
    for value in values:
        if not isinstance(value, dict):
            raise ValueError("invalid snapshot fact")
        if value.get("tenant_id") != caller.tenant_id or value.get("caller_id") != caller.caller_id:
            raise ValueError("foreign snapshot fact")
        result.append(dict(value))
    return result


def session_was_rotated(
    payload: Mapping[str, object],
    caller: AuthenticatedCaller,
    session: SessionIdentity,
) -> bool:
    return any(
        revocation.get("subject_kind") == "SESSION"
        and revocation.get("reason_code") == "SESSION_ROTATED"
        and revocation.get("subject_issuer") == session.issuer
        and revocation.get("session_id") == session.id
        and revocation.get("session_epoch") == session.epoch
        for revocation in _facts(payload, "revocations", caller)
    )


def validate_delegation_order(
    payload: Mapping[str, object],
    caller: AuthenticatedCaller,
    chain: tuple[DelegationEntry, ...],
) -> None:
    expected = tuple(entry.grant_ref for entry in chain)
    actual = tuple(fact.get("grant_ref") for fact in _facts(payload, "delegations", caller))
    if len(expected) != len(set(expected)) or actual != expected:
        raise ValueError("invalid delegation order") from None


def _uuid(value: object) -> str:
    text = _text(value)
    try:
        parsed = UUID(text)
    except ValueError:
        raise ValueError("invalid revocation UUID") from None
    if str(parsed) != text:
        raise ValueError("invalid revocation UUID")
    return text


def find_fact(
    items: Sequence[Mapping[str, object]], **criteria: object
) -> Mapping[str, object] | None:
    matches = [
        item for item in items if all(item.get(key) == value for key, value in criteria.items())
    ]
    return matches[0] if len(matches) == 1 else None


def _delegation_keys(
    facts: list[dict[str, object]],
    *,
    issuer_field: str,
    id_field: str,
) -> tuple[tuple[str, str], ...]:
    return tuple((_text(fact.get(issuer_field)), _text(fact.get(id_field))) for fact in facts)


def _validate_delegation_revocation_bijection(
    payload: Mapping[str, object],
    caller: AuthenticatedCaller,
) -> None:
    requested = _facts(payload, "delegations", caller)
    evidence = _facts(payload, "revoked_delegations", caller)
    revocations = [
        revocation
        for revocation in _facts(payload, "revocations", caller)
        if revocation.get("subject_kind") == "DELEGATION"
    ]
    requested_keys = _delegation_keys(
        requested,
        issuer_field="issuer",
        id_field="grant_ref",
    )
    requested_states = tuple(_text(fact.get("state")) for fact in requested)
    active_keys = tuple(
        key
        for key, state in zip(requested_keys, requested_states, strict=True)
        if state in {"ACTIVE", "RETIRING"}
    )
    revoked_requested_keys = tuple(
        key
        for key, state in zip(requested_keys, requested_states, strict=True)
        if state == "REVOKED"
    )
    evidence_keys = _delegation_keys(
        evidence,
        issuer_field="issuer",
        id_field="grant_ref",
    )
    revocation_keys = _delegation_keys(
        revocations,
        issuer_field="subject_issuer",
        id_field="subject_id",
    )
    if (
        any(state not in {"ACTIVE", "RETIRING", "REVOKED"} for state in requested_states)
        or len(requested_keys) != len(set(requested_keys))
        or len(evidence_keys) != len(set(evidence_keys))
        or len(revocation_keys) != len(set(revocation_keys))
        or set(active_keys) & set(evidence_keys)
        or not set(revoked_requested_keys) <= set(evidence_keys)
        or set(evidence_keys) != set(revocation_keys)
    ):
        raise ValueError("invalid delegation revocation evidence") from None
    evidence_by_key = dict(zip(evidence_keys, evidence, strict=True))
    requested_by_key = dict(zip(requested_keys, requested, strict=True))
    if any(requested_by_key[key] != evidence_by_key[key] for key in revoked_requested_keys):
        raise ValueError("invalid delegation revocation evidence") from None
    for key, revocation in zip(revocation_keys, revocations, strict=True):
        row = evidence_by_key[key]
        revision = positive_integer(
            revocation.get("fact_revision"), "fact_revision", allow_zero=False
        )
        if (
            row.get("state") != "REVOKED"
            or positive_integer(row.get("revision"), "delegation revision", allow_zero=False)
            != revision
            or positive_integer(
                row.get("revocation_revision"),
                "delegation revocation revision",
                allow_zero=False,
            )
            != revision
            or _time(row.get("revoked_at")) != _time(revocation.get("revoked_at"))
        ):
            raise ValueError("invalid delegation revocation evidence") from None


def validate_revocation_chain(
    payload: Mapping[str, object], caller: AuthenticatedCaller
) -> tuple[int, str | None]:
    fence = _object(
        payload["fence"], frozenset({"fence_epoch", "last_revocation_id", "updated_at"})
    )
    fence_epoch = positive_integer(fence["fence_epoch"], "fence_epoch", allow_zero=False)
    revocations = _facts(payload, "revocations", caller)
    identifiers: set[str] = set()
    epochs: list[int] = []
    for revocation in revocations:
        identifier = _uuid(revocation.get("revocation_id"))
        if identifier in identifiers:
            raise ValueError("invalid revocation chain") from None
        identifiers.add(identifier)
        epoch = positive_integer(
            revocation.get("fence_epoch"), "revocation fence_epoch", allow_zero=False
        )
        if epoch <= 1 or epoch > fence_epoch:
            raise ValueError("invalid revocation chain") from None
        epochs.append(epoch)
        positive_integer(revocation.get("fact_revision"), "fact_revision", allow_zero=False)
        _text(revocation.get("subject_kind"))
        _text(revocation.get("subject_issuer"))
        _text(revocation.get("subject_id"))
        _text(revocation.get("reason_code"))
        _time(revocation.get("revoked_at"))
        try:
            ensure_digest(_text(revocation.get("evidence_digest")), "evidence_digest")
        except ValueError:
            raise ValueError("invalid revocation chain") from None
        _validate_revoked_subject(payload, revocation, caller)
    expected_epochs = list(range(2, fence_epoch + 1))
    if sorted(epochs) != expected_epochs:
        raise ValueError("invalid revocation chain") from None
    _validate_delegation_revocation_bijection(payload, caller)
    last_id = fence["last_revocation_id"]
    if not revocations:
        if last_id is not None or fence_epoch != 1:
            raise ValueError("invalid revocation chain") from None
        return fence_epoch, None
    last_id = _uuid(last_id)
    last = find_fact(revocations, revocation_id=last_id)
    if last is None or last.get("fence_epoch") != fence_epoch:
        raise ValueError("invalid revocation chain") from None
    return fence_epoch, last_id


def _validate_session_rotation(
    payload: Mapping[str, object],
    revocation: Mapping[str, object],
    caller: AuthenticatedCaller,
) -> None:
    kind = _text(revocation.get("subject_kind"))
    issuer = _text(revocation.get("subject_issuer"))
    subject = _text(revocation.get("subject_id"))
    revision = positive_integer(revocation.get("fact_revision"), "fact_revision", allow_zero=False)
    if kind != "SESSION":
        raise ValueError("invalid revocation chain") from None
    session_id = _text(revocation.get("session_id"))
    _text(revocation.get("session_epoch"))
    if subject != session_id:
        raise ValueError("invalid revocation chain") from None
    row = next(
        (
            candidate
            for candidate in _facts(payload, "sessions", caller)
            if _object(candidate["session"])["issuer"] == issuer
            and _object(candidate["session"])["id"] == session_id
        ),
        None,
    )
    if (
        row is None
        or positive_integer(row.get("revision"), "session revision", allow_zero=False) < revision
    ):
        raise ValueError("invalid revocation chain") from None


def _validate_revoked_subject(
    payload: Mapping[str, object], revocation: Mapping[str, object], caller: AuthenticatedCaller
) -> None:
    kind = _text(revocation.get("subject_kind"))
    issuer = _text(revocation.get("subject_issuer"))
    subject = _text(revocation.get("subject_id"))
    revision = positive_integer(revocation.get("fact_revision"), "fact_revision", allow_zero=False)
    reason_code = _text(revocation.get("reason_code"))
    if reason_code == "SESSION_ROTATED":
        _validate_session_rotation(payload, revocation, caller)
        return
    if revocation.get("session_id") is not None or revocation.get("session_epoch") is not None:
        raise ValueError("invalid revocation chain") from None
    if kind == "SESSION":
        row = next(
            (
                candidate
                for candidate in _facts(payload, "sessions", caller)
                if _object(candidate["session"])["issuer"] == issuer
                and _object(candidate["session"])["id"] == subject
            ),
            None,
        )
    else:
        fact_specs = {
            "CALLER_CLIENT": ("clients", "client_id"),
            "ISSUER_SCOPE": ("issuer_scopes", "issuer"),
            "SIGNING_KEY": ("signing_keys", "key_id"),
            "DELEGATION": ("revoked_delegations", "grant_ref"),
        }
        try:
            fact_name, id_field = fact_specs[kind]
        except KeyError:
            raise ValueError("invalid revocation chain") from None
        criteria: dict[str, object] = {id_field: subject}
        if kind in {"SIGNING_KEY", "DELEGATION"}:
            criteria["issuer"] = issuer
        row = find_fact(_facts(payload, fact_name, caller), **criteria)
    if kind in {"CALLER_CLIENT", "ISSUER_SCOPE"} and issuer != subject:
        raise ValueError("invalid revocation chain") from None
    if (
        row is None
        or row.get("state") != "REVOKED"
        or row.get("revision") != revision
        or row.get("revocation_revision") != revision
    ):
        raise ValueError("invalid revocation chain") from None
    _time(row.get("revoked_at"))
