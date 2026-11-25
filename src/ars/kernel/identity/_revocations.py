from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime

from ._validation import aware_utc, ensure_digest, positive_integer
from .primitives import AuthenticatedCaller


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
        if (
            value.get("tenant_id") == caller.tenant_id
            and value.get("caller_id") == caller.caller_id
        ):
            result.append(dict(value))
    return result


def _find(items: list[dict[str, object]], **criteria: object) -> dict[str, object] | None:
    matches = [
        item for item in items if all(item.get(key) == value for key, value in criteria.items())
    ]
    return matches[0] if len(matches) == 1 else None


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
        identifier = _text(revocation.get("revocation_id"))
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
    last_id = fence["last_revocation_id"]
    if not revocations:
        if last_id is not None or fence_epoch != 1:
            raise ValueError("invalid revocation chain") from None
        return fence_epoch, None
    if not isinstance(last_id, str):
        raise ValueError("invalid revocation chain") from None
    last = _find(revocations, revocation_id=last_id)
    if last is None or last.get("fence_epoch") != fence_epoch:
        raise ValueError("invalid revocation chain") from None
    return fence_epoch, last_id


def _validate_revoked_subject(
    payload: Mapping[str, object], revocation: Mapping[str, object], caller: AuthenticatedCaller
) -> None:
    kind = _text(revocation.get("subject_kind"))
    issuer = _text(revocation.get("subject_issuer"))
    subject = _text(revocation.get("subject_id"))
    revision = positive_integer(revocation.get("fact_revision"), "fact_revision", allow_zero=False)
    if _text(revocation.get("reason_code")) == "SESSION_ROTATED":
        if kind != "SESSION" or "@" not in subject:
            raise ValueError("invalid revocation chain") from None
        session_id = subject.rsplit("@", 1)[0]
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
            or positive_integer(row.get("revision"), "session revision", allow_zero=False)
            < revision
        ):
            raise ValueError("invalid revocation chain") from None
        return
    rows = {
        "CALLER_CLIENT": (_facts(payload, "clients", caller), "client_id", subject),
        "ISSUER_SCOPE": (_facts(payload, "issuer_scopes", caller), "issuer", subject),
        "SIGNING_KEY": (_facts(payload, "signing_keys", caller), "key_id", subject),
        "SESSION": (_facts(payload, "sessions", caller), "session_id", subject),
        "DELEGATION": (_facts(payload, "delegations", caller), "grant_ref", subject),
    }
    try:
        candidates, id_field, expected_id = rows[kind]
    except KeyError:
        raise ValueError("invalid revocation chain") from None
    criteria: dict[str, object] = {id_field: expected_id}
    if kind in {"SIGNING_KEY", "DELEGATION", "SESSION"}:
        criteria[
            "issuer"
            if kind == "DELEGATION"
            else "session_issuer"
            if kind == "SESSION"
            else "issuer"
        ] = issuer
    row = _find(candidates, **criteria)
    if (
        row is None
        or row.get("state") != "REVOKED"
        or row.get("revision") != revision
        or row.get("revocation_revision") != revision
    ):
        raise ValueError("invalid revocation chain") from None
