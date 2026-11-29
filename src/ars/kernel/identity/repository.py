from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from enum import StrEnum
from typing import NoReturn, cast

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from ._repository_sql import COMMAND_SQL, command_parameters
from ._validation import positive_integer
from .facts import (
    DelegationFact,
    FactState,
    IdentityFactSource,
    IssuerScopeFact,
    SessionFact,
    SessionMode,
    SigningKeyFact,
)
from .jws import public_key_fingerprint
from .primitives import AuthenticatedCaller, DelegationEntry, SessionIdentity


class IdentityRepositoryError(Exception):
    """Base class for fixed, non-sensitive identity persistence failures."""


class IdentityFactRejected(IdentityRepositoryError):
    def __init__(self) -> None:
        super().__init__("identity fact rejected")


class IdentityConflict(IdentityRepositoryError):
    def __init__(self) -> None:
        super().__init__("identity fact conflict")


class IdentityIntegrityError(IdentityRepositoryError):
    def __init__(self) -> None:
        super().__init__("identity integrity violation")


class IdentityRepositoryUnavailable(IdentityRepositoryError):
    def __init__(self) -> None:
        super().__init__("identity repository unavailable")


class IdentityFactKind(StrEnum):
    CALLER_CLIENT = "CALLER_CLIENT"
    ISSUER_SCOPE = "ISSUER_SCOPE"
    SIGNING_KEY = "SIGNING_KEY"
    SESSION = "SESSION"
    DELEGATION = "DELEGATION"


_ERROR_TYPES: dict[str, type[IdentityRepositoryError]] = {
    "T1001": IdentityFactRejected,
    "T1002": IdentityConflict,
    "42501": IdentityFactRejected,
    "23503": IdentityIntegrityError,
    "23505": IdentityIntegrityError,
    "23514": IdentityIntegrityError,
    "22023": IdentityIntegrityError,
    "22P02": IdentityIntegrityError,
}

_FACT_QUERIES = {
    "issuer": "issuer_scopes",
    "key": "signing_keys",
    "session": "sessions",
    "delegation": "delegations",
}


def _mapping(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise IdentityRepositoryUnavailable() from None
    return cast(Mapping[str, object], value)


def _sequence(value: object, label: str) -> Sequence[object]:
    if not isinstance(value, list):
        raise IdentityRepositoryUnavailable() from None
    return value


def _string(value: object) -> str:
    if not isinstance(value, str):
        raise IdentityRepositoryUnavailable() from None
    return value


def _integer(value: object, *, positive: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise IdentityRepositoryUnavailable() from None
    return positive_integer(value, "snapshot value", allow_zero=not positive)


def _strings(value: object) -> tuple[str, ...]:
    return tuple(_string(item) for item in _sequence(value, "string array"))


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        raise IdentityRepositoryUnavailable() from None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise IdentityRepositoryUnavailable() from None


def _optional_timestamp(value: object) -> datetime | None:
    return None if value is None else _timestamp(value)


def _state(value: object) -> FactState:
    try:
        return FactState(_string(value))
    except ValueError:
        raise IdentityRepositoryUnavailable() from None


def _required(item: Mapping[str, object], name: str) -> object:
    try:
        return item[name]
    except KeyError:
        raise IdentityRepositoryUnavailable() from None


def signing_key_fact(item: Mapping[str, object]) -> SigningKeyFact:
    try:
        fact = SigningKeyFact(
            tenant_id=_string(_required(item, "tenant_id")),
            caller_id=_string(_required(item, "caller_id")),
            issuer=_string(_required(item, "issuer")),
            key_id=_string(_required(item, "key_id")),
            public_key=_string(_required(item, "public_key")),
            alg=_string(_required(item, "alg")),
            allowed_client_ids=_strings(_required(item, "allowed_client_ids")),
            allowed_audiences=_strings(_required(item, "allowed_audiences")),
            allowed_workspaces=_strings(_required(item, "allowed_workspaces")),
            allowed_end_user_issuers=_strings(_required(item, "allowed_end_user_issuers")),
            allowed_agent_ids=_strings(_required(item, "allowed_agent_ids")),
            allowed_agent_scopes=_strings(_required(item, "allowed_agent_scopes")),
            allowed_session_issuers=_strings(_required(item, "allowed_session_issuers")),
            session_mode=SessionMode(_string(_required(item, "session_mode"))),
            state=_state(_required(item, "state")),
            not_before=_timestamp(_required(item, "not_before")),
            not_after=_optional_timestamp(_required(item, "not_after")),
            revocation_revision=_integer(_required(item, "revocation_revision")),
        )
        if public_key_fingerprint(fact.public_key) != _string(_required(item, "key_fingerprint")):
            raise ValueError("key fingerprint mismatch")
        return fact
    except (TypeError, ValueError):
        raise IdentityRepositoryUnavailable() from None


def session_fact(item: Mapping[str, object]) -> SessionFact:
    identity = _mapping(_required(item, "session"), "session")
    return SessionFact(
        tenant_id=_string(_required(item, "tenant_id")),
        caller_id=_string(_required(item, "caller_id")),
        client_id=_string(_required(item, "client_id")),
        session=SessionIdentity(
            issuer=_string(_required(identity, "issuer")),
            id=_string(_required(identity, "id")),
            epoch=_string(_required(identity, "epoch")),
        ),
        state=_state(_required(item, "state")),
        revision=_integer(_required(item, "revision"), positive=True),
        not_before=_timestamp(_required(item, "not_before")),
        not_after=_optional_timestamp(_required(item, "not_after")),
    )


def delegation_fact(item: Mapping[str, object]) -> DelegationFact:
    return DelegationFact(
        tenant_id=_string(_required(item, "tenant_id")),
        caller_id=_string(_required(item, "caller_id")),
        grant_ref=_string(_required(item, "grant_ref")),
        issuer=_string(_required(item, "issuer")),
        subject=_string(_required(item, "subject")),
        audience=_string(_required(item, "audience")),
        scope_digest=_string(_required(item, "scope_digest")),
        allowed_scopes=_strings(_required(item, "allowed_scopes")),
        client_id=_string(_required(item, "client_id")),
        expires_at=_timestamp(_required(item, "expires_at")),
        verification_key_id=_string(_required(item, "verification_key_id")),
        verification_key_revision=_integer(
            _required(item, "verification_key_revision"), positive=True
        ),
        verification_key_state=_state(_required(item, "verification_key_state")),
        verification_key_not_before=_timestamp(_required(item, "verification_key_not_before")),
        verification_key_not_after=_optional_timestamp(
            _required(item, "verification_key_not_after")
        ),
        state=_state(_required(item, "state")),
        revision=_integer(_required(item, "revision"), positive=True),
    )


def issuer_scope_fact(item: Mapping[str, object]) -> IssuerScopeFact:
    return IssuerScopeFact(
        tenant_id=_string(_required(item, "tenant_id")),
        caller_id=_string(_required(item, "caller_id")),
        issuer=_string(_required(item, "issuer")),
        allowed_scopes=_strings(_required(item, "allowed_scopes")),
        scope_digest=_string(_required(item, "scope_digest")),
        state=_state(_required(item, "state")),
        revision=_integer(_required(item, "revision"), positive=True),
        not_before=_timestamp(_required(item, "not_before")),
        not_after=_optional_timestamp(_required(item, "not_after")),
    )


def _scoped_snapshot(value: object, caller: AuthenticatedCaller) -> Mapping[str, object]:
    snapshot = _mapping(value, "snapshot")
    if (
        snapshot.get("tenant_id") != caller.tenant_id
        or snapshot.get("caller_id") != caller.caller_id
        or snapshot.get("requested_client_id") != caller.client_id
    ):
        raise IdentityRepositoryUnavailable() from None
    return snapshot


class IdentityRepository(IdentityFactSource):
    """Identity primary adapter. It never commits the caller-owned transaction."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_signing_key(
        self, caller: AuthenticatedCaller, issuer: str, kid: str
    ) -> SigningKeyFact | None:
        items = await self._facts(caller, "key")
        matches = [
            item for item in items if item.get("issuer") == issuer and item.get("key_id") == kid
        ]
        return _fact(signing_key_fact, matches[0]) if len(matches) == 1 else None

    async def get_session(
        self, caller: AuthenticatedCaller, session: SessionIdentity
    ) -> SessionFact | None:
        expected = {"issuer": session.issuer, "id": session.id, "epoch": session.epoch}
        matches = [
            item for item in await self._facts(caller, "session") if item.get("session") == expected
        ]
        return _fact(session_fact, matches[0]) if len(matches) == 1 else None

    async def get_delegation(
        self, caller: AuthenticatedCaller, entry: DelegationEntry
    ) -> DelegationFact | None:
        matches = [
            item
            for item in await self._facts(
                caller,
                "delegation",
                delegation_grant_refs=(entry.grant_ref,),
            )
            if item.get("grant_ref") == entry.grant_ref
        ]
        return _fact(delegation_fact, matches[0]) if len(matches) == 1 else None

    async def get_issuer_scopes(
        self, caller: AuthenticatedCaller, issuer: str
    ) -> IssuerScopeFact | None:
        matches = [
            item for item in await self._facts(caller, "issuer") if item.get("issuer") == issuer
        ]
        return _fact(issuer_scope_fact, matches[0]) if len(matches) == 1 else None

    async def register_client(self, **params: object) -> int:
        return await self._command("register_client", params)

    async def register_issuer_scope(self, **params: object) -> int:
        return await self._command("register_issuer_scope", params)

    async def rotate_issuer_scope(self, **params: object) -> int:
        return await self._command("rotate_issuer_scope", params)

    async def register_signing_key(self, *, session_mode: SessionMode, **params: object) -> int:
        public_key = params.get("public_key")
        fingerprint = params.get("key_fingerprint")
        if not isinstance(public_key, str) or not isinstance(fingerprint, str):
            raise IdentityFactRejected() from None
        try:
            computed = public_key_fingerprint(public_key)
        except Exception:
            raise IdentityFactRejected() from None
        if computed != fingerprint:
            raise IdentityFactRejected() from None
        return await self._command(
            "register_signing_key",
            params | {"session_mode": session_mode.value, "key_fingerprint": computed},
        )

    async def retire_signing_key(self, **params: object) -> int:
        return await self._command("retire_signing_key", params)

    async def register_session(self, **params: object) -> int:
        return await self._command("register_session", params)

    async def rotate_session(self, **params: object) -> int:
        return await self._command("rotate_session", params)

    async def register_delegation(self, **params: object) -> int:
        return await self._command("register_delegation", params)

    async def rotate_delegation_key(self, **params: object) -> int:
        return await self._command("rotate_delegation_key", params)

    async def revoke_fact(self, *, subject_kind: IdentityFactKind, **params: object) -> int:
        return await self._command(
            "revoke_identity_fact", params | {"subject_kind": subject_kind.value}
        )

    async def _snapshot(
        self,
        caller: AuthenticatedCaller,
        *,
        delegation_grant_refs: tuple[str, ...] = (),
    ) -> Mapping[str, object]:
        try:
            value = await self._session.scalar(
                text(
                    "SELECT identity.get_current_snapshot("
                    ":tenant_id, :caller_id, :client_id, "
                    "CAST(:delegation_grant_refs AS text[]))"
                ),
                {
                    "tenant_id": caller.tenant_id,
                    "caller_id": caller.caller_id,
                    "client_id": caller.client_id,
                    "delegation_grant_refs": list(delegation_grant_refs),
                },
            )
        except DBAPIError as exc:
            _raise_repository_error(exc)
        return _scoped_snapshot(value, caller)

    async def _facts(
        self,
        caller: AuthenticatedCaller,
        kind: str,
        *,
        delegation_grant_refs: tuple[str, ...] = (),
    ) -> Sequence[Mapping[str, object]]:
        snapshot = await self._snapshot(
            caller,
            delegation_grant_refs=delegation_grant_refs,
        )
        return tuple(
            _mapping(item, kind) for item in _sequence(snapshot.get(_FACT_QUERIES[kind]), kind)
        )

    async def _command(self, function: str, params: Mapping[str, object]) -> int:
        if set(params) != set(command_parameters(function)):
            raise ValueError("identity command parameters do not match")
        try:
            value = await self._session.scalar(text(COMMAND_SQL[function]), dict(params))
        except DBAPIError as exc:
            _raise_repository_error(exc)
        return cast(int, value)


def _fact[T](factory: Callable[[Mapping[str, object]], T], item: Mapping[str, object]) -> T:
    try:
        return factory(item)
    except (TypeError, ValueError):
        raise IdentityRepositoryUnavailable() from None


def _raise_repository_error(error: DBAPIError) -> NoReturn:
    sqlstate = str(getattr(error.orig, "sqlstate", ""))
    raise _ERROR_TYPES.get(sqlstate, IdentityRepositoryUnavailable)() from None
