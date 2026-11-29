"""CallerActorAssertion parsing, binding, and ActorContext derivation."""

from collections.abc import Awaitable
from datetime import datetime

import joserfc

from ._assertion_support import claim_expires_at, evidence, utc_now
from ._validation import (
    nonempty,
    scope_set_digest,
)
from .claim_parser import claims_from_mapping
from .errors import IdentityVerificationError, VerificationReason
from .facts import (
    DelegationFact,
    FactState,
    IdentityFactSource,
    IssuerScopeFact,
    SessionFact,
    SessionMode,
    SigningKeyFact,
    lifecycle_is_usable,
)
from .jws import (
    CompactEnvelope,
    decode_compact_payload,
    key_fingerprint,
    preflight_compact,
    validate_compact_signature,
)
from .models import (
    HINT_OMITTED,
    ActorContext,
    ActorHints,
    ActorSource,
    ActorVerificationEvidence,
    AuthenticatedCaller,
    CallerActorClaims,
    DelegationEntry,
    SessionIdentity,
    VerifiedActor,
)


def _validate_claim_times(claims: CallerActorClaims, now: datetime, skew: int) -> datetime:
    now_seconds = now.timestamp()
    if (
        claims.issued_at > claims.not_before
        or claims.not_before >= claims.expires_at
        or claims.issued_at > now_seconds + skew
        or claims.not_before > now_seconds + skew
        or claims.expires_at + skew <= now_seconds
    ):
        raise IdentityVerificationError(VerificationReason.TIME_INVALID)
    return claim_expires_at(claims)


async def _source_value[T](awaitable: Awaitable[T]) -> T:
    try:
        return await awaitable
    except IdentityVerificationError:
        raise
    except Exception:
        raise IdentityVerificationError(VerificationReason.FACT_SOURCE_FAILED) from None


class CallerActorVerifier:
    """Verify a caller assertion against current primary identity facts."""

    def __init__(
        self,
        source: IdentityFactSource,
        *,
        max_clock_skew_seconds: int = 60,
        verification_library_version: str | None = None,
        instance_id: str | None = None,
        request_id: str = "actor-verification",
    ) -> None:
        if max_clock_skew_seconds < 0:
            raise ValueError("max_clock_skew_seconds is invalid")
        self._source = source
        self._max_clock_skew_seconds = max_clock_skew_seconds
        self._library_version = verification_library_version or joserfc.__version__
        self._instance_id = instance_id
        self._request_id = nonempty(request_id, "request_id")

    async def verify(  # noqa: PLR0913 - frozen public API has seven inputs
        self,
        assertion_jws: str | None,
        authenticated_caller: AuthenticatedCaller,
        audience: str,
        workspace_id: str,
        *,
        hints: ActorHints | None = None,
        now: datetime | None = None,
        server_session: SessionFact | None = None,
    ) -> VerifiedActor:
        current = utc_now(now)
        if current >= authenticated_caller.not_after or not workspace_id:
            raise IdentityVerificationError(VerificationReason.CALLER_BINDING_MISMATCH)
        nonempty(audience, "audience")
        selected_hints = hints or ActorHints()
        if assertion_jws is None:
            return self._caller_only(
                authenticated_caller,
                workspace_id,
                selected_hints,
                server_session,
                current,
            )

        envelope = preflight_compact(assertion_jws)
        key = await self._key_fact(authenticated_caller, envelope)
        validate_compact_signature(assertion_jws, envelope, key, current)
        claims = claims_from_mapping(decode_compact_payload(envelope))
        expires_at = _validate_claim_times(claims, current, self._max_clock_skew_seconds)
        self._validate_bindings(claims, key, authenticated_caller, audience, workspace_id)
        session, session_expiry = await self._verified_session(
            claims, key, authenticated_caller, server_session, current
        )
        await self._verified_issuer_scope(claims, authenticated_caller, current)
        delegation_expiry = await self._verified_delegations(claims, authenticated_caller, current)
        context = self._actor_context(
            claims,
            key,
            authenticated_caller.client_id,
            session.session,
            min(
                item for item in (expires_at, session_expiry, delegation_expiry) if item is not None
            ),
        )
        self._validate_hints(selected_hints, claims, session.session)
        evidence = self._evidence(claims, current)
        actor = VerifiedActor(
            authenticated_caller=authenticated_caller,
            workspace_id=workspace_id,
            actor_context=context,
            evidence=evidence,
            effective_scopes=claims.scope,
        )
        failure: IdentityVerificationError | None = None
        try:
            _ = (
                actor.actor_context_digest,
                actor.evidence_digest,
                actor.authorization_context_digest,
            )
        except (UnicodeEncodeError, ValueError):
            failure = IdentityVerificationError(VerificationReason.CLAIMS_INVALID)
        if failure is not None:
            raise failure from None
        return actor

    async def _key_fact(
        self, caller: AuthenticatedCaller, envelope: CompactEnvelope
    ) -> SigningKeyFact:
        key = await _source_value(
            self._source.get_signing_key(caller, envelope.issuer, envelope.header["kid"])
        )
        if key is None:
            raise IdentityVerificationError(VerificationReason.KEY_MISSING)
        if not isinstance(key, SigningKeyFact):
            raise IdentityVerificationError(VerificationReason.KEY_MISMATCH)
        return key

    def _validate_bindings(
        self,
        claims: CallerActorClaims,
        key: SigningKeyFact,
        caller: AuthenticatedCaller,
        audience: str,
        workspace_id: str,
    ) -> None:
        if (
            claims.caller_id != caller.caller_id
            or claims.tenant_id != caller.tenant_id
            or claims.issuer != key.issuer
            or claims.audience != audience
            or key.tenant_id != caller.tenant_id
            or key.caller_id != caller.caller_id
        ):
            raise IdentityVerificationError(VerificationReason.CALLER_BINDING_MISMATCH)
        if (
            caller.client_id not in key.allowed_client_ids
            or audience not in key.allowed_audiences
            or workspace_id not in key.allowed_workspaces
            or workspace_id not in claims.workspace_scope
            or claims.end_user.issuer not in key.allowed_end_user_issuers
            or claims.agent.id not in key.allowed_agent_ids
            or claims.agent.issuer != claims.issuer
        ):
            raise IdentityVerificationError(VerificationReason.CALLER_BINDING_MISMATCH)
        if not set(claims.scope) <= set(caller.scopes) or not set(claims.scope) <= set(
            key.allowed_agent_scopes
        ):
            raise IdentityVerificationError(VerificationReason.SCOPE_ESCALATION)

    async def _verified_session(
        self,
        claims: CallerActorClaims,
        key: SigningKeyFact,
        caller: AuthenticatedCaller,
        server_session: SessionFact | None,
        now: datetime,
    ) -> tuple[SessionFact, datetime | None]:
        if key.session_mode is SessionMode.CALLER_ASSERTED:
            if claims.session is None or claims.session.issuer not in key.allowed_session_issuers:
                raise IdentityVerificationError(VerificationReason.SESSION_MISMATCH)
            identity = claims.session
        else:
            if server_session is None or (
                claims.session is not None and claims.session != server_session.session
            ):
                raise IdentityVerificationError(VerificationReason.SESSION_MISMATCH)
            identity = server_session.session
        fact = await _source_value(self._source.get_session(caller, identity))
        if fact is None:
            raise IdentityVerificationError(VerificationReason.SESSION_MISSING)
        if not isinstance(fact, SessionFact):
            raise IdentityVerificationError(VerificationReason.SESSION_MISMATCH)
        if (
            fact.tenant_id != caller.tenant_id
            or fact.caller_id != caller.caller_id
            or fact.client_id != caller.client_id
            or fact.session != identity
        ):
            raise IdentityVerificationError(VerificationReason.SESSION_MISMATCH)
        if key.session_mode is SessionMode.SERVER_MANAGED and fact != server_session:
            raise IdentityVerificationError(VerificationReason.SESSION_MISMATCH)
        if not lifecycle_is_usable(fact.state, fact.not_before, fact.not_after, now):
            raise IdentityVerificationError(VerificationReason.SESSION_INACTIVE)
        return fact, fact.not_after

    async def _verified_issuer_scope(
        self, claims: CallerActorClaims, caller: AuthenticatedCaller, now: datetime
    ) -> None:
        fact = await _source_value(self._source.get_issuer_scopes(caller, claims.issuer))
        if fact is None:
            raise IdentityVerificationError(VerificationReason.ISSUER_SCOPE_MISSING)
        if not isinstance(fact, IssuerScopeFact):
            raise IdentityVerificationError(VerificationReason.ISSUER_SCOPE_MISMATCH)
        if (
            fact.tenant_id != caller.tenant_id
            or fact.caller_id != caller.caller_id
            or fact.issuer != claims.issuer
            or scope_set_digest(fact.allowed_scopes) != fact.scope_digest
        ):
            raise IdentityVerificationError(VerificationReason.ISSUER_SCOPE_MISMATCH)
        if not lifecycle_is_usable(fact.state, fact.not_before, fact.not_after, now):
            raise IdentityVerificationError(VerificationReason.ISSUER_SCOPE_MISMATCH)
        if not set(claims.scope) <= set(fact.allowed_scopes):
            raise IdentityVerificationError(VerificationReason.SCOPE_ESCALATION)

    async def _verified_delegations(
        self, claims: CallerActorClaims, caller: AuthenticatedCaller, now: datetime
    ) -> datetime | None:
        if not claims.delegation_chain:
            return None
        previous_subject = claims.issuer
        seen_grants: set[str] = set()
        expiries: list[datetime] = []
        for entry in claims.delegation_chain:
            if (
                entry.issuer != previous_subject
                or entry.audience != claims.audience
                or entry.grant_ref in seen_grants
            ):
                raise IdentityVerificationError(VerificationReason.DELEGATION_MISMATCH)
            fact = await _source_value(self._source.get_delegation(caller, entry))
            if fact is None:
                raise IdentityVerificationError(VerificationReason.DELEGATION_MISSING)
            if not isinstance(fact, DelegationFact):
                raise IdentityVerificationError(VerificationReason.DELEGATION_MISMATCH)
            if not self._delegation_binding(fact, entry, caller, claims, now):
                raise IdentityVerificationError(VerificationReason.DELEGATION_MISMATCH)
            seen_grants.add(entry.grant_ref)
            previous_subject = entry.subject
            expiries.append(entry.expires_at)
        if previous_subject != claims.subject:
            raise IdentityVerificationError(VerificationReason.DELEGATION_MISMATCH)
        return min(expiries)

    def _delegation_binding(
        self,
        fact: DelegationFact,
        entry: DelegationEntry,
        caller: AuthenticatedCaller,
        claims: CallerActorClaims,
        now: datetime,
    ) -> bool:
        if (
            fact.tenant_id != caller.tenant_id
            or fact.caller_id != caller.caller_id
            or fact.client_id != caller.client_id
            or not fact.matches(entry)
            or scope_set_digest(fact.allowed_scopes) != fact.scope_digest
            or not set(claims.scope) <= set(fact.allowed_scopes)
        ):
            return False
        if (
            fact.state not in {FactState.ACTIVE, FactState.RETIRING}
            or not lifecycle_is_usable(
                fact.verification_key_state,
                fact.verification_key_not_before,
                fact.verification_key_not_after,
                now,
            )
            or now >= fact.expires_at
            or (
                fact.verification_key_not_after is not None
                and fact.expires_at > fact.verification_key_not_after
            )
        ):
            raise IdentityVerificationError(VerificationReason.DELEGATION_INACTIVE)
        return True

    def _actor_context(
        self,
        claims: CallerActorClaims,
        key: SigningKeyFact,
        authenticated_client_id: str,
        session: SessionIdentity,
        not_after: datetime,
    ) -> ActorContext:
        return ActorContext(
            source=ActorSource.CALLER_ASSERTION,
            actor_issuer=claims.issuer,
            actor_subject=claims.subject,
            authenticated_client_id=authenticated_client_id,
            end_user=claims.end_user,
            agent=claims.agent,
            session=session,
            delegation_chain=claims.delegation_chain,
            assertion_audience=claims.audience,
            assertion_key_id=key.key_id,
            assertion_key_fingerprint=key_fingerprint(key),
            assertion_scope_digest=scope_set_digest(claims.scope),
            actor_context_not_after=not_after,
        )

    def _validate_hints(
        self,
        hints: ActorHints,
        claims: CallerActorClaims,
        verified_session: SessionIdentity,
    ) -> None:
        values = (
            (hints.end_user, claims.end_user),
            (hints.agent, claims.agent),
            (hints.session, verified_session),
            (hints.delegation_chain, claims.delegation_chain),
        )
        for hint, verified in values:
            if hint is not HINT_OMITTED and hint != verified:
                raise IdentityVerificationError(VerificationReason.HINT_REJECTED)

    def _caller_only(
        self,
        caller: AuthenticatedCaller,
        workspace_id: str,
        hints: ActorHints,
        server_session: SessionFact | None,
        now: datetime,
    ) -> VerifiedActor:
        if hints.has_explicit_value or server_session is not None:
            raise IdentityVerificationError(VerificationReason.HINT_REJECTED)
        context = ActorContext(
            source=ActorSource.CALLER_ONLY,
            actor_issuer=None,
            actor_subject=None,
            authenticated_client_id=caller.client_id,
            end_user=None,
            agent=None,
            session=None,
            delegation_chain=(),
            assertion_audience=None,
            assertion_key_id=None,
            assertion_key_fingerprint=None,
            assertion_scope_digest=None,
            actor_context_not_after=caller.not_after,
        )
        return VerifiedActor(
            authenticated_caller=caller,
            workspace_id=workspace_id,
            actor_context=context,
            evidence=self._evidence(None, now),
            effective_scopes=caller.scopes,
        )

    def _evidence(
        self, claims: CallerActorClaims | None, now: datetime
    ) -> ActorVerificationEvidence:
        return evidence(
            claims,
            now,
            self._library_version,
            self._instance_id,
            self._request_id,
        )
