"""签名 key 生命周期：追加写、revision 严格 +1、REVOKED 终态。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from uuid import uuid4

from ars.domains.mcp.application.ports import SigningKeyRepository
from ars.domains.mcp.domain.errors import SigningKeyTransitionInvalid
from ars.domains.mcp.domain.keys import KeyEvent, KeyState, SigningKey, assert_transition
from ars.domains.mcp.domain.ports import Clock

REGISTERED_REASON = "registered"


@dataclass(frozen=True, slots=True)
class KeyRegistration:
    """注册新 key 所需的全部事实；私钥由 KMS/私钥提供者持有，不落库。"""

    key_id: str
    public_jwk: Mapping[str, object]
    not_before: datetime
    not_after: datetime
    retire_at: datetime | None
    evidence_ref: str


class SigningKeyService:
    """ACTIVE → RETIRING → REVOKED 的唯一应用入口。"""

    def __init__(self, *, keys: SigningKeyRepository, clock: Clock) -> None:
        self._keys = keys
        self._clock = clock

    async def register(self, registration: KeyRegistration) -> SigningKey:
        if await self._keys.current_key(registration.key_id) is not None:
            raise SigningKeyTransitionInvalid("signing key id already exists")
        key = SigningKey(
            key_id=registration.key_id,
            key_revision=1,
            public_key_jwk=registration.public_jwk,
            state=KeyState.ACTIVE,
            not_before=registration.not_before,
            not_after=registration.not_after,
            retire_at=registration.retire_at,
            evidence_ref=registration.evidence_ref,
        )
        event = KeyEvent(
            event_id=str(uuid4()),
            key_id=key.key_id,
            key_revision=key.key_revision,
            state=KeyState.ACTIVE,
            effective_at=self._clock.now(),
            revocation_id=None,
            reason=REGISTERED_REASON,
            evidence_ref=registration.evidence_ref,
        )
        await self._keys.append_key(key, event, previous=None)
        return key

    async def retire(self, key_id: str, *, reason: str, evidence_ref: str) -> SigningKey:
        current = await self._require_current(key_id)
        retired = replace(
            current,
            key_revision=current.key_revision + 1,
            state=KeyState.RETIRING,
            retire_at=self._clock.now(),
            evidence_ref=evidence_ref,
            supersedes_revision=current.key_revision,
        )
        assert_transition(current, retired)
        await self._append(current, retired, reason=reason, evidence_ref=evidence_ref)
        return retired

    async def revoke(
        self, key_id: str, *, reason: str, evidence_ref: str, revocation_id: str
    ) -> SigningKey:
        current = await self._require_current(key_id)
        if current.state is KeyState.REVOKED:
            raise SigningKeyTransitionInvalid("revoked signing key cannot transition again")
        revoked = replace(
            current,
            key_revision=current.key_revision + 1,
            state=KeyState.REVOKED,
            revocation_id=revocation_id,
            revocation_reason=reason,
            evidence_ref=evidence_ref,
            supersedes_revision=current.key_revision,
        )
        assert_transition(current, revoked)
        await self._append(
            current,
            revoked,
            reason=reason,
            evidence_ref=evidence_ref,
            revocation_id=revocation_id,
        )
        return revoked

    async def _require_current(self, key_id: str) -> SigningKey:
        current = await self._keys.current_key(key_id)
        if current is None:
            raise SigningKeyTransitionInvalid("signing key is not registered")
        return current

    async def _append(
        self,
        previous: SigningKey,
        current: SigningKey,
        *,
        reason: str,
        evidence_ref: str,
        revocation_id: str | None = None,
    ) -> None:
        event = KeyEvent(
            event_id=str(uuid4()),
            key_id=current.key_id,
            key_revision=current.key_revision,
            state=current.state,
            effective_at=self._clock.now(),
            revocation_id=revocation_id,
            reason=reason,
            evidence_ref=evidence_ref,
        )
        await self._keys.append_key(current, event, previous=previous)
