"""Skill 发布实体与发布状态机。

公开构造器只接受未验证状态；verified/published/deprecated 只能由 verifier
签发 capability 后的内部 factory 或经过重新验签的 rehydrate 路径生成。
"""

from __future__ import annotations

import weakref
from dataclasses import dataclass, fields, replace
from datetime import datetime
from enum import StrEnum
from threading import Lock
from typing import cast

from .artifact_scope import (
    CallerScope,
    ensure_aware,
    ensure_digest,
    ensure_identifier,
    ensure_nonempty,
    ensure_optional_aware,
    ensure_positive,
    require_instance,
)
from .release_evidence import (
    EvidenceKind,
    EvidenceReference,
    EvidenceVerificationError,
    EvidenceVerificationTarget,
    EvidenceVerifier,
    PublishEvidence,
)
from .release_proof import (
    VerificationProof,
    VerifiedEvidence,
    _consume_verified_capability,
    _is_issued_capability,
)

__all__ = [
    "EvidenceKind",
    "EvidenceReference",
    "PublishEvidence",
    "ReleaseRecovery",
    "ReleaseState",
    "RevocationFactReference",
    "SkillRelease",
    "next_states",
]


class ReleaseState(StrEnum):
    """发布状态机的节点；顺序即推进顺序。"""

    DRAFT = "draft"
    RESOLVING = "resolving"
    SCANNING = "scanning"
    VERIFIED = "verified"
    PUBLISHED = "published"
    DEPRECATED = "deprecated"


_TRANSITIONS: dict[ReleaseState, tuple[ReleaseState, ...]] = {
    ReleaseState.DRAFT: (ReleaseState.RESOLVING,),
    ReleaseState.RESOLVING: (ReleaseState.SCANNING,),
    ReleaseState.SCANNING: (ReleaseState.VERIFIED,),
    ReleaseState.VERIFIED: (ReleaseState.PUBLISHED,),
    ReleaseState.PUBLISHED: (ReleaseState.DEPRECATED,),
    ReleaseState.DEPRECATED: (),
}

_VERIFIED_STATES = frozenset(
    {ReleaseState.VERIFIED, ReleaseState.PUBLISHED, ReleaseState.DEPRECATED}
)


def next_states(state: ReleaseState) -> tuple[ReleaseState, ...]:
    """返回给定状态允许推进到的下一批状态。"""

    require_instance(state, ReleaseState, "state")
    return _TRANSITIONS[state]


@dataclass(frozen=True, slots=True)
class RevocationFactReference:
    """撤销事实索引的正交引用位；不表达对象自身的撤销状态。"""

    index_ref: str
    index_digest: str
    watermark: int

    def __post_init__(self) -> None:
        ensure_nonempty(self.index_ref, "index_ref")
        ensure_digest(self.index_digest, "index_digest")
        ensure_positive(self.watermark, "watermark")

    def to_mapping(self) -> dict[str, object]:
        return {
            "revocation_index_ref": self.index_ref,
            "revocation_index_digest": self.index_digest,
            "revocation_watermark": self.watermark,
        }


@dataclass(frozen=True, slots=True)
class ReleaseRecovery:
    """持久化/重建输入；verified 状态仍须由 rehydrate 重新验签。"""

    caller: CallerScope
    release_id: str
    skill_id: str
    version_id: str
    lock_reference: str
    state: ReleaseState
    proof: VerificationProof | None
    created_at: datetime
    updated_at: datetime
    published_at: datetime | None = None
    deprecated_at: datetime | None = None
    revocation_reference: RevocationFactReference | None = None


@dataclass(frozen=True, slots=True, weakref_slot=True)
class SkillRelease:
    """发布实体：固定 root SkillVersion 与 SkillLock 引用。"""

    caller: CallerScope
    release_id: str
    skill_id: str
    version_id: str
    lock_reference: str
    state: ReleaseState
    proof: VerificationProof | None
    created_at: datetime
    updated_at: datetime
    published_at: datetime | None = None
    deprecated_at: datetime | None = None
    revocation_reference: RevocationFactReference | None = None

    def __post_init__(self) -> None:
        self._validate_fields(allow_verified=False)

    def _validate_fields(self, *, allow_verified: bool) -> None:
        require_instance(self.caller, CallerScope, "caller")
        ensure_identifier(self.release_id, "release_id")
        ensure_identifier(self.skill_id, "skill_id")
        ensure_identifier(self.version_id, "version_id")
        ensure_nonempty(self.lock_reference, "lock_reference")
        require_instance(self.state, ReleaseState, "state")
        ensure_aware(self.created_at, "created_at")
        ensure_aware(self.updated_at, "updated_at")
        ensure_optional_aware(self.published_at, "published_at")
        ensure_optional_aware(self.deprecated_at, "deprecated_at")
        if self.revocation_reference is not None:
            require_instance(
                self.revocation_reference, RevocationFactReference, "revocation_reference"
            )
        if self.state in _VERIFIED_STATES:
            if not allow_verified:
                raise ValueError(
                    "verified release states require a verifier-issued factory or rehydrate"
                )
        elif self.proof is not None:
            raise ValueError("server proof is only allowed after verification")

    @property
    def evidence(self) -> PublishEvidence | None:
        return self.proof.evidence if self.proof is not None else None

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.caller.tenant_id, self.caller.caller_id, self.release_id)

    def _recovery(self) -> ReleaseRecovery:
        return ReleaseRecovery(
            caller=self.caller,
            release_id=self.release_id,
            skill_id=self.skill_id,
            version_id=self.version_id,
            lock_reference=self.lock_reference,
            state=self.state,
            proof=self.proof,
            created_at=self.created_at,
            updated_at=self.updated_at,
            published_at=self.published_at,
            deprecated_at=self.deprecated_at,
            revocation_reference=self.revocation_reference,
        )

    def can_advance_to(
        self,
        target: ReleaseState,
        *,
        proof: VerificationProof | None = None,
        verifier: EvidenceVerifier | None = None,
        content_digest: str | None = None,
    ) -> bool:
        """目标状态是否可达；verified 需要匹配的服务端 proof。"""

        if target not in next_states(self.state):
            return False
        if self.state in _VERIFIED_STATES and not _is_trusted_release(self):
            return False
        if target is ReleaseState.VERIFIED:
            if proof is None or verifier is None or content_digest is None:
                return False
            verification_target = self._verification_target(content_digest)
            try:
                capability = verifier.verify(proof, target=verification_target)
            except EvidenceVerificationError:
                return False
            return _is_issued_capability(capability, target=verification_target, proof=proof)
        return True

    def advance(
        self,
        target: ReleaseState,
        *,
        at: datetime,
        proof: VerificationProof | None = None,
        verifier: EvidenceVerifier | None = None,
        content_digest: str | None = None,
    ) -> SkillRelease:
        """按状态机推进；verified 只接受 verifier capability 驱动的 factory。"""

        ensure_aware(at, "at")
        if target not in next_states(self.state):
            raise ValueError(f"release cannot advance from {self.state.value} to {target.value}")
        if self.state in _VERIFIED_STATES and not _is_trusted_release(self):
            raise EvidenceVerificationError("verified release was not created by verifier factory")
        if target is ReleaseState.VERIFIED:
            if proof is None or verifier is None or content_digest is None:
                raise ValueError("verified transition requires proof and verifier")
            ensure_digest(content_digest, "content_digest")
            verification_target = self._verification_target(content_digest)
            capability = verifier.verify(proof, target=verification_target)
            recovery = replace(
                self._recovery(), state=ReleaseState.VERIFIED, proof=proof, updated_at=at
            )
            return _assemble_verified(recovery, capability, proof, verification_target)
        if proof is not None or verifier is not None or content_digest is not None:
            raise ValueError("verification proof is only accepted for verified transition")
        if target is ReleaseState.PUBLISHED:
            recovery = replace(
                self._recovery(),
                state=target,
                published_at=at,
                updated_at=at,
            )
            return _assemble_trusted_transition(recovery)
        if target is ReleaseState.DEPRECATED:
            recovery = replace(
                self._recovery(),
                state=target,
                deprecated_at=at,
                updated_at=at,
            )
            return _assemble_trusted_transition(recovery)
        return replace(self, state=target, updated_at=at)

    @classmethod
    def rehydrate(
        cls,
        recovery: ReleaseRecovery,
        *,
        verifier: EvidenceVerifier | None = None,
        content_digest: str | None = None,
    ) -> SkillRelease:
        """从持久化输入重建；最终状态必须重新由 verifier 验签 proof。"""

        require_instance(recovery, ReleaseRecovery, "recovery")
        if recovery.state in _VERIFIED_STATES:
            if recovery.proof is None or verifier is None or content_digest is None:
                raise ValueError("verified rehydrate requires proof and verifier")
            verification_target = EvidenceVerificationTarget(
                scope=recovery.caller,
                skill_id=recovery.skill_id,
                version_id=recovery.version_id,
                content_digest=content_digest,
                lock_reference=recovery.lock_reference,
            )
            capability = verifier.verify(recovery.proof, target=verification_target)
            return _assemble_verified(recovery, capability, recovery.proof, verification_target)
        return _assemble_unverified(recovery)

    def _verification_target(self, content_digest: str) -> EvidenceVerificationTarget:
        return EvidenceVerificationTarget(
            scope=self.caller,
            skill_id=self.skill_id,
            version_id=self.version_id,
            content_digest=content_digest,
            lock_reference=self.lock_reference,
        )

    def to_mapping(self) -> dict[str, object]:
        revocation = (
            self.revocation_reference.to_mapping()
            if self.revocation_reference is not None
            else {
                "revocation_index_ref": None,
                "revocation_index_digest": None,
                "revocation_watermark": None,
            }
        )
        return {
            "release_id": self.release_id,
            "skill_id": self.skill_id,
            "version_id": self.version_id,
            "lock_reference": self.lock_reference,
            "state": self.state.value,
            "evidence": self.evidence.to_mapping() if self.evidence is not None else None,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "published_at": self.published_at.isoformat() if self.published_at else None,
            "deprecated_at": self.deprecated_at.isoformat() if self.deprecated_at else None,
            **revocation,
        }


_TRUSTED_LOCK = Lock()
_TRUSTED_VERIFIED_RELEASES: dict[
    int,
    tuple[
        weakref.ReferenceType[SkillRelease],
        tuple[str, EvidenceVerificationTarget, PublishEvidence],
    ],
] = {}


def _mark_trusted(release: SkillRelease) -> None:
    proof = cast(VerificationProof, release.proof)
    snapshot = (proof.signature, proof.target, proof.evidence)
    key = id(release)

    def _remove(_ref: weakref.ReferenceType[SkillRelease]) -> None:
        with _TRUSTED_LOCK:
            _TRUSTED_VERIFIED_RELEASES.pop(key, None)

    with _TRUSTED_LOCK:
        _TRUSTED_VERIFIED_RELEASES[key] = (weakref.ref(release, _remove), snapshot)


def _is_trusted_release(release: SkillRelease) -> bool:
    proof = release.proof
    if not isinstance(proof, VerificationProof):
        return False
    with _TRUSTED_LOCK:
        entry = _TRUSTED_VERIFIED_RELEASES.get(id(release))
        if entry is None or entry[0]() is not release:
            return False
        signature, target, evidence = entry[1]
    return proof.signature == signature and proof.target == target and proof.evidence == evidence


def _assemble_common(recovery: ReleaseRecovery, *, allow_verified: bool) -> SkillRelease:
    release = object.__new__(SkillRelease)
    for field in fields(SkillRelease):
        object.__setattr__(release, field.name, getattr(recovery, field.name))
    release._validate_fields(allow_verified=allow_verified)
    return release


def _assemble_unverified(recovery: ReleaseRecovery) -> SkillRelease:
    return _assemble_common(recovery, allow_verified=False)


def _assemble_verified(
    recovery: ReleaseRecovery,
    capability: VerifiedEvidence,
    proof: VerificationProof,
    target: EvidenceVerificationTarget,
) -> SkillRelease:
    _consume_verified_capability(capability, target=target, proof=proof)
    release = _assemble_common(recovery, allow_verified=True)
    _mark_trusted(release)
    return release


def _assemble_trusted_transition(recovery: ReleaseRecovery) -> SkillRelease:
    release = _assemble_common(recovery, allow_verified=True)
    _mark_trusted(release)
    return release
