"""Skill 发布实体与发布状态机。

verified 只能通过服务端 verifier 签发并验真的 proof 进入；裸证据引用不是
transition 输入。撤销不是发布对象的状态字段，只保留正交索引引用位。
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum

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
from .release_proof import VerificationProof

__all__ = [
    "EvidenceKind",
    "EvidenceReference",
    "PublishEvidence",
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
            if not isinstance(self.proof, VerificationProof):
                raise ValueError("verified release states require a server proof")
            if (
                self.proof.scope.key != self.caller.key
                or self.proof.skill_id != self.skill_id
                or self.proof.version_id != self.version_id
                or not self.proof.evidence.complete
            ):
                raise ValueError("server proof does not match the release")
        elif self.proof is not None:
            raise ValueError("server proof is only allowed after verification")

    @property
    def evidence(self) -> PublishEvidence | None:
        return self.proof.evidence if self.proof is not None else None

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.caller.tenant_id, self.caller.caller_id, self.release_id)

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
        if target is ReleaseState.VERIFIED:
            if proof is None or verifier is None or content_digest is None:
                return False
            verification_target = EvidenceVerificationTarget(
                scope=self.caller,
                skill_id=self.skill_id,
                version_id=self.version_id,
                content_digest=content_digest,
            )
            try:
                verifier.verify(proof, target=verification_target)
            except EvidenceVerificationError:
                return False
            return True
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
        """按固定状态机推进；verified 只接受服务端签发的 proof。"""

        ensure_aware(at, "at")
        if target not in next_states(self.state):
            raise ValueError(f"release cannot advance from {self.state.value} to {target.value}")
        if target is ReleaseState.VERIFIED:
            if proof is None or verifier is None or content_digest is None:
                raise ValueError("verified transition requires proof and verifier")
            ensure_digest(content_digest, "content_digest")
            verification_target = EvidenceVerificationTarget(
                scope=self.caller,
                skill_id=self.skill_id,
                version_id=self.version_id,
                content_digest=content_digest,
            )
            evidence = verifier.verify(proof, target=verification_target)
            if evidence != proof.evidence or not evidence.complete:
                raise EvidenceVerificationError("verified evidence does not match the proof")
            return replace(self, state=target, proof=proof, updated_at=at)
        if proof is not None or verifier is not None or content_digest is not None:
            raise ValueError("verification proof is only accepted for verified transition")
        if target is ReleaseState.PUBLISHED:
            return replace(self, state=target, published_at=at, updated_at=at)
        if target is ReleaseState.DEPRECATED:
            return replace(self, state=target, deprecated_at=at, updated_at=at)
        return replace(self, state=target, updated_at=at)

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
