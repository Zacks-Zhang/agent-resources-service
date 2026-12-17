"""服务端证据 verifier 与不可由客户端构造的内部 proof。"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime
from typing import cast

from ars.contracts.canonicalization import canonical_bytes

from .artifact_scope import CallerScope
from .release_evidence import (
    EvidenceKind,
    EvidenceRecord,
    EvidenceRecordReader,
    EvidenceReference,
    EvidenceVerificationError,
    EvidenceVerificationTarget,
    PublishEvidence,
    VerificationRequest,
)
from .scan_models import ScanVerdict

__all__ = ["VerificationAuthority", "VerificationProof"]

_MIN_SECRET_BYTES = 32


@dataclass(frozen=True, slots=True)
class _ProofClaims:
    target: EvidenceVerificationTarget
    evidence: PublishEvidence
    issued_at: datetime


class VerificationProof:
    """不可由客户端直接构造的 proof；只能由 ``VerificationAuthority`` 签发。"""

    __slots__ = ("_proof_id", "_target", "_evidence", "_issued_at", "_signature")

    def __new__(cls, *args: object, **kwargs: object) -> VerificationProof:
        raise TypeError("VerificationProof must be issued by VerificationAuthority")

    @property
    def proof_id(self) -> str:
        return self._proof_id

    @property
    def target(self) -> EvidenceVerificationTarget:
        return self._target

    @property
    def scope(self) -> CallerScope:
        return self._target.scope

    @property
    def skill_id(self) -> str:
        return self._target.skill_id

    @property
    def version_id(self) -> str:
        return self._target.version_id

    @property
    def content_digest(self) -> str:
        return self._target.content_digest

    @property
    def evidence(self) -> PublishEvidence:
        return self._evidence

    @property
    def issued_at(self) -> datetime:
        return self._issued_at

    @property
    def signature(self) -> str:
        return self._signature


def _proof_payload(claims: _ProofClaims) -> dict[str, object]:
    target = claims.target
    return {
        "proof_version": 1,
        "scope": {"tenant_id": target.scope.tenant_id, "caller_id": target.scope.caller_id},
        "skill_id": target.skill_id,
        "version_id": target.version_id,
        "content_digest": target.content_digest,
        "evidence": claims.evidence.to_mapping(),
        "issued_at": claims.issued_at.isoformat(),
    }


def _new_proof(proof_id: str, claims: _ProofClaims, signature: str) -> VerificationProof:
    proof = object.__new__(VerificationProof)
    for name, value in (
        ("_proof_id", proof_id),
        ("_target", claims.target),
        ("_evidence", claims.evidence),
        ("_issued_at", claims.issued_at),
        ("_signature", signature),
    ):
        object.__setattr__(proof, name, value)
    return proof


class VerificationAuthority:
    """读取真实记录、校验绑定并签发 HMAC proof 的服务端 verifier。"""

    def __init__(self, *, secret: bytes, reader: EvidenceRecordReader) -> None:
        if not isinstance(secret, bytes) or len(secret) < _MIN_SECRET_BYTES:
            raise ValueError("verification secret must contain at least 32 bytes")
        self._secret = secret
        self._reader = reader

    def issue(self, request: VerificationRequest) -> VerificationProof:
        target = request.target
        references = request.references
        if not references.complete:
            raise EvidenceVerificationError("all three evidence references are required")
        expected = (
            (
                "dependency_closure",
                cast(EvidenceReference, references.dependency_closure),
                EvidenceKind.DEPENDENCY_CLOSURE,
            ),
            (
                "scan_report",
                cast(EvidenceReference, references.scan_report),
                EvidenceKind.SKILL_SCAN,
            ),
            (
                "signature_provenance",
                cast(EvidenceReference, references.signature_provenance),
                EvidenceKind.SIGNATURE_PROVENANCE,
            ),
        )
        normalized: dict[str, EvidenceReference] = {}
        for name, reference, kind in expected:
            record = self._reader.load(
                scope=target.scope, kind=kind, reference_id=reference.reference_id
            )
            if record is None:
                raise EvidenceVerificationError(f"{name} record does not exist")
            self._validate_record(record, reference, target)
            normalized[name] = EvidenceReference(
                kind=record.kind, reference_id=record.reference_id, digest=record.digest
            )
        evidence = PublishEvidence(
            dependency_closure=normalized["dependency_closure"],
            scan_report=normalized["scan_report"],
            signature_provenance=normalized["signature_provenance"],
        )
        claims = _ProofClaims(target=target, evidence=evidence, issued_at=request.issued_at)
        signature = hmac.new(
            self._secret, canonical_bytes(_proof_payload(claims)), hashlib.sha256
        ).hexdigest()
        return _new_proof(f"proof-{signature[:32]}", claims, signature)

    def verify(
        self, proof: VerificationProof, *, target: EvidenceVerificationTarget
    ) -> PublishEvidence:
        if not isinstance(proof, VerificationProof):
            raise EvidenceVerificationError("verified transition requires a server proof")
        if proof.target != target:
            raise EvidenceVerificationError("proof does not match the target release")
        claims = _ProofClaims(
            target=proof.target, evidence=proof.evidence, issued_at=proof.issued_at
        )
        expected = hmac.new(
            self._secret, canonical_bytes(_proof_payload(claims)), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(proof.signature, expected):
            raise EvidenceVerificationError("proof signature is invalid")
        return proof.evidence

    @staticmethod
    def _validate_record(
        record: EvidenceRecord,
        reference: EvidenceReference,
        target: EvidenceVerificationTarget,
    ) -> None:
        if record.kind is not reference.kind:
            raise EvidenceVerificationError("evidence record kind mismatch")
        if record.scope.key != target.scope.key:
            raise EvidenceVerificationError("evidence record caller mismatch")
        if record.skill_id != target.skill_id or record.version_id != target.version_id:
            raise EvidenceVerificationError("evidence record version mismatch")
        if record.content_digest != target.content_digest:
            raise EvidenceVerificationError("evidence record content digest mismatch")
        if record.reference_id != reference.reference_id or record.digest != reference.digest:
            raise EvidenceVerificationError("evidence reference digest mismatch")
        if not record.verified:
            raise EvidenceVerificationError("evidence record is not verified")
        if record.kind is EvidenceKind.SKILL_SCAN and record.verdict is not ScanVerdict.PASSED:
            raise EvidenceVerificationError("scan evidence did not pass")
