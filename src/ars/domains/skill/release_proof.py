from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import weakref
from dataclasses import dataclass
from datetime import datetime
from typing import Any, NoReturn, cast

from ars.contracts.canonicalization import canonical_bytes

from .release_evidence import (
    EvidenceRecordReader,
    EvidenceRecordResolver,
    EvidenceVerificationError,
    EvidenceVerificationTarget,
    PublishEvidence,
    _snapshot_datetime,
    _snapshot_publish_evidence,
    _snapshot_target,
)

__all__ = ["VerificationRequest", "VerificationAuthority", "VerificationProof", "VerifiedEvidence"]

_ERROR = "release evidence verification failed"
_DOMAIN = b"ars.skill.release-proof.v1\x00"
_PROOF_ID = re.compile(r"proof-[0-9a-f]{32}")
_SIGNATURE = re.compile(r"[0-9a-f]{64}")


def _reject() -> NoReturn:
    raise EvidenceVerificationError(_ERROR)


@dataclass(frozen=True, slots=True)
class VerificationRequest:
    target: EvidenceVerificationTarget
    references: PublishEvidence
    issued_at: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "target", _snapshot_target(self.target))
        object.__setattr__(self, "references", _snapshot_publish_evidence(self.references))
        object.__setattr__(self, "issued_at", _snapshot_datetime(self.issued_at, "issued_at"))


@dataclass(frozen=True, slots=True)
class _ProofState:
    proof_id: str
    target: EvidenceVerificationTarget
    evidence: PublishEvidence
    issued_at: datetime
    signature: str


class VerificationProof:
    __slots__ = ("_proof_id", "_target", "_evidence", "_issued_at", "_signature")

    def __new__(cls, *args: object, **kwargs: object) -> NoReturn:
        raise TypeError("VerificationProof cannot be constructed publicly")

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("VerificationProof is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("VerificationProof is immutable")

    @property
    def proof_id(self) -> str:
        return cast(str, self._proof_id)

    @property
    def target(self) -> EvidenceVerificationTarget:
        return cast(EvidenceVerificationTarget, self._target)

    @property
    def evidence(self) -> PublishEvidence:
        return cast(PublishEvidence, self._evidence)

    @property
    def issued_at(self) -> datetime:
        return cast(datetime, self._issued_at)

    @property
    def signature(self) -> str:
        return cast(str, self._signature)

    @classmethod
    def from_stored(
        cls,
        *,
        proof_id: str,
        target: EvidenceVerificationTarget,
        evidence: PublishEvidence,
        issued_at: datetime,
        signature: str,
    ) -> VerificationProof:
        if type(proof_id) is not str or _PROOF_ID.fullmatch(proof_id) is None:
            raise ValueError("proof_id has an invalid format")
        if type(signature) is not str or _SIGNATURE.fullmatch(signature) is None:
            raise ValueError("signature has an invalid format")
        return _new_proof(
            _ProofState(
                proof_id,
                _snapshot_target(target),
                _snapshot_publish_evidence(evidence),
                _snapshot_datetime(issued_at, "issued_at"),
                signature,
            )
        )


def _new_proof(state: _ProofState) -> VerificationProof:
    proof = object.__new__(VerificationProof)
    object.__setattr__(proof, "_proof_id", state.proof_id)
    object.__setattr__(proof, "_target", state.target)
    object.__setattr__(proof, "_evidence", state.evidence)
    object.__setattr__(proof, "_issued_at", state.issued_at)
    object.__setattr__(proof, "_signature", state.signature)
    return proof


def _sign(
    secret: bytes,
    proof_id: str,
    target: EvidenceVerificationTarget,
    evidence: PublishEvidence,
    issued_at: datetime,
) -> str:
    issued = issued_at.isoformat(timespec="microseconds").replace("+00:00", "Z")
    claims = {
        "proof_version": 1,
        "proof_id": proof_id,
        "target": {
            "scope": {
                "tenant_id": target.scope.tenant_id,
                "caller_id": target.scope.caller_id,
            },
            "skill_id": target.skill_id,
            "version_id": target.version_id,
            "content_digest": target.content_digest,
            "lock_reference": target.lock_reference,
        },
        "evidence": evidence.to_mapping(),
        "issued_at": issued,
    }
    message = _DOMAIN + canonical_bytes(claims)
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def _read_state(proof: VerificationProof) -> _ProofState:
    try:
        proof_id = proof._proof_id
        target = _snapshot_target(proof._target)
        evidence = _snapshot_publish_evidence(proof._evidence)
        issued_at = _snapshot_datetime(proof._issued_at, "issued_at")
        signature = proof._signature
    except Exception:
        _reject()
    if type(proof_id) is not str or _PROOF_ID.fullmatch(proof_id) is None:
        _reject()
    if type(signature) is not str or _SIGNATURE.fullmatch(signature) is None:
        _reject()
    return _ProofState(proof_id, target, evidence, issued_at, signature)


_CapabilityRecord = tuple[VerificationProof, _ProofState]


_CAPABILITIES: Any = weakref.WeakKeyDictionary()
_CONSUMED: Any = weakref.WeakSet()
_CAPABILITY_LOCK = threading.Lock()


class VerifiedEvidence:
    __slots__ = ("__weakref__",)

    def __new__(cls, *args: object, **kwargs: object) -> NoReturn:
        raise TypeError("VerifiedEvidence cannot be constructed publicly")

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("VerifiedEvidence is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("VerifiedEvidence is immutable")

    def _record(self) -> _CapabilityRecord:
        with _CAPABILITY_LOCK:
            return cast(_CapabilityRecord, _CAPABILITIES.get(self))

    @property
    def proof_id(self) -> str:
        return self._record()[1].proof_id

    @property
    def target(self) -> EvidenceVerificationTarget:
        return _snapshot_target(self._record()[1].target)

    def consume(
        self,
        *,
        proof: VerificationProof,
        target: EvidenceVerificationTarget,
    ) -> PublishEvidence:
        if type(proof) is not VerificationProof:
            raise TypeError("proof must be a VerificationProof")
        if type(target) is not EvidenceVerificationTarget:
            raise TypeError("target must be an EvidenceVerificationTarget")
        requested = _snapshot_target(target)
        with _CAPABILITY_LOCK:
            record = _CAPABILITIES.get(self)
            if record is None or self in _CONSUMED:
                _reject()
            if proof is not record[0]:
                _reject()
            current = _read_state(proof)
            if current != record[1] or requested != record[1].target:
                _reject()
            evidence = _snapshot_publish_evidence(record[1].evidence)
            _CONSUMED.add(self)
        return evidence


def _issue_capability(proof: VerificationProof, state: _ProofState) -> VerifiedEvidence:
    capability = object.__new__(VerifiedEvidence)
    with _CAPABILITY_LOCK:
        _CAPABILITIES[capability] = (proof, state)
    return capability


class VerificationAuthority:
    __slots__ = ("_secret", "_reader")

    def __init__(self, secret: bytes, reader: EvidenceRecordReader) -> None:
        if type(secret) is not bytes:
            raise TypeError("secret must be exact bytes")
        if len(secret) < hashlib.sha256().digest_size:
            raise ValueError("secret must contain at least 32 bytes")
        object.__setattr__(self, "_secret", secret)
        object.__setattr__(self, "_reader", reader)

    def issue(self, request: VerificationRequest) -> VerificationProof:
        if type(request) is not VerificationRequest:
            raise TypeError("request must be a VerificationRequest")
        target = _snapshot_target(request.target)
        references = _snapshot_publish_evidence(request.references)
        issued_at = _snapshot_datetime(request.issued_at, "issued_at")
        evidence = EvidenceRecordResolver(self._reader).resolve(
            target=target, references=references
        )
        proof_id = "proof-" + secrets.token_hex(16)
        signature = _sign(self._secret, proof_id, target, evidence, issued_at)
        return _new_proof(_ProofState(proof_id, target, evidence, issued_at, signature))

    def verify(
        self,
        proof: VerificationProof,
        *,
        target: EvidenceVerificationTarget,
    ) -> VerifiedEvidence:
        if type(proof) is not VerificationProof:
            raise TypeError("proof must be a VerificationProof")
        if type(target) is not EvidenceVerificationTarget:
            raise TypeError("target must be an EvidenceVerificationTarget")
        requested = _snapshot_target(target)
        state = _read_state(proof)
        if state.target != requested:
            _reject()
        expected = _sign(
            self._secret,
            state.proof_id,
            state.target,
            state.evidence,
            state.issued_at,
        )
        if not hmac.compare_digest(expected, state.signature):
            _reject()
        return _issue_capability(proof, state)
