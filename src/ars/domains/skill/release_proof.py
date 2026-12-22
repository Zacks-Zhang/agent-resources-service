from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import weakref
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import NoReturn, cast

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
        return _snapshot_target(self._target)

    @property
    def evidence(self) -> PublishEvidence:
        return _snapshot_publish_evidence(self._evidence)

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
    for name in VerificationProof.__slots__:
        object.__setattr__(proof, name, getattr(state, name[1:]))
    return proof


def _sign(secret: bytes, state: _ProofState) -> str:
    issued = state.issued_at.isoformat(timespec="microseconds").replace("+00:00", "Z")
    claims = {
        "proof_version": 1,
        "proof_id": state.proof_id,
        "target": asdict(state.target),
        "evidence": state.evidence.to_mapping(),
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


_CAPABILITIES: dict[int, _CapabilityRecord] = {}
_CONSUMED: set[int] = set()
_CAPABILITY_LOCK = threading.RLock()


def _forget(key: int) -> None:
    with _CAPABILITY_LOCK:
        _CAPABILITIES.pop(key, None)
        _CONSUMED.discard(key)


class VerifiedEvidence:
    __slots__ = ("__weakref__",)

    def __new__(cls, *args: object, **kwargs: object) -> NoReturn:
        raise TypeError("VerifiedEvidence cannot be constructed publicly")

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("VerifiedEvidence is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("VerifiedEvidence is immutable")

    def consume(
        self,
        *,
        proof: VerificationProof,
        target: EvidenceVerificationTarget,
    ) -> PublishEvidence:
        if type(self) is not VerifiedEvidence:
            _reject()
        if type(proof) is not VerificationProof:
            raise TypeError("proof must be a VerificationProof")
        if type(target) is not EvidenceVerificationTarget:
            raise TypeError("target must be an EvidenceVerificationTarget")
        requested = _snapshot_target(target)
        with _CAPABILITY_LOCK:
            key = id(self)
            record = _CAPABILITIES.get(key)
            if record is None or key in _CONSUMED:
                _reject()
            if proof is not record[0]:
                _reject()
            current = _read_state(proof)
            if current != record[1] or requested != record[1].target:
                _reject()
            evidence = _snapshot_publish_evidence(record[1].evidence)
            _CONSUMED.add(key)
        return evidence


def _issue_capability(proof: VerificationProof, state: _ProofState) -> VerifiedEvidence:
    capability = object.__new__(VerifiedEvidence)
    key = id(capability)
    with _CAPABILITY_LOCK:
        weakref.finalize(capability, _forget, key)
        _CAPABILITIES[key] = (proof, state)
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
        unsigned = _ProofState(proof_id, target, evidence, issued_at, "")
        signature = _sign(self._secret, unsigned)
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
        expected = _sign(self._secret, state)
        if not hmac.compare_digest(expected, state.signature):
            _reject()
        return _issue_capability(proof, state)
