from __future__ import annotations


class TrustRegistryError(Exception):
    """Base error with a fixed, non-sensitive message."""


class SignatureVerificationError(TrustRegistryError):
    def __init__(self) -> None:
        super().__init__("trust signature verification failed")


class IdempotencyConflict(TrustRegistryError):
    def __init__(self) -> None:
        super().__init__("request_id was reused with different semantics")


class SequenceConflict(TrustRegistryError):
    def __init__(self) -> None:
        super().__init__("trust sequence conflict")


class RegistryIntegrityError(TrustRegistryError):
    def __init__(self, code: str | None = None) -> None:
        suffix = f" [{code}]" if code else ""
        super().__init__(f"trust registry integrity failure{suffix}")
