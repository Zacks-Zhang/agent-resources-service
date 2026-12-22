from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from .artifact_digest import file_digest
from .artifact_errors import ArtifactNotFound, ContentDigestMismatch
from .artifact_scope import CallerScope, ensure_bounded, ensure_digest

__all__ = ["ArtifactRecord", "ArtifactStore", "InMemoryArtifactStore"]
_MAX_SIZE = (1 << 63) - 1


def _require_caller(caller: object) -> None:
    if not isinstance(caller, CallerScope):
        raise TypeError("caller must be a CallerScope")


@dataclass(frozen=True, slots=True)
class ArtifactRecord:
    caller: CallerScope
    content_digest: str
    size_bytes: int

    def __post_init__(self) -> None:
        _require_caller(self.caller)
        ensure_digest(self.content_digest, "content_digest")
        ensure_bounded(self.size_bytes, "size_bytes", minimum=0, maximum=_MAX_SIZE)


class ArtifactStore(Protocol):
    def put(self, caller: CallerScope, expected_digest: str, content: bytes) -> ArtifactRecord: ...

    def get(self, caller: CallerScope, content_digest: str) -> bytes: ...


class InMemoryArtifactStore:
    __slots__ = ("_objects",)

    def __init__(self) -> None:
        self._objects: dict[tuple[str, str, str], bytes] = {}

    def put(self, caller: CallerScope, expected_digest: str, content: bytes) -> ArtifactRecord:
        _require_caller(caller)
        ensure_digest(expected_digest, "expected_digest")
        if type(content) is not bytes:
            raise TypeError("content must be bytes")
        if file_digest(content) != expected_digest:
            raise ContentDigestMismatch()

        key = (*caller.key, expected_digest)
        if key in self._objects:
            existing = self._objects[key]
            if type(existing) is not bytes or existing != content:
                raise ContentDigestMismatch()
            return ArtifactRecord(caller, expected_digest, len(content))

        self._objects[key] = content
        return ArtifactRecord(caller, expected_digest, len(content))

    def get(self, caller: CallerScope, content_digest: str) -> bytes:
        _require_caller(caller)
        ensure_digest(content_digest, "content_digest")
        key = (*caller.key, content_digest)
        if key not in self._objects:
            raise ArtifactNotFound()

        content = self._objects[key]
        if type(content) is not bytes or file_digest(content) != content_digest:
            raise ContentDigestMismatch()
        return content
