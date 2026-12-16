"""内容寻址的 Skill 制品存储契约。

物理对象按 digest 存放并因此在同 digest 时物理去重；逻辑授权键始终包含 caller，
因此去重不得把一个 caller 的制品授权泄露给另一个 caller。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from .artifact_digest import file_digest
from .artifact_scope import CallerScope, ensure_digest, require_instance

__all__ = [
    "ArtifactBlob",
    "ArtifactGrant",
    "ArtifactStore",
    "InMemoryArtifactStore",
    "StoredArtifact",
]


@dataclass(frozen=True, slots=True)
class ArtifactBlob:
    """物理对象：按 digest 寻址，同 digest 的内容共享同一物理副本。"""

    content_digest: str
    size_bytes: int

    def __post_init__(self) -> None:
        ensure_digest(self.content_digest, "content_digest")
        if isinstance(self.size_bytes, bool) or not isinstance(self.size_bytes, int):
            raise TypeError("size_bytes must be an integer")
        if self.size_bytes < 0:
            raise ValueError("size_bytes must not be negative")

    @property
    def physical_key(self) -> str:
        """物理存储键：只含 digest，因此同 digest 天然物理去重。"""

        return f"sha256/{self.content_digest.split(':', 1)[1]}"


@dataclass(frozen=True, slots=True)
class ArtifactGrant:
    """逻辑授权键：始终包含 caller，故物理去重不构成跨 caller 授权。"""

    caller: CallerScope
    content_digest: str

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        ensure_digest(self.content_digest, "content_digest")

    @property
    def logical_key(self) -> tuple[str, str, str]:
        return (self.caller.tenant_id, self.caller.caller_id, self.content_digest)


@dataclass(frozen=True, slots=True)
class StoredArtifact:
    """一次存入的结果：物理对象与逻辑授权键。"""

    blob: ArtifactBlob
    grant: ArtifactGrant

    def __post_init__(self) -> None:
        require_instance(self.blob, ArtifactBlob, "blob")
        require_instance(self.grant, ArtifactGrant, "grant")
        if self.blob.content_digest != self.grant.content_digest:
            raise ValueError("blob and grant must reference the same content digest")


@runtime_checkable
class ArtifactStore(Protocol):
    """制品存储端口：内容寻址写入与按 caller 授权读取。"""

    def put(self, caller: CallerScope, content: bytes) -> StoredArtifact: ...

    def get(self, caller: CallerScope, content_digest: str) -> bytes: ...


class InMemoryArtifactStore:
    """内存实现：物理副本按 digest 去重，逻辑授权按 (caller, digest) 隔离。"""

    def __init__(self) -> None:
        self._blobs: dict[str, bytes] = {}
        self._grants: dict[tuple[str, str, str], str] = {}

    def put(self, caller: CallerScope, content: bytes) -> StoredArtifact:
        require_instance(caller, CallerScope, "caller")
        if not isinstance(content, bytes):
            raise TypeError("content must be bytes")
        digest = file_digest(content)
        self._blobs.setdefault(digest, content)
        grant = ArtifactGrant(caller=caller, content_digest=digest)
        self._grants[grant.logical_key] = digest
        return StoredArtifact(
            blob=ArtifactBlob(content_digest=digest, size_bytes=len(content)),
            grant=grant,
        )

    def get(self, caller: CallerScope, content_digest: str) -> bytes:
        require_instance(caller, CallerScope, "caller")
        ensure_digest(content_digest, "content_digest")
        grant = ArtifactGrant(caller=caller, content_digest=content_digest)
        if grant.logical_key not in self._grants:
            raise KeyError("artifact is not authorized for this caller")
        return self._blobs[content_digest]

    def physical_copy_count(self, content_digest: str) -> int:
        """返回该 digest 持有的物理副本数；同 digest 恒为 0 或 1。"""

        ensure_digest(content_digest, "content_digest")
        return 1 if content_digest in self._blobs else 0

    def grant_count(self, content_digest: str) -> int:
        """返回该 digest 的逻辑授权数；不同 caller 各持一份授权。"""

        ensure_digest(content_digest, "content_digest")
        return sum(1 for key in self._grants if key[2] == content_digest)
