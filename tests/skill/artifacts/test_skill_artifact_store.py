"""内容寻址存储测试：同 digest 物理去重、逻辑授权键始终含 caller。"""

from __future__ import annotations

from typing import Any, cast

import pytest

from ars.domains.skill import (
    ArtifactBlob,
    ArtifactGrant,
    ArtifactStore,
    CallerScope,
    InMemoryArtifactStore,
    StoredArtifact,
    file_digest,
)

SCOPE = CallerScope(tenant_id="tenant-a", caller_id="caller-a")
OTHER = CallerScope(tenant_id="tenant-a", caller_id="caller-b")
CONTENT = b"root artifact bytes"
TWO_CALLERS = 2


class TestArtifactStore:
    def test_store_satisfies_the_port_protocol(self) -> None:
        assert isinstance(InMemoryArtifactStore(), ArtifactStore)

    def test_put_returns_the_digest_and_the_caller_scoped_grant(self) -> None:
        store = InMemoryArtifactStore()

        stored = store.put(SCOPE, CONTENT)

        assert stored.blob.content_digest == file_digest(CONTENT)
        assert stored.blob.size_bytes == len(CONTENT)
        assert stored.grant.logical_key == ("tenant-a", "caller-a", stored.blob.content_digest)

    def test_same_digest_is_stored_physically_once(self) -> None:
        store = InMemoryArtifactStore()

        first = store.put(SCOPE, CONTENT)
        second = store.put(SCOPE, CONTENT)

        assert first.blob.content_digest == second.blob.content_digest
        assert store.physical_copy_count(first.blob.content_digest) == 1

    def test_physical_dedup_does_not_share_the_logical_grant(self) -> None:
        store = InMemoryArtifactStore()

        first = store.put(SCOPE, CONTENT)
        second = store.put(OTHER, CONTENT)

        assert first.blob.content_digest == second.blob.content_digest
        assert first.grant.logical_key != second.grant.logical_key
        assert store.grant_count(first.blob.content_digest) == TWO_CALLERS

    def test_a_caller_cannot_read_another_callers_artifact(self) -> None:
        store = InMemoryArtifactStore()
        store.put(SCOPE, CONTENT)

        with pytest.raises(KeyError):
            store.get(OTHER, file_digest(CONTENT))

    def test_the_owning_caller_can_read_its_artifact(self) -> None:
        store = InMemoryArtifactStore()
        store.put(SCOPE, CONTENT)

        assert store.get(SCOPE, file_digest(CONTENT)) == CONTENT

    def test_missing_content_is_reported(self) -> None:
        store = InMemoryArtifactStore()
        store.put(SCOPE, CONTENT)

        with pytest.raises(KeyError):
            store.get(SCOPE, file_digest(b"never stored"))

    def test_put_rejects_non_bytes(self) -> None:
        with pytest.raises(TypeError):
            InMemoryArtifactStore().put(SCOPE, cast(Any, "text"))

    def test_get_rejects_a_malformed_digest(self) -> None:
        with pytest.raises(ValueError):
            InMemoryArtifactStore().get(SCOPE, "not-a-digest")


class TestArtifactBlob:
    def test_physical_key_depends_only_on_the_digest(self) -> None:
        blob = ArtifactBlob(content_digest=file_digest(CONTENT), size_bytes=len(CONTENT))

        assert blob.physical_key == f"sha256/{file_digest(CONTENT).split(':', 1)[1]}"

    def test_blob_validates_its_fields(self) -> None:
        with pytest.raises(ValueError):
            ArtifactBlob(content_digest="not-a-digest", size_bytes=1)
        with pytest.raises(ValueError):
            ArtifactBlob(content_digest=file_digest(CONTENT), size_bytes=-1)
        with pytest.raises(TypeError):
            ArtifactBlob(content_digest=file_digest(CONTENT), size_bytes=cast(Any, "1"))


class TestArtifactGrant:
    def test_logical_key_always_carries_the_caller(self) -> None:
        grant = ArtifactGrant(caller=SCOPE, content_digest=file_digest(CONTENT))

        assert grant.logical_key == ("tenant-a", "caller-a", file_digest(CONTENT))

    def test_grant_validates_its_fields(self) -> None:
        with pytest.raises(ValueError):
            ArtifactGrant(caller=SCOPE, content_digest="not-a-digest")
        with pytest.raises(TypeError):
            ArtifactGrant(caller=cast(Any, "caller-a"), content_digest=file_digest(CONTENT))


class TestStoredArtifact:
    def test_blob_and_grant_must_reference_the_same_digest(self) -> None:
        blob = ArtifactBlob(content_digest=file_digest(CONTENT), size_bytes=1)
        grant = ArtifactGrant(caller=SCOPE, content_digest=file_digest(b"other"))

        with pytest.raises(ValueError):
            StoredArtifact(blob=blob, grant=grant)

    def test_stored_artifact_validates_its_parts(self) -> None:
        blob = ArtifactBlob(content_digest=file_digest(CONTENT), size_bytes=1)
        grant = ArtifactGrant(caller=SCOPE, content_digest=file_digest(CONTENT))

        with pytest.raises(TypeError):
            StoredArtifact(blob=cast(Any, "blob"), grant=grant)
        with pytest.raises(TypeError):
            StoredArtifact(blob=blob, grant=cast(Any, "grant"))
