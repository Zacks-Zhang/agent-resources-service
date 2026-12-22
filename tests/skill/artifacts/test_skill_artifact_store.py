from __future__ import annotations

import hashlib
from dataclasses import FrozenInstanceError, fields
from typing import Any, cast

import pytest
from pytest_bdd import given, scenarios, then, when

from ars.domains.skill import artifact_store as artifacts
from ars.domains.skill.artifact_errors import ArtifactNotFound, ContentDigestMismatch
from ars.domains.skill.artifact_scope import CallerScope

scenarios("../../../features/skill/artifact_store.feature")

_MAX_SIZE = (1 << 63) - 1
_ALPHA = b"alpha"
_ALPHA_DIGEST = "sha256:" + hashlib.sha256(_ALPHA).hexdigest()
_BETA_DIGEST = "sha256:" + hashlib.sha256(b"beta").hexdigest()
_EMPTY_DIGEST = "sha256:" + hashlib.sha256(b"").hexdigest()


def _caller(caller_id: str = "caller") -> CallerScope:
    return CallerScope("tenant", caller_id)


@given("an empty in-memory artifact store and two caller scopes", target_fixture="context")
def fixture() -> dict[str, Any]:
    return {
        "store": artifacts.InMemoryArtifactStore(),
        "owner": _caller(),
        "other": _caller("other"),
    }


@when("a caller stores exact bytes repeatedly and attempts invalid writes")
def repeated_writes(context: dict[str, Any]) -> None:
    store = cast(artifacts.InMemoryArtifactStore, context["store"])
    owner = cast(CallerScope, context["owner"])
    first = store.put(owner, _ALPHA_DIGEST, _ALPHA)
    repeated = store.put(owner, _ALPHA_DIGEST, bytes(bytearray(_ALPHA)))
    before = dict(store._objects)
    with pytest.raises(ContentDigestMismatch):
        store.put(owner, _BETA_DIGEST, _ALPHA)
    with pytest.raises(ContentDigestMismatch):
        store.put(owner, _ALPHA_DIGEST, b"other")
    context.update(first=first, repeated=repeated, before=before, after=dict(store._objects))


@then("the original record and bytes remain idempotent and invalid writes change nothing")
def idempotent_result(context: dict[str, Any]) -> None:
    store = cast(artifacts.InMemoryArtifactStore, context["store"])
    owner = cast(CallerScope, context["owner"])
    first = cast(artifacts.ArtifactRecord, context["first"])
    assert first == context["repeated"]
    assert (first.caller, first.content_digest, first.size_bytes) == (
        owner,
        _ALPHA_DIGEST,
        len(_ALPHA),
    )
    assert store.get(owner, _ALPHA_DIGEST) == _ALPHA
    assert context["before"] == context["after"]
    assert len(context["before"]) == 1


@when("reads are attempted by the owner, another caller, and after internal corruption")
def isolated_reads(context: dict[str, Any]) -> None:
    store = cast(artifacts.InMemoryArtifactStore, context["store"])
    owner = cast(CallerScope, context["owner"])
    other = cast(CallerScope, context["other"])
    store.put(owner, _ALPHA_DIGEST, _ALPHA)
    with pytest.raises(ArtifactNotFound) as missing:
        store.get(owner, _BETA_DIGEST)
    with pytest.raises(ArtifactNotFound) as foreign:
        store.get(other, _ALPHA_DIGEST)
    key = (*owner.key, _ALPHA_DIGEST)
    store._objects[key] = b"tampered"
    with pytest.raises(ContentDigestMismatch) as corrupt:
        store.get(owner, _ALPHA_DIGEST)
    context.update(missing=missing.value, foreign=foreign.value, corrupt=corrupt.value, key=key)


@then("missing and foreign reads are indistinguishable and corrupt content is rejected")
def isolation_result(context: dict[str, Any]) -> None:
    missing = cast(ArtifactNotFound, context["missing"])
    foreign = cast(ArtifactNotFound, context["foreign"])
    assert type(missing) is ArtifactNotFound
    assert type(foreign) is ArtifactNotFound
    assert (missing.code, missing.status_code, missing.message, dict(missing.details)) == (
        foreign.code,
        foreign.status_code,
        foreign.message,
        dict(foreign.details),
    )
    assert type(context["corrupt"]) is ContentDigestMismatch
    store = cast(artifacts.InMemoryArtifactStore, context["store"])
    assert store._objects[context["key"]] == b"tampered"


def test_record_and_store_surface_contract() -> None:
    owner = _caller()
    record = artifacts.ArtifactRecord(owner, _ALPHA_DIGEST, len(_ALPHA))
    assert [item.name for item in fields(artifacts.ArtifactRecord)] == [
        "caller",
        "content_digest",
        "size_bytes",
    ]
    assert not hasattr(record, "__dict__")
    with pytest.raises(FrozenInstanceError):
        cast(Any, record).size_bytes = 0
    for caller in (None, object(), "tenant/caller"):
        with pytest.raises(TypeError):
            artifacts.ArtifactRecord(cast(Any, caller), _ALPHA_DIGEST, 0)
    for digest in (None, "", "sha256:" + "a" * 63, "sha256:" + "A" * 64, "md5:" + "a" * 64):
        with pytest.raises(ValueError):
            artifacts.ArtifactRecord(owner, cast(Any, digest), 0)
    for size in (False, True, -1, 1.0, "1", _MAX_SIZE + 1):
        with pytest.raises(ValueError):
            artifacts.ArtifactRecord(owner, _ALPHA_DIGEST, cast(Any, size))

    store = artifacts.InMemoryArtifactStore()
    public_methods = sorted(
        name for name in dir(store) if not name.startswith("_") and callable(getattr(store, name))
    )
    assert public_methods == ["get", "put"]


def test_put_and_get_validation_has_no_side_effects() -> None:
    store = artifacts.InMemoryArtifactStore()
    owner = _caller()
    for digest in (None, "sha256:short", "sha256:" + "A" * 64):
        with pytest.raises(ValueError):
            store.put(owner, cast(Any, digest), _ALPHA)
        with pytest.raises(ValueError):
            store.get(owner, cast(Any, digest))
    with pytest.raises(TypeError):
        store.put(cast(Any, object()), _ALPHA_DIGEST, _ALPHA)
    with pytest.raises(TypeError):
        store.get(cast(Any, object()), _ALPHA_DIGEST)

    class BytesSubclass(bytes):
        pass

    for content in (bytearray(_ALPHA), memoryview(_ALPHA), "alpha", None, BytesSubclass(_ALPHA)):
        with pytest.raises(TypeError):
            store.put(owner, _ALPHA_DIGEST, cast(Any, content))
    assert store._objects == {}


def test_empty_bytes_and_cross_caller_isolation() -> None:
    store = artifacts.InMemoryArtifactStore()
    owner, other = _caller(), _caller("other")
    owner_record = store.put(owner, _EMPTY_DIGEST, b"")
    assert owner_record.size_bytes == 0
    assert store.get(owner, _EMPTY_DIGEST) == b""
    with pytest.raises(ArtifactNotFound):
        store.get(other, _EMPTY_DIGEST)
    other_record = store.put(other, _EMPTY_DIGEST, b"")
    assert other_record != owner_record
    assert set(store._objects) == {
        ("tenant", "caller", _EMPTY_DIGEST),
        ("tenant", "other", _EMPTY_DIGEST),
    }


def test_existing_corruption_blocks_put_and_get() -> None:
    store = artifacts.InMemoryArtifactStore()
    owner = _caller()
    store.put(owner, _ALPHA_DIGEST, _ALPHA)
    key = (*owner.key, _ALPHA_DIGEST)
    store._objects[key] = b"different"
    snapshot = dict(store._objects)
    with pytest.raises(ContentDigestMismatch):
        store.put(owner, _ALPHA_DIGEST, _ALPHA)
    assert store._objects == snapshot
    with pytest.raises(ContentDigestMismatch):
        store.get(owner, _ALPHA_DIGEST)

    for abnormal in (bytearray(_ALPHA), None, "alpha"):
        store._objects[key] = cast(Any, abnormal)
        with pytest.raises(ContentDigestMismatch):
            store.get(owner, _ALPHA_DIGEST)
