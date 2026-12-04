from __future__ import annotations

from typing import cast

import pytest

from ars.domains.mcp.application.trust_epoch import (
    CursorBinding,
    CursorValidator,
    KeyBoundCache,
    TrustEpoch,
    TrustEpochRegistry,
)
from ars.domains.mcp.domain.errors import (
    CapabilityViewChanged,
    SigningKeyTransitionInvalid,
    SigningKeyUnusable,
)
from ars.domains.mcp.domain.keys import KeyState

SECOND_REVISION = 2
THIRD_REVISION = 3


def test_observe_advances_and_returns_the_current_epoch() -> None:
    registry = TrustEpochRegistry()

    first = registry.observe("key-1", 1, KeyState.ACTIVE)
    second = registry.observe("key-1", SECOND_REVISION, KeyState.ACTIVE)

    assert first.token == "key-1:1:ACTIVE"
    assert second.key_revision == SECOND_REVISION
    assert registry.current("key-1") == second
    assert registry.epoch_token("key-1") == "key-1:2:ACTIVE"
    assert registry.epoch_token("other") is None


def test_late_and_duplicate_events_cannot_move_the_epoch_backwards() -> None:
    registry = TrustEpochRegistry()
    registry.observe("key-1", THIRD_REVISION, KeyState.ACTIVE)

    late = registry.observe("key-1", 2, KeyState.ACTIVE)
    duplicate = registry.observe("key-1", 3, KeyState.ACTIVE)

    assert late.key_revision == THIRD_REVISION
    assert duplicate.key_revision == THIRD_REVISION


def test_same_revision_cannot_carry_two_states() -> None:
    registry = TrustEpochRegistry()
    registry.observe("key-1", 1, KeyState.ACTIVE)

    with pytest.raises(SigningKeyTransitionInvalid):
        registry.observe("key-1", 1, KeyState.RETIRING)


def test_revoked_epoch_is_terminal() -> None:
    registry = TrustEpochRegistry()
    registry.observe("key-1", 1, KeyState.ACTIVE)
    registry.observe("key-1", 2, KeyState.REVOKED)

    revived = registry.observe("key-1", 3, KeyState.ACTIVE)
    revoked_again = registry.observe("key-1", 4, KeyState.REVOKED)

    assert revived.state is KeyState.REVOKED
    assert revoked_again.state is KeyState.REVOKED
    current = registry.current("key-1")
    assert current is not None and current.key_revision == SECOND_REVISION


def test_epoch_rejects_invalid_values() -> None:
    with pytest.raises(ValueError):
        TrustEpoch(key_id="", key_revision=1, state=KeyState.ACTIVE)
    with pytest.raises(ValueError):
        TrustEpoch(key_id="key-1", key_revision=0, state=KeyState.ACTIVE)
    with pytest.raises(TypeError):
        TrustEpoch(key_id="key-1", key_revision=1, state=cast(KeyState, "ACTIVE"))


def test_cache_hit_requires_the_current_epoch() -> None:
    registry = TrustEpochRegistry()
    cache = KeyBoundCache(registry=registry)
    epoch = registry.observe("key-1", 1, KeyState.ACTIVE)
    cache.put(epoch, "head", {"usable": True})

    assert cache.get(epoch, "head") == {"usable": True}

    registry.observe("key-1", 2, KeyState.REVOKED)

    assert cache.get(epoch, "head") is None
    with pytest.raises(CapabilityViewChanged):
        cache.put(epoch, "head", {"usable": False})


def test_cache_miss_for_an_unknown_key() -> None:
    registry = TrustEpochRegistry()
    cache = KeyBoundCache(registry=registry)
    epoch = TrustEpoch(key_id="key-1", key_revision=1, state=KeyState.ACTIVE)

    assert cache.get(epoch, "head") is None


def test_cursor_validator_accepts_the_current_epoch() -> None:
    registry = TrustEpochRegistry()
    validator = CursorValidator(registry=registry)
    epoch = registry.observe("key-1", 2, KeyState.RETIRING)

    validated = validator.validate({"key_id": "key-1", "key_revision": 2, "state": "RETIRING"})

    assert validated == epoch


def test_cursor_validator_rejects_stale_bindings() -> None:
    registry = TrustEpochRegistry()
    validator = CursorValidator(registry=registry)
    registry.observe("key-1", 2, KeyState.RETIRING)

    with pytest.raises(CapabilityViewChanged):
        validator.validate({"key_id": "key-1", "key_revision": 1, "state": "RETIRING"})
    with pytest.raises(CapabilityViewChanged):
        validator.validate({"key_id": "key-1", "key_revision": 2, "state": "ACTIVE"})


def test_cursor_validator_fails_closed_when_the_key_state_is_unknown() -> None:
    validator = CursorValidator(registry=TrustEpochRegistry())

    with pytest.raises(SigningKeyUnusable):
        validator.validate({"key_id": "key-1", "key_revision": 1, "state": "ACTIVE"})


def test_cursor_binding_rejects_malformed_payloads() -> None:
    for payload in (
        {},
        {"key_id": "key-1", "key_revision": True, "state": "ACTIVE"},
        {"key_id": "key-1", "key_revision": 1, "state": "UNKNOWN"},
        {"key_id": "key-1", "key_revision": 1, "state": 3},
    ):
        with pytest.raises(CapabilityViewChanged):
            CursorBinding.from_payload(payload)


def test_cursor_binding_rejects_invalid_values() -> None:
    with pytest.raises(ValueError):
        CursorBinding(key_id="", key_revision=1, state=KeyState.ACTIVE)
    with pytest.raises(ValueError):
        CursorBinding(key_id="key-1", key_revision=0, state=KeyState.ACTIVE)
    with pytest.raises(TypeError):
        CursorBinding(key_id="key-1", key_revision=1, state=cast(KeyState, "ACTIVE"))
