from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest
from capability_support import NOW, KeySpec, make_key

from ars.domains.mcp.domain.errors import SigningKeyTransitionInvalid
from ars.domains.mcp.domain.keys import (
    KeyEvent,
    KeyState,
    assert_transition,
    can_sign,
    can_verify,
)


def test_signing_key_validates_identity_and_jwk() -> None:
    key = make_key()
    assert key.state is KeyState.ACTIVE
    with pytest.raises(ValueError, match="key_id"):
        replace(key, key_id="")
    with pytest.raises(ValueError, match="key_revision"):
        replace(key, key_revision=0)
    with pytest.raises(ValueError, match="public_key_jwk"):
        replace(key, public_key_jwk={**key.public_key_jwk, "extra": "x"})
    with pytest.raises(ValueError, match="public_key_jwk"):
        replace(key, public_key_jwk={**key.public_key_jwk, "kty": "EC"})
    with pytest.raises(ValueError, match="public_key_jwk"):
        replace(key, public_key_jwk={**key.public_key_jwk, "crv": "P-256"})
    with pytest.raises(ValueError, match="public_key_jwk"):
        replace(key, public_key_jwk={**key.public_key_jwk, "x": 1})


def test_signing_key_validates_window_and_optional_fields() -> None:
    key = make_key()
    with pytest.raises(ValueError, match="not_before"):
        replace(key, not_before=key.not_after)
    with pytest.raises(ValueError, match="retire_at"):
        replace(key, retire_at=NOW.replace(tzinfo=None))
    with pytest.raises(ValueError, match="supersedes_revision"):
        replace(key, supersedes_revision=0)


def test_signing_key_revocation_fields_are_exclusive() -> None:
    key = make_key()
    with pytest.raises(ValueError, match="only revoked"):
        replace(key, revocation_id="rev-1", revocation_reason="reason")
    revoked = make_key(KeySpec(state=KeyState.REVOKED, revocation_id="rev-1"))
    assert revoked.revocation_reason == "revoked"
    with pytest.raises(ValueError, match="requires revocation_id"):
        replace(revoked, revocation_id=None, revocation_reason=None)
    with pytest.raises(ValueError, match="requires revocation_id"):
        replace(revoked, revocation_reason=None)


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        (KeyState.ACTIVE, True),
        (KeyState.RETIRING, False),
        (KeyState.REVOKED, False),
    ],
)
def test_can_sign_requires_active(state: KeyState, expected: bool) -> None:
    revocation = "rev-1" if state is KeyState.REVOKED else None
    key = make_key(KeySpec(state=state, revocation_id=revocation))
    assert (
        can_sign(
            state=state,
            now=NOW,
            not_before=key.not_before,
            not_after=key.not_after,
            retire_at=key.retire_at,
        )
        is expected
    )


def test_can_sign_respects_window_and_retire_at() -> None:
    key = make_key()
    assert not can_sign(
        state=KeyState.ACTIVE,
        now=key.not_before - timedelta(seconds=1),
        not_before=key.not_before,
        not_after=key.not_after,
        retire_at=None,
    )
    assert not can_sign(
        state=KeyState.ACTIVE,
        now=key.not_after + timedelta(seconds=1),
        not_before=key.not_before,
        not_after=key.not_after,
        retire_at=None,
    )
    assert not can_sign(
        state=KeyState.ACTIVE,
        now=NOW,
        not_before=key.not_before,
        not_after=key.not_after,
        retire_at=NOW - timedelta(seconds=1),
    )
    assert can_sign(
        state=KeyState.ACTIVE,
        now=NOW,
        not_before=key.not_before,
        not_after=key.not_after,
        retire_at=NOW + timedelta(seconds=1),
    )


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        (KeyState.ACTIVE, True),
        (KeyState.RETIRING, True),
        (KeyState.REVOKED, False),
    ],
)
def test_can_verify_allows_active_and_retiring(state: KeyState, expected: bool) -> None:
    revocation = "rev-1" if state is KeyState.REVOKED else None
    key = make_key(KeySpec(state=state, revocation_id=revocation))
    assert (
        can_verify(
            state=state,
            now=NOW,
            not_before=key.not_before,
            not_after=key.not_after,
            retire_at=None,
        )
        is expected
    )


def test_can_verify_respects_window_and_retire_at() -> None:
    key = make_key()
    assert not can_verify(
        state=KeyState.RETIRING,
        now=key.not_after + timedelta(seconds=1),
        not_before=key.not_before,
        not_after=key.not_after,
        retire_at=None,
    )
    assert not can_verify(
        state=KeyState.RETIRING,
        now=NOW,
        not_before=key.not_before,
        not_after=key.not_after,
        retire_at=NOW - timedelta(seconds=1),
    )
    assert can_verify(
        state=KeyState.RETIRING,
        now=NOW,
        not_before=key.not_before,
        not_after=key.not_after,
        retire_at=NOW + timedelta(seconds=1),
    )


def test_assert_transition_requires_first_revision_one() -> None:
    assert_transition(None, make_key())
    with pytest.raises(SigningKeyTransitionInvalid):
        assert_transition(None, make_key(KeySpec(revision=2)))
    with pytest.raises(SigningKeyTransitionInvalid):
        assert_transition(None, make_key(KeySpec(supersedes_revision=1)))


def test_assert_transition_rejects_identity_and_revision_drift() -> None:
    previous = make_key()
    with pytest.raises(SigningKeyTransitionInvalid):
        assert_transition(previous, make_key(KeySpec(revision=2, key_id="key-2")))
    with pytest.raises(SigningKeyTransitionInvalid):
        assert_transition(previous, make_key(KeySpec(revision=3)))
    with pytest.raises(SigningKeyTransitionInvalid):
        assert_transition(previous, make_key(KeySpec(revision=2, supersedes_revision=2)))


@pytest.mark.parametrize(
    ("previous_state", "current_state"),
    [
        (KeyState.ACTIVE, KeyState.ACTIVE),
        (KeyState.ACTIVE, KeyState.RETIRING),
        (KeyState.ACTIVE, KeyState.REVOKED),
        (KeyState.RETIRING, KeyState.RETIRING),
        (KeyState.RETIRING, KeyState.REVOKED),
    ],
)
def test_assert_transition_allows_legal_rotations(
    previous_state: KeyState, current_state: KeyState
) -> None:
    previous = make_key(
        KeySpec(
            state=previous_state,
            revocation_id="rev-1" if previous_state is KeyState.REVOKED else None,
        )
    )
    current = make_key(
        KeySpec(
            state=current_state,
            revision=2,
            supersedes_revision=1,
            revocation_id="rev-2" if current_state is KeyState.REVOKED else None,
        )
    )
    assert_transition(previous, current)


@pytest.mark.parametrize(
    ("previous_state", "current_state"),
    [
        (KeyState.RETIRING, KeyState.ACTIVE),
        (KeyState.REVOKED, KeyState.ACTIVE),
        (KeyState.REVOKED, KeyState.RETIRING),
        (KeyState.REVOKED, KeyState.REVOKED),
    ],
)
def test_assert_transition_rejects_revival(
    previous_state: KeyState, current_state: KeyState
) -> None:
    previous = make_key(
        KeySpec(
            state=previous_state,
            revocation_id="rev-1" if previous_state is KeyState.REVOKED else None,
        )
    )
    current = make_key(
        KeySpec(
            state=current_state,
            revision=2,
            supersedes_revision=1,
            revocation_id="rev-2" if current_state is KeyState.REVOKED else None,
        )
    )
    with pytest.raises(SigningKeyTransitionInvalid):
        assert_transition(previous, current)


def test_key_event_validation() -> None:
    event = KeyEvent(
        event_id="event-1",
        key_id="key-1",
        key_revision=1,
        state=KeyState.ACTIVE,
        effective_at=NOW,
        revocation_id=None,
        reason="rotated",
        evidence_ref="ticket-1",
    )
    assert event.state is KeyState.ACTIVE
    revoked = replace(event, state=KeyState.REVOKED, revocation_id="rev-1", reason="compromised")
    assert revoked.revocation_id == "rev-1"
    for field, value in (
        ("event_id", ""),
        ("key_id", ""),
        ("key_revision", 0),
        ("effective_at", NOW.replace(tzinfo=None)),
        ("reason", ""),
        ("evidence_ref", ""),
    ):
        with pytest.raises(ValueError, match=field):
            replace(event, **{field: value})
    with pytest.raises(ValueError, match="revocation_id"):
        replace(event, state=KeyState.REVOKED, reason="compromised")
    with pytest.raises(ValueError, match="revocation_id"):
        replace(event, revocation_id="rev-1")


def test_transition_error_is_stable() -> None:
    assert SigningKeyTransitionInvalid().code == "signing_key_transition_invalid"
    assert isinstance(SigningKeyTransitionInvalid(), Exception)
    assert make_key().public_key_jwk["kty"] == "OKP"
