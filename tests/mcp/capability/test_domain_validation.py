from __future__ import annotations

from datetime import UTC, datetime
from typing import cast

import pytest

from ars.domains.mcp.domain._validation import (
    ensure_aware,
    ensure_digest,
    ensure_identifier,
    ensure_json_object,
    ensure_mapping_ints,
    ensure_nonempty,
    ensure_positive,
)
from ars.domains.mcp.domain.errors import (
    AliasConflict,
    AvailabilityNotAccepted,
    CallerScopeMismatch,
    CapabilityViewChanged,
    DiscoveryLimitExceeded,
    ExpectedBaseMismatch,
    KeyEventGap,
    MappingNotFound,
    McpControlPlaneError,
    OverlayIncomplete,
    SigningKeyTransitionInvalid,
    SigningKeyUnusable,
    SourceLocatorDuplicate,
)
from ars.domains.mcp.domain.scope import CallerScope

AWARE = datetime(2026, 12, 5, tzinfo=UTC)


def test_ensure_identifier_rejects_non_string_and_unsafe_values() -> None:
    with pytest.raises(ValueError, match="tenant_id"):
        ensure_identifier(cast("str", 123), "tenant_id")
    with pytest.raises(ValueError, match="tenant_id"):
        ensure_identifier("-leading", "tenant_id")
    ensure_identifier("tenant-1", "tenant_id")


def test_ensure_nonempty_rejects_empty_untrimmed_and_nul() -> None:
    for value in (1, "", " padded ", "with\x00nul"):
        with pytest.raises(ValueError, match="name"):
            ensure_nonempty(cast("str", value), "name")
    ensure_nonempty("value", "name")


def test_ensure_digest_requires_sha256_shape() -> None:
    with pytest.raises(ValueError, match="digest"):
        ensure_digest(cast("str", 1), "digest")
    with pytest.raises(ValueError, match="digest"):
        ensure_digest("sha256:short", "digest")
    ensure_digest("sha256:" + "0" * 64, "digest")


def test_ensure_aware_rejects_naive_and_non_datetime() -> None:
    with pytest.raises(ValueError, match="aware"):
        ensure_aware(datetime(2026, 12, 5), "when")
    with pytest.raises(ValueError, match="aware"):
        ensure_aware(cast("datetime", "2026-12-05"), "when")
    ensure_aware(AWARE, "when")


def test_ensure_positive_handles_bool_zero_and_floor() -> None:
    for value in (True, 1.5, 0):
        with pytest.raises(ValueError, match="positive"):
            ensure_positive(cast("int", value), "revision")
    with pytest.raises(ValueError, match="non-negative"):
        ensure_positive(-1, "revision", allow_zero=True)
    ensure_positive(0, "revision", allow_zero=True)
    ensure_positive(1, "revision")


def test_ensure_json_object_rejects_non_mapping_and_non_string_keys() -> None:
    with pytest.raises(ValueError, match="JSON object"):
        ensure_json_object([1], "value")
    with pytest.raises(ValueError, match="JSON object"):
        ensure_json_object({1: "x"}, "value")
    assert ensure_json_object({"a": 1}, "value") == {"a": 1}


def test_ensure_mapping_ints_rejects_bool_non_int_and_negative() -> None:
    for value in ({"a": True}, {"a": "1"}, {"a": -1}):
        with pytest.raises(ValueError, match="non-negative integers"):
            ensure_mapping_ints(value, "revisions")
    assert ensure_mapping_ints({"a": 2}, "revisions") == {"a": 2}


def test_caller_scope_validates_and_exposes_key() -> None:
    scope = CallerScope(tenant_id="tenant-1", caller_id="caller-1", workspace_id="ws-1")
    assert scope.key == ("tenant-1", "caller-1", "ws-1")
    with pytest.raises(ValueError, match="caller_id"):
        CallerScope(tenant_id="tenant-1", caller_id="", workspace_id="ws-1")
    with pytest.raises(ValueError, match="workspace_id"):
        CallerScope(tenant_id="tenant-1", caller_id="caller-1", workspace_id="bad id")


def test_error_defaults_and_overrides() -> None:
    error = ExpectedBaseMismatch()
    assert (error.code, error.status_code, error.detail) == (
        "expected_base_mismatch",
        409,
        "expected capability view base does not match the current head",
    )
    custom = CapabilityViewChanged("restart")
    assert custom.detail == "restart"
    assert repr(custom) == "CapabilityViewChanged('capability_view_changed')"
    assert str(AvailabilityNotAccepted()) == AvailabilityNotAccepted.message


@pytest.mark.parametrize(
    ("error_type", "code", "status"),
    [
        (AliasConflict, "alias_conflict", 422),
        (SourceLocatorDuplicate, "source_locator_duplicate", 422),
        (OverlayIncomplete, "overlay_incomplete", 422),
        (SigningKeyUnusable, "signing_key_unusable", 409),
        (SigningKeyTransitionInvalid, "signing_key_transition_invalid", 409),
        (DiscoveryLimitExceeded, "discovery_limit_exceeded", 422),
        (CallerScopeMismatch, "caller_scope_mismatch", 404),
        (AvailabilityNotAccepted, "availability_not_accepted", 400),
        (KeyEventGap, "key_event_gap", 409),
        (MappingNotFound, "mapping_not_found", 404),
        (McpControlPlaneError, "mcp_control_plane_error", 500),
    ],
)
def test_error_codes_are_stable(
    error_type: type[McpControlPlaneError], code: str, status: int
) -> None:
    error = error_type()
    assert (error.code, error.status_code) == (code, status)
    assert isinstance(error, McpControlPlaneError)
