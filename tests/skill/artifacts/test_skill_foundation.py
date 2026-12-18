from __future__ import annotations

import pickle
from collections.abc import Mapping
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta, tzinfo
from operator import setitem
from types import MappingProxyType
from typing import Any, cast

import pytest

from ars.domains.skill import scan_codes
from ars.domains.skill.artifact_errors import (
    ArtifactNotFound,
    ContentDigestMismatch,
    ImmutableArtifact,
    InvalidRequest,
    SkillError,
    UnauthorizedCaller,
)
from ars.domains.skill.artifact_scope import (
    CallerScope,
    ensure_aware,
    ensure_bounded,
    ensure_digest,
    ensure_identifier,
    ensure_json_object,
    ensure_nonempty,
    ensure_optional_aware,
    ensure_positive,
    ensure_same_caller,
    ensure_text,
    thaw_json,
)
from ars.domains.skill.file_models import (
    SkillFile,
    SkillFileRole,
    normalize_relative_path,
    validate_file_set,
)

DIGEST = "sha256:" + "a" * 64
MAX_IDENTIFIER_LENGTH = 256


class _NoOffset(tzinfo):
    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str | None:
        return "no-offset"

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None


def test_caller_scope_is_frozen_and_has_a_stable_key() -> None:
    scope = CallerScope(tenant_id="tenant-a", caller_id="caller_1")

    assert scope.key == ("tenant-a", "caller_1")
    assert scope.key != CallerScope("tenant-a", "caller_2").key
    with pytest.raises(FrozenInstanceError):
        cast(Any, scope).caller_id = "caller-2"


@pytest.mark.parametrize(
    ("tenant_id", "caller_id"),
    [
        ("", "caller"),
        ("tenant", ""),
        (" bad", "caller"),
        ("tenant", "bad id"),
        ("tenant/evil", "caller"),
        ("-tenant", "caller"),
        ("tenant", "caller\x00"),
        ("t" * 257, "caller"),
        ("租户", "caller"),
        (1, "caller"),
    ],
)
def test_caller_scope_rejects_unsafe_identifiers(tenant_id: object, caller_id: object) -> None:
    with pytest.raises(ValueError):
        CallerScope(cast(Any, tenant_id), cast(Any, caller_id))


def test_cross_caller_resource_is_indistinguishable_from_missing_artifact() -> None:
    scope = CallerScope("tenant-a", "caller-a")
    missing = ArtifactNotFound()

    ensure_same_caller(scope, scope)
    for other in (CallerScope("tenant-a", "caller-b"), CallerScope("tenant-b", "caller-a")):
        with pytest.raises(ArtifactNotFound) as captured:
            ensure_same_caller(scope, other)
        hidden = captured.value
        assert (type(hidden), hidden.code, hidden.status_code, hidden.message) == (
            type(missing),
            missing.code,
            missing.status_code,
            missing.message,
        )
        assert (hidden.retryable, dict(hidden.details), repr(hidden)) == (
            missing.retryable,
            dict(missing.details),
            repr(missing),
        )


def test_identifier_accepts_only_the_safe_ascii_boundary() -> None:
    boundary = "A" + "b0_.:-" * 42 + "xy" + "z"

    assert len(boundary) == MAX_IDENTIFIER_LENGTH
    ensure_identifier(boundary, "value")
    for value in ("a/b", "a b", "a\x00b", "é", "a" * 257, None):
        with pytest.raises(ValueError):
            ensure_identifier(cast(Any, value), "value")


def test_digest_requires_prefixed_lowercase_sha256() -> None:
    ensure_digest(DIGEST, "digest")

    for value in (
        "a" * 64,
        "sha256:" + "A" * 64,
        "sha256:" + "a" * 63,
        "sha1:" + "a" * 64,
        "sha256:" + "a" * 64 + "\x00",
        None,
    ):
        with pytest.raises(ValueError):
            ensure_digest(cast(Any, value), "digest")


def test_nonempty_text_must_be_trimmed_and_nul_free() -> None:
    ensure_nonempty("a b", "value")

    for value in ("", " value", "value ", "   ", "a\x00b", b"value", None):
        with pytest.raises(ValueError):
            ensure_nonempty(cast(Any, value), "value")


def test_plain_text_has_a_required_positive_character_limit() -> None:
    ensure_text(" body\n", "body", limit=6)

    for value in ("", " \n", "a\x00b", "toolong", b"body", None):
        with pytest.raises(ValueError):
            ensure_text(cast(Any, value), "body", limit=6)
    for limit in (0, -1, True, "6"):
        with pytest.raises(ValueError):
            ensure_text("ok", "body", limit=cast(Any, limit))


def test_required_and_optional_datetimes_require_an_offset() -> None:
    aware = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
    ensure_aware(aware, "at")
    ensure_optional_aware(None, "at")
    ensure_optional_aware(aware, "at")

    for value in (
        aware.replace(tzinfo=None),
        aware.replace(tzinfo=_NoOffset()),
        "2026-12-18",
        None,
    ):
        with pytest.raises(ValueError):
            ensure_aware(cast(Any, value), "at")
    with pytest.raises(ValueError):
        ensure_optional_aware(aware.replace(tzinfo=None), "at")


def test_positive_bounded_integers_reject_bool_masquerade() -> None:
    ensure_positive(1, "count")
    ensure_positive(0, "count", allow_zero=True)
    ensure_bounded(0, "count", minimum=0, maximum=10)
    ensure_bounded(10, "count", minimum=0, maximum=10)

    for value in (0, -1, True, False, 1.0, "1", None):
        with pytest.raises(ValueError):
            ensure_positive(cast(Any, value), "count")
    with pytest.raises(ValueError):
        ensure_positive(-1, "count", allow_zero=True)
    for value in (-1, 11, True, False, 1.0, "1", None):
        with pytest.raises(ValueError):
            ensure_bounded(cast(Any, value), "count", minimum=0, maximum=10)


def test_json_object_is_canonicalized_deeply_frozen_and_thawable() -> None:
    source: dict[str, object] = {"z": [{"b": True}, 2], "a": "你好"}

    frozen = ensure_json_object(MappingProxyType(source), "payload")

    assert isinstance(frozen, Mapping)
    assert isinstance(frozen, MappingProxyType)
    assert isinstance(frozen["z"], tuple)
    with pytest.raises(TypeError):
        setitem(cast(Any, frozen), "a", "changed")
    with pytest.raises(TypeError):
        setitem(cast(Any, frozen["z"])[0], "b", False)
    thawed = cast(dict[str, Any], thaw_json(frozen))
    assert thawed == source
    thawed["z"][0]["b"] = False
    thawed["a"] = "changed"
    assert thaw_json(frozen) == source


@pytest.mark.parametrize(
    "value",
    [
        None,
        [],
        {1: "value"},
        {"\x00": "value"},
        {"key": "a\x00b"},
        {"key": (1, 2)},
        {"key": b"value"},
        {"key": float("nan")},
        {"key": 2**53 + 1},
    ],
)
def test_json_object_rejects_non_json_keys_and_values(value: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        ensure_json_object(value, "payload")


def test_json_object_rejects_cycles_and_excessive_depth() -> None:
    shared = [1]
    assert thaw_json(ensure_json_object({"a": shared, "b": shared}, "payload")) == {
        "a": [1],
        "b": [1],
    }
    cyclic: dict[str, object] = {}
    cyclic["self"] = cyclic
    cyclic_list: list[object] = []
    cyclic_list.append(cyclic_list)
    for invalid in (cyclic, {"root": cyclic_list}):
        with pytest.raises(ValueError, match="cycle"):
            ensure_json_object(invalid, "payload")
    nested: object = 0
    for _ in range(63):
        nested = [nested]
    assert isinstance(ensure_json_object({"root": nested}, "payload")["root"], tuple)
    with pytest.raises(ValueError, match="depth"):
        ensure_json_object({"root": [nested]}, "payload")


@pytest.mark.parametrize(
    ("error_type", "code", "status", "message"),
    [
        (InvalidRequest, "invalid_request", 422, "skill request is invalid"),
        (ArtifactNotFound, "artifact_not_found", 404, "skill artifact is not found"),
        (
            UnauthorizedCaller,
            "unauthorized_caller",
            403,
            "caller is not allowed to access this skill artifact",
        ),
        (
            ImmutableArtifact,
            "immutable_artifact",
            409,
            "skill artifact is immutable and cannot be modified",
        ),
        (
            ContentDigestMismatch,
            "content_digest_mismatch",
            422,
            "content digest does not match the stored artifact",
        ),
    ],
)
def test_skill_error_codes_and_messages_are_fixed(
    error_type: type[SkillError], code: str, status: int, message: str
) -> None:
    error = error_type()

    assert error.code == code
    assert error.status_code == status
    assert error.message == message
    assert str(error) == message
    assert error.retryable is False
    assert dict(error.details) == {}
    assert repr(error) == f"{error_type.__name__}({code!r})"


def test_skill_error_does_not_accept_untrusted_message_or_details() -> None:
    with pytest.raises(TypeError):
        cast(Any, InvalidRequest)("Bearer top-secret document body")
    for details in (
        {
            "field": "content_digest",
            "reason": "invalid_format",
            "limit": 7,
            "actual": 3,
            "expected": 4,
        },
        {"field": "skill_path", "reason": "must_resolve_inside_archive"},
    ):
        error = InvalidRequest(details=details)

        assert dict(error.details) == details
        assert isinstance(error.details, MappingProxyType)
        with pytest.raises(TypeError):
            setitem(cast(Any, error.details), "field", "other")

    for details in (
        [("field", "path")],
        {"token": "secret"},
        {"field": "Bearer secret"},
        {"field": "\x00field"},
        {"reason": "secret-token"},
        {"limit": -1},
        {"limit": 1 << 63},
        {"limit": True},
        {"actual": "1"},
    ):
        with pytest.raises((TypeError, ValueError)):
            InvalidRequest(details=cast(Any, details))


def test_skill_error_is_picklable_with_read_only_details() -> None:
    restored = pickle.loads(pickle.dumps(InvalidRequest(details={"field": "path"})))

    assert type(restored) is InvalidRequest
    assert (restored.code, restored.status_code, restored.message, restored.retryable) == (
        "invalid_request",
        422,
        "skill request is invalid",
        False,
    )
    assert dict(restored.details) == {"field": "path"}
    assert isinstance(restored.details, MappingProxyType)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("SKILL.md", "SKILL.md"),
        ("./a/./b//c", "a/b/c"),
        ("references//guide.md", "references/guide.md"),
        ("a..b/c", "a..b/c"),
        ("a" * 1024, "a" * 1024),
    ],
)
def test_relative_path_normalization(path: str, expected: str) -> None:
    assert normalize_relative_path(path) == expected
    assert normalize_relative_path(expected) == expected


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/",
        "//",
        ".",
        "./",
        "./.",
        "a/",
        "/a",
        "../a",
        "a/../b",
        "a/..",
        "a\\b",
        "a\x00b",
        "a\nb",
        "C:/a",
        "c:a",
        "./C:/a",
        ".//c:a",
        "a" * 1025,
        "/" + "a" * 1024,
        None,
    ],
)
def test_relative_path_rejects_traversal_and_ambiguous_forms(path: object) -> None:
    with pytest.raises(ValueError):
        normalize_relative_path(cast(Any, path))


def test_skill_file_normalizes_path_and_applies_defaults() -> None:
    file = SkillFile("a/./b//c", DIGEST, 0)

    assert file.path == "a/b/c"
    assert file.role is SkillFileRole.REFERENCE
    assert (file.content_digest, file.size_bytes) == (DIGEST, 0)
    assert SkillFile("max", DIGEST, 1 << 31, SkillFileRole.ASSET).size_bytes == 1 << 31
    with pytest.raises(FrozenInstanceError):
        cast(Any, file).path = "other"


@pytest.mark.parametrize(
    ("digest", "size", "role"),
    [
        ("bad", 0, SkillFileRole.REFERENCE),
        (DIGEST, -1, SkillFileRole.REFERENCE),
        (DIGEST, (1 << 31) + 1, SkillFileRole.REFERENCE),
        (DIGEST, True, SkillFileRole.REFERENCE),
        (DIGEST, 1.0, SkillFileRole.REFERENCE),
        (DIGEST, 0, "reference"),
    ],
)
def test_skill_file_rejects_invalid_metadata(digest: str, size: object, role: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        SkillFile("file", digest, cast(Any, size), cast(Any, role))


def test_file_set_preserves_order_and_rejects_duplicate_normalized_paths() -> None:
    first = SkillFile("a/./b", DIGEST, 1, SkillFileRole.ASSET)
    second = SkillFile("references//guide.md", DIGEST, 2)

    assert validate_file_set([first, second]) == (first, second)
    with pytest.raises(ValueError, match="duplicate file path"):
        validate_file_set((first, SkillFile("a//b", DIGEST, 3)))
    with pytest.raises(TypeError, match="SkillFile"):
        validate_file_set((first, cast(Any, "not-a-file")))


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("CODE_ZIP_SLIP", "zip_slip"),
        ("CODE_SYMLINK_ESCAPE", "symlink_escape"),
        ("CODE_SYMLINK_TARGET_TOO_LARGE", "symlink_target_too_large"),
        ("CODE_DUPLICATE_PATH", "duplicate_path"),
        ("CODE_EXPANSION_RATIO", "expansion_ratio"),
        ("CODE_INVALID_UTF8", "invalid_utf8"),
        ("CODE_HIDDEN_EXECUTABLE", "hidden_executable"),
        ("CODE_MALICIOUS_FRONTMATTER", "malicious_frontmatter"),
        ("CODE_TOO_MANY_FILES", "too_many_files"),
        ("CODE_FILE_TOO_LARGE", "file_too_large"),
        ("CODE_TOTAL_TOO_LARGE", "total_too_large"),
        ("CODE_TOO_MANY_CLOSURE_NODES", "too_many_closure_nodes"),
        ("CODE_ENTRYPOINT_MISSING", "entrypoint_missing"),
        ("CODE_ENTRYPOINT_SYMLINK", "entrypoint_symlink"),
        ("CODE_FRONTMATTER_MISSING", "frontmatter_missing"),
        ("CODE_ARCHIVE_INVALID", "archive_invalid"),
    ],
)
def test_scan_codes_are_stable(name: str, value: str) -> None:
    assert getattr(scan_codes, name) == value
