from __future__ import annotations

import pickle
from copy import copy, deepcopy
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta, tzinfo
from operator import setitem
from types import MappingProxyType
from typing import Any, cast

import pytest

from ars.domains.skill import artifact_errors as errors
from ars.domains.skill import artifact_scope as scope
from ars.domains.skill import file_models as files
from ars.domains.skill import scan_codes

DIGEST = "sha256:" + "a" * 64
MAX_IDENTIFIER_LENGTH = 256
EXPECTED_SCAN_CODE_COUNT = 16
UCD_DEFAULT_IGNORABLE_RANGE_COUNT = 27
UCD_DEFAULT_IGNORABLE_CODEPOINT_COUNT = 4174
INVALID_REQUEST_MESSAGE = "skill request is invalid"
INVALID_REQUEST_SPEC = ("invalid_request", 422, INVALID_REQUEST_MESSAGE)
ERROR_SPECS = (
    "InvalidRequest|invalid_request|422|skill request is invalid\n"
    "ArtifactNotFound|artifact_not_found|404|skill artifact is not found\n"
    "UnauthorizedCaller|unauthorized_caller|403|"
    "caller is not allowed to access this skill artifact\n"
    "ImmutableArtifact|immutable_artifact|409|skill artifact is immutable and cannot be modified\n"
    "ContentDigestMismatch|content_digest_mismatch|422|"
    "content digest does not match the stored artifact"
).splitlines()


class _NoOffset(tzinfo):
    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str | None:
        return "no-offset"

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None


def test_caller_scope_is_frozen_and_cross_caller_error_is_indistinguishable() -> None:
    caller = scope.CallerScope("tenant-a", "caller-a")
    other = scope.CallerScope("tenant-a", "caller-b")
    missing = errors.ArtifactNotFound()
    assert caller.key == ("tenant-a", "caller-a") and caller.key != other.key
    with pytest.raises(FrozenInstanceError):
        cast(Any, caller).caller_id = "caller-b"
    scope.ensure_same_caller(caller, caller)
    with pytest.raises(errors.ArtifactNotFound) as captured:
        scope.ensure_same_caller(caller, other)
    hidden = captured.value
    assert (type(hidden), hidden.code, hidden.status_code, hidden.message, hidden.retryable) == (
        type(missing),
        missing.code,
        missing.status_code,
        missing.message,
        missing.retryable,
    )
    assert (dict(hidden.details), hidden.args, repr(hidden)) == (
        dict(missing.details),
        missing.args,
        repr(missing),
    )


def test_caller_scope_rejects_unsafe_identifiers() -> None:
    for bad in ("", " bad", "bad id", "bad/id", "-bad", "a\x00b", "t" * 257, "租户", 1):
        with pytest.raises(ValueError):
            scope.CallerScope(cast(Any, bad), "caller")
        with pytest.raises(ValueError):
            scope.CallerScope("tenant", cast(Any, bad))


def test_identifier_digest_and_text_validation_boundaries() -> None:
    boundary = "A" + "b0_.:-" * 42 + "xyz"
    assert len(boundary) == MAX_IDENTIFIER_LENGTH
    scope.ensure_identifier(boundary, "value")
    scope.ensure_digest(DIGEST, "digest")
    scope.ensure_nonempty("a b", "value")
    scope.ensure_text(" body\n", "body", limit=6)
    for bad in ("a/b", "a b", "a\x00b", "é", "a" * 257, None):
        with pytest.raises(ValueError):
            scope.ensure_identifier(cast(Any, bad), "value")
    for bad in ("a" * 64, "sha256:" + "A" * 64, "sha256:" + "a" * 63, "sha1:" + "a" * 64, None):
        with pytest.raises(ValueError):
            scope.ensure_digest(cast(Any, bad), "digest")
    for bad in ("", " value", "value ", "   ", "a\x00b", b"value", None):
        with pytest.raises(ValueError):
            scope.ensure_nonempty(cast(Any, bad), "value")
    for bad in ("", " \n", "a\x00b", "toolong", b"body", None):
        with pytest.raises(ValueError):
            scope.ensure_text(cast(Any, bad), "body", limit=6)
    for limit in (0, -1, True, "6"):
        with pytest.raises(ValueError):
            scope.ensure_text("ok", "body", limit=cast(Any, limit))


def test_datetime_and_integer_validators_reject_ambiguous_inputs() -> None:
    aware = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
    scope.ensure_aware(aware, "at")
    scope.ensure_optional_aware(None, "at")
    scope.ensure_optional_aware(aware, "at")
    for bad in (aware.replace(tzinfo=None), aware.replace(tzinfo=_NoOffset()), "2026-12-18", None):
        with pytest.raises(ValueError):
            scope.ensure_aware(cast(Any, bad), "at")
    with pytest.raises(ValueError):
        scope.ensure_optional_aware(aware.replace(tzinfo=None), "at")
    scope.ensure_positive(1, "count")
    scope.ensure_positive(0, "count", allow_zero=True)
    scope.ensure_bounded(0, "count", minimum=0, maximum=10)
    scope.ensure_bounded(10, "count", minimum=0, maximum=10)
    for bad in (0, -1, True, False, 1.0, "1", None):
        with pytest.raises(ValueError):
            scope.ensure_positive(cast(Any, bad), "count")
    with pytest.raises(ValueError):
        scope.ensure_positive(-1, "count", allow_zero=True)
    for bad in (-1, 11, True, False, 1.0, "1", None):
        with pytest.raises(ValueError):
            scope.ensure_bounded(cast(Any, bad), "count", minimum=0, maximum=10)


def test_json_object_is_strict_frozen_and_thawable() -> None:
    source: dict[str, object] = {"z": [{"b": True}, 2], "a": "你好"}
    frozen = scope.ensure_json_object(MappingProxyType(source), "payload")
    assert isinstance(frozen, MappingProxyType) and isinstance(frozen["z"], tuple)
    with pytest.raises(TypeError):
        setitem(cast(Any, frozen), "a", "changed")
    with pytest.raises(TypeError):
        setitem(cast(Any, frozen["z"])[0], "b", False)
    thawed = cast(dict[str, Any], scope.thaw_json(frozen))
    assert thawed == source
    thawed["z"][0]["b"] = False
    assert scope.thaw_json(frozen) == source
    for bad in (None, [], {1: "value"}, {"\x00": "value"}, {"key": "a\x00b"}, {"key": (1, 2)}):
        with pytest.raises((TypeError, ValueError)):
            scope.ensure_json_object(bad, "payload")
    for bad in ({"key": b"value"}, {"key": float("nan")}, {"key": 2**53 + 1}):
        with pytest.raises((TypeError, ValueError)):
            scope.ensure_json_object(bad, "payload")


def test_json_object_rejects_cycles_and_depth_overflow_but_allows_shared_nodes() -> None:
    shared = [1]
    assert scope.thaw_json(scope.ensure_json_object({"a": shared, "b": shared}, "payload")) == {
        "a": [1],
        "b": [1],
    }
    cyclic: dict[str, object] = {}
    cyclic["self"] = cyclic
    cyclic_list: list[object] = []
    cyclic_list.append(cyclic_list)
    for invalid in (cyclic, {"root": cyclic_list}):
        with pytest.raises(ValueError, match="cycle"):
            scope.ensure_json_object(invalid, "payload")
    nested: object = 0
    for _ in range(63):
        nested = [nested]
    assert isinstance(scope.ensure_json_object({"root": nested}, "payload")["root"], tuple)
    with pytest.raises(ValueError, match="depth"):
        scope.ensure_json_object({"root": [nested]}, "payload")


def test_skill_error_codes_and_messages_are_fixed() -> None:
    for spec in ERROR_SPECS:
        name, code, status, message = spec.split("|")
        error_type = getattr(errors, name)
        error = error_type()
        assert (error.code, error.status_code, error.message, error.retryable, str(error)) == (
            code,
            int(status),
            message,
            False,
            message,
        )
        assert error.args == (message,) and dict(error.details) == {}
        assert repr(error) == f"{error_type.__name__}({code!r})"


def test_skill_error_details_are_whitelisted_and_read_only() -> None:
    with pytest.raises(TypeError):
        cast(Any, errors.InvalidRequest)("Bearer top-secret document body")
    details = {"field": "content_digest", "reason": "invalid_format", "limit": 7}
    details.update(actual=3, expected=4)
    for accepted in (details, {"field": "skill_path", "reason": "must_resolve_inside_archive"}):
        error = errors.InvalidRequest(details=accepted)
        assert dict(error.details) == accepted and isinstance(error.details, MappingProxyType)
        with pytest.raises(TypeError):
            setitem(cast(Any, error.details), "field", "other")
    for bad in (
        [("field", "path")],
        {"token": "secret"},
        {"field": "Bearer secret"},
        {"reason": "secret-token"},
    ):
        with pytest.raises((TypeError, ValueError)):
            errors.InvalidRequest(details=cast(Any, bad))
    for bad in (
        {"field": "\x00field"},
        {"limit": -1},
        {"limit": 1 << 63},
        {"limit": True},
        {"actual": "1"},
    ):
        with pytest.raises(ValueError):
            errors.InvalidRequest(details=cast(Any, bad))


def test_skill_error_instances_are_immutable_after_copy_and_pickle() -> None:
    error: Any = errors.InvalidRequest(details={"field": "path"})
    with pytest.raises(AttributeError):
        error.code = "attacker-code"
    with pytest.raises(AttributeError):
        error.args = ("secret from args",)
    with pytest.raises(AttributeError):
        del error.status_code
    for name, value in (
        ("status_code", 200),
        ("message", "attacker message"),
        ("retryable", True),
        ("details", {"token": "secret"}),
    ):
        with pytest.raises(AttributeError):
            setattr(error, name, value)
    for name in ("code", "status_code", "message", "retryable", "details", "args"):
        with pytest.raises(AttributeError):
            delattr(error, name)
    error.__dict__.update(
        code="dict-code",
        status_code=200,
        message="dict-message",
        retryable=True,
        details={"token": "secret"},
        args=("secret from dict",),
    )
    for restored in (error, pickle.loads(pickle.dumps(error)), copy(error), deepcopy(error)):
        assert type(restored) is errors.InvalidRequest
        assert (restored.code, restored.status_code, restored.message) == INVALID_REQUEST_SPEC
        assert (restored.retryable, restored.args) == (False, (INVALID_REQUEST_MESSAGE,))
        assert str(restored) == INVALID_REQUEST_MESSAGE
        assert dict(restored.details) == {"field": "path"}
        assert repr(restored) == "InvalidRequest('invalid_request')"
        for name, value in (("code", "attacker-code"), ("details", {"token": "secret"})):
            with pytest.raises(AttributeError):
                setattr(restored, name, value)
        with pytest.raises(AttributeError):
            restored.args = ("secret from args",)
        with pytest.raises(AttributeError):
            del restored.status_code


def test_relative_path_normalization_is_unicode_canonical_and_a_fixed_point() -> None:
    rows = (
        "SKILL.md->SKILL.md\n./a/./b//c->a/b/c\nreferences//guide.md->references/guide.md\n"
        "a..b/c->a..b/c\ne\u0301.md->é.md\n目录/файл.md->目录/файл.md\nmy file.md->my file.md\n"
        ".gitignore->.gitignore\n" + "a" * 1024 + "->" + "a" * 1024
    ).splitlines()
    for row in rows:
        path, expected = row.split("->")
        assert files.normalize_relative_path(path) == expected
        assert files.normalize_relative_path(expected) == expected


INVALID_PATHS = (
    tuple(
        (
            "\n/\n//\n.\n./\n./.\na/\na/.\na/./\na//\n/a\n../a\na/../b\na/..\na\\\\b\na\x00b\n"
            "\x7f\n\ud800\n\u202ea\na/\u200bb\n\ue000\n\uffff\nC:/a\nc:a\n./C:/a\n.//c:a\n"
            "a/C:/b\nfile:stream\na.\na \ndir./file\ndir /file\nCOM¹"
        ).splitlines()
    )
    + ("CON", "con.txt", "PRN.log", "AUX", "NUL", "COM1", "LPT9.txt", "CONIN$")
    + (
        "a\nb",
        "\u0085",
        "\u2028",
        r"a\b",
        "\u0958" * 600,
        "a" * 1025,
        "/" + "a" * 1024,
        None,
    )
    + tuple("a" + c + "b" for c in '<>:"|?*\\')
)


@pytest.mark.parametrize("path", INVALID_PATHS)
def test_relative_path_rejects_directories_invisible_characters_and_platform_aliases(
    path: object,
) -> None:
    with pytest.raises(ValueError):
        files.normalize_relative_path(cast(Any, path))


UCD_DEFAULT_IGNORABLE_V15_HEX = (
    "0000ad0000ad00034f00034f00061c00061c00115f0011600017b40017b500180b00180d"
    "00180e00180e00180f00180f00200b00200f00202a00202e002060002064002065002065"
    "00206600206f00316400316400fe0000fe0f00feff00feff00ffa000ffa000fff000fff8"
    "01bca001bca301d17301d17a0e00000e00000e00010e00010e00020e001f0e00200e007f"
    "0e00800e00ff0e01000e01ef0e01f00e0fff"
)


def test_unicode_15_default_ignorable_property_is_complete_and_precise() -> None:
    ranges = files._DEFAULT_IGNORABLE_RANGES
    assert len(ranges) == UCD_DEFAULT_IGNORABLE_RANGE_COUNT
    assert sum(hi - lo + 1 for lo, hi in ranges) == UCD_DEFAULT_IGNORABLE_CODEPOINT_COUNT
    assert files._DEFAULT_IGNORABLE_BYTES.hex() == UCD_DEFAULT_IGNORABLE_V15_HEX
    for lo, hi in ranges:
        for codepoint in range(lo, hi + 1):
            with pytest.raises(ValueError, match="invisible"):
                files.normalize_relative_path("a" + chr(codepoint) + "b")
    for char in ("\u034f", "\ufe0f", "\u3164", "\U000e0100"):
        with pytest.raises(ValueError, match="invisible"):
            files.normalize_relative_path("a" + char + "b")
    for valid in ("a\u0301b", "a\u0e01b", "a\u4e00b", "a\u3042b"):
        assert files.normalize_relative_path(valid)


def test_explicit_module_exports_are_restored() -> None:
    assert " ".join(errors.__all__) == (
        "ArtifactNotFound ContentDigestMismatch ImmutableArtifact InvalidRequest SkillError "
        "UnauthorizedCaller"
    )
    assert " ".join(scope.__all__) == (
        "CallerScope ensure_aware ensure_bounded ensure_digest ensure_identifier "
        "ensure_json_object ensure_nonempty ensure_optional_aware ensure_positive "
        "ensure_same_caller ensure_text thaw_json"
    )
    assert (
        " ".join(files.__all__)
        == "SkillFile SkillFileRole normalize_relative_path validate_file_set"
    )


def test_skill_file_and_file_set_share_canonical_path_contract() -> None:
    file = files.SkillFile("a/./b//c", DIGEST, 0)
    assert (file.path, file.content_digest, file.size_bytes, file.role) == (
        "a/b/c",
        DIGEST,
        0,
        files.SkillFileRole.REFERENCE,
    )
    assert files.SkillFile("max", DIGEST, 1 << 31, files.SkillFileRole.ASSET).size_bytes == 1 << 31
    with pytest.raises(FrozenInstanceError):
        cast(Any, file).path = "other"
    first = files.SkillFile("a/./b", DIGEST, 1, files.SkillFileRole.ASSET)
    second = files.SkillFile("references//guide.md", DIGEST, 2)
    assert files.validate_file_set([first, second]) == (first, second)
    nfc = files.SkillFile("é.md", DIGEST, 1)
    assert files.SkillFile("e\u0301.md", DIGEST, 1).path == "é.md"
    for alias in (files.SkillFile("e\u0301.md", DIGEST, 1), files.SkillFile("É.MD", DIGEST, 1)):
        with pytest.raises(ValueError, match="duplicate file path"):
            files.validate_file_set((nfc, alias))
    with pytest.raises(ValueError, match="duplicate file path"):
        files.validate_file_set((first, files.SkillFile("a//b", DIGEST, 3)))
    with pytest.raises(TypeError, match="SkillFile"):
        files.validate_file_set((first, cast(Any, "not-a-file")))
    for digest, size, role in (
        ("bad", 0, files.SkillFileRole.REFERENCE),
        (DIGEST, -1, files.SkillFileRole.REFERENCE),
        (DIGEST, (1 << 31) + 1, files.SkillFileRole.REFERENCE),
        (DIGEST, True, files.SkillFileRole.REFERENCE),
        (DIGEST, 1.0, files.SkillFileRole.REFERENCE),
        (DIGEST, 0, "reference"),
    ):
        with pytest.raises((TypeError, ValueError)):
            files.SkillFile("file", digest, cast(Any, size), cast(Any, role))
    for path in ("a/.", "CON", "\ud800", "\u202ea", "file:stream"):
        with pytest.raises(ValueError):
            files.SkillFile(path, DIGEST, 1)


def test_scan_codes_are_stable_and_unique() -> None:
    assert len(scan_codes.__all__) == EXPECTED_SCAN_CODE_COUNT
    assert all(
        getattr(scan_codes, name) == name.removeprefix("CODE_").lower()
        for name in scan_codes.__all__
    )
