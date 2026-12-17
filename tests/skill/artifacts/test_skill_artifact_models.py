"""Skill 根实体模型测试：不可变性、摘要计算与 caller 级隔离。"""

from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime
from typing import Any, cast

import pytest

from ars.domains.skill import (
    CallerScope,
    ScanVerdict,
    Skill,
    SkillFile,
    SkillFileRole,
    SkillSource,
    SkillVersion,
    SkillVisibility,
    content_digest,
    file_digest,
    manifest_digest,
    normalize_relative_path,
    validate_file_set,
)
from ars.domains.skill.artifact_errors import (
    ArtifactNotFound,
    ContentDigestMismatch,
    ImmutableArtifact,
    InvalidRequest,
    SkillError,
    UnauthorizedCaller,
)

SCOPE = CallerScope(tenant_id="tenant-a", caller_id="caller-a")
OTHER_SCOPE = CallerScope(tenant_id="tenant-a", caller_id="caller-b")
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
CALLER_ID_FIELD = "caller_id"
CONTENT_DIGEST_FIELD = "content_digest"
MANIFEST_FIELD = "manifest"


def _file(path: str = "SKILL.md") -> SkillFile:
    return SkillFile(
        path=path,
        content_digest=file_digest(b"content"),
        size_bytes=7,
        role=SkillFileRole.INSTRUCTIONS,
    )


def _version(**changes: object) -> SkillVersion:
    base: dict[str, Any] = {
        "caller": SCOPE,
        "version_id": "version-1",
        "skill_id": "skill-1",
        "format_version": "1.0",
        "manifest": {"name": "demo"},
        "entrypoint": "SKILL.md",
        "content_digest": file_digest(b"root"),
        "source_revision": "commit-abc",
        "scan_status": ScanVerdict.PASSED,
        "files": (_file(),),
        "created_at": NOW,
    }
    base.update(changes)
    return SkillVersion(**base)


class TestCallerScope:
    def test_scope_is_frozen_and_exposes_tenant_caller_key(self) -> None:
        scope = CallerScope(tenant_id="tenant-a", caller_id="caller-a")

        assert scope.key == ("tenant-a", "caller-a")
        with pytest.raises(FrozenInstanceError):
            setattr(scope, CALLER_ID_FIELD, "caller-b")

    @pytest.mark.parametrize(
        "tenant_id,caller_id",
        [("", "caller-a"), ("tenant-a", ""), ("bad id", "caller-a")],
    )
    def test_scope_rejects_unsafe_identifiers(self, tenant_id: str, caller_id: str) -> None:
        with pytest.raises(ValueError):
            CallerScope(tenant_id=tenant_id, caller_id=caller_id)

    def test_two_callers_have_different_keys(self) -> None:
        assert SCOPE.key != OTHER_SCOPE.key


class TestSkill:
    def test_skill_keeps_caller_name_tags_and_visibility(self) -> None:
        skill = Skill(
            caller=SCOPE,
            skill_id="skill-1",
            name="Demo",
            tags=("a", "b"),
            visibility=SkillVisibility.TENANT,
            created_at=NOW,
        )

        assert skill.caller is SCOPE
        assert skill.tags == ("a", "b")
        assert skill.visibility is SkillVisibility.TENANT

    def test_skill_defaults_to_private_and_empty_tags(self) -> None:
        skill = Skill(caller=SCOPE, skill_id="skill-1", name="Demo")

        assert skill.visibility is SkillVisibility.PRIVATE
        assert skill.tags == ()
        assert skill.created_at is None

    @pytest.mark.parametrize(
        "changes",
        [
            {"name": ""},
            {"name": "x" * 256},
            {"skill_id": "bad id"},
            {"tags": ("x" * 65,)},
            {"tags": ("",)},
            {"visibility": "secret"},
        ],
    )
    def test_skill_rejects_invalid_fields(self, changes: dict[str, object]) -> None:
        base: dict[str, Any] = {
            "caller": SCOPE,
            "skill_id": "skill-1",
            "name": "Demo",
        }
        base.update(changes)
        with pytest.raises((ValueError, TypeError)):
            Skill(**base)


class TestSkillSource:
    def test_source_records_namespace_allowlist_and_revision(self) -> None:
        source = SkillSource(
            caller=SCOPE,
            source_id="source-1",
            kind="git",
            namespace="registry.example",
            allowlist=("org/*",),
            created_at=NOW,
        )

        assert source.key == ("tenant-a", "caller-a", "source-1")
        assert source.enabled is True
        assert source.revision == 1

    def test_disabled_source_only_blocks_new_resolution(self) -> None:
        source = SkillSource(
            caller=SCOPE,
            source_id="source-1",
            kind="builtin",
            namespace="ars",
            enabled=False,
        )

        assert source.enabled is False

    @pytest.mark.parametrize(
        "changes",
        [
            {"kind": ""},
            {"namespace": ""},
            {"revision": 0},
            {"enabled": "yes"},
            {"allowlist": ("",)},
        ],
    )
    def test_source_rejects_invalid_fields(self, changes: dict[str, object]) -> None:
        base: dict[str, Any] = {
            "caller": SCOPE,
            "source_id": "source-1",
            "kind": "git",
            "namespace": "registry.example",
        }
        base.update(changes)
        with pytest.raises((ValueError, TypeError)):
            SkillSource(**base)


class TestSkillVersion:
    def test_version_records_immutable_content_identity(self) -> None:
        version = _version()

        assert version.key == ("tenant-a", "caller-a", "version-1")
        assert version.scan_status is ScanVerdict.PASSED
        assert version.source_revision == "commit-abc"
        assert version.files[0].role is SkillFileRole.INSTRUCTIONS

    def test_version_is_immutable_after_write(self) -> None:
        version = _version()

        with pytest.raises(FrozenInstanceError):
            setattr(version, CONTENT_DIGEST_FIELD, file_digest(b"other"))
        with pytest.raises(FrozenInstanceError):
            setattr(version, MANIFEST_FIELD, {"name": "other"})

    def test_version_without_source_revision_is_rejected(self) -> None:
        with pytest.raises(ValueError):
            _version(source_revision="")

    def test_version_with_mutable_digest_is_rejected(self) -> None:
        with pytest.raises(ValueError):
            _version(content_digest="sha256:not-a-digest")

    def test_version_rejects_duplicate_file_paths(self) -> None:
        with pytest.raises(ValueError, match="duplicate file path"):
            _version(files=(_file(), _file()))

    def test_version_rejects_non_mapping_manifest(self) -> None:
        with pytest.raises(ValueError):
            _version(manifest=["not", "a", "mapping"])

    def test_version_rejects_oversized_manifest(self) -> None:
        with pytest.raises(ValueError, match="maximum size"):
            _version(manifest={"blob": "x" * (64 * 1024 + 1)})

    def test_version_to_mapping_exposes_contract_fields(self) -> None:
        payload = _version().to_mapping()

        assert payload["version_id"] == "version-1"
        assert payload["manifest"] == {"name": "demo"}
        assert payload["scan_status"] == "passed"
        files = cast(list[dict[str, object]], payload["files"])
        assert files[0]["path"] == "SKILL.md"

    def test_version_accepts_optional_source_and_timestamp(self) -> None:
        version = _version(source_id="source-1")

        assert version.source_id == "source-1"
        assert replace(version, source_id=None).source_id is None

    def test_version_without_a_timestamp_is_accepted(self) -> None:
        version = _version(created_at=None)

        assert version.created_at is None


class TestSkillFile:
    def test_file_normalizes_its_path(self) -> None:
        entry = SkillFile(
            path="./scripts//run.sh",
            content_digest=file_digest(b"x"),
            size_bytes=1,
            role=SkillFileRole.SCRIPT,
        )

        assert entry.path == "scripts/run.sh"
        assert entry.to_mapping()["role"] == "script"

    @pytest.mark.parametrize(
        "path",
        ["/absolute", "../escape", "a/../../b", "back\\slash", "", ".", "nul\x00byte"],
    )
    def test_file_rejects_unsafe_paths(self, path: str) -> None:
        with pytest.raises(ValueError):
            SkillFile(
                path=path,
                content_digest=file_digest(b"x"),
                size_bytes=1,
                role=SkillFileRole.REFERENCE,
            )

    def test_file_rejects_non_role_value(self) -> None:
        with pytest.raises(TypeError):
            SkillFile(
                path="SKILL.md",
                content_digest=file_digest(b"x"),
                size_bytes=1,
                role=cast(Any, "reference"),
            )

    def test_file_set_requires_unique_paths(self) -> None:
        with pytest.raises(ValueError, match="duplicate file path"):
            validate_file_set((_file(), _file()))


class TestDigests:
    def test_file_digest_is_stable_and_content_addressed(self) -> None:
        assert file_digest(b"hello") == file_digest(b"hello")
        assert file_digest(b"hello") != file_digest(b"hello!")
        assert file_digest(b"hello").startswith("sha256:")

    def test_file_digest_rejects_non_bytes(self) -> None:
        with pytest.raises(TypeError):
            file_digest(cast(Any, "hello"))

    def test_manifest_digest_ignores_key_order(self) -> None:
        assert manifest_digest({"a": 1, "b": 2}) == manifest_digest({"b": 2, "a": 1})

    def test_manifest_digest_rejects_non_mapping(self) -> None:
        with pytest.raises(TypeError):
            manifest_digest(cast(Any, ["a"]))

    def test_content_digest_is_independent_of_file_order(self) -> None:
        first = content_digest(
            manifest={"name": "demo"},
            files=[
                {"path": "b.txt", "digest": file_digest(b"b"), "size_bytes": 1},
                {"path": "a.txt", "digest": file_digest(b"a"), "size_bytes": 1},
            ],
        )
        second = content_digest(
            manifest={"name": "demo"},
            files=[
                {"path": "a.txt", "digest": file_digest(b"a"), "size_bytes": 1},
                {"path": "b.txt", "digest": file_digest(b"b"), "size_bytes": 1},
            ],
        )

        assert first == second
        assert first.startswith("sha256:")

    def test_content_digest_changes_when_content_changes(self) -> None:
        base = content_digest(
            manifest={"name": "demo"},
            files=[{"path": "a.txt", "digest": file_digest(b"a"), "size_bytes": 1}],
        )
        changed = content_digest(
            manifest={"name": "demo"},
            files=[{"path": "a.txt", "digest": file_digest(b"b"), "size_bytes": 1}],
        )

        assert base != changed

    def test_content_digest_rejects_malformed_input(self) -> None:
        with pytest.raises(TypeError):
            content_digest(manifest=cast(Any, ["x"]), files=[])
        with pytest.raises(TypeError):
            content_digest(manifest={}, files=cast(Any, [["not", "a", "mapping"]]))


class TestPathNormalization:
    def test_normalization_collapses_redundant_segments(self) -> None:
        assert normalize_relative_path("a/./b//c") == "a/b/c"

    @pytest.mark.parametrize("path", ["../x", "/x", "a/../../b", "", "x" * 1025])
    def test_normalization_rejects_unsafe_paths(self, path: str) -> None:
        with pytest.raises(ValueError):
            normalize_relative_path(path)


class TestSkillErrors:
    @pytest.mark.parametrize(
        "error,code,status",
        [
            (InvalidRequest, "invalid_request", 422),
            (ArtifactNotFound, "artifact_not_found", 404),
            (UnauthorizedCaller, "unauthorized_caller", 403),
            (ImmutableArtifact, "immutable_artifact", 409),
            (ContentDigestMismatch, "content_digest_mismatch", 422),
        ],
    )
    def test_error_codes_are_stable(self, error: type[SkillError], code: str, status: int) -> None:
        instance = error()

        assert instance.code == code
        assert instance.status_code == status
        assert instance.retryable is False
        assert repr(instance) == f"{error.__name__}({code!r})"

    def test_error_detail_and_details_do_not_leak_content(self) -> None:
        error = SkillError("boom", details={"field": "name"})

        assert error.detail == "boom"
        assert error.details == {"field": "name"}

    def test_default_detail_falls_back_to_message(self) -> None:
        assert SkillError().detail == "skill error"
