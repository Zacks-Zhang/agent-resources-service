from __future__ import annotations

import hashlib
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta, tzinfo
from types import MappingProxyType
from typing import Any, cast

import pytest
from pytest_bdd import given, scenarios, then, when

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.skill.artifact_digest import (
    file_digest,
    manifest_digest,
    verify_version_content_digest,
    version_content_digest,
)
from ars.domains.skill.artifact_errors import ContentDigestMismatch
from ars.domains.skill.artifact_models import (
    Skill,
    SkillSource,
    SkillVersion,
    SkillVisibility,
)
from ars.domains.skill.artifact_scope import CallerScope
from ars.domains.skill.file_models import SkillFile, SkillFileRole
from ars.domains.skill.scan_types import ScanState

scenarios("../../../features/skill/artifact_models.feature")

DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
AT = datetime(2026, 12, 22, 2, 0, tzinfo=UTC)
SECRET = "TOP-SECRET-MANIFEST-CONTENT"
MAX_TAGS, MAX_ALLOWLIST, MAX_MANIFEST_BYTES = 64, 256, 65536


class _NoOffset(tzinfo):
    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str:
        return "no-offset"

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None


def _file(
    path: str = "SKILL.md",
    digest: str = DIGEST_A,
    size: int = 3,
    role: SkillFileRole = SkillFileRole.INSTRUCTIONS,
) -> SkillFile:
    return SkillFile(path, digest, size, role)


def _version_digest(
    *,
    format_version: str = "1.0",
    manifest: Mapping[str, object] | None = None,
    entrypoint: str = "SKILL.md",
    files: tuple[SkillFile, ...] | None = None,
) -> str:
    return version_content_digest(
        format_version=format_version,
        manifest={"name": "demo", "nodes": [1, True]} if manifest is None else manifest,
        entrypoint=entrypoint,
        files=(_file(), _file("references/guide.md", DIGEST_B, 7, SkillFileRole.REFERENCE))
        if files is None
        else files,
    )


def _version(**overrides: object) -> SkillVersion:
    values: dict[str, Any] = {
        "caller": CallerScope("tenant", "caller"),
        "version_id": "v1",
        "skill_id": "skill-1",
        "format_version": "1.0",
        "manifest": {"name": "demo"},
        "entrypoint": "SKILL.md",
        "files": (
            _file(),
            _file("references/guide.md", DIGEST_B, 7, SkillFileRole.REFERENCE),
        ),
        "source_revision": "git:abc123",
        "scan_state": ScanState.PASSED,
    }
    values.update(overrides)
    if "content_digest" not in values:
        values["content_digest"] = version_content_digest(
            format_version=values["format_version"],
            manifest=values["manifest"],
            entrypoint=values["entrypoint"],
            files=values["files"],
        )
    return SkillVersion(**values)


@given("a valid caller-scoped Skill and version fixture", target_fixture="fixture")
def artifact_fixture() -> dict[str, Any]:
    files = (_file(), _file("references/guide.md", DIGEST_B, 7, SkillFileRole.REFERENCE))
    manifest: dict[str, object] = {"name": "demo", "nodes": [1, True]}
    return {
        "version": _version(manifest=manifest, files=files),
        "files": files,
        "manifest": manifest,
        "skill": Skill(CallerScope("tenant-a", "caller-a"), "skill-1", "Demo"),
        "other": Skill(CallerScope("tenant-a", "caller-b"), "skill-1", "Demo"),
    }


@when("the version digest is recomputed with reversed files and compared by key")
def recompute_version(fixture: dict[str, Any]) -> None:
    fixture["recomputed"] = version_content_digest(
        format_version="1.0",
        manifest=fixture["manifest"],
        entrypoint="SKILL.md",
        files=tuple(reversed(fixture["files"])),
    )


@then("the digest matches and caller keys isolate the skill")
def assert_recomputed_and_isolated(fixture: dict[str, Any]) -> None:
    assert fixture["recomputed"] == fixture["version"].content_digest
    assert fixture["skill"].key != fixture["other"].key


@given("caller-owned list containers for tags and source allowlists", target_fixture="lists")
def mutable_inputs() -> dict[str, list[str]]:
    return {"tags": ["one", "two"], "allowlist": ["github.com/acme/**"]}


@when(
    "the metadata models are constructed and the caller mutates those lists",
    target_fixture="context",
)
def build_and_mutate(lists: dict[str, list[str]]) -> dict[str, Any]:
    caller = CallerScope("tenant", "caller")
    skill = Skill(caller, "skill-1", "Demo", cast(Any, lists["tags"]))
    source = SkillSource(
        caller,
        "source-1",
        "git",
        "acme/skills",
        cast(Any, lists["allowlist"]),
    )
    lists["tags"].append("changed")
    lists["allowlist"].clear()
    return {"skill": skill, "source": source}


@then("the stored tuples do not change")
def assert_frozen_tuples(context: dict[str, Any]) -> None:
    assert context["skill"].tags == ("one", "two")
    assert context["source"].allowlist == ("github.com/acme/**",)


@given("an immutable version whose expected digest is replaced", target_fixture="tampered")
def tampered_version() -> dict[str, Any]:
    return {"version": _version(manifest={"name": SECRET}), "files": (_file(),)}


@when("verification and version construction are attempted")
def verify_tampered(tampered: dict[str, Any]) -> None:
    with pytest.raises(ContentDigestMismatch) as captured:
        verify_version_content_digest(
            DIGEST_B,
            format_version="1.0",
            manifest={"name": SECRET},
            entrypoint="SKILL.md",
            files=tampered["files"],
        )
    tampered["error"] = captured.value
    with pytest.raises(ContentDigestMismatch) as construction:
        _version(manifest={"name": SECRET}, content_digest=DIGEST_B)
    tampered["construction_error"] = construction.value


@then("ContentDigestMismatch is raised without revealing manifest content")
def assert_no_secret(tampered: dict[str, Any]) -> None:
    for error in (tampered["error"], tampered["construction_error"]):
        assert (error.code, error.status_code, str(error), repr(error), error.args) == (
            "content_digest_mismatch",
            422,
            "content digest does not match the stored artifact",
            "ContentDigestMismatch('content_digest_mismatch')",
            ("content digest does not match the stored artifact",),
        )
        assert SECRET not in str(error) and dict(error.details) == {}


def test_skill_visibility_and_skill_boundaries() -> None:
    assert [(v.name, v.value) for v in SkillVisibility] == [
        ("PRIVATE", "private"),
        ("TENANT", "tenant"),
        ("PUBLIC", "public"),
    ]
    caller = CallerScope("tenant", "caller")
    for visibility in SkillVisibility:
        skill = Skill(caller, "skill-1", "Name", (), visibility)
        assert skill.visibility is visibility and skill.created_at is None
        with pytest.raises(FrozenInstanceError):
            cast(Any, skill).name = "other"
    tags = ("x" * 64, *(f"t{i}" for i in range(63)))
    skill = Skill(caller, "skill-1", "x" * 255, tags, created_at=AT)
    assert (
        len(skill.tags) == MAX_TAGS
        and skill.created_at == AT
        and skill.key
        == (
            "tenant",
            "caller",
            "skill-1",
        )
    )
    for bad in ("abc", b"abc", {"a"}, None):
        with pytest.raises((TypeError, ValueError)):
            Skill(caller, "skill-1", "Name", cast(Any, bad))
    for bad in (("a", "a"), ("a" * 65,), ("",), (1,), tuple("x" for _ in range(65))):
        with pytest.raises((TypeError, ValueError)):
            Skill(caller, "skill-1", "Name", cast(Any, bad))
    for bad in ("", " ", "x" * 256, 1):
        with pytest.raises((TypeError, ValueError)):
            Skill(caller, "skill-1", cast(Any, bad))
    for bad in ("private", 1):
        with pytest.raises((TypeError, ValueError)):
            Skill(caller, "skill-1", "Name", visibility=cast(Any, bad))
    for bad in (AT.replace(tzinfo=None), AT.replace(tzinfo=_NoOffset()), "2026-12-22"):
        with pytest.raises((TypeError, ValueError)):
            Skill(caller, "skill-1", "Name", created_at=cast(Any, bad))
    with pytest.raises(TypeError):
        Skill(cast(Any, object()), "skill-1", "Name")
    with pytest.raises(ValueError):
        Skill(caller, "bad id", "Name")


def test_skill_source_boundaries_and_identity() -> None:
    caller = CallerScope("tenant", "caller")
    source = SkillSource(caller, "source-1", "git", "acme skills", cast(Any, ["refs/heads/*"]))
    assert (source.key, source.enabled, source.revision, source.allowlist) == (
        ("tenant", "caller", "source-1"),
        True,
        1,
        ("refs/heads/*",),
    )
    max_source = SkillSource(
        caller,
        "source-1",
        "git",
        "n" * 255,
        tuple(f"p{i}" for i in range(256)),
        enabled=False,
        revision=1,
        created_at=AT,
    )
    assert len(max_source.allowlist) == MAX_ALLOWLIST and max_source.enabled is False
    for bad in (0, 1, "true", None):
        with pytest.raises((TypeError, ValueError)):
            SkillSource(caller, "s", "git", "ns", enabled=cast(Any, bad))
    for bad in (True, False, 0, -1, 1.5, "1", None):
        with pytest.raises((TypeError, ValueError)):
            SkillSource(caller, "s", "git", "ns", revision=cast(Any, bad))
    for bad in (
        "abc",
        b"abc",
        {"a"},
        None,
        ("a", "a"),
        ("x" * 256,),
        tuple("x" for _ in range(257)),
    ):
        with pytest.raises((TypeError, ValueError)):
            SkillSource(caller, "s", "git", "ns", cast(Any, bad))
    for bad in ("", " ", "n" * 256, 1):
        with pytest.raises((TypeError, ValueError)):
            SkillSource(caller, "s", "git", cast(Any, bad))
    for args in (("bad id", "git", "ns"), ("s", "bad kind", "ns")):
        with pytest.raises(ValueError):
            SkillSource(caller, args[0], args[1], args[2])
    with pytest.raises((TypeError, ValueError)):
        SkillSource(caller, "s", "git", "ns", created_at=AT.replace(tzinfo=None))
    with pytest.raises(TypeError):
        SkillSource(cast(Any, object()), "s", "git", "ns")


def test_version_freezes_inputs_and_preserves_optional_fields() -> None:
    nodes: list[dict[str, int]] = [{"x": 1}]
    source_manifest: dict[str, object] = {"name": "demo", "nodes": nodes}
    files_list = [_file(), _file("refs/a", DIGEST_B, 2, SkillFileRole.REFERENCE)]
    digest = version_content_digest(
        format_version="1.0",
        manifest=source_manifest,
        entrypoint="SKILL.md",
        files=cast(Any, files_list),
    )
    version = SkillVersion(
        CallerScope("tenant", "caller"),
        "v1",
        "skill-1",
        "1.0",
        source_manifest,
        "./SKILL.md",
        cast(Any, files_list),
        digest,
        "rev-1",
        ScanState.FAILED,
        source_id="source-1",
        created_at=AT,
    )
    nodes.append({"x": 2})
    files_list.clear()
    assert isinstance(version.manifest, MappingProxyType) and isinstance(
        version.manifest["nodes"], tuple
    )
    assert version.files[0].path == "SKILL.md" and version.entrypoint == "SKILL.md"
    assert version.source_id == "source-1" and version.created_at == AT
    assert version.key == ("tenant", "caller", "v1")
    assert {
        key: list(value) if isinstance(value, tuple) else value
        for key, value in version.manifest.items()
    } == {"name": "demo", "nodes": [{"x": 1}]}
    for field in ("version_id", "manifest", "files", "content_digest"):
        with pytest.raises(FrozenInstanceError):
            setattr(version, field, None)
    assert _version().source_id is None and _version().created_at is None
    assert _version(scan_state=ScanState.FAILED).scan_state is ScanState.FAILED


def test_version_manifest_size_and_structural_boundaries() -> None:
    exact = {"x": "a" * 65528}
    assert len(canonical_bytes(exact)) == MAX_MANIFEST_BYTES
    assert _version(manifest=exact).content_digest.startswith("sha256:")
    for manifest in ({"x": "a" * 65529}, [], None):
        with pytest.raises(ValueError):
            _version(manifest=cast(Any, manifest))
    for state in (ScanState.PENDING, ScanState.RUNNING, "passed", None):
        with pytest.raises((TypeError, ValueError)):
            _version(scan_state=cast(Any, state))
    for bad in ("bad id", "x" * 257, 1):
        with pytest.raises((TypeError, ValueError)):
            _version(version_id=cast(Any, bad))
    for value in ("", " ", "r" * 1025, 1):
        with pytest.raises((TypeError, ValueError)):
            _version(source_revision=value)
    for bad in ("bad id", "x" * 257, ""):
        with pytest.raises(ValueError):
            _version(source_id=bad)
    with pytest.raises((TypeError, ValueError)):
        _version(created_at=AT.replace(tzinfo=None))
    with pytest.raises((TypeError, ValueError)):
        _version(caller=object())
    with pytest.raises(ValueError):
        _version(content_digest="sha1:" + "a" * 64)


def test_version_entrypoint_role_and_file_set_rules() -> None:
    reference = _file("SKILL.md", role=SkillFileRole.REFERENCE)
    for version_args in (
        {"files": (), "entrypoint": "SKILL.md"},
        {"files": (reference,), "entrypoint": "SKILL.md"},
        {"files": (_file("Other.md"),), "entrypoint": "SKILL.md"},
    ):
        with pytest.raises(ValueError):
            _version(**version_args)
    with pytest.raises(ValueError):
        _version(
            files=(
                _file("é.md", DIGEST_A, 3, SkillFileRole.REFERENCE),
                _file("e\u0301.md", DIGEST_B),
            )
        )
    with pytest.raises(ValueError):
        _version(
            files=(_file("é.md", DIGEST_A, 3, SkillFileRole.REFERENCE), _file("É.MD", DIGEST_B))
        )
    with pytest.raises(TypeError):
        _version(files=(cast(Any, "not-a-file"),))
    too_many = (_file(),) + tuple(
        _file(f"f{i}.txt", role=SkillFileRole.REFERENCE) for i in range(256)
    )
    assert _version(files=cast(Any, too_many[:-1])).entrypoint == "SKILL.md"
    with pytest.raises(ValueError):
        version_content_digest(
            format_version="1.0", manifest={}, entrypoint="SKILL.md", files=too_many
        )
    with pytest.raises(ValueError):
        _version(files=cast(Any, too_many), content_digest=DIGEST_A)
    with pytest.raises((TypeError, ValueError)):
        _version(files=cast(Any, "SKILL.md"))


def test_file_and_manifest_digest_algorithms() -> None:
    assert (
        file_digest(b"abc")
        == "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    assert file_digest(b"") == "sha256:" + hashlib.sha256(b"").hexdigest()
    for bad in (bytearray(b"abc"), memoryview(b"abc"), "abc", None):
        with pytest.raises(TypeError):
            file_digest(cast(Any, bad))
    assert manifest_digest({"b": [True, None], "a": 1}) == (
        "sha256:1cc69c7fa23616ca2ec3ee70d24390a6225c8832db8a4c814c7e0e7f942f8668"
    )
    assert manifest_digest({"a": 1, "b": [True, None]}) == manifest_digest(
        MappingProxyType({"b": [True, None], "a": 1})
    )


def test_version_digest_exact_preimage_and_all_metadata_sensitivity() -> None:
    manifest: dict[str, object] = {"name": "demo", "nodes": [1, True]}
    files = (_file(), _file("references/guide.md", DIGEST_B, 7, SkillFileRole.REFERENCE))
    expected_preimage = {
        "schema": "ars-skill-version-content/v1",
        "format_version": "1.0",
        "manifest": manifest,
        "entrypoint": "SKILL.md",
        "files": [
            {
                "path": "SKILL.md",
                "content_digest": DIGEST_A,
                "size_bytes": 3,
                "role": "instructions",
            },
            {
                "path": "references/guide.md",
                "content_digest": DIGEST_B,
                "size_bytes": 7,
                "role": "reference",
            },
        ],
    }
    baseline = _version_digest(manifest=manifest, files=files)
    assert baseline == "sha256:" + hashlib.sha256(canonical_bytes(expected_preimage)).hexdigest()
    variants = (
        _version_digest(manifest=manifest, files=tuple(reversed(files))),
        _version_digest(manifest={**manifest, "name": "changed"}, files=files),
        _version_digest(manifest=manifest, files=files, format_version="2.0"),
        _version_digest(
            manifest=manifest,
            files=(files[0], _file("references/other.md", DIGEST_B, 7, SkillFileRole.REFERENCE)),
        ),
        _version_digest(
            manifest=manifest,
            files=(files[0], _file("references/guide.md", DIGEST_A, 7, SkillFileRole.REFERENCE)),
        ),
        _version_digest(
            manifest=manifest,
            files=(files[0], _file("references/guide.md", DIGEST_B, 8, SkillFileRole.REFERENCE)),
        ),
        _version_digest(
            manifest=manifest,
            files=(files[0], _file("references/guide.md", DIGEST_B, 7, SkillFileRole.ASSET)),
        ),
        _version_digest(
            manifest=manifest,
            files=files + (_file("ALT.md", DIGEST_A, 3, SkillFileRole.INSTRUCTIONS),),
            entrypoint="ALT.md",
        ),
    )
    assert variants[0] == baseline
    assert len({baseline, *variants[1:]}) == len(variants)
    assert (
        verify_version_content_digest(
            baseline, format_version="1.0", manifest=manifest, entrypoint="SKILL.md", files=files
        )
        == baseline
    )


def test_invalid_json_cycles_and_shared_nodes_fail_closed_without_mutation() -> None:
    cyclic: dict[str, object] = {}
    cyclic["self"] = cyclic
    shared = [1, {"x": True}]
    source = {"a": shared, "b": shared}
    snapshot = deepcopy(source)
    assert manifest_digest(source) == manifest_digest({"b": shared, "a": shared})
    assert version_content_digest(
        format_version="1.0", manifest=source, entrypoint="SKILL.md", files=[_file()]
    ).startswith("sha256:")
    assert source == snapshot and source["a"] is source["b"] and isinstance(source["a"], list)
    for bad in (
        [],
        None,
        {1: "x"},
        {"x": (1, 2)},
        {"x": float("nan")},
        {"x": float("inf")},
        {"x": 2**53 + 1},
        {"x": b"bytes"},
        {"x": "a\x00b"},
        cyclic,
    ):
        with pytest.raises((TypeError, ValueError)):
            manifest_digest(cast(Any, bad))
        with pytest.raises((TypeError, ValueError)):
            version_content_digest(
                format_version="1.0",
                manifest=cast(Any, bad),
                entrypoint="SKILL.md",
                files=[_file()],
            )
    nested: object = 0
    for _ in range(64):
        nested = [nested]
    with pytest.raises(ValueError):
        manifest_digest({"root": nested})


def test_version_digest_rejects_invalid_arguments_and_large_manifest() -> None:
    files = [_file()]
    with pytest.raises(ValueError):
        version_content_digest(
            format_version="bad version", manifest={}, entrypoint="SKILL.md", files=files
        )
    with pytest.raises(ValueError):
        version_content_digest(format_version="1.0", manifest={}, entrypoint="missing", files=files)
    with pytest.raises(ValueError):
        version_content_digest(
            format_version="1.0",
            manifest={},
            entrypoint="SKILL.md",
            files=[_file(role=SkillFileRole.ASSET)],
        )
    with pytest.raises(ValueError):
        version_content_digest(
            format_version="1.0", manifest={"x": "a" * 65529}, entrypoint="SKILL.md", files=files
        )
    with pytest.raises((TypeError, ValueError)):
        version_content_digest(
            format_version="1.0", manifest={}, entrypoint="SKILL.md", files=cast(Any, "bad")
        )
    with pytest.raises(ValueError):
        verify_version_content_digest(
            "bad", format_version="1.0", manifest={}, entrypoint="SKILL.md", files=files
        )
