from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any, cast

import pytest
from pytest_bdd import given, scenarios, then, when

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.skill import artifact_digest as digest
from ars.domains.skill import artifact_models as models
from ars.domains.skill import artifact_scope as scope
from ars.domains.skill import file_models as files
from ars.domains.skill.artifact_errors import ContentDigestMismatch
from ars.domains.skill.scan_types import ScanState

scenarios("../../../features/skill/artifact_models.feature")

DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
AT = datetime(2026, 12, 22, 2, 0, tzinfo=UTC)
SECRET = "TOP-SECRET-MANIFEST-CONTENT"
MAX_TAGS, MAX_ALLOWLIST, MAX_MANIFEST_BYTES = 64, 256, 65536


def _file(
    path: str = "SKILL.md",
    content_digest: str = DIGEST_A,
    size: int = 3,
    role: files.SkillFileRole = files.SkillFileRole.INSTRUCTIONS,
) -> files.SkillFile:
    return files.SkillFile(path, content_digest, size, role)


def _version_digest(
    *,
    format_version: str = "1.0",
    manifest: Mapping[str, object] | None = None,
    entrypoint: str = "SKILL.md",
    items: tuple[files.SkillFile, ...] | None = None,
) -> str:
    return digest.version_content_digest(
        format_version=format_version,
        manifest={"name": "demo", "nodes": [1, True]} if manifest is None else manifest,
        entrypoint=entrypoint,
        files=(_file(), _file("references/guide.md", DIGEST_B, 7, files.SkillFileRole.REFERENCE))
        if items is None
        else items,
    )


def _version(**overrides: object) -> models.SkillVersion:
    values: dict[str, Any] = {
        "caller": scope.CallerScope("tenant", "caller"),
        "version_id": "v1",
        "skill_id": "skill-1",
        "format_version": "1.0",
        "manifest": {"name": "demo"},
        "entrypoint": "SKILL.md",
        "files": (
            _file(),
            _file("references/guide.md", DIGEST_B, 7, files.SkillFileRole.REFERENCE),
        ),
        "source_revision": "git:abc123",
        "scan_state": ScanState.PASSED,
    }
    values.update(overrides)
    if "content_digest" not in values:
        values["content_digest"] = digest.version_content_digest(
            format_version=values["format_version"],
            manifest=values["manifest"],
            entrypoint=values["entrypoint"],
            files=values["files"],
        )
    return models.SkillVersion(**values)


def _rejects(
    maker: Callable[[], object],
    error: type[Exception] | tuple[type[Exception], ...] = (TypeError, ValueError),
) -> None:
    with pytest.raises(error):
        maker()


@given("a caller-scoped immutable SkillVersion fixture", target_fixture="fixture")
def artifact_fixture() -> dict[str, Any]:
    items = (_file("refs/a", DIGEST_B, 2, files.SkillFileRole.REFERENCE), _file())
    manifest: dict[str, object] = {"name": "demo", "nodes": [{"x": 1}]}
    return {
        "version": _version(manifest=manifest, files=items),
        "manifest": manifest,
        "items": items,
    }


@when("its digest is recomputed from stored fields and from reversed files")
def recompute_digest(fixture: dict[str, Any]) -> None:
    version = fixture["version"]
    fixture["verified"] = digest.verify_version_content_digest(
        version.content_digest,
        format_version=version.format_version,
        manifest=version.manifest,
        entrypoint=version.entrypoint,
        files=version.files,
    )
    fixture["manifest_digest"] = digest.manifest_digest(version.manifest)
    fixture["reordered"] = _version(
        manifest=fixture["manifest"], files=tuple(reversed(fixture["items"]))
    )


@then("the stored files are canonical and both versions remain equal")
def assert_versions(fixture: dict[str, Any]) -> None:
    version = fixture["version"]
    assert fixture["verified"] == version.content_digest
    assert fixture["manifest_digest"] == digest.manifest_digest(fixture["manifest"])
    assert version.files == tuple(sorted(fixture["items"], key=lambda item: item.path))
    assert fixture["reordered"] == version


def test_metadata_models_freeze_containers_and_validate() -> None:
    assert [(item.name, item.value) for item in models.SkillVisibility] == [
        ("PRIVATE", "private"),
        ("TENANT", "tenant"),
        ("PUBLIC", "public"),
    ]
    caller = scope.CallerScope("tenant", "caller")
    tags = ["x" * 64, *(f"t{i}" for i in range(63))]
    skill = models.Skill(caller, "skill-1", "x" * 255, cast(Any, tags), created_at=AT)
    tags.append("changed")
    assert len(skill.tags) == MAX_TAGS and skill.tags[0] == "x" * 64
    assert skill.key == ("tenant", "caller", "skill-1") and skill.created_at == AT
    assert models.Skill(caller, "s", "Name").tags == ()
    with pytest.raises(FrozenInstanceError):
        cast(Any, skill).name = "changed"
    allowlist = [f"p{i}" for i in range(MAX_ALLOWLIST)]
    source = models.SkillSource(
        caller, "source-1", "git", "n" * 255, cast(Any, allowlist), False, 7, AT
    )
    allowlist.clear()
    assert len(source.allowlist) == MAX_ALLOWLIST and source.enabled is False
    assert (source.revision, source.created_at, source.key) == (
        7,
        AT,
        ("tenant", "caller", "source-1"),
    )
    assert models.SkillSource(caller, "s", "git", "ns").allowlist == ()
    for bad in (
        "abc",
        b"abc",
        {"a"},
        None,
        ("a", "a"),
        ("x" * 65,),
        ("",),
        (1,),
        tuple("x" * 1 for _ in range(65)),
    ):
        _rejects(lambda bad=bad: models.Skill(caller, "s", "Name", cast(Any, bad)))
    for bad in ("", " ", "x" * 256, 1):
        _rejects(lambda bad=bad: models.Skill(caller, "s", cast(Any, bad)))
    _rejects(lambda: models.Skill(caller, "bad id", "Name"), ValueError)
    _rejects(lambda: models.Skill(cast(Any, object()), "s", "Name"), TypeError)
    _rejects(lambda: models.Skill(caller, "s", "Name", visibility=cast(Any, "private")), TypeError)
    _rejects(lambda: models.Skill(caller, "s", "Name", created_at=AT.replace(tzinfo=None)))
    for bad in (0, 1, "true", None):
        _rejects(
            lambda bad=bad: models.SkillSource(caller, "s", "git", "ns", enabled=cast(Any, bad))
        )
    for bad in (True, False, 0, -1, 1.5, "1", None):
        _rejects(
            lambda bad=bad: models.SkillSource(caller, "s", "git", "ns", revision=cast(Any, bad))
        )
    for bad in ("abc", {"a"}, ("a", "a"), ("x" * 256,), tuple("x" for _ in range(257))):
        _rejects(lambda bad=bad: models.SkillSource(caller, "s", "git", "ns", cast(Any, bad)))
    for bad in ("", " ", "n" * 256, 1):
        _rejects(lambda bad=bad: models.SkillSource(caller, "s", "git", cast(Any, bad)))
    for source_id, kind in (("bad id", "git"), ("s", "bad kind")):
        _rejects(
            lambda source_id=source_id, kind=kind: models.SkillSource(
                caller, source_id, kind, "ns"
            ),
            ValueError,
        )
    _rejects(
        lambda: models.SkillSource(caller, "s", "git", "ns", created_at=AT.replace(tzinfo=None))
    )
    _rejects(lambda: models.SkillSource(cast(Any, object()), "s", "git", "ns"), TypeError)


def test_version_freezes_inputs_and_preserves_optional_fields() -> None:
    nodes: list[dict[str, int]] = [{"x": 1}]
    manifest: dict[str, object] = {"name": "demo", "nodes": nodes}
    original = (_file("refs/a", DIGEST_B, 2, files.SkillFileRole.REFERENCE), _file())
    incoming = list(original)
    version = _version(
        manifest=manifest,
        files=cast(Any, incoming),
        scan_state=ScanState.FAILED,
        source_id="source-1",
        created_at=AT,
    )
    nodes.append({"x": 2})
    incoming.clear()
    assert isinstance(version.manifest, MappingProxyType) and isinstance(
        version.manifest["nodes"], tuple
    )
    assert version.files == tuple(sorted(original, key=lambda item: item.path))
    assert version.entrypoint == "SKILL.md" and version.source_id == "source-1"
    assert (version.created_at, version.key) == (AT, ("tenant", "caller", "v1"))
    for field in ("version_id", "manifest", "files", "content_digest"):
        with pytest.raises(FrozenInstanceError):
            setattr(version, field, None)
    rebuilt, copy = replace(version, version_id="v2"), replace(version)
    assert rebuilt.manifest == version.manifest and hash(copy) == hash(version)
    assert len({version, copy}) == 1 and {version: 1}[copy] == 1
    assert _version().source_id is None and _version().created_at is None


def test_version_manifest_size_and_structural_boundaries() -> None:
    exact = {"x": "a" * 65528}
    assert len(canonical_bytes(exact)) == MAX_MANIFEST_BYTES
    assert _version(manifest=exact).content_digest.startswith("sha256:")
    for manifest in ({"x": "a" * 65529}, [], None):
        _rejects(lambda manifest=manifest: _version(manifest=cast(Any, manifest)), ValueError)
    for state in (ScanState.PENDING, ScanState.RUNNING, "passed", None):
        _rejects(lambda state=state: _version(scan_state=cast(Any, state)))
    for bad in ("bad id", "x" * 257, 1):
        _rejects(lambda bad=bad: _version(version_id=cast(Any, bad)))
    for value in ("", " ", "r" * 1025, 1):
        _rejects(lambda value=value: _version(source_revision=value))
    for bad in ("bad id", "x" * 257, ""):
        _rejects(lambda bad=bad: _version(source_id=bad), ValueError)
    _rejects(lambda: _version(created_at=AT.replace(tzinfo=None)))
    _rejects(lambda: _version(caller=object()), TypeError)
    _rejects(lambda: _version(content_digest="sha1:" + "a" * 64), ValueError)
    for bad in ("bad version", "x" * 257):
        _rejects(lambda bad=bad: _version_digest(format_version=bad), ValueError)


def test_version_entrypoint_role_and_file_set_rules() -> None:
    for values in (
        {"files": (), "entrypoint": "SKILL.md"},
        {"files": (_file("SKILL.md", role=files.SkillFileRole.REFERENCE),)},
        {"files": (_file("Other.md"),)},
    ):
        _rejects(lambda values=values: _version(**values), ValueError)
    for alias in ("e\u0301.md", "É.MD"):
        _rejects(
            lambda alias=alias: _version(
                files=(_file("é.md", role=files.SkillFileRole.REFERENCE), _file(alias))
            ),
            ValueError,
        )
    _rejects(lambda: _version(files=(cast(Any, "not-a-file"),)), TypeError)
    _rejects(lambda: _version(files=cast(Any, "SKILL.md")), TypeError)
    refs = tuple(_file(f"f{i}.txt", role=files.SkillFileRole.REFERENCE) for i in range(256))
    too_many = (_file(),) + refs
    assert len(_version(files=too_many[:-1]).files) == len(too_many) - 1
    _rejects(lambda: _version(files=too_many, content_digest=DIGEST_A), ValueError)
    _rejects(lambda: _version_digest(items=too_many), ValueError)


def test_file_and_manifest_digest_vectors() -> None:
    assert (
        digest.file_digest(b"abc")
        == "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    for bad in (bytearray(b"abc"), memoryview(b"abc"), "abc", None):
        _rejects(lambda bad=bad: digest.file_digest(cast(Any, bad)), TypeError)
    assert digest.manifest_digest({"b": [True, None], "a": 1}) == (
        "sha256:1cc69c7fa23616ca2ec3ee70d24390a6225c8832db8a4c814c7e0e7f942f8668"
    )
    assert digest.manifest_digest({"a": 1, "b": [True, None]}) == digest.manifest_digest(
        MappingProxyType({"b": [True, None], "a": 1})
    )


def test_version_digest_preimage_and_every_field_sensitivity() -> None:
    manifest: dict[str, object] = {"name": "demo", "nodes": [1, True]}
    items = (_file(), _file("references/guide.md", DIGEST_B, 7, files.SkillFileRole.REFERENCE))
    preimage = {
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
    baseline = _version_digest(manifest=manifest, items=items)
    assert baseline == "sha256:" + hashlib.sha256(canonical_bytes(preimage)).hexdigest()
    variants = (
        _version_digest(manifest=manifest, items=tuple(reversed(items))),
        _version_digest(manifest={**manifest, "name": "changed"}, items=items),
        _version_digest(manifest=manifest, items=items, format_version="2.0"),
        _version_digest(
            manifest=manifest,
            items=(
                items[0],
                _file("references/other.md", DIGEST_B, 7, files.SkillFileRole.REFERENCE),
            ),
        ),
        _version_digest(
            manifest=manifest,
            items=(
                items[0],
                _file("references/guide.md", DIGEST_A, 7, files.SkillFileRole.REFERENCE),
            ),
        ),
        _version_digest(
            manifest=manifest,
            items=(
                items[0],
                _file("references/guide.md", DIGEST_B, 8, files.SkillFileRole.REFERENCE),
            ),
        ),
        _version_digest(
            manifest=manifest,
            items=(items[0], _file("references/guide.md", DIGEST_B, 7, files.SkillFileRole.ASSET)),
        ),
        _version_digest(manifest=manifest, items=items + (_file("ALT.md"),), entrypoint="ALT.md"),
    )
    assert variants[0] == baseline and len({baseline, *variants[1:]}) == len(variants)


def test_json_strictness_shared_nodes_depth_and_invalid_arguments() -> None:
    cyclic: dict[str, object] = {}
    cyclic["self"] = cyclic
    shared = [1, {"x": True}]
    source = {"a": shared, "b": shared}
    snapshot = deepcopy(source)
    assert digest.manifest_digest(source) == digest.manifest_digest({"b": shared, "a": shared})
    assert digest.version_content_digest(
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
        _rejects(lambda bad=bad: digest.manifest_digest(cast(Any, bad)))
        _rejects(
            lambda bad=bad: digest.version_content_digest(
                format_version="1.0",
                manifest=cast(Any, bad),
                entrypoint="SKILL.md",
                files=[_file()],
            )
        )
    nested: object = 0
    for _ in range(64):
        nested = [nested]
    _rejects(lambda: digest.manifest_digest({"root": nested}), ValueError)
    _rejects(lambda: _version_digest(manifest={"x": "a" * 65529}), ValueError)
    _rejects(
        lambda: digest.verify_version_content_digest(
            "bad", format_version="1.0", manifest={}, entrypoint="SKILL.md", files=[_file()]
        ),
        ValueError,
    )


def test_tampered_digest_fails_closed_without_content_leak() -> None:
    with pytest.raises(ContentDigestMismatch) as captured:
        digest.verify_version_content_digest(
            DIGEST_B,
            format_version="1.0",
            manifest={"name": SECRET},
            entrypoint="SKILL.md",
            files=(_file(),),
        )
    with pytest.raises(ContentDigestMismatch) as construction:
        _version(manifest={"name": SECRET}, content_digest=DIGEST_B)
    for error in (captured.value, construction.value):
        assert (error.code, error.status_code, str(error), repr(error), error.args) == (
            "content_digest_mismatch",
            422,
            "content digest does not match the stored artifact",
            "ContentDigestMismatch('content_digest_mismatch')",
            ("content digest does not match the stored artifact",),
        )
        assert SECRET not in str(error) and dict(error.details) == {}
