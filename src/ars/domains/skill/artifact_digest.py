import hashlib
from collections.abc import Iterable, Mapping
from types import MappingProxyType

from ars.contracts.canonicalization import canonical_bytes

from .artifact_errors import ContentDigestMismatch
from .artifact_scope import ensure_digest, ensure_identifier, ensure_json_object, thaw_json
from .file_models import SkillFile, SkillFileRole, normalize_relative_path, validate_file_set

_MAX_FILES, _MAX_MANIFEST_BYTES = 256, 64 * 1024


def file_digest(content: bytes) -> str:
    if type(content) is not bytes:
        raise TypeError("content must be bytes")
    return "sha256:" + hashlib.sha256(content).hexdigest()


def manifest_digest(manifest: Mapping[str, object]) -> str:
    frozen = _normalize_manifest(manifest)
    return "sha256:" + hashlib.sha256(canonical_bytes(thaw_json(frozen))).hexdigest()


def _normalize_manifest(manifest: Mapping[str, object]) -> Mapping[str, object]:
    source: object = thaw_json(manifest) if isinstance(manifest, MappingProxyType) else manifest
    return ensure_json_object(source, "manifest")


def _canonical_version_files(files: Iterable[SkillFile]) -> tuple[SkillFile, ...]:
    validated = validate_file_set(files)
    if len(validated) > _MAX_FILES:
        raise ValueError("files must not exceed 256 entries")
    return tuple(sorted(validated, key=lambda entry: entry.path))


def version_content_digest(
    *,
    format_version: str,
    manifest: Mapping[str, object],
    entrypoint: str,
    files: Iterable[SkillFile],
) -> str:
    ensure_identifier(format_version, "format_version")
    frozen_manifest = _normalize_manifest(manifest)
    normalized_manifest = thaw_json(frozen_manifest)
    if len(canonical_bytes(normalized_manifest)) > _MAX_MANIFEST_BYTES:
        raise ValueError("manifest exceeds 64 KiB")
    normalized_entrypoint = normalize_relative_path(entrypoint)
    ordered_files = _canonical_version_files(files)
    entry = next((item for item in ordered_files if item.path == normalized_entrypoint), None)
    if entry is None or entry.role is not SkillFileRole.INSTRUCTIONS:
        raise ValueError("entrypoint must name an instructions file")
    preimage = {
        "schema": "ars-skill-version-content/v1",
        "format_version": format_version,
        "manifest": normalized_manifest,
        "entrypoint": normalized_entrypoint,
        "files": [
            {
                "path": item.path,
                "content_digest": item.content_digest,
                "size_bytes": item.size_bytes,
                "role": item.role.value,
            }
            for item in ordered_files
        ],
    }
    return "sha256:" + hashlib.sha256(canonical_bytes(preimage)).hexdigest()


def verify_version_content_digest(
    expected: str,
    *,
    format_version: str,
    manifest: Mapping[str, object],
    entrypoint: str,
    files: Iterable[SkillFile],
) -> str:
    ensure_digest(expected, "expected_digest")
    actual = version_content_digest(
        format_version=format_version,
        manifest=manifest,
        entrypoint=entrypoint,
        files=files,
    )
    if actual != expected:
        raise ContentDigestMismatch()
    return expected
