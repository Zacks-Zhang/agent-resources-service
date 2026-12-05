"""KnowledgeProviderSPI v1 契约：capabilities 结构冻结并与默认 provider 及 OpenAPI 视图一致。"""

from __future__ import annotations

import json
import re
from dataclasses import fields
from pathlib import Path
from typing import Any

import pytest
import yaml

from ars.domains.knowledge.providers.capabilities import CAPABILITIES, ProviderCapabilities

ROOT = Path(__file__).resolve().parents[3]
OPENAPI = ROOT / "contracts" / "openapi" / "knowledge.yaml"
SPI_README = ROOT / "contracts" / "plugin-spi" / "knowledge" / "README.md"

# 与 contracts/plugin-spi/knowledge/README.md 的 capabilities 表逐字段一致。
FROZEN_CAPABILITIES: dict[str, Any] = {
    "provider_id": "builtin-knowledge",
    "provider_revision": "1.0.0",
    "protocol_version": "1.0.0",
    "retrieval_modes": ("fulltext",),
    "supported_mime_types": ("text/plain", "text/markdown"),
    "manual_chunk_management": False,
    "rerank": False,
    "vector_search": False,
    "max_top_k": 100,
    "max_upload_bytes": 8_388_608,
    "max_document_chars": 1_048_576,
    "min_max_chars": 64,
    "max_max_chars": 8192,
}
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")
VERSION = re.compile(r"[1-9][0-9]*\.[0-9]+\.[0-9]+")
CAPABILITY_KEYS = set(FROZEN_CAPABILITIES)


def test_builtin_capabilities_match_frozen_contract() -> None:
    assert {item.name for item in fields(ProviderCapabilities)} == CAPABILITY_KEYS
    actual = {item.name: getattr(CAPABILITIES, item.name) for item in fields(ProviderCapabilities)}
    assert actual == FROZEN_CAPABILITIES
    assert IDENTIFIER.fullmatch(CAPABILITIES.provider_id) is not None
    assert VERSION.fullmatch(CAPABILITIES.protocol_version) is not None
    assert VERSION.fullmatch(CAPABILITIES.provider_revision) is not None


def test_frozen_contract_rejects_capability_drift() -> None:
    """文档中冻结的取值域：任何字段类型或取值漂移都应被契约测试捕获。"""

    drifted = {
        "max_top_k": 0,
        "rerank": "no",
        "protocol_version": "1.0",
        "provider_id": "builtin knowledge",
        "retrieval_modes": ("fulltext", "vector"),
        "unexpected": True,
    }
    for name, value in drifted.items():
        assert getattr(CAPABILITIES, name, None) != value, name
    assert not hasattr(CAPABILITIES, "unexpected")


def _openapi() -> dict[str, Any]:
    return yaml.safe_load(OPENAPI.read_text(encoding="utf-8"))


def _resolve(document: dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    if "$ref" in schema:
        reference = str(schema["$ref"]).removeprefix("#/").split("/")
        resolved: dict[str, Any] = document
        for part in reference:
            resolved = resolved[part]
        return _resolve(document, resolved)
    return schema


def test_openapi_capabilities_view_matches_provider_capabilities() -> None:
    document = _openapi()
    schemas = document["components"]["schemas"]
    view = _resolve(document, schemas["CapabilitiesView"])
    properties = view["properties"]
    assert set(properties) == {
        "protocol_version",
        "provider_id",
        "provider_revision",
        "retrieval_modes",
        "supported_mime_types",
        "manual_chunk_management",
        "rerank",
        "vector_search",
        "max_top_k",
        "max_upload_bytes",
        "max_document_chars",
        "chunking",
        "kb",
    }
    chunking = _resolve(document, properties["chunking"])
    assert set(chunking["properties"]) == {"min_max_chars", "max_max_chars"}
    assert properties["manual_chunk_management"]["const"] is False
    assert properties["rerank"]["const"] is False
    assert properties["vector_search"]["const"] is False
    assert properties["protocol_version"]["const"] == CAPABILITIES.protocol_version


def test_spi_readme_freezes_the_same_capabilities() -> None:
    text = SPI_README.read_text(encoding="utf-8")
    for token in (
        "builtin-knowledge",
        "1.0.0",
        "fulltext",
        "text/plain",
        "text/markdown",
        "manual_chunk_management",
        "rerank",
        "vector_search",
        "max_top_k",
        "8388608",
        "1048576",
    ):
        assert token in text, token


def test_openapi_declares_every_operation_id_once() -> None:
    document = _openapi()
    operation_ids: list[str] = []
    for path_item in document["paths"].values():
        for method in ("get", "post", "patch", "delete"):
            if method in path_item:
                operation_ids.append(str(path_item[method]["operationId"]))
    expected = {
        "read_capabilities",
        "create_knowledge_base",
        "list_knowledge_bases",
        "read_knowledge_base",
        "patch_knowledge_base",
        "delete_knowledge_base",
        "read_knowledge_base_capabilities",
        "create_index_revision",
        "list_index_revisions",
        "create_document_from_text",
        "create_upload_session",
        "complete_upload",
        "list_documents",
        "read_document",
        "delete_document",
        "list_document_versions",
        "download_document_version",
        "ingest_document",
        "reindex_document",
        "list_chunks",
        "read_chunk",
        "update_chunk",
        "read_task",
        "retry_task",
        "query_knowledge",
    }
    assert len(operation_ids) == len(set(operation_ids))
    assert set(operation_ids) == expected


@pytest.mark.parametrize("name", ["knowledge.yaml"])
def test_openapi_is_valid_yaml_with_json_examples(name: str) -> None:
    document = _openapi()
    assert document["openapi"].startswith("3.")
    assert json.dumps(document)
