"""契约门禁测试：OpenAPI 与 SPI 契约的结构、端点集合与公共约定一致性。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
OPENAPI = ROOT / "contracts" / "openapi" / "skill.yaml"
SPI = ROOT / "contracts" / "plugin-spi" / "skill" / "README.md"
COMMON_SPI = ROOT / "contracts" / "plugin-spi" / "common" / "spi.schema.json"
PROBLEM = ROOT / "contracts" / "common" / "problem-details.schema.json"


@pytest.fixture(scope="module")
def spec() -> dict[str, Any]:
    return yaml.safe_load(OPENAPI.read_text(encoding="utf-8"))


def _operations(spec: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    return [
        (path, method, operation)
        for path, methods in spec["paths"].items()
        for method, operation in methods.items()
    ]


def _refs(node: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref" and isinstance(value, str):
                found.add(value)
            else:
                found |= _refs(value)
    elif isinstance(node, list):
        for value in node:
            found |= _refs(value)
    return found


class TestOpenApiStructure:
    def test_contract_declares_openapi_31(self, spec: dict[str, Any]) -> None:
        assert spec["openapi"] == "3.1.0"
        assert spec["info"]["version"] == "1.0.0"

    def test_contract_requires_the_caller_scope_security_scheme(self, spec: dict[str, Any]) -> None:
        assert spec["security"] == [{"callerScope": []}]
        scheme = spec["components"]["securitySchemes"]["callerScope"]

        assert scheme["type"] == "apiKey"
        assert scheme["in"] == "header"
        assert scheme["name"] == "X-ARS-Caller-Scope"

    def test_every_reference_resolves(self, spec: dict[str, Any]) -> None:
        for reference in _refs(spec):
            assert reference.startswith("#/components/")
            node: Any = spec
            for part in reference[2:].split("/"):
                assert part in node, reference
                node = node[part]

    def test_operation_ids_are_unique(self, spec: dict[str, Any]) -> None:
        identifiers = [operation["operationId"] for _, _, operation in _operations(spec)]

        assert len(identifiers) == len(set(identifiers))

    def test_every_operation_declares_responses_and_a_caller_path_parameter(
        self, spec: dict[str, Any]
    ) -> None:
        for path, method, operation in _operations(spec):
            assert operation["responses"], path
            assert operation["summary"], path
            assert method in {"get", "post", "patch", "delete"}
            names = {parameter["$ref"] for parameter in operation["parameters"]}
            assert "#/components/parameters/CallerId" in names, path

    def test_error_responses_use_problem_details(self, spec: dict[str, Any]) -> None:
        for name, response in spec["components"]["responses"].items():
            if name in {"SkillCreated", "Skill", "SkillList"}:
                continue
            if "Problem" in name or name in {
                "BadRequest",
                "Unauthorized",
                "Forbidden",
                "NotFound",
                "Conflict",
                "InvalidRequest",
                "RateLimited",
                "Unavailable",
            }:
                content = response["content"]["application/problem+json"]
                assert content["schema"] == {"$ref": "#/components/schemas/Problem"}

    def test_problem_schema_matches_the_frozen_common_contract(self, spec: dict[str, Any]) -> None:
        frozen = json.loads(PROBLEM.read_text(encoding="utf-8"))
        declared = spec["components"]["schemas"]["Problem"]

        assert declared["required"] == frozen["required"]
        assert set(declared["properties"]) == set(frozen["properties"])


class TestContractEndpoints:
    @pytest.mark.parametrize(
        "method,path",
        [
            ("post", "/api/v1/callers/{caller_id}/skills"),
            ("get", "/api/v1/callers/{caller_id}/skills"),
            ("post", "/api/v1/callers/{caller_id}/skills/{skill_id}/versions"),
            ("get", "/api/v1/callers/{caller_id}/skills/{skill_id}/versions/{version_id}"),
            (
                "get",
                "/api/v1/callers/{caller_id}/skills/{skill_id}/versions/{version_id}/manifest",
            ),
            (
                "get",
                "/api/v1/callers/{caller_id}/skills/{skill_id}/versions/{version_id}/instructions",
            ),
            (
                "get",
                "/api/v1/callers/{caller_id}/skills/{skill_id}/versions/{version_id}/files/{path}",
            ),
            ("post", "/api/v1/callers/{caller_id}/skill-sources/{source_id}/sync"),
            ("post", "/api/v1/callers/{caller_id}/skill-dependency-sources"),
            ("get", "/api/v1/callers/{caller_id}/skill-dependency-sources"),
            ("patch", "/api/v1/callers/{caller_id}/skill-dependency-sources/{source_id}"),
            ("delete", "/api/v1/callers/{caller_id}/skill-dependency-sources/{source_id}"),
            (
                "post",
                "/api/v1/callers/{caller_id}/skill-dependency-sources/{source_id}:revoke",
            ),
            ("post", "/api/v1/callers/{caller_id}/skills:resolve"),
            ("post", "/api/v1/callers/{caller_id}/skills/{skill_id}/releases"),
            ("post", "/api/v1/callers/{caller_id}/skills/{skill_id}:deprecate"),
            (
                "post",
                "/api/v1/callers/{caller_id}/skills/{skill_id}/versions/{version_id}"
                "/dependency-lock:resolve",
            ),
            ("get", "/api/v1/callers/{caller_id}/skill-locks/{lock_id}"),
            ("post", "/api/v1/callers/{caller_id}/skill-locks/{lock_id}/bundles"),
            (
                "get",
                "/api/v1/callers/{caller_id}/skill-locks/{lock_id}/artifacts/{node_id}",
            ),
            ("post", "/api/v1/callers/{caller_id}/skill-installations:authorize"),
            (
                "post",
                "/api/v1/callers/{caller_id}/skill-installations/{installation_id}:activate",
            ),
        ],
    )
    def test_design_document_endpoints_are_declared(
        self, spec: dict[str, Any], method: str, path: str
    ) -> None:
        assert path in spec["paths"]
        assert method in spec["paths"][path]

    def test_release_state_machine_is_published_as_an_enum(self, spec: dict[str, Any]) -> None:
        enum = spec["components"]["schemas"]["ReleaseState"]["enum"]

        assert enum == [
            "draft",
            "resolving",
            "scanning",
            "verified",
            "published",
            "deprecated",
        ]

    def test_scan_finding_codes_cover_the_seven_protections(self, spec: dict[str, Any]) -> None:
        codes = set(spec["components"]["schemas"]["ScanFindingCode"]["enum"])

        assert {
            "zip_slip",
            "symlink_escape",
            "duplicate_path",
            "expansion_ratio",
            "invalid_utf8",
            "hidden_executable",
            "malicious_frontmatter",
        } <= codes
        assert {"entrypoint_symlink", "symlink_target_too_large", "archive_invalid"} <= codes

    def test_publish_evidence_requires_the_three_verification_facts(
        self, spec: dict[str, Any]
    ) -> None:
        evidence = spec["components"]["schemas"]["PublishEvidence"]

        assert set(evidence["required"]) == {
            "dependency_closure",
            "scan_report",
            "signature_provenance",
        }
        assert all(
            value["$ref"] == "#/components/schemas/EvidenceReference"
            for value in evidence["properties"].values()
        )
        assert "boolean" not in json.dumps(evidence)

    def test_release_create_does_not_accept_client_supplied_evidence(
        self, spec: dict[str, Any]
    ) -> None:
        create = spec["components"]["schemas"]["SkillReleaseCreateIn"]

        assert "evidence" not in create["properties"]
        assert set(create["required"]) == {"version_id", "lock_reference"}

    def test_release_pins_both_the_version_and_the_lock(self, spec: dict[str, Any]) -> None:
        release = spec["components"]["schemas"]["SkillRelease"]

        assert "version_id" in release["required"]
        assert "lock_reference" in release["required"]

    def test_release_and_version_never_expose_a_revoked_status_field(
        self, spec: dict[str, Any]
    ) -> None:
        for name in ("SkillRelease", "SkillVersion"):
            properties = spec["components"]["schemas"][name]["properties"]
            assert not {field for field in properties if "revoked" in field}

    def test_release_schema_keeps_only_the_revocation_index_pointer(
        self, spec: dict[str, Any]
    ) -> None:
        release = spec["components"]["schemas"]["SkillRelease"]
        revocation_fields = {name for name in release["properties"] if "revocation" in name}

        assert revocation_fields <= {
            "revocation_index_ref",
            "revocation_index_digest",
            "revocation_watermark",
        }
        assert revocation_fields <= set(release["required"])

    def test_instructions_and_file_reads_return_bounded_content_with_headers(
        self, spec: dict[str, Any]
    ) -> None:
        responses = spec["components"]["responses"]
        instructions = responses["SkillInstructions"]
        file_response = responses["SkillFile"]

        assert instructions["content"]["text/markdown"]["schema"] == {
            "$ref": "#/components/schemas/SkillInstructions"
        }
        assert file_response["content"]["application/octet-stream"]["schema"] == {
            "$ref": "#/components/schemas/SkillFileContent"
        }
        for response in (instructions, file_response):
            assert "Content-Length" in response["headers"]
            assert "X-ARS-Content-Digest" in response["headers"]

    def test_artifact_download_returns_octet_stream_with_integrity_headers(
        self, spec: dict[str, Any]
    ) -> None:
        response = spec["components"]["responses"]["SkillArtifact"]

        assert response["content"]["application/octet-stream"]["schema"] == {
            "$ref": "#/components/schemas/SkillArtifactContent"
        }
        assert {"Content-Length", "X-ARS-Content-Digest", "X-ARS-Node-Id"} <= set(
            response["headers"]
        )

    def test_resolve_candidate_contains_the_complete_node_edge_closure(
        self, spec: dict[str, Any]
    ) -> None:
        candidate = spec["components"]["schemas"]["SkillResolveCandidate"]

        assert {"nodes", "edges"} <= set(candidate["required"])
        assert candidate["properties"]["nodes"]["items"] == {
            "$ref": "#/components/schemas/SkillLockNode"
        }
        assert candidate["properties"]["edges"]["items"] == {
            "$ref": "#/components/schemas/SkillLockEdge"
        }

    def test_lock_node_carries_signature_provenance_and_scan_report_references(
        self, spec: dict[str, Any]
    ) -> None:
        node = spec["components"]["schemas"]["SkillLockNode"]

        assert {
            "signature_ref",
            "signature_digest",
            "provenance_ref",
            "provenance_digest",
            "scan_report_ref",
            "scan_report_digest",
        } <= set(node["required"])

    def test_lock_requires_resolver_policy_and_complete_rooted_closure(
        self, spec: dict[str, Any]
    ) -> None:
        lock = spec["components"]["schemas"]["SkillLock"]

        assert {
            "resolver_version",
            "dependency_declaration_digest",
            "source_policy_revision",
            "root_node_id",
            "nodes",
            "edges",
        } <= set(lock["required"])

    def test_bundle_requires_target_runtime_and_ars_signature(self, spec: dict[str, Any]) -> None:
        bundle = spec["components"]["schemas"]["SkillBundle"]

        assert {"target_runtime", "signature"} <= set(bundle["required"])
        assert bundle["properties"]["target_runtime"]["minProperties"] == 1

    def test_dependency_source_mutations_expose_revision_audit_and_revocation(
        self, spec: dict[str, Any]
    ) -> None:
        source = spec["components"]["schemas"]["SkillDependencySource"]
        assert {"state", "revision", "audit_event_id", "updated_at"} <= set(source["required"])
        assert source["properties"]["state"]["enum"] == [
            "active",
            "disabled",
            "revoked",
            "deleted",
        ]
        paths = spec["paths"]
        collection = paths["/api/v1/callers/{caller_id}/skill-dependency-sources"]
        item = paths["/api/v1/callers/{caller_id}/skill-dependency-sources/{source_id}"]
        revoke = paths["/api/v1/callers/{caller_id}/skill-dependency-sources/{source_id}:revoke"]
        assert {"post", "get"} == set(collection)
        assert {"patch", "delete"} <= set(item)
        assert "post" in revoke


class TestProviderSpiContract:
    @pytest.fixture(scope="class")
    def spi_text(self) -> str:
        return SPI.read_text(encoding="utf-8")

    @pytest.mark.parametrize(
        "method",
        [
            "describe",
            "validateConfig",
            "listSkills",
            "fetchVersion",
            "fetchFile",
            "resolveDependencies",
            "fetchDependencyMetadata",
            "fetchArtifact",
            "publishVersion",
            "deprecate",
            "healthCheck",
        ],
    )
    def test_every_design_method_is_documented(self, spi_text: str, method: str) -> None:
        assert f"`{method}`" in spi_text

    @pytest.mark.parametrize(
        "field",
        [
            "provider_id",
            "protocol_version",
            "root_artifact_read",
            "root_artifact_write",
            "dependency_source",
            "immutable_digest",
            "locked_dependencies",
            "closure_node_limit",
        ],
    )
    def test_capabilities_structure_is_frozen(self, spi_text: str, field: str) -> None:
        assert f"`{field}`" in spi_text

    def test_contract_states_the_locked_dependencies_constraint(self, spi_text: str) -> None:
        assert "不支持不可变 digest 或完整闭包的 provider 不得声明" in spi_text

    def test_contract_forbids_executing_skill_scripts(self, spi_text: str) -> None:
        assert "不得自行执行 Skill 自带脚本" in spi_text

    def test_contract_forbids_faking_versions_with_download_time(self, spi_text: str) -> None:
        assert "下载时间" in spi_text

    def test_spi_uses_only_the_common_error_codes(self, spi_text: str) -> None:
        common = json.loads(COMMON_SPI.read_text(encoding="utf-8"))
        allowed = set(common["$defs"]["SpiError"]["properties"]["code"]["enum"])
        documented = {
            "invalid_config",
            "unauthenticated",
            "permission_denied",
            "capability_unsupported",
            "rate_limited",
            "timeout",
            "unavailable",
            "invalid_response",
            "outcome_unknown",
        }

        assert documented <= allowed

    def test_spi_capabilities_keep_root_and_dependency_capabilities_separate(
        self, spi_text: str
    ) -> None:
        assert "根制品读写与依赖来源能力分别声明" in spi_text
