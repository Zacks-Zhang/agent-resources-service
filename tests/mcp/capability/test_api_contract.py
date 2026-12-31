"""OpenAPI 契约与 FastAPI 路由的漂移门禁。"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from fastapi import FastAPI
from pydantic import ValidationError

from ars.domains.mcp.api import router
from ars.domains.mcp.api.schemas import RefreshAcceptedOut


def test_openapi_paths_match_router() -> None:
    spec = yaml.safe_load(Path("contracts/openapi/mcp.yaml").read_text(encoding="utf-8"))
    app = FastAPI()
    app.include_router(router)
    assert set(spec["paths"]) == set(app.openapi()["paths"])


def test_openapi_declares_problem_and_caller_scope_security() -> None:
    spec = yaml.safe_load(Path("contracts/openapi/mcp.yaml").read_text(encoding="utf-8"))
    assert spec["components"]["securitySchemes"]["callerScope"]["name"] == ("X-ARS-Caller-Scope")
    problem = spec["components"]["schemas"]["Problem"]
    assert set(problem["required"]) == {"error"}


def test_openapi_refresh_contract_matches_runtime_status_set() -> None:
    spec = yaml.safe_load(Path("contracts/openapi/mcp.yaml").read_text(encoding="utf-8"))
    schemas = spec["components"]["schemas"]
    accepted = schemas["RefreshAccepted"]
    task = schemas["RefreshTask"]
    request = schemas["RefreshRequest"]
    statuses = {"queued", "running", "succeeded", "failed"}
    assert set(accepted["properties"]["status"]["enum"]) == statuses
    assert set(task["properties"]["status"]["enum"]) == statuses
    assert set(accepted["properties"]) == {"task_id", "status"}
    assert set(accepted["required"]) == {"task_id", "status"}
    assert accepted["description"].strip()
    assert request["additionalProperties"] is False
    assert "只接受 expected_base" in request["description"]
    assert "额外" in request["description"]
    assert "额外" in spec["components"]["responses"]["BadRequest"]["description"]
    for status in statuses:
        accepted_model = RefreshAcceptedOut.model_validate({"task_id": "task-1", "status": status})
        assert accepted_model.status == status
    with pytest.raises(ValidationError):
        RefreshAcceptedOut.model_validate({"task_id": "task-1", "status": "bogus"})
