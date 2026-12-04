"""OpenAPI 契约与 FastAPI 路由的漂移门禁。"""

from __future__ import annotations

from pathlib import Path

import yaml
from fastapi import FastAPI

from ars.domains.mcp.api import router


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
