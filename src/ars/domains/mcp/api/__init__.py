"""MCP 能力视图管理/诊断 API。"""

from ars.domains.mcp.api.container import ControlPlaneDependencies
from ars.domains.mcp.api.router import router
from ars.domains.mcp.api.services import build_services

__all__ = ["ControlPlaneDependencies", "build_services", "router"]
