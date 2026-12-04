"""应用层稳定错误：候选无效与视图不可用。"""

from __future__ import annotations

from ars.domains.mcp.domain.errors import McpControlPlaneError


class CandidateInvalid(McpControlPlaneError):
    code = "candidate_invalid"
    status_code = 422
    message = "capability snapshot candidate is invalid"


class CapabilityViewUnavailable(McpControlPlaneError):
    code = "capability_view_unavailable"
    status_code = 404
    message = "capability view is not published for this caller scope"
