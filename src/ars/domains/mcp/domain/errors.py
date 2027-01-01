"""MCP 控制面稳定错误分类。"""

from __future__ import annotations


class McpControlPlaneError(Exception):
    """控制面失败基类：code 与 HTTP 语义稳定，供 API 层直接映射。"""

    code = "mcp_control_plane_error"
    status_code = 500
    message = "mcp control plane error"

    def __init__(self, message: str | None = None) -> None:
        super().__init__(message or self.message)

    @property
    def detail(self) -> str:
        return str(self.args[0]) if self.args else self.message

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.code!r})"


class ExpectedBaseMismatch(McpControlPlaneError):
    code = "expected_base_mismatch"
    status_code = 409
    message = "expected capability view base does not match the current head"


class CapabilityViewChanged(McpControlPlaneError):
    code = "capability_view_changed"
    status_code = 409
    message = "capability view changed; restart from the first page"


class AliasConflict(McpControlPlaneError):
    code = "alias_conflict"
    status_code = 422
    message = "public alias conflicts with another mapping in the snapshot"


class SourceLocatorDuplicate(McpControlPlaneError):
    code = "source_locator_duplicate"
    status_code = 422
    message = "duplicate original locator within the same binding and capability kind"


class OverlayIncomplete(McpControlPlaneError):
    code = "overlay_incomplete"
    status_code = 422
    message = "overlay does not contain exactly one row per snapshot mapping"


class SigningKeyUnusable(McpControlPlaneError):
    code = "signing_key_unusable"
    status_code = 409
    message = "signing key cannot sign or verify this capability view"


class SigningKeyTransitionInvalid(McpControlPlaneError):
    code = "signing_key_transition_invalid"
    status_code = 409
    message = "signing key transition violates the versioned trust state machine"


class DiscoveryLimitExceeded(McpControlPlaneError):
    code = "discovery_limit_exceeded"
    status_code = 422
    message = "discovery exceeded the configured entry or page limit"


class CallerScopeMismatch(McpControlPlaneError):
    code = "caller_scope_mismatch"
    status_code = 404
    message = "caller scope does not match the requested resource"


class AvailabilityNotAccepted(McpControlPlaneError):
    code = "availability_not_accepted"
    status_code = 400
    message = "availability conclusions are computed by the control plane and cannot be supplied"


class KeyEventGap(McpControlPlaneError):
    code = "key_event_gap"
    status_code = 409
    message = "signing key events are not a continuous revision sequence"


class MappingNotFound(McpControlPlaneError):
    code = "mapping_not_found"
    status_code = 404
    message = "capability mapping is not part of the snapshot"


class RefreshDependencyUnavailable(McpControlPlaneError):
    code = "refresh_dependency_unavailable"
    status_code = 503
    message = "refresh requires configured discovery, control facts and signing key providers"
