"""CallerScope：MCP 控制面所有读取与写入的租户/调用方/工作区边界。"""

from __future__ import annotations

from dataclasses import dataclass

from ._validation import ensure_identifier


@dataclass(frozen=True, slots=True)
class CallerScope:
    tenant_id: str
    caller_id: str
    workspace_id: str

    def __post_init__(self) -> None:
        ensure_identifier(self.tenant_id, "tenant_id")
        ensure_identifier(self.caller_id, "caller_id")
        ensure_identifier(self.workspace_id, "workspace_id")

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.tenant_id, self.caller_id, self.workspace_id)
