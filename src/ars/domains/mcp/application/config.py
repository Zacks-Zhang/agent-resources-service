"""workspace 视图配置端口：暴露与别名配置 revision。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from ars.domains.mcp.domain._validation import ensure_positive
from ars.domains.mcp.domain.scope import CallerScope


@dataclass(frozen=True, slots=True)
class ViewConfig:
    exposure_config_revision: int
    alias_config_revision: int

    def __post_init__(self) -> None:
        ensure_positive(self.exposure_config_revision, "exposure_config_revision", allow_zero=True)
        ensure_positive(self.alias_config_revision, "alias_config_revision", allow_zero=True)


@runtime_checkable
class ViewConfigPort(Protocol):
    async def current_config(self, scope: CallerScope) -> ViewConfig: ...
