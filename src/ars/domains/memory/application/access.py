"""记忆域 scope 常量与服务层授权校验；HTTP 与 provider SPI 路径共用同一规则。"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ars.domains.memory.domain.errors import PermissionDenied

if TYPE_CHECKING:
    from ars.domains.memory.api.auth import MemoryPrincipal

MEMORY_SCOPE = "memory:caller"
MEMORY_ADMIN_SCOPE = "memory:admin"


def require_scopes(principal: MemoryPrincipal, *scopes: str) -> None:
    """缺少任一所需 scope 即拒绝；错误不区分缺少哪一项，避免成为权限探测口。"""

    if any(scope not in principal.scopes for scope in scopes):
        raise PermissionDenied()
