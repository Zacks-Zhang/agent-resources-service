"""知识库域 scope 常量与服务层授权校验；HTTP 与 provider SPI 路径共用同一规则。"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ars.domains.knowledge.domain.errors import PermissionDenied
from ars.domains.knowledge.domain.scope import AclRef, AclVisibility

if TYPE_CHECKING:
    from ars.domains.knowledge.api.auth import KnowledgePrincipal

KNOWLEDGE_SCOPE = "knowledge:caller"
KNOWLEDGE_ADMIN_SCOPE = "knowledge:admin"


def require_scopes(principal: KnowledgePrincipal, *scopes: str) -> None:
    """缺少任一所需 scope 即拒绝；错误不区分缺少哪一项，避免成为权限探测口。"""

    if any(scope not in principal.scopes for scope in scopes):
        raise PermissionDenied()


def actor_visibility(principal: KnowledgePrincipal) -> AclVisibility:
    """按 id 读取文档/chunk 时的可见性：不附加过滤，仅以已验证 actor 维度做二次校验。"""

    return AclVisibility(
        acl=AclRef.from_actor(principal.actor), user=None, agent=None, session=None
    )
