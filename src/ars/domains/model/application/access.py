"""应用层授权：所需 scope 缺一即拒绝，错误不区分缺少哪一项。"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ars.domains.model.domain.errors import PermissionDenied

if TYPE_CHECKING:
    from ars.domains.model.api.auth import ModelPrincipal


def require_scopes(principal: ModelPrincipal, *scopes: str) -> None:
    if any(scope not in principal.scopes for scope in scopes):
        raise PermissionDenied()
