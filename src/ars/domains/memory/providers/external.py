"""D05 无外部记忆 provider：遗忘无需外部清理，直接返回 not_required。"""

from __future__ import annotations

from collections.abc import Sequence
from uuid import UUID

from ars.domains.memory.domain.enums import ExternalCleanup
from ars.domains.memory.domain.scope import CallerScope

__all__ = ["NoExternalMemoryProvider"]


class NoExternalMemoryProvider:
    async def forget(
        self, scope: CallerScope, *, space_id: str, item_ids: Sequence[UUID]
    ) -> ExternalCleanup:
        return ExternalCleanup.NOT_REQUIRED
