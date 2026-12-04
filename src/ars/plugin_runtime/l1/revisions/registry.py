from __future__ import annotations

import asyncio

from .models import HeadDescriptor


class InMemoryAtomicHeadRegistry:
    """CAS contract fixture for one or more runtimes in a process."""

    def __init__(self) -> None:
        self._heads: dict[str, HeadDescriptor] = {}
        self._lock = asyncio.Lock()

    async def head(self, plugin_id: str) -> HeadDescriptor | None:
        async with self._lock:
            return self._heads.get(plugin_id)

    async def compare_and_swap(
        self,
        plugin_id: str,
        expected_revision: int | None,
        next_head: HeadDescriptor,
    ) -> bool:
        async with self._lock:
            current = self._heads.get(plugin_id)
            current_revision = None if current is None else current.revision_id
            if current_revision != expected_revision:
                return False
            if current is not None and next_head.revision_id <= current.revision_id:
                return False
            self._heads[plugin_id] = next_head
            return True
