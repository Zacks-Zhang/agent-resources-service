"""进程内有界 LRU 搜索缓存；键由应用层按 authz 上下文、完整 scope、space revision 与 query 计算。"""

from __future__ import annotations

from collections import OrderedDict

from ars.domains.memory.domain.models import SearchPage
from ars.domains.memory.domain.scope import CallerScope


class InMemorySearchCache:
    def __init__(self, *, max_entries: int = 1024) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer")
        self._max_entries = max_entries
        self._entries: OrderedDict[str, tuple[SearchPage, CallerScope | None]] = OrderedDict()

    def get(self, key: str) -> SearchPage | None:
        entry = self._entries.get(key)
        if entry is None:
            return None
        self._entries.move_to_end(key)
        return entry[0]

    def put(self, key: str, page: SearchPage) -> None:
        caller = page.items[0].caller if page.items else None
        self._entries[key] = (page, caller)
        self._entries.move_to_end(key)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def invalidate_space(self, scope: CallerScope, space_id: str) -> int:
        """清除该 caller 在该 space 的条目并返回数量；空页无 caller 证据，按 space_id 一并清除。"""

        keys = [
            key
            for key, (page, caller) in self._entries.items()
            if page.space_id == space_id and (caller is None or caller == scope)
        ]
        for key in keys:
            del self._entries[key]
        return len(keys)

    def __len__(self) -> int:
        return len(self._entries)
