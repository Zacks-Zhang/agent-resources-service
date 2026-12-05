"""独立 runtime 进程：reader 在同一进程内先后搜索两次并报告缓存命中；forgetter 执行 forget。"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from typing import Any

from memory.manual.support import build_stack_from_factory, caller_only_principal
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.domains.memory.application.item_commands import ItemCreate
from ars.domains.memory.application.search import SearchRequest
from ars.domains.memory.domain import ItemKind

SPACE = "space-1"
ITEMS = 2
TOP_K = 10


async def _seed(stack: Any, principal: Any) -> None:
    await stack.services.spaces.create(
        principal, space_id=SPACE, retention_days=None, idempotency_key="space-1"
    )
    for index in range(ITEMS):
        await stack.services.items.create(
            principal,
            ItemCreate(
                space_id=SPACE,
                kind=ItemKind.SEMANTIC,
                content=f"多进程可检索记忆 {index}",
                valid_from=stack.clock.now(),
                valid_until=None,
                importance=10,
            ),
            idempotency_key=f"item-{index}",
        )


def _request() -> SearchRequest:
    return SearchRequest(
        space_id=SPACE,
        as_of=None,
        valid_only=False,
        top_k=TOP_K,
        query=None,
        kind=None,
        user=None,
        agent=None,
        session=None,
    )


async def _search(stack: Any, principal: Any) -> Any:
    return await stack.services.search.search(principal, _request())


def _report(phase: str, stack: Any, page: dict[str, Any]) -> None:
    print(
        json.dumps(
            {
                "phase": phase,
                "items": len(page["items"]),
                "puts": stack.cache.puts,
                "hits": stack.cache.hits,
                "invalidations": len(stack.cache.invalidations),
            }
        ),
        flush=True,
    )


async def _stack(database_url: str) -> Any:
    engine = create_async_engine(database_url, poolclass=NullPool)
    return build_stack_from_factory(async_sessionmaker(engine, expire_on_commit=False)), engine


async def _reader(args: argparse.Namespace) -> None:
    stack, engine = await _stack(args.database_url)
    principal = await caller_only_principal()
    try:
        await _seed(stack, principal)
        _report("warm", stack, await _search(stack, principal))
        await asyncio.get_running_loop().run_in_executor(None, sys.stdin.readline)
        _report("after", stack, await _search(stack, principal))
    finally:
        await engine.dispose()


async def _forgetter(args: argparse.Namespace) -> None:
    stack, engine = await _stack(args.database_url)
    principal = await caller_only_principal()
    try:
        accepted = await stack.services.consolidation.forget(
            principal, space_id=SPACE, reason="multinode", idempotency_key="forget-1"
        )
        done = await stack.services.consolidation.run_once(
            principal.caller, accepted.task.task_id, owner="forgetter-process"
        )
        assert done is not None
        print(
            json.dumps(
                {
                    "phase": "forgotten",
                    "task_id": str(accepted.task.task_id),
                    "status": done.status.value,
                    "invalidations": len(stack.cache.invalidations),
                }
            ),
            flush=True,
        )
    finally:
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["reader", "forgetter"], required=True)
    parser.add_argument("--database-url", required=True)
    args = parser.parse_args()
    coroutine = _reader(args) if args.mode == "reader" else _forgetter(args)
    asyncio.run(coroutine)


if __name__ == "__main__":
    main()
