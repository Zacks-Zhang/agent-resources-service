"""独立 runtime 进程：对同一 workspace 执行一次 CAS 刷新并打印结果。"""

from __future__ import annotations

import argparse
import asyncio
import json
from collections.abc import Mapping

from mcp.capability.bdd_support import make_stack
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.domains.mcp.application.ports import ExpectedBase
from ars.domains.mcp.domain.catalog import (
    CapabilityKind,
    DiscoveredCapability,
    SourceType,
)
from ars.domains.mcp.domain.errors import ExpectedBaseMismatch
from ars.domains.mcp.domain.scope import CallerScope


def _discovered() -> DiscoveredCapability:
    return DiscoveredCapability(
        binding_id="binding-1",
        binding_revision="1",
        source_type=SourceType.UPSTREAM_SERVER,
        capability_kind=CapabilityKind.TOOL,
        original_locator="tool://alpha",
        descriptor={"name": "tool://alpha"},
    )


async def _run(args: argparse.Namespace) -> None:
    engine = create_async_engine(args.database_url, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    scope = CallerScope(args.tenant_id, args.caller_id, args.workspace_id)
    stack = make_stack(scope, factory)
    stack.discovery.items = (_discovered(),)
    private: Mapping[str, object] = json.loads(args.private_jwk)
    stack.private_keys.entries[(args.key_id, 1)] = private
    expected = ExpectedBase(args.head_epoch, args.snapshot_revision, args.overlay_revision)
    try:
        outcome = await stack.refresh(expected=expected, actor=args.actor)
        print(json.dumps({"status": outcome.status, "head_epoch": outcome.head.head_epoch}))
    except ExpectedBaseMismatch:
        print(json.dumps({"status": "expected_base_mismatch"}))
    finally:
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--database-url", required=True)
    parser.add_argument("--tenant-id", required=True)
    parser.add_argument("--caller-id", required=True)
    parser.add_argument("--workspace-id", required=True)
    parser.add_argument("--key-id", required=True)
    parser.add_argument("--private-jwk", required=True)
    parser.add_argument("--head-epoch", type=int, required=True)
    parser.add_argument("--snapshot-revision", type=int, required=True)
    parser.add_argument("--overlay-revision", type=int, required=True)
    parser.add_argument("--actor", required=True)
    asyncio.run(_run(parser.parse_args()))


if __name__ == "__main__":
    main()
