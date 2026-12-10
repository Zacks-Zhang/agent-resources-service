"""独立 runtime 进程：reader 在同一进程内先后检索两次并报告命中数；deleter 在另一进程删除文档。

两个进程各自装配服务容器（独立事件循环、独立连接池），共享同一 PostgreSQL 与 MinIO。
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from typing import Any
from uuid import UUID

from knowledge.text.harness import HarnessOptions, object_store_from, services_from_factory
from knowledge.text.principals import caller_only_principal
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.domains.knowledge.application.documents import DocumentTextCreate
from ars.domains.knowledge.application.kb_commands import KnowledgeBaseCreate, RetrievalSettings
from ars.domains.knowledge.application.retrieval import RetrievalRequest
from ars.domains.knowledge.domain import IndexConfig, MimeKind, RetrievalMode

NEEDLE = "多进程可见性"
CONTENT = f"{NEEDLE} ：进程 2 删除后，进程 1 的新检索必须为空。"


def _report(phase: str, **fields: Any) -> None:
    print(json.dumps({"phase": phase, **fields}, ensure_ascii=False), flush=True)


async def _services(args: argparse.Namespace) -> Any:
    engine = create_async_engine(args.database_url, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    objects = object_store_from(args.s3_endpoint, args.bucket)
    return services_from_factory(factory, objects, HarnessOptions()), engine


def _request(kb_id: str) -> RetrievalRequest:
    return RetrievalRequest(
        kb_ids=(UUID(kb_id),),
        query=NEEDLE,
        user=None,
        agent=None,
        session=None,
        top_k=10,
        retrieval_mode=RetrievalMode.FULLTEXT.value,
        score_threshold=0.0,
        index_revision=None,
        rerank=False,
    )


async def _search(services: Any, principal: Any, kb_id: str) -> int:
    page = await services.retrieval.query(principal, _request(kb_id))
    return sum(len(group["hits"]) for group in page["groups"])


async def _reader(args: argparse.Namespace) -> None:
    services, engine = await _services(args)
    principal = await caller_only_principal()
    try:
        kb = (
            await services.bases.create(
                principal,
                KnowledgeBaseCreate(
                    name="多进程知识库",
                    retrieval=RetrievalSettings(RetrievalMode.FULLTEXT, 10),
                    index_config=IndexConfig(),
                ),
                idempotency_key="kb-multinode",
            )
        ).body
        document = (
            await services.documents.create_from_text(
                principal,
                UUID(str(kb["kb_id"])),
                DocumentTextCreate(
                    title="多进程文档", mime_type=MimeKind.TEXT_PLAIN, content=CONTENT
                ),
                idempotency_key="doc-multinode",
            )
        ).body
        task = await services.documents.ingest(
            principal, UUID(str(document["document_id"])), idempotency_key="ingest-multinode"
        )
        done = await services.worker.run_once(principal.caller, task.task_id, owner="reader")
        assert done is not None and done.status.value == "succeeded"
        _report("warm", hits=await _search(services, principal, kb["kb_id"]))
        await asyncio.get_running_loop().run_in_executor(None, sys.stdin.readline)
        _report("after", hits=await _search(services, principal, kb["kb_id"]))
    finally:
        await engine.dispose()


async def _deleter(args: argparse.Namespace) -> None:
    services, engine = await _services(args)
    principal = await caller_only_principal()
    try:
        result = await services.documents.delete(
            principal, UUID(args.document_id), idempotency_key="delete-multinode"
        )
        _report(
            "deleted", status=result.body["status"], cleanup_status=result.body["cleanup_status"]
        )
    finally:
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["reader", "deleter"], required=True)
    parser.add_argument("--database-url", required=True)
    parser.add_argument("--s3-endpoint", required=True)
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--document-id")
    args = parser.parse_args()
    asyncio.run(_reader(args) if args.mode == "reader" else _deleter(args))


if __name__ == "__main__":
    main()
