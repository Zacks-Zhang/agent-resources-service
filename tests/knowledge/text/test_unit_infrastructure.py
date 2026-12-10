"""基础设施单元：行值类型守卫、仓储 CAS 失败分支（真实会话）与对象存储的错误映射。"""

from __future__ import annotations

import json
from datetime import timedelta
from http import HTTPStatus
from typing import Any, cast
from uuid import UUID, uuid4

import httpx
import pytest
from knowledge.text.fakes import DIGEST, StubS3, active_document, stored_response, unavailable
from knowledge.text.runtime import KnowledgePostgres, caller_transaction
from knowledge.text.seeds import (
    BaseSeed,
    ChunkSeed,
    seed_chunks,
    seed_document,
    seed_knowledge_base,
)
from knowledge.text.support import CALLER_A, CALLER_B, NOW
from knowledge.text.test_domain_task_units import _task
from sqlalchemy.engine import Result

from ars.domains.knowledge.domain import (
    AclRef,
    AclVisibility,
    Chunk,
    ChunkingConfig,
    CleanupStatus,
    IndexConfig,
    IndexRevision,
    IndexRevisionStatus,
    KnowledgeBase,
    KnowledgeBaseStatus,
    ListRequest,
    MimeKind,
    RetrievalMode,
    RetrievalQuery,
    UploadSession,
    UploadStatus,
    VersionCheck,
)
from ars.domains.knowledge.domain.errors import (
    IndexRevisionNotFound,
    ObjectTooLarge,
    ObjectUnavailable,
    RevisionConflict,
    UploadSessionNotOpen,
    VersionNotFound,
)
from ars.domains.knowledge.domain.ports import StoredObject
from ars.domains.knowledge.infrastructure import (
    PostgresChunkRepository,
    PostgresDocumentRepository,
    PostgresIdempotencyStore,
    PostgresIndexRevisionRepository,
    PostgresKnowledgeBaseRepository,
    PostgresKnowledgeSession,
    PostgresSearchRepository,
    PostgresTaskRepository,
    PostgresUploadSessionRepository,
    S3ObjectStore,
    _rows,
    _session,
)

pytestmark = pytest.mark.asyncio

KB_ID = UUID(int=601)
ABSENT = UUID(int=602)
TOO_LARGE = 2048
SMALL_READ = 1024
EMPTY_DIGEST = "sha256:" + "0" * 64
FORBIDDEN_PRESIGN = 604_801


def test_session_value_guards_fail_closed() -> None:
    with pytest.raises(TypeError, match="must be text"):
        _session.text_value({"name": 1}, "name")
    assert _session.optional_text({"name": None}, "name") is None
    with pytest.raises(TypeError, match="text or null"):
        _session.optional_text({"name": 1}, "name")
    for value in (True, "1"):
        with pytest.raises(TypeError, match="integer"):
            _session.int_value({"count": value}, "count")
    with pytest.raises(TypeError, match="number"):
        _session.float_value({"score": "0.5"}, "score")
    with pytest.raises(TypeError, match="datetime"):
        _session.datetime_value({"at": NOW.isoformat()}, "at")
    assert _session.optional_datetime({"at": None}, "at") is None
    with pytest.raises(TypeError, match="datetime or null"):
        _session.optional_datetime({"at": "now"}, "at")
    with pytest.raises(TypeError, match="UUID"):
        _session.uuid_value({"id": "abc"}, "id")
    with pytest.raises(TypeError, match="array of UUIDs"):
        _session.uuid_tuple_value({"ids": "abc"}, "ids")
    with pytest.raises(TypeError, match="array of UUIDs"):
        _session.uuid_tuple_value({"ids": ["abc"]}, "ids")
    with pytest.raises(TypeError, match="JSON object"):
        _session.json_object_value({"config": "[]"}, "config")
    with pytest.raises(TypeError, match="JSON object"):
        _session.json_object_value({"config": 1}, "config")
    assert _session.json_object_value({"config": json.dumps({"a": 1})}, "config") == {"a": 1}
    with pytest.raises(TypeError, match="cursor result"):
        _session.row_count(cast(Result[Any], object()))


def test_index_config_mapping_guards() -> None:
    with pytest.raises(TypeError, match="chunking must be an object"):
        _rows.index_config_from_mapping({"chunking": "x"})
    for field, value in (("max_chars", True), ("overlap_chars", True)):
        with pytest.raises(TypeError, match=f"chunking.{field} must be an integer"):
            _rows.index_config_from_mapping(
                {"chunking": {"max_chars": 100, "overlap_chars": 0} | {field: value}}
            )
    with pytest.raises(TypeError, match="embedding_model must be text or null"):
        _rows.index_config_from_mapping(
            {"chunking": {"max_chars": 100, "overlap_chars": 0}, "embedding_model": 1}
        )
    with pytest.raises(TypeError, match="parser must be text"):
        _rows.index_config_from_mapping(
            {"chunking": {"max_chars": 100, "overlap_chars": 0}, "parser": 1}
        )
    config = IndexConfig(chunking=ChunkingConfig(max_chars=100, overlap_chars=0)).to_mapping()
    row = {
        "tenant_id": CALLER_A.tenant_id,
        "caller_id": CALLER_A.caller_id,
        "kb_id": KB_ID,
        "index_revision": 1,
        "config": json.dumps(config),
        "config_digest": EMPTY_DIGEST,
        "status": "building",
        "created_at": NOW,
        "published_at": None,
    }
    with pytest.raises(ValueError, match="config_digest does not match"):
        _rows.index_revision_from_row(row)
    fixed = dict(row) | {"config_digest": IndexConfig(ChunkingConfig(100, 0)).config_digest}
    assert _rows.index_revision_from_row(fixed).status is IndexRevisionStatus.BUILDING


async def test_repositories_report_cas_failures_with_a_real_session(
    clean_knowledge: None, knowledge_postgres: KnowledgePostgres
) -> None:
    async with caller_transaction(knowledge_postgres.app_factory, CALLER_A) as session:
        bases = PostgresKnowledgeBaseRepository(session)
        kb = _knowledge_base()
        with pytest.raises(RevisionConflict):
            await bases.update(kb, expected_revision=1)
        await bases.insert(kb)
        with pytest.raises(RevisionConflict):
            await bases.update(kb, expected_revision=7)
        chunks = PostgresChunkRepository(session)
        assert await chunks.insert_many(CALLER_A, ()) == 0
        with pytest.raises(ValueError, match="session caller scope"):
            await chunks.insert_many(CALLER_B, (_chunk(),))
        assert await chunks.get(CALLER_A, ABSENT) is None
        documents = PostgresDocumentRepository(session)
        with pytest.raises(RevisionConflict):
            await documents.update(_document_row(kb.kb_id), expected_revision=9)
        assert await documents.get_version(CALLER_A, ABSENT) is None
        with pytest.raises(VersionNotFound):
            await documents.set_parse_status(CALLER_A, ABSENT, status="parsed")
        idempotency = PostgresIdempotencyStore(session)
        assert (
            await idempotency.get(
                CALLER_A, operation="op", idempotency_key="k", principal_digest=DIGEST
            )
            is None
        )
        await idempotency.put(CALLER_A, stored_response())
        found = await idempotency.get(
            CALLER_A,
            operation="create_document_from_text",
            idempotency_key="key-1",
            principal_digest=DIGEST,
        )
        assert found is not None and found.status_code == HTTPStatus.CREATED
        assert await idempotency.delete_for_documents(CALLER_A, (ABSENT,)) == 0
        revisions = PostgresIndexRevisionRepository(session)
        assert await revisions.get(CALLER_A, KB_ID, 1) is None
        with pytest.raises(IndexRevisionNotFound):
            await revisions.set_status(
                CALLER_A,
                _revision(),
                status=IndexRevisionStatus.PUBLISHED.value,
                published_at=NOW,
            )
        tasks = PostgresTaskRepository(session)
        with pytest.raises(ValueError, match="session scope"):
            await tasks.save(CALLER_B, _task_caller_a(), owner="w")
        uploads = PostgresUploadSessionRepository(session)
        with pytest.raises(ValueError, match="only an open session"):
            await uploads.complete(_upload(UploadStatus.COMPLETED))
        with pytest.raises(UploadSessionNotOpen):
            await uploads.complete(_upload(UploadStatus.OPEN))
        assert await uploads.get(CALLER_A, ABSENT) is None
        search = PostgresSearchRepository(session)
        assert (
            await search.visible_version_ids(CALLER_A, VersionCheck((ABSENT,), _visibility())) == ()
        )
        assert await search.search(CALLER_A, _query()) == ()
        knowledge_session = PostgresKnowledgeSession(session)
        await knowledge_session.put_with_documents(
            CALLER_A, stored_response("op"), document_ids=(ABSENT,)
        )
        assert await idempotency.delete_for_documents(CALLER_A, (ABSENT,)) == 1


def _knowledge_base() -> KnowledgeBase:
    return KnowledgeBase(
        caller=CALLER_A,
        kb_id=KB_ID,
        name="仓储知识库",
        retrieval_mode=RetrievalMode.FULLTEXT,
        default_top_k=10,
        target_index_revision=1,
        published_index_revision=None,
        status=KnowledgeBaseStatus.ACTIVE,
        revision=1,
        cleanup_status=CleanupStatus.NOT_REQUIRED,
        created_at=NOW,
        updated_at=NOW,
    )


def _document_row(kb_id: UUID) -> Any:
    return active_document(kb_id)


def _revision() -> Any:
    return IndexRevision(
        caller=CALLER_A,
        kb_id=KB_ID,
        index_revision=1,
        config=IndexConfig(),
        status=IndexRevisionStatus.BUILDING,
        created_at=NOW,
    )


def _task_caller_a() -> Any:
    return _task()


def _upload(status: UploadStatus) -> UploadSession:
    return UploadSession(
        caller=CALLER_A,
        kb_id=KB_ID,
        document_id=UUID(int=603),
        version_id=UUID(int=604),
        upload_session_id=ABSENT,
        title="上传",
        mime_type=MimeKind.TEXT_PLAIN,
        declared_byte_size=3,
        declared_digest=DIGEST,
        object_key="knowledge/t/c/k/d/v/abc",
        status=status,
        expires_at=NOW + timedelta(minutes=15),
        created_at=NOW,
    )


def _visibility() -> AclVisibility:
    return AclVisibility.narrow(AclRef(), user=None, agent=None, session=None)


def _query() -> RetrievalQuery:
    return RetrievalQuery(
        kb_id=KB_ID,
        index_revision=1,
        acl=_visibility(),
        query="needle",
        top_k=5,
        score_threshold=0.0,
        retrieval_mode=RetrievalMode.FULLTEXT,
        statement_timeout_ms=1000,
    )


async def test_seed_helpers_keep_repositories_consistent(
    clean_knowledge: None, knowledge_postgres: KnowledgePostgres
) -> None:
    kb_id = await seed_knowledge_base(knowledge_postgres, CALLER_A, BaseSeed(name="种子库"))
    seeded = await seed_document(knowledge_postgres, CALLER_A, kb_id)
    ids = await seed_chunks(knowledge_postgres, CALLER_A, seeded, [ChunkSeed("needle seed")])
    assert len(ids) == 1 and seeded.kb_id == kb_id
    async with caller_transaction(knowledge_postgres.app_factory, CALLER_A) as session:
        chunk = await PostgresChunkRepository(session).get(CALLER_A, ids[0])
        document = await PostgresDocumentRepository(session).list(
            CALLER_A, _list_request(kb_id, UUID(int=0))
        )
    assert chunk is not None and chunk.content == "needle seed"
    assert [item.document_id for item in document] == [seeded.document_id]


def _list_request(kb_id: UUID, after: UUID) -> Any:
    return ListRequest(kb_id=kb_id, limit=10, after=after)


def _chunk() -> Chunk:
    return Chunk(
        caller=CALLER_A,
        kb_id=KB_ID,
        document_id=UUID(int=603),
        version_id=UUID(int=604),
        index_revision=1,
        chunk_id=ABSENT,
        ordinal=0,
        content="foreign chunk",
        structure_path="",
        start_offset=0,
        end_offset=1,
        token_count=1,
        chunk_digest=DIGEST,
        created_at=NOW,
    )


def test_object_store_validates_configuration_and_keys() -> None:
    with pytest.raises(ValueError, match="absolute http"):
        S3ObjectStore("relative", "bucket", "key", "secret")
    with pytest.raises(ValueError, match="must be non-empty"):
        S3ObjectStore("http://127.0.0.1:1", "", "key", "secret")
    store = S3ObjectStore("http://127.0.0.1:1", "bucket", "key", "secret")
    with pytest.raises(ValueError, match="non-empty media type"):
        store.presign_put(key="k", content_type="", expires_in=60)
    for expires in (0, FORBIDDEN_PRESIGN, True):
        with pytest.raises(ValueError, match="expires_in"):
            store.presign_put(key="k", content_type="text/plain", expires_in=expires)
    with pytest.raises(ValueError, match="safe non-empty path segments"):
        store.presign_put(key="../escape", content_type="text/plain", expires_in=60)
    with pytest.raises(ValueError, match="safe non-empty path segments"):
        store._path("a//b")
    url = store.presign_put(key="knowledge/t/c/k/d/v/abc", content_type="text/plain", expires_in=60)
    assert url.startswith("http://127.0.0.1:1/bucket/knowledge/") and "X-Amz-Expires=60" in url


async def test_object_store_maps_transport_failures(knowledge_postgres: KnowledgePostgres) -> None:
    with pytest.raises(ValueError, match="non-empty media type"):
        await S3ObjectStore("http://127.0.0.1:1", "bucket", "key", "secret").put(
            key="k", content=b"x", content_type=""
        )
    unreachable = S3ObjectStore("http://127.0.0.1:1", "bucket", "key", "secret")
    with pytest.raises(ObjectUnavailable, match="ConnectError|Connect|failed"):
        await unreachable.put(key="k", content=b"x", content_type="text/plain")
    with pytest.raises(ObjectUnavailable):
        await unreachable.get(key="k", max_bytes=10)
    with pytest.raises(ValueError, match="positive integer"):
        await unreachable.get(key="k", max_bytes=0)
    real = S3ObjectStore(
        knowledge_postgres.s3_endpoint,
        knowledge_postgres.bucket,
        "ars_minio",
        "local-only-password",
    )
    key = f"knowledge/too-large/{uuid4().hex}"
    await real.put(key=key, content=b"x" * TOO_LARGE, content_type="text/plain")
    with pytest.raises(ObjectTooLarge):
        await real.get(key=key, max_bytes=SMALL_READ)
    stored: StoredObject = await real.get(key=key, max_bytes=TOO_LARGE)
    assert len(stored.data) == TOO_LARGE
    assert await real.delete(key=key) == "deleted"


async def test_object_store_maps_http_statuses() -> None:
    def response(status: int) -> httpx.Response:
        return httpx.Response(status, request=httpx.Request("GET", "http://stub"))

    missing = StubS3([response(404)])
    assert await missing.delete(key="k") == "not_found"
    broken = StubS3([response(500)])
    with pytest.raises(ObjectUnavailable, match="HTTP 500"):
        await broken.put(key="k", content=b"x", content_type="text/plain")
    broken_again = StubS3([response(403)])
    with pytest.raises(ObjectUnavailable, match="HTTP 403"):
        await broken_again.delete(key="k")
    assert unavailable().code == "object_unavailable"
