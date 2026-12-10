"""知识库域的 PostgreSQL 实现（RLS 事务、仓储、outbox、幂等存储、全文检索）与 S3 对象存储。"""

from ._session import caller_transaction
from .bases import PostgresKnowledgeBaseRepository
from .chunks import PostgresChunkRepository
from .documents import PostgresDocumentRepository
from .events import PostgresEventOutbox
from .idempotency import PostgresIdempotencyStore
from .index_revisions import PostgresIndexRevisionRepository
from .objects import S3ObjectStore
from .records import PostgresRetrievalRecordRepository
from .search import PostgresSearchRepository
from .tasks import PostgresTaskRepository
from .unit_of_work import PostgresKnowledgeSession, PostgresKnowledgeUnitOfWork
from .uploads import PostgresUploadSessionRepository

__all__ = [
    "PostgresChunkRepository",
    "PostgresDocumentRepository",
    "PostgresEventOutbox",
    "PostgresIdempotencyStore",
    "PostgresIndexRevisionRepository",
    "PostgresKnowledgeBaseRepository",
    "PostgresKnowledgeSession",
    "PostgresKnowledgeUnitOfWork",
    "PostgresRetrievalRecordRepository",
    "PostgresSearchRepository",
    "PostgresTaskRepository",
    "PostgresUploadSessionRepository",
    "S3ObjectStore",
    "caller_transaction",
]
