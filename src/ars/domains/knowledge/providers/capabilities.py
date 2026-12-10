"""builtin-knowledge 的冻结能力声明与上限常量（KnowledgeProviderSPI v1）。"""

from __future__ import annotations

from dataclasses import dataclass

from ars.domains.knowledge.domain.enums import MimeKind, RetrievalMode
from ars.domains.knowledge.domain.models import (
    MAX_CHUNK_CHARS,
    MAX_TOP_K,
    MIN_CHUNK_CHARS,
    PROVIDER_ID,
    PROVIDER_REVISION,
)

__all__ = [
    "CAPABILITIES",
    "MAX_DOCUMENT_CHARS",
    "MAX_UPLOAD_BYTES",
    "PROTOCOL_VERSION",
    "ProviderCapabilities",
]

PROTOCOL_VERSION = "1.0.0"
MAX_UPLOAD_BYTES = 8_388_608
MAX_DOCUMENT_CHARS = 1_048_576


@dataclass(frozen=True, slots=True)
class ProviderCapabilities:
    """provider 能力的完整冻结结构；宿主不得推断任何未声明的能力。"""

    provider_id: str
    provider_revision: str
    protocol_version: str
    retrieval_modes: tuple[str, ...]
    supported_mime_types: tuple[str, ...]
    manual_chunk_management: bool
    rerank: bool
    vector_search: bool
    max_top_k: int
    max_upload_bytes: int
    max_document_chars: int
    min_max_chars: int
    max_max_chars: int


CAPABILITIES = ProviderCapabilities(
    provider_id=PROVIDER_ID,
    provider_revision=PROVIDER_REVISION,
    protocol_version=PROTOCOL_VERSION,
    retrieval_modes=(RetrievalMode.FULLTEXT.value,),
    supported_mime_types=(MimeKind.TEXT_PLAIN.value, MimeKind.TEXT_MARKDOWN.value),
    manual_chunk_management=False,
    rerank=False,
    vector_search=False,
    max_top_k=MAX_TOP_K,
    max_upload_bytes=MAX_UPLOAD_BYTES,
    max_document_chars=MAX_DOCUMENT_CHARS,
    min_max_chars=MIN_CHUNK_CHARS,
    max_max_chars=MAX_CHUNK_CHARS,
)
