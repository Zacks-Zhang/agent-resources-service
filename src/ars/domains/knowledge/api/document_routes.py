"""文档、上传会话与版本下载端点（/api/v1，tags=knowledge）。"""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import Response

from ars.domains.knowledge.api.dependencies import (
    Admin,
    DocumentParam,
    IdempotencyKey,
    KbParam,
    Principal,
    Services,
    SessionParam,
    VersionParam,
)
from ars.domains.knowledge.api.http import (
    CursorQuery,
    LimitQuery,
    json_response,
    view_response,
)
from ars.domains.knowledge.api.responses import (
    DocumentListOut,
    DocumentOut,
    DocumentVersionListOut,
    UploadSessionOut,
)
from ars.domains.knowledge.api.schemas import DocumentTextCreateIn, UploadSessionCreateIn
from ars.domains.knowledge.application.documents import DocumentTextCreate
from ars.domains.knowledge.application.uploads import UploadSessionCreate
from ars.domains.knowledge.domain.ports import DEFAULT_PAGE_SIZE

_BASES = "/callers/{caller_id}/knowledge-bases"
_DOCUMENTS = "/callers/{caller_id}/knowledge-documents"


async def create_document_from_text(
    kb_id: KbParam,
    body: DocumentTextCreateIn,
    principal: Principal,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> Response:
    command = DocumentTextCreate(title=body.title, mime_type=body.mime_type, content=body.content)
    return json_response(
        await services.documents.create_from_text(
            principal, kb_id, command, idempotency_key=idempotency_key
        )
    )


async def create_upload_session(
    kb_id: KbParam,
    body: UploadSessionCreateIn,
    principal: Principal,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> Response:
    command = UploadSessionCreate(
        title=body.title,
        mime_type=body.mime_type,
        byte_size=body.byte_size,
        digest=body.digest,
    )
    return json_response(
        await services.uploads.create_session(
            principal, kb_id, command, idempotency_key=idempotency_key
        )
    )


async def complete_upload(
    session_id: SessionParam,
    principal: Principal,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> Response:
    return json_response(
        await services.uploads.complete(principal, session_id, idempotency_key=idempotency_key)
    )


async def list_documents(
    kb_id: KbParam,
    principal: Principal,
    services: Services,
    limit: LimitQuery = DEFAULT_PAGE_SIZE,
    cursor: CursorQuery = None,
) -> Response:
    return view_response(await services.queries.list(principal, kb_id, limit=limit, cursor=cursor))


async def read_document(
    document_id: DocumentParam, principal: Principal, services: Services
) -> Response:
    return view_response(await services.queries.get(principal, document_id))


async def delete_document(
    document_id: DocumentParam,
    principal: Admin,
    services: Services,
    idempotency_key: IdempotencyKey,
) -> Response:
    return json_response(
        await services.documents.delete(principal, document_id, idempotency_key=idempotency_key)
    )


async def list_document_versions(
    document_id: DocumentParam, principal: Principal, services: Services
) -> Response:
    return view_response(await services.queries.versions(principal, document_id))


async def download_document_version(
    document_id: DocumentParam,
    version: VersionParam,
    principal: Principal,
    services: Services,
) -> Response:
    data, mime_type = await services.queries.download(principal, document_id, version)
    return Response(content=data, media_type=mime_type)


def register(router: APIRouter) -> None:
    """把本模块的端点显式注册到共享路由对象（避免多层 include 路由）。"""

    router.add_api_route(
        _BASES + "/{kb_id}/documents:text",
        create_document_from_text,
        methods=["POST"],
        status_code=201,
        response_model=DocumentOut,
        operation_id="create_document_from_text",
    )
    router.add_api_route(
        _BASES + "/{kb_id}/upload-sessions",
        create_upload_session,
        methods=["POST"],
        status_code=201,
        response_model=UploadSessionOut,
        operation_id="create_upload_session",
    )
    router.add_api_route(
        "/callers/{caller_id}/knowledge-upload-sessions/{session_id}:complete",
        complete_upload,
        methods=["POST"],
        status_code=201,
        response_model=DocumentOut,
        operation_id="complete_upload",
    )
    router.add_api_route(
        _BASES + "/{kb_id}/documents",
        list_documents,
        methods=["GET"],
        response_model=DocumentListOut,
        operation_id="list_documents",
    )
    router.add_api_route(
        _DOCUMENTS + "/{document_id}",
        read_document,
        methods=["GET"],
        response_model=DocumentOut,
        operation_id="read_document",
    )
    router.add_api_route(
        _DOCUMENTS + "/{document_id}",
        delete_document,
        methods=["DELETE"],
        response_model=DocumentOut,
        operation_id="delete_document",
    )
    router.add_api_route(
        _DOCUMENTS + "/{document_id}/versions",
        list_document_versions,
        methods=["GET"],
        response_model=DocumentVersionListOut,
        operation_id="list_document_versions",
    )
    router.add_api_route(
        _DOCUMENTS + "/{document_id}/versions/{version}:download",
        download_document_version,
        methods=["GET"],
        response_class=Response,
        operation_id="download_document_version",
    )
