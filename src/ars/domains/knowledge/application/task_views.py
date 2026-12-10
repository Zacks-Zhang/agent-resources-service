"""任务视图与 RFC 9457 problem 正文；必须通过 contracts/common/task.schema.json。"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import cast

from ars.domains.knowledge.application.views import timestamp
from ars.domains.knowledge.domain.errors import KnowledgeError
from ars.domains.knowledge.domain.tasks import KnowledgeTask

__all__ = ["TASK_EXTENSION", "problem_body", "task_error_view", "task_view"]

TASK_EXTENSION = "com.omniagent.ars/knowledge"
_VALIDATION_STATUS = 422
_MAX_DETAILS = 32
_DETAIL_LIMIT = 2048
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_ERROR_STATUS = {
    "document_encoding_unsupported": 422,
    "document_unparseable": 422,
    "document_not_active": 409,
    "document_not_found": 404,
    "index_revision_not_found": 404,
    "object_unavailable": 503,
    "object_cleanup_failed": 503,
}
_RETRYABLE_ERRORS = frozenset({"object_unavailable", "object_cleanup_failed"})


def task_view(task: KnowledgeTask) -> dict[str, object]:
    """TaskView：可选成员仅在有意时出现，保证通过 contracts/common/task.schema.json。"""

    body: dict[str, object] = {
        "task_id": str(task.task_id),
        "tenant_id": task.caller.tenant_id,
        "caller_id": task.caller.caller_id,
        "domain": "knowledge",
        "operation": task.kind.value,
        "status": task.status.value,
        "request_hash": task.request_hash,
        "task_owner_identity_digest": task.owner_digest,
        "authz_context_hash": task.authz_context_hash,
        "attempt": task.attempt,
        "created_at": timestamp(task.created_at),
        "updated_at": timestamp(task.updated_at),
        "deadline_at": timestamp(task.deadline_at),
        "progress": {"percent_basis_points": task.basis_points},
        "extensions": {
            TASK_EXTENSION: {
                "kb_id": str(task.kb_id),
                "kind": task.kind.value,
                "document_ids": [str(document_id) for document_id in task.document_ids],
                "index_revision": task.index_revision,
                "stages": [stage.to_mapping() for stage in task.stages],
                "failed_documents": [entry.to_mapping() for entry in task.failed_documents],
            }
        },
    }
    if task.started_at is not None:
        body["started_at"] = timestamp(task.started_at)
    if task.finished_at is not None:
        body["finished_at"] = timestamp(task.finished_at)
    if task.lease_owner is not None:
        body["lease"] = _lease_view(task)
    if task.result_ref is not None:
        body["result_ref"] = task.result_ref
    if task.error_code is not None:
        body["error"] = task_error_view(task)
    return body


def _lease_view(task: KnowledgeTask) -> dict[str, object]:
    """仅 running 任务调用；KnowledgeTask 不变量保证 lease_owner 与三项时间同时存在。"""

    return {
        "lease_owner": cast(str, task.lease_owner),
        "lease_epoch": task.lease_epoch,
        "fencing_epoch": task.fencing_epoch,
        "acquired_at": timestamp(cast(datetime, task.acquired_at)),
        "lease_expires_at": timestamp(cast(datetime, task.lease_expires_at)),
        "heartbeat_at": timestamp(cast(datetime, task.heartbeat_at)),
    }


def task_error_view(task: KnowledgeTask) -> dict[str, object]:
    """失败任务内嵌的 ProblemDetails；code 即 error_code，不含异常文本。"""

    code = task.error_code or "task_failed"
    return {
        "type": f"urn:ars:problem:{code}",
        "title": "knowledge task failed",
        "status": _ERROR_STATUS.get(code, 500),
        "detail": f"knowledge task failed with code {code}",
        "code": code,
        "request_id": str(task.task_id),
        "retryable": code in _RETRYABLE_ERRORS,
    }


def problem_body(
    error: KnowledgeError,
    *,
    request_id: str,
    details: Sequence[Mapping[str, object]] = (),
) -> dict[str, object]:
    """RFC 9457 正文，形状由 contracts/common/problem-details.schema.json 冻结。

    领域错误的 details（如 current_revision、mismatch fields）放入反向域名扩展键；请求体
    字段错误通过标准 details[] 输出，且绝不包含输入值。
    """

    body: dict[str, object] = {
        "type": f"urn:ars:problem:{error.code}",
        "title": _CAMEL.sub(" ", type(error).__name__).lower(),
        "status": error.status_code,
        "detail": (error.detail or error.message)[:_DETAIL_LIMIT],
        "code": error.code,
        "request_id": request_id,
        "retryable": error.retryable,
    }
    if error.status_code == _VALIDATION_STATUS and details:
        body["details"] = [dict(detail) for detail in details[:_MAX_DETAILS]]
    if error.details:
        body["extensions"] = {TASK_EXTENSION: dict(error.details)}
    return body
