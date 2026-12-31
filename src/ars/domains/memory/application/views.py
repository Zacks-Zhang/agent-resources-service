"""领域对象到线上 JSON 视图（规格 §8）；时间统一 RFC3339 UTC，UUID 为字符串。"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from ars.domains.memory.domain.enums import ExternalCleanup, TaskKind
from ars.domains.memory.domain.errors import MemoryError
from ars.domains.memory.domain.models import (
    Episode,
    MemoryItem,
    MemoryRevision,
    MemorySpace,
    Provenance,
)
from ars.domains.memory.domain.scope import MemoryScopeRef
from ars.domains.memory.domain.tasks import MemoryTask

TASK_EXTENSION = "com.omniagent.ars/memory"
_ERROR_STATUS = {"export_limit_exceeded": 422}
_VALIDATION_STATUS = 422
_MAX_DETAILS = 32
_DETAIL_LIMIT = 2048
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SEARCH_HIDDEN = frozenset({"provenance", "tombstoned_at", "created_at"})


def timestamp(value: datetime) -> str:
    """RFC3339 UTC；保留微秒，便于 observed time 与业务时间分别核对。"""

    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def scope_view(ref: MemoryScopeRef) -> dict[str, object]:
    return dict(ref.to_mapping())


def space_view(space: MemorySpace) -> dict[str, object]:
    return {
        "space_id": space.space_id,
        "status": space.status.value,
        "retention_days": space.retention_days,
        "revision": space.revision,
        "created_at": timestamp(space.created_at),
        "updated_at": timestamp(space.updated_at),
    }


def episode_view(episode: Episode) -> dict[str, object]:
    return {
        "episode_id": str(episode.episode_id),
        "space_id": episode.space_id,
        "actor": {"kind": episode.actor_kind.value, "ref": episode.actor_ref},
        "occurred_at": timestamp(episode.occurred_at),
        "observed_at": timestamp(episode.observed_at),
        "source_ref": episode.source_ref,
        "sensitivity": episode.sensitivity.value,
        "content": episode.content,
        "content_digest": episode.content_digest,
    }


def provenance_view(entry: Provenance) -> dict[str, object]:
    return {
        "provenance_id": str(entry.provenance_id),
        "source_kind": entry.source_kind.value,
        "source_ref": entry.source_ref,
        "episode_id": str(entry.episode_id) if entry.episode_id is not None else None,
    }


def item_view(item: MemoryItem, provenance: Sequence[Provenance]) -> dict[str, object]:
    return {
        "item_id": str(item.item_id),
        "space_id": item.space_id,
        "kind": item.kind.value,
        "content": item.content,
        "scope": scope_view(item.scope),
        "valid_from": timestamp(item.valid_from),
        "valid_until": timestamp(item.valid_until) if item.valid_until is not None else None,
        "importance": item.importance,
        "status": item.status.value,
        "revision": item.revision,
        "observed_at": timestamp(item.observed_at),
        "created_at": timestamp(item.created_at),
        "updated_at": timestamp(item.updated_at),
        "tombstoned_at": (
            timestamp(item.tombstoned_at) if item.tombstoned_at is not None else None
        ),
        "provenance": [provenance_view(entry) for entry in provenance],
    }


def revision_view(revision: MemoryRevision) -> dict[str, object]:
    return {
        "revision": revision.revision,
        "parent_revision": revision.parent_revision,
        "change_type": revision.change_type.value,
        "state": revision.state.value,
        "resolution": revision.resolution.value,
        "content": revision.content,
        "valid_from": timestamp(revision.valid_from),
        "valid_until": (
            timestamp(revision.valid_until) if revision.valid_until is not None else None
        ),
        "importance": revision.importance,
        "item_status": revision.item_status.value,
        "reason": revision.reason,
        "actor_ref": revision.actor_ref,
        "created_at": timestamp(revision.created_at),
    }


def revision_list_view(
    item_id: UUID, revisions: Sequence[MemoryRevision], next_after_revision: int | None
) -> dict[str, object]:
    return {
        "item_id": str(item_id),
        "revisions": [revision_view(revision) for revision in revisions],
        "next_after_revision": next_after_revision,
    }


def search_item_view(item: MemoryItem) -> dict[str, object]:
    view = item_view(item, ())
    return {name: value for name, value in view.items() if name not in _SEARCH_HIDDEN}


def search_page_view(
    space_id: str, space_revision: int, items: Sequence[MemoryItem]
) -> dict[str, object]:
    return {
        "space_id": space_id,
        "space_revision": space_revision,
        "items": [search_item_view(item) for item in items],
    }


@dataclass(frozen=True, slots=True)
class ExportEntry:
    """一个 item 的当前视图、provenance 与全部 revision。"""

    item: MemoryItem
    provenance: Sequence[Provenance]
    revisions: Sequence[MemoryRevision]


def export_document(
    space_id: str, *, generated_at: datetime, entries: Sequence[ExportEntry]
) -> dict[str, object]:
    return {
        "schema_version": "1.0.0",
        "space_id": space_id,
        "generated_at": timestamp(generated_at),
        "item_count": len(entries),
        "items": [
            {
                "item": item_view(entry.item, entry.provenance),
                "revisions": [revision_view(revision) for revision in entry.revisions],
            }
            for entry in entries
        ],
    }


def task_view(task: MemoryTask) -> dict[str, object]:
    """TaskView：可选成员仅在有意时出现，保证通过 contracts/common/task.schema.json。"""

    body: dict[str, object] = {
        "task_id": str(task.task_id),
        "tenant_id": task.caller.tenant_id,
        "caller_id": task.caller.caller_id,
        "domain": "memory",
        "operation": task.kind.value,
        "status": task.status.value,
        "request_hash": task.request_hash,
        "task_owner_identity_digest": task.owner_digest,
        "authz_context_hash": task.authz_context_hash,
        "attempt": task.attempt,
        "created_at": timestamp(task.created_at),
        "updated_at": timestamp(task.updated_at),
        "deadline_at": timestamp(task.deadline_at),
        "extensions": {
            TASK_EXTENSION: {
                "space_id": task.space_id,
                "kind": task.kind.value,
                "external_cleanup": task.external_cleanup.value,
                "compliance": _compliance(task),
                "max_items": task.max_items,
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


def _lease_view(task: MemoryTask) -> dict[str, object]:
    if (
        task.lease_owner is None
        or task.acquired_at is None
        or task.lease_expires_at is None
        or task.heartbeat_at is None
    ):
        raise ValueError("lease view requires a running task with complete lease times")
    return {
        "lease_owner": task.lease_owner,
        "lease_epoch": task.lease_epoch,
        "fencing_epoch": task.fencing_epoch,
        "acquired_at": timestamp(task.acquired_at),
        "lease_expires_at": timestamp(task.lease_expires_at),
        "heartbeat_at": timestamp(task.heartbeat_at),
    }


def _compliance(task: MemoryTask) -> str:
    non_compliant = (
        task.kind is TaskKind.FORGET and task.external_cleanup is ExternalCleanup.UNCONFIRMED
    )
    return "non_compliant" if non_compliant else "compliant"


def problem_body(
    error: MemoryError,
    *,
    request_id: str,
    details: Sequence[Mapping[str, object]] = (),
) -> dict[str, object]:
    """RFC 9457 正文，形状由 contracts/common/problem-details.schema.json 冻结。

    领域错误的 details（如 current_revision）放入反向域名扩展键：既通过 schema，也让 409
    幂等记录能在重放时还原同一个错误。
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


def task_error_view(task: MemoryTask) -> dict[str, object]:
    """失败任务内嵌的 ProblemDetails；code 即 error_code，不含异常文本。"""

    code = task.error_code or "task_failed"
    return {
        "type": f"urn:ars:problem:{code}",
        "title": "memory task failed",
        "status": _ERROR_STATUS.get(code, 500),
        "detail": f"memory task failed with code {code}",
        "code": code,
        "request_id": str(task.task_id),
        "retryable": False,
    }
