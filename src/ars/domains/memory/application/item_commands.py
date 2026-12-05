"""Item 命令对象与 revision 构造助手；UNSET 区分 PATCH 的省略与显式 null。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from ars.domains.memory.application.views import timestamp
from ars.domains.memory.domain.enums import (
    ChangeType,
    ItemKind,
    ItemStatus,
    ProvenanceKind,
    Resolution,
    RevisionState,
)
from ars.domains.memory.domain.errors import InvalidRequest
from ars.domains.memory.domain.models import MemoryItem, MemoryRevision, Provenance

if TYPE_CHECKING:
    from ars.domains.memory.api.auth import MemoryPrincipal

ACTOR_REF_LIMIT = 255
CREATED_REASON = "created"


class Unset:
    """PATCH 中“省略该字段”的哨兵类型；与显式 null（清空）严格区分。"""

    def __repr__(self) -> str:
        return "UNSET"


UNSET = Unset()


@dataclass(frozen=True, slots=True)
class ProvenanceSpec:
    source_kind: ProvenanceKind
    source_ref: str
    episode_id: UUID | None = None


@dataclass(frozen=True, slots=True)
class ItemCreate:
    """创建 item 的全部输入；scope 不在请求中，只从已验证 actor 派生。"""

    space_id: str
    kind: ItemKind
    content: str
    valid_from: datetime
    valid_until: datetime | None
    importance: int
    provenance: tuple[ProvenanceSpec, ...] = ()

    def request_mapping(self) -> dict[str, object]:
        return {
            "space_id": self.space_id,
            "kind": self.kind.value,
            "content": self.content,
            "valid_from": timestamp(self.valid_from),
            "valid_until": optional_time(self.valid_until),
            "importance": self.importance,
            "provenance": [_provenance_mapping(entry) for entry in self.provenance],
        }


@dataclass(frozen=True, slots=True)
class ItemPatch:
    """PATCH 输入：未提供的字段保持 UNSET，显式 valid_until=null 表示清空时效上限。"""

    expected_revision: int
    reason: str
    content: str | Unset = UNSET
    valid_from: datetime | Unset = UNSET
    valid_until: datetime | None | Unset = UNSET
    importance: int | Unset = UNSET

    def request_mapping(self) -> dict[str, object]:
        """幂等哈希只包含实际提供的字段，保留省略与显式 null 的区别。"""

        request: dict[str, object] = {
            "expected_revision": self.expected_revision,
            "reason": self.reason,
        }
        if not isinstance(self.content, Unset):
            request["content"] = self.content
        if not isinstance(self.valid_from, Unset):
            request["valid_from"] = timestamp(self.valid_from)
        if not isinstance(self.valid_until, Unset):
            request["valid_until"] = optional_time(self.valid_until)
        if not isinstance(self.importance, Unset):
            request["importance"] = self.importance
        return request


@dataclass(frozen=True, slots=True)
class RevisionResolve:
    revision: int
    resolution: Resolution
    expected_current_revision: int
    reason: str

    def request_mapping(self) -> dict[str, object]:
        return {
            "revision": self.revision,
            "resolution": self.resolution.value,
            "expected_current_revision": self.expected_current_revision,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class PatchCandidate:
    """PATCH 应用后的候选内容；competing revision 与新 current revision 共用。"""

    content: str
    valid_from: datetime
    valid_until: datetime | None
    importance: int
    status: ItemStatus
    created_at: datetime

    @classmethod
    def from_patch(cls, item: MemoryItem, command: ItemPatch, *, now: datetime) -> PatchCandidate:
        valid_from = (
            command.valid_from if not isinstance(command.valid_from, Unset) else item.valid_from
        )
        valid_until = (
            command.valid_until if not isinstance(command.valid_until, Unset) else item.valid_until
        )
        ensure_window(valid_from, valid_until)
        return cls(
            content=command.content if not isinstance(command.content, Unset) else item.content,
            valid_from=valid_from,
            valid_until=valid_until,
            importance=(
                command.importance if not isinstance(command.importance, Unset) else item.importance
            ),
            status=patched_status(valid_until, now),
            created_at=now,
        )


def optional_time(value: datetime | None) -> str | None:
    return timestamp(value) if value is not None else None


def _provenance_mapping(entry: ProvenanceSpec) -> dict[str, object]:
    return {
        "source_kind": entry.source_kind.value,
        "source_ref": entry.source_ref,
        "episode_id": str(entry.episode_id) if entry.episode_id is not None else None,
    }


def new_provenance(spec: ProvenanceSpec) -> Provenance:
    return Provenance(
        provenance_id=uuid4(),
        source_kind=spec.source_kind,
        source_ref=spec.source_ref,
        episode_id=spec.episode_id,
    )


def ensure_window(valid_from: datetime, valid_until: datetime | None) -> None:
    if valid_until is not None and valid_until <= valid_from:
        raise InvalidRequest("valid_until must be after valid_from")


def patched_status(valid_until: datetime | None, now: datetime) -> ItemStatus:
    """PATCH 把时效上限设到当前时刻及之前即视为主动失效。"""

    if valid_until is not None and valid_until <= now:
        return ItemStatus.INVALIDATED
    return ItemStatus.ACTIVE


def actor_ref(principal: MemoryPrincipal) -> str:
    """revision 的操作者引用：actor source 加主体；CALLER_ONLY 时退回 caller_id。"""

    source = principal.actor.source.value
    subject = principal.actor.actor_subject or principal.caller.caller_id
    return f"{source}:{subject}"[:ACTOR_REF_LIMIT]


def base_revision(
    item: MemoryItem, *, reason: str, actor: str, created_at: datetime
) -> MemoryRevision:
    """以 item 当前内容构造 revision 1 形态的基准；其他版本用 replace 派生。"""

    return MemoryRevision(
        caller=item.caller,
        space_id=item.space_id,
        item_id=item.item_id,
        revision=item.revision,
        parent_revision=None,
        change_type=ChangeType.CREATE,
        state=RevisionState.CURRENT,
        resolution=Resolution.ACCEPTED,
        content=item.content,
        valid_from=item.valid_from,
        valid_until=item.valid_until,
        importance=item.importance,
        item_status=item.status,
        reason=reason,
        actor_ref=actor,
        created_at=created_at,
    )


def candidate_revision(base: MemoryRevision, candidate: PatchCandidate) -> MemoryRevision:
    return replace(
        base,
        content=candidate.content,
        valid_from=candidate.valid_from,
        valid_until=candidate.valid_until,
        importance=candidate.importance,
        item_status=candidate.status,
    )


def item_payload(
    item: MemoryItem, *, change_type: ChangeType, extra: Mapping[str, object] | None = None
) -> dict[str, object]:
    """事件 payload 只含标识、revision、状态与计数，绝不含正文。"""

    payload: dict[str, object] = {
        "item_id": str(item.item_id),
        "space_id": item.space_id,
        "revision": item.revision,
        "status": item.status.value,
        "kind": item.kind.value,
        "change_type": change_type.value,
    }
    if extra is not None:
        payload.update(extra)
    return payload
