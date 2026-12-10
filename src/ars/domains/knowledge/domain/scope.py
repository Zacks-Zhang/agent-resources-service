"""CallerScope 与文档 ACL：维度只来自已验证 ActorContext，过滤只能收窄。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import cast

from ars.kernel.identity.models import ActorContext

from ._validation import ensure_identifier, ensure_nonempty
from .errors import ScopeViolation

_DIMENSION_LIMIT = 255
_DIMENSIONS = ("user", "agent", "session")


@dataclass(frozen=True, slots=True)
class CallerScope:
    tenant_id: str
    caller_id: str

    def __post_init__(self) -> None:
        ensure_identifier(self.tenant_id, "tenant_id")
        ensure_identifier(self.caller_id, "caller_id")

    @property
    def key(self) -> tuple[str, str]:
        return (self.tenant_id, self.caller_id)


@dataclass(frozen=True, slots=True)
class AclRef:
    """文档 ACL 的三个可选维度；全空即 caller 级文档，对 caller 内全部 actor 可见。"""

    user_issuer: str | None = None
    user_subject: str | None = None
    agent_issuer: str | None = None
    agent_id: str | None = None
    session_issuer: str | None = None
    session_id: str | None = None
    session_epoch: str | None = None

    def __post_init__(self) -> None:
        _ensure_group("user", self.user_issuer, self.user_subject)
        _ensure_group("agent", self.agent_issuer, self.agent_id)
        _ensure_group("session", self.session_issuer, self.session_id, self.session_epoch)

    @classmethod
    def from_actor(cls, actor: ActorContext) -> AclRef:
        end_user = actor.end_user
        agent = actor.agent
        session = actor.session
        return cls(
            user_issuer=end_user.issuer if end_user else None,
            user_subject=end_user.subject if end_user else None,
            agent_issuer=agent.issuer if agent else None,
            agent_id=agent.id if agent else None,
            session_issuer=session.issuer if session else None,
            session_id=session.id if session else None,
            session_epoch=session.epoch if session else None,
        )

    @classmethod
    def from_mapping(cls, value: Mapping[str, object]) -> AclRef:
        """还原持久化的 ACL 视图；任何非法形状都失败关闭。"""

        def member(name: str, key: str) -> str | None:
            entry = value.get(name)
            if entry is None:
                return None
            if not isinstance(entry, Mapping):
                raise ValueError(f"acl {name} must be an object or null")
            found = entry.get(key)
            if found is not None and not isinstance(found, str):
                raise ValueError(f"acl {name}.{key} must be text or null")
            return cast(str | None, found)

        return cls(
            user_issuer=member("user", "issuer"),
            user_subject=member("user", "subject"),
            agent_issuer=member("agent", "issuer"),
            agent_id=member("agent", "id"),
            session_issuer=member("session", "issuer"),
            session_id=member("session", "id"),
            session_epoch=member("session", "epoch"),
        )

    @property
    def is_caller_level(self) -> bool:
        return self.to_mapping() == {"user": None, "agent": None, "session": None}

    def to_mapping(self) -> dict[str, dict[str, str] | None]:
        user = (
            None
            if self.user_issuer is None
            else {"issuer": self.user_issuer, "subject": cast(str, self.user_subject)}
        )
        agent = (
            None
            if self.agent_issuer is None
            else {"issuer": self.agent_issuer, "id": cast(str, self.agent_id)}
        )
        session = (
            None
            if self.session_issuer is None
            else {
                "issuer": self.session_issuer,
                "id": cast(str, self.session_id),
                "epoch": cast(str, self.session_epoch),
            }
        )
        return {"user": user, "agent": agent, "session": session}


@dataclass(frozen=True, slots=True)
class AclVisibility:
    """已收窄的可见性规则：供 SQL 下推与返回前的二次校验共用同一判定。"""

    acl: AclRef
    user: Mapping[str, str] | None
    agent: Mapping[str, str] | None
    session: Mapping[str, str] | None

    def __post_init__(self) -> None:
        if not isinstance(self.acl, AclRef):
            raise TypeError("acl must be an AclRef")
        mapping = self.acl.to_mapping()
        for name in _DIMENSIONS:
            _narrowed(name, getattr(self, name), mapping[name])

    @classmethod
    def narrow(
        cls,
        acl: AclRef,
        *,
        user: Mapping[str, object] | None,
        agent: Mapping[str, object] | None,
        session: Mapping[str, object] | None,
    ) -> AclVisibility:
        """返回收窄后的可见性；任何试图扩展已验证 actor 的过滤都抛 ScopeViolation。"""

        mapping = acl.to_mapping()
        return cls(
            acl=acl,
            user=_narrowed("user", user, mapping["user"]),
            agent=_narrowed("agent", agent, mapping["agent"]),
            session=_narrowed("session", session, mapping["session"]),
        )

    def permits(self, document_acl: AclRef) -> bool:
        """二次校验：显式过滤须相等；否则 actor 维度须为空或相等；actor 缺少的维度须为空。"""

        document = document_acl.to_mapping()
        principal = self.acl.to_mapping()
        for name in _DIMENSIONS:
            explicit: Mapping[str, str] | None = getattr(self, name)
            actor_dimension: Mapping[str, str] | None = principal[name]
            dimension: Mapping[str, str] | None = document[name]
            if explicit is not None:
                if dimension is None or dict(dimension) != dict(explicit):
                    return False
            elif actor_dimension is not None:
                if dimension is not None and dict(dimension) != dict(actor_dimension):
                    return False
            elif dimension is not None:
                return False
        return True

    def cache_identity(self) -> dict[str, object]:
        return {
            "acl": self.acl.to_mapping(),
            "user": dict(self.user) if self.user is not None else None,
            "agent": dict(self.agent) if self.agent is not None else None,
            "session": dict(self.session) if self.session is not None else None,
        }


def _ensure_group(name: str, *values: str | None) -> None:
    present = [value for value in values if value is not None]
    if present and len(present) != len(values):
        raise ValueError(f"{name} acl must be complete")
    for value in present:
        ensure_nonempty(value, f"{name} acl")
        if len(value) > _DIMENSION_LIMIT:
            raise ValueError(f"{name} acl must not exceed {_DIMENSION_LIMIT} characters")


def _narrowed(
    name: str, value: Mapping[str, object] | None, expected: Mapping[str, str] | None
) -> dict[str, str] | None:
    if value is None:
        return None
    if expected is None or dict(value) != dict(expected):
        raise ScopeViolation(f"{name} filter does not match the verified actor scope")
    return dict(expected)
