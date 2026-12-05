"""CallerScope 与记忆 scope：过滤只能收窄已验证的 ActorContext。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import cast

from ars.kernel.identity.models import ActorContext

from ._validation import ensure_identifier, ensure_nonempty
from .errors import ScopeViolation

_DIMENSION_LIMIT = 255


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
class MemoryScopeRef:
    """记忆主体维度：三者可同时为空（caller 级），有值时必须成组完整。"""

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
    def from_actor(cls, actor: ActorContext) -> MemoryScopeRef:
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

    @property
    def user(self) -> dict[str, str] | None:
        if self.user_issuer is None:
            return None
        return {"issuer": self.user_issuer, "subject": cast(str, self.user_subject)}

    @property
    def agent(self) -> dict[str, str] | None:
        if self.agent_issuer is None:
            return None
        return {"issuer": self.agent_issuer, "id": cast(str, self.agent_id)}

    @property
    def session(self) -> dict[str, str] | None:
        if self.session_issuer is None:
            return None
        return {
            "issuer": self.session_issuer,
            "id": cast(str, self.session_id),
            "epoch": cast(str, self.session_epoch),
        }

    def to_mapping(self) -> dict[str, object]:
        return {"user": self.user, "agent": self.agent, "session": self.session}

    @property
    def is_caller_level(self) -> bool:
        return self.user is None and self.agent is None and self.session is None


@dataclass(frozen=True, slots=True)
class MemoryScope:
    caller: CallerScope
    space_id: str
    ref: MemoryScopeRef

    def __post_init__(self) -> None:
        if not isinstance(self.caller, CallerScope):
            raise TypeError("caller must be a CallerScope")
        if not isinstance(self.ref, MemoryScopeRef):
            raise TypeError("ref must be a MemoryScopeRef")
        ensure_identifier(self.space_id, "space_id")

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.caller.tenant_id, self.caller.caller_id, self.space_id)

    def narrow(
        self,
        *,
        user: Mapping[str, object] | None,
        agent: Mapping[str, object] | None,
        session: Mapping[str, object] | None,
    ) -> NarrowedScope:
        """返回收窄后的 scope；任何试图扩展已验证 actor 的过滤都抛 ScopeViolation。"""

        return NarrowedScope(
            scope=self,
            user=_narrowed("user", user, self.ref.user),
            agent=_narrowed("agent", agent, self.ref.agent),
            session=_narrowed("session", session, self.ref.session),
        )


@dataclass(frozen=True, slots=True)
class NarrowedScope:
    scope: MemoryScope
    user: Mapping[str, str] | None
    agent: Mapping[str, str] | None
    session: Mapping[str, str] | None

    def __post_init__(self) -> None:
        if not isinstance(self.scope, MemoryScope):
            raise TypeError("scope must be a MemoryScope")
        _narrowed("user", self.user, self.scope.ref.user)
        _narrowed("agent", self.agent, self.scope.ref.agent)
        _narrowed("session", self.session, self.scope.ref.session)

    def cache_identity(self) -> dict[str, object]:
        """缓存键中的完整 memory scope：caller、space、actor 维度与全部过滤。"""

        caller = self.scope.caller
        return {
            "tenant_id": caller.tenant_id,
            "caller_id": caller.caller_id,
            "space_id": self.scope.space_id,
            "ref": self.scope.ref.to_mapping(),
            "user": self.user,
            "agent": self.agent,
            "session": self.session,
        }


def _ensure_group(name: str, *values: str | None) -> None:
    present = [value for value in values if value is not None]
    if present and len(present) != len(values):
        raise ValueError(f"{name} scope must be complete")
    for value in present:
        ensure_nonempty(value, f"{name} scope")
        if len(value) > _DIMENSION_LIMIT:
            raise ValueError(f"{name} scope must not exceed {_DIMENSION_LIMIT} characters")


def _narrowed(
    name: str, value: Mapping[str, object] | None, expected: Mapping[str, str] | None
) -> dict[str, str] | None:
    if value is None:
        return None
    if expected is None or dict(value) != expected:
        raise ScopeViolation(f"{name} filter does not match the verified actor scope")
    return dict(expected)
