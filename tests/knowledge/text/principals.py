"""知识主体：在 HTTP 之外（worker 进程、服务级测试）构造 CALLER_ONLY 或 actor 主体。"""

from __future__ import annotations

from knowledge.text.support import (
    ALL_SCOPES,
    CALLER_A,
    HMAC_KEY,
    NOW,
    ActorIdentity,
    api_headers,
    api_token,
    verified_actor,
)

from ars.contracts.identity import task_owner_identity_digest
from ars.domains.knowledge.api.auth import KnowledgePrincipal, KnowledgeRequestAuthenticator
from ars.domains.knowledge.domain import CallerScope
from ars.domains.mcp.api.auth import CallerScopeAuthenticator

__all__ = ["actor_headers", "actor_principal", "caller_only_principal"]


async def caller_only_principal(
    *, caller_id: str = "caller-a", scopes: frozenset[str] = ALL_SCOPES
) -> KnowledgePrincipal:
    """经与路由相同的认证器得到 CALLER_ONLY 主体；不触碰任何身份事实源。"""

    authenticator = KnowledgeRequestAuthenticator(
        scopes=CallerScopeAuthenticator(key=HMAC_KEY, clock=lambda: NOW), actor_verifier=None
    )
    return await authenticator.authenticate(
        scope_header=api_token(caller_id=caller_id, scopes=tuple(sorted(scopes))),
        assertion_header=None,
        caller_id=caller_id,
    )


async def actor_principal(identity: ActorIdentity) -> KnowledgePrincipal:
    """校验 assertion 后构造 actor 主体；owner 摘要域固定为 knowledge/builtin-knowledge/1.0.0。"""

    actor = await verified_actor(identity)
    caller = actor.authenticated_caller
    return KnowledgePrincipal(
        caller=CallerScope(caller.tenant_id, caller.caller_id),
        scopes=frozenset(caller.scopes),
        actor=actor.actor_context,
        authz_context_hash=actor.authorization_context_digest,
        owner_digest=task_owner_identity_digest(
            actor.owner_for("knowledge", "builtin-knowledge", "1.0.0").to_mapping()
        ),
    )


def actor_headers(identity: ActorIdentity) -> dict[str, str]:
    """actor 的 assertion 请求头；配合 TestClient 使用。"""

    return api_headers(assertion=identity.assertion)


assert CALLER_A.caller_id == "caller-a"
