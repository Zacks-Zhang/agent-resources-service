"""D03 知识文本测试支撑（不依赖应用层）：固定时钟、Ed25519 身份事实、API 令牌与数据库读取。"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from joserfc import jwk, jws
from knowledge.text.runtime import KnowledgePostgres
from sqlalchemy import text

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.knowledge.domain import CallerScope
from ars.domains.mcp.api.auth import SCOPE_HEADER, encode_scope_token
from ars.kernel.identity import (
    AuthenticatedCaller,
    CallerActorVerifier,
    FactState,
    IssuerScopeFact,
    SessionFact,
    SessionIdentity,
    SessionMode,
    SigningKeyFact,
    VerifiedActor,
)

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
TENANT_ID = "tenant-1"
CALLER_A = CallerScope(TENANT_ID, "caller-a")
CALLER_B = CallerScope(TENANT_ID, "caller-b")
AUDIENCE = "ars://resource/knowledge"
WORKSPACE_ID = "knowledge"
HMAC_KEY = b"d03-caller-scope-key-0123456789abcdef"
ISSUER = "https://issuer.example"
IDP = "https://idp.example"
KNOWLEDGE_SCOPE = "knowledge:caller"
KNOWLEDGE_ADMIN_SCOPE = "knowledge:admin"
ALL_SCOPES = frozenset({KNOWLEDGE_SCOPE, KNOWLEDGE_ADMIN_SCOPE})


class StaticClock:
    """可推进的固定时钟，让会话过期、租约过期与事件时间可以独立断言。"""

    def __init__(self, now: datetime = NOW) -> None:
        self.current = now

    def now(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current += delta


@dataclass
class KnowledgeFactSource:
    """内存身份事实源：记录每次事实查询，可注入失败。"""

    signing_key: SigningKeyFact | None = None
    session: SessionFact | None = None
    issuer_scope: IssuerScopeFact | None = None
    calls: list[str] = field(default_factory=list)

    def _record(self, name: str) -> None:
        self.calls.append(name)

    async def get_signing_key(
        self, caller: AuthenticatedCaller, issuer: str, kid: str
    ) -> SigningKeyFact | None:
        del caller
        self._record(f"key:{issuer}:{kid}")
        return self.signing_key

    async def get_session(
        self, caller: AuthenticatedCaller, session: SessionIdentity
    ) -> SessionFact | None:
        del caller
        self._record(f"session:{session.id}:{session.epoch}")
        return self.session

    async def get_delegation(self, caller: AuthenticatedCaller, entry: Any) -> Any:
        del caller, entry
        self._record("delegation")
        return None

    async def get_issuer_scopes(
        self, caller: AuthenticatedCaller, issuer: str
    ) -> IssuerScopeFact | None:
        del caller
        self._record(f"issuer_scope:{issuer}")
        return self.issuer_scope


@dataclass(frozen=True)
class ActorSpec:
    """一个 caller 内的已验证 actor；同一 user id 可被不同 caller 复用。"""

    caller_id: str = "caller-a"
    tenant_id: str = TENANT_ID
    user_subject: str = "user-a"
    session_epoch: str = "7"
    scopes: tuple[str, ...] = (KNOWLEDGE_SCOPE, KNOWLEDGE_ADMIN_SCOPE)

    @property
    def scope(self) -> CallerScope:
        return CallerScope(self.tenant_id, self.caller_id)


@dataclass
class ActorIdentity:
    """Ed25519 签名 assertion 及其全部主事实。"""

    spec: ActorSpec
    claims: dict[str, Any]
    assertion: str
    fact_source: KnowledgeFactSource


def _scope_digest(scopes: Sequence[str]) -> str:
    raw = b"effective-scope-set/v1" + canonical_bytes(sorted(set(scopes)))
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def credential_digest(raw_header: str) -> str:
    raw = b"knowledge-credential/v1" + canonical_bytes({"token": raw_header})
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def make_identity(spec: ActorSpec = ActorSpec()) -> ActorIdentity:
    """签发一条 audience=ars://resource/knowledge、workspace=knowledge 的 assertion。"""

    key = jwk.generate_key("OKP", "Ed25519", {"kid": "key-1"}, private=True)
    agent_id = f"agent-{spec.user_subject}"
    session_id = f"session-{spec.user_subject}"
    moment = int(NOW.timestamp())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": f"actor-{spec.user_subject}",
        "caller_id": spec.caller_id,
        "tenant_id": spec.tenant_id,
        "workspace_scope": [WORKSPACE_ID],
        "end_user": {"issuer": IDP, "subject": spec.user_subject},
        "agent": {"issuer": ISSUER, "id": agent_id},
        "session": {"issuer": ISSUER, "id": session_id, "epoch": spec.session_epoch},
        "delegation_chain": [],
        "scope": [KNOWLEDGE_SCOPE],
        "iat": moment - 10,
        "nbf": moment - 10,
        "exp": moment + 300,
        "jti": f"jti-{uuid4().hex}",
    }
    material = key.as_dict(private=False)
    public = json.dumps(
        {"crv": material["crv"], "kty": material["kty"], "x": material["x"]},
        separators=(",", ":"),
        sort_keys=True,
    )
    fact_source = KnowledgeFactSource(
        signing_key=SigningKeyFact(
            tenant_id=spec.tenant_id,
            caller_id=spec.caller_id,
            issuer=ISSUER,
            key_id="key-1",
            public_key=public,
            alg="EdDSA",
            allowed_client_ids=(spec.caller_id,),
            allowed_audiences=(AUDIENCE,),
            allowed_workspaces=(WORKSPACE_ID,),
            allowed_end_user_issuers=(IDP,),
            allowed_agent_ids=(agent_id,),
            allowed_agent_scopes=tuple(spec.scopes),
            allowed_session_issuers=(ISSUER,),
            session_mode=SessionMode.CALLER_ASSERTED,
            state=FactState.ACTIVE,
            not_before=NOW - timedelta(hours=1),
            not_after=None,
            revocation_revision=0,
        ),
        session=SessionFact(
            tenant_id=spec.tenant_id,
            caller_id=spec.caller_id,
            client_id=spec.caller_id,
            session=SessionIdentity(ISSUER, session_id, spec.session_epoch),
            state=FactState.ACTIVE,
            revision=1,
            not_before=NOW - timedelta(hours=1),
            not_after=NOW + timedelta(hours=1),
        ),
        issuer_scope=IssuerScopeFact(
            tenant_id=spec.tenant_id,
            caller_id=spec.caller_id,
            issuer=ISSUER,
            allowed_scopes=tuple(spec.scopes),
            scope_digest=_scope_digest(spec.scopes),
            state=FactState.ACTIVE,
            revision=1,
            not_before=NOW - timedelta(hours=1),
            not_after=NOW + timedelta(hours=1),
        ),
    )
    assertion = jws.serialize_compact(
        {"alg": "EdDSA", "kid": "key-1", "typ": "JWT"},
        json.dumps(claims, separators=(",", ":"), sort_keys=True),
        key,
        algorithms={"EdDSA"},
    )
    return ActorIdentity(spec=spec, claims=claims, assertion=assertion, fact_source=fact_source)


def _authenticated_caller(
    *,
    caller_id: str,
    tenant_id: str,
    scopes: Sequence[str],
    credential: str | None,
    now: datetime,
) -> AuthenticatedCaller:
    return AuthenticatedCaller(
        tenant_id=tenant_id,
        caller_id=caller_id,
        client_id=caller_id,
        scopes=tuple(sorted(set(scopes))),
        credential_generation_digest=(
            credential or credential_digest(f"token-{tenant_id}-{caller_id}")
        ),
        not_after=now + timedelta(hours=1),
    )


async def verified_actor(
    identity: ActorIdentity, *, credential: str | None = None, now: datetime = NOW
) -> VerifiedActor:
    """用 kernel 校验 assertion，得到带 actor 上下文的 VerifiedActor。"""

    spec = identity.spec
    caller = _authenticated_caller(
        caller_id=spec.caller_id,
        tenant_id=spec.tenant_id,
        scopes=spec.scopes,
        credential=credential or credential_digest(f"token-{spec.caller_id}-{spec.user_subject}"),
        now=now,
    )
    return await CallerActorVerifier(identity.fact_source).verify(
        identity.assertion, caller, AUDIENCE, WORKSPACE_ID, now=now
    )


async def caller_only_actor(
    *,
    caller: CallerScope = CALLER_A,
    scopes: frozenset[str] = ALL_SCOPES,
    credential: str | None = None,
    now: datetime = NOW,
) -> VerifiedActor:
    """无 assertion 的 CALLER_ONLY 主体；验证过程不得触碰事实源。"""

    source = KnowledgeFactSource()
    caller_auth = _authenticated_caller(
        caller_id=caller.caller_id,
        tenant_id=caller.tenant_id,
        scopes=sorted(scopes),
        credential=credential,
        now=now,
    )
    actor = await CallerActorVerifier(source).verify(
        None, caller_auth, AUDIENCE, WORKSPACE_ID, now=now
    )
    assert source.calls == []
    return actor


def other_actor(identity: ActorIdentity, **changes: Any) -> ActorIdentity:
    """派生另一个 actor 身份（默认只换 user 或 session epoch），用于 ACL 隔离。"""

    return make_identity(replace(identity.spec, **changes))


def api_token(
    *,
    caller_id: str = "caller-a",
    scopes: tuple[str, ...] = tuple(sorted(ALL_SCOPES)),
    expires_at: datetime | None = None,
) -> str:
    return encode_scope_token(
        tenant_id=TENANT_ID,
        caller_id=caller_id,
        scopes=scopes,
        expires_at=expires_at or NOW + timedelta(hours=1),
        key=HMAC_KEY,
    )


def api_headers(
    *,
    caller_id: str = "caller-a",
    scopes: tuple[str, ...] = tuple(sorted(ALL_SCOPES)),
    assertion: str | None = None,
    idempotency_key: str | None = None,
) -> dict[str, str]:
    headers = {SCOPE_HEADER: api_token(caller_id=caller_id, scopes=scopes)}
    if assertion is not None:
        headers["X-ARS-Actor-Assertion"] = assertion
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    return headers


async def read_events(
    postgres: KnowledgePostgres, caller_id: str = "caller-a"
) -> list[dict[str, Any]]:
    """以管理角色读取 outbox 行，供同事务/回滚/连续性/脱敏断言。"""

    async with postgres.admin_engine.connect() as connection:
        rows = await connection.execute(
            text(
                "SELECT aggregate_id, aggregate_seq, event_type, payload_json, payload_hash, "
                "occurred_at, event_id, trace_id FROM knowledge.knowledge_events "
                "WHERE caller_id = :caller_id ORDER BY aggregate_id, aggregate_seq"
            ),
            {"caller_id": caller_id},
        )
        return [
            {
                "aggregate_id": row[0],
                "aggregate_seq": row[1],
                "event_type": row[2],
                "payload": json.loads(row[3]) if isinstance(row[3], str) else row[3],
                "payload_hash": row[4],
                "occurred_at": row[5],
                "event_id": row[6],
                "trace_id": row[7],
            }
            for row in rows
        ]


async def count_rows(postgres: KnowledgePostgres, table: str) -> int:
    async with postgres.admin_engine.connect() as connection:
        value = await connection.scalar(text(f"SELECT count(*) FROM knowledge.{table}"))
    return int(value or 0)


async def query_scalar(postgres: KnowledgePostgres, statement: str, **params: Any) -> Any:
    async with postgres.admin_engine.connect() as connection:
        return await connection.scalar(text(statement), params)


async def query_rows(postgres: KnowledgePostgres, statement: str, **params: Any) -> list[Any]:
    async with postgres.admin_engine.connect() as connection:
        return list(await connection.execute(text(statement), params))


async def payload_text(postgres: KnowledgePostgres) -> str:
    """全部事件 payload 的 JSON 文本，供“绝不含正文”断言。"""

    async with postgres.admin_engine.connect() as connection:
        rows = await connection.execute(
            text(
                "SELECT payload_json::text, event_type, aggregate_id "
                "FROM knowledge.knowledge_events"
            )
        )
    return "\n".join(f"{row[0]} {row[1]} {row[2]}" for row in rows)


def acl_columns(acl: Mapping[str, Any] | None) -> dict[str, str | None]:
    """把 AclRef.to_mapping() 映射为 document_versions 的七列；None 即 caller 级文档。"""

    if acl is None:
        return dict.fromkeys(
            (
                "acl_user_issuer",
                "acl_user_subject",
                "acl_agent_issuer",
                "acl_agent_id",
                "acl_session_issuer",
                "acl_session_id",
                "acl_session_epoch",
            )
        )
    user, agent, session = acl["user"], acl["agent"], acl["session"]
    return {
        "acl_user_issuer": user and user["issuer"],
        "acl_user_subject": user and user["subject"],
        "acl_agent_issuer": agent and agent["issuer"],
        "acl_agent_id": agent and agent["id"],
        "acl_session_issuer": session and session["issuer"],
        "acl_session_id": session and session["id"],
        "acl_session_epoch": session and session["epoch"],
    }
