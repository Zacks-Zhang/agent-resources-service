"""D05 手工记忆测试支撑：真实 PostgreSQL + 真实服务 + 可控身份事实与外部清理。"""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest_asyncio
from fastapi import FastAPI
from fastapi.testclient import TestClient
from joserfc import jwk, jws
from memory.manual.runtime import MemoryPostgres, caller_transaction
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.contracts.canonicalization import canonical_bytes
from ars.contracts.identity import task_owner_identity_digest
from ars.domains.mcp.api.auth import encode_scope_token
from ars.domains.memory.api import (
    MemoryServiceDependencies,
    MemoryServices,
    build_services,
    router,
)
from ars.domains.memory.api.auth import (
    ASSERTION_HEADER,
    MEMORY_ADMIN_SCOPE,
    MEMORY_SCOPE,
    CallerScopeAuthenticator,
    KernelActorVerifier,
    MemoryPrincipal,
)
from ars.domains.memory.application.task_authorization import TaskAuthorizationContext
from ars.domains.memory.domain import (
    ExternalCleanup,
    MemorySpace,
    SearchPage,
    SpaceStatus,
)
from ars.domains.memory.domain.errors import TaskAuthorizationUnavailable
from ars.domains.memory.domain.events import memory_event
from ars.domains.memory.domain.scope import CallerScope
from ars.domains.memory.domain.task_authorization import TaskAuthorizationBinding
from ars.domains.memory.domain.tasks import MemoryTask
from ars.domains.memory.infrastructure.cache import InMemorySearchCache
from ars.kernel.events.models import EventDraft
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
AUDIENCE = "ars://resource/memory"
WORKSPACE_ID = "memory"
HMAC_KEY = b"d05-caller-scope-key-0123456789abcdef"
ISSUER = "https://issuer.example"
IDP = "https://idp.example"
ALL_SCOPES = frozenset({MEMORY_SCOPE, MEMORY_ADMIN_SCOPE})
SCOPE_HEADER = "X-ARS-Caller-Scope"
ENV_KEY = "ARS_CALLER_SCOPE_HMAC_KEY"
EVENT_TABLE = "memory.memory_events"


class StaticClock:
    """可推进的固定时钟，让 observed_at 与 valid time 可以相互独立地断言。"""

    def __init__(self, now: datetime = NOW) -> None:
        self.current = now

    def now(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current += delta


@dataclass
class MemoryFactSource:
    """内存 IdentityFactSource：四个事实查询均可观测、可注入失败。"""

    signing_key: SigningKeyFact | None = None
    session: SessionFact | None = None
    issuer_scope: IssuerScopeFact | None = None
    delegation: Any = None
    failure: Exception | None = None
    calls: list[str] = field(default_factory=list)

    def _prepare(self, name: str) -> None:
        self.calls.append(name)
        if self.failure is not None:
            raise self.failure

    async def get_signing_key(
        self, caller: AuthenticatedCaller, issuer: str, kid: str
    ) -> SigningKeyFact | None:
        del caller
        self._prepare(f"key:{issuer}:{kid}")
        return self.signing_key

    async def get_session(
        self, caller: AuthenticatedCaller, session: SessionIdentity
    ) -> SessionFact | None:
        del caller
        self._prepare(f"session:{session.id}:{session.epoch}")
        return self.session

    async def get_delegation(self, caller: AuthenticatedCaller, entry: Any) -> Any:
        del caller, entry
        self._prepare("delegation")
        return self.delegation

    async def get_issuer_scopes(
        self, caller: AuthenticatedCaller, issuer: str
    ) -> IssuerScopeFact | None:
        del caller
        self._prepare(f"issuer_scope:{issuer}")
        return self.issuer_scope


@dataclass(frozen=True)
class ActorSpec:
    """一个 caller 内的已验证 actor：同一 user id 可被不同 caller 复用。"""

    caller_id: str = "caller-a"
    tenant_id: str = TENANT_ID
    user_subject: str = "user-a"
    session_epoch: str = "7"
    scopes: tuple[str, ...] = (MEMORY_SCOPE, MEMORY_ADMIN_SCOPE)

    @property
    def scope(self) -> CallerScope:
        return CallerScope(self.tenant_id, self.caller_id)


@dataclass
class ActorIdentity:
    """Ed25519 签名 assertion 及其全部主事实。"""

    spec: ActorSpec
    key: jwk.OKPKey
    claims: dict[str, Any]
    assertion: str
    fact_source: MemoryFactSource


def _scope_digest(scopes: Sequence[str]) -> str:
    raw = b"effective-scope-set/v1" + canonical_bytes(sorted(set(scopes)))
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def credential_digest(raw_header: str) -> str:
    raw = b"memory-credential/v1" + canonical_bytes({"token": raw_header})
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def make_identity(spec: ActorSpec = ActorSpec()) -> ActorIdentity:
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
        "scope": [MEMORY_SCOPE],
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
    fact_source = MemoryFactSource(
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
    return ActorIdentity(
        spec=spec, key=key, claims=claims, assertion=assertion, fact_source=fact_source
    )


async def verified_actor(
    identity: ActorIdentity,
    *,
    credential: str | None = None,
    now: datetime = NOW,
) -> VerifiedActor:
    spec = identity.spec
    caller = AuthenticatedCaller(
        tenant_id=spec.tenant_id,
        caller_id=spec.caller_id,
        client_id=spec.caller_id,
        scopes=tuple(sorted(spec.scopes)),
        credential_generation_digest=credential
        or credential_digest(f"token-{spec.caller_id}-{spec.user_subject}-{spec.session_epoch}"),
        not_after=now + timedelta(hours=1),
    )
    return await CallerActorVerifier(identity.fact_source).verify(
        identity.assertion, caller, AUDIENCE, WORKSPACE_ID, now=now
    )


def principal_for(actor: VerifiedActor, *, scopes: frozenset[str] | None = None) -> MemoryPrincipal:
    owner_identity = actor.owner_for("memory", "builtin-memory", "1.0.0")
    caller = actor.authenticated_caller
    return MemoryPrincipal(
        caller=CallerScope(caller.tenant_id, caller.caller_id),
        scopes=scopes if scopes is not None else frozenset(caller.scopes),
        effective_scopes=actor.effective_scopes,
        actor=actor.actor_context,
        authenticated_caller=caller,
        owner_identity=owner_identity,
        authz_context_hash=actor.authorization_context_digest,
        owner_digest=task_owner_identity_digest(owner_identity.to_mapping()),
    )


async def caller_only_principal(
    *,
    caller: CallerScope = CALLER_A,
    scopes: frozenset[str] = ALL_SCOPES,
    credential: str | None = None,
) -> MemoryPrincipal:
    """无 assertion 的 CALLER_ONLY 主体；验证过程不得触碰事实源。"""

    source = MemoryFactSource()
    auth = AuthenticatedCaller(
        tenant_id=caller.tenant_id,
        caller_id=caller.caller_id,
        client_id=caller.caller_id,
        scopes=tuple(sorted(scopes)),
        credential_generation_digest=credential or credential_digest(f"token-{caller.caller_id}"),
        not_after=NOW + timedelta(hours=1),
    )
    actor = await CallerActorVerifier(source).verify(None, auth, AUDIENCE, WORKSPACE_ID, now=NOW)
    assert source.calls == []
    return principal_for(actor, scopes=scopes)


async def actor_principal(
    identity: ActorIdentity,
    *,
    scopes: frozenset[str] | None = None,
    credential: str | None = None,
) -> MemoryPrincipal:
    return principal_for(await verified_actor(identity, credential=credential), scopes=scopes)


@dataclass
class FakeExternalCleanupPort:
    """可配置的外部 provider 清理端口：按顺序返回结果或抛出异常。"""

    outcomes: list[ExternalCleanup | Exception] = field(default_factory=list)
    calls: list[tuple[str, tuple[UUID, ...]]] = field(default_factory=list)
    authorization_contexts: dict[UUID, TaskAuthorizationContext] = field(default_factory=dict)

    async def forget(
        self, scope: CallerScope, *, space_id: str, item_ids: Sequence[UUID]
    ) -> ExternalCleanup:
        del scope
        self.calls.append((space_id, tuple(item_ids)))
        outcome = self.outcomes.pop(0) if self.outcomes else ExternalCleanup.NOT_REQUIRED
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    # fmt: off
    def resolve_task_authorization(self):
        return ScriptedTaskAuthorizer(), self.authorization_contexts
    def resolve_context(self, task_id: UUID, binding: TaskAuthorizationBinding):
        return self.authorization_contexts.get(task_id) or next((c for c in
            self.authorization_contexts.values() if c.owner_digest == binding.owner_digest
            and (c.caller.tenant_id, c.caller.caller_id) == binding.caller.key), None)


# fmt: off
@dataclass
class ScriptedTaskAuthorizer:
    """可脚本化禁止/不可用时点的任务授权测试替身。"""
    outcomes: list[Exception | None] = field(default_factory=list)
    calls: list[tuple[MemoryTask, TaskAuthorizationContext]] = field(default_factory=list)
    trace: list[str] = field(default_factory=list)
    hook: Any = None
    async def authorize(self, *, task: Any, binding: Any, context: Any, now: Any) -> None:
        if not isinstance(context, TaskAuthorizationContext):
            raise TaskAuthorizationUnavailable()
        self.calls.append((task, context))
        self.trace.append("authorize")
        if self.hook is not None:
            await self.hook(task, len(self.calls))
        outcome = self.outcomes.pop(0) if self.outcomes else None
        if isinstance(outcome, Exception):
            raise outcome
# fmt: on


@dataclass
class SpyCache:
    """记录命中/写入/失效的缓存装饰器，断言缓存键隔离而不依赖键的内部格式。"""

    inner: Any
    hits: int = 0
    keys: list[str] = field(default_factory=list)
    invalidations: list[tuple[CallerScope, str]] = field(default_factory=list)

    @property
    def puts(self) -> int:
        return len(self.keys)

    def get(self, key: str) -> SearchPage | None:
        page = self.inner.get(key)
        if page is not None:
            self.hits += 1
        return page

    def put(self, key: str, page: SearchPage) -> None:
        self.keys.append(key)
        self.inner.put(key, page)

    def invalidate_space(self, scope: CallerScope, space_id: str) -> int:
        self.invalidations.append((scope, space_id))
        return self.inner.invalidate_space(scope, space_id)


@dataclass
class MemoryStack:
    services: MemoryServices
    clock: StaticClock
    cache: SpyCache
    external: FakeExternalCleanupPort
    postgres: MemoryPostgres | None = None


def build_stack(  # noqa: PLR0913 - harness exposes injectable test ports
    postgres: MemoryPostgres,
    *,
    clock: StaticClock | None = None,
    external: FakeExternalCleanupPort | None = None,
    actor_verifier: Any = None,
    schedule_background: bool = False,
    authorizer: Any = Ellipsis,
) -> MemoryStack:
    stack = build_stack_from_factory(
        postgres.app_factory,
        clock=clock,
        external=external,
        actor_verifier=actor_verifier,
        schedule_background=schedule_background,
        authorizer=authorizer,
    )
    return replace(stack, postgres=postgres)


def build_stack_from_factory(  # noqa: PLR0913 - harness exposes injectable test ports
    factory: async_sessionmaker[AsyncSession],
    *,
    clock: StaticClock | None = None,
    external: FakeExternalCleanupPort | None = None,
    actor_verifier: Any = None,
    schedule_background: bool = False,
    authorizer: Any = Ellipsis,
) -> MemoryStack:
    """独立进程用同一装配：只依赖 session factory，不依赖 pytest 夹具。"""

    selected_clock = clock or StaticClock()
    cleanup = external or FakeExternalCleanupPort()
    cache = SpyCache(InMemorySearchCache(max_entries=1024))
    services = build_services(
        MemoryServiceDependencies(
            factory=factory,
            clock=selected_clock,
            cache=cache,
            external=cleanup,
            actor_verifier=actor_verifier,
            authorizer=ScriptedTaskAuthorizer() if authorizer is Ellipsis else authorizer,
            schedule_background=schedule_background,
        )
    )
    return MemoryStack(services, selected_clock, cache, cleanup)


def db(stack: MemoryStack) -> MemoryPostgres:
    """pytest 装配的 stack 一定持有 Postgres 句柄；独立进程装配则为 None。"""

    assert stack.postgres is not None
    return stack.postgres


@pytest_asyncio.fixture
async def stack(clean_memory: None, memory_postgres: MemoryPostgres) -> AsyncIterator[MemoryStack]:
    """每个测试一套空库 + 真实服务；缓存与外部清理端口可观测。"""

    yield build_stack(memory_postgres)


class LoopRunner:
    """为同步测试步骤提供持久事件循环；连接始终在同一循环内创建与释放。"""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self._engines: list[Any] = []

    def run(self, coroutine: Any) -> Any:
        return self.loop.run_until_complete(coroutine)

    def factory(
        self, postgres: MemoryPostgres, user: str = "memory_app"
    ) -> async_sessionmaker[AsyncSession]:
        engine = create_async_engine(postgres.url(user), poolclass=NullPool)
        self._engines.append(engine)
        return async_sessionmaker(engine, expire_on_commit=False)

    def close(self) -> None:
        async def dispose() -> None:
            for engine in self._engines:
                await engine.dispose()

        self.run(dispose())
        self.loop.close()


@dataclass
class ApiHarness:
    """真实 FastAPI + 真实服务；缓存与外部清理端口可观测。"""

    app: FastAPI
    client: TestClient
    services: MemoryServices
    identity: ActorIdentity
    cache: SpyCache
    external: FakeExternalCleanupPort


def build_api_harness(
    postgres: MemoryPostgres,
    *,
    identity: ActorIdentity | None = None,
    external: FakeExternalCleanupPort | None = None,
    with_verifier: bool = True,
    schedule_background: bool = False,
) -> ApiHarness:
    """装配 router、服务与认证器；HMAC 密钥通过 app.state 注入，不依赖环境变量。"""

    actor = identity or make_identity()
    verifier = (
        KernelActorVerifier(CallerActorVerifier(actor.fact_source)) if with_verifier else None
    )
    cache = SpyCache(InMemorySearchCache(max_entries=1024))
    cleanup = external or FakeExternalCleanupPort()
    services = build_services(
        MemoryServiceDependencies(
            factory=postgres.app_factory,
            clock=StaticClock(),
            cache=cache,
            external=cleanup,
            actor_verifier=verifier,
            authorizer=ScriptedTaskAuthorizer(),
            schedule_background=schedule_background,
        )
    )
    app = FastAPI()
    app.include_router(router)
    app.state.memory_services = services
    app.state.memory_caller_scope_authenticator = CallerScopeAuthenticator(
        key=HMAC_KEY, clock=lambda: NOW
    )
    return ApiHarness(app, TestClient(app), services, actor, cache, cleanup)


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
    request_id: str | None = None,
) -> dict[str, str]:
    headers = {SCOPE_HEADER: api_token(caller_id=caller_id, scopes=scopes)}
    if assertion is not None:
        headers[ASSERTION_HEADER] = assertion
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    if request_id is not None:
        headers["X-Request-Id"] = request_id
    return headers


async def read_events(
    postgres: MemoryPostgres, caller_id: str = "caller-a"
) -> list[dict[str, Any]]:
    """以管理角色读取 outbox 行，供同事务/回滚/连续性/脱敏断言。"""

    async with postgres.admin_engine.connect() as connection:
        rows = await connection.execute(
            text(
                "SELECT aggregate_id, aggregate_seq, event_type, payload_source, payload_jcs, "
                "payload_hash, occurred_at, event_id, trace_id FROM memory.memory_events "
                "WHERE caller_id = :caller_id ORDER BY aggregate_id, aggregate_seq"
            ),
            {"caller_id": caller_id},
        )
        events: list[dict[str, Any]] = []
        for row in rows:
            payload_source = row[3]
            payload_jcs = bytes(row[4])
            payload_hash = row[5]
            payload = json.loads(payload_source)
            assert canonical_bytes(payload) == payload_jcs
            assert payload_hash == "sha256:" + hashlib.sha256(payload_jcs).hexdigest()
            events.append(
                {
                    "aggregate_id": row[0],
                    "aggregate_seq": row[1],
                    "event_type": row[2],
                    "payload": payload,
                    "payload_source": payload_source,
                    "payload_jcs": payload_jcs,
                    "payload_hash": payload_hash,
                    "occurred_at": row[6],
                    "event_id": row[7],
                    "trace_id": row[8],
                }
            )
        return events


async def count_rows(postgres: MemoryPostgres, table: str) -> int:
    async with postgres.admin_engine.connect() as connection:
        value = await connection.scalar(text(f"SELECT count(*) FROM memory.{table}"))
    return int(value or 0)


async def query_scalar(postgres: MemoryPostgres, statement: str, **params: Any) -> Any:
    """管理角色只读查询，供断言 competing 行数等数据库事实。"""

    async with postgres.admin_engine.connect() as connection:
        return await connection.scalar(text(statement), params)


async def app_count(postgres: MemoryPostgres, table: str, scope: CallerScope) -> int:
    """以 memory_app 连接并设置 caller 身份后计数，用于验证 RLS 可见性。"""

    async with caller_transaction(postgres.app_factory, scope) as session:
        value = await session.scalar(text(f"SELECT count(*) FROM memory.{table}"))
    return int(value or 0)


async def seed_space(
    postgres: MemoryPostgres, scope: CallerScope, space_id: str = "space-1"
) -> None:
    """直接 SQL 写入 active 空间，供批量种子数据满足外键。"""

    async with caller_transaction(postgres.app_factory, scope) as session:
        await session.execute(
            text(
                """
                INSERT INTO memory.memory_spaces (
                    tenant_id, caller_id, space_id, status, retention_days, revision,
                    forgotten_at, created_at, updated_at
                ) VALUES (:tenant_id, :caller_id, :space_id, 'active', NULL, 1, NULL, :now, :now)
                """
            ),
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "space_id": space_id,
                "now": NOW,
            },
        )


@dataclass(frozen=True)
class ItemSeed:
    """直接 SQL 写入 item 所需的最小字段。"""

    space_id: str
    content: str
    importance: int
    kind: str = "semantic"
    valid_until: datetime | None = None


async def seed_items(
    postgres: MemoryPostgres,
    scope: CallerScope,
    entries: Sequence[ItemSeed],
    *,
    item_ids: Sequence[UUID] | None = None,
    scope_columns: Mapping[str, str | None] | None = None,
) -> tuple[UUID, ...]:
    """直接 SQL 批量写入 item（content_tsv 由数据库生成），供 FTS 下推与限额测试使用。"""

    ids = tuple(item_ids) if item_ids else tuple(uuid4() for _ in entries)
    columns = dict(scope_columns or with_scope_ref(None))
    async with caller_transaction(postgres.app_factory, scope) as session:
        for item_id, entry in zip(ids, entries, strict=True):
            await session.execute(
                text(
                    """
                    INSERT INTO memory.memory_items (
                        tenant_id, caller_id, space_id, item_id, kind, content,
                        user_issuer, user_subject, agent_issuer, agent_id,
                        session_issuer, session_id, session_epoch,
                        valid_from, valid_until, importance, status, current_revision,
                        observed_at, created_at, updated_at
                    ) VALUES (
                        :tenant_id, :caller_id, :space_id, :item_id, :kind, :content,
                        :user_issuer, :user_subject, :agent_issuer, :agent_id,
                        :session_issuer, :session_id, :session_epoch,
                        :valid_from, :valid_until, :importance, 'active', 1,
                        :observed_at, :created_at, :updated_at
                    )
                    """
                ),
                {
                    **columns,
                    "tenant_id": scope.tenant_id,
                    "caller_id": scope.caller_id,
                    "space_id": entry.space_id,
                    "item_id": item_id,
                    "kind": entry.kind,
                    "content": entry.content,
                    "valid_from": NOW - timedelta(days=1),
                    "valid_until": entry.valid_until,
                    "importance": entry.importance,
                    "observed_at": NOW,
                    "created_at": NOW,
                    "updated_at": NOW,
                },
            )
    return ids


async def seed_revisions(
    postgres: MemoryPostgres,
    scope: CallerScope,
    space_id: str,
    item_id: UUID,
    *,
    total: int,
) -> None:
    """直接 SQL 把 item 的 revision 日志补齐到 total 条，并把 current 指向最后一条。

    已有 revision（例如 HTTP 创建的 revision 1）保持不变；已有 current 先置 superseded，
    再以一条 generate_series INSERT 补齐，供分页、越界与 100 行上界测试使用。
    """

    async with caller_transaction(postgres.app_factory, scope) as session:
        current_max = int(
            await session.scalar(
                text(
                    "SELECT COALESCE(MAX(revision), 0) FROM memory.memory_revisions "
                    "WHERE tenant_id = :tenant_id AND caller_id = :caller_id "
                    "AND item_id = :item_id"
                ),
                {
                    "tenant_id": scope.tenant_id,
                    "caller_id": scope.caller_id,
                    "item_id": item_id,
                },
            )
            or 0
        )
        if current_max >= total:
            return
        if current_max:
            await session.execute(
                text(
                    "UPDATE memory.memory_revisions SET state = 'superseded' "
                    "WHERE tenant_id = :tenant_id AND caller_id = :caller_id "
                    "AND item_id = :item_id AND state = 'current'"
                ),
                {
                    "tenant_id": scope.tenant_id,
                    "caller_id": scope.caller_id,
                    "item_id": item_id,
                },
            )
        await session.execute(
            text(
                """
                INSERT INTO memory.memory_revisions (
                    tenant_id, caller_id, space_id, item_id, revision, parent_revision,
                    change_type, state, resolution, content, valid_from, valid_until,
                    importance, item_status, reason, actor_ref, created_at
                )
                SELECT
                    CAST(:tenant_id AS text), CAST(:caller_id AS text),
                    CAST(:space_id AS text), CAST(:item_id AS uuid), gs,
                    CASE WHEN gs = 1 THEN NULL ELSE gs - 1 END,
                    CASE WHEN gs = 1 THEN 'create' ELSE 'update' END,
                    CASE WHEN gs = CAST(:total AS integer) THEN 'current' ELSE 'superseded' END,
                    'accepted',
                    '分页记忆修订 ' || CAST(gs AS text),
                    CAST(:now AS timestamptz) - interval '1 day',
                    NULL,
                    1,
                    'active',
                    CASE WHEN gs = 1 THEN 'created' ELSE 'seed' END,
                    'CALLER_ONLY:' || CAST(:caller_id AS text),
                    CAST(:now AS timestamptz)
                FROM generate_series(CAST(:start AS integer), CAST(:total AS integer)) AS gs
                """
            ),
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "space_id": space_id,
                "item_id": item_id,
                "start": current_max + 1,
                "total": total,
                "now": NOW,
            },
        )
        await session.execute(
            text(
                "UPDATE memory.memory_items SET current_revision = :total "
                "WHERE tenant_id = :tenant_id AND caller_id = :caller_id "
                "AND space_id = :space_id AND item_id = :item_id"
            ),
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "space_id": space_id,
                "item_id": item_id,
                "total": total,
            },
        )


def with_scope_ref(identity: ActorIdentity | None) -> dict[str, str | None]:
    """把 actor 维度映射为 memory_items 的 scope 列（CALLER_ONLY 时全部为 NULL）。"""

    if identity is None:
        return dict.fromkeys(
            (
                "user_issuer",
                "user_subject",
                "agent_issuer",
                "agent_id",
                "session_issuer",
                "session_id",
                "session_epoch",
            )
        )
    spec = identity.spec
    return {
        "user_issuer": IDP,
        "user_subject": spec.user_subject,
        "agent_issuer": ISSUER,
        "agent_id": f"agent-{spec.user_subject}",
        "session_issuer": ISSUER,
        "session_id": f"session-{spec.user_subject}",
        "session_epoch": spec.session_epoch,
    }


def other_actor(identity: ActorIdentity, **changes: Any) -> ActorIdentity:
    """派生另一个 actor 身份（默认只换 session epoch），用于缓存键隔离。"""

    return make_identity(replace(identity.spec, **changes))


def make_space(
    caller: CallerScope = CALLER_A,
    space_id: str = "space-1",
    *,
    revision: int = 1,
    status: SpaceStatus = SpaceStatus.ACTIVE,
) -> MemorySpace:
    return MemorySpace(
        caller=caller,
        space_id=space_id,
        status=status,
        retention_days=None,
        revision=revision,
        created_at=NOW,
        updated_at=NOW,
        forgotten_at=None if status is SpaceStatus.ACTIVE else NOW,
    )


def make_event(
    caller: CallerScope = CALLER_A,
    aggregate_id: str = "space-1",
    *,
    event_type: str = "memory.space.created",
    payload: Mapping[str, Any] | None = None,
) -> EventDraft:
    return memory_event(
        caller,
        aggregate_id,
        event_type,
        dict(payload or {"space_id": aggregate_id, "revision": 1}),
        occurred_at=NOW,
    )
