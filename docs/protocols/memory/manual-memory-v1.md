# ARS 手工记忆 API v1

本文说明 D05 切片交付的 `ARS Memory API v1`：caller 内手工写入的记忆纵切，包括 scope 收窄、不可变 revision、同步 tombstone、异步 forget/export 任务与同事务 outbox。权威设计见 [agent-resources-service-design.md](../../agent-resources-service-design.md) 第 3.4、4.2–4.4、5.5、7.3、7.4 节；机器可读接口见 [contracts/openapi/memory.yaml](../../../contracts/openapi/memory.yaml)，任务元数据见 [Task 公共契约 v1](../tasks/v1.md)，Problem Details 与幂等公共规则见 [REST 公共契约 v1](../rest/v1.md)。本文只描述实现边界，实际是否通过以当次测试与 CI 证据为准。

## 1. 结论与边界

- 手工写入不依赖 LLM：episode 追加、item 创建、PATCH、DELETE、forget、export 都是确定性命令；自动抽取、consolidate 与向量/图派生不在本切片，`builtin-memory` 的 `consolidate` 显式拒绝，capabilities 声明 `supports_extraction=false`。
- 所有读写以 `(tenant_id, caller_id)` 的 CallerScope 为边界；user/agent/session 维度只来自已验证的 ActorContext，请求字段只能收窄，不能扩展。
- 每次状态变化都写不可变 MemoryRevision，并与 memory 域 outbox 事件在同一 PostgreSQL 事务提交；事务回滚则 revision、事件与幂等记录一起消失。revision 编号取该 item 的最大编号加一，可能跳号；item 创建、PATCH、删除、resolve 与 forget 还在同一事务提升空间的内容版本 `revision`，使旧的检索缓存项不可达。
- forget 的 tombstone 同步生效并让检索缓存立即失效；外部清理异步执行，通过 `external_cleanup` 与 `compliance` 暴露。导出受 `max_items` 与 1 MiB 上限约束。
- 与知识库的边界：记忆是可遗忘的主体状态，知识库是文档与索引；item 的 provenance 可以引用文档，但两者不共用表，memory search 不是 knowledge query。

## 2. 认证、授权与 scope

### 2.1 caller-scope 令牌

所有端点要求 `X-ARS-Caller-Scope`，格式为 `v1.<b64url(payload)>.<b64url(hmac_sha256)>`，payload 含 `tenant_id`、`caller_id`、`scopes`、`exp`。验签复用 MCP 域的 `CallerScopeAuthenticator` 与同一把 `ARS_CALLER_SCOPE_HMAC_KEY`（只读 import；该跨域依赖应在后续抽取到共享模块）。

- 令牌缺失、无效或过期 → 401 `authentication_required`；验签密钥未配置等令牌服务不可用 → 503 `caller_scope_unavailable`（`retryable=true`，fail closed）。
- 路径 `caller_id` 必须等于令牌 `caller_id`，否则 404 `caller_scope_mismatch`；该检查在任何数据查找之前完成，不泄漏资源存在性。
- 所有端点需要 `memory:caller`；创建空间、forget、export、下载导出产物、读取 revision 与 resolve 另需 `memory:admin`。缺少任一所需 scope → 403 `permission_denied`，错误不指明缺少哪一项。
- 令牌原文只进入单向摘要 `credential_generation_digest = sha256("memory-credential/v1" || canonical_bytes({"token": <原文>}))`，不进入日志、视图、事件或任务。

### 2.2 Actor assertion 与 CALLER_ONLY

可选 `X-ARS-Actor-Assertion`（compact JWS，Ed25519）由 `ActorVerifier` 端口验证；默认实现 `KernelActorVerifier` 包装 F06 的 `CallerActorVerifier`，固定 audience `ars://resource/memory`、workspace `memory`。默认容器注入 `KernelActorVerifier(CallerActorVerifier(SessionIdentityFacts(factory)))`，事实查询按次开启数据库会话。

- 无 assertion → `CALLER_ONLY`：ActorContext 的 end_user、agent、session 全部为空，不触碰身份事实源；容器没有配置 verifier 时同样正常处理。
- 带 assertion 但容器未配置 verifier → 503 `actor_verification_unavailable`。
- F06 的 `IdentityVerificationError`（签名、audience、有效期、撤销、事实源失败等）→ 401 `authentication_required`，不向前端泄漏原因；事实源不可用时带 assertion 的请求 fail closed。
- `authz_context_hash = actor.authorization_context_digest`，含凭证代际，随令牌轮换变化；可用于请求级缓存、审计与当前上下文完整性核对，但任务重验不要求它等于旧 binding 值，也不作为稳定 owner 等价条件；`task_owner_identity_digest` 按公共 identity 契约对 workspace=`memory`、domain=`memory`、provider `builtin-memory@1.0.0` 派生，作为任务的长期 owner 摘要，令牌轮换不改变它。

### 2.3 scope 收窄规则

- item 的 `scope` 由 `MemoryScopeRef.from_actor(actor)` 派生：end_user → user、agent → agent、session → session，每个维度成组出现。`ItemCreateIn`、`ItemPatchIn` 没有 scope 字段（`extra="forbid"`），PATCH 不改变 scope。
- `CALLER_ONLY` 只能写 caller 级 item（三个维度全空），检索时不能带任何 user/agent/session 过滤。
- 检索过滤 `user/agent/session` 每项为 null 或与已验证 actor 的对应维度逐字段相等；指向其他维度（包括 actor 自身没有的维度）→ 403 `scope_violation`。过滤只能收窄，绝不能扩展。
- 收窄后的可见性已下推到 SQL：actor 某维度为空 → item 该维度必须为空；actor 有该维度且未带过滤 → item 该维度为空或相等；带过滤 → 必须相等。因此未带过滤时，caller 级 item 对该 caller 的所有 actor 可见。
- 按 id 的 `GET`、`PATCH`、`DELETE` 复用同一可见性规则：actor 缺少的维度，item 必须为空，否则与不存在一样返回 404 `item_not_found`。例如 `CALLER_ONLY` 主体不能按 id 读取带 user/agent/session 维度的 item，user 维度的 actor 也不能按 id 访问其他 user 的 item。
- admin 的 revisions 审计与 resolve 是 caller 级管理语义，不受 actor 维度限制：只要持有 `memory:admin`，就能读取该 caller 内任何 item 的 revision 并解决其 competing revision。
- actor 可见性只约束 item 的读取与检索；revision 历史与导出产物是 caller 级管理数据，仅 `memory:admin` 可读。`CALLER_ONLY` 只能看 caller 级条目这一表述只对 item 读取与检索成立。
- Episode 没有 user/agent/session 维度，只属于 caller 与 space；其 `actor.kind/actor_ref` 是请求声明的事件参与者元数据，不派生 scope，也不参与授权。

### 2.4 建模决定及其局限

caller-scope 令牌的认证主体建模为 caller 自身：`authenticated_client_id = caller_id`。令牌只声明 tenant、caller 与 scope，不携带 OAuth client、API key 或 SDK 实例等更细身份，因此本切片不提供更细的 client 身份。后果是同一 caller 下的所有 client 共享同一主体；同一 actor 下共享同一 `owner_digest` 与同一幂等键空间 `(tenant_id, caller_id, operation, principal_digest, idempotency_key)`（`principal_digest` 由已验证 actor 派生，见第 3.3 节），无法按 client 隔离或归因。Foundation 凭证与真实 client 身份的接入见 UNCOVERED。

## 3. Public API

路由前缀 `/api/v1`，tag `memory`，operationId 为 snake_case。"admin" 表示 `memory:caller` + `memory:admin`，"caller" 表示 `memory:caller`。路径标识符匹配 `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$`；item/episode/task 为 UUID，revision 为 ≥1 的整数。

| 方法 | 路径 | operationId | scope | Idempotency-Key | 成功 | 关键语义 |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/callers/{caller_id}/memory-spaces` | `create_space` | admin | 必填 | 201 SpaceView | 创建空间，`revision=1`；已存在 → 409 `space_already_exists` |
| GET | `/callers/{caller_id}/memory-spaces/{space_id}` | `read_space` | caller | – | 200 SpaceView | forgotten 空间仍返回 200（`status=forgotten`）；不存在 → 404 `space_not_found` |
| POST | `/callers/{caller_id}/memory-spaces/{space_id}/episodes` | `append_episode` | caller | 必填 | 201 EpisodeView | 锁空间；非 active → 409 `space_not_active`；`observed_at` 取服务端时钟 |
| GET | `/callers/{caller_id}/memory-spaces/{space_id}/episodes/{episode_id}` | `read_episode` | caller | – | 200 EpisodeView | episode 必须属于路径中的 space 且空间 active，否则 404 `episode_not_found` |
| POST | `/callers/{caller_id}/memory-items` | `create_item` | caller | 必填 | 201 ItemView | scope 来自已验证 actor；revision 1 为 `create/current/accepted`；提升 space revision |
| GET | `/callers/{caller_id}/memory-items/{item_id}` | `read_item` | caller | – | 200 ItemView | 不在 actor 可见范围、forgotten/tombstoned 或空间 forgotten → 404 `item_not_found` |
| PATCH | `/callers/{caller_id}/memory-items/{item_id}` | `patch_item` | caller | 必填 | 200 ItemView | 仅限 actor 可见且 active 的 item；`expected_revision` 等于当前 revision → 新 current；否则写 competing revision 并返回 409 `revision_conflict`（同键重放同一 409） |
| DELETE | `/callers/{caller_id}/memory-items/{item_id}` | `delete_item` | caller | 必填 | 200 ItemView | 仅限 actor 可见的 item；body `{reason}`；同步 tombstone；已 forgotten → 返回当前视图且不新增 revision/事件 |
| GET | `/callers/{caller_id}/memory-items/{item_id}/revisions` | `read_revisions` | admin | – | 200 RevisionListView | `after_revision`（默认 0，0..9223372036854775807）与 `page_size`（1..100，默认 100）keyset 分页，单页最多 100 条；响应含 `next_after_revision`（非空当且仅当还有下一页，等于本页末条 revision）；越界空页 200、不存在/跨 caller 404、非法参数 422；含 competing 与 rejected；forgotten item 与 forgotten 空间内的 item 仍可审计读取 |
| POST | `/callers/{caller_id}/memory-items/{item_id}/revisions/{revision}:resolve` | `resolve_revision` | admin | 必填 | 200 ItemView | caller 级管理语义；目标必须是 pending 的 competing revision，forgotten item → 404 `item_not_found`；accepted 要求 `expected_current_revision` 等于当前 revision |
| POST | `/callers/{caller_id}/memory-search:query` | `search_memory` | caller | – | 200 SearchPageView | 无副作用，不要求 Idempotency-Key；forgotten 空间返回空页 |
| POST | `/callers/{caller_id}/memory-spaces/{space_id}:forget` | `forget_space` | admin | 必填 | 202 TaskView + Location | 同步 tombstone 全部未 forgotten 的 item，空间置 forgotten，任务 queued |
| POST | `/callers/{caller_id}/memory-spaces/{space_id}:export` | `export_space` | admin | 必填 | 202 TaskView + Location | 空间非 active → 409 `space_not_active` |
| GET | `/callers/{caller_id}/memory/tasks/{task_id}` | `read_task` | caller | – | 200 TaskView | 跨 caller → 404 `task_not_found` |
| GET | `/callers/{caller_id}/memory/tasks/{task_id}/export` | `read_export` | admin | – | 200 ExportDocument | 仅 `memory:admin`；仅 `memory:caller` → 403 `permission_denied`；非 export、未 succeeded 或无 artifact → 409 `export_not_ready` |
| GET | `/callers/{caller_id}/memory/capabilities` | `read_capabilities` | caller | – | 200 CapabilitiesView | 返回与 MemoryProviderSPI 同源的冻结六字段能力声明；不依赖 space 或 caller，只要求 `memory:caller` |

### 3.1 请求模型

所有模型 `extra="forbid"`；键默认必填，可空字段必须显式传 `null`（ItemPatchIn 的可变字段除外）；datetime 必须带时区，naive 值 → 422。

| 模型 | 字段与约束 |
| --- | --- |
| SpaceCreateIn | `space_id`；`retention_days` 为 null 或 1..36500 |
| EpisodeAppendIn | `actor{kind, ref(1..255)}`、`occurred_at`、`source_ref(1..1024)`、`sensitivity`、`content(1..16384)` |
| ItemCreateIn | `space_id`、`kind`、`content(1..16384)`、`valid_from`、`valid_until`（可为 null）、`importance(0..100)`、`provenance[≤16]{source_kind, source_ref(1..1024), episode_id}`；`episode_id` 必须且只能在 `source_kind=episode` 时出现 |
| ItemPatchIn | `expected_revision≥1`、`reason(1..512)` 必填；`content`、`valid_from`、`valid_until`、`importance` 可选但至少提供一个，`content`/`valid_from`/`importance` 不能为 null，`valid_until` 显式 null 表示清空 |
| ItemDeleteIn | `reason(1..512)` |
| ResolveIn | `resolution`（accepted/rejected）、`expected_current_revision≥1`、`reason(1..512)` |
| SearchIn | `space_id`、`as_of`（可为 null）、`valid_only`、`top_k(1..100)`、`query`（可为 null，否则 1..1024）、`kind`、`user`、`agent`、`session`（后四项可为 null），全部键必填 |
| ForgetIn / ExportIn | `reason(1..512)` / `max_items(1..1000)` |

`valid_only=true` 必须带 `as_of`，`valid_only=false` 时 `as_of` 必须为 null；`query` 非空；`valid_until` 必须晚于 `valid_from`；user/agent/session 过滤对象的字段各不超过 255 字符。所有自由文本字段拒绝 NUL 字符（`\x00`）。违反以上规则 → 422 `invalid_request`。

### 3.2 响应视图

时间为 RFC3339 UTC（保留微秒），UUID 为字符串。

- SpaceView：`{space_id, status, retention_days, revision, created_at, updated_at}`。
- EpisodeView：`{episode_id, space_id, actor{kind, ref}, occurred_at, observed_at, source_ref, sensitivity, content, content_digest}`。
- ScopeView：`{user{issuer, subject}|null, agent{issuer, id}|null, session{issuer, id, epoch}|null}`。
- ItemView：`{item_id, space_id, kind, content, scope, valid_from, valid_until, importance, status, revision, observed_at, created_at, updated_at, tombstoned_at, provenance[...]}`；ProvenanceView 为 `{provenance_id, source_kind, source_ref, episode_id}`。
- RevisionView：`{revision, parent_revision, change_type, state, resolution, content, valid_from, valid_until, importance, item_status, reason, actor_ref, created_at}`。
- RevisionListView：`{item_id, revisions[...], next_after_revision}`；`next_after_revision` 为 required nullable：非空当且仅当还有下一页，值等于本页最后一条 revision（可直接作为下一次 `after_revision`）；末页（含恰好装满 100 条）与越界空页为 null，`revisions` 最多 `page_size` 条。
- SearchItemView：ItemView 去掉 `provenance`、`tombstoned_at`、`created_at`；SearchPageView 为 `{space_id, space_revision, items}`。
- TaskView：见第 6.5 节，必须通过 `contracts/common/task.schema.json`。
- ExportDocument：`{schema_version: "1.0.0", space_id, generated_at, item_count, items: [{item: ItemView, revisions: [RevisionView]}]}`。
- CapabilitiesView：`{provider_id, protocol_version, supports_vector_search, supports_extraction, supports_external_forget, max_top_k}`；与 `MemoryProviderSPI.capabilities()` 输出逐字段同源（单一真值 `ars.domains.memory.domain.capabilities`），冻结六字段、不随 caller 或 space 变化，`max_top_k` 为整数。

### 3.3 Idempotency-Key

- 带 Idempotency-Key 的端点缺失该 header → 400 `idempotency_key_required`；不匹配 `^[A-Za-z0-9._:-]{1,255}$` → 422 `invalid_request`。
- 键空间为 `(tenant_id, caller_id, operation, principal_digest, idempotency_key)`，operation 取 `space.create`、`episode.append`、`item.create`、`item.patch`、`item.delete`、`item.resolve`、`space.forget`、`space.export`。`principal_digest` 是由已验证 ActorContext 派生的 `task_owner_identity_digest`（与任务的长期 owner 摘要相同）：令牌刷新不改变它，end_user、agent、session 或 delegation 变化即改变它。因此同一 caller 下不同 actor 使用相同的键字符串属于不同的键空间，既不重放也不返回 409。
- 与设计 4.1 的 OpenAI-compatible profile 不同：该入口的键空间含 `credential_id` 与 `authz_context_hash`（含短期凭证代际），保留 24 小时；原生 REST 按 [REST 公共契约 v1](../rest/v1.md) 的 "caller + principal + operation + key" 实现，principal 取稳定主体摘要。理由是设计第 3.4 节把 `authz_context_hash` 定义为含凭证代际的请求级摘要，适合缓存与 admission，不适合作为跨令牌轮换的长期键；原生 REST 用稳定摘要划分键空间，合法的令牌轮换不会让重试失去重放，actor 变化仍然隔离。
- `request_hash = digest({"operation", "request"})`，request 只包含实际提供的字段：PATCH 省略字段与显式 `null` 得到不同哈希。
- 同键同请求 → 原状态码与原响应体（包括原 202 与原 TaskView），不重复写入，不产生新事件；同键不同请求 → 409 `idempotency_key_conflict`。
- 执行前对完整键取事务级 advisory lock，同键并发被串行化：同键同体的并发请求只执行一次，另一方在锁释放后读到已提交记录并重放；同键异体则后者收到 409。
- 幂等记录、业务写入与 outbox 在同一事务提交；事务回滚则没有幂等记录。只有成功结果与 `revision_conflict` 的 409 会被记录；其他 4xx 在事务内抛出并回滚，不进入幂等记录。
- `revision_conflict` 的 409 与 competing revision、事件在同一事务提交；同键重放返回同一个 409（code、status 与 extensions 相同，`request_id` 属于本次请求），不新增 competing revision。调用方应基于返回的 `current_revision` 重新发起。
- forget 的同步事务会删除该空间内命令产生的幂等响应记录（它们是含正文的派生副本），因此 forget 之后同键重放不会读回已遗忘内容，而是按重复 forget 处理：返回该空间最新的 forget 任务（202），不产生新事件；用不同键再次 forget 也是同样结果。除此之外本切片不清理 `memory.memory_idempotency`，没有 TTL 或保留期策略。

### 3.4 错误

非流式错误为 RFC 9457 `application/problem+json`，形状由 `contracts/common/problem-details.schema.json` 冻结：`{type: "urn:ars:problem:<code>", title, status, detail, code, request_id, retryable, retry_after_ms?, details?, extensions?}`。`request_id` 取合法的 `X-Request-Id`（匹配 `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$`），否则生成随机 UUID；`retry_after_ms` 只随 `retryable=true` 出现；`details` 只随 422 字段错误出现，最多 32 项，只含 `field/code/message`；领域错误附带的 revision 信息放在 `extensions["com.omniagent.ars/memory"]`。Pydantic 校验失败的 `input` 与 `ctx` 一律丢弃。

| code | status | retryable | 触发 |
| --- | --- | --- | --- |
| `authentication_required` | 401 | – | 令牌缺失/无效/过期，或 actor assertion 验证失败 |
| `permission_denied` | 403 | – | 缺少 `memory:caller` 或 `memory:admin` |
| `scope_violation` | 403 | – | 检索过滤试图扩展已验证 actor 的 scope |
| `caller_scope_mismatch` | 404 | – | 路径 caller 与令牌 caller 不一致 |
| `space_not_found` / `episode_not_found` / `item_not_found` / `revision_not_found` / `task_not_found` | 404 | – | 资源不存在、跨 caller 或已被隐藏 |
| `idempotency_key_required` | 400 | – | 必填端点缺少 Idempotency-Key |
| `invalid_request` | 422 | – | 请求模型、路径或参数校验失败 |
| `idempotency_key_conflict` | 409 | – | 同键不同请求 |
| `space_already_exists` | 409 | – | 创建已存在的空间 |
| `revision_conflict` | 409 | – | PATCH 的 `expected_revision` 不等于当前 revision，或 resolve 的 `expected_current_revision` 不等于当前 revision；`extensions["com.omniagent.ars/memory"]` 含 `current_revision`，PATCH 冲突另含 `competing_revision` |
| `space_not_active` | 409 | – | 对 forgotten 空间追加 episode、创建 item 或 export |
| `export_not_ready` | 409 | – | 任务不是 export、未 succeeded 或没有 artifact |
| `stale_lease` | 409 | – | 后台写回时 lease 已不属于当前 worker；不在正常 HTTP 路径出现 |
| `space_unavailable` | 503 | 是 | 服务容器未装配，或锁内空间状态出现不一致 |
| `actor_verification_unavailable` | 503 | – | 请求带 assertion 但容器未配置 verifier |
| `caller_scope_unavailable` | 503 | 是 | caller-scope 令牌服务不可用 |

错误 `detail` 与 `details` 不得包含记忆正文、令牌或 assertion；其他异常不被路由捕获。

## 4. Revision 与 provenance

- revision 行只能插入；`state/resolution` 只在 supersede 与 resolve 时更新，内容字段不可变。数据库层分两层强制：`memory_app` 仅有 `UPDATE (state, resolution)` 列级授权，其余 15 列的任何 UPDATE 与 DELETE 在授权层以 SQLSTATE `42501`（insufficient_privilege）拒绝，不会到达 trigger；对仍持有 DML 权限的角色（表 owner `memory_migrator` 与超级用户），`memory_revisions_immutable` trigger 对除 `state, resolution` 外任一列的变更与 DELETE 以 SQLSTATE `55000` 拒绝。revision 1 为 `create/current/accepted`，`reason="created"`。
- 编号规则：每次写入都取该 item 的 `MAX(revision)+1`。competing revision 会占用编号但不改变 item，所以合法 PATCH、forget、resolve 之后的编号可能跳号；`item.revision` 始终指向当前 current revision 的编号。
- 锁序统一为 space → item：PATCH、DELETE、resolve、forget 与 export 都先以 `FOR UPDATE` 锁定 space 行，再锁定 item 行，避免与检索的 `FOR SHARE` 或其他写入形成交叉锁序；任务事件写入前同样持有 space 聚合行锁。同键并发与同名 space 的并发创建由 advisory lock 串行化。
- PATCH 且 `expected_revision == item.revision`：旧 current → superseded；写新 current（`update`；若把 `valid_until` 设到当前时刻及之前则为 `invalidate`，item `status=invalidated`）；item 行按 `expected_revision` CAS 更新，并在同一事务提升 space revision。
- PATCH 且不匹配：item 行不变；写 competing revision（`conflict/competing/pending`，`parent_revision=expected_revision`，内容为"当前内容应用本次变更"的候选）与 `memory.item.conflicted` 事件，并把 409 problem 视图写入幂等记录；三者同事务提交后返回 409 `revision_conflict`。
- invalidated item 不能再 PATCH（404 `item_not_found`），也不能作为 accepted resolve 的对象；它仍可被 DELETE 进入 forgotten，也被空间 forget 与 export 覆盖。
- DELETE：旧 current → superseded；写 `forget/current/accepted`、`item_status=forgotten`；item `status=forgotten`、`tombstoned_at=now`，编号取 `MAX+1`；同一事务提升 space revision。
- resolve：forgotten item → 404 `item_not_found`。目标必须是 `competing` 且 `resolution=pending` 的 revision，已 accepted/rejected 的 competing 再次 resolve → 404 `revision_not_found`。accepted 要求 item active 且 `expected_current_revision == item.revision`：旧 current → superseded，competing 的 `resolution=accepted`（state 仍为 competing），以其内容、时效、importance 与 item_status 生成新的 current revision（`resolve`，parent 为旧 current，编号取 `MAX+1`），item 行更新并提升 space revision。rejected 只把 competing 的 `resolution` 置为 rejected，item 不变。两者都写 `memory.item.revision_resolved`。`expected_current_revision` 不匹配时与 PATCH 冲突一样，把 409 写入幂等记录后返回 `revision_conflict`（extensions 只含 `current_revision`）。
- `actor_ref` 记录为 `<actor source>:<actor subject>`，CALLER_ONLY 时退回 caller_id，最长 255。
- provenance：`source_kind ∈ {episode, document, external}`，最多 16 条；episode 来源必须带 `episode_id`，其他两类必须为 null。创建 item 时 episode 来源必须在同一 caller 下存在且与 item 同 space，否则 404 `episode_not_found`；数据库外键 `(tenant_id, caller_id, space_id, episode_id)` 再次保证同 space。`document` 与 `external` 的 `source_ref` 只是引用字符串，本切片不解析，也不校验知识库文档是否存在。
- 审计分页与存在性：`GET .../revisions` 使用 keyset `after_revision`（返回 `revision > after_revision` 的行，默认 0、下限 0、上界 `9223372036854775807` 即 PostgreSQL bigint 最大值）与 `page_size`（1..100，默认 100）；单页最多 100 条，服务端至多读取 `page_size + 1` 行以探测下一页。存在性以该 caller 的 revision 日志为准（与仓内其他审计路径一致）：当页为空时以首行查询（`ORDER BY revision LIMIT 1`）区分——item 不存在、跨 caller（RLS 不可区分）或只有 item 行而无任何 revision 日志的异常数据 → 404 `item_not_found`；存在但 `after_revision` 已到/超过末尾 → 200 空页。forgotten item 与 forgotten 空间内的 item 仍可审计读取，仅分页与 `next_after_revision` 生效。参数非整数、bool 或越界（`page_size` 为 0 或 101、`after_revision` 为负数或大于 bigint 最大值）→ 422 `invalid_request`（details 字段为 `query.page_size` / `query.after_revision`）；Python 服务与 SPI 调用传入非法值抛 `InvalidRequest`。
- `after_revision` 是公开单调整数 keyset，不是授权凭据：每次请求仍完整认证、校验 `memory:admin`、校验路径 caller 与令牌一致并由 RLS 限定 caller；revision 行只插入、不可删除或改写（见 §8），所以 keyset 单调稳定。这是对设计文档 §4.4 与 [REST 公共契约 v1](../rest/v1.md) 通用 opaque 签名 cursor 规则的有意偏离（与 MCP `events:replay` 的公开 `after_revision` 同形），因此不需要签名 cursor 或 HMAC key。续页期间新增 revision 会出现在后续页，不承诺跨页快照一致性（审计列表语义）。导出仍读取全部 revision（§6.4），不受分页上界影响。

## 5. 检索

### 5.1 时间语义

- `occurred_at` 是 episode 事件发生的业务时间，由客户端声明；`observed_at` 是服务端记录时间。两者分别返回，防止用写入时间冒充事实发生时间。item 的 `observed_at` 为创建时间。
- item 的 `valid_from/valid_until` 是业务有效期 `[valid_from, valid_until)`；`valid_until` 为 null 表示无上限。
- `valid_only=true` 必须带 `as_of`，只返回 `valid_from <= as_of` 且 `valid_until` 为 null 或 `valid_until > as_of` 的 item；`valid_only=false` 时 `as_of` 必须为 null，不做有效期过滤。
- 无论是否 `valid_only`，只返回 `status=active` 且未 tombstone 的 item。把 `valid_until` 设到当前时刻及之前的 PATCH 会立即把 item 置为 invalidated。

### 5.2 全文检索

- `memory_items.content_tsv` 是 `to_tsvector('simple', content)` 的 STORED 生成列，带 GIN 索引；查询使用 `plainto_tsquery('simple', :query)`。
- caller 可见性、scope 收窄、kind、有效期、tombstone 过滤与 `LIMIT top_k` 全部在同一条 SQL 中下推，不会先取 top_k 再在内存过滤。有 query 时按 `ts_rank DESC, importance DESC, updated_at DESC, item_id` 排序；无 query 时按 `importance DESC, updated_at DESC, item_id`。
- `simple` 是 PostgreSQL 内建配置：不做词干还原，没有停用词，也没有 CJK 分词。连续 CJK 文本不会被切分为词，中文检索只能命中与存储 token 一致的文本，召回率有限。CJK 分词、pgvector、语义检索与 rerank 不在本切片。

### 5.3 缓存与 tombstone 失效

- 搜索缓存是进程内有界 LRU（默认 1024 项），没有 TTL 与单飞；正确性不依赖缓存。
- 缓存键为 `digest({authz_context_hash, scope: {tenant_id, caller_id, space_id, ref, user, agent, session}, space_revision, query: {space_id, as_of, valid_only, top_k, query, kind}})`，同时包含凭证代际、完整 scope（含过滤）、空间版本与全部查询参数，任一不同即不命中。
- `space_revision` 是空间的内容版本围栏：item 创建、PATCH、DELETE、resolve 与 forget 都在各自的写事务内以 `FOR UPDATE` 锁定空间行并把 `revision+1`；episode 追加不改变它，因为 episode 不参与检索。检索事务以 `SELECT revision ... FOR SHARE` 读取该版本，与写入互斥：写入先提交则检索读到新版本，检索先持有 SHARE 锁则写入等待其结束后再提交。
- 因此任何写入或 forget 提交后，旧缓存项因键中的 `space_revision` 不再可达；跨进程也无需失效广播：进程 2 写入或 forget 后，进程 1 保留的旧键条目无法再被命中，回源得到新状态。forget 提交后还会调用 `cache.invalidate_space(caller, space_id)` 提前回收本进程内存。
- forgotten 空间的检索直接返回 `{space_id, space_revision, items: []}`，既不读也不写缓存。
- tombstone 的同步语义：DELETE 与 forget 在命令事务内写 item `status=forgotten`、`tombstoned_at` 与 forget revision 并提交。提交后 `GET item` 返回 404，检索不再返回该 item，revision 审计读取仍可用。

## 6. forget 与 export 任务

### 6.1 状态机与 lease

```
queued --claim--> running --finish--> succeeded | failed
```

- memory 只使用公共 Task 契约中的 `queued`、`running`、`succeeded`、`failed` 四个状态；没有 cancel、input_required 或 outcome_unknown。
- 创建：forget/export 命令事务内插入 `status=queued`、`attempt=0`、lease 字段为空、`deadline_at = now + 1h` 的任务，并写 `memory.task.updated`；202 的响应体是 TaskView，`Location: /api/v1/callers/{caller_id}/memory/tasks/{task_id}`。
- 认领在独立事务中执行：`lease_seconds` 必须是非 bool 整数且位于 1..3600，默认 60 秒；应用入口与 PostgreSQL 函数 `memory.lease_deadline` 均拒绝非法值。只有 `deadline_at > now` 且任务为 queued 或 running 且 lease 已过期时可认领；认领写入 `attempt+1`、`lease_epoch+1`、`fencing_epoch+1`，并把 `lease_expires_at` 截断为 `min(deadline_at, now + lease_seconds)`，所以恒有 `acquired_at < lease_expires_at <= deadline_at`。认领失败不执行任务；deadline 已到的任务不得认领。
- `renew` 只允许当前 owner、`lease_epoch`、`fencing_epoch` 均匹配且 lease 尚未过期的 running 任务调用；它不会缩短现有 expiry，而是更新为 `min(acquired_at + 3600s, max(当前 expiry, min(deadline_at, now + lease_seconds)))`、更新 heartbeat，但不改变 attempt 或两代 epoch。已过期 lease 不得续租；lease 被接管后，旧 owner 的 renew 或 finish 均返回稳定 `stale_lease`。
- 新 expand 迁移在真实 `memory_migrator` runner 事务内仅临时 `NO FORCE ROW LEVEL SECURITY`，以表 owner 回填历史 queued/running 行后在同一事务恢复强 RLS；迁移与运行时 claim/renew/finish 均把到期 queued/running 任务按 `lease_deadline_exceeded` fail-close，未启动即 failed 的任务保留 `started_at=NULL`。运行时 fail-close 在持 space 聚合锁的同一事务恰好追加一次 `memory.task.updated`，无变化不写事件；提交收敛后才以 `StaleLease` 拒绝原操作。约束上线后，到期任务仍不得 claim。
- 执行阶段不持有任务行锁；外部 provider 或导出读取抛出的任何异常都转为 `failed`，`error_code` 为 `<kind>_failed`，不记录异常文本。
- 写回按 `(task_id, lease_owner, lease_epoch, fencing_epoch)` 且 `lease_expires_at > finished_at` 条件更新 status、external_cleanup、result_ref、error_code、finished_at 并清空 lease；即使尚无新 owner 接管，过期 lease 也不能写回。影响行数不为 1 时抛 `StaleLease`，旧 owner 不能覆盖新 owner 的结果。导出 artifact 与 succeeded 状态在同一事务写入。
- 命令提交后在同一进程以 `asyncio.create_task` 执行 `run_once`；后台异常只记录异常类型名。本切片没有持久 worker、重试队列或周期调度器。

### 6.2 external_cleanup 与 compliance

| external_cleanup | 含义 |
| --- | --- |
| `pending_reconciliation` | forget 任务已创建，外部清理尚未执行 |
| `not_required` | 无需外部清理（export 任务，或没有外部 provider） |
| `confirmed` | 外部 provider 已确认删除 |
| `unconfirmed` | 外部 provider 无法确认删除 |

- `compliance = non_compliant` 当且仅当 `kind=forget` 且 `external_cleanup=unconfirmed`，否则为 `compliant`；该字段位于 TaskView 的 `extensions["com.omniagent.ars/memory"]`。
- 持续对账由 `ConsolidationService.run_pending(scope, space_id, owner, lease_seconds=60)` 表达：列出该空间 `kind=forget` 且 `external_cleanup ∈ {pending_reconciliation, unconfirmed}` 的任务；每项先在独立事务按与 finish 相同的锁序锁 space 聚合行，再 claim `memory_task_reconciliation_leases`（每任务一行、caller RLS、`memory_app` 仅有 SELECT/INSERT/UPDATE）。`lease_seconds` 与任务 lease 同域校验为 1..3600，首 claim epoch=1，过期或已完成 lease 再 claim 时单调 +1；expiry 截断到 task deadline 且不超过 `acquired_at + 3600s`。claim 提交后才调用 `ExternalCleanupPort.forget`，外部调用期间不持有数据库事务锁；相同 live lease 的其他 reconciler 返回 0 且不调用 provider。原始 task lease 与 reconciliation lease 共享 space 聚合锁串行，有 live task lease 的 running forget 任务在首次 claim 和冲突接管两条路径上都不得被对账 claim，confirmed 任务不得再被 `run_once`/`run_pending` 重领。task claim、task renew 与对账 renew 均在成功取得 space 聚合锁后重新读取当前时钟，并将同一时间一致传入 SQL、deadline/expiry fail-close 与 heartbeat/expiry 计算；跨 deadline 的 claim 返回空且不调用 provider，跨 expiry 的 renew 抛 `StaleLease` 且不延长 lease。普通 task renew 与对账 renew 均拒绝对方 live lease（即使调用携带接管前捕获的 `now`），续租只允许当前 owner、epoch、未完成且未过期的自身 lease，保持不缩短 expiry 并更新 heartbeat；普通 task finish 与对账 finish 都在取得 space 聚合锁后才读取时钟，finish 仅在当前 owner/epoch 的 lease 仍有效且 task 未到 deadline 时，在同一事务 CAS 写回 `external_cleanup`、完成对应 lease 并恰好写一次 `memory.task.updated`（对账附带 `reconciled_by`）。confirmed 是单调吸收态，任何普通或迟到的任务 finish 都不得降级；queued/running 在 confirmed 时统一收口为 succeeded，queued 不伪造 `started_at`，已有 failed 保持 failed，并清任务 lease、补 `result_ref`/`finished_at`。并发或过期接管后的旧 owner 迟到 renew/finish（含原 task worker 的 finish）抛 `StaleLease` 且不回退 confirmed；`run_pending` 对单个任务遇到的 `StaleLease` 回滚该任务事务后继续处理同批剩余候选，批次结束后再抛出；provider 异常或 worker 中断保留未 confirmed 任务和活动/过期 lease，供 deadline 前的后一轮按更高 epoch 回收。外部 provider 自身仍须幂等，fencing 不撤回已发出的请求。本切片只提供入口，不自动周期调用。
- 默认 `NoExternalMemoryProvider` 直接返回 `not_required`；真实外部 provider 的删除确认见 UNCOVERED。

### 6.3 forget

- 同步部分（命令事务）：锁空间。已 forgotten → 返回该空间最新的 forget 任务（202），不写新 revision 或事件；否则对全部未 forgotten 的 item（active 与 invalidated）写 tombstone 与 forget revision（reason 为请求 reason，事件 `reason_code=space_forget` 并带 task_id），空间 `status=forgotten`、`forgotten_at=now`、`revision+1`，插入任务，写 `memory.space.forgotten{task_id, tombstoned_items}` 与 `memory.task.updated`。同一事务删除该空间内命令产生的幂等响应记录，避免重放读回已遗忘内容。
- 提交后：`cache.invalidate_space`，并调度后台任务。
- 异步部分：`external.forget(space_id, item_ids=())` 返回 outcome；成功 → `succeeded`，`external_cleanup=outcome`，`result_ref=ars://memory/forget/{task_id}`；异常 → `failed`，`error_code=forget_failed`。
- 幂等：forget 提交前同键同体重放原 202、同键异体 409；提交后该空间的幂等记录已随事务删除，同键重放与不同键重复 forget 一样返回最新 forget 任务（202），不产生新事件。

### 6.4 export

- 创建：空间必须 active；任务 `external_cleanup=not_required`，记录 `max_items`；202。
- 执行：读取空间内全部未 forgotten 的 item（active 与 invalidated，不含 forgotten）的当前视图、provenance 与全部 revision，按 item_id 排序。item 数超过 `max_items` 或 `canonical_bytes(document)` 超过 1 048 576 字节 → `failed`，`error_code=export_limit_exceeded`，不写 artifact；否则写 artifact 并 `succeeded`，`result_ref=/api/v1/callers/{caller_id}/memory/tasks/{task_id}/export`。
- 1 MiB 上限在完整构建文档之后才检查；单个 item 的 revision 数没有上限，所以该上限约束产物大小，不约束导出过程的内存峰值。
- 下载：需要 `memory:admin`，与创建 export、读取 revisions 审计是同一权限边界；仅 `memory:caller` 的主体凭 task_id 下载 → 403 `permission_denied`。任务不存在或属于其他 caller → 404 `task_not_found`；任务不是 export、未 succeeded 或 succeeded 但没有 artifact → 409 `export_not_ready`。artifact 与任务一样按 caller RLS 隔离。

### 6.5 TaskView 与 Location

- Location 为 `/api/v1/callers/{caller_id}/memory/tasks/{task_id}`，与 Task 公共契约的 `/api/v1/callers/{caller_id}/{domain}/tasks/{task_id}` 一致。
- TaskView 必须通过 `contracts/common/task.schema.json`：`task_id、tenant_id、caller_id、domain="memory"、operation（即 kind）、status、request_hash、task_owner_identity_digest、authz_context_hash、attempt、created_at、updated_at、deadline_at` 必填；`started_at/finished_at` 在相应阶段出现；`lease{lease_owner, lease_epoch, fencing_epoch, acquired_at, lease_expires_at, heartbeat_at}` 仅 running 时出现；`result_ref` 仅 succeeded；`error` 仅 failed，为 ProblemDetails（`code=error_code`、`retryable=false`，`export_limit_exceeded` 的 status 为 422，其余为 500）。
- `extensions["com.omniagent.ars/memory"] = {space_id, kind, external_cleanup, compliance, max_items}`。
- `request_hash`：forget 为 `digest({space_id, reason})`，export 为 `digest({space_id, max_items})`。
- 读取任务元数据只需 `memory:caller`（TaskView 不含正文）；下载 export 需要 `memory:admin`。跨 caller 的任务在 RLS 下不可见，返回 404。

### 6.6 任务授权绑定

- forget 与 export 创建新任务时，在同一事务写入不可变 `memory_task_authorization_bindings`；绑定写入失败则 task、状态变化与事件全部回滚。既有任务不回填。
- 绑定只保存 schema version、`(tenant_id, caller_id, space_id, task_id)`、稳定 `owner_digest`、`actor_context_digest`、`authz_context_hash`、`credential_generation_digest`、`credential_not_after`、`created_at` 与规范化 `binding_digest`。字段集合是严格白名单；不得保存原始 caller-scope token、bearer、actor assertion、JTI、签名或其它 secret。`binding_schema_version` 必须是 int 1；时间字段只接受 `_timestamp()` 输出的规范 UTC `Z` 秒或 6 位小数语法。
- `binding_digest` 由固定 domain separator 与 RFC 8785 规范化字段计算；读取时重新计算并核对存储值。缺失或损坏绑定 fail closed：仓储 `require` 返回稳定缺失/损坏错误，任务 claim 与 reconciliation lease claim 均在取得写锁的同一事务内先校验绑定（因此预检后的交错插入也不能进入 provider）；数据库 trigger 拒绝无绑定任务进入 running。
- 绑定表启用并强制 caller RLS，`memory_app` 仅有 SELECT/INSERT；无 UPDATE/DELETE 授权，且 trigger 对所有角色拒绝直接 UPDATE/DELETE。PK/FK 绑定 task 的完整 caller/space/task 作用域；仅删除 owning task 时由 FK cascade 清理其绑定。
- `MemoryPrincipal` 仅在进程内保留已验证 `actor.effective_scopes`；`KernelTaskAuthorizer` 从当前可信上下文重建 `FenceRequirement`，逐项核对 caller、authenticated client、owner 的 actor source/issuer/subject、end_user、agent、session（含 epoch）、有序 delegation chain、effective scope、caller/space/task 与当前 identity fence；重算当前 owner digest 必须等于原 binding/task，当前 authz hash 由当前 `actor_context_digest` 与当前 credential generation 重算且只要求当前 context 一致，binding/task 的旧 authz hash 只彼此核对不可变配对。保留 caller/actor 到期与 `now < binding.credential_not_after` 硬边界；合法 token/key rotation 可改变 credential generation、caller expiry 与 assertion key，但不改变稳定 owner、不改写旧 binding，只按当前上下文/当前有效期/fresh fence 放行；旧 `actor_context_digest` 与 credential 字段仅是不可变审计事实，不是放行条件。不得仅凭摘要放行或由摘要反推上下文，也不得在缓存中保留 allow 决策；authorizer、可信上下文或授权事实不可用时 fail closed，原始 bearer、assertion、JTI、签名与 secret 不进入绑定、日志、事件或错误。
- `run_once` 在 claim 前对照绑定与可信上下文，claim 后立即 fresh 重验，在 provider 调用或 export 读取前再次重验，并在成功 finish/artifact 写入前 fresh 重验；最终重验发生在最终写事务与 space 锁之前，锁内只做本地 CAS/状态/事件写入，不执行 identity I/O；结构不匹配保留进程内 context 以稳定拒绝，caller/actor/旧 binding 到期则在 claim 后稳定 failed；context 缓存按 1024 项 FIFO 上限淘汰，淘汰后 fail closed，缺失任务与 StaleLease 清理对应 context；同 stable owner 的重新注册刷新并移至最新，不同 owner digest 不覆盖原缓存。拒权使任务稳定 `failed`（`task_authorization_denied`），不调用未授权 provider、不写 artifact 或 succeeded；授权源不可用则回滚最终写回并保留可回收 running lease。外部请求一旦发出不能撤回，之后拒权最多阻止成功状态与 artifact 落地，provider 仍须幂等。
- `run_pending` 在 claim reconciliation lease 后、调用外部清理前与最终 CAS 前均经同一 authorizer 重验；同批单任务绑定、授权或 `StaleLease` 失败会记录首个异常（`StaleLease` 优先保留）并隔离，继续处理后续候选，且最终重验在最终写事务取得 space 锁前完成、锁内不执行 identity I/O。任一失败均不确认清理、不把任务记为已对账，并保留可回收 reconciliation lease。`build_services` 可注入 authorizer，默认无真实 authorizer 时业务 worker fail closed；真实身份连接池与生产入口装配属于 APPWIRE，本切片不扩大 `memory_app` 的 identity schema 权限。

## 7. 事件

- 事件与状态变化在同一 PostgreSQL 事务写入 `memory.memory_events`，回滚即无事件。列与连续性遵循 kernel.events 的 domain_events 语义：`domain="memory"`，`aggregate_seq` 在 `(domain, tenant_id, caller_id, aggregate_id)` 内从 1 连续分配（`COALESCE(MAX)+1`）。除 `memory.space.created`（空间行尚不存在，由主键约束保证唯一）外，追加前调用方已持有聚合行锁（空间 `FOR UPDATE` 或 item `FOR UPDATE`；任务事件写入前持有 space 聚合行锁），并发追加按锁顺序连续编号。
- `published_at` 为 NULL：本切片不把 memory 事件中继到全局 domain_events 或消息系统，也没有订阅或 replay API。`memory_app` 对 `memory_events` 只有 SELECT/INSERT，任何 UPDATE 与 DELETE 在授权层以 SQLSTATE `42501`（insufficient_privilege）拒绝；对仍持有 DML 权限的角色（表 owner `memory_migrator` 与超级用户），`memory_events_immutable` trigger 以 SQLSTATE `55000` 拒绝任何 UPDATE（含 `published_at`）与 DELETE。若未来启用事件中继，必须以前向迁移创建专用 relay 角色并只放行 `published_at` 的 `NULL -> 非 NULL` 单向推进，不得为 `memory_app` 增加事件 UPDATE。
- payload 只含 id、revision、状态、计数与 sensitivity。构造器拒绝含 `content`、`content_digest`、`token`、`assertion`、`reason` 键的 payload；自由文本 reason 只保存在 revision 行；payload 的原始 JSON 文本与 canonical 字节分别进入 `payload_source`/`payload_jcs`，受下面的 trigger 校验。
- 事件载荷以三列共同证明完整性：`payload_source` 保存原始 JSON 文本（`COLLATE "C"`），`payload_jcs` 保存由数据库 RFC 8785 canonicalizer 重算的精确 UTF-8 canonical 字节（`bytea`），`payload_hash` 为 `'sha256:' || lower(encode(sha256(payload_jcs), 'hex'))`；不再以 `payload_json`/`jsonb::text` 证明 canonical。`payload_source` 限 1 MiB，`payload_jcs` 非空时限 1 字节到 1 MiB；`payload_json` 只保留为迁移前的旧列（expand 后新行为 NULL，contract 后删除）。
- 迁移 0007 在每次 INSERT 前由 `memory_events_payload_verified` trigger（函数 `memory.verify_memory_event_payload()`：`SECURITY DEFINER`、owner `memory_migrator`、固定 `SET search_path = ''`、全部显式 `memory.*`/`pg_catalog.*` 限定，`PUBLIC` 与 `memory_app` 无 EXECUTE）独立调用 S06 `memory.jcs_parse_json_document(payload_source)` 重算并校验：缺 `payload_source` 或 `payload_jcs`、根不是 object、`payload_jcs` 不等于数据库重算的 canonical 字节、`payload_hash` 不等于重算字节的 SHA-256 均以 SQLSTATE `22023` 拒绝；重复键、lone surrogate、未转义控制字符、非法数字或 trailing content 由 canonicalizer 以 `22023` 拒绝，source/canonical 超 1 MiB 或嵌套深度超过 64 以 `54000` 拒绝。合法的非 canonical `payload_source`（例如含结构空白或不同键序）只要数据库重算后的 `payload_jcs` 与 `payload_hash` 精确匹配即可写入；合法 source 含 `\u0000` 转义时按原文保存，数据库不把调用方自报值当证明。`memory_app` 对 `memory_events` 仍仅 SELECT/INSERT，且对 `jcs_*` 与 trigger 函数仍无 EXECUTE；UPDATE/DELETE 仍由 0005 授权层与 `memory_events_immutable` 拒绝。
- 迁移 0007 expand 只放宽 `payload_json` 的 NOT NULL、新增可空 `payload_source`/`payload_jcs` 与大小 CHECK，并保留所有旧 JSONB 行（`payload_source`/`payload_jcs` 为 NULL，绝不从 `payload_json` 猜回原文）；expand 后仅写 `payload_json` 的旧 writer 被 trigger 以 `22023` 拒绝。contract 不会由 expand 自动执行，必须显式运行 `--phase contract --revision 7`；存在任一未对账 legacy 行（`payload_source` 或 `payload_jcs` 为 NULL）时以 SQLSTATE `55000` 失败且不写 history，受信任迁移/运维身份在显式对账事务中提供可信 source/JCS/hash 并验证后才可成功（contract 仅在 runner 事务内临时 `NO FORCE ROW LEVEL SECURITY` 以表 owner 身份统计并在提交前恢复强 RLS），成功后两列 NOT NULL、`payload_json` 随列移除，重跑为 no-op。
- 发布顺序为「drain 旧版本 writer → apply expand 并部署 S07 新 writer → 显式对账 legacy 行 → 显式 contract」；本表 append-only 且不创建双列同步 trigger，不使用 `migrations/README.md` 的通用共存期双向兼容步骤。接受含合法 NUL 转义 source 的事件后（或 contract 后）不得回退到 JSONB-only writer/schema：只能前向迁移（roll-forward）或恢复同时保留 `payload_source`/`payload_jcs`/`payload_hash` 的备份。

| 事件类型 | aggregate_id | payload 字段 |
| --- | --- | --- |
| `memory.space.created` | space_id | space_id、status、revision、retention_days |
| `memory.episode.appended` | space_id | episode_id、space_id、sensitivity |
| `memory.item.created` | item_id | item_id、space_id、revision、status、kind、change_type、provenance_count |
| `memory.item.updated` | item_id | 同上，另加 previous_revision |
| `memory.item.conflicted` | item_id | 同上（revision 为未变的当前 revision），另加 competing_revision |
| `memory.item.revision_resolved` | item_id | 同上，另加 resolved_revision、resolution |
| `memory.item.forgotten` | item_id | 同上（revision 为 forget revision），另加 reason_code，空间遗忘时带 task_id |
| `memory.space.forgotten` | space_id | space_id、revision、task_id、tombstoned_items |
| `memory.task.updated` | space_id | task_id、space_id、kind、status、external_cleanup，对账时另加 reconciled_by |

## 8. RLS 边界

- `migrations/memory/0001_manual_memory.expand.sql` 在 schema `memory` 创建 9 张表，全部 `ENABLE` + `FORCE ROW LEVEL SECURITY`，策略 `caller_scope` 的 USING 与 WITH CHECK 均为 `memory.caller_scope_matches(tenant_id, caller_id)`，该函数读取事务级 `app.tenant_id` 与 `app.caller_id`；后续 0003/0004 的 lease 与授权绑定表遵循相同策略，其中绑定表仅 SELECT/INSERT 且行不可变。
- `migrations/memory/0005_database_immutability_and_grants.expand.sql` 撤销 0001 对 `memory_app` 的 `ALL TABLES` 宽泛授权并按表/列精确重授：`memory_revisions` 仅表级 SELECT/INSERT 与 `UPDATE (state, resolution)` 列级权限，`memory_events` 仅 SELECT/INSERT，其余业务表保留各自应用 SQL 所需的 SELECT/INSERT/UPDATE/DELETE 子集；`_ars_migration_history` 对 `memory_app` 无任何表级/列级权限。0003/0004 对 reconciliation lease 与授权绑定表的既有最小授权保持不变；revision/event 不可变 trigger 见 §4/§7。
- `migrations/memory/0007_memory_event_jcs.expand.sql` 在 `memory_events` 新增可空 `payload_source text COLLATE "C"`、`payload_jcs bytea` 与大小 CHECK，并创建 `SECURITY DEFINER` writer trigger `memory_events_payload_verified`（owner `memory_migrator`、固定 `search_path = ''`、从 `PUBLIC`/`memory_app` 撤销 EXECUTE）；表级 `SELECT`/`INSERT` 授权自动覆盖新列，`memory_app` 对 `jcs_*` 与 trigger 函数均无 EXECUTE。contract 后 `payload_source`/`payload_jcs` 为 NOT NULL 且 `payload_json` 移除；`ENABLE`/`FORCE ROW LEVEL SECURITY` 与 `memory_events_immutable` 保持不变。
- 应用以 `memory_app` 连接（`NOSUPERUSER NOBYPASSRLS`），每个事务开始时用参数化 `set_config(..., true)` 设置两个身份；未设置时任何查询返回 0 行。仓储不 commit 或 rollback，事务边界由工作单元统一控制。
- 所有主键、唯一键与外键都带 `(tenant_id, caller_id)`，UUID 不是授权依据；所有仓储方法都接收 CallerScope。
- 跨 caller 不可区分：caller B 在自己的路径下访问 caller A 的 space、episode、item 或 task 时，RLS 使其与不存在的资源返回完全相同的 404 code。路径 caller 与令牌不一致则在任何查找之前以 404 `caller_scope_mismatch` 拒绝。
- forgotten 空间隐藏：episode 与 item 的读取 SQL 关联空间并要求 `status='active'`，因此 forgotten 空间内的 episode → `episode_not_found`、item → `item_not_found`、检索 → 空页；admin 的 revisions 审计直接读取该 caller 的 revision 日志，不以 item 行可见为前提，所以仍可读。`GET space` 返回 200 `status=forgotten`，该空间的 forget 任务仍可读取。
- RLS 是认证之后的第二道防线，不替代认证；`memory_events` 与 `memory_idempotency` 同样受 RLS 约束。

## 9. 日志与脱敏

- 正文、`content_digest`、令牌、assertion 与自由文本 reason 不进入事件。错误的 `detail` 只来自稳定消息或脱敏后的校验消息。422 的 `details` 每项只含 `code`（Pydantic 错误类型，不满足 `[A-Za-z][A-Za-z0-9_.-]{0,63}` 时为 `invalid`）与 `message`（去掉 `Value error, ` 前缀、截断到 1024 字符的校验消息）；去掉 `body` 前缀后的字段路径非空时另含 `field`（点号连接、最多 256 字符，顶层 body 错误时省略该键）。Pydantic 的 `input` 与 `ctx` 一律丢弃，`details` 最多 32 项；该形状与 `contracts/openapi/memory.yaml` 的 `Problem.details.items`（required `[code, message]`，additionalProperties false）一致。
- 后台任务失败只记录 `task_id` 与异常类型名。本切片没有访问日志中间件；宿主若添加请求日志，不得记录请求体、header 或 assertion。
- 没有 payload tracing：敏感记忆的 payload tracing 需要单独授权、短期 TTL 与加密存储，本切片未提供。

## 10. 本地验证

```bash
uv run pytest tests/memory --no-cov -q
uv run pytest tests/memory/manual/test_multinode_tombstone.py --no-cov -q
```

测试基座通过 `deploy/compose/compose.yml` 启动 PostgreSQL 16，创建 `memory_migrator` 与 `memory_app` 角色，用 `python -m migrations._runner --domain memory --phase expand` 应用 `migrations/memory`，并以 `memory_app` 连接使 RLS 生效；多进程测试用两个独立进程访问同一 PostgreSQL。以上命令是验收入口，实际结果以当次输出为准。

## 11. 文档影响分析

- README：已改。"当前能力"新增记忆域条目；本地开发节说明记忆域测试自动创建角色并应用迁移。
- CHANGELOG：已改。Unreleased 的"新增"增加手工记忆纵切条目。
- CONTRIBUTING：未改。现有分支、测试、文档同步与 PR 门禁已覆盖本切片。
- SECURITY：已改。新增「Memory API 的信任边界」：记忆 API 复用与 MCP 控制面相同的 `X-ARS-Caller-Scope` 令牌与 `ARS_CALLER_SCOPE_HMAC_KEY`（持有该密钥即可签发 `memory:admin`），`memory:admin` 可读取全部 revision 历史、下载导出产物并执行 forget/export；正文、导出产物与幂等响应副本按敏感数据处理（不进入事件、日志或错误，forget 删除幂等副本）；生产入口未接线，缺少服务装配时记忆端点返回 503 `space_unavailable`（fail closed）。
- 安装配置：未改。没有新依赖或启动参数；caller-scope 令牌验签复用 MCP 域的 `ARS_CALLER_SCOPE_HMAC_KEY`。`src/ars/api/__init__.py` 只挂载路由，容器通过 `build_services(MemoryServiceDependencies)` 注入 Postgres 会话工厂、时钟与可选端口，并默认装配 `KernelActorVerifier`。D05 的写边界不含应用工厂 `src/ars/main.py`，因此本切片没有在 `create_app` 中调用 `build_services` 并写入 `app.state.memory_services`；在宿主完成该装配之前，所有记忆端点在真实服务中返回 503 `space_unavailable`（fail closed），只有测试装配会注入服务。该装配需要经理批准对应用工厂的最小改动（见 PR #17 描述与 UNCOVERED）。
- API：已改。新增 16 个 `/api/v1` 端点与 `contracts/openapi/memory.yaml`；REST、Task 与 Problem Details 公共契约未改。
- CLI：未改。没有新增 CLI，迁移仍通过通用 runner 执行。
- examples：未改。本切片不新增示例目录、SDK 或 curl 样例。
- migration：新增 `migrations/memory/0001_manual_memory.expand.sql`，只有 expand 阶段；`migrations/README.md` 的通用规则未改。
- 设计文档：未改，不在本切片写边界。第 5.5 节已描述同一边界；`:consolidate`、自动抽取与向量检索未实现等差异以本文为准。

## 12. UNCOVERED

- Foundation 凭证与真实 client 身份：只验证网关签发的 HMAC caller-scope 令牌，`authenticated_client_id = caller_id`；OAuth、API key、client 级隔离与归因未覆盖。
- payload tracing：未提供敏感记忆 payload tracing 的授权、TTL 与加密存储路径。
- 向量/图派生清理：forget 只清理 memory schema 内的 item 并调用 `ExternalCleanupPort`；pgvector、派生图与知识库引用的清理未实现。
- 真实外部 provider：默认 `NoExternalMemoryProvider` 返回 `not_required`；Mem0、Graphiti 等 provider 的删除确认与对账未验证。
- 任务 crash 后 lease 过期回收在多进程下的实测：认领 SQL 允许接管过期 lease，但只在单进程后台任务中验证；多进程接管与旧 owner 迟到写回的 `StaleLease` 路径没有多进程测试。
- CJK 分词：FTS 使用 `simple` 配置，没有 CJK 分词、词干或停用词处理。
- 审计角色映射：设计 3.4 的 auditor 等角色与 `memory:admin` 的映射、ABAC 与 Foundation PEP 未实现。
- 生产部署：持久 worker、周期对账调度、幂等记录清理、`retention_days` 自动过期、事件中继与 replay、MCP facade、多主机部署与人工 QA。
- 导出内存峰值：export 在完整构建文档后才检查 1 MiB 上限，单个 item 的 revision 数无上限，导出占用的内存不受该上限约束。
- 生产身份源装配：S04 提供可注入 authorizer 端口、进程内可信上下文与 kernel fence 适配，默认无 authorizer 时 fail closed；真实 identity 连接池与生产入口接线属于 APPWIRE，未在 S04 冒充完成。
- 应用工厂装配：D05 写边界不含 `src/ars/main.py`，真实服务尚未把 `build_services(MemoryServiceDependencies(...))` 写入 `app.state.memory_services`；装配前所有记忆端点返回 503 `space_unavailable`。需要的最小改动是在 `create_app` 中按部署配置构造会话工厂、调用 `build_services` 并设置 `app.state.memory_services`（caller-scope authenticator 由依赖项按 `ARS_CALLER_SCOPE_HMAC_KEY` 自动构造）。
- 迁移 0007 的 legacy 行显式对账操作流程、生产/多实例 drain、contract 锁时长与备份恢复演练尚未执行；测试只覆盖隔离临时库中的 expand/contract 与显式对账路径。
- 事件写入路径的 500k/40k/NUL-dense 性能中位数不在 S07 验收范围（S06 已覆盖 canonicalizer 的有界性；新增 trigger 使每次 INSERT 额外执行一次 JCS 解析与哈希）。
