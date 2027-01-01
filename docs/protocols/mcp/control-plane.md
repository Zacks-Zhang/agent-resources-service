# MCP 能力视图控制面

本文说明 G01 切片交付的控制面协议：不可变能力目录、AliasMap、路由就绪 overlay、唯一 head 的原子发布与 CAS、签名 key 的版本化信任与撤销闭环，以及管理/诊断 API。权威设计见 [agent-resources-service-design.md](../../agent-resources-service-design.md) 第 5.2 节；机器可读接口见 [contracts/openapi/mcp.yaml](../../../contracts/openapi/mcp.yaml)。

本切片不交付北向原生 MCP endpoint、请求级授权过滤、McpCall/McpTask 与真实上游发现协议。发现能力通过可注入端口提供，测试使用 fake，生产默认 fail-closed；生产应用 `create_app` 已按配置接线真实 Postgres 仓储、`JwsSnapshotSigner` 与共享 HMAC 认证器并提供管理/诊断端点（见 [应用启动与配置](../../operations/app-bootstrap.md)）。请求级 ACL/ABAC 与 authorize_mapping 属于后续切片。

## 公开模型与不变量

- `McpCapabilitySnapshot`：workspace 内单调递增的不可变目录 revision，保存 `snapshot_digest`、`alias_map_digest`、`source_set_digest`、`signing_key_id/revision` 与 `view_signature`。snapshot 不保存 enabled、授权、健康或 trust 等动态状态。
- `McpCapabilityMapping`：属于某个 snapshot 的不可变映射行。`mapping_id = UUIDv5(workspace namespace, JCS({source_type, binding_id, capability_kind, original_locator}))`，刻意排除 snapshot_revision、binding_revision 与 public alias，因此同源同能力的刷新与 provider revision 升级保持稳定；upstream locator 改变才生成新 ID。JCS 复用 `ars.contracts.canonicalization.canonical_bytes`。
- `McpAliasMapEntry`：随 snapshot 原子发布的不可变双向行。同一 workspace/snapshot 内源侧唯一键为 `(binding_id, capability_kind, original_locator)`，public 暴露唯一键为 `(capability_kind, public name/URI)`。不同 binding 的同名原始 locator 可并存但必须映射到不同 public alias；任何冲突拒绝整次发布，且不改写旧字节或 head。
- `McpMappingMigration`：仅在 upstream locator 改变或绑定替换等无法保持派生身份时显式记录 from -> to、原因、审批证据与生效 snapshot。判定按 mapping 身份集合：同一 `(binding_id, capability_kind)` 内旧 mapping 消失且出现新 mapping 时配对并记录 `reason=upstream_locator_changed`；旧 binding 整体在新 snapshot 消失、新 binding 不在旧 snapshot，且同一 `capability_kind` 与 `original_locator` 在新 binding 出现新 mapping 时配对并记录 `reason=binding_replaced`；新增能力不记录迁移；多能力变化逐条配对记录，每个旧 mapping 至多配对一条、同 `public_name` 优先，每个新 mapping 至多使用一次；locator 与 binding 同时改变不推断迁移。`approval_evidence` 只来自显式刷新证据，未提供时留空，不自动填写。新 mapping 的动态状态按当前控制事实重算，不因 public alias 相同继承 available。
- `McpRouteAvailabilityOverlay`：绑定一个 snapshot revision，按 `(workspace_id, snapshot_revision, overlay_revision)` 发布；`overlay_revision` 在 workspace 内单调。保存 `overlay_digest`、`basis_digest` 与 `mapping_count`，且每个 mapping 必须有一行显式 available/unavailable 与原因。缺失行、重复行或计数不符都是发布错误；控制事实缺失、trust view 过期或健康未知一律 unavailable。
- `McpCapabilityViewHead`：每个 workspace 唯一的当前指针，保存 `head_epoch`、snapshot/overlay revision 与 digest、`basis_digest`。任何发布只更新这一行。

读取路径按行重算信任：`open_capability_view` 从加载的 mapping 行重算 `snapshot_digest`、从 AliasMap 行重算 `alias_map_digest`，调用 overlay 完整性校验并比较 `head.snapshot_digest`、`head.overlay_digest`、`head.basis_digest` 与 overlay 行。JWS 验签覆盖重算后的 digest；只有行等于已签名摘要时才返回 `signature_valid=true`，任何不匹配都 fail closed。

## 管理与诊断 API

所有端点要求 `X-ARS-Caller-Scope` 令牌，格式为 `v1.<b64url(payload)>.<b64url(hmac_sha256)>`，payload 含 `tenant_id`、`caller_id`、`scopes` 与 `exp`。caller 端点需要 `mcp:caller`；bindings 端点需要 `mcp:caller` + `mcp:admin`；签名 key 的撤销与事件重放作用于全局信任事实，需要平台级 `mcp:platform-admin`，租户管理员不能撤销全局 key。路径 `caller_id` 必须等于令牌 `caller_id`，否则与资源不存在返回相同的 404。令牌缺失、无效或过期返回 401；缺少 scope 返回 403；密钥未配置或过短返回 503 并 fail closed。

| 方法与路径 | 语义 |
| --- | --- |
| `POST /api/v1/callers/{caller_id}/mcp/workspaces/{workspace_id}/capability-snapshots:refresh` | 触发刷新。请求可用 `If-Match: <snapshot>:<overlay>:<epoch>` 或 body 的 `expected_base` 提供 CAS 基线；只接受 `expected_base`，任何额外字段（包括可用性字段）以 400 `availability_not_accepted` 拒绝，不接受任何客户端可用性结论。同一 `Idempotency-Key` 重放返回已有任务及其当前状态（queued/running/succeeded/failed）。长刷新返回 202 + `task_id` + `Location`。 |
| `GET .../capability-view/head` | 返回唯一 head、snapshot/overlay digest、`basis_digest`、各控制事实 revision、签名 key id/revision/state 与验签结果；key 已撤销时 `usable=false`。 |
| `GET .../capability-view/{snapshot_revision}/{overlay_revision}` | 返回该固定组合视图的 mapping、路由状态、原因与输入 revision；`upstream_locator` 仅对 `mcp:admin` 返回。 |
| `POST /api/v1/mcp/capability-view-signing-keys/{key_id}:revoke` | 撤销签名 key，返回撤销后的 revision 与事件 ID；重复撤销返回 409。 |
| `GET /api/v1/mcp/capability-view-signing-keys/{key_id}/events:replay` | 按 `after_revision` 与 `limit` 重放连续事件；缺口返回 409 `key_event_gap`。 |
| `GET /api/v1/mcp/capability-view-refresh-tasks/{task_id}?workspace_id=...` | 返回刷新任务状态、结果 snapshot revision 与错误码。非终态任务持有有界 lease；worker 失联后租约过期，由读取路径（本端点或同 `Idempotency-Key` 重放）收敛为 `failed`（`error_code=refresh_task_lost`），并丢弃迟到 worker 的写回。任务状态失败不代表 snapshot 未发布，以 head 为准。refresh 依赖外部 discovery、控制事实与私钥提供者端口；生产默认装配不提供任何实现，任务以 `error_code=refresh_dependency_unavailable` 失败且不伪造发现结果、控制事实或私钥，其余管理端点不受影响。 |
| `PUT /api/v1/callers/{caller_id}/mcp/workspaces/{workspace_id}/bindings` | 替换绑定与视图配置 revision，为锁内 `source_set_digest` 复核提供持久事实。 |

错误统一为 `{"error":{"code":"...","message":"..."}}`。稳定错误码包括：`expected_base_mismatch`、`capability_view_changed`、`alias_conflict`、`source_locator_duplicate`、`overlay_incomplete`、`signing_key_unusable`、`signing_key_transition_invalid`、`key_event_gap`、`availability_not_accepted`、`caller_scope_mismatch`、`authentication_required`、`permission_denied`、`caller_scope_unavailable`、`control_plane_unavailable` 与 `refresh_dependency_unavailable`（域名错误 503，同时作为 refresh 依赖缺失的任务 `error_code`）。

## 发布事务与 CAS

1. 在无共享可变状态的任务中完成发现、去重、alias 冲突检查、mapping_id 派生与 canonical 编码；条目或页数超限必须失败，不能截断后发布。
2. 进入 MCP 域 primary 事务，按 workspace 取得 advisory lock 并锁定 head 行；复核 expected base（刷新只比较 `snapshot_revision`，仅 overlay 前进不阻止刷新）与 `source_set_digest`。锁内重新读取签名 key，要求其仍为 ACTIVE 且 revision 一致；重算候选 digest、验签、复核 AliasMap 两侧唯一键与 migration。binding/provider/alias 配置已变则放弃候选重建；只有 overlay 前进则在锁内以最新控制事实重算完整 overlay；已有新 snapshot 则 CAS 失败并重建。
3. 同一事务内为每个 mapping 计算显式 overlay 行；新 mapping 不得因无历史状态默认 available。
4. 插入不可变 snapshot、mapping、AliasMap 与完整 overlay，更新唯一 head 并递增 `head_epoch`，在同一事务提交前写入 `mcp.capability_view_events` outbox 事件（domain=`mcp`、aggregate=workspace、`aggregate_seq` 连续、payload hash 与 kernel.events 语义一致）。提交是组合视图发布的线性化点；事务回滚时事件与所有行一起回滚，失败时丢弃候选并保留旧 head 与旧字节。
5. 非 snapshot 的路由状态变化同样在 head 锁内基于当前 snapshot 的全部 mapping 插入新的完整 overlay revision 并 CAS 切换；等锁期间 snapshot 已变则按新 snapshot 重算；任一 mapping 的输入 revision 低于已应用 basis 则丢弃；重算后的 `overlay_digest` 与当前相同则不递增 head。

## 事件中继与重放

snapshot 发布写入的 `mcp.capability_view_events` 事件可通过库级适配器中继与重放（不新增 HTTP 端点）：`CapabilityViewEventRelay.claim(scope, owner=..., lease_seconds=30)` 在 `caller_transaction` 内以 `FOR UPDATE` 取最早未发布事件，仅在 `lease_expires_at IS NULL OR lease_expires_at <= now()` 时可抢占；`owner` 必须为安全标识符且 `lease_seconds` 为 1..3600 的非布尔整数（否则 `ValueError`），抢占写入 `lease_owner`、`lease_epoch` 递增 1 与有界 `lease_expires_at`，无可抢占事件返回 `None`。`mark_published(publication)` 以 `domain`、`tenant_id`、`caller_id`、`event_id`、`lease_owner` 与 `lease_epoch` 条件写 `published_at = COALESCE(published_at, now())`；owner/epoch 不匹配（租约过期后被他人回收或伪造）以 `StalePublisherError` 拒绝且不标记。

`CapabilityViewEventLog.replay(scope, after_seq=0, limit=100)` 校验 `after_seq >= 0`（非 bool）与 `1 <= limit <= 1000`，以单条 SQL 同快照读取 `replay_batch`（`aggregate_seq > after_seq` 有序前 `limit` 行）与 `head_snapshot`（`MAX(aggregate_seq)`）；每行构造 `StoredEvent` 并重算 `payload_hash = sha256(JCS(payload))`，篡改行以 `ValueError` 拒绝。连续性/空重放校验复用 kernel 提取的公共函数 `check_replay_contiguity`/`check_empty_replay`：页首缺口以 `ResyncRequiredError`、页内缺口与不可解释的 `after_seq` 以 `ReplayIntegrityError` 拒绝。迁移 `0003_capability_view_event_relay.expand.sql` 仅新增 lease 三列与未发布部分索引（`WHERE published_at IS NULL`），无行改写；运行时沿用既有表级授权，S7 统一收紧。

`CapabilityViewEventConsumer(factory, consumer_name)` 复用 kernel `ConsumerRepository` 提供库级消费语义（不新增 HTTP 端点）：`deliver(scope, event, apply)` 先校验 `event.aggregate == Aggregate("mcp", scope.tenant_id, scope.caller_id, scope.workspace_id)`（不符以 `ValueError` 拒绝且不写库），再在 `caller_transaction` 内单调应用——`apply` 的业务写与 inbox 行、游标 CAS 同事务提交或回滚；`aggregate_seq <= 已应用游标` 的重复/迟到事件返回 `duplicate` 且不再次调用 `apply`；超前事件持久化缺口（`expected_seq`/`observed_seq`/`event_id`/`payload_hash`）并返回 `gap`，不调用 `apply`、不推进游标，`recover(scope, events, apply)` 按序补齐且遇非 applied/duplicate 即停；同一 `event_id` 或序号证据不一致、或游标已有粘性冲突时记录或返回 `integrity_conflict`，不再应用或推进；`cursor_seq(scope)`/`pending_gap(scope)` 读取持久游标与最早待补缺口。kernel `ConsumerRepository` 以 `ConsumerTables` 参数化 `cursors`/`inbox`/`gaps`/`conflicts` 四张表（`ConsumerRepository(..., tables=...)`），表名必须匹配 `^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$` 否则 `ValueError`；默认 `KERNEL_CONSUMER_TABLES` 保持 `kernel_events.consumer_*` 且默认 SQL 与行为不变。MCP 使用 `mcp.capability_view_event_cursors`/`inbox`/`gaps`/`conflicts`；inbox 插入由 `mcp.verify_capability_view_event_inbox()` 触发器（`SECURITY INVOKER`、`SET search_path = ''`）按 `(tenant_id, caller_id, event_id)` 在调用方 RLS 下核对源事件 `domain`/`aggregate_id`/`aggregate_seq`/`event_type`/`occurred_at`/`schema_version`/`trace_id`/`payload_hash`，缺失或不一致以 SQLSTATE `A0005` 拒绝。迁移 `0004_capability_view_event_consumer.expand.sql` 新建四张消费表（caller 维度 `ENABLE/FORCE ROW LEVEL SECURITY`，策略暂与现有表一致为 `mcp.caller_scope_matches(tenant_id, caller_id)`，S7 再升级为 workspace 维度并以 `aggregate_id` 作为 workspace）与最小授权（cursors `SELECT, INSERT` + `UPDATE(last_applied_seq)`；inbox `SELECT, INSERT`；gaps `SELECT, INSERT, DELETE` + `UPDATE(expected_seq, observed_seq, event_id, payload_hash, updated_at)`；conflicts `SELECT, INSERT`），无行改写，0001–0003 字节不变。

## 签名 key 生命周期与恢复

`McpCapabilityViewSigningKey` 是追加写、`key_revision` 单调的版本化信任事实，状态为 ACTIVE、RETIRING 或 REVOKED。只有 ACTIVE 可签新 snapshot；RETIRING 只可在有效期内验签既有 snapshot；REVOKED 立即作废该 key 的全部验签结论且不可回退、复活或复用。读取签名 snapshot 时同时验证 envelope、key id/revision、当前 revision、状态与有效期：ACTIVE 要求 snapshot 的 `signing_key_revision` 等于当前 revision，RETIRING 只接受由更早 revision 签署的既有 snapshot；轮换只切换新签名，不改写旧 snapshot 字节。进入 RETIRING 不改写 `retire_at`：未显式设置时以 `not_after` 为 drain 上限，已设置的未来 `retire_at` 继续生效。

发布新 snapshot 选择签名 key 时只考虑每个 `key_id` 的最新 revision：其中 `state=ACTIVE` 者构成候选，当前时间取注入的 `Clock.now()`。0 个候选时以 `signing_key_unusable` 拒绝；恰好 1 个候选时选用该 key，若不在可签窗口内仍以 `signing_key_unusable` 拒绝且错误消息不变；存在多个 ACTIVE 候选时按领域 `can_sign(state, now, not_before, not_after, retire_at)` 过滤可签窗口——恰好 1 个在窗口内才选用该 key，0 个或多个在窗口内均确定性以 `signing_key_unusable` fail closed（不按 revision 或 `key_id` 任意挑选，也不回退为「无 ACTIVE key」）。

key 状态写入与 `McpCapabilityViewSigningKeyEvent` outbox 事件在同一 PostgreSQL 事务提交，REVOKED 事件提交是线性化点。事件按 key 连续单调 revision 重放；缺口暂停派生状态更新并对新调用 fail-closed；重复与迟到事件忽略；consumer cursor 持久化。

撤销不可恢复。只有发布新的 ACTIVE key、用它对规范化目录重新签名生成新的 `snapshot_revision`、在同一事务发布完整 overlay 并 CAS 切换 head 后，新 discover/list/call 才允许恢复。仅创建 key、仅移动 head 指针或对旧 snapshot 原地换签都不满足恢复条件。

## 本地信任 epoch 与缓存/cursor 失效

每个进程维护不可变的 `(key_id, key_revision, state)` 信任 epoch。head 验签结果缓存、discover/list 响应缓存与 keyset cursor 校验显式绑定这三项，不能只依赖 `head_epoch`、snapshot digest 或 `resolved_view_digest`。观察到更高 revision 或 REVOKED 时在单个临界区切换 epoch，旧 epoch 的命中在读取前被拒绝；事件缺口期间暂停该 key 的派生状态更新并对新调用 fail-closed；无法从 primary 确认当前 key revision/state 时缓存与 cursor 校验 fail-closed。撤销后旧 cursor 的后续页返回 `capability_view_changed` 并要求从第一页重试。

## RLS 边界

snapshot、mapping、AliasMap、overlay、head、缓存与 cursor 都按 `(tenant_id, caller_id, workspace_id)` 的 CallerScope/RLS 读取；不存在跨 caller 的全局 head。caller A 用自己的 view/cursor/digest 访问 caller B 的 workspace 时，结果与资源不存在不可区分。管理诊断同样先校验 caller，不返回跨 caller 的存在性、状态或错误差异。

迁移 `0005_rls_workspace_and_grants.expand.sql` 将全部 16 张控制面表的 RLS 策略升级为 `mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)`（`capability_view_events` 与 4 张消费表以 `aggregate_id` 作为 workspace），三元组由数据库强制：`app.tenant_id`、`app.caller_id`、`app.workspace_id` 任一未设置、为空或与行不匹配时，读取返回不可见、写入被 RLS 拒绝（fail closed）。运行时 `caller_transaction` 在事务内设置三个 GUC；`plain_transaction` 仅用于无 RLS 的全局签名 key 表。数据库同时将 `mcp_app` 收紧为单一最小授权矩阵：不可变事实表（snapshot/mapping/AliasMap/migration/overlay/entry）仅 SELECT/INSERT；`capability_view_heads` 仅 SELECT/INSERT/UPDATE；`workspace_binding_configs` 仅 SELECT/INSERT/DELETE；`workspace_view_configs` 仅 SELECT/INSERT/UPDATE；`refresh_tasks` 为 SELECT/INSERT/UPDATE/DELETE；`refresh_requests` 仅 SELECT/INSERT；`capability_view_events` 为 SELECT/INSERT 且仅 `published_at`/`lease_owner`/`lease_epoch`/`lease_expires_at` 可 UPDATE（无 DELETE）；4 张消费表按 `capability_view_event_cursors`（仅 `last_applied_seq` 可 UPDATE）、`capability_view_event_inbox`（仅 SELECT/INSERT）、`capability_view_event_gaps`（SELECT/INSERT/DELETE 且仅 `expected_seq`/`observed_seq`/`event_id`/`payload_hash`/`updated_at` 可 UPDATE）、`capability_view_event_conflicts`（仅 SELECT/INSERT）授权；`signing_keys`/`signing_key_events` 仅 SELECT/INSERT，`signing_key_event_cursors` 仅 `last_revision`/`last_event_id`/`updated_at` 可 UPDATE；`mcp._ars_migration_history` 对 `mcp_app` 无任何权限（SELECT/INSERT/UPDATE/DELETE 均以 SQLSTATE `42501` 拒绝）。不可变表 UPDATE/DELETE、events payload 列更新与 `signing_keys`/`signing_key_events` 变更同样在授权层以 `42501` 拒绝。函数从 `PUBLIC` 与 `mcp_app` 撤销 EXECUTE 后仅向 `mcp_app` 授予 `is_digest`、`configured_setting` 与 `caller_workspace_scope_matches`；触发器函数 `verify_capability_view_event_inbox` 不授予 EXECUTE。信任边界（表 owner/超级用户属受信任迁移/运维身份，无 trigger 防线）见 `SECURITY.md`。

## UNCOVERED

- 生产 caller scope 令牌的签发、轮换与撤销由 Foundation/G02 负责；本切片只验证网关签发的 HMAC 令牌。
- 生产应用 `create_app` 已构造真实 Postgres 仓储（views/keys/tasks/bindings/config）、`JwsSnapshotSigner` 与共享 HMAC caller-scope 认证器并写入 `app.state`，bindings/head/pinned view/refresh task/revoke/events replay 在配置完整时不再 503；后台 refresh 仍为进程内 asyncio 任务，进程重启后由任务 lease 过期在读路径收敛为 `refresh_task_lost`，不启动跨进程 worker。
- 签名私钥由 KMS/HSM 或等效私钥提供者持有；本地测试使用进程内 Ed25519 私钥，生产默认 `PrivateKeyProvider` 适配器 fail-closed，生产挂载与轮换仍 UNCOVERED。
- 真实上游发现协议、provider 适配器与控制事实来源未实现；`DiscoveryPort`/`ControlFactsPort`/`PrivateKeyProvider` 默认 fail-closed，仅可由受信组合根经 `McpPortOverrides` 注入适配器（测试使用进程内替身），不伪造生产发现结果、控制事实或私钥。
- 能力视图发布事件的中继/重放与消费适配器（`CapabilityViewEventConsumer`）是库级能力：不提供 HTTP replay 端点，不接入 NATS/外部 broker publisher 或后台 worker；生产 `create_app` 不启动 relay/consumer 后台循环；`payload_json` 仍为 jsonb 且无数据库内 JCS 触发器，overlay-only 发布不写事件。
- 两个 runtime 进程对同一 PostgreSQL 的原子可见性已由 `tests/mcp/capability/test_multinode_publish.py` 用两个独立进程验证（单赢家、head 仅前进一次、失败方不写字节）；跨主机多实例、网络分区与生产部署拓扑仍未覆盖。
