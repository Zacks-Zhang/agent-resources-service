# 安全政策

## 支持版本

项目尚未发布正式版本，安全修复支持范围将在首次正式发布时明确。

## 私密报告

当前尚未确认可用的私密漏洞报告渠道，也未确认 GitHub Private vulnerability reporting 已启用。请勿通过公开 Issue、Pull Request 或其他公开渠道披露漏洞细节。

- [ ] 项目上线或接受外部安全报告前，仓库管理员必须启用真实的私密报告渠道（优先 GitHub Private vulnerability reporting），并更新本节。

渠道开通后，报告应尽量包含受影响版本或提交、复现方式、潜在影响和已知缓解措施，并移除无关的密钥与个人信息。

## 处理流程

维护者收到私密报告后，应确认并评估问题，协调修复、发布和必要披露。具体响应与修复时间根据实际情况协调，本文不承诺固定时限。

## 应用启动配置与数据库凭据边界

应用工厂 `ars.main:create_app` 只从环境变量读取启动配置；缺失或非法的必需变量（`ARS_CALLER_SCOPE_HMAC_KEY`、三个运行时 DSN、三个迁移 DSN）在启动时 fail-fast 抛出 `ConfigurationError`，只列出变量名与原因，不回显任何值。运行时连接池使用 `*_app` 角色 DSN，迁移使用独立的 `*_migrator` DSN；migrator DSN 仅传入 `migrations._runner` 子进程（含其 psql 调用），不用于构造任何运行时连接池。`/ready` 与启动错误只保留脱敏后的稳定码或已脱敏迁移细节（domain/revision/exit code），不输出 DSN、密码、异常原文或 traceback cause 链；启动失败显式抛出 `StartupError` 并抑制原始 cause。runner 子进程 argv 可见性与超时孤儿进程属既有 P3；生产环境凭据挂载、角色/schema 供给、独立 migration job 与 KMS/HSM 管理仍为 UNCOVERED。

## L1 executor 安全边界

L1 只加载管理员审核的声明式 YAML，并在 F10 可杀死 renderer 中解析、编译和渲染。宿主负责 endpoint allowlist、DNS 全地址检查、危险 IP 拒绝、固定 IP 连接、原 hostname Host/SNI、逐跳 redirect 重验、secret 位置约束、有界响应读取和非阻塞脱敏审计。模板不能创建 socket、读取文件、执行插件代码或覆盖 endpoint。

明文 HTTP 默认不能承载 secret。若 operation 声明 header 或 body secret 且 endpoint scheme 为 `http`，validator 与 executor 会在解析 secret 和发送请求前 fail-closed 为 `invalid_config`。只有管理员在 `EndpointDefinition` 中显式设置 `allow_plaintext_secrets=true` 才允许，且只应使用在已受控的明文网络；`https` 无需该开关。该开关按 endpoint origin 生效，不降低 DNS/IP、redirect、origin 或 secret 位置检查；同一 origin 登记多个 endpoint 时，管理员必须把该 origin 的所有明文路径视为已接受 secret 风险，否则应拆分 origin。

审计 emit 在后台有界执行，最多保留 32 个待处理任务，每个任务最多 0.1 秒；满载时丢弃新 audit，sink 慢、异常或超时不阻塞主结果。当前不提供 dropped 计数器，不能把审计无丢失作为保证；需要可靠审计事实的部署应使用外部持久审计通道并监测审计队列。

安全报告应包含受影响 revision/操作、endpoint allowlist 与 redirect 形态、DNS 答案、secret 注入位置、响应 size/encoding，以及是否已发生上游副作用。请勿提交真实 credential、完整 secret-bearing request 或未脱敏上游响应。F11 的 `SecretProvider` 与 `InMemoryAtomicHeadRegistry` 是可替换端口和测试适配；真实 KMS/Vault、sender-constrained broker、生产 CAS 存储和第三方上游合同必须按 F09/P03/部署验收。

## MCP 管理 API 的 CallerScope 令牌信任边界

MCP 能力视图管理/诊断 API 使用 `X-ARS-Caller-Scope` 对称令牌认证调用方作用域：`v1.<b64url(payload)>.<b64url(HMAC-SHA256)>`，payload 含 `tenant_id`、`caller_id`、`scopes` 与 `exp`。验证密钥只来自环境变量 `ARS_CALLER_SCOPE_HMAC_KEY`（至少 32 字节）；缺失或过短时服务返回 503 `caller_scope_unavailable` 并 fail closed，不存在默认密钥。

持有该对称密钥的任何进程都可以签发任意 tenant/caller/scope（包括 `mcp:platform-admin`），因此密钥等同于调用方身份与全局签名 key 撤销权限的根凭证。密钥泄露意味着攻击者可冒充任意 caller、读取其 RLS 可见数据并撤销全局 capability-view 签名 key。令牌没有 `iss`/`aud`/`jti`/`iat`/`nbf`，也不能在 `exp` 前撤销。

该令牌只做 caller 级认证与 RLS 作用域设置，不替代请求级 ACL/ABAC、actor 授权或 Foundation 身份；`mcp:platform-admin` 仅用于全局签名 key 的撤销与事件重放，租户管理员不能撤销全局 key。生产签发、轮换、撤销与密钥管理（KMS/HSM、每环境独立密钥、轮换与泄露处置）属于 Foundation/G02，当前为 UNCOVERED；在接入生产身份前不得把该密钥交给外部客户端或跨服务共享。

## MCP 控制面数据库 RLS 与最小授权

迁移 `0005_rls_workspace_and_grants.expand.sql` 将 MCP 控制面全部 16 张表的 RLS 策略升级为跨数据库强制的 `(tenant_id, caller_id, workspace_id)` 三元组策略函数 `mcp.caller_workspace_scope_matches`（`capability_view_events` 与 4 张消费表以 `aggregate_id` 作为 workspace）：只有事务级 `app.tenant_id`、`app.caller_id` 与 `app.workspace_id` 均已设置（非空）且与行匹配时读写才被允许；任一 GUC 缺失时读取返回 0 行、写入被 RLS 拒绝（fail closed）。应用 `caller_transaction` 每次事务设置三个 GUC，`plain_transaction` 仅用于无 RLS 的全局签名 key 表。

运行时账号 `mcp_app` 按单一最小授权矩阵授予表/列权限：6 张不可变事实表（`capability_snapshots`、`capability_mappings`、`alias_map_entries`、`mapping_migrations`、`route_availability_overlays`、`route_availability_entries`）仅 SELECT/INSERT；`capability_view_heads` 与 `workspace_view_configs` 为 SELECT/INSERT/UPDATE（无 DELETE）；`workspace_binding_configs` 为 SELECT/INSERT/DELETE（无 UPDATE）；`refresh_tasks` 为 SELECT/INSERT/UPDATE/DELETE；`refresh_requests` 仅 SELECT/INSERT；`capability_view_events` 为 SELECT/INSERT 且仅 `published_at`/`lease_owner`/`lease_epoch`/`lease_expires_at` 可 UPDATE；消费表 `capability_view_event_cursors`（仅 `last_applied_seq` 可 UPDATE）、`capability_view_event_inbox`（仅 SELECT/INSERT）、`capability_view_event_gaps`（SELECT/INSERT/DELETE，仅 `expected_seq`/`observed_seq`/`event_id`/`payload_hash`/`updated_at` 可 UPDATE）、`capability_view_event_conflicts`（仅 SELECT/INSERT）；`signing_keys`/`signing_key_events` 仅 SELECT/INSERT，`signing_key_event_cursors` 为 SELECT/INSERT 且仅 `last_revision`/`last_event_id`/`updated_at` 可 UPDATE；`mcp._ars_migration_history` 对 `mcp_app` 无任何权限。因此以 `mcp_app` 对不可变表执行 UPDATE/DELETE、更新 `capability_view_events` 的 payload/哈希列或 DELETE 事件、修改/删除 `signing_keys`/`signing_key_events`、访问迁移历史，均在授权层以 SQLSTATE `42501`（insufficient_privilege）拒绝；schema 函数从 `PUBLIC` 与 `mcp_app` 撤销 EXECUTE 后仅向 `mcp_app` 授予 `is_digest`、`configured_setting` 与 `caller_workspace_scope_matches` 的 EXECUTE，触发器函数不授予。

与手工记忆迁移 0005 不同，MCP 控制面不新增表 owner/superuser 级 immutability trigger：运行时角色 `mcp_app` 的边界由授权层（`42501`）强制，表 owner `mcp_migrator` 与超级用户属于受信任迁移/运维身份，可直接 DML 或绕过授权，不作为运行时防线。

## MCP 控制面生产入口与 refresh 依赖边界

MCP 控制面管理端点由 `create_app` 按配置装配：mcp 连接池（`mcp_app`）构造真实 Postgres 仓储（views/keys/tasks/bindings/config）、`JwsSnapshotSigner` 与共享 HMAC caller-scope 认证器（密钥来自 `ARS_CALLER_SCOPE_HMAC_KEY`），缺配置仍启动 fail-fast；请求仍按 RLS 与最小授权访问。refresh 的外部依赖（`DiscoveryPort`/`ControlFactsPort`/`PrivateKeyProvider`）没有生产实现，默认组合根注入 fail-closed 适配器，任务以 `refresh_dependency_unavailable` 显式失败，不伪造发现结果、控制事实或私钥；`McpPortOverrides` 注入缝仅由受信组合根或测试使用，仓库与配置不得存放签名私钥或 KMS 凭据。真实上游发现与 KMS/HSM 私钥提供者仍为 UNCOVERED（见 `docs/protocols/mcp/control-plane.md`）。

## Memory API 的信任边界

记忆域 API（`/api/v1/callers/{caller_id}/memory-*` 与 `/memory/*`）复用与 MCP 控制面相同的 `X-ARS-Caller-Scope` 令牌、验签密钥 `ARS_CALLER_SCOPE_HMAC_KEY` 与 CallerScope/RLS 作用域设置，因此上一节的密钥保管与令牌局限同样适用：持有该密钥即可签发带 `memory:admin` 的令牌，`memory:admin` 的读取范围以密钥保管为前提。可选的 `X-ARS-Actor-Assertion` 经 identity 内核验签后提供 user/agent/session 维度；没有 assertion 的请求按 `CALLER_ONLY` 处理，只能读写 caller 级条目。

`memory:caller` 可以读写自己 actor 可见范围内的 item、检索与读取任务元数据。`memory:admin` 是 caller 级管理能力：可以读取该 caller 内全部 item 的 revision 历史（含 competing 与已遗忘条目的历史）、创建 forget/export 任务并下载导出产物、接受或拒绝 competing revision；这些数据不受 actor 维度的可见性限制。导出产物包含空间内全部未遗忘条目的正文与全部 revision。

记忆正文、导出产物与幂等响应副本都按敏感数据处理：它们不进入事件、日志与错误正文，forget 在同一事务删除该空间的幂等响应副本；revision 历史与导出产物只在 `memory:admin` 下可读。默认不提供 payload tracing。

记忆域生产入口已按配置接线：配置完整时 `create_app` 用 identity 连接池（`identity_app`）验证 actor 事实与任务授权 fence、用 memory 连接池（`memory_app`）装配服务并挂载共享 HMAC 认证器；缺配置启动 fail-closed，未装配服务时端点仍返回 503 `space_unavailable`，不会退化为无认证或无 RLS 访问。`SessionIdentityFacts` 与 `PostgresIdentityFence` 的每次 identity 读取都在设置事务级 `app.tenant_id`/`app.caller_id` GUC 的事务内执行，不回退到无作用域查询；`memory_app` 仍只有 memory schema 权限，不获得 identity schema 权限。生产认证挂载、持久 worker 与部署拓扑属于 UNCOVERED。

记忆域数据库运行时账号遵循最小授权：迁移 0005 撤销了 0001 的 `ALL TABLES` 宽泛授予，`memory_app` 仅保留各业务表应用 SQL 必需的表级/列级权限；`memory._ars_migration_history` 对运行时账号无任何读取或写入权限。`memory_revisions` 仅允许 `memory_app` 更新 `state` 与 `resolution` 两列；其余 15 列的 UPDATE 与 DELETE 在授权层以 SQLSTATE `42501`（insufficient_privilege）拒绝。`memory_events` 对 `memory_app` 只有 SELECT/INSERT，任何 UPDATE（含 `published_at`）与 DELETE 同在授权层以 `42501` 拒绝。对仍持有 DML 权限的角色（表 owner `memory_migrator` 与超级用户），`memory_revisions_immutable` 与 `memory_events_immutable` trigger 分别对非法 revision 内容变更/删除与任何 event UPDATE/DELETE 以 SQLSTATE `55000` 拒绝；应用代码无需改动。该防线只约束常规 runtime 与 owner SQL：超级用户直接 SQL 虽被 trigger 拒绝，仍可用 `session_replication_role = replica`、`ALTER TABLE ... DISABLE TRIGGER` 或 `TRUNCATE` 绕过，属于受信任迁移/运维身份边界。

迁移 0007 起 `memory_events` 持久化原始 JSON 文本 `payload_source`、数据库重算的 RFC 8785 canonical 字节 `payload_jcs` 与 `payload_hash`；`BEFORE INSERT` writer trigger 为 `SECURITY DEFINER`（owner `memory_migrator`、固定 `search_path = ''`、`PUBLIC` 与 `memory_app` 无 EXECUTE），调用 S06 canonicalizer 独立重算并拒绝不一致或超限（1 MiB/depth 64）载荷，`memory_app` 仍仅 SELECT/INSERT 且无 `jcs_*` 执行权限。旧 JSONB 行不从 `payload_json` 猜测回填：expand 保留 legacy 行并拒绝 legacy writer，contract 在任一行未对账（`payload_source`/`payload_jcs` 为空）时以 SQLSTATE `55000` 失败，需受信任迁移/运维身份显式对账；接受含合法 NUL 转义 source 后不得回退 JSONB-only writer/schema，默认 roll-forward 或恢复同时保留 source/JCS/hash 的备份。

## 手工记忆任务授权绑定

forget/export 创建任务时必须在同一事务写入不可变任务授权绑定。绑定只保存稳定 owner 与 ActorContext 摘要、effective authorization context 摘要、credential generation 摘要、credential 失效时间、created_at 与规范化 binding digest；不保存 `X-ARS-Caller-Scope`/bearer 原文、actor assertion、JTI、签名或其它 secret。字段集合采用严格白名单，未知字段及 token/assertion/JTI 类别字段在写入前拒绝；摘要不匹配或行损坏时 fail closed。

绑定表启用 caller RLS 与 FORCE RLS，`memory_app` 仅有 SELECT/INSERT；对绑定的直接 UPDATE/DELETE 既无授权，也被 trigger 对 owner/migrator/runtime 一律拒绝，仅删除 owning task 时由 FK cascade 清理绑定。任务 claim 与 reconciliation lease claim 在同一事务内校验绑定，缺失/损坏或预检后交错插入均在 provider/lease 前 fail closed；旧任务不回填，缺少可信历史 actor 时不伪造绑定。

业务 worker 必须以进程内保留的已验证 actor/authenticated-caller 上下文重建 `FenceRequirement`，逐项核对 caller、authenticated client、owner 的 actor source/issuer/subject、end_user、agent、session（含 epoch）、有序 delegation chain、effective scope，并重算当前 `owner_digest` 必须等于原 binding/task；当前 `authz_context_hash` 由当前上下文与当前 credential generation 重算，旧 binding 的 actor/authz/credential 摘要只作不可变审计和原 binding/task 配对，不要求与当前值全等。合法 token/key rotation 在不改变稳定 owner/scope/session/delegation 且 `now < binding.credential_not_after` 时必须经 fresh identity fence 放行且不改写旧 binding；caller/actor expiry 或旧 binding 上限到期仍 fail closed。`run_once` 在 claim 后、provider/export 读取前与成功提交/artifact 写入前重验；`run_pending` 在 reconciliation claim 后、外部清理前与最终 CAS 前重验，同批单任务绑定/授权/`StaleLease` 失败逐项隔离并继续后续候选。finish 与 reconciliation 的最终 fresh 重验都在最终写事务取得 space 锁前完成，锁内仅做本地 CAS/状态/事件写入，不执行 identity I/O。进程内 authorization context 缓存按 1024 项 FIFO 上限淘汰，淘汰后 worker 以 task_authorization_unavailable fail closed；结构不匹配保留 context 以稳定 task_authorization_denied，当前 caller/actor/旧 binding 到期则 claim 后稳定 failed；StaleLease 与缺失任务清理对应 context；同 stable owner 的重新注册刷新并移至最新，不同 owner digest 不覆盖原缓存。

无 authorizer/可信上下文、身份事实或绑定不匹配均 fail closed：拒权不泄露撤销细节、不调用未授权 provider、不写 artifact 或 succeeded，并保留 `task_authorization_denied` 稳定类别；授权源不可用保留可回收 lease，不永久失败。provider 请求发出后发生撤销无法撤回外部副作用，但会阻止成功状态与 artifact。原始 bearer、assertion、JTI、签名与 secret 不进入持久绑定、日志、事件、错误或文档；默认无 authorizer 时 worker 不执行副作用；生产 identity 连接池与 `KernelTaskAuthorizer` 已由 APPWIRE-S4 在 `create_app` 装配，授权不可用时仍 fail closed 并保留可回收 lease。
