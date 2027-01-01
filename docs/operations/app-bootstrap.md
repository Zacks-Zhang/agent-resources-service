# 应用启动与配置运行说明

本文定义 `ars.main:create_app` 的启动配置、expand 迁移、连接池、`/health` 与 `/ready` 语义，以及 memory/identity 与 MCP 控制面生产接线（第 7、8 节）。它只覆盖进程内组合根；生产角色/schema 供给、凭据挂载、KMS/HSM 与事件中继/NATS 不在本文范围。

## 1. 配置参考（14 个环境变量）

必需变量缺失或非法时，工厂在创建应用前 fail-fast 抛出 `ConfigurationError`，只列出变量名与原因，不回显任何值。

| 变量 | 必需 | 默认/校验 | 用途 |
| --- | --- | --- | --- |
| `ARS_CALLER_SCOPE_HMAC_KEY` | 是 | ≥32 bytes | caller scope 令牌验签密钥 |
| `ARS_IDENTITY_DATABASE_URL` | 是 | `postgresql+asyncpg://` 前缀 | identity 运行时 `*_app` 连接池 |
| `ARS_MEMORY_DATABASE_URL` | 是 | `postgresql+asyncpg://` 前缀 | memory 运行时 `*_app` 连接池 |
| `ARS_MCP_DATABASE_URL` | 是 | `postgresql+asyncpg://` 前缀 | mcp 运行时 `*_app` 连接池 |
| `ARS_IDENTITY_MIGRATION_DATABASE_URL` | 是 | `postgresql://` 前缀 | identity expand 迁移（仅子进程） |
| `ARS_MEMORY_MIGRATION_DATABASE_URL` | 是 | `postgresql://` 前缀 | memory expand 迁移（仅子进程） |
| `ARS_MCP_MIGRATION_DATABASE_URL` | 是 | `postgresql://` 前缀 | mcp expand 迁移（仅子进程） |
| `ARS_MIGRATIONS_ROOT` | 否 | `./migrations` | 名为 `migrations` 的目录，含 `_runner/` 与三域子目录 |
| `ARS_PSQL_BIN` | 否 | `psql` | 迁移 runner 调用的可执行 `psql`（或等价 wrapper） |
| `ARS_DB_POOL_SIZE` | 否 | `5`（1..100） | 每域连接池大小 |
| `ARS_DB_MAX_OVERFLOW` | 否 | `5`（0..100） | 每域连接池溢出上限 |
| `ARS_DB_POOL_TIMEOUT_SECONDS` | 否 | `30`（0.1..300） | 获取连接超时 |
| `ARS_DB_POOL_RECYCLE_SECONDS` | 否 | `1800`（0..86400） | 连接回收秒数 |
| `ARS_READINESS_TIMEOUT_SECONDS` | 否 | `2`（0.1..30） | 每个域 readiness `SELECT 1` 的超时 |

## 2. 启动顺序与失败语义

1. `create_app(settings=None, *, mcp_ports=None)`：未传 `settings` 时调用 `AppSettings.from_environment()`；缺/非法配置立即抛 `ConfigurationError`。`mcp_ports` 是受信组合根/测试注入 refresh 外部端口的可选缝（默认 fail-closed，见第 8 节）。
2. lifespan 启动 `startup(settings, mcp_ports=...)`：`asyncio.to_thread(run_expand_migrations, settings)` 先按 identity→memory→mcp 执行 expand 迁移；要求迁移目录名为 `migrations`、`_runner/__main__.py` 与三域目录存在、`psql` 可执行，每域超时 120s。
3. 迁移成功后 `create_pools(settings)` 为三域分别建立 `async_sessionmaker` 连接池（`pool_pre_ping=True`，使用运行时 DSN）。
4. 构造 `ReadinessChecker(pools, timeout)` 与 `SystemClock`，再装配 `PostgresIdentityFence(pools.identity.factory)`、`build_memory_services(...)` 与 `build_mcp_services(settings, pools, clock, mcp_ports)`（真实 Postgres 仓储、`JwsSnapshotSigner`、共享 HMAC 认证器）；注入 `app.state.runtime`、`app.state.readiness_checker`、`app.state.memory_services`、`app.state.memory_caller_scope_authenticator`、`app.state.mcp_control_plane_services` 与 `app.state.mcp_caller_scope_authenticator`。lifespan 退出时调用 `runtime.aclose()` 按 identity→memory→mcp 释放连接池，重复调用幂等。
5. 迁移、`psql` 缺失或组合构造（含 memory 与 MCP 装配）失败均显式抛出 `StartupError`（保留已脱敏迁移 domain/revision/exit code 细节，`from None` 抑制 cause 链中的 DSN），不留下已建连接池；标准 `uvicorn ars.main:create_app --factory` 启动失败即退出。

## 3. 迁移边界：只执行 expand

启动流程只调用既有 `migrations._runner --phase expand`，不执行 contract，不修改迁移 SQL/checksum/history。contract 仍由运维显式执行（见 `migrations/README.md`）。迁移 DSN 仅传入 runner 子进程（含其 psql 调用），不用于构造任何运行时连接池；`migrations/` 不打入 wheel，部署须挂载目录并提供 `psql`，本地可用包装到 `docker compose exec -T postgres psql` 的可执行 wrapper。

## 4. `/health` 与 `/ready`

- `GET /health`：liveness，不访问依赖，恒返回 200 `{"status":"ok"}`。
- `GET /ready`：readiness，三域连接池各执行受 `ARS_READINESS_TIMEOUT_SECONDS` 限制的 `SELECT 1`（按 identity、memory、mcp 顺序，每域独立超时）；不校验迁移历史/版本，也不以 migrator 身份查询。响应只含稳定字段，不含 DSN、host、密码或异常文本：
  - 全部可用：200 `{"status":"ready","checks":{"identity":"ok","memory":"ok","mcp":"ok"},"errors":[]}`
  - 任一不可用/超时：503 `{"status":"not_ready","checks":{"identity":"unavailable","memory":"ok","mcp":"ok"},"errors":[{"code":"database_unavailable","component":"identity"}]}`（`checks` 逐域 `ok`/`unavailable`，`errors` 每个失败域一条）
  - 未经 lifespan 启动（无 checker）：503 `{"status":"not_ready","checks":{},"errors":[{"code":"runtime_not_initialized"}]}`

## 5. 本地示例

```bash
export ARS_CALLER_SCOPE_HMAC_KEY="<至少 32 字节本地密钥>"
export ARS_IDENTITY_DATABASE_URL="postgresql+asyncpg://identity_app:<pw>@127.0.0.1:5432/ars_persistence"
export ARS_MEMORY_DATABASE_URL="postgresql+asyncpg://memory_app:<pw>@127.0.0.1:5432/ars_persistence"
export ARS_MCP_DATABASE_URL="postgresql+asyncpg://mcp_app:<pw>@127.0.0.1:5432/ars_persistence"
export ARS_IDENTITY_MIGRATION_DATABASE_URL="postgresql://identity_migrator:<pw>@127.0.0.1:5432/ars_persistence"
export ARS_MEMORY_MIGRATION_DATABASE_URL="postgresql://memory_migrator:<pw>@127.0.0.1:5432/ars_persistence"
export ARS_MCP_MIGRATION_DATABASE_URL="postgresql://mcp_migrator:<pw>@127.0.0.1:5432/ars_persistence"
uv run uvicorn ars.main:create_app --factory --reload
curl -s http://127.0.0.1:8000/health | jq .
curl -s http://127.0.0.1:8000/ready | jq .
```

角色/schema 需事先按 `migrations/README.md` 的隔离要求供给（`*_migrator` 持有 schema，`*_app` 仅最小运行时授权）；测试 harness 会自行创建三域角色/schema 并生成指向 Compose PostgreSQL 的临时 `psql` wrapper，要求 Docker 可用。

## 6. 部署假设与 UNCOVERED

- 生产镜像/部署必须挂载 `migrations/`、提供可执行 `psql`、注入 7 个必需环境变量与既有 expand 迁移权限；当前不提供 Helm/K8s、生产角色/schema 供给、凭据挂载/轮换或独立 migration job。
- 事件中继/消费后台循环、NATS/外部 broker 与其它 kernel/未合并域不在本片范围；MCP refresh 的 discovery/控制事实/私钥提供者无生产实现（默认 fail-closed `refresh_dependency_unavailable`，见第 8 节）；memory 后台 forget/export 仍为进程内 asyncio，进程重启后的周期对账（`run_pending`）、持久 worker 与多进程接管不在本片范围；readiness 不验证迁移历史、容量/SLO/多实例故障演练尚未覆盖。
- runner 子进程 argv 中的 migrator DSN 可见性与超时后 `psql` 孤儿进程属 S2 登记的既有 P3，修复需另片授权；生产凭据隔离仍为 UNCOVERED。

## 7. memory 与 identity 生产接线（APPWIRE-S4）

- identity 连接池（`ARS_IDENTITY_DATABASE_URL`，`identity_app`）：供 `KernelActorVerifier` 的 `SessionIdentityFacts` 读取 actor 事实与 `PostgresIdentityFence` 读取授权 fence；每次读取在新事务内先设置事务级 `app.tenant_id`/`app.caller_id` GUC 再查询 identity schema，`FenceUnavailable`/`FenceRejected` 保持 fail-closed（不吞异常放行）。
- memory 连接池（`ARS_MEMORY_DATABASE_URL`，`memory_app`）：只承载 `MemoryServices` 的 UoW/仓储；`memory_app` 不获得 identity schema 权限，两池不得用同一 DSN 兼用。
- 授权器：`KernelTaskAuthorizer(PostgresIdentityFence)` 注入 `build_services`，forget/export 后台任务在 claim、外部调用前与成功提交前经 `get_current` + `fresh_second_read` 重验；授权拒绝稳定失败为 `task_authorization_denied`，授权源不可用保留可回收 lease、不调用 provider、不写产物。
- 认证器：`CallerScopeAuthenticator(key=ARS_CALLER_SCOPE_HMAC_KEY, clock=SystemClock)` 写入 `app.state.memory_caller_scope_authenticator`，与 MCP 控制面共享令牌格式与密钥。
- UNCOVERED：后台 forget/export 仍为进程内 asyncio；进程重启后的周期对账（`run_pending`）未调度，持久 worker、多进程接管与部署拓扑不在本片。

## 8. MCP 控制面生产接线（APPWIRE-S5）

- mcp 连接池（`ARS_MCP_DATABASE_URL`，`mcp_app`）：构造真实 Postgres 仓储（views/keys/tasks/bindings/config）、`JwsSnapshotSigner` 与共享 HMAC `CallerScopeAuthenticator`，写入 `app.state.mcp_control_plane_services` 与 `app.state.mcp_caller_scope_authenticator`；bindings、head、固定视图、refresh task、revoke 与 events replay 在配置完整且启动成功后不再 503（未启动或无快照时仍分别返回 503 `control_plane_unavailable`、404 `capability_view_unavailable`，不伪报 ready）。
- refresh 外部依赖：`DiscoveryPort`、`ControlFactsPort`、`PrivateKeyProvider` 没有生产实现；默认组合根注入 3 个 fail-closed 适配器，refresh 任务以稳定 `error_code=refresh_dependency_unavailable` 失败（域名错误同值、503），不伪造发现结果、控制事实或私钥。`McpPortOverrides(discovery=..., facts=..., private_keys=...)` 仅作为 `create_app(settings, mcp_ports=...)` 的受信组合根/测试注入缝；仓库与配置不得存放私钥/KMS 凭据。
- 后台 refresh 为进程内 `asyncio.create_task`；进程退出/重启时未完成任务由任务 lease 过期在读路径收敛为 `refresh_task_lost`，不启动跨进程 worker。事件中继/消费后台循环与 NATS/外部 broker 不在本片范围。
- UNCOVERED：真实上游发现、控制事实来源与 KMS/HSM 私钥提供者；事件中继/消费 worker/NATS；生产部署拓扑与人工 QA。
