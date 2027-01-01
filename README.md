# agent-resources-service

基于 Python FastAPI 的 Agent 资源管理与网关项目，目标是统一管理 skill、MCP、知识库、本体库、记忆系统、模型等资源。

> 当前处于初始化阶段。服务端提供健康检查与已冻结的共享契约；Web 端提供 U01 应用壳与公共安全组件，各资源域的完整管理页面尚未实现。

## 当前能力

- `GET /health`：liveness 探测，恒返回 200 `{"status":"ok"}`；`GET /ready`：readiness 探测，对 identity/memory/mcp 三个运行时连接池执行受超时限制的 `SELECT 1`，全部可用返回 200 `ready`，否则 503 `not_ready` 稳定结构。
- 提供有界 L1 单请求执行面：F10 renderer 构建不可变 revision，宿主执行 endpoint allowlist、DNS/IP 固定、逐跳 redirect 重验、secret 位置约束、有界响应读取和按 domain/provider/caller/host 分区连接池；旧 revision 按 lease drain，撤销后的副作用调用进入对账。协议见 [L1 executor v1](docs/protocols/plugin-runtime/l1-executor-v1.md)，样例见 [generic-rest-tool](plugins/l1/generic-rest-tool/README.md)。
- 记忆域提供 caller 内手工记忆的同步写入、不可变 revision、按已验证 actor 收窄的全文检索、同步 tombstone 与异步 forget/export 任务，数据落在启用 FORCED RLS 的 PostgreSQL；协议见 [docs/protocols/memory/README.md](docs/protocols/memory/README.md)。记忆域提供能力自省 `GET /api/v1/callers/{caller_id}/memory/capabilities`（与 SPI 同源的冻结六字段）。记忆域生产入口已按配置接线：`create_app` 启动时用 identity 连接池（`identity_app`）验证 actor 事实与任务授权 fence、用 memory 连接池（`memory_app`）装配服务并挂载共享 HMAC caller-scope 认证器；缺配置启动 fail-closed，未装配服务时端点仍返回 503 `space_unavailable`，配置见 [应用启动与配置](docs/operations/app-bootstrap.md)。进程内后台 forget/export 与进程重启后的周期对账仍为 UNCOVERED（见记忆协议 §12）。
- MCP 能力视图控制面管理端点已按配置接线：`create_app` 启动时用 mcp 连接池（`mcp_app`）装配真实 Postgres 仓储（views/keys/tasks/bindings/config）、`JwsSnapshotSigner` 与共享 HMAC caller-scope 认证器，bindings、head、固定视图、refresh task、revoke 与 events replay 在生产入口不再 503；refresh 依赖的 discovery、控制事实与私钥提供者没有生产实现，默认任务显式失败 `refresh_dependency_unavailable`（仅受信组合根可经 `McpPortOverrides` 注入适配器），真实发现/KMS 私钥、事件中继/worker/NATS 仍为 UNCOVERED；协议见 [MCP 控制面](docs/protocols/mcp/control-plane.md)，配置见 [应用启动与配置](docs/operations/app-bootstrap.md)。
- 同一 React 应用可作为独立 WebUI 或 Portal remote 构建，并展示权限、RFC 9457 错误、完整冻结任务状态（含 `cancel_requested`）、任务对账和只写 secret 的公共组件；BFF session 的 caller scope 必须唯一，Portal 可分发样式全部限制在 `.app-shell` 前缀内，不修改宿主文档。

## 环境要求

- Python 3.12（`.python-version` 固定为 `3.12.12`）
- uv
- PostgreSQL client（`psql`）与仓库 `migrations/` 目录（应用启动执行 expand 迁移所需；生产部署需挂载）
- Node.js 22.12+ 与 npm 11（Web 端）

## 安装

在项目根目录执行：

```bash
uv sync --locked
```

## 快速开始

启动前设置必需环境变量（HMAC 密钥、三个运行时 DSN 与三个迁移 DSN，缺一即 fail-fast 抛 `ConfigurationError` 且不回显值），并确保 `psql` 可执行、`ARS_MIGRATIONS_ROOT`（默认 `./migrations`）已挂载；完整变量表与本地角色/schema 供给见 [应用启动与配置](docs/operations/app-bootstrap.md)。应用工厂会在启动时仅执行 expand 迁移：

```bash
export ARS_CALLER_SCOPE_HMAC_KEY=... ARS_IDENTITY_DATABASE_URL=... # 其余必需项见 docs/operations/app-bootstrap.md
uv run uvicorn ars.main:create_app --factory --reload
```

请求 liveness 与 readiness：

```bash
curl http://127.0.0.1:8000/health
curl http://127.0.0.1:8000/ready
```

预期响应：`/health` 为 200 `{"status":"ok"}`；`/ready` 全部可用时为 200 `{"status":"ready","checks":{"identity":"ok","memory":"ok","mcp":"ok"},"errors":[]}`，任一域不可用或未初始化时为 503 `not_ready` 稳定结构（不含 DSN/异常文本）。

安装并启动 Web 开发服务器：

```bash
cd web
npm ci
npm run dev
```

Web 应用的浏览器会话必须由 Foundation OIDC SSO 与同源 ARS BFF 建立。开发服务器默认请求 /api/v1/ui/session；BFF 负责返回用户有权使用的 caller 与 scope，并在后续接口中重新授权。浏览器不会把 Portal postMessage 中的 tenant/caller 当作身份事实。

## 本地开发、测试与构建

```bash
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run ty check
uv run lint-imports
uv run python scripts/check_module_size.py src --max-lines 400
uv run pytest
uv build
```

测试包含分支覆盖率、健康检查 Gherkin 场景和依赖方向负向验证。覆盖率下限按本次实测基线设为 100%，不得在后续变更中通过下调门槛掩盖未覆盖代码。

记忆域与 APPWIRE 启动测试会通过 Docker Compose 自行启动 PostgreSQL、创建各域 migrator/app 角色与 schema，并应用迁移（APPWIRE 启动 E2E 使用临时 `psql` wrapper，要求本机 Docker 可用），无需手工迁移。

Web 端质量门禁与双构建：

```bash
cd web
npm run lint
npm run typecheck
npm run test
npm run build
npm run test:browser
```

浏览器证据默认写入系统临时目录；若需保留 WP253 Review 截图，可显式指定任务证据目录：

```bash
WP253_EVIDENCE_DIR=/absolute/path/to/outputs npm run test:browser
```

npm run build 从同一 src/app/main.tsx 入口生成：

- web/dist/standalone：独立 WebUI。
- web/dist/portal：带锁版 Module Federation remoteEntry.js 的 Portal remote。

`npm run test:browser` 会重建两个产物，从 production `main.tsx` standalone 入口和构建后 `remoteEntry.js` 的真实宿主入口在桌面 1440x900、移动 390x844 运行 Chromium，并验证宿主同名节点的 computed style 在远端加载、挂载和卸载前后不变。

Portal 生产接入还要求 Foundation Manifest 的 entry、artifact digest、signature、required URN、Shell 版本范围与 API contract version 校验。真实 Foundation/Portal 宿主、后端 OpenAPI/RLS、生产部署与 provider、U02-U04 完整页面和人工 QA 仍未覆盖。

Web 文档和部署边界详见 [web/README.md](web/README.md)。

变异测试只在夜间定时或手动工作流中运行，不阻塞 PR；存活变异体需要人工审查：

```bash
uv run mutmut run
uv run mutmut results
```

## 贡献

贡献流程、分支约定和验证要求见 [CONTRIBUTING.md](CONTRIBUTING.md)，用户可见变化记录见 [CHANGELOG.md](CHANGELOG.md)。

## 安全

请勿通过公开 Issue 披露漏洞细节。安全报告渠道状态与处理边界见 [SECURITY.md](SECURITY.md)。

## 协议资产与第三方许可

`contracts/mcp/` 中的 MCP 与 Tasks 协议资产来自固定上游提交。本项目代码采用 MIT 许可证，但该许可证不覆盖、取代或重新许可这些 vendored 资产；其来源、许可证副本与适用边界见 [MCP 第三方许可声明](contracts/mcp/THIRD_PARTY_NOTICES.md)。

## 许可证

本项目原创代码采用 [MIT 许可证](LICENSE)；第三方协议资产以其 notice 指向的许可证为准。
