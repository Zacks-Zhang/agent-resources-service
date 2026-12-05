# agent-resources-service

基于 Python FastAPI 的 Agent 资源管理与网关项目，目标是统一管理 skill、MCP、知识库、本体库、记忆系统、模型等资源。

> 当前处于初始化阶段。服务端提供健康检查与已冻结的共享契约；Web 端提供 U01 应用壳与公共安全组件，各资源域的完整管理页面尚未实现。

## 当前能力

- `GET /health`：返回服务健康状态。
- 提供有界 L1 单请求执行面：F10 renderer 构建不可变 revision，宿主执行 endpoint allowlist、DNS/IP 固定、逐跳 redirect 重验、secret 位置约束、有界响应读取和按 domain/provider/caller/host 分区连接池；旧 revision 按 lease drain，撤销后的副作用调用进入对账。协议见 [L1 executor v1](docs/protocols/plugin-runtime/l1-executor-v1.md)，样例见 [generic-rest-tool](plugins/l1/generic-rest-tool/README.md)。
- 记忆域提供 caller 内手工记忆的同步写入、不可变 revision、按已验证 actor 收窄的全文检索、同步 tombstone 与异步 forget/export 任务，数据落在启用 FORCED RLS 的 PostgreSQL；协议见 [docs/protocols/memory/README.md](docs/protocols/memory/README.md)。记忆域生产入口尚未接线（由集成任务承接），缺少服务装配时记忆端点返回 503 `space_unavailable`。
- 模型域提供 caller 内自管的模型注册表、alias 与不可变 route revision，原生同步 `/model-chat-completions`、`/model-embeddings`、`/model-rerank` 调用，`/models` 目录与能力视图，以及 OpenAI-compatible profile v1 的非流式 Chat Completions、Embeddings 与 `/openai/v1/models`；默认 `direct-model` provider 经 L1 egress 直连 OpenAI-compatible 端点，调用记录与事件落在启用 FORCED RLS 的 PostgreSQL；协议见 [docs/protocols/model/README.md](docs/protocols/model/README.md) 与 [docs/compatibility/openai/README.md](docs/compatibility/openai/README.md)。模型域生产入口尚未接线（由集成任务承接），缺少服务装配时模型端点返回 503 `model_unavailable`。
- 同一 React 应用可作为独立 WebUI 或 Portal remote 构建，并展示权限、RFC 9457 错误、完整冻结任务状态（含 `cancel_requested`）、任务对账和只写 secret 的公共组件；BFF session 的 caller scope 必须唯一，Portal 可分发样式全部限制在 `.app-shell` 前缀内，不修改宿主文档。

## 环境要求

- Python 3.12（`.python-version` 固定为 `3.12.12`）
- uv
- Node.js 22.12+ 与 npm 11（Web 端）

## 安装

在项目根目录执行：

```bash
uv sync --locked
```

## 快速开始

启动开发服务：

```bash
uv run uvicorn ars.main:app --reload
```

请求健康检查：

```bash
curl http://127.0.0.1:8000/health
```

预期响应：

```json
{"status":"ok"}
```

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

记忆域测试会自行启动 PostgreSQL、创建 `memory_migrator` 与 `memory_app` 角色，并通过 `uv run python -m migrations._runner --domain memory` 应用 `migrations/memory`，无需手工迁移。

模型域测试同样自行启动 PostgreSQL：通过 `deploy/compose/compose.yml` 的 docker compose 服务拉起实例（需要本机 Docker），创建 `model_migrator` 与 `model_app` 角色，并用 `uv run python -m migrations._runner --domain model` 应用 `migrations/model`。上游 OpenAI-compatible 服务由测试进程内的本地假 HTTP 服务（绑定 127.0.0.1 随机端口）模拟，egress 策略仍按公网地址校验，不会访问真实外部 provider。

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
