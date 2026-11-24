# MCP 2026-07-28 协议基线

本文说明 F03 切片冻结的线协议、生成类型和 raw 验证边界。权威设计仍是 [agent-resources-service-design.md](../../agent-resources-service-design.md) 的 1.2 与 10.2；机器可读来源及逐文件摘要见 [sources.json](../../../contracts/mcp/2026-07-28/sources.json)。

## 范围与官方来源

核心资产来自 `modelcontextprotocol/modelcontextprotocol` 的正式标签 `2026-07-28`，固定提交为 `5f5440bb26a62e2cf3440b92da5a667efa03b267`。Tasks 资产来自 `modelcontextprotocol/ext-tasks` 的标签 `v0.2.3`，固定提交为 `cc9aaac1047a9440b07486e38f37060bbebeef4c`，扩展标识为 `io.modelcontextprotocol/tasks`。

Tasks 没有同名日期标签；`v0.2.3` 是本次固定且已核验的扩展标签。其稳定目录为 `schema/2026-07-28/`。较早扩展标签中的部分终态示例曾误用 `resultType:"task"`，`v0.2.3` 已修正为 `"complete"`，因此本切片不使用那些旧示例作为正确性基线。

所有生成输入均已检入。生成和测试不获取浮动版本、不访问运行时外网。来源摘要由本项目独立计算，不表示上游提供了签名。

生成器内的 `FROZEN_SOURCES` 独立固定 core/Tasks 的 tag、commit、四个 upstream path 和 SHA256。默认生成与 `--check` 均先要求 `sources.json` 精确匹配这些常量，再核对本地资产 digest。协议 re-pin 必须显式修改生成器冻结事实、sources、官方资产、generated 和 semantic 并经过评审，不能只重生成自洽文件。

离线门禁证明本地交付未偏离冻结常量；它不重新证明远端内容，也不阻止同时篡改所有代码与常量的恶意行为。

## 许可证与资产归属

vendored 资产的来源、许可证正文路径及 SHA256 见 [MCP 第三方许可声明](../../../contracts/mcp/THIRD_PARTY_NOTICES.md)。仓库根的 MIT License 仅适用于本项目原创代码，不会覆盖上游协议资产的适用条款，也不重新许可 vendored 资产。

核心上游的 `LICENSE` 是 MIT to Apache-2.0 的过渡文本，同时保留 Apache-2.0、MIT 和 CC-BY-4.0 的相关条款，不能概括为整批资产已统一重新许可。Tasks 扩展的固定提交以 Apache-2.0 副本为准。notice 只说明来源与适用范围，不修改本仓库的根 `LICENSE`。

## 现代线协议

### 无 initialize 握手，逐请求声明

`2026-07-28` 没有协议级 `initialize` / `notifications/initialized` 协商握手。每个请求都在 `params._meta` 携带：

- 必填 `io.modelcontextprotocol/protocolVersion`；本切片固定为 `2026-07-28`。
- 必填 `io.modelcontextprotocol/clientCapabilities`，只代表当前请求。
- 可选 `io.modelcontextprotocol/clientInfo`。

结果可在 `_meta["io.modelcontextprotocol/serverInfo"]` 自报服务器身份；该字段不参与安全决策。不得从先前连接、先前请求或自报身份继承能力。

服务器必须实现 `server/discover`，客户端可以先发现，也可以直接调用并处理版本错误。发现结果的服务器能力只从 `capabilities` 读取，支持版本从 `supportedVersions` 读取；这与版本错误的 `error.data.supported` 字段不是同一字段。

### 单 POST endpoint 与 header

Streamable HTTP 使用一个支持 POST 的 MCP endpoint。每条 JSON-RPC 消息都是一个新的 POST，body 是单个 request 或 notification，不是 batch 或 response。请求的 `Accept` 必须明确同时声明可接受的 `application/json` 与 `text/event-stream`，`*/*` 或 `application/*` 不能替代任一明确声明；服务器按请求返回单个 JSON 对象或该请求作用域内的 SSE 流。

两种媒体类型均须以合法参数和 `q>0` 表示可用，`q=0` 或无效 `q` 视为不可接受。为避免 `q=0` 被后续重复声明掩盖，任一受支持媒体类型重复出现都返回 HTTP 400 和 `-32020 HeaderMismatch`。

现代传输不建立协议 session，不使用独立 GET stream 或 `Last-Event-ID` 恢复。每个 POST 必须有 `MCP-Protocol-Version`，其值与正文 `_meta` 中的版本一致。`Mcp-Method` 与 JSON-RPC `method` 一致；`tools/call`、`resources/read`、`prompts/get` 还必须让 `Mcp-Name` 分别对应 `params.name` 或 `params.uri`。

不能安全放入 ASCII header 的值，以及本身匹配 sentinel 的值，使用 UTF-8 标准 Base64 和精确的小写格式 `=?base64?...?=`。服务端先解码再与正文比较。正文缺少必需的 `protocolVersion` 或 `clientCapabilities` 时返回 HTTP 400 和 `-32602 Invalid params`；这与 HTTP header 缺失、malformed 或与正文不一致时的 HTTP 400 和 `-32020 HeaderMismatch` 不同。不支持的版本返回 HTTP 400 和 `-32022 UnsupportedProtocolVersionError`，其 `data` 使用 `supported` 与 `requested`。

## 生成类型与 raw 分派

### 核心 strict，扩展原样保留

生成只以本地核心和 Tasks JSON Schema 为输入；TypeScript 文件只做类型、常量与注释交叉核对。生成器复用锁文件已有的 Pydantic `2.14.4`，不修改 `pyproject.toml` 或 `uv.lock`，也不新增代码生成依赖。

核心已知字段执行严格类型和必填校验，不以默认值或标量 coercion 把 malformed 输入变合法，未声明的核心字段不得静默进入核心模型。协议允许的扩展不能被全局 `extra=forbid` 一并删除：

- `_meta` 中的任意 JSON 值保持深度相等，包括 `null`、布尔、数字、混合数组和嵌套对象。
- 反向域名扩展字段保留原始 JSON，例如 `com.example.vendor/diagnostic`。
- 核心 discriminator 未知时 fail closed，不回退成形状相近的已知类型。

官方核心 `ResultType` 为开放字符串，以容纳扩展；这不表示任何字符串都是成功结果。raw 分派只接受当前上下文已知的 `complete`、`input_required` 和满足 Tasks 条件的 `task`。未知核心 `resultType` 必须报 unknown resultType，不能作为 complete、input_required 或 task 成功返回。

工具执行的 `CallToolResult.isError:true` 仍是 `resultType:"complete"` 的工具结果，不能据此合成 JSON-RPC 协议错误。

### Tasks 是逐请求可选扩展

客户端在当前请求的 `params._meta["io.modelcontextprotocol/clientCapabilities"].extensions` 中以 `io.modelcontextprotocol/tasks:{}` 声明支持；服务器通过 `server/discover` 的 `result.capabilities.extensions` 声明支持。空对象表示无额外设置。

声明支持不等于要求异步，服务器仍可返回普通 complete 结果。本版本只有 `tools/call` 可由 Tasks 增强；只有创建 task 的初始结果使用 `resultType:"task"`。未在当前请求声明时不得返回 task；若服务器只能以 task 完成，则返回 `-32021 MissingRequiredClientCapability`，并在 `error.data.requiredCapabilities.extensions` 指出该扩展。

`tasks/get`、`tasks/update`、`tasks/cancel` 的 HTTP `Mcp-Name` 必须绑定 `params.taskId`，它们的成功结果均使用 `resultType:"complete"`。Task 的 `ttlMs` 是任务生命周期，不是响应缓存 TTL，也不隐含 `cacheScope`。

## 离线验证用法

在仓库根目录执行：

```bash
# 重生成并检查零漂移。
uv run python scripts/generate_mcp_types.py
uv run python scripts/generate_mcp_types.py --check
git diff --exit-code -- src/ars/domains/mcp/protocol
git status --short -- src/ars/domains/mcp/protocol

# 独立验证 raw JSON、HTTP、Base64、resultType 与 Tasks。
uv run pytest --no-cov tests/contract/mcp -q
```

聚焦 pytest 命令使用 `--no-cov` 关闭全局覆盖率门槛；完整 `uv run pytest` 仍执行覆盖率检查。`--check` 用于 CI 和本地 drift 检查，不应修复或接受手改。raw harness 不导入生成模型，黄金数据不依赖运行时外网。合法、非法、扩展保留和失败路径都必须有向量；生成类型测试通过不能替代 raw 测试，反之亦然。上述命令是验收用法，实际是否通过以当次命令和 CI 证据为准，本文不预写 PASS 结论。

## 文档影响分析

本切片新增机器协议资产和协议专用说明，因此同步更新 `contracts/mcp/README.md`、`contracts/mcp/2026-07-28/sources.json` 与本文。权威设计已经描述同一线协议，无需在本切片改写设计。

本切片同时新增 vendored 许可证和第三方 notice，因此根 `README.md` 增加资产归属入口，本文件与 `contracts/mcp/README.md` 指向同一 notice。根 `LICENSE` 保持不变，以维持本项目原创代码的既有许可；`CONTRIBUTING.md` 与 `CHANGELOG.md` 不因本切片发生变化。若后续发布政策要求维护版本历史或重新选择项目许可证，应在完成前取得相应写边界。

## UNCOVERED

本切片只证明冻结 schema、生成类型和 raw 协议向量，不覆盖：

- Foundation、MCP SDK 或 SDK 与真实客户端/服务器的互操作。
- 生产认证、生产挂载、网络入口和服务部署。
- M0/M1 的其他验收项及完整发布验收。
- 真实 provider、数据库、消息系统、外部基础设施或官方 conformance 套件。
- 完整 MCP 服务、G01-G04、旧版适配器及持久任务状态机。
- 人工 QA、浏览器/Inspector 手工验证与生产安全演练。
