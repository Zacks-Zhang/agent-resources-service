# ARS OpenAI-compatible Profile v1

本文说明 `POST /openai/v1/chat/completions`、`POST /openai/v1/embeddings` 与 `GET /openai/v1/models` 在 D07 中的实现。两个调用入口与原生 `/model-chat-completions`、`/model-embeddings` 调用同一 application contract：alias 解析固定到 route revision、候选按能力过滤、只有确认未发送且策略允许时才 failover、按 endpoint 熔断、四维限流与并发预算、两阶段幂等记录、调用账本与同事务 outbox。这些语义见 [原生 Model API v1](../../protocols/model/model-api-v1.md) 第 3.5 至 3.11 节与第 4 至 7 节；本文只描述兼容层的差异。逐字段的权威矩阵是 [contracts/openai/profile-v1.md](../../../contracts/openai/profile-v1.md)，机器可读形状见 [contracts/openapi/model.yaml](../../../contracts/openapi/model.yaml)。本文与契约冲突时以契约为准；契约与代码不一致处记录代码事实。

## 1. 认证与 caller 绑定

- 接受 `Authorization: Bearer <caller scope 令牌>` 或 `X-ARS-Caller-Scope: <同一令牌>`；Bearer 优先。令牌格式、验签密钥 `ARS_CALLER_SCOPE_HMAC_KEY` 与信任边界沿用 MCP/记忆域的 caller-scope 令牌：持有该对称密钥即可签发任意 tenant/caller/scope，令牌没有 `iss`/`aud`/`jti`/`iat`/`nbf`，也不能在 `exp` 前撤销。Bearer 只是把同一对称令牌放进标准头，不提供更强的身份保证。
- 路径不含 caller 参数，也禁止用 `X-Caller-Id`、`model` 或任何请求字段切换 caller：`model` 只解析为令牌 caller 的 alias；调用身份只来自令牌。
- 令牌缺失、Bearer 格式错误、无效或过期 → 401 `authentication_error` / `authentication_required`；验签密钥缺失或过短等服务端配置错误 → 503 `server_error` / `caller_scope_unavailable` 并携带 `x-should-retry:false`（客户端更换凭据无法解决；原生入口同为 503）；缺少 `model:caller` → 403 `permission_error` / `permission_denied`。
- 令牌原文只进入 `principal_digest = sha256("model-credential/v1" || JCS({"token": <原文>}))`，不进入日志、响应或事件。

## 2. 请求解析

- 请求体必须是 JSON 对象：重复键、非对象、NaN/Infinity 与非法 JSON → 400 `invalid_request_error` / `invalid_request`；`Content-Length` 或实际读取超过 1 MiB → 413 `invalid_request_error` / `request_too_large`。
- 请求模型 `extra="forbid"`，按第一条校验错误响应：未知字段或不支持的取值 → 400 `unsupported_parameter`，`param` 为字段路径（如 `tools`、`messages[0].name`）；类型与范围错误 → 400 `invalid_request`，`param` 为字段路径。任何未列字段都不得静默忽略。

## 3. Chat Completions v1 字段矩阵

| 字段 | 状态 | 规则 | 违反时 |
| --- | --- | --- | --- |
| `model` | 必填 | 非空字符串（≤256），解析为当前 caller 的 alias；不存在、未发布或对当前 caller 不可见统一为 404 | `invalid_request` / 404 `model_not_found` |
| `messages` | 必填 | 数组且 ≥1 项 | `invalid_request` |
| `messages[].role` | 必填 | `system`、`user` 或 `assistant` | `invalid_request` |
| `messages[].content` | 必填 | 非空字符串（不含 NUL）；content part 数组、图片、音频均拒绝 | `invalid_request` |
| `messages[]` 其他键 | 拒绝 | 只允许 `role`、`content`；`name`、`tool_calls`、`tool_call_id`、`refusal`、`audio` 等 | `unsupported_parameter` |
| `max_completion_tokens` | 可选 | 正整数；> alias `max_output_tokens` → 400 `invalid_request`（发送上游前，不改写为另一上限） | `invalid_request` |
| `temperature` | 可选 | 数值 0..2 | `invalid_request` |
| `top_p` | 可选 | 数值 0..1 | `invalid_request` |
| `frequency_penalty` / `presence_penalty` | 可选 | 数值 -2..2 | `invalid_request` |
| `stop` | 可选 | 非空字符串或 1..4 个非空字符串数组 | `invalid_request` |
| `n` | 可选 | 只允许省略、`null` 或 `1` | `unsupported_parameter` |
| `stream` | 可选 | 只允许省略或 `false`；`true` → `unsupported_parameter`（D07 不交付 SSE） | `unsupported_parameter` |
| `stream_options` | 拒绝 | 因 `stream=false`，出现即 400（含 `include_usage`） | `unsupported_parameter` |
| `response_format` | 可选 | 只允许省略或 `{"type":"text"}`；`json_object`、`json_schema` 及其他键 | `unsupported_parameter` |
| `user` | 可选 | 字符串 ≤255；只进入幂等 request hash，不转发上游，不用于认证或 caller 映射 | `invalid_request` |
| 其他字段 | 拒绝 | `max_tokens`、`tools`、`tool_choice`、`functions`、`logprobs`、`logit_bias`、`seed`、`metadata`、`service_tier`、`modalities`、`verbosity`、`reasoning_effort`、`store`、`prediction`、`web_search_options`、`audio`、`parallel_tool_calls`、`function_call`、`prompt_cache_*`、`safety_identifier` 等任何未列字段 | `unsupported_parameter` |

### Chat 非流式响应

`{id: "chatcmpl-<invocation uuid hex>", object: "chat.completion", created, model: <alias>, choices: [{index: 0, message: {role: "assistant", content}, finish_reason: stop|length|content_filter}], usage?}`。`choices` 恰有一项，不输出 logprobs、tool calls、refusal 或自定义字段；`model` 回显 alias，实际 provider 模型、route revision 与 provider request ID 只进入原生调用账本。

## 4. Embeddings v1 字段矩阵

| 字段 | 状态 | 规则 | 违反时 |
| --- | --- | --- | --- |
| `model` | 必填 | 同 Chat | 同 Chat |
| `input` | 必填 | 非空字符串或 1..2048 个非空字符串数组；token 数组、嵌套数组、空数组、其他类型 | `invalid_request` |
| `encoding_format` | 可选 | `float`（默认）或 `base64` | `invalid_request` |
| `dimensions` | 可选 | 正整数；v1 registry 不声明可变维度，任何显式 `dimensions` 在发送上游前拒绝 | 400 `unsupported_dimensions` |
| `user` | 可选 | 同 Chat | 同 Chat |
| 其他字段 | 拒绝 | 任何未列字段 | `unsupported_parameter` |

响应 `{object: "list", data: [{index, object: "embedding", embedding}], model: <alias>, usage: {prompt_tokens, total_tokens}}`：`index` 从 0 连续；`float` 为 JSON number 数组，`base64` 为 little-endian IEEE-754 float32 的标准 Base64（字节数 = dimensions × 4）；向量长度等于上游实际维度，不截断、不补零。Embeddings 输入没有 token 计数限制，只受条数与 1 MiB 请求体上限约束。

## 5. usage 规则

- 用量只来自上游实际计量：chat 要求 `prompt_tokens`、`completion_tokens`、`total_tokens` 同时为非负整数且 `prompt + completion = total`；embeddings/rerank 要求 `prompt_tokens` 与 `total_tokens`，上游报告 `completion_tokens` 时取上游值，未报告时记 0。该 0 表示该操作没有 completion，是确定事实，不是对缺失计量的估算。
- Chat 非流式：usage 未知时省略整个 `usage` 字段，其余结果正常返回；不估算成零，也不输出 `usage: null`。
- Embeddings：usage 未知时返回 502 `server_error` / `usage_unavailable` 与 `x-should-retry: false`；不填零、不省略必填 `usage`、不把向量伪装成完整响应，也不自动重试计费调用。调用账本记录的是上游事实（`status=succeeded`、实际路由、`usage=unknown`），HTTP 响应是 502。
- 原生入口对 usage 未知的 chat 与 embeddings 都返回 200 与 `usage: {status: "unknown"}`。

## 6. `GET /openai/v1/models`

无 `profile` 时返回当前 caller 至少满足一个已开放 profile 的 alias 并集（`capabilities.chat` 或 `capabilities.embedding`）；`?profile=chat_completions` 只返回 `capabilities.chat` 的 alias，`?profile=embeddings` 只返回 `capabilities.embedding` 的 alias；其他值 → 400 `invalid_request_error` / `unsupported_profile`。并集与过滤视图从同一次 registry 快照计算，只包含已发布路由（`current_revision≥1`）的 alias。响应为 `{object: "list", data: [{id: <alias>, object: "model", created, owned_by: "ars"}]}`，`created` 是当前 route revision 的发布时间（Unix 秒）；标准字段只有 `id`、`object`、`created`、`owned_by`，不附加 `profiles`。出现在并集中不代表同时支持 Chat 与 Embeddings；精确能力由原生 `GET .../models/{alias}/capabilities` 表达。其他 caller 的 alias 不会出现，其他 caller 的令牌得到空列表。

## 7. 错误 envelope 与重试信号

非 SSE 错误统一为 `{"error": {"message", "type", "param", "code"}}`，`message` 脱敏，不含上游堆栈、内部地址、`base_url` 或 secret；`param` 为字段路径或 `null`。OpenAI 路径没有 `request_id` 字段，也不回显 `X-Request-Id`。

| 情形 | HTTP | type | code | 头 |
| --- | --- | --- | --- | --- |
| JSON、字段、输入、维度错误；路由模型不具备该能力 | 400 | `invalid_request_error` | `invalid_request` / `unsupported_parameter` / `unsupported_dimensions` / `unsupported_profile` / `capability_unsupported` | `x-should-retry: false` |
| alias 不存在、未发布或不可见 | 404 | `not_found_error` | `model_not_found` | `x-should-retry: false` |
| 认证失败（令牌缺失、Bearer 格式错误、无效或过期） | 401 | `authentication_error` | `authentication_required` | `x-should-retry: false` |
| 授权不足 | 403 | `permission_error` | `permission_denied` | `x-should-retry: false` |
| 请求体超过 1 MiB | 413 | `invalid_request_error` | `request_too_large` | `x-should-retry: false` |
| 同键不同 body / 仍在执行 | 409 | `invalid_request_error` | `idempotency_key_conflict` / `idempotency_in_progress` | `x-should-retry: false` |
| 配额、并发或 token 预算超限 | 429 | `rate_limit_error` | `rate_limit_exceeded` | `Retry-After`（秒）；不带 `x-should-retry` |
| 上游非 2xx、响应无效、回显密钥；Embeddings usage 缺失 | 502 | `server_error` | `upstream_failed` / `invalid_upstream_response` / `usage_unavailable` | `x-should-retry: false` |
| 结果不确定、路由不可用、熔断、端点配置非法、服务未装配、验签密钥缺失或过短 | 503 | `server_error` | `outcome_unknown` / `route_unavailable` / `circuit_open` / `invalid_config` / `model_unavailable` / `caller_scope_unavailable` | `x-should-retry: false`；`circuit_open` 与 `rate_limit_exceeded` 另带 `Retry-After` |
| 未开放端点 | 404 | `not_found_error` | `unsupported_endpoint` | `x-should-retry: false` |

所有 4xx（429 除外）与 502/503/504 都携带 `x-should-retry: false`，避免锁版 SDK 对 409 或 5xx 的默认重试。当前实现没有产生 500 `internal_error` 的映射：application 内的未知异常被归类为 503 `model_unavailable`；路由层未捕获的异常由框架返回 500，没有 envelope。`Retry-After` 与 `retry_after_ms` 只是退避提示，不是盲重试副作用请求的许可。

## 8. `Idempotency-Key` 与原响应重放

- 可选 header，`^[A-Za-z0-9._:-]{1,255}$`；出现但格式不符 → 400 `invalid_request`，`param = idempotency_key`。未携带 key 时每个请求独立调用上游，禁止用 body hash 合并；锁版 `openai-python` 默认 `max_retries=2`，无 key 的计费调用应由调用方设置 `max_retries=0` 或显式提供 key。
- 键空间为 `(tenant_id, caller_id, operation, principal_digest, idempotency_key)`，operation 为 `openai:chat_completions` 或 `openai:embeddings`；跨 caller 的同字符串键互不解析，令牌轮换后进入不同键空间。
- request hash 为 `sha256(JCS({"profile": "openai-v1", "operation", "request": <已校验的原始 JSON 对象>}))`，保留省略字段与显式 `null` 的差异。
- 同键同 hash 的完成态记录 → 原 HTTP status、原响应字节与白名单头（`content-type`、`x-should-retry`、`retry-after`），不再调用上游，`id`、`created`、`model`、`usage` 都不变；仍在执行 → 409 `idempotency_in_progress`；不同 hash → 409 `idempotency_key_conflict`。错误响应（含 502 `usage_unavailable`）同样按原字节重放。
- 保留 24 小时（`expires_at = completed_at + 24h`），过期后同键可成为新调用；`in_progress` 租约 60 秒。响应副本含 chat 正文或向量，按敏感数据保存在 caller 隔离的 `model.model_idempotency` 中。

## 9. 未开放端点

`/openai/v1/*` 下除 `POST /chat/completions`、`POST /embeddings`、`GET /models` 之外的任何路径与方法都由兜底路由返回 404 `{"error": {"message", "type": "not_found_error", "param": null, "code": "unsupported_endpoint"}}` 与 `x-should-retry: false`，包括 `/openai/v1/responses`、`/openai/v1/rerank`、`/openai/v1/completions`、`/openai/v1/moderations`、`/openai/v1/models/{id}`、Files、Fine-tuning、Batches、Assistants、Realtime。不得以 Chat 字段改名、空结果或 ARS task 冒充 Responses，不得伪造 OpenAI 标准 rerank；rerank 只走原生 `/model-rerank`。

## 10. 限制与 UNCOVERED

- SSE 流式输出与断连取消：矩阵已在设计第 4.1 节冻结，D07 不交付，`stream=true` 返回 400。
- Responses profile、tools/vision/json_schema 结构化输出、token 数组输入、可变 `dimensions`、Embeddings token 计数限制。
- 真实 provider 凭据与生产接线：D07 只用本地假 HTTP 上游验证完整 egress 路径；`create_app` 尚未装配 `app.state.model_services`，装配前所有 `/openai/v1/*` 返回 503 `model_unavailable`。
- caller-scope 令牌的生产签发、轮换、撤销与密钥管理（KMS/HSM）；Bearer 携带的是同一对称令牌。
- 多实例部署下的限流、并发、token 预算与熔断状态共享；幂等记录的保留期清理。
