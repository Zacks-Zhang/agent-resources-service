# ARS OpenAI-compatible Profile v1

本 profile 是 ARS 模型域的同步调用适配器：`POST /openai/v1/chat/completions` 与 `POST /openai/v1/embeddings` 调用与原生入口相同的应用契约、路由、配额、幂等与审计。首版只有非流式 JSON；SSE 事件顺序已由设计文档 §4.1 冻结，但不在 D07 交付。

## 认证与 caller

- 接受 `Authorization: Bearer <caller scope 令牌>` 或 `X-ARS-Caller-Scope`；令牌必须绑定唯一 caller 且含 `model:caller`。
- 路径不含 caller 参数，也禁止用 `X-Caller-Id`、`model` 或任何请求字段切换 caller。`model` 只解析为当前 caller 的公开 alias；alias 不存在、未发布或对当前 caller 不可见统一返回 `404 model_not_found`。
- 缺少/无效令牌→`401 authentication_error`；缺少 scope→`403 permission_error`；验签密钥缺失/过短等服务端配置错误→`503 server_error / caller_scope_unavailable` 并携带 `x-should-retry:false`（客户端更换凭据无法解决，与原生 503 一致）。

## Chat Completions v1 字段矩阵

请求体任何未在下表“可选/必填”列出的字段（含 `max_tokens、tools、tool_choice、functions、logprobs、logit_bias、seed、metadata、service_tier、modalities、verbosity、reasoning_effort、response_format 的其他取值、store、prediction、web_search_options、audio、parallel_tool_calls、function_call、prompt_cache_*、safety_identifier、stream_options` 等）一律 `400 invalid_request_error / unsupported_parameter`，`param` 为该字段名，不得静默忽略。

| 字段 | 状态 | 规则 | 违反时 |
|---|---|---|---|
| `model` | 必填 | 非空字符串，解析为当前 caller 的 alias | 缺失/类型→`invalid_request`；alias 不可见→404 `model_not_found` |
| `messages` | 必填 | 数组且 ≥1 项 | 缺失/空/类型→`invalid_request` |
| `messages[].role` | 必填 | `system \| user \| assistant` | 其他→`invalid_request` |
| `messages[].content` | 必填 | 非空字符串 | 数组、空串、其他类型→`invalid_request` |
| `messages[]` 其他键 | 拒绝 | 只允许 `role、content` | `name、tool_calls、tool_call_id、refusal、audio` 等→`unsupported_parameter` |
| `max_completion_tokens` | 可选 | 正整数；> alias `max_output_tokens` → `400 invalid_request`（不改写为另一上限） | 非正整数→`invalid_request` |
| `temperature` | 可选 | 数值 0..2 | 超范围/非数值→`invalid_request` |
| `top_p` | 可选 | 数值 0..1 | 超范围/非数值→`invalid_request` |
| `frequency_penalty` | 可选 | 数值 -2..2 | 超范围→`invalid_request` |
| `presence_penalty` | 可选 | 数值 -2..2 | 超范围→`invalid_request` |
| `stop` | 可选 | 非空字符串或 1..4 个非空字符串数组 | 其他→`invalid_request` |
| `n` | 可选 | 只允许省略、`null` 或 `1` | 其他→`unsupported_parameter` |
| `stream` | 可选 | 只允许省略或 `false` | `true`→`unsupported_parameter` |
| `stream_options` | 拒绝 | 因 `stream=false`，出现即 400（含 `include_usage`） | `unsupported_parameter` |
| `response_format` | 可选 | 只允许省略或 `{"type":"text"}` | `json_object、json_schema`、其他键→`unsupported_parameter` |
| `user` | 可选 | 字符串，仅作审计标签并进入幂等 request hash | 非字符串→`invalid_request` |

### Chat 非流式响应

`{id:"chatcmpl-<uuid hex>", object:"chat.completion", created, model:<alias>, choices:[{index:0, message:{role:"assistant", content}, finish_reason: stop|length|content_filter}], usage?}`。`usage` 仅含非负整数 `prompt_tokens、completion_tokens、total_tokens`，且来自上游实际计量；**usage 未知时省略整个 `usage` 字段**，其余结果正常返回，不估算成零。

## Embeddings v1 字段矩阵

| 字段 | 状态 | 规则 | 违反时 |
|---|---|---|---|
| `model` | 必填 | 同 Chat | 同 Chat |
| `input` | 必填 | 非空字符串或 1..2048 个非空字符串数组 | token 数组、嵌套数组、空数组、其他类型→`invalid_request` |
| `encoding_format` | 可选 | `float`（默认）或 `base64` | 其他→`invalid_request` |
| `dimensions` | 可选 | 正整数；alias 不支持可变维度或候选不能精确输出时→`400 unsupported_dimensions`（发送上游前） | 非正整数→`invalid_request` |
| `user` | 可选 | 同 Chat | 同 Chat |
| 其他字段 | 拒绝 | 任何未列字段 | `unsupported_parameter` |

请求 JSON 大于 1 MiB→`413 invalid_request_error / request_too_large`。

响应 `{object:"list", data:[{index, object:"embedding", embedding}], model, usage}`：`index` 从 0 连续；`float` 为 JSON number 数组，`base64` 为 little-endian IEEE-754 float32 的标准 Base64（字节数 = dimensions × 4）。**上游 usage 未知时返回 `502 usage_unavailable` + `x-should-retry:false`**，不填零、不省略必填 usage、不把向量伪装成完整响应，也不自动重试计费调用。

## `GET /openai/v1/models`

无 `profile` 时返回当前 caller 至少满足一个已开放 profile 的 alias 并集；`?profile=chat_completions|embeddings` 只返回完整满足所选 profile 的 alias；其他值→`400 invalid_request_error / unsupported_profile`。标准字段只有 `id、object:"model"、created、owned_by:"ars"`；外层 `object:"list"、data`。并集与过滤视图从同一次 registry 快照计算。

## 错误 envelope 与重试信号

非 SSE 错误统一为 `{"error":{"message":string,"type":string,"param":string|null,"code":string}}`，`message` 脱敏，不含上游堆栈、内部地址或 secret。

| 情形 | HTTP | type | code | x-should-retry |
|---|---|---|---|---|
| JSON/schema/字段/输入/维度错误 | 400 | invalid_request_error | invalid_request / unsupported_parameter / unsupported_dimensions / unsupported_profile | false |
| 模型或端点不可见 | 404 | not_found_error | model_not_found | false |
| 认证 | 401 | authentication_error | authentication_required | false |
| 授权 | 403 | permission_error | permission_denied | false |
| body 超限 | 413 | invalid_request_error | request_too_large | false |
| 同键不同 body / 仍在执行 | 409 | invalid_request_error | idempotency_key_conflict / idempotency_in_progress | false |
| 配额 | 429 | rate_limit_error | rate_limit_exceeded | 可重试，带 Retry-After |
| 未发送到上游的内部失败 | 500 | server_error | internal_error | 可重试 |
| 上游已执行但 usage 缺失 / 上游无效 | 502 | server_error | usage_unavailable / invalid_upstream_response | false |
| 结果不确定 / 路由不可用 / 熔断 | 503 | server_error | outcome_unknown / route_unavailable / circuit_open | false |
| 未开放端点 | 404 | not_found_error | unsupported_endpoint | false |

## `Idempotency-Key` 与原响应重放

- 可选 header，`^[A-Za-z0-9._:-]{1,255}$`；键空间 `(tenant_id, caller_id, principal_digest, operation, key)`，跨 caller 同字符串键互不解析。
- request hash = `sha256(JCS({"profile":"openai-v1","operation":op,"request":<已校验原始 JSON，保留省略 vs null>}))`。
- 同键同 hash 已完成→返回原 HTTP status、原响应字节与白名单头（`content-type、x-should-retry、retry-after`），不再调用上游；仍在执行→409 `idempotency_in_progress`；不同 hash→409 `idempotency_key_conflict`。保留 24 小时。
- 未携带 key 时每个请求独立调用，禁止用 body hash 合并。

## 未开放端点

`/openai/v1/responses`、`/openai/v1/models/{id}`、`/openai/v1/completions`、`/openai/v1/rerank`、Moderations、Files、Fine-tuning、Batches、Assistants、Realtime 等均返回 `404 {"error":{...,"type":"not_found_error","param":null,"code":"unsupported_endpoint"}}` + `x-should-retry:false`。不得以 Chat 字段改名、空结果或 ARS task 冒充 Responses，不得伪造 OpenAI 标准 rerank。

## UNCOVERED

- SSE 流式输出与断连取消（矩阵已冻结，D07 不交付）。
- Responses profile、tools/vision/json_schema 结构化输出、token 数组输入。
- 真实 provider 凭据与生产接线；D07 只用本地假 HTTP 上游验证。
