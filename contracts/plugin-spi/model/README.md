# ARS Model Provider SPI v1

本目录说明 `ModelProviderSPI v1` 的端口语义、请求/结果结构与错误分类。Python 端口协议由 `ars.domains.model.providers` 提供；默认实现 `direct-model` 通过 F11 L1 HTTP 调用直连 OpenAI-compatible endpoint。vLLM/LiteLLM 等外部 provider 不在 D07 交付。SPI 是南向契约；北向 OpenAI-compatible profile v1 的矩阵验收独立执行，不能因上游自称兼容而省略。

## 身份与版本

| 字段 | 类型 | D07 默认值 | 语义 |
|---|---|---|---|
| `provider_id` | 标识符 `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$` | `direct-model` | provider 身份，写入 `ModelEndpoint.provider_id`。 |
| `protocol_version` | 语义版本 `^\d+\.\d+\.\d+$` | `1.0.0` | SPI 协议版本。 |

## 端口语义

所有方法均为 `async`，keyword-only 参数 `binding: EndpointBinding`、`request`、`context: ProviderContext`。

| 方法 | 语义 |
|---|---|
| `invoke_chat` | 非流式 chat：`messages` 非空，可选 `max_completion_tokens / temperature / top_p / frequency_penalty / presence_penalty / stop / user`（`user` 只是 ARS 侧的审计/滥用监测标签，direct-model 的 `invoke_chat` **不向上游转发**，与 `providers/_wire.py` 一致）；返回首个 choice 的 `content`、`finish_reason`、`usage`、`provider_request_id` 与实际 `provider_model`。 |
| `embed` | `input` 为 1..2048 个非空字符串；可选 `dimensions` 与 `encoding_format`（`float|base64`）。结果 `vectors` 顺序与输入一致，长度等于实际维度，不截断、不补零。 |
| `rerank` | ARS 原生操作（`/model-rerank`），返回 `(index, relevance_score)`；不存在 OpenAI 标准 rerank 端点。 |
| `listModels / getCapabilities / invokeResponse / invokeBatch / cancel / healthCheck` | D07 不提供；registry 由 ARS 自管，Responses/batch/流式取消属后续切片。宿主不得推断这些能力。 |

## 数据结构

| 类型 | 字段 |
|---|---|
| `EndpointBinding` | `endpoint_id, provider_model_id, base_url, secret_ref, data_region`；`base_url` 只允许 https 并可带路径（如 `https://upstream.example.test/v1`）。 |
| `ProviderContext` | `tenant_id, caller_id, request_id, deadline: float \| None`（monotonic）。 |
| `ChatRequest` | `messages: tuple[ChatMessage(role, content), ...], max_completion_tokens, temperature, top_p, frequency_penalty, presence_penalty, stop: tuple[str, ...] \| None, user`。 |
| `EmbeddingRequest` | `input: tuple[str, ...], dimensions: int \| None, encoding_format: "float" \| "base64"`。 |
| `RerankRequest` | `query: str, documents: tuple[str, ...], top_n: int \| None`。 |
| `Usage` | 与 `ars.domains.model.domain.models.Usage` 同一类型：`prompt_tokens / completion_tokens / total_tokens` 三者同时已知（非负整数）或同时为 `None`（`known=false`）。禁止估算成 0。 |
| `ChatResult` | `content, finish_reason: str, usage, provider_request_id: str \| None, provider_model: str`。 |
| `EmbeddingResult` | `vectors: tuple[tuple[float, ...], ...], usage, provider_request_id, provider_model`。 |
| `RerankResult` | `results: tuple[tuple[int, float], ...], usage, provider_request_id, provider_model`。 |

## 错误分类

`ProviderError(code: ProviderErrorCode, sent: bool, outcome_unknown: bool)`。 `sent=true` 表示请求可能已发往上游；`outcome_unknown=true` 仅当 `sent=true` 且结果不明。路由层只有在 `sent=false`、route policy 允许且仍有候选时才 failover；`sent=true` 后任何失败都不得切换模型。

| code | 典型来源 | sent | 北向映射（原生） |
|---|---|---|---|
| `invalid_config` | base_url 非法、维度/编码不支持、secret_ref 格式错误 | false | 503 `invalid_config` |
| `secret_unavailable` | `env:NAME` 未设置或为空 | false | 503 `invalid_config` |
| `policy_denied` | egress 规则拒绝（非 https、非允许方法、明文密钥） | false | 503 `invalid_config` |
| `timeout` | 超过 deadline | 取决于是否已写出请求 | 已发送→503 `outcome_unknown`；未发送→502 `upstream_failed` |
| `transport_failure` | 连接失败、响应超限 | 同上 | 同上 |
| `upstream_status` | 上游非 2xx | true | 502 `upstream_failed` |
| `invalid_response` | JSON 或形状不合法（如 chat 缺 `choices[0].message.content`） | true | 502 `invalid_upstream_response` |
| `response_too_large` | 超过 EgressLimits | true | 502 `invalid_upstream_response` |
| `secret_reflection` | 上游响应回显了密钥材料 | true | 502 `invalid_upstream_response`，且响应/日志不得包含密钥 |

## direct-model 线格式

| 操作 | 请求 | 响应解析 |
|---|---|---|
| chat | `POST {base_url}/chat/completions`，body `{model, messages, max_completion_tokens?, temperature?, top_p?, frequency_penalty?, presence_penalty?, stop?}` | `choices[0].message.content`、`choices[0].finish_reason`（缺失→`invalid_response`）、`usage{prompt_tokens,completion_tokens,total_tokens}`（缺失/非法→unknown）、`id→provider_request_id`、`model→provider_model`。 |
| embeddings | `POST {base_url}/embeddings`，body `{model, input, dimensions?, encoding_format}` | `data[].embedding`（float 数组或 little-endian float32 Base64）、`usage`（缺失→unknown）、`id`。 |
| rerank | `POST {base_url}/rerank`，body `{model, query, documents, top_n?}` | `results[{index, relevance_score}]`（ARS direct-model 线格式，非 OpenAI 标准）。 |

认证头 `Authorization: Bearer <secret>` 只经 `SecretResolver` 解析 `env:VAR`；Host/SNI 保留原 hostname；经 F11 `EgressPolicy(EndpointDefinition(name=origin, base_url, {POST}, allow_plaintext_secrets=False))` 与 `IsolatedHttpPool` 的 `send_once` + `assert_no_reflection`，不跟随跨 origin 重定向，无隐式重试。

## 约束

- provider 只接收 `ProviderContext` 中的 tenant/caller 与 `EndpointBinding`，不接收北向请求体中的任何 caller 字段。
- 结果中的 `usage` 必须来自上游实际计量；`base_url`、`secret`、上游原文不得进入 `ProviderError`、日志或事件。
- 同一调用端到端最多尝试次数 = 候选数（仅 `sent=false` 的失败可切换）。

## UNCOVERED

- vLLM/LiteLLM 外部 provider、L2 gRPC、Responses、tools/vision 复杂映射、SSE 与取消、batch。
- 真实 provider 凭据与生产接线；D07 只用本地假 HTTP 上游验证。
