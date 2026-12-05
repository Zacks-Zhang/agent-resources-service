# ARS 模型域协议

本目录是模型域（`ars.domains.model`）的协议入口。模型域以 caller 内稳定的 alias 与不可变 route revision 管理模型路由：管理员注册逻辑模型与 provider 端点并发布 route revision，调用方通过 alias 发起同步 chat、embeddings 或 rerank；默认 provider `direct-model` 经 F11 L1 egress 直连 OpenAI-compatible 端点。原生 `ARS Model API v1` 与 OpenAI-compatible profile v1 是同一 application contract 的两个协议适配器，共用路由、配额、幂等与审计。权威设计见 [agent-resources-service-design.md](../../agent-resources-service-design.md) 第 3.4、4.1、4.3、5.6、7.3 节。

## 与 OpenAI 兼容入口的分工

| 维度 | ARS 原生入口 | OpenAI-compatible profile v1 |
| --- | --- | --- |
| 路径 | `/api/v1/callers/{caller_id}/...`，tag `model` | `/openai/v1/...`，tag `model-openai` |
| 认证 | 只接受 `X-ARS-Caller-Scope`；路径 caller 必须与令牌一致 | `Authorization: Bearer` 或 `X-ARS-Caller-Scope`，令牌绑定唯一 caller |
| 能力 | 注册模型与端点、发布 route revision、目录与能力视图、同步 chat/embeddings/rerank | 仅非流式 Chat Completions、Embeddings 与 `GET /openai/v1/models` |
| 错误 | RFC 9457 `application/problem+json` | OpenAI error envelope 与 `x-should-retry` |
| 幂等 | `Idempotency-Key` 必填 | `Idempotency-Key` 可选；缺省时每个请求独立调用 |
| 未开放 | `/model-responses`、`/model-batches` 不注册路由 | Responses、rerank、`/models/{id}` 等返回 404 `unsupported_endpoint` |

两者共用同一条同步调用流程：alias 到 route revision 的固定解析、候选过滤、failover、按 endpoint 熔断、四维限流与并发预算、两阶段幂等记录、调用账本与同事务 outbox；差异只在请求字段矩阵、响应形状与错误 envelope。

## 模型概览

| 实体 | 关键语义 | 线上视图 |
| --- | --- | --- |
| Model | 逻辑模型：`model_id`、`display_name`、七项能力（`chat`、`tools`、`vision`、`embedding`、`rerank`、`json_schema`、`stream`）与 `max_context_tokens`/`max_output_tokens` 上限；caller 内唯一 | ModelView |
| ModelEndpoint | provider 的具体模型与区域端点：`provider_id`（v1 固定 `direct-model`）、`provider_model_id`、`base_url`（只允许 https）、`secret_ref`（只允许 `env:VAR_NAME`）、`data_region`；必须属于已注册模型 | EndpointView（不含 `base_url` 与 `secret_ref`） |
| ModelAlias | caller 内稳定别名，绑定一个 `model_id`；`current_revision` 指向当前发布的 route revision，首次发布时自动创建 | RouteRevisionView、ModelListEntry |
| RouteRevision | 不可变路由版本：`revision`（该 alias 已发布最大值加一，首版为 1）、候选 `[{endpoint_id, weight}]` 与 `policy{allow_failover, data_region}`；调用期间固定到 `current_revision`，不随新发布漂移 | RouteRevisionView |
| ModelInvocation | 调用账本：`request_hash`、`operation`、`alias`、状态（`prepared`/`succeeded`/`failed`/`outcome_unknown`）、实际路由（`route_revision`、`endpoint_id`、`provider_model_id`、`provider_request_id`）、`usage`、`finish_reason`、`latency_ms`、`error_code`；请求与响应正文不落库 | ChatCompletionView / EmbeddingView / RerankView |
| 幂等记录 | 键空间 `(tenant_id, caller_id, operation, principal_digest, idempotency_key)` 下的原状态码、白名单头与原响应字节；`in_progress` 以 `expires_at` 为租约，`completed` 以 `expires_at` 为 24 小时保留期终点 | 不直接暴露；同键重放原响应 |
| 模型事件 outbox | 表 `model.model_events`，`domain='model'`，按聚合连续 `aggregate_seq`，与状态变化同事务写入 | 不直接暴露 |

## 入口与资产

- [model-api-v1.md](model-api-v1.md)：认证与 scope、8 个原生端点、alias/route 语义、failover 边界、熔断与限流、幂等、错误码、事件、RLS、密钥边界、日志脱敏、文档影响分析、已知风险与部署约束、测试基座与 UNCOVERED。
- [docs/compatibility/openai/README.md](../../compatibility/openai/README.md)：OpenAI-compatible profile v1 的字段矩阵摘要、usage 规则、错误 envelope 与限制；权威矩阵见 [contracts/openai/profile-v1.md](../../../contracts/openai/profile-v1.md)。
- [contracts/openapi/model.yaml](../../../contracts/openapi/model.yaml)：原生与 OpenAI 路径的机器可读 OpenAPI 3.1。
- [contracts/plugin-spi/model/README.md](../../../contracts/plugin-spi/model/README.md)：`ModelProviderSPI v1`、`direct-model` 线格式与 provider 错误分类；Python 端口为 `ars.domains.model.providers.spi.ModelProviderSPI`。
- [REST 公共契约 v1](../rest/v1.md)、[Domain Event Metadata v1](../events/v1.md)：Problem Details、幂等、404 不可区分与 kernel.events 语义。
- [migrations/README.md](../../../migrations/README.md)：迁移 runner、独立 schema/角色与 RLS 的通用规则；模型域迁移为 `migrations/model/0001_model_registry.expand.sql`。

本切片不包含流式 SSE 与断连取消、async execution_mode、Responses、model-batches、外部 provider（vLLM/LiteLLM）、真实 provider 凭据与生产接线、MCP facade 与前端；完整边界见 [model-api-v1.md](model-api-v1.md) 的 UNCOVERED。
