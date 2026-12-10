# ARS OpenAI-compatible profiles

本目录说明 ARS 对外提供的 OpenAI-compatible profile v1 在当前实现中的行为。profile 是同一模型 application contract 的协议适配器：与原生入口共用 alias 到 route revision 的解析、候选过滤、failover、按 endpoint 熔断、四维限流、幂等记录与同事务 outbox，只替换请求字段矩阵、响应形状与错误 envelope。字段矩阵的权威来源是 [contracts/openai/profile-v1.md](../../../contracts/openai/profile-v1.md) 与设计文档第 4.1 节的冻结基线；本文与契约冲突时以契约为准，契约与代码不一致时记录代码事实。

| 文件 | 内容 |
| --- | --- |
| [profile-v1.md](profile-v1.md) | 认证与 caller 绑定、Chat/Embeddings 字段矩阵摘要、usage 规则、`GET /openai/v1/models`、错误 envelope 与重试信号、幂等、未开放端点、限制与 UNCOVERED。 |
| [contracts/openai/profile-v1.md](../../../contracts/openai/profile-v1.md) | 权威字段矩阵与错误映射（冻结）。 |
| [contracts/openapi/model.yaml](../../../contracts/openapi/model.yaml) | 机器可读 OpenAPI 3.1（含 `/openai/v1/*`）。 |
| [原生 Model API v1](../../protocols/model/model-api-v1.md) | 路由、幂等、熔断限流、事件、RLS 与密钥边界的完整语义。 |

不承诺"100% 兼容"：首版只有非流式 JSON 的 Chat Completions 与 Embeddings；SSE、Responses、tools/vision/json_schema 结构化输出、token 数组输入与 `/openai/v1/rerank` 都不在 v1，不支持的端点不出现在 capabilities，也不返回伪成功。
