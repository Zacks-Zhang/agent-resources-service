# ARS OpenAI-compatible profiles

本目录冻结 ARS 对外提供的 OpenAI-compatible profile。profile 是同一模型 application contract 的协议适配器，有独立版本与字段矩阵；不承诺“100% 兼容”，不支持端点不出现在 capabilities，也不返回伪成功。

| 文件 | 内容 |
|---|---|
| [profile-v1.md](profile-v1.md) | `ARS OpenAI Chat Completions Profile v1` 与 `ARS OpenAI Embeddings Profile v1` 的逐字段矩阵、usage 规则、错误 envelope、幂等、未开放端点与 UNCOVERED。 |
| [`../openapi/model.yaml`](../openapi/model.yaml) | 机器可读的 OpenAPI 3.1（原生 + OpenAI 路径）。 |

对照事实源为设计文档 §4.1 冻结基线（OpenAI 官方 OpenAPI `info.version=2.3.0` 与 `openai-python==3.57.0`）。OpenAI 文档或 SDK 演进时新增 profile baseline，不原地改变 v1。
