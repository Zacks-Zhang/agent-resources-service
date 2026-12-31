# ARS Memory Provider SPI v1

本目录说明 MemoryProviderSPI v1 的端口语义与 capabilities 结构。Python 端口协议 `MemoryProviderSPI` 由 `ars.domains.memory.providers` 提供，默认实现 `BuiltinMemoryProvider` 委托手工记忆应用服务；Mem0/Graphiti 等外部 provider 不在 D05 交付。

## capabilities 冻结结构

`capabilities()` 返回且只返回下列六个字段，宿主不得推断未声明能力，provider 不得追加字段。该结构由 `tests/memory/manual/test_memory_provider_contract.py` 与默认 provider 逐字段比对；单一真值位于 `ars.domains.memory.domain.capabilities` 的 `ProviderCapabilities` 与 `BUILTIN_CAPABILITIES`，`providers.spi.ProviderCapabilities` 再导出同一类型，北向 `GET /api/v1/callers/{caller_id}/memory/capabilities` 投影同一值并由 `tests/memory/manual/test_api.py` 逐字段比对；若后续需要机器可读的 JSON Schema 制品，必须同时登记到 `contracts/common/compatibility-v1.json` 的冻结清单，而不是绕过清单检查。

| 字段 | 类型 | D05 默认值 | 语义 |
|---|---|---|---|
| `provider_id` | 标识符 `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$` | `builtin-memory` | provider 身份。 |
| `protocol_version` | 语义版本 `^\d+\.\d+\.\d+$` | `1.0.0` | SPI 协议版本。 |
| `supports_vector_search` | boolean | `false` | 向量检索属 D04/D06。 |
| `supports_extraction` | boolean | `false` | 自动抽取/整理/去重/总结属 D06。 |
| `supports_external_forget` | boolean | `false` | 是否存在需要异步确认删除的外部 provider；D05 为 `not_required`。 |
| `max_top_k` | integer 1..1000 | `100` | 单次检索上限。 |

## 端口语义

| 方法 | 语义 |
|---|---|
| `appendEpisode` | 同步追加原始事件（occurred_at 为业务发生时间，observed_at 取服务端时钟），不触发抽取。 |
| `upsertItem` | 创建记忆条目或基于 `expected_revision` 修订；scope 只来自已验证的 ActorContext，请求体不携带 scope。过期 revision 保留 competing revision 并返回冲突。 |
| `getItem` | 读取当前条目与 provenance；forgotten/tombstoned 一律 not found。 |
| `listRevisions` | 审计读取不可变 revision 分页（含 competing），需要管理 scope；`after_revision` 默认 0（下限 0、上界 9223372036854775807，越界 → `invalid_request`）、`page_size` 1..100 默认 100，单页最多 100 条；响应含 `next_after_revision`（非空当且仅当还有下一页，等于本页末条 revision；末页/越界空页为 null）；`after_revision` 是公开 keyset，不是授权凭据；不存在/跨 caller → `item_not_found`，越界空页返回空列表。 |
| `search` | 按 space、user/agent/session 收窄、valid time、kind 与全文检索；FTS 与过滤在存储层同一查询下推，`top_k <= max_top_k`。 |
| `consolidate` | 抽取/整理入口。D05 不支持，默认实现显式拒绝（`invalid_request`，`supports_extraction=false`）；forget/export 任务经 `forget`/`export` 端口发起。 |
| `forget` | 遗忘整个空间：同步 tombstone + 缓存失效，任务记录外部清理状态（`not_required`/`confirmed`/`unconfirmed`/`pending_reconciliation`）。 |
| `export` | 按 CallerScope 有界导出 item/revision/provenance 当前视图；超限失败且不产生部分产物。 |
| `capabilities` | 返回冻结的能力声明；宿主不得推断未声明能力；同一值由北向 REST capabilities 端点投影。 |

## 约束

- 所有读写都以 `MemoryPrincipal`（caller、scopes、已验证 actor、authz_context_hash、owner_digest）为首参；跨 caller 资源与不存在的资源不可区分。
- `listRevisions` 每次调用仍以 `MemoryPrincipal` 校验管理 scope 与 caller 隔离；`after_revision` 不携带授权信息。
- 缓存键必须包含 authz_context_hash、完整 memory scope（含收窄过滤）与 space_revision；forget 与 tombstone 立即阻止缓存命中。
- 事件 payload 只含标识、revision、状态与计数，禁止正文、content_digest、令牌与自由文本 reason（使用 reason_code）。
- provider 返回的错误必须映射为稳定的 `MemoryError` 子类（如 `scope_violation`、`item_not_found`、`revision_conflict`、`space_unavailable`），不得泄漏正文或凭证。

## UNCOVERED

- pgvector/向量检索、自动抽取、去重与总结（D04/D06）。
- Mem0/Graphiti 等外部 provider 及其异步删除确认的真实实现；D05 只以端口与状态建模。
- MCP facade 写入口与任何 LLM 依赖。
