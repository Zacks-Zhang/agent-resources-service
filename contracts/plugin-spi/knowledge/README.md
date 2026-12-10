# ARS Knowledge Provider SPI v1

本目录说明 KnowledgeProviderSPI v1 的端口语义与 capabilities 结构。Python 端口协议 `KnowledgeProviderSPI` 由 `ars.domains.knowledge.providers` 提供，默认实现 `BuiltinKnowledgeProvider` 委托知识库应用服务；RAGFlow/Dify 等外部 provider 与 pgvector/向量检索不在 D03 交付。

## capabilities 冻结结构

`capabilities()` 返回且只返回下列字段，宿主不得推断未声明能力，provider 不得追加字段。`/knowledge-capabilities` 与 `/knowledge-bases/{kb_id}/capabilities` 以同一结构输出，后者附带 `kb` 绑定（`kb_id`、`target_index_revision`、`published_index_revision`）。

| 字段 | 类型 | D03 默认值 | 语义 |
|---|---|---|---|
| `provider_id` | 标识符 | `builtin-knowledge` | provider 身份。 |
| `provider_revision` | 语义版本 | `1.0.0` | provider 实现版本。 |
| `protocol_version` | 语义版本 | `1.0.0` | SPI 协议版本。 |
| `retrieval_modes` | 字符串数组 | `["fulltext"]` | 支持的检索模式；`vector`/`hybrid` 属 D04。 |
| `supported_mime_types` | 字符串数组 | `["text/plain", "text/markdown"]` | 可摄入的 mime；其他格式在创建上传会话时返回 `capability_unsupported`。 |
| `manual_chunk_management` | boolean | `false` | 是否支持手工修改 chunk；`PATCH /knowledge-chunks/{id}` 固定 422。 |
| `rerank` | boolean | `false` | 是否支持 rerank；显式请求 `rerank: true` 返回 422。 |
| `vector_search` | boolean | `false` | 向量检索属 D04。 |
| `max_top_k` | integer 1..100 | `100` | 单 KB 单次检索上限。 |
| `max_upload_bytes` | integer | `8388608` | 单个上传对象上限（8 MiB），超过 → 413 `upload_too_large`。 |
| `max_document_chars` | integer | `1048576` | 按文本创建的字符上限。 |
| `chunking.min_max_chars` / `chunking.max_max_chars` | integer | `64` / `8192` | `max_chars` 允许区间；`overlap_chars` 须小于 `max_chars / 2`。 |

## 端口语义

所有方法以 `KnowledgePrincipal`（caller、scopes、已验证 actor、authz_context_hash、owner_digest）为首参；视图为线上 JSON（与 `contracts/openapi/knowledge.yaml` 一致），命令为类型化对象（`KnowledgeBaseCreate`、`KnowledgeBasePatch`、`DocumentTextCreate`、`UploadSessionCreate`、`RetrievalRequest`）。

| 方法 | 语义 |
|---|---|
| `createKnowledgeBase` | 创建知识库并同时创建 index revision 1（`building`）；需要 `knowledge:admin`；幂等键必需。 |
| `readKnowledgeBase` / `listKnowledgeBases` | 读取（deleted 仍可读）与按 id 升序的 HMAC keyset 分页列表（不含 deleted）。 |
| `patchKnowledgeBase` | 以 `expected_revision` 修订名称或检索配置；过期 → `revision_conflict`。 |
| `deleteKnowledgeBase` | 同事务 tombstone 全部文档、清理幂等副本并排队一个覆盖全部文档的清理任务；没有文档时直接 `cleanup_status=confirmed`。 |
| `createDocumentFromText` | 服务端计算 digest、生成对象 key 并写入对象存储；文档 ACL 来自已验证 actor；事务失败尽力删除对象。 |
| `createUploadSession` | 生成 `document_id`/`version_id` 与对象 key，返回短期（600s）单用途预签名 PUT URL；客户端不能指定 key。 |
| `completeUpload` | 事务外校验大小、sha256 digest 与 mime，事务内锁 KB 与会话；只有 `open` 且未过期的会话可完成，否则 `upload_session_not_open`。 |
| `readDocument` / `listDocumentVersions` / `listChunks` / `readChunk` | 按 id 读取套用 actor 可见性；不可见与不存在不可区分。`listChunks` 缺省读取 KB published index revision，无 published → `index_not_ready`。 |
| `deleteDocument` | 同事务 tombstone（新查询立即排除）、清理该文档的幂等副本并排队清理任务；重复删除返回当前视图。 |
| `ingestDocument` / `reindexDocument` | 对文档当前版本创建摄入任务，目标为 KB 当前 target index revision；幂等键必需。 |
| `readTask` / `retryTask` | 读取阶段进度与失败文档；只有 `failed` 任务可重试，重试创建新任务。 |
| `query` | 跨知识库全文检索：每个 KB 单独 SQL 下推 ACL/过滤/tsquery/threshold，分组保留原始 `ts_rank_cd` score，返回前按 version 二次校验并在 `provider_diagnostics.second_check` 如实暴露；有界超时映射 `retrieval_timeout`。 |
| `capabilities` | 返回冻结的能力声明；宿主不得推断未声明能力。 |

## 内建解析与切分（builtin-text-markdown@1.0.0）

- 纯文本按空行段落打包为不超过 `max_chars` 的窗口，窗口优先在段落边界收尾，相邻窗口共享 `overlap_chars` 个字符；超长段落硬切。
- Markdown 按 ATX 标题（`#`..`######`）构建 `structure_path`（如 `H1:标题/H2:小节`），标题行保留在块内，代码围栏内的 `#` 不视为标题；段落级切分与纯文本相同。
- chunk 内容始终是解码后原文的连续子串，`start_offset`/`end_offset` 为字符偏移；`token_count` 为空白分词数。
- 完全确定性：同文本、同 `IndexConfig` 产生同一组 `(ordinal, content, structure_path, start_offset, end_offset)`，`chunk_digest = sha256(canonical({config_digest, version_id, ordinal, content, structure_path, start_offset, end_offset}))`，数据库以 `(version_id, index_revision, chunk_digest)` 唯一键保证重试幂等。

## 约束

- 所有读写都以 `KnowledgePrincipal` 为首参；跨 caller 资源与不存在的资源不可区分。
- 摄入与清理任务由宿主 worker 以 lease/fencing 执行：所有写回以 `(lease_owner, lease_epoch, fencing_epoch)` CAS，租约失配抛 `StaleLease` 且事务回滚，旧 worker 不能发布 index pointer。
- 事件 payload 只含标识、revision、状态与计数，禁止标题、正文、查询、object_key 与预签名 URL。
- provider 返回的错误必须是稳定的 `KnowledgeError` 子类（如 `scope_violation`、`document_not_found`、`capability_unsupported`、`index_not_ready`、`upload_mismatch`），不得泄漏正文或凭证。

## UNCOVERED

- pgvector/embedding 向量索引与混合检索、rerank（D04）。
- RAGFlow/Dify 等外部 provider、URL/Git 数据源同步与外部凭据引用（X02）。
- 多版本文档写入（D03 只创建版本 1）、手工 chunk 管理、MCP facade 写入口与任何 LLM 依赖。
