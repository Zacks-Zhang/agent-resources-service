# ARS 知识文本 API v1

本文说明 D03 切片交付的 `ARS Knowledge API v1`：文本与 Markdown 文档的摄入、PostgreSQL 全文检索、引用定位、摄入任务与 tombstone 删除。权威设计见 [agent-resources-service-design.md](../../agent-resources-service-design.md) 第 3.4、3.5、4、5.3、7.3 节；机器可读接口见 [contracts/openapi/knowledge.yaml](../../../contracts/openapi/knowledge.yaml)，任务元数据见 [Task 公共契约 v1](../tasks/v1.md)，Problem Details 与幂等公共规则见 [REST 公共契约 v1](../rest/v1.md)。本文只描述实现边界，实际是否通过以当次测试与 CI 证据为准。

## 1. 结论与边界

- 默认 provider 固定为 `builtin-knowledge@1.0.0`：原文保存在 S3 兼容对象存储，元数据、不可变 DocumentVersion、Chunk、IndexRevision、任务与检索记录保存在 PostgreSQL；检索只使用 `tsvector` + GIN 的 PostgreSQL 全文索引，没有 pgvector、embedding、第三方搜索或 LLM 依赖。
- 解析与切分内建且确定：同一条 IndexRevision 配置对同一版本内容产生相同的 chunk digest 集合；摄入以 `(document_version, index_revision, chunk_digest)` 幂等，worker 重启只补未完成 chunk；发布 index pointer 需要 lease/fencing。
- 所有读写以 `(tenant_id, caller_id)` 的 CallerScope 为边界；文档 ACL 只来自已验证 ActorContext，检索过滤只能收窄。ACL 谓词在 SQL 排名与 LIMIT 之前下推，返回前再按版本所有权二次校验。
- 删除先在同一事务写 tombstone 并创建清理任务，新查询立即排除；派生 chunk 与对象异步删除，清理失败进入对账且不会因后台 404 恢复可见性。
- 每次状态变化（文档版本创建、任务状态、tombstone、index pointer 发布）与 knowledge 域 outbox 事件在同一 PostgreSQL 事务提交。

## 2. 认证、授权与 ACL

### 2.1 caller-scope 令牌

所有端点要求 `X-ARS-Caller-Scope`，格式为 `v1.<b64url(payload)>.<b64url(hmac_sha256)>`。验签复用 MCP 域的 `CallerScopeAuthenticator` 与 `ARS_CALLER_SCOPE_HMAC_KEY`（只读 import）。

- 令牌缺失、无效或过期 → 401 `authentication_required`；验签密钥未配置 → 503 `caller_scope_unavailable`（`retryable=true`，fail closed）。
- 路径 `caller_id` 必须等于令牌 `caller_id`，否则 404 `caller_scope_mismatch`；该检查在任何数据查找之前完成。
- 所有端点需要 `knowledge:caller`；创建/PATCH/DELETE 知识库、创建 IndexRevision、删除文档另需 `knowledge:admin`。缺少任一所需 scope → 403 `permission_denied`，不指明缺少哪一项。
- 令牌原文只进入单向摘要 `credential_generation_digest = sha256("knowledge-credential/v1" || canonical_bytes({"token": <原文>}))`。

### 2.2 Actor assertion 与 CALLER_ONLY

可选 `X-ARS-Actor-Assertion` 由 `ActorVerifier` 端口验证；默认实现 `KernelActorVerifier` 包装 F06 的 `CallerActorVerifier`，固定 audience `ars://resource/knowledge`、workspace `knowledge`。无 assertion 即 `CALLER_ONLY`；带 assertion 但容器未配置 verifier → 503 `actor_verification_unavailable`；验证失败 → 401 `authentication_required`。`task_owner_identity_digest` 按 workspace=`knowledge`、domain=`knowledge`、provider `builtin-knowledge@1.0.0` 派生。

### 2.3 文档 ACL

- 文档版本的 `acl` 由 `AclRef.from_actor(actor)` 派生：end_user → user、agent → agent、session → session，每个维度成组出现；`CALLER_ONLY` 创建 caller 级文档（三个维度全空），对 caller 内全部 actor 可见。
- 请求模型没有 ACL 字段（`extra="forbid"`）；检索的 `filter` 每个维度为 null 或与已验证 actor 的对应维度逐字段相等，否则 403 `scope_violation`。
- 可见性规则：actor 某维度为空 → 文档该维度必须为空；actor 有该维度且未带过滤 → 文档该维度为空或相等；带过滤 → 必须相等。按 id 读取文档、版本、chunk 与下载复用同一规则，不可见与不存在同样返回 404。

## 3. Public API

路由前缀 `/api/v1`，tag `knowledge`。"admin" 表示 `knowledge:caller` + `knowledge:admin`，"caller" 表示 `knowledge:caller`。

| 方法 | 路径 | operationId | scope | Idempotency-Key | 成功 | 关键语义 |
| --- | --- | --- | --- | --- | --- | --- |
| GET | `/callers/{caller_id}/knowledge-capabilities` | read_capabilities | caller | – | 200 CapabilitiesView | provider 级能力声明 |
| POST | `/callers/{caller_id}/knowledge-bases` | create_knowledge_base | admin | 必填 | 201 KnowledgeBaseView | 同时创建 IndexRevision 1（building），`target_index_revision=1` |
| GET | `/callers/{caller_id}/knowledge-bases` | list_knowledge_bases | caller | – | 200 `{items, next_cursor}` | 按 id 升序的有界 keyset 列表 |
| GET | `/callers/{caller_id}/knowledge-bases/{kb_id}` | read_knowledge_base | caller | – | 200 KnowledgeBaseView | deleted 知识库仍返回 200 |
| PATCH | `/callers/{caller_id}/knowledge-bases/{kb_id}` | patch_knowledge_base | admin | 必填 | 200 KnowledgeBaseView | `expected_revision` 过期 → 409 `revision_conflict` |
| DELETE | `/callers/{caller_id}/knowledge-bases/{kb_id}` | delete_knowledge_base | admin | 必填 | 200 KnowledgeBaseView | 同事务 tombstone 全部文档并创建覆盖全部文档的 cleanup 任务 |
| GET | `/callers/{caller_id}/knowledge-bases/{kb_id}/capabilities` | read_knowledge_base_capabilities | caller | – | 200 CapabilitiesView | 含知识库绑定 |
| POST | `/callers/{caller_id}/knowledge-bases/{kb_id}/index-revisions` | create_index_revision | admin | 必填 | 201 IndexRevisionView | 配置 digest 与最新相同 → 409 `index_revision_conflict`；新 revision 成为 `target_index_revision` |
| GET | `/callers/{caller_id}/knowledge-bases/{kb_id}/index-revisions` | list_index_revisions | caller | – | 200 `{kb_id, index_revisions}` | 全部历史配置 |
| POST | `/callers/{caller_id}/knowledge-bases/{kb_id}/documents:text` | create_document_from_text | caller | 必填 | 201 DocumentView | 服务端计算 digest 并把原文写入对象存储；创建 version 1 |
| POST | `/callers/{caller_id}/knowledge-bases/{kb_id}/upload-sessions` | create_upload_session | caller | 必填 | 201 UploadSessionView | 返回短期单用途预签名 PUT URL |
| POST | `/callers/{caller_id}/knowledge-upload-sessions/{session_id}:complete` | complete_upload | caller | 必填 | 201 DocumentView | 校验 caller、大小、digest 与 mime 后创建文档 |
| GET | `/callers/{caller_id}/knowledge-bases/{kb_id}/documents` | list_documents | caller | – | 200 `{kb_id, items, next_cursor}` | 不含 deleted |
| GET | `/callers/{caller_id}/knowledge-documents/{document_id}` | read_document | caller | – | 200 DocumentView | deleted → 404 `document_not_found` |
| DELETE | `/callers/{caller_id}/knowledge-documents/{document_id}` | delete_document | admin | 必填 | 200 DocumentView | 同步 tombstone + cleanup 任务 + 事件 |
| GET | `/callers/{caller_id}/knowledge-documents/{document_id}/versions` | list_document_versions | caller | – | 200 `{document_id, versions}` | 版本不可变 |
| GET | `/callers/{caller_id}/knowledge-documents/{document_id}/versions/{version}:download` | download_document_version | caller | – | 200 原始字节 | `Content-Type` 为版本 mime |
| POST | `/callers/{caller_id}/knowledge-documents/{document_id}:ingest` | ingest_document | caller | 必填 | 202 TaskView + Location | 目标为知识库当前 `target_index_revision` |
| POST | `/callers/{caller_id}/knowledge-documents/{document_id}:reindex` | reindex_document | caller | 必填 | 202 TaskView + Location | 与 ingest 相同，用于对新 target 重建 |
| GET | `/callers/{caller_id}/knowledge-documents/{document_id}/chunks` | list_chunks | caller | – | 200 `{document_id, index_revision, chunks}` | 缺省使用 published；无 published → 409 `index_not_ready` |
| GET | `/callers/{caller_id}/knowledge-chunks/{chunk_id}` | read_chunk | caller | – | 200 ChunkView | 文档 deleted → 404 `chunk_not_found` |
| PATCH | `/callers/{caller_id}/knowledge-chunks/{chunk_id}` | update_chunk | caller | 必填 | 422 `capability_unsupported` | builtin 不支持手工 chunk 修改 |
| GET | `/callers/{caller_id}/knowledge/tasks/{task_id}` | read_task | caller | – | 200 TaskView | 跨 caller → 404 `task_not_found` |
| POST | `/callers/{caller_id}/knowledge/tasks/{task_id}:retry` | retry_task | caller | 必填 | 202 TaskView + Location | 仅 failed 任务；否则 409 `task_not_retryable` |
| POST | `/callers/{caller_id}/knowledge-retrieval:query` | query_knowledge | caller | – | 200 RetrievalResponseView | 每个 KB 单独下推并分组 |

### 3.1 请求模型

所有模型 `extra="forbid"`；键默认必填，可空字段必须显式传 `null`。

| 模型 | 字段与约束 |
| --- | --- |
| IndexConfigIn | `parser="builtin-text-markdown"`、`parser_version="1.0.0"`、`chunking{max_chars 64..8192, overlap_chars 0..4095 且 < max_chars/2}`、`embedding_model=null`、`filter_version="acl-v1"`；其他取值 → 422 |
| KnowledgeBaseCreateIn | `name(1..255)`、`retrieval{retrieval_mode="fulltext", default_top_k 1..100}`、`index_config` |
| KnowledgeBasePatchIn | `expected_revision≥1`；`name`、`retrieval` 至少一项非 null |
| IndexRevisionCreateIn | `index_config` |
| DocumentTextCreateIn | `title(1..1024)`、`mime_type`（text/plain 或 text/markdown）、`content(1..1048576 字符，无 NUL)` |
| UploadSessionCreateIn | `title`、`mime_type`、`byte_size 1..8388608`、`digest "sha256:<64 hex>"` |
| RetrievalQueryIn | `kb_ids[1..8]`、`query(1..1024)`、`filter{user, agent, session}`（可空）、`top_k 1..100`、`retrieval_mode="fulltext"`、`score_threshold 0..1`、`index_revision`（可空）、`rerank`（必须为 false） |

违反以上规则 → 422 `invalid_request`；`rerank=true`、非 fulltext 模式、非文本 mime → 422 `capability_unsupported`；`byte_size` 超过上限 → 413 `upload_too_large`。

### 3.2 响应视图

时间为 RFC3339 UTC，UUID 为字符串。

- KnowledgeBaseView：`{kb_id, name, provider_binding{provider_id, provider_revision}, retrieval{retrieval_mode, default_top_k}, target_index_revision, published_index_revision, status, revision, cleanup_status, created_at, updated_at, tombstoned_at}`。
- CapabilitiesView：`{protocol_version, provider_id, provider_revision, retrieval_modes, supported_mime_types, manual_chunk_management, rerank, vector_search, max_top_k, max_upload_bytes, max_document_chars, chunking{min_max_chars, max_max_chars}, kb{kb_id, target_index_revision, published_index_revision}|null}`。
- IndexRevisionView：`{kb_id, index_revision, config, config_digest, status, created_at, published_at}`。
- DocumentView：`{document_id, kb_id, title, source_kind, current_version, status, revision, cleanup_status, created_at, updated_at, tombstoned_at}`。
- DocumentVersionView：`{version_id, document_id, version, content_digest, mime_type, byte_size, acl{user, agent, session}, parse_status, created_at}`；不暴露对象 key。
- UploadSessionView：`{upload_session_id, kb_id, document_id, upload{method: "PUT", url, expires_at, headers{"Content-Type": mime}}, declared{byte_size, digest, mime_type}, status}`。
- ChunkView：`{chunk_id, document_id, version_id, index_revision, ordinal, content, structure_path, start_offset, end_offset, token_count, chunk_digest, citation_uri}`。
- TaskView：见第 6.4 节，必须通过 `contracts/common/task.schema.json`。
- RetrievalResponseView：`{retrieval_record_id, retrieval_mode, score_kind, groups[{kb_id, index_revision, hits[{chunk_id, document_id, version_id, version, ordinal, text, score, structure_path, start_offset, end_offset, token_count, citation_uri, document{title, version_digest}}]}], provider_diagnostics{provider_id, plan, statement_timeout_ms, second_check}}`。

### 3.3 Idempotency-Key

- 带幂等端点缺失该 header → 400 `idempotency_key_required`；不匹配 `^[A-Za-z0-9._:-]{1,255}$` → 422 `invalid_request`。
- 键空间为 `(tenant_id, caller_id, operation, principal_digest, idempotency_key)`，`principal_digest` 是由已验证 ActorContext 派生的 `task_owner_identity_digest`：令牌刷新不改变它，actor 变化即改变它。operation 取 `knowledge_base.create`、`knowledge_base.patch`、`knowledge_base.delete`、`index_revision.create`、`document.create_text`、`upload_session.create`、`upload_session.complete`、`document.delete`、`document.ingest`、`document.reindex`、`task.retry`、`chunk.update`。
- 同键同请求 → 原状态码与原响应体（含原 202 与 TaskView）；同键不同请求 → 409 `idempotency_key_conflict`。执行前对完整键取事务级 advisory lock 串行化并发。
- 幂等记录、业务写入与 outbox 在同一事务提交；事务回滚则没有幂等记录。删除文档与知识库时，同一事务删除 `document_ids` 覆盖该文档的幂等响应副本。
- 检索与列表读取不要求 Idempotency-Key。

### 3.4 错误

非流式错误为 RFC 9457 `application/problem+json`：`{type: "urn:ars:problem:<code>", title, status, detail, code, request_id, retryable, retry_after_ms?, details?, extensions?}`。`details` 只随 422 字段错误出现；领域错误附带的信息放在 `extensions["com.omniagent.ars/knowledge"]`。

| code | status | retryable | 触发 |
| --- | --- | --- | --- |
| `authentication_required` | 401 | – | 令牌缺失/无效/过期，或 actor assertion 验证失败 |
| `permission_denied` | 403 | – | 缺少 `knowledge:caller` 或 `knowledge:admin` |
| `scope_violation` | 403 | – | 检索过滤试图扩展已验证 actor 的维度 |
| `caller_scope_mismatch` | 404 | – | 路径 caller 与令牌 caller 不一致 |
| `knowledge_base_not_found` / `document_not_found` / `document_version_not_found` / `chunk_not_found` / `index_revision_not_found` / `task_not_found` / `upload_session_not_found` | 404 | – | 资源不存在、跨 caller 或不可见 |
| `idempotency_key_required` | 400 | – | 必填端点缺少 Idempotency-Key |
| `invalid_cursor` | 400 | – | 列表 cursor 非法、过期或绑定到其他上下文 |
| `invalid_request` | 422 | – | 请求模型、路径或参数校验失败 |
| `capability_unsupported` | 422 | – | rerank、手工 chunk 修改、非文本 mime 或非内建解析配置 |
| `upload_mismatch` | 422 | – | 上传对象的大小、digest 或 mime 与声明不一致 |
| `upload_too_large` | 413 | – | 声明大小超过 8 MiB |
| `idempotency_key_conflict` | 409 | – | 同键不同请求 |
| `revision_conflict` | 409 | – | PATCH 的 `expected_revision` 不等于当前 revision |
| `index_revision_conflict` | 409 | – | 新 IndexRevision 配置与最新配置相同 |
| `knowledge_base_not_active` / `document_not_active` | 409 | – | 对 deleted 资源执行命令 |
| `index_not_ready` | 409 | 是 | 知识库没有 published index revision，或请求的 revision 不是 published |
| `upload_session_not_open` | 409 | – | 会话已 completed/cancelled 或已过期 |
| `task_not_retryable` | 409 | – | 对非 failed 任务 retry |
| `stale_lease` | 409 | – | 后台写回时 lease 已不属于当前 worker |
| `knowledge_unavailable` | 503 | 是 | 服务容器未装配 |
| `object_unavailable` | 503 | 是 | 对象存储不可达或超过有界读取 |
| `retrieval_timeout` | 504 | 是 | 检索超过 `statement_timeout` |
| `actor_verification_unavailable` | 503 | – | 请求带 assertion 但容器未配置 verifier |
| `caller_scope_unavailable` | 503 | 是 | caller-scope 令牌服务不可用 |

错误 `detail` 与 `details` 不得包含文档正文、标题、查询、令牌或 assertion。

## 4. 上传安全

- `create_upload_session` 生成 document_id、version_id、upload_session_id 与对象 key `knowledge/{tenant_id}/{caller_id}/{kb_id}/{document_id}/{version_id}/{digest_hex}`；请求模型没有 key 字段，客户端不能指定对象 key。
- 预签名 URL 为 SigV4 path-style PUT，`X-Amz-Expires=600`，`SignedHeaders=host`，只对该 key 与 PUT 方法有效。会话 `expires_at = now + 15 分钟`；会话 completed/cancelled 或过期后不能再次 complete。
- `complete_upload` 在事务外读取对象：大小必须等于声明、SHA-256 必须等于声明 digest、`Content-Type` 必须等于声明 mime，任一不符 → 422 `upload_mismatch`（`extensions` 指出 size/digest/mime 哪一项不符）。随后在事务内 `FOR UPDATE` 锁定会话并要求仍为 open 且未过期，再标记 completed、创建文档与 version 1。
- 跨 caller 的会话在 RLS 下不可见，与不存在同样返回 404 `upload_session_not_found`。
- 幂等重放：`complete_upload` 先无锁预检幂等记录，已成功的完成请求重放时不再读取对象存储，直接返回原 201；执行路径仍在事务内加锁复核幂等记录。
- 文本创建的原文同样写入对象存储；事务失败时尽力删除已写入的对象。

## 5. 摄入任务与 fencing

### 5.1 状态机与阶段

```
queued --claim--> running --finish--> succeeded | failed
stages: parse -> chunk -> index -> publish   (basis points 2500 / 5000 / 7500 / 10000)
```

- 创建：ingest/reindex 命令事务内插入 `status=queued`、`attempt=0`、目标 `index_revision = kb.target_index_revision`、`deadline_at = now + 1h` 的任务并写 `knowledge.task.queued`；202 + `Location: /api/v1/callers/{caller_id}/knowledge/tasks/{task_id}`。
- 认领在独立事务执行：`UPDATE ... WHERE status='queued' OR (status='running' AND lease_expires_at <= now)`，`attempt+1`、`lease_epoch+1`、`fencing_epoch+1`、lease 60 秒。lease 过期的 running 任务可被接管。
- `run_once(scope, task_id, owner)`：claim → 事务外读取原文并以 IndexRevision 配置解析切分（UTF-8 严格解码失败 → failed `document_encoding_unsupported`；对象读取失败 → failed `object_unavailable`）→ 事务内 `FOR UPDATE` 锁任务行并校验 owner/lease_epoch/fencing_epoch，写入 parse/chunk 阶段与 `version.parse_status=parsed`，index 阶段以 `INSERT ... ON CONFLICT (version_id, index_revision, chunk_digest) DO NOTHING` 只补未完成 chunk → 事务内 `FOR UPDATE` 锁知识库行，再次校验任务 lease/fencing 后发布指针 → 任务 succeeded，事件 `knowledge.task.succeeded` 与 `knowledge.kb.index_published`。
- 任何阶段失败：任务 failed（`error_code`、对应 stage failed、`failed_documents=[{document_id, error_code}]`），事件 `knowledge.task.failed`；parse 阶段失败时 `version.parse_status=failed`。
- 阶段进度按任务自身阶段数均分：摄入四阶段各 2500，清理两阶段各 5000，任务成功即 10000 basis points。
- 旧 worker fencing：所有进度、终态与指针写入都以 `(lease_owner, lease_epoch, fencing_epoch)` 为条件，影响行数不为 1 即抛 `stale_lease` 且零写入；lease 过期后被新 worker 接管时 `fencing_epoch` 已递增，旧 worker 不能发布指针或覆盖终态。
- 发布规则：仅当 `kb.target_index_revision == task.index_revision` 时把 `published_index_revision` 切到该 revision、`kb.revision+1`、该 IndexRevision → published、原 published → superseded；target 已前进时任务仍成功但跳过指针（`result_ref` 标记 `published=false`）。

### 5.2 清理任务

- 文档 DELETE 与知识库 DELETE 在命令事务内写 tombstone（`status=deleted`、`tombstoned_at`、`cleanup_status=pending`）、删除相关幂等副本、创建 cleanup 任务（`document_ids` 覆盖全部受影响文档）并写事件；提交后新查询立即排除。知识库没有任何文档时无对象可清理，`cleanup_status` 直接为 `confirmed` 且不创建任务。
- cleanup 的 `run_once`：对每个文档，事务内删除其全部 chunk，事务外删除对象（`not_found` 视为成功）。成功 → `cleanup_status=confirmed` 与事件 `knowledge.document.cleanup_confirmed`；异常 → `cleanup_status=reconcile_required`、任务 failed `object_cleanup_failed`、事件 `knowledge.document.cleanup_reconcile_required`。retry 只接受 failed 任务并创建同 kind、同 document_ids 的新任务；同键重放返回同一新任务，`Location` 指向该新任务而不是被重试的旧任务。知识库聚合的 `cleanup_status` 随覆盖它的清理任务收敛：任务成功 → `confirmed`，失败 → `reconcile_required`（事件 `knowledge.kb.cleanup_confirmed` / `knowledge.kb.cleanup_reconcile_required`）。
- 后台 404 不会恢复可见性：tombstone 只能由 retry 的清理任务推进 `cleanup_status`，不改变 `status`。

## 6. 检索

### 6.1 index_revision 语义

- 元数据提交后 read-your-writes：文档、版本、知识库、任务与 chunk 列表都在提交后立即可读。
- 全文索引按 IndexRevision 发布：摄入任务成功的 chunk 以 `(version, index_revision)` 存储，检索只读取知识库当前 `published_index_revision` 的 chunk；没有 published → 409 `index_not_ready`。请求显式 `index_revision` 必须等于该知识库的 published，否则 409 `index_not_ready`（不存在 → 404 `index_revision_not_found`）。
- 响应的每个分组携带实际命中的 `index_revision`；不同 KB 可以处于不同 revision，跨 KB 合并保留分组与原始 score，不做 rerank。

### 6.2 ACL 下推与二次校验

- `chunks.content_tsv` 是 `to_tsvector('simple', content)` 的 STORED 生成列，带 GIN 索引；查询使用 `websearch_to_tsquery('simple', :query)`，score 为 `ts_rank_cd(content_tsv, tsquery, 32)`（0..1）。
- 每个知识库单独一条 SQL：JOIN documents、document_versions 与 knowledge_bases，要求文档与知识库 `status='active'`、`index_revision` 等于 published、收窄后的 ACL 谓词、tsquery 匹配与 `score >= threshold`，按 `score DESC, chunk_id` 排序并 `LIMIT top_k`。ACL 过滤在排名与 LIMIT 之前下推，不会先跨库取 top_k 再在内存过滤。
- 返回前按命中的 version_id 重新读取并套用同一可见性规则（`visible_version_ids`），不通过的命中被丢弃并记录在 `provider_diagnostics.second_check`。
- 同步检索在事务内 `SET LOCAL statement_timeout`（默认 3000 毫秒），超时 → 504 `retrieval_timeout`。
- `simple` 配置不做词干还原、没有停用词与 CJK 分词：连续 CJK 文本不会被切分为词，中文检索只能命中与存储 token 一致的文本。

### 6.3 引用 URI

`citation_uri = urn:ars:knowledge:chunk:{kb_id}:{document_id}:{version}:{chunk_id}:{index_revision}`。引用定位同时返回 `document_id`、`version_id`、`version`、`ordinal`、`structure_path`、`start_offset/end_offset` 与 `chunk_digest`，可以经 `GET .../versions/{version}:download` 取回原文并按偏移定位。

### 6.4 TaskView 与 Location

- Location 为 `/api/v1/callers/{caller_id}/knowledge/tasks/{task_id}`。
- TaskView 必须通过 `contracts/common/task.schema.json`：`domain="knowledge"`、`operation=kind`、必填字段齐全；`lease` 仅 running 时出现；`result_ref` 仅 succeeded；`error` 仅 failed（`code=error_code`、status 500）。另有 `progress`（basis points 0..10000）与 `extensions["com.omniagent.ars/knowledge"] = {kb_id, kind, document_ids, index_revision, stages[], failed_documents[]}`。
- `request_hash`：ingest/reindex 为 `digest({document_id, index_revision})`，cleanup 为 `digest({document_ids})`。

## 7. 事件

事件与状态变化在同一 PostgreSQL 事务写入 `knowledge.knowledge_events`，回滚即无事件。`domain="knowledge"`，`aggregate_seq` 在 `(domain, tenant_id, caller_id, aggregate_id)` 内从 1 连续分配（`COALESCE(MAX)+1`），追加前调用方持有聚合行锁。payload 只含 id、revision、状态与计数；构造器拒绝含 `content`、`query`、`title`、`token`、`assertion`、`object_key`、`presigned_url` 键的 payload。

| 事件类型 | aggregate_id | payload 字段 |
| --- | --- | --- |
| `knowledge.kb.created` / `updated` / `deleted` | `kb:{kb_id}` | kb_id、revision、status、target_index_revision、published_index_revision |
| `knowledge.kb.index_published` | `kb:{kb_id}` | kb_id、index_revision、revision、task_id |
| `knowledge.document.created` / `version_created` | `document:{document_id}` | document_id、kb_id、version、source_kind |
| `knowledge.document.deleted` | `document:{document_id}` | document_id、kb_id、revision、task_id |
| `knowledge.document.cleanup_confirmed` / `cleanup_reconcile_required` | `document:{document_id}` | document_id、task_id |
| `knowledge.kb.cleanup_confirmed` / `cleanup_reconcile_required` | `kb:{kb_id}` | kb_id、revision；知识库的 cleanup_status 随其清理任务收敛 |
| `knowledge.task.queued` / `running` / `succeeded` / `failed` | `task:{task_id}` | task_id、kb_id、kind、status、attempt，failed 另加 error_code |

## 8. RLS 边界

- `migrations/knowledge/0001_knowledge_text.expand.sql` 在 schema `knowledge` 创建 10 张表，全部 `ENABLE` + `FORCE ROW LEVEL SECURITY`，策略 `caller_scope` 的 USING 与 WITH CHECK 均为 `knowledge.caller_scope_matches(tenant_id, caller_id)`。
- 应用以 `knowledge_app` 连接（`NOSUPERUSER NOBYPASSRLS`），每个事务用参数化 `set_config(..., true)` 设置 `app.tenant_id` 与 `app.caller_id`；未设置时任何查询返回 0 行。所有主键、唯一键与外键都带 `(tenant_id, caller_id)`。
- caller A 与 caller B 即使使用相同的 user/kb UUID 也属于不同命名空间：跨 caller 访问与不存在返回相同的 404 code。检索记录、事件与幂等记录同样受 RLS 约束。

## 9. 日志与脱敏

- 文档正文、标题、查询、对象 key、预签名 URL、令牌与 assertion 不进入事件、错误正文或日志。后台任务失败只记录 `task_id` 与异常类型名。
- RetrievalRecord 只保存查询 digest 与长度、过滤、命中引用与 score、provider 诊断；不保存查询正文与 chunk 正文。
- Pydantic 校验失败的 `input` 与 `ctx` 一律丢弃；422 的 `details` 只含 `field/code/message`。

## 10. 本地验证

```bash
uv run pytest tests/knowledge/text features/knowledge --no-cov -q
uv run pytest tests/knowledge/text/test_knowledge_multinode_tombstone.py --no-cov -q
```

测试基座通过 `deploy/compose/compose.yml` 启动 PostgreSQL 16 与 MinIO，创建 `knowledge_migrator` 与 `knowledge_app` 角色，用 `python -m migrations._runner --domain knowledge --phase expand` 应用 `migrations/knowledge`，以 `knowledge_app` 连接使 RLS 生效，并用 MinIO 验证预签名上传与对象清理。以上命令是验收入口，实际结果以当次输出为准。

## 11. 文档影响分析

- README：已改。"当前能力"新增知识库域条目；本地开发节说明知识域测试自动创建角色、应用迁移并启动 MinIO。
- CHANGELOG：已改。Unreleased 的"新增"增加知识文本纵切条目。
- CONTRIBUTING：未改。现有分支、测试、文档同步与 PR 门禁已覆盖本切片。
- SECURITY：已改。新增「Knowledge API 的信任边界」。
- 安装配置：未改。没有新依赖或启动参数；对象存储通过 `build_services(KnowledgeServiceDependencies)` 注入。D03 写边界只批准 `src/ars/api/__init__.py` 挂载路由的两行改动，不含应用工厂 `src/ars/main.py`；在宿主完成装配前，真实服务的知识端点返回 503 `knowledge_unavailable`（fail closed），只有测试装配会注入服务。
- API：已改。新增 25 个 `/api/v1` 端点与 `contracts/openapi/knowledge.yaml`；REST、Task 与 Problem Details 公共契约未改。
- CLI：未改。没有新增 CLI，迁移仍通过通用 runner 执行。
- examples：未改。本切片不新增示例目录。
- migration：新增 `migrations/knowledge/0001_knowledge_text.expand.sql`，只有 expand 阶段；`migrations/README.md` 的通用规则未改。
- 设计文档：未改，不在本切片写边界；第 5.3 节已描述同一边界，差异以本文为准。

## 12. UNCOVERED

- pgvector/embedding、混合检索与 rerank（D04）；RAGFlow/Dify provider（X02）；URL/Git 数据源与外部凭据引用；MCP facade 写入口；本体库；管理前端；任何 LLM 依赖。
- Foundation 凭证与真实 client 身份：只验证网关签发的 HMAC caller-scope 令牌，`authenticated_client_id = caller_id`。
- 生产部署：持久 worker、周期对账调度、幂等记录清理、事件中继与 replay、应用工厂装配（APPWIRE）。
- CJK 分词：FTS 使用 `simple` 配置，没有 CJK 分词、词干或停用词处理。
- 多主机部署下 lease 接管与旧 owner 迟到写回只在单进程测试中验证；两进程 tombstone 可见性由 multinode 测试覆盖。
