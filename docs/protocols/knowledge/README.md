# ARS 知识库域协议

本目录是知识库域（`ars.domains.knowledge`）的协议入口。知识库是 caller 内的文档与索引：原文保存在对象存储，元数据、不可变 DocumentVersion、Chunk、IndexRevision、摄入/清理任务与检索记录保存在启用 FORCED RLS 的 PostgreSQL，检索只用 PostgreSQL 全文索引（tsvector/GIN），删除先同步写 tombstone 再异步清理派生索引与对象。线协议见 [knowledge-text-v1.md](knowledge-text-v1.md)；权威设计见 [agent-resources-service-design.md](../../agent-resources-service-design.md) 第 3.4、3.5、4、5.3、7.3 节。

## 与记忆域的边界

| 维度 | 记忆域 | 知识库域 |
| --- | --- | --- |
| 对象 | caller 内的 MemorySpace、Episode、MemoryItem | KnowledgeBase、Document/DocumentVersion、Chunk、IndexRevision |
| 写入 | 人工确定性写入 episode 与 item | 文本创建或预签名上传，再经摄入任务解析、切分、索引 |
| 版本 | 不可变 MemoryRevision 与 valid time | 不可变 DocumentVersion 与可重建的 IndexRevision 配置 |
| 删除 | item tombstone 与 space forget，外部清理可对账 | 文档/知识库 tombstone，异步清理 chunk 与对象，失败进入对账 |
| 检索 | 按 space、actor scope、有效期与全文过滤 | 按 KB 发布的 index revision 做 PostgreSQL FTS，返回引用定位 |

两者可以互相引用：item 的 provenance 可以指向知识库文档；它们不共用表，memory search 不是 knowledge query 的别名。

## 模型概览

| 实体 | 关键语义 | 线上视图 |
| --- | --- | --- |
| KnowledgeBase | caller 所有；provider 固定为 `builtin-knowledge@1.0.0`；`target_index_revision` 是最新索引配置，`published_index_revision` 是检索实际使用的发布指针；`revision` 为聚合版本 | KnowledgeBaseView |
| IndexRevision | 解析器与版本、切分参数、embedding 模型（本切片恒为空）与 ACL 过滤版本的完整配置及其 digest；`building → published → superseded` | IndexRevisionView |
| Document | 逻辑文档；`source_kind` 为 text 或 upload；deleted 即 tombstone；`cleanup_status` 跟踪异步清理 | DocumentView |
| DocumentVersion | 不可变内容版本：digest、mime、字节数、对象 key、ACL、解析状态 | DocumentVersionView |
| UploadSession | 短期单用途预签名 PUT 会话，服务端生成对象 key，完成时校验 caller、大小、digest 与 mime | UploadSessionView |
| Chunk | 版本内文本、结构路径、字符偏移、token 数与 chunk digest；按 `(version, index_revision, chunk_digest)` 幂等 | ChunkView |
| KnowledgeTask | ingest 与 cleanup 两类异步任务，`queued/running/succeeded/failed`，带 lease/fencing 与阶段进度 | TaskView（公共 Task 契约） |
| RetrievalRecord | 查询摘要、过滤、候选引用、score 与 provider 诊断，不保存查询与 chunk 正文 | 由检索响应的 `retrieval_record_id` 引用 |

## 入口与资产

- [knowledge-text-v1.md](knowledge-text-v1.md)：认证与 ACL、端点、幂等、上传安全、摄入状态机与 fencing、ACL 下推与二次校验、index_revision、tombstone 与对账、引用 URI、事件、RLS、脱敏、文档影响与 UNCOVERED。
- [contracts/openapi/knowledge.yaml](../../../contracts/openapi/knowledge.yaml)：请求/响应形状与路径参数的机器可读定义。
- [contracts/plugin-spi/knowledge/README.md](../../../contracts/plugin-spi/knowledge/README.md)：`KnowledgeProviderSPI v1` 方法组与 `builtin-knowledge` 的 capabilities；Python 端口为 `ars.domains.knowledge.providers.spi.KnowledgeProviderSPI`。
- [REST 公共契约 v1](../rest/v1.md)、[Task 公共契约 v1](../tasks/v1.md)：Problem Details、幂等、404 不可区分与任务元数据的公共规则。
- [migrations/README.md](../../../migrations/README.md)：迁移 runner、独立 schema/角色与 RLS 的通用规则；知识域迁移为 `migrations/knowledge/0001_knowledge_text.expand.sql`。

本切片不包含 pgvector/embedding、RAGFlow/Dify provider、URL/Git 数据源、MCP facade 写入口、本体库与管理前端；完整边界见 knowledge-text-v1.md 的 UNCOVERED。
