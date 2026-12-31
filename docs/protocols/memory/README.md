# ARS 记忆域协议

本目录是记忆域（`ars.domains.memory`）的协议入口。记忆是 caller 内面向 user、agent、session 的可遗忘主体状态：手工写入不依赖 LLM，每次变化都有不可变 revision 与 provenance，forget 先同步写 tombstone 再异步清理。线协议见 [manual-memory-v1.md](manual-memory-v1.md)；权威设计见 [agent-resources-service-design.md](../../agent-resources-service-design.md) 第 3.4、4.2–4.4、5.5、7.3、7.4 节。

## 与知识库的边界

| 维度 | 记忆域 | 知识库域 |
| --- | --- | --- |
| 对象 | caller 内的 MemorySpace、Episode、MemoryItem | KnowledgeBase、Document/DocumentVersion、Chunk |
| 写入 | 人工确定性写入 episode 与 item，可带 provenance | 文档上传、解析、切分、索引 |
| 时间语义 | 业务 valid time 与系统 observed time 分离，可失效 | 文档版本与 index revision |
| 删除 | item tombstone 与 space forget，外部清理可对账 | 文档删除与索引清理 |
| 检索 | 按 space、actor scope、kind、有效期与全文过滤 | 混合检索与 rerank |

两者可以互相引用：item 的 provenance 可以指向 episode、知识库文档或外部源。它们不共用表、不共用 Context SPI，memory search 不是 knowledge query 的别名。

## 模型概览

| 实体 | 关键语义 | 线上视图 |
| --- | --- | --- |
| MemorySpace | caller 内隔离空间，状态为 `active` 或 `forgotten`；`retention_days` 只记录保留策略，本切片没有按保留期自动清理；`revision` 是空间的内容版本，item 创建/PATCH/删除/resolve 与 forget 都在同一事务提升它，并进入检索缓存键 | SpaceView |
| Episode | 原始事件或观察：`occurred_at` 由客户端声明、`observed_at` 取服务端时钟；`actor.kind/actor_ref` 是调用方声明的参与者元数据，不参与授权；`content_digest` 绑定正文 | EpisodeView |
| MemoryItem | 语义、情景、偏好或程序性记忆；scope 恒等于已验证 ActorContext；`valid_from/valid_until`、`importance`、`status`；`tombstoned_at` 当且仅当 forgotten | ItemView |
| MemoryRevision | 不可变历史：change_type 为 create/update/invalidate/forget/conflict/resolve；state 为 `current`、`superseded` 或 `competing`，competing 的 resolution 为 pending/accepted/rejected；编号取该 item 的最大编号加一，可能跳号 | RevisionView |
| Provenance | item 到 episode、document 或 external 的引用；episode 来源必须与 item 同 space | ProvenanceView |
| ConsolidationTask | forget 与 export 两类异步任务，`queued/running/succeeded/failed`，带 lease/fencing 与 external_cleanup 合规状态 | TaskView（公共 Task 契约） |

item 的读取与检索受 actor 可见性约束；revision 历史与导出产物是 caller 级管理数据，仅 `memory:admin` 可读。

## 入口与资产

- [manual-memory-v1.md](manual-memory-v1.md)：认证与 scope 收窄、16 个端点（含 capabilities 自省）、幂等、revision/provenance、任务状态机、事件、时间语义、RLS、脱敏、FTS、文档影响与 UNCOVERED。
- [contracts/openapi/memory.yaml](../../../contracts/openapi/memory.yaml)：请求/响应形状、路径参数与 Idempotency-Key 的机器可读定义。
- [contracts/plugin-spi/memory/README.md](../../../contracts/plugin-spi/memory/README.md)：`MemoryProviderSPI v1` 端口语义与 `builtin-memory` 的 capabilities；Python 端口为 `ars.domains.memory.providers.spi.MemoryProviderSPI`。
- [REST 公共契约 v1](../rest/v1.md)、[Task 公共契约 v1](../tasks/v1.md)：Problem Details、幂等、404 不可区分与任务元数据的公共规则。
- [migrations/README.md](../../../migrations/README.md)：迁移 runner、独立 schema/角色与 RLS 的通用规则；记忆域迁移为 `migrations/memory/0001_manual_memory.expand.sql`。

本切片不包含自动抽取、向量/图派生、MCP facade 与真实外部 provider；完整边界见 manual-memory-v1.md 的 UNCOVERED。
