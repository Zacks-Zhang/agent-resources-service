# ARS 插件信任注册表实现 v1

本文记录 F07/WP227 对 `docs/agent-resources-service-design.md` 第 6.7 节和
`docs/protocols/plugin-trust/contracts.md` 的实现边界。公共对象仍以
`contracts/plugin-trust/*.schema.json` 为唯一形状来源；本实现不增加另一个信任模型，
也不把宿主本地加载标记、历史签名报告或 `verified=true` 当作当前信任事实。

## Python 入口

实现位于 `ars.plugin_runtime.trust`：

- `TrustRegistry`：在调用方事务内追加 policy、anchor、revocation 事实，生成 event、
  outbox、audit、signed view 和派生撤销索引；`publish_view` 是持有 signer 的权威侧入口。
- `TrustDecisionService`：消费已发布 signed view，只持有 verifier，不持有 signer；它先从
  head/view 元数据校验 revision、签名、内容寻址索引和 payload hash，之后才查询有界 decision
  cache，并按 view payload hash 使用已验证 snapshot。每个 `(tenant_id, caller_id)` 保存本次
  service 生命周期内已观察的最高 revision；更低的自洽 view 一律 fail-closed，不能恢复已观察撤销。
- `PluginTrustEvaluator`：只读取已验证 view 对应的 policy、anchor、revocation 和 artifact
  signature evidence，返回封闭的 `TrustDecision`。
- `RevocationIndex`：生成并校验内容寻址撤销索引。
- `TrustViewGuard`：检查 revision、签发/过期时间、60 秒最大陈旧时间、签名和索引 digest。
- `TrustDecisionCache`：按完整 caller、plugin、digest、signer 集、runtime 和 policy digest
  缓存结论；revision/watermark 变化后旧正缓存不可命中。
- `TrustEventStore`、`TrustConsumerRepository` 和 `TrustEventConsumer`：分页 replay、
  去重、seq identity 校验、gap 暂停和单 scope 单调应用；持久 replay 同时核验 row identity、
  payload scope/seq、RFC8785 JCS bytes 和 digest。

`TrustRegistry` 不自行 commit。每次写入使用调用方事务中的 savepoint；任何一步失败都会回滚
该次 mutation，不会留下单独提交的 fact、head、event、outbox、audit、view 或 receipt。

## PostgreSQL 事实与线性化

迁移 `migrations/plugin_trust/0001_plugin_trust.expand.sql` 创建独立 schema。业务 schema
和角色由部署/测试基座预先创建，迁移账号只拥有该 schema，运行账号不得是 superuser、
`BYPASSRLS` 或迁移角色成员。

关键表：

| 表 | 事实或派生结构 |
| --- | --- |
| `registry_heads` | 单行注册表级 `view_revision`。每次非幂等 mutation 在行锁内加一。 |
| `scope_heads` | `(scope_type, scope_id, owner_tenant_id)` 内的连续 `trust_seq`；每个 scoped 表同时用 `scope_identity_canonical` 固化 SYSTEM、TENANT、CALLER 元组的唯一合法关系。 |
| `policies`、`anchors`、`revocations` | 追加式权威事实；保存原始 payload、JCS bytes 和 payload digest。revocation 身份以 `(owner_tenant_id, scope_type, scope_id, revocation_id)` 限定。 |
| `anchor_identities` | 以 `(owner_tenant_id, scope_type, scope_id, anchor_id)` 固定 anchor 的 kind、fingerprint、parent 和有效时间；不同 tenant/caller 可复用同一公开字符串 ID。 |
| `request_receipts` | `(owner_tenant_id, request_id)` 对应的语义 digest 和原结果；SYSTEM、tenant 与不同 tenant 的 request 命名空间互相独立。 |
| `events`、`outbox` | 同事务 event payload 与待发布记录。 |
| `audit_records` | 与 event、scope、revision、actor 和 request digest 关联的追加式审计。 |
| `views`、`revocation_indexes`、`revocation_sets`、`revocation_set_memberships`、`revocation_index_entries` | 已签名 view 保存内容寻址 index 引用；同一 revision 内完整 index payload 按 digest 去重，set content 可跨 revision 共享；每个 owner tenant 通过 membership 生成自己的 entries，view 与 entries 的 RLS 按 owner 对齐。 |
| `consumer_cursors`、`consumer_inbox`、`consumer_gaps`、`consumer_conflicts` | 多实例消费、幂等和缺口证据。 |

一次 mutation 的顺序为：

1. 在按 `owner_tenant_id + request_id` 分域的 transaction-scoped advisory lock 下检查 receipt；
   语义相同的重放直接返回，同一 owner 内 request 相同而 operation、scope 或 payload 不同的请求拒绝。
2. 校验 F02 schema、scope、anchor parent/immutability 与合法状态迁移、policy
   signer/allowed anchors/线性版本，以及 key/root revocation 与已注册 anchor identity 的精确
   绑定。`STAGED` 可以进入 `ACTIVE`/`RETIRING`，`ACTIVE` 可以进入 `RETIRING`，两者可转为
   `REVOKED`/`EXPIRED`；终止状态不能倒退。父 ROOT/key 已终止时，子 anchor 仍可记录
   `REVOKED`/`EXPIRED` 终态，避免 root compromise 后历史停在 `ACTIVE`。
3. 锁定 `registry_heads` 并递增全局 `view_revision`，再对目标 scope 加锁并递增连续
   `trust_seq`。全局 revision 只用于注册表线性化和内容标识；decision freshness 由适用的
   SYSTEM/TENANT/CALLER `scope_heads` 决定。policy/revocation payload 中的 `trust_seq` 必须等于分配值。
4. 在同一 savepoint 内写 fact、event、outbox、audit、request receipt。若已有有效 policy，
   再由 `RegistrySigner` 生成 view signature，先写 `(view_revision, owner_tenant_id)` revision
   记录，并在同一 revision 内按完整 payload digest 去重 index、跨 revision 共享 revocation
   set content，再写入
   `(owner_tenant_id, set_digest)` membership 和该 owner 的 entries，最后由 view 仅保存
   index ref/digest。需要某 caller 的消费视图时，
   权威侧显式调用 `publish_view`；消费方
   `TrustDecisionService` 不接受 signer。
5. 退出 savepoint 后才由调用方提交。数据库错误归并为无敏感正文的固定异常；并发失败者不会
   获得真实事件中的连续 seq。

初始 ROOT 和 signing key 可以在第一个 policy 前写入事实与事件；F02 view 要求至少一个
policy digest，因此 bootstrap 阶段尚不生成正信任视图。首个有效 SYSTEM policy 写入后才产生
可用于插件准入的 signed view。

## 策略交集与撤销并集

判定只使用 SYSTEM、当前 TENANT、当前 CALLER 三层：

- 每个 `policy_id` 取最高 `policy_version`。后续版本必须线性 supersede 上一版。
- SYSTEM 必须存在。TENANT/CALLER 未配置时继承上层；一旦配置，最新 policy 必须为
  `ACTIVE` 且在有效期内。
- runtime 和签名算法取各适用 policy 的集合交集；signature threshold 取最大值。
- 可计数 signer 必须位于所有适用 `allowed_anchor_ids` 的交集，每把 key 只计一次，并拥有
  可链到有效 ROOT 的当前 anchor 链。
- 信任级按类别矩阵执行：`UNTRUSTED < REVIEWED_TRUSTED`，`BUILTIN` 只由 BUILTIN 满足。
  矩阵不用于推导 policy revision 或撤销状态。
- ARTIFACT revocation 精确匹配 `plugin_id + artifact_digest`；SIGNING_KEY/TRUST_ROOT
  revocation 必须精确指向已登记 anchor 并使该子树签名失效；POLICY revocation 必须先存在，
  并按最后一个 `@` 解析为 `policy_id@policy_version` 精确匹配。
- 所有适用 scope 的撤销取并集。下层 policy 不能覆盖、恢复或弱化上层撤销。

签名证据本身由调用方在进入 evaluator 前完成密码学验证。evaluator 负责把已验证的
`anchor_id + algorithm` 与 envelope 的 `signer_key_ids`、当前 policy、scope、有效期和撤销链
严格绑定。

## 撤销索引与 signed view

`RevocationIndex.build(revocations, view_revision)` 对适用撤销按
`scope_type, scope_id, subject_type, subject_id, revocation_id` 稳定排序，计算：

```text
payload = {
  "schema_version": 1,
  "view_revision": <positive safe integer>,
  "revocations": [<完整 F02 revocation objects, stable order>]
}
digest = "sha256:" + SHA256(RFC8785_JCS_UTF8(payload))
ref = "plugin-trust:revocation-index:<view_revision>"
```

权威发布时，HEAD、policy、anchor、revocation 与 scope watermark 由一条 PostgreSQL 语句
读取，使只读 app 角色无需行锁权限也得到同一语句快照。消费方每次判定都先原子读取 caller
view、当前适用的 visible `scope_heads` 和共享 revocation index payload/ref/digest；view 的
`scope_revisions`/`revocation_watermark` 必须等于当前适用 scope heads，但不必等于全局
`view_revision`。因此 tenant-A mutation 只使受影响的 SYSTEM 或 tenant-A scope 视图失效，不会
让 tenant-B 的已发布 view 无故 stale。每次判定在任何 decision cache 查询前执行 schema、
ref、index digest、view payload hash、时效和 registry signature 校验；损坏的同 revision view
或签名不能借用历史 `TRUSTED` 结论。verified snapshot 未命中时才用第二条同语义快照读取最新
facts，若第二条快照 revision 或 view payload hash 改变则 fail-closed。`TrustViewGuard` 同时要求 view/index revision 一致、
index 重算 digest 一致、
`revocation_index_ref/digest` 与当前 view 的精确 index 一致、view 未过期、签发时间不晚于当前时间且陈旧不超过
60 秒。相同 revision 的权威重签可以刷新签发/过期时间并以 payload hash 区分；更旧 revision
不能覆盖本地状态。任何缺失、损坏或无法验证均返回 `trust_unavailable`。

签名前从最终可见事实生成 `anchor_states` 后，若任一 `anchor_id` 出现多次，加载或发布直接
fail closed，signer 调用数为 0；ACTIVE、EXPIRED、REVOKED 等状态都参与该唯一性检查。
消费端也会在前置校验阶段拒绝含重复 anchor ID 的既有 view，不能用字典覆盖恢复信任。

`revocation_sets` 以“去除 view revision 后的稳定 revocation 列表”计算 set digest，
`revocation_set_memberships` 以 `(owner_tenant_id, set_digest)` 记录哪些 tenant 拥有该内容视图。
`revocation_index_entries` 以 `(owner_tenant_id, set_digest, fact_owner_tenant_id, scope, id)`
限定每个 tenant 的派生事实；SYSTEM 事实可出现在 tenant membership 下，但 tenant/caller 事实
只能与其 fact owner 相同的 membership 组合。`revocation_indexes` 以包含
view revision 的完整 F02 payload digest 为键，因此同一 caller set 在同一 revision 只保存一份，
同一 `index_ref` 可对应不同 caller 内容的多个 digest，view 仅引用精确 digest；相同 set
跨 revision 仅共享 set content；index 按 view_revision 分存；同一 revision 内按完整 F02
payload digest 去重。view 数量仍随 caller/revision 增长，但完整 payload
不再按 caller 复制；只有新的 `(owner_tenant_id, set_digest)` membership 才写入该 owner 的
entries，因此实际 entry 写入为 O(unique owner-sets × R)，不由 C×V×R 放大。
最新 caller view、view 到 index、index 到 set 三条读取路径分别使用 context/revision、
index digest 和 set digest 索引；decision hot path 由数据库索引定位单个最新 view 与该 revision
的精确 index，随后只计算该 caller 当前可见的策略、anchor 和撤销事实。

`RegistrySigner`/`SignatureVerifier` 是签名适配器端口。`RegistrySigner` 对 unsigned view
生成 compact JWS 形状；`SignatureVerifier` 必须使用当前允许的 registry anchor 和部署密钥
验证。F07 的默认构造不提供“接受所有签名”的 verifier，测试 fixture 只能存在于测试代码。
具体私钥托管、JWS protected header、key/root 轮换和外部 KMS/HSM 仍是后续部署边界。

## Event replay 与本地状态

event 的 `trust_seq` 只在 `(scope_type, scope_id, owner_tenant_id)` 连续，
`trust_view_revision` 是注册表级 revision。consumer 对 tenant-qualified scope 独立处理：

- 同 seq、同 event ID 和同 canonical payload digest：`DUPLICATE`，不推进 cursor。
- 同 seq 或 event ID 但 payload 不同：`INTEGRITY_CONFLICT`，持久化冲突且不推进 cursor。
- `seq > last_applied + 1`：记录 gap，事件不应用，但其他 scope 可继续。
- 从 `last_applied + 1` 开始逐页 replay；遇到首条缺口或无法证明保留边界时失败关闭。
- replay 页即使非空，其最后返回的 seq 也必须覆盖本次查询应有的
  `min(stored_head, after_seq + limit)` 边界；尾部短读同样失败关闭。
- replay 返回前对每行校验 SQL row 的 `trust_seq`、payload 内 scope/seq、持久 `payload_hash`、
  `payload_jcs` 与重新 canonicalize 的 bytes/source；任一篡改均失败关闭并禁止写入 consumer inbox。
- 已应用 seq 没有 inbox 证据：拒绝并记录冲突，不能把“查不到”当作未发生。
- 更低或更旧的 event/view 不能让本地取消撤销状态。正缓存键包含 tenant/caller、plugin、
  artifact digest、envelope signer set、实际 signature `(anchor_id, algorithm)` 集、trust level、
  runtime 和 policy digests；证据缺失、换算法或降低 trust level 都产生 cache miss。
- view revision 或 revocation watermark 变化即失效；每条正缓存还保存 policy/root/key 有效期、
  retire/not-after、最近的未来 revocation 生效时间和 view expiry 的最小值，到达边界即失效。
  否决不缓存，避免未来生效状态被旧 deny 卡住。决策缓存默认最多 4096 项，已验证 view 缓存最多
  256 项，均淘汰最旧项；每条正缓存同时绑定 view payload hash。计算有效期时忽略已经过去的
  policy/anchor 边界，只保留未来边界，避免一个历史过期 anchor 永久关闭 hot cache。命中前
  必须校验当前 view payload hash、ref、index 和签名，避免长期历史导致无界增长，也避免损坏
  view 恢复正信任。

## RLS 与最小权限

所有事实、receipt、event、audit、outbox、view、撤销索引和 consumer 表启用
`ENABLE ROW LEVEL SECURITY` 与 `FORCE ROW LEVEL SECURITY`。事务内必须同时设置
`app.tenant_id` 和 `app.caller_id`。

所有 scoped 表共享 `scope_identity_valid()` 和 `scope_identity_canonical` CHECK：SYSTEM 只能是
`(SYSTEM, SYSTEM, SYSTEM)`，TENANT 必须满足 `scope_id = owner_tenant_id`，CALLER 必须同时匹配
当前 tenant 与 caller。RLS 的 visible/writable 使用同一合法元组，不能出现 tenant-b 写入
`scope_id=tenant-a` 后再让 tenant-a 读取的非对称授权。

- SYSTEM 事实对所有完整 caller context 只读可见。
- TENANT 事实只对相同 tenant 的 caller 可见；TENANT 管理写要求 caller context 为 `*`。
- CALLER 事实只对同一 tenant + caller 可见和可写。
- `revocation_sets` 的相同 content 可跨 revision 共享；`revocation_indexes` 因 payload 含
  `view_revision`，只在同一 revision 内按完整 payload digest 去重。两者都只承载内容；
  `revocation_set_memberships` 与
  `revocation_index_entries` 必须匹配当前 tenant。SYSTEM fact 可在该 tenant 下再派生一份 entry，
  但 tenant-b 不得读取 tenant-a membership 或 `fact_owner_tenant_id=tenant-a` 的 entry。
- 内存 `TrustEventConsumer` 的 cursor、event identity 和 gap 状态以
  `(owner_tenant_id, scope_type, scope_id)` 为键，并复用持久层 canonical scope 规则；持久化
  consumer 的 cursor/inbox/gap/conflict 查询也显式绑定 `owner_tenant_id`。
- 缺少、空或不完整 context 时 RLS 返回零行，跨 scope 写入被 `WITH CHECK` 拒绝。
- `plugin_trust_app` 只有读权限；`plugin_trust_admin` 只获得运行所需 DML，事实表不可更新或
  删除。迁移角色与应用角色不继承。

event 来源事实通过含 `owner_tenant_id` 与 scope/seq/event identity 的复合外键约束
audit/outbox/request receipt/consumer 证据；view 通过 `view_revisions` 保留历史 revision 上游，
并指向精确 revocation index，revocation index 指向 content set；owner membership 指向 content
set，owner entries 指向该 membership 与实际 revocation。consumer cursor 指向 scope head，
inbox/gap/conflict 指向 cursor 与 event。孤立派生行、跨 tenant 引用及非法 inbox digest 均由
PostgreSQL 拒绝。

## 迁移和回滚

本地 PostgreSQL 16 测试基座在运行迁移前创建
`plugin_trust_migrator`、`plugin_trust_app`、`plugin_trust_admin` 和 `plugin_trust` schema；
生产必须由基础设施以同等最小权限预置。执行：

```bash
uv run python -m migrations._runner \
  --domain plugin_trust \
  --directory migrations/plugin_trust \
  --phase expand \
  --database-url "$PLUGIN_TRUST_DATABASE_URL"
```

迁移 history 位于 `plugin_trust._ars_migration_history`。已应用迁移重跑为 no-op，checksum
漂移失败。回滚应用代码可以恢复旧调用方；已提交的 policy、anchor、revocation、event、audit
和 consumer 证据不得删除回退。删除安全事实、复用旧 view 或恢复历史 verified 会重新打开
撤销窗口，禁止作为回滚手段。需要纠正事实时追加新 policy/anchor/revocation。

## Gherkin 验收路径

`features/kernel/plugin_trust.feature` 的 13 个场景均绑定真实 PostgreSQL 16 fixture。最近三个
原子性、RLS 和并发场景使用对应集成测试；前十个场景各自额外执行与其主题对应的真实
`TrustRegistry`/`TrustDecisionService`/`TrustEventStore`/`TrustConsumerRepository` 路径。
内存 evaluator/consumer 断言只补充纯逻辑边界，不单独构成 PostgreSQL/registry 验收证据。

## 文档影响

- README：未改。F07 没有新增生产 HTTP/CLI 入口、配置项或可直接启动的运行时宿主。
- CONTRIBUTING：未改。现有分支、测试、文档同步和 PR 门禁已覆盖本实现。
- API/CLI、示例和部署：未改。F07 只交付可嵌入的 Python/SQL 纵切，不暴露 facade。
- migration 通用说明：未改。现有独立 schema、最小权限、RLS 和 expand/contract 规则仍然适用。
- 本目录和根 `CHANGELOG.md` 已在同一 PR 更新。

## UNCOVERED

- 生产 KMS/HSM、私钥加载、registry anchor 选择、JWS protected-header 策略、ROOT 交叉签名、
  policy/artifact threshold 的完整密码学实现和外部 conformance。
- L1/L2/stdio parser、sandbox、plugin host、egress proxy、credential lease 和真实插件运行路径。
- HTTP 管理 API、认证后的 system/tenant/caller administrator 授权、双人审批和人工通知。
- 生产 10 秒主动拉取、15 秒运行中 checkpoint、宿主卸载/流取消、备份恢复演练和多区域部署。
- 真实多主机网络分区、跨宿主编排、生产容量和人工 QA。多进程测试由两个独立 OS 进程针对同一
  PostgreSQL 16 完成 sequence/revision 竞争，不冒充跨主机 HA。
