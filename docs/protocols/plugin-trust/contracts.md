# ARS 插件信任公共契约 v1

本目录对应 `contracts/plugin-trust/` 的 JSON Schema 2020-12 文件、固定 envelope golden
以及 `ars.contracts.plugin_trust`。这些是 ARS 自有控制面对象，不宣称官方协议制品已重新
核验，也不把历史 `verified=true` 当作当前信任结论。F07 的 PostgreSQL 事实、事务、签名视图、
撤销索引、事件消费和 RLS 实现见 [registry-v1.md](registry-v1.md)。

## 表示与不变量

- 所有核心对象封闭，时间使用 RFC3339 UTC，序号和版本使用 JCS 安全的非负/正整数。
- digest 和 public-key/anchor fingerprint 统一为 `sha256:` 加 64 位小写 hex。
- `trust_seq` 只在 `(scope_type, scope_id, owner_tenant_id)` 内连续；相同 caller ID 在不同
  tenant 下不共享序号、视图、撤销索引或 consumer 状态；`trust_view_revision` 是注册表级
  fence，不能当作六域事件的全局顺序。
- SYSTEM、TENANT、CALLER 的 scope tuple 在数据库和 RLS 中采用同一 canonical 规则；replay
  非空页尾部短读、损坏 view/index 或 decision cache 前的签名失效均 fail-closed。
- request receipt 以 owner tenant 分域；派生 audit/outbox/view/index/consumer 事实通过含
  owner/scope/identity 的复合外键绑定上游。replay 必须同时匹配持久 digest、JCS bytes、
  payload scope/seq 与 SQL row identity。
- anchor/revocation 的公开字符串 ID 以 owner tenant + scope 限定；view freshness 由适用的
  SYSTEM/TENANT/CALLER scope revision 共同决定，全局 view revision 只承担注册表线性化。
  signer 调用前必须确认最终可见 `anchor_states` 的 `anchor_id` 唯一，停用事实也参与校验；
  同一 revision 内的 revocation index payload 按完整 payload digest 去重；set content 可跨
  revision 共享，但 index payload 含 `view_revision`，因此 index 按 revision 分存。每个 tenant
  另有 owner-qualified membership 和 entries，view 只引用精确 index identity。
- 策略取 SYSTEM、TENANT、CALLER 的交集，撤销取并集；下层策略不能恢复上层撤销。
  SUSPENDED、WITHDRAWN、未知、过期和无法验证都不能产生正信任。

## Schema 与条件验证

| 文件 | 冻结内容 |
| --- | --- |
| `plugin-trust-policy.schema.json` | scope、状态、信任级、runtime、算法、签名阈值、anchor 和有效期。版本 1 不得有前驱；后续版本必须引用前驱。`validate_policy` 进一步要求前驱恰好为上一版本，且阈值不得超过 allowed anchors 数量。 |
| `plugin-trust-anchor.schema.json` | ROOT 只能是 SYSTEM 且无 parent；SIGNING_KEY 必须有 parent。RETIRING 必须有 `retire_at`，REVOKED 必须有 `revocation_id`，其他状态不得携带撤销 ID。 |
| `plugin-artifact-revocation.schema.json` | ARTIFACT 要求 `plugin_id + artifact_digest` 且 anchor 为 null；SIGNING_KEY/TRUST_ROOT 只接受 anchor fingerprint；POLICY 的三类 artifact/key 字段均为 null。reason 使用冻结六枚举。POLICY 的 `subject_id` 强制采用 `policy_id@policy_version`。 |
| `plugin-trust-event.schema.json` | 固定 schema version、event ID、scope、trust seq/view revision、subject、reason、effective time 和安全 evidence ref。重投沿用 event ID；POLICY subject 同样强制携带安全范围内的 revision。 |
| `plugin-trust-view.schema.json` | 固定 view revision、签发/过期时间、逐 scope revisions、policy digest、anchor state、逐 scope 撤销 watermark、内容寻址撤销索引和 registry signature。数组元素也为封闭对象。 |
| `plugin-artifact-envelope.schema.json` | 固定 plugin/version/runtime、SPI major/minor、artifact/SBOM/provenance digest、非空去重 signer key IDs 和 signing time。外部 artifact runtime 仅 L1_DECLARATIVE/L2_APKG。 |

撤销提交后，新加载、新调用和新租约必须按当前信任视图重新判断。事件、索引和缓存只是传播
或派生结构；缺口、digest 不符、无法刷新以及超过 60 秒的视图均 fail-closed。已有 task 和流
按取消或 outcome-unknown 规则处理，不能换 revision 重放。

### POLICY subject 解析

`policy_id` 延续主 policy schema 的非空字符串规则，允许包含 `@`。Revocation 和 TrustEvent
统一按**最后一个** `@` 分隔 policy ID 与 revision，因此 `policy@tenant@2` 表示 policy ID
`policy@tenant`、revision `2`。revision 必须是无前导零的正十进制整数，范围为
`1..9007199254740991`（含边界），与 `PluginTrustPolicy.policy_version` 完全一致。
缺少分隔符或 revision、空 policy ID、前导零、非数字、越界及尾随字符均由两个 schema 的
POLICY 条件分支拒绝；ARTIFACT、SIGNING_KEY、TRUST_ROOT 的 subject ID 不使用该解析规则。

## Envelope canonical digest

`plugin_artifact_envelope_digest` 是 F02 的明确本地规则：

```text
SHA-256(ASCII("plugin-artifact-envelope/v1") || RFC8785_JCS_UTF8(envelope))
```

返回值使用统一 `sha256:` 前缀。preimage 恰好是 envelope schema 的十个字段，不包含签名本体。
v1 将 `signer_key_ids` 视为有序数组，换序改变 envelope digest，重复值由 schema 拒绝。
固定 golden 保存独立 canonical 字符串和预期 digest。

该 digest 是 envelope 的完整性标识，不是 `artifact_digest` 的计算算法。schema 只冻结
`artifact_digest` 的外部表示，宿主仍须重算并比对实际制品。

## 显式本地决策

初始 policy version 固定为 1、后续版本线性引用上一版、阈值不能超过 allowed anchors、
POLICY subject 的最后 `@` 解析与安全整数表示、TrustView 内部数组形状、compact JWS 的
外部签名形状、ordered signer IDs 以及 envelope domain separator 均为 F02 决策。
`minimum_trust_level` 不使用数值大小推导信任，实际准入手动矩阵和当前 scope 另行执行。

## UNCOVERED

- artifact 二进制 digest 的完整输入规则：L1 bundle 的文件排序/编码/压缩，以及 L2 OCI
  manifest、全部 wheel 和 locks 引用的字节遍历规则尚未冻结。本实现不捏造该算法。
- `policy_digest` 的完整签名 preimage、artifact/policy threshold 密码学验签、ROOT 交叉签名、
  生产 KMS/HSM、私钥托管和外部 conformance。F07 已实现 registry view 的签名端口、
  内容寻址撤销索引和严格验证顺序，但不把测试 signer 冒充生产密码学实现。
- F07 已实现 PostgreSQL 注册表、outbox/inbox、分页 replay、内容寻址撤销索引、本地正缓存
  fencing 和双 OS 进程竞争；生产 10 秒主动拉取、15 秒运行中 checkpoint、跨主机网络分区和
  备份恢复演练仍未覆盖。
- L1/L2/stdio 的真实隔离、egress proxy、租约、插件运行时撤销和生产 fixture。
- Foundation/SDK、M0/M1、真实外部 provider/基础设施及端到端 conformance。
