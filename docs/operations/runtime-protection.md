# 运行时保护运行说明

本文定义 F08 的配额、舱壁、有界背压和脱敏可观测性契约。它只覆盖进程内运行时保护与 PostgreSQL 配额事实，不包含 L1/L2 插件沙箱、Kubernetes、真实 Redis/NATS 或生产容量承诺。

## 1. 成功条件与边界

- 容量按精确 `(tenant_id, caller_id, domain)` 分区。一个分区占满其并发槽和等待集合时，只拒绝该分区的新工作；其他 caller 和其他 domain 使用各自状态。
- 舱壁等待者按 FIFO 交接。并发槽数、等待者数、流队列项数和流两边等待者数都有显式上限，空闲分区状态立即从内存删除。
- 慢消费者触发 `queue_full`、`waiters_full`、`wait_timeout` 或 `deadline_exceeded`；实现从不通过无限创建 task 或队列项吸收突发。
- PostgreSQL 是配额最终判定和最终账单事实源。Redis 型加速器只能做短时预检查，可以提前拒绝；异常或超时就回退 PostgreSQL，不能接受用量或替代 charge。
- 进程在外部调用后崩溃时，到期 reservation 由数据库事务恢复为 `outcome_unknown` 并完整计费。只有确认未发送或明确取消才可 `release`。
- 指标和日志只接收固定枚举、受控错误码与非负数值。tenant、caller、resource、正文、凭据和任意异常 message 不在可写类型内。

## 2. 运行入口

### 2.1 分区舱壁

调用方为每次可阻塞工作创建精确分区租约，并将租约覆盖到实际执行结束：

```python
key = PartitionKey(tenant_id, caller_id, domain)
lease = await bulkhead.enter(key, deadline=absolute_monotonic_deadline)
try:
    await protected_call()
finally:
    lease.release()
```

`deadline` 使用当前 event loop 的 monotonic 时钟，不是 wall-clock 时间；调用方的相对 timeout 只能缩短服务端配置上限，NaN/Infinity 直接拒绝。`lease.release()` 幂等；异步上下文管理器退出也调用同一方法。超时或取消发生在槽位交接前后时，实现会清理 waiter 或把已交接槽位交给下一名等待者。

### 2.2 流式背压

`BoundedStreamQueue(max_items=..., max_waiters=...)` 同时限制已缓存项和等待集合。相对 timeout 在入口只转换一次为绝对截止时间，唤醒后被其他消费者抢占也不会重新计时。生产侧在超限时应暂停读取上游并发送流量控制 credit；下游持续过慢时应关闭流，而不是继续攒内存。`close()` 禁止新写入并允许清空已有项；`cancel()` 清空内容并唤醒等待者。队列元素和异常文本不进入日志。

### 2.3 配额

`QuotaGuard.reserve()` 先执行有 50ms 默认上限的易失预检查，再在 caller 事务中调用 `QuotaRepository.reserve()`。预检查 timeout 必须是有限正数；事务成功提交前不能向调用方报告已获得配额。执行结束后必须显式选择：

| 结果 | 数据库动作 | 最终 charge |
|---|---|---|
| 已完成 | `settle(SUCCEEDED)` | 是 |
| 确定失败 | `settle(FAILED)` | 是 |
| 明确取消 | `settle(CANCELLED)` | 是；已发生的准入用量仍要结算 |
| 可能已向上游发送但无法确认 | `settle(OUTCOME_UNKNOWN)` | 是，禁止盲重试 |
| 确定未发送/未产生副作用 | `release()` | 否 |

`request_id` 是持久幂等键。并发重复请求在 reservation 仍为 active 时返回同一租约；一旦 reservation 已提交、释放或进入 `outcome_unknown`，同一 ID 不得再次准入，调用方必须读取终态或使用新的 request ID，不能把释放后的旧 ID 或未知结果当作免费/可盲重试许可。同一 request ID 的 units、domain 或 window 变更必须失败；重复读取不能重复扣费。`window_seconds`、limit 和 lease 由受控配置产生，不允许请求正文改变。策略在窗口中途变化时，数据库显式拒绝并等待下一个窗口，避免同一窗口被部分调用按不同上限执行。

## 3. 建议初始阈值

下表是便于配置评审的首轮值，不是生产容量结论。每个部署必须按真实 provider 延迟、实例数、数据库锁等待和上游配额重算。

| 对象 | 首轮建议 | 失败语义 |
|---|---:|---|
| 单分区并发 | 8 | 满后进入有界等待 |
| 单分区等待者 | 32 | 满后立即 `queue_full` / HTTP 429 |
| 舱壁等待 | 1.5s | `wait_timeout` |
| 请求总 deadline | 调用方给定，服务端只可缩短 | `deadline_exceeded` |
| SSE/stream buffer | 64 items | `queue_full` 或断开慢消费者 |
| stream waiters | 8 | `waiters_full` |
| Redis 预检查 | 50ms | 超时回退 PostgreSQL |
| 配额 reservation lease | 30s，且短于调用 deadline 上限 | 到期按 `outcome_unknown` 计费 |

不要把 `max_waiters` 设为“足够大”。等待集合扩大只会把内存、尾延迟和取消风暴转移到进程内；容量不足应化为明确 429/503，并保留小 caller 的独立路径。

## 4. 数据库事实与恢复

迁移位于 `migrations/kernel/quota/0001_runtime_protection.expand.sql`，建立独立 `kernel_quota` schema：

- `quota_windows` 固化窗口起点、窗口长度和 policy limit；
- `quota_reservations` 保存幂等 request、reserved/committed/released/outcome_unknown 状态和 lease；
- `quota_charges` 是追加型最终 charge，应用身份不能直接修改或删除。

quota units、limit 与数据库函数参数统一使用 PostgreSQL `bigint`，不由 Python 侧接受后再由 int4 驱动转换拒绝。

同一分区的 reserve 先取得分区 advisory lock，再以窗口行 `SELECT FOR UPDATE` 串行化配额判定；任何候选时间段与既有不同 `window_seconds` 序列重叠时都必须拒绝，不能用新粒度创建一份从零开始的并行额度。可用量等于已提交 charge 加尚未到期的 active reservation。replay 读取现存 request 时也锁行，必须等待并发 settle/release 提交后再决定是否拒绝终态 replay。reservation 时间戳在所有可能阻塞的锁等待结束后重新取得，避免新租约一创建就过期。`reserve_quota` 在同一事务内恢复本 caller 的到期 reservation，把状态与 charge 原子转成 `outcome_unknown`。新 worker、进程重启或旧 owner 消失后看到的都是同一数据库事实。

运行角色要求：

- `kernel_quota_migrator` 拥有 schema、表、函数和 migration history；
- `kernel_quota_app` 仅通过 schema `USAGE` 与三个配额函数的 `EXECUTE` 访问，不能直写表；
- 应用事务在调用函数前设置 `app.tenant_id` 与 `app.caller_id`；函数还会验证参数与 transaction-local setting 完全一致；
- 所有表启用并强制 RLS，运行时角色 `NOINHERIT NOSUPERUSER NOBYPASSRLS`。

基础设施创建 schema/角色的步骤尚未纳入本 PR；生产 DSN、连接池和账号编排属于 UNCOVERED。部署时必须让应用连接使用专用 `kernel_quota_app`，不能用 migrator 或 admin 身份承载资源调用。

## 5. 失败语义

| 内部结果 | 对外建议 | Retry-After |
|---|---|---|
| `queue_full` / `waiters_full` | 429 | 使用分区建议等待值，服务端可缩短 |
| `quota_exceeded` | 429 | 当前窗口剩余时间或受控上限 |
| `wait_timeout` / `deadline_exceeded` | 429 或 504，按入口契约固定 | 可不返回 |
| PostgreSQL 不可用或权限/RLS 不符 | 503，fail-closed | 可选短值 |
| 已发送外部调用但结果不明 | 任务 `outcome_unknown`，禁用盲重试 | 不提供成功语义 |
| observation sink 故障/缓冲满 | 资源调用不受影响 | 不适用 |

外部响应只包含受控 error code。数据库异常、异常 message、token、SQL 参数、用户正文和上游反射内容不得复制到 HTTP、metric、log、exception 或 trace。

## 6. 指标与日志

允许的固定 metric 维度仅为：

- `domain`：六域枚举；
- `operation`：read/list/write/invoke/stream/task/health；
- `provider_type`：builtin/l1/l2/database；
- `protocol_version`：rest_v1/events_v1/mcp_2026-07-28；
- `result`：success/failed/cancelled/rejected/outcome_unknown。

tenant、caller、resource、request、URL、用户、文档标题、prompt 和任意正文都不能作为 label。高基数关联使用 trace 或受控摘要，但不得把可逆编码后的敏感值写入可观测系统。

关键指标包括请求/结果、in-flight、queue depth、waiters、rejection、lease loss 和 dropped observation。metric 与 log 使用彼此独立的本地有界缓冲；任一 sink 不可用时，另一类观测仍可继续。缓冲满时下一次观测先尝试排空旧数据，sink 恢复后自动继续；仍无法写入时才增加 dropped 计数，绝不阻塞或失败资源调用。

日志只由受控 event、level、同一组枚举 label、计数和受控 `error_code` 组成。`SafeObservability.safe_error()` 根据异常类别映射错误码，不保留原始异常 message；舱壁/ACL 类拒绝映射为 `rejected`，配额超限映射为可重试的 `rate_limited`，冲突映射为不可重试的 `conflict`，数据库不可用映射为 `dependency_unavailable + outcome_unknown`。

## 7. 发布、回滚与故障处置

发布顺序：

1. 先应用 expand migration，并验证 schema、RLS、函数权限和空表上的一次 reserve/settle/release。
2. 再发布使用 `QuotaGuard`、`PartitionBulkhead` 和 `BoundedStreamQueue` 的应用版本。
3. 观察 rejected、queue age、in-flight、lease loss、outcome_unknown 和数据库锁等待；没有真实容量证据前不得扩大建议阈值。
4. 逐步提高负载，先确认单分区隔离和真实上游 quota，再水平扩容。

应用回滚时先停止新调用并保留 migration 与 charge 数据；不要删除含最终账单的表，也不要把 active reservation 批量释放。未完成外部调用的 reservation 必须按 deadline 恢复为 `outcome_unknown` 后对账。数据库 contract migration 应等所有旧版本退出后再单独发布。

出现 Redis 故障时禁用预检查或让其超时回退 PostgreSQL；出现 PostgreSQL 故障时停止新准入，不能把 Redis 的本地成功当作账单。出现单分区 429 激增时检查该精确分区的上游延迟和配额，不应无条件扩大其他 caller 的共享池。

## 8. 验证与 UNCOVERED

本 PR 包含模型/边界单测、真实 asyncio 并发/FIFO/取消/慢消费者测试、Gherkin 场景、PostgreSQL 多连接并发与恢复集成测试。合并前仍必须由 CI 在精确 HEAD 重新运行 migration 和完整测试；本地 PostgreSQL 证据不能替代 PR CI 的最终结果。

以下范围明确为 UNCOVERED：

- Kubernetes、真实 Redis/NATS 和云基础设施；
- 生产 SLO 与容量压测结论、生产阈值标定；
- 多实例 HA、备份恢复和灾备演练；
- 生产安全审批、人工 QA、值班和告警路由；
- Foundation/SDK 契约、认证与生产挂载；
- M0/M1、L1/L2 插件运行时；
- 真实 provider conformance 与上游配额。
