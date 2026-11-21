# ARS SPI Common v1

`spi.schema.json` 的根契约是 `InvocationEnvelope`；其余公共类型位于 `$defs`，可用本地 `$ref` 独立执行。这里只共享 envelope、descriptor/revision、deadline/cancellation、capability、backpressure、错误、health、audit metadata 与 conformance 证据。六域操作 protobuf、payload、状态机和数据库仍各自版本化，不存在通用 ResourceService、ContextPlugin 或 retrieve/upsert/schema 操作。

`spi_major` 固定为 1；major 不兼容必须拒绝加载。`spi_minor` 是非负 JCS 安全整数，minor 只能增加 optional RPC、field 或 capability，旧宿主不得启用未知能力。runtime 为 `BUILTIN、L1_DECLARATIVE、L2_APKG`，trust level 为 `BUILTIN、REVIEWED_TRUSTED、UNTRUSTED`。UNTRUSTED revision 只能是 L2，不能使用 PLUGIN_MEMORY；PLUGIN 路径不得持有静态长期密钥，brokered credential 必须经 EGRESS_PROXY 和 DPoP/mTLS，HOST_ADAPTER 路径必须返回 NARROW_SCHEMA。健康状态只说明当前可调用性，不改变授权或信任。

InvocationEnvelope 封闭且不包含领域 payload、header、扩展对象或任何 credential/access token/assertion/secret/private key/proof。`credential_lease` 只允许 `lease_ref、step_id、step_nonce`，供 egress proxy 验证；nonce 不代表可换步骤或换请求摘要重放。受信插件的 secret 投递字段也不得进入这个公共 envelope。

错误码固定为 `invalid_config、unauthenticated、permission_denied、capability_unsupported、rate_limited、timeout、unavailable、invalid_response、outcome_unknown`。provider evidence 必须脱敏限长。`outcome_unknown` 必须 `retryable=false` 且禁止 retry_after_ms，不得自动换 provider、revision、lease 或 step 重放。

Backpressure 使用正整数 credit 和有界队列字节数；deadline/cancellation 必须传入上游。AuditEventMetadata 只保存摘要和 revision。Conformance 记录锁版 suite、SPI 版本、provider revision、artifact/report digest 与结果，不能用空实现或自报 passed 代替真实执行。

UNCOVERED：Foundation/SDK、生产认证/挂载、M0/M1、真实外部 provider/基础设施和实际 conformance 执行均不在本地 schema 测试范围内。
