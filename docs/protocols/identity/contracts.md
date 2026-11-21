# ARS 身份公共契约 v1

本目录对应 `contracts/identity/` 的 JSON Schema 2020-12 文件、`golden/digests.json`
以及 `ars.contracts.identity`。它们冻结 ARS 自有身份投影和摘要输入，不是 OAuth、JWT、
Foundation 或 MCP 官方 schema 的重新发布，也不表示相关官方制品已重新核验。

## 共同表示

- 核心对象均 `additionalProperties: false`。字段省略与显式 `null` 是不同输入；数组顺序
  不在 JCS 中重排。
- 时间使用 RFC3339 UTC，格式为 `YYYY-MM-DDTHH:MM:SS[.fraction]Z`。schema 同时执行
  `date-time` 格式和 UTC 形状检查。
- JSON 整数使用 i64 的 JCS 安全子集，最大值为 `9007199254740991`；序号和版本另有
  非零下限。这样可避免不同 JSON 实现发生整数精度漂移。
- SHA-256 digest 和 key fingerprint 统一为 `sha256:` 加 64 位小写 hex。计算 digest 时
  不把这个外部表示前缀当作额外哈希轮次。
- `session.epoch` 是不可信输入不可改写的字符串。它参与稳定身份，而不是验证时点证据。

## Schema 与条件

| 文件 | 公共对象与冻结条件 |
| --- | --- |
| `delegation-entry.schema.json` | 每跳只含 `grant_ref、issuer、subject、audience、scope_digest、expires_at`；验证 key 等短期证据不得混入。 |
| `actor-context.schema.json` | `source` 为 `ARS_DELEGATION_TOKEN、CALLER_ASSERTION、SERVER_SESSION、CALLER_ONLY`。前三种要求 actor issuer/subject；CALLER_ASSERTION 还要求 assertion audience/key/scope 证据及 end_user、agent；SERVER_SESSION 要求 end_user、agent、session；CALLER_ONLY 只允许空的 delegation 和 null 子身份。 |
| `caller-actor-assertion.schema.json` | 冻结签名 claims 的外部 JSON 表示。`aud` 是单个精确 audience，`workspace_scope` 和 `scope` 是非空去重字符串数组；`iat/nbf/exp` 使用 JWT NumericDate 秒。原始 JWS compact serialization 不进入这些 JSON 对象。 |
| `caller-actor-signing-key.schema.json` | CALLER_ASSERTED 至少允许一个 session issuer；SERVER_MANAGED 不允许用该列表替代服务端 session。REVOKED 必须具有正 `revocation_revision`，其他状态必须为零。 |
| `task-owner-identity.schema.json` | 只含稳定 owner 字段，直接包含有序 delegation chain，不接受 assertion key、jti、iat/exp、access-token 或 introspection 字段。CALLER_ONLY 的 actor/subidentity 必须为 null。 |
| `actor-verification-evidence.schema.json` | 冻结最小时点证据：schema version、verified/observed 时间、assertion/access-token 的 jti digest、introspection 时点/指纹、验签库版本、实例和 request ID。原始 jti 和 token 不属于可序列化 evidence。 |

`session_mode` 属于 signing key，不属于 assertion claims，单个 JSON Schema 无法比较两个对象。
`validate_assertion_session(assertion, signing_key, server_session=...)` 因此执行以下跨对象规则：

- CALLER_ASSERTED：assertion 必须声明 session，且 session issuer 在 key 的允许列表内。
- SERVER_MANAGED：必须提供服务端 session 记录；assertion 省略或为 null 时使用该记录，显式
  声明时必须与服务端记录的 issuer、id、epoch 完全相等。
- 未知 mode fail-closed。签名、audience、caller、scope、时效和撤销仍由认证边界另行验证。

创建 task 时还必须有有限的 `actor_context_not_after`；通用非任务 ActorContext 可以为 null。
请求 body/query/header 中的子身份只能作为一致性 hint，不能提升 CALLER_ONLY。

## 摘要算法

四个 API 都计算 `SHA-256(ASCII(domain_separator) || RFC8785_JCS_UTF8(preimage))`，并返回
`sha256:` 加小写 hex。`||` 是无分隔符字节拼接。

| API | domain separator | preimage |
| --- | --- | --- |
| `actor_context_digest` | `actor-context/v1` | ActorContext schema 中的稳定字段。verified/observed 时间、原始 jti、验签库和实例信息即使误传也会被投影排除。 |
| `actor_verification_evidence_digest` | `actor-verification-evidence/v1` | ActorVerificationEvidence 的全部最小时点字段。 |
| `task_owner_identity_digest` | `task-owner-identity/v1` | TaskOwnerIdentity 的稳定字段；session epoch 和 delegation 顺序保留，短期 key/jti/iat/exp 排除。 |
| `effective_authorization_context_digest` | `effective-authorization-context/v1` | `{authorization_context_schema_version: 1, actor_context: 稳定投影, credential_generation_digest, introspection_fingerprint}`。后两项是 API 参数，不接受原始 token/jti。 |

固定 golden 验证对象键换序不改变 actor digest，delegation 换序会改变 digest，省略 session
与 `session:null` 不同。key rotation 改变 actor/evidence，但不应改变 owner；新 credential
generation 改变 effective authorization digest；session epoch 改变 actor 和 owner。

## 显式本地决策

设计未规定的以下细节由 F02 冻结为 `ARS ... v1`，不是外部标准结论：整数 schema version 1、
UTC 时间形状、scope 数组表示、`allowed_agent_ids/scopes` 拆成两个字段、key 状态
`ACTIVE/RETIRING/REVOKED`、owner 直接嵌入有序 chain、加入 `provider_config_id` 防止
revision 命名冲突、evidence 只保存 jti 的不可逆 digest。

## UNCOVERED

- Foundation/SDK 的真实 ContextEnvelope、conformance、PDP 和生产认证/挂载。
- JWS/JWKS 验签、public key 的具体编码、算法 allowlist 配置、issuer/audience/scope 校验，
  以及 CallerActorSigningKey 的注册、轮换、撤销持久化。
- `TaskAuthorizationRevocationFence.GetCurrent`、MCP 专有 binding/deadline 和 task API。
- credential generation、effective scope 和 introspection fingerprint 的上游生成算法；本契约
  只接收其不可逆外部表示。
- 服务端 session 存储、撤销 fence、缓存、生产日志扫描和跨实例集成。
