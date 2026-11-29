# ARS identity kernel v1 实现协议

本文定义 F06 identity kernel 可独立验收的协议与安全不变量，依据是
`docs/agent-resources-service-design.md` 第 3.3、3.4、5.2 节和
`contracts/identity/` 的 F02 冻结契约。F02 字段集合不变；本文只规定这些字段如何被真实
JWS、身份事实和 primary fence 产生、验证与关联。

本节中的 JWS、JWK、Ed25519 和 RFC8785 名称引用各自标准，不表示本服务实现 OIDC、
Foundation 或某个 MCP 官方的完整 conformance。尤其要区分两类事实：

- 协议事实：某把已登记公钥签署了收到的准确字节，且签名、claims 及关联事实一致。
- 授权语义：该 caller、actor、scope、session、delegation 和 Action 是否被 ARS 当前允许。

签名成功不能证明身份事实的最终真实性，不能替代 Foundation、ACL、策略、撤销和任务 owner
检查；任何一层失败都 fail-closed。

## 依赖与密码学边界

- 直接依赖固定为 `joserfc==1.8.0`，锁定解析的 `cryptography==50.0.2`；Ed25519 验签必须
  由该库及其 `cryptography` 后端真实执行。不得手写 JWS、Ed25519、SHA、base64url、算法选择
  或其他密码学原语。
- 算法 allowlist 输入固定为 `("EdDSA",)`。`alg` 缺失、`none`、HMAC、其他非对称算法和
  未知算法均拒绝；不能以 JOSE 库默认推荐集合代替本次 allowlist。
- joserfc 1.8.0 会对通用 `EdDSA` 发出 RFC 9864 弃用提示。v1 按已冻结语义保留该标识，测试不
  静默压制警告；迁移到后续 Ed25519 算法标识需要单独更新 F02、golden 和协议，不进入本 PR。
- 注册密钥的 `alg` 必须为 `EdDSA`，JWK 必须为 Ed25519。私钥只在 caller 控制面，禁止进入
  ARS 请求、持久化、异常、日志、trace、审计或测试证据。

## CallerActorAssertion 线路格式

输入是 JWS Compact Serialization 的三个非空段：`protected.payload.signature`。payload 是 UTF-8
JSON 对象，但仅在签名验证成功后按 F02 `caller-actor-assertion.schema.json` 解析；允许以下
精确 protected header：

```json
{"alg":"EdDSA","kid":"key-1","typ":"JWT"}
```

`kid` 非空，`typ` 精确为 `JWT`。header 出现其他成员，包括 `jku`、`x5u`、`x5c`、`jwk`、
`jwkSet`、`crit`、`b64=false`、嵌入 key material 或证书链，均整体拒绝。不得读取远端 key URL、
证书、请求体 JWK 或 issuer 自报 JWKS。JWE、JSON/flattened/general JWS、detached payload、
未受保护 header 和超过三段表示也不属于 v1。

JSON 解析必须得到单一对象，拒绝重复成员、非对象根、尾随数据和实现无法无损表示的数值。
数字先按十进制 `Decimal` 原文解释，不先转换为二进制浮点。只有有限、非负、可直接无损转换为
JCS 安全整数 `0..9007199254740991` 的整数或 Decimal 才可接受；例如 `1`、`1.0`、`1e3=1000`
和 `0.0=0` 可接受。非有限字面量、超出安全整数范围、非整数、下溢到不可表示整数或发生精度
截断的数值必须拒绝，例如 `1e9999`、`1e-9999` 和 `1.0000000000000000001`。这些失败必须在
key lookup 前统一为 `claims_invalid`，不得等待签名后 claims parser 或摘要处理，也不得依赖
binary64 的自动舍入、下溢或截断结果。
`iss` 和 header `kid` 可以充当注册 key 的查找坐标，但验签前出现的所有 claims 都只是不可信
选择输入，不能用于 caller、tenant、workspace、scope、session、delegation 或审计结论。

在 signing-key lookup 前，验证器先对 payload 做一次有界、duplicate-aware 的结构校验，以拒绝
非法 UTF-8、尾随内容、深嵌套、非对象根、非有限、溢出、下溢或不可无损表示数字和其他解析错误，然后丢弃未认证对象，只保留唯一字符串
`iss` 作为查询坐标。验签成功后必须再次按同一严格规则解码完整 claims，再进入 schema、
Unicode 和授权处理。解析异常统一映射为固定的 `claims_invalid`，不得保留
`JSONDecodeError.doc`、原始 payload、jti、JOSE 原文或其它异常 cause/context。

## 注册公钥与指纹

F02 `CallerActorSigningKey.public_key` 仍是一个字符串字段，不新增字段。F06 将该字符串定义为
public JWK 的 UTF-8 JSON 对象文本，且对象精确包含：

```json
{"crv":"Ed25519","kty":"OKP","x":"<32-byte-public-key-as-unpadded-base64url>"}
```

不得包含私钥 `d`、证书链、`jku/x5u`、与登记列重复的 `kid/alg` 或其他成员。读取时严格解析，
验证 `kty/crv`、`x` 的无填充 base64url 和 32 字节长度，再交给 `joserfc.jwk.import_key`。
JWK 文本本身也受深度、数字和 UTF-8 边界约束；例如 20000 层嵌套或 malformed JWK 必须在
public-key import 前失败。header、payload 或 JWK 的 malformed 文档不得通过异常 message、
`args`、`__cause__` 或 `__context__` 反射原文、sentinel 或解析器 document。

`assertion_key_fingerprint` 使用 RFC 7638 thumbprint：对上述三成员 JWK 按 RFC 7638 规范形式
计算 SHA-256。thumbprint 本身是标准规定的 base64url digest；持久化和摘要输入采用 F02 的
外部表示 `sha256:<64 位小写 hex>`，即把同一 SHA-256 digest 字节编码为 hex，不再次哈希。

## 验证顺序

验证器必须按以下顺序执行。拒绝原因在内部可分类，对外不得按下面步骤泄露字段差异。

1. 从已认证 caller 凭证派生唯一 `tenant_id、caller_id、authenticated_client_id` 和 caller
   scope。凭证缺失、无效、撤销，或 URI/请求 hint 试图改写该绑定，认证边界统一失败。
2. 对原始 assertion 做有界、严格 compact 结构检查和解码；protected header 只允许前述精确
   成员和值；payload 必须先通过有界结构预验证，深嵌套和所有解析错误在 key lookup 前拒绝。
   不得先读取远端 JWKS、请求内公钥或使用未验签 claims 做授权。
3. 以 authenticated `(tenant_id, caller_id)` 加上未经验证的 `(iss, kid)` 只定位候选 key；
   候选必须唯一、同 caller、`alg=EdDSA`、公钥形状有效。把 claim 查找值视为不可信 selector，
   不得使用其中的 workspace、scope、session 或 delegation 做任何 allow 判断。
4. 用 `joserfc` 的 compact JWS 路径和显式 `EdDSA` allowlist 对原始三段的准确字节验签；任一
   签名失败均为断言认证失败。完整 claims 的 schema 和授权语义在签名成功后才处理。
5. 按 F02 assertion schema 做封闭校验，再精确比较签名后 `iss` 与 key 记录 issuer，并校验 key
   的 tenant/caller、状态、`not_before/not_after`、当前 client 和 audience 允许集合。
6. 校验 `aud` 是当前 ARS endpoint 的唯一精确 audience，且 `caller_id、tenant_id` 与已认证
   caller 完全一致；不接受数组 audience、wildcard、前缀、alias 或“由 endpoint 自行猜出”。
7. 校验 NumericDate。令可信服务端时间为 `t`、配置且受限的时钟偏移为 `skew`，要求
   `nbf <= t + skew`、`iat <= t + skew`、`exp > t - skew`，且 `iat <= nbf < exp`。
   `exp` 必须是有限值；超出 JCS 安全整数、布尔伪装整数或不满足 F02 时间形状均拒绝。
   RFC3339 文本必须使用大写 `T/Z`、完整秒字段，并可选小数秒；小写 `t`、空格分隔、省略秒
   或时区偏移均拒绝。
8. 校验请求 workspace 属于 `workspace_scope`，且 `workspace_scope` 是 authenticated caller
   可访问 workspace 的子集。caller 的 URI/body/query/header 只能作一致性 hint。
9. 校验 `scope` 是 authenticated caller 当前有效 scope 的子集。assertion 存在 `agent` 时还
   必须满足 `assertion.scope ⊆ authenticated_caller.scope ∩ key.allowed_agent_scopes`，
   `agent.id` 必须命中 `key.allowed_agent_ids`，且 `agent.issuer == assertion.iss == key.issuer`。
   F02 没有独立的 agent issuer allowlist，不能从请求自报一个新 issuer。assertion scope 还必须是 issuer scope 和每一跳
   delegation grant scope 的子集。scope 比较使用集合包含语义；F02 的外部数组及
   `assertion_scope_digest` 必须按冻结表示生成，同一标准 token 不能因实例本地重排产生第二个
   上下文。
10. end-user issuer 必须命中 `allowed_end_user_issuers`。session 按
    `validate_assertion_session` 验证：`CALLER_ASSERTED` 必须由 assertion 提供 session 且 issuer
    被允许；`SERVER_MANAGED` 必须有服务端 session 记录，assertion 省略 session 时使用记录，
    显式提供时必须与记录的 issuer/id/epoch 完全相等。未知 mode fail-closed。
11. 按数组顺序逐跳验证 delegation；外层 assertion JWS 是完整链的唯一签名 wire，不引入每跳
    JWS、key header 或私有 proof。首跳 issuer 必须等于 assertion `iss`，后一跳 issuer 必须等于
    前一跳 subject，各跳 audience 必须等于 assertion `aud`，最终 subject 必须等于 assertion
    `sub`，同一 `grant_ref` 不得重复。每跳只使用 F02 的六个字段；primary 必须存在与当前
    caller 绑定的唯一 grant，且 issuer、subject、audience、`scope_digest` 和 `expires_at` 均
    相等，该 grant 及其当前验证 key/revision 仍允许使用。不得改变顺序、补跳、合并跳或忽略
    未知跳。
12. 仅在以上检查成功后，把 assertion 字段投影为 F02 `ActorContext`，计算稳定摘要与时点证据，
    再执行 hint 一致性检查。所有身份 ID、issuer/audience、scope、session、delegation 和 jti
    必须可严格 UTF-8 编码且为 NFC，孤立 surrogate 和非规范文本在摘要前统一认证拒绝。该上下文
    是唯一可信结果；不能从请求 hint 另行拼装上下文。验签器在返回前实际完成 actor、evidence
    和 effective-authorization digest 计算，任何摘要异常不得逃逸为普通 `ValueError`。

F06 的 `assertion_scope_digest` 是 F02 外部字段，不改变 schema：它使用现有 RFC8785
canonicalization，对去重升序 scope 数组计算
`sha256:<hex(SHA-256(ASCII("effective-scope-set/v1") || JCS_UTF8(sorted_scopes)))>`。
primary 的 issuer/delegation scope digest 也必须采用同一冻结集合表示；比较集合授权时使用
子集关系，不能把排序结果当作用户可改变的授权顺序。
kernel 从 primary 的授权 scope 重算 scope digest，并同时比对 primary 存储值和 assertion
跳的 `scope_digest`；任一不等都 fail-closed。

Task 入口在第 1 至第 11 步完成、得到所需精确事实坐标后，必须在查询 task 前执行 primary
fence 再检。非 Task 资源可使用设计允许且未超过 60 秒的已验证 issuer/key/session 撤销视图；
视图缺失、过期或存在缺口时同样 fail-closed。Task 路径不得使用这类陈旧正向结论。

## session、key 与 delegation 状态

| 事实 | v1 状态与轮换规则 |
| --- | --- |
| `CallerActorSigningKey` | F02 的 `ACTIVE/RETIRING/REVOKED`。`ACTIVE` 与在有效期内的 `RETIRING` 可验签；`REVOKED` 立即且永久拒绝，`revocation_revision` 为正。新 key 必须是新行，不能原地替换公钥或复活旧 key。 |
| session | 内部事实使用 `ACTIVE/RETIRING/REVOKED`、追加写 revision 和显式有效期；只有当前、未撤销且未过期的事实可参与 allow。session id/epoch 变化形成新 owner；显式撤销是终态。同一 session 的目标 epoch 一旦出现在 `SESSION_ROTATED` 历史中便永久不可复用，不能通过 E1→E2→E1 复活旧 owner。 |
| delegation grant/key | grant 本身和其当前验证 key 分版本记录并使用 `ACTIVE/RETIRING/REVOKED`；撤销为终态，不能恢复同一 revision。稳定 grant 的正常 key 轮换保留 grant_ref 和授权字段，故不改变 task owner；撤销当前验证 key 使其不得继续证明该 grant。 |
| caller/client 与 issuer scope | 使用 `ACTIVE/REVOKED`、追加写 revision 和显式有效期；最小权限事实按 caller/actor issuer/scope 版本化。扩大范围是新的显式授权，不能由 token、key 或请求 hint 自报提升。 |

状态更新使用 compare-and-set，失败不得声称成功。合法 rotation/授权刷新产生或激活新事实；
revocation 只做单向终态迁移。任何会撤销 task 访问的 caller/client、key、issuer scope、
session 或 delegation 变更都递增 caller 的 `fence_epoch`。正常 token 刷新、同 issuer/subject/scope
的合法 key rotation、同 grant 的 key rotation 和无关 scope 更新不得被伪造成撤销，也不得因
重新签发凭证而改变稳定 owner。

## identity mutation 幂等

每个身份事实注册、rotation、retirement 和 revocation 命令都携带 caller 作用域内的
`operation_id`。主事实写事务必须先锁 caller primary fence，再按 `operation_id` 检查历史 audit；
这样多 worker 对同一操作的并发提交也只有一个可观察写者。

`identity_security_audit.change_digest` 使用
`sha256("identity-change/v1" || canonical_json(change))`。`change` 必须覆盖实际生效的完整输入：
tenant/caller、event 与 subject 坐标、scope 及 scope digest、client、session id/epoch、signing
key/public material/fingerprint、allowlist/session mode、validity、delegation grant/key/expiry、
revocation reason 和 evidence digest。

- 相同 `operation_id` 与完全相同 change 的重放返回原 revision，不写事实、revocation、fence 或 audit。
  revocation 重放必须返回该 operation 原始 audit 行的 `fence_epoch`，不能返回调用时已经增长的当前
  fence epoch。
- 相同 `operation_id` 的任一语义变化返回 `T1002 identity operation conflict`，数据库与 audit
  保持调用前状态。
- `operation_id` 只提供幂等协调，不是重放窗口之外的授权凭证，也不替代 subject revision 或 owner 校验。

## hint 与 CALLER_ONLY

body、query 和 header 中的 end-user、agent、session、delegation 或 actor 字段只是 hint：

- 字段省略：使用已验证 ActorContext 中的值。
- 字段显式为 `null`：要求对应 ActorContext 值也为 `null`；非空 actor 与显式 null 不相等。
- 字段有值：对象逐字段、delegation 逐项且按顺序与已验证值完全相等。
- 任一不匹配都在授权上下文进入 owner、缓存键、持久化 binding 或“verified”审计前拒绝。

没有可信 actor 证据时上下文只能是 `CALLER_ONLY`，其 actor、end-user、agent、session、
assertion 证据和 delegation 为空，请求 hint 不能提升它。携带格式错误、签名失败、撤销或越权
证据的 assertion 不能静默降级为 caller-only，而是认证失败；合法“未携带 assertion”才进入
`CALLER_ONLY`。`CALLER_ONLY` 不可创建或读取绑定子身份的 task。

## ActorContext、证据、owner 和时间

`CALLER_ASSERTION` 只能在本文验证成功后产生；`ARS_DELEGATION_TOKEN` 只能来自经认证的 ARS
用户委托票据；`SERVER_SESSION` 只能来自服务端会话记录；三者不能由彼此内部的 claim 选择或
相互降级。`CALLER_ONLY` 是合法的无子身份上下文，不是无效 assertion 的错误恢复路径。

- `ActorContext` 只含 F02 稳定字段。key id/fingerprint 和 assertion scope digest 属于 actor
  digest；`verified_at`、`observed_at`、原始 jti、验签库版本、instance/request ID 不属于。
- `ActorVerificationEvidence` 保存服务端 intake 的 `observed_at` 和全部规定检查成功后的
  `verified_at`，二者使用 UTC RFC3339 且不得早于本节所校验的签名结果。assertion/access-token
  jti 分别只保存在 `assertion_jti_digest/access_token_jti_digest`，值是不可逆 `sha256:`
  digest；原始 jti 不进入长期对象。
- 状态、issuer、client、end-user、agent、session epoch 或 delegation 变化会改变 actor digest。
  同一 assertion 在不同实例、不同 request ID 或验证时间应得到相同 actor digest；证据 digest
  可以不同。
- `task_owner_identity_digest` 使用 F02 API：保留 caller/workspace/domain、稳定 actor、session
  epoch、有序 delegation、有效 scope 和固定 provider revision；排除 assertion key/jti/iat/exp、
  delegation 验证 key、access-token jti 与验证时间。assertion key 合法 rotation 改变 actor/
  evidence，owner 不变；同一 grant 的 delegation 验证 key rotation 保留稳定 chain 字段与
  owner，只改变 primary 验证证据/revision 和审计。session epoch 或稳定 delegation 改变则
  owner 改变。
- Task 重检不能把“当前 `actor_context_digest` 必须等于创建时 actor digest”作为 allow 条件；
  该规则会误拒合法 assertion key rotation。必须逐项比较稳定身份、session epoch、有序
  delegation、有效 scope、provider revision 和 owner digest，再用当前授权事实与 fence 放行。
- `authz_context_hash` 可包含由当前 token jti 派生的不可逆 credential generation，用于请求级
  admission 和缓存隔离，但不是长期 owner。token 刷新可以改变它；jti 的存在不等于本 kernel
  已提供一次性消费或 replay 防护，那属于上游认证边界。
- `actor_context_not_after` 只取 assertion `exp`、session 绝对到期和每一跳 delegation
  `expires_at` 的保守最小值，不取验证时间。`CALLER_ONLY` 的通用值可为 null；Task 创建必须由
  任务策略给出有限上限，否则拒绝。

## primary fence 快照

`TaskAuthorizationRevocationFence.GetCurrent` 只从 identity primary 读取，禁止只读副本、事件、
Redis、本地 epoch 或旧正向缓存替代。请求携带已认证 caller 及从当前 ActorContext 得到的
精确事实坐标；响应至少含 contract/schema version、tenant/caller、`fence_epoch`、
`last_revocation_id`、`updated_at`、每个涉及事实的 revision/state/revoked_at 及
`snapshot_digest`。原始 primary 查询结果若未携带 digest，adapter 只能对本次单 SQL 结果计算
并注入 digest；已携带的 digest 必须按完整 preimage 精确重算并比较，adapter 不得先丢弃再用
重算值覆写。公共解析入口必须拒绝缺失、格式错误或不匹配的 digest。

后端必须用一条 SQL 语句在一次数据库 statement snapshot 中同时读取 caller fence 行和全部
目标事实，例如先 `VALUES/unnest` 精确坐标再 join/aggregate；不能先读 fence、再另发 SELECT
拼装，也不能跨连接或跨副本组合“最新值”。请求的必需事实缺行时，应在同一结果中显式标记
missing，不能把零行解释为不存在或不影响 allow。

Python 对单 SQL 返回的全部语义字段做严格 schema 校验，再用现有 RFC8785
`canonical_bytes` 计算：

```text
snapshot_digest = sha256: + lowercase_hex(
  SHA-256(ASCII("identity-task-revocation-fence/v1") || RFC8785_JCS_UTF8(snapshot_preimage))
)
```

`snapshot_preimage` 是除 `snapshot_digest` 外的完整安全字段。事实数组采用固定 kind 顺序；
非 delegation 事实由稳定引用排序；delegation 必须按请求 ActorContext 的 grant_ref 顺序由 SQL
`array_position` 返回，禁止按 grant_ref 字典序重排，Python 也不得再次排序。逐跳 correlation
按同一索引比较。当前链之外已撤销的 delegation 进入独立 `revoked_delegations` 闭合证据数组，
按稳定 issuer/grant_ref 顺序返回；该数组只用于证明撤销链连续，不能进入当前授权上下文。
requested `delegations` 中 `ACTIVE/RETIRING` 事实必须与 `revoked_delegations` 键集合不相交；
requested `REVOKED` 事实只允许与同键 evidence 重叠，且两份事实必须完全一致。未知 requested
state 或缺少对应 evidence 均使 fence 不可用。`revoked_delegations` 与该快照中的
`subject_kind=DELEGATION` revocations 必须一一对应，不允许重复、孤儿或额外行。每个键的
`fact_revision`、事实 revision/revocation_revision、`revoked_at` 以及 subject issuer/id 必须
精确相等，任一不一致都在 Task 查询前使 fence 不可用。通过该结构闭合后的 REVOKED requested
delegation仍按已撤销认证失败处理，不得降级为可用性错误。
scope 等集合先按该事实的冻结表示排序，缺失和 null 不合并。caller 必须验证 tenant/caller、contract version、每个必需
事实、revoked 终态及重算后的 digest。响应无法形成可信快照（版本/digest/结构/终止状态不
一致）时是 `task_authorization_unavailable`；快照可信且完整地证明所需事实已撤销时，是当前
身份认证失败。两者都发生在 task 查询前。

`client` 与 `clients[]` 不是两个可独立选择的授权来源。`client` 是当前请求 client 的权威副本，
`clients[]` 中必须恰有一行具有同一 `client_id`，且该行与 `client` 的全部冻结字段完全相等；
重复行、零行或任意字段不一致均使快照不可用。`clients[]` 可以含同 caller 的其他 client，
但任一事实数组或 `client` 中不得出现不同 tenant/caller。解析器必须直接拒绝 foreign row，
不能先过滤再继续使用剩余行。

必需事实按 `ActorContext.source` 条件化：

| source | 必需事实 |
| --- | --- |
| `CALLER_ASSERTION` | authenticated caller/client、当前 assertion key、issuer scope、session、每跳 delegation 及其当前验证 key/revision |
| `ARS_DELEGATION_TOKEN` | caller/client、对应签名 key、session epoch、每跳 delegation 及 key/revision |
| `SERVER_SESSION` | caller/client、对应服务端签名 key、session id/epoch revision、每跳 delegation 及 key/revision |
| `CALLER_ONLY` | authenticated caller/client、当前 caller 级撤销事实和任务需要的 ACL/grant；不要求或伪造 actor key/session/delegation |

存在与该 source 无关的额外事实不改变结论；缺少任一必需事实则失败。fence 是精确事实的同步
读取和失效代际，不是 allow 结论，不能取代 ACL、grant、策略或 owner 比较。
session 和 delegation fact 还必须精确绑定 authenticated `client_id`；同一 caller 的另一 client
不能借用。delegation 的当前验证 key 必须按自身 `not_before/not_after` 处于可用期，grant
`expires_at` 不得晚于该 key 的绝对到期时间。

## 撤销事务与 Task 顺序

一次显式撤销与 fence/audit 必须在 identity primary 同一事务完成：

1. 锁定对应 caller fence 行，读取当前 epoch 和待撤销事实 revision。
2. 以 CAS 将精确事实迁入终态 REVOKED，写入不可变 revocation 记录和本地 audit。
3. 同一事务递增 `fence_epoch`、更新 `last_revocation_id/updated_at` 并追加 outbox；任一步失败
   全部回滚。
4. 只有提交成功后才更新本地缓存或通知；事件丢失不能使旧 allow 复活，远端消费也不能替代
   primary 读取。

撤销链必须可独立由快照证明闭合：`revocation_id` 和 `last_revocation_id` 必须是规范 UUID，
`revocation_id` 唯一，`fence_epoch` 必须从 2 开始连续覆盖到当前 fence，最后一条记录必须是
当前 epoch 且其 ID 等于 `last_revocation_id`。除轮换事件外，每条记录还必须与对应终态事实的
tenant/caller、issuer、ID、revision、revocation revision 和 revoked_at 闭合。session 记录按
嵌套 `session.issuer/session.id` 关联；直接 `SESSION_REVOKED` 与非轮换的 session 终态使用同一
嵌套坐标，不能读取不存在的扁平 session 字段。`SESSION_ROTATED` 必须从独立
`session_id/session_epoch` 列读取旧 generation，并要求 `subject_id == session_id`；不得从任一
字段按 `@` 等分隔符拆解。因此 session id 和 epoch 都可以合法包含 `@`。数据库只对轮换记录使用
`(tenant, caller, subject_kind, subject_issuer, session_id, session_epoch)` 唯一索引，非轮换记录
使用原有 subject 坐标唯一索引。校验时按嵌套 `session.issuer/session.id` 找到当前行，并要求其
revision 已推进到撤销记录的 generation。请求旧 epoch 时直接映射为认证失败；当前新 epoch 仍可
通过首次和独立连接上的第二次 fence。数据库写入必须拒绝目标 epoch 是否已作为同一 session 的
历史 `SESSION_ROTATED` generation；Python 二次防御即使快照已错误复活旧 epoch 行，也必须只依据
历史 revocation 拒绝该 epoch。

受保护 Task 的入口顺序固定为：认证 caller → 验证 assertion 并得到精确事实坐标和 ActorContext
→ 在任何 task 查询前同步读取并校验 primary fence → 校验当前策略、必要 ACL/grant 和稳定 owner
→ 查询 task。fence、策略或事实缺失/过期/不一致时，绝不查询 task。

Task 创建在本地 binding/call 已提交但上游发送前，必须第二次同步读取 primary fence。第二次
读取必须使用独立的数据库连接和事务快照；不能复用第一次 session、事务、结果、事件或缓存。
若无法创建独立读取，必须 fail-closed。它要重新验证同一 ActorContext 所需事实，并发现第一次
读取后已提交的撤销。合法 rotation/授权刷新若仍保持同一稳定 owner 且所有当前事实允许，可以
继续；任何必需事实已撤销、缺失、过期或快照不一致则终止。第二次 fence 超时或不可验证同样
终止，零上游调用，已提交但未使用的 binding/call 只能留下失败审计，不能被后续
get/update/cancel 或终态读取复活。

## 不可区分错误边界

- 认证类：caller 凭证无效、assertion compact/header/signature/schema/绑定无效，或可信 primary
  快照已证明当前 caller/client、key、issuer scope、session 或 delegation 撤销，统一为不泄露
  issuer/key/session/scope 差异的 401。认证失败不得查询 task。
- 可用性类：primary fence 不可达、超时、schema/version/digest/tenant/caller 不一致、事实缺失、
  陈旧策略或撤销缺口，统一 `task_authorization_unavailable`（HTTP 映射为 503）。此时 task 是否
  存在不得被探测，响应和时序不因查询结果变化。
- 资源类：通过认证、fence 和当前授权后，task 不存在、已清理、跨 caller 或 owner 不匹配统一
  404。内部拒绝原因不得出现在响应中。普通非 Task 资源若已安全确认存在但 action 不足，可按统一
  资源策略返回 403；这不可用于 Task 存在性探测。

上述三类是各自内部不可区分，不能把 401、503、404 合成同一状态。所有错误由边界映射为固定
安全码；异常链、数据库错误、JSON 解析错误和 JOSE 库原文不得直接返回调用方。

## 保密与证据

原始 assertion、任何完整 JWT/JWS、access/refresh token、原始 jti、公钥私钥材料中的私钥
部分和 session secret 不得进入响应、异常、日志、trace、durable evidence 或测试快照。允许记录
tenant/caller、稳定 digest、key id/fingerprint、hint match、拒绝类别、fence epoch 和精确 fact
revision/state；需要标识 token 代际时只记录不可逆 digest。

审计写入必须在撤销事务内，或作为同一本事务的本地持久 outbox；远端投影可以延迟。日志扫描
tests 使用带唯一哨兵值的 assertion/JWT/jti/private key 输入，并同时扫描持久化表、异常文本、
结构化日志和 trace 属性。证据证明“未发现明文”只覆盖指定扫描面，不能替代生产日志平台验收。

## 并发、一致性与验收断言

本协议要求以下测试在真实 PostgreSQL/RLS 与至少两个独立 worker/实例上验证：

- 同 caller 的两 actor issuer/key 不能互相冒充；伪造 client、tenant、workspace、end-user、
  agent、session epoch、scope、delegation、issuer、audience、key 和 hint 全部在 task 查询前拒绝。
- `jku/x5u/x5c/jwk`、未知/撤销 key、非 Ed25519、错误算法和 header 额外成员均不触发网络加载，
  并与不存在 key 的外部结果不可区分。
- 合法 key/grant rotation 保持 task owner，actor/evidence 可按约定变化；session epoch、稳定
  delegation 或有效 scope 改变使 owner 改变。两个实例对同一输入得到相同 actor digest。
- 一个实例保留旧正向缓存、另一个实例已见撤销，甚至在事件永不投递时，primary 已提交撤销后
  两个实例的新 Task 操作都零成功、零上游副作用。
- 并发撤销与 fence/audit 没有部分提交；第一次 fence 后插入撤销时第二次 fence 必须阻断发送；
  fence 缺行、陈旧、超时、版本/digest 不一致都在 task 查询前失败。
- RLS 在应用身份下阻止跨 tenant/caller 读取；事务隔离测试证明快照来自单一 SQL statement；
  digest 在不同进程、不同实例和对象键换序下稳定，事实数组/chain 顺序按本协议生效。

## UNCOVERED

- Foundation/Foundation SDK 的 ContextEnvelope、Manifest、PDP/PEP、OIDC/OAuth 客户端认证、
  策略签名与生产身份投影。
- 生产 OIDC、KMS/HSM、JWKS 获取与轮换、密钥挂载和 caller 私钥保管；F06 只消费已登记公钥。
- M0/M1 里程碑、部署拓扑、生产配置、指标/告警、备份恢复与发布流程。
- MCP facade、真实 MCP provider、`McpTaskAuthorizationBinding`、deadline/TTL、上游 `tools/call`
  和 MCP 域的 ACL/grant 实现；本协议只定义它们的 identity 前置。
- 跨主机 HA、负载均衡、真实多区域一致性、网络故障矩阵和生产容量。
- 生产渗透测试、合规结论和人工 QA；自动化证据不能替代这些验收。
