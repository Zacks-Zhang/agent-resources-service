# 安全政策

## 支持版本

项目尚未发布正式版本，安全修复支持范围将在首次正式发布时明确。

## 私密报告

当前尚未确认可用的私密漏洞报告渠道，也未确认 GitHub Private vulnerability reporting 已启用。请勿通过公开 Issue、Pull Request 或其他公开渠道披露漏洞细节。

- [ ] 项目上线或接受外部安全报告前，仓库管理员必须启用真实的私密报告渠道（优先 GitHub Private vulnerability reporting），并更新本节。

渠道开通后，报告应尽量包含受影响版本或提交、复现方式、潜在影响和已知缓解措施，并移除无关的密钥与个人信息。

## 处理流程

维护者收到私密报告后，应确认并评估问题，协调修复、发布和必要披露。具体响应与修复时间根据实际情况协调，本文不承诺固定时限。

## L1 executor 安全边界

L1 只加载管理员审核的声明式 YAML，并在 F10 可杀死 renderer 中解析、编译和渲染。宿主负责 endpoint allowlist、DNS 全地址检查、危险 IP 拒绝、固定 IP 连接、原 hostname Host/SNI、逐跳 redirect 重验、secret 位置约束、有界响应读取和非阻塞脱敏审计。模板不能创建 socket、读取文件、执行插件代码或覆盖 endpoint。

明文 HTTP 默认不能承载 secret。若 operation 声明 header 或 body secret 且 endpoint scheme 为 `http`，validator 与 executor 会在解析 secret 和发送请求前 fail-closed 为 `invalid_config`。只有管理员在 `EndpointDefinition` 中显式设置 `allow_plaintext_secrets=true` 才允许，且只应使用在已受控的明文网络；`https` 无需该开关。该开关按 endpoint origin 生效，不降低 DNS/IP、redirect、origin 或 secret 位置检查；同一 origin 登记多个 endpoint 时，管理员必须把该 origin 的所有明文路径视为已接受 secret 风险，否则应拆分 origin。

审计 emit 在后台有界执行，最多保留 32 个待处理任务，每个任务最多 0.1 秒；满载时丢弃新 audit，sink 慢、异常或超时不阻塞主结果。当前不提供 dropped 计数器，不能把审计无丢失作为保证；需要可靠审计事实的部署应使用外部持久审计通道并监测审计队列。

安全报告应包含受影响 revision/操作、endpoint allowlist 与 redirect 形态、DNS 答案、secret 注入位置、响应 size/encoding，以及是否已发生上游副作用。请勿提交真实 credential、完整 secret-bearing request 或未脱敏上游响应。F11 的 `SecretProvider` 与 `InMemoryAtomicHeadRegistry` 是可替换端口和测试适配；真实 KMS/Vault、sender-constrained broker、生产 CAS 存储和第三方上游合同必须按 F09/P03/部署验收。

## MCP 管理 API 的 CallerScope 令牌信任边界

MCP 能力视图管理/诊断 API 使用 `X-ARS-Caller-Scope` 对称令牌认证调用方作用域：`v1.<b64url(payload)>.<b64url(HMAC-SHA256)>`，payload 含 `tenant_id`、`caller_id`、`scopes` 与 `exp`。验证密钥只来自环境变量 `ARS_CALLER_SCOPE_HMAC_KEY`（至少 32 字节）；缺失或过短时服务返回 503 `caller_scope_unavailable` 并 fail closed，不存在默认密钥。

持有该对称密钥的任何进程都可以签发任意 tenant/caller/scope（包括 `mcp:platform-admin`），因此密钥等同于调用方身份与全局签名 key 撤销权限的根凭证。密钥泄露意味着攻击者可冒充任意 caller、读取其 RLS 可见数据并撤销全局 capability-view 签名 key。令牌没有 `iss`/`aud`/`jti`/`iat`/`nbf`，也不能在 `exp` 前撤销。

该令牌只做 caller 级认证与 RLS 作用域设置，不替代请求级 ACL/ABAC、actor 授权或 Foundation 身份；`mcp:platform-admin` 仅用于全局签名 key 的撤销与事件重放，租户管理员不能撤销全局 key。生产签发、轮换、撤销与密钥管理（KMS/HSM、每环境独立密钥、轮换与泄露处置）属于 Foundation/G02，当前为 UNCOVERED；在接入生产身份前不得把该密钥交给外部客户端或跨服务共享。

## Memory API 的信任边界

记忆域 API（`/api/v1/callers/{caller_id}/memory-*` 与 `/memory/*`）复用与 MCP 控制面相同的 `X-ARS-Caller-Scope` 令牌、验签密钥 `ARS_CALLER_SCOPE_HMAC_KEY` 与 CallerScope/RLS 作用域设置，因此上一节的密钥保管与令牌局限同样适用：持有该密钥即可签发带 `memory:admin` 的令牌，`memory:admin` 的读取范围以密钥保管为前提。可选的 `X-ARS-Actor-Assertion` 经 identity 内核验签后提供 user/agent/session 维度；没有 assertion 的请求按 `CALLER_ONLY` 处理，只能读写 caller 级条目。

`memory:caller` 可以读写自己 actor 可见范围内的 item、检索与读取任务元数据。`memory:admin` 是 caller 级管理能力：可以读取该 caller 内全部 item 的 revision 历史（含 competing 与已遗忘条目的历史）、创建 forget/export 任务并下载导出产物、接受或拒绝 competing revision；这些数据不受 actor 维度的可见性限制。导出产物包含空间内全部未遗忘条目的正文与全部 revision。

记忆正文、导出产物与幂等响应副本都按敏感数据处理：它们不进入事件、日志与错误正文，forget 在同一事务删除该空间的幂等响应副本；revision 历史与导出产物只在 `memory:admin` 下可读。默认不提供 payload tracing。

记忆域的生产入口尚未接线：服务容器没有装配记忆服务时，所有记忆端点返回 503 `space_unavailable`（fail closed），不会退化为无认证或无 RLS 的访问。生产认证挂载、持久 worker 与部署拓扑属于 UNCOVERED。

## 模型域的密钥引用与不泄露边界

模型域端点（`/api/v1/callers/{caller_id}` 下的 `/models`、`/models/{alias}/capabilities`、`/models/{alias}/route-revisions`、`/model-endpoints`、`/model-chat-completions`、`/model-embeddings`、`/model-rerank`，以及 `/openai/v1/*`）复用同一 `X-ARS-Caller-Scope` 令牌与 `ARS_CALLER_SCOPE_HMAC_KEY`：`model:caller` 可列出 alias、读取能力并发起调用，`model:admin` 另可注册模型与端点、发布 route revision；持有该密钥即可签发带 `model:admin` 的令牌，因此前述密钥保管与令牌局限同样适用。OpenAI 兼容路径另接受 `Authorization: Bearer <同一 caller scope 令牌>`，路径与请求体都不能切换 caller；Bearer 只是把同一对称令牌放进标准头，不提供更强的身份保证。

端点密钥只以引用登记：`secret_ref` 必须匹配 `env:VAR_NAME`，`base_url` 只允许 https 且不含 userinfo、query 或 fragment。默认解析器在调用时从进程环境变量读取密钥，变量缺失或为空即 fail closed 为 503 `invalid_config`；密钥值只进入发往该端点 origin 的 `Authorization` 头，经 F11 L1 egress 规则（endpoint allowlist、DNS/IP 固定、redirect 重验、`allow_plaintext_secrets=false`、有界响应）发送，不跟随重定向、不隐式重试。`EndpointView`、调用响应、错误正文、日志与 outbox 事件都不包含 `base_url`、`secret_ref` 或密钥值；上游响应回显密钥材料时按 `invalid_upstream_response` 拒绝，响应中不携带该内容。限流使用的 provider account 维度是 `secret_ref` 的 SHA-256 前 16 位，不是密钥值。

幂等响应副本按敏感数据处理：同步调用的原响应字节（含 chat 正文或向量）与白名单头以 `response_body` 保存在 `model.model_idempotency`，受 CallerScope/RLS 隔离，默认保留 24 小时，过期后只在该键再次被访问时删除；调用记录 `model.model_invocations` 与事件只保存请求 hash、路由、用量、时延与 finish reason，不保存请求或响应正文，默认也没有 payload tracing。

真实 KMS/Vault、密钥轮换、生产 secret 分发与多实例共享的限流/熔断状态属于 UNCOVERED；部署方不得把真实 provider 凭据写入仓库、请求体或日志。协议细节见 [docs/protocols/model/model-api-v1.md](docs/protocols/model/model-api-v1.md)。
