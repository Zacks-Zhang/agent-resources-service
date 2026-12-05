# ARS Model API v1

本文说明 D07 切片交付的 `ARS Model API v1`：caller 内自管的模型注册表、alias 与 route revision，原生同步调用 `/model-chat-completions`、`/model-embeddings`、`/model-rerank`，以及幂等重放、熔断限流与同事务 outbox。权威设计见 [agent-resources-service-design.md](../../agent-resources-service-design.md) 第 3.4、4.1、4.3、5.6、7.3 节；机器可读接口见 [contracts/openapi/model.yaml](../../../contracts/openapi/model.yaml)，Problem Details 与幂等公共规则见 [REST 公共契约 v1](../rest/v1.md)。OpenAI-compatible profile v1 复用同一 application contract，其字段矩阵与错误 envelope 见 [docs/compatibility/openai/profile-v1.md](../../compatibility/openai/profile-v1.md)。本文只描述实现边界，实际是否通过以当次测试与 CI 证据为准；设计文档与本文不一致处以代码事实为准，差异集中记录在第 1.1 节。

## 1. 结论与边界

- 模型、端点、alias、route revision、调用记录、幂等记录与事件全部以 `(tenant_id, caller_id)` 的 CallerScope 为边界，七张表都启用 `ENABLE` 与 `FORCE ROW LEVEL SECURITY`；每个事务以 `set_config` 设置 `app.tenant_id` 与 `app.caller_id`。
- 同步调用分两个事务：tx1 写幂等占位、`prepared` 调用记录与 `model.invocation_started` 事件；路由解析、admission 与 provider 调用在事务外执行；tx2 写终态、渲染后的原响应与终态事件。tx2 任何失败整体回滚并返回 503 `model_unavailable`，不留下完成态幂等记录或终态事件。
- alias 解析固定到 `current_revision`；候选按模型能力过滤；只有 provider 确认请求未发送、route policy 允许且仍有候选时才切换到下一候选；`direct-model` 没有隐式重试，端到端最多尝试次数等于候选数。
- 响应返回实际模型、route revision、provider request ID、usage（`known` 或 `unknown`）与 finish reason；`base_url`、`secret_ref`、密钥值、请求与响应正文不进入响应、错误、日志与事件。usage 未知时显式 `status=unknown`，绝不写成 0。
- 只交付 sync：`execution_mode=async` 返回 422 `execution_mode_unsupported`，不写任何记录、不调用上游；`/model-responses`、`/model-batches` 不注册路由，由框架自然 404。
- 生产装配尚未接线：`ars.main.create_app` 只挂载 `ars.api.router`，没有设置 `app.state.model_services`，因此所有模型端点当前返回 503 `model_unavailable`（fail closed），不会退化为无认证或无 RLS 的访问。装配方式见第 9 节。

### 1.1 代码事实与设计文档的差异

| 主题 | 设计文档 | 当前代码事实 |
| --- | --- | --- |
| 原生路径 caller 不一致 | REST 公共契约要求资源级跨 caller 统一 404 | 路径 `caller_id` 与令牌不一致返回 403 `caller_scope_mismatch`；该检查在任何数据查找之前完成，不泄漏资源存在性。alias 级别的跨 caller 访问仍是不可区分的 404 `alias_not_found` |
| Embeddings `dimensions` | alias 声明可变维度与范围，候选都能精确输出时允许 | v1 registry 没有维度声明；任何显式 `dimensions` 在发送上游前返回 400 `unsupported_dimensions`，省略时返回上游实际维度 |
| OpenAI Chat profile 的判定 | route revision 声明 `temperature`/`top_p`/penalty/stop 同语义才进入 profile | profile 由模型能力决定：`capabilities.chat` 即满足 `chat_completions`，`capabilities.embedding` 即满足 `embeddings`；v1 registry 没有语义声明字段 |
| OpenAI 幂等键空间 | 含 `credential_id` 与 `authz_context_hash` | 键空间为 `(tenant_id, caller_id, operation, principal_digest, idempotency_key)`；`principal_digest` 是令牌原文的域分离 SHA-256，令牌轮换即改变键空间 |
| OpenAI `stream=true` | 按冻结 SSE 顺序输出 | D07 不交付 SSE，`stream=true` 与 `stream_options` 返回 400 `unsupported_parameter` |
| Embeddings 输入 token 限制 | 每条与合计 token 数按 alias 冻结限制校验 | 只校验 1..2048 条非空字符串与 1 MiB 请求体上限，没有 token 计数 |
| rerank 结果顺序 | 未规定 | 按上游返回顺序透出 `(index, relevance_score)`，ARS 不重新排序 |

## 2. 认证、授权与 scope

### 2.1 caller-scope 令牌

所有原生端点要求 `X-ARS-Caller-Scope`，格式为 `v1.<b64url(payload)>.<b64url(hmac_sha256)>`，payload 含 `tenant_id`、`caller_id`、`scopes`、`exp`。验签复用 MCP 域的 `CallerScopeAuthenticator` 与同一把 `ARS_CALLER_SCOPE_HMAC_KEY`（至少 32 字节）。

- 令牌缺失、无效或过期 → 401 `authentication_required`；原生路径不接受 `Authorization: Bearer`，只有 Bearer 时按令牌缺失处理。
- 验签密钥缺失或过短 → 503 `caller_scope_unavailable`（`retryable=true`，fail closed），不存在默认密钥。
- 令牌原文只进入单向摘要 `principal_digest = sha256("model-credential/v1" || JCS({"token": <原文>}))`，不进入日志、视图、事件或幂等记录。

### 2.2 原生路径 caller 一致性

路径 `caller_id` 必须等于令牌 `caller_id`，否则 403 `caller_scope_mismatch`；该检查在任何数据查找之前完成。模型域把这种情况归为授权失败（记忆域对同类情况返回 404），两者都不泄漏资源存在性。

### 2.3 scope

- 列出模型、读取能力与三个同步调用端点需要 `model:caller`。
- 注册模型、注册端点与发布 route revision 另需 `model:admin`；这些端点先要求 `model:caller`，再要求 `model:admin`。
- 缺少任一所需 scope → 403 `permission_denied`，错误不指明缺少哪一项；HTTP 依赖与应用层（`require_scopes`）各检查一次。
- 模型域不读取 `X-ARS-Actor-Assertion`，调用身份只来自令牌；同一 caller 下的所有 client 共享同一主体与同一幂等键空间。

### 2.4 服务容器

服务容器 `app.state.model_services` 缺失时所有模型端点返回 503 `model_unavailable`（`retryable=true`）。caller-scope authenticator 优先取 `app.state.model_caller_scope_authenticator`，否则按环境变量构造并缓存。

## 3. Public API

路由前缀 `/api/v1`，tag `model`，operationId 为 snake_case。标识符匹配 `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$`；带副作用的端点全部要求 `Idempotency-Key`（`^[A-Za-z0-9._:-]{1,255}$`）。

| 方法 | 路径 | operationId | scope | Idempotency-Key | 成功 | 关键语义 |
| --- | --- | --- | --- | --- | --- | --- |
| POST | `/callers/{caller_id}/models` | `create_model` | admin | 必填 | 201 ModelView | 注册逻辑模型；同键同体重放返回同一视图；不同键重复 `model_id` → 409 `model_already_exists` |
| GET | `/callers/{caller_id}/models` | `list_models` | caller | – | 200 `{object:"list", data:[ModelListEntry]}` | 只列出当前 caller 已发布路由（`current_revision≥1`）的 alias，按 alias 排序；没有查询参数 |
| GET | `/callers/{caller_id}/models/{alias}/capabilities` | `get_model_capabilities` | caller | – | 200 CapabilitiesView | alias 不存在、未发布或属于其他 caller → 404 `alias_not_found` |
| POST | `/callers/{caller_id}/models/{alias}/route-revisions` | `publish_route_revision` | admin | 必填 | 201 RouteRevisionView | 发布新 revision 并同事务更新 `current_revision` 与写 outbox 事件；alias 不存在时自动创建；每个候选端点必须位于 `policy.data_region` |
| POST | `/callers/{caller_id}/model-endpoints` | `create_model_endpoint` | admin | 必填 | 201 EndpointView | `base_url` 只接受 https，`secret_ref` 只接受 `env:VAR_NAME`；响应不含两者；不同幂等键重复 `endpoint_id` → 409 `endpoint_already_exists` |
| POST | `/callers/{caller_id}/model-chat-completions` | `chat_completions` | caller | 必填 | 200 ChatCompletionView | 同步 chat；`execution_mode=async` → 422 且不执行；幂等重放不再调用上游 |
| POST | `/callers/{caller_id}/model-embeddings` | `embeddings` | caller | 必填 | 200 EmbeddingView | 同步 embeddings；显式 `dimensions` → 400 `unsupported_dimensions` |
| POST | `/callers/{caller_id}/model-rerank` | `rerank` | caller | 必填 | 200 RerankView | ARS 原生操作，没有 OpenAI 标准 rerank 端点 |

### 3.1 请求模型

所有模型 `extra="forbid"`；数值与布尔使用严格类型（字符串不会被隐式转换）；自由文本必须非空白且不含 NUL。

| 模型 | 字段与约束 |
| --- | --- |
| ModelCreateIn | `model_id`、`display_name(1..255)`、`capabilities{chat, tools, vision, embedding, rerank, json_schema, stream}`（七个布尔全部必填）、`max_context_tokens≥1`、`max_output_tokens≥1` |
| EndpointCreateIn | `endpoint_id`、`model_id`（必须是已注册模型）、`provider_model_id(1..255)`、`base_url`（https，无 userinfo/query/fragment，可带路径）、`secret_ref`（`^env:[A-Za-z_][A-Za-z0-9_]*$`）、`data_region` |
| RouteRevisionCreateIn | `model_id`、`candidates[≥1]{endpoint_id, weight≥1}`、`policy{allow_failover, data_region}`；候选端点必须存在、属于 `model_id` 且 `data_region` 等于 `policy.data_region`；alias 已绑定其他模型时拒绝 |
| ChatCompletionsIn | `alias`、`execution_mode`（`sync`，默认；`async` → 422）、`messages[≥1]{role, content}`（`role` 为 `system`、`user` 或 `assistant`）、`max_completion_tokens≥1`、`temperature 0..2`、`top_p 0..1`、`frequency_penalty -2..2`、`presence_penalty -2..2`、`stop`（非空字符串或 1..4 个非空字符串）、`user(≤255)` |
| EmbeddingsIn | `alias`、`execution_mode`、`input`（非空字符串或 1..2048 个非空字符串）、`dimensions≥1`、`encoding_format`（`float` 默认，或 `base64`）、`user(≤255)` |
| RerankIn | `alias`、`execution_mode`、`query`（非空）、`documents[≥1]`、`top_n≥1`（不得超过 `documents` 数量） |

请求形状错误（含未知字段、类型或范围不符、`Idempotency-Key` 格式不符）→ 422 `invalid_request`，`details` 逐字段给出 `field/code/message`（最多 32 项，pydantic 的 `input` 与 `ctx` 一律丢弃）。领域规则违反 → 400 `invalid_request`：`max_completion_tokens` 超过 alias 的 `max_output_tokens`（不改写为另一上限）、`base_url` 非 https、`secret_ref` 格式错误、注册时引用未知 `model_id`、候选端点未知或不属于路由模型、候选端点不在路由策略的 `data_region`（`details` 只含 `endpoint_id` 与要求的 `data_region`）、alias 已绑定其他模型。

### 3.2 响应视图

时间为 RFC3339 UTC（`published_at` 以 `Z` 结尾），UUID 为字符串。

- ModelView：`{model_id, display_name, capabilities, max_context_tokens, max_output_tokens}`。
- EndpointView：`{endpoint_id, model_id, provider_id: "direct-model", provider_model_id, data_region}`。
- RouteRevisionView：`{alias, revision, model_id, candidates[{endpoint_id, weight}], policy{allow_failover, data_region}, published_at}`。
- ModelListEntry：`{alias, model_id, route_revision, capabilities}`。
- CapabilitiesView：`{alias, model_id, route_revision, capabilities, limits{max_context_tokens, max_output_tokens}, profiles, execution_modes: ["sync"], stream: false, responses: false, batches: false}`；`profiles` 只在 `capabilities.chat` 时含 `chat_completions`、`capabilities.embedding` 时含 `embeddings`。
- 调用公共字段 InvocationFields：`{invocation_id, alias, model, route_revision, provider_request_id, usage}`；`model` 是上游实际模型标识（上游未返回 `model` 时取端点的 `provider_model_id`），`provider_request_id` 取上游响应 `id`，缺失为 `null`。
- ChatCompletionView：InvocationFields 加 `finish_reason`（`stop`/`length`/`content_filter`）与 `content`。
- EmbeddingView：InvocationFields 加 `dimensions`（实际向量长度）、`encoding_format`、`data[{index, embedding}]`；`index` 从 0 连续，`float` 为 JSON number 数组，`base64` 为 little-endian IEEE-754 float32 的标准 Base64（字节数 = dimensions × 4）。
- RerankView：InvocationFields 加 `results[{index, relevance_score}]`，顺序与上游一致。
- usage：`{status: "known", prompt_tokens, completion_tokens, total_tokens}` 或 `{status: "unknown"}`。三者必须同时已知（非负整数且 `prompt + completion = total`），否则整体为 `unknown`；embeddings 与 rerank 的上游 usage 只要求 `prompt_tokens` 与 `total_tokens`，上游未报告 `completion_tokens` 时记 0，表示该操作没有 completion，不是对缺失计量的估算。

### 3.3 注册表语义

- `model_id` 在 caller 内唯一；重复注册（不同幂等键）→ 409 `model_already_exists`。`endpoint_id` 同样在 caller 内唯一；不同幂等键重复注册 → 409 `endpoint_already_exists`。
- 端点必须引用已注册模型；`base_url` 只允许 https、host 非空、不含 userinfo/query/fragment，路径（如 `/v1`）允许；`secret_ref` 只允许 `env:VAR_NAME`，数据库 CHECK 与领域模型同时约束。
- 发布 route revision：alias 不存在时以 `current_revision=0` 自动创建，已存在时必须绑定同一 `model_id`；每个候选端点必须存在、属于 `model_id` 且 `data_region` 等于 `policy.data_region`，否则 400 `invalid_request`；`revision = 该 alias 已发布最大 revision + 1`（首版 1）；新 revision 插入、`current_revision` 更新与 `model.route_revision_published` 事件在同一事务提交，并发发布在 alias 行锁上串行化。
- 候选按声明顺序成为尝试顺序；`weight` 只记录，v1 不做加权选择。
- route revision 不可变；调用在解析时读取 `current_revision` 并固定到该 revision，发布新 revision 不影响进行中的调用。

### 3.4 execution_mode

`execution_mode` 只接受 `sync`（默认）。`async` 在应用命令构造时即被拒绝：422 `execution_mode_unsupported`，不写幂等记录、调用记录或事件，上游请求数为 0；服务不会在上游已执行或输出已开始后把 sync 改成 async。

### 3.5 Idempotency-Key

- 原生 POST 缺少该 header → 400 `idempotency_key_required`；不匹配 `^[A-Za-z0-9._:-]{1,255}$` → 422 `invalid_request`（`details[0].field = idempotency_key`）。
- 键空间为 `(tenant_id, caller_id, operation, principal_digest, idempotency_key)`，operation 取 `model.register_model`、`model.register_endpoint`、`model.publish_route`、`model.chat_completions`、`model.embeddings`、`model.rerank`。`principal_digest` 由令牌原文派生：令牌轮换后同一键字符串进入不同键空间，既不重放也不返回 409；同一令牌无论经 `X-ARS-Caller-Scope` 还是 Bearer 传入都得到相同摘要。
- 原生 request hash 为 `sha256(JCS({"operation", "request"}))`，`request` 是命令的稳定映射；原生请求中省略可选字段与显式 `null` 得到相同哈希。`register_endpoint` 的哈希输入包含 `base_url` 与 `secret_ref`，但只保存摘要。
- 同键同 hash 的完成态记录 → 原状态码、原响应字节与白名单头（`content-type`、`x-should-retry`、`retry-after`），不再调用上游，不新增事件；同键不同 hash → 409 `idempotency_key_conflict`；同键同 hash 仍在执行 → 409 `idempotency_in_progress`。
- 执行前对完整键取事务级 advisory lock，同键并发被串行化：先到者执行，后到者在锁释放后读到完成态并重放（或异体 409）。
- `in_progress` 记录以 `expires_at = created_at + 60 秒` 为租约；租约内后到请求收到 409 `idempotency_in_progress`，租约过期后同键视为不存在，可以发起新调用。`completed` 记录以 `expires_at = completed_at + 24 小时` 为保留期终点，保留期内重放，过期后同键成为新调用；过期行只在该键再次被访问时删除，D07 没有后台清理任务。
- 注册表命令（注册模型、端点、发布 route revision）在一个事务内完成占位、业务写入、outbox 事件与完成态记录，`in_progress` 状态不会对外可见；业务错误直接抛出并回滚，不留下幂等记录。重放返回原状态码与原视图。
- 同步调用分两个事务：tx1 写 `in_progress` 占位、`prepared` 调用记录与 `model.invocation_started`；tx2 写终态、原响应与终态事件。路由、admission 与 provider 阶段产生的 `ModelError`（如 404 `alias_not_found`、429 `rate_limit_exceeded`、503 `outcome_unknown`）也会以渲染后的错误响应持久化，并随同键重放；在 tx1 之前抛出的错误（scope、请求校验、幂等键）不记录。tx2 失败时整体回滚并返回 503 `model_unavailable`：tx1 已提交的 `prepared` 记录与 `invocation_started` 事件保留为未闭合事实，没有完成态幂等记录与终态事件，同键在 60 秒租约内重试得到 409 `idempotency_in_progress`。

### 3.6 路由解析与候选过滤

1. 读取 alias 的 `current_revision`；alias 不存在、未发布（`current_revision=0`）或属于其他 caller → 404 `alias_not_found`，三者不可区分。
2. 读取该 revision 与其模型；快照不一致（缺 revision 或模型）→ 503 `model_unavailable`。
3. 模型能力必须满足操作：chat 要求 `capabilities.chat`，embeddings 要求 `capabilities.embedding`，rerank 要求 `capabilities.rerank`；否则 422 `capability_unsupported`。v1 的命令不携带 tools、json_schema、vision 或 data_region 的请求级需求，解析接口保留了这些维度；数据区域由 route revision 的策略执行（见下一步）。
4. 候选端点必须对当前 caller 可见且 `data_region` 等于该 revision 的 `policy.data_region`（请求另带区域要求时还必须等于该要求）；不满足的候选被过滤，候选不可见或过滤后没有候选 → 503 `route_unavailable`。发布时已要求全部候选位于策略区域，解析时的过滤是对已发布事实的再次校验。
5. 发送上游前的请求级校验：`max_completion_tokens` 超过模型 `max_output_tokens` → 400 `invalid_request`；任何显式 `dimensions` → 400 `unsupported_dimensions`。

### 3.7 Failover 与重试预算

- 按候选顺序尝试；某候选的 `ProviderError` 只有同时满足「`sent=false`（请求确认未发往上游）」「`policy.allow_failover=true`」「仍有后续候选」才切换到下一候选。
- 请求可能已发往上游（`sent=true`）后的任何失败都不切换：已发送后的超时或传输失败返回 503 `outcome_unknown`，上游非 2xx 返回 502 `upstream_failed`，响应无效返回 502 `invalid_upstream_response`。已开始输出或语义上禁止换模型的情况在 D07 只以 `sent` 与 policy 表达，流式输出不在本切片。
- `direct-model` 每次调用恰好一次 `send_once`：没有隐式重试、不跟随重定向（任何非 2xx 含 3xx 都按 `upstream_status` 处理）。端到端最多尝试次数等于候选数；被熔断跳过的候选不计入尝试。

### 3.8 熔断

熔断按 `(tenant_id, caller_id, endpoint_id)` 独立计数，一个端点打开不影响同模型的其他端点。连续 `sent=true` 的失败达到 `failure_threshold` 即打开，打开期间该候选被跳过；`cooldown_seconds` 到期后进入半开，只放行一个探测请求：探测成功才关闭；探测真正触达上游并以 `sent=true` 失败则重新打开；探测在触达上游前被限流、并发拒绝或发生非 `ProviderError` 的异常时，`abort_probe` 归还探测权（不计失败、不改冷却窗口），后续请求仍可探测。`sent=false` 的失败不计入连续失败，也不会让半开探测重新打开；半开期间其余请求按完整冷却时间得到退避提示。全部候选都被熔断时返回 503 `circuit_open`，`retry_after_ms` 取各端点最短剩余冷却时间。熔断状态只在进程内，多实例部署时各实例独立计数。

### 3.9 限流、并发与 token 预算

admission 顺序为：四维限流 → caller 并发 → endpoint 并发 → caller token 预算；任一维度超限即 429 `rate_limit_exceeded`（携带 `Retry-After` 与 `retry_after_ms`），不调用上游，已占用的其他维度全部释放。

| 维度 | 计数方式 | 来源 |
| --- | --- | --- |
| caller | 固定窗口内 `(tenant_id, caller_id)` 的请求数 | F08 `QuotaGuard` + 进程内 `QuotaStore`，每次请求 1 单位 |
| alias | 固定窗口内 `(tenant_id, caller_id, alias)` 的请求数 | 同上 |
| provider account | 固定窗口内 `(tenant_id, caller_id, provider_account)` 的请求数；`provider_account` 是端点 `secret_ref` 的 SHA-256 前 16 位，不记录引用原文 | 同上 |
| model | 固定窗口内 `(tenant_id, caller_id, model_id)` 的请求数 | 同上 |
| caller 并发 | `(tenant_id, caller_id)` 同时执行的调用数，等待者与等待时间有界 | F08 `PartitionBulkhead` |
| endpoint 并发 | `(tenant_id, caller_id, endpoint_id)` 同时执行的调用数 | 同上 |
| caller token 预算 | 每 caller 同时保留的 `max_completion_tokens` 之和（未指定时取模型 `max_output_tokens`）不超过预算 | `TokenBudget` |

阈值、窗口、并发上限、预算与退避提示由部署方通过 `AdmissionConfig` 提供，D07 没有环境变量或配置文件约定；所有限流与并发状态都在进程内，多实例部署时各实例独立计数（UNCOVERED）。

### 3.10 provider 错误映射

`ProviderError(code, sent, outcome_unknown)` 由 direct-model 产生，`sent=true` 表示请求可能已发往上游。映射后的 `ModelError` 文本固定，不含 `base_url`、密钥或上游正文。

| provider 错误 | 条件 | 原生结果 |
| --- | --- | --- |
| `secret_reflection` | 上游响应回显密钥材料 | 502 `invalid_upstream_response` |
| `timeout`、`transport_failure` | 已发送且结果不明 | 503 `outcome_unknown` |
| `invalid_response`、`response_too_large` | 已发送 | 502 `invalid_upstream_response`（含 finish_reason 不在 `stop`/`length`/`content_filter`） |
| `policy_denied`、`invalid_config`、`secret_unavailable` | 未发送 | 503 `invalid_config` |
| `timeout`、`transport_failure`、`request_too_large` | 未发送 | 502 `upstream_failed`（`retryable=true`：确认未到达上游，重试同一请求是安全的） |
| `upstream_status` | 上游非 2xx（含 3xx） | 502 `upstream_failed`（`retryable=false`） |

### 3.11 错误

原生错误为 RFC 9457 `application/problem+json`：`{type: "urn:ars:problem:<code>", title, status, detail, code, request_id, retryable, retry_after_ms?, details?}`。`request_id` 取合法的 `X-Request-Id`，否则生成随机 UUID；`retry_after_ms` 与 `Retry-After`（秒，向上取整）只随退避提示出现；`details` 只随 422 字段错误出现。`detail` 不得含 URL 形态文本，`details` 不得含 `authorization`、`base_url`、`content`、`documents`、`embedding`、`input`、`messages`、`query`、`secret`、`token` 键，违反时错误对象构造失败而不是泄露。

| code | status | retryable | 触发 |
| --- | --- | --- | --- |
| `authentication_required` | 401 | – | 令牌缺失、无效或过期；原生路径只带 Bearer |
| `permission_denied` | 403 | – | 缺少 `model:caller` 或 `model:admin` |
| `caller_scope_mismatch` | 403 | – | 路径 `caller_id` 与令牌 `caller_id` 不一致 |
| `alias_not_found` | 404 | – | alias 不存在、未发布或属于其他 caller |
| `idempotency_key_required` | 400 | – | 原生 POST 缺少 `Idempotency-Key` |
| `invalid_request` | 400 | – | 领域规则违反：`max_completion_tokens` 超过 alias 上限、端点 `base_url`/`secret_ref` 非法、注册引用未知模型、候选端点未知或不属于路由模型、候选端点不在路由策略的 `data_region`（`details` 只含 `endpoint_id` 与要求的区域）、alias 已绑定其他模型 |
| `invalid_request` | 422 | – | 请求形状错误，`details` 逐字段；`Idempotency-Key` 格式不符 |
| `idempotency_key_conflict` | 409 | – | 同键不同请求 |
| `idempotency_in_progress` | 409 | – | 同键同请求仍在执行（租约 60 秒内） |
| `model_already_exists` | 409 | – | 以不同幂等键重复注册同一 `model_id` |
| `endpoint_already_exists` | 409 | – | 以不同幂等键重复注册同一 `endpoint_id` |
| `execution_mode_unsupported` | 422 | – | `execution_mode=async`；不写记录、不调用上游 |
| `capability_unsupported` | 422 | – | 路由模型不具备 chat/embedding/rerank 对应能力 |
| `unsupported_dimensions` | 400 | – | 请求携带 `dimensions`，发送上游前拒绝 |
| `rate_limit_exceeded` | 429 | 是 | 任一限流维度、caller/endpoint 并发或 caller token 预算超限；携带 `Retry-After` |
| `upstream_failed` | 502 | 仅确认未发送时为是 | 上游非 2xx（不可重试）；确认未发送的传输失败（可重试） |
| `invalid_upstream_response` | 502 | – | 上游 JSON 或形状不合法、finish_reason 非法、响应超限、上游回显密钥 |
| `usage_unavailable` | 502 | – | 只在 OpenAI 入口的 Embeddings 出现；原生 embeddings 的 usage 未知时返回 `status=unknown` |
| `outcome_unknown` | 503 | – | 请求可能已发往上游且结果不明；调用方不得自动换 provider 或幂等键重放 |
| `route_unavailable` | 503 | 是 | 候选端点不可见或过滤后无候选 |
| `circuit_open` | 503 | 是 | 全部候选端点熔断打开；携带 `retry_after_ms` |
| `invalid_config` | 503 | – | 端点配置非法、密钥引用无法解析（环境变量缺失或为空）或 egress 策略拒绝 |
| `model_unavailable` | 503 | 是 | 服务容器未装配；tx1/tx2 基础设施失败；调用阶段的未知异常；路由快照不一致 |
| `caller_scope_unavailable` | 503 | 是 | 验签密钥缺失或过短 |
| `invocation_state_conflict` | 503 | 是 | 内部错误码：终态 CAS 更新命中 0 行；事务回滚后客户端实际收到的是 503 `model_unavailable` |

## 4. 事件与 outbox

事件写入表 `model.model_events`（`domain='model'`，`published_at` 为 NULL 表示尚未发布），沿用 kernel.events 的 metadata：`event_id`、`event_type`、`occurred_at`、`schema_version="1.0.0"`、`trace_id`、`payload_json` 与 `payload_hash`；`aggregate_seq` 在调用方持有聚合锁时按 `COALESCE(MAX)+1` 连续分配。

| 事件 | 聚合 | payload |
| --- | --- | --- |
| `model.route_revision_published` | `alias:<alias>` | `alias`、`revision`、`candidate_count` |
| `model.invocation_started` | `invocation:<uuid>` | `invocation_id`、`operation`、`alias` |
| `model.invocation_completed` | `invocation:<uuid>` | `invocation_id`、`operation`、`alias`、`status`、`route_revision`、`latency_ms`、`usage_known` |
| `model.invocation_failed` | `invocation:<uuid>` | `invocation_id`、`operation`、`alias`、`status`（`failed` 或 `outcome_unknown`）、`route_revision`、`latency_ms`、`error_code` |

- 事件与状态变化同事务：route revision 发布与 `current_revision` 更新、调用 tx1 的 `prepared` 记录、调用 tx2 的终态与幂等完成态各自在同一 PostgreSQL 事务提交；事务回滚则对应行与事件一起消失。
- payload 只含标识、revision、状态、计数与用量是否已知，不含请求或响应正文、密钥或端点；`model_event` 构造器拒绝含 `messages`、`input`、`query`、`documents`、`content`、`embedding`、`secret`、`token`、`authorization`、`base_url` 键的 payload。
- D07 只写 outbox，不提供事件中继、消费投影或 replay（UNCOVERED）。

## 5. 持久化与 RLS

- 迁移 `migrations/model/0001_model_registry.expand.sql` 在独立 schema `model` 创建 `models`、`model_endpoints`、`model_aliases`、`route_revisions`、`model_invocations`、`model_idempotency`、`model_events` 七张表；主键都包含 `(tenant_id, caller_id)`，外键携带 caller，禁止跨 caller 引用。
- 迁移账号 `model_migrator` 拥有对象；运行时账号 `model_app` 为 `NOSUPERUSER NOBYPASSRLS`，对业务表只有 `SELECT/INSERT/UPDATE/DELETE`，不能读取或修改 `_ars_migration_history`。全部业务表 `ENABLE` 并 `FORCE ROW LEVEL SECURITY`，策略 `caller_scope_matches` 要求行与事务级 `app.tenant_id`/`app.caller_id` 一致。
- 调用记录 `model_invocations` 只保存请求 hash、实际路由、用量、时延、finish reason 与错误码；`CHECK` 约束保证 usage 三列同时为空或同时非负、终态记录带 `completed_at` 与 `latency_ms`、错误码只出现在失败或结果不明的记录上。
- 幂等记录 `model_idempotency` 保存原状态码、白名单头（jsonb）、原响应字节（bytea）与摘要；`CHECK` 约束保证 `in_progress` 行不带响应、`completed` 行带完整响应、`expires_at` 晚于创建时间。
- 隔离：caller A 列不出 caller B 的 alias；caller A 查询 caller B 的 alias 得到与不存在相同的 404；RLS 拒绝跨 caller 的读写与删除。D07 没有响应缓存，也没有按 `authz_context_hash` 的缓存键；唯一的进程内缓存是按 `base_url` 的 `EgressPolicy` 对象缓存（最多 256 项），不缓存响应或授权结果。

## 6. 密钥引用与不泄露边界

- 端点只登记密钥引用：`secret_ref` 必须匹配 `^env:[A-Za-z_][A-Za-z0-9_]*$`，默认解析器 `EnvironmentSecretProvider` 在每次调用时从进程环境变量读取；变量缺失或为空 → `secret_unavailable` → 503 `invalid_config`，请求不会发往上游。真实 KMS/Vault 属于 UNCOVERED。
- `base_url` 只允许 https，不含 userinfo、query 或 fragment；`EndpointView`、调用响应、错误正文、日志与事件都不包含 `base_url`、`secret_ref` 或密钥值。
- 上游调用经 F11 L1 egress：`EgressPolicy(EndpointDefinition(name=origin, base_url, {POST}, allow_plaintext_secrets=false))` 做 endpoint allowlist、DNS 全地址检查与固定 IP 连接，保留原 hostname 的 Host/SNI；密钥只进入发往该 origin 的 `Authorization: Bearer` 头；不跟随重定向，`send_once` 不重试；响应体大小受 `EgressLimits` 约束；`assert_no_reflection` 发现上游回显密钥材料时按 `invalid_upstream_response` 拒绝，响应与日志不携带该内容。
- 限流的 provider account 维度使用 `secret_ref` 的 SHA-256 前 16 位，不记录引用原文。
- 幂等响应副本按敏感数据处理：同步调用的原响应字节（含 chat 正文或向量）保存在 `model.model_idempotency.response_body`，受 CallerScope/RLS 隔离，默认保留 24 小时；调用记录与事件不保存正文。

## 7. 日志脱敏

应用层只记录四类 warning：调用无法开启、调用无法完成、调用以 `model_unavailable` 结束、注册表命令不可用；日志内容只有 invocation ID 或 operation 名与异常类名，不含请求体、响应体、令牌、`base_url`、密钥或上游原文。默认不提供 payload tracing。

## 8. 未开放端点

`/api/v1/callers/{caller_id}/model-responses` 与 `/api/v1/callers/{caller_id}/model-batches` 没有注册路由，请求得到框架默认的 404（`{"detail":"Not Found"}`），不会创建调用记录，也不返回伪成功。OpenAI 兼容路径的未开放端点见 [docs/compatibility/openai/profile-v1.md](../../compatibility/openai/profile-v1.md)。

## 9. 应用装配与共享入口

- 共享入口只改两行：`src/ars/api/__init__.py` 导入 `ars.domains.model.api.router` 并在 `memory_router` 之后 `include_router`。模型 router 自包含原生路由与 OpenAI 兼容路由，不改动 health、mcp、memory 路由。
- 装配方式：用 `build_services(ModelServiceDependencies(factory, clock, provider, admission, circuit, options))` 构造 `ModelServices` 并写入 `app.state.model_services`；`factory` 是以 `model_app` 连接的 `async_sessionmaker`，`provider` 为 `DirectModelProvider`，`admission` 与 `circuit` 可共用 `ModelAdmission(AdmissionConfig(...))`，`options` 缺省为 24 小时保留与 60 秒租约。该装配不在 D07 写边界内，当前由集成任务承接。

## 10. 文档影响分析

| 文档 | 影响与处理 |
| --- | --- |
| `README.md` | 已更新："当前能力"新增模型域能力与 503 `model_unavailable` 边界；"本地开发、测试与构建"补充模型域测试的 PostgreSQL（`model_migrator`/`model_app`）与本地假上游前置条件 |
| `CHANGELOG.md` | 已更新：`Unreleased/新增` 记录模型域纵切与未覆盖范围 |
| `SECURITY.md` | 已更新：新增"模型域的密钥引用与不泄露边界" |
| `CONTRIBUTING.md` | 无需修改：分支、评审、测试命令与文档同步流程未变；模型域测试仍由 `uv run pytest` 统一运行 |
| `docs/protocols/model/README.md`、`model-api-v1.md` | 新增：模型域协议入口与完整协议 |
| `docs/compatibility/openai/README.md`、`profile-v1.md` | 新增：OpenAI-compatible profile v1 的实现摘要；权威矩阵仍是 `contracts/openai/profile-v1.md` |
| `docs/agent-resources-service-design.md` | 无变更：设计源不在 D07 写边界；代码与设计的差异记录在本文第 1.1 节 |
| `docs/protocols/rest/v1.md`、`docs/protocols/events/v1.md` | 无变更：Problem Details、幂等与事件 metadata 的公共规则未变 |
| 安装文档 | 仓库没有独立的安装文档；安装步骤只在 `README.md`，`uv sync --locked` 与环境要求未变 |
| 配置文档 | 仓库没有独立的配置文档；模型域没有新增环境变量：令牌验签复用 `ARS_CALLER_SCOPE_HMAC_KEY`，端点密钥通过 `secret_ref` 引用部署方已有的环境变量，admission 阈值由装配方通过 `AdmissionConfig` 提供 |
| API 文档 | 由 `docs/protocols/model/` 与 `contracts/openapi/model.yaml` 承载，已新增 |
| CLI 文档 | 仓库没有 CLI 文档；迁移 runner 用法见 `migrations/README.md`，未变 |
| examples 文档 | 仓库没有独立的 examples 文档；`plugins/l1/generic-rest-tool` 示例与模型域无关 |
| `migrations/README.md` | 无变更：runner、命名与 RLS 通用规则未变，模型域只是新增 `migrations/model/0001_model_registry.expand.sql` |
| `web/README.md` | 无变更：前端未涉及模型域 |

## 11. 已知风险与部署约束

- 应用时钟与数据库时钟偏差：`in_progress` 租约（默认 60 秒）与 24 小时保留期按应用时钟计算 `expires_at`，而 `model_idempotency` 的 `created_at`/`completed_at` 由数据库时钟（`clock_timestamp()`）写入，CHECK 要求 `expires_at > created_at`。应用时钟落后数据库超过租约时，幂等占位写入被拒绝并 fail closed 为 503 `model_unavailable`，不会重复调用上游。部署要求各实例与数据库保持 NTP 同步；后续可改为由数据库时钟派生租约。
- 租约必须覆盖单次调用：`in_progress` 租约（默认 60 秒）必须大于上游总超时（`EgressLimits.total_timeout_seconds`，默认 10 秒）与 admission 等待时间之和，否则同键请求可能在首个请求仍执行时被视为租约过期而发起第二次调用。当前默认值满足该不等式；调整 `ServiceOptions.in_progress_lease`、egress 超时或 `AdmissionConfig.wait_timeout_seconds` 时必须保持它。

## 12. 测试基座

- PostgreSQL 测试的应用时钟锚定数据库 `clock_timestamp()`（`infra_support.postgres_backend` 与 `SteppingClock`）：存储层用数据库时钟写 `model_idempotency.created_at/completed_at`，租约与保留期按应用时钟计算，不锚定会触发上一节的跨时钟 CHECK 失败。
- 契约测试中同键锁串行化的等待带 5 秒超时（`WAIT_SECONDS = 5.0`），超时即失败，不会无限等待；真实 FastAPI 入口经 TestClient 验证状态码、`Retry-After` 与 `x-should-retry`。
- 上游由测试进程内的本地假 HTTP 服务（127.0.0.1 随机端口）模拟，egress 策略仍按公网地址校验；每个用例结束后清空 `model` schema 并关闭后台资源。

## 13. UNCOVERED

- 真实 provider 凭据与生产接线：D07 只用本地假 HTTP 上游验证 `https://upstream.example.test/v1/*` 的完整 egress 路径；真实 OpenAI-compatible 服务、网络出口与凭据分发未验证。
- 应用工厂装配：`create_app` 尚未设置 `app.state.model_services`，装配前所有模型端点返回 503 `model_unavailable`。
- 流式 SSE 与断连取消、async execution_mode/202 task、`/model-responses`、model-batches。
- 外部 provider（vLLM/LiteLLM）、L2 gRPC、tools/vision/json_schema 的路由需求与请求映射、可变维度声明、Embeddings token 计数限制。
- 多实例部署：限流、并发、token 预算、熔断与 `EgressPolicyCache` 都是进程内状态；`provider_account` 维度按 caller 分桶，不是全局账号配额。
- 幂等记录与调用记录的保留期清理、事件中继/消费/replay、outbox 发布器。
- 真实 KMS/Vault、密钥轮换、`SecretResolver` 的生产实现；caller-scope 令牌的生产签发与撤销（沿用 MCP/记忆域的令牌局限）。
- MCP facade、前端管理页面、配额的 PostgreSQL 持久化（复用 F08 原语的是进程内实现）。
