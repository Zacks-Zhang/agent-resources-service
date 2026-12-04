# L1 单请求 executor 与 revision 发布协议 v1

## 状态与边界

本协议定义 F11 交付的 L1 声明式 REST 执行面。一次 SPI operation 最多对应一个逻辑上游请求；宿主负责有界重定向、egress 策略、响应读取、secret 注入、错误分类和 revision 固定。L1 模板不能执行插件代码、打开文件、创建 socket、构造第二个请求或覆盖已登记 endpoint。

`generic-rest-tool` 是受审 fixture，不是通用代理，也不是跨域 SPI。真实 KMS/Vault、sender-constrained broker、生产信任视图同步、生产多实例 CAS 存储和真实第三方上游合同分别由 F09、P03、部署适配与运营验收负责。

## Public API

```python
from ars.plugin_runtime.egress_policy import (
    EgressLimits,
    EgressPolicy,
    EndpointDefinition,
    HttpMethod,
    IsolatedHttpPool,
)
from ars.plugin_runtime.l1.executor import (
    EgressRuntime,
    ExecutorServices,
    L1Executor,
    RevisionBuilder,
    RevisionValidator,
    ToolInvocationContext,
)
from ars.plugin_runtime.l1.revisions import (
    InMemoryAtomicHeadRegistry,
    RevisionEnvelope,
    RevisionPublisher,
    RevisionRouter,
    RevisionUnavailable,
)
```

调用公开构造器时应使用关键字参数。影响执行的模型是 frozen dataclass；revision payload 使用 tuple，不在原位修改共享 Jinja 环境或路由字典。调用入口：

```python
result = await executor.invoke(
    plugin_id="fixed-plugin",
    operation_id="fixed-operation",
    input_value={"field": "value"},
    context=context,
)
```

`result` 含一个 MCP text content 以及同值的 `structured_content`。宿主不返回原始 body、上游 header、Location 或自由文本错误。

## 构建、验证、信任与发布

发布顺序固定为：

1. `RevisionBuilder.build(source)` 通过 F10 renderer 的 SafeLoader 路径解析 YAML，严格检查固定根字段，并编译 path/query/header/body 模板。
2. `RevisionValidator.validate(built, policy)` 对照宿主 endpoint allowlist 检查 method、endpoint 和 secret 位置。
3. `RevisionPublisher.publish(...)` 在发布时重新调用当前 `TrustGateway`；Trust evidence 最长为 60 秒，拒绝、过期或超长证据不进入候选。

`PublishResult.previous_head` 是本次 publish 调用开始前观察到的 head，不随后续 CAS 或并发获胜者改写；无旧 head 时为 `None`，成功、冲突、非单调和 Trust 拒绝都保留该值用于审计与回滚。
4. router 先暂存已验证 payload，再以 `(expected_revision, next_revision)` 做全局 head CAS。CAS 失败会丢弃暂存候选。
5. CAS 赢家把本地新 head 原子切换；新调用只取新 head。失败不会修改本地已验证 head。

revision 必须严格递增；重复、降级和 stale expected-head 均失败。多实例共同使用同一 `AtomicHeadRegistry` 时，尚未加载 desired head 的实例不会继续使用旧模板，而是返回 unavailable。

本地 activation 在路由器锁内再次比较当前 head；捕获到的 desired 即使对应旧 revision 且 registry 后续推进，也不能把本地 head 从较大 revision 回退到较小 revision。

已标记 revoked 的 staged record 不能被 activation 提升为本地 head；激活必须失败并保持上一已验证指针。

router 保存发布时的 trust evidence 供审计，但每次 executor invocation 都必须重新调用 `TrustGateway`；稳定 revision 不因存储 evidence 超过 60 秒而自动停止服务，只有最新策略、撤销或调用时不可用才拒绝。

F11 自带 `InMemoryAtomicHeadRegistry` 作为 contract 与双 runtime 测试适配。生产 PostgreSQL/分布式 CAS adapter、跨实例事件传播和持久 desired revision 不属于本次“已实现”声明。

## 路由与 drain

本地 revision 状态按路由事实推导：

- `staged`：payload 已构建、验证并通过当前信任检查，尚未成为本地 head。
- `active`：与全局 desired head 一致，可签发 lease。
- `draining`：不再是 head，但仍有固定该 revision 的 lease。
- `revoked`：新调用拒绝，已有 lease 的 revocation event 被触发。

每个调用只持有一个 revision lease。release 使用引用计数；旧 revision 只有在 lease 归零、`drain(timeout)` 完成或显式对账后才移出本地保留表。drain 超时返回 `OUTCOME_UNKNOWN` 和剩余 lease 数，不宣称上游工作已停止。撤销会取消仍处于宿主 HTTP 阶段的任务；可能已发出的副作用请求标记 outcome unknown，不盲目重发。

正常 publish 使 desired head 单调前进时，已签发的旧 lease 保持 pinned 并可完成或进入 `draining`；只有显式 `revoke`/`revoke_revision` 才取消在途调用。新调用只接受当前本地 head。

`acquire` 在路由器锁内读取 desired head 并与本地 head 比较，避免锁外旧读数让新调用签发已被 CAS 超越的 revision；尚未激活新 desired head 时 fail closed。

`revoke_revision(plugin_id, revision_id)` 可隔离已加载的旧 revision；`revoke(plugin_id)` 是当前 head 的便捷入口。两者只关闭该 artifact revision，不切换或重放到其他 revision。

`revoke(plugin_id)` 在同一本地锁内取得当前 head、确认 record 并设置 revoked/revocation event；并发的 desired-head 激活只能在该撤销完成后取得锁，不会出现“报告撤销成功但新本地 head 继续服务”。

## YAML 与模板约束

v1 根对象只允许：

```yaml
schema: ars.l1.generic-rest-tool/v1
plugin_id: generic-rest-tool
input:
  required: [user_id]
  properties:
    user_id: string
operations:
  - id: get_user
    method: GET
    endpoint: example-api
    path_template: /v1/users/{{ input.user_id }}
    query: {}
    headers:
      accept: application/json
    body_template: null
    secrets: []
    allowed_statuses: [200]
    output:
      id: /data/id
```

每个 operation 的字段集合必须完全匹配 schema；未知字段、重复 operation、未知输入类型、非法状态码、受限 header、相对 response pointer、混合 secret 位置和 GET/HEAD body secret 均拒绝。输入字段仅允许 string、integer、boolean；调用输入不得含未知 key。

operation 引用未登记 endpoint 时，validator 固定返回 `invalid_config`，不泄漏 host allowlist 的 `EgressError`。

模板只能引用经过大小与深度校验的 JSON 输入。文件、网络、Python 对象、dunder/private 属性、函数调用、集合构造、算术、宏、include/import、动态下标与放大 filter 由 F10 renderer 拒绝。模板输出只进入固定 endpoint 的 path/query/header/body；完整 URL 不在模板能力内。

response mapping 使用 JSON Pointer 子集。仅命名字段离开宿主；缺字段、非法 JSON、非有限数字或非 UTF-8 body 返回 sanitized invalid response。只有 HEAD、204 或 304 的空 body 成功响应返回空 structured mapping `{}`，不执行 JSON pointer；普通状态（如 200）空 body 返回 `invalid_response`。

## Endpoint 与 SSRF

宿主用 `EndpointDefinition(name, base_url, methods, allow_plaintext_secrets=False)` 建立 allowlist。YAML 只引用 endpoint name，不能声明 origin、完整 URL 或额外 method。请求必须同时匹配 origin、base path 和 method。

`allow_plaintext_secrets` 默认 `false`。当 operation 声明任何 header 或 body secret，且 endpoint scheme 为 `http` 时，validator 与执行边界都会在解析 secret 和发送网络请求前返回 `invalid_config`。只有管理员在 endpoint 定义中显式设置 `allow_plaintext_secrets: true` 才允许明文链路承载 secret；`https` 无需该开关。该 opt-in 只承担明文链路被窃听或篡改的风险，不绕过 DNS/IP、redirect、origin 或 secret 位置检查。

该 opt-in 按 endpoint 的 origin 生效。同一 origin 登记多个 endpoint 时，管理员必须把该 origin 的所有明文路径视为已接受 secret 风险，否则应拆分 origin。

endpoint 可直接使用 IPv6 literal；Host、SNI、origin、redirect 与 build URL 始终保留 RFC 3986 方括号 authority，不允许把 IPv6 错解析成 host/port。

每次 URL 校验执行以下步骤：

1. 只接受 http/https，拒绝 userinfo、fragment、反斜杠、控制字符、危险端口语法、encoded path separator、嵌套 percent 编码（防止 `%252f` 二次解码）、dot segment 与双斜杠路径。
2. 对目标 hostname 解析全部 DNS 记录；任一记录不是 globally routable（包括 CGNAT）、loopback、private、link-local、multicast、reserved、unspecified、metadata、IPv4-mapped 私网/loopback、NAT64 `64:ff9b::/96`、`64:ff9b:1::/48` 或 6to4 `2002::/16` 地址即整体拒绝。IPv6 transition prefix 被 fail closed，避免网络侧把嵌入 IPv4 转成内网/metadata 目标。
3. DNS 记录先全部校验，再选出一个 IP；连接 URL 使用该 IP literal。原 hostname 仅进入 Host 与 TLS SNI，使证书继续按原 hostname 校验。
4. 每次逻辑请求只复用本次解析结果；redirect 的每个 hop 重新执行 allowlist、URL 与 DNS 校验，因此不能通过 rebinding 让已进入连接的 hostname 改指向私网。
5. HTTPX client 使用 `trust_env=False`、`follow_redirects=False`、`retries=0`，环境代理和 SDK 隐式重试不参与目标选择。

HTTP、Host、Content-Length、Transfer-Encoding、Accept-Encoding、代理认证等 hop-by-hop 或连接控制 header 由宿主管理，模板不能覆盖。宿主只发送 `Accept-Encoding: gzip`，避免广告尚未支持的编码。

宿主在构造 HTTPX request 前拒绝 CR/LF、控制字符及非 Latin-1 header value；HTTPX request build 的本地协议/编码异常统一映射为 `invalid_target`，原始值不进入错误。

## Redirect 与 credential origin

301/302 + POST 转为 GET 并丢弃 body；303 转为 GET（HEAD 保持 HEAD）；307/308 保持 method/body。

301/302/303/307/308 始终先进入 host redirect 处理，即使同时出现在 `allowed_statuses` 也不能作为普通成功响应直接 mapping；只有最终非 redirect 响应才使用 operation 的允许状态集合。

每个 redirect hop 的 URL 与 DNS 校验都在原 invocation 的剩余总 deadline 内执行；redirect resolver 悬挂不能绕过 `total_timeout_seconds`。

畸形或非法 IPv6 `Location`（包括 HTTPX redirect 构造失败与宿主 URL join 失败）固定返回 `invalid_response`；若该 hop 的副作用请求可能已离开宿主，同时携带 `outcome_unknown=True`。

默认最多跟随 5 次 redirect，即最多 6 个物理 HTTP 请求。达到上限后停止，不额外发送探测请求。每个 Location 必须恰好一个，并重新进入 SSRF allowlist；循环、超限、畸形 Location 与未登记 origin 分别返回 `too_many_redirects`、`invalid_response` 或 `policy_denied`。

secret 绑定携带唯一允许 origin。初始请求只在精确 origin 注入；一旦 redirect 跨到其他 origin，credential eligibility 永久关闭，后续 hop 即使返回原 origin 也不重新注入。重定向链不自动重放失败请求。

301/302/303 将 POST 降级为 GET 时 body 被丢弃，因此 body secret 也随之跳过；同 origin 的后续 GET 仍可携带允许的 header secret。

## Secret 边界

secret reference 只能由受信 `SecretProvider` 在单次调用中解析。v1 允许两个位置：

- HTTP header：固定 header name，可配置固定非秘密 prefix；模板不能持有值。
- JSON body：body 必须是已渲染 JSON object，按固定 string path 写入；GET/HEAD 禁止 body secret。

secret 不进入 YAML、revision payload、public snapshot、input、query、path、argv、环境变量、日志或 audit event。`SecretMaterial.__repr__` 始终脱敏。解析失败只返回 `unavailable`，不附 provider 异常正文。

成功或错误响应在 mapping 前扫描 plaintext、URL/path encoded、form encoded、standard/URL-safe Base64 与 JSON escape 变体。命中任一需返回值或 header 即返回 `secret_reflection`；原 body 与 header 不进入异常、日志或公开结果。这是对已知反射形式的 fail-closed 检查，不是对任意可逆 ciphertext 的完整不可读证明。

## 响应限制

默认与允许下调的硬上限：

| 项目 | 默认 |
| --- | ---: |
| request body | 1 MiB |
| response headers | 64 KiB |
| raw response body | 8 MiB |
| decompressed body | 8 MiB |
| 单次逻辑请求总时间 | 10 s |
| connect timeout | 3 s |

HTTPX 以 stream 模式读取，raw body 与解压后 body 分别计数；只接受 identity 与单层 gzip。非空 gzip body 超限、损坏、截断、尾随数据或未支持的 content-encoding 均拒绝；空 body 不进入解压，以支持 HEAD 与 204。header 超限、响应 body 超限和总 deadline 超限均在构造公开结果前停止。response 在成功和所有异常路径关闭。

HEAD 以及状态 204/304 按无实体响应处理：声明 `Content-Length` 可描述对应 GET representation 的长度，不参与实际 body 上限；实现不读取该无实体。

状态码必须精确匹配 operation 的 `allowed_statuses`；2xx 不自动视为允许。redirect 状态先由宿主处理，其他未允许状态返回 `upstream_status`，不反射上游 body。

## 错误分类

| code | 含义 |
| --- | --- |
| `invalid_config` | YAML、模板、输出 mapping 或 operation schema 非法 |
| `invalid_input` | caller input 不符合冻结 schema |
| `policy_denied` | allowlist 或危险 IP 拒绝 |
| `invalid_target` | URL/DNS 结构非法 |
| `too_many_redirects` | 超过固定 hop 上限 |
| `request_too_large` | rendered request body 超限 |
| `response_too_large` | 响应 header、raw body 或解压 body 超限 |
| `timeout` | deadline 超限 |
| `transport_failure` | 连接、TLS 或读取传输失败 |
| `unavailable` | renderer、pool、secret provider 或未加载 revision 不可用 |
| `secret_reflection` | 响应命中 secret 变体 |
| `invalid_response` | JSON、encoding、redirect 或 pointer 非法 |
| `upstream_status` | 状态未列入允许集合 |
| `trust_denied` | 当前 Trust evidence 拒绝或过期 |
| `revoked` | revision 在调用阶段被撤销 |

所有公开异常消息固定，不包含 URL userinfo、上游响应、provider 异常正文或 secret。只有请求实际进入 transport send 后，非幂等调用的失败才携带 `outcome_unknown=True`；renderer、输入、header/body 本地校验和发送前 deadline 失败均不携带。上层只能在协议允许重试且已确认无副作用时重试。

非预期异常统一映射为 `unavailable`；若发生在副作用请求可能已离开宿主之后，公开错误与 audit 都使用 `outcome_unknown`，两者不得不一致。

调用方取消 `invoke` 时，若副作用请求已进入 transport send，executor 必须在释放 revision lease 后发出 `outcome_unknown` audit，再原样重抛 `asyncio.CancelledError`；取消不转换为普通结果，audit 也不得阻塞取消传播。请求尚未进入 send 时，取消不标记 `outcome_unknown`。

`total_timeout_seconds` 从 executor invocation 入口统一计时，revision acquire、renderer、DNS 全部解析、secret provider、TrustGateway、pool acquire、redirect revalidation 与 HTTP send 共享同一 deadline；单个阶段没有额外的不受限等待。

## 连接池

`IsolatedHttpPool` 的 key 包含 `(domain, provider, caller, host)`。host 是原始请求 hostname，确保不同 allowlisted host 即使解析到同一 IP 也不会复用彼此的 TLS 连接；SNI/证书校验始终对应本次请求的 hostname。executor 对每个 redirect hop 都按该 hop 的 host 单独 acquire/release pool lease，不跨 hop 复用 client。每个 key 独立 client、semaphore、keepalive、fault cooldown 和 drain event；一个 key 的连接耗尽或故障不占满其他 key。每池有 `max_partitions`、`max_connections`、`max_keepalive_connections`、`acquire_timeout_seconds` 与 `fault_cooldown_seconds`，超限不无限排队。只有当前 hop 已进入 transport send 后的 timeout/transport failure 会触发 partition fault cooldown；输入导致的 request 超限、header/body 校验失败、发送前 deadline 失败和 redirect hop 间失败不污染连接池。

连接池 client 使用拒绝存储 Cookie 的 jar；上游 `Set-Cookie` 不会进入后续 invocation 或 redirect hop，避免同一 IP partition 上的虚拟 host/session 状态泄漏。

`acquire_timeout_seconds` 必须严格大于 0；partition capacity 的等待超限返回 `unavailable`。若 executor 的总 deadline 先到，则返回 `timeout`。连接池关闭对 active lease 归零的 partition 立即 set drain，不把“从未成功签发 lease”的故障状态变成无界关闭等待。

semaphore acquire 的 timeout/cancel 路径显式记录是否已获得 permit，并在异常返回前返还；取消发生在 permit 转移之后时也不会缩小 partition 容量。

`PoolStats` 暴露 in-flight、waiters、faulted；`ExecutorAuditEvent` 是稳定 audit port，只含 request/plugin/operation/revision/trust revision、outcome、redirect count、status 和 error code。executor 在 audit 前先释放 revision lease；audit emit 在后台执行，最多保留 32 个待处理任务，每个任务最多 0.1 秒，满载时丢弃新 audit，sink 慢、异常或超时不阻塞也不改变主结果。

pool closing 会先停止该 key 接受新 lease，再等待 active lease 归零和 HTTPX 连接关闭。关闭结束时只移除本次开始时持有的同一 state 实例；延迟的旧 closer 不得移除同 key 后续重建的 partition。全局关闭不执行网络 I/O 于全局锁内。

## 回滚

回滚 revision 只改变新调用 desired head：先发布上一个已验证 payload，验证 CAS 与 Trust evidence，再观察新调用。已有 lease 继续固定原 revision，完成、撤销、drain 或对账后才释放。安全撤销与普通回滚分开；不可安全停止的外部副作用不得通过“重新调用旧 revision”修复。

## generic-rest-tool fixture

fixture 位于 `plugins/l1/generic-rest-tool/`：

- `plugin.yaml`：一个 GET operation、固定 endpoint ID、header secret、窄 response mapping。
- `input.schema.json`：输入契约说明。
- `config.example.yaml`：不含 secret 的宿主 endpoint 示例。
- `README.md`：运行边界与未覆盖项。

验证链为 `plugin.yaml -> L1Renderer parse/compile/render -> EgressPolicy -> pinned HTTPX request -> bounded/decompressed response -> JSON Pointer mapping -> McpToolResult`。集成测试用隔离 HTTP transport 断言每次成功读取只发生一次物理请求、secret 不跨 origin、取消后没有遗留传输任务。

## 审计与多实例证据

F11 测试覆盖：

- IP literal/domain、双栈、非 global/CGNAT、private/loopback/link-local/multicast/reserved/unspecified、metadata、IPv4-mapped IPv6、userinfo、危险 scheme、encoded path 与 DNS rebinding 形态。
- 同源 redirect、跨 origin credential 永久剥离、循环/超限、最终 target、畸形与重复 Location。
- secret header/body 允许位置、非法位置、snapshot/repr/exception 脱敏、响应反射与跨 origin 不传播。
- request/header/raw/decompressed response 上限、gzip bomb、损坏/尾随 gzip、慢流 timeout 与 HTTP transport failure。
- `(domain, provider, caller, host)` 隔离、capacity、wait timeout、closing、故障 cooldown 与不跨分区扩散。
- expected-head CAS 单赢家、重复/降级、trust 失败保留旧 head、partial runtime 不回落旧 revision、旧 lease drain timeout、release 后完成、撤销 outcome unknown。
- 双 runtime 共享 CAS 注册表的部分加载与原子可见性；这是同进程 contract 适配，不是跨机器网络分区证据。

## UNCOVERED

- 真实 PostgreSQL/控制面 `AtomicHeadRegistry`、跨节点事件/心跳/readiness 与多机网络分区。
- 真实 KMS/Vault secret provider、F09 envelope encryption、P03 sender-constrained broker、DPoP/mTLS 和租约恢复。
- 真实第三方上游认证、生产证书链、企业代理、CDN/hop 拓扑及其响应合同。
- HTTPX parser 在 application 计数前对单次 header block 的内部缓冲上限；当前实现对已解析 header 建索引后硬拒绝，未宣称 wire-level header parser 上限。
- gzip 以外压缩编码、流式 client response 和 L1 stream；v1 固定为有界单请求/有限 redirect，不使用长流。
- Linux namespace、生产网络隔离与真实 multinode 环境的 F11 executor 侧证据；renderer 的 Linux 隔离由 F10 单独验收。
- 正式 MCP facade 绑定、OpenAPI/CLI 和真实 UI；本轮仅交付 typed runtime envelope。
