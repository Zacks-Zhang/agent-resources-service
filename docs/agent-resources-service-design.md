# agent-resources-service 项目设计方案

> 设计日期：2026-11-20

本文是设计稿，不包含业务实现代码。项目代号为 ARS，下文指 `agent-resources-service`。

## 0. 结论、成功标准与边界

### 0.1 核心结论

ARS 是一个**AI 资源中台**，具备独立服务边界、独立数据生命周期和多实例调用网关，生产部署必须包含公共 Foundation 底座并依赖 Foundation SDK。ARS 与 Agent 内核可以独立组合，但不存在无 Foundation 的 ARS 生产运行模式。它统一 Skill、MCP、知识库、本体库、记忆和模型的身份、策略、审计、任务、事件及 provider 插件机制，但不把六类资源压成一套最低公分母 API。Foundation 提供通用 IAM/组织、策略配置、审计观测与 Portal 壳；ARS 通过 Foundation SDK 接入，不把 AI 领域概念写进底座，也不建立影子 IAM 或第二个身份事实源。

- MCP 使用官方协议，当前核实的最新稳定版为 **2026-07-28**；北向提供原生 MCP，南向同时接入现代版与明确的旧版服务器。
- 北向采用“双北向”：领域管理面与原生查询 API 保留完整语义；模型另提供有明确兼容矩阵的 OpenAI-compatible profile，知识、本体、记忆、Skill 和工具另按适用能力提供标准 MCP facade。MCP facade 不是摄取、版本、依赖和运维操作的有损唯一入口。
- 知识库、本体、记忆和模型保留各自的查询与状态语义；Skill 采用公开目录格式，并定义项目自己的远程管理协议。OpenAI-compatible 不等于“100% 兼容 OpenAI API”，rerank 也不冒充 OpenAI 标准端点。
- 六域各有领域模型、数据库表、应用服务、worker、provider SPI 和故障隔离，不建立共享 `ResourceService`。
- 默认采用 Python 3.12、FastAPI、模块化单体 API 与独立 worker、独立进程插件宿主；不是先做六套微服务，也不是所有插件跑进 API 进程。
- provider 插件分两层：L1 只运行管理员审核并签名的 YAML + 严格 schema + Jinja2 SandboxedEnvironment 声明式 REST mapping，YAML 解析、编译和渲染在 API/worker 外的可杀死沙箱进程中执行；L2 用离线 `.apkg`、uv 隔离环境、每实例 OS sandbox 和 UDS/mTLS gRPC 承载不可信或复杂 provider。两层共用 capability、revision、信任撤销、超时、取消和背压契约。
- 所有资源归属 `(tenant_id, caller_id)`。用户身份、调用方凭证、agent 标识和终端会话是不同概念，不能互相替代。
- 多实例正确性来自数据库约束、租约与 fencing、幂等、outbox/inbox 和明确的一致性边界，而不是来自“部署 Redis 或 NATS”这一句口号。
- Foundation 是强制公共底座，Foundation SDK 是 ARS 的强制依赖；Manifest 注册、PDP 下发和 OTLP 上报不在资源调用主链路形成同步单点，PEP 在 ARS 本地执行，Context Envelope 在边界认证后生成并全程透传。

### 0.2 可验证的成功标准

| 维度 | 成功标准 |
|---|---|
| 交付边界 | ARS 可在不部署端云 Agent 内核的情况下与不同 Agent 平台组合，通过 OpenAI-compatible、MCP、SPARQL 与领域 API 被挂载；生产交付必须包含 Foundation 且通过 Foundation SDK conformance。Foundation 运行期不可用时普通调用面按第 2.4 节降级而非同步阻塞，MCP Task 仍必须按第 5.2 节取得 primary revocation fence；这属于故障降级，不是无 Foundation 的部署模式 |
| 协议真实性 | MCP 以官方 `2026-07-28` schema、冻结 URL、强制 HTTP header、result/cache 和 Tasks 向量为实现基线；现代版与旧版状态机分开验收；私有协议均标记为 `ARS ... v1`，不冒充行业标准 |
| 协议兼容边界 | 首版 Chat Completions、Embeddings profile 按第 4.1 节冻结来源 digest、官方 SDK、字段/事件/错误/usage/幂等和 `/models` 过滤契约；逐字段 golden JSON/SSE 与锁版 SDK 测试通过；Responses 未独立冻结前不暴露，rerank 和 ARS 扩展不混入标准兼容承诺；MCP facade 与原生 API 的权限和结果一致 |
| 领域完整性 | 六域均具备领域模型、北向 API、默认 provider、至少两个外部实现示例、独立插件 SPI、异步与故障语义；知识、记忆、本体不合并为三元 `ContextPlugin`，MCP 不只是工具调用 |
| 隔离 | 任意跨 caller 或不同有效授权上下文的 ID、缓存、任务、事件、provider 配置和密钥引用测试均不可读写；MCP 任务的 get/update/cancel/terminal read 必须同时匹配原始任务授权绑定和当前授权，同 caller 但 end-user、agent、session、delegation 或 subject 不同也不可读写；这些子身份只能来自已验证 `ActorContext`，不能由请求字段自报，仅修改请求提示或使用同 caller 另一凭证冒充必须失败；任务创建和四入口在认证后必须同步读取 primary revocations fence，primary 已提交的 caller/client、actor key/session/delegation、ACL/grant 撤销压过任何本地正缓存和事件到达顺序，fence 不可确认时统一 fail-closed；拒绝结果与不存在任务不可区分 |
| 多实例 | API 任意实例可处理无状态请求与 McpTask 轮询；worker 被杀后任务不丢；旧 owner 不能越过 fencing 写入；单 aggregate 事件连续单调应用，不承诺全局顺序或外部副作用绝对 exactly once |
| MCP 能力视图 | 签名 snapshot/AliasMap 不可变；每个 workspace 只有一个原子发布的 `capability_view_head(snapshot_revision, overlay_revision)`；新 snapshot 必有覆盖全部 mapping 的 overlay；`McpCapabilityViewSigningKey` 状态是版本化信任事实，撤销事件可重放且其 revision 进入 `control_facts_digest`、discover/list 缓存、cursor 和 head 验签缓存；撤销后旧 head 的新调用、缓存命中与新上游操作均为零，存量 task/stream/subscription 取消或对账，只有新 key 签名的新 snapshot 可恢复新调用；旧 revision 的调用、task 与流不被回写 |
| 插件 | L1 受信模板禁止任意代码、网络与文件访问，渲染超限可真正杀死执行单元；不可信 L2/stdio 每实例具有独立 UID/GID、namespace、私有 tmp 与默认拒绝的 OS/网络策略；涉及 credential 的不可信原始/可逆响应只使用由 egress proxy 持有私钥、上游强制验证的 DPoP/mTLS sender-constrained credential，或走 `HOST_ADAPTER + NARROW_SCHEMA`；无 sender constraint 的 credential 路径与无幂等合同的副作用 endpoint 在发布前拒绝，`credential_kind=NONE` 的公开路径仍受 SSRF/输出限制；每个租约最多消费 N 个不同步骤，步骤 nonce 只做一次步骤绑定；每个 DPoP 物理尝试使用新 proof 和新 `jti`，proof 绑定 `htm`、完整目标 URI、影响语义的 query/header、body 摘要和 `ath`，上游必须在产生任何可反射响应之前原子消费 `jti`，并在 proof 接受窗口内拒绝重复 `jti`（资源服务器还须覆盖 token 生命周期），服务端 nonce 只是可复用的挑战/轮换值且不能替代 `jti`；合法重试复用同一步骤 nonce、请求摘要和稳定幂等键；provider 失败响应由代理按允许列表重建，不依赖上游不反射；步骤 nonce 以可恢复密文持久化，owner 转移以 fencing CAS 线性化；artifact/签名信任根撤销在观察到新信任视图后跨实例生效，离线快照最大陈旧 60 秒且过期 fail-closed；离线包可重建、蓝绿 revision 与 drain 一致，长流不虚假迁移 |
| 可用性 | 单 API、单 worker、单插件进程故障只影响其正在处理的工作；一个资源域熔断时不阻塞其他域的全局线程池、连接池或队列 |
| 可运维 | 同一前端支持 Portal 微前端与独立 WebUI，动态视图验签、鉴权并检查版本；具备审计、OTLP 异步上报、SLO、压测、灾备和滚动升级方案 |

### 0.3 范围

1. 六类资源的配置、版本、发现、调用、任务、审计和 provider 接入。
2. Foundation 提供的用户 OAuth2/OIDC SSO、调用方机器凭证，以及 ARS 资源侧 caller RBAC/ABAC、配额和密钥引用。
3. 默认 provider 与外部 provider 的统一接入，以及管理前端。
4. 以“Foundation 公共底座 + ARS 服务”作为生产交付单元，并支持组合进企业全栈套件；omni-agent cloud 作为一个 caller 通过公开 API 接入，其他 Agent 平台使用同一公开契约。
5. Foundation SDK 的 Manifest/URN/Hook/microfrontend 注册、PEP、本地 Context Envelope、OTLP 接入及其 conformance 验证。
6. 单区域多可用区、多实例部署，以及跨区备份与恢复。

### 0.4 非目标

- 不实现智能体规划、工作流编排、工具审批业务或 Agent loop；这些属于 cloud 等调用方。
- 不训练或托管 GPU 推理运行时；默认模型 provider 是直连兼容端点，vLLM 等是可选底层服务。
- 不把知识库检索扩写成自动答案生成，不把本体库等同于文档知识图谱，不把记忆检索等同于知识库检索。
- 不在 ARS 内执行 Skill 自带脚本；ARS 默认只校验、存储、分发制品，执行由调用方的沙箱负责。
- 不支持跨区 active-active 写入，不承诺任意第三方 provider 的强一致、高可用或数据可恢复。
- 首版不追求覆盖每个 provider 的私有高级功能；高级能力必须经能力协商和命名空间扩展暴露，不能静默忽略。
- 不承诺覆盖 OpenAI 当前或未来的全部端点、字段与流事件，也不把管理面所有操作硬塞入 MCP；未列入兼容矩阵的能力显式拒绝或走 ARS 原生 API。
- 不在 ARS 内实现端云 Agent loop、微客户端 WS 隧道或运行态 HITL；这些属于参考架构的 SKU 2/3，不是资源中台的隐藏依赖。
- 不提供无 Foundation 的 ARS 生产部署、可选 IAM profile、本地授权服务器替代或影子身份事实源；开发/测试 contract fixtures 不是可交付运行模式。

### 0.5 假设与关键权衡

| 假设或权衡 | 决策与原因 |
|---|---|
| 工作负载 | 网关以 IO 为主，知识摄入、本体发布和记忆整理可异步；本体是读多、版本化批量写，不面向高频三元组交易 |
| 组织边界 | 一个 tenant 可有多个 caller；智能体 A、B 平台必须是不同 caller，即使属于同一 tenant 也不共享资源 |
| 技术栈 | 选 Python 3.12 + FastAPI，与现有 cloud 和 provider SDK 生态一致；IO 使用 asyncio/HTTPX，CPU 与同步阻塞 SDK 移出事件循环。MCP 正确性由冻结官方 schema 和协议向量保证，不依赖 SDK 语言 |
| 交付形态 | ARS 具有独立服务边界和数据生命周期，生产交付必须包含 Foundation 并依赖 Foundation SDK；ARS 与 Agent 内核通过标准协议组合，不以代码 import 耦合成单体。开发/测试可使用 contract fixtures，但不得形成可交付的第二种运行模式 |
| 部署形态 | 先模块化单体加独立执行单元，降低分布式事务数量；生产拓扑始终包含 Foundation 与 Foundation SDK；域边界由包依赖、数据库和测试强制，而不是靠目录命名 |
| 插件分层 | L1 只覆盖受信、简单 REST mapping；L2 覆盖不可信、复杂状态、专属 SDK、长流与 stdio。选择由能力和威胁模型决定，不把“80/20”写成固定比例 |
| 插件隔离 | L1 保留受信 Jinja mapping，但把 YAML 解析、编译和渲染移到有 CPU/wall-clock/内存/输出硬上限的独立沙箱进程；L2 的 uv 只隔离依赖，不可信实例另需每实例 OS sandbox。模板仍必须管理员审核和签名，进程外本身不等于安全边界 |
| 存储 | PostgreSQL 是控制面事实源，S3 兼容对象存储保存大制品，Redis 只存易失状态，NATS JetStream 只负责投递；没有任何一个能单独保证端到端一致性 |
| 物理故障域 | 生产推荐按域拆数据库或集群；最小部署允许同一 PostgreSQL 实例内不同 database，但必须承认共享实例仍是共同故障域 |
| 容量数字 | 第 13 节是首轮验收基线，不是未压测的商业承诺；实施时必须按真实模型延迟、文档大小和连接数重算 |

### 0.6 被否决的总体方案

| 方案 | 否决根因 |
|---|---|
| 六类资源共用一套 `list/get/invoke` API | 会丢失 MCP 资源与提示、SPARQL、记忆时效、模型流式用量等核心语义；只能作为管理列表惯例，不能作为领域协议 |
| 直接复用 cloud 单实例 node registry | 现有文档明确其跨实例所有权不成立，且设备 WS 归属与资源 provider 是不同问题；复用会把单实例限制带入新服务 |
| 所有外部 provider 都使用进程内代码插件 | 一个原生依赖崩溃、死锁或依赖污染即可拖垮全部域，也无法实施网络和文件系统权限隔离；L1 只允许受信声明式模板，不属于任意代码插件 |
| 起步即六个微服务加分布式事务 | 增加运维和一致性成本，却不能自动带来域隔离；先以可拆分模块和独立 worker 获得主要收益 |
| 所有非幂等请求失败后自动重试 | 网络超时可能发生在 provider 已提交之后，盲重试会重复扣费、更新或调用工具；必须返回 `outcome_unknown` 并对账 |
| Redis 缓存作为资源或会话事实源 | 淘汰、故障转移和主从切换会破坏正确性；事实源必须是持久化记录，缓存仅可重建 |
| 用兼容层永远包住旧内部模型 | 会把历史错误扩散到新域；协议双时代适配只存在于 MCP 边界，内部按现代模型重构，旧版有独立适配器 |
| 知识、记忆、本体共用一个 `ContextPlugin retrieve/upsert/schema` | 三者共同检索外形不能覆盖知识摄入、本体推理和记忆时效/遗忘；公共 envelope 可复用，领域 SPI 不可合并 |
| 所有能力只经 MCP 或 OpenAI-compatible 暴露 | 标准调用面适合跨平台挂载，但摄入、依赖、版本、运维和 SPARQL 等语义不能为有损包装让路 |
| L1 模板作为多租户代码沙箱 | SandboxedEnvironment 不是完整安全边界；将未审核模板开放给租户会放大 SSTI、数据泄露与资源耗尽风险 |
| 用 Zero-Env 或进程退出宣称绝对安全、零泄漏 | secret 仍可能进入参数、日志和允许的网络；进程外子进程、临时文件与外部副作用也需治理，不能由单一机制替代隔离体系 |
| ARS 无 Foundation 独立运行或使用本地授权服务器替代 Foundation | 会产生影子 IAM、双事实源和不可测试的部署分叉；Foundation 与 SDK 是强制公共底座，生产交付不得缺少，运行期故障只能按明确边界降级 |

### 0.7 参考架构机制决策

下表是设计决策。“采纳”表示根因收益适用于 ARS；“修正后采纳”表示保留机制但收紧边界；“不采纳”表示与六域完整性或安全正确性冲突。

| 参考机制 | 决策 | 根因与落地边界 |
|---|---|---|
| 公共 Foundation 底座 + ARS 服务 | 采纳 | Foundation 是强制公共底座，ARS 可被第三方 Agent 平台独立挂载并与 Agent 内核独立组合；底座只处理通用身份、组织、策略、观测和 Portal，不感知六域业务 |
| SKU 2/3 与端云 Agent 内核 | 修正后采纳 | 只定义通过公开协议组合的系统边界，不把 Agent loop、微客户端、HITL 或 WS 隧道塞进 ARS |
| OpenAI API + 标准 MCP 上行 | 修正后采纳 | 增加模型兼容 profile 与各域 MCP facade，同时保留管理面、原生查询与状态 API；拒绝无边界的“100% 兼容” |
| `ModelPlugin` SPI | 采纳 | 与 `ModelProviderSPI v1` 对齐，统一 chat/responses/embed/rerank 的内部调用；rerank 仍是 ARS/provider 能力而非 OpenAI 标准 |
| 三域合并的 `ContextPlugin` | 不采纳 | 仅抽取 envelope、错误、能力、revision、事件约定；Knowledge/Ontology/Memory SPI 和存储继续独立，避免最低公分母抽象 |
| 独立 `ToolPlugin` 替代六域 SPI | 修正后采纳 | 只把普通 REST 工具适配为 MCP 域内的一种 provider profile；Skill 制品和其他五域不经过 Tool SPI，ARS 不执行任意第三方脚本 |
| Python FastAPI | 采纳 | 与现有 cloud、AI provider SDK、文档和 RDF 工具生态一致；CPU/GIL 和阻塞 SDK 由进程隔离解决，不能靠 async 声明掩盖 |
| L1 YAML + Jinja2 热加载 | 修正后采纳 | 仅管理员审核/签名的受信模板，严格 schema、清空默认 globals 的受限 Jinja、不可变 revision 原子发布；YAML/编译/渲染放进可杀死的独立沙箱进程，禁止任意网络、文件和 Python 执行 |
| L2 `.apkg` + uv + UDS 蓝绿池 | 修正后采纳 | 离线 wheel/digest/SBOM/签名、平台标记解决供应链与依赖冲突；不可信插件和 stdio 另以独立 UID/GID、namespace、seccomp、私有 tmp 和受控 IPC 建立 OS 安全边界 |
| 宿主受控出网与凭据模式准入 | 修正后采纳 | 按域/provider/caller 隔离连接池和 egress，逐跳防 SSRF；涉及 credential 的未经审核 L2 原始/可逆响应只能使用 egress proxy 持有私钥、上游强制验证的 DPoP/mTLS sender-constrained credential；DPoP proof 必须绑定 method、完整目标 URI、query、语义 header、body 摘要和 `ath`，上游必须在产生任何可反射响应前原子消费 `jti`，并在 proof 接受窗口内拒绝重复 `jti`（资源服务器还须覆盖 token 生命周期），服务端 nonce 不能替代该去重，proxy 仅在经验证的合同内执行有界 nonce 挑战；代理对失败响应按允许列表剥离 token/proof 反射，不能依赖上游不反射；无 sender constraint 时只能改为 `HOST_ADAPTER + NARROW_SCHEMA`，`credential_kind=NONE` 公开路径不要求 sender constraint；无幂等合同的副作用 endpoint 在准入时拒绝；静态长期密钥只能由受信宿主持有并由其完成完整上游协议，插件只接收不可逆窄结果 |
| Manifest 注册与 URN 权限清单 | 采纳 | ARS 启动时注册不透明 URN、action、Hook 和 microfrontend metadata；Foundation 将其当通用数据，不硬编码 AI 概念 |
| PDP/PEP 分离 + 本地 Hook | 采纳 | PDP 负责版本化策略配置，PEP 在 ARS 进程内执行；决策缓存带 revision 和过期时间，Foundation/日志故障不阻塞普通资源调用 |
| Context Envelope 强制透传 | 修正后采纳 | 由入口认证后生成规范 envelope，内部跨 API/worker/plugin 透传；不转发原始用户 JWT 给 provider，不信任客户端自填 tenant/caller |
| OTLP 异步观测 | 采纳 | 本地有界队列批量上报，日志后端故障只丢弃或采样可丢失观测数据，绝不阻塞资源主链路 |
| Portal 微前端 + 独立 WebUI | 采纳 | 同一 ARS UI 支持两种壳；动态 remote 需要签名、权限、API/Shell 版本约束，第三方视图额外隔离 |
| 80/20、200ms、UDS<0.2ms、100% 内存回收 | 修正后采纳 | 仅作为待压测分布、工程预算或操作系统回收进程内资源的优势，不作为跨硬件、跨插件的普遍 SLA；长连接也不透明迁移 |

## 1. 协议基线与证据规则

### 1.1 证据等级

- **A 级**：正式标准或协议官方仓库，例如 MCP、W3C、OIDC、RFC；用于规范性行为。
- **B 级**：开源项目官方文档或仓库；用于说明可抽象的能力和 provider 适配范围，不据此宣称行业标准。
- **C 级**：本项目设计决策；统一使用 `ARS` 前缀、显式版本和能力协商。

外部 provider 版本在实施时固定 digest，并以契约测试为最终准入条件。文档能证明“存在某能力”，不能证明“所有版本行为一致”。

### 1.2 MCP 最新稳定版核实

2026-11-20 实际访问 `https://modelcontextprotocol.io/specification/latest` 返回并落到 `2026-07-28`；访问 `2026-11-18` 版本 URL 返回 404，故不把后者或 draft 当成稳定版。实现不得依赖可变的 `latest` 别名，而应锁定 `2026-07-28` schema 与测试向量。

| 主题 | 本设计采用的官方基线 |
|---|---|
| 总规范与变更 | [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28)、[changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog) |
| 版本与能力 | [Versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning)、[Discovery](https://modelcontextprotocol.io/specification/2026-07-28/server/discover) |
| 传输 | [Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)、[stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio) |
| 服务器能力 | [Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)、[Resources](https://modelcontextprotocol.io/specification/2026-07-28/server/resources)、[Prompts](https://modelcontextprotocol.io/specification/2026-07-28/server/prompts) |
| 通用行为 | [Pagination](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/pagination)、[Cancellation](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/cancellation)、[Progress](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/progress)、[Subscriptions](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/subscriptions)、[MRTR](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr) |
| 安全 | [Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)、[Security Considerations](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations) |
| 结果与缓存 | [Caching](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching)、冻结的 `schema/2026-07-28/schema.ts` |
| 可选异步 | [Tasks extension 概览](https://modelcontextprotocol.io/extensions/tasks/overview)、[Tasks 2026-07-28 正式规范](https://github.com/modelcontextprotocol/ext-tasks/blob/main/specification/2026-07-28/tasks.md) 与冻结 schema |

**2026-07-28 的关键变化必须进入实现设计：**

1. 现代版没有 `initialize` 协商握手。每个请求在 `_meta` 声明 `io.modelcontextprotocol/protocolVersion`，HTTP 还携带 `MCP-Protocol-Version`；不支持时返回 `UnsupportedProtocolVersionError`，错误码 `-32022` 并带支持版本列表。
2. 服务器必须实现 `server/discover`；客户端可选择先发现，也可直接请求后处理版本错误。客户端在每次请求的 `_meta` 声明 client capabilities，服务器通过 `server/discover` 声明 server capabilities；serverInfo 可随结果 `_meta` 返回，但只是自报身份，不参与安全决策。扩展只有双方都支持时才能启用。
3. 现代 Streamable HTTP 是单 POST endpoint，响应可以是 `application/json` 或请求级 SSE；移除了 GET stream 和协议级 session。长寿命变更通知走 `subscriptions/listen`。
4. 现代 HTTP 中关闭 SSE 响应流就是取消，不发送旧式 `notifications/cancelled`；stdio 仍发送取消通知。现代版不支持用 `Last-Event-ID` 恢复 SSE。
5. 服务器向客户端请求输入使用 MRTR 的结果形态，而不是在请求 SSE 上任意发送反向 JSON-RPC request。
6. Tasks 是可选扩展 `io.modelcontextprotocol/tasks`，当前正式版只增强 `tools/call`，有 durable task handle、轮询、取消与中间输入；客户端未在该请求声明时不得返回任务结果。Tasks 通知是 MAY，首版只实现轮询。
7. 2026-07-28 已把 Roots、Sampling、Logging 标为 Deprecated，新实现不建立新依赖；旧版接入只在旧协议适配器保留。HTTP+SSE 旧传输不再作为新接入方式。

本文在 MCP 表格中单独标注“官方 MUST/SHOULD/MAY”与“ARS 决策”。没有官方依据的 alias、聚合缓存、任务映射、持久化和路由规则均为 ARS 决策，不冒充 MCP 标准；MCP 的 Tasks `ttlMs` 是任务生命周期，Caching 的 `ttlMs` 是结果新鲜度提示，两者不得共用存储字段或缓存逻辑。

### 1.3 其他协议与开源抽象来源

| 资源 | 核实来源与抽象结论 |
|---|---|
| Skill | [Agent Skills specification](https://agentskills.io/specification) 定义 `SKILL.md`、frontmatter、目录和渐进披露；[agentskills/agentskills](https://github.com/agentskills/agentskills) 提供规范与 `skills-ref` 校验器；[anthropics/skills](https://github.com/anthropics/skills) 展示目录制品及 API 上传入口。它证明有公开**格式规范**，不证明存在统一的跨厂商远程管理与调用协议 |
| 知识库 | [RAGFlow](https://github.com/infiniflow/ragflow) 与 [RAGFlow 数据文档](https://ragflow.io/docs/dataset_overview)；[Dify](https://github.com/langgenius/dify)、[Dify 检索 API](https://docs.dify.ai/en/api-reference/knowledge-bases/retrieve-chunks-from-a-knowledge-base-test-retrieval) 及其知识库、文档、chunk、索引任务 API。抽象交集是数据集、文档版本、chunk、摄入任务、检索与引用，不是某个产品的 pipeline |
| 本体库 | [RDF 1.1](https://www.w3.org/TR/rdf11-concepts/)、[SPARQL 1.1 Protocol](https://www.w3.org/TR/sparql11-protocol/)、[OWL 2](https://www.w3.org/TR/owl2-overview/)、[SHACL](https://www.w3.org/TR/shacl/) 是 W3C Recommendation；[RDF 1.2](https://www.w3.org/TR/rdf12-concepts/) 当前为 Candidate Recommendation Draft，[SPARQL 1.2](https://www.w3.org/TR/sparql12-query/) 当前为 Working Draft，故稳定基线仍是 1.1 |
| 本体 provider | [Apache Jena Fuseki](https://jena.apache.org/documentation/fuseki2/) 提供 SPARQL 1.1 服务，[Jena SHACL](https://jena.apache.org/documentation/shacl/) 提供校验；[Eclipse RDF4J Repository API](https://rdf4j.org/documentation/programming/repository/) 支持本地、HTTP 和通用 SPARQL endpoint；[Virtuoso SPARQL](https://docs.openlinksw.com/virtuoso/rdfsparql/) 是另一外部实现示例 |
| 记忆 | [Mem0](https://github.com/mem0ai/mem0) 提供 user、session、agent 多层记忆与 add/search；[Graphiti](https://github.com/getzep/graphiti) 提供 episode、带时效事实、来源与混合图检索。其官方 README 也明确 Graphiti 是图框架而非完整记忆产品，因此适配器必须声明能力缺口 |
| 模型 | [OpenAI API 文档](https://platform.openai.com/docs/api-reference) 是兼容 profile 的对照来源之一；[vLLM](https://github.com/vllm-project/vllm) 提供 OpenAI-compatible API 与嵌入/检索模型能力；[LiteLLM](https://github.com/BerriAI/litellm) 提供 OpenAI 格式的多 provider 网关及 responses、chat、embeddings、rerank 等端点。OpenAI-compatible 是兼容惯例，不是跨厂商正式标准，也不存在可据以承诺通用 rerank 的 OpenAI 标准端点 |

除“最新稳定 MCP”外，本文不对上述开源项目宣称未经核实的最新版本号。实施锁版时需重新核对 release、许可证、安全公告与 SPI 能力。

## 2. 总体架构与模块边界

### 2.1 逻辑架构

```mermaid
flowchart TB
    Browser["管理用户浏览器"]
    Portal["公共 Portal 壳"]
    MicroUI["ARS 微前端或独立 WebUI"]
    Caller["omni-agent cloud 或其他 Agent 平台"]
    Edge["入口网关与负载均衡"]
    API["无状态 FastAPI API"]
    Kernel["共享内核"]
    SDK["内嵌 Foundation SDK 与本地 PEP"]
    Domains["六个独立资源域"]
    Worker["独立任务 worker"]
    L1["L1 受信声明式 REST 执行器"]
    L1Render["L1 可杀死渲染沙箱进程池"]
    Plugin["L2 插件宿主与每实例 OS sandbox"]
    Runner["stdio 托管运行器与每实例 OS sandbox"]
    Egress["按域分区的受控出网层"]
    Foundation["公共 IAM 组织与策略 PDP"]
    Observe["公共 OTLP 观测与审计投影"]
    DB["PostgreSQL 事实源"]
    Cache["Redis 易失缓存"]
    Bus["NATS 事件与任务投递"]
    Object["S3 对象与制品"]
    Providers["默认和外部 provider"]

    Browser --> Portal
    Portal --> MicroUI
    MicroUI --> Edge
    Caller --> Edge
    Edge --> API
    API --> Kernel
    API --> Domains
    API --> SDK
    Domains --> Kernel
    Domains --> SDK
    Worker --> SDK
    Kernel --> DB
    Kernel --> Cache
    Kernel --> Bus
    Domains --> Object
    Domains --> Worker
    API --> L1
    Worker --> L1
    L1 --> L1Render
    L1 --> Egress
    API --> Plugin
    Worker --> Plugin
    Plugin --> Egress
    Egress --> Providers
    Domains --> Plugin
    Runner --> Egress
    Worker --> Runner
    SDK -.->|Manifest 注册与对账| Foundation
    Foundation -.->|签名 URN 权限与 Hook revision| SDK
    SDK -.->|有界异步 OTLP| Observe
    Kernel -.->|持久审计事件异步投影| Observe
```

`Kernel` 只包含身份与 caller、策略、审计、插件运行、任务、事件、配额、密钥引用和可观测性。`Foundation SDK` 是通用底座的客户端适配层，不变成第七个资源域，也不接管六域 repository。领域模块不得把自己的实体塞进内核；内核也不得出现 `KnowledgeService`、`McpService` 等共享大服务。任务与事件在内核中是公共契约、运行库和只读投影，不是集中接管六域写入的大表；每个域的命令、幂等、任务执行记录和 outbox 必须与该域业务状态存放在同一个数据库事务边界内。

L1 的 SPI 编排与 HTTP executor 位于受信 API/worker，YAML 解析、Jinja 编译和渲染位于独立可杀死沙箱进程池；L2 是不可信代码的独立 OS sandbox。二者不共享一个无界 `httpx.AsyncClient`。L1 与 L2 都经按域、provider、caller 和 credential scope 分区的出网层，使用独立连接池、超时、并发和背压。L1 只处理声明式单次 HTTP 映射，复杂签名、多步状态、长流、专属 SDK 和 stdio 必须进入 L2 或专用 runner。

### 2.2 进程与故障隔离

| 单元 | 状态要求 | 扩缩容与隔离 |
|---|---|---|
| `ars-api` | 无本地持久状态，请求上下文可重建 | 按域设置连接池、并发舱壁和超时；水平扩容 |
| `ars-worker` | 任务状态在数据库，进程只持临时执行上下文 | 按域和任务类型拆队列、worker pool，避免摄入任务占满模型调用 |
| L1 执行器 | API/worker 只持已验证模板描述、不可变 revision 和有界 IPC 客户端，请求间无隐藏渲染状态 | 按域隔离队列与连接池；不在 API/worker 内编译或渲染 Jinja |
| `ars-l1-renderer` | 每个执行单元只处理一次 YAML 解析/编译或有界渲染 | 独立沙箱进程池；CPU、wall-clock、内存、IPC 输出硬上限，超时/超内存/超输出销毁整个进程并重建 |
| `ars-plugin-host` | L2 provider 配置有 revision，运行态可重启 | 每个 `.apkg` 独立环境；不可信实例必须使用 `UntrustedPluginSandboxProfile v1`，以每实例独立 UID/GID 与 user/PID/mount/IPC/network namespace 为强制项；容器或微 VM 只能作为实现这些控制项的手段，不能替代任何一项。不跨 caller 共享可访问的 IPC、文件或 socket |
| `ars-stdio-runner` | stdio 子进程是有状态后端，状态有持久 lease 和归属记录 | 独立节点池；每个不可信 `(caller、server、credential scope)` 实例使用与 L2 同级的每实例 OS sandbox 和私有 tmp |
| `ars-web` 与 BFF | 浏览器会话在服务端，可有共享会话存储 | 不保存 provider 明文密钥；只暴露管理 API |
| 数据服务 | PostgreSQL、S3、NATS 各有持久职责，Redis 可丢 | 不用本地磁盘保存唯一事实；共享集群按第 7.5 节划分一致性 |

一个域不可用时，入口只拒绝该域请求；其他域继续使用独立池。共享身份数据库不可用会影响新鉴权，这是明确的共同依赖，不能用“六域完全无共同故障”作虚假承诺。L1 受信不代表无资源风险，因此它也有每域舱壁和进程外资源硬隔离；L2 进程退出可由操作系统回收该进程拥有的内存和句柄，但仍须清理子进程、临时文件、外部任务与其他进程外副作用。uv 环境、非 root 或只读根文件系统单独都不构成不可信插件之间的安全边界。

### 2.3 依赖规则

1. `domains/*` 只能依赖 `kernel` 的横切接口和自己的领域包，禁止横向 import 另一个域的 infrastructure 或数据库表。
2. 跨域能力只能经版本化 application contract。例：知识库需要 embedding 时依赖自己的 `EmbeddingPort`，部署层可绑定模型域 adapter，也可绑定独立 embedding provider。
3. 跨域调用必须携带完整 `InvocationContext`，有独立超时、配额和熔断；失败不自动降级成另一个域的数据。
4. 禁止跨域数据库 join 和分布式数据库事务；跨域 saga 每步可补偿或进入人工对账。
5. 依赖方向在 CI 用 import-linter 等静态规则验证，数据库账号权限验证无法跨域读表。
6. Foundation SDK 只接受通用 URN、action、Hook、envelope 和观测接口；禁止在底座包中出现六域 service、schema 或数据库 entity。ARS 侧由 adapter 把领域 action 映射为不透明 URN，反向不推导领域对象。
7. Foundation SDK 是 ARS 的强制、锁版外部依赖，生产部署必须包含兼容版本的 Foundation。开发/测试可以注入 contract fixtures 验证 adapter，但 fixture 与真实 SDK 必须遵守同一契约和 conformance 套件，不得形成可交付的本地 Foundation、可选依赖或第二运行 profile。
8. Foundation/SDK 契约是 ARS M0 的前置交付物；契约冻结后 ARS 可并行开发，但 ARS M1 退出前必须通过 SDK conformance，SDK 或 Foundation 缺失时不得宣称可生产交付。

### 2.4 Foundation 注册、策略与故障语义

**强制前置**：生产部署门禁必须校验 Foundation 与 Foundation SDK 的 contract version、artifact digest 和 conformance 结果；任一不满足即不是可交付生产版本。ARS 可以独立于 Agent 内核部署，但不能独立于 Foundation 生产部署。

**Manifest 注册**：ARS 发布物内置签名的 `foundation-manifest.json`，包含 `manifest_schema_version、service_id、service_version、URN resource/action 清单、Hook point、API contract version、microfrontend metadata`。启动时 SDK 注册并周期对账，Foundation 只保存和展示这些通用描述，不理解 Skill、MCP 等字段的业务含义。注册失败有界重试，不阻止已配置资源调用；独立 WebUI 仍可用，Portal 可显示版本未注册或视图不可用，不能以“注册成功”代替鉴权。注册失败只允许已部署 Foundation 的连接故障降级，不代表 ARS 可在无 Foundation 或未通过 SDK conformance 时启动生产流量。

**PDP/PEP 分离**：管理面在 Foundation 配置通用策略和跨角色审批，PDP 按签名 `policy_revision` 下发；ARS 的 Foundation SDK 在本地内存 PEP 执行 allow/deny、字段过滤和 `approval_required` 等有限决策，不在每次调用请求远程 PDP。策略快照包含 subject/caller/action/资源条件、有效期、签发者与摘要，载入前验签和校验 schema，并持久化最后一份已验证快照供进程重启后在原有效期内使用。运行态 `approval_required` 只返回明确结果，由调用方完成 HITL；管理态跨角色审批才进入 Foundation 的异步 OA，审批回调是带版本的命令，不绕过 ARS 本地授权复核。

**降级边界**：普通资源调用使用未过期且与请求授权上下文匹配的本地策略；PDP 短暂不可用不阻塞，但没有已验证策略快照时一律 fail-closed。过期后不得无限使用旧策略，安全敏感写、首次发布、secret/插件变更和明确要求 fresh decision 的 action fail-closed；普通只读是否允许短期 stale 由 action 的显式策略决定并记录降级指标。身份吊销列表与策略一样有最大陈旧时间，不能把“异步底座”理解为永久离线授权；MCP Task 是明确例外，必须按第 5.2 节同步读取 identity primary 的 `TaskAuthorizationRevocationFence`，不得使用该陈旧窗口。上述降级均以 Foundation/SDK 已部署且契约仍可验证为前提，不得转化为无 Foundation 部署或忽略 SDK 失败。

**审计与 OTLP**：领域审计事实先随本地业务事务或本地持久 outbox 保存，再异步投影到公共分析模块；trace/metric/log 经有界 OTLP 队列批量发送。OTLP 后端故障时按指标优先级采样或丢弃观测数据并暴露本地 dropped 计数，绝不因日志拥塞阻塞或失败资源调用；审计投影落后与审计事实丢失必须区分，中央页面显示 source revision 和投影延迟。

## 3. 用户、调用方与授权模型

### 3.1 核心身份

| 概念 | 定义 | 能否作为授权主体 |
|---|---|---|
| `tenant` | 管理、账单和组织边界 | 间接，通过 membership 与策略 |
| `caller` | 一等资源隔离边界，例如智能体 A 平台 | 是，由凭证映射，不能由请求头自称 |
| `user` | 外部 IdP 的 `(iss, sub)` 映射到内部用户 | 是，需具有 tenant/caller 授权 |
| `caller_client` | Foundation 签发的 caller 机器客户端身份；ARS 只保存资源侧 caller 绑定 | 是，只能经 Foundation 凭证映射到一个 caller |
| `end_user` | caller 内端用户主体，表示为 `(end_user_issuer, end_user_subject)` | 是，仅当由已验证 `ActorContext` 声明 |
| `agent_id` | caller 内业务标签与资源 scope，表示为 `(agent_issuer, agent_id)` | 仅作为已验证 `ActorContext` 的受限 scope；自身不是凭证 |
| `execution_session` | 一次终端或 agent 会话，表示为 `(session_issuer, session_id, session_epoch)` | 仅当由 ARS 服务端会话或已验证 actor assertion 派生；不是登录态本身 |
| `delegation_chain` | 从认证 subject 到当前 actor 的签名委托链 | 是，仅当每一跳 issuer、audience、key、scope 和 expiry 均已验证 |
| `provider_grant` | caller 对某上游 OAuth provider 的授权 | 否，只用于上游访问且严格绑定配置与 subject |

所有资源所有权键均为 `(tenant_id, caller_id)`。`tenant_id` 从 caller 记录派生，不接受第二个独立传入值。机器调用的 `end_user_id` 是 caller 内部主体；若需要映射 ARS 用户，必须显式建立绑定，不能仅凭相同 email 合并。

同一 caller 内的子身份不是天然可信：`end_user`、`agent`、`session` 和 `delegation_chain` 若要参与 ACL、缓存键、任务 owner 或错误语义，必须由认证边界产生的 `ActorContext` 声明；请求体、query 或 header 中的同名字段只是提示。没有可信 actor 证据时上下文降为 `CALLER_ONLY`，不能声称任何端用户、agent、session 或 delegation。

身份事实源不双写：Foundation 是用户、组织/tenant、通用角色授权、OIDC/OAuth 客户端与凭证签发、PDP 策略的唯一事实源。ARS 只拥有 caller、资源 ACL、provider grant、caller 与 tenant 的资源侧绑定，以及指向 Foundation 身份的本地映射。ARS 的 user/membership/policy/caller_client 表是带来源 revision 的授权投影或资源绑定，不提供绕过 Foundation 的身份、客户端或凭证写入口；caller 与资源授权写只进入 ARS。两类写通过公开 API/事件投影组合，不做跨库分布式事务。

URI 中的 `caller_id` 或 `caller_alias` 必须与认证凭证绑定的 caller 一致；用户委托 token 还须通过 membership 与授权检查。任何 `X-Caller-Id` 都只能用于路由提示，不能覆盖 token 或 session 中的 caller。

### 3.2 浏览器 SSO

- Foundation IAM/组织模块提供或代理企业 OIDC SSO，ARS BFF 只保存本地用户映射、membership 与 caller 授权；Portal 壳和独立 WebUI 使用同一授权码流程，不各建一套用户体系。
- 使用 OIDC Core 1.0 Authorization Code Flow + PKCE，PKCE 只允许 S256，禁止 implicit 和 resource owner password flow。依据为 [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html)、[RFC 7636](https://www.rfc-editor.org/rfc/rfc7636) 与 [OAuth Security BCP RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)。
- BFF 作为 confidential client，校验 `state`、`nonce`、精确 redirect URI 和 PKCE verifier；ID Token 校验签名、`iss`、`aud`、`exp`、`iat`、`nonce`。
- JWKS 从已验证 issuer metadata 获取，缓存键为 `(iss, kid)`，算法 allowlist，处理 key rotation；未知 `kid` 限频刷新，禁止把 token 的 `jku` 当下载地址。
- 浏览器只持有 `HttpOnly + Secure + SameSite` 服务端会话 cookie，不把 IdP token 放入 localStorage；管理写操作做 CSRF 防护。
- SSO ID Token 只用于用户认证，不作为 caller API token；登出或禁用后撤销 ARS 会话，正在输出的管理流在下一次权限检查处终止。

### 3.3 调用方认证与委托

1. **机器调用**：OAuth2 client credentials 由 Foundation 统一提供或代理其背后的企业授权系统，优先 `private_key_jwt`，也支持受控 secret。ARS 不自建授权服务器、不签发替代 Foundation 的 caller 凭证，也不接受其他 issuer 作为可选生产 profile。ARS 按已认证 `client_id` 或 introspection 结果查资源侧 caller 绑定；校验 Foundation 约定的 issuer、audience、scope、时效和签名，或调用 opaque token introspection。本地 JWKS/introspection 缓存有界且有最大陈旧时间，不能每次资源调用同步依赖 Foundation。
2. **用户委托调用**：用户先通过 Foundation SSO 完成认证，ARS 只在其服务端会话中签发 audience 为 ARS、绑定 `user_id + caller_id + scope` 的短期委托票据，供 ARS 资源调用使用。该票据不是通用 OAuth 授权服务器能力，不改变 Foundation 的身份事实源地位。外部 SSO token 与 caller token 不可混用。
3. **ActorContext 与子身份**：同一 caller 内的 `end_user`、`agent`、`session` 和 `delegation_chain` 只能由以下受信来源进入授权、缓存键和任务 owner：
   - ARS 在已验证 Foundation SSO 会话上签发的用户委托/actor 票据：`iss=ARS-Resource`，`aud` 精确指向目标 ARS endpoint，`user_id、caller_id、end_user{iss,sub}、delegation_chain、scope、iat/nbf/exp` 均在签名载荷内；agent/session 只有在同一签名载荷或 ARS 服务端会话记录中声明时才进入 ActorContext。该 issuer 只用于 ARS 资源访问，不签发通用 OAuth 客户端凭证，也不能脱离 Foundation 身份投影独立使用。
   - 已注册 caller actor issuer 签名的短期 `CallerActorAssertion`：由 caller 控制面用私钥签发，签名载荷至少含 `iss、aud、sub、caller_id、tenant_id、workspace_scope、end_user{iss,sub}、agent{iss,id}、session{iss,id,epoch}、delegation_chain[]、scope、iat、nbf、exp、jti`。ARS 只接受 `CallerActorSigningKey` 中已登记、未撤销，且 audience、workspace、end-user issuer 和 agent scope 均允许的 `(iss, kid)`，不得从 `jku`、`x5u` 或请求体公钥自举信任。
   - ARS/BFF 根据已认证服务端会话或内部 mTLS `InvocationContext` 派生：浏览器会话记录必须绑定 user/caller/end_user/agent/session epoch，由服务端在认证时写入，后续请求不能改写。

   `CallerActorSigningKey` 至少保存 `(tenant_id、caller_id、issuer、key_id、public_key、alg、allowed_client_ids、allowed_audiences、allowed_workspaces、allowed_end_user_issuers、allowed_agent_ids/scopes、allowed_session_issuers、session_mode(SERVER_MANAGED|CALLER_ASSERTED)、state、not_before、not_after、revocation_revision)`；注册、轮换和撤销走 caller 管理 API 并审计，只允许 Foundation 授权的 `caller_admin` 执行且新 key 不得扩大既有 issuer/scope 权限。这些 key 只承载 caller 资源委托信任，不是用户、组织、角色、客户端或凭证的事实源。`CallerActorAssertion` 通过 TLS 传输，原生 API 使用 `X-ARS-Actor-Assertion`，MCP 使用 `_meta["com.omniagent.ars/actorAssertion"]`；它不转发给上游，也不进入日志。

   `SESSION_MODE=SERVER_MANAGED` 时，ARS session 记录是 session id/epoch 的唯一事实源，assertion 若声明 session 必须与记录一致；`CALLER_ASSERTED` 时必须由 assertion 提供 session id/epoch，且 key 的 `allowed_session_issuers`、`allowed_client_ids` 与当前请求一致。两种模式都不能让请求体中的 `session_id` 覆盖已验证值。

   验证至少检查 JWS 算法 allowlist、`kid`、issuer 精确匹配、audience 精确匹配、caller/tenant 与认证凭证一致、请求 workspace 在 `workspace_scope` 内、当前 authenticated `client_id` 在 `allowed_client_ids` 内、key 状态/有效期/撤销、scope 为调用方 scope 的子集、end-user issuer、agent 与 session issuer/mode 归属允许、delegation chain 每跳的 issuer/audience/key/scope/expiry 连续，以及 `iat/nbf/exp` 与最大时钟偏移。链条最终 subject 必须与 assertion 的 `sub` 一致；ARS 委托 token 的 subject 必须等于当前认证用户，caller assertion 的 signer 必须绑定当前 caller client。非 Task 资源调用可使用最多陈旧 60 秒的 issuer/key/session 撤销视图，过期或缺口 fail-closed；Task 创建与 get/update/cancel/terminal read 不适用该陈旧窗口，必须在认证后同步调用 ARS identity primary 的 `TaskAuthorizationRevocationFence.GetCurrent`，取得当前 `fence_epoch` 及精确的 key/issuer-scope/session/delegation revision、state 和已提交撤销记录，再与 MCP 域 primary 的当前 ACL/grant 共同授权。`fence_epoch`、事件或 Redis 删除只用于发现和失效，不能单独构成 allow；任何无法取得 fence、事实行不一致、撤销缺口未补齐或必需策略快照已过期的情况都在查询 task 前统一 fail-closed，不得使用本地旧授权缓存。

   fence 的必需事实按 `ActorContext.source` 条件化：`CALLER_ASSERTION` 至少要求当前 assertion key、issuer scope、声明 session 与每跳 delegation 的精确事实；`ARS_DELEGATION_TOKEN`/`SERVER_SESSION` 要求对应签名 key、session epoch 和 delegation 事实；`CALLER_ONLY` 只要求认证 caller/client、当前 ACL/grant 与 caller 级撤销事实，不伪造也不要求 actor key/session/delegation 行。缺少该 source 所需的任一事实即失败；存在额外无关事实不影响结论。

   缺省或不携带上述证据时，`ActorContext` 为 `CALLER_ONLY`，只能使用 caller 级主体；它不能创建或读取绑定 end-user/agent/session/delegation 的任务。请求中的同名字段只能作为 hint：省略时使用已验证 ActorContext，显式出现时必须完全相等；不匹配在任何授权或任务读取前拒绝，不能进入 binding、缓存键或“已验证”审计字段。`actor_context_not_after = min(assertion exp、session 绝对到期、每一跳 delegation exp)`；`CALLER_ONLY` 取任务授权策略最大生命周期，没有有限上限时不得创建 task。对 Task 方法，外部统一按不存在或已清理 task 返回；其他资源也不返回 hint、issuer、key 或 session 的差异，只按该资源既有的 404/403 策略映射。

   该模型的信任边界是 `CallerActorSigningKey` 的注册与私钥保管：受信 caller issuer 被攻破时，可在其 `allowed_*` scope 内冒充端用户、agent 或 session，ARS 不能仅靠验签区分；通过最小 scope、key 轮换/撤销、session epoch、短有效期、审计和 caller 隔离限制影响范围，但不能把“已签名”表述为零信任。跨 caller 的隔离仍由 caller 凭证和 ARS 数据边界保证。
4. **上游 OAuth**：每个 `provider_grant` 绑定 `(tenant_id, caller_id, provider_config_id, subject_id, upstream_issuer, upstream_resource)`。caller 的 token 不转发给上游，上游 token 也不用于 ARS 鉴权。

MCP 上游授权遵循 [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) Protected Resource Metadata 和 [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) Resource Indicators；`resource` 是上游 MCP canonical URI，不是 ARS URI。MCP 2026-07-28 引用的是 OAuth 2.1 draft，不将其误写为已发布 RFC。

### 3.4 授权与防 IDOR

- 角色包括 `tenant_admin`、`caller_admin`、`resource_editor`、`invoker`、`viewer`、`auditor`；ABAC 再限制资源、action、环境、数据敏感级与 agent scope。
- ARS Manifest 将上述 action 注册为 Foundation 不透明 URN 权限项，例如 `urn:ars:<domain>:<resource>:<action>`；URN 是权限标识，不是 provider 路由或跨 caller 资源主键。本地 PEP 将 URN 决策与数据库 CallerScope/RLS 叠加，任何一层 allow 都不能绕过另一层。
- 所有 domain repository 方法必须接收 `CallerScope`，不能使用先按 UUID 查、再在 Controller 比较所有权的模式。
- 业务主键内部生成，但数据库唯一键和外键带 caller，例如 `UNIQUE(caller_id, id)`、`FOREIGN KEY(caller_id, parent_id)`；UUID 不代替授权。
- PostgreSQL RLS 作为第二道防线，事务内分别设置 `SET LOCAL app.tenant_id` 与 `SET LOCAL app.caller_id`，实现时使用参数化 `set_config`；migration 与运维账号单独管理，应用账号不能绕过 RLS。
- 跨 caller 或无权知道存在的资源返回 404；已知道资源但 action 不足可返回 403，策略需统一，避免错误 oracle。
- 服务端在鉴权后生成规范化 `ActorContext`、`ActorVerificationEvidence` 与 `EffectiveAuthorizationContext`。`ActorContext` 的稳定字段集合在 M0 冻结为：`actor_context_schema_version、source(ARS_DELEGATION_TOKEN|CALLER_ASSERTION|SERVER_SESSION|CALLER_ONLY)`、actor issuer/subject、authenticated client、end_user(issuer,subject)、agent(issuer,id)、session(issuer,id,epoch)、稳定的有序 delegation chain（`grant_ref、issuer、subject、audience、scope digest、expires_at`）、assertion audience/key id/fingerprint/scope digest、`actor_context_not_after`。`verified_at、observed_at、assertion jti、access token jti、introspection 观测时间/指纹、验签库版本、实例/请求 ID` 明确不进入该稳定集合。`actor_context_digest = SHA-256("actor-context/v1" || JCS(ActorContext 稳定字段))`；JCS 输入只含上述已命名字段，字段缺失与显式 `null` 不同，数组顺序按 schema 固定，算法使用 [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)。上述短期/验证时点字段只进入 `ActorVerificationEvidence`、`actor_verification_evidence_digest = SHA-256("actor-verification-evidence/v1" || JCS(...))` 或审计；原始 assertion/access token `jti` 不写入长期对象，`EffectiveAuthorizationContext` 只保存由当前 token 派生的 `credential_generation_digest`（不可逆、随 jti 改变）与稳定 introspection 指纹，不保存原始 jti。`authz_context_hash` 是该上下文带 schema version 的规范化摘要，包含稳定 ActorContext 与 `credential_generation_digest`，但不含 `verified_at/observed_at` 或原始 jti；同一机器凭证更换 access token、断言、end_user、delegation 或 agent/session 后必须得到不同键。请求 hint 不匹配不会产生第二个授权上下文，而是在进入 owner 比较前拒绝。
- `authz_context_hash` 包含短期凭证代际，适合请求级缓存和 admission，不能直接作为跨 token 轮换的长期任务 owner 键。长期对象还必须从同一已认证上下文派生 `task_owner_identity_digest`，至少覆盖 tenant、caller、workspace、domain、actor source/issuer/subject、authenticated client、end_user issuer/subject、agent issuer/id、session issuer/id/epoch、稳定 delegation chain digest、有效 action/resource scope 和固定的 provider revision；assertion 的 key id、`jti`、`iat/exp`、delegation 验证 key，access token 的 `jti`、introspection 指纹、签发/过期时间不进入该稳定摘要。同一 issuer/subject/scope 下的合法 key rotation 保持 owner 不变；session epoch 变化属于 owner 交换。
- 长期对象仍保存原始 `acl_revision`、`policy_revision`、`membership_revision`、`authorization_facts_digest` 和原始 `authz_context_hash` 作为创建基线与审计证据。每次操作先比较稳定 owner 摘要，再按当前签名策略/ACL/撤销事实重新授权；仅 caller/workspace 相同、仅凭证刷新或只替换 token 而没有稳定主体一致，都不构成 owner match。
- 知识和 provider 响应缓存键包含 `actor_context_digest、actor_verification_evidence_digest、authz_context_hash、provider revision、domain、resource、query、protocol version`；记忆缓存还必须包含其完整 memory scope。任务、事件、审计、配额和对象 key 同样带 caller。无法证明响应只由该完整键决定时禁止共享响应缓存，只允许私有无缓存或调用级缓存；日志只记录摘要，不记录原始敏感属性。
- provider 返回的外部 ID 只能经当前 caller 的映射表解析；不能将上游裸 ID 作为全局主键，防止两个 caller 使用同一上游账号时串数据。
- secret reference 禁止跨 caller 解析。对知识、记忆、本体等有状态资源，两个 caller 绑定同一上游逻辑数据集默认拒绝；仅凭不同 ARS 配置 ID 不能形成隔离。确需共享物理上游时，provider 必须支持可验证的服务端 namespace/ACL，并通过跨 caller 契约测试，否则应创建独立上游数据集。

### 3.5 Context Envelope 与跨模块透传

Foundation SDK 在认证和本地 PEP 之后生成规范 `ContextEnvelope`，而不是把客户端自填 header 当成可信身份。最小字段为 `schema_version、request_id、tenant_id、caller_id、authenticated_principal、credential_fingerprint、actor_context_digest、actor_source、actor_issuer、actor_key_id/fingerprint、actor_verification_evidence_digest、verified_delegation_chain、end_user{issuer,subject}、agent{issuer,id}、session{issuer,id,epoch}、actor_context_not_after、authz_context_hash、policy_revision、deadline、idempotency_key、traceparent`；`actor_context_digest` 只覆盖第 3.4 节冻结的稳定字段，`verified_at`、`observed_at`、`jti` 等只进入 `actor_verification_evidence_digest` 或审计。原始 access token、User-JWT、CallerActorAssertion、secret 和 provider key 不进入 envelope。

| 边界 | 透传方式 | 信任与兼容约束 |
|---|---|---|
| OpenAI-compatible 入口 | 从 ARS API key/OAuth token 和 token 内已验证 actor claims 派生；W3C `traceparent` 可选 | 凭证必须绑定唯一 caller；没有 actor claims 时为 `CALLER_ONLY`，请求字段不能提升为子身份；不要求自定义身份头，`model` 不承载 caller 或路由秘密 |
| ARS 原生 REST/SPARQL | 从已签名 `CallerActorAssertion`、ARS 委托 token 或服务端会话派生；显式 agent/session/end user 字段仅作 hint | URI/body 中 caller 必须与凭证一致；hint 与 ActorContext 不匹配即拒绝；SPARQL 标准 payload 不增加私有身份语义 |
| MCP | 从 endpoint token 和 `_meta` 中的签名 actor assertion 派生；内部另转签名 metadata | 不要求普通 MCP client 填写 ARS envelope，也不覆盖官方 `_meta`；只有需要子身份隔离的 caller 才携带 assertion；上游 MCP 只获得其必需的授权上下文 |
| API/worker/L2 gRPC | 签名、短时效的 protobuf metadata 与 `traceparent`，包含 actor context 及验证证据摘要 | 每次跨进程重新验证 audience、有效期、actor issuer/key/scope 和 caller；插件不能修改身份或提升 scope |
| 事件与任务 | 通用任务持久化不含 token 的 envelope 快照及授权 revision；MCP 任务改用 `McpTaskAuthorizationBinding` 安全摘要，不保存原始 bearer 或 assertion | 执行时重新检查原始 owner、actor context、当前撤销和路由 enabled 状态，不能因旧 envelope 或同 caller 而调用已禁用 provider |

向上游 provider 只投影完成行级 ACL、end-user 过滤或上游 OAuth 所需的最小身份字段；不得把完整 delegation chain 或 ARS 用户 token 默认转发给第三方。trace 只带 W3C context 和摘要，日志不记录 envelope 的敏感属性。这样既能做跨模块行级鉴权与账单归因，也避免 Foundation Envelope 变成新的凭证泄漏通道。

## 4. 北向协议公共约定

### 4.1 API 风格

| 接口 | 用途 | 版本策略 |
|---|---|---|
| `/api/v1/callers/{caller_id}/...` | 六域管理、原生调用与 ARS 扩展 | URI 主版本只在不兼容时升级；域内另有 `protocol_version` |
| `/openai/v1/...` | 经兼容矩阵验证的模型 OpenAI-compatible profile | profile 独立版本化并记录对照基线；不支持端点不出现在 capabilities，不宣称全量兼容 |
| `/mcp/{caller_alias}/{workspace_alias}` | 原生 MCP gateway 与各领域 MCP facade 聚合 | 由 MCP 官方版本头和 `_meta` 协商，不用 ARS REST 包装 |
| `/api/v1/callers/{caller_id}/ontology/datasets/{id}/sparql` | 标准 SPARQL 1.1 Protocol over HTTP | 标准协议版本与 ARS 管理 API 版本分别演进 |
| `ars.spi.v1` gRPC | 内核与 provider 插件 | Protobuf package 主版本；minor 只做兼容性新增 |
| SSE | 模型 token、MCP 请求流、任务通知 | 事件 schema 有 `type` 和 `version`；未知扩展可忽略，未知核心类型报错 |

REST 只统一资源命名、认证、分页、幂等、任务和错误惯例，不统一六域 payload。内部服务间不强制再套 REST；gRPC 只用于 SPI 和明确的内部高性能流。北向因此分为**管理/原生面**与**标准调用面**，二者调用同一领域 application contract 和授权策略，不维护两套互相漂移的业务实现。

#### OpenAI-compatible profile v1 冻结基线

首版只暴露 `ARS OpenAI Chat Completions Profile v1` 与 `ARS OpenAI Embeddings Profile v1`，以下矩阵就是线上契约，不再把首版字段矩阵延后为未来交付物。`ARS OpenAI Responses Profile v1` 尚未独立冻结，`POST /openai/v1/responses` 固定返回 `404 unsupported_endpoint`，不得以 Chat 字段改名、空结果或 ARS task 冒充 Responses；未来只有在另行冻结其字段、事件和 SDK 向量后才能开放。

| 证据 | 固定来源与内容摘要 | 用途 |
|---|---|---|
| OpenAI 官方 OpenAPI | 2026-11-20 核实 `https://raw.githubusercontent.com/openai/openai-openapi/76a4810f6cec796923bb6f4cc874237571a6305b/openapi.json`，文档 `info.version=2.3.0`，原始文件 SHA-256 `8aeb7e3a12a4f4a2c0d42a70b69a5ae4560761f12b9ee6266ffed68ad047b261`，Git blob `4295d2ee69bd908d240ae7f6d987ea5e9562ceb3` | 请求/响应对象、endpoint、错误 envelope 和 Chat stream chunk 的对照事实源；实现仓库存放同 digest 副本 |
| OpenAI 官方文档 | [Chat create](https://platform.openai.com/docs/api-reference/chat/create)、[Chat streaming](https://platform.openai.com/docs/api-reference/chat/streaming)、[Embeddings create](https://platform.openai.com/docs/api-reference/embeddings/create)、[Models list](https://platform.openai.com/docs/api-reference/models/list) | 人类可读语义参考；与上述固定 OpenAPI 冲突时以固定 OpenAPI 和本 profile 的显式缩减为准，不跟随可变网页静默变化 |
| OpenAI 官方 Python SDK | `openai-python==3.57.0`，tag `https://github.com/openai/openai-python/tree/v3.57.0`，发行元数据 `https://pypi.org/pypi/openai/3.57.0/json`；wheel SHA-256 `f97bc74024c06ced8428b56c4a3594066709d3082779bf9d0b4b6092fbf587a8`，sdist SHA-256 `5a0a89d6a542efc85e2a8cec701ca9265b795d578c777828e10fafdf80e333b6` | 锁版 Chat、Embeddings、Models、SSE 和重试契约测试；wheel 与 sdist 均固定 digest，不使用未锁版 SDK 推断兼容性 |

OpenAI 文档或 SDK 演进时新增 profile baseline，不原地改变上述 v1。CI 从本节表格逐字段生成 golden JSON/SSE，并校验实现仓库存放的 OpenAPI 副本和 SDK 包 digest；仅证明某个南向 provider 自称 OpenAI-compatible 不能替代北向验收。

**Endpoint 与跨 profile 的 `/models` 语义**

| Endpoint | v1 行为 |
|---|---|
| `POST /openai/v1/chat/completions` | 支持下述 Chat v1 的同步 JSON 与 SSE；不创建 ARS async task |
| `POST /openai/v1/embeddings` | 支持下述 Embeddings v1 的同步 JSON，不支持 SSE 或 token 数组输入 |
| `GET /openai/v1/models` | 无查询参数时返回当前有效授权上下文下、至少满足一个已开放 profile 的可用 alias 并集；标准字段只有 `id、object:"model"、created、owned_by:"ars"`，外层为 `object:"list"、data`；出现在并集中不代表同时支持 Chat 与 Embeddings |
| `GET /openai/v1/models?profile=chat_completions` 或 `?profile=embeddings` | `profile` 是 ARS 查询扩展，可通过锁版 SDK 的 `extra_query` 传入；只返回当前 caller 已授权、路由 ready 且完整满足所选 v1 profile 的 alias。缺省并集与两个过滤视图均从同一次 capability/route snapshot 计算，其他 profile 值返回 400，不用空列表伪装支持 |

alias 对某 endpoint 未授权、未启用、不属于当前 caller 或不满足该 profile 时统一返回 `404 model_not_found`。精确能力仍由原生 `GET .../models/{alias}/capabilities` 表达，不给标准 Model object 私自增加 `profiles` 字段。`GET /openai/v1/models/{id}`、Responses、Completions、Moderations、Files、Fine-tuning、Batches、Assistants、Realtime、rerank 等未列入上表的端点均不在 v1，返回 `404 unsupported_endpoint`。

OpenAI 兼容路径不含 caller 参数，因此只接受绑定唯一 caller 的 ARS API key 或 caller-scoped OAuth token；禁止用 `X-Caller-Id`、model alias 或额外请求字段切换 caller。具有多个 caller 权限的用户必须先通过原生授权 API 换取目标 caller 的短期 token。兼容入口保持同步 JSON/SSE；ARS async task、batch、route revision 管理和扩展均走原生 API。

**Chat Completions v1 字段矩阵**

| 字段组 | 首版冻结行为 |
|---|---|
| `model` | 必填字符串，只解析为当前 caller 的公开 alias；响应 `model` 回显该 alias，实际 provider/model/route revision 仅进入原生审计，不泄漏为另一种线上 ID 语义 |
| `messages` | 必填且至少一条；只允许 `system、user、assistant` 三种 role，`content` 只接受非空字符串，消息对象只允许 `role、content`。拒绝 content part 数组、图片、音频、refusal、历史 tool call 和其他嵌套字段 |
| `max_completion_tokens` | 可选正整数；超过 alias 上限返回 400，不改写为另一上限 |
| `temperature、top_p` | 可选数值并按冻结 OpenAPI 范围校验；route revision 必须声明二者具有相同语义，否则该 alias 不进入 Chat profile |
| `frequency_penalty、presence_penalty` | 可选 `[-2,2]` 数值；不支持该语义的 route 不得进入 Chat profile |
| `stop` | 可选字符串或最多 4 个非空字符串；route 必须支持精确停止语义 |
| `n` | 仅允许省略、`null` 或 `1`；其他值返回 `unsupported_parameter` |
| `stream` | 可选 boolean，默认 false；true 时严格按下文 SSE 顺序 |
| `stream_options` | 仅 `stream=true` 时允许，且只支持 `include_usage` boolean；`include_obfuscation` 及其他键返回 `unsupported_parameter`。`stream=false` 时该字段出现即返回 400 |
| `response_format` | 仅允许省略或 `{"type":"text"}`；`json_object、json_schema` 及其他 structured output 在 v1 明确拒绝 |
| `user` | 可选字符串，仅作为审计/滥用监测标签并进入幂等 request hash；不用于认证、caller 或 end-user 授权映射 |
| 其他请求字段 | `metadata、service_tier、modalities、verbosity、reasoning_effort、web_search_options、audio、store、moderation、logit_bias、logprobs、top_logprobs、max_tokens、prediction、seed、tools、tool_choice、parallel_tool_calls、function_call、functions、prompt_cache_key、prompt_cache_retention、prompt_cache_options、safety_identifier` 以及冻结 schema 中任何未列字段均返回 400 `unsupported_parameter`，不得静默忽略 |

非流式响应只生成 `id、object:"chat.completion"、created、model、choices`，以及 usage 已知时的 `usage`。首版 `choices` 恰有一项，包含 `index:0、message:{role:"assistant",content:string}、finish_reason(stop|length|content_filter)`；不输出 logprobs、tool calls、refusal、audio 或自定义核心字段。`usage` 仅含非负整数 `prompt_tokens、completion_tokens、total_tokens`，且三者来自上游实际计量，内部 SPI 的 `unknown` 不估算成零：Chat 非流式在 usage 未知时**省略整个 `usage` 字段**，其余结果正常返回。

**Chat Completions v1 SSE 完整顺序**

1. 校验、授权、幂等 admission 和上游首次发送前失败时使用普通 HTTP 错误 JSON；一旦提交 `200 text/event-stream`，后续不得改发 HTTP 错误状态或 RFC 9457。SSE 不使用命名 `event`、`id` 或 `retry` 字段，每条业务事件为 `data: <compact JSON>\n\n`；可选心跳只能是两条 data 事件之间的 `: keep-alive\n\n` 注释。
2. 所有 chunk 复用同一 `id、created、model`，`object` 固定为 `chat.completion.chunk`。首个 chunk 的 `choices[0].delta` 为 `{"role":"assistant","content":""}`；随后是零个或多个内容 delta，每个仅含 `index:0、delta:{content:string}、finish_reason:null`。没有文本输出时仍保留首 chunk。
3. 正常内容结束后发送一个 finish chunk：`choices[0].delta={}` 且 `finish_reason` 为 `stop、length、content_filter` 之一。`stream_options.include_usage` 缺省或 false 时，所有 chunk 省略 `usage`，finish chunk 后直接发送 `data: [DONE]\n\n`。
4. `include_usage=true` 时，首/内容/finish chunk 都显式携带 `usage:null`；finish chunk 后再发送一个 `choices:[]` 的 usage chunk，usage 已知时为实际三元组，未知时固定为 `usage:null`，随后发送 `data: [DONE]\n\n`。因此未知 usage 不会伪造零值，也不会把正常流改成错误。
5. `[DONE]` 是成功的唯一终止哨兵，之后不得再有 data、usage 或错误事件。上游返回 tool call、无法映射的 delta、重复 finish 或非法 usage 时按协议适配失败处理，不猜测字段。
6. 200 与任一 SSE 字节提交后发生上游断流、取消、超时、撤销或映射错误时，先持久化终止事实，再发送单个 `data: {"error":{"message":"...","type":"server_error","param":null,"code":"stream_interrupted|outcome_unknown|invalid_upstream_response"}}\n\n` 并关闭连接，**不发送 `[DONE]`、finish 或最终 usage chunk**。锁版 SDK 会把该 error data 转为流异常；网络直接断开且无法写出错误事件时，同样不补 `[DONE]`。客户端不得把已收前缀当成完整结果或自动续写。

**Embeddings v1 输入、编码、维度与 usage**

- `model` 规则与 Chat 相同。`input` 只接受非空字符串或 `1..2048` 个非空字符串的数组，拒绝 token 数组、嵌套 token 数组、空数组和其他类型；请求 JSON 最大 1 MiB，数组顺序即输出顺序。每条及合计 token 数按 alias 冻结限制校验，超限返回 400，不截断输入。
- `encoding_format` 允许 `float`（默认）或 `base64`。`float` 的 `data[i].embedding` 是 JSON number 数组；`base64` 是同一向量按 little-endian IEEE-754 float32 连续编码后再做标准 Base64 的字符串，解码字节数必须等于 `dimensions * 4`。`data[i]` 只含 `index、object:"embedding"、embedding`，`index` 从 0 连续编号。
- `dimensions` 仅允许正整数。省略时使用 alias 在当前 route revision 固定的默认维度；显式提供时，alias 必须声明可变维度及允许范围，所有候选 route 都必须能精确输出该维度，否则在发送上游前返回 400 `unsupported_dimensions`。响应向量长度始终等于实际维度，不做客户端未请求的截断、补零或归一化。模型、维度、normalize 配置仍进入知识/记忆 index revision。
- 响应只含 `object:"list"、data、model、usage`。冻结 OpenAPI 要求 Embeddings `usage.prompt_tokens` 与 `usage.total_tokens` 为非负整数；若上游只返回向量而 usage 为 `unknown`，ARS 不填零、不省略必填 usage，也不把向量伪装成完整兼容响应，而是返回 `502 usage_unavailable`、`x-should-retry:false`，内部保留实际向量结果引用与 `usage=unknown` 供对账，且不自动重试计费调用。
- `user` 仅按 Chat 的同一审计标签规则支持；冻结 schema 未列出的其他字段一律 400 `unsupported_parameter`。

**HTTP、错误 envelope 与重试信号**

非 SSE 错误统一为 `{"error":{"message":string,"type":string,"param":string|null,"code":string}}`，`message` 脱敏且不包含上游堆栈、内部地址或 secret。映射固定为：JSON/schema/字段/输入/维度错误 `400 invalid_request_error`；认证 `401 authentication_error`；授权 `403 permission_error`；模型或端点 `404 not_found_error`；body 超限 `413 invalid_request_error/request_too_large`；同键冲突 `409 invalid_request_error/idempotency_key_conflict|idempotency_in_progress`；配额 `429 rate_limit_error/rate_limit_exceeded` 并可带 `Retry-After`；未发送到上游的内部失败可返回 `500 server_error/internal_error`；上游已执行但 usage 缺失、上游无效或结果不确定分别返回 `502 server_error/usage_unavailable|invalid_upstream_response` 或 `503 server_error/outcome_unknown`。

所有 4xx（配额 429 除外）以及已发送上游后的 502/503/504 必须携带 `x-should-retry:false`，特别是同键不同 body 的 409，避免锁版 SDK 对 409 的默认重试。429 或确认未发送的 500 可允许 SDK 重试，但是否安全仍取决于下述幂等键；网络错误和流中断不得由 ARS 自动换 provider 或重放。原生 ARS REST 继续使用 RFC 9457，两种入口共享配额、审计和不确定性事实，不强行统一线上格式。

**`Idempotency-Key` 与原响应重放**

- 该 header 是 ARS 可选扩展，长度为 `1..255`，只允许 ASCII 字母、数字、`._:-`。键空间为 `(tenant_id、caller_id、credential_id、authz_context_hash、profile、operation、key)`；跨 caller 的同字符串键互不解析、互不重放，重放前仍重新认证和授权。request hash 为 `SHA-256(profile + operation + RFC 8785 JCS 规范化后的完整已校验 JSON body)`，省略字段与显式 `null` 不同。
- 首次请求在模型域同一事务中创建幂等记录、`attempt_intent` 和 outbox，记录状态、HTTP status、脱敏响应头白名单、响应 digest、对象引用和到期时间。v1 从终态时间起保证保留 **24 小时**；过期后同键可成为新调用，调用方不得无限期复用键。
- 同键同 hash 的 JSON 已完成请求直接返回原 HTTP status 和原 decoded response bytes，不再调用上游，`id、created、model、usage` 均不变。SSE 首次执行时把实际准备发送的每个事件及正常/异常终止标记先写入有界持久 stream log，再向客户端发送；重放返回原 HTTP 200、相同 chunk/usage/error 序列和相同 `[DONE]` 有无，不续写、不重新推理。传输层 gzip 等 Content-Encoding 不属于 decoded response bytes。
- 同键同 hash 但仍处于首次执行中时返回 `409 idempotency_in_progress + x-should-retry:false`，不并发发起第二次调用。同键不同 hash 返回 `409 idempotency_key_conflict + x-should-retry:false`。首个 SSE 客户端断连时按取消/异常终止规则封存已发送前缀，后续同键只重放该终止序列，不恢复原上游流。
- 未携带 key 时，每个 HTTP 请求都是独立调用，禁止用 body hash 合并。锁版 `openai-python` 默认 `max_retries=2`，会对连接错误、超时、408、409、429 和 5xx 做至多两次自动重试；其 `_base_client.py` 虽生成单次操作内部 retry ID，但 OpenAI client 的 `_idempotency_header=None`，不会自动把它作为 `Idempotency-Key` 发往 ARS。只有调用方经 `extra_headers={"Idempotency-Key": "..."}` 显式提供的键才在同一 SDK 操作的各次 HTTP retry 中复用；新 SDK 操作必须再次提供同一键才能去重。无 key 的计费调用建议 `max_retries=0`，ARS 不因客户端没配 key 而拒绝首版兼容请求，也绝不自行盲重试上游。

`POST /api/v1/callers/{caller_id}/model-rerank` 是 ARS 原生操作，provider 的 rerank 端点只属于 SPI 适配；不得创建 `/openai/v1/rerank` 并宣称它是 OpenAI 标准。

#### 领域 MCP facade 与原生 API 的分工

MCP facade 是各域 application contract 上的薄适配器，复用第 5.2 节的 MCP 传输、alias、鉴权和审计机制，但不把其他域变成 MCP 域的数据库表，也不引入共享 `ContextService`。workspace 可以把外部 MCP server 与 ARS 域 facade 组合到同一能力快照，别名冲突仍按第 5.2 节拒绝或显式配置。

| 来源域 | 适用的 MCP 暴露 | 必须保留的原生接口 |
|---|---|---|
| Skill | `skill_resolve` 等只读 Tool；manifest、instructions、文件为 Resource；只有显式发布的参数化提示模板才暴露 Prompt | 上传、依赖 lock、制品/撤销、bundle、install grant/activate 与发布管理 |
| 知识库 | 有界检索 Tool，按 ACL 读取文档/引用 Resource | 数据集、上传、摄入、chunk、索引 revision、删除与任务 |
| 本体库 | 受策略约束的只读查询 Tool，图/schema/版本 Resource | 完整 SPARQL Query/Update/Protocol、Graph Store、SHACL、推理和版本发布 |
| 记忆 | 搜索/读取 Tool；经显式策略可开放有界同步 append Tool | episode/revision、valid time、consolidation、导出、保留、forget 与遗忘对账 |
| MCP | 原生 Tools/Resources/Prompts、Tasks 与订阅 | server、workspace、binding、OAuth、快照和诊断管理 |
| 模型 | 首版不把模型主调用包装成 MCP，使用 OpenAI-compatible 与 ARS Model API | chat/responses、embed、rerank、batch、alias、route 和任务 |

facade 结果保留结构化 content、blob、URI、引用、`domain_revision` 和原生资源 locator；需要 MCP 无法无损表达的完整语义时返回明确能力或结果引用，由客户端走原生 API，不能截断后声称完整。所有 facade Tool 默认只读，写 Tool 需独立 URN 权限、审批和审计，并必须在 `_meta['com.omniagent.ars/idempotencyKey']` 携带 caller 内稳定幂等键，缺失则拒绝副作用调用。摄取、版本、依赖、provider 运维与策略配置不为了“全部 MCP 化”而改成 Tool。首版 facade Tool 只承担有界同步操作，长时管理任务走原生 task API，不把同步调用暗中改造成 MCP Task。

任务 `Location` 使用 `/api/v1/callers/{caller_id}/{domain}/tasks/{task_id}`，使任务执行记录可以由所属域直接提供。跨域任务列表是最终一致的查询投影，并显示 source revision；它不参与任务执行权、lease 或完成状态的事务判断。

### 4.2 同步命令、异步任务与事件

- 能在 bounded timeout 内完成的查询和短命令同步返回；摄入、发布、批量删除、整理、长时推理和批处理返回 `202 + task_id + Location`。模型域有界同步 Responses/Chat 返回 200 或 SSE，不适用统一 202 规则，具体边界见 5.6。
- 任务状态：`queued`、`running`、`input_required`、`cancel_requested`、`succeeded`、`failed`、`cancelled`、`outcome_unknown`。
- `outcome_unknown` 不再参与执行，但可对账，表示请求已发出且无法确定上游是否提交；对账结果写独立 `resolution` 与证据，不能直接把原任务改成失败并自动重放，也不能在状态机中无记录地跳回 running。
- 任务记录包含 caller、域、操作、request hash、owner、lease epoch、attempt、heartbeat、progress、result_ref、error、deadline 和 timestamps。
- 取消是协作式：先持久化 `cancel_requested`，再传播 gRPC cancellation、HTTP 断连或 stdio 通知；已完成与取消竞争时以持久状态机为准。
- 领域事件有 `event_id、domain、aggregate_id、aggregate_seq、occurred_at、schema_version、tenant_id、caller_id、trace_id、payload_hash`；通知不包含明文密钥和默认不包含文档正文。`aggregate_seq` 只在同一 domain、tenant、caller、aggregate 内定义顺序，不是全局序号。

事件订阅必须按认证 caller 在服务端过滤，客户端不能订阅全局 topic 后自行过滤。跨域投影同样保存 caller 与 source revision，projection rebuild 不得绕过域 API 合并原始表。

### 4.3 幂等与不确定性

1. 所有有副作用的 ARS 原生 REST 命令要求 `Idempotency-Key`；键空间为 `(caller, principal, operation, key)`，同时保存 request body hash。OpenAI-compatible 入口按第 4.1 节将该 header 作为可选扩展，使用包含完整授权上下文的独立键空间、24 小时保留和 JSON/SSE 原响应重放；不能因标准客户端未发送就拒绝兼容调用，也不能自动用 body hash 去重。
2. 同键同请求返回原结果或原 task；同键不同请求返回 409。原生命令的过期策略按域配置，模型等计费调用不能只靠短 TTL 防重；OpenAI v1 的 24 小时保留和 SDK 自动重试边界以第 4.1 节为准。
3. 数据库唯一约束是最后防线，不能只依赖“先查再插”。创建任务、幂等结果和 outbox 在同一本地事务提交。
4. 上游支持幂等键时传递稳定派生键；不支持时仅在“确认未到达上游”时重试。请求已发出后的连接失败进入对账或 `outcome_unknown`。
5. 流式响应一旦发出有效业务数据，不自动在另一 provider 重放；否则可能重复工具调用、费用或 token。

每次外部副作用先在该域数据库持久化 `attempt_intent`、派生幂等键和 fencing epoch，再进入发送阶段；能取得时记录 provider request ID。进程在 intent 与结果确认之间消失时，继任者按不确定窗口处理，除非有明确证据证明发送尚未发生，否则不得重新发送。

### 4.4 分页、能力、扩展与错误

- 列表使用服务端限制 page size 的 opaque keyset cursor；cursor 含排序版本、数据快照或 MCP 完整组合视图标识，并绑定 caller 与完整授权上下文，带防篡改签名。客户端不能解析或拼接 cursor。
- `GET .../capabilities` 返回协议版本、feature、限制、provider 支持的流、异步、过滤和扩展。请求未声明的能力不得静默降级，返回 `CAPABILITY_UNSUPPORTED`。
- 扩展只能放在 `extensions` 或协议 `_meta` 的反向域名 key 中，例如 `com.omniagent.ars/...`；核心字段不得随意增加可选语义。
- REST 错误采用 [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) `application/problem+json`，扩展 `code、request_id、retryable、retry_after_ms、details`。
- MCP 保留 JSON-RPC 2.0 和官方错误码；协议错误与工具执行错误分开，不能把所有错误变成 HTTP 200，也不能把 MCP 响应硬包成 Problem Details。
- provider 原始错误放受控 `provider_error`，脱敏并限长；trace 可定位原始错误，客户端不收到 secret、内部地址或堆栈。

## 5. 六类资源域设计

### 5.1 Skill 域

#### 领域与抽象依据

Agent Skills 的 `SKILL.md + scripts + references + assets` 与渐进披露是默认制品模型；ARS 不将 `allowed-tools` 当作安全授权，它在公开规范中仍是实验字段，最终权限由 caller 策略决定。

官方规范只建议脚本自包含或清楚说明依赖，并未定义跨 Skill、语言包或运行时镜像的统一锁定与分发协议。因此下文的 `ars-dependencies.json`、`ars-skill-lock.json`、闭包 API 和安装协议均标记为 **ARS Skill Dependency Protocol v1**，不冒充 Agent Skills 官方字段。

| 能力 | ARS 默认 registry | Git provider | Anthropic Skills provider |
|---|---|---|---|
| 目录与元数据发现 | 完整 | 完整，扫描允许路径 | 按外部 API 能力映射 |
| 不可变版本与 digest | 完整 | commit digest | 外部版本 ID，缺失时只读快照 |
| 文件按需读取 | 完整 | 完整 | 不支持时显式拒绝，不伪造 |
| 发布与废弃 | 完整 | Git commit 或只读镜像 | 上传能力经契约测试启用 |
| 安全扫描与签名 | ARS 层统一执行 | 同左 | 同左，不假定上游已审查 |
| 锁定依赖闭包 | 完整，包含 Skill、语言包和运行时镜像 | 根制品来自 Git，依赖来自独立可信 source | 根制品来自外部 API，依赖仍须由 ARS 锁定；不能锁定则不发布 |

这里列出的两个外部实现是 Git 上的 Agent Skills 内容源和 Anthropic Skills API；它们是 provider 示例，不意味着二者共享相同远程协议。

#### 模型与 API

- 根制品实体：`Skill`、`SkillVersion`、`SkillFile`、`SkillRelease`、`SkillSource`、`SkillScan`。`Skill` 保存 caller、名称、标签和可见性；`SkillVersion` 不可变，保存格式版本、manifest、entrypoint、content digest、source revision 和扫描状态。
- 依赖实体：`SkillDependencyDeclaration`、`SkillDependencySource`、`SkillLock`、`SkillLockNode`、`SkillLockEdge`、`SkillArtifact`、`SkillArtifactRevocation`、`SkillInstallation`。声明包含 `kind(skill|runtime-package|runtime-image)、namespace、name、version_constraint、source_id、target_os/arch/libc`；lock 节点保存精确版本、不可变 artifact digest、来源与 source revision、传递边、签名/provenance 证据和扫描报告引用。当前撤销状态不写入不可变 lock，而由独立撤销记录实时计算；installation 保存 caller、lock、bundle digest、sandbox ID、一次性 grant、到期与激活审计。
- `SkillDependencySource` 是 caller 级可信 registry 或 OCI 来源，保存类型、canonical namespace、allowlist、凭据引用、信任根、签名策略、状态和 revision。disabled 只阻止新解析；revoked 或信任根撤销同时阻止引用它的旧 lock 产生新 bundle/安装。`SkillArtifact` 按 digest 内容寻址，物理去重只在 digest 相同且授权策略允许时进行，逻辑授权和撤销键始终包含 caller。
- `SkillLock` 属于一个 `SkillVersion`，保存 resolver version、依赖声明 digest、source policy revision、root 节点及完整有序依赖节点与边、`closure_digest` 和验证状态；verified lock 不可变。`SkillRelease` 同时固定 root `SkillVersion` 与 `SkillLock`，不能只固定根版本而在安装时重新解析。
- 管理：`POST /skills`、`POST /skills/{id}/versions`、`POST /skill-sources/{id}/sync`、`POST /skills/{id}/versions/{version}/dependency-lock:resolve`、`POST /skills/{id}/releases`、`POST /skills/{id}:deprecate`；依赖 source 的增删改和撤销均产生新 revision 与审计事件。
- 调用：`GET /skills`、`GET /skills/{id}/versions/{version}`、`GET .../manifest`、`GET .../instructions`、`GET .../files/{path}`、`GET /skill-locks/{lock_id}`、`POST /skill-locks/{lock_id}/bundles`、`GET /skill-locks/{lock_id}/artifacts/{node_id}`、`POST /skill-installations:authorize`、`POST /skill-installations/{id}:activate`、`POST /skills:resolve`。
- `resolve` 输入任务描述、agent scope、所需能力和版本约束，返回经策略过滤的候选、匹配依据，以及每个候选 release 的 `lock_id、closure_digest` 和**完整节点/边闭包描述**；制品字节经 bundle 或 artifact API 获取，不把全部 Skill 文本或依赖包塞进模型上下文。候选数量与闭包大小有服务端上限，超限拒绝而非截断闭包。

#### 默认与外部 provider、SPI

- 默认 `builtin-skill`：PostgreSQL 存元数据与 lock，S3 按 digest 存不可变根制品和依赖制品；发布采用 `draft -> resolving -> scanning -> verified -> published -> deprecated` 状态机，任何节点未通过验证都不能进入 verified。
- 外部：`git-skill` 支持 Agent Skills 兼容仓库；`anthropic-skill` 适配外部 Skills API。版本缺失时不得用“下载时间”伪装内容版本。
- `SkillProviderSPI v1`：`describe`、`validateConfig`、`listSkills`、`fetchVersion`、`fetchFile`、`resolveDependencies`、`fetchDependencyMetadata`、`fetchArtifact`、`publishVersion`、`deprecate`、`healthCheck`。根制品读写与依赖来源能力分别声明；不支持不可变 digest 或完整闭包的 provider 不得声明 `lockedDependencies` 能力。
- Skill 的 MCP facade 仅调用上述领域的 resolve/read application contract，不把 Skill 降格为通用 ToolPlugin，也不经 MCP 执行安装。简单 Skills REST API 可用 L1 映射只读能力；Git 工作区、依赖解析、归档处理和复杂签名进入 L2 或独立一次性沙箱，同一 provider revision 只声明其实际通过契约测试的能力。

#### 关键流程与故障策略

同步或上传先计算根制品 digest、检查路径与签名，再解析并扫描完整依赖闭包；只有根制品和全部依赖均为 `verified` 的版本可发布。ARS 不执行 Skill 脚本、包 lifecycle hook 或安装脚本，resolver 只读取元数据和制品并在无网、非 root、只读根文件系统的一次性沙箱中解包检查。

锁定流程固定为：

1. 校验 `ars-dependencies.json`、运行时目标和 source allowlist，固定 resolver 与 source policy revision；禁止任意 URL、未登记 namespace、非 allowlist 重定向和依赖混淆 fallback。
2. 按规范化坐标排序解析直接及传递依赖。diamond 依赖必须收敛到同一精确版本；同一 `kind + namespace + name` 的版本约束无交集时冲突失败，循环依赖返回完整路径并失败，不静默选高版本或截断子树。首版每个闭包至多一个 runtime image。
3. 从声明的可信 source 获取精确版本与不可变 digest；只能取得 mutable tag、`latest` 或下载时 digest 而无法建立上游不可变引用的节点不得锁定。下载后复算 digest，按 source policy 验签和校验 provenance，再执行恶意内容、路径、许可证与运行时兼容性扫描；任一节点缺失、撤销、digest 不符或扫描失败，整个 lock 失败。
4. 将全部节点、边和证据写入同一个不可变 lock，计算 `closure_digest`。重复读取或分发该 lock 永远得到相同 digest 闭包；只有显式重新锁定才生成新 lock，release 回滚是创建指向旧 root version + 旧 lock 的新 release，并重新检查撤销状态，而不是覆盖文件或解除历史撤销。

安装与运行边界：

- `POST /skill-locks/{lock_id}/bundles` 只针对 verified、未撤销且来源/信任根仍被允许的闭包，生成带 `lock_id、closure_digest、artifact digests、target runtime、安装顺序` 和 ARS 签名的 bundle manifest；下载每个 artifact 时再次做 caller 授权、source/artifact 撤销检查和 digest 校验。静态扫描不能证明不存在隐蔽联网代码，最终防线是执行环境而不是声明检查。
- ARS 不安装或运行依赖。cloud/fc-sandbox 在无 egress 的独立 staging 目录中，以非 root、只读制品缓存和最小文件系统权限安装；先用 caller 锁定的 ARS 公钥验证 bundle 签名，再验证 closure 与全部 artifact digest后解包，禁用 registry 更新、包管理器联网和 lifecycle hook。运行时只挂载该闭包及锁定 runtime image，禁止在沙箱中补下载未锁定依赖。
- cloud 在 staging 前以 `lock_id + bundle_digest + sandbox_id` 获取短期一次性 install grant；原子切换前必须调用 activate，由 Skill 域重新检查 grant、完整闭包和最新 source/artifact 撤销状态后才消费 grant。activate 不可达或许可失效时新安装 fail-closed，因此撤销后即使旧 bundle 已下载也不能新激活；activate 是新安装授权的线性化点，之后发生的撤销按已授权/已运行实例处理。grant 只授权安装，实际 active 事实仍在沙箱。
- 安装采用 `staging -> 完整校验 -> activate 许可 -> 原子切换 active`；失败或超时清理 staging，旧 active 不变。切换后的健康检查失败时，沙箱只能在上一 bundle 仍 verified 且取得有效 activate 许可时切回；没有可用旧 bundle 或许可则保持无 active并明确失败，不能半安装运行。
- artifact 撤销按 `(caller, artifact_digest)` 记录原因和证据，source/信任根撤销按对应 caller source 记录；两者都立即阻止受影响闭包的新 resolve、bundle 与安装，并使引用它的 release 标记 revoked。已运行沙箱由 caller 策略隔离、停止或回滚到另一 verified lock，ARS 不假装能撤销已产生的副作用；撤销与回滚事件遵循第 7.3 节的单调事件契约。

扫描必须防 zip slip、symlink 逃逸、重复路径、超大解压比、非法 UTF-8、隐藏可执行文件和恶意 frontmatter；限制文件数、单文件、总大小与闭包节点数。解析失败不影响其他 Skill，单 source 使用独立限流与熔断。删除 release 先阻止新 resolve，再异步清理无引用对象；被任何 retained lock 引用的制品不得因原 source 删除而清理。

### 5.2 MCP 域

#### 领域模型与 provider

- `McpServer`：一个上游配置，含 transport、endpoint 或托管制品、OAuth grant 引用和 enabled revision。
- `McpWorkspace`：caller 的聚合视图，绑定多个 upstream server 和经授权的 ARS 领域 facade，配置别名、暴露策略和版本。
- `McpBinding`：workspace 内逻辑来源的稳定附件，稳定键为 `(workspace_id, binding_id)`；`binding_revision` 固定 upstream provider revision 或 domain facade application contract revision，启用、解绑和来源状态另以单调 `control_revision` 记录。`binding_id` 不随 `binding_revision` 升级改变，避免正常刷新改变能力身份。
- `McpCapabilitySnapshot`：workspace 内单调递增的不可变能力目录 revision，保存 `workspace_id、snapshot_revision、schema_version、snapshot_digest、alias_map_digest、source_set_digest、signing_key_id、signing_key_revision、view_signature、created_at`，以及 tools、resources、resource templates、prompts、extensions 的规范化映射。`source_set_digest` 覆盖生成该目录时的 binding 集合、binding revision、facade contract revision 与 workspace exposure/alias 配置 revision；`view_signature` 覆盖 canonical snapshot、AliasMap、`signing_key_id` 与签名时 `signing_key_revision` 组成的完整 envelope；snapshot 不保存 enabled、授权、健康、trust 或任何动态状态。
- `McpCapabilityMapping`：属于某个 snapshot revision 的不可变映射行，保存 `mapping_id、binding_id、binding_revision、source_type、capability_kind、public name/URI、原始 name/URI、descriptor_digest`。`mapping_id = UUIDv5(workspace namespace, JCS({source_type, binding_id, capability_kind, original_locator}))`，刻意排除 `snapshot_revision`、`binding_revision` 和 public alias，因此同源同能力的正常刷新与 provider revision 升级保持稳定；upstream locator 改变时生成新 ID。
- `McpAliasMapEntry`：随 snapshot 原子发布的不可变双向 alias 行，主键为 `(workspace_id, snapshot_revision, mapping_id)`。在同一 workspace/snapshot 作用域内，源侧唯一键为 `(binding_id, capability_kind, original_locator)`，public 暴露唯一键为 `(capability_kind, public name/URI)`；因此不同 binding 的同名原始 locator 可并存，但必须映射到不同 public alias，任何 public alias 冲突仍拒绝发布。解析出的 `mapping_id` 是正反路由的唯一映射身份，响应反向映射不得只按原始 locator 猜测。AliasMap 没有独立可变 head；改别名必须发布新 snapshot。
- `McpMappingMigration`：显式记录 `from_mapping_id -> to_mapping_id`、原因、审批证据和生效 snapshot。仅在 upstream locator 改变或绑定替换等无法保持派生身份时使用；新 mapping 的动态状态必须按当前控制事实重新计算，禁止因 public alias 相同而继承 `available`。
- `McpCapabilityViewSigningKey`：ARS 控制面单独管理、追加写且按 `key_revision` 单调版本的视图签名信任事实，保存 `key_id、key_revision、public_key、state(ACTIVE|RETIRING|REVOKED)、not_before、not_after、retire_at、revocation_id、revocation_reason、evidence_ref、supersedes_revision`。只有 `ACTIVE` key 可签新 snapshot；`RETIRING` 仅可在有效期内验证既有 snapshot，不再签新版本；`REVOKED` 立即作废该 key 产生的全部验签结论，且不可回退、复活或复用。读取签名 snapshot 时必须同时验证 envelope、`signing_key_id/revision`、当前 key revision、状态和有效期；正常轮换只切换新签名，不改写旧 snapshot 字节。
- `McpCapabilityViewSigningKeyEvent`：与 key 状态写入同事务产生的不可变 outbox 事件，至少含 `event_id、key_id、key_revision、state、effective_at、revocation_id、reason、evidence_ref`。每个 key 的 `key_revision` 连续单调，重投保持 event ID；`REVOKED` 事件的提交是该 key 全部验签结论失效的线性化点。
- `McpRouteAvailabilityOverlay`：与某一个 snapshot revision 绑定、按 `(workspace_id, snapshot_revision, overlay_revision)` 发布的不可变路由就绪状态元数据，`overlay_revision` 在同一 workspace 单调递增，新 snapshot 必须产生新的 overlay revision；保存 `overlay_digest`、`basis_digest`、`mapping_count` 和生成时间。`mapping_count` 必须等于该 snapshot 的 mapping 数。
- `McpRouteAvailabilityEntry`：overlay 的不可变明细行，主键 `(workspace_id, snapshot_revision, overlay_revision, mapping_id)`，复合外键必须证明 mapping 属于同一 snapshot；每行显式保存 `available|unavailable`、原因 `unbound|disabled|binding_revision_missing|upstream_unavailable|trust_revoked|trust_view_stale|state_unknown`、`binding_control_revision`、`trust_view_revision`、`health_revision`、观测时间与可选 retry-after。缺失行、重复行或计数不符都是发布错误而不是 available，任何状态变化都不回写 snapshot 或 AliasMap。
- `McpCapabilityViewHead`：每个 workspace 唯一的当前组合视图指针，保存 `workspace_id、head_epoch、snapshot_revision、snapshot_digest、overlay_revision、overlay_digest、basis_digest、updated_at、updated_by`，并以复合外键同时引用该 snapshot 与该 snapshot 下的 overlay。`head_epoch` 在同一 workspace 单调递增；`basis_digest` 是生成该 overlay 时所用 binding control、trust view 与 health revision 集合的规范化摘要。任何新 snapshot 或 overlay 发布都只更新这一行，不存在第二个“当前 snapshot”指针。
- `CombinedMcpCapabilityView`：请求级只读有效视图，输入固定为 `head_epoch、snapshot_revision/digest、overlay_revision/digest、signing_key_id、signing_key_revision、current_key_revision/state、control_facts_digest、authz_context_hash、authorization_facts_digest`。它把完整路由 overlay（以及可选的查询期权威控制/健康合并）与当前 `EffectiveAuthorizationContext` 的 ACL/ABAC 过滤合并，规范化输出 `resolved_view_digest`；`control_facts_digest` 覆盖查询期使用的 binding、插件 trust、health revision，以及当前 `McpCapabilityViewSigningKey` 的 `key_revision/state`，`authorization_facts_digest` 覆盖 ACL、membership/policy、provider grant 与撤销输入。该视图不是 workspace 级持久状态，也不把某个用户的授权结论写入 snapshot 或全局 overlay。
- `McpLegacySession`：仅 2025-11-25 及更早初始化式协议的会话归属、epoch 和过期信息。
- `McpCall`：覆盖 unary、Task 创建、request stream 和 subscription 的创建证据，保存方法、调用方、请求 ID、路由、取消、审计和结果元数据，并记录 `head_epoch、snapshot_revision、overlay_revision、mapping_id、resolved_view_digest、signing_key_id、signing_key_revision`。Task 创建的 `McpCall` 还必须引用当时封存的 `McpTaskAuthorizationBinding`，不得在上游返回 task 后从“当前 caller/workspace”反推 owner。
- `TaskAuthorizationRevocationFence`（MCP Task 的认证依赖，不属于 MCP 域业务表）：位于 ARS identity primary，并与 caller/client 认证撤销、`CallerActorSigningKey`、issuer scope、ARS session epoch 和 delegation revocation 事实同库；至少保存 `tenant_id、caller_id、fence_epoch、last_revocation_id、updated_at`。任何会撤销任务访问的 caller/client、key、issuer scope、session 或 delegation 写事务，必须在提交同一撤销事实时锁定对应 caller 行并递增 `fence_epoch`；正常 token 刷新、同 issuer/subject/scope 的合法 key rotation 以及不影响 allow 的无关 scope 更新不产生“已撤销”语义。fence 只是这些精确事实行的同步读取入口和缓存失效代际，不保存 allow 结论，也不能替代 caller/client、key/session/delegation 行本身。GetCurrent 必须在单个 primary 一致性快照中同时返回 `fence_epoch` 和请求涉及的精确 revision/state/revocation 证据；事件、Redis 或本地 epoch 只是提前失效手段。
- `TaskAuthorizationRevocationFence.GetCurrent` 是 identity 域版本化内部契约，由 primary 提供只读实现；MCP 域通过受认证的内部调用取得结果，不跨域 SQL join、不读 identity 只读副本。响应必须携带 `fence_epoch、snapshot_digest、fact_revision/state/revoked_at` 和 contract schema version；调用方必须校验 tenant/caller、contract version、schema 和快照摘要，任一不符按 `task_authorization_unavailable` 拒绝。
- `McpTaskAuthorizationBinding`：任务创建前由已验证 `ActorContext` 和当前授权事实封存、追加写且不可变的版本化安全摘要，保存 `binding_id、binding_schema_version、binding_revision、canonicalization_version、tenant_id、caller_id、workspace_id、domain、provider_config_id、provider_revision、subject_kind、subject_id、subject_issuer、authenticated_client_id、actor_source、actor_issuer、actor_subject、actor_audience、actor_assertion_key_id、actor_assertion_key_fingerprint、actor_assertion_scope_digest、actor_assertion_verified_at、actor_assertion_not_after、actor_verification_evidence_digest、actor_context_digest、end_user_issuer、end_user_id、agent_issuer、agent_id、session_issuer、session_id、session_epoch、有序 delegation_chain、delegation_chain_digest、delegation_verification_digest、effective_scope_digest、acl_revision_at_create、policy_revision_at_create、membership_revision_at_create、authorization_facts_digest_at_create、original_authz_context_hash、not_before、not_after、owner_identity_digest、binding_digest`。`subject_*` 表示 access token 认证主体，`actor_*` 表示 ActorContext 的 actor 主体；任务 owner 与子身份隔离以 `actor_*` 为准。delegation chain 每跳保存稳定的 `grant_ref`、issuer、subject、audience、scope 和绝对到期事实，以及验证时的 key_id/fingerprint 证据；`delegation_chain_digest` 只覆盖稳定 grant/主体/scope/expiry 字段，`delegation_verification_digest` 覆盖 key 与签名验证证据，因此同一 grant 的正常 key rotation 不改变 owner，但验证证据仍可审计。chain 不保存 access/refresh token、cookie、DPoP proof、原始 introspection 响应或可兑换凭证。`binding_digest = SHA-256("mcp-task-authz-binding/v1" || JCS(除 binding_id、binding_digest 外的全部安全字段))`；`owner_identity_digest` 覆盖 tenant/caller/workspace/domain、provider revision、actor source/issuer/subject、authenticated client、end_user issuer/subject、agent issuer/id、session issuer/id/epoch、稳定有序 delegation chain digest 和任务绑定的有效 action/resource scope，不含 assertion key id、`jti`、`iat/exp`、delegation 验证 key 或 access token 代际。`not_before` 取创建时可信时间的保守下界（允许的时钟偏移范围内），`not_after` 只取创建前已知的 `min(actor_context_not_after、session 绝对到期、每一跳 delegation 绝对到期、任务授权策略最大生命周期)`；task TTL 尚未返回，明确不参与该最小值，请求中的 `ttlMs/deadline` 也不能参与。无法得到有限 `not_after` 时不得创建 task。`effective_scope_digest` 只表示该 task 所需的精确 action/resource scope，不是整个 bearer 中与任务无关 scope 的全集；无关 scope 增减不能改变 owner，扩展任务所需 scope 则必须拒绝。该行一旦提交不原地改写；schema 升级只能新增版本并重新授权，无法验证旧版本时 fail-closed。
- `ActorContext` 与 binding 摘要合同：`actor_context_digest` 只覆盖第 3.4 节冻结的稳定字段；`actor_assertion_verified_at`、`observed_at`、assertion `jti`、access token `jti`、introspection 观测时间和签名验证时间只进入 `actor_verification_evidence_digest` 或审计，不参与跨实例 canonical context 相等、owner match 或长期任务授权。请求级 `authz_context_hash` 可以使用由 access token `jti` 派生的 `credential_generation_digest`，但不得保存原始 jti，也不得让该代际进入 `actor_context_digest` 或 `owner_identity_digest`。`owner_identity_digest` 同样不包含这些验证时点字段；合法 key rotation 可以改变 verification evidence 与 assertion key 证据，但同一稳定的 actor/session/delegation/scope 仍保持 owner。
- Task 重检不以“当前 `actor_context_digest` 必须等于 binding 中的旧 digest”作为放行条件；允许合法 token/key rotation 使 actor context 证据变化，但必须逐项比较冻结 stable identity、`owner_identity_digest`、session epoch、delegation chain 与有效 scope。`actor_context_digest` 用于审计、缓存隔离和同一 bundle 的跨实例一致性，不是 owner 等价的唯一条件。
- `McpTask`：caller、workspace、public task ID、upstream task ID、`McpCall`、`task_authz_binding_id`、`task_authz_binding_schema_version/binding_revision`、`task_authz_binding_digest`、`task_owner_identity_digest`、原始方法、provider config 与固定 revision、协议版本、发起 snapshot/key 的 `snapshot_revision、snapshot_digest、signing_key_id、signing_key_revision`、MCP/ARS 状态、内部 domain task、`upstream_task_ttl_ms`、`upstream_task_expires_at`、`task_expires_at`、`task_ttl_policy_max`、`task_deadline_revision`、`effective_read_deadline`、`latest_upstream_last_updated_at`、`latest_upstream_observation_digest`、`deadline_reconcile_required`、poll interval、input/result/error 引用、并发 revision、创建/更新/到期时间。`effective_read_deadline = min(binding.not_after, task_expires_at)` 是每次重检都重新计算的授权读取上限，不是数据保留期；`task_expires_at` 为 `null` 或 TTL 为 `null` 时取 `min(binding.not_after, createdAt + task_ttl_policy_max)`。唯一键至少包括 `(tenant_id, caller_id, workspace_id, public_task_id)` 与 `(caller_id, provider_config_id, provider_revision, upstream_task_id)`；另建 `(tenant_id, caller_id, workspace_id, task_owner_identity_digest, public_task_id)` 覆盖索引，任何按 public ID 读取后的授权判断都必须比较绑定摘要，不能只按 caller/workspace 过滤。结果对象引用也按 `(tenant_id, caller_id, workspace_id, public_task_id, task_authz_binding_digest)` 分区。
- `McpTaskDeadlineFact`：上游返回 task TTL 后由 MCP 任务服务签发的追加写、不可覆盖的版本化二次绑定，保存 `deadline_fact_id、task_id、binding_id、binding_digest、deadline_revision、source(UPSTREAM_CREATE_TTL|UPSTREAM_UPDATE_TTL|SERVER_POLICY)、upstream_ttl_ms、upstream_last_updated_at、upstream_observation_digest、observed_at、calculated_task_expires_at、effective_read_deadline、task_ttl_policy_max、previous_deadline_revision、evidence_digest、issued_by`。`upstream_observation_digest = SHA-256("mcp-task-upstream-observation/v1" || JCS({upstream_task_id,status,ttlMs,lastUpdatedAt,input_requests_digest,result_or_error_digest}))`；后两项分别是对规范化 inputRequests 和完整 result/error 的 SHA-256，没有对应载荷时为 `null`，用于识别同一 `lastUpdatedAt` 下 TTL、状态、中间输入或结果的任何不同响应。`evidence_digest` 覆盖 binding ID/digest、upstream task ID/ttlMs/lastUpdatedAt/observation digest、observed_at、policy 上限、previous deadline revision 和计算后的 deadline；它不是上游签名，而是服务端完整性证据。只有 MCP 任务服务在验证原始 binding、固定 provider revision、上游响应真实性和当前授权/撤销后写入；caller、普通管理 API 和请求中的 `ttlMs/deadline` 不能签发或延长。`source=SERVER_POLICY` 只用于 `ttlMs=null` 时的兜底或进一步收紧，不能覆盖非 null 上游 TTL 来延长。`deadline_revision` 在 task 内单调，旧 fact 不可改写；TTL 缩短立即产生更短事实，TTL 延长只能在 `binding.not_after` 与 `createdAt + task_ttl_policy_max` 内产生新事实，不能改写原 binding。`upstream_last_updated_at` 较早的响应丢弃；较新的响应才可成为候选；相等时仅当 `upstream_observation_digest` 与当前已接受观测完全相同才按幂等重复忽略，任何 TTL、status、inputRequests 或 result/error 差异都不得生成 deadline fact 或改写任务状态，必须持久化对账证据并置 `deadline_reconcile_required=true`，只有严格更新的观测或人工对账可继续。task 清理、删除或结果迁移不得延长 deadline；清理后任务按不存在处理。binding、actor/session/delegation 或信任撤销的提交使所有更晚 deadline 失败关闭，TTL 事实不能恢复授权。
- `McpTaskInput`：任务内终生唯一的 input key、原始请求、响应、响应 hash、满足状态和 timestamps，并冗余保存 `task_authz_binding_id/schema_version/binding_revision/binding_digest/task_owner_identity_digest`；复合外键必须证明它属于同一 `McpTask` 及其原始绑定。唯一键为 `(task_id, input_key)`，写入前在同一事务重检 owner 和当前授权。北向只看到 public task ID，不能借上游 task ID 或同 caller 的其他上下文查询。

默认 `builtin-mcp` 同时支持系统自管 remote Streamable HTTP server 与受控 stdio server。外部至少包括：

1. `generic-remote-mcp`：接入任何经兼容测试的 MCP server，例如官方 [server 示例生态](https://github.com/modelcontextprotocol/servers)。
2. `mcphub`：把 [MCPHub](https://github.com/samanhappy/mcphub) 的稳定 MCP endpoint 当作一个上游，不使用其私有数据库绕过协议；MCPHub 内部聚合对 ARS 保持透明。

#### 能力视图分层、接口与发布

上述实体必须保持五个不变量：

1. **不可变目录与动态状态分离**：signed snapshot 与 AliasMap 只回答“这个 revision 暴露哪些能力、对应哪条固定路由”，不回答当前是否可调用。overlay 只回答授权无关的路由就绪状态；用户、delegation、agent/session、provider grant 和 ACL 是否允许，必须按请求的完整 `EffectiveAuthorizationContext` 计算。
2. **单 head 原子发布**：`McpCapabilityViewHead` 是唯一当前指针，必须同时指向兼容的 snapshot 与完整 overlay。新 snapshot 发布事务同时写入完整 overlay 并切换 head；任何一方失败都保留旧 head。
3. **完整 overlay**：overlay 对 snapshot 中所有 mapping 均显式给状态。控制事实缺失、信任视图过期或健康状态未知时按 unavailable 处理，禁止把“未提及”解释为 available。
4. **固定 revision 不等于固定授权**：请求一旦 admission，就固定 mapping、binding revision、provider revision 与发起 snapshot 的签名 key revision；但每次新 MCP request、每个 task/stream/subscription 的新上游操作仍重读当前 binding 状态、grant、权限、trust view 和 capability-view signing key 状态。snapshot、overlay、discover 缓存或历史验签结果都不能成为授权或当前可信性事实源。
5. **源 locator 与 public 暴露分层唯一**：候选 snapshot 的同一 `(workspace_id, snapshot_revision)` 内，源侧只对 `(binding_id, capability_kind, original_locator)` 唯一，不对跨 binding 的 original locator 做全局唯一；暴露侧对 `(capability_kind, public name/URI)` 唯一。不同 binding 暴露同一原始 name/URI 时，必须为每条映射配置不同 public alias 才能发布。相同 public alias，或同一 binding、同一 capability kind 重复 original locator，均在发布前拒绝；拒绝不得改写当前 head，也不得改写旧 snapshot、AliasMap 或 overlay 字节。

所有 snapshot、mapping、AliasMap、overlay、head、缓存和 cursor 都通过 `(tenant_id, caller_id, workspace_id)` 的 CallerScope/RLS 读取；不存在跨 caller 的全局 head，也不能用 caller A 的 view/cursor/digest 访问 caller B 的 workspace。管理诊断同样先校验 caller，跨 caller 统一返回不可区分结果。

管理/诊断 API 至少包括：

```text
POST /api/v1/callers/{caller_id}/mcp/workspaces/{workspace_id}/capability-snapshots:refresh
GET  /api/v1/callers/{caller_id}/mcp/workspaces/{workspace_id}/capability-view/head
GET  /api/v1/callers/{caller_id}/mcp/workspaces/{workspace_id}/capability-view/{snapshot_revision}/{overlay_revision}
POST /api/v1/mcp/capability-view-signing-keys/{key_id}:revoke
GET  /api/v1/mcp/capability-view-signing-keys/{key_id}/events:replay?after_revision=...&limit=...
```

- `capability-snapshots:refresh` 创建新 snapshot，不接受客户端提供的可用性结论；请求携带当前 `snapshot_revision/digest` 作为 expected base（`If-Match` 或等价字段），长刷新返回 `202 + task_id + Location`。若并发已发布新 snapshot，返回 409 并基于最新 snapshot 重建；仅 overlay 前进不阻止刷新，但发布时必须重新落入最新完整 overlay。管理 API 只用于触发和诊断，普通 MCP 客户端不能 pin 任意 snapshot 执行新调用。
- `capability-view/head` 返回唯一 head、snapshot/overlay digest、`basis_digest`、各控制事实 revision、`signing_key_id/revision/state` 和签名验签结果；key 已撤销时明确返回 `usable=false`。普通管理员不能据此绕过 caller/workspace 授权。
- view 查询返回该组合视图的 mapping、路由状态、原因和输入 revision，供排障和一致性测试；upstream locator、原始凭据引用、其他 caller 数据和可推断安全策略的细粒度信息只对有相应管理权限的主体返回。
- 内部 application contract 必须提供等价的 `open_capability_view`、`resolve_mapping` 和 `authorize_mapping`，一次调用使用同一 view handle；不得在不同步骤分别读取 snapshot、overlay 与授权状态的“最新值”后拼成一个视图。

snapshot 刷新与 head 切换按以下事务执行：

1. 在无共享可变状态的任务中完成上游发现、去重、alias 冲突检查、mapping ID 派生和 canonical 编码；任何条目或页数超限时失败，不能截断后发布。
2. 进入 MCP 域 primary 事务，锁定 `McpCapabilityViewHead`，复核 expected base snapshot 与当前 binding/exposure/alias 配置共同计算的 `source_set_digest`；验证候选 snapshot 签名、digest、AliasMap 的 `(binding_id, capability_kind, original_locator)` 源侧唯一键与 `(capability_kind, public name/URI)` 暴露侧唯一键、mapping ID 与显式迁移。若 binding/provider/alias 配置已变化，候选目录已失真，必须放弃重建而不是仅重算 overlay；若期间只有 overlay 前进，锁内仍以最新控制事实重算完整 overlay；若已有新 snapshot，则 CAS 失败并重建候选。
3. 在同一事务中为该 snapshot 的每个 mapping 计算显式 overlay 行。输入至少包含当前 binding 控制 revision、provider revision 可用性、最新已验签 trust view 与撤销命中、上游健康 projection；新 mapping 不会因“没有历史状态”而默认为 available。
4. 插入不可变 snapshot、mapping、alias map 与完整 overlay，更新唯一 head 并递增 `head_epoch`，写入 outbox 后再提交。提交是组合视图发布的线性化点；失败或并发 CAS 失败时丢弃本次候选，保留旧 head，已提交的旧 snapshot、AliasMap 与 overlay 字节保持不变并重试，不能只切换 snapshot 或只切换 overlay。
5. 非 snapshot 的路由状态变化（解绑、禁用、binding revision 失效、健康变化和已消费的 trust 变化）同样在 head 锁内绑定**当前** head snapshot、读取该 snapshot 的全部 mapping 并插入新的完整 overlay revision，再以 head CAS 原子切换。若等待锁期间 snapshot 已变化，候选 overlay 必须按新 snapshot 重算；若候选任一 mapping 的 `binding_control_revision、trust_view_revision、health_revision` 低于当前 head 对同一 mapping/source 已应用的 basis，则丢弃该候选，不能用一个更高 `overlay_revision` 写回更旧状态。多个实例可合并短窗口内的重复健康探测；若重算后的 `overlay_digest` 与当前完全相同则不递增 head。不得回退输入 revision 或跳过显式 unavailable 行。

外部 authorization、trust 和健康事实可能不在 MCP 数据库内，因此 overlay 只是“最新已观察事实”的不可变物化，不是安全门禁本身。请求 admission 必须读取 primary 上的当前 head，并重新检查当前授权、binding 控制和 trust view；overlay 更新尚未传播时，已经明确的解绑、禁用、撤销或权限拒绝仍必须阻止新调用。

#### 视图签名 key 的版本化信任与撤销闭环

`McpCapabilityViewSigningKey` 不是可从 key 表任意读取的动态配置，而是与 snapshot 验签同等级别、追加写的版本化信任事实。key 状态写入与 `McpCapabilityViewSigningKeyEvent` outbox 在同一 PostgreSQL 事务提交；`REVOKED` 事务提交即当前 trust revision 的线性化点，不等待 Redis、NATS 或各实例本地缓存清理。key 撤销与事件重放至少使用上文列出的管理 API；事件复用第 7.3 节的 outbox/inbox、单 aggregate 连续 revision、缺口 replay、重复/迟到忽略和持久 consumer cursor，任何实例都不能用旧事件把 `REVOKED` 改回可用。

每个 API/worker/plugin-host 进程维护不可变的 `(key_id、key_revision、state)` 本地信任 epoch，并据此命名 head 验签结果、discover/list 响应缓存和 cursor 校验缓存。观察到该 key 更高 revision 或 `REVOKED` 事件时，实例在单个临界区切换到新 epoch，使旧 epoch 的这些派生状态同时不可达；物理删除缓存可以异步执行，但不能作为正确性前提，旧 epoch 的命中必须在读取前被拒绝。事件 gap 期间暂停该 key 的派生状态更新并对新调用 fail-closed，先重放连续事件；不能跳过撤销事件继续命中旧缓存。

撤销同时通过 revision fence 和本地原子失效生效：新请求从 primary 读取 head 时一并取得当前 key 信任事实，`control_facts_digest` 必须包含 `signing_key_id、key_revision、state`；discover/list 缓存键、分页/keyset cursor 校验和 head 验签结果缓存还必须显式绑定这三项，不能只依赖 `head_epoch`、snapshot digest 或 `resolved_view_digest`。撤销后即使 head/snapshot 字节尚未改变，`control_facts_digest` 也已变化，旧缓存不可命中，旧 cursor 后续页返回 `capability_view_changed` 并要求从第一页重试，旧验签结果不得用于 admission。若无法从 primary 确认当前 key revision/state，缓存和 cursor 校验 fail-closed，不能回退本地历史结果。

由被撤销 key 签名的 snapshot 所产生的 `McpCall`、`McpTask`、request stream 和 subscription 均保留原始签名 key 引用和原始任务授权绑定，不换取原 snapshot 或改写旧字节。观察到撤销后，所有非终态 task 停止新的 `get/update/cancel` 和任何上游操作并持久化 cancel intent：已有持久证据确认取消则按既有状态机进入 `cancelled`，否则进入 `outcome_unknown` 并生成 MCP `failed` 映射与对账，不能为了确认取消而重新发现、重路由或探测旧上游。长流/订阅立即停止读取上游、发送明确的 key 撤销终止错误并关闭，不自动重连或重建。已经持久化的 terminal 结果继续按原 TTL 保留，但只有原始 `McpTaskAuthorizationBinding`、当前授权同时通过且当前时间早于 `effective_read_deadline` 时才允许只读查询；owner 不同、caller/workspace 相同但 subject/end user/agent/session/delegation 不同、deadline 到期、撤销或已清理时均按不可区分结果拒绝，terminal 读取不得触发任何上游操作。

`REVOKED` key 不可恢复。只有发布新的 `ACTIVE` key，并以该 key 对规范化目录重新签名，生成新的 `snapshot_revision`，在同一事务中发布完整 overlay 并 CAS 切换 head 后，才允许新 discover/list/call/task/stream/subscription 恢复；仅创建 key、仅换 head 指针或对旧 snapshot 原地换签都不满足恢复条件。恢复不得改写旧 snapshot、mapping、AliasMap、overlay、task 或审计字节，旧 key 的签名与验签结论永久保留为失效证据。

#### 北向原生 MCP

ARS 对每个 caller workspace 暴露原生 MCP endpoint，现代版首选 `2026-07-28`，首版同时保留 `2025-11-25` 旧版适配器。旧版是否继续下扩由兼容测试决定，未通过则不出现在 `supportedVersions`。

北向双时代 server 按官方规则分流：带现代 `_meta` 的请求进入逐请求状态机，`initialize` 才进入旧版 session 状态机，两类请求可并存。南向双时代 client 在 stdio 先探测 `server/discover`，在 HTTP 按官方规则检查现代请求的错误响应；收到可识别的现代 `UnsupportedProtocolVersionError` 时，从支持列表选择共同版本，不能回退旧版。只有符合官方旧版判定的响应才进入 `initialize` 适配，era 缓存按 stdio process 或 HTTP origin 隔离，失败时重新探测。

| 能力 | 网关行为 |
|---|---|
| `server/discover` | 返回支持版本、workspace 能力并集、扩展与 ARS serverInfo；服务器能力只在这里声明，client capabilities 则按请求读取 `_meta`，自报 serverInfo 不参与安全决策 |
| Tools | `tools/list`、`tools/call`；显式别名解决冲突，tool annotations 与描述均视为不可信输入 |
| Resources | `resources/list`、`resources/read`、templates 与更新订阅；保留 text、blob、URI 和 mimeType，不转成纯文本 |
| Prompts | `prompts/list`、`prompts/get`；保留 arguments 与消息结构 |
| Completion 与其他核心方法 | 按 schema 透传到有能力的 server，无能力时返回标准错误，不返回空成功 |
| Pagination | 发现任务遍历上游 opaque cursor，形成带 revision 的本地快照；北向 cursor 是绑定完整组合视图与授权上下文的本地 keyset，不拼接上游 cursor 给客户端 |
| Progress | 重新命名 gateway progress token 并映射到单次上游请求，限制频率，完成后停止 |
| Cancellation | 现代 HTTP 断连传播取消；stdio 发通知；保留取消与完成竞态，不承诺绝对停止副作用 |
| Streaming | 每请求 JSON 或 SSE；订阅使用 `subscriptions/listen`，不宣称现代 SSE 可用 Last-Event-ID 恢复 |
| MRTR 与 elicitation | 把输入请求返回原调用方；非交互机器 caller 必须由策略提供响应或明确失败，禁止默认替用户同意 |
| Tasks | 首版只对 `tools/call` 支持 `io.modelcontextprotocol/tasks`，按下文持久模型映射 durable task；客户端未声明时绝不返回 task 结果，旧版适配器不伪造 Tasks |

聚合不能简单求并集：不同 server 的同名 tool、prompt、resource URI 必须由管理员配置 alias 或拒绝发布，禁止“后到覆盖先到”。例如 binding A 与 B 都原样暴露 tool `search` 时，`a_search`、`b_search` 两个不同 public alias 可分别映射为不同 `mapping_id` 并发布；北向 `tools/call` 先按 `(tool, a_search)` 解析到 mapping A，再改写为 binding A 的原始 `search`，上游返回后只用本次调用固定的 mapping A 反向映射为 `a_search`，不能按原始名称猜测 binding B。若两个 binding 抢占同一 `(tool, public_name)`，或同一 binding 重复提供 `(tool, search)`，候选发布必须整体失败。一次 `server/discover` 或 list 请求必须按以下顺序构造同一个 `CombinedMcpCapabilityView`：

1. 从 primary 读取唯一 `McpCapabilityViewHead` 和当前 signing key 信任事实，按 digest 加载并验证不可变 snapshot/AliasMap 与 overlay；若不满足 `head_epoch`、签名、当前 `signing_key_id/key_revision/state`、digest 或 overlay 完整性，失败关闭，不能回退到本地旧 head。
2. 以 overlay 路由状态生成候选条目，再使用当前请求的 `EffectiveAuthorizationContext` 做 ACL/ABAC 和 provider grant 过滤。该过滤是查询派生授权可用性，不写 snapshot、overlay 或共享 public 缓存；路由已明确 unavailable 的条目不能被授权结果重新标记为 available。
3. 如健康或路由控制采用查询时刷新，可在同一个 view 构造阶段合并当前权威 projection 或探测结果；输入必须有可比较的 revision/observed watermark，结果必须规范化为 `resolved_view_digest` 并记录 revision。无稳定 revision 的探测不得参与分页 discover/list 或可缓存结果，只能作为 admission 诊断。查询期只能细化 transient `upstream_unavailable`/`state_unknown`，不得把 `unbound、disabled、binding_revision_missing、trust_revoked、trust_view_stale` 等权威拒绝或 signing key 撤销重新变为 available；查询派生结果不持久化为新的 snapshot，也不能绕过第 4 步的 admission 重检。
4. 新 invocation 再次从 primary 读取当前 head 与 signing key 信任事实，并原子解析同一组合视图与 alias；随后独立检查当前 binding enabled、权限/grant、trust view、signing key revision/state 和上游可用性。overlay 为 unavailable 或 key 已撤销时按该方法对未知 name/URI 的标准错误拒绝，禁止 fallback 到旧路由。

`server/discover` 的核心 capabilities 只由上述组合视图中的 available 条目计算，结果 `_meta['com.omniagent.ars/capabilityView']` 携带 `headEpoch、snapshotRevision、snapshotDigest、overlayRevision、overlayDigest、controlFactsDigest、resolvedViewDigest、authorizationFactsDigest、degraded` 和不可用条目的 `mappingId、publicName、reason`。`tools/list`、`resources/list`、`resources/templates/list`、`prompts/list` 的每页也必须在 `_meta` 返回同一组组合视图标识；只返回 available 条目，不可用条目不得仍作为可调用能力宣传。管理诊断若展示 unavailable tombstone，只能在条目 `_meta['com.omniagent.ars/availability']` 表达 `state、reason、overlayRevision`，不得新增标准 Tool/Resource/Prompt 核心字段。

分页 cursor 至少绑定 `tenant_id、caller_id、workspace_id、head_epoch、snapshot_revision/digest、overlay_revision/digest、capability_view_signing_key_id、key_revision、key_state、control_facts_digest、resolved_view_digest、authorization_facts_digest、list method、sort version、keyset 与过期时间`，并用服务端密钥签名。后续页从 primary 重读 head 和当前 key 信任事实并重做当前授权过滤；所有标识与 `resolved_view_digest` 均未变化时才继续。head、overlay、key revision/state、授权事实、grant 或健康输入变化时，MCP 返回 JSON-RPC `Invalid params(-32602)`，在 `error.data['com.omniagent.ars/reason']='capability_view_changed'` 中要求客户端去掉 cursor 从第一页重试；原生管理 API 返回 409 `capability_view_changed`。不得静默混用两个页面，也不得返回跨 caller 的 cursor。

已固定的 `McpTask`、请求流和订阅不改写 snapshot/provider revision：capability-view signing key 撤销、插件 trust 撤销或其他永久撤销类原因停止上游新操作并按既有取消或 `outcome_unknown` 规则对账，临时 `upstream_unavailable` 只暂停/有界重试同一 revision。每次 task poll/update/cancel 等新上游操作仍重检原始 task binding、当前权限、grant、trust 和发起 snapshot 的 signing key 状态；owner 或权限失效时本地 API 按当前授权拒绝，terminal 结果也只能在原始 binding 与当前授权同时允许时读取。上述限制不改变 `McpTask` 的 provider revision，也不使用新 snapshot 重路由或重放。

这里的“实时”以控制检查的线性化点定义：新请求只有在 admission 已读到当前 head、capability-view signing key 状态和已提交的解绑、禁用、授权与 trust 事实时才接受；提交晚于该 admission 的变化按在途处理。长寿命 MCP stream/subscription 必须至少在每次新上游请求前以及每 15 秒的 checkpoint 重检当前权限、grant、binding、trust 和发起 snapshot 的 signing key；观察到 key 撤销或其他永久撤销即停止后续上游操作、发送明确终止错误并关闭连接；已经输出的数据不能追溯撤回。该 checkpoint 是安全收敛上限，不把 overlay 事件或 Redis 通知当作正确性来源。

#### 现代 HTTP 强制绑定与结果适配

下表“规范级别”只描述 MCP 官方要求；ARS 在其上增加 alias、审计和路由，不降低这些要求。这里的 request 指 JSON-RPC request，不把本版本未定义的 notification header 规则私自扩展成另一套标准。

| 项目 | 规范级别 | ARS 北向校验与南向生成 |
|---|---|---|
| `MCP-Protocol-Version` | 官方 MUST 与正文 `_meta['io.modelcontextprotocol/protocolVersion']` 一致 | 缺失、malformed 或与正文不一致返回 HTTP 400 + `HeaderMismatch(-32020)`；不支持版本返回 HTTP 400 + `UnsupportedProtocolVersionError(-32022)` 和支持版本列表 |
| `Mcp-Method` | 官方 MUST 用于所有现代 request POST，且等于正文 `method` | 北向先校验再路由，南向从最终改写后的正文重新生成，禁止沿用来路不明 header |
| `Mcp-Name` | 核心官方 MUST 用于 `tools/call`、`resources/read`、`prompts/get`；Tasks 扩展官方 MUST 用于 `tasks/get/update/cancel` | 分别等于 `params.name`、`params.uri` 或 `params.taskId`；缺失、非法、编码错误或解码后与正文不一致均返回 HTTP 400 + `-32020` |
| `Mcp-Param-{Name}` | 官方对标记 `x-mcp-header` 的 tool 参数规定提取、空值省略和校验规则 | 南北向按最终 tool inputSchema 处理；南向收到 `-32020` 时 SHOULD 重新 `tools/list` 检查 schema 后再决定是否安全重试，非幂等调用不得盲重放 |
| Base64 sentinel | 非安全 ASCII、控制字符、首尾空白及本身匹配 sentinel 的 plain-ASCII 值，官方 MUST 使用 `=?base64?{Base64(UTF-8(value))}?=`；标记大小写固定 | 南向编码，北向严格解码后按字符串与正文比较；header 名大小写不敏感、header 值大小写敏感，非法字符和解码失败按 `-32020` 处理 |
| 响应与 Origin | 客户端 MUST 同时接受 JSON 与请求级 SSE；服务器 MUST 校验 Origin | 两侧都实现 `application/json` 与 `text/event-stream` content negotiation；非法 Origin 返回 HTTP 403 |

alias 只有一个事实源，处理顺序是 ARS 决策：

1. 北向先按上表验证客户端正文与 public header 完全一致。tools/prompts/resources 从 primary 当前 head 指向的已验签 `McpCapabilitySnapshot + AliasMap` 原子解析 `(mapping_id、upstream route、binding revision、原始 name/URI)`，并验证该 mapping 在当前 overlay 中为 available；Tasks 方法则从 `McpTask` 持久映射解析固定 provider revision 与 upstream task ID。禁止 proxy 按 header 路由而 handler 按正文执行。
2. 在取得映射后、发送上游前，按当前 `EffectiveAuthorizationContext` 重检权限、provider grant、binding enabled、workspace 状态、trust view 和发起 snapshot 的 signing key revision/state。第 5.2 节链路缓存、discover 结果和旧 overlay 只能用于发现，不能替代这些检查；非终态 task/stream 的新上游操作同样重检。
3. 南向在一次调用内使用同一份不可变映射结果，同时改写 JSON-RPC `params` 和 `Mcp-Name`，并按上游原始值重新执行 Base64 sentinel 编码；Tasks 方法按 `McpTask` 映射同时改写 body/header 中的 task ID。路由、审计和 SPI 均保存 head/snapshot/overlay revision、`resolved_view_digest`、snapshot 或 task provider revision 与 mapping ID，但不持有数据库行锁等待上游。
4. 响应只把协议定义的 tool/prompt/resource 名称和 URI 字段按本次调用固定的 `mapping_id` 在同一 snapshot 反向映射，不模糊替换正文、base64 blob 或 opaque error data。即使多个 binding 的原始 name/URI 相同，也不得只按上游原始值选择映射；snapshot 发布前必须验证源侧与 public 暴露侧的唯一键；运行时发现缺失属于配置完整性错误，响应失败并禁止该 head 接收新调用，不能猜测名称。

现代结果适配规则：

| 结果 | 官方 MUST/SHOULD/MAY | ARS 决策 |
|---|---|---|
| 普通最终结果 | 所有现代 result MUST 有 `resultType: "complete"`；JSON-RPC error 不是 result | 上游同版透传时校验，网关生成或旧版适配时补齐；tool 的 `isError: true` 仍是 complete 结果，不改写成 JSON-RPC error |
| MRTR | 中间结果 MUST 为 `resultType: "input_required"`，不携带缓存 hints；带 `inputResponses` 或 `requestState` 的重试结果 MUST NOT 缓存 | 保留 inputRequests/requestState，不把 MRTR 中间结果写响应缓存 |
| 可缓存结果 | `server/discover`、tools/prompts/resources list、resource templates list 与 `resources/read` 的 complete 结果 MUST 有非负 `ttlMs` 和 `cacheScope(public\|private)`；同一 list 请求各页 cacheScope 必须一致 | 单上游未改写结果可透传经验证的值；聚合结果 `ttlMs` 取各贡献值、snapshot 新鲜期、overlay 输入新鲜期、授权事实有效期与授权策略剩余有效期的最小值，任一项未知或 degraded 时为 0。overlay/head/key revision/state 变化后旧 revision 的 `ttlMs` 不再延长，旧条目不可命中；key `REVOKED` 时 `ttlMs` 立即按 0 处理 |
| 缓存可见性 | private 只能在相同 authorization context 内复用，不得跨上下文共享；public 表示不含用户特定数据 | ARS 默认把 caller 定制 workspace 的聚合结果标为 private。缓存键至少包含 `head_epoch、snapshot_revision/digest、overlay_revision/digest、capability_view_signing_key_id、key_revision、key_state、control_facts_digest、resolved_view_digest、tenant_id、caller_id、workspace_id、完整 authz_context_hash、authorization_facts_digest、method/filter`，绝不跨 caller 或授权上下文；只有能证明对所有授权上下文完全一致时才标 public，上游 public 不自动传播为聚合 public。命中后仍须确认当前 head、key revision/state 与输入 revision，禁止把缓存当 admission 依据 |
| Tasks | 创建结果为 `resultType: "task"`；`tasks/get/update/cancel` 的标准结果为 complete；任务 `ttlMs` 不是缓存 TTL | Tasks 结果不写 MCP 响应缓存，生命周期仅按 Tasks 规范处理；首版不支持的扩展结果类型不得伪造 |

#### 版本、传输与 OAuth 流程

```mermaid
sequenceDiagram
    participant C as MCP Client
    participant G as ARS Gateway
    participant P as Provider Plugin
    participant U as Upstream Server

    C->>G: 带版本、Mcp-Method、适用 Mcp-Name 的请求
    G->>G: 校验 token、caller workspace、header/body
    G->>G: 读 head，固定组合视图并重检当前授权
    G->>P: 固定调用上下文、映射 ID、绑定 revision 与 trust view
    P->>U: 同步改写正文/header 的现代请求或旧版适配
    alt 上游版本不支持
        U-->>P: 支持版本列表
        P-->>G: 结构化版本错误
        G-->>C: 标准协议错误
    else 正常响应
        U-->>P: JSON 或请求流
        P-->>G: 保留 MCP 语义的结果
        G->>G: 校验 resultType/cache，反向 alias
        G-->>C: JSON 或请求流
    end
```

- 现代版每请求验证版本与 capability，不建立虚假的 ARS 协议 session。请求连接自然落在某 API 实例，SSE 关流按规范传播取消；其他断连只做资源清理，不假设上游已取消。其他实例可处理下一请求。
- 旧版 HTTP session 保存加密 upstream session handle、owner instance、lease epoch 和 expiry，按 caller workspace 与 session 做 sticky routing。实例故障后，只有上游 session 仍可访问且安全校验通过时才允许 attach；否则返回需要重新初始化的协议错误。
- stdio 只在南向 runner 托管，不暴露为北向网络传输。进程以 `(caller, server, credential_scope)` 隔离，使用制品 allowlist、非 root、只读根文件系统、资源配额和 egress 策略。
- stdio runner 崩溃后不能假装旧进程仍在；应创建新进程，现代版重新 discover，只有旧版再 initialize 创建新 session。未确认完成的非幂等调用进入 `outcome_unknown`，不重放。
- 北向 MCP endpoint 作为受保护资源发布 RFC 9728 metadata，未授权响应携带正确的 `WWW-Authenticate` 与 `resource_metadata`；只接受 audience/resource 指向该 MCP endpoint 的 ARS token。
- 上游 OAuth 支持受保护资源发现、授权码与 PKCE、resource indicator、token 安全存储和 refresh；优先采用最新版推荐的 Client ID Metadata Documents，Dynamic Client Registration 只用于需要兼容的旧上游。按规范校验授权响应中的 `iss`，禁止 token query 参数、禁止把 ARS access token 透传给上游。
- Streamable HTTP 校验所有请求的 `Origin`，非法时返回 403；本地 stdio 仅绑定 localhost 或受控 IPC，所有网络连接都鉴权。客户端与服务器必须同时支持 JSON 和请求级 SSE 的 content negotiation，不能仅实现其中一种。

#### MCP Tasks 持久闭环

首版支持 Tasks，但仅支持官方 2026-07-28 Tasks 扩展规定的 `tools/call`，不把它推广到其他方法，也不在旧版 MCP 上伪造该扩展。服务器是否创建 task 由上游按请求决定；客户端声明扩展不代表要求异步。ARS 首版不自行把同步上游调用改造成 task。

**任务授权绑定与重检**

Task 创建请求在调用上游前，必须先验证当前请求的 `CallerActorAssertion`/ARS 委托 token/服务端会话，生成规范化 `ActorContext` 与 `EffectiveAuthorizationContext`，同步调用 `TaskAuthorizationRevocationFence.GetCurrent` 校验当前 key/issuer scope/session/delegation 事实，再把二者封存为不可变 `McpTaskAuthorizationBinding` 并关联到 `McpCall`；请求中的 `end_user_id/agent_id/session_id/delegation_chain` 只能用于提示一致性，不匹配在任何 binding 或上游调用前拒绝。fence 不可达、当前事实缺失或返回撤销时不得封存 binding，也不得调用上游。该 binding 与 call 必须在发出上游 `tools/call` 前本地提交，提交失败时不得调用上游。上游返回 `CreateTaskResult` 后，`McpTask`、全部初始 `McpTaskInput`、domain task、服务端 `McpTaskDeadlineFact` 和 outbox 必须在同一事务引用该绑定；任何步骤都不能从 public task ID、当前 workspace 成员、“同一个 caller”或请求 hint 重新推导 owner。没有可验证的绑定、绑定 schema 不受支持或无法从已验证据得到有限 `not_after` 时不得创建新 task。升级前缺少 binding 的存量 task 也不得按 caller/workspace 回填；只有原始已持久 actor/authorization 证据能重建并重新授权时才可重新封存，否则 terminal 读取按未知 task 拒绝，非终态停止上游新操作并按取消/`outcome_unknown` 规则处理。

Task 创建在 binding/call 本地提交后、发送上游 `tools/call` 前还必须再次调用 `TaskAuthorizationRevocationFence.GetCurrent`；第二次快照是“是否允许产生新上游任务”的线性化点。撤销在该快照前提交时不得发送，已提交的未使用 binding/call 只作失败审计；撤销在该快照后提交时，该创建请求可视为先于撤销完成，之后的新创建、读取或 worker 操作仍必须拒绝。第二次 fence 不可达时同样不得发送上游。

`tasks/get`、`tasks/update`、`tasks/cancel` 和 terminal result 读取统一执行以下检查，缺一不可。认证通过后先同步调用 `TaskAuthorizationRevocationFence.GetCurrent`，再按 public task ID 查询 MCP 域 primary；fence 返回已撤销、无对应精确事实或事实摘要不一致时，不得读取 task，直接按不存在或已清理 task 返回。primary fence 本身不可达、超时、返回不一致快照或无法证明撤销缺口已补齐时，不查询 task，也不使用本地正缓存；对已有和不存在 task 统一返回可重试的 `task_authorization_unavailable`（原生 503 与 MCP `-32603` 的稳定 ARS reason，响应形状相同，不包含 task 是否存在）。

“无对应精确事实”只按当前请求的 `ActorContext.source` 判定：`CALLER_ONLY` 不要求 key/session/delegation 行，但必须证明 caller/client 认证与当前 ACL/grant；actor-bound 请求缺少其 key、issuer scope、session 或 delegation 任一当前事实都拒绝。

1. fence 返回的 `fence_epoch、snapshot_digest、CallerActorSigningKey.state/revocation_revision、issuer scope revision、session epoch/revision/revoked_at、每跳 delegation revision/revoked_at` 必须来自同一个 identity primary 一致性快照，并覆盖当前请求和 binding 所需的事实；随后从 MCP 域 primary 按 `(tenant_id, caller_id, workspace_id, public_task_id)` 读取 `McpTask`、原始 binding、当前 ACL/grant 和最新 deadline fact，验证 `binding_schema_version/binding_revision`、`binding_digest`、`task_owner_identity_digest` 与行间复合外键一致；不从创建连接、实例内存或只读副本恢复 owner，也不把 fence 或事件当作 task 行。
2. 必须从当前请求重新验证可信 `ActorContext` 并生成 `EffectiveAuthorizationContext`，要求 caller、workspace、domain、actor source/issuer/subject、end_user issuer/subject、agent issuer/id、session issuer/id/epoch、有序 delegation chain 和有效 action/resource scope 与原始绑定逐项一致，且 `owner_identity_digest` 完全相同。仅请求字段改成相同明文、仅 caller/workspace 相同、token 看起来属于同一用户或 public task ID 可读，都不能通过。provider config/revision 不得取自当前 head 或客户端输入，必须同时等于 binding 和任务固定映射。
3. 要求当前凭据、actor assertion、session、delegation grant 和签名策略/ACL 快照均未过期；Task 的 key/issuer scope/session/delegation 必须使用本次 primary fence 取得的当前事实，不得使用最多 60 秒的本地撤销缓存。Foundation 签名的 policy 快照只能在其有效期和 MCP 域 ACL/grant 当前 revision 下使用；快照过期、缺失、无法验证或需要 fresh decision 时 fail-closed。actor signing key、session epoch、delegation 撤销与当前 ACL/policy/membership revision 不得回退到原始基线之前，并必须对同一 task action/resource/scope 给出 allow。任何 deny、撤销、成员失效、grant 撤销、issuer/audience/key/scope 不符或不可判定都 fail-closed。
4. 要求当前时间早于 `effective_read_deadline = min(binding.not_after, task_expires_at)`。`binding.not_after` 在创建时只取创建前已知的 actor assertion、session、delegation 绝对到期和任务授权策略最大生命周期最小值；task TTL 尚未返回，明确不参与 binding 计算。upstream 返回 TTL 后由服务端 `McpTaskDeadlineFact` 二次绑定 `task_expires_at`；TTL 为 `null` 时取 `min(binding.not_after, createdAt + task_ttl_policy_max)`。TTL 延长只能在 `binding.not_after` 与 `createdAt + task_ttl_policy_max` 内扩展 `task_expires_at`，不能扩展 `binding.not_after`；access token 刷新、重新登录、调用方传入 TTL 或清理 task 都不能延长最终截止时间。terminal 数据可以按数据保留策略保留，但授权截止后不可再读取。
5. `tasks/update` 和 `tasks/cancel` 还要在同一事务内以 `McpTask.revision`、`task_authz_binding_digest` 和允许的状态机前提做条件写，并重读 MCP 域当前 ACL/grant 与 deadline fact；本次 `GetCurrent` 是写操作授权的线性化点，若在取得该 fence 快照前撤销已提交，必须拒绝；若撤销在该快照之后才提交，则该操作视为先于撤销完成，后续请求必须拒绝。校验失败必须发生在 input 行、cancel intent、domain command、outbox 或上游调用产生之前。worker 的每次状态合并和上游操作也必须携带同一 binding digest，旧 owner 或错误绑定不能通过 fencing CAS。

允许的合法刷新只有三类：同一 actor issuer/subject、authenticated client 和有效 scope 下轮换 access token、ActorAssertion 签名 key 或 introspection 指纹；同一 session issuer/id/epoch 与 agent 身份续期短期凭证；ACL/policy/membership/撤销视图单调前进且重新授权仍允许完全相同的 task action/resource/scope。断言 key rotation 只有在同一 issuer/subject、scope 不扩大且新 key 已登记未撤销时保持 owner；session epoch、end-user issuer/subject、agent issuer/id 或 delegation chain 改变均属于 owner 交换。ACL/policy 是动态授权事实，不是 owner 身份；全局 revision 前进本身不等于 owner 交换，只有其使当前任务授权不再成立时才拒绝。合法刷新不得改写原始 binding、原始 actor/ACL/policy 基线、`not_after` 或 deadline fact，只记录本次使用的当前 revision 与决策。token exchange 若改变 subject、client、delegation chain、end user、agent、session 或有效 scope，按 owner 交换拒绝；即使 caller 不变也不能降级为 refresh。

原始 actor issuer/subject、delegation chain 任一跳、subject、end user、agent、session/epoch、workspace、domain 或 provider revision 改变均属于上下文不同并拒绝；当前 ACL/policy 更新后若同一授权已不成立，同样拒绝。请求 hint 与已验证 ActorContext 不匹配、同一 caller 的另一凭证未携带原 actor 证据、assertion issuer/audience/key/scope/expiry 验证失败或 session epoch 不同，也按上下文不同处理。认证边界本身不可验证时返回统一 `401` challenge，不查询 task、不泄露资源存在性；已完成认证但不是 owner 的 Tasks 调用统一映射为“不存在或 TTL 已清理 task”的相同错误对象、状态码、响应形状、retryability/header 和失败副作用。原生 terminal/诊断读取同样使用不存在或已清理资源的 404，不返回 owner mismatch、请求字段不符、过期、撤销、交换或 caller-only 等区分，也不产生不同的成功路径或 task 状态变化；内部审计可记录原因。撤销权威事实是 identity primary 同一事务提交的 key/issuer/session/delegation 状态、revision 与 `fence_epoch`，以及 MCP 域 primary 当前 ACL/grant；outbox 事件、NATS、Redis 和本地验证缓存都不是线性化事实。`GetCurrent` 的快照获取是四个入口的授权线性化点：撤销在该快照前提交则新请求必须拒绝；撤销在快照后提交时，仅已经线性化在该快照上的请求可继续完成，之后开始的任何请求都必须拒绝。任何实例都不得以“事件未到”“缓存未超过 60 秒”或本实例曾 allow 为由放行 terminal read、update 或 cancel。首版不提供任务共享，同一 caller/workspace 不是共享 ACL；未来若共享，必须新增独立 task ACL、显式授权和独立测试，不能复用 owner binding 放行。

**不可达与跨实例时序**

- 认证证据本身无法验证时，在 task 查询前统一返回 `401`。认证通过后，`TaskAuthorizationRevocationFence.GetCurrent` 不可达、超时、返回不一致快照或撤销缺口未补齐时，所有 Tasks 方法在查询 task 前统一返回 `task_authorization_unavailable`，不得回退本地策略、旧 fence、旧 key/session 状态或历史 allow。MCP 域 primary 不可达时同样 fail-closed，不能返回已缓存 terminal result。
- Foundation PDP 不在普通资源调用主链路上同步查询；Task 也不把完整 PDP 调用加入主链路。若 Foundation 不可达但任务授权所需的 policy 快照仍未过期、签名有效、revision 可验证，且 ARS identity primary fence、MCP primary ACL/grant 均当前可证，则可按该快照继续；policy 快照过期/缺失/签名失效、需要 fresh decision、或 Foundation 已撤销事实存在未补齐缺口时，统一 `task_authorization_unavailable`。任何 Foundation 故障都不得让任务改用更旧的本地 allow 或跳过 identity primary fence。
- 跨实例时序固定为：撤销写入先在同一 identity primary 事务提交精确事实与 `fence_epoch`；outbox/NATS/Redis 事件可延迟、重复、乱序或丢失；任一实例在撤销提交后取得的 fence 快照都会看到更高 epoch 和撤销状态，必须拒绝；本地事件只用于提前失效，不能让未收到事件的实例继续 allow。若 fence 快照与撤销提交并发，以 fence 快照获取顺序线性化：先取得旧快照的请求或已通过发送前第二次快照的 Task 创建可完成，之后开始的请求必须看到撤销并拒绝。两个 API 实例、worker、Task 创建和 terminal 读取执行同一规则，不依赖事件到达先后。

**协商与创建**

- `server/discover` 仅在当前 workspace 至少一个已绑定、已验证上游支持 `io.modelcontextprotocol/tasks` 时声明该扩展。北向客户端必须在原 `tools/call` 的 per-request client capabilities 中声明；ARS 南向也只在该声明存在且目标上游支持时声明。
- 上游返回 `CreateTaskResult` 后，MCP 域必须在同一 PostgreSQL 事务中用已封存的 `McpTaskAuthorizationBinding` 创建 `McpTask`、关联 domain task、初始 `McpTaskInput`/结果记录、按 `ttlMs` 签发的服务端 `McpTaskDeadlineFact` 和 outbox；task 与每个初始 input 的 binding ID、schema/revision、`binding_digest` 和 `task_owner_identity_digest` 必须完全一致。`ttlMs` 必须按上游 createdAt 语义计算，且不得超过 `binding.not_after` 或 `task_ttl_policy_max`；请求中的 `ttlMs/deadline` 被忽略。保证北向 `tasks/get` 从 primary 可见后，才返回新的 public `CreateTaskResult`。public task ID 由 ARS 独立生成，不能直接把 upstream task ID 暴露为跨系统主键；提交失败时不得丢弃已取得的上游 task 证据，也不得用当前调用方上下文重建另一个 owner 绑定。
- 创建结果为 `resultType: "task"`，包含 public task ID、初始 status、createdAt/lastUpdatedAt、ttlMs 与 pollIntervalMs；返回的 `ttlMs` 是上游观察值经服务端上限和 `binding.not_after` 收缩后的展示值，不是调用方可延长授权的输入。上游初始为 input_required 时同样持久化全部 inputRequests。未声明客户端绝不能收到 task 结果；若上游在 ARS 未声明时违规返回 task，ARS 不转发，按上游协议违规返回 JSON-RPC `Internal error(-32603)` 并审计、隔离该路由。
- 客户端未声明且上游只能以 task 完成时，按官方规范返回 `-32021 MissingRequiredClientCapability`，`data.requiredCapabilities.extensions` 指向 Tasks。上游不支持 Tasks 时走核心有界同步；不能同步完成则显式报错，不改变结果形态。
- 上游已创建 task 而 ARS 映射提交失败时不得返回 public task ID；若已取得 upstream task ID，将其与 provider request ID 写入失败对账记录，否则保留第 4.3 节 attempt_intent 并标记 outcome_unknown。响应丢失时不得盲目再次 tools/call，首版也不承诺能从没有枚举能力的上游找回孤儿 task。

**状态与持久路由**

| 内部 ARS 状态 | 北向 MCP 状态与载荷 | 转换约束 |
|---|---|---|
| `queued`、`running`、`cancel_requested` | `working` | cancel ack 后仍可一段时间是 working；不暴露内部 lease 状态 |
| `input_required` | `input_required + 全部未满足 inputRequests` | input key 在任务终生不复用，输入请求按原协议信任模型处理 |
| `succeeded` | `completed + result` | result 是原 `tools/call` 的 complete `CallToolResult`；包括 `isError: true` |
| `failed` | `failed + error` | error 必须是 JSON-RPC error object；provider 业务失败与协议错误不混写 |
| `cancelled` | `cancelled` | 仅在确认取消终态后进入，不在收到 cancel 请求时立即假设成功 |
| `outcome_unknown` | `failed + ARS 生成的 JSON-RPC error` | `error.data['com.omniagent.ars/outcomeUnknown']=true`；这是 ARS 映射，不表示上游未执行，后续只对账不自动重放 |

MCP `completed/failed/cancelled` 是终态，持久条件更新禁止终态再变化。后台 task worker 用 domain task lease/epoch 保证每个 task 同一时间只有一个执行者、至多一个上游 get/update/cancel 操作在途，并按固定 provider revision 顺序轮询 `getTask`；每次发送上游操作前同步调用 `TaskAuthorizationRevocationFence.GetCurrent`，并从 MCP 域 primary 重读原始 task binding、当前 ACL/grant、deadline fact 和发起 snapshot 的 capability-view signing key 当前 revision/state。fence 不可达、`REVOKED`、actor/session/delegation 失效或 owner 授权失效时只做本地取消/对账，不再发送，也不使用本地 60 秒缓存。上游返回新 TTL 时，worker 先计算 `upstream_observation_digest`：`lastUpdatedAt` 早于当前值直接丢弃；晚于当前值才可作为候选并在计算后以 `task_deadline_revision` CAS 签发新 fact；相等时只有 observation digest 完全相同才按幂等重复忽略，若 TTL、status 或 result 任一不同，则不写 task 状态/result、不签发 deadline fact，持久化冲突证据与对账并置 `deadline_reconcile_required=true`，只有严格更新的上游观测或人工对账可清除。新 fact 必须重算 `task_expires_at/effective_read_deadline` 并校验 `binding.not_after` 与 `task_ttl_policy_max`；不能把上游 TTL 直接写成授权上限，也不能用迟到的旧 TTL 回退/延长状态。写入同时校验 owner/epoch、`task_authz_binding_digest`、`task_deadline_revision`、`McpTask.revision` CAS 和合法状态机，旧 owner 的迟到响应直接丢弃，终态优先。上游 `lastUpdatedAt` 在同一 task 内只用于严格新旧比较，不被假设为唯一版本或全局顺序；同值不同内容必须按冲突处理。状态变化、最终 result/error 与 outbox 在同一 MCP 域事务提交。workspace 改绑不改变已有 task 的 provider revision。

任意 API 实例收到 Tasks 方法后，先同步调用 `TaskAuthorizationRevocationFence.GetCurrent`，再从 MCP 域 primary 按 `(caller, workspace, public task ID)` 读取 `McpTask`、原始授权绑定、当前 ACL/grant 和最新 deadline fact，完成第 5.2 节 actor context/owner/当前授权重检后，再依据持久 provider config、revision 和 upstream task ID 路由；不依赖创建连接的 API 本地内存。actor assertion 的 issuer/key/audience/scope、session epoch 和撤销事实不接受 60 秒本地正缓存；本地只可缓存按完整 fingerprint/revision 索引的不可变公钥与解析结果，且必须先由本次 primary fence 证明 revision/state 相同。实例无法确认当前 actor key/session 状态或 fence 不可达时，Tasks 读写统一 fail-closed，不查询 task。不同实例必须对同一 canonical ActorContext/binding 计算相同 `actor_context_digest`（与验证时间无关）、`binding_digest`、deadline 与授权结论；`actor_verification_evidence_digest` 可因 `verified_at/jti` 不同而不同。本地不得保存可绕过重检的正授权结论。plugin-host 只按第 6.4 节选择同一 revision 的可用宿主，host 故障不改变 public/upstream ID 映射。

| 方法 | 北向行为 | 南向上游行为与一致性 |
|---|---|---|
| `tasks/get` | 校验 caller/workspace、`Mcp-Name == params.taskId` 和原始 `McpTaskAuthorizationBinding`；重新验证 `ActorContext` 并生成当前 `EffectiveAuthorizationContext`，要求稳定 owner 摘要逐项一致、assertion issuer/audience/key/scope/expiry 有效、当前 ACL/policy 对同一 action/resource 允许，且当前时间早于 `effective_read_deadline`，然后才返回最新持久 `DetailedTask` 与 `resultType: "complete"`；terminal 必须带 result 或 error，input_required 必须带全部未满足请求。读取 terminal 与非 terminal 都执行同一 owner 重检 | worker 按上游 pollInterval 有界刷新；北向轮询不直接放大成上游请求。terminal 只读持久结果且不触发上游；跨 caller/workspace、同 caller 不同 end-user/agent/session/delegation/subject/scope、请求 hint 冒充、owner 交换、过期、撤销、provider revision 不符或已清理 ID 统一按不可区分结果处理 |
| `tasks/update` | 先完成与 `tasks/get` 相同的 owner、过期、撤销和当前授权检查，再仅接受当前 input_required 的请求键；新响应按 `(task_id, input_key)` 唯一写入，并校验该行与 task 的 binding digest 一致；响应 hash、domain command 与 outbox 同事务，立即返回空 complete ack | worker 用稳定命令 ID 调 `updateTask`；重试安全，未知或已满足 key 按官方 SHOULD 忽略。允许部分响应，未满足期间保持 input_required，更新可观察状态允许滞后于 ack；授权检查失败不得写入响应或向 worker 发命令 |
| `tasks/cancel` | 先完成与 `tasks/get` 相同的 owner、过期、撤销和当前授权检查；对非终态持久化 cancel intent、domain command 与 outbox 后返回空 complete ack；终态重复取消也只在同一 owner 绑定下直接 ack | worker 调 `cancelTask`，不能使用 `notifications/cancelled` 代替。取消协作式，可能最终 completed/failed；完成与取消竞态由持久状态机和终态 CAS 决定，绑定不符时不得产生 cancel intent 或上游调用 |

`ttlMs` 以上游 createdAt 为起点，可为 `null`，只能由上游 `CreateTaskResult` 或 `getTask` 返回，调用方提供的 `ttlMs/deadline` 一律忽略。ARS 不把它直接写入授权 binding，而是由 MCP 任务服务签发追加写的 `McpTaskDeadlineFact`：`task_expires_at = min(createdAt + ttlMs, binding.not_after, createdAt + task_ttl_policy_max)`；`ttlMs=null` 时 `task_expires_at = min(binding.not_after, createdAt + task_ttl_policy_max)`。`task_ttl_policy_max` 是服务端策略上限，caller 只能在其内收紧，不能提高；后续策略变化不能放宽既有 deadline，只能保持或收紧。后续 update 从非 null TTL 变为 `null` 时不得清除或延长既有 `task_expires_at`，只能保持当前值或由更严格策略收紧。`effective_read_deadline = min(binding.not_after, task_expires_at)` 是对外任务授权截止时间；`binding.not_after` 是不可变前置上限。上游延长 TTL 可以在 `binding.not_after` 以内产生新的 deadline revision 并安全扩展最终读取截止；上游缩短 TTL 产生更短 revision；两者都不能改写旧 fact、原 binding 或历史结果。设计上不原地扩展 `binding.not_after`：所谓 TTL 后的安全扩展只作用于服务端二次 deadline，且不可能超过 binding 上限；若业务需要超过该上限，必须重新授权并生成新的 binding/task，不能修改原 not_after。

`upstream_last_updated_at` 相同不代表响应相同：只有 `upstream_observation_digest` 也相同才算幂等重复；同时间戳下的 TTL、status 或 result 任一不同都不得据此生成 deadline fact、延长/缩短 `effective_read_deadline` 或提交任务状态，而是保留最后一个已接受事实，记录冲突证据并进入对账。严格更晚的 `lastUpdatedAt` 才可触发下一次 deadline CAS；较早值始终丢弃。没有唯一上游版本时，不得以到达顺序、`observed_at` 或更高的本地 `deadline_revision` 推断新旧。

terminal result/error 可以按数据保留策略保留到 TTL/审计期限，但 `tasks/get`、terminal read、update 和 cancel 在 `effective_read_deadline` 之后统一按未知 task 处理。task 清理采用 tombstone/软删除，先使 public task 不可读，再异步清理结果对象；binding、deadline fact、审计和对账证据保留到各自保留期，只有不再被任何证据引用的对象才可硬删除。清理、删除或结果迁移不得新增 deadline fact 或延长最终截止；清理后仍按不存在 task 拒绝读取。binding、actor key、session、delegation 或策略/ACL 撤销的提交立即压过任何更晚的 TTL/deadline，deadline fact 不能恢复授权。`pollIntervalMs` 取上游建议与 caller 下限的较大值并设服务端上限，客户端 SHOULD 遵守，ARS 可对过快轮询限流。TTL 到期不自动取消外部副作用，清理也不删除审计、deadline fact 与对账证据。

首版不实现官方 MAY 的 `notifications/tasks`，只提供轮询；不接受 taskIds 的订阅请求并返回明确能力错误。provider 授权撤销、插件 artifact/key/root 信任撤销、capability-view signing key 撤销或 binding 禁用后不得继续秘密调用上游：已持久 terminal 结果仍可在原始 `McpTaskAuthorizationBinding` 与当前授权都通过时只读读取，非终态停止刷新并按第 5.2 节既有取消/对账规则确认取消或映射为 outcome_unknown，生成上述 MCP failed 终态和审计；这不宣称上游已取消或失败，也不因新 key 发布而恢复旧 task 的上游轮询。

```mermaid
sequenceDiagram
    participant C as MCP Client
    participant A as 任意 ARS API
    participant I as Identity Primary (Revocation Fence)
    participant D as MCP Domain DB
    participant W as MCP Task Worker
    participant U as Upstream MCP

    C->>A: tools/call + Tasks capability
    A->>I: TaskAuthorizationRevocationFence.GetCurrent
    I-->>A: fence_epoch + key/session/delegation facts
    A->>D: 提交 McpCall + McpTaskAuthorizationBinding
    A->>I: 发送前再次 GetCurrent
    I-->>A: 当前 fence 快照
    A->>U: 经固定 revision 的上游调用
    U-->>A: upstream CreateTaskResult
    A->>D: 同事务保存 McpTask、映射、task、outbox
    A-->>C: public CreateTaskResult
    C->>A: 另一实例 tasks/get(public taskId)
    A->>I: GetCurrent
    I-->>A: 当前 fence 快照
    A->>D: primary 读取持久状态/ACL/grant
    A-->>C: DetailedTask + resultType complete
    W->>I: 每次上游操作前 GetCurrent
    I-->>W: fence_epoch + key/session/delegation facts
    W->>U: getTask / updateTask / cancelTask
    U-->>W: 状态、输入或终态
    W->>D: CAS 合并状态并写 outbox
```

#### 插件 SPI

`McpProviderSPI v1` 不是单一 `callTool`，而是：

- `discover`、`list`、`invoke`、`readResource`、`getPrompt`、`complete`；`invoke` 返回显式区分的 `complete/input_required/task_created` outcome，`task_created` 带 upstream task ID 与初始 Task，不用任意 JSON 猜测；
- `getTask`、`updateTask`、`cancelTask` 作为 Tasks 能力方法，参数含固定 provider revision、upstream task ID、稳定 command ID 和 inputResponses；`openRequestStream`、`openSubscription`、`cancel`、`closeLegacySession`；
- `validateConfig`、`healthCheck`、`startOAuth`、`finishOAuth`、`revokeGrant`。

SPI 消息保留 JSON-RPC method、params、标准 `_meta`、`resultType`、适用的缓存字段与协议版本，同时增加独立的 ARS 调用上下文。插件不得把 caller token 放进 `_meta`。只有声明 Tasks 能力的插件可实现任务方法；未声明时宿主返回 capability unsupported，不用通用 invoke 模拟。现代和旧版适配器可以共享无状态领域映射，但不得共用同一个假设“所有版本都有 initialize”的传输实现。

参考架构中的 ToolPlugin 只作为本域的 **`generic-rest-tool` provider profile**：管理员声明普通 REST API 的 tool schema、参数映射、只读/副作用属性和结果映射，由 L1 或 L2 执行后封装为标准 MCP Tool。它不是跨六域 SPI，不接管 Skill 制品、知识检索或记忆写入，也不开放任意脚本执行。generic remote MCP、MCPHub、stdio、OAuth、长流和 Tasks 使用 L2；L1 只能承载无复杂签名、单次有界 HTTP、无持久会话的简单 REST tool。

其他域的 MCP facade 由 MCP 传输组合层经版本化 application contract 调用所属域，不走 `generic-rest-tool` 绕过领域校验；其结果与该域原生 API 共用权限、revision 和审计事实。

`McpBinding(source_type=domain_facade)` 使上述 facade 与 upstream server 使用同一快照、alias 和发布流程；`McpTask` 首版仍只映射上游 MCP Tasks，不为有界同步 facade 创建虚假任务。domain facade 不实现 `McpProviderSPI`，而是由 MCP 域通过所属域公开 application contract 调用，防止把六域 provider 适配器重新合并。

#### 隔离与降级

- 熔断键为 `(caller, provider_config, upstream_endpoint)`，不是整个 MCP 域；一个 server 失败不拖慢其他 server。
- 发现刷新有单飞锁、并发页数与最大条目限制；上游 list_changed 只把对应 caller workspace 标记为需要刷新，不原地改写当前 snapshot。刷新期间继续使用旧 head，候选 snapshot 与完整 overlay 原子发布后才切换。
- 对不可达 server 的聚合 discover 返回当前 head 组合视图并带 `degraded`，其中受影响 mapping 必须由新 overlay 显式标记 unavailable；没有已验证 snapshot 则明确失败。超过快照条目或页数上限时拒绝发布，不能截断后伪装成完整能力。任何新 invocation 都不得使用组合视图中已解绑、已禁用、当前请求未授权、信任已撤销或上游不可用的旧路由；旧 snapshot digest 与存量 task 固定 revision 均保持不变。
- 工具描述、资源和 prompt 都是 prompt injection 与数据外泄入口；默认按策略要求用户审批，高风险工具禁用自动跨 provider failover。

### 5.3 知识库域

#### 领域模型与统一协议

| 实体 | 关键语义 |
|---|---|
| `KnowledgeBase` | caller 所有、检索配置、provider binding、当前 published index revision |
| `DataSource` | 上传、URL、Git 或外部同步来源与凭据引用 |
| `Document` 与 `DocumentVersion` | 逻辑文档与不可变内容版本，含 digest、mime、ACL、解析状态 |
| `Chunk` | 文档版本内的文本、结构路径、页码或 offset、token 数与 embedding revision |
| `IndexRevision` | 解析、切分、embedding、过滤和模型版本的完整可重建配置 |
| `RetrievalRecord` | 查询、过滤、候选、score、引用和 provider 诊断，不默认保存敏感正文 |

北向 API 是 `ARS Knowledge API v1`，不是行业标准：

- 数据集：`POST/GET/PATCH/DELETE /knowledge-bases`、`GET .../capabilities`。
- 文档：创建上传会话、完成上传、按文本创建、列表、版本、下载、删除、重新索引。
- chunk：在 provider 能力允许时列表、查看、更新和重建；不支持手工 chunk 的 provider 返回明确能力错误。
- 摄入：`POST .../documents/{id}:ingest` 返回 task；可查询每阶段进度、失败文档和重试。
- 检索：`POST /knowledge-retrieval:query`，输入 query、kb IDs、filter、top_k、retrieval mode、score threshold、index revision 和扩展；返回 text、score、score_kind、document version、chunk locator 和引用 URI。

同步检索有 bounded timeout；批量导入、同步和重建索引走任务。元数据提交后 read-your-writes，向量与全文索引是最终一致，响应必须带实际命中的 `index_revision`。

#### 默认与外部 provider

| 能力 | 默认 `builtin-knowledge` | RAGFlow provider | Dify provider |
|---|---|---|---|
| 数据集与文档管理 | 完整 | 映射官方数据集和文件能力 | 映射知识库与文档 API |
| 文档解析与 chunk | 首版文本与 Markdown 内建，其余格式插件化 | 使用其文档理解和 chunk 能力 | 使用其摄入与 chunk 能力 |
| 检索 | PostgreSQL 全文与 pgvector 混合检索，可配置 rerank | 映射检索 API，保留引用 | 映射 retrieve API 与 top_k、threshold 等 |
| 手工 chunk 管理 | 完整 | 按锁版 API 能力声明 | 按 chunks API 能力声明 |
| 异步状态 | ARS task 统一 | 映射上游状态，不轮询时也可事件适配 | 映射文档与索引任务状态 |
| 私有高级 pipeline | 不假装支持 | 仅经命名空间扩展暴露 | 仅经命名空间扩展暴露 |

默认 provider 使用 S3 保存原文、PostgreSQL 保存元数据与 chunk、pgvector 和全文索引。默认不引入独立搜索集群；超过容量基线时通过新的 search provider 拆出，不能改变北向语义。

`KnowledgeProviderSPI v1` 包含 `dataset`、`document`、`chunk`、`ingest`、`query`、`delete`、`getIndexStatus` 和 `capabilities` 方法组，所有批量方法有 progress、cancel 和部分失败报告。

该 SPI 不收缩为 `ContextPlugin retrieve/upsert/schema`：文档版本、摄入、索引 revision、引用定位和 ACL 是一等语义。MCP facade 只复用检索与读取 contract，摄取和管理仍走上述原生 API。单次、无会话的只读检索 provider 可用 L1；上传、解析、多阶段摄入、进度/取消和复杂 OAuth 由 L2 承载，不能因 L1 已支持 `query` 就宣称整个 provider 完整受支持。

#### 一致性、安全与故障

- 上传用短期单用途预签名 URL，完成时校验 caller、大小、digest 和 mime；对象 key 不可由客户端任意指定。
- 摄入以 `(document_version, index_revision, chunk_digest)` 幂等；worker 重启只重做未完成 chunk，发布 index pointer 需要 fencing。
- 删除先写 tombstone，使新查询立即排除，再异步删除派生向量与上游内容；清理失败进入对账，不能因后台 404 恢复可见性。
- ACL filter 必须在检索前下推，返回前再校验一次文档版本所有权；不能先跨库取 top_k 再只靠内存过滤，否则可能无结果或泄露 score。
- 不同 provider 的 score 不可直接比较，统一字段不声称统一概率；跨 KB 合并时保留分组与原始 score， rerank 只有显式请求才执行。
- 外部检索以同一 provider、同一配置直连结果为对照，适配层不得悄悄换 embedding、切分或索引版本。

### 5.4 本体库域

#### 稳定协议与领域模型

采用 RDF 1.1、SPARQL 1.1 Query/Update/Protocol/Graph Store、OWL 2 和 SHACL Recommendation；RDF/SPARQL 1.2 在成为 Recommendation 且 provider 契约通过前只能作为隔离实验，不进入稳定能力声明。

- 实体：`OntologyDataset`、`OntologyVersion`、`NamedGraph`、`ShapeGraph`、`ReasonerProfile`、`SparqlOperation`。
- 每个版本不可变，含 source RDF digest、base IRI、命名图、OWL profile、SHACL revision、推理配置和发布时间。
- 管理 API 负责数据集、版本导入导出、shape、发布、校验、推理任务和 provider binding。
- 查询使用原生 SPARQL HTTP 与 content negotiation；图管理使用 Graph Store Protocol。另提供简化的 class/property/individual 浏览 API，但它只是投影视图，不能替代 RDF 语义。
- 原生 SPARQL Query、SPARQL UPDATE 和 Graph Store 请求保持标准同步语义，不能擅自返回 ARS task JSON。需要异步时调用独立的 `POST /ontology-datasets/{id}:apply-update`、`:import` 等 ARS REST 命令并返回 task；客户端可显式选择长操作任务化。
- 同步 UPDATE 或 Graph Store 变更只有在对应新版本提交并发布后才返回成功，写操作以 `If-Match` 携带 expected version。超时断连后可通过 operation ID 对账，但不能把“已接受异步处理”冒充标准协议响应。查询结果标注 `dataset_version` 与一致性级别。

#### 默认与外部 provider

| 能力 | 默认 `managed-jena` | RDF4J provider | Virtuoso provider |
|---|---|---|---|
| RDF 数据与 named graph | 完整 | 经 Repository 或 HTTP 映射 | 经 SPARQL endpoint 映射 |
| SPARQL 1.1 query/update | Fuseki，更新受 ARS 版本工作流约束 | 以锁版 endpoint 能力为准 | 以其实现差异和能力探测为准 |
| SHACL | Jena SHACL | 不支持时独立 Jena 校验 worker，显式标记外部执行 | 无原生能力时同左 |
| OWL 推理 | 只发布明确配置的 profile 与 reasoner 结果 | 由实际 Sail 或 endpoint 声明 | 由实际上游声明 |
| 水平读扩展 | 不可变版本只读副本 | 依赖部署，不伪造 | 依赖部署，不伪造 |

默认 provider 不把本地 TDB 文件当作多个 API 实例可共享的数据库。ARS worker 对一个 dataset 获得单写 lease，基于旧版本生成新不可变 RDF 版本，校验后写 S3；至少一个 Jena 读副本加载并可服务该版本后，才原子发布元数据指针，同步写请求随后才返回成功。读副本按 dataset shard 扩展。写少读多是明确前提，高频在线三元组更新应选专门外部 triplestore。

`OntologyProviderSPI v1`：`createDataset`、`importVersion`、`exportVersion`、`query`、`update`、`validateShacl`、`materializeInference`、`getCapabilities` 和 `getVersionStatus`。`query` 有结果上限、deadline 和流式结果；`update` 有版本基线与 fencing token。

本体不套用通用 Context `schema()`，因为 SHACL、OWL profile、推理派生图和 dataset version 不是知识库 schema 的同义词。MCP 查询 facade 只开放策略允许的只读能力并返回原生 SPARQL locator，完整 content negotiation、UPDATE 和 Graph Store 仍走标准端点。简单只读 SPARQL HTTP mapping 可评估 L1，但推理、版本物化、流式结果和 managed Jena 生命周期使用 L2/专用 worker。

外部 provider 必须二选一声明模式：`managed_version` 通过独立物理 dataset、provider snapshot 或等价机制实现不可变版本与基线校验；`provider_native` 只提供原生 SPARQL 及其自身一致性。后者不得伪造 `OntologyVersion`，也不得上架需要 CAS 的 ARS 版本写 API。没有能力时可以用只读镜像接入，或在清楚标注弱一致性的原生更新模式接入。

#### 一致性与安全

- `managed_version` 更新要求 `expected_version`；基线过期返回 409，不在旧图上静默覆盖。发布指针在 PostgreSQL 强一致，副本加载是最终一致。`provider_native` 必须在 capabilities 和响应中暴露其较弱一致性，不能套用本条的 CAS 承诺。
- 每个查询在 admission 时解析并固定一个版本：显式版本查询读取该版本；`latest` 查询读取当前发布指针，并且只能路由到已加载该版本的副本。副本未就绪时等待、路由可服务副本或返回 503，不能返回旧版本却声称是 latest。响应始终带实际版本；`at_least_version` 使用同样的下界校验。
- SPARQL 更新不支持通用幂等时，请求已发出后失联进入 `outcome_unknown`，通过对账版本 digest 决定后续动作，禁止盲重试。
- 默认禁止或严格 allowlist SPARQL `SERVICE`、外部 `FROM` 和 Graph Store 远程 IRI，防 SSRF 与跨 caller 联邦查询；限制查询深度、结果行、执行时间和内存。
- 推理结果写独立 derived graph，不污染 asserted graph；SHACL 与 reasoner 的版本、配置和报告都随 dataset version 可审计。

### 5.5 记忆域

#### 与知识库的区别及模型

记忆是 caller 内面向 user、agent、session 的可遗忘、带 provenance 与时效的主体状态；知识库是文档与索引。两者可以互相引用，但不能共用表或把 memory search 改名为 knowledge query。

- `MemorySpace`：caller 内的隔离空间与保留策略。
- `Episode`：原始事件、消息或观察，含 actor、occurred_at、source_ref 和敏感级。
- `MemoryItem`：显式或抽取的语义、情景、偏好或程序性记忆，含 scope、content、valid_time、importance 和 status。
- `MemoryRevision`：更新、合并、冲突、失效的不可变历史。
- `Provenance`：记忆到 episode、文档或外部源的引用。
- `ConsolidationTask`：抽取、去重、总结、遗忘与导出任务。

北向 `ARS Memory API v1`：

- `POST /memory-spaces/{id}/episodes`：追加原始事件，可同步确认落库、异步抽取。
- `POST /memory-items`、`GET/PATCH/DELETE /memory-items/{id}`：人工确定性管理。
- `POST /memory-search:query`：按 space、user、agent、session、kind、时间、valid_only、query、top_k 检索；`user/agent/session` 过滤只能收窄已验证 `ActorContext`，不能由请求字段扩展到其他端用户、agent 或 session。
- `POST /memory-spaces/{id}:consolidate`、`:export`、`:forget`：异步任务；forget 可先返回 task，但 tombstone 同步生效。

#### 默认与外部 provider

| 能力 | 默认 `builtin-memory` | Mem0 provider | Graphiti provider |
|---|---|---|---|
| 多层 scope | caller、space、user、agent、session | 映射 user、session、agent 等能力 | 由 group 与自定义模型映射，缺口显式返回 |
| 原始 episode 与 provenance | 完整 | 按 API 保留可获得的来源 | episode 与派生事实是核心抽象 |
| 时效与冲突 | valid time、revision、状态机 | 以锁版能力为准 | 映射带时效事实与历史 |
| 检索 | 全文、pgvector、过滤，可选图扩展 | add/search 等 API | 语义、关键词与图遍历混合检索 |
| 整理与遗忘 | 异步、可审计 | 依外部删除与整理能力 | 图构建任务与派生数据清理 |

默认 provider 使用 PostgreSQL 保存 episode、item、revision 与 provenance，pgvector 保存派生向量。手工记忆写入不依赖 LLM；自动抽取是可选异步管线，可经 `EmbeddingPort` 和 `GenerationPort` 绑定模型域。

`MemoryProviderSPI v1`：`appendEpisode`、`upsertItem`、`getItem`、`listRevisions`、`search`、`consolidate`、`forget`、`export`、`capabilities`。搜索 filter 是强约束，不是提示词。

记忆不与知识库共享 Context SPI 或大 service，`valid_time`、revision、provenance、consolidation 和 forget 必须独立存在。MCP facade 的 search/get/可选写 Tool 复用相同 scope 与 tombstone 检查，不成为绕过保留政策的第二入口。简单 add/search REST 可由 L1 声明部分能力；抽取、整理、图状态、导出和删除对账使用 L2/领域 worker。

#### 隔离与故障策略

- caller A 的 user UUID 与 caller B 即使相同也属不同记忆命名空间；缓存键包含完整 memory scope 与第 3.4 节 `authz_context_hash`。
- 检索只返回当前有效且未 tombstone 的记忆；历史版本仅审计角色可见。时间语义同时记录业务 valid time 与系统 observed time，防止用写入时间冒充事实发生时间。
- 自动抽取失败不影响原始 episode 落库；重试以 episode digest 和 extractor revision 幂等。冲突不静默覆盖，保留 competing revision 与解决状态。
- forget 立即阻止检索和缓存命中，再异步清理向量、派生图和外部 provider；外部不可确认删除时持续对账并显示非合规状态。
- 默认不记录正文日志；敏感记忆的 payload tracing 需单独授权、短期 TTL 和加密存储。

### 5.6 模型域

#### 模型与北向协议

- `Model`：逻辑模型及能力，如 chat、responses、tools、vision、embedding、rerank、json schema、stream。
- `ModelEndpoint`：一个 provider 的具体模型与区域端点。
- `ModelAlias` 与 `RouteRevision`：caller 的稳定别名、候选、权重、能力与降级策略。
- `ModelInvocation`：请求 hash、实际路由、用量、时延、取消和计费元数据，正文默认不落库。

`ARS Model API v1` 按能力拆操作：

- `GET /models`、`GET /models/{alias}/capabilities`；
- `POST /model-responses`、`POST /model-chat-completions`；
- `POST /model-embeddings`、`POST /model-rerank`；
- `POST /model-batches` 返回 task；流式用 SSE，取消通过断连和任务状态传播。

`model-responses` 与 `model-chat-completions` 用请求体 `execution_mode: sync|async` 显式选择执行方式，默认 sync。sync 在 bounded deadline 内返回 200 JSON 或 SSE；async 只有在 domain task、幂等记录和 outbox 持久提交后返回 `202 + task_id + Location`，提交响应本身不再是 SSE。`model-batches` 始终 async。服务不得在上游已执行或 SSE 已开始后自动从 sync 改成 async，避免同一请求出现两套取消与结果事实源。

sync SSE 通过断连协作取消，已输出内容不跨 provider 续写；async 通过对应模型域任务 cancel API 取消。sync 在响应前超时且无法确认上游结果时返回 `outcome_unknown` 错误与可用 provider request ID，不暗中创建另一种任务；async 的结果通过任务查询获取，流式输出已开始后也不能转为 durable task。

这些操作是本项目完整统一协议。模型同时提供第 4.1 节定义的 OpenAI-compatible profile，但兼容入口只是同一 application contract 的另一协议适配器，不能据此推断所有模型都支持 Responses、tool schema 或相同 stream event。原生 API 是 async、route 管理和 ARS 扩展的完整入口，OpenAI profile 是有版本、有字段矩阵的同步调用入口；两者不存在“100% 全 API 兼容”承诺。

| 能力 | ARS 原生入口 | OpenAI-compatible 入口 |
|---|---|---|
| Chat | `/model-chat-completions`，支持 sync/async | 仅在 Chat profile 声明时提供 `/openai/v1/chat/completions`，仅承诺矩阵内 sync JSON/SSE 字段 |
| Responses | `/model-responses`，支持 sync/async | 首版不暴露 `/openai/v1/responses`；只有独立冻结 Responses profile 并通过验收后才能开放 |
| Embedding | `/model-embeddings` | 仅在 Embeddings profile 声明时提供 `/openai/v1/embeddings` |
| Rerank | `/model-rerank` | 无；不得伪造 OpenAI 标准端点 |
| Batch、alias、route、quota 与诊断 | 原生管理/任务 API | 不强行塞入兼容入口 |

#### 默认与外部 provider

| 能力 | 默认 `direct-model` | vLLM provider | LiteLLM provider |
|---|---|---|---|
| 模型注册与能力 | ARS registry 管理 | 从端点与静态声明合并，实测为准 | 从路由配置与能力声明合并 |
| Chat 与 Responses | 按实际端点能力 | OpenAI-compatible 能力按锁版验证 | 映射其对应统一端点 |
| Embedding 与 rerank | 独立操作与维度校验 | 按部署模型能力 | 按上游能力 |
| 路由与故障转移 | caller 内 route revision | 可作为直连推理 endpoint | 可作为多上游 gateway，避免双层无意识重试 |
| 流式与用量 | 保留事件类型并归一公共 envelope | 透传映射 | 透传映射，缺少 usage 时标 unknown；北向按第 4.1 节分别执行 Chat 省略/置 null 与 Embeddings 显式错误规则 |

默认 provider 是 ARS 自管 registry、alias 和 route，加上直连 OpenAI-compatible endpoint 的插件；不是再嵌套一层默认 LiteLLM。

`ModelProviderSPI v1` 即参考架构 `ModelPlugin` 在 ARS 的落地，不另加一套同义 SPI：`listModels`、`getCapabilities`、`invokeResponse`、`invokeChat`、`embed`、`rerank`、`invokeBatch`、`cancel`、`healthCheck`。流式 RPC 必须传播 backpressure、deadline 和 cancellation，usage 不可用时应为 unknown，禁止估算成零。简单非流式 chat/embed REST 可使用 L1，且只能声明实际映射能力；Responses、复杂 tool/vision、SSE、取消、专属 SDK 与批处理默认使用 L2。OpenAI 北向兼容测试与南向 provider 契约测试分别执行，不能因为上游本身兼容就省略北向矩阵验证。

#### 路由与故障

- alias 解析固定到 route revision；候选必须满足输入模态、上下文、工具、输出 schema 与 caller 数据区域策略。
- 只有请求确认未发送到上游、操作为可重试且 route policy 允许时才 failover。已开始输出、工具副作用不确定或请求含禁止换模型的语义时不得切换。
- 重试预算同时作用于 ARS 和 LiteLLM 等上游网关，配置时关闭上游重复重试或计算端到端最大尝试次数，防止重试乘法。
- 限流维度包括 caller、alias、provider account、模型和并发 token 预算；熔断按 provider endpoint，不因一个模型失败禁用整个模型域。
- 响应返回实际模型、route revision、provider request ID、usage 和 finish reason；不暴露上游密钥与内部 endpoint。
- embedding 的模型、维度和 normalize 配置进入知识库与记忆的 index revision，换模型必须重建索引，禁止混查不同向量空间。

## 6. 插件系统设计

### 6.1 L1/L2 分层与选择

| 层 | 适用场景 | 信任与隔离 | 明确限制 |
|---|---|---|---|
| L1 声明式 REST mapping | 参数/头/body/响应映射简单的单次有界 HTTP provider | 仅管理员审核、签名模板；受信 API/worker 负责 SPI/HTTP，YAML/Jinja 在独立可杀死渲染沙箱进程池，按域隔离 | Jinja sandbox 不是租户代码边界；禁任意代码、文件、网络、多步状态和复杂签名；进程池硬限额不得用线程超时替代 |
| L2 进程外插件 | 不可信 provider、专属 SDK、复杂 OAuth/签名、长流、Tasks、stdio 或多步状态 | `.apkg` 独立 uv 环境；不可信实例强制独立 UID/GID、namespace、seccomp、私有 tmp、受控 UDS/mTLS gRPC 和 egress | uv/进程隔离仅是依赖与故障边界；有冷启动、IPC 和运维成本，流与状态不能透明迁移 |
| 专用 worker/runner | CPU 解析、RDF 推理、归档扫描、MCP stdio | 独立节点/容器；托管不可信 stdio 时使用与 L2 相同的每实例 OS sandbox | 不为规避插件契约而把普通 provider 逻辑藏进 worker，不以 runner 名义降低隔离 |
| WASM（后续可选） | 轻量、无状态、capability 明确的转换 | 可移植沙箱 | 首版不解决现有 SDK、长流、OAuth 与原生依赖，不作为交付前提 |

两层插件实现**同一资源域 SPI、同一 `ProviderRevision` 元数据和同一 conformance kit**，区别只在 runtime，不为 L1 另造一套语义较弱的隐式调用路径。一个外部插件 provider revision 完整选择 L1 或 L2；L1 无法实现的能力不声明、不空实现，也不能绕开 SPI 直接由 Controller 发 HTTP。

`builtin-skill`、`builtin-knowledge`、`builtin-memory` 等域内默认实现不是第三层插件：它们是受信的 domain-owned adapter，`runtime=BUILTIN`，随 ARS binary/version 发布，可直接访问**本域**存储并走同一 SPI/conformance；不得借 BUILTIN 加载第三方代码或跨域读表。BUILTIN 需要专属第三方 SDK 时，该集成应拆为 L2，而不是把依赖堆进 API。外部 provider 只能选 L1/L2，默认实现与外部扩展因此都保留统一契约，但不会混淆所有权和信任边界。

选择依据是操作复杂度、数据信任、状态与隔离需求，不预设“80% 一定归 L1、20% 一定归 L2”。首版可参考以下硬边界：单次 REST 且无需流式/复杂状态才评估 L1；凡是不可信代码、需要安装第三方 Python 包、持长连接或需要多步协议状态，一律 L2。后续比例来自真实 provider 清单统计，而不是设计 KPI。

### 6.2 统一 Manifest、L1 模板与 L2 离线包

两层插件 artifact 都以 digest 内容寻址，可作为 OCI artifact 保存和分发，统一 manifest 至少包含：

- `plugin_id、version、spi_major/minor、resource_kind、runtime(L1_DECLARATIVE|L2_APKG)、artifact_digest`；
- 声明能力、配置 JSON Schema、secret schema、`credential_kind`、`credential_delivery`、`response_exposure`、`upstream_protocol_owner`、默认限制和所需 egress；
- 支持的协议版本、同步/流式/异步、读写、取消、健康检查与一致性；
- 目标 OS/arch/libc/Python ABI、`trust_level(BUILTIN|REVIEWED_TRUSTED|UNTRUSTED)`、隔离等级、签名 key/trust root 引用、SBOM、许可证与兼容性测试报告。

启动握手协商**共同支持的 SPI 版本**，不是由宿主盲目接受所有 minor。major 不兼容拒绝加载；minor 只增加 optional RPC、field 或 capability，旧宿主不知道的新能力不得启用。不能用 no-op 兼容层伪装支持。

公共 SPI 只共享 `InvocationEnvelope`、capability/descriptor、revision、deadline/cancellation、backpressure、错误分类、health、audit/event metadata 和 conformance 约定。错误至少区分 `invalid_config、unauthenticated、permission_denied、capability_unsupported、rate_limited、timeout、unavailable、invalid_response、outcome_unknown`，并携带可脱敏 provider evidence。Skill/MCP/Knowledge/Ontology/Memory/Model 的操作 protobuf、领域 payload、状态机与数据库仍各自版本化；禁止为了复用 envelope 再抽一个通用 `retrieve/upsert/schema` service。

生命周期为 `discovered -> verified -> configured -> ready -> draining -> stopped`，配置更新产生新 revision。这里的 `verified` 只表示加载/发布时 artifact envelope 与证据检查通过，不是永久信任标记；实际可执行性必须按第 6.7 节当前视图重新判定。健康检查只表示 provider 当前可调用，不改变授权。

#### L1 受信声明式模板

L1 artifact 包含 YAML mapping、严格 JSON Schema、模板签名和契约测试。YAML 只使用安全解析器与内置标量/列表/字典，禁止自定义 constructor；schema 固定 method、已登记 endpoint key、headers/query/body 映射、status/error 映射、响应提取和大小/超时上限。endpoint 由 provider 配置和宿主 allowlist 决定，模板或上游响应不能提供任意 URL。

Jinja2 使用 `SandboxedEnvironment`、StrictUndefined、最小 allowlist filters/tests 和纯 JSON 数据输入，环境创建时清空包括 `range、dict、lipsum、cycler、joiner、namespace` 在内的全部默认 globals，不注册其他 global；禁用 import/include、动态属性遍历、Python 对象暴露、自定义 globals、文件/网络函数与第二请求。输入数组/对象只能来自已完成大小校验的 JSON，循环只能遍历这些实际输入，禁止模板构造动态集合。由于 Jinja sandbox 和 YAML schema 都不是任意代码的完整安全边界，**只有 tenant 安全管理员审核并签名的模板可加载，caller 不能上传即生效**。

**解析、编译与渲染的硬资源边界**：API/worker 不得在本进程执行 YAML 构造、Jinja 编译或 `render()`。每域 `ars-l1-renderer` supervisor 使用 `spawn` 创建独立执行进程，每个执行单元只处理一次解析/编译或渲染；实际进程拓扑、资源预算、启动分类、清理顺序和错误映射以 [`docs/protocols/plugin-runtime/l1-renderer-v1.md`](protocols/plugin-runtime/l1-renderer-v1.md) 为运行真值。当前实现以 per-execution user/mount/PID namespace、outer/keeper pidfd 与冻结的 `RLIMIT_CPU`、`RLIMIT_AS`、`RLIMIT_FSIZE`、`RLIMIT_NOFILE` 建立硬边界；private tmp、只读根和 network namespace 仍是 `UNCOVERED` 的未来目标，不能宣称是 v1 已交付的隔离控制。Python 运行物必须是实际提供 `os.pidfd_open` 与 `os.memfd_create` 的 fixed Linux 3.12.12 distribution；CI 固定在 `ubuntu-24.04`，使用 `actions/setup-python` 后再由 uv 使用该 system interpreter，官方 `python:3.12.12-slim` 用于 Linux aarch64 验证。缺少任一 API 时 capability gate 在 spawn 前失败，不存在 shim 或生产降级。

supervisor 以 monotonic clock 实施包含执行的 `2s` wall-clock deadline。超时、超限、崩溃、取消或 close 进入同一个 consumer-owned cleanup，所有 concurrent/retry close 等待同一 shield-protected shutdown task；取消一次 close 只取消等待者，不中断底层 kill/reap/namespace 验证。Linux 只通过 inner keeper pidfd 触发 execution PID namespace owner destruction，再处理仍存活的 outer pidfd，从不以裸数字 PGID 识别所有权；仅在 `process.wait()` 超时且直接 outer child 尚未 reap 时允许进行一次有界 `process.kill()` fallback，该 fallback 不查找或发送 PGID。namespace membership 由 supervisor 生命周期所有的专用 scanner child 检查；wire 请求精确包含目标 namespace inode、父端剩余 monotonic budget（浮点秒）与固定 poll（秒），deadline 覆盖等待 scanner 锁、启动/复用 helper、写请求/ drain 和读取响应。连续 job 可复用同一 idle helper；consumer 每轮发现队列为空且没有 pending cleanup 时关闭 stdin 并 wait/reap，取消或过期 queue item 不会遗留 idle helper。scanner 本地 timeout/cancel 先 SIGKILL 直接 child 再在独立有界阶段 wait/reap，之后下一次检查才重建；不使用无法终止的共享线程池工作。cleanup 在 kill、reap 或 scanner 阶段失败时固定 closed、保留 pending owner，并由后续 close 重试，成功前不释放 active process/pidfd/status FD/task 引用。JSON 请求由严格预算下的流式 encoder 聚合成最多 8 KiB 的 part，逐 part 单次写入与 drain；合法 1 MiB 密集数组不得在线程或 event loop 内先同步物化或逐 token 放大。worker exit、stdout 与 writer 共同参与 first-completion 竞争，worker 被 SIGKILL 且后代继续持有 stdout 时立即映射 worker_crashed，随后清理后代。渲染结果经有界 IPC 流式分块返回，result/chunk 帧中的不可 UTF-8 字符串按 `worker_crashed` 拒绝；达到 `1MiB` 或任一协议上限时立即进入上述 cleanup。不得以 `asyncio.wait_for`、线程 join timeout 或事后检查 Python 字符串长度代替真实进程终止。

L1 v1 的默认上限为：YAML 原始字节 `256KiB`、事件/容器深度 `32`、构造节点 `10000`、alias 引用 `128`、按 alias 展开遍历节点 `50000`，禁止递归 alias 与 merge key；单个 Jinja 模板 `64KiB`、AST 节点 `2000`、单次渲染输入 `1MiB`、渲染输出 `1MiB`、上游 HTTP 响应 `8MiB`。YAML 在构造对象前由 SafeLoader 子类逐 event 计算深度、节点、anchor/alias 和展开访问预算，节点检查另用显式栈而不再依赖 Python 调用栈；整个解析仍处于上述可杀死进程内，防止检查前已发生内存/CPU 膨胀。原始 event 预算合法的有限 alias 图仍可能在 SafeLoader 构造或 JSON 投影时深于解释器栈；该 `RecursionError` 固定映射 `resource_exhausted`，而语法错误、merge key、递归 alias 和非有限数继续保持 `invalid_config`。HTTP executor 以流式计数限制响应字节，超限中止连接；所有值只能下调并随 revision 固定，不能由模板提高。

渲染任务队列同样有界并带排队 deadline；执行单元超时、超限或被杀死只使该次加载/调用失败，supervisor 隔离该 revision 并保留上一已验证指针。压测与故障注入必须证明超大 `range`、深层循环、大输出和 YAML alias 膨胀均在限额内终止，且其他域 event-loop lag、内存和 p99 不越界；静态测试另断言环境无默认 `range` 等 globals。

secret 只能以 schema 声明的占位符由宿主在单次渲染时注入到 allowlisted header/body 位置，模板不能读取其他配置或把 secret 复制到 URL、日志和错误。渲染后请求再次经过 secret 位置、URL、header、payload 大小与 egress 校验。

热加载是“在沙箱构建并验证不可变 revision -> 按第 6.7 节检查最新信任策略 -> 原子发布路由指针”，在途调用继续持有旧 revision 直至完成或按安全撤销取消，新调用只看新 revision；失败不影响上一指针。不得原地修改共享字典或 Jinja Environment，也不承诺微秒级生效。L1 首版一次 SPI 操作最多对应一次上游 HTTP 请求，重定向由宿主逐跳处理且有界；需要编排、轮询、签名算法或流式解析时转 L2。

F11 v1 的可执行契约见 [L1 executor 协议](protocols/plugin-runtime/l1-executor-v1.md)。当前实现把 YAML 构建、allowlist 验证、当前 Trust evidence、全局 expected-head CAS、本地原子激活和旧 lease drain 分开；HTTPX 连接以校验后的 IP literal 建立，同时保留原 hostname 的 Host 与 TLS SNI。连接池按 `(domain, provider, caller, host)` 分区，并在每个 redirect hop 按 host 重新获取 client，避免不同 hostname 复用同一 TLS 连接。v1 的 `InMemoryAtomicHeadRegistry` 只证明单进程双 runtime 契约，生产 PostgreSQL adapter、可信 secret provider、sender-constrained broker 和真实多机网络分区仍按 F09/P03/部署验收追踪。

#### L2 `.apkg` 离线自包含包

`.apkg` 是带版本的签名归档，并以不可变 OCI artifact 分发，至少包含：

```text
manifest.json
plugin/                  # 插件入口与源码/字节码
locks/                   # 锁定的依赖坐标、wheel 文件名和 SHA-256 digest
vendor/*.whl             # 所有声明目标平台的离线 wheel
sbom/                    # CycloneDX 或 SPDX
provenance/              # 构建来源、签名和契约测试证据
```

目标 `OS/arch/libc/Python ABI` 必须显式匹配；只有纯 Python wheel 不能宣称任意平台可运行，系统动态库和外部二进制必须另以锁定运行时镜像或受控制品声明。构建时校验所有 wheel digest、签名、许可证、恶意内容和 SBOM，禁止安装阶段访问公网 PyPI、执行未登记依赖解析或下载 `latest`。

plugin-host 使用 uv 的离线模式和本地 `vendor` wheel 创建该插件专属隔离环境，依赖集合与 lock/digest 一致后才启动进程。环境可缓存键为完整 package/platform digest；缓存缺失或校验不符时拒绝启动，不能静默联网兜底。“200ms 构建”仅是特定热缓存环境下的待压测目标，不是冷启动 SLA。

同节点宿主与插件优先通过下述 profile 冻结的 UDS gRPC，跨节点使用每实例 mTLS；UDS 附加延迟须在本部署压测中测量，不预设 `<0.2ms`。插件崩溃或退出只熔断对应 revision 实例，宿主须回收其子进程、UDS socket 与临时目录；操作系统能回收进程内内存/句柄不等于所有外部资源“100% 无泄漏”。

#### `UntrustedPluginSandboxProfile v1` 强制安全边界

所有 `trust_level=UNTRUSTED` 的 L2 与托管 stdio 实例必须使用本 profile，不能用“等价容器”、独占宿主或已验签代替任何一项。每实例的身份键为 `(tenant_id, caller_id, plugin_instance_id, boot_epoch)`；即使属于同一 caller，两个实例也不得共享可互相访问的 UID、IPC、文件、tmp 或 socket namespace。

| 控制面 | v1 强制配置 |
|---|---|
| UID/GID 与 namespace | 受信 launcher 为每实例分配唯一非零宿主 UID/GID，并在独立 user namespace 中映射为非 root；同时使用独立 PID、mount、IPC、network namespace。禁止 host PID/network/IPC、共享 user namespace、`privileged` 和宿主设备；不同实例的 UID/GID 与 transport group 均不复用 |
| capability 与提权 | `no_new_privs=1`，Permitted/Effective/Inheritable/Ambient 全为空，capability bounding set 清空，禁止 setuid/setgid 文件与 file capabilities；只有 launcher 持有创建 sandbox 所需的宿主权限，插件进程不得获得这些权限 |
| `/proc`、进程与 IPC | 在实例 PID namespace 内重新挂载私有 `/proc`，设置 `hidepid=2`，不得 bind 宿主 `/proc`；seccomp 默认 `SCMP_ACT_ERRNO`，仅 allowlist 运行所需 syscall，并显式拒绝 `ptrace、process_vm_readv/writev、setns、unshare、mount、umount2、pivot_root、chroot、open_by_handle_at、name_to_handle_at、bpf、perf_event_open、kexec、init_module/finit_module/delete_module、keyctl/add_key/request_key、userfaultfd、io_uring_setup` 及 SysV IPC。PID/UID/IPC 边界使 kill、signal 与抽象 socket 不能跨实例 |
| 文件与挂载 | 根文件系统和 uv 环境只读；只挂载该 digest 的制品、最小运行库、实例 UDS 和私有 tmpfs `/tmp`，禁止宿主路径、容器 runtime socket、宿主 `/dev`、secret/credential 文件、broker 管理 socket、egress proxy credential store 与宿主配置。tmpfs 有独立 inode/字节配额并以 `noexec、nosuid、nodev` 挂载，实例退出即销毁；不得挂载其他实例目录或以硬链接/symlink 逃逸 |
| 网络与资源 | network namespace 无宿主路由和直接出网，只允许经挂载的受控 egress IPC 调用代理，不能读取代理进程内存、文件或其他实例租约；CPU、内存、PID 数、文件大小、句柄、core dump 和 wall-clock 由 cgroup/rlimit 双重限制，其中 `RLIMIT_CORE=0`，超限杀死整个实例。任何 sandbox 初始化或策略校验失败均在插件入口执行前 fail-closed |

每实例 UDS 目录由受信 launcher UID 拥有，group 为该实例唯一 `transport_gid`，目录 mode 固定 `0750`；socket 同样为 `launcher_uid:transport_gid`、mode `0660`，插件只以该唯一 transport group 作为唯一附加组。注册记录保存 `(caller_id, plugin_instance_id, boot_epoch, host_pid, instance_uid, transport_gid)`；宿主对每个连接检查 Linux `SO_PEERCRED` 的 PID/UID/GID 并与该记录完全一致，再在 RPC admission 复核签名调用上下文。任一项不匹配、进程重启导致 epoch 不符或注册不存在时拒绝连接并关闭 socket，不能退化为只查目录权限。跨节点 mTLS 证书同样绑定单实例身份与 boot epoch。

credential 不得成为该 sandbox 的可读文件或进程资源：launcher 清空继承环境并只传最小系统参数，插件配置、argv、env、工作目录、私有 tmp、缓存和异常报告均不含 secret。`UNTRUSTED` 插件最多拿到不含 token 的 `lease_ref`、`step_id` 与每步骤一枚的非秘密 `step_nonce`，egress proxy 和 secret broker 位于 sandbox 外，只经协议化 IPC 接受已绑定实例的请求；对 `UNTRUSTED` 路径，静态长期 secret 只存在于受信 adapter 的 credential scope，不进入插件的 mount、user、PID、IPC 或 network namespace。实例退出、崩溃或被杀死时，其 credential 缓存和发送权随 boot epoch 失效，不等待系统回收文件或进程内存；租约与步骤事实不因实例崩溃删除，只能按第 6.5 节的 owner 转移协议由同一 caller、artifact、provider revision 的继任者接管，不得自动续期、重置步骤、换 caller 或降级为 bearer。

较弱共享模式只允许 `REVIEWED_TRUSTED`：必须由 system 与 tenant/caller 双层签名的 `SharedRuntimePolicy` 明确列出同一 caller、同一 trust domain 的 `plugin_id + artifact_digest`，且不得包含 stdio 或任何 UNTRUSTED 实例；仍禁止跨 caller 共享。BUILTIN 的进程内信任不受此共享许可扩张，artifact 信任降级或撤销时共享资格立即失效。

### 6.3 调用上下文、并发与背压

每次 provider invocation（BUILTIN adapter call、L1 executor call 或 L2 RPC）包含 `PluginInvocationContext`：`tenant、caller、principal、provider_config、revision、request、deadline、trace、idempotency、fencing`。跨进程时它必须签名且短时有效，进程内则由受信运行时创建并视为不可变；它与第 3.5 节 Context Envelope 对齐但不携带原始用户 token。`UNTRUSTED` 插件在 `EGRESS_PROXY` 模式下只能在该上下文中取得 egress proxy 可验证的 `lease_ref`、`step_id` 与每步骤一枚的非秘密 `step_nonce`，不能取得 credential、`secret_ref`、上游 token、proof 或签名私钥，也不能通过请求参数选择另一个 caller、operation、步骤或租约。owner 转移后，broker 只为已认证的新 owner 重新签发同一 `step_nonce`，不创建新步骤；旧 owner 的上下文和 fencing 立即失效。

- 宿主持有全局、域、插件、caller、provider config 五级有界 semaphore 和队列；满时快速返回 429 或排队 task，不无限创建 asyncio task、线程或子进程。
- 插件内部的连接和 session 按 caller、credential scope 与 provider revision 分区；响应缓存还必须包含完整 `authz_context_hash`，并遵守资源 scope。共享宿主不得使用跨 caller 的全局缓存键，无法接受完整授权键的 provider SDK 禁止启用共享响应缓存。A/B caller、同凭证不同 end user 的并发与缓存命中属于 SPI 准入测试。
- L2 gRPC deadline 与 cancellation 必须传到上游 SDK；L1 必须把相同 deadline/cancellation 传给 HTTPX。插件超时不等于取消成功，宿主记录实际确认状态。
- 流式 RPC 使用有界 credit 和写队列，慢客户端使上游暂停或断开，不允许内存无限增长。
- 每插件有并发、QPS、队列、负载大小、stream 数和每 caller 上限；健康检查和配置测试不占全部业务池。
- L1 按域/provider 使用独立 `httpx.AsyncClient`、连接池和 DNS/egress 策略，禁止一个无界全局池造成跨域队列与连接耗尽；L2 同步阻塞 SDK 不得通过 API event loop 的无界线程池执行。
- 插件异常、进程退出或心跳丢失只熔断其实例；正在处理的非幂等调用按不确定性规则处理。

### 6.4 宿主发现、revision 路由与流恢复

- 控制面持久化 `PluginHostRegistration(host_id、runtime_layer、plugin_id、artifact_digest、SPI versions、loaded provider revisions、trust_view_revision、trust_checked_at、trust_state、AZ、ready/draining、capacity、heartbeat)`，编排器 readiness、宿主心跳和第 6.7 节的信任新鲜度共同决定候选；Redis 只缓存路由 hint，注册事实不只在本地内存或 Redis。L1 不经过远程 plugin-host，但 API/worker 同样发布已加载 revision 与信任 revision；实例可按需验签加载，尚未加载 desired revision 时返回可重试 503 或转到已就绪实例，不能悄悄用旧模板。
- 外部 `ProviderRevision` 固定 plugin artifact digest、配置和 secret references；BUILTIN revision 固定 ARS binary/container digest 和配置。对 L1/L2，API/worker 只能从已加载、当前 `PluginTrustView` 仍判定为 `trusted` 该 revision 的实例/宿主中选择；对 BUILTIN，只能路由到包含对应 binary revision 的 API/worker。任何 runtime 都不能因新版更健康就让在途调用、McpTask 或订阅静默换 revision；信任视图超过最大陈旧时间、处于 quarantine 或撤销命中时，该宿主不是新调用候选。

| RPC 类型 | 路由与亲和 | 断连、重启和恢复 |
|---|---|---|
| `list/read/invoke/getCapabilities` 等无状态 RPC | 在同 revision ready 宿主间按在途数与 caller 公平性负载均衡 | 仅在确认未发送且操作可重试时换宿主；已发送的非幂等调用按 outcome_unknown 处理 |
| `getTask/updateTask/cancelTask` | 逻辑上无宿主本地亲和，必须携带持久 upstream task ID 和同 provider revision | 可换到同 revision 其他宿主；稳定 command ID 与上游任务语义去重，不能换 revision 重建任务 |
| `openRequestStream` | 单次流固定创建它的 host，亲和键为 request/stream ID | gRPC 流不能透明迁移；未输出且确认未发送时才可重试，已输出或副作用不明时取消/对账，不自动重放 |
| `openSubscription` | `(caller、provider_config、revision、subscription_id)` 持久记录 owner host、epoch 与可用 checkpoint，LB 使用该键亲和 | 断线先使旧 owner epoch 失效，再在同 revision 宿主按 durable checkpoint 重建；上游不支持 checkpoint 时先重新 list/read 或快照对账并标记恢复缺口，不宣称无缝或 exactly once |
| OAuth 与 legacy/stdio 状态 | OAuth 按持久 signed state 固定 revision；legacy session 与 stdio 另按第 5.2 节 session/runner 亲和 | 只有持久状态足以恢复时才换宿主；否则显式重新授权/初始化，不伪造存活 |

滚动升级区分“同 revision 进程替换”和“新 ProviderRevision 发布”，二者都不迁移在途流：

1. 同 revision 进程替换以相同 artifact/config digest 启动绿色进程和新 UDS/mTLS listener，健康与契约 smoke test 通过后只把该 revision 的新 RPC 调度到绿色宿主；旧蓝色进程停止接收新 RPC，并执行 bounded drain。
2. 新 ProviderRevision 发布先按 runtime 完成 L1 模板验签/加载或 L2 `.apkg` 验签/离线环境构建并 ready，再由资源绑定显式切换 **新调用** 的 desired revision；不存在把全部状态一次性切走的全局指针。既有长流、McpTask、订阅和外部副作用继续使用原 revision。
3. 旧 revision 至少保留到绑定迁移和存量流/task 处理完成。drain 超时按协议取消并记录可恢复 checkpoint；不可安全取消的外部工作进入对账，不宣称已停止。
4. 回滚只改变新调用的 desired revision；已固定 revision 的 task 不自动回滚重放。若回滚根因是安全撤销，应立即禁止相关新旧 revision 的新调用并按策略取消/对账，而不是仅切流量。
5. 旧宿主失效但无同 revision 候选时，task 等待恢复或进入对账，不得自动改用新 revision。任何 SSE/gRPC/MCP 长连接都不宣称跨蓝色/绿色进程透明迁移。

两宿主、双 revision 的滚动测试必须验证无状态负载均衡、有状态亲和、McpTask 跨宿主查询和订阅缺口恢复；L1 另测多实例预发布、部分实例未加载、在途旧 revision 和失败回滚。

### 6.5 配置、密钥与网络

- 配置分公开值与 secret reference，明文 secret 只在 KMS/Vault 信封加密后保存；API 永不返回明文。
- 插件配置由宿主按 revision 下发；secret reference 只能由宿主或受信代理按 `secret_ref + provider_config + provider_revision + caller + plugin_instance` 解析，解析结果不得跨 caller 或实例复用，并有审计。`UNTRUSTED` 插件不接收静态长期 secret，也不接收可兑换静态 secret 的通用 broker 凭据。
- **egress 注入不是不可读性证明**：它只能避免把 credential 主动放进插件内存，不能阻止被允许访问的上游把注入值原样、编码、分段或经错误响应反射回来。因此准入必须同时约束 credential 形态、响应暴露面、谁执行上游协议以及 credential 由谁持有，不得以“插件读不到 header”、allowlist、精确字符串脱敏或日志清洗替代。

**ProviderRevision 必须显式声明以下必填字段，其组合必须满足互斥模式矩阵；字段缺失、未知值或组合不被允许时，均在 `validateConfig`、artifact 发布、ProviderRevision 加载和路由更新处 fail-closed**：

- `response_exposure=RAW_OR_REVERSIBLE|NARROW_SCHEMA`；取值覆盖 revision 内全部操作并取最宽值。任何未经完整 schema 校验的 body、header、错误、重定向 `Location`、流式字节或可由插件还原的编码结果都按 `RAW_OR_REVERSIBLE` 处理，只要一个操作可触达这类字节，整个 revision 就不能声明 `NARROW_SCHEMA`。
- `credential_kind=STATIC_LONG_TERM|BROKERED_SHORT_TERM|NONE`。
- `credential_delivery=EGRESS_PROXY|TRUSTED_ADAPTER|PLUGIN_MEMORY|NONE`；`PLUGIN_MEMORY` 仅允许 `REVIEWED_TRUSTED` 且 `upstream_protocol_owner=PLUGIN`，`credential_kind=NONE` 只能与 `credential_delivery=NONE、upstream_sender_constraint=NONE` 配对。
- `upstream_protocol_owner=PLUGIN|HOST_ADAPTER`；由插件发请求、解析响应或处理 SDK 重试/OAuth 时，所有者只能是 `PLUGIN`。
- `upstream_sender_constraint=NONE|DPOP|MTLS`；`DPOP` 要求 token 的 JWT claims 或 introspection 结果包含与 egress proxy 私钥匹配的 `cnf.jkt`，`MTLS` 要求相应结果包含与 proxy 客户端证书匹配的 `cnf.x5t#S256`。`NONE` 只表示该上游不采用 sender constraint，绝不表示 bearer 可回退。
- `dpop_nonce_policy={authorization_server: NONE|OPTIONAL|REQUIRED, resource_server: NONE|OPTIONAL|REQUIRED}` 在 `upstream_sender_constraint=DPOP` 时必须同时声明两个角色，非 DPoP 时必须缺省，出现即拒绝；两个角色可独立取值。锁版合同必须逐角色证明：`OPTIONAL` 可在成功响应下发新 `DPoP-Nonce` 或由合法 proof 触发一次 `use_dpop_nonce` 挑战，换 nonce 后成功；`REQUIRED` 还要求首次不带 nonce 的 proof 必然被挑战；`NONE` 证明该角色在锁版基线既不发送 `DPoP-Nonce` 也不发出该挑战。挑战或轮换响应必须只带一个非空且头部语法合法的 `DPoP-Nonce`；nonce 内容对客户端 opaque，不解析其结构，缺失、重复或畸形即准入失败；一旦某个角色向 proxy 下发 nonce，该上游必须拒绝该角色后续缺少或不匹配 nonce 的 proof（nonce downgrade）。`resource_server` 非 `NONE` 时，相关步骤的 `max_attempts` 必须至少为 2，否则拒绝；每次 resource challenge 都消耗一个 attempt，`max_attempts=2` 只够一次挑战后成功，若需容忍两次挑战再成功则至少为 3。运行中出现与对应角色 `NONE` 合同不符的 challenge 或 nonce header 按合同漂移 fail-closed，不得临时放行或回退 bearer。nonce 合同测试必须同时覆盖 token endpoint 和 resource server，并运行失败反射/篡改重放用例；只验证“一个成功请求后精确重放失败”的 stub 不构成通过。
- `operation_contracts[]` 必须覆盖 revision 内全部可调用 operation。每个 operation 声明唯一 `operation_id`、调用级 `operation_digest` 生成规则，以及固定有序且 `step_id` 唯一的步骤计划 `steps[1..N]`，`N` 由 manifest 固定且满足 `1 <= N <= 32`；每一步声明 `effect=READ_ONLY|SIDE_EFFECT`、method、允许的 origin/canonical URI template、请求 schema digest、`idempotency_contract=NONE|UPSTREAM_KEY|NATURAL_VERIFIED` 与 `max_attempts >= 1`。`UPSTREAM_KEY` 还必须声明幂等键的注入位置、格式、上游保留期、重复键响应和并发同键在途请求语义；必须证明不会产生第二个副作用，并返回同一终态结果，或在无副作用时返回有界可重试的在途状态。保留期必须覆盖租约及全部重试窗口。operation window 是“最多 N 个不同步骤”，不是“最多 N 次任意请求”，调用方不能改写步骤计划或新增步骤。

| 信任级 | 上游协议所有者 | 允许的 credential 与投递 | 响应与强约束 |
|---|---|---|---|
| `REVIEWED_TRUSTED` BUILTIN/L1/L2 | `PLUGIN` 或 `HOST_ADAPTER` | `STATIC_LONG_TERM`/`BROKERED_SHORT_TERM`/`NONE`；可经 `EGRESS_PROXY`、`TRUSTED_ADAPTER` 或 `PLUGIN_MEMORY` 持有 | 仍须逐域授权、最小 scope 和审计；审核范围覆盖响应、重定向、错误、SDK 重试和日志路径，不能把“已审核”扩张为跨 caller 或跨 provider 复用 |
| `UNTRUSTED` | `PLUGIN` | 仅 `BROKERED_SHORT_TERM + EGRESS_PROXY` 且 `upstream_sender_constraint=DPOP` 或 `MTLS`，或 `credential_kind=NONE` | 插件只能取得不含 token 的 `lease_ref` 和每步骤一枚的非秘密 `step_nonce`；egress proxy 持有可签名私钥或客户端证书私钥并兑换短期上游 credential。DPoP 必须在锁版合同下同时证明两件事：上游在处理任何可能返回可反射响应的请求之前已原子消费 `jti`；proof 同时绑定 `ath`，并携带、强制校验覆盖 method、完整目标 URI、query、语义 header 与 body 的请求摘要。满足后，上游反射 token、proof 或证书元数据均不足以在 proxy 外重放，篡改 method/URI/query/header/body 后复用原 proof 必须被拒；不能同时证明这两项时该 DPoP 组合不准入，只能改用 mTLS 或 `HOST_ADAPTER + NARROW_SCHEMA`。`RAW_OR_REVERSIBLE + DPoP` 若不能证明上述两项，直接禁止该组合；响应脱敏/允许列表不能替代。`NARROW_SCHEMA` 不能豁免 sender constraint |
| `UNTRUSTED` | `HOST_ADAPTER` | 仅 `STATIC_LONG_TERM`/`BROKERED_SHORT_TERM` + `TRUSTED_ADAPTER`，且必须 `NARROW_SCHEMA` | 受信适配器完成完整上游协议、幂等重试和响应解析；插件只收到由适配器生成或映射的逐字段白名单、不可逆、无 credential 的窄结果。原始 body/header/错误/`Location`/流、上游自由文本直传以及 `opaque_blob`、`raw_response`、Base64 passthrough 等变相转发均不得离开适配器；需要自由文本内容或原始/可逆响应时不能使用该路径 |
| `UNTRUSTED` + `PLUGIN` + `RAW_OR_REVERSIBLE` + 仅 bearer 或 `upstream_sender_constraint=NONE` | `PLUGIN` | **禁止** | 短期 bearer 被反射后，任何持有者都可在 proxy 外重放，proxy 的租约、origin、operation 和请求摘要校验全部失效；必须改用 DPoP/mTLS sender-constrained credential，或改为 `HOST_ADAPTER + NARROW_SCHEMA` |
| `UNTRUSTED` + `STATIC_LONG_TERM` + `PLUGIN`（含原始/可逆响应） | `PLUGIN` | **禁止** | 不允许静态长期 secret 经 egress 注入、任务参数、租约、文件、环境或任何插件可触达路径下发；“响应经过窄化”也不能让插件自行持有静态 secret 去请求上游 |

`PLUGIN_MEMORY` 只用于 `REVIEWED_TRUSTED`：静态 key 仅在单次调用经加密 gRPC 的专用 secret 字段或 L1 受控渲染占位符进入受信插件内存，不进入通用 `PluginInvocationContext`、argv、环境变量、工作目录、缓存、crash dump、日志、trace 或错误。`UNTRUSTED` 不得使用该投递方式，也不得通过“已审核模板”“同源 allowlist”或“进程内只读”降级为可持有静态 secret。

`upstream_sender_constraint` 不是 manifest 自报标签。DPoP 使用 [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)，mTLS token binding 使用 [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705)；准入必须针对锁定的上游版本取得可重复 contract 证据：token 的 JWT claims、introspection 结果或上游 contract 能证明正确 `cnf`，缺失/错误 proof 或客户端证书被拒，bearer client 即使持有同一 token 也被拒。DPoP proof 的 `jti` 在对应 origin 只能被接受一次，且消费点必须早于任何可能返回可反射响应的处理：上游先校验 proof 签名、`typ/alg`、`htm`、`htu`、`iat`、`nonce` 与 `ath`，通过后立即以原子操作记录/消费 `jti`；随后才读取有界 body 计算并校验 `ars_req_digest`（该读取只用于完整性和大小检查），校验通过后才允许业务解析、授权/路由或产生任何 2xx/3xx/4xx/5xx、重定向、错误体与普通 header。消费记录必须在错误、5xx、重定向和反射响应之前已生效，不能只在 2xx 路径生效；同一 origin 上同一 `jti` 的精确重放、第一次失败后的原样重试、以及替换 body/query/header 后的使用都必须拒绝。对已通过 proof 自身校验但请求摘要不匹配的请求，`jti` 仍保持已消费，错误响应不得回滚去重状态。authorization server 至少覆盖 proof 接受窗口，resource server 还必须在 token 生命周期内拒绝重复；重复 `jti` 必须被拒绝，即使 proof 携带仍然有效的服务端 nonce。服务端 nonce 是附加挑战和生命周期控制，不是 `jti` 单次消费的替代品；使用 nonce 时至少要在 nonce 生命周期内拒绝重复 `jti`，这不降低前述窗口要求。proxy 本地生成唯一 `jti` 或做本地去重不能替代上游验证，因为反射重放发生在 proxy 之外；证据还必须覆盖实际或等价多后端拓扑，单实例结果不能证明集群去重。

**DPoP 请求完整性绑定**：仅绑定 `ath` 不够。[RFC 9449 §11.7](https://www.rfc-editor.org/rfc/rfc9449#section-11.7) 明确 DPoP 不保证请求 body 或普通 header 的完整性。对于 `UNTRUSTED + PLUGIN` 的 DPoP 路径，proof 必须携带锁版扩展 claim `ars_req_digest`（名称与 canonicalization 在 M0 schema 冻结），位于 proof JWT payload 并由 JWS 签名保护，值为 `base64url(SHA-256(JCS(canonical_request_v1)))`；JCS 使用 [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)。上游必须从实际收到的请求独立重算并做常量时间比较，不匹配即以 proof 无效拒绝；该检查先于任何业务解析或副作用，为计算摘要而读取有界 body 不视为业务读取。`canonical_request_v1` 至少覆盖：大写 method；完整目标 URI，即 scheme、小写 IDNA host、显式端口、精确 path 和按发送顺序的原始 query，不含 fragment；`content-type`、`content-encoding`、`content-length`（若存在）及其影响解析的参数；manifest 声明的影响语义的 end-to-end header，至少包含任何用于选择上游方法、路由、operation、授权或改变 body 解析的 header；精确 body 字节的 SHA-256，空 body 也计算。body 摘要针对实际发送的线上字节；压缩或编码后的请求先摘要再发送，不使用解压后的语义 body 替代。未在 manifest/proxy 允许列表中的 end-to-end header 不得发送，避免出现摘要未覆盖但上游会解释的字段；请求 trailer 默认禁止，manifest 确需时其名称/值必须进入 `ars_req_digest` 并受大小上限。header 名称小写，按名称排序并保留同名多值的发送顺序，去除 OWS 但拒绝 obs-fold；query 使用实际发送的原始字节和顺序，不做语义重排。排除 hop-by-hop header 和由 proxy 注入或覆盖的 `DPoP`、`DPoP-Nonce`、上游 request ID；`Host` 由 URI 覆盖，不重复。resource server 的 `Authorization` 由 `ath` 绑定，可不进入摘要；token endpoint 若以 `Authorization` 承载 client authentication，则该 header 必须进入 `ars_req_digest`，或改用 body 中的 `client_id` 并禁止该 header，不能两边都不绑定。`Idempotency-Key` 若存在必须进入 `ars_req_digest`，因为其改变会影响上游副作用去重语义；它仍从内部 `request_digest` 排除，并由内部摘要派生。`htu` 仍是 RFC 9449 的 URI 绑定，但不含 query，不能替代 `ars_req_digest`。token endpoint 与 resource server 使用同一 canonicalization；token endpoint 的 body 是 grant 请求体。若 origin 前存在会重写 URI、query、header 或 body 的网关/CDN，锁版合同必须证明其不改变参与摘要的字段；无法证明时该 origin 不得使用该 DPoP 合同。上游若不支持该扩展或不能在失败路径强制校验，则不得声明该 DPoP 合同，只能改用 mTLS 或 `HOST_ADAPTER + NARROW_SCHEMA`。合同测试必须同时证明：首个 proof 成功；同一 `jti` 的精确重放失败；同一有效 nonce 搭配新 proof、新 `jti` 成功；[RFC 9449 §11.3](https://www.rfc-editor.org/rfc/rfc9449#section-11.3) 的 nonce downgrade 被拒绝；第一次请求返回 4xx/5xx 且响应反射 token+proof 后，同一 proof 原样重放以及修改 method、path、query、content-type、语义 header、body 后的重放全部失败。只实现 nonce、不能证明 `jti` 先消费或不能校验 `ars_req_digest` 的上游不得使用 DPoP。DPoP 的 `alg` 只能使用非对称算法，禁止 `none`、HMAC 或算法降级。无证据、上游只在文档中声称支持、或运行时探测失败时，配置准入拒绝；运行中失败也不得回退 bearer。

egress proxy 为每个 `(tenant, caller, provider, credential scope)` 维护独立 DPoP key pair 或 mTLS client certificate，私钥必须位于 KMS/HSM 或 proxy 独占的不可导出密钥存储，不得进入插件、API、日志、trace、crash dump 或其他 credential scope。broker 只能使用该 key/cert 按上游协议换取或绑定 token，不得先取得普通 bearer 再附加 proof；token 只能由 proxy 持有，DPoP token 的 `cnf.jkt`、mTLS token 的 `cnf.x5t#S256` 必须与实际签名 key/cert 匹配。token endpoint 的 DPoP proof 至少绑定 `htm、htu、iat、jti、ars_req_digest`，要求 nonce 时还绑定 `nonce`；每个资源请求的 proof 还必须绑定 `ath`，要求 nonce 时同样绑定 `nonce`。`ars_req_digest` 覆盖 method、完整目标 URI（含 query）、content-type、影响语义的 end-to-end header（含最终注入的 `Idempotency-Key`）与精确 body 摘要，必须由上游从实际请求重算并强制校验。proxy 必须为每个物理尝试用 CSPRNG 生成新的 `jti`，不得跨 attempt、lease、operation、origin 复用，也不得把 `step_nonce`、服务端 nonce、幂等键或请求摘要派生为 `jti`。上游必须先把 `jti` 原子消费再处理请求，对同一 `jti` 的任何后续使用拒绝，即使 proof 中的服务端 nonce 仍然有效；精确 proof 重放、只替换 nonce 的重放，以及保留 proof 但更换 body/query/header 的重放都不能绕过。`ath` 只绑定 access token，`ars_req_digest` 才绑定请求内容，二者不能互相替代，也都不能替代内部 `request_digest`。key/cert 轮换或撤销时，代理立即停止使用旧绑定并停止签发租约；能撤销旧 token 时立即撤销，不能撤销时只等待其自然过期，不允许刷新后沿用、换 key 继续使用或降级。

**以下标识不能互相替代**：

| 标识 | 作用域与唯一性 | 生成、验证与边界 |
|---|---|---|
| `lease_id` / `step_id` | 一次逻辑调用一个租约；步骤按 manifest 顺序固定 | nonce 挑战、进程重启或合法幂等重试都不创建新 lease/step，也不跳到另一步骤 |
| `step_nonce` | broker 为每个 `(lease_id, step_id)` 生成一次；数据库以 CAS 绑定到一个 `request_digest`；同一步骤重试复用 | 插件可持有但不可越权使用；其“一次性”只表示不能再次绑定到另一摘要/步骤，不表示只能发一次网络请求；不发送给上游，不是 DPoP 服务端 nonce，也不是 proof `jti`；明文只在 broker 受控签发路径出现，持久层仅保存信封加密密文，供 owner 转移后重新签发 |
| DPoP 服务端 `nonce` | 授权服务器或资源服务器按 `(credential_scope, role, origin)` 下发，写入 proof 的 `nonce` claim；可在多个合法 proof 间复用，直到轮换、过期或挑战替换 | egress proxy 只作有界缓存，上游负责验证；不是一次性步骤 nonce，不是 `jti`，不进入租约事实库，也不能作为步骤消费依据 |
| proof `jti` | 每个物理 proof 唯一；authorization server 至少在 proof 接受窗口内、resource server 在 token 生命周期内拒绝同一 origin 上的重复使用 | egress proxy 每次物理尝试新生成；上游在 proof 自身校验通过后、处理任何可能反射的请求前原子消费，错误/5xx/重定向路径同样生效；不能由 `step_nonce`、DPoP nonce、幂等键或请求摘要派生，也不能替代幂等键；proxy 不把 `jti` 当作持久恢复事实，恢复时一律生成新 `jti` |
| `request_digest` | ARS 内部的同一步骤规范 method、origin/path/query、content-type、影响语义的 end-to-end headers 与精确 body 摘要 | 合法重试和 nonce 挑战前后保持不变；排除 proxy 注入或覆盖的 Authorization、DPoP、`DPoP-Nonce`、`Idempotency-Key` 与上游 request ID；绑定步骤与幂等键，不发送给上游，不能替代 proof 中的 `ars_req_digest` |
| `ars_req_digest` | DPoP proof 内的规范化请求摘要扩展；覆盖 method、完整目标 URI（含 query）、content-type、影响语义的 end-to-end header、最终注入的 `Idempotency-Key` 与精确 body 摘要 | 由 proxy 按 M0 冻结的 canonicalization 计算并签名，上游必须从实际请求重算并强制校验；覆盖范围至少与内部 `request_digest` 相同，不匹配即拒绝；不是 `ath`、`jti` 或步骤 nonce |
| `ath` | 当前 access token 的 RFC 9449 hash | 只把 proof 绑定到 token；不覆盖请求 body/header/query，不能替代 `ars_req_digest` 或内部 `request_digest` |
| `Idempotency-Key` | 由 `HMAC(lease_secret, canonical_tuple(operation_id, step_id, request_digest))` 派生，同一步骤全部物理尝试保持不变 | 仅 proxy 注入，插件自带值无效；不是 nonce、`jti` 或上游 request ID；非幂等副作用无此合同即不准入 |

**DPoP 服务端 nonce 的获取、缓存与挑战**：egress proxy 按 `(credential_scope, authorization_server|resource_server, canonical origin)` 缓存不单独作为凭据的 `DPoP-Nonce`，其中 `credential_scope` 已包含 tenant、caller、provider、credential、key/cert 绑定。缓存只在 TLS 校验通过且未发生重定向的原始 origin 上更新，使用有界 TTL 和每 credential scope 的条目上限，并在 key/cert 轮换、撤销或 credential scope 变化时清空；它只是优化，不是租约或重放事实源。只有在 `dpop_nonce_policy` 对应该 role 非 `NONE` 时，成功响应或挑战响应携带一个合法 `DPoP-Nonce` 才由 proxy 原子替换缓存，并对同一 role/origin 的后续 proof 使用该值，直到被更新值替换；挑战响应缺少该头，或任一响应出现重复/畸形头，按合同错误处理。同一 nonce 可被多个并发请求的 proof 复用，各 proof 仍必须有不同 `jti`；缓存更新、覆盖或丢失只能触发额外挑战，不能改变步骤状态。同一 credential scope 视为一个 DPoP client：仅当合同证明上游接受多个近期 nonce 时，多个 proxy 实例才可各自独立挑战；否则必须把该 scope 固定到单一 nonce owner 或使用共享缓存。实例间 nonce 分歧只能带来有界挑战，不能成为放宽 `jti`/nonce 校验或并行发送的理由。

token endpoint 返回 `400`、JSON `error=use_dpop_nonce` 且带唯一 `DPoP-Nonce` 时（[RFC 9449 §8](https://www.rfc-editor.org/rfc/rfc9449#section-8)），proxy 更新 authorization server 缓存，并以新 proof、新 `jti` 和该 nonce 重试同一 token 请求，保持相同 `htm/htu/ars_req_digest`；这是凭证交换，不消耗或创建租约步骤/`step_nonce`，也不得用它换取更广 scope。缺少/重复 `DPoP-Nonce`、响应畸形、连续挑战超过 2 次或合同声明 `NONE` 时，以 `DPOP_NONCE_CHALLENGE_FAILED` fail-closed。

resource server 返回 `401`、`WWW-Authenticate: DPoP error="use_dpop_nonce"` 且带唯一 `DPoP-Nonce` 时（[RFC 9449 §9](https://www.rfc-editor.org/rfc/rfc9449#section-9)），只有锁版合同证明该挑战发生在业务执行前且 `jti` 已按前述规则先消费，proxy 才能更新 resource server 缓存并重试同一步骤。该确定性拒绝在步骤状态上对应 `IN_FLIGHT(n) -> FAILED_SAFE(n)`，随后才可 CAS 到 `CLAIMED_NOT_SENT(n+1)`；重试必须使用新 proof、新 `jti`、新 DPoP nonce，同时保持相同 `htm/htu/ath/ars_req_digest`、`step_id`、`step_nonce`、`request_digest` 和稳定幂等键。`ars_req_digest` 在挑战前后必须逐字节一致；任何 method、URI、query、content-type、语义 header 或 body 变化都按步骤摘要冲突在发送前拒绝，不能借挑战改造请求。该 401 计为同一 `step` 的一次物理 attempt 并受 `max_attempts` 限制，不得创建新 step、lease、步骤 nonce 或新 operation。每个逻辑步骤最多接受 2 次该类挑战，任何成功响应携带新的 `DPoP-Nonce` 必须按前述规则更新并用于后续请求。挑战缺失/重复/畸形、超过边界、与 `NONE` 合同不符，或无法证明未执行时 fail-closed；若请求可能已经执行，则进入 `OUTCOME_UNKNOWN`，不得为了换 nonce 再发一次业务请求。

`effect=SIDE_EFFECT` 的步骤必须在锁版上游上具有经验证的 `idempotency_contract=UPSTREAM_KEY|NATURAL_VERIFIED`：前者要求上游在覆盖整个租约和重试窗口的保留期内按稳定幂等键去重并返回原结果，后者要求契约测试证明同一请求的重复执行不会产生额外副作用或生成不同结果。仅凭 HTTP method、allowlist、短期 TTL 或“通常不会重复”不构成保障。该规则同时约束 `PLUGIN` 和 `HOST_ADAPTER`；缺失幂等合同、幂等键注入契约或足够保留期的副作用 endpoint 在 `validateConfig`、artifact 发布、revision 加载和路由更新处一律拒绝，不能通过窄化响应绕过。

`BROKERED_SHORT_TERM` 租约由 broker 签发、只交给受信 egress proxy，不得把 token、proof、私钥或客户端证书私钥放进插件可读的 RPC 响应、配置、环境或文件；租约只能包含目标上游的短期 access credential，不得是 refresh token、authorization code、device code 或可换取更广 audience/scope 的 token。一次逻辑调用一个租约，租约至少绑定 `tenant、caller、plugin_instance、boot_epoch、owner_fencing_epoch、provider_revision、credential_id、upstream_sender_constraint、key_id/cert_thumbprint、允许的上游 origin、scope、audience、operation_id、operation_digest、step_plan_digest、allowed_steps[1..N]、issued_at、expires_at、revocation_revision、trust_view_revision`，有效期不超过 15 分钟且不得超过 access token 自然过期时间；不能续租、滑动延长或刷新，owner 转移也不延长 `expires_at`。`lease_ref` 只是查找引用，不是 bearer credential，单独泄漏不能兑换 token；插件可见的 `step_nonce`/request ID 也不是 credential，离开已认证实例 IPC 后不能调用 proxy。`step_nonce` 只用于租约步骤绑定，不能填入 DPoP proof 的 `nonce` 或 `jti`；DPoP 服务端 nonce 不进入租约，也不作为步骤消费依据。

broker 为每个步骤生成独立的随机 `step_nonce`，数据库保存 `step_nonce_digest`、信封加密的 `step_nonce_ciphertext`、对应 `step_id` 和状态；加密密钥由 broker 独占 KMS 管理，AAD 至少绑定 `lease_id、step_id、schema_version`，并记录 `kms_key_id/version` 以支持轮换；轮换期间旧版本只用于解密既有租约，lease 过期后按保留策略删除，数据库明文不可直接恢复 nonce。broker 重启后从密文恢复；KMS 不可用或解密失败时 fail-closed，不得生成替代 nonce。`request_digest` 绑定由步骤行的唯一约束/CAS 强制，不在 nonce 生成时假定请求已知，也不作为密文 AAD 的必需输入。`(lease_id, step_id)` 与 `step_nonce_digest` 均有唯一约束，`lease_secret` 只存在于 proxy/broker 的受保护存储。broker 只在校验当前 owner 的身份、租约 scope、boot epoch、fencing epoch 和步骤绑定后，向该 owner 实例重新签发同一 `step_nonce` 明文；插件崩溃丢失内存副本不构成新步骤，也不允许新生成 nonce。`step_nonce` 的一次性消费只表示它只能把该 `(lease_id, step_id)` 原子绑定到一个 `request_digest`，不能再次绑定到另一摘要或步骤；它不是“每个物理发送换一次”的 nonce，也不是 proof `jti`。步骤只能按 manifest 顺序推进，前置步骤未达到允许状态时拒绝后置步骤。`request_digest` 至少覆盖 method、规范化 origin/path/query、content-type、影响语义的 end-to-end headers，以及精确的线上 body 字节（压缩/编码后）；必须排除 hop-by-hop header 和由 proxy 注入或覆盖的 Authorization、DPoP、`DPoP-Nonce`、`Idempotency-Key`、request ID，确保插件改写这些字段或发生 nonce 挑战不能产生新的请求摘要；`ars_req_digest` 的覆盖字段不得少于该集合，未在允许列表中的 end-to-end header 不得发送。流式上传必须在有界预校验/缓冲完成 digest 与大小检查后才能发往上游。请求必须同时匹配租约的 operation、`step_id`、`step_nonce`、实例、boot epoch、owner fencing epoch、origin 和声明的请求 schema；任一不符都在发送前拒绝。

步骤持久状态至少区分 `UNUSED、CLAIMED_NOT_SENT、IN_FLIGHT、SUCCEEDED、FAILED_SAFE、OUTCOME_UNKNOWN`，并记录 `attempt_no、request_digest、idempotency_key_digest、owner_plugin_instance_id、owner_boot_epoch、owner_fencing_epoch、owner_transfer_seq、last_transition_reason、provider_request_id`。步骤消费状态必须写入租约事实库，进程内存或 Redis 只能作缓存；数据库不可用或无法确认条件更新结果时 fail-closed，不得仅在内存中消费 nonce。步骤只能按 manifest 顺序推进，前置步骤未达到允许状态时拒绝后置步骤。

**步骤状态的线性化点**：租约事实库上带 fencing 的 CAS 是唯一线性化点，进程锁、Redis 锁或“请求已到 proxy”的时间点都不构成线性化。

1. 首次发送只能由数据库 CAS 将 `UNUSED` 改为 `CLAIMED_NOT_SENT(attempt_no=1)` 的赢家发起；合法重试只能把 `FAILED_SAFE(attempt_no=n)` 改为 `CLAIMED_NOT_SENT(n+1)`，且必须满足幂等/只读合同与剩余 attempt 限额。CAS 前校验失败不消费步骤；取得 claim 后、写上游前本地失败，必须把 `CLAIMED_NOT_SENT(n)` 置为 `FAILED_SAFE(n)`，不得进入 `IN_FLIGHT`。
2. 在向上游写入任何字节前，赢家必须再以同一 `owner_fencing_epoch` 把 `CLAIMED_NOT_SENT` 持久化为 `IN_FLIGHT` 并记录发送意图；只有 `IN_FLIGHT` 允许发送。`CLAIMED_NOT_SENT` 可在旧 boot epoch 失效并通过下述 owner 转移 CAS 后由继任者接管；`IN_FLIGHT` 不能并发接管，只能在崩溃恢复规则允许时由继任者按唯一 CAS 转入恢复尝试或 `OUTCOME_UNKNOWN`。
3. 上游响应、确定性拒绝或本地可证明未发送的失败，只能由持有当前 `owner_fencing_epoch` 的 owner 把 `IN_FLIGHT(n)` CAS 到 `SUCCEEDED`、`FAILED_SAFE(n)` 或 `OUTCOME_UNKNOWN`；旧 owner 的迟到响应只能写审计/对账证据，不能回退步骤状态或触发第二次发送。合同证明先于业务执行的 nonce challenge 或 proof/证书拒绝可记为 `FAILED_SAFE(n)`；nonce challenge 可在限额内继续 claim `n+1`，其他凭据绑定拒绝不再自动重试。无法证明未执行时一律记 `OUTCOME_UNKNOWN`。
4. 同一步骤并发请求中只有 CAS 赢家可写上游；其余请求在 `CLAIMED_NOT_SENT`/`IN_FLIGHT` 时返回 `LEASE_STEP_REPLAY` 或对应 lease 冲突，在 `SUCCEEDED` 时不重新发送。租约事实库中每步至多一个 `IN_FLIGHT` eligible attempt，禁止用相同幂等键并行发送来“提速”。

上述 CAS 只线性化“谁有资格继续”和“哪个响应可提交”，不能追溯取消旧 owner 已经写出的网络请求。发生分区、进程暂停或 fencing 后，旧请求仍可能到达上游；继任者只能在只读或已验证幂等合同下用同一 `Idempotency-Key` 恢复，并依赖上游并发同键语义收敛到单一副作用。旧、新 owner 的响应不能同时提交状态；若无法证明旧请求已停止、上游幂等仍有效且结果可收敛，则进入 `OUTCOME_UNKNOWN`，不能以数据库 fencing 宣称网络请求未发生。

**owner 转移与崩溃恢复**：租约事实库以 `lease_id` 唯一行持久化 `plugin_instance_id、boot_epoch、owner_fencing_epoch、owner_state、owner_transfer_seq、transfer_reason`，`owner_fencing_epoch` 单调递增。`owner_state` 至少区分 `ACTIVE`（当前 owner 可按 fencing 发送）、`FENCED`（旧 owner 已阻断、等待转移）和 `ENDED`（过期、撤销或完成，不可转移）；只有 `ACTIVE/FENCED` 可进入转移，`ENDED` 不得复活。proxy 在每次发送前、每次接收响应后和每次提交步骤状态时都按该行校验 owner；不匹配即拒绝发送或只写审计，不能只依赖签发租约时的快照。转移只允许受信 launcher/worker/plugin-host 控制面发起，并同时满足：

1. 新实例以同一 caller、plugin artifact、provider revision、credential scope 和租约 scope 通过认证，且未过期、未撤销、信任视图仍有效。
2. plugin registry/attestation 证明旧 `boot_epoch` 已失效且旧实例不再能发送；旧实例仍可能存活、注册缺失或证据不可验证时不得转移。
3. 单事务 CAS `owner_state IN (ACTIVE, FENCED) ∧ boot_epoch=old ∧ owner_fencing_epoch=e` 到 `owner_state=ACTIVE ∧ boot_epoch=new ∧ owner_fencing_epoch=e+1`，同步更新租约的 `plugin_instance`/`boot_epoch` 绑定和步骤行的 owner 字段/`owner_transfer_seq`，保持同一 `lease_id`、operation、step plan、`expires_at`、撤销 revision 和信任 revision；并发转移只有一个赢家，失败者返回 `LEASE_OWNER_REBIND_CONFLICT`。转移写不可变审计，记录旧/新实例、boot epoch、fencing epoch、`owner_transfer_seq`、证据和原因。

转移后的步骤状态按以下唯一规则处理：

1. `CLAIMED_NOT_SENT(n)`：只更新 owner 字段并递增 `owner_transfer_seq`，不增加 attempt、不新建 lease/step；broker 向新 owner 重新签发同一 `step_nonce` 明文，继任者在发送前按正常流程置为 `IN_FLIGHT`。
2. `IN_FLIGHT(n)`：一律先视为可能已到达上游。只读步骤，或已验证幂等合同且保留期仍覆盖恢复、仍有剩余 attempt 时，才允许 CAS 到 `CLAIMED_NOT_SENT(n+1)`，`last_transition_reason=OWNER_TRANSFER_RECOVERY`，保持同一 `step_id、step_nonce、request_digest、Idempotency-Key`，并生成新 proof/新 `jti`；否则只能 CAS 到 `OUTCOME_UNKNOWN`。`IN_FLIGHT(n) -> FAILED_SAFE(n)` 只允许在存在持久证据证明请求未写出或上游确定性拒绝先于业务执行时使用，不能因“进程崩溃”推定未发送。
3. `FAILED_SAFE(n)`：按既有幂等/只读合同和 attempt 限额走正常重试；`SUCCEEDED` 只返回已持久结果，`OUTCOME_UNKNOWN` 只对账，二者都不转移发送权。
4. 旧 owner 在新 fencing 提交后的任何发送、响应提交、步骤 CAS 或 `step_nonce` 使用均被拒绝；已发出的旧请求只作为对账证据，不能覆盖新状态。

三种崩溃必须在实现和测试中分开处理：

1. **仅 egress proxy 重启**：plugin `boot_epoch` 与 lease owner 不变，不触发 owner 转移；步骤状态以数据库为准，已提交的 `CLAIMED_NOT_SENT` 可按原 owner 继续，已提交的 `IN_FLIGHT` 按可能已发送处理。DPoP nonce 缓存丢失只允许有界挑战；不得创建新 lease/step/`step_nonce`。
2. **plugin 进程崩溃或被杀**：`boot_epoch` 变化，必须先完成 owner 转移；同一 lease/step/`step_nonce` 由新 owner 恢复，`CLAIMED_NOT_SENT` 可直接接管，`IN_FLIGHT` 按上述规则恢复或进入 `OUTCOME_UNKNOWN`。
3. **worker 与 proxy 同时崩溃**：数据库是唯一事实源；任何未提交的内存状态视为未发生，恢复后重新读取 owner、fencing、步骤状态和撤销/信任事实。不能依据插件或 proxy 的内存副本推断已发送、已消费或 nonce 有效。

**请求字节的可恢复性**：owner 转移和崩溃恢复要求继任者取得与 `request_digest` 完全一致的 method、URI、query、header 与 body 字节，来源只能是 worker 在租约有效期内按数据分级加密持久化的 invocation 输入（大 body 可为受控对象引用）或经验证的重建；恢复材料在租约到期后按保留策略删除。不能取得时，`CLAIMED_NOT_SENT` 只能安全放弃且不得发送，`IN_FLIGHT` 直接进入 `OUTCOME_UNKNOWN`。不得用近似请求、重新编码后的 body、重新排序的 query 或新摘要发送；插件内存不能作为恢复来源。

持久化与线性化边界固定如下：

| 事实 | 持久化位置 | 唯一线性化点 |
|---|---|---|
| `step_nonce` 绑定 | 租约事实库的步骤行，保存 digest、信封加密密文与 `request_digest` | 将 `UNUSED/CLAIMED_NOT_SENT` 绑定到摘要的唯一约束 CAS |
| 步骤消费与 owner | 租约事实库的步骤行 | 带 `attempt_no` 与 `owner_fencing_epoch` 的状态 CAS |
| owner 转移 | 租约事实库的 lease owner 行 | `owner_fencing_epoch` 单调递增 CAS |
| proof `jti` 去重 | 上游的去重存储 | 上游在处理任何可能反射的请求前原子消费 |
| DPoP 服务端 nonce | proxy 有界缓存 | 不是安全事实，不驱动步骤状态；丢失只触发挑战 |

**崩溃恢复的发送规则**：继任者只以持久步骤状态恢复，不因进程重启重置状态。`CLAIMED_NOT_SENT` 在旧 boot epoch 失效且 owner 转移完成后，可用同一 `step_id + step_nonce + request_digest + Idempotency-Key` 接管，但必须生成新 proof 和新 `jti`；DPoP nonce 缓存丢失时允许走一次有界挑战。`FAILED_SAFE` 在合同允许且有剩余 attempt 时按同一步骤重试。`IN_FLIGHT` 一律按可能已经到达上游处理：只读步骤，或已验证幂等合同且保留期仍覆盖恢复、仍有剩余 attempt 时，可按原步骤恢复；没有合同、保留期不足、attempt 已耗尽或合同结果无法确认时进入 `OUTCOME_UNKNOWN`。`SUCCEEDED` 只返回已持久结果，不再访问上游；`OUTCOME_UNKNOWN` 只对账，不自动重发。`jti` 从不作为恢复事实保存；每次物理尝试必须新生成，安全依赖 owner/步骤 fencing 与上游幂等合同，而不是记住旧 `jti`。

同一步骤的后续请求不是新步骤，也不能取得新的 `step_nonce`。默认拒绝相同 `request_digest` 的再次使用；只有存在已验证幂等合同、尚未达到 `max_attempts` 且仍处于可重试状态时，代理才可用同一 `step_id + step_nonce + request_digest` 重试，并注入上述稳定幂等键。每次合法物理重试都沿用同一步骤 nonce、请求摘要和幂等键，但必须生成新的 proof 和新 `jti`；若当前 DPoP 服务端 nonce 仍有效可以继续复用，收到挑战则只替换该 DPoP nonce。nonce 挑战不创建新 step、lease、`step_nonce` 或 operation，也不绕过 `max_attempts`。所有物理请求（包括 resource server 的 `use_dpop_nonce` 挑战）都计入该步骤的 attempt 上限。

同一租约内相同 `(origin, method, canonical URI, request_digest)` 不得在第二个 `step_id` 下再次执行，即使两个 `step_id` 都在计划中且各自合法；多步协议确需重复同一请求时，只能作为同一步骤的幂等重试。相同 `step_nonce` 下请求摘要变化返回步骤冲突；新增 `step_nonce`、跳步、超过 N 个不同步骤或使用其他 lease/operation 的 `step_nonce` 均拒绝。只读步骤可在同摘要下安全重试，但不改变步骤计数。请求可能已经到达上游而结果不确定时，代理不得自动换 lease、换 `step_nonce`、换 token 或新 operation 重放；有幂等合同则用同一合同恢复，否则返回 `OUTCOME_UNKNOWN` 并对账。DPoP nonce 挑战不属于“换 `step_nonce`”；但只有在合同证明挑战先于业务执行且未进入 `OUTCOME_UNKNOWN` 时才允许。

代理在每次尝试发送前重新校验 `expires_at`、撤销 revision、token/key/cert 状态、实例 boot epoch、lease owner 的 `owner_fencing_epoch` 与信任视图。到达过期时间后不得再发起新尝试，也不延长租约；过期前已经发出的请求只允许在既定 deadline 内完成，不得重试。撤销、信任视图过期或不可验证、token/key/cert 被撤销时，立即停止新尝试并取消可取消的在途流；已发出的外部副作用进入 `outcome_unknown`，不得切到静态 secret、bearer 或旧 token。跨 operation 重放由 sender constraint、operation/step 绑定和一次性 `step_nonce` 三层拒绝；同一逻辑操作内的相同请求体只允许在上述幂等重试条件下作为同一步骤的尝试存在，不能作为第二个步骤执行。

**egress proxy 的强制行为**：仅接受来自已认证实例的受控 IPC/mTLS，按第 6.2 节校验实例身份和 boot epoch；忽略或拒绝插件自带的 `Authorization`、cookie、secret、DPoP proof、`Idempotency-Key`/上游 request ID 和代理凭据，幂等键只能由 proxy 按第 6.5 节规则派生并在同一步骤重试中保持不变。代理只使用与该实例匹配的租约，在 endpoint allowlist、DNS 解析后全 IP 校验、TLS 校验通过后才注入 sender-constrained credential。DPoP 路径必须按实际发出的 method、完整 URI、query、content-type、语义 header 和精确 body 计算 `ars_req_digest`，为每次物理尝试生成新的 proof 和新的 `jti`；不得把插件提供的摘要、`htu` 或 `ath` 直接当作请求完整性证明。mTLS 路径必须完成客户端证书认证。代理发送前必须确认锁版合同已声明该 origin 会在返回任何可反射响应前原子消费 `jti`；若合同缺失或运行时观察到上游先反射后消费，立即拒绝该 credential scope 的新尝试并隔离 revision。符合 RFC 9449 的 `use_dpop_nonce` 挑战按前述规则有界重试，不将 credential 标记为失效；其他 `401/403` 且可归因于缺失/错误 proof、`ars_req_digest` 不匹配、重复 `jti`、`cnf` 不匹配或证书不匹配时，代理拒绝该次调用并返回 `SENDER_CONSTRAINT_VERIFICATION_FAILED`，不得自动改用 bearer、刷新 token 后重试或换另一个 credential scope。若同一 credential scope 出现无法归因于自身重试的重复 `jti`、观察到 proof 被反射或请求摘要不符且无法排除泄露，则隔离该 credential/key/cert 并告警。挑战缺失、畸形、超出边界或与合同不符时返回 `DPOP_NONCE_CHALLENGE_FAILED`；若请求可能已执行，则按 `OUTCOME_UNKNOWN` 处理。credentialed 请求默认禁止重定向；manifest 确需时只能使用固定最大跳数和目标集合，每个跳点重新校验并以拥有独立 sender binding 的新租约决定是否注入，跨源不得携带 token/proof/客户端证书，同源也不得被视为防反射边界。代理不得成为通用 CONNECT/正向代理，不得暴露 credential 缓存、私钥、其他租约、broker 管理接口或宿主文件系统，也不得提供可由插件指定任意 `htm/htu/ars_req_digest` 的 proof 签名 oracle。

**错误语义与响应剥离**：配置错误使用 RFC 9457，并让 revision 在 `validateConfig`、artifact 发布、revision 加载和路由更新任一门禁中保持不可用。egress proxy 对插件可见的响应必须按允许列表重建，而不是转发上游对象后再清洗：失败响应只允许 proxy 自己生成的稳定 `code`、HTTP 状态、`retryable=false`、租约摘要、`step_id`、`attempt_no`、请求摘要和 correlation ID；不转发上游任何 header、body、trailer、错误码文本或 `Location`。proxy 内部解析上游失败时只允许读取状态码、锁版合同列明的错误标识和合法挑战所需的 `DPoP-Nonce`；其余 header、body、`WWW-Authenticate` 细节和反射片段不得进入错误映射上下文、异常链、审计或日志，映射后立即丢弃。成功响应只转发 manifest 明确允许且已通过 schema/大小校验的 header；`content-type`/`content-length` 由 proxy 按实际返回 body 重新计算，不直接信任上游值。无论成功或失败，均无条件丢弃 `DPoP`、`DPoP-Nonce`、`WWW-Authenticate`、`Authorization`、`Set-Cookie`、`Location` 以及包含 token/proof/nonce/证书材料的自定义 header。允许列表之外一律丢弃，不能依赖上游完全不回显，也不能用字符串替换、精确 token 匹配、Base64 解码后再清洗或字段截断作为安全边界。RAW_OR_REVERSIBLE 的成功 body 可以原样返回，但其安全性来自请求绑定 proof 与 `jti` 先消费，不来自代理对 body 的反射检测；失败 body 永不透传。

| `code` | HTTP | 触发条件 | 重试与副作用语义 |
|---|---|---|---|
| `PROVIDER_AUTH_MODE_UNSUPPORTED` / `SENDER_CONSTRAINT_REQUIRED` | 422 | `UNTRUSTED + PLUGIN` 的 brokered 路径没有经验证的 DPoP/mTLS，或 manifest 声明为 bearer/`NONE`；上游 contract 证明缺失；声称 DPoP 但只验证 nonce、不能证明重复 `jti` 被拒或不能校验请求摘要 | 拒绝发布和路由；不得在运行时降级或探测后放行；只能改 mTLS 或 `HOST_ADAPTER + NARROW_SCHEMA` |
| `DPOP_REQUEST_BINDING_UNVERIFIED` | 422 | DPoP 上游不能证明 `ars_req_digest` 覆盖 method、完整 URI（含 query）、content-type、语义 header 与 body 并由上游从实际请求强制校验；或不能证明 `jti` 在错误/5xx/重定向/反射响应之前已原子消费 | 拒绝 revision 和该 DPoP 组合；不得用 proxy 内部 `request_digest`、响应脱敏或“上游不会回显”替代；只能改 mTLS 或 `HOST_ADAPTER + NARROW_SCHEMA` |
| `DPOP_NONCE_CONTRACT_INVALID` | 422 | DPoP 缺 `dpop_nonce_policy` 或角色值非法、非 DPoP 出现该字段、某角色 `NONE` 与实际合同不符、`REQUIRED` 未证明首次无 nonce 被挑战、nonce downgrade 未被拒、挑战/轮换响应缺 `DPoP-Nonce`/重复头/畸形，或 `resource_server` 非 `NONE` 但 `max_attempts < 2` | 拒绝 revision；不得把 nonce 支持写成“运行时探测后通过”，也不得用 nonce 替代 `jti` 准入 |
| `SIDE_EFFECT_IDEMPOTENCY_REQUIRED` | 422 | `effect=SIDE_EFFECT` 未声明且未验证 `UPSTREAM_KEY`/`NATURAL_VERIFIED` | 拒绝发布和路由；不得以“只试一次”或窄化响应绕过 |
| `OPERATION_STEP_PLAN_INVALID` | 422 | operation 缺少步骤计划、`step_id` 重复、`N<1` 或 `N>32`、路由/schema digest 不完整或无法验证 | 拒绝 revision；不创建部分可用路由 |
| `LEASE_SCOPE_MISMATCH` / `LEASE_REVOKED` / `TRUST_VIEW_STALE` | 403 | 实例、boot epoch、caller、provider revision、origin、operation 或撤销/信任视图不匹配 | 发送前拒绝；不重试、不换凭据；已发出副作用按不确定性对账 |
| `LEASE_STEP_REPLAY` / `LEASE_STEP_MISMATCH` | 409 | 同一步骤仍为 `CLAIMED_NOT_SENT`/`IN_FLIGHT` 时的并发重复请求、同一 `step_nonce` 被再次绑定、同一租约以相同规范请求换 `step_id`、摘要变化、未知/跳步/前置未完成、新增 `step_nonce` 或超过 N 个不同步骤 | 发送前拒绝且不得写上游；不消耗其他步骤；不得自动生成新 `step_nonce`；仅当前 owner 在持久状态允许时可走同一步骤的合法重试 |
| `LEASE_OWNER_REBIND_CONFLICT` | 409 | owner 转移 CAS 失败、旧 boot epoch 仍有效或证据不可验证、并发转移、旧 owner 在新区 fencing 后发送/提交、或恢复时发现 `owner_transfer_seq` 不连续 | 拒绝新 owner 发送并保持旧状态；不创建新 lease/step；重新读取 owner 与步骤事实后决定重试恢复或 `OUTCOME_UNKNOWN`；不得以删除步骤或重置 fencing 绕过 |
| `LEASE_EXPIRED` | 410 | `now >= expires_at` 或 access token 已过期 | 不再发送；不续租、不刷新、不新建 lease 重放 |
| `SENDER_CONSTRAINT_VERIFICATION_FAILED` | 502 | 上游拒绝 proof/证书/token binding、`ars_req_digest` 与实际上游请求不符、发现重复 `jti`，或无法确认 `cnf` 与实际私钥匹配；不包括符合 RFC 9449 的 `use_dpop_nonce` 挑战 | 不重试、不回退 bearer；记录安全事件并告警；能归因于自身并发/重试时只拒绝该次调用，发现重复 `jti` 无法归因、观察到 proof 反射或摘要不符无法排除泄露时隔离该 credential/key/cert；与 nonce 挑战错误分开审计和告警 |
| `DPOP_NONCE_CHALLENGE_FAILED` | 502 | nonce 挑战缺少/重复 `DPoP-Nonce`、响应畸形、连续超过 2 次、与 `NONE` 合同不符（含意外 nonce header），或 token endpoint 挑战无法完成 | 旧 lease 不自动重试、不回退 bearer；清空对应 nonce 缓存；合同漂移隔离 revision/credential；若业务请求可能已执行则改记 `OUTCOME_UNKNOWN`，不得再发业务请求 |
| `OUTCOME_UNKNOWN` | 504 | 请求可能已到达上游且幂等结果无法确认，包括无法排除 nonce 挑战前已产生副作用 | 禁止自动重试、换 provider、换 lease 或新 `step_nonce`；不得以换 DPoP nonce 重放；进入对账 |

对已验证幂等合同且仍处于安全重试状态的同一步骤，代理可在内部完成有界重试并返回同一逻辑结果，不向插件暴露中间失败；不得把该重试计为新步骤。每次重试必须保留同一 `step_nonce`、`request_digest` 和稳定幂等键，只新生成 proof/`jti`，必要时更新 DPoP 服务端 nonce。nonce 挑战不是 token/key/cert 失效，也不是新的幂等请求；若挑战后仍无法证明请求未执行，必须进入不确定性处理。确认未发送的失败可按 manifest 重试；无法证明未发送的副作用不得被任何上层改写成可安全重试错误。

对 `UNTRUSTED`，静态长期 secret 只允许存在于受信 adapter 的 credential scope 内：受信适配器完成请求、重试、错误归一化和窄 schema 映射，插件只看到映射后的结果。该凭据不得挂载到 `UNTRUSTED` 的 mount namespace，不得通过 secret broker socket、egress IPC 负载或共享内存暴露给插件；上游反射即使发生，也只会被受信适配器丢弃。

- L2 业务插件不继承宿主环境，launcher 只传显式最小系统参数，secret 不以 env、argv、命令行、配置、日志、crash dump 或共享内存注入。broker/egress proxy 的 credential store、管理 socket 和宿主配置不得挂载或暴露给插件；插件网络只保留受控 egress IPC，退出或 boot epoch 变化即销毁该实例的凭据缓存和发送权；租约与步骤事实在租约有效期内保留，只能按第 6.5 节 owner 转移协议接管。Zero-Env 只降低环境变量泄漏面，不能阻止已获 credential 的恶意插件经允许网络外泄，也不能替代 seccomp、非 root、只读根文件系统、临时目录配额与出口控制。
- L1 模板本身无网络能力，只有宿主 HTTP executor 可出网；L2 默认无网络，按 manifest 和 caller policy 经 egress proxy 开放最小目标。endpoint allowlist、DNS 解析后全 IP 校验、重定向逐跳校验同时实施，阻断 loopback、link-local、metadata 和未授权内网，并防 DNS rebinding。
- 出网连接池按域、provider、caller 和 credential scope 分区，配置最大连接/每 host 连接、队列、超时、TLS、响应大小和背压；高负载 provider 不得耗尽其他域的连接或 DNS 队列。
- 撤销 secret/grant 时递增 `revocation_revision`，立即停止新租约、新渲染和新调用；egress proxy 对每个 credentialed 请求检查租约撤销状态，在途调用按策略取消，不能切换到静态 secret 或旧租约重试。信任级从 `REVIEWED_TRUSTED` 降为 `UNTRUSTED` 时同样立即停止该 revision 的新调用、drain/终止旧实例，并禁止把已有静态 key 带入新租约或新实例。受信 adapter 持有的静态 key 必须在上游轮换并 drain/重载适配器；brokered credential 必须停止新签发、按上游能力撤销旧 token，无法撤销时只等待其自然过期。撤销、自然过期、信任降级和上游轮换分别告警和审计，不承诺抹除已发生的外部副作用。
- 日志、异常、trace attribute 和 payload 采样统一脱敏；OAuth callback、Authorization、cookie、secret schema 字段、租约 token、DPoP proof、私钥/客户端证书私钥、nonce 明文、已注入 secret 的渲染结果禁止进入日志。对 `UNTRUSTED` + 原始/可逆响应，默认不记录请求/响应正文、完整 header、错误体和 `Location`，只记录 `lease_ref` 摘要、credential ID、目标 origin、决策、状态、长度、请求 digest 和步骤摘要；不得以 Base64、分片或字段截断规避该规则。

### 6.6 发布、灰度与回滚

1. 新 artifact 先按第 6.7 节验证完整 artifact envelope、签名链、当前策略和 artifact/key/root 撤销，再扫描 SBOM、跑通用 SPI 与对应资源契约测试；L1 另审 YAML/Jinja 权限与出网目标，L2 另做全离线重建和目标平台验证。
2. 在隔离环境创建新 provider revision，绑定本次 `trust_view_revision` 与证据 digest，执行 `validateConfig + read-only smoke test`；L2 启动绿色进程，L1 构建不可变模板 revision，二者未 ready 或无法获得未过期信任视图时均不接流量。
3. 以 caller 或指定 workspace 灰度，不按同一 caller 内随机百分比灰度，以免读写命中不同数据语义。
4. 资源绑定显式切换到新 revision；观察错误率、延迟、结果一致性和取消行为。
5. 回滚按第 6.4 节只切换新调用，旧流/task 固定原 revision；旧进程先 drain 再停止。不兼容数据格式禁止直接回滚，必须先完成向后迁移；安全撤销与版本回滚分开处理。

每类插件都必须通过：schema、能力声明、凭据/响应暴露矩阵、超时、取消、流式背压、并发、重复请求、崩溃、错误脱敏、caller 隔离、升级回滚测试；对应域另有 MCP、知识、本体等专项 conformance kit。

### 6.7 插件信任策略、签名验证与撤销闭环

插件信任的权威事实来自版本化 `PluginTrustRegistry`，不是 `ProviderRevision.verified`、宿主本地加载标记、历史签名报告或某次发布时的验签结论。该注册表是插件运行控制面的一部分，不持有六域资源，也不成为第七个资源域；L1、L2、受管 stdio、API/worker 的插件路由、egress proxy 和编排器都读取同一套信任事实。

#### 6.7.1 版本化信任事实、作用域与 API

信任事实保存在 ARS 控制面 PostgreSQL 的独立 database/schema 中，至少包含以下实体。除派生索引外，策略、信任锚和撤销记录均追加写、不可原地修改；历史 revision 只用于审计和证据，不因新策略被覆盖。

| 实体 | 关键字段与约束 |
|---|---|
| `PluginTrustPolicy` | `policy_id、policy_version、scope_type(SYSTEM\|TENANT\|CALLER)、scope_id、trust_seq、status(ACTIVE\|SUSPENDED\|WITHDRAWN)、valid_from、valid_until、minimum_trust_level、allowed_runtime、signature_algorithm_allowlist、required_signatures、allowed_anchor_ids、signer_anchor_id、policy_digest、policy_signature`；同一 scope 的 `policy_version` 单调递增，新版本必须引用 `supersedes_revision` |
| `PluginTrustAnchor` | `anchor_id、scope_type、scope_id、kind(ROOT\|SIGNING_KEY)、public_key_fingerprint、parent_anchor_id、state(STAGED\|ACTIVE\|RETIRING\|REVOKED\|EXPIRED)、not_before、not_after、retire_at、revocation_id`；ROOT 只能由 SYSTEM scope 创建，子 key 必须能链到未撤销的 ROOT |
| `PluginArtifactRevocation` | `revocation_id、scope_type、scope_id、subject_type(ARTIFACT\|SIGNING_KEY\|TRUST_ROOT\|POLICY)、subject_id、plugin_id、artifact_digest、anchor_fingerprint、reason(ARTIFACT_COMPROMISE\|KEY_COMPROMISE\|ROOT_COMPROMISE\|POLICY_WITHDRAWAL\|SUPPLY_CHAIN_VIOLATION\|LEGAL_TAKEDOWN)、evidence_ref、recorded_at、effective_at、trust_seq、request_id、created_by`；ARTIFACT 撤销必须同时给出 `plugin_id + artifact_digest`，key/root 撤销给出 fingerprint，POLICY 撤销给出 policy revision，不允许只写模糊的“已撤销” |
| `PluginArtifactTrustIndex` | 由上述事实派生的查询索引，键为 `(scope_type、scope_id、plugin_id、artifact_digest、anchor_fingerprint)`，值为当前允许的 policy revisions、撤销命中、信任更新 revision 和计算时间；可由不可变事实重建，不能反向作为事实源 |
| `PluginTrustEvent` | 与上述写入同事务产生的 outbox 事件，至少含 `event_id、scope_type、scope_id、trust_seq、trust_view_revision、subject_type、subject_id、reason、effective_at、evidence_ref`；按 scope 连续编号，重投保持 event ID |

`evidence_ref` 指向不可变审计记录、事件报告 digest 或工单证据，只保存安全引用，不把密钥、上游响应或敏感事故正文复制进撤销表/事件。撤销/策略事件的审计与事实同权限等级保护，普通运维只能读取脱敏摘要。

`PluginTrustPolicy` 必须自身可验签：SYSTEM 策略由 SYSTEM ROOT 签名，TENANT/CALLER 策略由 SYSTEM 明确委派的策略签名锚签发，并只能进一步收紧 SYSTEM/TENANT 的上限。初始 SYSTEM ROOT 的 fingerprint 由 ARS 签名发布物固定并在部署时校验，不能由数据库中的自签名策略自举；后续 ROOT 更新必须由旧 ROOT 与新 ROOT 交叉签名。有效期或委派链无效时策略不可用，不能降级为“沿用上一版”。

作用域采用**策略取交集、撤销取并集**：SYSTEM 必须有生效策略；TENANT/CALLER 未配置策略时只继承上层，不增加允许项，配置后则只能收紧。一个 artifact 要在某个 caller 上被信任，必须同时满足 SYSTEM、所属 TENANT 和调用 CALLER 的有效策略；任一层的 `required_signatures`、算法、runtime、trust level、有效期都不满足即拒绝。SUSPENDED/WITHDRAWN 表示拒绝，不能回退到“未配置”。任一层存在命中的 ARTIFACT、SIGNING_KEY、TRUST_ROOT 或 POLICY 撤销即拒绝，低层策略不能覆盖或“恢复”上层撤销。跨 caller 复用同一 artifact 时，共享缓存和准入结论必须按每个 caller 的完整 scope 重新计算，不能把某个 caller 的 allow 结果外推给另一个 caller。

管理 API 至少包括：

```text
POST /api/v1/plugin-trust/policies
POST /api/v1/plugin-trust/anchors
POST /api/v1/plugin-trust/anchors/{anchor_id}:retire
POST /api/v1/plugin-trust/anchors/{anchor_id}:revoke
POST /api/v1/plugin-trust/revocations
GET  /api/v1/plugin-trust/views:current?system_revision=...&tenant_id=...&caller_id=...
GET  /api/v1/plugin-trust/events:replay?scope_type=...&scope_id=...&after_seq=...&limit=...
```

策略和信任锚写要求对应 scope 的安全管理员，SYSTEM 撤销与 ROOT 变更还要求双人审批；CALLER 管理员只能撤销自己 caller 可见的 artifact，不能撤销或恢复其他 caller。撤销 API 成功只表示事实已持久化，不表示所有在线实例已完成本地失效；运维接口返回 `trust_view_revision`、事件 ID 和可查询的收敛状态。信任视图是注册表签名的只读对象，供实例离线校验；撤销记录、索引和事件都不能替代注册表中的最终事实。

#### 6.7.2 签名验证、密钥轮换与信任判定

验签对象不是可被重写的 manifest 字段，而是 canonical `PluginArtifactEnvelope`：至少包含 `plugin_id、version、runtime、spi_major/minor、artifact_digest、sbom_digest、provenance_digest、signer_key_ids、signing_time`。L1 的 `artifact_digest` 覆盖 YAML、schema、契约测试和模板声明组成的完整不可变 bundle；L2 覆盖 OCI manifest 及全部 wheel/`locks` 引用，不能只验证入口文件或解压后的某个目录。宿主重新计算 digest，签名、digest 与 OCI 引用任一不一致即拒绝。

加载时，以及信任视图发生影响该 artifact 的 revision 变化时，重新执行以下判定；不能用历史 `verified=true` 代替：

1. 以 SYSTEM 有效 ROOT 和父策略验证 `PluginTrustPolicy`、`PluginTrustView` 和信任锚委派链；策略签名者必须等于 `signer_anchor_id`，且该 anchor 在签发时和当前均有效。
2. 验证 artifact 的全部必需签名，签名算法、规范化编码、threshold 和 key 作用域均符合生效策略，且签名 key 必须属于当前 scope 的 `allowed_anchor_ids`；重复 key 不重复计数。`signing_time` 只作审计，不作为绕过当前 key 撤销或 `retire_at` 的依据。
3. 检查 `PluginArtifactTrustIndex` 或等价查询，确认 `plugin_id + artifact_digest` 未撤销，且签名 key、其父 ROOT、授予该 key 的策略均未撤销或过期。
4. 只有“签名密码学有效”且“当前策略、scope、有效期和撤销状态均允许”才得到 `trusted`；任一未知、过期、撤销链命中或无法刷新即 `unknown/denied`，fail-closed。

正常轮换与泄露撤销必须分开：

- 新 key 先进入 `STAGED`，由 SYSTEM 发布同时包含新旧 key 的策略并完成双签后进入 `ACTIVE`；旧 key 进入 `RETIRING`，在 `retire_at` 前仍可验证既有 artifact，`retire_at` 后必须由新 key 重新签名并发布新 artifact digest 或新签名集，不能无限沿用旧签名。
- ROOT 轮换同样先发布新旧 ROOT 交叉签名的过渡策略，再切换新 artifact 的签名链；旧 ROOT 到期后只保留审计证据，不再产生新的信任结论。
- `SIGNING_KEY` 或 `TRUST_ROOT` 被撤销表示密钥泄露或不再可信，立即作废该 key/root 产生的全部签名，不因签名发生在泄露之前而继续信任；由该 key/root 签发的 TENANT/CALLER 策略也同时失效，必须由新 anchor 重新发布，不能继续用旧策略授权。若同一 artifact 还有不依赖该 key/root 的其他有效签名且仍满足 threshold，可继续 `trusted`；否则所有受影响 artifact 都变为撤销状态。
- ARTIFACT 撤销只针对该 `plugin_id + artifact_digest`，不连带同 key 的其他 artifact；key/root 撤销则按签名链批量重算全部受影响 artifact，不能逐包手工遗漏。

`ProviderRevision` 可以保存发布时的 `artifact_digest、signature_evidence_digest、trust_view_revision`，但这些字段只证明“当时提交的证据”，不是永久允许标记。读取、加载、路由和调用时必须用当前信任视图重新判定；旧 revision 的字节、digest 和审计记录不得被改写，改变的只是其当前可执行性。

#### 6.7.3 撤销提交、事件、索引与多实例线性化

撤销/策略写入在一个 PostgreSQL 事务中完成：追加事实行、对 scope 条件递增 `trust_seq`、生成新的 `PluginTrustView` 和 `trust_view_revision`、更新 `PluginArtifactTrustIndex`、写入 `PluginTrustEvent` outbox。事务提交是撤销事实的权威线性化点；事件发送、Redis invalidation 和宿主卸载都只是传播手段，不能先于该事务宣称“已撤销”。

`PluginTrustView` 至少含 `view_schema_version、view_revision、issued_at、expires_at、scope_revisions、policy_digests、anchor_states、revocation_watermark、revocation_index_ref、revocation_index_digest、registry_signature`；`registry_signature` 必须由 SYSTEM 当前允许的 registry anchor 产生，`revocation_index_digest` 覆盖该视图实际可用的撤销条目，缺少索引或 digest 不符即无法建立正信任。实例只接受签名有效、revision 不低于本地已有 revision 且未过期的视图；revision 更旧、签名失效、scope 不匹配或 digest 不一致一律丢弃并告警，不能回滚本地信任状态。离线实例必须同时持久化签名视图和内容寻址的撤销索引，重启后两者均可验证且在有效期内才可用于插件执行。

本地执行面的线性化规则如下：

- API/worker/L1 的 invocation admission、plugin-host 的 RPC admission、egress proxy 的 credential lease 签发/使用和 stdio runner 的启动都必须在同一原子步骤绑定一个已验证的 `trust_view_revision`，并检查 artifact、key、root 和策略撤销。
- 新调用只有在所有经过的门禁中均看到足以覆盖该撤销的视图时才被接受；后一个门禁看到更新视图时可以拒绝前一个门禁已放行的调用。因此 plugin-host 和 egress 的检查是独立防线，不是对 API 结论的信任转发。
- 已开放的流、订阅和 task worker 必须在每次新上游请求、每次续租以及至少每 15 秒的 checkpoint 重新检查本地信任 revision；视图超过 60 秒、撤销命中或无法验证时停止后续上游操作，按协议取消或进入 `outcome_unknown`，不能只依赖建立连接时的一次 admission。
- 数据库提交后，已观察到该 revision 的实例立即拒绝新加载、新调用、新租约和新流；尚未观察到的实例最多继续到本地快照最大陈旧时间。设计不宣称跨分区提交瞬间完成物理广播，承诺的是**有界陈旧 + 每层 fail-closed + 主动取消在途工作**。
- 已通过全部 admission、且已在 plugin-host/egress 绑定旧视图的调用视为在途调用；它不会因新撤销被追溯改写成“从未发生”，而是按第 6.7.4 节停止后续上游操作、取消或对账。

实例每 10 秒主动拉取/对账一次签名视图，事件到达时可立即触发刷新；任何用于新插件加载或新调用的信任快照最多允许陈旧 **60 秒**。超过 60 秒仍未取得新签名视图时，API/worker/plugin-host/stdio runner 必须停止插件的新加载与新调用，并从可用路由候选和 plugin-host readiness 中移除；不得用本地历史 `verified`、旧事件或“进程仍在运行”继续接流量。部署可以缩短该上限，不能配置得更大。egress proxy 和 broker 使用同一上限；证书、实例身份或视图任一无法验证时拒绝请求。

`PluginHostRegistration` 增加 `trust_view_revision、trust_checked_at、trust_state`；超过最大陈旧的宿主不得成为新插件调用候选。宿主心跳、路由更新、MCP/域能力 overlay 和 operator 查询都返回实际信任 revision，便于定位“已撤销但尚未收敛”的实例；仅靠 Redis 删除 key 不算收敛证据。

事件按 `(scope_type、scope_id)` 使用第 7.3 节的 outbox/inbox、连续 `trust_seq`、缺口 replay 和单调应用规则。乱序或重复的旧事件不得让本地已撤销项重新可用；收到缺口时暂停该 scope 的信任更新并走 `events:replay`，在补齐前只能保持更严格状态或 fail-closed。撤销索引是加速查询的派生结构，索引不可用、损坏或缺失时回源已验签视图或事实表；两者均不可用即 fail-closed，不能把“索引查不到”解释为未撤销。

#### 6.7.4 本地缓存失效、已加载 runtime、在途任务与流

本地信任缓存按 `(scope_type、scope_id、trust_view_revision)` 分区；artifact 判定键还必须包含 `plugin_id、artifact_digest、完整 signer fingerprint 集、runtime、policy_digests` 和调用 caller。任何 scope revision、anchor 状态、策略有效期或撤销 watermark 变化都使相关正缓存失效。缓存只能保存带 revision 的可验证结论，不能只缓存 `plugin_id` 或“上次加载成功”布尔值。

收到命中事件或主动对账发现新 revision 后，按下列顺序执行，先阻断再清理：

1. 把相关 artifact/revision 标记为本地 `quarantined`，停止新加载、新 RPC、新 HTTP 渲染、新 credential lease 和共享 runtime 资格；本实例路由与 plugin-host readiness 立即原子撤销候选资格。MCP `trust_revoked` overlay 由所属域消费同一事件后以本地事务发布，admission 不等待 overlay 才拒绝，overlay 只影响能力宣传。
2. L1 取消宿主 HTTPX 请求、删除编译缓存和路由指针并杀死该 revision 的渲染执行单元；L2/stdio 停止接受 RPC，撤销租约、关闭 UDS/mTLS listener，drain 后在截止时间内杀死进程及子进程，清理 IPC、临时目录和本地缓存。不得切到同 key 的其他 revision 或回退到 BUILTIN；已发出但无法确认结果的非幂等 unary 调用进入 `outcome_unknown` 对账，不自动重试。
3. 对开放中的 SSE、gRPC、MCP stream 和 subscription 停止读取上游、向客户端发送明确的 `plugin_trust_revoked` 终止错误并关闭；订阅不自动重建，直到 caller 使用新信任 revision 重新建立。
4. 对非终态 `McpTask`/domain task 停止后续 `get/update` 和上游新操作，持久化 cancel intent；确认取消则按原状态机进入 `cancelled`，上游已执行或无法确认则进入 `outcome_unknown` 并生成 failed 映射与对账记录，不能伪称上游已停止，也不能换 revision 重放。
5. 已持久化的 terminal 结果、审计和 idempotency 证据按原 TTL 保留；结果只有在原始 `McpTaskAuthorizationBinding` 与当前授权同时通过时才可读，不能仅凭 caller/workspace 放行。它们只能用于查询既有结果，不能作为新调用、新订阅或新任务的信任依据。旧 revision 的 task/subscription 指针不被改写。

| 信任变化 | 新加载/新调用 | 已加载/在途处理 |
|---|---|---|
| ARTIFACT 撤销 | 拒绝该 digest 的所有新加载、路由、租约和调用 | 隔离对应 revision；终止流/订阅；非终态 task 取消或 `outcome_unknown`；其他 digest 不受连带 |
| SIGNING_KEY 撤销 | 重算所有依赖该 key 的 artifact；不满足 threshold 的全部拒绝 | 批量隔离受影响 revision，不能因共享 runtime 或缓存命中保留可用性 |
| TRUST_ROOT 撤销 | 级联该 root 下全部 key 与 artifact；无有效新链即拒绝 | 全部受影响实例停止新操作；信任链重建前不得重新加载 |
| POLICY 撤回/过期 | 该 scope 的 artifact 立即失去正信任结论 | 按失效 revision 清理；需要新策略或新签名，不能沿用旧快照 |
| 正常 RETIRING 轮换 | 截止前允许既有签名，之后要求新 key 签名 | 在 `retire_at` 前完成重签与灰度，不能把正常轮换当成紧急撤销 |

MCP 域消费到影响某 provider revision 的信任事件时，必须按第 5.2 节发布包含全部 mapping 的新 `trust_revoked` overlay 并原子切换 head，隐藏对应新能力并拒绝 fallback；组合视图、cache key 和分页仍遵守第 5.2 节完整组合 revision 规则。信任撤销与 binding 解绑属于全局路由状态，授权撤销则是逐请求 ACL/ABAC 结论，不能写进全局 overlay；两者都走“新调用拒绝、存量终止或对账、terminal 仅在原始任务 owner binding 与当前授权同时通过时只读”的同一安全边界。

本地离线启动只能使用未过期且 digest 可验证的签名视图与撤销索引；任一超过 60 秒、缺失或无法验证，或注册表不可达且无法取得新视图时，不得加载插件、恢复 plugin-host readiness 或重新接流，而应保持 quarantine 并显式返回 `trust_unavailable`。没有可用签名视图时的“离线可用”只允许已终止的审计查询，不允许插件执行。

## 7. 数据、任务与一致性

### 7.1 存储分工

| 存储 | 保存内容 | 不是它的职责 |
|---|---|---|
| PostgreSQL | caller/资源身份绑定与 ACL、`CallerActorSigningKey`、`TaskAuthorizationRevocationFence` 与 session/delegation epoch 和撤销事实、Foundation 授权投影和签名策略快照、六域元数据、版本指针、幂等、任务、lease、`McpTaskAuthorizationBinding`/`McpTaskDeadlineFact`、持久事件/outbox、consumer cursor/inbox、审计索引，以及独立 `PluginTrustRegistry` 的策略/信任锚/撤销事实和派生索引 | 不成为 Foundation 组织/PDP 的第二写事实源，不存插件唯一大文件，不以通知触发器代替 outbox；任务 fence 与精确 key/session/delegation 事实同库并同步读取，不能用事件投影替代 |
| S3 兼容对象存储 | Skill 根/依赖制品与 lock bundle、知识原文、RDF 版本、导出与扫描报告 | 不作为元数据一致性与授权事实源 |
| Redis | 短期缓存、分布式 rate limit、sticky 路由 hint、单飞优化 | 不保存唯一任务、唯一 session、幂等事实或最终配额账单 |
| NATS JetStream | outbox 事件投递、任务分发、重试与 DLQ | 不替代业务状态机，不保证消费者副作用 exactly once |
| 默认域存储 | pgvector、PostgreSQL 全文、Jena 读副本 | 不允许跨域复用表绕过 domain API |

生产可按 `identity、skill、mcp、knowledge、ontology、memory、model、plugin_trust` 分 database 与 DB user；最小部署共享物理实例时，连接池、migration、RLS 和 quota 仍分离，并在风险登记中保留共同故障域。`plugin_trust` 只保存插件信任事实和撤销索引，不保存六域业务数据，也不成为资源调用主链路的同步依赖。每个域的 task、lease、idempotency、outbox 和本地审计 outbox 与该域表同库；每个 consumer 的 inbox 则与该 consumer 的业务写或投影写同库。不能为了“统一任务中心”把它们移到另一个数据库后再假设存在本地事务。中央任务与审计视图由事件投影生成，只用于检索和展示。

### 7.2 核心实体关系

```mermaid
erDiagram
    TENANT ||--o{ CALLER : contains
    USER ||--o{ MEMBERSHIP : has
    CALLER ||--o{ MEMBERSHIP : grants
    CALLER ||--o{ CALLER_CLIENT : authenticates
    CALLER ||--o{ CALLER_ACTOR_SIGNING_KEY : trusts
    CALLER ||--o{ DOMAIN_RESOURCE : owns
    DOMAIN_RESOURCE ||--o{ PROVIDER_BINDING : resolves
    PROVIDER_BINDING ||--o{ PROVIDER_REVISION : pins
    CALLER ||--o{ TASK : submits
    TASK ||--o{ TASK_ATTEMPT : executes
    CALLER ||--o{ AUDIT_RECORD : produces
    CALLER ||--o{ MCP_TASK : scopes
    TASK ||--o| MCP_TASK : backs
    MCP_CALL |o--o| MCP_TASK_AUTHZ_BINDING : seals
    MCP_TASK ||--|| MCP_TASK_AUTHZ_BINDING : owns
    MCP_TASK ||--o{ MCP_TASK_DEADLINE_FACT : bounds
    MCP_TASK_AUTHZ_BINDING ||--o{ MCP_TASK_DEADLINE_FACT : caps
    MCP_TASK ||--o{ MCP_TASK_INPUT : exchanges
    MCP_TASK_INPUT }o--|| MCP_TASK_AUTHZ_BINDING : scoped_by
    SKILL_VERSION ||--o{ SKILL_LOCK : freezes
    SKILL_VERSION ||--o{ SKILL_RELEASE : publishes
    SKILL_LOCK ||--o{ SKILL_LOCK_NODE : contains
    SKILL_LOCK ||--o{ SKILL_LOCK_EDGE : links
    SKILL_LOCK_NODE }o--|| SKILL_ARTIFACT : verifies
    SKILL_RELEASE }o--|| SKILL_LOCK : pins
    SKILL_LOCK ||--o{ SKILL_INSTALLATION : authorizes
```

`DOMAIN_RESOURCE` 是逻辑关系说明，不是共享大表。`McpTaskAuthorizationBinding` 与 `McpTaskDeadlineFact` 只属于 MCP 域，`MCP_TASK`、`SKILL_*` 也属于各自域数据库，不是内核公共表；`TASK` 在这里表示对应域的 task。`TaskAuthorizationRevocationFence` 属于 ARS identity primary，与 caller/client、key 和 session/delegation 撤销事实同库，不是 MCP 域可写业务表；MCP 只能同步读取它。六域各自拥有 resource、binding 和 revision 表；共享内核只定义 ownership 与审计接口。binding 表以 `(tenant_id, caller_id, workspace_id, binding_id)` 唯一，digest 只用于完整性校验和去重优化，不能代替 binding ID 合并不同任务；`McpTask` 与 `McpTaskInput` 通过包含 binding ID、digest 和 owner digest 的复合外键保证不能挂到另一上下文，`McpTaskDeadlineFact` 还必须以 `(task_id, binding_id, binding_digest)` 复合外键绑定原任务与原授权。

### 7.3 outbox、inbox 与任务调度

**顺序边界**：只保证同一 `(domain、tenant、caller、aggregate_id)` 的事件最终按连续 `aggregate_seq` 单调应用。NATS、webhook 与重试均至少一次，允许空洞、重复和乱序交付；不同 aggregate、不同 caller 和不同 domain 之间没有顺序承诺，也不存在全局事件顺序。`occurred_at`、NATS partition、consumer 名称或 publisher lease 都不能替代这一边界。

`PluginTrustRegistry` 复用该 outbox/inbox、缺口 replay 和单调应用契约，以 `(PLUGIN_TRUST、scope_type、scope_id)` 作为 aggregate 身份；`PluginTrustEvent.trust_seq` 只在该 scope 内连续。`trust_view_revision` 是注册表级缓存 fence 和撤销视图版本，不是领域事件顺序，也不用于推导六域业务事件先后。信任事件消费失败只暂停对应 scope 的收敛，已观察到更高 revision 的实例不得回退；在补齐前按第 6.7 节 fail-closed。

`McpCapabilityViewSigningKeyEvent` 复用同一 outbox/inbox、缺口 replay 和单调应用契约，以 `(MCP_CAPABILITY_VIEW_TRUST、key_id)` 作为 aggregate 身份，`key_revision` 只在该 key 内连续。实例持久化自己的 `consumer_cursor` 和 inbox；事件缺口只暂停该 key 的派生状态更新，补取失败或有未验证缺口期间，新调用、缓存命中、cursor 校验和新的上游操作均 fail-closed，不能用旧 revision 继续。旧事件和重复事件不能把 `REVOKED` 状态回退。

1. **持久日志与序号**：业务状态、该域任务、幂等记录、不可变 domain event 及对应 outbox publication 在同一 PostgreSQL 事务提交；事件 payload 不可变，发布标记是独立可更新元数据。事务对 aggregate 元数据行做条件 `last_event_seq + 1` 并插入事件，唯一键为 `(domain、tenant_id、caller_id、aggregate_id、aggregate_seq)`；事务回滚同时回滚序号，因此已提交日志没有因数据库 sequence 预分配造成的空洞。只序列化同一 aggregate 的写者，不使用全局序号或全局锁。
2. **publisher 只是优化**：publisher 用 lease 扫描未发布事件，按 aggregate 分区、seq 升序且每 aggregate 至多一个未确认 NATS publish；收到 ack 后才以 owner/epoch 条件更新独立 published marker。确认丢失会重发，继任者从最早未确认事件继续。数据库 fencing 能阻止旧 owner 更新 marker，**不能阻止旧 owner 已向 NATS 的晚发**，所以分区、单在途和 lease 都不是消费者正确性的前提。
3. **consumer 持久游标**：每个 consumer 在自己的业务/投影数据库保存 `consumer_cursor(consumer_name、domain、tenant_id、caller_id、aggregate_id、last_applied_seq)`，并保存 `(consumer_name、event_id、payload_hash)` inbox。游标、业务写和 inbox 必须在同一个本地事务，初始 `last_applied_seq=0`；数据库唯一键和行锁防止同 consumer 的两实例并发应用同一 aggregate。
4. **单调应用算法**：事务内锁定游标后，`seq <= last_applied_seq` 是重复或迟到事件，只做完整性检查后 ack，不改业务；`seq == last_applied_seq + 1` 才校验领域状态机、应用业务/投影、写 inbox 并推进游标，commit 后 ack；`seq > last_applied_seq + 1` 是缺口，禁止应用该事件和推进游标，先持久化 gap/pending 状态或返回可重试响应，再按下一步补取。相同 event ID 但 payload hash 不同属于完整性错误，停止该 aggregate 并告警，不能当作普通重复。
5. **缺口恢复**：consumer 从所属域的 `GET /api/v1/callers/{caller_id}/{domain}/events:replay?aggregate_id=...&after_seq=...&limit=...` 获取从 `last_applied_seq + 1` 开始的连续日志，逐条执行同一事务算法；API 由所属域授权和读取自己的日志，不允许中央服务跨域读表。缺口只暂停该 consumer 的该 aggregate，其他 aggregate 继续；补取失败使用有界退避和告警，不能超时后跳号、仅去重后继续或把 DLQ 当成已应用。
6. **保留与重建**：在线日志和归档日志都通过同一 replay 契约提供连续 seq；清理不得破坏注册 consumer 尚未越过的恢复边界。可用 `snapshot + snapshot_last_seq + 连续增量` 压缩历史，落后于可用日志起点的 consumer 必须做全量 resync，再从 snapshot seq 继续，不能把快照之后的空洞静默跳过。中央投影 rebuild 与增量消费使用同一游标规则。
7. **任务执行权**：任务消息只是唤醒，worker 必须从数据库读取任务并原子 acquire lease；lease 包含 `owner、epoch、expires_at`，renew 与完成都校验 owner 和 epoch，旧 owner 的所有数据库写入带 fencing 条件。不在行锁内调用外部 provider；先提交状态与 epoch，再做网络调用，最终按 epoch 写结果。
8. **不确定性**：超过 max attempt 进入 DLQ 和人工对账；对“已发出但未确认”的外部副作用，不因为消息重投就再次调用。消费者 commit 后未 ack 会重投，此时由 seq/inbox 忽略，不重复业务副作用。

任务恢复使用统一的未对账 attempt 查询，而不是只读直接前驱。`PREPARED`、`SEND_AUTHORIZED` 总是未闭合；`OUTCOME_UNKNOWN` 在未对账或异常出现在非 unknown task 时保持阻断。`recover_attempt` 在 task 行锁内跨无行空洞选择最早未闭合 attempt；一旦 task 进入 `outcome_unknown`，recover 只能返回唯一 unknown 的幂等结果，不能恢复另一笔并形成多个 unknown。零个或多个 unknown 的损坏状态均失败关闭；resolve 必须找到唯一 unknown，较早 pending 未处理时拒绝对账；即使相同 Resolution 已保存，也必须先重验唯一 unknown 和 earlier-pending 完整性，通过后才幂等返回原证据，较晚 pending 不会被一次全局 resolved_at 批量关闭。CANCELLED 的响应丢失重试只读取本次 acquire 恢复周期内的记录，并在选择新的 pending 前返回同一结果，不把已闭合历史当作新恢复结果；处理下一笔 PREPARED 必须通过后续 acquire 开启新恢复周期。prepare、authorize、complete attempt 与 direct complete 均不得绕过其他 pending。原任务无论 resolution 为 SUCCEEDED、FAILED 或 CANCELLED，对账后都不得重新 acquire、prepare、authorize、complete 或再次发送，resolution/evidence/provider/resolved_at 不得被 acquire 清空；需要重试时必须使用独立新任务或人工显式命令，该接口不属于 F05。数据库函数与 repository 共用这些不变量，空 acquire、直接 SQL、多个未知事实和真实行锁等待后的 recover/prepare 竞赛都失败关闭且完整回滚。

cloud webhook 与事件流使用同一算法，`consumer_name` 由稳定 cloud 部署身份与 subscription ID 组成，不能随进程重启或实例切换改变；同部署的多个 cloud 实例共享持久游标。cloud 在 gap 时通过上述所属域 replay API 补取，不能直接访问 ARS 数据库；只有事件已应用或已持久 park 且恢复任务已登记时才返回 webhook 2xx，否则返回可重试非 2xx。ARS 重投沿用 event ID，cloud 的游标确保 `seq=2 -> seq=1`、重复和跨实例重投不会把 task 从 succeeded 回退为 running。

replay 的 batch 与空 batch 后的 aggregate head 必须在同一条 SQL 语句的同一快照读取。READ COMMITTED 下，正常并发 append 可以在调用之间提交，健康 tail 和首事件不得因此被误判为 retention 缺口；无并发时未知首事件仍返回空页，真实 retention 缺失仍为 ResyncRequiredError，未来 cursor 和未知非空后缀仍为 ReplayIntegrityError，不能依赖调用方提高隔离级别或重试掩盖快照问题。

任务 acquire 与 renew 的 lease_seconds 在 SQL 入口必须是非 NULL 整数且范围为 1..3600，NULL 与越界值统一以 22023 拒绝并完整回滚。成功时 `expires_at=min(clock_timestamp()+lease_seconds, deadline_at)`，无 deadline 时仅受 lease 时长约束；有未来 deadline 也不能让 NULL 间接延长到 deadline，不能依赖后续 CHECK 的 23514 作为输入校验。正常到期后新 owner 才可接管，旧 owner 仍受 owner/epoch/fencing 阻断。

任务与审计的中央只读投影允许晚于领域提交，API 必须返回各 stream 的 `last_applied_seq` 与投影延迟；执行、取消、对账和权限判断始终回源所属域，不能读取陈旧投影后直接修改状态。

```mermaid
sequenceDiagram
    participant P as Publisher（含旧 owner）
    participant N as NATS/Webhook
    participant C as Consumer
    participant L as 所属域持久日志

    N->>C: 先交付 aggregate_seq=2
    C->>C: expected=1，暂停且不改业务
    C->>L: replay(after_seq=0)
    L-->>C: 连续返回 seq=1,2
    C->>C: 事务应用 1，再应用 2，推进游标
    P->>N: 确认丢失或旧 owner 晚发 seq=1
    N->>C: 重复/迟到 seq=1
    C->>C: 1 <= last_applied_seq，ack 但不回退
```

#### 7.3.1 StoredEvent canonical payload 与数据库内 JCS（用户决策 A）

事件日志采用用户选择 A：**PostgreSQL 必须在写入时独立执行并验证完整 RFC 8785 JSON Canonicalization Scheme（JCS）**。`EventDraft`/`StoredEvent` 的 Python 模型、SQLAlchemy repository 和任何直接 SQL writer 都服从同一数据库约束。`SECURITY DEFINER` 只是权限属性，不是 canonical 证明；受信 writer、调用方声明的 `payload_hash`、普通 `jsonb::text` 及其哈希都不能替代数据库验证，也不得改选受信 writer 或外部 canonicalization 服务来规避这一边界。

- `domain_events` 持久记录只保存原始 JSON 文本 `payload_source`、精确 canonical 字节 `payload_jcs`（UTF-8 bytea）和 `payload_hash`，不保存 `payload jsonb` 或 `jsonb_typeof` 约束。数据库用通用 source 递归下降解析器替代 `IS JSON WITH UNIQUE KEYS`、正则整数扫描及 `canonical(jsonb)`：入口将 source 转为 bytea，以 0 起始偏移执行完整 JSON 词法解析、根 object 校验和完整消费，在同一个数字入口完成原始整数精度检查与 binary64 canonicalization，并要求 `payload_jcs` 等于 source 重算字节、`payload_hash = 'sha256:' || lower(encode(sha256(payload_jcs), 'hex'))`。合法 source A 搭配另一语义 B 的 JCS 及 B 的自洽 hash 仍必须失败。普通、转义、嵌套、NUL 和代理对解码后同名的键都拒绝；不同对象中的同名键及 NFC/NFD 键仍是不同键。Python replay 继续从 source 解码并以 `object_pairs_hook` 检查唯一键，再验证 canonical 字节和 hash，不依赖数据库 JSONB 投影。
- 字符串 token 的解码 UTF-8 和对象键排序用 UTF-16BE 均使用 **bytea**，不能进入会拒绝 NUL 的 PostgreSQL `text/jsonb` 中间表示。对象按键的 UTF-16BE code unit 序列排序，再以解码 UTF-8 bytea 比较相邻键拒绝重复；不能使用数据库 collation、Unicode code point 或 UTF-8 顺序替代。解码语义中的实际 NUL 输出 ASCII `\u0000`，字面六字符 `\u0000` 输出 `\\u0000`，对应键和值均为不同字节和 SHA-256。U+0001..001F 使用 RFC 8785 短转义或小写 `\u00xx`，引号、反斜杠和 solidus 按 JCS 处理；合法 surrogate pair 合并为 Unicode 标量，lone surrogate、未转义控制字符和非法 Unicode 均拒绝。其他 Unicode 原样保留，不做额外 NFC/NFD 规范化。字符串内部空白保留，结构空白全部消除，数组顺序保留，对象和数组可嵌套。`business_state` 仍是 aggregate head 的独立 JSONB 投影，不在本次 StoredEvent payload 的完整 Unicode 闭合声明内。
- parser 的字符串 chunk、数组元素、对象键/成员和排序结果使用 PostgreSQL expanded-array append，最终由 `array_to_string` 物化；对象先按 UTF-16BE 顺序检查相邻解码键去重，再生成 canonical 成员。PostgreSQL 16.15 的 `array_append` 与索引赋值都进入 expanded-array `array_set_element`，不能把 append 描述成已复现的逐次整体复制。R-F05C 独立交错测量证明索引赋值没有渐近收益，且 200k/500k array、160k NUL、多 escape 存在一致常数回退，因此用户选择 A 精确恢复 a05d92c 的 append parser，不保留无收益索引赋值或兼容层。性能结论必须来自同一实例交错中位数和增长曲线，不能预设所有输入都会提速或出现二次增长。
- 数字必须实现 ECMA-262 binary64 的最短十进制词法，而不是 PostgreSQL `float8::text` 或 JSONB numeric 的词法。数据库按 1..17 个有效位枚举 prefix 及其 ±1 候选，以 binary64 往返筛选，再按有效位数量、与精确值的距离、偶数规则和较小候选顺序选择。对原始整数 token `t` 及其 binary64 值 `f`，SQL `numeric` 与 Python `Decimal` 同步要求 `N(t)=E(f) OR N(t)=D(C(f))`：`N(t)` 是原始任意精度整数值，`E(f)` 是 `float8send` 分解得到的 binary64 精确整数值，`D(C(f))` 是 ECMAScript 最短输出的任意精度十进制值。因此 `295147905179352825856` 与 canonical 最短整数 `295147905179352830000` 及各自负值均可接受，`9007199254740993` 和相邻第三类有损整数仍拒绝。禁止以 float 相等或删除精度检查替代该双条件。每个数字 token 至多 `17 × 3 = 51` 个候选，搜索有明确上界。`1e23` 必须输出 `1e+23`，`-0` 输出 `0`，并正确处理 2^53 附近整数、溢出整数、最小/最大有限值、subnormal 及十进制/指数阈值。非有限值、无效数字和第三类有损整数均拒绝。Activity 733 的 4125 值实验是回归下限，不得以浮点等价代替 canonical 词法相等。
- 事件写入触发器在同一完整 stream key 的 aggregate head 行上执行 `FOR UPDATE`。INSERT 必须同时满足 `NEW.aggregate_seq = COALESCE(MAX(domain_events.aggregate_seq),0)+1 = head.last_event_seq`，连续性检查不把 UPDATE 的当前行计入历史 MAX。即使 writer 自填 head/event=100，也不能从空流或已有 event1 的流跳号提交；等待行锁的合法写者只能依次追加 1、2。head、event、outbox 与审计任一失败都回滚整个事务。
- `consumer_inbox` 的 `SECURITY INVOKER BEFORE INSERT` 触发器按 `(tenant_id,caller_id,event_id)` 读取源 `domain_events`，在调用方 RLS 下逐项比对 `domain、aggregate_id、aggregate_seq、event_type、occurred_at、schema_version、trace_id、payload_hash`。不存在、跨 caller 或任一字段不一致都在 inbox INSERT 当场失败，同事务的 inbox、conflict 和 cursor 不得部分提交；合法直接 SQL inbox、正常 deliver 和重复投递保持原有语义。
- `event_type`、`schema_version`、`trace_id` 与事件标识同样由数据库约束。非 canonical payload、payload/digest 不匹配、非法元数据以及关联到这些无效事件的审计均零写入；合法事件的 repository、直接 SQL writer、replay、审计触发器和 `for_event` 必须共享完全相同的 canonical/digest 语义。inbox、outbox 和审计复制路径不得重新解释 payload 或 hash。
- 原始 `payload_source` 输入上限为 1 MiB，canonical 字节 `payload_jcs` 上限同为 1 MiB，JCS 递归深度上限为 64；数字 token 还受上述 51 候选上界限制。超限、无效 UTF-16/代理项、数据库异常或任何一步验证失败都回滚整个业务/event/outbox/audit 事务，不留下部分序号、发布或审计事实；执行必须有界，不能以未限制递归、数字候选搜索或超大 payload 造成不可控耗时。

验收使用 RFC 8785/ECMA-262 官方向量与独立 golden 实现，覆盖 Unicode、NUL/全部控制字符、字面转义、surrogate pair、NFC/NFD、emoji 键序、数字表示、嵌套/排序/空白、Activity 733 的 4125 值及扩展随机/边界集合；不能只验证 `{}` 或用被测实现生成自己的期望值。直接 SQL 和 repository 两条路径都要证明合法值可重放，交叉 source/JCS/hash、不匹配 hash、非法 Unicode 和重复键均无法提交，且 head/event/outbox/inbox/cursor/gap/conflict/audit 无部分写入。性能验收覆盖 500k flat array、40k object、普通大 payload、NUL-dense、多 escape、全控制字符、大量长键和 depth64，每项必须保持精确 JCS/hash 和 10 秒 deadline，报告中位数、范围及测量波动，不能以未实测推断有界执行或把单次结果当成稳定优化幅度。head 锁测试必须先提交合法 event1/head1，event2 持锁后由第二连接追加 event3，并以 `pg_stat_activity` 的 `wait_event_type=Lock、wait_event=transactionid` 证明真实等待，再验证严格 seq=1/2/3、outbox=3 和 source/JCS/hash；不得用 gather 顺序或耗时推断代替锁等待证据。

可见工作区只有测试 Compose、仓库克隆与审查探针，未发现独立生产 consumer 或持久部署资产；但没有生产资产清单，不能据此宣称已核实 `0001` 未部署。本 PR 按已接受方案在合并前原位修订 `0001`；若发现任何持久环境已应用，必须停止原位修改，新增 `0002` 并预检全部历史和仓外 `domain_events.payload` consumer。未来已部署环境新增或升级该协议时，必须先 expand 增加可回滚表示、完成既有数据 canonical 回填与全量验证，再在旧 writer/reader 全部退出后 contract 删除 JSONB；缺少原始 `payload_source` 或重复键信息的历史行不得从 JSONB 猜回，必须进入显式对账。新增合法最短整数与旧 reader 不兼容，部署前必须 drain 并 roll-forward。接受首条含 NUL 事件后不得回滚到要求 JSONB 物化的旧 writer/schema，默认 roll-forward 或使用能够保留 source/JCS/hash 的备份恢复；禁止删除约束、吞异常或降低 `payload_hash` 语义。

### 7.4 缓存一致性

- 配置使用 revision key，发布新 revision 后旧缓存自然不可命中；删除先写 tombstone，再失效缓存。
- 缓存回源有单飞和 TTL jitter，但单飞只是优化，最终正确性由数据库约束保证。
- ACL、membership 或 policy 变化时只影响 `authz_context_hash`/`authorization_facts_digest`，不得无理由改变 `actor_context_digest`；provider revision 按第 3.4/5.2 节的 owner 与固定路由规则处理，也不进入 `actor_context_digest`。delegation、end user、agent/session、actor assertion 稳定声明或 scope 变化时，`actor_context_digest` 与完整 `authz_context_hash` 必须变化。仅 `verified_at`、`observed_at`、assertion `jti`、access token `jti`、introspection 观测时间或验签执行时间不同，则只改变 `actor_verification_evidence_digest` 以及请求级 `credential_generation_digest/authz_context_hash`，不得改变 `actor_context_digest` 或长期 owner。管理写后读走 primary 或指定 revision，避免只读副本 lag 造成“刚授权又失效”。
- MCP snapshot、mapping、AliasMap 与 overlay 内容不可变，单个 workspace 的 `capability_view_head` 切换由 MCP 域 primary 单事务强一致；外部信任、授权和健康事实到 overlay 的收敛受各自契约约束，但 admission 直接重检当前事实。知识索引和本体副本仍按各自发布协议最终一致；API 必须返回实际 revision，不能把缓存结果描述成实时上游状态。
- MCP discover/list 缓存键包含完整组合视图、授权输入和当前 `capability_view_signing_key_id/key_revision/state`，见第 5.2 节；head/overlay 发布或 key revision/state 变化后旧 key 自然不可命中。实例观察到 key 撤销事件时在单临界区切换本地 key trust epoch，使 discover/list、cursor 校验和 head 验签缓存同时不可达；Redis 删除和事件通知只用于提前回收。缓存命中前后都校验 primary head、key revision/state 与 `resolved_view_digest`，事件丢失不会延长旧结果可用期；无法确认当前 key 状态时 fail-closed。MRTR、Tasks 和任何 admission/权限决策不写响应缓存；MCP task 状态读取不是普通 cacheable result。
- MCP task body、input、terminal result 和任何“授权通过”结论默认不进入共享或跨请求缓存。本地可缓存已验签公钥、JWS 解析/算法 allowlist 结果和 canonicalization 结果，键必须包含 `(issuer、kid、key_revision、key_fingerprint、schema_version)`；只有在本次 `TaskAuthorizationRevocationFence.GetCurrent` 返回相同 revision/state 后，缓存内容才可用于本次验签。`CallerActorSigningKey` 的 ACTIVE 状态、issuer scope、session epoch、delegation grant 状态、`fence_epoch`、ACL/policy 决策和 owner match 不得作为可独立命中的正缓存；Redis/事件只能提前失效。若实现额外 memoization task 响应，命中前后仍必须完成 primary fence、task/binding/deadline 读取和完整当前授权，缓存不得替代任何授权步骤。fence 不可达、任一 revision 不一致、撤销缺口或策略快照过期时 fail-closed。
- 插件 artifact 验签、信任视图、宿主路由和“已加载可用”缓存必须包含 `trust_view_revision、scope、plugin_id、artifact_digest、signer fingerprint 集`；撤销/策略事件到达后同步失效相关 scope 与 artifact 缓存。正缓存超过 60 秒、签名视图过期或事件缺口未补齐时不得继续命中，不能把 `verified` 或旧路由 hint 当作缓存兜底。

### 7.5 一致性矩阵

| 数据或操作 | 一致性 | 失败处理 |
|---|---|---|
| caller、资源所有权、ACL、版本指针 | 单数据库事务内强一致 | 失败即回滚，不写 outbox |
| 幂等创建与 task 创建 | 与业务命令强一致 | 同键不同 body 返回 409 |
| MCP task 创建、授权绑定与 get/update/cancel/terminal read | binding/task/input/deadline fact 的创建与更新在 MCP 域 primary 同事务；认证后同步调用 identity primary 的 `TaskAuthorizationRevocationFence.GetCurrent`，返回同快照的 `fence_epoch` 与该 source 所需的精确 key/issuer/session/delegation revision/state，再读 MCP primary 当前 task/binding/ACL/grant/deadline；不读 60 秒本地正缓存。Task 创建在 binding/call 提交后、发送前再次读取 fence 并以该快照线性化；四个入口以首个 fence 快照线性化，更新/取消仍以 `binding_digest + task_deadline_revision + McpTask.revision` CAS 写入 | ActorContext/hint 冒充、owner/scope/凭证/issuer/audience/key/过期/撤销不匹配均与不存在 task 不可区分；拒绝零状态/outbox/上游副作用；fence 不可达对已有/不存在 task 统一返回 `task_authorization_unavailable`，不查询 task；合法 token/key rotation 与仍 allow 的 ACL/policy 刷新不重写原 binding/deadline fact，任一实例都不能用本地旧授权缓存或事件到达顺序放行 |
| 事件、检索索引与其他域能力投影 | 最终一致；仅单 aggregate 连续 seq 单调应用 | 缺口暂停并 replay，重复/迟到事件忽略，显示 revision、延迟与重放状态；无全局顺序 |
| MCP snapshot、AliasMap、overlay 与 capability head | 各对象不可变；`snapshot + 完整 overlay + head` 在 MCP 域 primary 单事务原子发布；AliasMap 源侧按 `(binding_id, capability_kind, original_locator)`、暴露侧按 `(capability_kind, public name/URI)` 唯一；授权过滤按请求实时计算 | CAS、唯一键或校验失败保留旧 head，旧 snapshot、AliasMap 与 overlay 字节不变，不出现只换一半或缺失 overlay；新调用按当前 head 与最新控制事实 fail-closed；缓存与分页跨 revision 时显式失败重试，存量 task/stream 不重路由 |
| MCP capability-view signing key 状态 | key 事实与事件在 MCP 域 primary 单事务追加写强一致；实例本地派生缓存有界收敛，admission 以 primary 当前 revision/state 为 fence | `REVOKED` 提交后旧 head 的缓存/cursor/验签结果不可命中，新调用与新上游操作拒绝；在途流关闭，非终态 task 取消或 `outcome_unknown`；只有新 key 新 snapshot 恢复 |
| 插件信任策略、artifact/key/root 撤销 | 撤销事实单库事务强一致；执行面有界最终收敛，最大陈旧 60 秒 | 新加载/新调用按本地已验签视图 fail-closed；过期、缺口或未知状态 quarantine，终止/对账在途工作，绝不回退历史 `verified` |
| 外部 provider 配置与数据 | 依 provider，不伪造 | health 与 drift 对账 |
| 外部非幂等副作用 | 至多一次主动发送加不确定性处理 | `outcome_unknown`，禁止盲重试 |
| Redis rate limit | Redis 正常时近似全局，故障时显式降级 | 安全敏感写 fail-closed；普通读用本地严格限额并记录降级 |

## 8. 高并发、多实例与流式连接

### 8.1 无状态请求与水平扩容

- API 不依赖本地 session、本地资源 registry 或本地唯一任务队列；任意实例可从 token 与持久化记录恢复上下文。
- HPA 指标使用 CPU、Python event-loop lag、每域在途请求、stream 数和队列年龄，不只看 CPU。
- 每域配置独立连接池、超时、舱壁和断路器；全局只保留很小的保护性上限。
- 读写分离只用于可容忍 lag 的列表；授权、幂等、版本发布、read-your-writes、MCP `capability_view_head` 与 admission 控制事实不走陈旧副本。不可变 snapshot/overlay 可按 digest 从副本或对象缓存加载，但必须校验 head 引用的 digest 与签名。
- MCP 能力视图的多实例正确性由 primary 上的 head 行和不可变对象保证，不由事件到达顺序保证：任一实例发布都要锁/CAS 同一 head；任一实例的新请求都读取已提交 head。实例本地只缓存按 digest 校验的不可变内容，不缓存可单独前进的 snapshot 或 overlay 指针。
- `McpTask`、`McpTaskAuthorizationBinding`、`McpTaskDeadlineFact` 和 `McpTaskInput` 的 owner/授权判断始终以 primary 已提交事实为准；任意实例都可服务，但不得依赖创建实例的本地身份、token、actor assertion 缓存或“同 caller”假设。`CallerActorSigningKey`、issuer scope、session epoch 和撤销事实必须由每次 `TaskAuthorizationRevocationFence.GetCurrent` 同步读取，事件延迟、重复或丢失不改变 primary 已提交撤销的结论；实例无法确认时 Tasks 读写 fail-closed。两个实例必须对同一 canonical ActorContext/binding 得到相同 `actor_context_digest`、`binding_digest`、deadline 与授权结论；`verified_at`/`observed_at`/`jti` 不同只改变 `actor_verification_evidence_digest`。更新与取消在同一事务锁定 task 并校验 binding/deadline digest；写入前 fence 已提交撤销时拒绝，fence 快照之后的并发撤销不影响已线性化操作，但所有后续请求拒绝。

### 8.2 流式、MCP 归属与故障转移

| 类型 | 连接归属 | 断连与扩容行为 |
|---|---|---|
| ARS 模型 SSE | 单次请求固定在当前实例，无全局 session | 客户端断连传播取消；已输出后不自动跨 provider 续写 |
| 现代 MCP | 无协议 session，每请求独立；请求从 primary 读取当前 capability head、signing key 状态并固定组合视图 | 关流取消；实例切换后下一请求自然读取当前 head，不能沿用本地旧视图。Tasks 用 durable task ID 恢复轮询，订阅重新建立，不承诺 Last-Event-ID；跨页 cursor 遇 head/key/授权变化显式失败重试 |
| 旧版 MCP HTTP | upstream session 有 owner 和 lease，LB 按 caller workspace session sticky | owner 故障仅在可验证上游 session 存活时 attach，否则显式重新初始化 |
| stdio MCP | 子进程绑定 runner 与 credential scope | runner 故障不迁移内存态；安全重建进程与旧版 session，未确认调用对账 |
| L1/L2/stdio 插件调用与流 | 调用固定 provider revision 与 `trust_view_revision`；流绑定 owner host/epoch | 任一信任门禁发现撤销即停止新操作、关闭流/订阅并按第 6.7 节取消或对账；不切换 revision、不命中旧路由 |
| ARS 管理事件流 | 事件有持久 aggregate sequence 和 consumer cursor | 可用 event cursor 重新订阅；空洞先 replay 再单调应用，只补通知，不补做业务命令 |

MCP 旧版 session、现代请求流、订阅和 durable task 固定的只是传输归属或 provider/route revision，不是授权快照。每个新上游操作仍按原始 `McpTaskAuthorizationBinding`、当前 `ActorContext`/权限、grant、trust、deadline fact 和发起 snapshot 的 signing key revision/state 重检；同 caller/workspace 但不同 end-user/agent/session/delegation 的实例不能因 public task ID 可读或请求字段相同而通过，actor key、session、授权或 signing key 撤销后也不再允许通过这些固定对象发起外部操作。

滚动升级先停止接新流，再给现有流 bounded drain；超过期限按协议取消。旧版 session 在 drain 期间不主动迁移以制造“高可用”假象。

### 8.3 背压、配额、熔断和降级

- 配额维度：caller 的 RPS、并发、stream、task queue、存储、每日 token、provider account 和域级上限。
- 超限同步请求返回 429 与 `Retry-After`；可异步工作按配额接收或拒绝，绝不无限入队。队列最老任务超过阈值时停止 admission。
- 慢消费者使用有界 buffer、credit 与最大空闲时间；代理层关闭 response buffering，同时配置 heartbeat，防止 LB 静默断流。
- 熔断以 provider config 和 endpoint 为粒度，半开只放少量探测；不能因单个外部服务故障全局降级。
- 允许降级的只有非安全性的只读展示缓存和可选增强；ACL、密钥、计费、所有权、已禁用路由、MCP capability head/admission 控制事实不降级。已发布的旧 MCP snapshot/overlay 可作为历史诊断对象读取，但不能成为新 discover/list/call 的当前视图。
- 水平扩容前必须验证 provider 自身 quota，否则增加 ARS 实例只会放大上游 429。

### 8.4 滚动升级

- 数据库 migration 使用 expand、迁移、contract 两阶段，允许相邻两个应用版本共存；contract 只在旧版本全部下线后执行。
- OpenAPI、JSON Schema、event schema、OpenAI profile 和 SPI 分别做兼容检查；MCP 另执行第 10.2 节生成与 drift 门禁。数据库版本不等于 API 版本。
- worker 升级先停止 acquire，再等待或移交 lease；旧 epoch 不能覆盖新结果。
- L1 模板与 L2 插件/provider revision 独立于 ARS binary 发布，避免一次升级同时改变所有变量；L1 多实例预发布以及 L2 宿主发现、同 revision 蓝绿、drain、存量 McpTask 和订阅恢复严格按第 6.4 节执行。
- 信任视图升级只接受更高且签名有效的 revision；滚动期间新旧实例都不因 binary 版本较新而跳过第 6.7 节校验，旧实例的过期信任快照不能继续接收插件新调用。

## 9. 管理前端

### 9.1 交付形态与信息架构

同一套 React + TypeScript + Vite + Ant Design 管理应用提供两种交付方式：

1. **Portal 微前端**：内置 ARS remote 通过锁版 Module Federation 接入公共 Portal；Foundation Manifest 声明 `entry、artifact_digest、signature、required_URN、min/max_shell_version、api_contract_version`。Portal 后端验签并校验版本/权限后才下发 remote 配置，浏览器配合 CSP/SRI 和静态资源 digest 校验。Portal 与 ARS 的身份交换由后端完成，不能把 shell 通过 `postMessage` 发来的 tenant/caller 当授权事实。
2. **独立 WebUI**：同一应用由 ARS 自有壳和 BFF 提供，直接使用第 3.2 节 Foundation OIDC SSO 与 caller 权限。私有化部署可以不使用公共 Portal，但仍必须部署 Foundation 并满足 SDK conformance；独立 WebUI 不依赖公共门户在线可用。

provider 专属动态视图也必须有签名、required URN 和兼容版本；默认不允许任意插件注入 JavaScript。第三方 remote 与 ARS 内置 remote 同级签名不代表同信任级：第三方视图使用独立源的 sandboxed iframe、窄范围 `postMessage` schema 和无凭证网络策略，不取得 Portal/ARS 会话 token。视图包撤销后停止新加载，已加载页面在下一次权限/版本检查或刷新时失效；所有写操作仍由 API 重新鉴权。

1. **总览**：caller 切换、域健康、任务积压、配额、错误预算和最近审计。
2. **Skill**：目录、版本、文件 diff、依赖声明、可信 source、lock 闭包与冲突、制品扫描/撤销、发布与回滚。
3. **MCP**：server、workspace、transport、OAuth grant、签名能力快照与 AliasMap、唯一 capability head、overlay 原因与输入 revision、alias 冲突/迁移、工具和 prompt 测试、session 与 durable task 诊断。页面必须显示 head/snapshot/overlay digest 和 `degraded`，不能把 stale overlay 展示成实时授权结论。
4. **知识库**：数据集、数据源、文档版本、摄入任务、chunk、检索调试、索引版本与引用对照。
5. **本体库**：dataset、图与版本、SPARQL 控制台、SHACL 报告、推理任务和副本版本。
6. **记忆**：space、episode、记忆版本、时效与 provenance、检索、冲突、遗忘与导出。
7. **模型**：模型目录、endpoint、alias 路由、能力、配额、流式调试、用量与错误。
8. **Provider 与插件**：artifact、能力、配置 schema、健康、灰度、revision、回滚和契约测试报告。
9. **任务、访问与审计**：任务对账、用户与 caller client、角色、secret reference、事件和审计检索。

### 9.2 权限与审计体验

- caller switcher 只显示有权限的 caller；切换后所有请求重新计算 scope，前端隐藏按钮不是安全边界。
- Portal 菜单、微前端和动态 provider 视图按 Manifest URN 过滤，但 API 的 CallerScope/RLS 才是最终边界；Shell/API 版本不兼容时禁用视图并提示升级，不加载“尽力兼容”的旧包。
- secret 只写不读，编辑时显示引用和更新时间；测试连接只返回脱敏结果。
- 配置保存前展示 schema 校验与 diff；高风险工具、公开 endpoint、跨环境发布和插件变更可配置双人审批。
- OAuth 授权展示上游、resource、scope、subject 和过期状态，支持显式撤销，不用“已连接”掩盖 token 失效。
- 所有写操作显示 actor、caller、request ID、revision 和审计链接；`outcome_unknown` 使用专门状态和对账操作，不显示成普通失败。
- 检索调试默认脱敏，查看正文、记忆或 MCP payload 需要额外权限并写审计。

## 10. 技术栈与仓库结构

### 10.1 明确选型

| 层 | 选择 | 理由与约束 |
|---|---|---|
| 语言与依赖 | Python 3.12、uv、`pyproject.toml`、全量 lock | 与现有 cloud 的 FastAPI/SQLAlchemy 技术方向一致，也贴近 AI provider SDK；发布构建全离线可复现 |
| API 与 worker | FastAPI、Pydantic v2、Uvicorn、AnyIO、HTTPX | 适合 IO 并发、OpenAPI、SSE 与模块化依赖注入；API/worker 是同一 Python 包的不同进程入口，不共享本地任务事实 |
| MCP schema | 冻结官方 JSON Schema/schema.ts，生成 Pydantic v2 类型并做语义 diff | 不假定某个 Python SDK 已支持最新规范；原始 HTTP/JSON-RPC 向量才是正确性基线 |
| 数据访问 | PostgreSQL、SQLAlchemy 2 asyncio、asyncpg、显式 SQL migrations、RLS | 复合外键、lease、fencing 和执行计划可审查；migration 可用 Alembic 编排，但关键约束与迁移 SQL 必须显式审核 |
| L1 runtime | YAML SafeLoader、JSON Schema、Jinja2 SandboxedEnvironment、HTTPX | 仅受信模板；严格 schema、受限渲染和按域连接池，不作为多租户代码沙箱 |
| L2 runtime | `.apkg`、uv 离线环境、gRPC、Protocol Buffers、UDS 或 mTLS | 独立依赖/进程与 deadline、cancellation、stream 契约；同机 UDS、跨机 mTLS |
| 异步与缓存 | NATS JetStream、Redis | 分别承担投递与易失加速，正确性仍由第 7 节保证 |
| 向量与对象 | pgvector、S3 兼容存储 | 首版减少搜索基础设施；大对象与元数据分责 |
| 前端 | React、TypeScript、Vite、Ant Design | 与现有 cloud 前端经验一致，适合复杂管理表格、schema 表单和审计视图 |
| 可观测性 | OpenTelemetry、Prometheus、集中日志与 trace backend | 统一 span、metric 和脱敏日志，不限定具体商业后端 |
| 测试与静态门禁 | pytest、pytest-asyncio、ruff、ty、import-linter、契约/互操作测试 | 验证 Python 包依赖、类型、协议与多实例行为；覆盖率门槛在实施仓库冻结 |
| 部署 | 容器、Kubernetes、Helm；本地 Compose 仅开发 | 多实例、资源限制、网络策略、滚动升级和独立 worker 池可落地 |

FastAPI 的 async 只解决 IO 等待，不自动解决 GIL、同步 SDK 或 CPU 饱和。API 进程禁止执行大型文档解析、归档解压、大 RDF 推理和阻塞 provider SDK；这些进入有界独立 worker/L2 进程，Jena 等服务独立部署。可信 L1 只做小模板转换且有渲染上限。每进程限制 DB/HTTP 连接、队列和流数，使用多进程/多 Pod 扩容并监控 event-loop lag；不能用无界 `asyncio.to_thread` 把阻塞工作重新塞回 API。

### 10.2 MCP 类型生成与 drift 门禁

1. 在 `contracts/mcp/2026-07-28/` 固化官方 schema、来源 URL、release digest 和 Tasks extension schema；实现和测试不请求可变 `latest`。机器可读 JSON Schema 是 Pydantic 类型生成源，schema.ts 用于交叉核对核心类型、常量和注释语义。
2. 使用锁版生成器从冻结 JSON Schema 生成 Pydantic v2 类型，生成文件带来源 digest 且禁止手改。CI 在干净目录重新生成并检查零 diff，同时做 JSON Schema 语义 diff，防止升级生成器时悄悄改变 required、union、enum 或 additionalProperties。
3. 核心字段严格校验，协议允许的 `_meta` 与反向域名扩展保留原始 JSON；生成类型不能抹掉未知扩展，也不能把未知核心 resultType 当成功。MCP header/Base64、alias 和 Tasks 另有无类型生成依赖的 raw JSON/HTTP golden vectors。
4. Python MCP SDK 只作为传输/实现依赖锁定版本；官方 client/server 互操作与原始协议向量同时执行。SDK 与冻结规范冲突时以规范和 ADR 为准，不能靠 SDK introspection 修改协议事实。
5. 协议升级通过显式 ADR 新增冻结目录、兼容向量和迁移说明，经架构决策冻结后修改 supportedVersions；drift job 可提示官方 release 变化，但不得自动拉取并合入。

### 10.3 推荐独立仓库

```text
agent-resources-service/
  pyproject.toml
  uv.lock
  src/ars/
    api/
    worker/
    kernel/
      identity/
      policy/
      audit/
      tasks/
      events/
      secrets/
      observability/
    foundation/           # 通用 Foundation SDK 的 ARS adapter，不复制底座
    plugin_runtime/
      l1/
      l2/
      host/
      stdio_runner/
    domains/
      skill/
      mcp/
      knowledge/
      ontology/
      memory/
      model/
  contracts/
    openapi/
    events/
    plugin-spi/
    mcp/2026-07-28/
    foundation/foundation-manifest.json
  plugins/
    l1/                   # 审核并签名的 YAML/Jinja mapping
    l2/                   # .apkg 源码、lock、vendor 与构建规则
  web/                    # 可同时构建 Portal remote 与独立壳
  deploy/
    helm/
    compose/
  tests/
    contract/
    conformance/
    integration/
    security/
    multinode/
    load/
    e2e/
  scripts/
    generate_mcp_types.py
    build_apkg.py
  docs/
    adr/
    api/
    protocols/
    compatibility/openai/
```

每个 domain 内再分 `domain、application、ports、infrastructure、providers、facades`，依赖只能由外向内。`facades/mcp.py` 只能调用本域 application contract；MCP 传输组合层通过公开 contract 调用，不能 import 其他域 infrastructure。共享 `contracts` 不包含领域数据库 entity，Foundation SDK 作为强制、锁版外部依赖引入，`src/ars/foundation` 只做通用 adapter。

## 11. 部署拓扑与 omni-agent cloud 集成

### 11.1 生产拓扑

- 生产交付单元必须包含最小公共 Foundation 底座、Foundation SDK 运行依赖、ARS API/worker/plugin-host、数据服务及 WebUI，不包含 Agent 内核。ARS 可与端云 Agent 平台按公开协议独立组合，但组合方式不改变 Foundation 必需这一前提，也不打共享数据库或共享进程。
- 单区域多 AZ，FastAPI API、worker 和 L2 plugin-host 至少两个副本；stdio-runner 使用独立节点组和资源策略。L1 随 API/worker 发布受信模板，L2 使用独立节点池和离线 artifact/wheel 仓库。
- PostgreSQL 跨 AZ 高可用，S3 版本化，NATS JetStream 集群化，Redis 只作可重建组件。
- 默认 Jena 读副本按 dataset shard 分布；写 worker 以 dataset lease 单写，不靠多个 Fuseki 进程共享本地文件。
- 内部东西向 mTLS，同机 L2 可用权限受控 UDS；插件 NetworkPolicy 默认拒绝，L1/L2 出网都经受控代理。管理 API、调用 API 和内部 SPI 分 listener 与鉴权策略。
- Foundation PDP、Manifest registry 和 OTLP collector 是生产拓扑的必要组成，可独立扩缩容；它们不位于每次资源调用的同步关键路径。Portal remote 和动态视图经签名 artifact 仓库分发，独立 WebUI 使用同一构建产物。
- 跨区只保留备份和温备，首期不做双主写入；切换需重新确认 provider endpoint、密钥和任务对账。

### 11.2 cloud 的接入边界

1. ARS 是独立仓库、独立服务边界、独立部署和独立数据生命周期，不嵌入现有 `omni-cloud` 进程；生产部署仍必须包含 Foundation。现有 cloud 的 FastAPI 经验用于实现栈对齐，不意味着两个服务共享 application service 或数据库。
2. 先在 Foundation 注册 tenant 与 cloud 控制面 client，再在 ARS 建立 caller `omni-cloud` 的资源侧绑定；Foundation 签发 caller client 凭证，ARS 不自行签发。cloud 的所有资源默认属于该 caller。智能体 A 平台、B 平台各建不同 caller，不能因都使用 Foundation SSO 或同属一个 tenant 而共享配置。
3. cloud 通过公开 OpenAI-compatible、MCP、SPARQL 或领域 REST 调用，使用短期 token；需要按端用户、agent 或 session 隔离时，必须携带 cloud 受信 issuer 签名的 `CallerActorAssertion`，或使用包含这些已验证 claims 的 ARS 资源访问票据。请求级 `agent_id/session_id/end_user_id` 只能作为与 ActorContext 的一致性提示，不能作为授权依据；不传自定义可信 user header。OpenAI 客户端只使用已发布 profile，cloud 需要 rerank、async 或完整管理语义时调用原生 API。
4. cloud 可通过签名 webhook 或事件流接收 task 状态，消费端使用稳定 `consumer_name`、持久 `last_applied_seq` 和 inbox；乱序缺口经第 7.3 节 replay API 补齐，旧 seq 不得回退任务状态。webhook secret 按 caller 和订阅独立。
5. cloud 负责 agent loop、设备、沙箱和工具审批；ARS 负责资源解析和 provider 调用。Skill 脚本若需执行，仍进入 cloud/fc-sandbox，不在 ARS plugin-host 执行；cloud 只安装 verified lock 的完整闭包，按第 5.1 节离线校验、隔离 staging、原子切换和失败回滚，禁止运行期联网补依赖。
6. 不读取或写入 cloud 的 node registry，不依赖 cloud 本地 WS owner，也不把设备 `node_id` 当 caller。
7. cloud 与 ARS 的可用性隔离：ARS 故障时 cloud 对需要资源的任务显式失败或按既有策略处理，不回退到绕过授权的旧 registry。
8. ARS 通过 Foundation SDK 注册 Manifest、URN/Hook 和 microfrontend；Foundation 与 SDK 是 ARS 生产部署的强制依赖，但在线调用面不依赖 Portal 或管理注册成功。cloud 或其他 Agent 平台可按标准协议调用，不代表 ARS 可脱离 Foundation 运行。Context Envelope 按第 3.5 节在认证边界生成，PDP/PEP、OTLP 与中央审计投影按第 2.4 节异步解耦。
9. cloud 的 Agent loop、运行态 HITL、微客户端和 WS 隧道属于 SKU 2/3；需要管理态跨角色审批时才由 ARS 触发 Foundation 异步 OA，不能用 OA 审批替代端侧秒级 HITL。

## 12. 安全、审计与可观测性

### 12.1 重点威胁与控制

| 威胁 | 必要控制 |
|---|---|
| 跨 caller IDOR | 复合外键、CallerScope repository、RLS、跨 caller 测试矩阵、缓存和事件同构隔离 |
| 同 caller 子身份伪造 | `end_user`、`agent`、`session`、`delegation_chain` 只能来自已验证 `ActorContext`：ARS 委托 token、受信 issuer 的 `CallerActorAssertion` 或服务端会话；校验 issuer/audience/key/scope/expiry/session epoch 与 key/session 撤销；请求字段仅作 hint，不匹配即拒绝；无证据降为 `CALLER_ONLY`，不能提升子身份 |
| MCP 持久任务 owner 混淆 | `McpTaskAuthorizationBinding` 固化 tenant/caller/workspace/domain、actor source/issuer/subject、end_user issuer/subject、agent issuer/id、session issuer/id/epoch、有序 delegation chain、有效 scope、原始 ACL/policy 基线和 fixed provider revision；get/update/cancel/terminal read 同时比较稳定 owner 摘要与当前授权，并在认证后同步读取 identity primary 的 `TaskAuthorizationRevocationFence` 和精确 key/session/delegation 事实，不读 60 秒正缓存；仅 caller/workspace 相同或请求 hint 相同不放行，不提供隐式任务共享；`effective_read_deadline` 同时受 binding 与服务端 deadline fact 约束；拒绝与不存在 task 不可区分；task、input 和结果对象均绑定 binding digest |
| token confused deputy | 用户、caller、actor assertion、上游 token 分离；audience/resource 与 actor issuer/key/scope 校验；上游 grant 绑定配置和 subject |
| SSRF 与内网探测 | endpoint allowlist、逐跳 DNS/IP 校验、egress proxy、SPARQL 联邦限制、metadata 地址阻断 |
| MCP 工具投毒与路由混淆 | 描述和 annotations 不可信、版本 diff、header/body 强校验、签名 snapshot/AliasMap、稳定 mapping ID、单 capability head 与完整 overlay、admission 重检实时授权/grant/binding/trust、缓存和分页绑定完整组合视图、调用审批、服务端变更审计 |
| Skill 制品与依赖攻击 | 不可变 lock/digest、可信 source allowlist、签名/provenance 与全闭包扫描、撤销、无网隔离安装、原子回滚，默认不执行脚本 |
| L1 模板注入与 SSRF | 管理员审核/签名、YAML SafeLoader、严格 schema、最小 Jinja 环境、禁二次请求/任意 URL、渲染限额、宿主 egress 与按域连接池 |
| L2 插件供应链与逃逸 | `.apkg`/OCI digest、锁定 wheel、目标 ABI、SBOM/provenance、全离线重建，以及不可信实例的 `UntrustedPluginSandboxProfile v1` 强制控制 |
| 插件 artifact/签名信任根撤销失效 | `PluginTrustPolicy`/`PluginTrustAnchor`/`PluginArtifactRevocation` 持久事实源、artifact digest 与 key/root 级联、签名视图 revision、事件缺口 replay、本地缓存失效、宿主 readiness、租约吊销和在途/任务终止；离线超过 60 秒 fail-closed |
| 密钥注入、上游反射与重放 | `UNTRUSTED + PLUGIN` 的 brokered 路径强制 DPoP/mTLS sender constraint，proxy 持有不可导出私钥；DPoP proof 绑定 `htm`、完整目标 URI（含 query）、content-type、语义 header、body 摘要与 `ath`，上游从实际请求强制校验 `ars_req_digest`；上游在处理任何可能反射的请求前原子消费 `jti`，错误/5xx/重定向路径同样生效，并在 proof 接受窗口内拒绝重复 `jti`，resource server 还须覆盖 token 生命周期，即使 proof 携带有效 nonce；DPoP nonce 是服务端挑战/轮换值，不是一次性 `jti`，proxy 仅在经验证合同内做有界挑战；只验证 nonce、不能校验请求摘要或不能先消费 `jti` 的上游在准入拒绝，无该能力只能走 `HOST_ADAPTER + NARROW_SCHEMA`。无幂等合同的副作用 endpoint 拒绝；租约固定最多 N 个不同步骤并原子绑定步骤 nonce，同一步骤的合法重试复用步骤 nonce、请求摘要和稳定幂等键但生成新 proof/`jti`；步骤 nonce 以信封加密持久化，owner 转移以单调 fencing CAS 线性化，区分 proxy 重启、plugin 崩溃和双崩溃；失败响应按允许列表重建，不依赖上游不反射。覆盖 token/proof 原样、编码、分片、错误体、`Location` 反射、篡改 body/query/header 后带原 proof 重放、第一次失败后反射再重放、有效 nonce 下重复 `jti`、proxy 外重放、过期、撤销和跨 operation 复用；不把 egress 注入、allowlist、脱敏或 Zero-Env 当作不可读性、不可反射或不可重放证明 |
| 知识与记忆外泄 | 检索前 ACL、返回前复核、完整有效授权上下文缓存键、日志不记正文、forget tombstone |
| 模型数据越界 | caller route、区域策略、禁止未授权 failover、上游 request ID 与用量审计 |
| Foundation 失效或陈旧策略 | 签名 policy revision、最大陈旧时间、安全敏感写 fail-closed、本地 PEP、持久领域审计与 OTLP 有界异步丢弃；MCP Task 不使用 60 秒撤销缓存，identity primary fence 或可验证 policy 快照不可得时 fail-closed |
| 微前端供应链与 shell 越权 | remote digest/签名、URN 权限、Shell/API 版本约束、CSP/SRI、第三方独立源 sandbox iframe、API 重新鉴权 |
| 密钥泄露 | KMS/Vault、写一次 UI、日志脱敏、短期授权、轮换和撤销演练 |

### 12.2 审计

审计记录 actor、user、caller client、agent/session、tenant、caller、domain、action、resource、provider/plugin revision、Manifest/policy revision、request ID、结果和时间；配置变更含脱敏前后 diff。`CallerActorSigningKey` 注册、轮换、retire/revoke，`CallerActorAssertion` 的 issuer/audience/key id/fingerprint/scope digest/`jti`、验证结论、请求 hint 是否匹配，以及 server-derived session epoch 变化必须审计；只记录摘要和验证证据，不记录 assertion 原文。secret reference 解析、credential lease 签发/兑换/拒绝/撤销、信任降级和上游轮换必须审计，只记录 `lease_ref` 摘要、credential ID、目标 origin 与决策，不记录 token、插件正文或完整上游响应。插件信任策略发布、anchor staged/active/retiring/revoked、artifact/key/root 撤销、审批证据、`trust_view_revision` 变化、宿主 quarantine 与在途终止也必须审计。`McpCapabilityViewSigningKey` 的发布、retire/revoke、`key_revision` 变化、事件重放缺口、缓存/cursor fence 和受影响 task/stream/subscription 的终止或对账使用同一审计等级。MCP task 的创建、deadline fact 签发/延长/缩短/冲突对账、合法 owner refresh、get/update/cancel/terminal read 及拒绝也必须审计，记录 binding schema/revision/digest、`actor_context_digest`、`actor_verification_evidence_digest`、actor source/issuer/subject、本次 fence 的 `fence_epoch` 与精确 key/issuer/session/delegation revision/state、原始与当前 ACL/policy revision、provider revision、`upstream_last_updated_at`/`upstream_observation_digest`、`deadline_revision`、`effective_read_deadline`、decision 和内部拒绝原因，但绝不记录 bearer、refresh token、cookie、DPoP proof 或原始 delegation credential；外部响应不得带内部拒绝原因。审计追加写，普通管理员不可修改，导出也写审计。高正文敏感度数据以 digest 和安全引用表示。Foundation 中央视图是异步投影，权限与对账始终回源领域事实。

### 12.3 指标、日志与 trace

- 指标按 domain、provider type、operation、protocol version、result 分类；原始 caller ID 和 resource ID 不作为 Prometheus 高基数 label。
- 关键指标：请求与流并发、Python event-loop lag、provider latency、429、断路器、queue age、task lease 丢失、task owner/context 拒绝（按内部原因计数但不进入外部响应）、outbox lag、consumer gap/replay 与最老暂停年龄、重复/乱序计数、inbox 重试、cache hit、snapshot lag、索引 lag、McpTask 到期与轮询、Skill lock/撤销失败、token usage。
- ActorContext 指标至少包括各 issuer/key 的 assertion 验证成功/失败、issuer/audience/scope/expiry 不匹配、hint mismatch、`CALLER_ONLY` 访问子身份任务被拒、session epoch 不符、actor key/session 撤销命中、fence 超时/不一致和本地缓存抑制；primary 已提交 actor key/session/delegation 撤销后，任何实例仍成功创建或读取任务必须为零，任何依赖 60 秒缓存年龄的 allow 也必须为零。Deadline 指标至少包括上游 TTL 为 `null`、缩短、延长、被 `binding.not_after` 或 `task_ttl_policy_max` 截断、deadline revision 冲突、同 `lastUpdatedAt` 的 observation 冲突/对账、`effective_read_deadline` 前后拒绝，以及清理/删除后仍成功读取计数（必须为零）。
- 新增 L1 渲染时间/超限/模板 revision、每池连接与 DNS/egress 拒绝，L2 离线构建/冷启动/UDS 或 mTLS RPC 延迟/drain 年龄，以及 Foundation policy staleness、PEP fail-closed、Manifest 注册延迟、OTLP queue/dropped 与审计投影 lag。
- 插件信任指标至少包括各 scope 的 `trust_view_revision`、快照年龄、最老未收敛宿主、事件 gap/replay 延迟、artifact/key/root 撤销命中、quarantine 数、已在本地观察到撤销 revision 后仍成功新建租约/调用的计数（必须为零）、task/stream 取消与对账数；视图超过 60 秒或撤销命中仍接新流量必须告警并按安全缺陷处理。
- MCP 视图签名 key 指标至少包括 `key_revision/state`、事件 gap/replay 延迟、最老未收敛实例、head 验签缓存失效延迟、撤销后 discover/list 缓存命中、旧 cursor 接受、新上游操作和成功新调用计数（均必须为零）、受影响 task 取消/`outcome_unknown` 与 stream/subscription 关闭延迟；`REVOKED` head 仍可服务新流量或旧缓存命中必须告警并按安全缺陷处理。
- W3C `traceparent` 从入口传到 worker 与插件，异步事件携带 trace context；外部 provider 不支持时记录 provider request ID。
- 默认日志不记录 prompt、文档、记忆、RDF payload、MCP 参数、Authorization、cookie、token、`CallerActorAssertion`、secret、credential lease 或可还原这些值的编码片段。egress proxy 只记录 `lease_ref` 摘要、credential ID、目标 origin、准入决策、状态、长度和 digest，不记录插件提供的完整 header/body。
- 对 `UNTRUSTED` + 原始/可逆响应，credentialed 请求/响应正文、完整 header、错误体和重定向 `Location` 均禁止进入日志、trace、OTLP 或授权 payload sampling；上游反射属于敏感数据，不能靠字段截断或“精确 token 不应出现”假设处理。诊断采样只允许来自受信 adapter 的窄 schema 结果，并另加密、限权、设 TTL。
- SLO 采用多窗口错误预算告警；对账任务、队列最老年龄和跨副本版本 lag 也要告警，而不只是 HTTP 5xx。

## 13. SLO 与容量验证

### 13.1 初始服务目标

| 项目 | 初始目标 | 口径 |
|---|---|---|
| 月度可用性 | 核心网关 99.9% | caller 合法请求因 ARS 内部原因失败；外部 provider 故障单列，同时报告端到端可用性 |
| 控制面写延迟 | p99 小于 500 ms | 不含异步 provider 完成时间 |
| 本地元数据读延迟 | p99 小于 200 ms | 正常缓存与数据库基线内 |
| 网关附加延迟 | p99 小于 50 ms | 与同步上游直连对比，不含 SSE 首 token 后的业务时长 |
| 任务调度延迟 | p99 小于 2 s | queued 到 worker acquire，队列未因 caller 配额主动等待 |
| 多实例正确性 | 跨 caller 泄露为零，任务丢失为零 | 故障注入测试必须通过；重复投递不算正确性失败，副作用按幂等语义判断 |
| Foundation 交付前置 | 生产交付必须包含 Foundation 与兼容 SDK | contract version、artifact digest 和 SDK conformance 全部通过；contract fixtures 只用于开发/测试，不能作为生产 profile 或交付证据 |
| Foundation 故障语义 | 普通调用无同步 PDP/OTLP 单点 | 未过期策略下继续；过期或安全敏感写按 action fail-closed；OTLP 队列有界，中央投影显示延迟 |
| 插件升级正确性 | 在途调用不换 revision，长流不虚假迁移 | 同 revision 蓝绿、双 revision 发布、drain、回滚与安全撤销测试全部通过 |

### 13.2 首轮容量基线

在 3 个 4C8G API、4 个 4C8G worker、独立高可用数据服务的参考环境，执行以下**验收负载而非容量承诺**：

- 1000 RPS 混合负载持续 60 分钟，其中 70% 本地元数据/能力读、20% 模拟 provider 查询、10% 控制面写。
- 集群 5000 个并发 SSE 或订阅连接，上游以可控速率输出，验证慢消费者、断连和内存上界。
- 100 个 caller 同时运行，前 5 个高负载 caller 不得让其他 caller 的 p99 超过目标两倍。
- 异步提交 10000 个文档摄入任务和 1000 个本体版本任务，worker 重启、消息重投与限流下无丢失、无无限增长。
- 模型上游使用固定延迟与 token 速率的可重复 stub，另用真实小流量 provider 验证协议，避免把外部波动算成网关容量。
- 单独测量 L1 发布/渲染分布、L2 热缓存与冷缓存离线构建、进程启动、同机 UDS 与跨机 mTLS 附加延迟、蓝绿 drain；报告硬件、包大小、wheel 数量和并发。参考中的比例、200ms、0.2ms 等数值只有经此测试才能成为某部署的容量目标。

压测必须记录实例规格、PostgreSQL 执行计划、连接池、队列、网络、provider quota、Python GC/event-loop lag 与 L2 进程资源。通过后逐步提高 25% 找到拐点；未通过时先解决根因，不通过增加实例掩盖单点锁或慢查询。

### 13.3 数据质量验收

- 外部知识 provider：相同文档、索引和查询配置下，ARS 与直连 Top-k 的文档集合一致率至少 99%，允许有解释的浮点 score 顺序差异。
- 默认知识 provider：在业务标注集冻结 recall@k、nDCG、过滤正确性和引用定位基线；不凭空设置跨行业通用“召回准确率”。
- 本体：运行适用的 W3C SPARQL/SHACL 测试集，任何不支持项在 capabilities 明示；版本与推理结果可重复。
- 记忆：测试时间冲突、遗忘、provenance、同 user 跨 caller、抽取重试和敏感数据删除，不能只测向量相似度。
- 模型：按操作与事件类型做 golden stream 对比，usage 缺失和上游断流必须正确表达；每个 OpenAI-compatible profile 的字段/错误/事件矩阵和锁版 SDK 测试全通过，不支持参数不得静默忽略，rerank 不出现在伪标准端点。
- Skill：同一 verified lock 在重复 resolve、bundle 和不同沙箱安装后的 root/dependency digest 闭包完全一致；撤销、回滚和失败 staging 不得改变制品字节或混入未锁定内容。

## 14. 测试矩阵与验收门禁

| 测试层 | 必测内容 | 通过条件 |
|---|---|---|
| 单元与属性测试 | 状态机、cursor、幂等、路由、版本冲突、时间与时效 | 边界和随机序列无非法状态；核心分支覆盖门槛在 CI 冻结 |
| API 契约 | FastAPI/OpenAPI、Problem Details、SSE、任务与事件 schema | 不兼容变更不能合入；生成客户端无 drift |
| OpenAI-compatible | 每个 profile 的端点、字段、错误、SDK、JSON/SSE golden stream、不支持参数、可选幂等键与 SDK 重试、usage、工具/视觉/structured output 能力项 | 矩阵声明项全部通过；未声明项明确失败；无 key 时不做 body hash 去重且不盲重试；Responses 不由 Chat 改名，rerank 无伪标准端点 |
| MCP 核心与 HTTP | discover、逐请求版本、缺头/malformed/header-body mismatch、Unicode 与 sentinel Base64、resource URI、`x-mcp-header`、alias 后正文/header、resultType、MRTR、list/read/discover 缓存字段、JSON/SSE、取消、订阅、分页、OAuth；另测旧版 initialize | 官方向量及独立官方 client/server 互操作通过；非法头为 HTTP 400/-32020，alias 路由与双向映射一致，private 不跨授权上下文，现代实现不依赖 session 或 Last-Event-ID |
| MCP 能力视图分层与多实例 | 两个 API 实例交错读写；snapshot/AliasMap 签名篡改与 signing key 轮换/撤销；同源能力跨 snapshot/绑定 revision 的 mapping ID、upstream locator 变更的显式 migration；解绑、禁用、grant/权限撤销、trust 撤销/过期；持续 upstream unavailable 后刷新 snapshot 并新增 mapping；发现刷新期间 binding/provider revision 改变；旧健康观测晚于新 trust/health revision 到达；overlay 变化后的缓存命中、第一页与后续页跨实例读取；head 并发发布与 CAS 冲突；存量 McpTask/stream/subscription 与 15 秒 checkpoint | 签名、digest、AliasMap 源侧与暴露侧唯一约束和 overlay 行数任一不符即拒绝发布；key 撤销后旧签名 head 不得接新调用；`source_set_digest` 失配必须重建候选；每 workspace 仅一个 head，snapshot、完整 overlay 与 head 全有或全无；旧 basis 不得用更高 overlay revision 覆盖新状态；旧 snapshot digest 与旧 mapping 行不变；新 mapping 在 unavailable 来源上不得被默认为 available；解除/禁用/撤销或权限变化后两个实例的新 discover/list/call 都不走旧路由，缓存/分页返回 `capability_view_changed` 而不是混页；存量 task revision 不变，新上游操作按当前控制拒绝并对账/取消，stream/subscription 在 15 秒 checkpoint 内终止，terminal 仅在原始 task binding 与当前授权同时通过时可读；A caller cursor、签名和缓存不能被 B 使用 |
| MCP AliasMap 跨 binding 冲突与双向路由 | 两个 binding 均暴露原始 tool `search`，分别配置 public alias `a_search`、`b_search`，发布 snapshot/完整 overlay/head；从两个 API 实例分别发起 `tools/call` 并检查上游 binding/revision 与响应；再构造两个 binding 使用相同 public alias，以及同一 binding 同一 capability kind 重复 original locator 的候选；对失败前后的旧 head、snapshot、AliasMap、overlay 做字节与 digest 回归 | 两个同名 `search` 的不同 public alias 可原子发布并生成不同 `mapping_id`；正向请求分别路由到对应 binding 的原始 `search`，反向响应按本次 `mapping_id` 分别恢复为 `a_search`/`b_search`，不串 binding；相同 public alias 或同 binding 同 kind 重复 original locator 必须拒绝发布；失败保留旧 head，旧 snapshot/AliasMap/overlay 字节和 digest 不变，不能出现部分发布 |
| MCP 视图签名 key 撤销闭环 | 两个 API 实例与持久 consumer；`REVOKED` 事件先到、事件延迟但 primary 已提交、重复、乱序和 gap replay；撤销前预置 discover/list 缓存、第一页及后续页 cursor、head 验签缓存、一个非终态 `McpTask`、一个长流和一个 subscription；撤销后探测两实例的新 discover/list/call、缓存和 cursor；再以 `ACTIVE` 新 key 发布新 snapshot/完整 overlay/head；分别在原 owner、同 caller 不同 end-user/agent/session/delegation、跨 caller/workspace、当前授权已撤销四种上下文读取 terminal；对旧 snapshot/mapping/overlay 做字节回归 | key revision/state 与 `control_facts_digest` 必须变化；无论本地事件是否已到，primary 已提交 `REVOKED` 后两实例的新调用、缓存命中、旧 cursor 续页和新上游操作均为零，旧 cursor 返回 `capability_view_changed`；事件到达后 head 验签缓存原子失效且 `capability-view/head` 返回 `usable=false`；长流/订阅发送明确终止错误并关闭，非终态 task 有既有取消证据时为 `cancelled`，否则为 `outcome_unknown`，无 revision 切换/重放；terminal 只读且仅在原始 task binding 与当前授权同时通过时可读；新 key 之前不能恢复，新 key 签名的新 snapshot/overlay/head 原子发布后才恢复；旧 revision 字节不变；gap 期间 fail-closed 且重放后不回退 `REVOKED` |
| MCP schema drift | 冻结官方 JSON Schema/schema.ts digest、Pydantic 类型重生成、语义 diff、raw JSON/HTTP 向量、SDK 互操作 | 生成零漂移；required/union/enum/additionalProperties 不被生成器暗改；SDK 升级不自动改变协议基线 |
| 领域 MCP facade | Skill/知识/本体/记忆的 Tools/Resources/Prompts 适用项、ACL、结构化结果、原生 locator、写 Tool 权限与幂等 | 与原生 application contract 结果和权限一致；管理语义未有损迁移，三域仍使用独立 SPI/表/service |
| MCP Tasks | 客户端未声明、上游主动 task、两 API 实例断连轮询、worker/plugin 重启、get/update/cancel、部分与重复 update、取消/完成竞态、TTL、跨 caller taskId、上游撤销、终态迟到事件；创建和四入口带合法/缺失/伪造 ActorContext；identity primary fence 超时/不一致、事件延迟/重复/丢失、本地已预置正向 key/session/fence 缓存 | CreateTaskResult 返回前已持久且可 get；状态/结果/错误符合 Tasks 规范；任意实例恢复，无非法终态迁移、盲重试或跨 caller/授权上下文访问；`CALLER_ONLY` 不能访问绑定子身份的任务；fence 不可达时已有/不存在 task 均统一返回 `task_authorization_unavailable` 且不查询 task，fence 已提交撤销时不得因本地事件或缓存未过期而成功 |
| MCP Tasks 二次发送 fence 竞态 | 首次 fence 成功且 binding/call 已本地提交后，在发送上游前暂停；在 identity primary 提交撤销并让对应事件永不投递；恢复发送路径。另分别注入第二次 fence 超时和返回不一致快照 | 撤销分支的第二次 fence 必须看到更高 `fence_epoch` 与撤销事实；三个分支均零上游 `tools/call`、无 public task，已提交且未使用的 binding/call 只留下失败审计及拒绝原因，且不能用于 get/update/cancel/terminal read；第二次 fence 超时或不一致时必须 fail-closed，不得使用旧 fence 或因事件缺失继续发送 |
| ActorContext 不可伪造与任务子身份隔离 | 同一 caller/client 下准备两个互不重叠的 actor issuer/key：凭证 B 或 U2 的 assertion 在 body/query/header 自报 `U1/A1/S1`；未携带 U1 assertion、仅 caller token、assertion 缺字段、签名篡改、未知 `kid`、`jku/x5u` 注入、issuer/audience/workspace/caller 错配、scope 越界、`exp/nbf` 过期、`SERVER_MANAGED` session 记录或 epoch 不符、`CALLER_ASSERTED` 缺 session/epoch、delegation 任一跳 issuer/audience/key/scope/expiry 断裂、请求 hint 与 assertion 不一致；非 `caller_admin` 注册 key 或扩大 allowed scope；构造实例 A 已收到 key/session 撤销事件、实例 B 未收到且预置正向 key/session/fence 缓存，primary 已提交但事件在 B 永不投递；撤销后 0 秒、30 秒、59 秒、60 秒分别由 A/B 调用 get/update/cancel/terminal read，再请求同一 owner 但已撤销的 assertion/session；另以两个不同 `verified_at` 验证同一 assertion；合法 issuer/subject/scope 下的 assertion key rotation 与同 grant delegation key rotation；对 DB/审计/日志/trace 做 assertion/bearer 扫描 | 伪造、缺失证据或仅 hint 冒充在 task 读取/授权/上游调用前拒绝且零 state/input/outbox/上游副作用；任务接口与不存在 task 同错误，认证边界无效只返回统一 401 且不查询 task；`CALLER_ONLY` 不能提升为子身份；primary 撤销提交后四个时间点、两个实例的四入口与 terminal read 成功读写均为零，不命中旧缓存、不查询 task、不写 input/outbox、不产生上游操作，拒绝与不存在 task 不可区分；fence 不可达时统一 503 且无 task 查询；两个实例以不同验证时间得到相同 `actor_context_digest`、可不同 `actor_verification_evidence_digest`；合法 key rotation 保持 owner 可读成功；越权注册/扩权拒绝；审计记录 issuer/key/scope/jti 摘要、hint match 和拒绝原因但不含 assertion 原文，外部响应无 owner/hint/issuer 差异 |
| ActorContext canonical digest 冻结 | 同一 assertion 在实例 A/B 用不同 `verified_at`、`observed_at`、assertion `jti` 验证；同一 actor 使用新 access token `jti` 但稳定主体/scope 不变；同一 ActorContext 字段按不同对象 key 顺序、delegation chain 换序和字段缺失/显式 `null` 构造；同 issuer/subject/session/scope 下轮换 assertion key；检查 `actor_context_digest`、`actor_verification_evidence_digest`、`credential_generation_digest`、`owner_identity_digest` 的 golden 值和审计记录 | 稳定字段相同且时点证据不同时 `actor_context_digest` 完全相同、`actor_verification_evidence_digest` 可不同；新 access token jti 只改变 credential generation/authz hash 与证据，不改变 actor digest/owner；字段缺失与 `null` 得到不同规范化输入，对象 key 顺序不影响 JCS，delegation chain 顺序有语义、换序必须导致不同 digest 并按链条验证拒绝；验证时间/jti 不进入 owner 或稳定 digest；合法 key rotation 保持 owner，但验证证据和 key 证据可变化 |
| MCP 持久任务授权绑定 | 同一 caller/workspace 下，用两个独立凭证/assertion 伪造不同 subject、end-user、agent、session、有序 delegation chain、有效 scope 或 provider revision；同 owner 用新 `jti` 刷新 access token、同 issuer/subject 轮换 assertion key 或同 grant 轮换 delegation key；ACL/policy revision 前进且仍 allow；ACL deny、actor key/session/delegation 撤销、grant/session 过期、token exchange、仅 caller 相同、仅 hint 相同、binding `not_after` 或 `effective_read_deadline` 到期、TTL 到期/清理；两个 API 实例对同一 canonical actor context/binding 在不同验证时间计算 JCS digest 并与 worker 交错；预置本地正缓存后提交 primary 撤销且不投递事件；扫描 DB/审计/日志/对象 key 无 bearer/assertion | 只有原始 schema/revision/digest、稳定 owner 摘要、本次 primary fence 的当前 actor 事实、未过期和当前授权全部通过时才可读写；同 caller 不同授权上下文、请求 hint 冒充、上下文交换、过期、撤销、provider revision 不符或仅 caller 相同均与不存在 task 不可区分，拒绝时零 state/input/outbox/上游副作用；primary 撤销提交后任何本地缓存、事件缺失或 60 秒内年龄都不能放行；合法 token/key rotation 与仍 allow 的 ACL/policy 前进成功并审计，原 binding、actor 基线、原始 revision 和 deadline fact 不变；两个实例得到相同 `actor_context_digest`、`binding_digest` 与授权结论，`actor_verification_evidence_digest` 可因验证时间不同，旧授权缓存/结果对象/缓存键不能跨上下文命中 |
| MCP task deadline 二次绑定 | 上游 TTL 小于、等于、大于 `binding.not_after`；TTL 为 `null`、非 null 变 `null`；上游先返回短 TTL 后再延长、先长后缩短；延长超过 `binding.not_after` 或 `task_ttl_policy_max`；`task_ttl_policy_max` 收紧/放宽；session/delegation 先过期、binding 先过期、task 先过期；task 行已清理/删除；调用方在创建、update 或 cancel 请求中伪造 `ttlMs/deadline`；两 API 实例与 worker 并发写 deadline、迟到旧 TTL/旧 `upstream_last_updated_at`、deadline revision CAS 冲突；构造同一 task 的两个响应 `lastUpdatedAt` 完全相同但 TTL 更长/更短或 status/result 不同，分别在新响应前后到达，并包含完全相同 observation 的重复响应；binding/key/session 撤销与 TTL 延长交错；对旧 deadline fact 做字节与 revision 回归 | `binding.not_after` 只由创建前已知上下文计算且永不因 TTL/清理改写；`task_expires_at` 只由服务端 deadline fact 签发，`effective_read_deadline=min(binding.not_after,task_expires_at)`，TTL `null` 时为 binding 上限；上游延长只能在 binding 与 policy 上限内新增 revision，超过即为 binding 上限，缩短立即收紧；非 null 变 `null` 不得清除/延长既有 deadline，旧 TTL 不得覆盖更新事实；严格更早 `lastUpdatedAt` 被拒，严格更新且合法 bounding 的观测可缩短/延长，同 `lastUpdatedAt` 只有相同 `upstream_observation_digest` 按重复忽略，任何不同 TTL/status/result 均不生成 deadline fact、不改变 `effective_read_deadline`/任务状态并持久化对账，不能默认较新；policy 放宽不能延长既有 deadline；四种入口在 deadline 前后一致 fail-closed，清理后按不存在 task；调用方 TTL/deadline 不生效，撤销压过更晚 TTL；旧 fact/binding 不变，两个实例/worker 结论一致 |
| SPI 契约 | 六域默认与每个外部 provider、L1/L2 能力声明、超时、取消、背压、错误脱敏 | 同一声明在两层语义一致；所有声明能力通过，未声明能力显式拒绝 |
| L1 安全与热加载 | 恶意 YAML constructor、SSTI、属性遍历、任意 URL/二次请求、secret 复制、渲染/响应超限、多实例预发布、部分未加载、在途旧 revision | 未签名模板不加载；无文件/网络/Python 执行；secret 不外泄；失败不影响旧 revision，不共享无界连接池 |
| L2 离线包与隔离 | `.apkg` digest/签名/SBOM、缺 wheel/错 ABI、断网构建、依赖混淆、Zero-Env、secret 日志扫描、子进程/临时目录清理、UDS 权限与 mTLS | 无公网 fallback，错误包 fail-closed；环境可复现、权限最小、撤销生效；不以进程退出代替外部资源清理 |
| L2/stdio 对抗性 OS 隔离 | 恶意 L2 插件与托管 stdio 两个执行面重复同一攻击矩阵：A/B caller 及同 caller 两实例之间 `ptrace`、`process_vm_readv/writev`、kill/signal（含 namespace 内同 PID）；读取宿主 `/proc`（含 `/proc/1/root`、宿主 PID/mountinfo 路径）；访问另一实例 tmp、UDS 与抽象 socket；mount、`/proc/*/root`、symlink/硬链接逃逸；capability 提升、setuid/setgid/file capability；直连宿主、其他实例、公网或代理管理端的未授权出网；用其他实例、陈旧注册或 namespace PID 碰撞冒充 `SO_PEERCRED` 的 PID/UID/GID；重启后复用 PID/UID/GID 的旧 boot epoch 连接、发送权及未经 owner 转移的租约；缺少双签、跨 caller/trust domain、scope 或 artifact digest 不匹配，或覆盖 stdio/UNTRUSTED 的共享 runtime 许可，以及实际复用 UID/GID/tmp/UDS/transport group | 除允许的受控 egress IPC 外，所有实际跨实例或宿主访问尝试均由内核 UID/GID、user/PID/mount/network namespace、seccomp 或文件权限拒绝（典型为 `EPERM/ESRCH/EACCES/ENOENT/ENETUNREACH`，不得以业务错误掩盖）；未授权或越界的共享 runtime 配置在 exec 前 fail-closed，合法 `SharedRuntimePolicy` 仅适用于同 caller、同 trust domain 的 `REVIEWED_TRUSTED`，不得放宽 UNTRUSTED/stdio 边界；`SO_PEERCRED` 必须返回内核真实对端凭据，客户端不能以注册记录或 namespace PID 伪造，与 `(caller_id, plugin_instance_id, boot_epoch, host_pid, instance_uid, transport_gid)` 任一不符即拒绝；控制性杀死一个实例后，另一 caller、同 caller 的另一实例、旧 revision 实例及 API/worker event loop 均保持可用，无错误路由、串流、租约或数据串扰；同一 lease 只有经过 fencing owner 转移后才可由新实例继续，旧 boot epoch 永不复用发送权 |
| 插件信任撤销闭环 | artifact 撤销与 signing key/root 泄露分别演练；threshold/共签、正常轮换、已加载 L1、两个 L2 宿主、受管 stdio、两个 API 实例的事件延迟/乱序/gap、离线超过 60 秒重连、存量 McpTask/订阅、灾备恢复；断言 artifact digest 与旧 revision 不被改写 | 观察到撤销 revision 后新加载、新调用、新租约全拒绝；L1/L2/stdio 每层独立 fail-closed；在途流关闭，非终态 task 取消或 `outcome_unknown`，不切 revision、不重放；离线过期不接流量；重放信任日志后无历史 `verified` 复活 |
| Credential sender constraint 与逐步租约 | 不安全组合在 `validateConfig`、artifact 发布、revision 加载和路由更新均拒绝；上游 stub 覆盖授权服务器与资源服务器逐角色 nonce 合同：两角色各自 `NONE/OPTIONAL/REQUIRED`、混合组合、DPoP 缺字段/非 DPoP 出现字段、required 但不支持、只有 nonce 不校验 `jti`、挑战缺/重复/畸形 `DPoP-Nonce`、成功响应轮换 nonce 后未用于下一次 proof、nonce downgrade（下发后省略或错配 nonce 仍被接受）、某角色 `NONE` 时意外 challenge 或 nonce header、nonce 轮换/过期、连续挑战上限，以及 `resource_server` nonce 但 `max_attempts` 不足；同时覆盖无 DPoP/mTLS、缺 `cnf`、bearer fallback、错误 `htm/htu/ath`、同一有效 nonce 下重复 `jti`、同一 nonce 下重放旧 proof、同一 nonce 搭配新 proof/新 `jti`、mTLS 证书不匹配。对每个 DPoP 物理请求分别篡改 method、scheme/host/port、path、query 值或顺序、content-type、content-encoding/content-length、语义 header（含 `Idempotency-Key`）、body 的一个字段，保留原 proof 与 `ars_req_digest` 重放，必须全部被上游拒绝；只改 `htu` 或只改 `ath` 同样拒绝。对 token、proof 和证书元数据做原样、Base64/URL 编码、跨分片、header/body/错误体/`Location` 反射；构造第一次请求返回 4xx/5xx 并在 header/body 反射 token+proof、但未在响应前消费 `jti` 的非合规 stub，断言该 revision 在准入失败；再构造合规 stub（先消费 `jti` 再反射），把反射值带出 sandbox 后在 proxy 外以无私钥客户端原样重放、修改 body/query/header 重放，均必须失败；token endpoint 重复同一组用例，并单独替换 client authentication `Authorization`/`client_id` 断言拒绝。对插件可见的成功/失败响应注入 `DPoP`、`DPoP-Nonce`、`WWW-Authenticate`、`Authorization`、`Set-Cookie`、`Location` 及 Base64/分片反射，断言失败响应只含允许字段、成功响应只含允许 header。插件伪造 Authorization/cookie/proof/`Idempotency-Key`/上游 request ID 与步骤元数据；同一 operation 重复精确 body、同 `step_nonce` 不同 body、换一个合法 step ID 发送相同规范请求、新 `step_nonce`、未知步骤、跳步、超过 N 个不同步骤；跨实例、跨 operation、跨 origin、过期前后、撤销、信任视图陈旧、token/key/cert 轮换；token endpoint 与 resource server 的 nonce 挑战、挑战后稳定幂等重试、同一 nonce 下并发请求；同一步骤 N 个并发请求、CAS 前拒绝、claim 后发送前本地失败、先 CAS 后崩溃、`IN_FLIGHT` 崩溃、收到响应后提交前崩溃、旧 owner 迟到响应、旧 owner 已写请求在新 owner 恢复后到达上游；分别模拟仅 proxy 重启、plugin 崩溃导致 boot epoch 变化、worker 与 proxy 同时崩溃，验证 broker 能从加密持久化恢复同一 `step_nonce`、owner 转移 CAS 与 fencing、`CLAIMED_NOT_SENT` 接管、`IN_FLIGHT` 恢复/`OUTCOME_UNKNOWN` 分支；请求字节丢失、不可重建或与摘要不一致；上游对同一幂等键并发在途请求；有无稳定幂等键的重试、幂等保留期不足、预发送失败、可能已发送后的断连；只读步骤重试；受信 adapter 窄响应、opaque passthrough 与上游自由文本直传；env/argv/mount/tmp/crash dump/log/trace 扫描 | `UNTRUSTED + PLUGIN + RAW_OR_REVERSIBLE` 仅 bearer 或无 DPoP/mTLS 时在发布前失败，无验证 contract、只验证 nonce、不能拒绝 nonce downgrade、不能校验 `ars_req_digest`、不能在错误/5xx/重定向/反射响应前消费 `jti` 或依赖上游不反射/响应清洗的上游不放行；nonce 配置非法或 resource nonce 但 attempt 预算不足时在四个准入门禁都失败；副作用缺幂等合同、并发同键语义不明或步骤计划非法时同样失败。每个物理 proof 使用新 `jti` 并绑定完整请求：同一有效 nonce 搭配新 proof/新 `jti` 成功，同一 `jti` 的精确重放和只换 nonce 的重放均被上游拒绝；保留原 proof 但篡改 method/URI/query/content-type/header（含 `Idempotency-Key`）/body 的重放也必须被拒；第一次失败后反射的 proof 无论原样还是篡改后重放都失败，token endpoint 同理。反射 token 单独重放、token+proof 在 proxy 外重放、mTLS token 无客户端私钥重放均被拒；失败响应不得含任何上游反射的 token/proof/nonce/证书元数据，成功响应只含允许 header。token endpoint 挑战不消耗/创建步骤；resource server 挑战把 `IN_FLIGHT(n)` 置为 `FAILED_SAFE(n)` 后使用同一 lease/step/`step_nonce`/`request_digest`/幂等键 claim `n+1`，只更新 proof、`jti` 与 DPoP nonce，401 计入 attempt，不得创建新步骤且上游只产生一次副作用；超过挑战边界或以该角色 `NONE` 合同收到 challenge/nonce header 时返回 `DPOP_NONCE_CHALLENGE_FAILED`，不得复用 `SENDER_CONSTRAINT_VERIFICATION_FAILED`。并发同一步骤只有一个 CAS 赢家写上游，其余 409 且零上游写入；claim 后发送前崩溃可接管，其余崩溃按 `CLAIMED_NOT_SENT`、`IN_FLIGHT`、响应后提交前和旧 owner 迟到响应分别执行接管/幂等恢复/`OUTCOME_UNKNOWN`，旧 owner 不能覆盖新 fencing 状态；owner 转移保留同一 lease/step/`step_nonce` 与摘要，不延长租约、不重置步骤、不产生第二个副作用，`IN_FLIGHT` 仅在只读或已验证幂等合同且保留期覆盖恢复、有余量时进入 `CLAIMED_NOT_SENT(n+1)`，否则 `OUTCOME_UNKNOWN`；请求字节不可恢复时 `CLAIMED_NOT_SENT` 安全放弃、`IN_FLIGHT` 进入 `OUTCOME_UNKNOWN`，不得发送近似请求；并发转移只有一个赢家，旧 owner 的发送、响应提交和步骤 CAS 全部拒绝；proxy 重启不触发 owner 转移，nonce 缓存丢失只触发有界挑战，`jti` 不作为恢复事实且每次尝试新生成。fenced 旧 owner 已写请求与新 owner 使用同一幂等键时，上游只产生一个副作用且只允许一个终态结果提交。摘要变化、未知/新增步骤、跨 lease/operation/instance 返回对应 lease 错误；插件自带幂等键/request ID 不生效；过期/撤销/信任陈旧后无新发送且不续租；可能已发送且无法确认时进入 `OUTCOME_UNKNOWN`，不换 provider/lease/`step_nonce`，也不以换 DPoP nonce 绕过。日志/trace 不含 token、proof、私钥、nonce 明文或反射体；所有对插件暴露的拒绝错误 `retryable=false`，错误码与第 6.5 节一致 |
| 插件宿主路由 | L1 多实例 revision；L2 两宿主无状态负载均衡、有状态流亲和、同 revision 蓝绿、双 revision 滚动/drain、McpTask 跨宿主、subscription checkpoint 与无 checkpoint resync | 在途调用不换 revision；长流不虚假续接或迁移，恢复缺口显式对账，task ID 与结果保持一致 |
| 数据库与多实例 | RLS、复合外键、lease race、fencing、`seq=2 -> seq=1`、重复、确认丢失、并发 publisher、旧 owner 晚发、commit 后未 ack、gap replay、webhook 重投/乱序、投影 rebuild、滚动 migration | 旧 owner 无法写数据库；只按单 aggregate 连续 seq 应用，ARS 与 cloud 均无回退/跳号/全局顺序假设，任务不丢 |
| Skill 依赖 | 直接/传递/diamond/循环/冲突/缺失/撤销、跨 caller 同名依赖、恶意 registry 与重定向、digest/签名/扫描失败、重复 lock、bundle 下载中断、grant/activate 撤销竞态、无网安装、健康检查失败与回滚 | 同一 lock 的完整 digest 闭包始终一致；未验证制品不发布不执行，安装失败旧 active 不变，撤销后无新激活 |
| 模型执行边界 | sync 200/SSE、async 202、batch、sync 超时、SSE 断连、async 取消、响应开始后超时 | 不统一把推理返回 202，不在执行中转换 sync/async，无跨 provider 重放或双任务事实源 |
| 安全 | A/B caller 全资源 IDOR、同 caller 独立凭证/assertion 与请求 hint 冒充、同凭证不同 end user/delegation/agent/session 缓存、token 混淆、JWKS/actor key rotation、CSRF、SSRF、路径穿越、secret/assertion 日志扫描 | 高危与严重问题为零；未验证 actor 子身份和授权上下文不同的共享缓存命中为零 |
| Foundation SDK 强制集成 | 兼容版本与 digest 校验、contract fixtures 与真实 SDK 的同契约测试、SDK conformance、缺失/不兼容/伪造 fixture 的生产门禁；Manifest 通用 URN/Hook 注册、签名/版本、本地 PEP、PDP 过期/撤销、OTLP 拥堵、审计投影 lag | 生产包必须包含 Foundation 与兼容 SDK，SDK conformance 通过；fixture 实现不能作为可交付 profile；Foundation 无 AI 业务硬编码；运行期故障按第 2.4 节降级，不能转成无 Foundation 运行；敏感写过期 fail-closed |
| Portal | remote 签名、权限、版本、第三方 iframe 与 API 重新鉴权 | 非法视图不加载；Portal 不可用不影响 Foundation 或 ARS API 的强制依赖判定 |
| 故障注入 | 杀 API、worker、L2 plugin、runner、NATS、Redis、PDP、OTLP、DB 切换与上游半响应 | 行为符合一致性矩阵和 Foundation 降级边界，非幂等调用无盲重试 |
| 性能与背压 | 第 13 节负载、慢客户端、大文档、高基数分页、provider 429 | SLO 达标，内存有界，小 caller 不受明显挤压 |
| 前端 E2E | Portal 与独立壳的 SSO、caller 切换、六域配置、OAuth、任务对账、动态视图、权限与审计 | 两种交付功能一致，权限操作与 API 一致，敏感信息不泄露 |
| 灾备演练 | 备份恢复、密钥恢复、对象校验、外部 provider 对账、插件信任策略/锚/撤销日志恢复到一致点位、恢复前持久 quarantine | 达到 RPO/RTO；恢复后无跨版本错绑；信任事实未恢复时不加载插件、不继承历史 verified |

补充门禁：DPoP 的 `ars_req_digest`、`jti` 先消费/去重与逐角色 nonce 合同必须在实际上游拓扑或等价多后端 stub 上验证，不能只测单实例。若同一 origin 的多个后端没有共享 `jti` 状态、稳定的去重 owner 或等价机制，不得声明通过；若上游只接受单一当前 nonce，同一 credential scope 的多个 egress proxy 必须固定 owner 或共享缓存。拒绝路径必须与成功路径运行同一组请求绑定与 `jti` 消费测试；只在 2xx 路径去重、先反射后消费或依赖代理清洗的 stub 一律视为不合规。否则只能拒绝该部署，不能以重试、换 nonce 或本地去重掩盖可重放窗口。

验收顺序固定为：Foundation/SDK 前置与 conformance、协议正确性、安全与 caller 隔离、多实例一致性、六域能力覆盖、可实施性。阻断缺陷和高风险缺陷未关闭不得进入发布；中低风险缺陷必须有明确 owner 和里程碑，不能用“后续优化”隐藏正确性缺口。

## 15. 灾备与业务连续性

- PostgreSQL 启用 PITR 和跨区备份，S3 版本化与复制，L1 签名模板、L2 `.apkg`/wheel/SBOM、Foundation Manifest 和 Portal remote 不可变保存；KMS/Vault 的密钥恢复流程独立演练。
- 初始目标为控制面 `RPO <= 5 分钟`、`RTO <= 60 分钟`；实际通过季度恢复演练确认，而不是只检查备份任务绿色。
- Redis 无需作为事实恢复；NATS 未消费状态可由任务表和持久事件日志重建，consumer cursor 与对应投影必须恢复到一致点位，重放仍执行单 aggregate 缺口与单调应用规则，并防止恢复后重复外部副作用。
- `PluginTrustRegistry` 的 policy/anchor/revocation 事实和 `PluginTrustEvent` 必须与六域元数据同等级备份，使用同一恢复批次和目标时间点，并在开放插件前完成事件 replay 与一致性核对；不宣称跨库分布式事务，但不得用不同时间点的信任事实掩盖差异。`PluginArtifactTrustIndex` 和本地信任缓存可以重建，不能作为恢复源。
- MCP signed snapshot、mapping、AliasMap、overlay、head、`McpCapabilityViewSigningKey` 事实及事件在同一恢复点位恢复；恢复后核对 head 引用的对象存在、digest/签名有效、overlay 覆盖全部 mapping，且当前 key 未被 `REVOKED`，任一缺失、撤销或组合不一致时 capability head 保持不可用，不能以旧缓存或历史 alias 拼出视图。撤销日志无法证明一致时 fail-closed；只有新 `ACTIVE` key 签名的新 snapshot/overlay/head 可恢复新调用。授权、grant、trust 与健康仍按恢复后的当前事实重新检查。
- caller/client 认证撤销事实、`CallerActorSigningKey`、issuer scope、actor key/session/delegation 撤销事实、session epoch、`TaskAuthorizationRevocationFence`、`McpTaskAuthorizationBinding`、`McpTaskDeadlineFact` 与 MCP task 必须在同一恢复点或经可验证事件重放到一致点；恢复后重新验证 fence epoch、caller/client 与 actor key/session 状态、`actor_context_digest`/verification evidence 和 binding/deadline 外键，任一缺失、不一致、撤销或无法验证时对应 task 按未知拒绝，不能按备份中的历史 allow、旧 fence 或更长 deadline 恢复。清理、结果迁移或恢复流程不得新增/延长 deadline fact。
- 默认知识、记忆与 PostgreSQL 同恢复点；S3 对象按 digest 校验。默认本体先恢复元数据与 RDF 版本，再重建 Jena 读副本。
- 外部 provider 数据只有在合同和配置明确时才纳入 ARS RPO；否则 ARS 只恢复 provider 引用并执行 drift 对账，不宣称能恢复上游数据。
- 恢复后先恢复并校验 `PluginTrustRegistry` 事实、ROOT/key 状态和撤销日志，重新签发/验证 `PluginTrustView`，再按当前信任视图重建 L1/L2 runtime；不能按备份中的历史 `verified`、旧宿主注册或旧缓存直接复活插件。信任事实不一致、缺失或视图无法签名时，插件整体保持 quarantine。
- 恢复后重新注册 Manifest 并核对 policy revision；过期策略未恢复前按第 2.4 节限制敏感写，不能因灾备而跳过 PEP。前端只加载与恢复后 API contract 兼容且验签通过的 remote。
- 灾切换后先冻结非幂等任务，核对 `outcome_unknown`、lease、幂等记录和 provider request ID，再逐步开放写入。

## 16. 迭代里程碑与量化验收

M0 必须冻结 Foundation/SDK 契约与 conformance 套件；契约冻结后 ARS 可并行开发，但 M1 退出前必须通过 SDK conformance。contract fixtures 只能用于开发/测试，不能替代真实 SDK 验证或作为生产交付证据。

| 阶段 | 交付内容 | 退出条件 |
|---|---|---|
| M0 规范与栈冻结 | Python/FastAPI ADR、官方核心与 Tasks schema/向量及 Pydantic 生成门禁、六域 OpenAPI/独立 SPI、OpenAI profile 矩阵、Foundation Manifest、L1/L2 schema、`CallerActorAssertion`/`CallerActorSigningKey` schema/JCS、ActorContext 与 owner digest 合同、`McpTaskAuthorizationBinding` schema/JCS 摘要/合法刷新合同、`McpTaskDeadlineFact` 与 `effective_read_deadline` 合同、`PluginTrustPolicy/Anchor/Revocation` 与信任事件 schema、`McpCapabilityViewSigningKey` 信任事实/事件 schema、credential sender constraint/response 暴露矩阵、逐角色 `dpop_nonce_policy`、`ars_req_digest` canonicalization 与上游强制校验合同、`jti` 在错误/反射响应前原子消费合同、lease owner 转移/加密步骤 nonce/恢复 CAS schema、operation step/idempotency contract、Skill dependency/lock、威胁模型 | MCP 现代/旧版、header、alias、result/cache 与 Tasks 契约评审通过；ActorContext 的受信来源、issuer/audience/key/scope/expiry 校验、hint 仅一致性、`CALLER_ONLY` 边界和不可区分错误冻结；task owner binding schema、允许刷新字段、actor context 证据、`not_after` 与服务端 deadline 二次绑定、原 binding 不可变语义冻结；插件信任作用域、签名链、轮换/撤销、离线陈旧和 fail-closed 语义冻结；capability-view key 的 revision、撤销、replay、缓存/cursor fence 和 recovery 语义冻结；sender constraint、proof 请求摘要/`jti`/DPoP nonce/步骤 nonce 边界、nonce 挑战、失败响应允许列表、owner 转移、幂等重试、状态机线性化和错误码冻结；OpenAI 无越界承诺，六域能力和非目标无空白；来源、生成与版本可复现 |
| M1 Foundation 与插件底座 | tenant/caller、SSO、机器凭证、Manifest/URN/Hook、PEP/Context Envelope、RLS、任务/outbox/inbox/replay、`PluginTrustRegistry`、ROOT/key 生命周期与撤销索引、L1 受信模板、L2 `.apkg`/uv/UDS、brokered credential、sender-constrained egress proxy、OTLP、Portal/独立 UI 壳 | A/B caller 与缓存矩阵通过；PDP/OTLP 故障符合降级边界；L1 恶意模板和 L2 断网供应链测试通过；L2/stdio 对抗性 OS 隔离矩阵在恶意插件与托管 stdio 两面通过，覆盖跨 caller/同 caller 双实例的 `ptrace/process_vm`、kill/signal、宿主 `/proc`、tmp/UDS/抽象 socket、mount/symlink/硬链接、capability/setuid、未授权出网、`SO_PEERCRED` 伪造、boot epoch 与共享 runtime 许可，访问由 OS 拒绝且故障不影响其他实例或 API/worker event loop；artifact/key/root 撤销、事件 gap、多实例、离线超过 60 秒、stdio、DPoP/mTLS sender constraint、完整请求绑定重放（篡改 method/URI/query/content-type/header/body）、失败响应反射剥离、`jti` 先消费、token/proof 反射后 proxy 外重放、无约束/bearer/请求绑定未验证配置拒绝、步骤 nonce 绑定与加密恢复、owner 转移 fencing 与请求字节恢复边界、N 步骤上限、同 operation 重放、稳定幂等重试、授权服务器与资源服务器 nonce 必需/可选/无挑战合同、nonce 轮换/过期/downgrade、有效 nonce 下重复 `jti` 被拒、同一 nonce 新 `jti` 成功、挑战后同一步骤幂等重试、并发 CAS 与三类崩溃恢复（proxy 重启、plugin 崩溃、worker+proxy 崩溃）、过期/撤销/跨 operation 矩阵通过；worker 重启任务不丢、插件崩溃不杀 API；两宿主与 L1 多实例 revision/drain 通过 |
| M2 MCP 与模型纵切 | 默认 MCP、generic remote/REST tool、MCPHub、MCP Tasks、`CallerActorAssertion`/`CallerActorSigningKey`、ActorContext 验证、`McpTaskAuthorizationBinding`、`McpTaskDeadlineFact`、capability-view signing key 轮换/撤销、默认模型、vLLM、LiteLLM、OpenAI profiles、流式和 OAuth | MCP 核心、facade 组合、能力视图分层、key 撤销闭环与 Tasks 专项全通过；两个 API 实例完成 snapshot/overlay 原子切换、解绑/禁用/授权/trust 撤销、持续 unavailable 后新 mapping、缓存与跨页一致性验收；capability-view key 撤销后两实例新调用、缓存命中、旧 cursor 续页和新上游操作均为零，非终态 task 取消或 `outcome_unknown`、流/订阅关闭，terminal 仅在原始 task binding 与当前授权同时通过时可读，新 key 新 snapshot 恢复且旧 revision 字节不变；ActorContext 矩阵通过，两个独立凭证/assertion 互相冒充、仅改请求 hint、issuer/audience/key/scope/expiry/session epoch/delegation 任一不符均为零读写且与不存在 task 不可区分，同 issuer/subject/scope 的合法 key rotation 成功，撤销后两个实例与 worker 均 fail-closed；MCP 任务授权绑定与 deadline 矩阵通过，TTL 小于/等于/大于 binding、`null`、上游延长/缩短、session/delegation/binding/task 先过期、清理后读取均符合 `effective_read_deadline` 且调用方不能延长，原 binding/deadline fact 字节与 revision 不变；新 token 刷新合法而 token exchange 被拒；两个 runner 及 worker/plugin-host 的断连、重启、update/cancel/TTL/撤销演练符合语义；插件信任撤销触发存量 McpTask/订阅终止或对账，且不切换 revision；模型 sync/async 与 OpenAI 矩阵正确且无跨 provider 重放 |
| M3 Skill 与知识库 | 默认 registry、依赖 source/lock/bundle、Git/Anthropic 示例、默认知识、RAGFlow/Dify、摄入和检索前端 | 完整依赖闭包、制品安全、撤销、离线安装失败与回滚测试通过；外部检索一致率达到 99%；摄入重启和删除 tombstone 通过 |
| M4 本体与记忆 | managed Jena、RDF4J/Virtuoso 示例、默认记忆、Mem0/Graphiti、各领域 MCP facade、版本与遗忘前端 | SPARQL/SHACL 适用测试通过；MCP facade 与原生契约一致，版本 pin、时效、provenance 和 forget 对账通过，三域无 Context 大合并 |
| M5 生产加固 | 全量 E2E、压测、故障注入、灰度回滚、灾备、SLO 面板 | 第 13 至 15 节全部通过；阻断与高风险缺陷为零；Foundation/SDK conformance 仍有效；恢复实测达到 RPO/RTO |

M0/M2 补充退出条件：M0 必须冻结 `TaskAuthorizationRevocationFence.GetCurrent` 的请求/响应 schema、同快照语义和 fail-closed 错误、`ActorContext` 稳定字段与 `actor_verification_evidence_digest` 字段集及 JCS golden digest、`upstream_observation_digest` 与同 `lastUpdatedAt` 冲突规则。M2 必须通过两个 API 实例在 primary 撤销已提交但事件永不投递时，于 0/30/59/60 秒调用 Task 创建及 get/update/cancel/terminal read 的零成功读写/零上游副作用用例；fence 不可达时已有/不存在 task 均统一 503 且不查询 task；同 `lastUpdatedAt` 的更长/更短 TTL 均不得改变 `effective_read_deadline`；不同 `verified_at` 得到相同 `actor_context_digest`、可不同 verification evidence digest。任一未通过不得退出 M2。

M2 二次发送 fence 退出条件：必须通过上述确定性交错用例，证明首次 fence 已成功且 binding/call 已提交后，identity primary 在事件永不投递的情况下提交撤销，恢复发送时第二次 fence 看到撤销与更高 `fence_epoch`；第二次 fence 超时或返回不一致快照也必须 fail-closed。三个分支均须断言零上游 `tools/call`、无 public task，已提交且未使用的 binding/call 只留下失败审计，且不能通过 get/update/cancel/terminal read 复活。任一未通过不得退出 M2。

每个阶段只引入该阶段可验证的复杂度。外部 provider 若锁版后能力与文档不符，应缩减 capability 或单独排期，不能用空实现、假成功或静默降级赶里程碑。

## 17. 实施前参数确认

1. 真实 caller 数、峰值 RPS、长连接数、文档规模和数据区域要求，用于替换首轮容量假设。
2. 企业 IdP 的 issuer、Foundation client 注册方式、JWKS 与登出能力，以及 `CallerActorAssertion` 的受信 issuer/key 注册与轮换方式；caller 凭证必须由 Foundation 提供或代理，不作为待选架构。
3. 外部 provider 的具体部署版本、许可证、配额和可用 API；据此冻结 conformance 环境。
4. KMS/Vault、S3、PostgreSQL、NATS 的组织标准，避免另起一套不可运维基础设施。
5. 实施仓库需锁定 Python 3.12 小版本、FastAPI/Pydantic/uv 版本及内部 wheel/artifact 仓库；前端 TypeScript 仅是 UI 技术栈，不形成第二套后台服务。后台栈已选定，不再在实施中并行引入另一套 API 框架。

这些事项是部署参数与选型确认；Foundation 与 Foundation SDK 的强制依赖不属于可选项。
