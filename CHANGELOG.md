# 变更日志

## Unreleased

### 变更

- 运行环境统一为 Python 3.12，应用包迁移为 `ars`，启动入口改为 `ars.main:app`。
- 增加分支覆盖率、Ruff 复杂度与函数规模、模块大小、类型、依赖方向、Gherkin 和夜间变异测试门禁。

### 新增
- 新增独立可杀死的 L1 YAML/Jinja renderer：每个 parse、compile、render 在独立 Linux user/mount/PID namespace 与进程组中执行，提供冻结下调 limits、严格 JSON/YAML/Jinja allowlist、有界 NDJSON IPC、队列/task deadline、稳定脱敏错误、幂等 close，以及 Linux rlimit、no_new_privs、seccomp network/file/fork-exec 保护；CompiledTemplate 隐藏源并以 digest 在 worker 内重编译，超时、崩溃、SIGKILL、输出/IPC 超限均等待 execution namespace、进程与 FD 回收。
- 返工 renderer 资源与生命周期边界：request 改为最终 payload 不超过 8 KiB 的 length-prefixed 流，严格 JSON 预检/重验输入深度与类型，禁止已知可放大的 Jinja AST、FilterBlock/capture 与 filter，queue 与 execution deadline 分离；Linux cleanup 的组所有权终止信号只通过 outer/keeper 的不可变 pidfd 发 SIGKILL，绝不调用 killpg，也不探测或发送裸/数字 PGID；process.wait 超时后仍可对尚未 reap 的直接 outer child 调 process.kill()，该调用不涉及 PGID 复用。inner PID namespace owner 销毁后等待 presence EOF，并按已记录 namespace inode 只读确认成员清空。Linux sandbox 控制缺失时 fail closed，CPU soft/hard rlimit 以 SIGXCPU cause=cpu 返回 resource_exhausted，并修复合法 quoted <<、YAML 大数、Jinja recursion 分类和真实 leader-child/PGID 回归。
- renderer 构造不再同步执行 trusted-launcher PID1 monitor I/O；Linux capability 在 async lifecycle 或首个 admitted execution 中解析，fresh 重验在线程内受 deadline 约束，慢 monitor 不阻塞 event loop。响应帧缓冲改用 bytearray 并从上次扫描位置继续查找换行，使 1 MiB 帧的累积和扫描保持线性。
- Jinja render context 改为以位置参数传入完整字典，顶层 JSON 键 `self` 不再与 `Template.generate` 的 Python 方法参数冲突；合法 JSON 字段不再误报 invalid_config。
- worker sandbox 初始化验证继承的 execution PID namespace FD，不重复发起 trusted-launcher monitor 握手；宿主 PID1 身份由父 supervisor 在 spawn 边界验证，inner keeper 不被误当作生产宿主 reaper。Gherkin 测试直接复用生产 reaper allowlist，避免 runsvdir 等受支持实现因测试副本漂移失败。
- trusted launcher 现在要求以 root 启动并明确拒绝已降权的 launcher，worker 响应 decoder 同步拒绝 NaN/Infinity/溢出指数；相关测试不再向真实 PID1 进程组发送 SIGKILL，也不再遗留 identity FD 环境变量。
- Linux renderer 以宿主 /proc/1/exe 的 path/device/inode/mode/uid 作为父 supervisor 的 PID1 身份门禁，每次 spawn 前重验缓存；execution worker 则验证 inner keeper 继承的 PID namespace FD。无 init、namespace 建立失败、名称伪装或身份变化固定 unavailable，且宿主 /proc 仍保持父 mount 视图，inner keeper 不会被误当作生产宿主 reaper。队列过期/取消项会从 live capacity 和 queue accounting 中原子释放，异常清理覆盖缺失 deadline 与 task 创建失败；继承的严格 soft RLIMIT 始终保持。协议要求 Docker 使用 --init 或 systemd/等价 reaper。
- root PID1 与非 root renderer 服务现在通过 trusted launcher：root launcher 在降权前启动并完成 ready 自检的 root identity monitor，把 PID namespace、PID1 starttime、可执行文件 path/device/inode/mode/uid、readiness nonce 和 monitor socket 名称写入 root-owned fully sealed memfd；服务每次重验经 `SO_PEERCRED` 双向 UID 校验和 nonce 绑定连接 monitor，由 monitor fresh 读取 `/proc/1/exe`，因此 PID1 在 namespace/starttime 不变时 exec 也会 fail closed。服务退出关闭 lifetime pipe 后 monitor 退出；不再依赖非 root 服务读取 `/proc/1/exe`，也不回退到 comm/cmdline。
- 每次执行由 host PID namespace 中的 outer sentinel 依次建立 NEWUSER、uid/gid 映射、NEWNS private root 与 NEWPID，再 fork namespace PID 1 keeper；inner keeper 在 fork worker 前打开并继承自身 PID namespace FD。父进程读取 keeper host PID 后先绑定不可变 pidfd，再在 outer 尚未 reap keeper 且双 anchor live 的前提下验证 NSpid，并在 authorization 前重复检查 anchor 与 monotonic deadline。outer 或 keeper 单杀时只向仍 live 的原始 pidfd 发 SIGKILL；两者同时退出时 kernel namespace-owner destruction 回收整个 worker 树，cleanup 从不使用裸数值 PGID。startup deadline 固定映射 timeout，premature EOF、短帧、非法 keeper PID/marker、namespace/binding 失败固定 unavailable；authorization 前后 zero-exec 承诺与有界 cleanup 预算保持精确。
- active close 改为 consumer/process cleanup 唯一 reap owner：close 只设置 closed/abort、拒绝队列并等待 consumer，不再在 consumer 完成后对旧 process PID/PGID 二次 SIGKILL、wait 或存在性探测；确定性复用、持续复用和并发/重复 close 均不会误杀无关进程组，public close 也不向调用者泄漏内部清理异常。调用方取消 close 时保留 CancelledError 并可在之后重试完成回收；在 PID1 重验窗口内被取消的 job 也不会再进入 spawn。
- execution deadline 现在在 PID1 身份重验前后各校验一次；首次 async context entry 也用该实例 wall time 建立 deadline，慢 detector 不再让 lifecycle entry 无界等待。public 路径只做缓存 readiness 检查，trusted-launcher 的 fresh monitor 往返移到受剩余 deadline 约束的线程，且每个 admitted job 只在 spawn 边界执行一次。keeper report 读取、pidfd binding、NSpid 验证与不可逆 authorization 前都会再次检查 deadline；过期时固定 timeout 且绝不授权 worker。
- GitHub-hosted runner 的真实 PID 1 不属于生产 reaper 或 kernel 缺少 unprivileged user/mount/PID namespace 时，renderer 行为套件通过仅由 GITHUB_ACTIONS=true 启用的 pytest/worker 子进程测试适配继续验证 spawn/kill 与生命周期；适配仅在真实 capability 不可用时合成 PID1、pidfd 或 namespace-free sentinel。生产 namespace、pidfd、缓存身份 verifier 与源码 fail-closed 路径保持执行；真实回收与多级后代语义只由显式 Linux 证据验收。
- R-F10H 返工补 slow context entry、namespace 建立失败、worker namespace FD、双 anchor SIGKILL、startup EOF/畸形输入和 no-init context-entry 正式回归。协议与 CHANGELOG 删除 identity-unknown/无条件 kill 旧真值，明确宿主 /proc 视图与 inner namespace FD 身份，区分 premature EOF/畸形输入的 unavailable 与 deadline 的 timeout；launcher 被明确为 root 运维入口并需要 CAP_SETUID/CAP_SETGID，不是公开产品 CLI。
- R-F10J 返工把 execution namespace membership 检查移入 supervisor 生命周期所有、可杀死、可回收、自带 deadline 的专用 scanner child；连续队列 job 复用 idle helper，队列排空或 close 时终止并 reap，timeout/cancel 后不留下后台扫描。取消公共 close 只取消等待者；所有 close 复用同一 shield-protected shutdown task，底层 kill/reap/namespace 验证仍由唯一 consumer 完成。响应 decoder 递归拒绝不可 UTF-8 编码的孤立 surrogate，使损坏 worker 的 result/chunk 稳定返回 worker_crashed，并补齐慢扫描 heartbeat、真实多级后代取消/重复 close、FD/task 回收与 Gherkin 回归。

- 初始化 FastAPI 服务骨架，提供 `GET /health` 健康检查。
- 添加 MIT 许可证。
- 新增 U01 React 应用壳，同一应用支持独立 WebUI 与 Portal remote 双构建，并提供锁版 Module Federation、OpenAPI client、权限、RFC 9457 错误、完整冻结任务状态（含 `cancel_requested`）、任务对账和只写 secret 公共组件；BFF session 的 caller scope 执行唯一性校验，secret 提交先清空输入与状态，写入期间暂停 caller 切换以保留成功或 unknown 结果，响应严格执行引用、正整数 revision、updatedAt 与连接测试 checkedAt 的 RFC 3339 时间值域，其中闰秒 `:60` 仅在时区偏移换算为 UTC `23:59:60` 时有效，按显式业务副作用区分可重试探测与 unknown 写入；5xx 写入按 unknown 处理，Portal 可分发样式全部限制在 `.app-shell` 前缀内；修复原生 secret PUT AbortError 与契约无效 2xx 的 unknown 呈现，并在未对账前禁止重试，并以 production standalone 与构建后 remoteEntry 真实宿主完成双视口浏览器门禁。
- 新增 ARS identity primary 安全内核，实现 caller 绑定的 ActorContext、CallerActorAssertion 的严格 EdDSA 验签、signing key/session/delegation 的版本化轮换与撤销，以及敏感 Task 入口在读取或写入前同步检查 primary revocation fence 的 fail-closed 决策。
- 增加分区配额、舱壁、有界背压与脱敏可观测性：按 tenant/caller/domain 隔离准入，PostgreSQL 保存配额最终事实并支持幂等、RLS、窗口策略和 outcome_unknown 恢复；慢、故障或悬挂 sink 通过独立有界队列和非阻塞后台分发隔离，指标与日志仅使用固定低基数标签。
- 增加本地持久任务内核，支持 owner/epoch fencing 的 acquire、renew、完成和失败恢复；旧 owner 晚写被拒绝，已授权外部调用的消失 worker 只能进入对账，不能盲目重发。
- 增加事件 outbox/inbox、重复投递去重、缺口持久化与 replay，业务事件、发布记录、消费投影和游标在本地事务内一致提交。
- 为 StoredEvent 增加数据库内 RFC 8785/JCS 规范化与 SHA-256 校验，以原始 JSON source 的递归解析器统一 repository 和直接 SQL writer，移除事件 JSONB 物化依赖，阻止交叉 source/canonical/digest 及不可重放事件提交。
- 为事件 payload 增加 NUL、全部控制字符、surrogate pair、NFC/NFD、ECMAScript 数字、递归深度和 canonical 字节大小的有界处理；解码字符串与 UTF-16BE 键排序使用 bytea，并保持合法 replay 与 caller 隔离。
- 在独立性能复核后回退无收益的 parser 索引赋值，保留 PostgreSQL expanded-array append 与全部 JSON/JCS 语义；强化大事件 head 锁竞争测试，要求数据库观察到 `Lock/transactionid` 后严格完成 event1、2、3 及对应 outbox 和 digest 校验。
- 修复 replay 在 READ COMMITTED 下跨语句读取 batch/head 造成的健康 tail 与首事件误报 resync，统一为同一 SQL 快照；修复 acquire/renew 接受 NULL lease_seconds 的入口缺口，统一 22023 并保持 deadline 上限和完整回滚。
- 修复 acquire 空洞造成的恢复绕过：恢复按最早未对账 attempt 跨空洞推进，prepare/authorize/complete/direct complete 统一阻断旧未闭合事实；唯一 unknown 才能对账，多 unknown 失败关闭，相同 Resolution 返回前也重验 earlier-pending，同 lease 的 CANCELLED/unknown 响应丢失重试保持幂等，原任务对账后无论结果都保留证据且不再自动执行，显式重试接口留待后续任务。
- 在数据库内强制事件流 `seq=MAX(history)+1=head`、JSON 对象唯一键及 inbox 对源事件的完整事实比对，阻止直接 SQL 跳号、折叠重复键或伪造消费证据。
- 增加本地审计记录，使用受控字段和 digest 关联任务、事件、caller 与 revision，避免持久化自由文本 secret，并拒绝伪造关联。
- 为任务、事件和审计提供各自独立的迁移 history，启用 `FORCE ROW LEVEL SECURITY`、caller 隔离和最小权限应用账号。
- 新增插件信任注册表安全纵切，提供 F02 封闭契约消费者、策略交集与撤销并集、key/root 级联、签名 TrustView、内容寻址撤销索引、tenant+scope-qualified anchor/revocation 身份、tenant-scoped request 幂等、事务内事实/事件/审计/outbox、权威签名视图与 verifier-only 消费、分页 replay、gap/冲突处理和有界 revision-aware 缓存失效；PostgreSQL 16 启用强制 RLS、最小权限、canonical tenant/caller/scope CHECK 与派生命令复合外键，以 tenant-qualified 内存及持久化 consumer 状态隔离相同 caller ID，以 applicable scope revision 隔离无关 tenant 的 view freshness，在每个 service 的已观察最高 revision 上禁止回滚，以最终可见 anchor ID 唯一性阻止 signer 签发歧义视图，set content 可跨 revision 共享而含 `view_revision` 的 index 按 revision 分存并在同一 revision 内按完整 payload digest 去重，由 owner membership 派生 tenant-local entries，在 cache key 前拒绝畸形 artifact/signature evidence，对 replay 尾部短读及 digest/JCS/row identity 篡改失败关闭，并在任何 decision cache 命中前重验 view signature/ref/index/hash，验证双独立 OS 进程只提交一个连续 scope sequence，历史 `verified=true` 无法在后续撤销、过期或视图损坏后恢复信任。
