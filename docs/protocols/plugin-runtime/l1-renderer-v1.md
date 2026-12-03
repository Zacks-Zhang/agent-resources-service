# L1 YAML/Jinja Renderer Protocol v1

状态：v1 内部协议。适用范围是 F10/WP230 的 ars-l1-renderer 独立执行边界；不定义 HTTP executor、revision 发布或 L2 插件协议。

## 成功标准

- API 或 worker 主进程不解析 YAML、不构造 Jinja 模板、不执行 render()。
- 每次 parse_yaml、compile、render 都在独立 Linux user/mount/PID namespace 与进程组中执行，失败不影响其他调用或 supervisor 实例。
- wall、CPU、地址空间、文件、FD、输入、AST、输出和 IPC 都有硬上限；超时或超限销毁 namespace owner 下的整棵进程树并回收。
- YAML 只有 JSON 兼容值，Jinja 只有文档列出的纯 JSON 能力，错误不包含源、路径、环境、堆栈或密钥。

## Public API

公开模块导出 CompiledTemplate、ErrorCode、L1Renderer、RendererError、RendererLimits、SandboxCapabilities 和 detect_sandbox_capabilities。

detect_sandbox_capabilities(*, require_execution_namespace: bool = False) 是诊断 API。默认仅用于 standalone capability report，可报告宿主 PID1 readiness；renderer worker 固定传 true，此时 pid1_reaper 字段只由 inherited execution namespace FD 的正向验证决定，宿主 PID1 ready 不能替代它。

L1Renderer 的 contract：

- renderer = L1Renderer(limits: RendererLimits | None = None)
- value = await renderer.parse_yaml(source: str | bytes) -> object
- compiled = await renderer.compile(template: str) -> CompiledTemplate
- text = await renderer.render(compiled: CompiledTemplate, input_value: object) -> str
- await renderer.close()

L1Renderer 支持 async context manager。close() 幂等；第一次 close 会拒绝所有新调用、使排队 job 返回 unavailable、设置当前 job 的 abort，并创建一个可重复等待的 shutdown task。该 task 用二级 shield 持有唯一 consumer/reap owner；取消一次 public close 只取消调用方的等待并传播 CancelledError，不取消 consumer 正在执行的 kill、reap、presence EOF 或 namespace membership 验证。并发和后续 close 等待同一个未完成 shutdown task，public close 不向调用方泄漏内部清理异常。kill、reap 或 scanner 阶段抛错时，supervisor 立即把 renderer 固定为 closed，拒绝任何后续 parse/compile/render，并原子地让所有 queued job 返回 unavailable 后清空 queue accounting；即使该 cleanup 不是由 close 发起，也绝不启动第二个 consumer/worker。它同时保留 status FD、owner context、active job/process、consumer 与 shutdown 引用；consumer 停止后，下一次 close 对同一 owner 重试 cleanup，成功后才关闭 status FD、清 active 引用并允许 consumer/shutdown 释放。owner 只在 process group 已确认 gone 后关闭；可重试失败保留全部描述符，重复 close 继续同一 cleanup。只有 consumer 已结束且 active job/process 与 pending cleanup 为空后才清 consumer、process 与 shutdown 引用。已经开始的并发调用按取消/close 语义结束，不得在 close 后启动新 worker。

startup marker/authorization 后失败若 spawn 内部 reap/scanner cleanup 也失败，spawn 抛出携带 pending process/owner 的内部异常；supervisor 将其纳入同一 ExecutionCleanup，并保持 public unavailable，不会因 primary error 已存在而丢弃 owner。

构造 L1Renderer 不执行 PID1/monitor I/O。首次进入 `async with` 使用该实例的 `wall_time_seconds` 建立 startup deadline；首次 admitted execution 也在自身 execution deadline 内做首次解析。Linux identity 在线程中解析，随后每个 spawn 前再做 fresh identity 重验；因此暂停或重启中的 monitor 不会阻塞同步构造函数或 asyncio event loop，也不会让 context entry 无界等待。detector 抛错或身份不 ready 固定 unavailable，deadline 到期固定 timeout，且都不创建 worker。

Linux 额外要求进程树由可信的 PID 1 init/reaper 托管。直接读取路径解析 `/proc/1/exe` 的真实文件，只有可执行文件 basename 在显式 allowlist、真实父目录属于可信系统目录、文件为 root 所有的普通文件且 group/world 不可写时才缓存 ready 身份。root PID1 与不同 UID 的服务必须通过 trusted launcher：launcher 在 root 权限下降前校验同一 PID1，启动一个 root-owned identity monitor，并把 root-owned、fully sealed memfd 身份交给服务。memfd 绑定可执行文件 path/device/inode/mode/uid、当前 PID namespace inode、PID1 starttime、launcher readiness nonce 和 monitor 的 abstract Unix socket 名称；monitor 启动必须经 readiness pipe 确认后才能降权并 exec 服务。服务每次重验都连接该 nonce 对应的 monitor；客户端用 `SO_PEERCRED` 要求 monitor 为 root，monitor 同时用 `SO_PEERCRED` 要求调用者为 launcher 指定的服务 UID，并重新解析 `/proc/1/exe`，而不是复用静态 payload。PID1 在 namespace/starttime 不变时 exec 到新的可执行文件也会使 monitor 返回 unavailable。服务退出时关闭继承的 lifetime pipe，monitor 随即退出。`/proc/1/comm` 与 `cmdline` 只保留作诊断，绝不能单独授予 ready。缓存或传递身份缺失、monitor readiness 失败、monitor 退出、PID namespace/starttime 复用或可执行文件身份变化时固定返回 unavailable，不启动 worker，也不产生 child/PGID；close 仍幂等。worker 不再在 execution namespace 内重读宿主 PID1；它验证 inner keeper 在 fork 前打开并继承的 PID namespace FD，要求 FD 与 /proc/self/ns/pid 的 inode 一致、/proc/self/status 的 namespace PID 不是 1，且 /proc/1/status 仍是 namespace init 视图。GitHub-hosted runner 的测试适配只可替换 capability 读取来源与 PID1/namespace readiness；它仍必须使用真实的 `os.pidfd_open`。固定 CI Python 缺少该 API 时必须固定失败、拒绝执行，绝不合成或降级 descriptor；生产缓存身份 verifier 与生产 pidfd 前提继续执行。真实 PID 1/pidfd 断言只在显式 Docker `--init`/no-init 证据中成立。非 Linux 开发环境不要求 PID 1 reaper。

parse_yaml 接受 UTF-8 str 或 bytes。非法 UTF-8、surrogate 或其他非文本输入返回 invalid_config。

compile 返回不可 JSON/pickle 序列化的 CompiledTemplate。公开属性只有 digest 和 ast_nodes；repr 隐藏模板源。模板源留在受保护对象内部，由 render 在同一 supervisor 实例中使用。

render 的上下文规则固定为：

- JSON object 的字符串键作为顶层变量暴露。
- 完整 JSON 根始终绑定为 input；若 object 也含 input 键，保留完整的根绑定并覆盖同名字段。
- JSON 根对象以位置参数构造 Jinja context，因此键名 `self` 与其他合法字符串键一样可用，不参与 Python 方法参数绑定。
- 非 object 根只可通过 input 访问。
- render 在独立 worker 中按 CompiledTemplate.digest 重算摘要并重新编译受审源。AST 不跨 IPC，因为 pickled AST/代码对象会扩大信任边界并绑定 Python 内部表示。

### RendererLimits

RendererLimits 是 frozen dataclass，只能从默认上限下调：

| 字段 | 默认/最大 | 语义 |
|---|---:|---|
| wall_time_seconds | 2 s | job 从 dequeue 开始的独立 monotonic deadline；PID1 monitor 往返与身份重验消耗同一预算 |
| yaml_bytes | 256 KiB | YAML UTF-8 原始字节 |
| yaml_depth | 32 | event 容器深度 |
| yaml_nodes | 10000 | event 节点数 |
| yaml_aliases | 128 | alias event 数 |
| yaml_expanded_nodes | 50000 | 每次 alias 解引用都重复计入的后代访问数；有限展开图在达到该计数前深于 Python 解释器栈时同样按资源耗尽失败 |
| template_bytes | 64 KiB | Jinja 源 UTF-8 字节 |
| ast_nodes | 2000 | Jinja AST 节点 |
| input_bytes | 1 MiB | 严格 JSON 输入 |
| input_depth | 32 | 严格 JSON 最大容器深度，根为第 1 层 |
| output_bytes | 1 MiB | render UTF-8 输出与 supervisor/worker 累计检查 |
| cpu_seconds | 1 s | RLIMIT_CPU |
| address_space_bytes | 128 MiB | Linux RLIMIT_AS |
| file_bytes | 1 MiB | RLIMIT_FSIZE |
| open_files | 16 | RLIMIT_NOFILE |
| ipc_bytes | 1 MiB | worker stdout/NDJSON 累计 wire bytes |
| queue_capacity | 64 | 等待执行的 job 槽位 |
| queue_wait_seconds | 2 s | 从 submit 开始的独立排队 timer |

任何字段增大越过默认硬上限都会抛 ValueError。模板或 artifact 不能提高 limits。

## 错误合同

RendererError.code 只取以下稳定值，str(error) 也只返回常量说明：

| code | 条件 |
|---|---|
| invalid_config | 非文本/surrogate、YAML 类型或语法不允许、merge key、递归 alias、模板语法/AST 禁止项、StrictUndefined、digest 不符 |
| resource_exhausted | 任一输入、YAML、AST、输出或 IPC 预算用尽，CPU/内存/文件/FD/解释器递归栈限制触发，队列满；原始 event 深度合法但 alias 展开图遍历、SafeLoader 构造或 JSON 投影触及解释器调用栈时固定归此类，不得报 success 或 worker_crashed |
| timeout | context entry 或 job 的 monotonic deadline 到期，包括 spawn 前身份重验期间到期 |
| worker_crashed | worker 或 inner namespace init 非预期退出、非零退出、外部 SIGKILL、缺失/畸形/多帧 IPC 或不符合响应状态机 |
| unavailable | close 后新调用、排队 timer 到期、startup premature EOF、keeper PID/worker marker 畸形、user/mount/PID namespace 无法建立、spawn 失败、supervisor draining、PID1/launcher 身份缺失、失效或不可信 |

错误绝不包含原始 YAML、模板、输入、输出、宿主路径、环境变量、stderr 或 Python traceback。原始 event 预算内的 alias 展开仍可能产生深于解释器栈的有限对象图；节点检查使用显式栈，SafeLoader 构造或 JSON 投影的阶段性 `RecursionError` 只映射为 resource_exhausted。语法错误、merge key、递归 alias 与非有限数在任何展开资源分类前仍按 invalid_config 处理，`RecursionError` 不会被静默忽略或改写为成功。close 后所有新 public 调用先检查关闭状态，因此无论输入大小或类型都固定返回 unavailable。

## 队列与并发

supervisor 使用一个有界 asyncio.Queue 和一个消费者。每个 job 有两条 monotonic deadline：

1. queue_deadline = submitted_at + queue_wait_seconds 由独立 call_later timer 执行。即使前序任务长期占用 worker，队列中的 job 到期时 future 也立即完成 unavailable，并从实际 asyncio.Queue 中移除和完成 queue accounting。
2. execution_deadline = dequeued_at + wall_time_seconds。每个 job 在真正出队时新建独立 deadline，排队消耗不侵占执行预算。

每次 admission 先原子清理 done、cancelled、abort 或已过 queue_deadline 的项；timer 和取消路径也主动移除对应项。清理时每个已出队项先 `task_done()`，保留项重新入队，因此 `unfinished_tasks` 与 `queue.join()` 不漂移。只有仍可能执行的 live queue item 占 capacity；队列满时 admission 立即返回 resource_exhausted。已取消或 abort 的 job 即使已由 consumer 取出，也不会执行。单 job 失败不替换、不缓存作为 revision，也不污染其他 supervisor 实例或仍持有的旧 CompiledTemplate。

admission deadline 与 execution deadline 分别是 queue_wait_seconds 和 wall_time_seconds。worker 生命周期结束后的 cleanup 是独立、有界阶段：Linux cleanup 的组所有权终止信号只通过 outer/keeper 的不可变 pidfd 发出，随后关闭父端 transport/pipes、等待 process reap 与 presence EOF；每次 process.wait 超时后仍可对尚未 reap 的直接 outer child 调 process.kill()，该操作不是 killpg，也不依赖可复用的数字 PGID。execution namespace membership 由 supervisor 生命周期所有的专用 scanner 子进程检查：每次 wire 请求只含目标 namespace inode、父进程计算的剩余 monotonic budget（浮点秒）和固定 poll 参数（秒），不进入 event-loop 线程。父端 deadline 从等待 scanner 锁开始，覆盖 helper 启动/复用、请求写入与 drain、响应读取；本地 timeout/cancel 会 SIGKILL 并等待直接 helper child reap，之后下一次检查才按需重建。连续队列 job 可复用同一 idle helper；consumer 每轮观察到队列为空且没有 pending cleanup 时关闭 stdin 并等待 reap，排队 job 在 active cleanup 期间取消或过期也不会遗留 idle helper。清理失败会保留 pending cleanup owner、拒绝新调用并把 renderer 固定为 closed，后续 close 重试同一 cleanup；成功前不释放 active process、pidfd、status FD 或 task 引用。不得把无法终止的 `/proc` 扫描放入共享默认线程池，也不得 fire-and-forget 后台任务。exchange 取消、两次 process wait、presence EOF 与 scanner 各有明确 timeout，已建立 execution 的总附加预算仍不超过 5 s。public 调用在 deadline 之外最多再附加该 cleanup budget；v1 不提供独立 total deadline。close 与并发 close 都等待同一 shield-protected shutdown/consumer/reap owner，不重复领取第二份 cleanup budget。

## Worker 和 IPC

父进程只调用 asyncio.create_subprocess_exec(..., start_new_session=True, close_fds=True)。每个 execution 先建立 host PID namespace 中的 outer sentinel，它同时是 session/PGID leader；父进程在任何 startup report 读取前立即打开 outer leader 的 pidfd。outer 随后依次创建 user namespace、写入 host euid/egid 到 namespace uid/gid 0 的单条映射、创建 mount namespace 并把根传播设为 private、再创建 PID namespace。以上任一步失败都在 authorization 前退出。成功后 outer fork inner keeper；keeper 成为新 PID namespace 的 PID 1。该 user namespace 中的 uid 0 仍映射到原 host UID，不扩大宿主权限；mount namespace 隔离新 user namespace 内可能获得的 mount capability。outer 留在 host PID namespace，在 fork 返回后立即对内层 keeper 执行 `pidfd_open`，再用 Unix socketpair 上的同一条 `sendmsg` 把 host keeper PID 报告与 `SCM_RIGHTS` keeper pidfd 一起传给 supervisor。supervisor 只绑定收到的 fd，不对 keeper 数字 PID 调用 `pidfd_open`。keeper 的 fork 结果在 outer wait/reap 前不可复用，因此 fd 创建与发送不依赖 supervisor 侧再次解析数字 PID。keeper pidfd 接收后的 deadline、双 anchor、NSpid 尾项与 execution namespace inode 验证组成同一启动事务；任一验证失败都关闭并撤销 keeper fd，授权前不会让 cleanup 把无效 fd 当作执行 owner。outer 在 authorization 前不会 wait/reap keeper。双 anchor 和 deadline 在 authorization 前再次验证，过期时绝不写授权字节。只有 outer 与 inner keeper 双 pidfd 都建立且身份验证成功后才授权 outer。outer 再通知 keeper；keeper 在 fork worker 前打开自己的 /proc/self/ns/pid 为 inheritable FD，fork/exec worker 后关闭自身副本，并通过 startup report 回报 worker-started。worker 通过该 namespace FD 证明自身属于 keeper 的 execution PID namespace，而不是在子 namespace 内用 host keeper PID 反查 /proc。outer、keeper 和 worker 保持同一 host PGID；stdio 由 keeper 与 worker 持有，status 由 keeper 独占。Linux 上任一 user/mount/PID namespace 或 pidfd 前提不满足时固定 unavailable 且不执行 worker；生产 root 进程必须使用 trusted launcher 降为已映射的非 root UID，直接 root 模式下若 uid_map 被 kernel/container policy 拒绝同样 fail closed。

startup report 读取使用 event-loop socket reader，不在 event loop 线程调用阻塞读取。keeper host PID 与 worker-started 标记都以同一 execution deadline 为界；readable callback 完成一次后忽略重复回调，避免关闭后的重复事件触发 InvalidStateError。Linux 的首个报告必须恰好携带一个 `SCM_RIGHTS` keeper pidfd；缺 fd、多个 fd、错误 cmsg、截断 cmsg、已关闭/无效 fd、非法 keeper PID、非法 marker、namespace init 验证失败或 authorization/binding 失败均固定映射 unavailable，非法接收 fd 会被关闭。达到 deadline 固定映射 public timeout；在完整 keeper PID 或 worker-started 标记前遇到 EOF 或短帧固定映射 unavailable。只有 outer/keeper pidfd binding 失败，或 authorization 尚未发出时失败，才承诺 zero-worker-exec。authorization 发出后、worker-started 返回前失败时，keeper 可能已经 fork/exec worker；此时仍承诺有界 cleanup 和 execution namespace membership、outer process 与 FD 回收，但允许 worker marker 已存在。生产 Linux 必须成功建立 user/mount/PID namespace 并由 outer 转移 keeper pidfd；缺失、失败或无效时均 fail closed，且没有生产 force-degrade 开关。非 Linux 开发环境不创建这些 namespace 或 pidfd，startup report 继续只传数字 keeper PID 并使用 presence FD，作为明确标注的开发降级。

首次 async context entry 先检查缓存的 host PID1 readiness，再以该实例 wall_time_seconds 建立 startup deadline；慢 detector 不阻塞 event loop，detector 自身失败固定 unavailable，跨过 deadline 固定 timeout，均 zero-spawn。admitted execution 在调用 create_subprocess_exec 前读取并验证 execution_deadline。直接执行缺失 deadline 固定返回 worker_crashed；初次检查已过期或在 PID1 身份重验返回后再次检查发现已过期，均固定返回 timeout。public 请求先做不阻塞的缓存 readiness 检查；fresh monitor 重验只在 admitted execution 的 spawn 边界执行一次，在线程中运行并由同一 execution deadline 限定。身份重验返回后、任何 process/task 创建前还会检查 job abort 与 future completion，调用方在重验窗口内取消的 job 固定 zero-spawn。spawn 成功后，process、exchange、abort waiter、stderr drain、pipe、namespace owner 与 active-process 状态都处于同一无条件 finally 范围。worker exit/status 与 stdout、writer 共同参与 first-completion 竞争：inner worker 已被 SIGKILL、但后代仍持有 stdout 时，exchange 立即按非零 worker status 分类 worker_crashed，不等待 stdout EOF 或 execution timeout；后续 consumer-owned cleanup 再销毁 namespace owner 并回收后代。

request 由小型 JSON header 和原始二进制 length-prefixed parts 组成。header 最大 16 KiB；part 行格式为 S <bytes> 或 I <bytes>，后接恰好该长度的原始字节。S 可重复分块且允许合法空源 S 0，I 只允许 render 且不能为空，最终以 Z 结束。8 KiB 是编码完成后的最终 S/I payload bytes 上限，不含 part header；source 编码在 UTF-8 codepoint 边界切分，JSON encoder 在严格预算内累计并最多每 8 KiB 产生一个 part，一次 write 同时提交 part header 与 payload，再执行该 part 的一次有界 drain。密集标量 JSON 不得逐 token 生成 part 或逐 token drain；合法的 1 MiB `[0, 0, ...]` 输入必须在线性编码、约 128 个 part 内完成，而不是膨胀为约 5 MiB wire 或百万次 drain。worker 在独立进程内重新解码并验证完整预算。header/part 之外的累计 wire bytes 仍受 IPC 总预算约束。

响应是以换行分隔的 JSON frame：

- {"event":"result","value":...}：parse 或 compile 的唯一终帧。
- {"event":"start"}、零到多个 {"event":"chunk","data":"..."}、{"event":"end"}：render 状态机。
- {"event":"error","code":"..."}：稳定错误终帧；内部可选 cause 只允许 cpu 或 memory_exhausted。

响应 decoder 对 worker 输出执行与非有限 JSON 预检相同的数值约束，拒绝 `NaN`、`Infinity` 和溢出为无穷的指数数字；同时递归检查 frame 中全部 string key/value 可编码为 UTF-8，拒绝孤立 UTF-16 surrogate。损坏或自定义 worker 的 result 与 chunk 路径都抛 ProtocolFailure，并稳定映射 `worker_crashed`，不能泄漏 UnicodeEncodeError 或误映射 `unavailable`。正常请求/network input 由 request writer 在严格流式预算编码中拒绝同类值；writer 失败时不会发送 END 标记，worker 不执行 operation。

supervisor 流式读取 stdout，累计 wire bytes 超过 ipc_bytes、render 累计输出超过 output_bytes、出现错误事件、额外帧、无终帧或畸形 JSON 时立即停止读取并进入下面的 consumer-owned cleanup。响应缓冲使用 bytearray 并从上一次已扫描位置继续查找换行，单个最大帧的累积、查找和切分保持线性，不在每个 8 KiB read 后复制并重扫全部前缀。stderr 同时并发 drain，但只丢弃，不进入异常或日志。worker 端也独立累计 render 输出，避免只依赖父进程事后检查。

process/settle cleanup 对成功、异常、超时、取消和 close 都只有一个 consumer-owned owner，public close 通过单一 shield task 等待该 owner。Linux cleanup 的组所有权终止信号只使用不可变 pidfd 信号：先向 inner keeper pidfd 发 SIGKILL，使 PID namespace owner destruction 回收 worker/后代；再向仍 live 的 outer pidfd 发 SIGKILL。探活与信号之间任意 anchor 退出都不会退化为数字 PGID，因为代码从不调用 killpg。keeper 只有在 identity 验证成功后才保留在 owner 中；身份验证失败的 fd 会在 cleanup 前关闭并清除，因此该 cleanup 只处理 outer anchor。该约束针对组所有权终止；process.wait 超时后的直接 outer child fallback 见下。pidfd_send_signal 的 ESRCH 视为进程已退出；pidfd API 缺失、PermissionError 或其他控制错误显式失败；若替代直接 child kill 后最终确认 group gone，则 cleanup 成功并关闭 owner，否则异常保留 owner 供重试。父进程在 authorization 前记录 keeper 的 PID namespace inode；presence EOF 后 cleanup 只通过上述 deadline-bounded scanner helper 检查同 inode 的成员直到清空，再确认执行树已消失。scanner 正常返回 gone/present，异常协议显式失败；timeout 或 cancel 时父进程 kill 并 reap helper，之后下一次检查建立新 helper。consumer 在每轮 job 前后观察队列；队列为空即关闭 idle helper，即使排队项是在 active cleanup 期间被取消或过期移除，后续 job 会在需要时重建 helper。close 的 shutdown task 也会无条件关闭它。因此 outer 单独死亡但 keeper 存活、或 keeper 单独死亡但 outer 仍存在时都能进入有界清理，也不会按复用后的数字 PGID 发信号。

outer 与 keeper pidfd 都报 HUP 时，内层 PID namespace init 已被销毁，kernel 会销毁该 namespace 的全部剩余成员。cleanup 将该状态标记为 namespace-owner-destroyed，只等待 waiter/后代继承的 presence FD EOF；它不对数字 PGID 发信号或做存在性探测，而是按已记录的 PID namespace inode 只读检查剩余成员。存在可信 anchor 时，pidfd SIGKILL 后 cleanup 先取消 exchange、关闭父端 subprocess transport/pipes，再 wait/reap outer，并等待 presence EOF。每次 process.wait() 都由明确 timeout 限定；首次超时会再次对尚未 reap 的直接 outer child 调 process.kill()，关闭 transport 并做一次有界等待，仍不能回收时显式抛出 ProcessGroupCleanupError，绝不无界等待。该 fallback 不是 killpg，也不查找或使用数字 PGID。Linux 实现没有 identity-unknown 或 numeric-PGID fallback。

若 spawn 在 group owner 建立前失败，cleanup 只对直接 outer child 执行相同的 wait/reap 并保留重试上下文；不因 owner 缺失写死不可恢复错误。

不允许由共享 supervisor 进程调用 PR_SET_CHILD_SUBREAPER 作为替代。该操作会接管非 renderer orphan，并与宿主其他 worker 的 waitpid/signal 语义冲突。per-operation proxy reaper 又无法在不扩大故障域和进程状态机的前提下满足最小实现，因此 v1 选择经检测的宿主 PID 1 reaper 前置条件。

CPU soft limit 为 1 s，hard backstop 为 2 s；SIGXCPU handler 写入 cause=cpu 的 resource_exhausted 终帧后退出。外部 SIGKILL 或非零退出映射为 worker_crashed。

## YAML 规则

1. 先以 SafeLoader event stream 计费 source 字节、深度、节点和 alias。
2. 通过 SafeLoader 节点图在构造 Python 值前计算 alias 解引用后的展开访问预算；每次复用都重走后代，不以全局 seen 集合跳过。active 栈检测直接或间接递归 alias。
3. 构造后只接受 JSON 兼容 string、有限 number、bool、null、list 和键全为字符串的 object。
4. merge 只按 mapping key 的 tag:yaml.org,2002:merge 和 key 位置拒绝；值位置或 quoted key 的合法字符串 << 保留。
5. 不注册自定义 constructor，不放宽 timestamp、binary、set、非字符串键或其他 SafeLoader 类型。构造阶段 ValueError/OverflowError 稳定映射 invalid_config。

## Jinja 规则

环境固定为 SandboxedEnvironment + StrictUndefined + autoescape=False。默认 globals、filters、tests 全部清空后仅登记：

- filters：default、length、string、trim
- tests：boolean、defined、mapping、none、number、sequence、string、undefined

禁止 import/include/extends/from import/macro/call/set/with、AST 捕获 FilterBlock/CallBlock/Macro/SetBlock、函数调用、集合字面量、算术和显式 concat、join/replace 等放大 filter、私有名、dunder 属性、私有/非字面量下标键。string/default/trim 只在普通 expression filter 位置允许；FilterBlock 会在输出预算检查前物化内部生成流，因此一律 invalid_config。自定义 SandboxedEnvironment 只允许读取 dict 实际 string 字段和 list 常量下标；list/str/number 不暴露 method 对象，LoopContext 只允许 index/index0/revindex/revindex0/first/last/length。模板不能访问文件、网络、子进程、Python 对象或构造动态集合。

Jinja 3.1 不保证引擎内部绝对流式；本协议通过禁止已知 capture/放大构造，使普通 loops 输出按 Jinja generate chunk 返回，并可由 worker/supervisor 在预算处中断。单个合法 JSON scalar 仍可能先形成不超过 input_bytes 的字符串，worker/ supervisor 在 output/IPC 超限时销毁整个 worker。该相对输入上界是明确行为边界，不当作 Jinja 内部绝对流式保证。parser、compile 或 generate 侧 RecursionError 稳定映射 invalid_config，其他 RuntimeError 不被该分类吞掉。

## Linux 资源保护

生产目标为 Linux。部署必须使用实际提供 `os.pidfd_open` 与 `os.memfd_create` 的 Python 3.12.12 发行物。仓库设置 `python-preference = "system"`，CI 固定在 `ubuntu-24.04`，先用 `actions/setup-python` 安装固定 Python，再安装 uv；官方 `python:3.12.12-slim` 容器是等价 Linux 验证基线。uv 的 python-build-standalone aarch64 artifact `cpython-3.12.12-linux-aarch64-gnu` 实测缺少两项 API，不得作为 Linux renderer 运行物；Linux capability 测试在启动 worker 前拒绝该回退，不存在应用内 shim 或静默降级。

部署必须使本服务位于可信的 PID 1 reaper 下。systemd 正常作为 PID 1 的发行版满足要求；Docker CLI 必须使用 `docker run --init` 启动，使容器的 PID 1 是 docker-init/tini（当前实测 `/usr/sbin/docker-init`）。Kubernetes 或其他运行器必须明确验证其 PID 1 是下文认可的 init/reaper。

PID1 为 root、服务为非 root 时，部署必须先用 trusted launcher 启动服务。该入口是内部 root 运维命令，不是公开产品 CLI；最小命令形态为 `python -m ars.plugin_runtime.l1.renderer.launcher --uid <uid> --gid <gid> -- <service-command>`；launcher 必须以 root 启动，在 root PID1 下读取身份、启动并等待 root identity monitor ready，再丢弃 supplementary groups、切换 gid/uid、启用 no_new_privs 并 exec 服务。已经以非 root 运行的 launcher 会明确启动失败，避免产生 owner 非 root、monitor peer 非 root 的不可用身份。该场景要求 launcher 阶段具备执行其目标降权所需的 CAP_SETGID/CAP_SETUID，但不要求服务具备读取 `/proc/1/exe` 或 `CAP_SYS_PTRACE` 的权限；renderer 本身不需要这些 launcher capability。sealed identity FD 必须继续传给 renderer worker，任何缺失、截断、未封存、owner 非 root、monitor 不可达或 namespace/starttime/当前 executable 不匹配的传递身份都 fail closed。

认可的可执行文件 basename 为 systemd、init、docker-init、tini、dumb-init、catatonit、s6-svscan、runit、runsvdir。其 `exe` 解析后的真实父目录必须精确属于 `/bin`、`/sbin`、`/usr/bin`、`/usr/sbin`、`/usr/lib/systemd`、`/dev` 或 `/command`。可执行文件必须是 root 所有的普通文件，不能带 `(deleted)`，且 mode 的 group/world write 位必须为零。python、sh、名称伪装或不可信目录中的同名程序都不会被视为 reaper，也没有 force-degrade 环境开关。直接读取路径在构造时缓存 path/device/inode/mode/uid、PID namespace inode 和 PID1 starttime，并在每次 spawn 前重新读取当前 `/proc/1/exe` 后比较完整身份；trusted-launcher 路径把静态缓存作为 monitor 签发基线，每次重验由 root monitor fresh 读取当前 executable 后比较，因此 PID 1 exec、namespace 变化、starttime 变化或文件身份变化后均返回 unavailable。PID1 starttime 的合法整数形式包含 `0`；launcher 对 starttime、namespace inode、nonce、monitor socket 与 executable identity 仍逐项全量比较。

worker 在读取并解码 request、完成 Jinja 相关模块预热后应用：

- RLIMIT_CPU soft 1 s、hard 2 s backstop，以及 RLIMIT_AS、RLIMIT_FSIZE、RLIMIT_NOFILE；任何继承 hard 更严格时取更小值，任何继承 soft 更严格时原值保留，绝不把父进程限制放宽
- PR_SET_NO_NEW_PRIVS
- Classic BPF seccomp deny-list：socket/connect/...、open/openat/openat2、clone/fork/vfork/execve/execveat
- start_new_session=True、独立进程组、close-on-exec/close_fds
- execution namespace FD 与宿主 PID1 readiness 双门禁；Linux 缺失时 worker 在 _handle 前返回 unavailable

worker sandbox 初始化对 execution namespace 只验证一次：inner keeper 继承的 PID namespace FD 必须与 /proc/self/ns/pid inode 相同，/proc/self/status 的 namespace PID 不得为 1，/proc/1/status 仍须呈现 namespace init。宿主 PID1 身份由父 supervisor 在 spawn 边界验证；worker 不在子 namespace 内用 host keeper PID 反查 /proc，也不把 inner keeper 当作生产宿主 reaper。

detect_sandbox_capabilities() 与 --sandbox-report 报告 execution namespace/PID1、rlimit、no_new_privs、seccomp 和文件/网络/进程隔离。真实 Linux 证据覆盖 UID 1000 下 NEWUSER→uid/gid map→NEWNS private root→NEWPID、outer/keeper/worker 身份、双 anchor SIGKILL 后内核回收整棵 namespace、worker 的 namespace FD inode、/proc/self NSpid 与父 mount /proc 视图、no-init、伪 PID1、双锚故障、keeper 单杀、authorization 前后慢启动、多级后代、并发/重复 close 与 FD/PGID 回收。

`--sandbox-report` 的 fork 探针以返回值区分父子路径：子进程得到 0 后静默 `_exit(0)`，不执行报告序列化；父进程得到正 PID 后等待该子进程，随后只输出一份 JSON 报告。worker exit-status readable callback 在 future 已完成或取消后忽略迟到事件，因此 close/cleanup 取消 reader 不会产生 `InvalidStateError`，后续独立 reader 仍可正常完成。

以下控制当前没有实现，不得报告 PASS：

- network namespace、只读根、私有 tmp、bubblewrap：UNCOVERED；per-execution user/mount/PID namespace 已由真实 Linux 回归覆盖
- worker 看到的 host /proc 保持父 mount 视图，不重新挂载；每执行单元独立宿主 UID/GID：UNCOVERED
- 完整 allowlist seccomp：当前是 deny-list；UNCOVERED
- 128 个 scanner 同时冷启动的容量与延迟 SLA：UNCOVERED；现有证据仅覆盖单 renderer 的有界冷启动、超时、取消与重建，不得将单实例 heartbeat 或性能探针解释为并发冷启动容量修复。
- macOS 上的 Linux rlimit/namespace/seccomp：UNCOVERED，只可用于本地功能与进程组测试

Linux worker 自身强制 production fail-closed：宿主 PID1 reaper、execution namespace FD、rlimit、address space、CPU、no_new_privs、seccomp 任一缺失即返回 unavailable，且不执行 operation。非 Linux 可明确以开发降级运行，不暴露生产 force-degrade 开关。真实 arm64 Docker 条件 seccomp 拒绝 PR_GET_NO_NEW_PRIVS 的负向测试验证该门禁。部署门禁也必须拒绝未知 PID 1；应用层遗漏 --init 时失败为 unavailable，而不是静默遗留 PGID。

GitHub-hosted runner 的 PID 1 不属于本协议认可的生产 reaper，且 hosted kernel 可能不提供 unprivileged user/mount/PID namespace，因此不能据此证明生产 ready。测试适配仅在 GITHUB_ACTIONS=true 且真实 capability 不可用时启用：可替代 PID1 readiness，并在 unshare 探测实际失败时给默认 sentinel 使用仅测试的 namespace-free 行为程序。适配保留真实 `os.pidfd_open`；缺少 pidfd 时固定失败，绝不合成 descriptor。适配不读取 ARS_* 生产绕过变量且不存在于 src/**；真实 namespace、pidfd、kill 与回收语义只由显式 Linux 证据验收。

## 依赖

- PyYAML：SafeLoader event/node 解析；不添加 constructor。
- Jinja2：SandboxedEnvironment 和 AST；只使用显式 allowlist。
- types-PyYAML：静态类型检查。
- pytest-asyncio：真实异步 supervisor、cancel/close/queue 态机测试；已在 dev 依赖组中。

依赖变更必须锁入 uv.lock，在 PR 中说明用途、许可证和安全约束。

## 回滚

renderer 没有持久状态或本地唯一事实。回滚时：

1. 停止向新实例发送请求并对现有实例调用 close()，确保 execution namespace、worker 与 PGID 被回收。
2. 将 L1 executor 路由切回上一个已验证 renderer 版本；旧 CompiledTemplate 不跨进程版本迁移，重新编译。
3. 回退代码、依赖锁、协议文档和 CHANGELOG 到同一 release。
4. 用真实 Linux UID 1000 重新运行 namespace 建立失败、双 anchor、kill、rlimit、seccomp 和 FD/PGID 回收门禁后才恢复流量。

损坏 revision 不能替换上一已验证指针；在途调用只按旧 revision 完成或被安全撤销。
