# 贡献指南

## 开始之前

- 缺陷修复、文档改进和小范围变更可直接创建 Issue 或 Pull Request。
- 新增资源类型、重大重构、新依赖或破坏性变化，请先通过 Issue 讨论目标、方案和兼容性影响。
- 安全漏洞请勿通过公开 Issue 或 Pull Request 披露，先查看 [SECURITY.md](SECURITY.md)。

## 本地开发

服务端环境要求为 Python 3.12 和 uv，`.python-version` 固定补丁版本；Web 端要求 Node.js 22.12+ 和 npm 11。在项目根目录执行：

```bash
uv sync --locked
uv run uvicorn ars.main:app --reload
```

Web 端依赖和开发服务器从 `web/` 目录启动：

```bash
cd web
npm ci
npm run dev
```

真实 Web 会话必须经 Foundation OIDC SSO 与同源 ARS BFF 建立；本地 Vite 不提供可冒充生产的身份或权限。

提交前按变更范围执行并如实记录验证结果：

```bash
uv run ruff check .
uv run ruff format --check .
uv run ty check
uv run lint-imports
uv run python scripts/check_module_size.py src --max-lines 400
uv run pytest
uv build
```

涉及 `web/` 的变更还必须执行：

```bash
cd web
npm run lint
npm run typecheck
npm run test
npm run build
npm run test:browser
```

`npm run build` 同时生成 standalone WebUI 与 Portal Module Federation remote，并对两个产物执行入口一致性和 HTTP smoke。`npm run test:browser` 先重建 standalone/Portal，再从 production `main.tsx` 与构建后 `remoteEntry.js` 的真实宿主入口检查桌面、移动、连续任务查询、控制台、网络、溢出、重叠和宿主 CSS 隔离。

浏览器截图默认写入系统临时目录，普通 clone 不产生未跟踪证据文件。需要长期保留时使用 `WP253_EVIDENCE_DIR=/absolute/path npm run test:browser` 指定显式目录。

`uv run pytest` 同时运行分支覆盖率、Gherkin 场景和 import-linter 负向验证；`src` 的 statement 与 branch 覆盖率门槛均为 100%，实际数量随代码变化，PR 应记录本次真实结果而不是引用旧行数。依赖方向另由 `uv run lint-imports` 在正向配置上验证。

夜间定时和手动 `full` 工作流先由 prepare job 生成全量 mutants、采集一次完整 stats、运行并记录完整 clean suite 的测试数，再上传 baseline 及其文件清单（路径与字节数）并按其中的精确 mutant 名称分片运行。定时任务固定使用 48 shards 与 `max-parallel: 8`，mutation job 的单 job 超时上限为 90 分钟；每个 shard 在 clean 前逐项对账 baseline 文件清单与 `also_copy` 资产，缺失、额外或大小不符即失败；随后在 mutmut clean stage 内运行完整 clean suite，实际测试数必须与 prepare 基线一致，并在 patched clean 成功当下记录 patch 命中标记、被替换方法、测试数与时间戳，成功后才允许内置 clean 成为 no-op，避免测试子集改变顺序或共享状态，再只对分配到的 mutants 运行其精确关联测试。每个 shard 的紧凑 JSON 结果以 artifact 落盘。mutation 结束后，collector 只按严格证据把失败归为三类：平台中止（mutation job 为 `failure`/`cancelled`、`Run mutation shard` 的 step conclusion 恰为 `cancelled`、日志含精确 runner shutdown signal、无 job timeout 标记、前置步骤与 patched clean 审计成功、annotations 除平台消息外无其它 failure、upload step 结论在 `ALLOWED_UPLOAD_CONCLUSIONS`（`skipped`/`success`/`cancelled`，缺结论即拒绝）内、且无代码、clean、patch 或 result 错误）、runner 失联（mutation job 为 `failure`/`cancelled`、`Run mutation shard` 已启动且 step conclusion 为 null（runner 失联后 step 也可能被记为 `failure`，此时必须同时具备失联 annotation 与 job 日志 HTTP 404，否则仍按无法分类 fail closed）、无 job timeout 标记且时长未达 90 分钟上限、前置步骤全部成功、annotations 除平台消息外无其它 failure、且至少具备 `The hosted runner lost communication with the server.` annotation 或 job 日志 HTTP 404 之一；日志可得时仍须通过脚本、clean、patch、result 错误与 patched clean 审计检查，日志不可得时按证据受限记录 `log_available=false` 与 `clean_audit=null`；无论日志是否可得，前置步骤 allowlist、upload 结论与非平台 failure annotation 的拒绝原因同样生效，日志可得时与日志检查结果合并判定；upload step 结论允许集合为 `PENDING_UPLOAD_CONCLUSIONS`，即在 `ALLOWED_UPLOAD_CONCLUSIONS` 之外另含缺结论，缺结论放行）与 job 超时（annotations 含精确 `The job has exceeded the maximum execution time of 1h30m0s`、除该平台超时 annotation 外 annotations 无其它 failure、job 时长达到 90 分钟上限、日志不含 runner shutdown signal、前置步骤与 patched clean 审计成功、且无代码、clean、patch 或 result 错误）；三类分类中的「前置步骤成功」按精确 allowlist 判定：run step 之前的步骤必须全部 success，唯一例外是步骤名恰为 `Overlay dispatched probe scripts` 且 conclusion 恰为 `skipped`（该步骤只在手动 replay 的 overlay 分支执行，定时与手动 full 下按设计不执行）；该步骤为 failure、cancelled 或缺结论，以及任何其它前置步骤为 skipped、failure、cancelled 或缺结论，仍视为前置步骤未成功并拒绝。三个分类分支对非平台 failure annotation 的检查一致，每条分支只豁免自己预期的平台 annotation（超时分支豁免 GitHub 自身的超时 annotation，其时长 token 另由超时校验）。分类只依据正面证据：无 verdict、步骤缺结论或作业失败都不能推断为 mutant 挂起、未执行或平台事件，早于 mutant 阶段的失败（例如 clean stage 的 baseline 文件缺失）在可由步骤结论、日志内容或非平台 failure annotation 正面证据确认时不可重试；若 job 日志不可得且只有失联 annotation，clean stage 早期失败与 runner 失联不可区分，按平台失联处理——这是已知边界，尚未解决。任一条件不满足即无法分类，整次运行 fail closed。补跑改为最多 3 轮（`MAX_RECOVERY_ROUNDS=3`）：每轮 collector 只对尚未取得结果的 shard 分类其最新一次尝试，轮次是否继续由 collector 依据剩余未取得结果的 shard 与剩余预算判定（上一轮补跑 job 部分失败时仍进入下一轮；上一轮补跑全部成功时下一轮 collector 产出空计划并成功退出，retry/split job 与更后面的轮次自然跳过，不产生空 matrix），每轮最多 16 个平台中止或 runner 失联 shard 原样重试、最多 6 个超时 shard 各拆分为 4 个子分片（子分片数量允许范围为 2–4，固定取上限），所有轮次累计补跑 job 不超过 96（`MAX_RECOVERY_JOBS`），同一 shard 最多补跑 3 次；子分片再次遇到平台中止时整 shard 重新拆分，子分片超时不支持再次拆分并 fail closed；retry 与 split 作业都沿用同一 run 的 baseline/plan、同一 shard 脚本、`max-parallel: 8` 与 90 分钟上限并按轮次产出独立 artifact；超过任一上限、无法分类或最后一轮补跑 job 未全部成功时 verdict 仍 fail closed；本应运行的任一 collector 轮次失败（含预算耗尽或 plan 无效）时 verdict 同样 fail closed 并打印该轮 plan 的 errors，预算耗尽错误带 `[budget-exhausted]` 前缀。verdict 下载原始与全部轮次的补跑 artifact，每个 shard 只采用最高轮次的结果并忽略更早轮次与原始 artifact；每轮 recovery artifact 集合只放行「该轮 job 失败且已通过平台中止或 runner 失联证据校验」的单元（证据必须来自后续轮次 plan 中通过 verify_retry_record / verify_split_record 的失败记录，artifact 缺失本身不构成放行依据），被采用为最终来源的单元缺 artifact 仍然显式失败，额外与未知文件仍然拒绝，随后严格核对片数、run/head/tree/baseline/plan/manifest/retry-plan digest、clean patch 命中、每片与每个子分片的命名集合、缺片、重复、额外结果和未完成状态后才生成完整 verdict。另有 `watch_mutation_run` job 与 collector 复用同一分类逻辑（单一事实来源）：base 或补跑分片出现不可重试失败（真实脚本错误、clean 审计失败、patch 未命中、结果校验失败、命名或 digest 不匹配等）时先上传证据再取消整个 run，不等待其余分片结束；可重试失败（平台中止、runner 失联、job 超时）不触发取消，由后续轮次吸收；该 job 只申请 `contents: read` 与 `actions: write`（后者仅用于取消 run）。artifact 保留 1 天。手动 `smoke` 只抽样 32 个 mutants 验证分片与汇总机制，并因覆盖不全故意失败，不能作为 verdict。变异测试不阻塞 PR，但需如实记录并人工审查存活变异体。`mutmut` 会复制测试直接读取的仓库资产，并排除 MCP 自动生成代码的变异注入；生成一致性与 drift 测试仍完整执行。本地仍可使用 `uv run mutmut run` 与 `uv run mutmut results` 运行未分片的全量流程。每个 shard 运行期间把逐 mutant 进度、失败时刻的在途 mutant 名称与资源快照写入 `mutation-results/probe/`，并每 120 秒发出一次 notice annotation 心跳：runner 失败时由既有 upload step 上传部分证据，runner 被平台杀死时仍可从 check-run annotations 取回最后一次心跳；探针主进程保持单线程（clean stage 与 ForkRunner 都会 fork 子进程，父进程存在后台线程会让子进程继承被持有的锁），心跳由双 fork 的独立进程承担且不是 shard 进程的子进程（ForkRunner 用 `os.wait()` 回收任意子进程）；探针只记录，不改变 mutant 覆盖、verdict 语义与既有 artifact 集合校验。shard 作业在启动 mutmut 前把 `mutation-results/` 与 `mutation-recovery/` 登记为本 clone 的 `.git/info/exclude` 本地忽略项，避免探针 progress、shard 结果与补跑计划被 mutmut 的依赖变更检测（`git diff` 加未跟踪文件）判为变更，而在作业内触发 `on_dependency_change = "rerun"` 的全量 stats 重采集；手动 `replay` 模式复用指定 run 的 baseline 与 shard plan 真实分片定义只重放指定 shard，shard job 检出该 baseline 的 head 后把本次 dispatch 的 tarball 解压到仓库工作树之外（`$RUNNER_TEMP/dispatched`）并只把 `scripts/` 覆盖进仓库，不生成新分片、不进入补跑轮次与 verdict。

## 提交变更

1. 从最新的 `main` 创建短生命周期分支，使用 `feat/...`、`fix/...`、`docs/...` 等可读名称。
2. 保持变更聚焦，只包含解决当前问题所需的修改，并补充必要的测试和文档。
3. 用户可见的变化应更新 [CHANGELOG.md](CHANGELOG.md) 的 `Unreleased` 部分。
4. 提交前自审完整 diff，不包含敏感信息、无关文件或无法解释的生成物。
5. 提交 PR 前完成文档影响分析，并在同一 PR 更新受影响的设计、使用、迁移和协作文档；未同步受影响文档的 PR 不视为完成。安装、配置、公开入口和流程均未变化时，应说明对应文档无需修改的理由。

## Pull Request

当前唯一交付平台为 GitHub。历史 Gitea 仓库、分支、提交、Pull Request 与运行记录仅作审计历史保留，不再接受合并；新的 Issue、Pull Request、CI 与评审均在 GitHub 进行。

1. 按模板说明背景、主要变更、实际验证结果及影响与风险，并关联相关 Issue。
2. PR 标题和 squash merge 后的最终提交标题必须遵循 Conventional Commits，例如 `feat: 添加资源查询接口`、`fix: 修正健康检查响应`。分支内的临时提交无需为匹配最终标题反复改写历史。
3. 个人维护阶段由维护者自审后合并，不伪造他人批准；多人协作后，至少由一名非作者评审通过再合并。
4. `main` 已启用 GitHub 分支保护：所有变更必须经 Pull Request 合并，禁止 force push 与删除，管理员不能绕过；合并前必须通过 GitHub Actions 的 `check`（`CI` 工作流）且分支须与 `main` 保持最新。AI PR Review 不是必需检查。
5. 使用 squash merge 保持主分支历史清晰，合并后删除来源短分支，并更新或关闭关联 Issue。

## 自动 PR 审查

- CI 与 Quality Nightly 的 `actions/checkout`、`actions/setup-python`、`astral-sh/setup-uv`、`actions/upload-artifact`、`actions/download-artifact` 固定到从官方仓库解析出的 immutable commit SHA；版本标签只作注释。
- 现有 CI 对 PR 执行 Ruff 静态检查、格式检查、`ty` 类型检查、import-linter、模块大小检查、测试与构建；AI Review 不重复替代这些检查。
- AI Review 使用 PR-Agent `v0.50.0`，运行镜像固定为 `pragent/pr-agent@sha256:548e894a88071180832b2f4233f734d0acd0db1a879e2fcbaa70bac8b8372ebe`；不再使用滚动 `github_action` 标签。自动触发只执行 `/review` 并更新持久评论，不自动生成描述、修改建议或批准合并。
- 同一仓库的非草稿 PR 在打开、更新和转为就绪时自动审查；可在任意 PR（包括 fork）评论 `/review`、`/describe`、`/improve`、`/ask "问题"` 手动触发，但评论者必须实时具有 `admin`、`maintain` 或 `write` collaborator 权限，权限查询失败时 fail closed 并跳过。fork PR 不自动审查。
- 配置仓库 Actions secrets：`OPENAI_API_KEY` 为必需项且无默认值，`AI_REVIEW_BASE_URL` 默认为 `https://api.openai.com/v1`，`AI_REVIEW_MODEL` 默认为 `gpt-6-astra`，`AI_REVIEW_MAX_INPUT_TOKENS` 默认为当前模型已验证的 `1000000`（1M）输入 token 上限。未配置 API Key 时，工作流记录 notice 并跳过 PR-Agent，不会失败。
- 工作流将 `AI_REVIEW_MAX_INPUT_TOKENS` 映射为 `config.custom_model_max_tokens`，用于补足 PR-Agent 内置限额表和 LiteLLM 元数据中缺失的模型输入上限；更换模型或端点时必须同步核实并调整。`config.max_model_tokens` 只能进一步限制已解析的输入预算，不能代替模型能力配置；不要猜测模型限额。
- 常规 `/review` 的输入提示词预算由 `AI_REVIEW_PROMPT_TOKEN_BUDGET` 配置，默认为 `100000`（100k），映射为 `config.max_model_tokens`。可按调用成本、时延和审查质量调整；它不是输出上限，也不会提高模型自身能力上限。
- 单次模型响应的输出预算由 GitHub Actions secret `AI_REVIEW_MAX_OUTPUT_TOKEN`（单数）配置，并映射为 `config.max_output_tokens`；它是包含 reasoning 与可见回答在内的输出 token 上限，当前 `gpt-6-astra` 支持的正整数范围为 `1..128000`。工作流只按名称引用该 secret，不读取、打印或回显其值，并在进入 PR-Agent 前对未配置或为空的 secret 通过 `|| '64000'` 回退 `64000`。固定 PR-Agent v0.50.0 内部对 `1..4095` 的合法正整数记录 warning 后提升到 `4096`；对数值 `0`、字符串 `"0"` 或空字符串静默按未设置处理，不进入 warning 分支；对负数与非整数（例如 `-1`、`64k`）记录 warning 后按未设置处理；上述未设置路径均不发送显式输出上限而由 provider 默认值决定。它对 `4096..128000` 保留原值，也不会把超过模型能力的值裁剪到 `128000`，超限值会原样传给 provider 并可能被拒绝。因此 secret 必须是 `1..128000` 内的十进制整数，非法非空配置不会被 PR-Agent 当作 fail-closed 错误。该值不是输入提示词预算或模型输入能力上限：输入提示词仍由 `AI_REVIEW_PROMPT_TOKEN_BUDGET` / `config.max_model_tokens` 控制，模型输入能力仍由 `AI_REVIEW_MAX_INPUT_TOKENS` / `config.custom_model_max_tokens` 声明。它与 `90` 分钟 Job 超时、默认 `3600` 秒单次请求超时相互独立：timeout 只限制等待时间，provider 已因输出预算耗尽返回 `finish_reason=length` 时，延长 timeout 不会产生可见回答。更换模型或端点时必须复核模型输出上限、reasoning 是否计入输出预算及 PR-Agent 的参数映射。
- 评审模型的 reasoning effort 通过固定 PR-Agent v0.50.0 的 `config.reasoning_effort` 配置，由非敏感仓库 Actions 变量 `AI_REVIEW_REASONING_EFFORT` 设置，未配置或为空时默认 `medium`。官方接受的精确小写值为 `none`、`minimal`、`low`、`medium`、`high`、`xhigh`、`max`；默认模型 `gpt-6-astra` 会将 `low`、`medium`、`high`、`xhigh`、`max` 传给 LiteLLM，把 `none`、`minimal` 钳制为 `low`，空字符串、大小写不符、带空白或其它未知值记录 warning 后回落到 `medium`，不会 fail closed。更换模型或端点时必须重新核实可选档位和 provider 行为。
- `review` 任务默认超时为 `90` 分钟。可通过仓库 Actions 变量 `AI_REVIEW_TIMEOUT_MINUTES` 设置正整数分钟数覆盖默认值；该配置不是敏感信息，无需存入 Secrets。
- 单次模型请求默认超时为 `3600` 秒（60 分钟），可通过仓库 Actions 变量 `AI_REVIEW_MODEL_TIMEOUT_SECONDS` 设置正整数秒数覆盖默认值，映射为 `config.ai_timeout`。它与 GitHub Job 超时独立；同模型超时后不重试，避免外层 Job 先于后续处理终止。若需覆盖完整的默认 `3600` 秒请求及后续处理，`AI_REVIEW_TIMEOUT_MINUTES` 必须大于 `60` 分钟；默认 `90` 分钟为后续处理预留 `30` 分钟。该 Job timeout 仍是整个 job 的硬上界，新增的 length 同模型重试与既有 provider 拒绝重试都共享它，不会为每次尝试另行增加 90 分钟：length 路径的名义最坏窗口为 `2 × 3600` 秒，provider 拒绝路径还允许更多尝试，因此默认 90 分钟可能在全部允许的重试或后续清理完成前终止 job。该提前终止仍 fail closed，且不会自动 rerun；若运维策略要求完整容纳名义重试窗口与后续处理，必须在获授权后显式提高 `AI_REVIEW_TIMEOUT_MINUTES`，本次配置不改变默认值。
- 固定 PR-Agent `v0.50.0` 镜像原生提供 `config.retry_same_model_on_length` 与 `config.num_retries`。工作流显式设置前者为 `true`、后者为 `4`：provider 因输出预算耗尽返回空 content 且 `finish_reason=length` 时，PR-Agent 的 `MODEL_RETRIES=2` 将同模型尝试限制为初始 1 次加至多 1 次重试；provider 拒绝请求（包括 429、5xx 或连接拒绝）时，由 `config.num_retries=4` 限制为初始 1 次加至多 4 次重试。`config.retry_same_model_on_timeout` 保持 `false`，timeout 不启用同模型重试；`config.fallback_models=[]` 保持无 fallback，所有重试路径均有界，不触发 GitHub 自动 rerun，也不改变模型、输出预算、reasoning effort、审批、finding 或 verdict 的配置语义。
- length 同模型重试只给 provider 一次额外机会；重试耗尽或仍返回空 content 时，AI Review 仍可最终 fail closed。回退时移除 `config.retry_same_model_on_length` 即可恢复原先不做 length 同模型重试的行为；`config.num_retries=4` 显式固定了原镜像默认值，防止默认值漂移。
- 工作流以受控 force-streaming 适配 OpenAI 兼容端点的非流式响应规范化边界：设置 `litellm.custom_llm_provider: openai`、`litellm.force_streaming_custom_llm_provider: openai`，并以与 `OPENAI__API_BASE` 相同的运行时表达式经 `toJSON` 构造单元素 `litellm.force_streaming_api_base_substrings` 列表，默认值同为 `https://api.openai.com/v1`。模型前缀只参与解析 request provider；force hook 先比较非空的显式 custom provider 与 force provider，再要求 api_base 命中子串，因此只配置 force provider 与子串不会命中。该列表未硬编码或猜测生产域名，工作流不打印其值或 Secret；通过 `toJSON` 可安全保留端点值中的引号并保持默认回退一致。
- 命中后 PR-Agent 只对匹配的 OpenAI provider 请求发送 `stream=true` 与 `stream_options.include_usage=true`；模型、输出预算、reasoning effort、fallback、权限、审批与 finding/verdict 语义不变。PR-Agent v0.50.0 的流式路径在空 content 且 `finish_reason=length` 时仍抛 `EmptyTruncatedResponseError`；启流只改变响应传输与 usage 聚合，不能保证解决真实输出预算耗尽。该配置由固定镜像与仅回环 mock 验证，合并后下一次真实 AI Review 才是真实 provider 验证，失败即停。回退时移除这三项 `litellm.*` 配置即可恢复原有非流式路径；更换模型或 `AI_REVIEW_BASE_URL` 端点后必须重新核对 provider、base 匹配与流式兼容性。
- 工作流在 `Run PR Agent` 前以受信任 workflow 文本生成 runner 临时 `sitecustomize.py`，先在固定镜像中验证观测注册，再只读挂载并仅通过 `PYTHONPATH` 注入；结束后始终清理临时目录。该接缝不检出或执行 PR 代码、不安装依赖、不持久化凭据，也不改变固定镜像 digest；手工 Docker 运行显式设置 `GITHUB_ACTIONS=true`，使 workflow token 可按固定镜像逻辑回退 `github-actions[bot]`，不泛传无关 secret。每次 provider 尝试在普通 step stdout 输出一行 `AI_REVIEW_OBSERVABILITY ` 前缀的紧凑 JSON：字段严格限于 `schema`、`event`、`attempt`、`status`、归一化 `finish_reason`、`failure_kind`、非负整数或 null 的五项 `usage`、`requested_max_output_tokens` 与 `duration_ms`，未知结束原因归一为 `other`，缺失 usage 保持 null。
- 观测只解决 provider 内部原因的诊断盲区：不得记录 API key、token、Authorization、secret、prompt/system/user、diff、文件内容、模型回答、raw SSE/chunk、HTTP headers/body、provider 原始异常文本或 URL，也不得因此启用 `DEBUG`/verbose 日志。回调只旁路读取响应，不改写响应、不吞异常、不改变重试、模型、输出预算、reasoning effort、provider、fallback、timeout、审批、finding 或 verdict；空 content + `finish_reason=length` 仍由 PR-Agent 抛 `EmptyTruncatedResponseError` 并 fail closed。接线或固定镜像注册失败在 PR-Agent 执行前非零退出；运行中回调异常被隔离，不得覆盖原响应或异常。
- 需要在 GitHub Actions 的 AI PR Review 任务中打开 `Run PR Agent` step 日志并按 `AI_REVIEW_OBSERVABILITY ` 检索；自动 AI 失败、超时、partial 或空响应时保留日志并按原门禁停止，不人工重跑或绕过。回滚本次观测时撤销对应提交即可恢复固定镜像的原有运行方式，模型与评审语义无需迁移；本观测不自动解除 PR#43/WP557 或任何 finding。
- 启用前须确认模型调用费用，以及将 PR diff 发送至所配置模型服务的数据合规要求，尤其是私有仓库和 fork PR。
- 工作流使用 `pull_request_target`，但不检出或执行 PR 代码；PR-Agent 通过 GitHub API 读取差异。仓库 Actions policy 仅对 `.github/workflows/ai-pr-review.yml` 放行 `pull_request_target` 与 `issue_comment`。不要为支持 fork 自动审查而引入 checkout、构建或测试步骤。
- AI Review 可能漏报或误报，维护者必须核实意见；它是非阻塞辅助信号，不应设为必需合并门禁。
- 每个 AI finding 必须关联精确 HEAD，并以 `open`、`fixed`、`dismissed-false-positive`、`intentional` 或 `deferred` 结束。`fixed` 须由非作者 verifier 或指定维护者在最终 HEAD 重跑证据后确认；误报须写明理由，延期须记录责任人、Issue 和期限。作者不能只凭新提交自行关闭 finding，AI 运行取消、超时或连接失败不构成任何 finding 终态，也不等于批准。
