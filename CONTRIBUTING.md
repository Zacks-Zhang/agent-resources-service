# 贡献指南

## 开始之前

- 缺陷修复、文档改进和小范围变更可直接创建 Issue 或 Pull Request。
- 新增资源类型、重大重构、新依赖或破坏性变化，请先通过 Issue 讨论目标、方案和兼容性影响。
- 安全漏洞请勿通过公开 Issue 或 Pull Request 披露，先查看 [SECURITY.md](SECURITY.md)。

## 本地开发

服务端环境要求为 Python 3.12 和 uv，`.python-version` 固定补丁版本；本地启动还需要可执行 `psql` 与 `migrations/` 目录；Web 端要求 Node.js 22.12+ 和 npm 11。在项目根目录执行：

```bash
uv sync --locked
# 设置必需配置（见 docs/operations/app-bootstrap.md）后：
uv run uvicorn ars.main:create_app --factory --reload
```

应用启动时会校验配置并仅执行 expand 迁移；缺配置、缺 `psql` 或迁移失败均在启动阶段 fail-closed，不新增 Python 依赖。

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
- 仓库 GitHub Secrets 只允许 `OPENAI_API_KEY` 与 `AI_REVIEW_BASE_URL`：前者仅用于 provider 鉴权且无默认值，后者仅用于运行时 `OPENAI__API_BASE` 与强制流式 base 匹配，未设置或为空时使用 `https://api.openai.com/v1`。内置 `github.token` 仅用于 GitHub provider，不属于仓库 Secret。未配置 API Key 时，工作流记录 notice 并跳过 PR-Agent，不会失败；工作流不再读取其他 `AI_REVIEW_*` Secrets 或 Actions Variables。
- 非敏感模型、token 预算与客户端恢复策略位于默认分支根目录的 `.pr_agent.toml`，由 `.github/workflows/ai-pr-review.yml` 直接交给固定 PR-Agent `v0.50.0` 镜像加载。该文件保存以下原生配置：

  | `.pr_agent.toml` 原生键 | 当前值 |
  | --- | --- | --- |
  | `config.model` | `openai/gpt-6-astra` |
  | `config.custom_model_max_tokens` | `1000000` |
  | `config.max_model_tokens` | `1000000` |
  | `config.max_output_tokens` | `384000` |
  | `config.ai_timeout` | `3600` |
  | `config.retry_same_model_on_timeout` | `false` |
  | `config.retry_same_model_on_length` | `true` |
  | `config.num_retries` | `4` |
  | `litellm.custom_llm_provider` | `openai` |
  | `litellm.force_streaming_custom_llm_provider` | `openai` |

- `.pr_agent.toml` 不保存 base URL、API key、token 凭据、个人数据或 provider endpoint。`config.custom_model_max_tokens` 声明模型输入能力，`config.max_model_tokens` 限制输入提示词预算，`config.max_output_tokens` 是包含 reasoning 与可见回答的输出上限：当前 `384000`。固定镜像 PR-Agent `v0.50.0` 的 `_configured_max_output_tokens()` → `_resolve_output_token_limit()` → `_output_token_limit_param()` 将 `config.max_output_tokens` 对 `openai/gpt-6-astra` 路由映射为请求参数 `max_completion_tokens` 并传 `384000`，不静默回退 `128000`；`context_window=1000000`、`output_reserve=384000`，一个固定 prompt token 时 `available=615999`。更换模型或端点时必须重新核实模型限额与 provider 行为。
- 恢复的 `config.ai_timeout=3600` 是单次模型客户端请求超时，不是 job 总时限；`config.retry_same_model_on_timeout=false` 禁用同模型 timeout 重试，`config.retry_same_model_on_length=true` 允许有界的同模型 length 重试，`config.num_retries=4` 固定 provider 重试上限。固定镜像 `v0.50.0` 将 `config.num_retries` 标记为 host-only 并忽略仓库文件中的该键，仍从固定镜像默认值得到 4；回归测试同时锁定本地声明值和 loader 读回的实际值。两个 `litellm` provider 键只对匹配的 base 启用强制流式，并让流式请求返回 usage；它们不改变模型、1M/1M/384k 预算、reasoning 或 fallback。
- `litellm.force_streaming_api_base_substrings` 不写入 `.pr_agent.toml`：工作流仅在运行 PR-Agent 步骤用现有 `AI_REVIEW_BASE_URL` 或默认 OpenAI base 经 `toJSON` 生成单元素 JSON 数组，并通过 `LITELLM__FORCE_STREAMING_API_BASE_SUBSTRINGS` 传给固定镜像。Secret URL 与 API key 不写入仓库、日志或证据；不得把运行时 URL 固化为本地配置。
- 其余未指定调优项使用固定 PR-Agent `v0.50.0` 镜像默认值，包括 `config.reasoning_effort=medium`、`config.fallback_models=["gpt-6-luna"]`、`pr_reviewer.persistent_comment=true`、`pr_reviewer.require_tests_review=true`、`pr_reviewer.require_security_review=true`、`config.enable_auto_approval=false`。工作流不设置 Job 级 `timeout-minutes`，也不恢复其他旧 `AI_REVIEW_*` 非敏感覆盖。
- 工作流仅保留使当前 PR 事件继续执行 review 的结构性开关：`github_action_config.auto_review=true` 启用自动 review；`auto_describe=false`、`auto_improve=false` 明确关闭自动描述与修改建议，因为固定镜像在未设置时默认会执行三项工具；`handle_push_trigger=true` 与 `push_commands=["/review"]` 让 `synchronize` 事件执行 review，因为镜像默认会跳过 push trigger，而默认 push command 还包含 `/describe`。打开、重新打开和转为就绪沿用镜像默认 `pr_actions`，工作流触发器只放行当前四种 PR 事件。
- 配置由 PR-Agent 通过 GitHub API 从受信任的默认分支读取；工作流不设置 `PR_AGENT_CONFIG_BRANCH` 或 `--config-branch`，不把 `GITHUB_HEAD_REF`、`github.head_ref` 或 PR 输入传给配置分支选择。修改必须合入 `main` 后，后续正常 PR 事件才使用新配置；配置 PR 自身的自动审查在合并前仍读取旧 `main`，可能受旧超时策略影响，不能作为新配置已生效的证据。
- 运行 PR-Agent 前，工作流使用内置 `github.token` 查询当前默认分支并通过 GitHub Contents API 读取根目录 `.pr_agent.toml`，校验模型与预算类型、恢复的超时/重试值、两个 `openai` provider，并拒绝把运行时 substring 写入本地配置；文件缺失、API 失败、TOML 无效或校验失败都会在模型调用前 fail closed。该预检不读取 PR head 配置，也不使用或输出额外仓库 Secret。
- 默认分支配置预检通过后，工作流以受信任 workflow 文本生成 runner 临时 `sitecustomize.py`，先在固定镜像中验证观测注册，再只读挂载并经 `PYTHONPATH` 注入手工 Docker 运行；结束后始终清理临时目录。该入口显式设置 `GITHUB_ACTIONS=true` 和受控 event path，只转发既有结构开关、凭据、WP633 的动态 base substring 环境及六个非敏感 GitHub 上下文（`GITHUB_REPOSITORY`、`GITHUB_SERVER_URL`、`GITHUB_API_URL`、`GITHUB_REF`、`GITHUB_SHA`、`GITHUB_RUN_ID`），不转发 `GITHUB_WORKSPACE`/`GITHUB_HEAD_REF`，不设置 `PR_AGENT_CONFIG_BRANCH` 或 `config.*` 覆盖，继续由 PR-Agent 从受信任默认分支加载 `.pr_agent.toml`；不挂载、检出或执行 PR 代码，不安装依赖或持久化凭据。
- 每次 provider 尝试在普通 step stdout 输出一行 `AI_REVIEW_OBSERVABILITY ` 前缀的紧凑 JSON：字段严格限于 `schema`、`event`、`attempt`、`status`、归一化 `finish_reason`、`failure_kind`、非负整数或 null 的五项 `usage`、`requested_max_output_tokens` 与 `duration_ms`；未知结束原因归一为 `other`，缺失 usage 保持 null。不得记录 API key、token、Authorization、secret、prompt/system/user、diff、文件内容、模型回答、raw SSE/chunk、HTTP headers/body、provider 原始异常文本或 URL，也不得启用 DEBUG/verbose。
- 观测只旁路读取响应，不改写响应、不吞异常、不改变模型、预算、reasoning、provider、fallback、重试、timeout、审批、finding 或 verdict；空 content + `finish_reason=length` 仍由 PR-Agent 抛 `EmptyTruncatedResponseError` 并 fail closed。接线或固定镜像注册失败在 PR-Agent 前非零退出，运行中回调异常被隔离。需要证据时在 AI PR Review 的 `Run PR Agent` 日志检索该前缀；自动 AI 失败、超时、partial 或空响应时保留日志并停止，不人工重跑或绕过。PR#51 的 R4 自动 AI 超时不能作为观测已获真实自动验证的结论；撤销对应提交即可回滚观测，本观测不自动解除 PR#43/WP557 或任何 finding。
- 本地审阅可在无外网条件下用固定镜像的真实 loader 加载根目录配置：

  ```bash
  docker run --rm --network none --entrypoint /app/.venv/bin/python \
    -v "$PWD/.pr_agent.toml:/workspace/.pr_agent.toml:ro" \
    -e OPENAI__API_BASE=dummy-base-sentinel \
    -e 'LITELLM__FORCE_STREAMING_API_BASE_SUBSTRINGS=["dummy-base-sentinel"]' \
    pragent/pr-agent@sha256:548e894a88071180832b2f4233f734d0acd0db1a879e2fcbaa70bac8b8372ebe \
    -c 'from pr_agent.config_loader import get_settings; from pr_agent.git_providers.utils import _apply_repo_settings_file; _apply_repo_settings_file("/workspace/.pr_agent.toml"); s=get_settings(); print(s.config.model, s.config.custom_model_max_tokens, s.config.max_model_tokens, s.config.max_output_tokens, s.config.ai_timeout, s.config.retry_same_model_on_timeout, s.config.retry_same_model_on_length, s.config.num_retries, s.config.reasoning_effort, s.litellm.custom_llm_provider, s.litellm.force_streaming_custom_llm_provider, s.litellm.force_streaming_api_base_substrings)'
  ```

  预期输出为 `openai/gpt-6-astra 1000000 1000000 384000 3600 False True 4 medium openai openai ['dummy-base-sentinel']`；命令只加载配置，不调用 provider。
- 回滚通过普通 PR 修改 `.pr_agent.toml` 或 `.github/workflows/ai-pr-review.yml` 并合入 `main`：恢复期望的本地配置值即可回滚模型、预算或超时/重试策略；回滚强制流式时同时移除两个 provider 键和动态 substring 环境映射。配置读取始终以默认分支为准，不要通过 force/rebase 或 PR head 配置实现回滚。
- 启用前须确认模型调用费用，以及将 PR diff 发送至所配置模型服务的数据合规要求，尤其是私有仓库和 fork PR。
- 工作流使用 `pull_request_target`，但不检出或执行 PR 代码；PR-Agent 通过 GitHub API 读取差异。仓库 Actions policy 仅对 `.github/workflows/ai-pr-review.yml` 放行 `pull_request_target` 与 `issue_comment`。不要为支持 fork 自动审查而引入 checkout、构建或测试步骤。
- AI Review 可能漏报或误报，维护者必须核实意见；它是非阻塞辅助信号，不应设为必需合并门禁。
- 每个 AI finding 必须关联精确 HEAD，并以 `open`、`fixed`、`dismissed-false-positive`、`intentional` 或 `deferred` 结束。`fixed` 须由非作者 verifier 或指定维护者在最终 HEAD 重跑证据后确认；误报须写明理由，延期须记录责任人、Issue 和期限。作者不能只凭新提交自行关闭 finding，AI 运行取消、超时或连接失败不构成任何 finding 终态，也不等于批准。
