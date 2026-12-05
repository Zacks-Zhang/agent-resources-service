# 贡献指南

## 开始之前

- 缺陷修复、文档改进和小范围变更可直接创建 Issue 或 Pull Request。
- 新增资源类型、重大重构、新依赖或破坏性变化，请先通过 Issue 讨论目标、方案和兼容性影响。
- 安全漏洞请勿通过公开 Issue 或 Pull Request 披露，先查看 [SECURITY.md](SECURITY.md)。

## 代码托管与 CI 平台

代码托管与 CI 以自托管 Gitea 为主平台：<https://git.midgar.top:10443/omni-agent/agent-resources-service>。PR 在 Gitea 上完成：从 `main` 创建分支 → 创建 Pull Request → 通过必需检查 `CI / check (pull_request)` → AI Review 给出建议信号 → 非作者复核 → squash merge。工作流、Secrets、Variables、runner 标签、分支保护与 GitHub 等价表见 [Gitea Actions 运维说明](docs/operations/gitea-actions.md)。

GitHub 仓库 <https://github.com/Zacks-Zhang/agent-resources-service> 在过渡期只读，作为历史与审计来源；新的 PR 不在 GitHub 发起。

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

CI 固定使用 uv `0.9.8`（见 `.gitea/workflows`），升级 uv 时在同一 PR 修改 `ci.yml` 与 `quality-nightly.yml` 中的 `version:` 并重新执行 `uv sync --locked`。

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

夜间定时和手动工作流运行 `uv run mutmut run` 与 `uv run mutmut results`。变异测试不阻塞 PR，但需如实记录并人工审查存活变异体。

## 提交变更

1. 从最新的 `main` 创建短生命周期分支，使用 `feat/...`、`fix/...`、`docs/...` 等可读名称。
2. 保持变更聚焦，只包含解决当前问题所需的修改，并补充必要的测试和文档。
3. 用户可见的变化应更新 [CHANGELOG.md](CHANGELOG.md) 的 `Unreleased` 部分。
4. 提交前自审完整 diff，不包含敏感信息、无关文件或无法解释的生成物。
5. 提交 PR 前完成文档影响分析，并在同一 PR 更新受影响的设计、使用、迁移和协作文档；未同步受影响文档的 PR 不视为完成。安装、配置、公开入口和流程均未变化时，应说明对应文档无需修改的理由。

## Pull Request

1. 按模板说明背景、主要变更、实际验证结果及影响与风险，并关联相关 Issue。
2. PR 标题和 squash merge 后的最终提交标题必须遵循 Conventional Commits，例如 `feat: 添加资源查询接口`、`fix: 修正健康检查响应`。分支内的临时提交无需为匹配最终标题反复改写历史。
3. 个人维护阶段由维护者自审后合并，不伪造他人批准；多人协作后，至少由一名非作者评审通过再合并。
4. `main` 的分支保护约定为：必须通过 PR 合并、禁止 force push、必需检查为 `CI / check (pull_request)`（Gitea 在 job 名后追加触发事件，改名时同步更新分支保护）、允许 squash merge；approvals 设为 `0`；单一维护者阶段由维护者合并，agent 产出的变更合并前须先通过独立非作者复核流程（如 R-HOSTMIG），AI Review 与自动检查不构成批准，不伪造批准。配置项与读回方式见 [Gitea Actions 运维说明](docs/operations/gitea-actions.md)。
5. 使用 squash merge 保持主分支历史清晰，合并后删除来源短分支，并更新或关闭关联 Issue。

## 自动 PR 审查

- 现有 CI 对 PR 执行 Ruff 静态检查、格式检查、`ty` 类型检查、import-linter、模块大小检查、测试与构建；AI Review 不重复替代这些检查。
- AI Review 使用 PR-Agent `v0.50.0`，Action 固定为提交 `e673a02076ce09a4726c3d0c3cc85780e59ca52b`。自动触发只执行 `/review` 并更新持久评论，不自动生成描述、修改建议或批准合并。
- 同一仓库分支的非草稿 PR 在 `opened`、`reopened`、`synchronize` 时自动审查；Gitea 不支持 `ready_for_review`，草稿转为就绪不会触发审查，下一次 `synchronize`（推送新提交）才会触发。列于仓库 Actions 变量 `AI_REVIEW_TRUSTED_LOGINS`（英文逗号分隔的 Gitea 登录名，默认空）的用户可在 PR 下评论 `/review`、`/describe`、`/improve`、`/ask "问题"` 手动触发；Gitea 的评论事件不携带 `author_association`，因此以该白名单代替 GitHub 版的 `OWNER`/`MEMBER`/`COLLABORATOR` 判断。fork PR 不自动审查。
- Secrets 与 Variables 在 Gitea 仓库 Settings → Actions → Secrets / Variables 配置。Secrets：`OPENAI_API_KEY` 为必需项且无默认值，`AI_REVIEW_BASE_URL` 默认为 `https://api.openai.com/v1`，`AI_REVIEW_MODEL` 默认为 `gpt-6-astra`，`AI_REVIEW_MAX_INPUT_TOKENS` 默认为当前模型已验证的 `1000000`（1M）输入 token 上限，`AI_REVIEW_PROMPT_TOKEN_BUDGET` 默认为 `100000`（100k）。未配置 API Key 时，工作流记录 notice 并跳过 PR-Agent，不会失败。`AI_REVIEW_PROMPT_TOKEN_BUDGET` 与 GitHub 版一致作为 Secret 存放。Variables：`AI_REVIEW_TIMEOUT_MINUTES`、`AI_REVIEW_MODEL_TIMEOUT_SECONDS`、`AI_REVIEW_TRUSTED_LOGINS`。
- 工作流将 `AI_REVIEW_MAX_INPUT_TOKENS` 映射为 `config.custom_model_max_tokens`，用于补足 PR-Agent 内置限额表和 LiteLLM 元数据中缺失的模型输入上限；更换模型或端点时必须同步核实并调整。`config.max_model_tokens` 只能进一步限制已解析的输入预算，不能代替模型能力配置；不要猜测模型限额。
- 常规 `/review` 的输入提示词预算由 `AI_REVIEW_PROMPT_TOKEN_BUDGET` 配置，默认为 `100000`（100k），映射为 `config.max_model_tokens`。可按调用成本、时延和审查质量调整；它不是输出上限，也不会提高模型自身能力上限。
- `review` 任务默认超时为 `60` 分钟（`3600` 秒）。可通过仓库 Actions 变量 `AI_REVIEW_TIMEOUT_MINUTES` 设置正整数分钟数覆盖默认值；该配置不是敏感信息，无需存入 Secrets。
- 单次模型请求默认超时为 `1800` 秒，可通过仓库 Actions 变量 `AI_REVIEW_MODEL_TIMEOUT_SECONDS` 设置正整数秒数覆盖默认值，映射为 `config.ai_timeout`。它与 Actions Job 超时独立；若需覆盖完整的 1800 秒请求及后续处理，`AI_REVIEW_TIMEOUT_MINUTES` 必须大于 `30` 分钟；默认 `60` 分钟已为后续处理预留时间。
- 启用前须确认模型调用费用，以及将 PR diff 发送至所配置模型服务的数据合规要求，尤其是私有仓库和 fork PR。
- PR-Agent 通过 `CONFIG__GIT_PROVIDER=gitea` 对接 Gitea，`GITEA__URL` 取 `github.server_url`，`GITEA__PERSONAL_ACCESS_TOKEN` 与 `GITHUB_TOKEN` 均取自工作流的 `secrets.GITHUB_TOKEN`。工作流不检出或执行 PR 代码，PR-Agent 通过 Gitea API 读取差异；不要为支持 fork 自动审查而引入 checkout、构建或测试步骤。
- 信任边界：Gitea 的 `pull_request` 事件运行的是 PR 一侧的工作流定义，因此只有来自同一仓库分支的 PR（作者已有仓库写权限）才能获得 Secrets；fork PR 由平台限制权限、不注入 Secrets，且任务条件限定 `head.repo.full_name == github.repository`。这弱于 GitHub 版 `pull_request_target` 的 base 侧定义，是平台差异带来的已接受权衡。
- 定时任务（Quality Nightly）的 cron 按 Gitea 服务器本地时区解释，与 GitHub 按 UTC 解释不同。
- AI Review 可能漏报或误报，维护者必须核实意见；它是非阻塞辅助信号，不应设为必需合并门禁。
- 每个 AI finding 必须关联精确 HEAD，并以 `open`、`fixed`、`dismissed-false-positive`、`intentional` 或 `deferred` 结束。`fixed` 须由非作者 verifier 或指定维护者在最终 HEAD 重跑证据后确认；误报须写明理由，延期须记录责任人、Issue 和期限。作者不能只凭新提交自行关闭 finding，AI 运行取消、超时或连接失败不构成任何 finding 终态，也不等于批准。
