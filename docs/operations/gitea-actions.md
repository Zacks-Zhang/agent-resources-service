# Gitea Actions 运行说明

本文说明自托管 Gitea（`omni-agent/agent-resources-service`）上 PR、CI、AI Review 与合并流程的运行前提、门禁分类、配置项与信任边界。流程为：分支 → PR → CI 必需检查 → AI Review 建议信号 → 非作者复核 → squash merge。

目标 Gitea 实例版本为 28.4.0（2026-12-05 读取 `/api/v1/version`）；必需检查名是 Gitea 的 commit status 上下文，实测为 `CI / check (pull_request)`（Gitea 在 `<工作流名> / <job 名>` 后追加触发事件）；工作流或 job 改名时需同步更新分支保护配置。

## 1. 运行前提

仓库 Settings → Actions 必须处于开启状态。三个工作流统一声明 `runs-on: ubuntu-latest`，该标签不是 Gitea 内置值，必须由注册到本仓库（或所属用户/组织）的 runner 显式提供，否则 job 会一直等待。

runner 镜像必须满足（构建方法见第 1.2 节）：

- Linux/glibc 环境（建议 Ubuntu 24.04 等价镜像）。CI 的 fd API 校验步骤会检查 `os.pidfd_open` 与 `os.memfd_create`，musl/Alpine 或非 Linux 环境直接失败。
- CPython 3.12.12 的获取按三级回退：tool cache 命中 → 从镜像内 `/opt/python-seed` 播种 → 从固定 URL 下载经 sha256 校验的 24.04 x64 发行包并直接解压到 tool cache。`actions/setup-python@v5` 只负责把命中缓存的解释器加入 PATH。下载或校验失败时 job 以明确错误失败。镜像预装种子是离线替代方案，重建镜像属于可选优化。
- Docker CLI、compose 插件以及可访问的守护进程。`tests/memory/manual/runtime.py` 通过 `docker compose` 启动临时 PostgreSQL。
- 可访问 `github.com`。`actions/checkout`、`actions/setup-python`、`astral-sh/setup-uv` 以及 AI Review 的 `the-pr-agent/pr-agent` 由 runner 从默认下载源 github.com 获取；CPython 3.12.12 的回退下载也来自 github.com release 资产（直接资产下载，不调用 GitHub API，不受匿名 API 限流）。若 runner 位于受限网络，需由实例管理员设置 `[actions] DEFAULT_ACTIONS_URL` 指向可达镜像，并在镜像中预装 `/opt/python-seed`。
- uv 固定为 `0.9.8`：精确版本不再调用 GitHub API（匿名调用会触发限流），但发布包仍需从 `github.com/astral-sh/uv/releases` 下载。Python 来自镜像预装，`setup-python` 在 tool cache 命中时不联网。
- 可访问所配置的模型服务端点（AI Review 使用）。

本地复现 CI 的命令：`uv sync --locked && uv run ruff check . && uv run ruff format --check . && uv run ty check && uv run lint-imports && uv run python scripts/check_module_size.py src --max-lines 400 && uv run pytest && uv build`。

### 1.1 注册 Actions runner（管理员一次性操作）

当前部署为 docker 模式：runner 宿主运行 act_runner，job 在任务镜像中执行，标签决定使用哪个镜像。步骤：

1. 获取注册令牌：网页 `Settings → Actions → Runners → Create new Runner`（<https://git.midgar.top:10443/omni-agent/agent-resources-service/settings/actions/runners>），或 API `POST /api/v1/repos/omni-agent/agent-resources-service/actions/runners/registration-token`（已实测返回 200；GET 为 404）。令牌只放入 0600 文件，不写入脚本、日志或工单。
2. 安装 act_runner（二进制或 Docker，见 <https://gitea.com/gitea/act_runner/releases>）。
3. 注册时用 `docker://` 标签把两个标签映射到第 1.2 节构建的镜像：

   ```bash
   act_runner register --no-interactive \
     --instance https://git.midgar.top:10443 \
     --token "$(cat /path/to/runner-registration.token)" \
     --labels ubuntu-latest:docker://local/gitea-runner-ubuntu:latest,ubuntu-24.04:docker://local/gitea-runner-ubuntu:latest
   ```

   `ubuntu-latest` 供 `.gitea/workflows` 使用；`ubuntu-24.04` 供迁移前创建、尚未合并最新 `main` 的分支自带的 `.github/workflows/ci.yml` 使用（见第 7 节）。Gitea 的 runner API 只能切换 `disabled`，不能修改标签；需要改标签时删除旧 runner 后重新注册。

4. 启动 runner：`act_runner daemon`（Docker 方式见 act_runner 文档）。在 `Settings → Actions → Runners` 确认状态为在线且标签包含上述两项。
5. 在 PR 的 Actions 页面重跑排队中的运行，核对 `CI / check (pull_request)` 变为 success。runner 并发为 1 时排队属正常，不要反复重跑。

### 1.2 runner 镜像要求与最小 Dockerfile（由用户构建）

首轮运行暴露两个与镜像相关的问题：`actions/setup-python@v5` 在 tool cache 未命中时按 OS 清单下载，清单没有 Ubuntu 26.04；`astral-sh/setup-uv@v5` 默认解析 latest，会调用 GitHub API 并受匿名限流。工作流的处理：

- 在 `setup-python` 之前执行 `Provide CPython 3.12.12 for setup-python`：tool cache 命中则直接使用；否则从镜像内 `/opt/python-seed/Python/3.12.12/x64` 播种（docker 模式下 act 会把命名卷 `act-toolcache` 挂到 `/opt/hostedtoolcache`，可能遮盖镜像内容，播种不依赖卷的复制行为）；仍缺失则用 curl 下载工作流常量 `PYTHON_SEED_URL`（actions/python-versions 发布资产 `python-3.12.12-linux-24.04-x64.tar.gz`，固定构建号 18393146713）并以 `PYTHON_SEED_SHA256` 校验，解压到 `Python/3.12.12/x64`，补齐 `bin/python312`、`bin/python`、根目录 `python` 符号链接并写入 `x64.complete`。下载或校验失败时以明确的 `::error::` 失败并指向本节。命中缓存后 `setup-python` 只把它加入 PATH，不访问网络。GitHub 托管 runner（`GITHUB_SERVER_URL=https://github.com`）跳过该步骤。
- `setup-uv` 固定 `version: "0.9.8"`（与生成当前 `uv.lock` 的 uv 版本一致），精确版本不再调用 GitHub API；v5 没有镜像源参数，uv 发布包仍从 `github.com/astral-sh/uv/releases` 下载（属于 release 下载，不计入 API 限流）。v5 的 `github-token` 默认是 `github.token`，会把 Gitea 的 job token 发往 github.com，因此显式设置为空。

镜像要求：Linux/glibc 环境（当前 26.04 镜像也能通过工作流的下载回退运行 CI）；Node.js 20（`actions/checkout@v4`、`actions/setup-python@v5`、`astral-sh/setup-uv@v5` 以 node20 运行）；`git`、`curl`、Docker CLI 与 compose 插件；环境变量 `RUNNER_TOOL_CACHE=/opt/hostedtoolcache`。可选优化：在 `/opt/python-seed` 预装 CPython 3.12.12，使 job 不再依赖 github.com 的下载（离线环境必需）。最小 Dockerfile 片段（由用户按需在 runner 主机构建为 `local/gitea-runner-ubuntu:latest` 并重启 runner）：

```dockerfile
FROM ubuntu:24.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git docker.io docker-compose-v2 \
 && rm -rf /var/lib/apt/lists/*
ENV RUNNER_TOOL_CACHE=/opt/hostedtoolcache
ARG NODE_VERSION=20.20.2
RUN set -eux; \
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.gz" -o /tmp/node.tar.gz; \
    tar -xzf /tmp/node.tar.gz -C /usr/local --strip-components=1; \
    node --version
ARG PYTHON_VERSION=3.12.12
ARG PYTHON_ASSET_TAG=3.12.12-18393146713
RUN set -eux; \
    work="$(mktemp -d)"; \
    curl -fsSL "https://github.com/actions/python-versions/releases/download/${PYTHON_ASSET_TAG}/python-${PYTHON_VERSION}-linux-24.04-x64.tar.gz" -o "$work/python.tar.gz"; \
    mkdir -p "$work/src"; \
    tar -xzf "$work/python.tar.gz" -C "$work/src"; \
    cd "$work/src"; \
    AGENT_TOOLSDIRECTORY=/opt/python-seed LD_LIBRARY_PATH="$work/src/lib" bash ./setup.sh; \
    test -f "/opt/python-seed/Python/${PYTHON_VERSION}/x64.complete"; \
    /opt/python-seed/Python/${PYTHON_VERSION}/x64/bin/python3 -c 'import bz2, ctypes, lzma, os, platform, sqlite3, ssl; assert platform.python_version() == "3.12.12"; assert callable(getattr(os, "pidfd_open", None)); assert callable(getattr(os, "memfd_create", None))'
```

说明：压缩包自带的 `setup.sh` 与 `actions/setup-python` 的安装逻辑相同（写入指定目录、创建 `python`/`python312` 符号链接与 `x64.complete` 标记，并升级 pip，因此构建镜像时需访问 github.com、nodejs.org 与 PyPI）。`PYTHON_ASSET_TAG` 是 python-versions 的实际发布标签（含构建号），升级补丁版本时在 versions-manifest.json 中查出新标签一并更新。

升级 uv 时，在同一 PR 中修改 `.gitea/workflows/ci.yml` 与 `quality-nightly.yml` 的 `version:` 并重新验证 `uv sync --locked`；升级 Python 补丁版本时同步修改 `PYTHON_SEED_URL`、`PYTHON_SEED_SHA256`、tool cache 路径、`python-version` 与镜像种子。

## 2. 触发与门禁分类

| 工作流 | 文件 | 触发 | 门禁属性 | 超时 |
|---|---|---|---|---|
| CI（job `check`） | `.gitea/workflows/ci.yml` | push 到 `main`；pull_request | 阻塞门禁，分支保护必需检查 | job 30 分钟；`pytest` 步骤 20 分钟 |
| AI PR Review（job `review`） | `.gitea/workflows/ai-pr-review.yml` | pull_request（opened/reopened/synchronize）；issue_comment（created） | 建议信号，不阻塞合并，不自动批准 | job 默认 60 分钟（可配） |
| Quality Nightly（job `mutation`） | `.gitea/workflows/quality-nightly.yml` | schedule `0 18 * * *`；workflow_dispatch | 不阻塞 PR | job 60 分钟 |

CI 执行 Ruff 静态检查与格式检查、`ty` 类型检查、import-linter、模块大小检查、pytest 与 `uv build`，与本地命令一致。AI Review 不重复这些检查。

三个工作流均使用 `cancel-in-progress: true`，同一 PR 或分支的过期运行会被新运行取消。Gitea 对 `concurrency` 的支持随版本变化，旧版本可能忽略该键；目标版本行为待 Phase 2 实测。

## 3. Secrets 与 Variables

CI 与 Quality Nightly 不使用任何仓库 Secret 或 Variable。AI Review 使用下列配置，位置均为仓库 Settings → Actions → Secrets / Variables。Secrets 必须创建在本仓库（仓库级）：首轮运行时仓库级 Secrets 为空，AI Review 日志显示 `HAS_OPENAI_API_KEY: false` 并跳过；在其他位置设置不会注入本仓库的运行。设置后可用 `GET /api/v1/repos/omni-agent/agent-resources-service/actions/secrets` 核对名称出现在仓库级列表（API 只返回名称）。

### 3.1 Secrets

| 名称 | 必需 | 默认值 | 映射到的工作流环境变量 | 用途 |
|---|---|---|---|---|
| `OPENAI_API_KEY` | 是 | 无 | `OPENAI_KEY` | 模型服务凭据。未设置时 job 记录 notice 并跳过 PR-Agent，不失败 |
| `AI_REVIEW_BASE_URL` | 否 | `https://api.openai.com/v1` | `OPENAI__API_BASE` | 模型 API 根地址，需包含版本路径 |
| `AI_REVIEW_MODEL` | 否 | `gpt-6-astra` | `config.model` | 评审模型 ID，须与端点匹配 |
| `AI_REVIEW_MAX_INPUT_TOKENS` | 否 | `1000000` | `config.custom_model_max_tokens` | 模型经验证的输入 token 上限（单位 token），更换模型或端点时复核 |
| `AI_REVIEW_PROMPT_TOKEN_BUDGET` | 否 | `100000` | `config.max_model_tokens` | 单次评审的提示词预算（单位 token），只能在模型能力上限内收窄，不是输出上限；与 GitHub 版一致作为 Secret 存放 |

`GITHUB_TOKEN` 由 Gitea Actions 自动注入，不要手动创建同名 Secret。它同时传给 PR-Agent 的 `GITHUB_TOKEN` 与 `GITEA__PERSONAL_ACCESS_TOKEN`，用于读写本仓库 PR 与评论。

### 3.2 Variables

| 名称 | 默认值 | 单位 | 映射到的工作流环境变量 | 说明 |
|---|---|---|---|---|
| `AI_REVIEW_TIMEOUT_MINUTES` | `60` | 分钟 | job `timeout-minutes` | 整个 job 的超时，须大于单次模型请求超时并预留处理余量 |
| `AI_REVIEW_MODEL_TIMEOUT_SECONDS` | `1800` | 秒 | `config.ai_timeout` | 单次模型请求超时，重试会累计消耗整体时间 |
| `AI_REVIEW_TRUSTED_LOGINS` | 空 | Gitea 登录名，英文逗号分隔 | 仅用于 `if` 条件 | 允许通过评论触发 AI Review 的 Gitea 用户名列表；空值表示不允许任何评论触发 |

数值型 Variable 必须是正整数；非法值会导致表达式解析失败或 job 启动即失败。

## 4. 分支保护

`main` 分支的分支保护规则应满足：

- 必须通过 PR 合并，禁止直接 push。
- 禁止 force push。
- 必需检查为 CI 的 job 状态名，实测 `CI / check (pull_request)`。
- 允许 squash merge；本项目约定 PR 以 squash 方式合并，保持主线每次变更对应一个提交。
- approvals 设为 0。仓库为单一维护者阶段：合并由维护者执行，AI Review 与自动检查不构成批准；agent 产出的变更在合并前须先通过独立非作者复核流程（如 R-HOSTMIG/WP429），复核结论为 PASS 后再合并。该流程是制度约束，平台不强制；不得为通过门禁伪造批准。

配置后需用一次可恢复的失败（例如在 CI 运行中或失败时尝试合并）验证合并请求被拒绝，并读回配置留存证据。

## 5. 信任边界

- Gitea 上 `pull_request` 事件运行的工作流定义来自 PR 一侧分支（head），不是 base。因此有权向本仓库推送分支的贡献者可以修改工作流文件本身。Secret 只会注入到 head 与 base 同仓库的 PR 运行；fork PR 的运行被 Gitea 标记为 fork 拉取请求并限制权限，不注入仓库 Secret。
- AI Review 的 `if` 条件额外要求 `github.event.pull_request.head.repo.full_name == github.repository`，fork PR 直接跳过，不产生模型费用。这与 GitHub 版用 `pull_request_target` 在 base 上下文运行的边界不同，是平台差异带来的已接受权衡：同仓库分支 PR 的作者本来就有仓库写权限，能够读取 Secret 的范围没有扩大到外部贡献者。目标 Gitea 版本若支持 `pull_request_target`，可再收紧。
- AI Review 是建议信号：不自动批准、不自动要求修改、不是必需检查。`config.enable_auto_approval` 与 `github_action_config.auto_describe`、`auto_improve` 均为 `false`，自动触发只执行 `/review` 并更新一条持久评论。维护者必须人工核实每条意见并处理误报。
- 评论触发（`issue_comment`）要求评论对象是 PR、评论者不是 Bot、且评论者登录名出现在 `AI_REVIEW_TRUSTED_LOGINS` 中。Gitea 的评论 payload 没有 `author_association` 字段，白名单是等价替代；修改白名单等于修改触发权限，需经非作者复核。评论内容不会拼接到 shell 命令中。
- PR 标题、描述、评论和 diff 都是 PR-Agent 的输入，不是维护者的指令。

## 6. GitHub 等价表

`.github/workflows/*.yml` 保留为过渡期只读历史，`.gitea/workflows/*.yml` 为生效版本。逐项对比：

### 6.1 CI

| 项目 | GitHub 版 | Gitea 版 | 说明 |
|---|---|---|---|
| 事件 | push 到 `main`；pull_request | 相同 | Gitea pull_request 默认 types 为 opened/reopened/synchronized |
| permissions | `contents: read` | 相同（声明保留） | Gitea 不做 GitHub 式细粒度强制，job token 实际权限以目标版本为准 |
| runs-on | `ubuntu-24.04` | `ubuntu-latest` | 由 runner 标签决定实际镜像，需满足第 1 节前提 |
| 步骤 | checkout / setup-python / setup-uv / fd API 校验 / sync / ruff / ty / lint-imports / 模块大小 / pytest / build | checkout 后新增 `Provide CPython 3.12.12 for setup-python`（三级回退）；其余相同 | 自托管镜像的 OS 不在 setup-python 清单内 |
| Python 获取 | setup-python 3.12.12（托管 runner 可下载） | 三级回退（tool cache → /opt/python-seed → 固定 URL + sha256 下载）后由 setup-python 3.12.12 加入 PATH | 自托管镜像的 OS 不在 setup-python 清单内；见第 1.2 节 |
| uv | setup-uv@v5 默认解析 latest，github-token 默认 github.token | setup-uv@v5 固定 0.9.8，github-token 置空 | 避免 GitHub API 匿名限流；避免把 Gitea job token 发往 github.com；升级 uv 时同步修改 |
| 超时 | job 30 分钟，pytest 20 分钟 | 相同 | — |
| 并发 | `${{ github.workflow }}-${{ pr.number \|\| ref }}`，cancel-in-progress | 相同 | 旧版 Gitea 可能忽略 concurrency |
| Secrets / Variables | 无 | 无 | — |

### 6.2 Quality Nightly

| 项目 | GitHub 版 | Gitea 版 | 说明 |
|---|---|---|---|
| 事件 | schedule `0 18 * * *`；workflow_dispatch | 相同 | GitHub cron 按 UTC 解释（即北京时间次日 02:00）；Gitea 按**服务器本地时区**解释，实际触发时刻取决于 Gitea 服务器时区 |
| permissions | `contents: read` | 相同（声明保留） | 同上 |
| runs-on | `ubuntu-24.04` | `ubuntu-latest` | — |
| 步骤 | checkout / setup-python / setup-uv / fd API 校验 / sync / mutmut run / mutmut results | checkout 后新增 `Provide CPython 3.12.12 for setup-python`（三级回退）；setup-uv 固定 0.9.8 且 github-token 置空；其余相同 | 同 6.1 |
| 超时 | job 60 分钟 | 相同 | — |
| 并发 | `${{ github.workflow }}-${{ github.ref }}`，cancel-in-progress | 相同 | — |
| Secrets / Variables | 无 | 无 | — |

### 6.3 AI PR Review

| 项目 | GitHub 版 | Gitea 版 | 说明 |
|---|---|---|---|
| 事件 | `pull_request_target`（opened/reopened/synchronize/ready_for_review）；issue_comment（created） | `pull_request`（opened/reopened/synchronize）；issue_comment（created） | 按 brief 使用 `pull_request`（`pull_request_target` 在 28.4.0 的支持情况待运行阶段核对，若可用可评估收紧）；`ready_for_review` 在 Gitea 不支持，草稿转就绪不触发，下一次 synchronize 触发。信任边界见第 5 节 |
| 自动触发条件 | 非 Bot；PR 分支：`draft == false` 且 head.repo 同仓库；评论：author_association ∈ {OWNER, MEMBER, COLLABORATOR} | 非 Bot；PR 分支：`draft != true` 且 head.repo 同仓库；评论：评论者登录名 ∈ `AI_REVIEW_TRUSTED_LOGINS` | `!= true` 在 payload 缺字段时仍运行（GitHub 版 `draft == false` 在缺字段时跳过）；Gitea PR payload 的 `draft` 为 bool，实际行为一致。白名单替代不存在的 author_association |
| permissions | contents: read；issues: write；pull-requests: write | 相同（声明保留） | — |
| runs-on | `ubuntu-latest` | `ubuntu-latest` | — |
| 步骤 | Check configuration；Run PR Agent | 相同 | PR-Agent 固定到 `e673a02076ce09a4726c3d0c3cc85780e59ca52b`（v0.50.0） |
| 超时 | `fromJSON(vars.AI_REVIEW_TIMEOUT_MINUTES \|\| '60')` 分钟 | 相同 | — |
| 并发 | `ai-pr-review-<repo>-<pr>`，cancel-in-progress | `ai-pr-review-gitea-<repo>-<pr>`，cancel-in-progress | 组名加 `-gitea` 后缀：迁移合并到 main 之前，Gitea 对 `pull_request_target` 事件读取默认分支上的 `.github/workflows/ai-pr-review.yml`，同名组会取消 Gitea 版运行；合并后 `.gitea/workflows` 优先生效，该差异不再产生影响 |
| Secrets | OPENAI_API_KEY；AI_REVIEW_BASE_URL；AI_REVIEW_MODEL；AI_REVIEW_MAX_INPUT_TOKENS；AI_REVIEW_PROMPT_TOKEN_BUDGET；GITHUB_TOKEN | 相同；另将 GITHUB_TOKEN 同时映射到 `GITEA__PERSONAL_ACCESS_TOKEN` | Secret 名称与含义不变 |
| Variables | AI_REVIEW_TIMEOUT_MINUTES；AI_REVIEW_MODEL_TIMEOUT_SECONDS | 相同，新增 `AI_REVIEW_TRUSTED_LOGINS` | `AI_REVIEW_TRUSTED_LOGINS` 用于评论触发白名单（Gitea 无 author_association）。`AI_REVIEW_PROMPT_TOKEN_BUDGET` 两端均作为 Secret 存放，名称不变 |
| provider 配置 | 无（GitHub provider 默认） | `CONFIG__GIT_PROVIDER=gitea`、`GITEA__URL=${{ github.server_url }}` | 同一固定版本 PR-Agent 内置 gitea provider，通过环境变量切换 |
| PR-Agent 触发动作 | `pr_actions` = opened/reopened/synchronize/ready_for_review | 增加 `synchronized` | Gitea 的 `pull_request` 事件动作名是 `synchronized`（GitHub 为 `synchronize`）；缺少时 PR-Agent 日志显示 `Skipping action: synchronized` 并以 success 跳过（首轮真实运行发现） |

## 7. GitHub 过渡期只读

GitHub 仓库 `Zacks-Zhang/agent-resources-service` 保留为历史与审计来源。过渡期内：

- 不在 GitHub 上创建或合并 PR；`.github/**` 不再修改，其工作流不再作为门禁依据。
- GitHub 上的分支与标签会被同步到 Gitea；同步只推送 `refs/heads/*` 与 `refs/tags/*`，不推送 `refs/pull/*`。
- GitHub 是否下线由维护者另行决定，本文不预设时间。

### 过渡期的实际行为

Gitea 按 `.gitea/workflows`、`.github/workflows` 的顺序只读取第一个存在的目录：

- PR 的 `pull_request` 运行读取 PR 头提交。头提交含 `.gitea/workflows` 时使用 Gitea 版工作流；在迁移合并前创建的分支（例如 `feat/d03-knowledge-text`）不含该目录，会回退到分支自带的 `.github/workflows/ci.yml`：job 标签为 `ubuntu-24.04`，且不会触发 Gitea 版 AI Review。这类分支需要合并最新 `main` 后才能使用 Gitea 版流程；runner 应同时提供 `ubuntu-latest` 与 `ubuntu-24.04` 标签。
- `push`、`schedule` 与 `pull_request_target` 读取默认分支。迁移 PR 合并前，`main` 只有 `.github/workflows`，Gitea 仍会为其创建 `push`、夜间与 `pull_request_target` 运行（GitHub 版 AI 工作流在 Gitea 上因缺少 `OPENAI_API_KEY` 记录 notice 并跳过）；合并后 `.gitea/workflows` 优先，`.github/workflows` 不再被 Gitea 读取。
- 如需彻底忽略 `.github/workflows`，可由实例管理员设置 `[actions] WORKFLOW_DIRS = .gitea/workflows`；该设置属于实例配置，不在本仓库变更范围内。

## 8. 排障

| 现象 | 排查顺序 |
|---|---|
| PR 打开后没有任何 Actions 运行 | 仓库 Settings → Actions 是否开启；runner 是否在线（Settings → Actions → Runners）；runner 标签是否包含 `ubuntu-latest`；事件类型是否被目标版本支持 |
| job 长时间处于 waiting / queued | 没有带 `ubuntu-latest` 标签的在线 runner；或 runner 不接受该仓库 |
| checkout / setup-python / setup-uv 步骤失败 | runner 无法访问 github.com 下载 action 或 uv 发布包；检查 runner 网络与 `DEFAULT_ACTIONS_URL` 镜像源。setup-uv 报 API rate limit 时确认工作流仍固定 version 0.9.8 |
| `Provide CPython 3.12.12 for setup-python` 失败 | 日志区分两种原因：下载失败（runner 无法访问 github.com release 资产，需开通网络或在镜像预装 `/opt/python-seed`）；sha256 不匹配（资产被篡改或常量过期，核对 python-versions 发布页后更新 `PYTHON_SEED_SHA256`） |
| AI Review job 成功但没有评论 | 日志出现 `HAS_OPENAI_API_KEY: false`：缺少 Secret，按设计跳过；日志出现 `Skipping action: synchronized`：`pr_actions` 缺少 Gitea 的动作名 `synchronized`；两者都不是评审失败 |
| `Verify fixed Linux Python fd APIs` 失败 | runner 镜像不是 Linux/glibc 或 Python 版本不对 |
| pytest 中 PostgreSQL 相关测试失败 | runner 无 Docker CLI / compose 插件 / 守护进程访问权限 |
| AI Review 被跳过并出现 `OPENAI_API_KEY is not configured` notice | 仓库 Secrets 未设置 `OPENAI_API_KEY`；这是预期行为，不是失败 |
| AI Review 在 fork PR 上未运行 | 预期行为：fork PR 不注入 Secret 且 `if` 条件排除 |
| 评论 `/review` 无响应 | `AI_REVIEW_TRUSTED_LOGINS` 未包含评论者登录名；评论者是否为 Bot；评论对象是否为 PR |
| 草稿转就绪后未触发 AI Review | Gitea 不支持 `ready_for_review`；推送新提交后由 `synchronize` 触发 |
| Nightly 触发时刻与预期不符 | Gitea 按**服务器本地时区**解释 cron；核对 Gitea 服务器时区后再调整表达式 |
| 分支保护提示检查未通过但 CI 已成功 | 必需检查名与实际 status 上下文不一致；在 PR 页面复制实际名称更新分支保护 |

## 9. 待 Phase 2 验证项

- 版本 28.4.0 对 `pull_request_target`、`concurrency`、`permissions` 细粒度的实际支持情况；`pull_request_target` 若可用，可评估收紧 AI Review 事件。
- fork PR 在目标版本上的 Secret 注入行为实测。
- 迁移 PR 与 D03 PR 的 CI、AI Review 运行 ID、head SHA 与结论。
- 首轮运行已定位的根因及修复待复验：setup-python 在 Ubuntu 26.04 镜像失败（改为三级回退：tool cache / 种子 / 固定 URL 下载）；setup-uv 的 GitHub API 匿名限流（固定 0.9.8，github-token 置空）；AI Review 缺少 Secret 时跳过（组织级 Secrets 已由用户配置，仓库级仍是文档要求的位置）。
