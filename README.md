# agent-resources-service

基于 Python FastAPI 的 Agent 资源管理与网关项目，目标是统一管理 skill、MCP、知识库、本体库、记忆系统、模型等资源。

> 当前处于初始化阶段，仅提供服务健康检查。上述各类资源的管理与网关能力均尚未实现。

## 当前能力

- `GET /health`：返回服务健康状态。

## 环境要求

- Python 3.12（`.python-version` 固定为 `3.12.12`）
- uv

## 安装

在项目根目录执行：

```bash
uv sync --locked
```

## 快速开始

启动开发服务：

```bash
uv run uvicorn ars.main:app --reload
```

请求健康检查：

```bash
curl http://127.0.0.1:8000/health
```

预期响应：

```json
{"status":"ok"}
```

## 本地开发、测试与构建

```bash
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run ty check
uv run lint-imports
uv run python scripts/check_module_size.py src --max-lines 400
uv run pytest
uv build
```

测试包含分支覆盖率、健康检查 Gherkin 场景和依赖方向负向验证。覆盖率下限按本次实测基线设为 100%，不得在后续变更中通过下调门槛掩盖未覆盖代码。

变异测试只在夜间定时或手动工作流中运行，不阻塞 PR；存活变异体需要人工审查：

```bash
uv run mutmut run
uv run mutmut results
```

## 贡献

贡献流程、分支约定和验证要求见 [CONTRIBUTING.md](CONTRIBUTING.md)，用户可见变化记录见 [CHANGELOG.md](CHANGELOG.md)。

## 安全

请勿通过公开 Issue 披露漏洞细节。安全报告渠道状态与处理边界见 [SECURITY.md](SECURITY.md)。

## 许可证

本项目采用 [MIT 许可证](LICENSE)。
