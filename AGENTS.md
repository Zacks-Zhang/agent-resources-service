# 质量门禁

## 交付前必须本地跑通

本清单与 `.github/workflows/ci.yml` 的 `check` job 逐步对应；权威来源是该 workflow，本节只是镜像，两者不一致时以 workflow 为准。

1. Linux fd 能力断言（对应 CI 步骤 Verify fixed Linux Python fd APIs）：`python -I -c 'import os; assert callable(getattr(os, "pidfd_open", None)); assert callable(getattr(os, "memfd_create", None)); os.close(os.pidfd_open(os.getpid())); os.close(os.memfd_create("ars-ci-capability"))'`。macOS/Darwin 本地不适用：本地不适用不等于失败，权威结论取自 ubuntu-24.04 的 CI run。
2. `uv sync --locked`
3. `uv run ruff check .`
4. `uv run ruff format --check .`
5. `uv run ty check`
6. `uv run lint-imports`
7. `uv run python scripts/check_module_size.py src --max-lines 400`
8. `uv run pytest`，必须全量运行：`pyproject.toml` 的 `addopts` 含 `--cov=src` 且 `fail_under = 100`，只跑单个测试文件会因覆盖率不足而以退出码 1 失败；聚焦运行须加 `--no-cov` 才能得到真实退出码，且不能替代全量运行。
9. `uv build`

## 工作方式

- 修 bug：先写一个能复现 bug 的失败测试，再改实现。
- 新功能：先在 features/ 写 Gherkin scenario，再实现。
- 禁止为满足覆盖率写无断言或弱断言测试；覆盖率是下限不是目标。
- 任何门禁红灯：修复根因，禁止调大阈值、加 noqa/ignore 绕过；确需例外时在 PR 描述中写明理由。
- 新增第三方依赖：在 PR 描述中说明理由。
- QA 验收由人负责，agent 不得宣称替代 QA。
