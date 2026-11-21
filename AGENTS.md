# 质量门禁

## 交付前必须本地跑通

- `uv run pytest`
- `uv run ruff check .`
- `uv run ty check`
- `uv run lint-imports`
- `uv run python scripts/check_module_size.py src --max-lines 400`

## 工作方式

- 修 bug：先写一个能复现 bug 的失败测试，再改实现。
- 新功能：先在 features/ 写 Gherkin scenario，再实现。
- 禁止为满足覆盖率写无断言或弱断言测试；覆盖率是下限不是目标。
- 任何门禁红灯：修复根因，禁止调大阈值、加 noqa/ignore 绕过；确需例外时在 PR 描述中写明理由。
- 新增第三方依赖：在 PR 描述中说明理由。
- QA 验收由人负责，agent 不得宣称替代 QA。
