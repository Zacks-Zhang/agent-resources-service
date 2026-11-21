# 变更日志

## Unreleased

### 变更

- 运行环境统一为 Python 3.12，应用包迁移为 `ars`，启动入口改为 `ars.main:app`。
- 增加分支覆盖率、Ruff 复杂度与函数规模、模块大小、类型、依赖方向、Gherkin 和夜间变异测试门禁。

### 新增

- 初始化 FastAPI 服务骨架，提供 `GET /health` 健康检查。
- 添加 MIT 许可证。
