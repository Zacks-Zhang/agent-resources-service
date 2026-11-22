# 变更日志

## Unreleased

### 变更

- 运行环境统一为 Python 3.12，应用包迁移为 `ars`，启动入口改为 `ars.main:app`。
- 增加分支覆盖率、Ruff 复杂度与函数规模、模块大小、类型、依赖方向、Gherkin 和夜间变异测试门禁。

### 新增

- 初始化 FastAPI 服务骨架，提供 `GET /health` 健康检查。
- 添加 MIT 许可证。
- 为 StoredEvent 增加数据库内 RFC 8785/JCS 规范化与 SHA-256 校验，统一 repository 和直接 SQL writer 的 canonical payload 写入规则，阻止不可重放事件及其审计关联提交。
- 为事件 payload 增加 Unicode、ECMAScript 数字、递归深度和 canonical 字节大小的有界失败处理，并保持合法 replay 与 caller 隔离。
