# MCP 协议资产第三方许可声明

本文件记录 `contracts/mcp/` 中 vendored 上游协议资产的来源与适用许可边界。本文不是许可证正文，也不改变任何上游资产或本项目代码的许可；许可证正文以本目录中逐字节保存的上游 `LICENSE` 副本为准。

## 核心协议资产

- 上游仓库：`modelcontextprotocol/modelcontextprotocol`
- 标签 / 固定提交：`2026-07-28` / `5f5440bb26a62e2cf3440b92da5a667efa03b267`
- Vendored 路径：`2026-07-28/core/schema.json`、`2026-07-28/core/schema.ts`
- 许可证副本：`2026-07-28/core/LICENSE`
- 许可证副本 SHA256：`0382b0057770ca05e9c350a50aa3b1c1fea84da0bc81d723bf00b9aa841be58a`

上游核心 `LICENSE` 是从 MIT License 向 Apache License 2.0 的过渡文件。其说明为新代码和规范贡献采用 Apache-2.0；未明确同意重新许可的原 MIT 贡献继续适用 MIT；规范之外的文档适用 CC-BY-4.0。文件同时保留 Apache License 2.0、MIT License 与 CC-BY-4.0 的相关文本。不同上游贡献具有不同的许可历史；本仓库原样保存该文件，不在 notice 中重新判断或改变各贡献的适用条款。

## Tasks 扩展资产

- 上游仓库：`modelcontextprotocol/ext-tasks`
- 标签 / 固定提交：`v0.2.3` / `cc9aaac1047a9440b07486e38f37060bbebeef4c`
- Vendored 路径：`2026-07-28/tasks/schema.json`、`2026-07-28/tasks/schema.ts`、`2026-07-28/tasks/specification.md`
- 许可证副本：`2026-07-28/tasks/LICENSE`
- 许可证副本 SHA256：`70559d215777f20bb14de53b336db2bb41fc58712f1d6f43e6a7dd2c82b1d6df`

上游 Tasks 扩展的许可证副本为 Apache License 2.0。其适用对象是上述固定提交中的 vendored 资产；本文件不把该许可扩展到本项目原创代码，也不把本项目根 MIT License 扩展到这些上游资产。

## 生成物与来源说明

`src/ars/domains/mcp/protocol/generated/` 中的生成物由上述冻结 JSON Schema 生成，并带有所用来源的摘要与禁止手改标记。该目录及生成过程通过本 notice 说明上游来源；notice 不构成额外的重新许可，也不改变生成物所继承或适用的上游条款。仓库根 MIT License 仅适用于本项目原创代码，不覆盖或取代 vendored 协议资产，也不会重新许可上游资产或本项目代码。

上游原始字节、固定 URL 和逐文件 digest 继续以 `2026-07-28/sources.json` 为准。许可证副本必须从所列固定提交取得；任何 re-pin 都应同时审查来源、许可证副本、digest 和生成物。
