# MCP 冻结协议资产

本目录保存 MCP `2026-07-28` 核心协议与官方 Tasks 扩展的离线协议基线。版本目录中的四份 `schema.json` / `schema.ts` 是上游固定提交的逐字节副本，不在本仓库手改。

上游资产与许可证边界集中记录在 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。根 MIT License 仅适用于本项目原创代码，不覆盖或取代 vendored 协议资产。

官方 `core/schema.json` 自带末尾空行，`core/.gitattributes` 仅对该文件豁免 `blank-at-eof` 检查并保留 `trailing-space` 检查，以保持官方字节和 digest。

## 目录与来源

- `2026-07-28/core/`：核心 JSON Schema 与 TypeScript 定义。
- `2026-07-28/tasks/`：`io.modelcontextprotocol/tasks` 扩展 JSON Schema 与 TypeScript 定义。
- `2026-07-28/sources.json`：官方标签、不可变提交、逐文件固定 raw URL 和 SHA256；也记录 Tasks 正式规范的 URL 与摘要。
- `2026-07-28/core/LICENSE`：核心上游固定提交的许可证正文逐字节副本。
- `2026-07-28/tasks/LICENSE`：Tasks 上游固定提交的许可证正文逐字节副本。
- `THIRD_PARTY_NOTICES.md`：vendored 路径、上游来源、许可证适用范围和根 MIT 边界。

摘要由本项目从固定提交独立计算并交叉核对，不是上游签名。`scripts/generate_mcp_types.py` 内的 `FROZEN_SOURCES` 独立固定 core/Tasks 的 tag、commit、四个 upstream path 和 SHA256；默认生成与 `--check` 都要求 `sources.json` 精确匹配这些冻结事实，再核对本地资产 digest。

协议 re-pin 必须在同一评审变更中显式更新生成器冻结事实、sources、官方资产、generated 和 semantic，不能只重生成一组相互自洽的文件。生成和检查不得访问网络或使用浮动版本别名。离线门禁只证明本地交付未偏离冻结常量，不重新证明远端内容，也不阻止同时篡改所有代码与常量的恶意行为。

## 生成与 drift 检查

Pydantic 生成只读取本地 `core/schema.json` 与 `tasks/schema.json`。`schema.ts` 不作为生成输入，用于交叉核对核心类型、wire 常量和规范注释；Tasks 的 `spec.types.ts` 是上游生成器的 vendored 输入，不是本仓库的第三套协议来源。

在仓库根目录使用：

```bash
# 从冻结 JSON Schema 重生成已检入的 Pydantic v2 模块。
uv run python scripts/generate_mcp_types.py

# 只检查生成物、来源摘要和语义漂移；发现差异应非零退出。
uv run python scripts/generate_mcp_types.py --check

# 干净检出中重生成后，以下 diff 应为空，status 应无输出。
git diff --exit-code -- src/ars/domains/mcp/protocol
git status --short -- src/ars/domains/mcp/protocol
```

生成文件必须带来源摘要和“禁止手改”标记。语义门禁必须比较 `required`、union、enum、`additionalProperties`，不能只做文本复制或仅检查 Python 能否导入。手改生成物后应使用 `--check` 验证门禁确实失败，而不是接受更新后的输出。

## raw golden vectors

raw JSON/HTTP 向量位于 `tests/contract/mcp/vectors`，聚焦测试可用：

```bash
uv run pytest --no-cov tests/contract/mcp -q
```

聚焦命令使用 `--no-cov` 关闭全局覆盖率门槛；完整 `uv run pytest` 仍执行覆盖率检查。raw harness 不得导入生成的 MCP 模型，也不得在运行时访问外网。它独立验证线上字节、HTTP header、Base64、结果分派和 Tasks 能力绑定，防止生成类型与线协议同时偏离后仍形成自洽假象。非法输入和厂商扩展向量是本仓库依据规范构造的回归用例，不冒充上游官方向量。

协议行为、严格校验边界和未覆盖范围见 [MCP 协议说明](../../docs/protocols/mcp/README.md)。
