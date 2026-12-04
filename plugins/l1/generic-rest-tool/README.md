# generic-rest-tool L1 fixture

`generic-rest-tool` 是 F11 的受限纵向样例，不是任意 URL 代理。它演示管理员审核的 YAML、严格输入 schema、F10 Jinja renderer、宿主 endpoint allowlist、固定 DNS 连接、有界响应和 MCP 文本/结构化结果。

该 fixture 只有一个只读 operation `get_user`。endpoint ID 必须由宿主配置绑定到 `https://api.example.invalid`；manifest 没有可覆盖的完整 URL。`example_api_key` 只通过受信 `SecretProvider` 注入同一 origin 的 `Authorization` header。跨 origin redirect 永久剥离该凭证。

输入必须恰好包含字符串字段 `user_id` 和 `include`。输出窄化为 `data.id` 与 `data.name`，不返回原始 body、headers 或错误体。

```json
{"user_id": "u-1", "include": "profile"}
```

成功结果为 MCP text content，以及同内容的 `structuredContent: {"id": "...", "name": "..."}`。真实 KMS/Vault、sender-constrained credential broker、production endpoint 和真实上游 trade contract 属于 F09/P03/后续验收，未在本 fixture 中伪造。
