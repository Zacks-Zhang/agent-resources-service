# ARS MCP Capability Discovery Port

本目录描述控制面刷新所依赖的最小发现端口。它不是北向 MCP 协议，也不是插件 SPI 的
通用 `callTool`；真实上游发现协议与 provider 适配器不在 G01 切片交付。

```python
class DiscoveryPort(Protocol):
    async def discover(
        self, scope: CallerScope, bindings: Sequence[SourceBinding]
    ) -> tuple[DiscoveredCapability, ...]: ...
```

- 输入是已认证的 `CallerScope` 与 workspace 当前绑定集合；实现不得返回其他 caller 的能力。
- 输出是尚未派生 `mapping_id` 的 `DiscoveredCapability` 序列，每条含 `binding_id`、
  `binding_revision`、`source_type`、`capability_kind`、`original_locator` 与 descriptor。
- 任何条目或页数超限必须抛 `DiscoveryLimitExceeded`，不得截断后返回部分结果。
- 返回值只描述目录内容，不含 enabled、授权、健康或 trust 等动态状态；这些由 overlay 与请求级
  授权分别计算。

G01 只提供端口与测试 fake；生产实现、重试、分页与真实上游协议适配标记为 UNCOVERED。
协议细节见 [控制面协议](../../../docs/protocols/mcp/control-plane.md)。
