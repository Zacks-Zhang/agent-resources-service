# ARS Skill Provider SPI v1

本目录说明 `SkillProviderSPI v1` 的端口语义与 capabilities 结构。它是 Skill 域外部
provider（ARS 默认 registry、Git provider、Anthropic Skills API）的唯一接入契约；
provider 适配器不在本契约内实现。

## 端口方法

| 方法 | 语义 |
|---|---|
| `describe` | 返回 provider 身份、协议版本与 capabilities 声明；不得返回凭据或内部地址。 |
| `validateConfig` | 校验调用方配置；配置非法时抛 `invalid_config`，不得发起远端写操作。 |
| `listSkills` | 列出该 provider 可见的 Skill 标识与名称；结果受 caller scope 约束。 |
| `fetchVersion` | 取得一个 Skill 的版本元数据；必须给出不可变的上游 revision 或 digest。 |
| `fetchFile` | 取得版本内单个文件的字节与摘要；文件缺失时显式报错，不得伪造内容。 |
| `resolveDependencies` | 解析依赖闭包并返回候选节点与边；闭包不完整时显式失败。 |
| `fetchDependencyMetadata` | 取得依赖节点的元数据（精确版本、来源、revision）。 |
| `fetchArtifact` | 取得依赖制品字节；必须按不可变 digest 寻址。 |
| `publishVersion` | 宿主 verifier 从真实不可变记录签发 proof 后发布；provider 不得自行改变扫描结论或伪造证据。 |
| `deprecate` | 废弃一个已发布版本；不得删除历史不可变记录。 |
| `healthCheck` | 返回 provider 当前可用性；健康状态不改变授权或信任结论。 |

## capabilities 冻结结构

`describe` 返回的 capabilities 固定为下列字段，宿主不得推断未声明能力，provider
不得追加字段。

| 字段 | 类型 | 语义 |
|---|---|---|
| `provider_id` | 标识符 `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$` | provider 身份。 |
| `protocol_version` | 语义版本 `^\d+\.\d+\.\d+$` | SPI 协议版本，固定 `1.0.0`。 |
| `root_artifact_read` | boolean | 是否支持读取根制品（`SKILL.md`、`scripts`、`references`、`assets`）。 |
| `root_artifact_write` | boolean | 是否支持发布根制品版本。 |
| `dependency_source` | boolean | 是否能作为依赖来源提供节点。 |
| `immutable_digest` | boolean | 是否对制品提供不可变 digest 引用。 |
| `locked_dependencies` | boolean | 是否能提供完整依赖闭包并支持锁定。 |
| `closure_node_limit` | integer 1..10000 | 一次闭包解析允许的最大节点数。 |

## 能力声明约束

- 根制品读写与依赖来源能力分别声明：provider 可以只做根制品读取而不提供依赖来源。
- **不支持不可变 digest 或完整闭包的 provider 不得声明 `lockedDependencies` 能力**；
  `immutable_digest` 与 `locked_dependencies` 同时为真时，宿主才允许该 provider 的
  版本进入可发布流程。
- `closure_node_limit` 缺省为 64；超出上限时解析必须失败，不得截断闭包。
- `locked_dependencies` 为真时 `dependency_source` 必须为真。
- verified 证据只能由 ARS verifier 从真实记录签发内部 proof；provider 返回的引用不能替代 proof。

## 约束

- provider 返回的错误必须映射为 `ars.spi.v1` 公共错误码（`invalid_config`、
  `permission_denied`、`rate_limited`、`timeout`、`unavailable`、
  `invalid_response`、`capability_unsupported` 等），不得泄漏上游堆栈、地址或凭据。
- provider 不得自行执行 Skill 自带脚本、包 lifecycle hook 或安装脚本；执行由调用方
  沙箱负责，ARS 域内只校验、存储与分发制品。
- provider 不得以"下载时间"伪装内容版本：无法给出上游不可变 revision 的版本必须
  显式拒绝，而不是生成时间戳版本号。
- 跨 caller 可见性由 ARS 域判定；provider 返回的标识不得被当作授权凭据。

## UNCOVERED

- Git provider 与 Anthropic Skills API 的真实 conformance 执行与凭据挂载。
- 生产 Foundation 认证、SDK 与 SPI 通道装配。
- 依赖闭包、lock、bundle、安装与撤销的实现（属下游依赖层）。
