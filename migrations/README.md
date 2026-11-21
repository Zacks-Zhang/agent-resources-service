# PostgreSQL 迁移基座

本目录提供无新增 Python 依赖的 PostgreSQL 迁移 runner。它只管理指定域已有
schema 中的 `_ars_migration_history` 表，不创建业务 schema，也不定义任何领域表。

## 权限与隔离

每个域使用独立 schema、迁移账号和运行时账号。迁移账号拥有该域对象并可创建
history 表；运行时账号只获得业务所需的最小权限，不能修改 history、执行 DDL 或
读取其他域。业务表必须同时启用 `ENABLE ROW LEVEL SECURITY` 与
`FORCE ROW LEVEL SECURITY`，运行时账号必须是 `NOSUPERUSER NOBYPASSRLS` 且不能
拥有业务表。迁移和运维身份不能作为应用运行时身份。

RLS 是认证和 CallerScope 之后的第二道防线，不能替代认证。应用在事务内以参数化
`set_config` 分别设置 `app.tenant_id` 和 `app.caller_id`，repository 仍需接收并校验
已认证的 CallerScope。

各域有独立 revision 链和 history 表。不同域可以各自存在 `0001`；runner 的数据库
级、按 domain 区分的 advisory transaction lock 不会把另一个域的版本视为已应用。

## 文件与执行顺序

迁移文件名必须是：

```text
<revision>_<label>.expand.sql
<revision>_<label>.contract.sql
```

revision 只含 ASCII 数字，推荐使用 `0001`、`0002` 等定长形式。runner 按数值排序，
前导零不改变 revision 身份；同一域、同一 phase 的重复 revision 会直接失败。
凡扩展名按大小写不敏感判断为 `.sql` 的文件都必须完整匹配上述小写命名；误拼
phase、遗漏 label 或其他可疑命名会在任何 SQL 执行前失败。合法的其他 phase 文件
仍由对应 phase 单独发现，非 `.sql` 文件忽略。
文件必须为 UTF-8。runner 在任何 SQL 执行前扫描全部同 phase 文件，拒绝普通 SQL
区域中的任何未引用反斜杠，包括与 SQL 同行的 `\\echo`、`\\quit` 和其他 psql meta
command；字符串、dollar body 和注释内的反斜杠不属于这一规则。runner 还拒绝语句
开头的 `BEGIN`、`START`、`COMMIT`、`ROLLBACK`、`END`、`ABORT`、`SAVEPOINT`、
`RELEASE`、`PREPARE TRANSACTION`。

普通非 E 单引号字符串内的任何反斜杠都会被拒绝；需要反斜杠时必须显式使用
`E'...'`，其中 escaped quote 和双反斜杠按 E 字符串处理。该保守规则不依赖连接、
角色或数据库的 `standard_conforming_strings` 设置。扫描会跳过单/双引号、
dollar-quoted body、line comment 和嵌套 block comment，因此 PL/pgSQL
trigger/function body 中的 `BEGIN`、`END` 与分号不会被误判为 runner 的事务控制。

`expand` 包含结构扩展、兼容约束及数据回填，只执行 `.expand.sql`。不带
`--revision` 时执行全部待执行 expand；带 `--revision NNNN` 时执行到该 revision
（含）且该 revision 必须存在。

滚动顺序为 **expand/backfill → 相邻应用版本共存 → 旧版本全部退出 → contract**。
contract 永远不会被 expand 命令自动执行，必须显式指定 phase 和单个 revision：

```text
--phase contract --revision 0003
```

对应 expand 尚未应用时，contract 失败。contract 还要求当前目录存在同 revision 的
expand 文件，并在 advisory lock 和 history 读取后分别检查 expand 已应用且其 history
checksum 与当前文件 SHA-256 精确一致；只追加注释造成的漂移也会拒绝 contract。
expand 与 contract 使用相同 revision 的不同 history 行。

共存期的双向兼容 trigger 必须覆盖 INSERT 和 UPDATE：单边 UPDATE 同步另一列，
双边同值更新允许，双边不同值明确拒绝；contract 不得改写已提交的同步结果。

## CLI

主机已安装 `psql` 时，命令后缀可以省略，默认执行 `psql`：

```bash
uv run python -m migrations._runner \
  --domain alpha \
  --directory /path/to/alpha-migrations \
  --phase expand \
  --database-url 'postgresql://alpha_migrate:password@localhost/ars'
```

主机没有 `psql` 时，可以在 `--` 后提供容器内的命令前缀。runner 不使用 shell，
会在前缀后追加 `--no-psqlrc`、`ON_ERROR_STOP`、database URL，并通过 stdin 发送
SQL，因此也适用于 `docker compose exec -T`：

```bash
uv run python -m migrations._runner \
  --domain alpha \
  --directory /path/to/alpha-migrations \
  --phase expand \
  --database-url 'postgresql://alpha_migrate:password@localhost/ars' \
  -- docker compose -p ars-f04-local -f deploy/compose/compose.yml \
  exec -T postgres psql
```

显式 contract 示例：

```bash
uv run python -m migrations._runner \
  --domain alpha \
  --directory /path/to/alpha-migrations \
  --phase contract \
  --revision 0003 \
  --database-url 'postgresql://alpha_migrate:password@localhost/ars' \
  -- docker compose -p ars-f04-local -f deploy/compose/compose.yml \
  exec -T postgres psql
```

## 一致性保证

每个文件在独立 PostgreSQL 事务中执行：取得该 domain 的
`pg_advisory_xact_lock`，创建或读取 history，检查 checksum，再执行文件 SQL 和
history 插入。并发 runner 的等待者取得锁后会重新检查 history，因此同一文件不会
被重复应用。已应用且 checksum 不变的文件重跑为 no-op，已应用文件的字节发生
SHA-256 漂移时拒绝继续。

业务 SQL 或 history 写入失败会返回非零退出；psql 以 `ON_ERROR_STOP` 停止，未提交
事务随连接关闭回滚。正常路径在 COMMIT 后重新查询对应 phase、revision 和 checksum
的已提交 history，只有查询存在才输出独立 applied marker；runner 同时要求 psql 返回
0 且 applied/no-op marker 恰好各按预期出现一次，否则报告失败，不信任迁移体自行退出。
原子性不依赖业务 SQL 中的 `IF NOT EXISTS`。psql 的具体错误和失败文件名会保留在
stderr 中。

本地 PostgreSQL/MinIO 基座只验证迁移、RLS 和对象 digest 等基础行为，不实现或替代
生产数据访问层、Foundation 认证、生产凭据挂载、真实云 S3、备份恢复或基础设施
conformance。
