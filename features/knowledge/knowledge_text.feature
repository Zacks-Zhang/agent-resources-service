# language: zh-CN
功能: ARS 知识文本 v1
  知识库是 caller 所有的可检索状态：文本与 Markdown 摄入后由内建 provider 解析、切分并建立
  PostgreSQL 全文索引；检索在 SQL 中下推 ACL，并返回可定位到文档版本的引用；删除先写
  tombstone 再异步清理。所有读写都经真实 FastAPI 入口、真实 PostgreSQL（RLS）与真实对象存储，
  状态变化与 outbox 事件同事务，默认不记录正文。

  场景: 按文本创建文档并摄入后可检索并定位引用
    假如 caller A 拥有一个知识库
    当 caller A 按文本创建文档并完成摄入任务
    那么 摄入任务成功且 parse、chunk、index、publish 四个阶段全部完成
    并且 检索命中该文档并返回 ts_rank_cd 分数
    并且 响应中的 index_revision 与知识库的 published_index_revision 一致
    并且 命中携带文档版本、chunk 定位信息与引用 URI
    并且 通过引用 URI 中的 chunk_id 读取到同一文本片段

  场景: Markdown 文档保留结构路径且切分确定
    假如 caller A 拥有一个知识库
    当 caller A 创建包含一级标题 "发布计划" 与其下小节 "风险" 的 Markdown 文档并摄入
    那么 每个命中的 structure_path 以 "H1:发布计划" 开头
    并且 "风险" 小节下的文本所在 chunk 的 structure_path 为 "H1:发布计划/H2:风险"
    并且 使用同一 IndexRevision 配置重新切分得到相同的 chunk_digest 序列

  场景: 重复摄入幂等且 worker 中断后只补未完成 chunk
    假如 caller A 拥有一个知识库并已摄入一个文档
    当 相同的 document_version 与 index_revision 再次摄入
    那么 chunk 数量不变且 chunk_digest 集合相同
    当 另一个任务只写入了部分 chunk 后 worker 中断，新 worker 重新执行该任务
    那么 新 worker 只插入尚未完成的 chunk
    并且 最终 chunk 完整且任务成功

  场景: 旧 worker 的租约失效后不能发布 index pointer
    假如 caller A 拥有一个知识库与一个排队中的摄入任务
    当 worker 1 认领任务后租约过期，worker 2 认领并完成任务
    那么 worker 1 的进度写入、完成与发布都被拒绝为 StaleLease
    并且 published_index_revision 只反映 worker 2 的发布

  场景: 上传会话使用短期单用途预签名 URL 并在完成时校验
    假如 caller A 拥有一个知识库
    当 caller A 创建声明大小、digest 与 mime 的上传会话
    那么 响应包含 PUT 预签名 URL、有效期为 600 秒且不含 object_key
    当 caller A 通过预签名 URL 上传匹配的对象并完成会话
    那么 文档以 upload 来源创建且下载得到相同字节
    并且 同一会话不能再次完成
    当 上传对象的大小、digest 或 mime 与声明不符
    那么 完成请求被拒绝为 422 upload_mismatch
    当 会话已过期，或由 caller B 完成该会话
    那么 完成请求分别被拒绝为 409 upload_session_not_open 与 404 upload_session_not_found

  场景: 检索在 SQL 中下推 ACL 且跨 caller 不可区分
    假如 caller A 的 actor 创建了带 actor 维度的文档，caller B 拥有相同 user id 的同名知识库
    当 CALLER_ONLY 主体检索 caller A 的知识库
    那么 结果为空
    当 caller A 的 actor 附带与自身一致的过滤检索
    那么 命中该文档
    当 caller A 的 actor 附带其他 user 的过滤检索
    那么 请求被拒绝为 403 scope_violation
    当 caller B 读取 caller A 的知识库、文档或 chunk
    那么 响应与资源不存在不可区分
    当 caller A 以尚未发布的 index_revision 检索
    那么 请求被拒绝为 409 index_not_ready

  场景: tombstone 立即排除文档且后台清理不恢复可见性
    假如 caller A 拥有一个已摄入并可检索的文档
    当 caller A 删除该文档
    那么 文档立即变为 deleted 且 cleanup_status 为 pending
    并且 新的检索立即不再命中该文档
    当 后台清理删除对象存储内容时遇到 404
    那么 清理任务成功且文档 cleanup_status 变为 confirmed
    并且 文档仍然不可检索
    当 对象存储清理抛出异常
    那么 任务失败为 object_cleanup_failed 且文档 cleanup_status 为 reconcile_required
    并且 文档仍然不可检索

  场景: 状态变化与 outbox 事件同事务
    假如 caller A 拥有一个知识库
    当 caller A 创建文档、摄入任务状态变化并删除文档
    那么 每个 aggregate 的事件序号从 1 开始连续递增
    并且 事件 payload 不含正文、标题、查询或 object_key
    当 业务事务回滚
    那么 不残留事件或业务行

  场景: 不支持的能力返回明确的 capability 错误
    假如 caller A 拥有一个知识库
    当 caller A 请求 rerank、手工修改 chunk 或上传非文本 mime
    那么 响应为 422 capability_unsupported

  场景: 检索受 bounded timeout 保护
    假如 caller A 拥有一个已发布的知识库
    当 PostgreSQL 语句超过 statement_timeout 被取消
    那么 查询被映射为 504 retrieval_timeout
