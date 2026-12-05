# language: zh-CN
功能: ARS 模型域 v1 同步纵切
  模型域以 caller 内稳定的 alias 与 route revision 管理模型路由，默认 direct-model provider
  直连 OpenAI-compatible 上游。原生入口与 OpenAI-compatible profile v1 共用同一应用契约、
  配额、审计与不确定性事实；所有状态变化与 outbox 事件在同一 PostgreSQL 事务提交，
  请求/响应正文默认不落库，密钥与内部端点永不进入响应、错误、日志或事件。

  场景: 模型目录按 caller 隔离
    假设 caller A 与 caller B 各自发布了同名 alias "chat" 指向不同模型
    当 caller A 列出模型
    那么 只返回 caller A 自己的 alias "chat" 及其 route revision
    并且 caller B 列出模型时看不到 caller A 的任何 alias
    并且 caller A 查询 caller B 专属的 alias 能力得到 404 alias_not_found

  场景: 能力视图描述路由与执行边界
    假设 caller A 已发布 alias "chat" 的 route revision 1
    当 caller A 查询 alias "chat" 的能力
    那么 响应包含 model_id、route_revision 1 与模型能力
    并且 execution_modes 为 ["sync"] 且 stream、responses、batches 均为 false
    并且 profiles 只列出该路由满足的 OpenAI profile

  场景: 异步执行模式被明确拒绝
    假设 caller A 已发布 alias "chat" 的 route revision 1
    当 caller A 以 execution_mode "async" 调用原生 chat completions
    那么 响应为 422 且错误码为 execution_mode_unsupported
    并且 上游收到的请求数为 0

  场景: 同步 chat 返回实际路由与用量
    假设 caller A 已发布 alias "chat" 的 route revision 1 并指向一个可用上游
    当 caller A 同步调用原生 chat completions
    那么 响应 200 且 model 为上游实际模型标识、route_revision 为 1
    并且 usage 为已知的 prompt_tokens、completion_tokens、total_tokens
    并且 finish_reason 为 stop 且包含 invocation_id 与 provider_request_id

  场景: Chat 用量未知时省略 usage
    假设 caller A 已发布 alias "chat" 的 route revision 1 且上游不返回 usage
    当 caller A 通过 OpenAI 兼容入口请求 chat completions
    那么 响应 200 且正文省略整个 usage 字段
    并且 正文不包含任何为 0 伪造的用量字段

  场景: Embeddings 用量未知时显式失败
    假设 caller A 已发布 alias "embed" 的 route revision 1 且上游不返回 usage
    当 caller A 通过 OpenAI 兼容入口请求 embeddings
    那么 响应 502 且错误码为 usage_unavailable
    并且 响应头 x-should-retry 为 false

  场景: 原生 embeddings 用量未知时标记 unknown
    假设 caller A 已发布 alias "embed" 的 route revision 1 且上游不返回 usage
    当 caller A 同步调用原生 embeddings
    那么 响应 200 且 usage 的 status 为 "unknown"
    并且 正文不包含为 0 伪造的 token 计数

  场景: 幂等键重放原响应
    假设 caller A 已发布 alias "chat" 的 route revision 1
    当 caller A 以同一 Idempotency-Key 与同一请求体两次调用 chat completions
    那么第二次响应与第一次响应的状态码、响应头和响应字节完全一致
    并且 上游只收到一次请求

  场景: 同一幂等键携带不同请求体时冲突
    假设 caller A 已使用 Idempotency-Key "k1" 调用过 chat completions
    当 caller A 以 Idempotency-Key "k1" 携带不同请求体再次调用
    那么 响应 409 且错误码为 idempotency_key_conflict
    并且 上游请求数保持不变

  场景: OpenAI 兼容入口拒绝未知字段
    假设 caller A 已发布满足 chat profile 的 alias "chat"
    当 caller A 通过 OpenAI 兼容入口提交含有未定义字段的请求体
    那么 响应 400 且错误码为 unsupported_parameter 并指出字段名
    并且 上游收到的请求数为 0

  场景: 原生入口拒绝未知字段
    假设 caller A 已发布 alias "chat" 的 route revision 1
    当 caller A 向原生 chat completions 提交含有未定义字段的请求体
    那么 响应为 422 的 problem+json 且错误码为 invalid_request
    并且 上游收到的请求数为 0

  场景: 未开放的端点返回 404
    当 caller A 请求 /openai/v1/responses
    那么 响应 404 且错误码为 unsupported_endpoint
    并且 响应头 x-should-retry 为 false
    当 caller A 请求 /openai/v1/rerank
    那么 响应 404
    当 caller A 请求原生 /model-responses 与 /model-batches
    那么 两个请求均为 404 且没有创建任何调用记录

  场景: 未发送到上游的候选失败时故障转移
    假设 caller A 的 alias "chat" 有两个候选端点且策略允许故障转移
    并且 第一个候选在请求发送前失败
    当 caller A 同步调用 chat completions
    那么 响应 200 且实际模型为第二个候选的上游模型
    并且 第一个候选的上游请求数为 0 而第二个候选的上游请求数为 1

  场景: 已发送到上游后不切换候选
    假设 caller A 的 alias "chat" 有两个候选端点且策略允许故障转移
    并且 第一个候选已收到请求后超时且结果不明
    当 caller A 同步调用 chat completions
    那么 响应 503 且错误码为 outcome_unknown
    并且 第二个候选的上游请求数为 0

  场景: 策略禁止故障转移时保持失败
    假设 caller A 的 alias "chat" 有两个候选端点且策略禁止故障转移
    并且 第一个候选在请求发送前失败
    当 caller A 同步调用 chat completions
    那么 响应为错误且第二个候选的上游请求数为 0

  场景: 熔断按端点生效
    假设 caller A 的 alias "chat" 的唯一候选端点已连续发送失败达到阈值
    当 caller A 同步调用 chat completions
    那么 响应 503 且错误码为 circuit_open 并包含 retry_after_ms
    并且 上游请求数不再增加

  场景: 超过配额时限流
    假设 caller A 在当前窗口内的调用次数已达到配额
    当 caller A 再次调用 chat completions
    那么 响应 429 且错误码为 rate_limit_exceeded
    并且 响应包含 Retry-After
    并且 上游请求数不再增加

  场景: 密钥与内部端点永不泄露
    假设 caller A 的端点使用密钥引用 "env:UPSTREAM_KEY" 与内部 base_url
    当 caller A 调用模型且上游返回错误、无效响应或正常响应
    那么 响应正文、错误正文、服务日志与 outbox 事件都不包含密钥值与 base_url
    并且 注册端点的响应不包含 secret_ref 与 base_url

  场景: 状态变化与 outbox 事件同事务
    假设 caller A 以管理员身份发布 alias "chat" 的 route revision 1
    那么 事务提交后 outbox 含有 model.route_revision_published 事件
    并且 事件 payload 只含 alias、revision 与候选数量
    当 caller A 的调用成功或失败
    那么 outbox 分别含有 model.invocation_completed 或 model.invocation_failed 事件
    并且 事件不含请求或响应正文

  场景: 事务回滚不残留任何记录
    假设 caller A 发布 route revision 时事务在写入事件后回滚
    那么 数据库中不存在该 route revision、alias 更新或事件
    当 调用在完成阶段事务回滚
    那么 调用返回 model_unavailable 且不残留完成态幂等记录或事件

  场景: 注册表写入幂等且端点只接受 https
    当 管理员以同一 Idempotency-Key 与同一请求体两次注册 model_id "m1"
    那么 第二次响应与第一次一致且模型只有一条记录
    当 管理员以同一 Idempotency-Key 携带不同请求体注册 model_id "m1"
    那么 响应 409 且错误码为 idempotency_key_conflict
    当 管理员注册 base_url 为 http 的端点
    那么 响应 400 且错误码为 invalid_request

  场景: 原生 rerank 与 embeddings 的维度校验
    假设 caller A 已发布支持 rerank 的 alias "rank" 与固定维度的 alias "embed"
    当 caller A 同步调用原生 rerank
    那么 响应 200 且 results 按 relevance_score 降序包含 index
    当 caller A 以未声明的 dimensions 调用原生 embeddings
    那么 响应 400 且错误码为 unsupported_dimensions
    并且 上游收到的请求数为 0

  场景: OpenAI 兼容模型列表按 profile 过滤
    假设 caller A 的 alias "chat" 满足 chat profile 且 alias "embed" 满足 embeddings profile
    当 caller A 请求 /openai/v1/models
    那么返回同时包含 "chat" 与 "embed" 的并集列表
    当 caller A 请求 /openai/v1/models?profile=embeddings
    那么只返回 "embed"
    当 caller A 请求 /openai/v1/models?profile=responses
    那么 响应 400 且错误码为 unsupported_profile
