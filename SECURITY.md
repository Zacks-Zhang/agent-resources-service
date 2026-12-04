# 安全政策

## 支持版本

项目尚未发布正式版本，安全修复支持范围将在首次正式发布时明确。

## 私密报告

当前尚未确认可用的私密漏洞报告渠道，也未确认 GitHub Private vulnerability reporting 已启用。请勿通过公开 Issue、Pull Request 或其他公开渠道披露漏洞细节。

- [ ] 项目上线或接受外部安全报告前，仓库管理员必须启用真实的私密报告渠道（优先 GitHub Private vulnerability reporting），并更新本节。

渠道开通后，报告应尽量包含受影响版本或提交、复现方式、潜在影响和已知缓解措施，并移除无关的密钥与个人信息。

## 处理流程

维护者收到私密报告后，应确认并评估问题，协调修复、发布和必要披露。具体响应与修复时间根据实际情况协调，本文不承诺固定时限。

## L1 executor 安全边界

L1 只加载管理员审核的声明式 YAML，并在 F10 可杀死 renderer 中解析、编译和渲染。宿主负责 endpoint allowlist、DNS 全地址检查、危险 IP 拒绝、固定 IP 连接、原 hostname Host/SNI、逐跳 redirect 重验、secret 位置约束、有界响应读取和非阻塞脱敏审计。模板不能创建 socket、读取文件、执行插件代码或覆盖 endpoint。

安全报告应包含受影响 revision/操作、endpoint allowlist 与 redirect 形态、DNS 答案、secret 注入位置、响应 size/encoding，以及是否已发生上游副作用。请勿提交真实 credential、完整 secret-bearing request 或未脱敏上游响应。F11 的 `SecretProvider` 与 `InMemoryAtomicHeadRegistry` 是可替换端口和测试适配；真实 KMS/Vault、sender-constrained broker、生产 CAS 存储和第三方上游合同必须按 F09/P03/部署验收。
