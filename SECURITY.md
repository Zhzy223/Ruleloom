# 安全反馈

从 [发布页](https://github.com/Zhzy223/Ruleloom/releases/latest) 下载归档，解压后执行
`(cd dist && sha256sum -c SHA256SUMS)`。摘要可以发现内容损坏，不能独立证明发布者身份。
复核来源时请同时对照日期标签下的 `sources.lock.yaml` 和 `dist/manifest.json`。

误拦截或漏分流请[提交 Issue](https://github.com/Zhzy223/Ruleloom/issues/new/choose)，移除订阅链接、令牌和个人地址。
若怀疑上游投毒、构建链遭篡改或密钥泄露，请[私下报告](https://github.com/Zhzy223/Ruleloom/security/advisories/new)。
若私报入口未开启，请仅在 Issue 中请求建立私密联系，勿公开漏洞细节。
