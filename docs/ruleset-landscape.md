# 如何选择规则包

从 [日常配置](../README.md) 开始。先决定哪些请求需要不同出口，再添加对应规则。

| 需求 | 选择 | 边界 |
|---|---|---|
| 局域网与组网 | `lan`、`private-domain`，按需加 `overlay-ip`、`overlay-net` | `reserved` 涵盖 Fake-IP 等特殊地址，勿整体拦截 |
| 机构订阅 | 校内使用 `academic-institutional`，开放资源可用 `academic-open` | 校外关闭机构直连，门户按[模板](../custom/local-campus.txt.example)单独维护 |
| AI | 共用出口选 `ai`，分出口选六个产品包 | `ai-deps` 与 `ai-apple` 都不在合成包内。Apple 智能单独加载 `ai-apple` |
| Apple | `vendor-icloud` 代理国际 iCloud，`vendor-icloud-cn` 直连大陆 iCloud，`vendor-apple-cn` 直连商店与 CDN | `apple.com` 父域仍留在较晚的包里，以首匹配为准。`apple.cn` 整域由 `connectivity-cn` 直连 |
| Google | `vendor-google-noncn` 代理非大陆服务，`vendor-google-cn` 直连大陆服务 | Play 下载调度 `services.googleapis.cn` 与下载 CDN 同在 `vendor-google-noncn`，两包须一起更新并给 `vendor-google-noncn` 分配正确策略组。 |
| 下载 | `bulk-direct` 或 `bulk-proxy` 按目标主机分流 | 保持签名跳转所需的出口一致，避免整段代理共享 CDN |
| 会议 | `comm-rtc` 与 `comm-rtc-ip` 绑定同一策略 | 同时覆盖域名与直连 IP |
| 流媒体 | `media` 或各平台包 | 地域 IP 集合无法判断账号权益 |
| 拦截 | 按需选择广告、遥测或 HTTPDNS | 完整版和精简版择一，误杀时先单独停用对应包 |

参见[八层加载顺序](architecture-plan.md)与[上游格式参考](upstream-catalog.md)。
