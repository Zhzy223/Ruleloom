# Ruleloom 构建架构

`sources.lock.yaml` 固定上游快照与 Mihomo 工具摘要。构建器将域名规范化为精确匹配和后缀匹配，将 IP 段转换为区间，再按 `recipes/` 的依赖顺序执行并集、交集与差集。未发布的中间集合也参与许可追踪。

## 从配方到订阅

- `resolve/` 检查依赖和跨层覆盖。允许的例外记录在 `manifest.json` 的 `overrides`。
- `emit/` 由同一集合导出 Mihomo 文本与 Shadowrocket 列表。外部 Mihomo 将文本编译为 MRS，Concord 共用该文件。
- `verify/` 比较解码结果和原集合，并运行正反探针。单包较基线缩减超过 10% 时停止发布。
- `dist/SHA256SUMS` 覆盖规则与清单。目录、探针表和发行说明在校验后生成，保存在产物目录之外。

## 正式发布顺序

按首匹配顺序发布 58 包。合成包与原子包、完整版与精简版按需择一。L3 的 `ai-apple`、L4 的 `vendor-icloud`、`vendor-icloud-cn` 和 `vendor-apple-noncn` 优先覆盖 L5 的 `vendor-apple-cn` 父域。父域后缀仍留在较晚的包里，验收看首匹配，不要求从生成结果里挖掉单个子域。

- L1 `dns-endpoints`、`lan`、`overlay-ip`、`overlay-net`、`private-domain`、`reserved`
- L2 `academic-institutional`、`bulk-direct`、`cn-direct-critical`、`cn-mirror`、`connectivity-cn`
- L3 `ai-anthropic`、`ai-apple`、`ai-coding`、`ai-deps`、`ai-google`、`ai-openai`、`ai-other`、`ai-xai`、`bulk-proxy`、`proxy-exceptions`、`reject-ads`、`reject-ads-lite`、`reject-httpdns`、`reject-telemetry`、`ai`
- L4 `academic-open`、`comm-rtc`、`comm-rtc-ip`、`comm-social`、`comm-telegram-ip`、`dev`、`finance-global`、`gaming`、`media-appletv`、`media-disney`、`media-hbo`、`media-netflix`、`media-other`、`media-primevideo`、`media-spotify`、`media-tiktok`、`media-youtube`、`saas`、`vendor-apple-noncn`、`vendor-icloud`、`vendor-icloud-cn`、`media`
- L5 `vendor-apple-cn`、`vendor-google-cn`、`vendor-microsoft-cn`
- L6 `vendor-google-noncn`、`vendor-microsoft-noncn`
- L7 `cn`、`cn-lite`
- L8 `cn-cernet-ip`、`cn-ip`、`geo-hkmotw`

机器可读顺序见 `order_contract`。同层独立包先于合成包。默认首匹配探针跳过可选包，`first_miss` 要求域名属于当前包，同时由更早的层接管。

Play 下载调度 `services.googleapis.cn` 与下载 CDN `+.xn--ngstr-lra8j.com` 同属 `vendor-google-noncn`，共用出口。`vendor-google-cn` 将 `googleapis.cn` 收窄为 `full:www.googleapis.cn`，在 `allow_overrides` 中追加 `vendor-google-noncn`，让该主机优先直连。

`gstatic.com`、`googleapis.com`、`storage.googleapis.com` 和 `googleusercontent.com` 保留在 `SHARED`。`vendor-google-noncn` 对这些共享区仅用 `full:` 精确匹配选定主机，避免覆盖租户域名和 Firebase 遥测。
