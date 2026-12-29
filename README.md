# Ruleloom

把登录、下载和播放交给不同的线路。保留你自己的客户端配置。

[![CI](https://github.com/Zhzy223/Ruleloom/actions/workflows/ci.yml/badge.svg)](https://github.com/Zhzy223/Ruleloom/actions/workflows/ci.yml)
[![Update rules](https://github.com/Zhzy223/Ruleloom/actions/workflows/update.yml/badge.svg)](https://github.com/Zhzy223/Ruleloom/actions/workflows/update.yml)
[![Latest Release](https://img.shields.io/badge/Release-latest-586574)](https://github.com/Zhzy223/Ruleloom/releases/tag/latest)
[![MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-586574)](LICENSE)

中文 · [English](README_EN.md)　|　58 个规则包 · Mihomo / Concord `.mrs` · Shadowrocket `.list` · 锁定上游快照 · 每日校验发布

[规则目录](https://github.com/Zhzy223/Ruleloom/blob/release/CATALOG.md) · [分流真值表](https://github.com/Zhzy223/Ruleloom/blob/release/PROBES.md) · [Manifest](https://raw.githubusercontent.com/Zhzy223/Ruleloom/release/dist/manifest.json) · [jsDelivr](https://cdn.jsdelivr.net/gh/Zhzy223/Ruleloom@release/dist/) · [dist.tar.gz](https://github.com/Zhzy223/Ruleloom/releases/download/latest/dist.tar.gz)

## 30 秒接入

**Mihomo / Concord** · 将下面两段合并到现有配置，把 `PROXY` 改成已有策略组名。保留一个兜底规则，放在最后。

```yaml
rule-providers:
  lan: {type: http, behavior: ipcidr, format: mrs, url: https://raw.githubusercontent.com/Zhzy223/Ruleloom/release/dist/mihomo/ipcidr/lan.mrs, path: ./ruleset/lan.mrs, interval: 86400}
  private-domain: {type: http, behavior: domain, format: mrs, url: https://raw.githubusercontent.com/Zhzy223/Ruleloom/release/dist/mihomo/domain/private-domain.mrs, path: ./ruleset/private-domain.mrs, interval: 86400}
  connectivity-cn: {type: http, behavior: domain, format: mrs, url: https://raw.githubusercontent.com/Zhzy223/Ruleloom/release/dist/mihomo/domain/connectivity-cn.mrs, path: ./ruleset/connectivity-cn.mrs, interval: 86400}
  ai: {type: http, behavior: domain, format: mrs, url: https://raw.githubusercontent.com/Zhzy223/Ruleloom/release/dist/mihomo/domain/ai.mrs, path: ./ruleset/ai.mrs, interval: 86400}
  cn: {type: http, behavior: domain, format: mrs, url: https://raw.githubusercontent.com/Zhzy223/Ruleloom/release/dist/mihomo/domain/cn.mrs, path: ./ruleset/cn.mrs, interval: 86400}
  cn-ip: {type: http, behavior: ipcidr, format: mrs, url: https://raw.githubusercontent.com/Zhzy223/Ruleloom/release/dist/mihomo/ipcidr/cn-ip.mrs, path: ./ruleset/cn-ip.mrs, interval: 86400}
rules:
  - RULE-SET,lan,DIRECT,no-resolve
  - RULE-SET,private-domain,DIRECT
  - RULE-SET,connectivity-cn,DIRECT
  - RULE-SET,ai,PROXY
  - RULE-SET,cn,DIRECT
  - RULE-SET,cn-ip,DIRECT,no-resolve
  - MATCH,PROXY
```

<details>
<summary>Shadowrocket · iOS 精简配置</summary>

合并到现有 [Rule]，替换 PROXY 为实际策略。全量 cn 和 reject-ads 含多个分片，iOS 建议先用精简版。

```ini
[Rule]
RULE-SET,https://raw.githubusercontent.com/Zhzy223/Ruleloom/release/dist/shadowrocket/ip/lan.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/Zhzy223/Ruleloom/release/dist/shadowrocket/domain/private-domain.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/Zhzy223/Ruleloom/release/dist/shadowrocket/domain/reject-ads-lite.list,REJECT
RULE-SET,https://raw.githubusercontent.com/Zhzy223/Ruleloom/release/dist/shadowrocket/domain/ai.list,PROXY
RULE-SET,https://raw.githubusercontent.com/Zhzy223/Ruleloom/release/dist/shadowrocket/domain/cn-lite.list,DIRECT
FINAL,PROXY
```

</details>

## 按场景选包

| 场景 | 按顺序加载 |
|---|---|
| 极简日常 · 6 包 | `lan` → `private-domain` → `connectivity-cn` → `ai` → `cn` → `cn-ip` |
| 校园网 + AI | 在日常配置的 L2 加入 `academic-institutional` 直连，仅限校园机构 IP 网段，在家或校外关闭。L4 可加 `academic-open` 走代理。 |
| 流媒体分区 | 在 `cn` 前分别给 `media-hbo`、`media-tiktok`、`media-netflix` 选择相应地区节点。`geo-hkmotw` 只分类港澳台 IP，不能解锁内容。 |
| Shadowrocket · iOS · 5 | `lan` → `private-domain` → `reject-ads-lite` → `ai` → `cn-lite` |
| 国际 iCloud / Apple 智能 | 升级后必须在 `cn` 前同时加载 `ai-apple`、`vendor-icloud`（代理）和 `vendor-icloud-cn`（直连）。只更新 `vendor-apple-cn` 时，`icloud.com`、`icloud.com.cn` 和 CloudKit 不再有域名规则，会落到兜底。 |
| Google Play 下载 | 升级后须同时更新 `vendor-google-cn` 与 `vendor-google-noncn`，并把 `vendor-google-noncn` 指向 Google 策略组。只更新其中一个时，`services.googleapis.cn` 与下载 CDN 会分走不同出口，下载可能停在“等待中”。 |

## 规则如何取舍

| 问题 | 处理方式 |
|---|---|
| 单体大表难拆分 | 按服务拆包，用集合差集消除冲突，必须重叠的父域按层匹配。 |
| 下载挤占日常线路 | 按实测 302 跳转目标拆出下载主机。例如 `bulk-proxy` 收录 `release-assets.githubusercontent.com`，不收 `github.com`。 |
| 上游突变 | `sources.lock.yaml` 锁定快照；语义收缩门禁基于上一版发布覆盖集校验（按 IPv4/IPv6 族分别校验丢失地址与受影响旧 CIDR，域名校验未覆盖旧规则，无损聚合可直接通过）。已复核的意图变更在 `shrink-allowances.yaml` 中按旧/新文件 SHA-256 精确登记；仅在无基线文本时回退到旧计数阈值。每日校验 `.mrs` 语义往返与 `SHA256SUMS`。 |
| 广告规则误杀 | 用反向探针检查应放行的功能域名，具体断言见 [PROBES.md](https://github.com/Zhzy223/Ruleloom/blob/release/PROBES.md) |

<details>
<summary>8 层顺序 · 全部 58 包</summary>

- L1 `dns-endpoints`、`lan`、`overlay-ip`、`overlay-net`、`private-domain`、`reserved`
- L2 `academic-institutional`、`bulk-direct`、`cn-direct-critical`、`cn-mirror`、`connectivity-cn`
- L3 `ai-anthropic`、`ai-apple`、`ai-coding`、`ai-deps`、`ai-google`、`ai-openai`、`ai-other`、`ai-xai`、`bulk-proxy`、`proxy-exceptions`、`reject-ads`、`reject-ads-lite`、`reject-httpdns`、`reject-telemetry`、`ai`
- L4 `academic-open`、`comm-rtc`、`comm-rtc-ip`、`comm-social`、`comm-telegram-ip`、`dev`、`finance-global`、`gaming`、`media-appletv`、`media-disney`、`media-hbo`、`media-netflix`、`media-other`、`media-primevideo`、`media-spotify`、`media-tiktok`、`media-youtube`、`saas`、`vendor-apple-noncn`、`vendor-icloud`、`vendor-icloud-cn`、`media`
- L5 `vendor-apple-cn`、`vendor-google-cn`、`vendor-microsoft-cn`
- L6 `vendor-google-noncn`、`vendor-microsoft-noncn`
- L7 `cn`、`cn-lite`
- L8 `cn-cernet-ip`、`cn-ip`、`geo-hkmotw`

</details>

<details>
<summary>三端加载要点</summary>

- 首条命中生效。按层加载，单项优先。合成 `ai` 和六个产品包择一。`ai-deps` 与 `ai-apple` 都不在合成包内，需单独加载。
- `media` 与平台包择一。全量与 `-lite` 择一。
- Mihomo 与 Concord 共用 MRS，IP 规则加 `no-resolve`。Shadowrocket IP 列表已包含该标记。
- Shadowrocket 按目录选择 RULE-SET 或 DOMAIN-SET。出现 `required_files` 时须加载全部分片。

</details>

<details>
<summary>本地构建与更新</summary>

```sh
uv sync --locked
export BGPTOOLS_CONTACT="https://github.com/Zhzy223/Ruleloom"
uv run --locked ruleset-builder fetch-tools
uv run --locked ruleset-builder build
uv run --locked ruleset-builder verify --offline
uv run --locked ruleset-builder report --out release-docs
```

更新快照运行 `uv run --locked ruleset-builder update`。独立部署请使用自己的公开联系方式。

</details>

## 致谢与许可

感谢 V2Fly、HaGeZi、anti-AD 和所有维护域名、地址表与客户端的贡献者。
原创代码采用 [MITNC-1.1](LICENSE) (Source-Available).
含 GPL 广告源的 `reject-ads` 与 `reject-ads-lite` 按 GPL-3.0-only 发布。逐包来源与许可见 [NOTICE.md](NOTICE.md) · [Manifest](https://raw.githubusercontent.com/Zhzy223/Ruleloom/release/dist/manifest.json)
