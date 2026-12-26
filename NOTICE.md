# Ruleloom · 来源与许可

感谢下列维护者公开数据、工具和格式说明。每次发布的 `dist/manifest.json` 记录逐包许可与输入摘要，[快照锁](sources.lock.yaml) 记录来源。源码分支请查看[已发布清单](https://github.com/Zhzy223/Ruleloom/blob/release/dist/manifest.json)。

## 规则数据

- **GPL-3.0-only** · [HaGeZi Multi](https://github.com/hagezi/dns-blocklists) 与 [anti-AD](https://github.com/privacy-protection-tools/anti-AD) 经合并、去重、排除与移动端裁剪，生成 `reject-ads` 和 `reject-ads-lite`。两包（包括其可编辑规则文本）按 [GPL v3](LICENSES/GPL-3.0-only.txt) 提供，不附加 MITNC 限制。修改者 Zhzy223，日期见发布标签。可编辑列表在 `dist/mihomo/domain/`，生成源码见发布提交说明中 Build 对应的 [源码仓库](https://github.com/Zhzy223/Ruleloom) 提交。
- **MIT** · [V2Fly domain-list-community](https://github.com/v2fly/domain-list-community) 提供分类域名，[中国运营商 IP](https://github.com/gaoyifan/china-operator-ip) 提供双栈网段。保留 [V2Ray](LICENSES/domain-list-community-MIT.txt) 和 [Yifan Gao](LICENSES/china-operator-ip-MIT.txt) 的版权及许可原文。
- **WTFPL** · [dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list) 提供大陆加速域名。
- **MPL-2.0** · [Mozilla Public Suffix List](https://publicsuffix.org/) 用于检查公共后缀边界，未将整份列表作为规则分发。
- **LicenseRef-IANA** · [IANA](https://www.iana.org/assignments/) 特殊用途地址和域名注册表。
- **LicenseRef-NetworkData** · [APNIC](https://ftp.apnic.net/stats/apnic/)、[bgp.tools](https://bgp.tools/)、Cloudflare、Fastly、Zoom、Telegram 的公开网络数据。各来源 URL 见快照锁。
- **LicenseRef-Tranco** · [Tranco](https://tranco-list.eu/) 排名快照用于筛选精简包。广告精简包也使用该筛选条件。

非 GPL 包的 `AND` 列出配方涉及的来源条款，包括用于筛选和扣除的集合。公共数据标识指向各发布者的使用条件，不授予额外权利。

## 构建工具与原创内容

构建时独立调用 [Mihomo](https://github.com/MetaCubeX/mihomo)（GPL-3.0），归档不附带其二进制。[Concord](https://github.com/concord-net/concord)、Shadowrocket、Surge 和 sing-box 为客户端或格式参考。

原创源码、配方、手工名单和文档采用 [MITNC-1.1](https://github.com/Zhzy223/Ruleloom/blob/main/LICENSE)（`LicenseRef-MITNC-1.1`，Source-Available，源自 [the-shop/mitnc](https://github.com/the-shop/mitnc)）。上游作者保留各自权利。
