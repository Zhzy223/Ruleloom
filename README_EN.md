# Ruleloom

Route sign-ins, downloads and streams separately. Keep your existing client configuration.

[![CI](https://github.com/Zhzy223/Ruleloom/actions/workflows/ci.yml/badge.svg)](https://github.com/Zhzy223/Ruleloom/actions/workflows/ci.yml)
[![Update rules](https://github.com/Zhzy223/Ruleloom/actions/workflows/update.yml/badge.svg)](https://github.com/Zhzy223/Ruleloom/actions/workflows/update.yml)
[![Latest Release](https://img.shields.io/badge/Release-latest-586574)](https://github.com/Zhzy223/Ruleloom/releases/tag/latest)
[![MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-586574)](LICENSE)

[中文](README.md) · English　|　58 rulesets · Mihomo / Concord `.mrs` · Shadowrocket `.list` · Pinned snapshots · Daily verified builds

[Catalog](https://github.com/Zhzy223/Ruleloom/blob/release/CATALOG.md) · [Routing probes](https://github.com/Zhzy223/Ruleloom/blob/release/PROBES.md) · [Manifest](https://raw.githubusercontent.com/Zhzy223/Ruleloom/release/dist/manifest.json) · [jsDelivr](https://cdn.jsdelivr.net/gh/Zhzy223/Ruleloom@release/dist/) · [dist.tar.gz](https://github.com/Zhzy223/Ruleloom/releases/download/latest/dist.tar.gz)

## Start in 30 seconds

**Mihomo / Concord** · Merge both sections into your config. Rename `PROXY` to your existing group and keep one fallback at the end.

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
<summary>Shadowrocket · Lightweight iOS profile</summary>

Merge into [Rule] and use your own policy for PROXY. Full cn and reject-ads span multiple parts. Start with the lite versions on iOS.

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

## Pick a profile

| Profile | Load in order |
|---|---|
| Everyday · 6 | `lan` → `private-domain` → `connectivity-cn` → `ai` → `cn` → `cn-ip` |
| Campus + AI | Add `academic-institutional` to L2 for direct access only on institutional IP ranges. Disable it at home or off campus. Optionally proxy `academic-open` at L4. |
| Streaming by region | Before `cn`, assign separate regional exits to `media-hbo`, `media-tiktok` and `media-netflix`. `geo-hkmotw` classifies IPs in Hong Kong, Macao and Taiwan. It cannot unlock content. |
| Shadowrocket · iOS · 5 | `lan` → `private-domain` → `reject-ads-lite` → `ai` → `cn-lite` |
| International iCloud / Apple Intelligence | After this upgrade, load `ai-apple`, `vendor-icloud` (proxy) and `vendor-icloud-cn` (direct) before `cn`. Updating only `vendor-apple-cn` leaves `icloud.com`, `icloud.com.cn` and CloudKit without a domain rule, so they follow the final policy. |
| Google Play downloads | After upgrading, update both `vendor-google-cn` and `vendor-google-noncn` and keep `vendor-google-noncn` on the Google policy group. Updating only one lets `services.googleapis.cn` and the download CDN take different exits, stalling downloads on "Waiting". |

## What the checks protect

| Risk | Design |
|---|---|
| Monolithic lists | Service-specific sets subtract conflicts. Layer order resolves intentional parent-domain overlaps. |
| Large downloads | Separate download hosts observed after HTTP 302 redirects. `bulk-proxy` matches `release-assets.githubusercontent.com` and excludes `github.com`. |
| Upstream drift | `sources.lock.yaml` pins snapshots. The semantic shrink gate compares candidate coverage against the previous published release (lost addresses and affected old CIDRs separately per IPv4/IPv6 family, uncovered rules for domains), letting lossless supernet/suffix consolidation pass. Reviewed intentional transitions are hash-pinned (`old_sha256`/`new_sha256`) in `shrink-allowances.yaml`; legacy count thresholds apply only when baseline text is absent. Daily checks cover MRS round trips and `SHA256SUMS`. |
| Overblocking | Negative probes protect functional endpoints. See [PROBES.md](https://github.com/Zhzy223/Ruleloom/blob/release/PROBES.md) |

<details>
<summary>All 58 rulesets in eight layers</summary>

- L1 `dns-endpoints`, `lan`, `overlay-ip`, `overlay-net`, `private-domain`, `reserved`
- L2 `academic-institutional`, `bulk-direct`, `cn-direct-critical`, `cn-mirror`, `connectivity-cn`
- L3 `ai-anthropic`, `ai-apple`, `ai-coding`, `ai-deps`, `ai-google`, `ai-openai`, `ai-other`, `ai-xai`, `bulk-proxy`, `proxy-exceptions`, `reject-ads`, `reject-ads-lite`, `reject-httpdns`, `reject-telemetry`, `ai`
- L4 `academic-open`, `comm-rtc`, `comm-rtc-ip`, `comm-social`, `comm-telegram-ip`, `dev`, `finance-global`, `gaming`, `media-appletv`, `media-disney`, `media-hbo`, `media-netflix`, `media-other`, `media-primevideo`, `media-spotify`, `media-tiktok`, `media-youtube`, `saas`, `vendor-apple-noncn`, `vendor-icloud`, `vendor-icloud-cn`, `media`
- L5 `vendor-apple-cn`, `vendor-google-cn`, `vendor-microsoft-cn`
- L6 `vendor-google-noncn`, `vendor-microsoft-noncn`
- L7 `cn`, `cn-lite`
- L8 `cn-cernet-ip`, `cn-ip`, `geo-hkmotw`

</details>

<details>
<summary>Client checklist</summary>

- First match wins. Follow layer order and put individual services first. Choose `ai` or its six members. `ai-deps` and `ai-apple` are outside that bundle and load separately.
- Choose `media` or individual platforms. Pick one of full and lite.
- Mihomo and Concord share MRS files. Append `no-resolve` to IP rules. Shadowrocket IP lists include it.
- Use the Shadowrocket rule type shown in the catalog. Load every part in `required_files`.

</details>

<details>
<summary>Build and refresh locally</summary>

```sh
uv sync --locked
export BGPTOOLS_CONTACT="https://github.com/Zhzy223/Ruleloom"
uv run --locked ruleset-builder fetch-tools
uv run --locked ruleset-builder build
uv run --locked ruleset-builder verify --offline
uv run --locked ruleset-builder report --out release-docs
```

Run `uv run --locked ruleset-builder update` to refresh snapshots. Use your own public contact when running independently.

</details>

## Credits and licensing

Thanks to V2Fly, HaGeZi, anti-AD and everyone maintaining the domain lists, network registries and clients.
Original code is available under [MITNC-1.1](LICENSE) (Source-Available).
The GPL-based `reject-ads` and `reject-ads-lite` ship under GPL-3.0-only. See [NOTICE.md](NOTICE.md) · [Manifest](https://raw.githubusercontent.com/Zhzy223/Ruleloom/release/dist/manifest.json)
