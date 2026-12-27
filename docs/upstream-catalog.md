# Ruleloom 数据源与格式参考

> 核验日期：2026-12-26
> 包含格式参考和备选来源。实际构建输入见 [快照锁](../sources.lock.yaml)。
> 分层约定：本名录严格区分**一手权威上游**与**二手派生/聚合参考**，自动化构建流水线应优先以一手源为基石。

---

## 一、IP 与 ASN 原始数据源

### 1. 五大 RIR 分配统计文件（Delegated Extended）与 NRO 汇总（一手权威）

| RIR / 机构 | 管辖区域 | 权威 URL | 备注 |
| :--- | :--- | :--- | :--- |
| APNIC | 亚太 | `https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest` | 顶部含 `#` 注释头，解析须跳过注释行、版本行与 `summary` 行 |
| ARIN | 北美 | `https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest` | 日更 |
| RIPE NCC | 欧洲、中东、中亚 | `https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest` | 日更 |
| LACNIC | 拉美、加勒比 | `https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest` | 日更 |
| AFRINIC | 非洲 | `https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest` | 日更 |
| NRO 汇总 | 全球五区 + IANA 合并 | `https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats` | 官方短链 `https://www.nro.net/wp-content/uploads/apnic-uploads/delegated-extended` 会 301/302 重定向至此 |

**行格式规范（`|` 分隔）**：

- 单区 RIR 文件（7~8 列）：
  ```text
  registry|cc|type|start|value|date|status[|opaque-id]
  ```
- NRO 汇总文件（9 列，末尾多一列数据来源标记如 `e-stats` / `iana`）：
  ```text
  registry|cc|type|start|value|date|status|opaque-id|source
  ```

**字段说明**：

- `registry`：`apnic` / `arin` / `ripencc` / `lacnic` / `afrinic`（NRO 汇总中另含 `iana`）。
- `cc`：ISO 3166-1 两位国家/地区代码（如 `CN`、`US`）；未分配、保留或 IANA 记录中可能为空字符串或 `ZZ`。
- `type`：`asn` | `ipv4` | `ipv6`。
- `start`：起始 ASN、起始 IPv4 地址或 IPv6 前缀。
- `value`：
  - `type == asn`：连续 ASN 数量。
  - `type == ipv4`：**IPv4 主机数量**（非 CIDR 前缀长度，且**不保证为 2 的整数次幂**，需按起止地址区间拆分/聚合为标准 CIDR）。
  - `type == ipv6`：CIDR 前缀长度。
- `status`：`allocated` | `assigned` | `available` | `reserved`（NRO/特殊记录中还可能见 `iana`）。构建可用地址库时通常仅筛选 `allocated` 与 `assigned`。

---

### 2. 全球 BGP 路由表与 ASN 原始数据

| 数据源 | 层级 | URL / 路径模板 | 格式与实测注意点 |
| :--- | :--- | :--- | :--- |
| bgp.tools 路由表（纯文本） | 一手 BGP 汇总 | `https://bgp.tools/table.txt` | 每行 `<CIDR> <Origin_ASN>`（纯数字 ASN，含 IPv4+IPv6）。**必须设置自定义含联系信息的 `User-Agent`**（默认 `curl` 会被拒 `403`）；官方要求拉取间隔 ≥ 30 分钟，建议缓存 ≥ 2 小时。联网获取前用环境变量 `BGPTOOLS_CONTACT` 提供可公开联系方式，随 UA 发送，不写入锁文件。同工作区 30 分钟内复用已验证缓存，无有效缓存则停止。失败请求也计入间隔 |
| bgp.tools 路由表（JSONL） | 一手 BGP 汇总 | `https://bgp.tools/table.jsonl` | 每行 JSON：`{"CIDR":"2001::/32","ASN":6939,"Hits":3046}`，`Hits` 表示路由观测可见度，可用于过滤低可见度/异常宣告。UA 与频率要求同上 |
| bgp.tools ASN 名称表 | 一手汇总 | `https://bgp.tools/asns.csv` | CSV 表头为 **4 列**：`asn,name,class,cc`（其中 `asn` 带 `AS` 前缀，如 `AS13335`）。UA 要求同上 |
| RIPE RIS（最新快照） | 一手原始 BGP | `https://data.ris.ripe.net/rrcNN/latest-bview.gz` | MRT 二进制格式（RFC 6396），`rrcNN` 为采集点（如 `rrc00`，单文件约 450 MB，每 8 小时更新） |
| RouteViews（IPv4+IPv6） | 一手原始 BGP | `https://archive.routeviews.org/bgpdata/YYYY.MM/RIBS/rib.YYYYMMDD.HHMM.bz2` | MRT 二进制格式（RFC 6396），每 2 小时快照（`0000`、`0200` ... `2200` UTC） |
| RouteViews（IPv6 专项） | 一手原始 BGP | `https://archive.routeviews.org/route-views6/bgpdata/YYYY.MM/RIBS/rib.YYYYMMDD.HHMM.bz2` | MRT 二进制格式（RFC 6396），每 2 小时快照 |
| china-operator-ip | CN 路径基线库 | `https://github.com/gaoyifan/china-operator-ip` | 按中国运营商 AS_PATH 路径分类的日更 IPv4/IPv6 CIDR（产物在 `ip-lists` 分支，`master` 为脚本）。其“沿 AS_PATH 识别连续国内运营商后缀 + `china-rir` 补回未在国际表宣告的境内段”算法解决了国际采集面漏采境内明细段的问题，使用须**钉住 commit** 并结合海外云减法（切勿整段删除如 AS45102） |

---

### 3. 服务商官方 IP CIDR 发布接口

#### 一手官方接口

| 服务商 | 官方 URL | 格式与字段说明 |
| :--- | :--- | :--- |
| Cloudflare | `https://www.cloudflare.com/ips-v4`<br>`https://www.cloudflare.com/ips-v6` | 纯文本 CIDR（持续更新） |
| Google 服务 | `https://www.gstatic.com/ipranges/goog.json` | JSON，`prefixes[].ipv4Prefix` / `ipv6Prefix`。注：含面向用户的 Google 公告段，常与 `cloud.json` 做差集区分 Google 自有服务与 GCP 客户段 |
| Google Cloud | `https://www.gstatic.com/ipranges/cloud.json` | JSON，`prefixes[]` 含 `ipv4Prefix` / `ipv6Prefix`、`service`、`scope`（区域） |
| AWS（全球 / 中国区） | `https://ip-ranges.amazonaws.com/ip-ranges.json`<br>`https://ip-ranges.amazonaws.com.cn/ip-ranges.json` | JSON，`prefixes[]` 与 `ipv6_prefixes[]`。**注意：全球文件不含北京/宁夏，中国区独立发布于 `.com.cn`**（若本机常驻代理/Fake-IP 导致 `.com.cn` 偶发连接异常，本机可走缓存快照，正式全量抓取放 GitHub Actions CI 执行） |
| GitHub | `https://api.github.com/meta` | JSON，含 `hooks`、`web`、`shared_ingress`、`api`、`git`、`packages`、`pages`、`importer`、`actions`、`actions_macos`、`codespaces`、`copilot` 等 CIDR 数组。注意未认证访问受 60 次/小时限流；**`actions` / `codespaces` 含数千条 Azure 段，通常不并入核心 GitHub IP 包** |
| Fastly | `https://api.fastly.com/public-ip-list` | JSON，字段 `addresses`（IPv4）与 `ipv6_addresses`（IPv6）；共享 CDN，仅宜作负集/参考，不宜整包作策略路由 |
| Zoom Meetings | [IPv4](https://assets.zoom.us/docs/ipranges/ZoomMeetings.txt) · [IPv6](https://assets.zoom.us/docs/ipranges/ZoomMeetings-IPv6.txt) | 两份独立 CIDR 文件，均按 SHA256 锁定，合并后扣除本地、国内与共享网络等例外 |
| Telegram | `https://core.telegram.org/resources/cidr.txt` | 纯文本 IPv4/IPv6 CIDR（14 条）。**文件 `Last-Modified` 停留在 2021-10-01**，生产应以 Telegram 官方 5 个 ASN（`AS62041`、`AS62014`、`AS59930`、`AS44907`、`AS211157`，注册国均为 `VG`）的当前 BGP 起源前缀为主，**禁止按 ASN `cc` 过滤**。按 IPv4 /24 和 IPv6 /48 过滤 BGP 超细前缀后与官方 CIDR 取并集。官方 `2a0a:f280::/32` 比目标 ASN 的路由更宽，包含其他运营商宣告的地址 |
| Microsoft 365 / Apple / OpenAI（官方端点清单） | Microsoft 365 全球与中国实例文档、Apple 企业网络主机清单、OpenAI ChatGPT 网络推荐文档 | 用于校验大厂连通性/服务域边界；第三方依赖域不得自动外推为平台归属 |

#### 第三方聚合索引（仅作目录发现参考，非一手源）

- `https://cloud-ip-ranges.com/`：汇总 81 家云/CDN/AI 爬虫 CIDR，支持多格式导出；可用于发现更多服务商官方源，但不宜替代服务商一手接口直接入库。

---

### 4. IANA 特殊用途 / 保留 IP 段（一手注册表）

**机器可读权威源**：

- IPv4 Special-Purpose Registry：`https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv`
- IPv6 Special-Purpose Registry：`https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv`

**规则集常用保留段速查（已按 IANA CSV 核对 RFC；生产须按 CSV 最长前缀解析 `Globally Reachable`，勿硬编码整段删减）**：

> **地址转换边界**：
> 1. **严禁将 `::ffff:0:0/96`（IPv4-mapped）写入 `.mrs`**：经源码核验，Mihomo（`component/cidr/ipcidr_set_bin.go`）与 Concord（`crates/rules/src/cidr_set.rs`）均对区间两端执行 `Unmap()`，会导致 `::ffff:0:0/96` 直接坍缩为 **`0.0.0.0/0`**，吞掉全部 IPv4 公网！
> 2. **禁止整段盲删 `192.0.0.0/24` 或 `2001::/23`**：其内含全球可达子段（如 `192.0.0.9/32`、`2001::/32` Teredo、`2001:3::/32` AMT），须按最长前缀判定。
> 3. **严禁将 `64:ff9b::/96`（NAT64）误入直连包**：会破坏 iOS 纯 IPv6 蜂窝网络访问；`198.18.0.0/15`（Fake-IP 常用段）与 `100.64.0.0/10`（CGNAT/Tailscale）应与纯局域网 `lan` 分开管理，且绝不能进 REJECT。

| 用途 | IPv4 CIDR | IPv6 CIDR | 权威 RFC |
| :--- | :--- | :--- | :--- |
| 本网络 / 未指定 | `0.0.0.0/8`（含 `0.0.0.0/32`） | `::/128` | RFC 791 §3.2 / RFC 1122 §3.2.1.3 / RFC 4291 |
| 私有网络（LAN） | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | `fc00::/7` | RFC 1918 / RFC 4193, 8190 |
| 运营商级 NAT（CGNAT） | `100.64.0.0/10` | — | RFC 6598 |
| 环回地址（LAN） | `127.0.0.0/8` | `::1/128` | RFC 1122 §3.2.1.3 / RFC 4291 |
| 链路本地（LAN） | `169.254.0.0/16` | `fe80::/10` | RFC 3927 / RFC 4291 |
| IETF 协议分配（含可达子段） | `192.0.0.0/24`（需最长前缀排除可达子段） | `2001::/23`（同左） | RFC 6890 / RFC 2928 |
| 基准测试（含常见 Fake-IP 段） | `198.18.0.0/15` | `2001:2::/48` | RFC 2544 / RFC 5180 |
| 文档保留（TEST-NET） | `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | `2001:db8::/32`, `3fff::/20` | RFC 5737 / RFC 3849, 9637 |
| NAT64 / 丢弃专用 / IPv4 映射 | — | `64:ff9b::/96`（勿入直连）, `100::/64`, `::ffff:0:0/96`（**禁入 `.mrs`**） | RFC 6052 / RFC 6666 / RFC 4291 |
| 组播地址 | `224.0.0.0/4` | `ff00::/8` | RFC 5771 / RFC 4291 |
| 未来保留与受限广播 | `240.0.0.0/4`, `255.255.255.255/32` | — | RFC 1112 §4 / RFC 919 §7, 8190 |

---

## 二、域名原始数据源与语法规范

### 1. 基础注册表与开源社区语料

| 数据源 | 层级 | 权威 URL | 说明与实测注意点 |
| :--- | :--- | :--- | :--- |
| IANA 顶级域列表 | 一手权威 | `https://data.iana.org/TLD/tlds-alpha-by-domain.txt`<br>`https://www.iana.org/domains/root/db` | 全部权威 TLD / ccTLD（含 `XN--` Punycode IDN），纯文本首行为版本注释 |
| Public Suffix List（PSL） | 一手权威 | `https://publicsuffix.org/list/public_suffix_list.dat` | 有效顶级域（eTLD）清单；**官方明确要求仅从此 URL 拉取**，主页为 `https://publicsuffix.org/` |
| IANA 特殊用途域名注册表 | 一手权威 | `https://www.iana.org/assignments/special-use-domain-names/special-use-domain.csv` | `localhost`、`local`、`home.arpa`、`invalid`、`test` 等（`private-domain` 须排除 `onion`） |
| Tranco 热门域名榜单 | 辅助裁剪参考 | `https://tranco-list.eu/` | 具固定快照 ID，可复现，适合为移动端 `-lite` 精简档做热门域名交集裁剪 |
| v2fly/domain-list-community | 社区候选语料 | `https://github.com/v2fly/domain-list-community` | `data/` 目录为分类域名原始文本。**须钉住 commit**；注意 `@cn` 语义为“境外服务但在大陆有接入点”，非“全子域安全直连”；`@!cn` 已从 `cn` 列表移除（`category-cn-expat` 须显式归位） |
| HaGeZi Multi | 广告候选 | `https://raw.githubusercontent.com/hagezi/dns-blocklists/{snapshot}/wildcard/multi-onlydomains.txt` | `hagezi_multi` 校验 `# Number of entries: ` 声明条数及至少 100,000 个不同域名 |
| anti-AD | 广告候选 | `https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/{snapshot}/anti-ad-domains.txt` | `anti_ad` 校验 `#TOTAL_LINES=` 声明条数及至少 50,000 个不同域名 |
| felixonmars/dnsmasq-china-list | 社区候选语料 | `https://github.com/felixonmars/dnsmasq-china-list` | 核心文件：`accelerated-domains.china.conf`、`apple.china.conf`、`google.china.conf`；`bogus-nxdomain.china.conf` 为污染 IP（切勿自动晋升永久 REJECT）。**收录口径是“国内 DNS 加速”，非“全站直连”**，上游已提示部分运营商访问 `apple.china.conf` 异常 |
| gfwlist/gfwlist | 历史参考（不入默认构建） | `https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt` | Base64 编码 AutoProxy 规则；含 `@@` 例外、URL 路径与正则，扁平化为域名后缀会引入高噪音与语义翻转 |
| 证书透明度查询（crt.sh） | 离线探查参考 | `https://crt.sh/` | 按组织名/根域反查已签发证书关联域名。**注意：`HEAD` 返回 404，高峰期频繁出现 `502` / 超时，不适合放进高频 CI 自动化拉取** |

---

### 2. v2fly/domain-list-community `data/` 目录语法规范

经对照官方 `README.md` 与 `main.go` / `main_test.go` 源码核验，以下语法均有效（注意该格式**不同于** V2Ray/Xray 配置文件里的路由规则语法，切勿直接复制）：

| 语法 | 含义 | 说明 |
| :--- | :--- | :--- |
| `# ...` | 注释 | 行内任意位置生效 |
| `domain:example.com` 或 `example.com` | 子域名匹配 | 匹配自身及所有子域；`domain:` 前缀可省略 |
| `full:a.example.com` | 完全匹配 | 仅精确匹配该域名 |
| `keyword:foo` | 关键词匹配 | 域名子串匹配（官方不鼓励新增） |
| `regexp:^...$` | 正则匹配 | Golang `regexp` 语法（官方不鼓励新增） |
| `@attr` | 属性标记 | 附加在规则行末尾（如 `@cn`、`@ads`），可多标签并存，保留在最终列表与 `dlc.dat` 中 |
| `&target` | 归属附加（affiliation） | 将该条目同时写入名为 `target` 的目标列表（无论目标文件是否存在）；仅用于数据管理，不保留在最终产物中；**不可用于 `include:` 行** |
| `include:list2` | 引入其他文件 | 将 `data/list2` 的全部规则递归合并入当前文件，不保留在最终产物中 |
| `include:list2 @attr1 @-attr2` | 条件引入（筛选） | 仅引入同时带有 `@attr1` 且不带有 `@attr2` 的条目（是筛选而非打标） |

---

### 3. dnsmasq-china-list 行格式规范

- `accelerated-domains.china.conf`、`apple.china.conf`、`google.china.conf`：
  ```text
  server=/example.com/114.114.114.114
  ```
  解析时须跳过空行和 `#` 注释行，提取两个 `/` 之间的域名（`server=/<domain>/<dns_ip>`）。
- `bogus-nxdomain.china.conf`（**格式不同**）：
  ```text
  bogus-nxdomain=123.125.81.12
  ```
  记录的是运营商/公共 DNS 返回的劫持/污染伪造 IP，而非域名。

---

## 三、目标客户端规则集格式与编译规范

### 1. Mihomo（Clash Meta）

- **官方文档**：
  - Rule Providers：`https://wiki.metacubex.one/en/config/rule-providers/`（中文：`https://wiki.metacubex.one/config/rule-providers/`）
  - 规则集文件内容：`https://wiki.metacubex.one/config/rule-providers/content/`
  - 路由规则：`https://wiki.metacubex.one/config/rules/`
  - Clash 域名通配符：`https://wiki.metacubex.one/handbook/syntax/#domain-wildcards`
- **`rule-providers` 关键字段**：
  - `type`：`http` | `file` | `inline`
  - `behavior`：`domain` | `ipcidr` | `classical`
  - `format`：`yaml` | `text` | `mrs`（默认 `yaml`；`mrs` 仅支持 `domain` 与 `ipcidr`）
- **文本格式语法（`format: text`）**：
  - `behavior: domain`（遵守 Clash 通配符，与 `DOMAIN-WILDCARD` 规则不同）：
    - `example.com`：精确匹配
    - `+.example.com`：匹配根域及所有子域（等价 `DOMAIN-SUFFIX`）
    - `.example.com`：**仅匹配子域（不含根域）**
    - `*.example.com`：仅匹配单级子域（不含根域与多级子域）
  - `behavior: ipcidr`：每行一条 IPv4 / IPv6 CIDR
  - `behavior: classical`：每行一条不含策略名的路由规则（支持 `RULE-SET` / `SUB-RULE` 以外的全部路由规则类型），例如 `DOMAIN-SUFFIX,example.com`、`DOMAIN-KEYWORD,foo`、`DOMAIN-REGEX,...`、`IP-CIDR,1.2.3.0/24,no-resolve`、`IP-ASN,13335,no-resolve`、`DST-PORT,7844`
- **`.mrs` 二进制编译与反编译命令**（经 `rules/provider/mrs_converter.go` 源码核验）：
  ```bash
  # 编译为 .mrs
  mihomo convert-ruleset <domain|ipcidr> <yaml|text> <input_path> <output_path.mrs>

  # 反向导出 .mrs 为纯文本
  mihomo convert-ruleset <domain|ipcidr> mrs <input_path.mrs> <output_path.txt>
  ```

### 1.1 Concord（`concord-net/concord`，FlClash 同源 Rust 内核）

- **官方仓库**：`https://github.com/concord-net/concord`（与 `concord-net/FlClash` 同属 `concord-net` 组织）
- **规则集兼容性（经 `crates/rules/src/mrs.rs` 与 `crates/rules/src/ruleset/` 源码核验）**：
  - **可直接与 Mihomo 共用同一套规则集产物**：完整支持 Clash `rule-providers` 的 `behavior: domain | ipcidr | classical` 与 `format: yaml | text | mrs`。
  - `.mrs` 二进制格式与 Mihomo 完全一致（Header `MRS\x01` + zstd，支持 `domain` 与 `ipcidr`，**要求 `count >= 1`，空集报错**；解压默认窗口预算 `128 MiB`，provider 默认 `64 MiB`）。
  - **不读取 `BundleMRS.7z`**（`path_in_bundle` 仅解析不加载），独立 `.mrs` 是一等公民。
  - **静默跳过与 `domain-set` 陷阱**：与 Mihomo 一样，遇到非法规则行仅 `warn` 跳过而不报错（`concord -t` 带 warnings 时退出码仍可能为 0）；**未显式声明 `format` 时永远推断为 `text` 而不会推断为 `domain-set`**，误喂 `.example.com` 会静默丢失根域——故 Concord 必须仅消费 `dist/mihomo/` 产物。
  - 额外扩展：显式声明 `format: domain-set` 时自动将 Surge 前导 `.` 转为 Clash `+.`；路由层另支持 MITM / `URL-REGEX` / `USER-AGENT` / `SCRIPT` 与 `.sgmodule`。

---

### 2. Surge 与 Shadowrocket（古典 `.list` 规则集）

> **重要兼容性警示**：Surge 与 Shadowrocket 虽然语法高度相似，但在**正则域名规则**与 **`DOMAIN-SET` 行为**上存在关键差异，编译产物必须注意隔离或降级。

- **官方文档（Surge）**：
  - 域名规则：`https://manual.nssurge.com/rules/domain.html`
  - IP 规则：`https://manual.nssurge.com/rules/ip.html`
  - 规则集：`https://manual.nssurge.com/rules/ruleset.html`
  - HTTP 规则：`https://manual.nssurge.com/rules/http.html`
- **配置引用**：
  - `RULE-SET,<URL|path>,<Policy>[,no-resolve][,extended-matching][,update-interval=86400]`：文件内为不含策略列的完整古典规则条目；注释行支持 `#`、`//`、`;`。
  - `DOMAIN-SET,<URL|path>,<Policy>`：纯域名列表，每行一条：
    - `example.com`：精确匹配（等价 `DOMAIN`）
    - `.example.com`：在 Surge 中**匹配根域及所有子域（等价 `DOMAIN-SUFFIX`）**——**与 Mihomo `behavior: domain` 中 `.example.com` 仅匹配子域的语义相反，切勿直接混用同一份文件**。
- **古典 `.list` 常用条目格式（无策略列）与客户端支持对照**：

| 条目格式示例 | Surge | Shadowrocket | 说明 |
| :--- | :---: | :---: | :--- |
| `DOMAIN,exact.example.com` | 支持 | 支持 | 精确域名匹配 |
| `DOMAIN-SUFFIX,example.com` | 支持 | 支持 | 根域及所有子域 |
| `DOMAIN-KEYWORD,keyword` | 支持 | 支持 | 域名子串匹配 |
| `DOMAIN-WILDCARD,api-*.example.com` | 支持 | 不建议假设通用 | Surge 官方通配符规则（`*` 可跨点） |
| `DOMAIN-REGEX,^foo\.bar$` | **不支持** | 支持 | **Surge 无 `DOMAIN-REGEX`**（Surge 仅对 HTTP/MITM 提供 `URL-REGEX`）；面向 Surge 生成 `.list` 时应剔除或改写 |
| `IP-CIDR,91.108.56.0/22,no-resolve` | 支持 | 支持 | IPv4 CIDR |
| `IP-CIDR6,2001:67c:4e8::/48,no-resolve` | 支持 | 支持 | IPv6 CIDR |
| `IP-ASN,13335,no-resolve` | 支持 | 支持 | 依赖客户端本地 ASN 数据库；Surge 也接受 `AS13335` 写法 |

---

### 3. sing-box（`.json` 源码 / `.srs` 二进制）

- **官方文档**：
  - 源码格式：`https://sing-box.sagernet.org/configuration/rule-set/source-format/`
  - Headless Rule：`https://sing-box.sagernet.org/configuration/rule-set/headless-rule/`
- **版本体系（经 `constant/rule.go` 与 `cmd_rule_set_compile.go` 源码核验）**：
  - `version: 1`（sing-box 1.8.0）：初始格式
  - `version: 2`（sing-box 1.10.0）：优化 `domain_suffix` 二进制内存占用
  - `version: 3`（sing-box 1.11.0）：新增 `network_type`、`network_is_expensive`、`network_is_constrained`
  - `version: 4`（sing-box 1.13.0）：新增 `network_interface_address`、`default_interface_address`
  - `version: 5`（sing-box 1.14.0）：新增 `package_name_regex`（当前最新版）
  - **自动降级机制**：`sing-box rule-set compile` 会按实际用到的字段自动把输出 `.srs` 降级到最低兼容版本（若仅包含域名与 `ip_cidr`，即使源码声明 `version: 3`，编译产物也会自动降为 v2 以兼容 1.10+）。
  - **能力边界**：Headless Rule **不支持 `ip_asn`**，ASN 规则须在上游展开为 `ip_cidr` 后再编译。
- **源码 JSON 结构（Source Format）**：
  ```json
  {
    "version": 2,
    "rules": [
      {
        "domain": ["exact.example.com"],
        "domain_suffix": ["example.com"],
        "domain_keyword": ["keyword"],
        "domain_regex": ["^foo\\.bar$"],
        "ip_cidr": ["91.108.56.0/22", "2001:67c:4e8::/48"]
      }
    ]
  }
  ```
- **编译与反编译命令**：
  ```bash
  # 编译（--output / -o 可选，默认替换 .json 为 .srs；输入路径也支持 stdin）
  sing-box rule-set compile --output <output.srs> <input.json>

  # 反编译（注意：含 AdGuard 二进制规则的 .srs 无法反编译）
  sing-box rule-set decompile --output <output.json> <input.srs>
  ```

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
