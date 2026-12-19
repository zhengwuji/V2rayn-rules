<h1 align="center">v2rayN 增强规则 · 国内外分流</h1>

<p align="center">
  <a href="https://github.com/zhengwuji/V2rayn-rules/actions/workflows/build.yml"><img alt="每日构建" src="https://github.com/zhengwuji/V2rayn-rules/actions/workflows/build.yml/badge.svg"></a>
  <a href="https://github.com/zhengwuji/V2rayn-rules/actions/workflows/health.yml"><img alt="每周健康检查" src="https://github.com/zhengwuji/V2rayn-rules/actions/workflows/health.yml/badge.svg"></a>
  <a href="https://github.com/zhengwuji/V2rayn-rules/actions/workflows/pr-check.yml"><img alt="单元测试" src="https://github.com/zhengwuji/V2rayn-rules/actions/workflows/pr-check.yml/badge.svg"></a>
</p>

<p align="center">
  填三个地址，直接接管 v2rayN 的分流规则与双内核数据。<br/>
  国内直连、境外代理、广告拦截，未知域名走代理 DoH 解析后按 IP 二次分流；Xray 与 sing-box 共用同一套规则，每天自动同步更新。
</p>

---

## 为什么用这个仓库？

v2rayN 自带的默认「绕过大陆」规则比较基础，日常用有几个痛点：没有广告拦截、`geoip` 规则排在 `geosite` 前面（用 `IPOnDemand` 时会导致域名提前解析）、缺少 `.cn` 和苹果/谷歌国内域名直连，而且默认策略下冷门国内网站很容易被误送去代理。

这个仓库在**保留 v2rayN 原版基础规则（局域网、国内公共 DNS、UDP 443 阻断）**的前提下，做了针对性增强：

| 对比项 | v2rayN 默认规则 | 本仓库（Pro-v8-智能分流） |
|---|---|---|
| **广告与隐私拦截** | 无 | 拦截 `geosite:category-ads-all` + `geosite:category-telemetry`（IPv4/IPv6 双栈）；支持 **`custom-ad-allow.txt` 防误杀白名单**，另附**无广告版预设**一键切换 |
| **BT/PT 防泄露** | 无 | 主力、全局、仅代理被墙与极简AI开发**全预设**前置 `bittorrent` 协议直连，避免偷跑代理流量与 VPS DMCA 风险 |
| **内网与组网保护** | 仅基础局域网 | 全预设直连 Tailscale/CGNAT（`100.64.0.0/10`、`fd7a:115c:a1e0::/48`）及 `.ts.net`/`.local`/`.lan`/`.home.arpa`；自定义 DNS 同步前置本地解析防泄露 |
| **系统更新与游戏 CDN** | 易误走代理 | Windows/Apple 更新（`win-update`/`apple-update`）及 Steam/Epic/Battle.net/Riot/Origin 下载 CDN 直连，**商店与外服联机仍走代理** |
| **QUIC / HTTP/3** | 全局阻断或无 | 主力模式仅精确阻断已知境外域名（`google`/`geolocation-!cn`）UDP 443，**放行国内、内网与纯 IP HTTP/3 加速** |
| **规则顺序** | `geoip:cn` 在 `geosite:cn` 前 | **域名规则全部在前，IP 规则在后**，命中名单直接放行，不触发多余解析 |
| **国内域名补全** | 仅靠 `geosite:cn` | 补齐 `.cn`、`apple-cn`、`google-cn`、Windows 连通性检测及精选国内高频站直连 |
| **境外、AI 与开发服务** | 仅 `geosite:google` 显式代理 | 智能分流全量代理 `geolocation-!cn`；**仅代理被墙模式补齐 AI（`category-ai-!cn`）、开发（GitHub/Docker/npm/PyPI）与主流流媒体** |
| **未知域名** | 不解析或直接落入兜底代理 | 域名未命中时才经**代理 DoH** 解析，按 IP 再判：`geoip:cn` 直连，其余代理 |
| **双内核与冷启动** | 需自行折腾转换 | 同时提供 `.dat`（Xray）、`.srs`（sing-box）与**离线冷启动整合包** |

> 提供五套预设：「Pro-v8-智能分流」「Pro-v8-智能分流-无广告」「Pro-v8-全局代理」「Pro-v8-仅代理被墙」「Pro-v8-极简AI开发」，公开模板不含任何私人域名，保持纯净通用。

---

## 快速上手（3 分钟配好）

打开 **v2rayN → 设置 → 参数设置 → v2rayN 设置**，把下面三个地址填进对应的来源框：

1. **Geo 文件来源**（Xray 用 `.dat`）：
   ```text
   https://github.com/zhengwuji/V2rayn-rules/releases/latest/download/{0}.dat
   ```
2. **sing-box ruleset 文件来源**（sing-box / TUN 模式用 `.srs`）：
   ```text
   https://raw.githubusercontent.com/zhengwuji/V2rayn-rules/release/sing-box/rule-set-{0}/{1}.srs
   ```
3. **路由规则集来源**：
   ```text
   https://raw.githubusercontent.com/zhengwuji/V2rayn-rules/main/v2rayN/template.json
   ```

**接着按顺序点完这 4 步（跟着菜单点就行）：**

1. **拉取最新的分流数据（Geo 文件）**
   - 在刚才的 **v2rayN 设置** 里，把「自动更新 Geo 文件的间隔」设为 `24`，点 **确定** 保存。
   - 回到主界面顶部菜单，点击 **帮助 → 检查更新**。
   - 在弹出的窗口里，确认 **`GeoFiles`** 这一行前面的开关是 **On**（如果直连 GitHub 慢且你已有可用节点，把底部的 **通过代理更新** 也打开）。
   - 点击右下角的 **检查并更新** 按钮，等待右侧出现 **`下载 GeoFile：geo 成功`** 后关闭该窗口。

2. **一键导入并启用新规则**
   - 点击主界面顶部菜单 **设置 → 路由设置**。
   - 点击窗口左上角的 **一键导入规则集**，下方「预定义规则集列表」里会多出五套 `Pro-v8-` 开头的规则。
   - 在列表最左侧，**勾选 `Pro-v8-智能分流` 前面的复选框**（把原来默认的 `V4-绕过大陆` 或旧版取消勾选即可）。

3. **检查顶部两个「域名解析策略」下拉框**
   - **第一行「域名解析策略」**：点击下拉框，选择 **`IPOnDemand`**。
     > 无论你是用 Xray 还是 sing-box / TUN 模式，日常用「Pro-v8-智能分流」或「Pro-v8-智能分流-无广告」都选 **`IPOnDemand`**；切换成「Pro-v8-仅代理被墙」或「Pro-v8-极简AI开发」时，改回 `AsIs`。
   - **第二行「sing-box 域名解析策略」**：**保持空白（默认）不要选**。
     > 这个框是用来控制 IPv4 / IPv6 优先级的（没有 `IPOnDemand` 选项），留空即可；如果确定你的节点不支持 IPv6，可以选 `prefer_ipv4`。
   - 最后点击窗口右下角 **确定** 保存路由设置。

4. **选节点并开启代理**
   - 回到主界面选中你要使用的节点，打开底部 **系统代理**（或 **TUN 模式**）开关，即可开始使用。

> **大陆无代理首次冷启动？** 如果当前网络直连 GitHub 拉取模板或 `.srs` 失败，可在 Release 页面下载 **`v2rayN-offline-bundle.zip`**，按包内 `README-OFFLINE.txt` 直接离线覆盖 `bin/` 与导入路由 JSON，连上代理后再开启在线自动更新。

---

## 五套路由预设

| 预设名称 | 解析策略 | 兜底出口 | 规则数 | 适用场景 |
|---|---|:---:|:---:|---|
| **Pro-v8-智能分流** | `IPOnDemand` | 代理 | 19 | **日常主力**：广告/遥测拦截（支持防误杀白名单）、BT 直连、组网保护、系统更新与游戏 CDN 直连、精确阻断境外已知域名 QUIC、国内直连、境外代理、未知域名按 IP 再判 |
| **Pro-v8-智能分流-无广告** | `IPOnDemand` | 代理 | 18 | 与主力完全一致，但**关闭广告与遥测拦截**，适合银行页、电商领券或排查误杀时一键切换 |
| **Pro-v8-全局代理** | `AsIs` | 代理 | 7 | 除广告/遥测拦截、`bittorrent` 直连与局域网/组网直连外，全部走代理（含 UDP 443 / QUIC） |
| **Pro-v8-仅代理被墙** | `AsIs` | 直连 | 18 | 仅被墙域名、Google、**AI 服务**、**海外开发服务（GitHub/Docker/npm/PyPI）**与**流媒体/通讯（Netflix/Disney/Spotify/TikTok/Telegram）**走代理，其余直连 |
| **Pro-v8-极简AI开发** | `AsIs` | 直连 | 10 | **低开销直连优先**：除广告拦截、BT/局域网/组网直连外，仅 AI（`category-ai-!cn`）、GitHub、Docker、npm、PyPI、Google 与手动代理走代理 |

> **小提示**：路由模板（`template.json`）本身不会随 Geo 自动重导。以后如果模板规则有大版本升级，再点一次「一键导入规则集」并删掉旧版条目即可；日常规则数据（`.dat` / `.srs`）每天都会自动同步。

---

## 分流原理与 DNS 说明

```mermaid
flowchart LR
    A["应用发起域名请求"] --> B{"命中前置域名规则？"}
    B -->|"广告 / UDP 443"| C["直接拦截"]
    B -->|"国内 / 局域网 / 手动直连"| D["本地 DNS 解析 → 直连"]
    B -->|"境外 / 手动代理"| E["交给代理节点远端解析 → 代理"]
    B -->|"均未命中（未知域名）"| F["经代理 DoH 解析获取 IP"]
    F --> G{"GEOIP 判断"}
    G -->|"属于中国 IP"| D
    G -->|"非中国 IP"| E
```

### 关于 DNS 与防泄露
- **不用启用自定义 DNS**：保持 v2rayN 默认的「简易 DNS」即可。在「DNS 基础设置」里填好直连 DNS（如 `223.5.5.5` / `119.29.29.29`）和远程 DoH（如 `https://cloudflare-dns.com/dns-query`），可参考 [`v2rayN/simple_dns.json`](v2rayN/simple_dns.json)；直连走国内、代理和未知域名走远程 DoH（经代理出站）。
- 仓库 `v2rayN/` 目录下的自定义 DNS JSON（`dns_v2ray_normal.json` / `dns_singbox_normal.json` / `tun_singbox_dns.json`）已前置 `geosite:private` 与组网后缀本地解析（防内网域名泄露），升级 sing-box `local` 为阿里 DoH（`223.5.5.5`，TUN 模式启用 `reverse_mapping: true` 与 `cache_capacity: 4096`），并移除 `win-update`/`apple-update` 的强制 `expectIPs: ["geoip:cn"]`。普通用户无需手动折腾。
- **测漏自检**：连上代理后打开 [BrowserLeaks](https://browserleaks.com/dns)、[ipleak.net](https://ipleak.net) 或 [DNS Leak Test](https://www.dnsleaktest.com)，只要结果里不出现你本地的宽带运营商或路由器 IP 即为正常。

### 规则匹配顺序（Pro-v8-智能分流 19 条）
规则从上到下依次匹配，先命中先执行：

1. **拦截与 BT 保护**：（可选 `custom-ad-allow.txt` 防误杀放行） → `geosite:category-ads-all` + `geosite:category-telemetry`（广告与遥测拦截） → `bittorrent` 协议直连（防代理偷跑与 DMCA）
2. **直连（域名，保留国内与内网 HTTP/3 加速）**：`geosite:private` + 组网后缀（`.ts.net`/`.local`/`.lan`/`.home.arpa`） → 手动直连 → 手动代理（插在 `geosite:cn` 前，确保如 `ip.cn` 翻代理） → 中国公共 DNS 域名 → 系统更新（`win-update`/`apple-update`） → 游戏下载 CDN（Steam/Epic/Battle.net/Riot/Origin 国内 CDN） → `geosite:cn` → `geosite:tld-cn`（`.cn`） → `geosite:apple-cn`、`geosite:google-cn`
3. **境外 QUIC 精确阻断与代理（域名）**：阻断已知境外域名（`geosite:google`、`geosite:geolocation-!cn`）UDP 443 → `geosite:google`、`geosite:geolocation-!cn`
4. **直连（IP）**：`geoip:private` → 组网 IP（`100.64.0.0/10`、`fd7a:115c:a1e0::/48`） → 中国公共 DNS（35 个 IP） → **`geoip:cn`**（未知域名走到这里才触发解析）
5. **兜底**：其余全部走代理（`0-65535` TCP/UDP）

> **广告拦截误杀排查**：若个别国内电商领券、银行页或 App 回调被误拦，可直接切换到 **`Pro-v8-智能分流-无广告`** 预设，或运行 `python3 scripts/diagnose.py <域名> --check-dns --export-rule ad-allow` 一键加入防误杀白名单（或 `--export-rule direct` 放行）。

---

## 使用边界（实话实说）

没有任何分流规则能做到 100% 绝对完美，以下情况属于正常机制边界：
- **冷门域名 CDN 偏差**：未知域名通过境外 DoH 解析出中国 IP 后走直连，但境外 DoH 返回的 IP 未必是你当前宽带最快的国内 CDN 节点。
- **断网/节点挂掉**：代理不可用时，已知直连域名不受影响，但未知域名会因为代理 DoH 连不上而无法打开。
- **App 内置 DoH**：浏览器或部分 App 如果自带独立 DoH 绕过系统代理，客户端规则管不到。

---

## 技术架构与自动化构建（给折腾党看）

这个仓库的规则和产物全部由代码生成和 CI 自动验证，不靠肉眼和手动打包：

```mermaid
flowchart LR
    A["Loyalsoldier 上游 dat"] --> B["SHA256 校验 & 交叉比对"]
    B --> C{"内容或源码有变化？"}
    C -->|"无变化"| D["跳过发布"]
    C -->|"有变化"| E["build_routing.py 生成路由 JSON"]
    E --> F["geodat2srs 转换 .srs"]
    F --> G["真实 Xray + sing-box 双核心校验"]
    G --> H["锚点实测 & 分类缩水守卫"]
    H --> I["推 release 分支 & 发 Release（保留近 10 版）"]
```

- **构建频率**：`.github/workflows/build.yml` 每天 **09:07（北京时间）** 定时运行，上游有更新才发版，无变化自动跳过；只保留最近 10 个 Release，防止仓库臃肿。
- **发布前门禁**：
  - **双核心实测**：下载锁定版本的真实 `Xray` 与 `sing-box` 二进制（校验官方 `.dgst` / SHA256），跑通全部五套路由配置检查、`sing-box` 实际启动冒烟测试，以及具体域名/IP 的路由锚点断言（`tests/anchors.json`）。
  - **防上游翻车**：`check_category_counts.py` 逐条核对被减条目是否仍由新版覆盖承接，真正无人承接的丢失超过 10 条才拦；使用中的分类归零或消失即失败；扩张只提示。
  - **外部交叉验证**：每次构建拉取 `v2fly`、`felixonmars`、`ACL4SSR` 三张表对比缺口，输出至 [`crosscheck-report.md`](crosscheck-report.md) 供人工参考，不盲目自动合并。
- **持续巡检**：`health.yml` 每周一 10:00 用零依赖脚本 `verify_release.py` 对线上所有下载链接、`manifest.json` 和核心可用性做独立复核；`keepalive.yml` 防止仓库长期无提交导致定时任务被 GitHub 停用。

### 仓库结构速览

| 路径 | 说明 |
|---|---|
| `v2rayN/template.json`、`whitelist.json`、`whitelist_noad.json`、`global.json`、`blacklist.json`、`lite_ai.json`、`simple_dns.json` | 路由模板、五套预设与简易 DNS 参考（由脚本生成，勿手改） |
| `custom-direct.txt`、`custom-proxy.txt`、`custom-block.txt`、`custom-ad-allow.txt` | 公共通用手动规则与广告防误杀白名单源头；维护者个人私域规则独立在 `rules/personal-*.txt`（构建加 `--include-personal` 可叠加） |
| `crosscheck-ignore.txt`、`rules/complement-registry.json`、`versions.json` | 交叉验证忽略清单、C1/C2 补集登记表与锁定工具版本单源配置 |
| `scripts/` | 路由生成、双核心/Mock DNS 校验、锚点测试、同方向防缩水守卫、Protobuf 无损合并（`merge_geosite.py`）、离线打包（`build_offline_bundle.py`）、分流诊断（`diagnose.py`）、性能基准（`benchmark_rules.py`）、多客户端导出（`export_clients.py`）、Windows 一键更新/回滚（`update_v2rayn.ps1`）与缺口 Issue 草稿（`crosscheck_issue_draft.py`） |
| `tests/` | 路由锚点夹具（`anchors.json`）与零依赖 Python 单元测试套件（`test_scripts.py`、`test_new_tools.py`） |
| `sources.txt` | 构建依赖的全部上游地址白名单 |

<details>
<summary>上游数据来源与许可证</summary>

- **Geo 数据**：[Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)（GPL-3.0），整合了 v2fly/domain-list-community、felixonmars/dnsmasq-china-list、gfwlist、AdGuard/EasyList、MaxMind GeoLite2、IPIP.net、gaoyifan/china-operator-ip 等。
- **转换与模板参考**：[runetfreedom/geodat2srs](https://github.com/runetfreedom/geodat2srs)（GPL-3.0）、[2dust/v2rayN](https://github.com/2dust/v2rayN)（GPL-3.0）。
- **本仓库原创脚本与文档**：基于 [MIT License](LICENSE) 开源；衍生 `.dat` / `.srs` 数据仍遵循上游各自许可证。

</details>
