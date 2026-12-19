# V2rayn-rules 架构（v3）

> 本文档讲清楚这个仓库的路由文件是怎么来的、融合怎么做、检查怎么做。
> 它是设计结论，不是教程；使用方法见 README.md。

## 0. 边界：小火箭给的是思路，不是机制

小火箭分流体系给的是**思考方式**，不是实现机制。能借的只有下面这七条：

1. 融合是差集，不是拼接：补集 = 候选 − 已有判定。
2. 每个来源只提供一种知识，来源之间有去重和否决机制。
3. 代理证据否决直连主张；服务不拆分。
4. 守卫查实质，不只查数量。
5. 全部输入登记在清单里（`sources.txt`），没登记的进不了构建。
6. 验证器独立：不引用构建代码，自己解析、自己裁决。
7. 构建确定可复现；任何一步失败就停住，不发布半成品。

不能照搬的是小火箭的具体做法：

- 不要文本规则表、不要 `.conf`、不要把补集当 `.list` 文本拼进 dat。
- 不要把小火箭的 DNS 设计（`dns-server` 那些行）抄进 v2rayN 的 DNS 文件。
- 不要把小火箭 9 组分流顺序、订阅更新机制、TUN 常驻假设套到 v2rayN 上。

凡是“小火箭是这么做的”和“v2rayN 官方要求是那样的”冲突的地方，**以 v2rayN 官方为准**，差别在本节下面逐项写明。

自查标准：每一处设计，问一句“这是 v2rayN 官方的机制，还是我从小火箭抄过来的？”抄过来的就改掉。实施前按第 6 节的清单逐项自查。

## 1. 以 v2rayN 官方机制为准的事项

仓库里的一切按官方 v2rayN 的要求来：

- **template.json**：结构是 `routingItems`（每项含 `remarks`、`url`、`domainStrategy`、`finalOutboundTag`）+ 顶层 `version`。`domainStrategy4Singbox` 字段故意不填，原因见 `scripts/build_routing.py` 注释：sing-box 的合法 domain strategy 只有 prefer_ipv4 / prefer_ipv6 / ipv4_only / ipv6_only，Xray 风格的 "AsIs" / "IPOnDemand" 会让 v2rayN 生成的 resolve 规则带非法 strategy、sing-box 启动即 FATAL（2026-12-09 Linux 7.25.6 实测）；留空则 v2rayN 生成裸 resolve 规则，IPOnDemand 预解析照常工作。版本前缀规则：v2rayN 导入路由模板时，同版本前缀已存在就直接跳过，只有高级导入才强制重导；导入后 Url 被清空；再导是追加不是覆盖。所以路由规则一改，版本号必须跟着升，否则客户端收不到改动；`scripts/build_routing.py` 在构建时按生成内容自动判断升版（内容变了数字加一，不变不升，当前 Pro-v8）。
- **路由 JSON**：字段与语义按 v2rayN / Xray 的路由规则来：`outboundTag`、`domain`、`ip`、`port`、`network`；首条命中即执行；域名规则在前、IP 规则在后（域名没判完之前不解析 IP）。
- **SRS 地址格式**：`rule-set-{0}/{1}.srs`（`{0}` 是 geoip/geosite，`{1}` 是分类词干，如 `geoip-cn`、`geosite-cn`），从 `release` 分支取。
- **Geo 地址格式**：`releases/latest/download/{0}.dat`（`{0}` 是 geoip/geosite），从最新 Release 取。
- **没有 DNS 模板来源框**：v2rayN 只有 Geo、sing-box ruleset、路由规则集三个来源框。简易 DNS 是默认；仓库里的五个 DNS 文件（`v2ray.json`、`sing_box.json`、`dns_v2ray_normal.json`、`dns_singbox_normal.json`、`tun_singbox_dns.json`）只是手动粘贴备份，不承诺会被客户端自动拉取。
- **更新边界**：Geo / SRS 靠 v2rayN 原生定时更新（`AutoUpdateInterval`，须手动设为 24 小时）；路由模板没有自动重导机制，改手动规则后须在 v2rayN 里重新导入一次，并删掉旧版本的路由项。“一次配置长期自动”的真实边界就是 Geo/SRS 自动、路由模板手动重导，不许写成全部自动。

## 2. 内核：Xray 是主力，sing-box 是备用

- 现在主力是 Xray，sing-box 是备用（有时开 TUN 才用，以后可能切过去）。两个内核每次一起构建、一起真实验证，不只验一个。
- CI 校验用的版本是锁定的 Xray 26.11.9、sing-box 1.14.8——那只是校验用的版本，不代表客户端必须完全一致（例如 v2rayN 7.25.6 自带 Xray 26.10.10、sing-box 1.14.3）。
- 推荐升级任何内核版本之前，先确认 v2rayN 当前版本支持它（例如 sing-box 1.12 删旧 DNS 格式，v1 就是这么坏的）。

## 3. 单一流水线：输入 → 融合 → 生成 → 校验 → 发布

### 3.1 输入（全部登记在 `sources.txt`，缺登记构建失败）

- Loyalsoldier 上游 Geo 数据（`geoip.dat` / `geosite.dat` + `.sha256sum`，每天现拉并校验——注意上游自己的 run.yml 下载了 sha256sum 却从不校验，这是它的缺口，我们不抄）。
- dat 转 sing-box SRS 工具 runetfreedom/geodat2srs（锁定 commit）。
- 真实核心检查用的内核包：Xray 26.11.9（`.dgst` 校验）、sing-box 1.14.8（官方无校验文件，按仓库自测的 SHA256 校验，见 `build.yml` 的 `SINGBOX_SHA256` 注释；升级版本时须重新实测并更新）。
- 上游交叉验证用的三张外部国内域名表：v2fly `geolocation-cn`、felixonmars `accelerated-domains.china.conf`、ACL4SSR `ChinaDomain.list`。

关于上游的一句话定位：**Loyalsoldier 本身就是多源融合仓库**，每天构建融合 8 组以上来源（MaxMind GeoLite2、IPIP.net、gaoyifan/china-operator-ip、v2fly/domain-list-community、Loyalsoldier/domain-list-custom、felixonmars/dnsmasq-china-list、gfwlist、EasyList/EasyListChina、AdGuard DNS Filter、Peter Lowe、Dan Pollock、WindowsSpyBlocker）。“只用了一个仓库”不等于数据单薄，不要找“比它更全的中国向 dat 仓库”来替换它，目前没有。它只产 dat，不管 v2rayN 的路由模板、不管 sing-box、不管 li 自己的手动规则——这些才是本仓库要补的。

### 3.2 融合：三层，各管一种知识

| 层 | 内容 | 否决规则 |
|---|---|---|
| 上游 dat | Loyalsoldier 成品 dat，原样采用，不改它任何已有分类 | —— |
| 手动规则 | `custom-direct.txt` / `custom-proxy.txt` / `custom-block.txt`（维护者决定）→ 路由 JSON 里的 `domain:` 条目，排在最前面 | 手动规则之间不得重叠（构建失败）；`@cn` 不得翻代理为直连；adobe 不得进直连 |
| 补集（O5，原型，未接入主线） | 交叉验证报告里的缺口，采纳的域名进 `custom-direct.txt` 走手动规则；不编译进 dat、不改任何已有分类 | 缺口只报告、不自动采纳，是否采纳由维护者逐条决定；境外品牌、半墙服务不采纳 |

顺序（白名单，首条命中即执行；域名在前、IP 在后）：广告拦截 → 阻断 UDP 443 → 局域网域名直连 → 手动直连 → 手动代理 → 中国公共 DNS 域名直连 → 国内域名直连（`geosite:cn`）→ `.cn` 直连 → Apple/Google 中国节点直连 → 境外域名代理 → 局域网 IP 直连 → 中国公共 DNS IP 直连 → 国内 IP 直连（IPOnDemand，走到 IP 规则时才解析）→ 其余全部代理。顺序冻结，构建时校验。

黑名单（仅代理被墙）顺序：bittorrent 直连 → 广告拦截 → `api.ip.sb` 代理 → Google cn 代理 → 阻断 UDP 443 → 局域网 IP 直连 → 局域网域名直连 → 境外公共 DNS IP 代理 → 境外公共 DNS 域名代理 → geoip:* IP 代理（facebook、fastly、google、netflix、telegram、twitter）→ 被墙域名代理（gfw、greatfire）→ 其余全部直连。按官方样本原文抄；注意将来若把 apple-cn/google-cn 的直连主张加进黑名单，必须排在 `geoip:google` 代理之前。

### 3.3 生成：每一步一个产物

- `scripts/build_routing.py`：从 custom 文件生成 `v2rayN/whitelist.json`、`whitelist_noad.json`、`global.json`、`blacklist.json`、`lite_ai.json`、`template.json` 及自定义 DNS JSON（版本号按内容自动升版，当前 Pro-v8），确定性生成，校验通过才写出。
- geodat2srs：上游 dat → sing-box `.srs`（`rule-set-geoip/`、`rule-set-geosite/`）。
- 补集合并（O5，见第 4 节）是原型、未接入主线：主线不做合并，采纳的缺口只进 `custom-direct.txt`。`geoip.dat` 不动（补集只有域名）。
- `scripts/build_hash.py`：路由 + DNS 内容 + 脚本与测试内容 + 工具版本 → `build_hash`。
- `manifest.json`：`source_hash`（上游 dat）+ `build_hash` + 动态收集的使用分类各自的条目数（v3 为 21 个：13 geosite + 8 geoip；黑名单新增 5 个 geoip 后由 16 个变为 21 个）+ 缺口数 + 工具版本 + 仓库提交。

### 3.4 校验：五道关，一步失败就停住

1. `sources.txt` 清单检查：构建实际用到的上游地址必须全部登记，缺失即失败并打印缺的是哪条。
2. 上游 dat SHA256 校验；路由 JSON 重新生成并校验（顺序、重叠、禁用内容、tag 合法）。
3. **交叉验证（O1）：移到跳过判断之前，每构建必跑**，只出报告、不阻塞发布，缺口数写进 manifest；下载或解析失败则构建失败。报告有变化时单独自动提交回 main（`[skip ci]`）。
4. 跳过判断：`source_hash` 与 `build_hash` 都没变 → 跳过发布（不发 Release、不推 release 分支），但第 3 步的交叉验证照常跑。任一变了 → 继续。
5. 真实核心检查：SRS 完整性（从路由与 DNS 动态收集的 21 个分类逐个核对存在且魔数正确）+ Xray `run -test` + sing-box `check` + sing-box 实际启动；锚点断言（O2，见第 5 节）；分类条目数实质守卫（O3，见第 5 节）；产出 dat 解包断言（A3：使用分类在 dat 里存在且条目数 > 0、关键域名在预期分类里、dat 与 SRS 分类集合一致）。
6. 先推 release 分支、验分支 manifest 与本地一致，才发 Release；只保留最近 10 个 Release。

### 3.5 发布条件

- 上游或构建内容有变化 → 发布；都没变 → 跳过发布、保留上一版。
- 失败保留旧版：任一校验失败即不发布，仓库保留上一版。

## 4. dat 世界里的“补集”（原型，未接入主线）

现状（v3.1）：补集未接入主线——只出交叉验证报告，采纳的域名进 `custom-direct.txt` 走手动规则；第 4.2 节的两条路线仍是原型，裁决后才决定是否接入。主线发布的 `geosite.dat` / `geoip.dat` 就是 Loyalsoldier 的原样 dat，不做任何合并。

红线：补集绝不是把 `.list` 文本拼进 dat。自定义分类如果做，必须是按 dat 的原生机制编译出来的真正分类，不是文本拼接。

### 4.1 上游自己的做法（Loyalsoldier hidden 分支，实测读过 run.yml 全文）

- 添加：`cat direct.txt >> temp-direct.txt`（纯追加，无校验、无去重，发生在上游聚合之后、排序之前）。
- 排序去重（`sort --ignore-case -u`）+ 去冗余子域名后，移除：`grep -Fvxif direct-need-to-remove.txt`（精确整行、大小写不敏感、无后缀逻辑）。
- 移除发生在添加之后，所以移除胜出；三表之间没有任何交叉去重或冲突裁决；真正的跨表冲突解决在编译期 `--excludeattrs` 默认值（`cn@!cn@ads,geolocation-cn@!cn@ads,geolocation-!cn@cn@ads`）。
- 编译：`cd custom && go run ./ --datapath=../community/data`，用 domain-list-custom 的 Go 工具整体编译出 `geosite.dat`。
- 上游的两个缺口，我们不抄：它下载了 `geoip.dat.sha256sum` 却从不校验；`reject-reserve.txt` 是个死引用（从未生成），导致 `full:`/`regexp:`/`keyword:` 规则永远进不了 `category-ads-all`。

### 4.2 两条路线的裁决（以原型实测为准）

- **路线 A：从源码编译**。pin 住 `v2fly/domain-list-community` 某 commit/tag + domain-list-custom Go 工具；自定义表以文本文件进 `data/`（优先 #3370 的子目录同名合并法，如 `data/custom/cn`，不动上游文件；或追加 `include:` 行），整体编译出 `geosite.dat`。优点：类型与 `@属性` 零丢失、失败在构建期暴露、可复现、上游跟随零冲突；同行实证有 Loyalsoldier 与 Chocolate4U 两家。缺点：只编译 community 数据得不到 Loyalsoldier 的全量 dat（`category-ads-all`、`gfw`、`apple-cn`、`google-cn` 等来自它 run.yml 里另外的聚合步骤），要完整复现必须把 run.yml 的聚合链也搬过来——原型必须实测这个缺口到底多大，再定夺。
- **路线 B：用官方 GeoSiteList schema 做 protobuf 合并**。解析 Loyalsoldier 的 `geosite.dat`（schema 正确的解析，全部字段类型与 `@属性` 都保留），把补集条目以结构化 Domain 条目追加进已有的 `cn` / `geolocation-!cn` / `category-ads-all` 分类，再序列化。优点：上游分类零漂移（解包对比只有我们的追加项不同）、改动小、可审计。缺点：不是“编译”，是“合并”，须用实测证明往返无损（解包前后除追加项外逐字节语义一致、Xray `run -test` 通过、路由实测命中预期、两次构建逐字节一致）。
- **裁决办法**：原型两条路线都跑实测，选证据更强的那个，另一个写明为什么不用。**不要**为自定义分类新建 `geosite:xxx` 新分类名——并进已有的三个分类，现有路由零改动，Xray 也就没有“引用了不存在的分类”的启动失败面（缺失分类 = 启动即报错退出、全机断网，XTLS/Xray-core Issue #4105 已证实）。
- 退路：如果两条路线都不过关，补集退回“只出报告 + 手动规则进路由 JSON”的现状，原型报告写明原因，不硬上。

### 4.3 补集登记表（C2）

一张登记表列出全部补集列表（名、来源、目标分类、采纳决定）；CI 断言登记的每个列表都在产出的 dat 里且条目非零、dat 里多出的自定义内容必须已登记；差额打印进构建日志，不匹配就失败停发。机制学自 Ground-Zerro/Geo-Aggregator 的 `catalog.go`（`lost` / `unmapped` 两份清单），但要去掉它的 CN 过滤、补上失败停发——它的数据本身（俄罗斯向、主动排除 CN）对我们是零价值，不采纳。

## 5. 三道关的分工：锚点、实质守卫、独立验证器

- **O2 锚点断言（行为关）**：`tests/anchors.json`，每条是（域名、期望出口、备注），至少包括手动直连 6 条、手动代理 6 条、apple-cn/google-cn、`geosite:cn` 内域名、`geolocation-!cn` 内域名、未收录国内 IP 域名（固定解析 IP 的合成域名）、广告域名、35 个 DNS IP 中抽 2 个、境外品牌国内接入点域名（期望代理，防 `@cn` 翻案）、bittorrent 协议直连（黑名单）、google 硬编码 IP 走代理（黑名单）。CI 用生成路由 + 最小 Xray 配置跑真实流量，按 access log 逐条断言；一条不符就失败、不发布。
- **O3 实质守卫（数据关）**：manifest 加动态收集的使用分类各自的条目数（v3 为 21 个：13 geosite + 8 geoip；从 dat 解析，不是 SRS 文件数）；构建时和上一版 manifest 逐项比对。任一分类缩水时逐条算丢失的域名/CIDR，被新版其他分类承接的不算丢失，只有真正无人承接的超过 10 条才失败，失败时打印无人承接的清单；缩水但全部被承接的只警告、不失败；扩张只打印提示、不拦。上一版 dat 缺失时退回数量规则（缩水超 20% 即失败）。阈值与上限写进 build.yml 顶部常量 `CATEGORY_SHRINK_THRESHOLD=20` 与脚本常量 `MAX_UNCOVERED_LOST=10`。
- **O4 独立验证器（成品关）**：`scripts/verify_release.py`，只读线上已发布产物（最新 Release 的 dat、release 分支的 SRS、Raw 的路由 JSON），不引用构建代码，自己解析 dat、自己裁决：路由 JSON 引用的每个 `geosite:`/`geoip:` 分类在 dat 里存在；每个 SRS 魔数正确且数量与 dat 分类数一致；template 版本与路由文件一致；manifest 哈希与实际文件一致；锚点抽查（O2 的子集，读线上文件跑）。health.yml 每周一跑它，失败就报警。
- 三道关不重不漏：锚点验“分流行为对不对”，实质守卫验“上游数据有没有悄悄缩水”，独立验证器验“线上成品本身对不对”。构建时的产出 dat 解包断言（A3）是实质守卫在构建内的延伸，不另立第四道关。

## 6. 实施前自查清单

逐项打勾，全部通过才动手改代码：

- [x] 每一处设计都能说出它对应的 v2rayN 官方机制（写在上面第 1 节里），说不出的改掉。
- [x] 没有从小火箭抄来的具体做法：没有文本规则表、没有 `.conf`、没有 `.list` 拼 dat、没有小火箭 DNS 行。
- [x] 路由改动都对应模板版本自动升版（构建时按内容判断，当前 Pro-v5）。
- [x] Actions 全部 pin 到 commit SHA（见各 workflow 文件顶部注释），以后升级 Action 要手动换 SHA。
- [x] DNS 文件里的每一行都能对应到 v2rayN / Xray / sing-box 官方文档的字段，没有小火箭 DNS 设计的影子。
- [x] 内核版本升级先确认 v2rayN 当前版本支持；CI 校验版本与客户端自带版本的区别写清楚。
- [x] 手动规则、阈值都留在维护者可改的地方（custom 文件、build.yml 顶部常量），模板版本号由构建自动升版，没有锁死。
- [x] O5 两条路线的裁决办法写明了（原型实测、选证据强的），没把任何一条当成已定论。
- [x] 上游定位写明了（Loyalsoldier 就是多源融合仓库，不找替代上游）。

自查结果（2026-12-09）：设计通过。DNS 文件本次未改动（v2.2 的 DNS 文件已是 v2rayN 原生格式，逐行对应 Xray/sing-box 官方字段）；唯一新增的 DNS 相关内容是黑名单里的境外公共 DNS IP/域名代理规则，抄自官方 v2rayN 黑名单样本原文，不是小火箭 DNS 设计。

## 7. 采纳记录（每项写明从谁那儿学的、为什么好、怎么验证的）

### 7.1 已采纳进 v3 主线

| # | 采纳项 | 来源 | 为什么好 | 验证方法 |
|---|---|---|---|---|
| A1 | template.json 多预设形态（`{"version": "Pro-v5", "routingItems": [...]}`，保留 `"enabled": true` 与中文 `remarks`） | runetfreedom/russia-v2ray-custom-routing-list `template.json`、`all.json`、`only_blocked.json` | v2rayN 官方机制内的标准形态；remarks 让用户在界面里认出每条规则 | JSON 合法；v2rayN 7.25.6 Linux 实机导入，三项预设出现、逐项 domainStrategy 生效；每项预设各取 3 条探针验出站 |
| A2 | README / sources 清单用“每源一行”表（来源、维护者、主页、许可证、产出分类） | Chocolate4U README Sources 表 | 许可证列能第一时间发现无许可证的上游 | 人工核对每行主页链接是活的、许可证与上游仓库主页一致 |
| A3 | 产出 dat 的解包断言（CI 内） | Chocolate4U `mmdbverify`（产物级校验思路）；Loyalsoldier 未校验 sha256sum 的反例 | 把“dat 本身是对的”从“Xray 能启动”推进到“内容是对的” | 正常 dat 通过；人为删一个使用分类确认断言失败且停发；dat 与 SRS 分类名集合逐项一致 |
| A4 | 上游变化才构建的门控 | domain-list-custom `build.yml`（`NeedToSync` 门控） | 省 CI 时间、少发无效 Release | 已有双哈希跳过发布，效果等同，不另加门控；但验证步骤（交叉验证）须独立于跳过判定，O1 已做 |

### 7.2 候选清单（按证据与优先级推进）

| # | 候选 | 来源 | 状态/说明 |
|---|---|---|---|
| C1 | O5 自定义分类（路线 B 原型已落地） | Loyalsoldier run.yml、domain-list-custom、v2fly #3370、Chocolate4U release.yml | `scripts/merge_geosite.py` 已实现往返无损校验与合并，默认空登记表透传 |
| C2 | 补集登记表 + 差额报告守卫 | Ground-Zerro/Geo-Aggregator `catalog.go`（`lost`/`unmapped`） | `rules/complement-registry.json` 与 `merge_geosite.py` 已接入差额守卫与单测 |
| C3 | `dlc.dat_plain.yml` 作第二校验源 / 备用编译输入 | Geo-Aggregator `parseDLC`；v2fly 官方发布自带该文件 | 没实测过该 YAML 里 cn / geolocation-!cn 与现有 dat 解包后的条目一致性 |
| C4 | 简易 DNS 预设文件（`simple_dns.json` 形态）随 template 一起发 | runetfreedom `simple_dns.json`；johnan0528 `expectIPs` + `skipFallback` | 已落地 `v2rayN/simple_dns.json` 参考预设 |
| C5 | Discord 语音 UDP 50000–65535 → proxy | runetfreedom `only_blocked.json` | 缺真机验证，暂缓 |
| C6 | GitHub 三域名单列进手动代理 | johnan0528 README | 缺实测：`geolocation-!cn` 是否已稳定覆盖这三个域名（先查覆盖再定） |
| C7 | 黑名单（PAC 式）第二预设 | johnan0528；runetfreedom `only_blocked.json` | 已有“仅代理被墙”就是该形态，无需另加；记在此处备查 |
| C8 | lite 分层 = 全量 + 24 小时存活探测 | Chocolate4U `category-ir` | 缺 DNS 探测基建；只裁剪的 lite 会“可能不全”（MetaCubeX 教训） |
| C9 | 安全类分类（malware / phishing / cryptominers）进 block | Chocolate4U `security.dat` | 缺误报率实测，暂缓 |
| C10 | `geoip:cn` 折叠国内云/CDN 服务 IP 段 | Chocolate4U `geoip:ir` | 缺上游是否已有；若上游没有需 fork geoip 仓库，成本大 |
| C11 | 逐格式校验 | itdoginfo `create-lists.yml` | 思路已采纳为 A3 的一部分；具体工具与我们无关 |
| C12 | `database.json` 式分类索引当文档页发 | Geo-Aggregator | v2rayN 三个来源框地址是固定模式，该索引装不进去，只能当文档，价值低 |

### 7.3 明确不采纳

- Geo-Aggregator 的数据本身（俄罗斯向 + 主动排除 CN）；它的手写 protobuf 编解码（丢 Plain 类型、丢全部 `@属性`、正则抽域名丢数据）；它的“源失败继续跑 + 无校验 + force-push + 删旧 Release”。
- johnan0528 的 `geosite:adobe` / `adobe-activation` 走 direct（维护策略为拉黑 Adobe）；johnan0528 / Chocolate4U 的 `IPIfNonMatch`（与 v1 真机实测冲突）。
- jsDelivr 分发（小火箭仓库已吃过缓存滞后亏）；MetaCubeX 的 `cn` 源 ChinaMax_Domain（blackmatrix7，2026-12-03 已弃用）；itdoginfo / antifilter 的任何列表（无中国向分类）。
- 不整表采纳 felixonmars 10 万条表；不凭 `@cn` 把已判代理的端点改直连；不试严格模式；不动 Apple 例外；不推解密与脚本类去广告。

### 7.4 v3.2 演进记录（2026-12-10）

- **P0/P1 缺陷清零**：修复 `check_category_counts.py` IPv4/IPv6 混排崩溃与跨方向承接误判；修复 `blacklist.json` 裸 `api.ip.sb` 与 `verify_cores.py` 静默退化为空规则；修复 `check_anchors.py` `expect == "block"` 死分支；修正 Xray DNS 中手动直连优先级倒挂及 `expectIPs` 误杀、sing-box DNS 拆条消除隐式合并依赖、Bootstrap DNS 改用 `223.5.5.5`；去除 `crosscheck-report.md` 易变时间戳并修正 `verify_release.py` 假报警。
- **规则与体验增强**：`custom-*.txt` 与 `rules/personal-*.txt` 分层解耦；主力智能分流新增 `bittorrent` 直连保护并将 UDP 443 阻断后移以放行国内 QUIC；`blacklist.json` 新增 `geosite:category-ai-!cn`；新增离线冷启动包 `v2rayN-offline-bundle.zip`、本地分流诊断工具 `scripts/diagnose.py`、C4 简易 DNS 预设 `v2rayN/simple_dns.json`、C1/C2 路线 B 无损 Protobuf 补集合并器 `scripts/merge_geosite.py` + `rules/complement-registry.json`，以及 PR 快速单元测试门禁 `pr-check.yml`。
