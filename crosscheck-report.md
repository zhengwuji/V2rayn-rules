# 上游交叉验证报告

geosite.dat SHA256：`45dd317a68e7195705f2321afa1837aafcd97ce90bad0eab12474927f18e3985`。
来源版本：v2fly-geolocation-cn=122f4f998d57de97a6610975e2ee5195184df19b felixonmars-accelerated-domains=69161c2efcdcdab54333821b60829f33f38ec2db acl4ssr-chinadomain=9b129320b0adcafac15ac844e8991aebdeb0b54a
三张外部国内域名表对照 Loyalsoldier `geosite:cn` / `tld-cn`（并自动排除 `custom-direct.txt`、`apple-cn`/`google-cn` 及 `crosscheck-ignore.txt` 已处理域名）：
在外部表里、但上述直连规则均未覆盖的叫净缺口。**缺口只报告、不自动采纳**，
是否加进 `custom-direct.txt` 或 `crosscheck-ignore.txt` 由维护者决定。

## 缺口统计

| 来源 | 解析域名数 | 净缺口数 |
|---|---:|---:|
| v2fly-geolocation-cn | 1759 | 21 |
| felixonmars-accelerated-domains | 108032 | 22 |
| acl4ssr-chinadomain | 617 | 72 |

三表合计缺口（去重）：**115** 个。
（已自动排除：手动直连覆盖 19 个、`apple-cn`/`google-cn` 覆盖 0 个、忽略清单过滤 0 个。）
按出现在几张表里分：0 个在三张表里都有，0 个在两张表里，115 个只在一张表里。

## 来源版本

本次实际取到的三张外部表的最近提交（只记录，不锁定版本；
API 查询与文件下载之间若上游刚好有新提交，记录的 SHA 可能
比下载内容新一个提交）。

| 来源 | 文件路径 | 最近提交 |
|---|---|---|
| v2fly-geolocation-cn | v2fly/domain-list-community 的 data/geolocation-cn | `122f4f998d57de97a6610975e2ee5195184df19b` |
| felixonmars-accelerated-domains | felixonmars/dnsmasq-china-list 的 accelerated-domains.china.conf | `69161c2efcdcdab54333821b60829f33f38ec2db` |
| acl4ssr-chinadomain | ACL4SSR/ACL4SSR 的 Clash/ChinaDomain.list | `9b129320b0adcafac15ac844e8991aebdeb0b54a` |

## 缺口例子（前 50 个，按出现来源数、再按字母排序）

| 域名 | 来源数 | 来源 |
|---|---:|---|
| 95081.com | 1 | felixonmars-accelerated-domains |
| abercrombie.com | 1 | acl4ssr-chinadomain |
| airasia.com | 1 | felixonmars-accelerated-domains |
| algocasts.io | 1 | acl4ssr-chinadomain |
| awstme.top | 1 | v2fly-geolocation-cn |
| bdcat.top | 1 | v2fly-geolocation-cn |
| biquge.com | 1 | acl4ssr-chinadomain |
| busytrade.com | 1 | felixonmars-accelerated-domains |
| bvmlt.top | 1 | v2fly-geolocation-cn |
| cdut.top | 1 | v2fly-geolocation-cn |
| cloudxns.net | 1 | acl4ssr-chinadomain |
| cm.steampowered.com | 1 | acl4ssr-chinadomain |
| codeloop.top | 1 | v2fly-geolocation-cn |
| cydiabc.top | 1 | v2fly-geolocation-cn |
| duanzhihu.com | 1 | felixonmars-accelerated-domains |
| edgemonix.top | 1 | v2fly-geolocation-cn |
| epicgames.com | 1 | acl4ssr-chinadomain |
| epicgames.dev | 1 | acl4ssr-chinadomain |
| fantasy.tv | 1 | acl4ssr-chinadomain |
| funmob.top | 1 | v2fly-geolocation-cn |
| galstars.net | 1 | felixonmars-accelerated-domains |
| geektool.top | 1 | v2fly-geolocation-cn |
| got001.com | 1 | acl4ssr-chinadomain |
| helpshift.com | 1 | acl4ssr-chinadomain |
| hollisterco.com | 1 | acl4ssr-chinadomain |
| hrtsea.com | 1 | acl4ssr-chinadomain |
| im9.com | 1 | acl4ssr-chinadomain |
| imacos.top | 1 | v2fly-geolocation-cn |
| images-amazon.com | 1 | acl4ssr-chinadomain |
| itiger.com | 1 | felixonmars-accelerated-domains |
| koyso.com | 1 | acl4ssr-chinadomain |
| lancdns.com | 1 | acl4ssr-chinadomain |
| lemicp.com | 1 | acl4ssr-chinadomain |
| letvlive.com | 1 | acl4ssr-chinadomain |
| lovart.ai | 1 | felixonmars-accelerated-domains |
| moke.com | 1 | acl4ssr-chinadomain |
| mypikpak.com | 1 | felixonmars-accelerated-domains |
| mypikpak.net | 1 | felixonmars-accelerated-domains |
| mysinablog.com | 1 | felixonmars-accelerated-domains |
| myunlu.com | 1 | acl4ssr-chinadomain |
| naixi.net | 1 | felixonmars-accelerated-domains |
| netbig.top | 1 | v2fly-geolocation-cn |
| nikke-de.com | 1 | felixonmars-accelerated-domains |
| nikke-en.com | 1 | felixonmars-accelerated-domains |
| nikke-fr.com | 1 | felixonmars-accelerated-domains |
| nikke-global.com | 1 | felixonmars-accelerated-domains |
| nikke-jp.com | 1 | felixonmars-accelerated-domains |
| nikke-kr.com | 1 | felixonmars-accelerated-domains |
| nikke-sea.com | 1 | felixonmars-accelerated-domains |
| nxog.top | 1 | v2fly-geolocation-cn |

## 手动规则覆盖检查

只提醒、不阻塞、不自动删。冗余指上游分类已经给了同样的判定，
手动规则留着也无害；“与上游相反”是手动规则特意翻转了上游判定；
“上游无收录”指两边都没收录，手动规则是唯一判定。

| 手动规则 | 类型 | 结论 | 说明 |
|---|---|---|---|
| domain:taobao.com | 域名条目 | 冗余 | 上游 geosite:cn / tld-cn 已直连，手动规则可留可删 |
| domain:linuxdo.org | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:miuirom.org | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:chaipip.com | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:lizhi.io | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:longbridgehk.com | 域名条目 | 与上游相反 | 上游 geolocation-!cn 走代理，手动规则翻为直连 |
| domain:chinaplay.store | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:letitfly.me | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:galaxymacau.com | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:lebo.top | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:msftconnecttest.com | 域名条目 | 与上游相反 | 上游 geolocation-!cn 走代理，手动规则翻为直连 |
| domain:msftncsi.com | 域名条目 | 与上游相反 | 上游 geolocation-!cn 走代理，手动规则翻为直连 |
| domain:acfun.tv | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:element-plus.org | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:longbridgeapp.com | 域名条目 | 与上游相反 | 上游 geolocation-!cn 走代理，手动规则翻为直连 |
| domain:cnbetacdn.com | 域名条目 | 与上游相反 | 上游 geolocation-!cn 走代理，手动规则翻为直连 |
| domain:fir.im | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:123cha.com | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:dytt8.net | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:cn163.net | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:ixdzs.com | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:mpyit.com | 域名条目 | 上游无收录 | 上游两边都没收录，手动规则是唯一判定 |
| domain:ip.cn | 域名条目 | 与上游相反 | 上游 geosite:cn / tld-cn 走直连，手动规则翻为代理 |
| geosite:meta | 分类条目 | 上游分类存在 |  |
| geosite:binance | 分类条目 | 上游分类存在 |  |

## 方法

域名归一化：小写、去行尾点、去 `full:` / `domain:` 前缀；
行尾 `# 注释`去掉，只取第一个空白分隔的 token；
注释、空行、`include:` 行、正则与关键词条目不计入域名集合。
覆盖判定：域名本身或任一父后缀在上游 Domain 型条目里，或恰好
等于某个 Full 型条目，即算覆盖；上游 Regex 型条目（cn 侧 8 条）无法比对，不参与判定。直连对照用
`geosite:cn` + `tld-cn` 的并集；代理对照用 `geolocation-!cn`。
本次 dat 里 tld-cn 的 Domain 条目有 0 条不在 cn 里。
