#!/usr/bin/env python3
"""从 custom-direct.txt / custom-proxy.txt / custom-block.txt / custom-ad-allow.txt 生成 v2rayN 路由 JSON。

唯一源头是仓库根目录的四个 custom 文件；v2rayN/*.json 全部由
本脚本生成，禁止手改。生成是确定性的：同一份输入两次运行
输出逐字节相同。手动拦截（custom-block.txt）非空时，在路由里
都插在广告拦截之后、局域网规则之前；空文件时不出现该规则。
广告防误杀放行（custom-ad-allow.txt）非空时，在启用广告拦截的预设里
以 direct 输出插在「广告与遥测拦截」之前，并同步插在 DNS 广告拦截之前；
它与 custom-block.txt 互斥（同一域名同时放行和拦截直接报错）。

DNS 也由本脚本生成（dns_v2ray_normal.json、dns_singbox_normal.json、
tun_singbox_dns.json），手动直连/代理域名同步进 DNS 分流：手动代理
域名先走远程 DNS（排在国内规则之前，否则 ip.cn 这类在 geosite:cn
里的域名会被国内 DNS 本地解析、造成泄露），手动直连域名追加进
国内规则。TUN 与普通模式共用同一份 sing-box DNS。DNS 生成不改变
三套路由 JSON，所以不触发模板升版；改 custom 文件后 DNS 跟着变，
不用再手改 DNS 文件。

分流（白名单，首条命中即执行；域名规则在前、IP 规则在后）：
  域名在前是为了少解析：IPOnDemand 走到 IP 规则时才解析域名，
  IP 规则放前面会对每个域名都触发一次解析，哪怕后面的域名规则
  本来就能直接判定。IP 规则后移不影响 IP 直访（域名规则全跳过），
  解析到私有 IP 的内网域名会在 geoip:private 那条命中直连。
  1 广告拦截 -> 2 阻断 UDP 443 -> 3 局域网域名直连
  -> 4 手动直连 -> 5 手动代理 -> 6 中国公共 DNS 域名直连
  -> 7 国内域名直连 -> 8 .cn 直连 -> 9 Apple/Google 中国节点直连
  -> 10 境外域名代理 -> 11 局域网 IP 直连 -> 12 中国公共 DNS IP 直连
  -> 13 国内 IP 直连（IPOnDemand：走到 IP 规则时才解析）
  -> 14 其余全部代理

  注意：不要改回 IPIfNonMatch。2026-12-09 两次实测都证伪了它：
  原生 Xray 配置 + 最后一条无条件兜底下，IPIfNonMatch 第一轮就命中
  兜底，geoip:cn 成死规则；Linux 版 v2rayN 7.25.6 实机 A/B 也证实，
  未收录国内 IP 域名在 IPIfNonMatch 下走代理（错）、IPOnDemand 下
  走直连（对），7.25.6 生成的配置兜底仍是 port 0-65535 普通规则，
  没有变成 ip 0.0.0.0/0（归一化是 master 才有的行为）。定案不切。

模板版本规则：v2rayN 导入路由模板时，同版本前缀已存在就直接跳过、
  导入后 Url 被清空、再导是追加不是覆盖。所以路由规则一改，版本号
  必须跟着升，否则客户端收不到改动；改手动规则后要在 v2rayN 里重新
  导入一次，并删掉旧版本（如 Pro-v3-智能分流）的路由项。
  升版是自动的，不用人手改常量：本脚本拿生成内容和磁盘上已提交
  的文件比对——template.json 的路由项内容，和三套路由 JSON 文件
  本身，两处都要比（只比路由项不够：改手动规则只改路由文件，
  路由项里只有备注与地址，内容根本不变）；两处都相同沿用已提交
  版本号，任一处不同数字自动加一（Pro-v4→Pro-v5）。
  同一份内容跑两次不会重复升版（幂等）；版本号格式保持 Pro-v+数字，
  因为 v2rayN 按版本前缀判跳过（导入后显示名 = 版本 + "-" + 备注，
  如 Pro-v5-智能分流）。TEMPLATE_VERSION 常量只是兜底：
  读不到已提交文件、或版本号格式不对时才用它。
  旧格式 CNvN 只在衔接时认一次：已提交版本是 CNv5 且内容变了，
  转成 Pro-v5 不加一（改名是格式变化、不是路由规则变化）；
  已提交版本已是 Pro-vN 格式时，内容变了才加一。

  注意：template.json 里故意不写 domainStrategy4Singbox。这个字段
  是 v2.1 按第三份复审建议加的，只核实了“字段会被 v2rayN 读取”，
  没核查 sing-box 的合法取值——这是 v2.1 的错。sing-box 的合法
  domain strategy 只有 prefer_ipv4 / prefer_ipv6 / ipv4_only /
  ipv6_only，"AsIs" 与 "IPOnDemand" 是 Xray / v2rayN 的概念，
  不是 sing-box 的值。v2rayN 的 SingboxRoutingService.cs 在全局
  DomainStrategy == IPOnDemand 时插一条 resolve 规则，其 strategy
  取当前路由项的 DomainStrategy4Singbox（非空即用）；填了 "AsIs"
  就生成 {"action": "resolve", "strategy": "AsIs"}，sing-box 直接
  FATAL（unknown domain strategy: AsIs），核心死亡、代理全断。
  删键后该字段在 v2rayN 里是 NULL，resolve 规则变回裸的
  {"action": "resolve"}，IPOnDemand 预解析照常工作——Linux 版
  v2rayN 7.25.6 实机已证实（2026-12-09 复测）。

校验（任一项失败即退出非零，CI 构建随之失败）：
  - 手动规则在 whitelist.json 里原样出现且顺序正确；
  - 直连、代理、拦截三套手动规则之间无重叠、无重复；
  - 不含 geosite:category-games@cn（@cn 不得翻代理为直连）；
  - geosite:adobe 不得进直连/代理规则（维护策略为 adobe 拦截，
    不是直连；block 规则里的 adobe 条目本身就是拦截，放行）；
  - 手动拦截规则与 custom-block.txt 一致，空文件时不出现该规则；
  - outboundTag 只允许 proxy / direct / block（小写）。
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
V2RAYN = ROOT / "v2rayN"
RULES_DIR = ROOT / "rules"

ALLOWED_TAGS = {"proxy", "direct", "block"}
# 禁用内容分两种查法：category-games@cn 是完整分类名，子串查就够了；
# adobe 只能精确匹配——维护策略是 adobe 拦截不是直连，禁的是
# geosite:adobe / domain:adobe 这类精确条目；子串一刀切会误杀
# domain:adobe.com 这种含 adobe 的正常域名。
FORBIDDEN_SUBSTRINGS = ("category-games@cn",)
FORBIDDEN_EXACT = {"geosite:adobe", "domain:adobe"}

# 路由模板版本兜底值：只有读不到已提交的 template.json、或其
# 版本号格式不是 Pro-v+数字也不是旧格式 CN+数字时才用。正常情况
# 版本号按内容自动升版，见 resolve_template_version()。
TEMPLATE_VERSION = "Pro-v8"
VERSION_RE = re.compile(r"^Pro-v(\d+)$")
# 旧格式：2026-12-10 改名前用的 CNvN。已提交版本是旧格式时，
# 只转格式不加一（CNv5→Pro-v5）；改名是一次性衔接，之后不再出现。
OLD_VERSION_RE = re.compile(r"^CNv(\d+)$")
REPO = "zhengwuji/V2rayn-rules"
TEMPLATE_ITEMS = [
    {
        "remarks": "智能分流",
        "file": "whitelist.json",
        "domainStrategy": "IPOnDemand",
        "finalOutboundTag": "proxy",
    },
    {
        "remarks": "智能分流-无广告",
        "file": "whitelist_noad.json",
        "domainStrategy": "IPOnDemand",
        "finalOutboundTag": "proxy",
    },
    {
        "remarks": "全局代理",
        "file": "global.json",
        "domainStrategy": "AsIs",
        "finalOutboundTag": "proxy",
    },
    {
        "remarks": "仅代理被墙",
        "file": "blacklist.json",
        "domainStrategy": "AsIs",
        "finalOutboundTag": "direct",
    },
    {
        "remarks": "极简AI开发",
        "file": "lite_ai.json",
        "domainStrategy": "AsIs",
        "finalOutboundTag": "direct",
    },
]

# 虚拟局域网 / 内网组网补充直连（防止 Tailscale / ZeroTier / NAS / 内网后缀失联）
# 与 geosite:private / geoip:private 分条书写，避免 sing-box 混用字段退化为 AND。
LAN_EXTRA_DOMAINS = [
    "domain:ts.net",
    "domain:local",
    "domain:lan",
    "domain:home.arpa",
    "domain:localdomain",
    "domain:internal",
    "domain:intranet",
]
LAN_EXTRA_IPS = [
    "100.64.0.0/10",
    "fd7a:115c:a1e0::/48",
]

# 广告与遥测隐私拦截分类（category-telemetry 已核实无正常业务域名误杀）
ADS_AND_TELEMETRY_GEOSITE = [
    "geosite:category-ads-all",
    "geosite:category-telemetry",
]

# 系统更新与游戏下载 CDN 直连（只加速下载 CDN，游戏商店/账号/外服联机仍走代理）
OS_UPDATE_DIRECT_GEOSITE = [
    "geosite:win-update",
    "geosite:apple-update",
]
GAME_CDN_DIRECT_DOMAINS = [
    "domain:steamcontent.com",
    "domain:steamserver.net",
    "domain:dl.steam.clngaa.com",
    "domain:st.dl.bscstorage.net",
    "domain:st.dl.eccdnx.com",
    "domain:st.dl.pinyuncloud.com",
    "domain:cm.steampowered.com",
    "domain:steamchina.com",
    "domain:epicgames-download1-1251447533.file.myqcloud.com",
    "domain:cdn1-epicgames-1251447533.file.myqcloud.com",
    # Battle.net 下载 CDN（暴雪下载器分发；商店/登录/联机域名不在其中）
    "domain:blzddist1-a.akamaihd.net",
    "domain:blzddist2-a.akamaihd.net",
    "domain:blizzard.vo.llnwd.net",
    "domain:level3.blizzard.com",
    # EA / Origin 下载 CDN
    "domain:origin-a.akamaihd.net",
    "domain:eaassets-a.akamaihd.net",
    # Riot 下载 CDN（LoL / VALORANT 补丁分发）
    "domain:lol.dyn.riotcdn.net",
    "domain:lol.secure.dyn.riotcdn.net",
    "domain:valorant.dyn.riotcdn.net",
    "domain:valorant.secure.dyn.riotcdn.net",
    # 注：Ubisoft 下载 CDN 的域名归属未逐项核实，为避免误伤商店/登录/
    # 联机服务暂不加入；确认后在此追加并同步 tests/anchors.json。
]

# 极简 AI 开发预设的海外开发服务代理集合（上游分类名须与 geosite.dat 一致：npmjs，PyPI 无独立分类走显式域名）。
LITE_AI_PROXY_GEOSITE = [
    "geosite:category-ai-!cn",
    "geosite:github",
    "geosite:docker",
    "geosite:npmjs",
    "domain:pypi.org",
    "domain:files.pythonhosted.org",
    "geosite:google",
]

# 黑名单（仅代理被墙）补充：海外高频开发服务与流媒体/通讯
BLACKLIST_DEV_GEOSITE = [
    "geosite:github",
    "geosite:docker",
    "geosite:npmjs",
]
BLACKLIST_DEV_DOMAINS = [
    "domain:pypi.org",
    "domain:files.pythonhosted.org",
]
BLACKLIST_MEDIA_GEOSITE = [
    "geosite:netflix",
    "geosite:disney",
    "geosite:spotify",
    "geosite:tiktok",
    "geosite:telegram",
]

# 中国公共 DNS 的 IP 与域名：直连，写死在脚本里（不是手动规则，
# 是从 v2rayN 官方 V4 白名单 sample（2dust/v2rayN
# v2rayN/ServiceLib/Sample/custom_routing_white）原文逐字抄录的
# 35 个 IP，顺序与原文一致；域名 5 个同源）。
CN_DNS_IPS = [
    "223.5.5.5",
    "223.6.6.6",
    "2400:3200::1",
    "2400:3200:baba::1",
    "119.29.29.29",
    "1.12.12.12",
    "120.53.53.53",
    "2402:4e00::",
    "2402:4e00:1::",
    "180.76.76.76",
    "2400:da00::6666",
    "114.114.114.114",
    "114.114.115.115",
    "114.114.114.119",
    "114.114.115.119",
    "114.114.114.110",
    "114.114.115.110",
    "180.184.1.1",
    "180.184.2.2",
    "101.226.4.6",
    "218.30.118.6",
    "123.125.81.6",
    "140.207.198.6",
    "1.2.4.8",
    "210.2.4.8",
    "52.80.66.66",
    "117.50.22.22",
    "2400:7fc0:849e:200::4",
    "2404:c2c0:85d8:901::4",
    "117.50.10.10",
    "52.80.52.52",
    "2400:7fc0:849e:200::8",
    "2404:c2c0:85d8:901::8",
    "117.50.60.30",
    "52.80.60.30",
]
CN_DNS_DOMAINS = [
    "domain:alidns.com",
    "domain:doh.pub",
    "domain:dot.pub",
    "domain:360.cn",
    "domain:onedns.net",
]

# 境外公共 DNS 的 IP 与域名：黑名单里走代理，写死在脚本里（不是手动规则，
# 是从 v2rayN 官方黑名单 sample（2dust/v2rayCustomRoutingList
# custom_routing_rules_blacklist）原文逐字抄录的 60 个 IP 与 8 个域名，
# 顺序与原文一致）。
# 来源：https://raw.githubusercontent.com/2dust/v2rayCustomRoutingList/master/custom_routing_rules_blacklist
FOREIGN_DNS_IPS = [
    "1.1.1.1",
    "1.0.0.1",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "1.1.1.2",
    "1.0.0.2",
    "2606:4700:4700::1112",
    "2606:4700:4700::1002",
    "1.1.1.3",
    "1.0.0.3",
    "2606:4700:4700::1113",
    "2606:4700:4700::1003",
    "8.8.8.8",
    "8.8.4.4",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "94.140.14.14",
    "94.140.15.15",
    "2a10:50c0::ad1:ff",
    "2a10:50c0::ad2:ff",
    "94.140.14.15",
    "94.140.15.16",
    "2a10:50c0::bad1:ff",
    "2a10:50c0::bad2:ff",
    "94.140.14.140",
    "94.140.14.141",
    "2a10:50c0::1:ff",
    "2a10:50c0::2:ff",
    "208.67.222.222",
    "208.67.220.220",
    "2620:119:35::35",
    "2620:119:53::53",
    "208.67.222.123",
    "208.67.220.123",
    "2620:119:35::123",
    "2620:119:53::123",
    "9.9.9.9",
    "149.112.112.112",
    "2620:fe::9",
    "2620:fe::fe",
    "9.9.9.11",
    "149.112.112.11",
    "2620:fe::11",
    "2620:fe::fe:11",
    "9.9.9.10",
    "149.112.112.10",
    "2620:fe::10",
    "2620:fe::fe:10",
    "77.88.8.8",
    "77.88.8.1",
    "2a02:6b8::feed:0ff",
    "2a02:6b8:0:1::feed:0ff",
    "77.88.8.88",
    "77.88.8.2",
    "2a02:6b8::feed:bad",
    "2a02:6b8:0:1::feed:bad",
    "77.88.8.7",
    "77.88.8.3",
    "2a02:6b8::feed:a11",
    "2a02:6b8:0:1::feed:a11",
]
FOREIGN_DNS_DOMAINS = [
    "domain:cloudflare-dns.com",
    "domain:one.one.one.one",
    "domain:dns.google",
    "domain:adguard-dns.com",
    "domain:opendns.com",
    "domain:umbrella.com",
    "domain:quad9.net",
    "domain:yandex.net",
]


# Xray DNS（dns_v2ray_normal.json）的固定部分：hosts 与各条 DNS
# 服务器地址。手动规则由 build_dns_v2ray() 拼进去，文件本身
# 由本脚本生成、禁止手改。
# - hosts 对广告分类同时返回 IPv4 (127.0.0.1) 与 IPv6 (::1)，
#   避免双栈环境下 AAAA 查询绕过本地拦截落到上游 DNS；
# - 手动直连（custom-direct）独立成组，排在 geolocation-!cn 之前
#   且不加 expectIPs（避免港澳/CF 节点直连域名被 expectIPs 过滤回落）；
# - 国内常规分类保留 expectIPs: ["geoip:cn"] 与 skipFallback: True。
DNS_XRAY_HOSTS = {
    "dns.alidns.com": "223.5.5.5",
    "dns.google": "8.8.8.8",
    "dns.pub": "119.29.29.29",
    "geosite:category-ads-all": ["127.0.0.1", "::1"],
    "geosite:category-telemetry": ["127.0.0.1", "::1"],
}
DNS_XRAY_REMOTE = [
    "https://1.1.1.1/dns-query",
    "https://dns.google/dns-query",
]
DNS_XRAY_DOMESTIC_ADDRS = ["223.5.5.5", "119.29.29.29"]
DNS_XRAY_DOMESTIC_GEOSITE = [
    "geosite:cn",
    "geosite:tld-cn",
    "geosite:apple-cn",
    "geosite:google-cn",
]
# 系统更新分类不再与国内常规分类一起绑定 expectIPs: ["geoip:cn"] + skipFallback：
# win-update / apple-update 会命中海外 Akamai / Edgecast CDN，强过滤会解析异常。
# 拆成独立的国内 DNS 条目（不带 expectIPs、不带 skipFallback）。
DNS_XRAY_UPDATE_GEOSITE = [
    "geosite:win-update",
    "geosite:apple-update",
]
# 内网 / 组网域名：geosite:private 与组网后缀，走本地 DNS，且不加 expectIPs。
DNS_LOCAL_DOMAINS = ["geosite:private"] + list(LAN_EXTRA_DOMAINS)

# C4：v2rayN 简易 DNS 预设（v2rayN/simple_dns.json），供手动参考或导入。
SIMPLE_DNS_PRESET = {
    "remarks": "Pro-智能分流简易DNS（国内直连 + 远程DoH）",
    "directDNS": "223.5.5.5,119.29.29.29",
    "remoteDNS": "https://cloudflare-dns.com/dns-query",
    "bootstrapDNS": "223.5.5.5",
    "directExpectedIPs": "geoip:cn",
    "useSystemHosts": True,
    "fakeIP": False,
}

# sing-box DNS（dns_singbox_normal.json 与 tun_singbox_dns.json）的固定部分：
# remote（1.1.1.1 DoH，经 proxy 出站）与 local（223.5.5.5 DoH，IP 直连）。
# local 用 IP 形式的 DoH 端点，无需再解析域名引导，避免自举死循环。
# TUN 模式额外启用 reverse_mapping（见 build_dns_singbox(tun=True)）。
DNS_SINGBOX_SERVERS = [
    {
        "type": "https",
        "tag": "remote",
        "server": "1.1.1.1",
        "server_port": 443,
        "path": "/dns-query",
        "headers": {"Host": "cloudflare-dns.com"},
        "tls": {"enabled": True, "server_name": "cloudflare-dns.com"},
        "detour": "proxy",
    },
    {
        "type": "https",
        "tag": "local",
        "server": "223.5.5.5",
        "server_port": 443,
        "path": "/dns-query",
        "tls": {"enabled": True, "server_name": "dns.alidns.com"},
    },
]
DNS_SINGBOX_DOMESTIC_RULE_SETS = [
    "geosite-cn",
    "geosite-tld-cn",
    "geosite-apple-cn",
    "geosite-google-cn",
    "geosite-win-update",
    "geosite-apple-update",
]


def rule(tag, remarks, **fields):
    item = {"outboundTag": tag, "enabled": True, "remarks": remarks}
    item.update(fields)
    return item


def read_custom(path: Path, allow_empty: bool = False) -> list[str]:
    """读 custom 文件，返回归一化后的条目。

    归一化（fail-closed）：前缀不区分大小写；domain: 的值转小写、
    去行尾点；geosite: 的分类名转小写；值为空、含空白或非法字符、
    前缀不是 domain:/geosite:、归一化后重复，都直接报错停发。
    空行与 # 注释行跳过。"""
    entries: list[str] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            raise ValueError(f"{path.name}:{lineno}: 不支持的格式: {line!r}（只允许 domain: / geosite:）")
        prefix, value = line.split(":", 1)
        prefix = prefix.strip().lower()
        value = value.strip()
        if prefix == "domain":
            value = value.lower().rstrip(".")
            if not value or any(c.isspace() for c in value) \
                    or not re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?",
                                        value):
                raise ValueError(f"{path.name}:{lineno}: 非法域名: {line!r}")
            line = f"domain:{value}"
        elif prefix == "geosite":
            value = value.lower()
            if not value or any(c.isspace() for c in value) \
                    or not re.fullmatch(r"[a-z0-9_!@.-]+", value):
                raise ValueError(f"{path.name}:{lineno}: 非法分类名: {line!r}")
            line = f"geosite:{value}"
        else:
            raise ValueError(f"{path.name}:{lineno}: 不支持的格式: {line!r}（只允许 domain: / geosite:）")
        if line in entries:
            raise ValueError(f"{path.name}:{lineno}: 重复条目: {line!r}")
        entries.append(line)
    if not entries and not allow_empty:
        raise ValueError(f"{path.name}: 为空，至少需要一条手动规则")
    return entries


def load_layered_custom(base_path: Path, personal_path: Path | None,
                        allow_empty: bool = False) -> list[str]:
    """读取基础规则层，并在启用个人层时追加 rules/personal-*.txt（去重）。"""
    entries = read_custom(base_path, allow_empty=allow_empty)
    if personal_path is not None and personal_path.is_file():
        extra = read_custom(personal_path, allow_empty=True)
        for item in extra:
            if item not in entries:
                entries.append(item)
    return entries


def _ad_allow_rule(ad_allow: list[str] | None) -> dict | None:
    """广告防误杀放行规则：仅当 custom-ad-allow.txt 非空时产出。"""
    if not ad_allow:
        return None
    return rule("direct", "广告防误杀放行", domain=list(ad_allow))


def build_whitelist(direct: list[str], proxy: list[str],
                    block: list[str] | None = None,
                    include_ads: bool = True,
                    ad_allow: list[str] | None = None) -> list[dict]:
    rules: list[dict] = []
    if include_ads:
        ad_rule = _ad_allow_rule(ad_allow)
        if ad_rule is not None:
            rules.append(ad_rule)
        rules.append(rule("block", "广告与遥测拦截", domain=list(ADS_AND_TELEMETRY_GEOSITE)))
    if block:
        rules.append(rule("block", "手动拦截", domain=list(block)))
    rules += [
        rule("direct", "bittorrent直连", protocol=["bittorrent"]),
        rule("direct", "局域网域名直连", domain=["geosite:private"]),
        rule("direct", "组网与内网后缀直连", domain=list(LAN_EXTRA_DOMAINS)),
        rule("direct", "手动直连", domain=list(direct)),
        rule("proxy", "手动代理", domain=list(proxy)),
        rule("direct", "中国公共DNS直连", domain=list(CN_DNS_DOMAINS)),
        rule("direct", "系统更新直连", domain=list(OS_UPDATE_DIRECT_GEOSITE)),
        rule("direct", "游戏下载CDN直连", domain=list(GAME_CDN_DIRECT_DOMAINS)),
        rule("direct", "国内域名直连", domain=["geosite:cn"]),
        rule("direct", ".cn域名直连", domain=["geosite:tld-cn"]),
        rule("direct", "Apple/Google中国节点直连",
             domain=["geosite:apple-cn", "geosite:google-cn"]),
        # 仅阻断已知境外域名的 UDP 443（禁 QUIC），既保持“域名规则全部在前、IP 规则在后”
        # 不触发多余 DNS 解析，又绝不误拦国内 / 局域网 / Tailscale 域名或纯 IP 的 HTTP/3。
        rule("block", "阻断境外UDP443禁QUIC",
             port="443", network="udp",
             domain=["geosite:google", "geosite:geolocation-!cn"]),
        rule("proxy", "境外域名代理",
             domain=["geosite:google", "geosite:geolocation-!cn"]),
        rule("direct", "局域网IP直连", ip=["geoip:private"]),
        rule("direct", "组网IP直连", ip=list(LAN_EXTRA_IPS)),
        rule("direct", "中国公共DNS IP直连", ip=list(CN_DNS_IPS)),
        rule("direct", "国内IP直连（IPOnDemand：走到 IP 规则时才解析）", ip=["geoip:cn"]),
        rule("proxy", "其余全部代理", port="0-65535", network="tcp,udp"),
    ]
    return rules


def build_global(block: list[str] | None = None,
                 ad_allow: list[str] | None = None) -> list[dict]:
    rules: list[dict] = []
    ad_rule = _ad_allow_rule(ad_allow)
    if ad_rule is not None:
        rules.append(ad_rule)
    rules.append(rule("block", "广告与遥测拦截", domain=list(ADS_AND_TELEMETRY_GEOSITE)))
    if block:
        rules.append(rule("block", "手动拦截", domain=list(block)))
    rules += [
        # 全局模式也直连 BT：避免 BT 流量经代理偷跑与 DMCA 风险。
        rule("direct", "bittorrent直连", protocol=["bittorrent"]),
        rule("direct", "局域网域名直连", domain=["geosite:private"]),
        rule("direct", "组网与内网后缀直连", domain=list(LAN_EXTRA_DOMAINS)),
        rule("direct", "局域网IP直连", ip=["geoip:private"]),
        rule("direct", "组网IP直连", ip=list(LAN_EXTRA_IPS)),
        rule("proxy", "其余全部代理", port="0-65535", network="tcp,udp"),
    ]
    return rules


def build_blacklist(block: list[str] | None = None,
                    ad_allow: list[str] | None = None) -> list[dict]:
    rules: list[dict] = [
        rule("direct", "bittorrent直连", protocol=["bittorrent"]),
    ]
    ad_rule = _ad_allow_rule(ad_allow)
    if ad_rule is not None:
        rules.append(ad_rule)
    rules.append(rule("block", "广告与遥测拦截", domain=list(ADS_AND_TELEMETRY_GEOSITE)))
    if block:
        rules.append(rule("block", "手动拦截", domain=list(block)))
    rules += [
        rule("proxy", "api.ip.sb代理", domain=["full:api.ip.sb"]),
        rule("proxy", "代理Google", domain=["geosite:google"]),
        rule("proxy", "AI服务代理", domain=["geosite:category-ai-!cn"]),
        rule("proxy", "海外开发服务代理", domain=list(BLACKLIST_DEV_GEOSITE)),
        rule("proxy", "海外开发服务补充代理", domain=list(BLACKLIST_DEV_DOMAINS)),
        rule("proxy", "海外流媒体与通讯代理", domain=list(BLACKLIST_MEDIA_GEOSITE)),
        rule("direct", "局域网IP直连", ip=["geoip:private"]),
        rule("direct", "组网IP直连", ip=list(LAN_EXTRA_IPS)),
        rule("direct", "局域网域名直连", domain=["geosite:private"]),
        rule("direct", "组网与内网后缀直连", domain=list(LAN_EXTRA_DOMAINS)),
        # 内网 / 组网直连之后才阻断 UDP 443，避免误拦内网 QUIC。
        rule("block", "阻断UDP443禁QUIC", port="443", network="udp"),
        rule("proxy", "境外公共DNS IP代理", ip=list(FOREIGN_DNS_IPS)),
        rule("proxy", "境外公共DNS域名代理", domain=list(FOREIGN_DNS_DOMAINS)),
        rule("proxy", "geoip IP代理", ip=[
            "geoip:facebook",
            "geoip:fastly",
            "geoip:google",
            "geoip:netflix",
            "geoip:telegram",
            "geoip:twitter",
        ]),
        rule("proxy", "被墙域名代理", domain=["geosite:gfw", "geosite:greatfire"]),
        rule("direct", "其余全部直连", port="0-65535", network="tcp,udp"),
    ]
    return rules


def build_lite_ai(direct: list[str], proxy: list[str],
                  block: list[str] | None = None,
                  ad_allow: list[str] | None = None) -> list[dict]:
    """第 5 套预设：极简 AI 开发。

    只代理 AI 与海外开发服务，其余全部直连；不引入手动拦截规则
    （极简预设保持与 custom-block.txt 无关的固定结构）。
    """
    rules: list[dict] = []
    ad_rule = _ad_allow_rule(ad_allow)
    if ad_rule is not None:
        rules.append(ad_rule)
    rules.append(rule("block", "广告与遥测拦截", domain=list(ADS_AND_TELEMETRY_GEOSITE)))
    rules += [
        rule("direct", "bittorrent直连", protocol=["bittorrent"]),
        rule("direct", "局域网域名直连", domain=["geosite:private"]),
        rule("direct", "组网与内网后缀直连", domain=list(LAN_EXTRA_DOMAINS)),
        rule("direct", "手动直连", domain=list(direct)),
        rule("proxy", "手动代理", domain=list(proxy)),
        rule("proxy", "AI 与海外开发服务代理",
             domain=list(LITE_AI_PROXY_GEOSITE)),
        rule("direct", "局域网IP直连", ip=["geoip:private"]),
        rule("direct", "组网IP直连", ip=list(LAN_EXTRA_IPS)),
        rule("direct", "其余全部直连", port="0-65535", network="tcp,udp"),
    ]
    return rules


def build_dns_v2ray(direct: list[str], proxy: list[str],
                    block: list[str] | None = None,
                    ad_allow: list[str] | None = None) -> dict:
    """生成 Xray DNS（dns_v2ray_normal.json）。

    唯一源头是四个 custom 文件：手动直连/代理域名同步进 DNS
    分流，改 custom 文件后 DNS 跟着变，不用再手改 DNS 文件。
    block 不用：路由已拦，DNS 里没有拦截规则（广告靠 hosts 里
    的 geosite:category-ads-all → 127.0.0.1）。

    服务器顺序（Xray DNS 按顺序先命中先生效）：
      0 广告防误杀放行（ad_allow 非空时）走国内 DNS，不带 expectIPs
      0.5 内网 / 组网域名（geosite:private + 组网后缀）走国内 DNS，
         不带 expectIPs（解析出私有地址，加 geoip:cn 会过滤回落）
      1 手动代理域名走远程 DNS（两条，1.1.1.1 与 dns.google）
      2 境外域名（geolocation-!cn）走远程 DNS
      3 国内域名走国内 DNS（223.5.5.5 / 119.29.29.29，
        原有四分类 + 手动直连条目原样追加）
      3.5 系统更新分类（win-update / apple-update）独立走国内 DNS，
         不带 expectIPs、不带 skipFallback，避免海外 CDN 解析异常
      4 默认兜底（两条远程 DoH）
    手动代理规则必须排在国内规则前面：ip.cn 在 geosite:cn 里，
    不先 catch 住就会落到国内规则、用 223.5.5.5 本地解析，
    而路由是走代理的，造成 DNS 泄露。代理规则不加 expectIPs：
    ip.cn 解析出的是中国 IP，加了会误判回落。
    """
    servers: list[dict] = []
    # 0. 广告防误杀放行域名走国内 DNS（不加 expectIPs）。
    if ad_allow:
        for addr in DNS_XRAY_DOMESTIC_ADDRS:
            servers.append({"address": addr, "domains": list(ad_allow)})
    # 0.5 内网 / 组网域名走本地 DNS，排在远程/final 之前且不加 expectIPs。
    for addr in DNS_XRAY_DOMESTIC_ADDRS:
        servers.append({"address": addr, "domains": list(DNS_LOCAL_DOMAINS)})
    # 1. 手动代理域名走远程 DNS（不加 expectIPs：ip.cn 解析出中国 IP，加了会误判回落）。
    if proxy:
        for addr in DNS_XRAY_REMOTE:
            servers.append({"address": addr, "domains": list(proxy)})
    # 2. 手动直连与游戏下载 CDN 走国内 DNS，排在 geolocation-!cn 之前且不加 expectIPs：
    #    - 防止被手动翻为直连的境外分类域名（如 longbridgehk.com）先命中 geolocation-!cn；
    #    - 防止港澳/Cloudflare 节点直连域名或游戏下载 CDN 被 expectIPs 过滤回落。
    direct_explicit = list(direct) + [
        d for d in GAME_CDN_DIRECT_DOMAINS if d not in direct
    ]
    if direct_explicit:
        for addr in DNS_XRAY_DOMESTIC_ADDRS:
            servers.append({"address": addr, "domains": direct_explicit})
    # 3. 境外域名走远程 DNS。
    for addr in DNS_XRAY_REMOTE:
        servers.append({
            "address": addr,
            "domains": ["geosite:geolocation-!cn"],
            "expectIPs": ["geoip:!cn"],
        })
    # 3.5 系统更新分类独立成条：不带 expectIPs、不带 skipFallback。
    for addr in DNS_XRAY_DOMESTIC_ADDRS:
        servers.append({
            "address": addr,
            "domains": list(DNS_XRAY_UPDATE_GEOSITE),
        })
    # 4. 国内常规域名分类走国内 DNS（保留 expectIPs 与 skipFallback）。
    for addr in DNS_XRAY_DOMESTIC_ADDRS:
        servers.append({
            "address": addr,
            "domains": list(DNS_XRAY_DOMESTIC_GEOSITE),
            "expectIPs": ["geoip:cn"],
            "skipFallback": True,
        })
    # 5. 默认兜底。
    for addr in DNS_XRAY_REMOTE:
        servers.append({"address": addr})
    return {"hosts": dict(DNS_XRAY_HOSTS), "servers": servers}


def build_dns_singbox(direct: list[str], proxy: list[str],
                      block: list[str] | None = None,
                      ad_allow: list[str] | None = None,
                      tun: bool = False) -> dict:
    """生成 sing-box DNS（dns_singbox_normal.json 与 tun_singbox_dns.json）。

    规则拆条设计：domain_suffix 与 rule_set 不混写在同一条规则中，
    消除对 sing-box 1.14 特定 rule_set 合并语义的隐式依赖，也避免
    某侧为空时生成空数组字段。

    规则顺序：广告防误杀放行（ad_allow 非空时，走 local，插在广告拦截
    之前）→ 广告拦截 → 内网/组网（geosite-private + 组网后缀，走 local）
    → 手动代理（domain_suffix / rule_set，走 remote）→ 手动直连
    （domain_suffix，走 local）→ 国内常规分类与手动直连分类（rule_set，
    走 local）→ final 远程。

    TUN 模式（tun=True）额外开启 reverse_mapping: true 与 cache_capacity: 4096：
    记住 DNS 解析 IP 对应的原始域名，提升 TUN 接管下无 SNI/UDP 流量的分流命中率；
    注意 sing-box 1.14.0 已废弃 independent_cache，勿再使用。
    所有连接共用同一份缓存，独立缓存避免不同出站/规则间互相污染。
    """
    proxy_domains = [e[len("domain:"):] for e in proxy
                     if e.startswith("domain:")]
    proxy_rulesets = ["geosite-" + e[len("geosite:"):] for e in proxy
                      if e.startswith("geosite:")]
    direct_domains = [e[len("domain:"):] for e in direct
                      if e.startswith("domain:")]
    for gcdn in GAME_CDN_DIRECT_DOMAINS:
        dom = gcdn[len("domain:"):]
        if dom not in direct_domains:
            direct_domains.append(dom)
    direct_rulesets = ["geosite-" + e[len("geosite:"):] for e in direct
                       if e.startswith("geosite:")]
    rules: list[dict] = []
    # 0. 广告防误杀放行：走 local，且必须排在广告拦截规则之前。
    if ad_allow:
        allow_domains = [e[len("domain:"):] for e in ad_allow
                         if e.startswith("domain:")]
        allow_rulesets = ["geosite-" + e[len("geosite:"):] for e in ad_allow
                          if e.startswith("geosite:")]
        if allow_domains:
            rules.append({"domain_suffix": allow_domains, "server": "local"})
        if allow_rulesets:
            rules.append({"rule_set": allow_rulesets, "server": "local"})
    # 1. 广告拦截。
    rules.append({
        "rule_set": [
            "geosite-category-ads-all",
            "geosite-category-telemetry",
        ],
        "action": "predefined",
        "rcode": "NOERROR",
    })
    # 2. 内网 / 组网域名：走 local，排在远程/final 之前。
    rules.append({
        "rule_set": ["geosite-private"],
        "server": "local",
    })
    rules.append({
        "domain_suffix": [d[len("domain:"):] for d in LAN_EXTRA_DOMAINS],
        "server": "local",
    })
    if proxy_domains:
        rules.append({
            "domain_suffix": proxy_domains,
            "server": "remote",
        })
    if proxy_rulesets:
        rules.append({
            "rule_set": proxy_rulesets,
            "server": "remote",
        })
    if direct_domains:
        rules.append({
            "domain_suffix": direct_domains,
            "server": "local",
        })
    rules.append({
        "rule_set": DNS_SINGBOX_DOMESTIC_RULE_SETS + direct_rulesets,
        "server": "local",
    })
    config = {
        "servers": [dict(s) for s in DNS_SINGBOX_SERVERS],
        "rules": rules,
        "final": "remote",
    }
    if tun:
        config["reverse_mapping"] = True
        config["cache_capacity"] = 4096
    return config


def build_simple_dns() -> dict:
    """生成 v2rayN 简易 DNS 参考预设（C4：v2rayN/simple_dns.json）。"""
    return dict(SIMPLE_DNS_PRESET)


def _verify_xray_dns(dns_v2ray: dict, direct: list[str], proxy: list[str],
                     ad_allow: list[str]) -> None:
    label = "dns_v2ray_normal.json"
    servers = dns_v2ray.get("servers")
    if not isinstance(servers, list) or not servers:
        raise ValueError(f"{label}: servers 为空")
    hosts = dns_v2ray.get("hosts")
    if not isinstance(hosts, dict) or not hosts:
        raise ValueError(f"{label}: hosts 为空")
    proxy_set = set(proxy)
    direct_set = set(direct)

    # 内网 / 组网本地 DNS 规则：必须存在、无 expectIPs、排在远程/final 之前。
    if "geosite:private" in hosts:
        raise ValueError(f"{label}: geosite:private 不应再放进 hosts")
    local_idx = next(
        (i for i, s in enumerate(servers)
         if isinstance(s, dict) and "geosite:private" in s.get("domains", [])),
        None)
    if local_idx is None:
        raise ValueError(f"{label}: 内网/组网本地 DNS 规则缺失")
    local_rule = servers[local_idx]
    missing_lan = [d for d in LAN_EXTRA_DOMAINS
                   if d not in local_rule.get("domains", [])]
    if missing_lan:
        raise ValueError(f"{label}: 内网/组网本地 DNS 规则缺后缀 {missing_lan}")
    if "expectIPs" in local_rule or "skipFallback" in local_rule:
        raise ValueError(f"{label}: 内网/组网本地 DNS 规则不应带 expectIPs/skipFallback")
    if ad_allow:
        ad_idx = next(
            (i for i, s in enumerate(servers)
             if isinstance(s, dict) and set(ad_allow) <= set(s.get("domains", []))),
            None)
        if ad_idx is None:
            raise ValueError(f"{label}: 广告防误杀放行 DNS 规则缺失")
        if ad_idx != 0:
            raise ValueError(f"{label}: 广告防误杀放行 DNS 规则应排在最前")
        if "expectIPs" in servers[ad_idx] or "skipFallback" in servers[ad_idx]:
            raise ValueError(f"{label}: 广告防误杀放行 DNS 规则不应带 expectIPs/skipFallback")

    proxy_idx = next(
        (i for i, s in enumerate(servers)
         if isinstance(s, dict) and proxy_set and proxy_set <= set(s.get("domains", []))),
        None)
    direct_idx = next(
        (i for i, s in enumerate(servers)
         if isinstance(s, dict) and direct_set and direct_set <= set(s.get("domains", []))),
        None)
    noncn_idx = next(
        (i for i, s in enumerate(servers)
         if isinstance(s, dict) and "geosite:geolocation-!cn" in s.get("domains", [])),
        None)
    domestic_idx = next(
        (i for i, s in enumerate(servers)
         if isinstance(s, dict) and "geosite:cn" in s.get("domains", [])),
        None)
    if proxy and proxy_idx is None:
        raise ValueError(f"{label}: 手动代理规则缺失")
    if direct and direct_idx is None:
        raise ValueError(f"{label}: 手动直连规则缺失")
    if noncn_idx is None:
        raise ValueError(f"{label}: geolocation-!cn 规则缺失")
    if domestic_idx is None:
        raise ValueError(f"{label}: 国内规则缺失")
    if local_idx >= noncn_idx:
        raise ValueError(f"{label}: 内网/组网本地 DNS 规则必须在远程规则之前")
    if proxy_idx is not None and proxy_idx >= domestic_idx:
        raise ValueError(f"{label}: 手动代理规则不在国内规则之前")
    if direct_idx is not None:
        if proxy_idx is not None and proxy_idx >= direct_idx:
            raise ValueError(f"{label}: 手动代理规则不在手动直连规则之前")
        if direct_idx >= noncn_idx:
            raise ValueError(f"{label}: 手动直连规则必须在 geolocation-!cn 之前")
        for s in servers:
            if isinstance(s, dict) and direct_set <= set(s.get("domains", [])):
                if "expectIPs" in s:
                    raise ValueError(f"{label}: 手动直连规则不应带 expectIPs")
    for s in servers[domestic_idx:]:
        if isinstance(s, dict):
            overlap = proxy_set & set(s.get("domains", []))
            if overlap:
                raise ValueError(
                    f"{label}: 国内规则含手动代理域名 {sorted(overlap)}")

    # 系统更新分类：独立条目、无 expectIPs / skipFallback，且不在国内
    # 常规 expectIPs 规则里（避免海外 Akamai / Edgecast CDN 解析异常）。
    update_geosites = set(DNS_XRAY_UPDATE_GEOSITE)
    update_idx = next(
        (i for i, s in enumerate(servers)
         if isinstance(s, dict) and update_geosites <= set(s.get("domains", []))),
        None)
    if update_idx is None:
        raise ValueError(f"{label}: 系统更新分类 DNS 规则缺失")
    for i, s in enumerate(servers):
        if not isinstance(s, dict):
            continue
        if update_geosites & set(s.get("domains", [])):
            if "expectIPs" in s or s.get("skipFallback"):
                raise ValueError(
                    f"{label}: 系统更新分类不应带 expectIPs/skipFallback（servers[{i}]）")
    if update_geosites & set(servers[domestic_idx].get("domains", [])):
        raise ValueError(f"{label}: 系统更新分类不应混在带 expectIPs 的国内常规规则里")


def _verify_singbox_dns(label: str, cfg: dict, direct: list[str],
                        proxy: list[str], ad_allow: list[str],
                        tun: bool) -> None:
    if not isinstance(cfg, dict):
        raise ValueError(f"{label}: DNS 配置不是对象")
    rules = cfg.get("rules")
    if not isinstance(rules, list) or not rules:
        raise ValueError(f"{label}: rules 为空")
    for i, r in enumerate(rules):
        if not isinstance(r, dict):
            raise ValueError(f"{label}: rules[{i}] 不是对象")
        if "domain_suffix" in r and "rule_set" in r:
            raise ValueError(
                f"{label}: rules[{i}] 不得混写 domain_suffix 与 rule_set")
        for key in ("domain_suffix", "rule_set"):
            if key in r and not r[key]:
                raise ValueError(f"{label}: rules[{i}].{key} 不得为空数组")

    servers = cfg.get("servers")
    if not isinstance(servers, list) or not servers:
        raise ValueError(f"{label}: servers 为空")
    local_srv = next((s for s in servers if isinstance(s, dict)
                      and s.get("tag") == "local"), None)
    if local_srv is None:
        raise ValueError(f"{label}: local DNS 服务器缺失")
    # local 必须是 IP 形式的国内 DoH：IP 直连无自举死循环。
    if (local_srv.get("type") != "https"
            or local_srv.get("server") != "223.5.5.5"
            or local_srv.get("server_port") != 443
            or local_srv.get("path") != "/dns-query"
            or not isinstance(local_srv.get("tls"), dict)
            or local_srv["tls"].get("enabled") is not True
            or local_srv["tls"].get("server_name") != "dns.alidns.com"):
        raise ValueError(f"{label}: local 必须是 223.5.5.5 的国内 DoH（dns.alidns.com）")
    if "detour" in local_srv:
        raise ValueError(f"{label}: local 不应设置 detour（IP 直连避免自举）")
    # 禁止旧版 fakeip server 写法：新式 fakeip 需要显式 type + 地址池。
    for s in servers:
        if isinstance(s, dict) and s.get("type") == "fakeip":
            raise ValueError(f"{label}: 不得使用废弃 fakeip server 写法")
    if tun:
        if cfg.get("reverse_mapping") is not True:
            raise ValueError(f"{label}: TUN DNS 必须开启 reverse_mapping: true")
        if cfg.get("independent_cache"):
            raise ValueError(f"{label}: sing-box 1.14 已废弃 independent_cache，请改用 reverse_mapping")
    elif cfg.get("reverse_mapping"):
        raise ValueError(f"{label}: 普通 DNS 与 TUN DNS 需保持差异化字段")

    proxy_domains_sb = [e[len("domain:"):] for e in proxy if e.startswith("domain:")]
    proxy_rs_sb = ["geosite-" + e[len("geosite:"):] for e in proxy if e.startswith("geosite:")]
    direct_domains_sb = [e[len("domain:"):] for e in direct if e.startswith("domain:")]
    direct_rs_sb = ["geosite-" + e[len("geosite:"):] for e in direct if e.startswith("geosite:")]

    local_indices = [i for i, r in enumerate(rules) if r.get("server") == "local"]
    if not local_indices:
        raise ValueError(f"{label}: 国内本地规则缺失")
    remote_indices = [i for i, r in enumerate(rules) if r.get("server") == "remote"]
    if proxy and not remote_indices:
        raise ValueError(f"{label}: 手动代理规则缺失")

    domestic_idx = next(
        (i for i in local_indices
         if "geosite-cn" in rules[i].get("rule_set", [])), None)
    if domestic_idx is None:
        raise ValueError(f"{label}: 国内本地规则缺 geosite-cn")
    for idx in remote_indices:
        if idx >= domestic_idx:
            raise ValueError(f"{label}: 手动代理规则不在国内本地规则之前")

    # 广告防误杀放行：走 local 且排在广告拦截（predefined）之前。
    ads_idx = next(
        (i for i, r in enumerate(rules)
         if r.get("action") == "predefined"
         and "geosite-category-ads-all" in r.get("rule_set", [])), None)
    if ads_idx is None:
        raise ValueError(f"{label}: 广告拦截规则缺失")
    if ad_allow:
        allow_domains = [e[len("domain:"):] for e in ad_allow if e.startswith("domain:")]
        allow_rs = ["geosite-" + e[len("geosite:"):] for e in ad_allow if e.startswith("geosite:")]
        for d in allow_domains:
            if not any(rules[i].get("server") == "local"
                       and d in rules[i].get("domain_suffix", [])
                       for i in range(ads_idx)):
                raise ValueError(f"{label}: 广告防误杀放行 {d!r} 缺失或不在广告拦截之前")
        for rs in allow_rs:
            if not any(rules[i].get("server") == "local"
                       and rs in rules[i].get("rule_set", [])
                       for i in range(ads_idx)):
                raise ValueError(f"{label}: 广告防误杀放行 {rs!r} 缺失或不在广告拦截之前")
    else:
        if any("广告" in json.dumps(r, ensure_ascii=False) for r in rules[:ads_idx]):
            raise ValueError(f"{label}: ad_allow 为空时不应有广告防误杀放行规则")

    # 内网 / 组网本地规则：必须在远程规则与 final 之前。
    private_idx = next(
        (i for i, r in enumerate(rules)
         if r.get("server") == "local" and "geosite-private" in r.get("rule_set", [])),
        None)
    if private_idx is None:
        raise ValueError(f"{label}: 内网 geosite-private 本地规则缺失")
    lan_suffixes = [d[len("domain:"):] for d in LAN_EXTRA_DOMAINS]
    lan_idx = next(
        (i for i, r in enumerate(rules)
         if r.get("server") == "local"
         and set(lan_suffixes) <= set(r.get("domain_suffix", []))),
        None)
    if lan_idx is None:
        raise ValueError(f"{label}: 组网后缀本地规则缺失")
    first_remote = remote_indices[0] if remote_indices else len(rules)
    if private_idx >= first_remote or lan_idx >= first_remote:
        raise ValueError(f"{label}: 内网/组网本地规则必须在远程规则之前")
    if private_idx >= domestic_idx or lan_idx >= domestic_idx:
        raise ValueError(f"{label}: 内网/组网本地规则必须在国内规则之前")

    covered_proxy_d = {d for i in remote_indices for d in rules[i].get("domain_suffix", [])}
    covered_proxy_rs = {rs for i in remote_indices for rs in rules[i].get("rule_set", [])}
    if not set(proxy_domains_sb) <= covered_proxy_d:
        raise ValueError(f"{label}: 手动代理 domain_suffix 缺失")
    if not set(proxy_rs_sb) <= covered_proxy_rs:
        raise ValueError(f"{label}: 手动代理 rule_set 缺失")

    covered_local_d = {d for i in local_indices for d in rules[i].get("domain_suffix", [])}
    covered_local_rs = {rs for i in local_indices for rs in rules[i].get("rule_set", [])}
    missing_sb_d = [d for d in direct_domains_sb if d not in covered_local_d]
    if missing_sb_d:
        raise ValueError(f"{label}: 国内本地规则缺手动直连域名 {missing_sb_d}")
    missing_sb_rs = [rs for rs in direct_rs_sb if rs not in covered_local_rs]
    if missing_sb_rs:
        raise ValueError(f"{label}: 国内本地规则缺手动直连分类 {missing_sb_rs}")


def verify_dns(dns_v2ray: dict, dns_singbox: dict,
               direct: list[str], proxy: list[str],
               ad_allow: list[str] | None = None,
               tun_singbox: dict | None = None) -> None:
    """DNS 生成自检：任一不符即构建失败。

    - 生成的 DNS JSON 能解析（先序列化再解析一遍）；
    - Xray：内网/组网本地 DNS 无 expectIPs 且排在远程之前；手动代理排在国内规则
      之前且无重叠；手动直连排在 geolocation-!cn 之前且不带 expectIPs；
      系统更新分类独立且不带 expectIPs/skipFallback；
    - sing-box：local 为 IP 形式国内 DoH；内网/组网 local 规则排在远程/final
      之前；广告防误杀放行排在广告拦截之前；手动代理排在所有国内本地规则之前；
      每条规则不混写 domain_suffix 与 rule_set、不含空数组；
      手动直连全部条目（domain + geosite）均在 local 规则中覆盖；
      TUN 变体必须带 reverse_mapping: true，且与普通变体字段有差异。
    """
    ad_allow = ad_allow or []
    try:
        dns_v2ray = json.loads(json.dumps(dns_v2ray, ensure_ascii=False))
        dns_singbox = json.loads(json.dumps(dns_singbox, ensure_ascii=False))
        if tun_singbox is not None:
            tun_singbox = json.loads(json.dumps(tun_singbox, ensure_ascii=False))
    except Exception as exc:  # noqa: BLE001 - 解析失败就是自检失败
        raise ValueError(f"DNS JSON 无法解析: {exc}") from exc

    _verify_xray_dns(dns_v2ray, direct, proxy, ad_allow)
    _verify_singbox_dns("dns_singbox_normal.json", dns_singbox,
                        direct, proxy, ad_allow, tun=False)
    if tun_singbox is not None:
        _verify_singbox_dns("tun_singbox_dns.json", tun_singbox,
                            direct, proxy, ad_allow, tun=True)


def verify(name: str, rules: list[dict], direct: list[str], proxy: list[str],
           block: list[str] | None = None,
           ad_allow: list[str] | None = None) -> None:
    block = block or []
    ad_allow = ad_allow or []
    text = json.dumps(rules, ensure_ascii=False)
    for bad in FORBIDDEN_SUBSTRINGS:
        if bad in text:
            raise ValueError(f"{name}: 含禁用内容 {bad!r}")
    # adobe 精确匹配只查 direct/proxy 规则：维护策略是“adobe 拦截、
    # 不是直连”，禁的是 adobe 进直连/代理；block 规则里的 adobe 条目
    # 本身就是拦截，放行（否则手动拦截永远加不进 adobe）。
    for rule in rules:
        if rule.get("outboundTag") not in ("direct", "proxy"):
            continue
        for key in ("domain", "ip"):
            for entry in rule.get(key, []):
                if entry in FORBIDDEN_EXACT:
                    raise ValueError(f"{name}: 含禁用条目 {entry!r}")
    for i, item in enumerate(rules):
        tag = item.get("outboundTag")
        if tag not in ALLOWED_TAGS:
            raise ValueError(f"{name}[{i}]: outboundTag 非法: {tag!r}")
        for key in ("domain", "ip"):
            vals = item.get(key, [])
            if len(vals) != len(set(vals)):
                raise ValueError(f"{name}[{i}]: {key} 有重复条目")
        for entry in item.get("domain", []):
            if not entry.startswith(("domain:", "full:", "geosite:", "regexp:")):
                raise ValueError(
                    f"{name}[{i}]: domain 条目缺少显式前缀（禁止裸子串匹配）: {entry!r}")
    # 广告防误杀放行规则与 custom-ad-allow.txt 一致：非空且启用广告拦截时
    # 有且仅有一条 direct 规则，紧跟「广告与遥测拦截」之前。
    ad_rules = [r for r in rules if r["remarks"] == "广告防误杀放行"]
    ads_enabled = any(r["remarks"] == "广告与遥测拦截" for r in rules)
    if ad_allow and ads_enabled:
        if len(ad_rules) != 1 or ad_rules[0].get("domain") != ad_allow:
            raise ValueError(f"{name}: 广告防误杀放行与 custom-ad-allow.txt 不一致")
        if ad_rules[0].get("outboundTag") != "direct":
            raise ValueError(f"{name}: 广告防误杀放行的 outboundTag 不是 direct")
        remarks = [r["remarks"] for r in rules]
        if remarks.index("广告防误杀放行") + 1 != remarks.index("广告与遥测拦截"):
            raise ValueError(f"{name}: 广告防误杀放行必须在广告与遥测拦截之前")
    elif ad_rules:
        raise ValueError(f"{name}: 广告防误杀放行不应出现（未启用广告拦截或白名单为空）")
    # 手动拦截规则与 custom-block.txt 一致：非空时有且仅有一条、
    # 内容一致；空文件时路由里都不出现这条规则。极简 AI 预设不含手动拦截。
    block_rules = [r for r in rules if r["remarks"] == "手动拦截"]
    supports_block = name != "lite_ai.json"
    if not supports_block:
        if block_rules:
            raise ValueError(f"{name}: 极简AI开发预设不应出现手动拦截规则")
    elif block:
        if len(block_rules) != 1 or block_rules[0].get("domain") != block:
            raise ValueError(f"{name}: 手动拦截与 custom-block.txt 不一致")
        if block_rules[0].get("outboundTag") != "block":
            raise ValueError(f"{name}: 手动拦截的 outboundTag 不是 block")
        # 手动拦截必须紧跟广告与遥测拦截（无广告预设则排首位）。
        remarks = [r["remarks"] for r in rules]
        expected_block_idx = (
            remarks.index("广告与遥测拦截") + 1
            if "广告与遥测拦截" in remarks else 0
        )
        if remarks.index("手动拦截") != expected_block_idx:
            raise ValueError(f"{name}: 手动拦截位置不对")
    elif block_rules:
        raise ValueError(f"{name}: custom-block.txt 为空却有手动拦截规则")
    order = [r["remarks"] for r in rules]
    if block:
        order = [o for o in order if o != "手动拦截"]
    ad_prefix = ["广告防误杀放行"] if ad_allow else []
    if name in ("whitelist.json", "whitelist_noad.json"):
        manual_direct = next(
            r for r in rules if r["remarks"] == "手动直连")
        manual_proxy = next(
            r for r in rules if r["remarks"] == "手动代理")
        if manual_direct["domain"] != direct:
            raise ValueError(f"{name}: 手动直连与 custom-direct.txt 不一致")
        if manual_proxy["domain"] != proxy:
            raise ValueError(f"{name}: 手动代理与 custom-proxy.txt 不一致")
        expected = [
            "bittorrent直连", "局域网域名直连", "组网与内网后缀直连",
            "手动直连", "手动代理", "中国公共DNS直连",
            "系统更新直连", "游戏下载CDN直连",
            "国内域名直连", ".cn域名直连", "Apple/Google中国节点直连",
            "阻断境外UDP443禁QUIC", "境外域名代理",
            "局域网IP直连", "组网IP直连",
            "中国公共DNS IP直连",
            "国内IP直连（IPOnDemand：走到 IP 规则时才解析）",
            "其余全部代理",
        ]
        if name == "whitelist.json":
            expected = ad_prefix + ["广告与遥测拦截"] + expected
        if order != expected:
            raise ValueError(f"{name}: 规则顺序不对: {order}")
    elif name == "global.json":
        expected = ad_prefix + [
            "广告与遥测拦截", "bittorrent直连",
            "局域网域名直连", "组网与内网后缀直连",
            "局域网IP直连", "组网IP直连", "其余全部代理",
        ]
        if order != expected:
            raise ValueError(f"global.json: 规则顺序不对: {order}")
    elif name == "blacklist.json":
        expected = ["bittorrent直连"] + ad_prefix + [
            "广告与遥测拦截", "api.ip.sb代理", "代理Google",
            "AI服务代理", "海外开发服务代理", "海外开发服务补充代理",
            "海外流媒体与通讯代理",
            "局域网IP直连", "组网IP直连", "局域网域名直连", "组网与内网后缀直连",
            "阻断UDP443禁QUIC",
            "境外公共DNS IP代理", "境外公共DNS域名代理", "geoip IP代理",
            "被墙域名代理", "其余全部直连",
        ]
        if order != expected:
            raise ValueError(f"blacklist.json: 规则顺序不对: {order}")
        # 境外公共 DNS IP / 域名逐项与官方 sample 原文一致。
        dns_ip = next(r for r in rules if r["remarks"] == "境外公共DNS IP代理")
        if dns_ip.get("ip") != FOREIGN_DNS_IPS:
            raise ValueError("blacklist.json: 境外公共DNS IP 与官方 sample 不一致")
        dns_domain = next(
            r for r in rules if r["remarks"] == "境外公共DNS域名代理")
        if dns_domain.get("domain") != FOREIGN_DNS_DOMAINS:
            raise ValueError("blacklist.json: 境外公共DNS域名与官方 sample 不一致")
    elif name == "lite_ai.json":
        manual_direct = next(r for r in rules if r["remarks"] == "手动直连")
        manual_proxy = next(r for r in rules if r["remarks"] == "手动代理")
        if manual_direct["domain"] != direct:
            raise ValueError("lite_ai.json: 手动直连与 custom-direct.txt 不一致")
        if manual_proxy["domain"] != proxy:
            raise ValueError("lite_ai.json: 手动代理与 custom-proxy.txt 不一致")
        expected = ad_prefix + [
            "广告与遥测拦截", "bittorrent直连",
            "局域网域名直连", "组网与内网后缀直连",
            "手动直连", "手动代理",
            "AI 与海外开发服务代理",
            "局域网IP直连", "组网IP直连", "其余全部直连",
        ]
        if order != expected:
            raise ValueError(f"lite_ai.json: 规则顺序不对: {order}")
        ai_rule = next(r for r in rules if r["remarks"] == "AI 与海外开发服务代理")
        if ai_rule.get("domain") != LITE_AI_PROXY_GEOSITE:
            raise ValueError("lite_ai.json: AI 与海外开发服务代理域名列表不对")
        if ai_rule.get("outboundTag") != "proxy":
            raise ValueError("lite_ai.json: AI 与海外开发服务代理的 outboundTag 不是 proxy")
        final_rule = next(r for r in rules if r["remarks"] == "其余全部直连")
        if (final_rule.get("outboundTag") != "direct"
                or final_rule.get("port") != "0-65535"
                or final_rule.get("network") != "tcp,udp"):
            raise ValueError("lite_ai.json: 其余全部直连规则字段不对")


def content_hash(data) -> str:
    """任意 JSON 内容的哈希：规范 JSON（排序键、紧凑分隔）。"""
    blob = json.dumps(data, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def resolve_template_version(items: list, outputs: dict) -> str:
    """按内容自动决定模板版本号（见模块 docstring）。

    比对两处已提交内容：template.json 的 routingItems，和三套路由
    JSON 文件本身。注意只比 routingItems 是不够的——改手动规则
    只改 whitelist.json 等文件，routingItems 里只有备注与地址，
    内容根本不变；必须把路由文件内容也算进来，版本号才会跟着升。
    两处都相同 → 沿用已提交版本号（幂等，同一内容跑两次不重复
    升版）；任一处不同 → 数字加一（Pro-v4→Pro-v5）。读不到文件、
    格式不对 → 用 TEMPLATE_VERSION 常量兜底；某套路由文件在磁盘
    上缺失或损坏 → 按“变了”处理（宁可多升一版，不可漏升）。
    旧格式衔接：已提交版本是 CNvN（如改名前的 CNv5）时，只转成
    Pro-vN、不加一；改名是格式变化、不是路由规则变化。
    """
    committed_path = V2RAYN / "template.json"
    try:
        committed = json.loads(committed_path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - 文件缺失或损坏都走兜底
        return TEMPLATE_VERSION
    old_version = committed.get("version")
    old_items = committed.get("routingItems")
    if not isinstance(old_version, str) or not isinstance(old_items, list):
        return TEMPLATE_VERSION
    changed = content_hash(items) != content_hash(old_items)
    for name, rules in outputs.items():
        try:
            on_disk = json.loads((V2RAYN / name).read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 - 缺失或损坏都按变了处理
            changed = True
            break
        if content_hash(rules) != content_hash(on_disk):
            changed = True
            break
    if not changed:
        return old_version
    match = VERSION_RE.match(old_version)
    if match:
        return f"Pro-v{int(match.group(1)) + 1}"
    old_match = OLD_VERSION_RE.match(old_version)
    if old_match:
        # 旧格式 CNvN 只转格式、不加一（改名是格式变化）。
        return f"Pro-v{int(old_match.group(1))}"
    return TEMPLATE_VERSION


def build_template_items() -> list:
    """生成 template.json 的 routingItems（不含版本号）。"""
    items = []
    for spec in TEMPLATE_ITEMS:
        items.append({
            "domainStrategy": spec["domainStrategy"],
            "finalOutboundTag": spec["finalOutboundTag"],
            "remarks": spec["remarks"],
            "url": ("https://raw.githubusercontent.com/"
                    f"{REPO}/main/v2rayN/{spec['file']}"),
        })
    return items


def build_template(version: str) -> dict:
    """生成 v2rayN/template.json：三套路由的入口 + 按内容定的版本号。

    domainStrategy 驼峰键名能被 v2rayN 正确解析
    （JsonUtils.PropertyNameCaseInsensitive = true）。
    全局代理与仅代理被墙用 AsIs：这两种模式不需要解析域名，
    只有智能分流用 IPOnDemand 探针。finalOutboundTag 写明兜底：
    v2rayN 导入时会把最后一条无条件兜底规则归一化成它，
    写死在这里与导入后的结果一致。

    domainStrategy4Singbox 故意不写（见模块 docstring）：sing-box
    的合法 domain strategy 只有 prefer_ipv4 / prefer_ipv6 /
    ipv4_only / ipv6_only，Xray 风格的 "AsIs" / "IPOnDemand"
    会让 v2rayN 生成的 resolve 规则带非法 strategy，导致
    sing-box 启动即 FATAL。不写该键时 v2rayN 生成裸 resolve 规则，
    全局 IPOnDemand 的预解析照常工作（Linux 7.25.6 实测证实）。
    """
    return {"routingItems": build_template_items(), "version": version}


def verify_template(template: dict, version: str) -> None:
    if template.get("version") != version:
        raise ValueError(
            f"template.json: 版本不是 {version}: {template.get('version')!r}")
    items = template.get("routingItems")
    if not isinstance(items, list) or len(items) != len(TEMPLATE_ITEMS):
        raise ValueError("template.json: routingItems 数量不对")
    for spec, item in zip(TEMPLATE_ITEMS, items):
        for key in ("domainStrategy", "finalOutboundTag", "remarks"):
            if item.get(key) != spec[key]:
                raise ValueError(
                    f"template.json: {spec['remarks']} 的 {key} 不对: {item.get(key)!r}")
        # 防回归：domainStrategy4Singbox 任一路由项非空即失败。
        # sing-box 的合法 domain strategy 只有 prefer_ipv4 /
        # prefer_ipv6 / ipv4_only / ipv6_only，Xray 风格的 "AsIs" /
        # "IPOnDemand" 会让 v2rayN 生成的 resolve 规则带非法 strategy，
        # sing-box 启动即 FATAL（2026-12-09 Linux 7.25.6 实测）。
        # 缺键或空值放行：缺键时 v2rayN 生成裸 resolve 规则，预解析
        # 照常工作，与 V4 内置项（该字段为 NULL）等同。
        d4s = item.get("domainStrategy4Singbox")
        if d4s:
            raise ValueError(
                f"template.json: {spec['remarks']} 的 domainStrategy4Singbox "
                f"非空 {d4s!r}：sing-box 不认 Xray 风格的值，见模块 docstring")
        want_url = ("https://raw.githubusercontent.com/"
                    f"{REPO}/main/v2rayN/{spec['file']}")
        if item.get("url") != want_url:
            raise ValueError(
                f"template.json: {spec['remarks']} 的 url 不对: {item.get('url')!r}")
        if item.get("domainStrategy") not in ("IPOnDemand", "IPIfNonMatch", "AsIs"):
            raise ValueError(
                f"template.json: {spec['remarks']} 的 domainStrategy 非法")
        if item.get("finalOutboundTag") not in ("proxy", "direct", "block"):
            raise ValueError(
                f"template.json: {spec['remarks']} 的 finalOutboundTag 非法")


def dump(data) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def check_custom_conflicts(direct: list[str], proxy: list[str],
                           block: list[str],
                           ad_allow: list[str] | None = None) -> None:
    """直接 / 代理 / 拦截 / 广告放行之间的互斥检查（fail-closed）。"""
    for a, b, label in ((direct, proxy, "手动直连与手动代理"),
                        (direct, block, "手动直连与手动拦截"),
                        (proxy, block, "手动代理与手动拦截")):
        overlap = set(a) & set(b)
        if overlap:
            raise ValueError(f"{label}冲突: {sorted(overlap)}")
    # 广告防误杀放行与手动拦截互斥（同一域名既放行又拦截，fail-closed）。
    overlap = set(ad_allow or []) & set(block)
    if overlap:
        raise ValueError(f"广告防误杀放行与手动拦截冲突: {sorted(overlap)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="从 custom-*.txt 生成 v2rayN 路由与 DNS JSON")
    parser.add_argument(
        "--include-personal",
        action="store_true",
        help="叠加 rules/personal-*.txt 个人规则层（默认只生成纯净公共模板）",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="干跑校验模式：不写磁盘，检查已提交的 v2rayN/*.json 是否与生成结果一致",
    )
    args = parser.parse_args(argv)

    p_direct = RULES_DIR / "personal-direct.txt" if args.include_personal else None
    p_proxy = RULES_DIR / "personal-proxy.txt" if args.include_personal else None
    p_block = RULES_DIR / "personal-block.txt" if args.include_personal else None
    p_ad_allow = (RULES_DIR / "personal-ad-allow.txt"
                  if args.include_personal else None)

    direct = load_layered_custom(ROOT / "custom-direct.txt", p_direct)
    proxy = load_layered_custom(ROOT / "custom-proxy.txt", p_proxy)
    block = load_layered_custom(ROOT / "custom-block.txt", p_block, allow_empty=True)
    ad_allow = load_layered_custom(ROOT / "custom-ad-allow.txt", p_ad_allow,
                                   allow_empty=True)
    # 直接 / 代理 / 拦截 / 广告放行之间有重叠条目是矛盾，构建失败（fail-closed）。
    check_custom_conflicts(direct, proxy, block, ad_allow)

    outputs = {
        "whitelist.json": build_whitelist(direct, proxy, block,
                                          include_ads=True, ad_allow=ad_allow),
        "whitelist_noad.json": build_whitelist(direct, proxy, block,
                                               include_ads=False),
        "global.json": build_global(block, ad_allow=ad_allow),
        "blacklist.json": build_blacklist(block, ad_allow=ad_allow),
        "lite_ai.json": build_lite_ai(direct, proxy, block, ad_allow=ad_allow),
    }
    for name, rules in outputs.items():
        verify(name, rules, direct, proxy, block, ad_allow=ad_allow)
    dns_v2ray = build_dns_v2ray(direct, proxy, block, ad_allow=ad_allow)
    dns_singbox = build_dns_singbox(direct, proxy, block,
                                    ad_allow=ad_allow, tun=False)
    tun_singbox = build_dns_singbox(direct, proxy, block,
                                    ad_allow=ad_allow, tun=True)
    simple_dns = build_simple_dns()
    verify_dns(dns_v2ray, dns_singbox, direct, proxy,
               ad_allow=ad_allow, tun_singbox=tun_singbox)
    # 先定版本号、再写文件：定版本要拿生成内容和磁盘上已提交的
    # 路由文件比对，写完再比就没了（磁盘已被新内容覆盖）。
    items = build_template_items()
    version = resolve_template_version(items, outputs)
    template = build_template(version)
    verify_template(template, version)

    generated: dict[str, str] = {
        name: dump(rules) for name, rules in outputs.items()
    }
    generated["template.json"] = dump(template)
    generated["dns_v2ray_normal.json"] = dump(dns_v2ray)
    generated["dns_singbox_normal.json"] = dump(dns_singbox)
    generated["tun_singbox_dns.json"] = dump(tun_singbox)
    generated["simple_dns.json"] = dump(simple_dns)

    if args.check:
        mismatches: list[str] = []
        for fname, want in generated.items():
            target = V2RAYN / fname
            if not target.is_file():
                mismatches.append(f"{fname}（文件缺失）")
                continue
            actual = target.read_text(encoding="utf-8")
            if actual != want:
                mismatches.append(fname)
        if mismatches:
            raise ValueError(
                "已提交文件与生成结果不一致，请运行 `python3 scripts/build_routing.py`: "
                + ", ".join(mismatches))
        print(f"build_routing.py --check: 全部 {len(generated)} 个文件与源码一致"
              f"（版本 {version}）")
        return 0

    for name, rules in outputs.items():
        (V2RAYN / name).write_text(generated[name], encoding="utf-8")
        print(f"{name}: {len(rules)} 条规则，手动直连 {len(direct)} 条，"
              f"手动代理 {len(proxy)} 条，手动拦截 {len(block)} 条，"
              f"广告防误杀放行 {len(ad_allow)} 条")
    (V2RAYN / "template.json").write_text(generated["template.json"], encoding="utf-8")
    print(f"template.json: 版本 {version}，{len(template['routingItems'])} 个路由项")
    for dns_name in ("dns_v2ray_normal.json", "dns_singbox_normal.json",
                     "tun_singbox_dns.json", "simple_dns.json"):
        (V2RAYN / dns_name).write_text(generated[dns_name], encoding="utf-8")
    profile_label = "个人叠加层" if args.include_personal else "公共通用版"
    print("dns_v2ray_normal.json / dns_singbox_normal.json / "
          f"tun_singbox_dns.json / simple_dns.json: 已生成（{profile_label}）")
    print("build_routing.py: 生成并校验通过")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ValueError as exc:
        print(f"build_routing.py: 失败: {exc}", file=sys.stderr)
        sys.exit(1)
