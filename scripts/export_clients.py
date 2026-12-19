#!/usr/bin/env python3
"""把仓库源头规则确定性导出为多客户端分流配置。

输入：
  custom-direct.txt / custom-proxy.txt / custom-block.txt
  可选 custom-ad-allow.txt、rules/personal-*.txt（--include-personal）
  v2rayN/whitelist.json（补全广告、局域网、游戏 CDN、IP 规则与最终出口）

输出：
  clash-mihomo-rules.yaml
  shadowrocket.conf
  singbox-config-skeleton.json
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import urllib.parse
from collections import OrderedDict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_routing import load_layered_custom, read_custom  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUTPUT_FILES = (
    "clash-mihomo-rules.yaml",
    "shadowrocket.conf",
    "singbox-config-skeleton.json",
)
ADS_CATEGORIES = {"category-ads-all", "category-telemetry"}
LAN_SUFFIXES = {
    "ts.net", "local", "lan", "home.arpa", "localdomain", "internal",
    "intranet",
}
PRIVATE_CIDRS = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
)
LOYALSOLDIER_BASE = (
    "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/")
CLASH_PROVIDERS = (
    ("ads", "reject.txt"),
    ("direct", "direct.txt"),
    ("private", "private.txt"),
    ("google", "google.txt"),
    ("proxy", "proxy.txt"),
)
GEOSITE_PROVIDER = {
    "category-ads-all": "ads",
    "category-telemetry": "ads",
    "private": "private",
    "cn": "direct",
    "tld-cn": "direct",
    "apple-cn": "direct",
    "google-cn": "direct",
    "win-update": "direct",
    "apple-update": "direct",
    "google": "google",
    "geolocation-!cn": "proxy",
}
SAGERNET_GEOSITE_BASE = (
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/")
SAGERNET_GEOIP_BASE = (
    "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/")


def _read_optional(path: Path) -> list[str]:
    if not path.is_file():
        return []
    return read_custom(path, allow_empty=True)


def load_layers(repo: Path, include_personal: bool = False) -> dict[str, list[str]]:
    """读取 custom 源文件层；include_personal 时按 build_routing 同逻辑叠加。"""
    personal_dir = repo / "rules"

    def layered(base_name: str, personal_name: str) -> list[str]:
        base = repo / base_name
        personal = personal_dir / personal_name
        if include_personal and base.is_file():
            return load_layered_custom(base, personal, allow_empty=True)
        if base.is_file():
            return read_custom(base, allow_empty=True)
        if include_personal:
            return _read_optional(personal)
        return []

    return {
        "direct": layered("custom-direct.txt", "personal-direct.txt"),
        "proxy": layered("custom-proxy.txt", "personal-proxy.txt"),
        "block": layered("custom-block.txt", "personal-block.txt"),
        "ad_allow": layered("custom-ad-allow.txt", "personal-ad-allow.txt"),
    }


def load_whitelist(repo: Path) -> list[dict]:
    path = repo / "v2rayN" / "whitelist.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("v2rayN/whitelist.json 必须是规则列表")
    return [rule for rule in data if isinstance(rule, dict)]


def _entry_info(entry: str) -> tuple[str, str] | None:
    value = str(entry).strip()
    lower = value.lower()
    if lower.startswith("full:"):
        return "domain_exact", value[5:].lower().rstrip(".")
    if lower.startswith("domain:"):
        return "domain_suffix", value[7:].lower().rstrip(".")
    if lower.startswith("regexp:"):
        return "domain_regex", value[7:]
    if lower.startswith("geosite:"):
        cat = value[8:].split("@")[0].lower()
        return ("geosite", cat) if cat else None
    if not lower:
        return None
    return "domain_keyword", lower


def _add_entries(canonical: list[dict], seen: set, entries: list[str],
                 policy: str, source: str) -> None:
    buckets: "OrderedDict[str, list[str]]" = OrderedDict()
    for entry in entries:
        info = _entry_info(entry)
        if info is None:
            continue
        kind, value = info
        key = (kind, value.lower())
        if key in seen:
            continue
        seen.add(key)
        buckets.setdefault(kind, []).append(value)
    for kind, values in buckets.items():
        canonical.append({
            "type": kind,
            "values": values,
            "policy": policy,
            "source": source,
        })


def _add_ip_entries(canonical: list[dict], seen: set, entries: list[str],
                    policy: str, source: str) -> None:
    grouped: "OrderedDict[str, list[str]]" = OrderedDict()
    for entry in entries:
        value = str(entry).strip()
        lower = value.lower()
        if lower.startswith("geoip:"):
            cat = lower[6:].split("@")[0]
            if cat.startswith("!"):
                continue
            if cat == "private":
                key = ("ip_private", "private")
                if key not in seen:
                    seen.add(key)
                    grouped.setdefault("ip_private", []).append("private")
                continue
            key = ("geoip", cat)
            if key not in seen:
                seen.add(key)
                grouped.setdefault("geoip", []).append(cat)
            continue
        try:
            network = str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
        key = ("ip_cidr", network)
        if key in seen:
            continue
        seen.add(key)
        grouped.setdefault("ip_cidr", []).append(network)
    for kind, values in grouped.items():
        canonical.append({
            "type": kind,
            "values": values,
            "policy": policy,
            "source": source,
        })


def _add_protocol(canonical: list[dict], seen: set, values, policy: str,
                  source: str) -> None:
    if isinstance(values, str):
        values = [values]
    accepted = []
    for value in values or []:
        name = str(value).strip().lower()
        key = ("protocol", name)
        if not name or key in seen:
            continue
        seen.add(key)
        accepted.append(name)
    if accepted:
        canonical.append({
            "type": "protocol",
            "values": accepted,
            "policy": policy,
            "source": source,
        })


def _ports(spec) -> list[str]:
    return [part.strip() for part in str(spec).split(",") if part.strip()]


def _is_catchall(rule: dict) -> bool:
    if any(key in rule for key in ("domain", "ip", "protocol")):
        return False
    if "port" not in rule:
        return False
    port_parts = set(_ports(rule["port"]))
    if "0-65535" not in port_parts and not {"0", "65535"} <= port_parts:
        return False
    networks = (
        {n.strip().lower() for n in str(rule.get("network", "tcp,udp")).split(",")
         if n.strip()}
    )
    return {"tcp", "udp"} <= networks


def _rule_category(rule: dict) -> str:
    if "protocol" in rule:
        return "protocol"
    domains = rule.get("domain") or []
    infos = [info for info in (_entry_info(e) for e in domains) if info]
    outbound = rule.get("outboundTag")
    if (outbound == "block" and infos
            and all(kind == "geosite" and value in ADS_CATEGORIES
                    for kind, value in infos)):
        return "ads"
    if infos and all(
        (kind == "geosite" and value == "private")
        or (kind == "domain_suffix" and value in LAN_SUFFIXES)
        for kind, value in infos
    ):
        return "lan"
    return "other"


def build_canonical_rules(layers: dict[str, list[str]],
                          whitelist: list[dict]) -> tuple[list[dict], str]:
    """把各来源归并为有序、去重的中间规则模型。"""
    canonical: list[dict] = []
    seen: set = set()
    final_policy = "proxy"
    ads_rules: list[dict] = []
    protocol_rules: list[dict] = []
    lan_rules: list[dict] = []
    other_rules: list[dict] = []
    for rule in whitelist:
        if rule.get("enabled", True) is False:
            continue
        if _is_catchall(rule):
            final_policy = str(rule.get("outboundTag", "proxy"))
            continue
        category = _rule_category(rule)
        if category == "ads":
            ads_rules.append(rule)
        elif category == "protocol":
            protocol_rules.append(rule)
        elif category == "lan":
            lan_rules.append(rule)
        else:
            other_rules.append(rule)

    _add_entries(canonical, seen, layers["ad_allow"], "direct", "ad-allow")

    for rule in ads_rules:
        _add_entries(canonical, seen, rule.get("domain", []),
                     str(rule.get("outboundTag", "block")), "whitelist")
    _add_entries(canonical, seen, layers["block"], "block", "custom-block")

    for rule in protocol_rules:
        _add_protocol(canonical, seen, rule.get("protocol", []),
                      str(rule.get("outboundTag", "direct")), "whitelist")

    for rule in lan_rules:
        _add_entries(canonical, seen, rule.get("domain", []),
                     str(rule.get("outboundTag", "direct")), "whitelist")

    _add_entries(canonical, seen, layers["direct"], "direct", "custom-direct")
    _add_entries(canonical, seen, layers["proxy"], "proxy", "custom-proxy")

    for rule in other_rules:
        outbound = str(rule.get("outboundTag", "proxy"))
        if "protocol" in rule:
            _add_protocol(canonical, seen, rule.get("protocol", []),
                          outbound, "whitelist")
        if "domain" in rule:
            _add_entries(canonical, seen, rule.get("domain", []),
                         outbound, "whitelist")
        if "ip" in rule:
            _add_ip_entries(canonical, seen, rule.get("ip", []),
                            outbound, "whitelist")
        if ("port" in rule or "network" in rule) and not any(
                key in rule for key in ("domain", "ip", "protocol")):
            networks = [
                n.strip().lower()
                for n in str(rule.get("network", "tcp,udp")).split(",")
                if n.strip()
            ]
            ports = _ports(rule.get("port", "0-65535"))
            key = ("port_network", tuple(networks), tuple(ports))
            if key not in seen and not _is_catchall(rule):
                seen.add(key)
                canonical.append({
                    "type": "port_network",
                    "networks": networks,
                    "ports": ports,
                    "policy": outbound,
                    "source": "whitelist",
                })
    return canonical, final_policy


def _policy_name(policy: str) -> str:
    return {
        "direct": "DIRECT",
        "proxy": "PROXY",
        "block": "REJECT",
    }.get(policy, policy.upper())


def _clash_provider(category: str, policy: str) -> str:
    if category in GEOSITE_PROVIDER:
        return GEOSITE_PROVIDER[category]
    return {"direct": "direct", "proxy": "proxy", "block": "ads"}.get(
        policy, "proxy")


def _clash_ip_line(cidr: str, policy: str) -> str:
    kind = "IP-CIDR6" if ":" in cidr else "IP-CIDR"
    return f"{kind},{cidr},{_policy_name(policy)},no-resolve"


def _logic_rule(networks: list[str], ports: list[str], policy: str,
                prefix: str = "") -> list[str]:
    lines = []
    for network in networks:
        for port in ports:
            if "-" in port:
                lines.append(
                    f"{prefix}# DST-PORT range {port} ({network}) -> "
                    f"{_policy_name(policy)}: 客户端逻辑规则不支持端口范围，请按需展开")
                continue
            lines.append(
                f"AND,((NETWORK,{network.upper()}),(DST-PORT,{port})),"
                f"{_policy_name(policy)}")
    return lines


def render_clash(canonical: list[dict], final_policy: str) -> str:
    lines = [
        "# Generated by scripts/export_clients.py — do not edit by hand.",
        "# Target: Mihomo / Clash Meta (rules + rule-providers)",
        "",
        "rule-providers:",
    ]
    for name, filename in CLASH_PROVIDERS:
        lines.extend([
            f"  {name}:",
            "    type: http",
            "    behavior: classical",
            "    format: text",
            f"    url: {LOYALSOLDIER_BASE}{filename}",
            f"    path: ./ruleset/{name}.txt",
            "    interval: 86400",
        ])
    lines.extend(["", "rules:"])
    seen_provider_rules: set[tuple[str, str]] = set()
    for rule in canonical:
        kind = rule["type"]
        policy = rule["policy"]
        tag = _policy_name(policy)
        if kind == "domain_suffix":
            lines.extend(f"- DOMAIN-SUFFIX,{v},{tag}" for v in rule["values"])
        elif kind == "domain_exact":
            lines.extend(f"- DOMAIN,{v},{tag}" for v in rule["values"])
        elif kind == "domain_regex":
            lines.extend(f"- DOMAIN-REGEX,{v},{tag}" for v in rule["values"])
        elif kind == "domain_keyword":
            lines.extend(f"- DOMAIN-KEYWORD,{v},{tag}" for v in rule["values"])
        elif kind == "geosite":
            for category in rule["values"]:
                provider = _clash_provider(category, policy)
                key = (provider, policy)
                if key in seen_provider_rules:
                    continue
                seen_provider_rules.add(key)
                lines.append(f"- RULE-SET,{provider},{tag}")
        elif kind == "ip_private":
            lines.extend(
                "- " + _clash_ip_line(cidr, policy) for cidr in PRIVATE_CIDRS)
        elif kind == "ip_cidr":
            lines.extend(
                "- " + _clash_ip_line(cidr, policy) for cidr in rule["values"])
        elif kind == "geoip":
            lines.extend(
                f"- GEOIP,{category.upper()},{tag},no-resolve"
                for category in rule["values"])
        elif kind == "protocol":
            lines.append(
                f"# protocol={','.join(rule['values'])} -> {tag} "
                "(Mihomo 无通用协议规则，保留注释)")
        elif kind == "port_network":
            lines.extend(
                "- " + line
                for line in _logic_rule(
                    rule["networks"], rule["ports"], policy))
    lines.append(f"- MATCH,{_policy_name(final_policy)}")
    return "\n".join(lines) + "\n"


def _shadow_rule_set(category: str, policy: str) -> str:
    provider = _clash_provider(category, policy)
    filename = dict(CLASH_PROVIDERS)[provider]
    return f"{LOYALSOLDIER_BASE}{filename}"


def render_shadowrocket(canonical: list[dict], final_policy: str) -> str:
    lines = [
        "# Generated by scripts/export_clients.py — do not edit by hand.",
        "[General]",
        "bypass-system = true",
        (
            "skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, "
            "172.16.0.0/12, 100.64.0.0/10, localhost, *.local"
        ),
        "dns-server = system, 223.5.5.5, 119.29.29.29",
        "ipv6 = true",
        "",
        "[Rule]",
    ]
    seen_rule_sets: set[tuple[str, str]] = set()
    for rule in canonical:
        kind = rule["type"]
        policy = rule["policy"]
        tag = _policy_name(policy)
        if kind == "domain_suffix":
            lines.extend(f"DOMAIN-SUFFIX,{v},{tag}" for v in rule["values"])
        elif kind == "domain_exact":
            lines.extend(f"DOMAIN,{v},{tag}" for v in rule["values"])
        elif kind == "domain_regex":
            lines.extend(f"DOMAIN-REGEX,{v},{tag}" for v in rule["values"])
        elif kind == "domain_keyword":
            lines.extend(f"DOMAIN-KEYWORD,{v},{tag}" for v in rule["values"])
        elif kind == "geosite":
            for category in rule["values"]:
                url = _shadow_rule_set(category, policy)
                key = (url, policy)
                if key in seen_rule_sets:
                    continue
                seen_rule_sets.add(key)
                lines.append(f"RULE-SET,{url},{tag}")
        elif kind == "ip_private":
            lines.extend(
                _clash_ip_line(cidr, policy) for cidr in PRIVATE_CIDRS)
        elif kind == "ip_cidr":
            lines.extend(
                _clash_ip_line(cidr, policy) for cidr in rule["values"])
        elif kind == "geoip":
            lines.extend(
                f"GEOIP,{category.upper()},{tag}"
                for category in rule["values"])
        elif kind == "protocol":
            lines.append(
                f"# protocol={','.join(rule['values'])} -> {tag} "
                "(Shadowrocket 版本间支持不一致，保留注释)")
        elif kind == "port_network":
            lines.extend(
                _logic_rule(rule["networks"], rule["ports"], policy))
    lines.append(f"FINAL,{_policy_name(final_policy)}")
    return "\n".join(lines) + "\n"


def _singbox_rule_set_tag(kind: str, category: str) -> str:
    return f"{kind}-{category}"


def _singbox_rule_set_def(tag: str) -> dict:
    if tag.startswith("geoip-"):
        category = tag[len("geoip-"):]
        encoded = urllib.parse.quote(category, safe="-._~!")
        url = f"{SAGERNET_GEOIP_BASE}geoip-{encoded}.srs"
    else:
        category = tag[len("geosite-"):]
        encoded = urllib.parse.quote(category, safe="-._~!")
        url = f"{SAGERNET_GEOSITE_BASE}geosite-{encoded}.srs"
    return {
        "tag": tag,
        "type": "remote",
        "format": "binary",
        "url": url,
        "download_detour": "proxy",
    }


def _singbox_ports(parts: list[str]) -> tuple[list[int], list[str]]:
    ports: list[int] = []
    ranges: list[str] = []
    for part in parts:
        if "-" in part:
            lo, hi = part.split("-", 1)
            ranges.append(f"{int(lo)}:{int(hi)}")
        else:
            value = int(part)
            if value not in ports:
                ports.append(value)
    return ports, ranges


def render_singbox(canonical: list[dict], final_policy: str) -> str:
    needed_tags: "OrderedDict[str, None]" = OrderedDict()

    def need(tag: str) -> None:
        needed_tags.setdefault(tag, None)

    for rule in canonical:
        if rule["type"] == "geosite":
            for category in rule["values"]:
                need(_singbox_rule_set_tag("geosite", category))
        elif rule["type"] == "geoip":
            for category in rule["values"]:
                need(_singbox_rule_set_tag("geoip", category))

    ads_tags = [
        _singbox_rule_set_tag("geosite", category)
        for category in ("category-ads-all", "category-telemetry")
        if _singbox_rule_set_tag("geosite", category) in needed_tags
    ]
    dns_rules: list[dict] = []
    if ads_tags:
        dns_rules.append({
            "rule_set": ads_tags,
            "action": "predefined",
            "rcode": "NOERROR",
        })
    direct_suffixes: list[str] = []
    direct_domains: list[str] = []
    for rule in canonical:
        if rule["policy"] != "direct":
            continue
        if rule["type"] == "domain_suffix":
            direct_suffixes.extend(rule["values"])
        elif rule["type"] == "domain_exact":
            direct_domains.extend(rule["values"])
    if direct_suffixes:
        dns_rules.append({"domain_suffix": direct_suffixes, "server": "local"})
    if direct_domains:
        dns_rules.append({"domain": direct_domains, "server": "local"})
    local_geosites = [
        _singbox_rule_set_tag("geosite", category)
        for category in (
            "cn", "tld-cn", "apple-cn", "google-cn", "win-update",
            "apple-update",
        )
        if _singbox_rule_set_tag("geosite", category) in needed_tags
    ]
    if local_geosites:
        dns_rules.append({"rule_set": local_geosites, "server": "local"})

    route_rules: list[dict] = [
        {"action": "sniff"},
        {"protocol": ["dns"], "action": "hijack-dns"},
    ]
    for rule in canonical:
        kind = rule["type"]
        policy = rule["policy"]
        matcher: dict = {}
        if kind == "domain_suffix":
            matcher["domain_suffix"] = list(rule["values"])
        elif kind == "domain_exact":
            matcher["domain"] = list(rule["values"])
        elif kind == "domain_regex":
            matcher["domain_regex"] = list(rule["values"])
        elif kind == "domain_keyword":
            matcher["domain_keyword"] = list(rule["values"])
        elif kind == "geosite":
            matcher["rule_set"] = [
                _singbox_rule_set_tag("geosite", category)
                for category in rule["values"]
            ]
        elif kind == "ip_private":
            matcher["ip_is_private"] = True
        elif kind == "ip_cidr":
            matcher["ip_cidr"] = list(rule["values"])
        elif kind == "geoip":
            matcher["rule_set"] = [
                _singbox_rule_set_tag("geoip", category)
                for category in rule["values"]
            ]
        elif kind == "protocol":
            matcher["protocol"] = list(rule["values"])
        elif kind == "port_network":
            matcher["network"] = list(rule["networks"])
            ports, ranges = _singbox_ports(rule["ports"])
            if ports:
                matcher["port"] = ports
            if ranges:
                matcher["port_range"] = ranges
        if not matcher:
            continue
        if policy == "block":
            matcher["action"] = "reject"
        else:
            matcher["action"] = "route"
            matcher["outbound"] = policy
        route_rules.append(matcher)

    config = {
        "log": {"level": "info", "timestamp": True},
        "dns": {
            "servers": [
                {
                    "type": "https",
                    "tag": "remote",
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "path": "/dns-query",
                    "headers": {"Host": "cloudflare-dns.com"},
                    "tls": {
                        "enabled": True,
                        "server_name": "cloudflare-dns.com",
                    },
                    "detour": "proxy",
                },
                {
                    "type": "udp",
                    "tag": "local",
                    "server": "223.5.5.5",
                },
            ],
            "rules": dns_rules,
            "final": "remote",
        },
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 2080,
            }
        ],
        "outbounds": [
            {
                "type": "selector",
                "tag": "proxy",
                "outbounds": ["auto", "direct"],
                "default": "auto",
            },
            {
                "type": "urltest",
                "tag": "auto",
                "outbounds": ["node"],
                "url": "https://www.gstatic.com/generate_204",
                "interval": "5m",
            },
            {
                "type": "vless",
                "tag": "node",
                "server": "YOUR_SERVER",
                "server_port": 443,
                "uuid": "00000000-0000-0000-0000-000000000000",
                "tls": {
                    "enabled": True,
                    "server_name": "YOUR_SERVER",
                },
            },
            {
                "type": "direct",
                "tag": "direct",
            },
        ],
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": "local",
            "final": final_policy,
            "rule_set": [
                _singbox_rule_set_def(tag) for tag in needed_tags
            ],
            "rules": route_rules,
        },
    }
    return json.dumps(config, ensure_ascii=False, indent=2) + "\n"


def generate_outputs(repo: Path, include_personal: bool = False) -> dict[str, str]:
    layers = load_layers(repo, include_personal=include_personal)
    whitelist = load_whitelist(repo)
    canonical, final_policy = build_canonical_rules(layers, whitelist)
    return {
        "clash-mihomo-rules.yaml": render_clash(canonical, final_policy),
        "shadowrocket.conf": render_shadowrocket(canonical, final_policy),
        "singbox-config-skeleton.json": render_singbox(canonical, final_policy),
    }


def write_outputs(out_dir: Path, outputs: dict[str, str]) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for name in OUTPUT_FILES:
        path = out_dir / name
        path.write_text(outputs[name], encoding="utf-8", newline="\n")
        written.append(path)
    return written


def check_outputs(out_dir: Path, outputs: dict[str, str]) -> dict:
    if not out_dir.exists():
        return {"exists": False, "ok": True, "missing": [], "different": []}
    missing = []
    different = []
    for name in OUTPUT_FILES:
        path = out_dir / name
        if not path.is_file():
            missing.append(name)
        elif path.read_text(encoding="utf-8") != outputs[name]:
            different.append(name)
    return {
        "exists": True,
        "ok": not missing and not different,
        "missing": missing,
        "different": different,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="确定性导出多客户端分流配置")
    parser.add_argument("--repo", default=str(ROOT), help="仓库根目录")
    parser.add_argument("--out-dir", default=None,
                        help="输出目录（默认 <repo>/dist/clients）")
    parser.add_argument("--include-personal", action="store_true",
                        help="叠加 rules/personal-*.txt 个人规则层")
    parser.add_argument("--check", action="store_true",
                        help="校验现有输出与源是否一致，不写入")
    args = parser.parse_args(argv)
    repo = Path(args.repo).resolve()
    out_dir = (Path(args.out_dir).resolve() if args.out_dir
               else repo / "dist" / "clients")
    outputs = generate_outputs(repo, include_personal=args.include_personal)
    if args.check:
        result = check_outputs(out_dir, outputs)
        if not result["exists"]:
            print(f"输出目录尚不存在，跳过校验: {out_dir}")
            return 0
        if result["ok"]:
            print(f"输出与源一致: {out_dir}")
            return 0
        for name in result["missing"]:
            print(f"缺失: {out_dir / name}")
        for name in result["different"]:
            print(f"不一致: {out_dir / name}")
        return 1
    written = write_outputs(out_dir, outputs)
    for path in written:
        print(f"已导出: {path} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
