#!/usr/bin/env python3
"""本地域名 / IP 分流与 DNS 诊断 CLI。

输入一个或多个域名/IP，对照本地 custom-*.txt、rules/personal-*.txt、
三套路由 JSON（whitelist / global / blacklist）、两套 DNS 模板
（Xray / sing-box）以及可选的 geosite.dat / geoip.dat，输出完整命中链路，
帮助快速定位“某网站为何走错出口或查错 DNS”。

用法：
  python3 scripts/diagnose.py longbridgehk.com ip.cn cursor.sh 223.5.5.5
  python3 scripts/diagnose.py --geosite ./publish/geosite.dat --geoip ./publish/geoip.dat www.chinaplay.store
  python3 scripts/diagnose.py --network udp --port 443 youtube.com bilibili.com
  python3 scripts/diagnose.py --json google.com
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import sys
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_routing import read_custom  # noqa: E402
from check_category_counts import parse_geoip  # noqa: E402
from crosscheck_upstream import Cover, parse_geosite  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ROUTING_FILES = (
    "whitelist.json",
    "whitelist_noad.json",
    "global.json",
    "blacklist.json",
    "lite_ai.json",
)
IP_ON_DEMAND_PRESETS = ("whitelist", "whitelist_noad")
DEFAULT_DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"
EXPORT_RULE_FILES = {
    "direct": "personal-direct.txt",
    "proxy": "personal-proxy.txt",
    "ad-allow": "personal-ad-allow.txt",
}
_DOMAIN_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def is_ip(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def match_domain_entry(domain: str, entry: str,
                       geosite_covers: dict[str, Cover]) -> bool:
    """判断域名是否命中 Xray 风格的 domain 条目。"""
    d = domain.lower().rstrip(".")
    if entry.startswith("full:"):
        return d == entry[len("full:"):].lower().rstrip(".")
    if entry.startswith("domain:"):
        suf = entry[len("domain:"):].lower().rstrip(".")
        return d == suf or d.endswith("." + suf)
    if entry.startswith("regexp:"):
        return bool(re.search(entry[len("regexp:"):], d))
    if entry.startswith("geosite:"):
        cat = entry[len("geosite:"):].split("@")[0].lower()
        cov = geosite_covers.get(cat)
        return cov.covered(d) if cov is not None else False
    return entry.lower() in d


def match_ip_entry(ip_obj, entry: str,
                   geoip_nets: dict[str, list]) -> bool:
    """判断 IP 是否命中 Xray 风格的 ip 条目。"""
    if entry.startswith("geoip:"):
        cat = entry[len("geoip:"):].split("@")[0].lower()
        neg = cat.startswith("!")
        cat_name = cat[1:] if neg else cat
        nets = geoip_nets.get(cat_name)
        if nets is None:
            return False
        hit = any(ip_obj.version == n.version and ip_obj in n for n in nets)
        return (not hit) if neg else hit
    try:
        net = ipaddress.ip_network(entry, strict=False)
        return ip_obj.version == net.version and ip_obj in net
    except ValueError:
        return False


def match_port(port: int, spec: str | int) -> bool:
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            if int(lo) <= port <= int(hi):
                return True
        elif int(part) == port:
            return True
    return False


def match_network(network: str, spec: str) -> bool:
    nets = {n.strip().lower() for n in str(spec).split(",") if n.strip()}
    return network.lower() in nets


def match_protocol(target_protocol: str | None, spec) -> bool:
    """判断显式传入的网络协议是否命中 Xray protocol 规则。"""
    if not target_protocol:
        return False
    raw = [spec] if isinstance(spec, str) else list(spec or [])
    wanted = {str(item).strip().lower() for item in raw if str(item).strip()}
    return target_protocol.strip().lower() in wanted


def eval_routing(
    target: str,
    target_is_ip: bool,
    rules: list[dict],
    geosite_covers: dict[str, Cover],
    geoip_nets: dict[str, list],
    network: str,
    port: int,
    protocol: str | None = None,
    resolved_ip: str | None = None,
    ip_on_demand: bool = False,
) -> dict:
    """按从上到下顺序模拟路由规则首条命中。

    protocol 规则只在调用方显式给出 --protocol 时才参与匹配；域名目标在
    IPOnDemand 预设下走到第一条 ip 规则时，才使用 resolved_ip 模拟解析结果。
    """
    ip_obj = ipaddress.ip_address(target) if target_is_ip else None
    resolved_obj = None
    resolved_used = None
    if not target_is_ip and ip_on_demand and resolved_ip:
        resolved_obj = ipaddress.ip_address(resolved_ip)
        resolved_used = str(resolved_obj)
    for idx, rule in enumerate(rules, 1):
        if "protocol" in rule and not match_protocol(protocol, rule["protocol"]):
            continue
        if "network" in rule and not match_network(network, rule["network"]):
            continue
        if "port" in rule and not match_port(port, rule["port"]):
            continue
        if "domain" in rule:
            if target_is_ip:
                continue
            matched = next(
                (e for e in rule["domain"]
                 if match_domain_entry(target, e, geosite_covers)),
                None,
            )
            if matched is None:
                continue
            return {
                "rule_index": idx,
                "outbound": rule["outboundTag"],
                "remarks": rule.get("remarks", ""),
                "matched": matched,
            }
        if "ip" in rule:
            active_ip = ip_obj if target_is_ip else resolved_obj
            if active_ip is None:
                continue
            matched = next(
                (e for e in rule["ip"]
                 if match_ip_entry(active_ip, e, geoip_nets)),
                None,
            )
            if matched is None:
                continue
            hit = {
                "rule_index": idx,
                "outbound": rule["outboundTag"],
                "remarks": rule.get("remarks", ""),
                "matched": matched,
            }
            if not target_is_ip and resolved_used is not None:
                hit["resolved_ip"] = resolved_used
                hit["matched_via"] = "IPOnDemand"
            return hit
        hit = {
            "rule_index": idx,
            "outbound": rule["outboundTag"],
            "remarks": rule.get("remarks", ""),
            "matched": f"{network}:{port}",
        }
        if "protocol" in rule:
            hit["matched"] = f"protocol:{protocol}:{network}:{port}"
        if not target_is_ip and resolved_used is not None:
            hit["resolved_ip"] = resolved_used
            hit["resolved_unused"] = True
        return hit
    return {
        "rule_index": None,
        "outbound": "(fallback/未命中)",
        "remarks": "无匹配规则",
        "matched": None,
    }


def _sorted_ips(ips) -> list[str]:
    unique = {str(ipaddress.ip_address(item)) for item in ips}

    def key(value: str):
        obj = ipaddress.ip_address(value)
        return (obj.version, int(obj))

    return sorted(unique, key=key)


def resolve_system_dns(domain: str) -> list[str]:
    """调用系统解析器，返回去重排序后的 A/AAAA 地址。"""
    infos = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    ips = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            try:
                ips.append(str(ipaddress.ip_address(sockaddr[0])))
            except ValueError:
                continue
    return _sorted_ips(ips)


def _doh_query(domain: str, endpoint: str, record_type: str) -> list[str]:
    parsed = urllib.parse.urlparse(endpoint)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError("DoH endpoint 必须是 https:// URL")
    query = urllib.parse.urlencode({
        "name": domain,
        "type": record_type,
        "ct": "application/dns-json",
    })
    sep = "&" if parsed.query else "?"
    url = endpoint + sep + query
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/dns-json",
            "User-Agent": "v2rayn-rules-diagnose/1.0",
        },
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        payload = json.loads(response.read().decode("utf-8"))
    ips: list[str] = []
    for answer in payload.get("Answer", []):
        if not isinstance(answer, dict):
            continue
        if answer.get("type") not in (1, 28):
            continue
        data = str(answer.get("data", "")).strip()
        if is_ip(data):
            ips.append(data)
    return _sorted_ips(ips)


def resolve_doh_dns(domain: str, endpoint: str = DEFAULT_DOH_ENDPOINT) -> list[str]:
    """通过 DoH JSON API 查询 A，必要时补查 AAAA。"""
    ips = _doh_query(domain, endpoint, "A")
    if not ips:
        ips = _doh_query(domain, endpoint, "AAAA")
    return _sorted_ips(ips)


def _dns_view(resolver, *args) -> dict:
    try:
        ips = resolver(*args)
    except Exception as exc:  # DNS 失败是诊断信息，不是程序崩溃
        return {
            "ips": [],
            "error": f"{type(exc).__name__}: {exc}",
        }
    return {"ips": list(ips), "error": None}


def check_dns_views(
    domain: str,
    *,
    use_system: bool = False,
    doh_endpoint: str | None = None,
) -> dict:
    """查询系统 DNS / DoH 并给出差异与疑似污染提示。"""
    views: dict[str, dict] = {}
    if use_system:
        views["system"] = _dns_view(resolve_system_dns, domain)
    if doh_endpoint:
        views["doh"] = _dns_view(resolve_doh_dns, domain, doh_endpoint)

    system = views.get("system")
    doh = views.get("doh")
    same = None
    suspected = None
    message = "未同时取得系统 DNS 与 DoH 结果，未做污染对比"
    if system and doh and not system["error"] and not doh["error"]:
        sys_ips = set(system["ips"])
        doh_ips = set(doh["ips"])
        if sys_ips or doh_ips:
            same = sys_ips == doh_ips
            suspected = not same
            if same:
                message = "系统 DNS 与 DoH 结果一致"
            else:
                message = "系统 DNS 与 DoH 结果不一致，疑似本地 DNS 被污染或分流错误"
    elif system and not system["error"] and doh is None:
        bad = []
        for value in system["ips"]:
            obj = ipaddress.ip_address(value)
            if (obj.is_unspecified or obj.is_loopback or obj.is_reserved
                    or obj.is_multicast):
                bad.append(value)
        if bad:
            suspected = True
            message = f"系统 DNS 返回可疑保留地址 {', '.join(bad)}，疑似污染"
        else:
            message = "仅系统 DNS，未启用 DoH，无法确认是否污染"
    elif system and system["error"]:
        message = f"系统 DNS 查询失败: {system['error']}"
    elif doh and doh["error"]:
        message = f"DoH 查询失败: {doh['error']}"
    elif (system and not system["ips"]) or (doh and not doh["ips"]):
        message = "DNS 查询未返回地址"
    return {
        "views": views,
        "same": same,
        "suspected_pollution": suspected,
        "message": message,
    }


def select_simulated_ip(ip_check: dict | None) -> tuple[str | None, str | None]:
    """从手动/DoH/系统结果中选择用于 IPOnDemand 模拟的地址。"""
    if not ip_check:
        return None, None
    views = ip_check.get("views", {})
    for name in ("doh", "system"):
        view = views.get(name)
        if view and not view.get("error") and view.get("ips"):
            return view["ips"][0], name
    return None, None


def eval_xray_dns(domain: str, dns_cfg: dict,
                  geosite_covers: dict[str, Cover]) -> dict:
    """模拟 Xray dns_v2ray_normal.json 归属。"""
    for host_key, host_val in dns_cfg.get("hosts", {}).items():
        if match_domain_entry(domain, host_key, geosite_covers):
            return {"mode": "hosts", "server": str(host_val), "matched": host_key}
    for idx, srv in enumerate(dns_cfg.get("servers", []), 1):
        if not isinstance(srv, dict):
            continue
        domains = srv.get("domains")
        if domains:
            matched = next(
                (e for e in domains
                 if match_domain_entry(domain, e, geosite_covers)),
                None,
            )
            if matched is not None:
                return {
                    "mode": "rule",
                    "index": idx,
                    "server": srv.get("address"),
                    "expectIPs": srv.get("expectIPs"),
                    "matched": matched,
                }
        else:
            return {
                "mode": "fallback",
                "index": idx,
                "server": srv.get("address"),
                "matched": "(default)",
            }
    return {"mode": "none", "server": None, "matched": None}


def eval_singbox_dns(domain: str, dns_cfg: dict,
                     geosite_covers: dict[str, Cover]) -> dict:
    """模拟 sing-box dns_singbox_normal.json 归属。"""
    d = domain.lower().rstrip(".")
    for idx, rule in enumerate(dns_cfg.get("rules", []), 1):
        matched = None
        if "domain_suffix" in rule:
            for suf in rule["domain_suffix"]:
                s = suf.lower().rstrip(".")
                if d == s or d.endswith("." + s):
                    matched = f"domain_suffix:{s}"
                    break
        if matched is None and "domain" in rule:
            for exact in rule["domain"]:
                if d == exact.lower().rstrip("."):
                    matched = f"domain:{exact}"
                    break
        if matched is None and "rule_set" in rule:
            for rs in rule["rule_set"]:
                if rs.startswith("geosite-"):
                    cat = rs[len("geosite-"):]
                    cov = geosite_covers.get(cat)
                    if cov is not None and cov.covered(d):
                        matched = f"rule_set:{rs}"
                        break
        if matched is not None:
            action = rule.get("action")
            return {
                "mode": action or "route",
                "index": idx,
                "server": rule.get("server") or f"{action}:{rule.get('rcode', '')}",
                "matched": matched,
            }
    return {
        "mode": "final",
        "index": None,
        "server": dns_cfg.get("final"),
        "matched": "(final)",
    }


def diagnose_targets(
    targets: list[str],
    repo: Path,
    geosite_path: Path | None = None,
    geoip_path: Path | None = None,
    network: str = "tcp",
    port: int = 443,
    protocol: str | None = None,
    resolved_ip: str | None = None,
    check_dns: bool = False,
    doh_endpoint: str | None = None,
    personal_dir: Path | None = None,
) -> list[dict]:
    v2rayn = repo / "v2rayN"
    routings = {
        name: json.loads((v2rayn / name).read_text(encoding="utf-8"))
        for name in ROUTING_FILES
        if (v2rayn / name).is_file()
    }
    dns_xray = json.loads((v2rayn / "dns_v2ray_normal.json").read_text(encoding="utf-8"))
    dns_sb = json.loads((v2rayn / "dns_singbox_normal.json").read_text(encoding="utf-8"))

    personal_root = Path(personal_dir) if personal_dir else repo / "rules"
    custom_layers: dict[str, list[str]] = {}
    for label, p in (
        ("custom-direct", repo / "custom-direct.txt"),
        ("custom-proxy", repo / "custom-proxy.txt"),
        ("custom-block", repo / "custom-block.txt"),
        ("personal-direct", personal_root / "personal-direct.txt"),
        ("personal-proxy", personal_root / "personal-proxy.txt"),
        ("personal-block", personal_root / "personal-block.txt"),
        ("personal-ad-allow", personal_root / "personal-ad-allow.txt"),
    ):
        if p.is_file():
            custom_layers[label] = read_custom(p, allow_empty=True)

    protocol_norm = protocol.strip().lower() if protocol else None
    manual_ip = None
    if resolved_ip:
        manual_ip = str(ipaddress.ip_address(resolved_ip))

    geosite_covers: dict[str, Cover] = {}
    if geosite_path and geosite_path.is_file():
        raw_gs = parse_geosite(geosite_path)
        geosite_covers = {k: Cover(v) for k, v in raw_gs.items()}

    geoip_nets: dict[str, list] = {}
    if geoip_path and geoip_path.is_file():
        raw_gi = parse_geoip(geoip_path)
        for cat, cidrs in raw_gi.items():
            geoip_nets[cat] = [
                ipaddress.ip_network((ip_b, pfx), strict=False)
                for ip_b, pfx in cidrs
            ]

    results: list[dict] = []
    for raw_target in targets:
        target = raw_target.strip().lower().rstrip(".")
        target_ip = is_ip(target)
        custom_hits: dict[str, list[str]] = {}
        dat_cats: list[str] = []
        if not target_ip:
            for layer, entries in custom_layers.items():
                hits = [e for e in entries
                        if match_domain_entry(target, e, geosite_covers)]
                if hits:
                    custom_hits[layer] = hits
            dat_cats = sorted(
                cat for cat, cov in geosite_covers.items()
                if cov.covered(target)
            )
        else:
            ip_obj = ipaddress.ip_address(target)
            dat_cats = sorted(
                cat for cat, nets in geoip_nets.items()
                if any(ip_obj.version == n.version and ip_obj in n for n in nets)
            )

        routing_res = {
            name[:-len(".json")]: eval_routing(
                target, target_ip, rules, geosite_covers, geoip_nets,
                network, port,
                protocol=protocol_norm,
                resolved_ip=manual_ip,
                ip_on_demand=name[:-len(".json")] in IP_ON_DEMAND_PRESETS,
            )
            for name, rules in routings.items()
        }
        ip_check = None
        ip_source = "manual" if (manual_ip and not target_ip) else None
        simulated_ip = manual_ip if not target_ip else None
        if not target_ip and (check_dns or doh_endpoint):
            ip_check = check_dns_views(
                target, use_system=check_dns, doh_endpoint=doh_endpoint)
            if simulated_ip is None:
                simulated_ip, ip_source = select_simulated_ip(ip_check)
            ip_check["simulated_ip"] = simulated_ip
            ip_check["simulated_source"] = ip_source
        if not target_ip and simulated_ip and simulated_ip != manual_ip:
            # 解析结果在首轮路由求值之后才产生时，补做一次 IPOnDemand 求值。
            routing_res = {
                name[:-len(".json")]: eval_routing(
                    target, target_ip, rules, geosite_covers, geoip_nets,
                    network, port,
                    protocol=protocol_norm,
                    resolved_ip=simulated_ip,
                    ip_on_demand=name[:-len(".json")] in IP_ON_DEMAND_PRESETS,
                )
                for name, rules in routings.items()
            }
        dns_res = (
            None if target_ip else {
                "xray": eval_xray_dns(target, dns_xray, geosite_covers),
                "singbox": eval_singbox_dns(target, dns_sb, geosite_covers),
            }
        )
        results.append({
            "target": target,
            "kind": "ip" if target_ip else "domain",
            "network": network,
            "port": port,
            "protocol": protocol_norm,
            "dat_loaded": {
                "geosite": bool(geosite_covers),
                "geoip": bool(geoip_nets),
            },
            "custom_hits": custom_hits,
            "dat_categories": dat_cats,
            "routing": routing_res,
            "ip_on_demand": {
                "enabled_presets": list(IP_ON_DEMAND_PRESETS),
                "resolved_ip": simulated_ip,
                "source": ip_source,
                "suspected_pollution": (
                    ip_check.get("suspected_pollution") if ip_check else None),
            },
            "ip_check": ip_check,
            "dns": dns_res,
        })
    return results


def normalize_export_domain(target: str) -> str | None:
    host = target.strip().lower().rstrip(".")
    if not host or is_ip(host) or len(host) > 253:
        return None
    labels = host.split(".")
    if any(not _DOMAIN_LABEL_RE.match(label) for label in labels):
        return None
    return host


def export_personal_rules(
    targets: list[str],
    export_rule: str,
    *,
    repo: Path,
    personal_dir: Path | None = None,
    dry_run: bool = False,
) -> dict:
    """把诊断目标域名去重后安全追加到个人规则文件。"""
    if export_rule not in EXPORT_RULE_FILES:
        raise ValueError(f"未知导出类型: {export_rule}")
    directory = Path(personal_dir) if personal_dir else repo / "rules"
    path = directory / EXPORT_RULE_FILES[export_rule]
    existing: set[str] = set()
    if path.is_file():
        existing = set(read_custom(path, allow_empty=True))

    entries: list[str] = []
    seen_targets: set[str] = set()
    skipped_existing = 0
    skipped_invalid = 0
    skipped_duplicate = 0
    for target in targets:
        host = normalize_export_domain(target)
        if host is None:
            skipped_invalid += 1
            continue
        if host in seen_targets:
            skipped_duplicate += 1
            continue
        seen_targets.add(host)
        entry = f"domain:{host}"
        if entry in existing:
            skipped_existing += 1
            continue
        entries.append(entry)

    result = {
        "path": str(path),
        "export_rule": export_rule,
        "entries": entries,
        "added": len(entries),
        "skipped_existing": skipped_existing,
        "skipped_duplicate": skipped_duplicate,
        "skipped_invalid": skipped_invalid,
        "dry_run": dry_run,
        "written": False,
    }
    if dry_run or not entries:
        return result
    directory.mkdir(parents=True, exist_ok=True)
    needs_newline = (
        path.is_file() and path.stat().st_size > 0
        and not path.read_bytes().endswith(b"\n")
    )
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        if needs_newline:
            fh.write("\n")
        for entry in entries:
            fh.write(entry + "\n")
    result["written"] = True
    return result


def format_export_summary(result: dict) -> str:
    prefix = "[dry-run] " if result["dry_run"] else ""
    if result["dry_run"]:
        verb = "将追加"
    elif result["written"]:
        verb = "已追加"
    else:
        verb = "无新增，跳过写入"
    lines = [
        f"{prefix}导出规则({result['export_rule']}): {result['path']} "
        f"{verb} {result['added']} 条 "
        f"(已存在 {result['skipped_existing']}, 重复 {result['skipped_duplicate']}, "
        f"非法/非域名 {result['skipped_invalid']})"
    ]
    for entry in result["entries"]:
        lines.append(f"  + {entry}")
    return "\n".join(lines)


def format_report(results: list[dict]) -> str:
    lines: list[str] = []
    outbound_cn = {"direct": "直连", "proxy": "代理", "block": "拦截"}
    for item in results:
        lines.append(
            f"=== {item['target']} ({item['kind']}, {item['network']}:{item['port']}"
            + (f", protocol={item['protocol']}" if item.get("protocol") else "")
            + ") ===")
        if item["custom_hits"]:
            hits_str = "; ".join(
                f"{k}={v}" for k, v in item["custom_hits"].items())
            lines.append(f"  手动规则命中 : {hits_str}")
        else:
            lines.append("  手动规则命中 : (无)")
        dat_flag = (item["dat_loaded"]["geoip"] if item["kind"] == "ip"
                    else item["dat_loaded"]["geosite"])
        if dat_flag:
            cats = item["dat_categories"]
            shown = ", ".join(cats[:12]) + (f" ... (+{len(cats) - 12})" if len(cats) > 12 else "")
            lines.append(f"  dat 所属分类 : {shown or '(未收录)'}")
        else:
            lines.append("  dat 所属分类 : (未加载 .dat，可传 --geosite / --geoip)")
        ipod = item.get("ip_on_demand") or {}
        ip_check = item.get("ip_check")
        if item["kind"] == "domain" and (ipod.get("resolved_ip") or ip_check):
            resolved = ipod.get("resolved_ip")
            source = ipod.get("source")
            lines.append(
                f"  IPOnDemand   : {resolved or '(未解析)'} "
                f"(来源 {source or '无'})")
            for preset in IP_ON_DEMAND_PRESETS:
                res = item["routing"].get(preset)
                if not res:
                    continue
                fate = outbound_cn.get(res["outbound"], res["outbound"])
                lines.append(
                    f"    {preset:13s}: {fate} "
                    f"(第 {res['rule_index']} 条 · 命中 {res['matched']})")
            if ip_check:
                for key, label in (("system", "系统 DNS"), ("doh", "DoH")):
                    view = ip_check.get("views", {}).get(key)
                    if view is None:
                        continue
                    if view["error"]:
                        lines.append(f"  {label:9s}   : 查询失败 ({view['error']})")
                    else:
                        lines.append(
                            f"  {label:9s}   : {', '.join(view['ips']) or '(空)'}")
                flag = ip_check.get("suspected_pollution")
                flag_text = ("疑似（需复核）" if flag is True
                             else "未发现差异" if flag is False else "未知")
                lines.append(
                    f"  污染提示     : {flag_text} — {ip_check.get('message', '')}")
        for preset, res in item["routing"].items():
            via = (f" @{res['resolved_ip']}"
                   if res.get("resolved_ip") else "")
            lines.append(
                f"  路由[{preset:9s}]: {res['outbound']:6s} "
                f"(第 {res['rule_index']} 条 · {res['remarks']} · 命中 {res['matched']}{via})")
        if item["dns"] is not None:
            xr = item["dns"]["xray"]
            sb = item["dns"]["singbox"]
            exp = f" expectIPs={xr['expectIPs']}" if xr.get("expectIPs") else ""
            lines.append(
                f"  DNS [xray     ]: {xr['server']} ({xr['mode']} · 命中 {xr['matched']}{exp})")
            lines.append(
                f"  DNS [sing-box ]: {sb['server']} ({sb['mode']} · 命中 {sb['matched']})")
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="本地域名/IP 分流与 DNS 诊断工具")
    parser.add_argument("targets", nargs="+", help="要诊断的域名或 IP（可传多个）")
    parser.add_argument("--repo", default=str(ROOT), help="仓库根目录")
    parser.add_argument("--geosite", default=None, help="geosite.dat 路径（默认自动查找 publish/geosite.dat）")
    parser.add_argument("--geoip", default=None, help="geoip.dat 路径（默认自动查找 publish/geoip.dat）")
    parser.add_argument("--network", default="tcp", choices=["tcp", "udp"])
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--protocol", default=None,
                        help="显式传入协议（如 bittorrent），用于命中 protocol 规则")
    parser.add_argument("--ip", default=None,
                        help="手动指定域名 IP，模拟 IPOnDemand 解析结果")
    parser.add_argument("--check-dns", action="store_true",
                        help="调用系统 DNS 解析域名")
    parser.add_argument("--doh", action="store_true",
                        help="启用 DoH HTTPS 查询对比（默认 Cloudflare JSON API）")
    parser.add_argument("--doh-endpoint", default=None,
                        help="自定义 DoH JSON endpoint（https://...）")
    parser.add_argument("--export-rule", choices=list(EXPORT_RULE_FILES), default=None,
                        help="把目标域名追加到对应个人规则文件")
    parser.add_argument("--personal-dir", default=None,
                        help="个人规则目录（默认 <repo>/rules）")
    parser.add_argument("--dry-run", action="store_true",
                        help="配合 --export-rule，仅预览不落盘")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    gs = Path(args.geosite) if args.geosite else repo / "publish" / "geosite.dat"
    gi = Path(args.geoip) if args.geoip else repo / "publish" / "geoip.dat"
    if args.ip:
        try:
            args.ip = str(ipaddress.ip_address(args.ip))
        except ValueError:
            parser.error(f"--ip 不是合法 IP: {args.ip}")
    doh_endpoint = args.doh_endpoint or (DEFAULT_DOH_ENDPOINT if args.doh else None)
    personal_dir = Path(args.personal_dir).resolve() if args.personal_dir else None

    results = diagnose_targets(
        args.targets, repo,
        geosite_path=gs if gs.is_file() else None,
        geoip_path=gi if gi.is_file() else None,
        network=args.network,
        port=args.port,
        protocol=args.protocol,
        resolved_ip=args.ip,
        check_dns=args.check_dns,
        doh_endpoint=doh_endpoint,
        personal_dir=personal_dir,
    )
    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        print(format_report(results))
    if args.export_rule:
        export_result = export_personal_rules(
            args.targets, args.export_rule,
            repo=repo, personal_dir=personal_dir, dry_run=args.dry_run,
        )
        print(format_export_summary(export_result),
              file=sys.stderr if args.json else sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
