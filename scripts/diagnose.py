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
import sys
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
)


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


def eval_routing(
    target: str,
    target_is_ip: bool,
    rules: list[dict],
    geosite_covers: dict[str, Cover],
    geoip_nets: dict[str, list],
    network: str,
    port: int,
) -> dict:
    """按从上到下顺序模拟路由规则首条命中。"""
    ip_obj = ipaddress.ip_address(target) if target_is_ip else None
    for idx, rule in enumerate(rules, 1):
        if "protocol" in rule:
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
            if not target_is_ip:
                continue
            matched = next(
                (e for e in rule["ip"]
                 if match_ip_entry(ip_obj, e, geoip_nets)),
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
        return {
            "rule_index": idx,
            "outbound": rule["outboundTag"],
            "remarks": rule.get("remarks", ""),
            "matched": f"{network}:{port}",
        }
    return {
        "rule_index": None,
        "outbound": "(fallback/未命中)",
        "remarks": "无匹配规则",
        "matched": None,
    }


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
) -> list[dict]:
    v2rayn = repo / "v2rayN"
    routings = {
        name: json.loads((v2rayn / name).read_text(encoding="utf-8"))
        for name in ROUTING_FILES
    }
    dns_xray = json.loads((v2rayn / "dns_v2ray_normal.json").read_text(encoding="utf-8"))
    dns_sb = json.loads((v2rayn / "dns_singbox_normal.json").read_text(encoding="utf-8"))

    custom_layers: dict[str, list[str]] = {}
    for label, p in (
        ("custom-direct", repo / "custom-direct.txt"),
        ("custom-proxy", repo / "custom-proxy.txt"),
        ("custom-block", repo / "custom-block.txt"),
        ("personal-direct", repo / "rules" / "personal-direct.txt"),
        ("personal-proxy", repo / "rules" / "personal-proxy.txt"),
        ("personal-block", repo / "rules" / "personal-block.txt"),
    ):
        if p.is_file():
            custom_layers[label] = read_custom(p, allow_empty=True)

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
            "dat_loaded": {
                "geosite": bool(geosite_covers),
                "geoip": bool(geoip_nets),
            },
            "custom_hits": custom_hits,
            "dat_categories": dat_cats,
            "routing": routing_res,
            "dns": dns_res,
        })
    return results


def format_report(results: list[dict]) -> str:
    lines: list[str] = []
    for item in results:
        lines.append(
            f"=== {item['target']} ({item['kind']}, {item['network']}:{item['port']}) ===")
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
        for preset, res in item["routing"].items():
            lines.append(
                f"  路由[{preset:9s}]: {res['outbound']:6s} "
                f"(第 {res['rule_index']} 条 · {res['remarks']} · 命中 {res['matched']})")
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
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    gs = Path(args.geosite) if args.geosite else repo / "publish" / "geosite.dat"
    gi = Path(args.geoip) if args.geoip else repo / "publish" / "geoip.dat"

    results = diagnose_targets(
        args.targets, repo,
        geosite_path=gs if gs.is_file() else None,
        geoip_path=gi if gi.is_file() else None,
        network=args.network,
        port=args.port,
    )
    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        print(format_report(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
