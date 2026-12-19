#!/usr/bin/env python3
"""路由规则规模与匹配性能基准。

读取 v2rayN/*.json 中的路由预设（忽略 template、DNS 与简单入口配置），
统计规则/条目数量、JSON 字节数，并用 time.perf_counter() 模拟 1000 次
典型域名/IP 混合匹配。支持 --json 与 --baseline 对比。
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_category_counts import parse_geoip  # noqa: E402
from crosscheck_upstream import Cover, parse_geosite  # noqa: E402
from diagnose import IP_ON_DEMAND_PRESETS, eval_routing, is_ip  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = "benchmark_rules/v1"
EXCLUDED_NAMES = {
    "template.json",
    "dns_v2ray_normal.json",
    "dns_singbox_normal.json",
    "tun_singbox_dns.json",
    "simple_dns.json",
    "sing_box.json",
    "v2ray.json",
}
TYPICAL_SAMPLES = (
    "www.baidu.com",
    "github.com",
    "www.google.com",
    "longbridgehk.com",
    "ip.cn",
    "api.ip.sb",
    "linuxdo.org",
    "example.org",
    "cdn.steamcontent.com",
    "www.bilibili.com",
    "223.5.5.5",
    "8.8.8.8",
    "100.64.0.1",
    "192.168.1.1",
    "2400:3200::1",
    "2001:4860:4860::8888",
    "1.1.1.1",
    "114.114.114.114",
)
METRICS = (
    "rule_count",
    "domain_entries",
    "ip_entries",
    "protocol_entries",
    "json_bytes",
    "ms_per_1000",
)


def is_routing_list(data) -> bool:
    if not isinstance(data, list):
        return False
    for rule in data:
        if not isinstance(rule, dict):
            return False
        if not any(k in rule for k in (
                "outboundTag", "domain", "ip", "protocol", "port", "network")):
            return False
    return True


def discover_routing_files(repo: Path) -> list[Path]:
    v2rayn = repo / "v2rayN"
    if not v2rayn.is_dir():
        return []
    files = []
    for path in sorted(v2rayn.glob("*.json"), key=lambda p: p.name):
        if path.name in EXCLUDED_NAMES or path.name.startswith("dns_"):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if is_routing_list(data):
            files.append(path)
    return files


def load_match_data(repo: Path, geosite_path: Path | None = None,
                    geoip_path: Path | None = None) -> tuple[dict[str, Cover], dict[str, list]]:
    gs = geosite_path or (repo / "publish" / "geosite.dat")
    gi = geoip_path or (repo / "publish" / "geoip.dat")
    geosite_covers: dict[str, Cover] = {}
    geoip_nets: dict[str, list] = {}
    if gs.is_file():
        geosite_covers = {
            key: Cover(value) for key, value in parse_geosite(gs).items()}
    if gi.is_file():
        for category, cidrs in parse_geoip(gi).items():
            geoip_nets[category] = [
                ipaddress.ip_network((ip_bytes, prefix), strict=False)
                for ip_bytes, prefix in cidrs
            ]
    return geosite_covers, geoip_nets


def count_rule_entries(rules: list[dict]) -> dict:
    def entries(field: str) -> int:
        total = 0
        for rule in rules:
            value = rule.get(field)
            if isinstance(value, (list, tuple)):
                total += len(value)
            elif value is not None:
                total += 1
        return total

    return {
        "rule_count": len(rules),
        "domain_entries": entries("domain"),
        "ip_entries": entries("ip"),
        "protocol_entries": entries("protocol"),
    }


def simulate_matches(
    preset: str,
    rules: list[dict],
    geosite_covers: dict[str, Cover],
    geoip_nets: dict[str, list],
    iterations: int = 1000,
) -> tuple[float, dict[str, int]]:
    """返回 (ms/千次, 出口命中次数)；默认样本按混合域名/IP 循环。"""
    start = time.perf_counter()
    hits: dict[str, int] = {}
    samples = TYPICAL_SAMPLES
    ip_on_demand = preset in IP_ON_DEMAND_PRESETS
    for index in range(iterations):
        target = samples[index % len(samples)]
        target_is_ip = is_ip(target)
        result = eval_routing(
            target, target_is_ip, rules, geosite_covers, geoip_nets,
            "tcp", 443,
            resolved_ip=None if target_is_ip else "223.5.5.5",
            ip_on_demand=ip_on_demand,
        )
        outbound = result["outbound"]
        hits[outbound] = hits.get(outbound, 0) + 1
    elapsed = time.perf_counter() - start
    ms_per_1000 = elapsed * 1000.0 * (1000.0 / iterations) if iterations else 0.0
    return round(ms_per_1000, 4), dict(sorted(hits.items()))


def benchmark_routing(
    repo: Path,
    *,
    iterations: int = 1000,
    baseline: dict | None = None,
    geosite_path: Path | None = None,
    geoip_path: Path | None = None,
) -> dict:
    geosite_covers, geoip_nets = load_match_data(
        repo, geosite_path=geosite_path, geoip_path=geoip_path)
    presets: list[dict] = []
    for path in discover_routing_files(repo):
        rules = json.loads(path.read_text(encoding="utf-8"))
        item = {
            "preset": path.stem,
            "file": f"v2rayN/{path.name}",
            "iterations": iterations,
            **count_rule_entries(rules),
            "json_bytes": path.stat().st_size,
        }
        ms_per_1000, hits = simulate_matches(
            path.stem, rules, geosite_covers, geoip_nets, iterations)
        item["ms_per_1000"] = ms_per_1000
        item["outbound_hits"] = hits
        item["delta"] = None
        presets.append(item)

    report = {
        "schema": SCHEMA,
        "iterations": iterations,
        "sample_count": len(TYPICAL_SAMPLES),
        "samples": list(TYPICAL_SAMPLES),
        "dat_loaded": {
            "geosite": bool(geosite_covers),
            "geoip": bool(geoip_nets),
        },
        "presets": presets,
    }
    if baseline is not None:
        baseline_info = apply_baseline(report, baseline)
        report["baseline"] = baseline_info
    return report


def normalize_baseline(baseline: dict) -> dict[str, dict]:
    """兼容完整 JSON 报告、preset->stats 映射与扁平列表三种基线。"""
    if isinstance(baseline, list):
        rows = baseline
    elif isinstance(baseline, dict) and isinstance(baseline.get("presets"), list):
        rows = baseline["presets"]
    elif isinstance(baseline, dict) and isinstance(baseline.get("presets"), dict):
        rows = [
            {"preset": key, **value}
            for key, value in baseline["presets"].items()
            if isinstance(value, dict)
        ]
    elif isinstance(baseline, dict):
        rows = [
            {"preset": key, **value}
            for key, value in baseline.items()
            if isinstance(value, dict) and "ms_per_1000" in value
        ]
    else:
        rows = []
    result: dict[str, dict] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = row.get("preset") or row.get("name")
        if isinstance(name, str):
            result[name] = row
    return result


def apply_baseline(report: dict, baseline: dict) -> dict:
    base = normalize_baseline(baseline)
    current_names = set()
    for item in report["presets"]:
        current_names.add(item["preset"])
        previous = base.get(item["preset"])
        if not previous:
            continue
        delta = {}
        for key in METRICS:
            if isinstance(item.get(key), (int, float)) and isinstance(
                    previous.get(key), (int, float)):
                if key == "ms_per_1000":
                    delta[key] = round(item[key] - previous[key], 4)
                    delta["ms_per_1000_pct"] = (
                        round((item[key] - previous[key]) / previous[key] * 100.0, 2)
                        if previous[key] else None
                    )
                else:
                    delta[key] = int(item[key] - previous[key])
        item["delta"] = delta
    return {
        "preset_count": len(base),
        "matched": len(current_names & set(base)),
        "missing_in_current": sorted(set(base) - current_names),
        "missing_in_baseline": sorted(current_names - set(base)),
    }


def _delta_cell(delta: dict | None, key: str, percent: bool = False) -> str:
    if not delta or key not in delta or delta[key] is None:
        return "-"
    value = delta[key]
    if isinstance(value, float):
        text = f"{value:+.4f}"
    else:
        text = f"{value:+d}"
    if percent and delta.get("ms_per_1000_pct") is not None:
        text += f" ({delta['ms_per_1000_pct']:+.2f}%)"
    return text


def format_markdown(report: dict) -> str:
    lines = [
        "# 路由规则性能基准",
        "",
        f"- 模拟次数：{report['iterations']} 次/预设（典型域名/IP 混合样本）",
        "- 耗时：`time.perf_counter()`，折算为 ms/千次",
        f"- dat 加载：geosite={report['dat_loaded']['geosite']}, "
        f"geoip={report['dat_loaded']['geoip']}",
        "",
        "| 预设 | 规则总数 | 域名条目 | IP条目 | 协议条目 | JSON字节 | ms/千次 | "
        "Δ规则 | Δ域名 | ΔIP | Δ协议 | Δ字节 | Δ耗时 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for item in report["presets"]:
        delta = item.get("delta")
        lines.append(
            "| {preset} | {rule_count} | {domain_entries} | {ip_entries} | "
            "{protocol_entries} | {json_bytes} | {ms_per_1000:.4f} | {d_rule} | "
            "{d_domain} | {d_ip} | {d_proto} | {d_bytes} | {d_ms} |".format(
                preset=item["preset"],
                rule_count=item["rule_count"],
                domain_entries=item["domain_entries"],
                ip_entries=item["ip_entries"],
                protocol_entries=item["protocol_entries"],
                json_bytes=item["json_bytes"],
                ms_per_1000=item["ms_per_1000"],
                d_rule=_delta_cell(delta, "rule_count"),
                d_domain=_delta_cell(delta, "domain_entries"),
                d_ip=_delta_cell(delta, "ip_entries"),
                d_proto=_delta_cell(delta, "protocol_entries"),
                d_bytes=_delta_cell(delta, "json_bytes"),
                d_ms=_delta_cell(delta, "ms_per_1000", percent=True),
            )
        )
    if not report["presets"]:
        lines.append("| (未发现路由预设) | - | - | - | - | - | - | - | - | - | - | - | - |")
    baseline = report.get("baseline")
    if baseline:
        lines.extend([
            "",
            f"基线对比：匹配 {baseline['matched']}/{baseline['preset_count']} 个预设"
            + (f"；仅基线存在：{', '.join(baseline['missing_in_current'])}"
               if baseline["missing_in_current"] else "")
            + (f"；仅当前存在：{', '.join(baseline['missing_in_baseline'])}"
               if baseline["missing_in_baseline"] else ""),
        ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="v2rayN 路由规则性能基准")
    parser.add_argument("--repo", default=str(ROOT), help="仓库根目录")
    parser.add_argument("--iterations", type=int, default=1000,
                        help="每个预设模拟匹配次数（默认 1000）")
    parser.add_argument("--geosite", default=None, help="可选 geosite.dat 路径")
    parser.add_argument("--geoip", default=None, help="可选 geoip.dat 路径")
    parser.add_argument("--baseline", default=None,
                        help="基线 JSON（此前 --json 输出）")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    args = parser.parse_args(argv)
    if args.iterations < 1:
        parser.error("--iterations 必须为正整数")
    baseline = None
    if args.baseline:
        try:
            baseline = json.loads(
                Path(args.baseline).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(f"读取基线失败: {args.baseline}: {exc}", file=sys.stderr)
            return 2
    report = benchmark_routing(
        Path(args.repo).resolve(),
        iterations=args.iterations,
        baseline=baseline,
        geosite_path=Path(args.geosite).resolve() if args.geosite else None,
        geoip_path=Path(args.geoip).resolve() if args.geoip else None,
    )
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_markdown(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
