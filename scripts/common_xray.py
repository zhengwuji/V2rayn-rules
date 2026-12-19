#!/usr/bin/env python3
"""Xray / 模板策略公共辅助模块：供 verify_cores.py 与 check_anchors.py 复用。

集中维护三项原两份脚本重复实现的逻辑：
  1. load_json：UTF-8 读取 JSON 并统一抛 ValueError；
  2. load_versions：从仓库根目录 versions.json 读取锁定工具版本；
  3. load_template_strategies：以 v2rayN/template.json 为唯一源头读取
     各预设的 (domainStrategy, finalOutboundTag)；
  4. build_xray_config：把 v2rayN/*.json + dns_v2ray_normal.json 拼装为
     可运行/可校验的最小 Xray 配置（支持可选自定义 hosts 与访问日志）。
"""

from __future__ import annotations

import json
from pathlib import Path

ROUTING_FILES = (
    "whitelist.json",
    "whitelist_noad.json",
    "global.json",
    "blacklist.json",
    "lite_ai.json",
)


def load_json(path: Path):
    """读取 JSON 文件；失败统一抛出 ValueError。"""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - 任何读/解析失败都视为校验失败
        raise ValueError(f"读 {path} 失败: {exc}") from exc


def load_versions(repo: Path) -> dict[str, str]:
    """从仓库根目录 versions.json 读取锁定工具版本。"""
    data = load_json(repo / "versions.json")
    if not isinstance(data, dict):
        raise ValueError("versions.json: 顶层必须是对象")
    for key in ("xray_version", "singbox_version", "singbox_sha256",
                "geodat2srs_ref"):
        val = data.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"versions.json: 缺少或非法字段 {key}")
    return data


def load_template_strategies(repo: Path) -> dict[str, tuple[str, str]]:
    """从 v2rayN/template.json 读各预设的 (domainStrategy, finalOutboundTag)。

    全部路由预设的策略与兜底以 template.json 为唯一源头，不在脚本里手写第二份；
    读不到或缺少任一 ROUTING_FILES 即失败（fail-closed）。
    """
    template = load_json(repo / "v2rayN" / "template.json")
    items = template.get("routingItems")
    if not isinstance(items, list):
        raise ValueError("template.json: routingItems 不是数组")
    by_file: dict[str, tuple[str, str]] = {}
    for item in items:
        url = item.get("url", "")
        fname = url.rsplit("/", 1)[-1] if "/" in url else ""
        strategy = item.get("domainStrategy")
        final_tag = item.get("finalOutboundTag")
        if not fname or strategy not in ("IPOnDemand", "IPIfNonMatch", "AsIs") \
                or final_tag not in ("proxy", "direct", "block"):
            raise ValueError(
                f"template.json: 路由项不完整或策略/兜底非法: {item!r}")
        by_file[fname] = (strategy, final_tag)
    for name in ROUTING_FILES:
        if name not in by_file:
            raise ValueError(f"template.json: 缺少 {name} 对应的路由项")
    return by_file


def build_xray_config(
    repo: Path,
    work_dir: Path,
    routing_name: str,
    domain_strategy: str,
    *,
    port: int = 10808,
    access_log: Path | None = None,
    extra_hosts: dict[str, str] | None = None,
    out_filename: str | None = None,
    enable_sniffing: bool = False,
) -> Path:
    """用路由 JSON + dns_v2ray_normal.json 生成最小可运行 Xray 配置。"""
    fname = routing_name if routing_name.endswith(".json") else f"{routing_name}.json"
    stem = fname[:-len(".json")]
    rules = load_json(repo / "v2rayN" / fname)
    dns = dict(load_json(repo / "v2rayN" / "dns_v2ray_normal.json"))
    if extra_hosts:
        hosts = dict(dns.get("hosts", {}))
        hosts.update(extra_hosts)
        dns["hosts"] = hosts

    xray_rules = []
    for rule in rules:
        item = {"outboundTag": rule["outboundTag"]}
        for key in ("domain", "ip", "port", "network", "protocol"):
            if key in rule:
                item[key] = rule[key]
        xray_rules.append(item)

    inbound: dict = {
        "port": port,
        "listen": "127.0.0.1",
        "protocol": "socks",
        "settings": {"udp": True},
    }
    if enable_sniffing:
        inbound["sniffing"] = {
            "enabled": True,
            "destOverride": ["http", "tls", "quic"],
        }

    log_cfg: dict = {"loglevel": "warning"}
    if access_log is not None:
        log_cfg["access"] = str(access_log)

    config = {
        "log": log_cfg,
        "inbounds": [inbound],
        "outbounds": [
            {"tag": "proxy", "protocol": "freedom"},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": domain_strategy,
            "rules": xray_rules,
        },
        "dns": dns,
    }
    out_name = out_filename or f"xray-test-{stem}.json"
    out = work_dir / out_name
    out.write_text(json.dumps(config, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    return out
