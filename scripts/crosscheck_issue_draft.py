#!/usr/bin/env python3
"""从 crosscheck-report.md 生成周度 GitHub Issue 审核草稿。

只解析报告表格，不联网、不改规则文件。候选缺口按来源数、可信后缀、
字母序排序；全部缺口都只有 1 个来源时自动降级展示 top 并标注低置信。
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
TRUSTED_TLDS = {
    "com", "net", "org", "cn", "edu", "gov", "mil", "int", "io", "co",
    "ai", "app", "dev", "cloud", "tech", "info", "biz", "me", "tv", "cc",
    "us", "uk", "jp", "de", "fr", "ca", "au", "sg", "hk", "tw", "kr",
}
TRUSTED_MULTI_SUFFIXES = {
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.hk", "com.tw", "co.jp", "co.uk", "com.au", "co.kr", "com.sg",
}
TRUSTED_EXACT_DOMAINS = {
    "github.com", "steampowered.com", "steamcontent.com", "apple.com",
    "microsoft.com", "google.com", "cloudflare.com",
}


def normalize_domain(value: str) -> str | None:
    domain = value.strip().strip("`").lower().rstrip(".")
    if not domain or domain.startswith("-") or domain.endswith("-"):
        return None
    if not DOMAIN_RE.match(domain):
        return None
    return domain


def parse_gap_rows(markdown: str) -> list[dict]:
    """解析所有 | 域名 | 来源数 | 来源 | 行，按域名合并来源。"""
    merged: dict[str, dict] = {}
    for line in markdown.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|") or not stripped.endswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) < 2:
            continue
        domain = normalize_domain(cells[0])
        if not domain:
            continue
        try:
            source_count = int(cells[1])
        except ValueError:
            continue
        if source_count < 1:
            continue
        raw_sources = cells[2] if len(cells) >= 3 else ""
        sources = [
            item.strip() for item in re.split(r"[,，、]\s*", raw_sources)
            if item.strip()
        ]
        existing = merged.get(domain)
        if existing is None:
            merged[domain] = {
                "domain": domain,
                "source_count": source_count,
                "sources": sources,
            }
        else:
            existing["source_count"] = max(
                existing["source_count"], source_count)
            for source in sources:
                if source not in existing["sources"]:
                    existing["sources"].append(source)
    return sorted(merged.values(), key=lambda row: row["domain"])


def is_trusted_suffix(domain: str) -> bool:
    if domain in TRUSTED_EXACT_DOMAINS:
        return True
    for suffix in TRUSTED_MULTI_SUFFIXES:
        if domain.endswith("." + suffix):
            return True
    return domain.rsplit(".", 1)[-1] in TRUSTED_TLDS


def confidence_label(row: dict) -> str:
    count = int(row["source_count"])
    trusted = bool(row["trusted"])
    if count >= 2 and trusted:
        return "high"
    if count >= 2:
        return "medium"
    return "low"


def select_candidates(rows: list[dict], min_sources: int = 2,
                      max_items: int = 20) -> dict:
    """筛出候选；若没有达到阈值的行，则降级展示全部行的 top。"""
    if min_sources < 1:
        raise ValueError("min_sources 必须 >= 1")
    if max_items < 1:
        raise ValueError("max_items 必须 >= 1")
    enriched = []
    for row in rows:
        item = dict(row)
        item["trusted"] = is_trusted_suffix(item["domain"])
        item["confidence"] = confidence_label(item)
        enriched.append(item)
    eligible = [
        item for item in enriched if int(item["source_count"]) >= min_sources
    ]
    fallback = not eligible and bool(enriched)
    pool = eligible if eligible else enriched
    pool.sort(key=lambda item: (
        -int(item["source_count"]),
        not item["trusted"],
        item["domain"],
    ))
    selected = pool[:max_items]
    return {
        "total": len(enriched),
        "eligible": len(eligible),
        "min_sources": min_sources,
        "max_items": max_items,
        "fallback": fallback,
        "selected": selected,
    }


def render_issue(selection: dict, report_name: str = "crosscheck-report.md") -> str:
    selected = selection["selected"]
    lines = [
        "# 周度规则缺口审核（crosscheck-report.md）",
        "",
        "> 本 Issue 由 `scripts/crosscheck_issue_draft.py` 从交叉验证报告生成。",
        "> 缺口只作为候选，**不会自动采纳**；请人工核对来源与域名用途后再勾选。",
        "",
        "## 概览",
        "",
        f"- 报告文件：`{report_name}`",
        f"- 表格中解析到的缺口：**{selection['total']}** 个",
        f"- 达到最小来源数（>={selection['min_sources']}）：**{selection['eligible']}** 个",
        f"- 本次展示：**{len(selected)}** 个（上限 {selection['max_items']}）",
    ]
    if selection["fallback"]:
        lines.extend([
            "",
            "> **置信度标注：低。** 当前报告里没有缺口达到 "
            f"`--min-sources={selection['min_sources']}`，"
            "以下按来源数 + 常见可信后缀排序展示 top 候选，仍需人工复核。",
        ])
    lines.extend(["", "## 采纳清单", ""])
    if selected:
        for item in selected:
            lines.append(f"- [ ] domain:{item['domain']}")
    else:
        lines.append("_报告中没有可解析的缺口行。_")
    lines.extend([
        "",
        "## 候选详情",
        "",
        "| 域名 | 出现来源数 | 可信后缀 | 置信度 | 来源 |",
        "| --- | ---: | --- | --- | --- |",
    ])
    for item in selected:
        sources = ", ".join(item.get("sources", [])) or "-"
        trusted = "是" if item["trusted"] else "否"
        lines.append(
            f"| {item['domain']} | {item['source_count']} | {trusted} | "
            f"{item['confidence']} | {sources} |")
    lines.extend([
        "",
        "## 审核说明",
        "",
        "- 单来源缺口置信度有限，建议至少核对一个上游来源与真实解析结果。",
        "- 可信后缀只是排序权重，不代表该域名一定应加入直连规则。",
        "- 勾选后请把确认项同步到 `custom-direct.txt` 或对应个人规则层。",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="从 crosscheck-report.md 生成 GitHub Issue 审核草稿")
    parser.add_argument("--report", default=str(ROOT / "crosscheck-report.md"),
                        help="crosscheck 报告路径")
    parser.add_argument("--out", default=None,
                        help="输出 Markdown 路径（省略则打印到 stdout）")
    parser.add_argument("--min-sources", type=int, default=2,
                        help="候选达到的最小来源数（默认 2）")
    parser.add_argument("--max-items", type=int, default=20,
                        help="最多展示多少个候选（默认 20）")
    args = parser.parse_args(argv)
    report_path = Path(args.report).resolve()
    text = report_path.read_text(encoding="utf-8")
    rows = parse_gap_rows(text)
    selection = select_candidates(
        rows, min_sources=args.min_sources, max_items=args.max_items)
    issue = render_issue(selection, report_name=report_path.name)
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(issue, encoding="utf-8", newline="\n")
        selected = selection["selected"]
        confidence = "低（全部降级展示）" if selection["fallback"] else "按来源数"
        print(
            f"已生成 Issue 草稿: {out_path} "
            f"(候选 {len(selected)}/{selection['total']}，"
            f"阈值 {args.min_sources}，置信度 {confidence})")
    else:
        sys.stdout.write(issue)
    return 0


if __name__ == "__main__":
    sys.exit(main())
