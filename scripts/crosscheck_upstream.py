#!/usr/bin/env python3
"""上游交叉验证：拿三张外部国内域名表，对照 Loyalsoldier geosite.dat。

只报告、不改规则。缺口（外部表有、Loyalsoldier geosite:cn / tld-cn
没有）是否采纳进 custom-direct.txt 由维护者决定，脚本不自动加。
单纯发现缺口退出 0；下载失败或解析失败退出 1（CI 随之不发布）。

覆盖关系按 Shadowrocket 补集编译的办法算：域名 D 被上游覆盖，
当且仅当 D 本身或 D 的任一父后缀出现在上游的 Domain 型条目里，
或 D 恰好等于某个 Full 型条目。Plain 型按子串算，Regex 型无法
比对（只计数、不参与覆盖）。域名一律小写、去行尾点。

外部表：
  v2fly-geolocation-cn —— v2fly/domain-list-community 的
    data/geolocation-cn（裸域名行；include: 行不展开：被 include
    的分类文件本身就是 Loyalsoldier 生成 geosite:cn 的输入，
    缺口检查针对该文件自己的裸域名行）；
  felixonmars-accelerated-domains —— felixonmars/dnsmasq-china-list
    的 accelerated-domains.china.conf（server=/域名/ 行；
    # 注释掉的已停用行不算）；
  acl4ssr-chinadomain —— ACL4SSR 的 Clash/ChinaDomain.list
    （DOMAIN-SUFFIX 按后缀、DOMAIN 按精确；DOMAIN-KEYWORD 与
    IP-CIDR 无法比对为域名，只计数）。

手动规则覆盖检查（同一次运行里做）：custom-direct.txt /
custom-proxy.txt 里的 domain: 条目逐条对照上游分类——直连看
geosite:cn / tld-cn，代理看 geolocation-!cn。已覆盖只打冗余
警告，不阻塞、不自动删；geosite: 分类条目只核对分类存在与否。
"""
import argparse
import hashlib
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_routing import read_custom  # noqa: E402

# (来源名, 下载地址, 文件名, 解析方式)
SOURCES = [
    ("v2fly-geolocation-cn",
     "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/geolocation-cn",
     "geolocation-cn.txt", "v2fly"),
    ("felixonmars-accelerated-domains",
     "https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf",
     "accelerated-domains.china.conf", "felixonmars"),
    ("acl4ssr-chinadomain",
     "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ChinaDomain.list",
     "ChinaDomain.list", "acl4ssr"),
]

DIRECT_CATS = ("cn", "tld-cn")          # 直连对照：上游国内分类
EXTRA_DIRECT_CATS = ("apple-cn", "google-cn")  # 仓库路由已直连的补充分类
PROXY_CATS = ("geolocation-!cn",)       # 代理对照：上游境外分类
TOP_EXAMPLES = 50

# (来源名, GitHub owner, 仓库, 文件路径)：取本次实际下载内容的
# 最近一次提交 SHA，只记录、不锁定版本；API 查不到记 unknown。
SOURCE_COMMITS = {
    "v2fly-geolocation-cn": ("v2fly", "domain-list-community",
                             "data/geolocation-cn"),
    "felixonmars-accelerated-domains": ("felixonmars", "dnsmasq-china-list",
                                        "accelerated-domains.china.conf"),
    "acl4ssr-chinadomain": ("ACL4SSR", "ACL4SSR",
                            "Clash/ChinaDomain.list"),
}


def read_varint(data: bytes, pos: int):
    result = 0
    shift = 0
    while True:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7


def iter_fields(data: bytes, pos: int = 0, end: int | None = None):
    """protobuf 字段迭代器，只处理 varint 与长度分隔两种线型。"""
    end = len(data) if end is None else end
    while pos < end:
        tag, pos = read_varint(data, pos)
        field, wire = tag >> 3, tag & 7
        if wire == 0:
            value, pos = read_varint(data, pos)
            yield field, wire, value
        elif wire == 2:
            length, pos = read_varint(data, pos)
            yield field, wire, data[pos:pos + length]
            pos += length
        else:
            raise ValueError(f"不支持的 protobuf 线型: {wire}")


def parse_geosite(path: Path) -> dict[str, list[tuple[int, str]]]:
    """解析 geosite.dat，返回 {小写分类名: [(类型, 域名), ...]}。

    类型：0 Plain、1 Regex、2 Domain、3 Full。分类名在 dat 里
    是大写（如 CN），Xray 查找时不区分大小写，这里统一小写。
    """
    data = path.read_bytes()
    cats: dict[str, list[tuple[int, str]]] = {}
    for field, wire, value in iter_fields(data):
        if field != 1 or wire != 2:
            raise ValueError(f"geosite.dat 顶层字段异常: field={field} wire={wire}")
        code = None
        domains: list[tuple[int, str]] = []
        for f2, _w2, v2 in iter_fields(value):
            if f2 == 1:
                code = v2.decode("utf-8")
            elif f2 == 2:
                dtype = None
                dval = None
                for f3, _w3, v3 in iter_fields(v2):
                    if f3 == 1:
                        dtype = v3
                    elif f3 == 2:
                        dval = v3.decode("utf-8")
                if dtype is None or dval is None:
                    raise ValueError("geosite.dat 里有缺字段的 Domain 条目")
                domains.append((dtype, dval.lower()))
        if code is None:
            raise ValueError("geosite.dat 里有缺 country_code 的分类")
        cats[code.lower()] = domains
    if not cats:
        raise ValueError(f"geosite.dat 解析出 0 个分类: {path}")
    return cats


class Cover:
    """一个上游分类集合的覆盖判断：Full 精确、Domain 后缀、Plain 子串。"""

    def __init__(self, entries: list[tuple[int, str]]):
        self.full = {v for t, v in entries if t == 3}
        self.domain = {v for t, v in entries if t == 2}
        self.plain = [v for t, v in entries if t == 0]
        self.regex_count = sum(1 for t, _ in entries if t == 1)

    def covered(self, domain: str) -> bool:
        if domain in self.full or domain in self.domain:
            return True
        parts = domain.split(".")
        for i in range(1, len(parts)):
            if ".".join(parts[i:]) in self.domain:
                return True
        return any(p in domain for p in self.plain)


def norm(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def parse_v2fly(text: str) -> tuple[set[str], dict[str, int]]:
    domains: set[str] = set()
    stats = {"lines": 0, "parsed": 0, "skipped_include": 0,
             "skipped_regexp": 0, "skipped_other": 0}
    for raw in text.splitlines():
        stats["lines"] += 1
        line = raw.strip()
        if not line or line.startswith("#"):
            stats["skipped_other"] += 1
            continue
        if line.startswith("include:"):
            stats["skipped_include"] += 1
            continue
        if line.startswith(("regexp:", "keyword:")):
            stats["skipped_regexp"] += 1
            continue
        for prefix in ("full:", "domain:"):
            if line.startswith(prefix):
                line = line[len(prefix):]
                break
        # v2fly 数据行尾常带 " # 注释"（如 "52pojie.cn # 吾爱破解"），
        # 只取第一个空白分隔的 token，注释不算域名的一部分。
        d = norm(line.split()[0]) if line.split() else ""
        if d:
            domains.add(d)
            stats["parsed"] += 1
        else:
            stats["skipped_other"] += 1
    return domains, stats


def parse_felixonmars(text: str) -> tuple[set[str], dict[str, int]]:
    domains: set[str] = set()
    stats = {"lines": 0, "parsed": 0, "skipped_other": 0}
    for raw in text.splitlines():
        stats["lines"] += 1
        line = raw.strip()
        if not line.startswith("server=/"):
            stats["skipped_other"] += 1
            continue
        rest = line[len("server=/"):]
        domain = rest.split("/", 1)[0]
        d = norm(domain)
        if d:
            domains.add(d)
            stats["parsed"] += 1
        else:
            stats["skipped_other"] += 1
    return domains, stats


def parse_acl4ssr(text: str) -> tuple[set[str], dict[str, int]]:
    domains: set[str] = set()
    stats = {"lines": 0, "parsed": 0, "skipped_keyword": 0,
             "skipped_ip": 0, "skipped_other": 0}
    for raw in text.splitlines():
        stats["lines"] += 1
        line = raw.strip()
        if not line or line.startswith("#"):
            stats["skipped_other"] += 1
            continue
        if line.startswith("DOMAIN-SUFFIX,"):
            d = norm(line[len("DOMAIN-SUFFIX,"):].split()[0].split("#")[0])
            if d:
                domains.add(d)
                stats["parsed"] += 1
            else:
                stats["skipped_other"] += 1
        elif line.startswith("DOMAIN,"):
            d = norm(line[len("DOMAIN,"):].split()[0].split("#")[0])
            if d:
                domains.add(d)
                stats["parsed"] += 1
            else:
                stats["skipped_other"] += 1
        elif line.startswith("DOMAIN-KEYWORD,"):
            stats["skipped_keyword"] += 1
        elif line.startswith("IP-CIDR"):
            stats["skipped_ip"] += 1
        else:
            stats["skipped_other"] += 1
    return domains, stats


PARSERS = {"v2fly": parse_v2fly, "felixonmars": parse_felixonmars,
           "acl4ssr": parse_acl4ssr}


def resolve_source_commit(owner: str, repo: str, path: str,
                          token: str | None) -> str:
    """取该文件最近一次提交的 SHA；失败只记 unknown，不阻塞构建。

    注意：API 查询与文件下载之间若上游刚好有新提交，记录的 SHA
    可能比下载内容新一个提交——这是记录精度的边界，不是错误。
    """
    url = (f"https://api.github.com/repos/{owner}/{repo}/commits"
           f"?path={urllib.parse.quote(path)}&per_page=1")
    headers = {"Accept": "application/vnd.github+json",
               "User-Agent": "crosscheck_upstream.py"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=30) as resp:
            commits = json.loads(resp.read().decode("utf-8"))
        if isinstance(commits, list) and commits and commits[0].get("sha"):
            return commits[0]["sha"]
        print(f"警告: 取 {owner}/{repo} {path} 的 commit SHA 返回异常: "
              f"{commits!r}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001
        print(f"警告: 取 {owner}/{repo} {path} 的 commit SHA 失败: {exc}"
              "（记 unknown，不阻塞）", file=sys.stderr)
    return "unknown"


def download(url: str, dest: Path) -> None:
    last_exc = None
    for attempt in range(1, 4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "crosscheck_upstream.py"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                if resp.status != 200:
                    raise ValueError(f"HTTP {resp.status}")
                dest.write_bytes(resp.read())
            return
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            print(f"下载失败（第 {attempt}/3 次）{url}: {exc}", file=sys.stderr)
            time.sleep(2 * attempt)
    raise ValueError(f"下载失败，已重试 3 次: {url}: {last_exc}")


def read_ignore(path: Path) -> set[str]:
    """读取 crosscheck-ignore.txt：已人工审阅拒绝加入直连的域名集合。"""
    if not path.is_file():
        return set()
    ignored: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        ignored.add(norm(line))
    return ignored


def write_step_summary(union_gaps: list[str], gap_sources: dict[str, set[str]],
                       per_source: dict[str, dict], ignored_count: int,
                       custom_covered_count: int, extra_cat_count: int,
                       redundant_count: int) -> None:
    """在 GitHub Actions 环境中将精简审阅摘要写入 GITHUB_STEP_SUMMARY。"""
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    lines = [
        "### 上游交叉验证摘要",
        "",
        f"- 待审阅净缺口（去重）：**{len(union_gaps)}** 个",
        f"- 已自动过滤：手动直连覆盖 {custom_covered_count} 个、"
        f"`apple-cn`/`google-cn` 覆盖 {extra_cat_count} 个、"
        f"忽略清单过滤 {ignored_count} 个",
        f"- 手动规则冗余提醒：{redundant_count} 条",
        "",
        "| 来源 | 解析域名数 | 净缺口数 |",
        "|---|---:|---:|",
    ]
    for name, info in per_source.items():
        lines.append(f"| {name} | {info['domains']} | {info['gaps']} |")
    if union_gaps:
        lines += ["", "Top 10 待审缺口：", ""]
        for d in union_gaps[:10]:
            lines.append(f"- `{d}` ({', '.join(sorted(gap_sources[d]))})")
    lines.append("")
    with open(summary_path, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def check_custom(entries: list[str], direct: Cover, proxy: Cover,
                 cats: dict, direction: str) -> list[dict]:
    """逐条检查手动规则与上游的覆盖关系，只提醒、不阻塞、不删。"""
    rows = []
    for entry in entries:
        if entry.startswith("geosite:"):
            cat = entry[len("geosite:"):].lower()
            rows.append({"entry": entry, "kind": "分类条目",
                         "result": "上游分类存在" if cat in cats else "上游分类不存在",
                         "note": ""})
            continue
        domain = norm(entry[len("domain:"):])
        in_direct = direct.covered(domain)
        in_proxy = proxy.covered(domain)
        if direction == "direct":
            if in_direct:
                result, note = "冗余", "上游 geosite:cn / tld-cn 已直连，手动规则可留可删"
            elif in_proxy:
                result, note = "与上游相反", "上游 geolocation-!cn 走代理，手动规则翻为直连"
            else:
                result, note = "上游无收录", "上游两边都没收录，手动规则是唯一判定"
        else:
            if in_proxy:
                result, note = "冗余", "上游 geolocation-!cn 已代理，手动规则可留可删"
            elif in_direct:
                result, note = "与上游相反", "上游 geosite:cn / tld-cn 走直连，手动规则翻为代理"
            else:
                result, note = "上游无收录", "上游两边都没收录，手动规则是唯一判定"
        rows.append({"entry": entry, "kind": "域名条目", "result": result, "note": note})
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description="上游交叉验证（只报告，不改规则）")
    parser.add_argument("--geosite-dat", required=True, help="Loyalsoldier geosite.dat 路径")
    parser.add_argument("--repo-root", default=None, help="仓库根目录（默认取脚本所在的上级）")
    parser.add_argument("--out", default=None, help="报告写到哪（默认仓库根目录 crosscheck-report.md）")
    parser.add_argument("--sources-dir", default=None,
                        help="外部表已下载好的目录（不传则现下载到临时目录）")
    args = parser.parse_args()

    root = Path(args.repo_root) if args.repo_root else Path(__file__).resolve().parent.parent
    geosite_dat = Path(args.geosite_dat)
    out = Path(args.out) if args.out else root / "crosscheck-report.md"
    if not geosite_dat.is_file():
        print(f"找不到 geosite.dat: {geosite_dat}", file=sys.stderr)
        return 1

    # 1. 解析上游 dat
    cats = parse_geosite(geosite_dat)
    for cat in list(DIRECT_CATS) + list(PROXY_CATS):
        if cat not in cats:
            print(f"geosite.dat 里没有 {cat} 分类", file=sys.stderr)
            return 1
    direct_entries = [e for cat in DIRECT_CATS for e in cats[cat]]
    extra_direct_entries = [e for cat in EXTRA_DIRECT_CATS
                            for e in cats.get(cat, ())]
    proxy_entries = [e for cat in PROXY_CATS for e in cats[cat]]
    direct = Cover(direct_entries)
    extra_direct = Cover(extra_direct_entries)
    proxy = Cover(proxy_entries)
    tld_only = ({v for t, v in cats["tld-cn"] if t == 2}
                - {v for t, v in cats["cn"] if t == 2})
    dat_sha = hashlib.sha256(geosite_dat.read_bytes()).hexdigest()
    print(f"geosite.dat: {len(cats)} 个分类，"
          f"cn/tld-cn 共 {len(direct_entries)} 条（含 Regex {direct.regex_count} 条，"
          f"不参与覆盖判断），geolocation-!cn {len(proxy_entries)} 条")

    # 预先读取手动规则与忽略清单，用于排除已采纳/已审阅域名
    custom_direct = read_custom(root / "custom-direct.txt")
    custom_proxy = read_custom(root / "custom-proxy.txt")
    custom_direct_entries: list[tuple[int, str]] = []
    for entry in custom_direct:
        if entry.startswith("domain:"):
            custom_direct_entries.append((2, norm(entry[len("domain:"):])))
        elif entry.startswith("full:"):
            custom_direct_entries.append((3, norm(entry[len("full:"):])))
        elif entry.startswith("geosite:"):
            cat_name = entry[len("geosite:"):].split("@")[0]
            custom_direct_entries.extend(cats.get(cat_name, ()))
    custom_direct_cover = Cover(custom_direct_entries)
    ignored_domains = read_ignore(root / "crosscheck-ignore.txt")

    # 2. 取外部表（下载或用现成目录）
    import tempfile
    tmp = None
    sources_dir = Path(args.sources_dir) if args.sources_dir else None
    if sources_dir is None:
        tmp = tempfile.TemporaryDirectory()
        sources_dir = Path(tmp.name)
        for name, url, _fname, _kind in SOURCES:
            try:
                download(url, sources_dir / _fname)
            except ValueError as exc:
                print(f"crosscheck: 失败: {exc}", file=sys.stderr)
                return 1
    per_source: dict[str, dict] = {}
    gap_sources: dict[str, set[str]] = {}
    filtered_by_custom: set[str] = set()
    filtered_by_extra: set[str] = set()
    filtered_by_ignore: set[str] = set()
    for name, _url, fname, kind in SOURCES:
        path = sources_dir / fname
        if not path.is_file():
            print(f"crosscheck: 失败: 外部表缺失: {path}", file=sys.stderr)
            return 1
        domains, stats = PARSERS[kind](path.read_text(encoding="utf-8", errors="replace"))
        raw_gaps = {d for d in domains if not direct.covered(d)}
        gaps: set[str] = set()
        for d in raw_gaps:
            if custom_direct_cover.covered(d):
                filtered_by_custom.add(d)
                continue
            if extra_direct.covered(d):
                filtered_by_extra.add(d)
                continue
            if d in ignored_domains:
                filtered_by_ignore.add(d)
                continue
            gaps.add(d)
        per_source[name] = {"domains": len(domains), "gaps": len(gaps),
                            "stats": stats, "gap_set": gaps}
        for d in gaps:
            gap_sources.setdefault(d, set()).add(name)
        print(f"{name}: 解析 {len(domains)} 个域名，净缺口 {len(gaps)} 个"
              f"（原始缺口 {len(raw_gaps)} 个）")

    # 2b. 三张外部表本次实际取到的 commit SHA（只记录，不锁定版本）。
    token = os.environ.get("GH_TOKEN")
    source_versions: dict[str, str] = {}
    for name, (owner, repo, path) in SOURCE_COMMITS.items():
        source_versions[name] = resolve_source_commit(owner, repo, path,
                                                      token)
        print(f"{name}: 最近提交 {source_versions[name]}")

    # 3. 手动规则覆盖检查
    custom_rows = (check_custom(custom_direct, direct, proxy, cats, "direct")
                   + check_custom(custom_proxy, direct, proxy, cats, "proxy"))
    redundant = [r for r in custom_rows if r["result"] == "冗余"]
    for row in redundant:
        print(f"冗余警告: {row['entry']} —— {row['note']}（不阻塞、不自动删）")

    # 4. 写报告（不含易变时间戳，确保内容未变时零 diff、不污染 git 历史）
    union_gaps = sorted(gap_sources, key=lambda d: (-len(gap_sources[d]), d))
    lines = [
        "# 上游交叉验证报告",
        "",
        f"geosite.dat SHA256：`{dat_sha}`。",
        "来源版本："
        f"v2fly-geolocation-cn={source_versions['v2fly-geolocation-cn']} "
        "felixonmars-accelerated-domains="
        f"{source_versions['felixonmars-accelerated-domains']} "
        f"acl4ssr-chinadomain={source_versions['acl4ssr-chinadomain']}",
        "三张外部国内域名表对照 Loyalsoldier `geosite:cn` / `tld-cn`"
        "（并自动排除 `custom-direct.txt`、`apple-cn`/`google-cn` 及 "
        "`crosscheck-ignore.txt` 已处理域名）：",
        "在外部表里、但上述直连规则均未覆盖的叫净缺口。**缺口只报告、不自动采纳**，",
        "是否加进 `custom-direct.txt` 或 `crosscheck-ignore.txt` 由维护者决定。",
        "",
        "## 缺口统计",
        "",
        "| 来源 | 解析域名数 | 净缺口数 |",
        "|---|---:|---:|",
    ]
    for name, info in per_source.items():
        lines.append(f"| {name} | {info['domains']} | {info['gaps']} |")
    lines += [
        "",
        f"三表合计缺口（去重）：**{len(union_gaps)}** 个。",
        f"（已自动排除：手动直连覆盖 {len(filtered_by_custom)} 个、"
        f"`apple-cn`/`google-cn` 覆盖 {len(filtered_by_extra)} 个、"
        f"忽略清单过滤 {len(filtered_by_ignore)} 个。）",
        "按出现在几张表里分："
        f"{sum(1 for d in union_gaps if len(gap_sources[d]) == 3)} 个在三张表里都有，"
        f"{sum(1 for d in union_gaps if len(gap_sources[d]) == 2)} 个在两张表里，"
        f"{sum(1 for d in union_gaps if len(gap_sources[d]) == 1)} 个只在一张表里。",
        "",
        "## 来源版本",
        "",
        "本次实际取到的三张外部表的最近提交（只记录，不锁定版本；",
        "API 查询与文件下载之间若上游刚好有新提交，记录的 SHA 可能",
        "比下载内容新一个提交）。",
        "",
        "| 来源 | 文件路径 | 最近提交 |",
        "|---|---|---|",
        "| v2fly-geolocation-cn | v2fly/domain-list-community 的 data/geolocation-cn | "
        f"`{source_versions['v2fly-geolocation-cn']}` |",
        "| felixonmars-accelerated-domains | felixonmars/dnsmasq-china-list 的 accelerated-domains.china.conf | "
        f"`{source_versions['felixonmars-accelerated-domains']}` |",
        "| acl4ssr-chinadomain | ACL4SSR/ACL4SSR 的 Clash/ChinaDomain.list | "
        f"`{source_versions['acl4ssr-chinadomain']}` |",
        "",
        "## 缺口例子（前 50 个，按出现来源数、再按字母排序）",
        "",
        "| 域名 | 来源数 | 来源 |",
        "|---|---:|---|",
    ]
    for d in union_gaps[:TOP_EXAMPLES]:
        srcs = sorted(gap_sources[d])
        lines.append(f"| {d} | {len(srcs)} | {', '.join(srcs)} |")
    lines += [
        "",
        "## 手动规则覆盖检查",
        "",
        "只提醒、不阻塞、不自动删。冗余指上游分类已经给了同样的判定，",
        "手动规则留着也无害；“与上游相反”是手动规则特意翻转了上游判定；",
        "“上游无收录”指两边都没收录，手动规则是唯一判定。",
        "",
        "| 手动规则 | 类型 | 结论 | 说明 |",
        "|---|---|---|---|",
    ]
    for row in custom_rows:
        lines.append(f"| {row['entry']} | {row['kind']} | {row['result']} | {row['note']} |")
    lines += [
        "",
        "## 方法",
        "",
        "域名归一化：小写、去行尾点、去 `full:` / `domain:` 前缀；",
        "行尾 `# 注释`去掉，只取第一个空白分隔的 token；",
        "注释、空行、`include:` 行、正则与关键词条目不计入域名集合。",
        "覆盖判定：域名本身或任一父后缀在上游 Domain 型条目里，或恰好",
        "等于某个 Full 型条目，即算覆盖；上游 Regex 型条目（cn 侧 "
        f"{direct.regex_count} 条）无法比对，不参与判定。直连对照用",
        "`geosite:cn` + `tld-cn` 的并集；代理对照用 `geolocation-!cn`。",
        f"本次 dat 里 tld-cn 的 Domain 条目有 {len(tld_only)} 条不在 cn 里。",
        "",
    ]
    out.write_text("\n".join(lines), encoding="utf-8")
    write_step_summary(
        union_gaps, gap_sources, per_source,
        len(filtered_by_ignore), len(filtered_by_custom),
        len(filtered_by_extra), len(redundant),
    )
    print(f"净缺口合计（去重）: {len(union_gaps)} 个；冗余警告 {len(redundant)} 条；"
          f"报告已写到 {out}")
    if tmp is not None:
        tmp.cleanup()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError) as exc:
        print(f"crosscheck: 失败: {exc}", file=sys.stderr)
        sys.exit(1)
