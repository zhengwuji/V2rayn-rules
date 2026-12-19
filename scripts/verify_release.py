#!/usr/bin/env python3
"""O4 独立验证器：只读线上已发布产物，裁决成品本身对不对。

严格独立：不 import 仓库里任何其他脚本；protobuf 解析是这里
自己写的最小实现（约 40 行），只用标准库 + urllib。

查七件事：
  1. 最新 Release 的 geoip.dat / geosite.dat（跟随重定向下载，
     用同 Release 的 .sha256sum 校验）能下载且哈希对得上；
  2. Release 的 manifest.json 与 release 分支的 manifest.json
     比对 geoip_sha256 / geosite_sha256 / build_hash 等字段；
     另核对 source_hash、repo_commit、geodat2srs_ref、Xray /
     sing-box 版本、crosscheck_gaps（各与独立来源比对），
     upstream_tag 只要求非空（缺失时只提示、不拦，旧版
     Release 还没有这个字段）；
  2b. build_hash 重算：按 build_hash.py 的算法，从线上 Raw
     main 的 v2rayN/*.json 内容 + scripts/*.py 与 tests/* 内容
     + build.yml 的工具版本重算，再比对 manifest.build_hash
     （Release 与分支两份都比）；重算函数是本文件独立实现，
     不 import build_hash.py；
  3. 路由 JSON 引用的每个 geosite:/geoip: 分类在 dat 里存在；
  4. GitHub API 列出 release 分支 sing-box/rule-set-geosite/ 与
     rule-set-geoip/ 的文件清单，核对使用分类（动态收集）的 .srs 都在
     （其余分类只计数）；对使用分类的 .srs 用 Range 请求取前
     4 字节核对 SRS 魔数；
  5. template 的 version 非空，且全部五项（智能分流 / 智能分流-无广告 /
      全局代理 / 仅代理被墙 / 极简AI开发）的 url 一一指向刚取到的
      五个路由文件；manifest 哈希与实际文件一致。
  锚点抽查（可选 --xray）：给了就用线上 whitelist.json + 线上
  dat 跑 tests/anchors.json 的子集——只跑 domain: 条目锚点，
  不跑 resolve_to 与 IP 锚点，因为线上验证只关心“线上路由文件
  对公开域名的判定”，固定解析的合成域名与裸 IP 不属于线上
  路由文件本身的行为，留给构建内锚点（check_anchors.py）验；
  没给 --xray 就跳过锚点部分并打印提示，但前面几项失败仍退出非零。

用法：
  python3 scripts/verify_release.py
  python3 scripts/verify_release.py --release-tag 202612091244
  python3 scripts/verify_release.py --xray ./tools/xray
  python3 scripts/verify_release.py --routing-dir /tmp/tampered-routing
"""

import argparse
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

SRS_MAGIC = b"SRS\x01"
ROUTING_FILES = (
    "whitelist.json",
    "whitelist_noad.json",
    "global.json",
    "blacklist.json",
    "lite_ai.json",
)
DNS_FILES = ("dns_v2ray_normal.json", "dns_singbox_normal.json",
             "tun_singbox_dns.json")
EXTRA_V2RAYN_FILES = ("v2ray.json", "sing_box.json", "simple_dns.json")
# 与 scripts/build_hash.py 同步的构建指纹文件白名单（独立定义，不 import）
BUILD_CODE_ALLOWLIST = frozenset({
    "rules/complement-registry.json",
    "scripts/build_hash.py",
    "scripts/build_offline_bundle.py",
    "scripts/build_routing.py",
    "scripts/check_anchors.py",
    "scripts/check_category_counts.py",
    "scripts/common_xray.py",
    "scripts/merge_geosite.py",
    "scripts/verify_cores.py",
    "tests/anchors.json",
    "versions.json",
})
USER_AGENT = "verify_release.py"
ANCHOR_LOG_RE = re.compile(r"accepted (?:tcp|udp):(\S+?):(\d+) "
                           r"\[(direct|proxy|block)\]")


def fail(msg: str) -> None:
    print(f"verify_release.py: 失败: {msg}", file=sys.stderr)


# --- 最小 protobuf 解析（本文件自己写，不复用仓库任何脚本） ---

def _read_varint(data: bytes, pos: int):
    result = 0
    shift = 0
    while True:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7


def _iter_fields(data: bytes, pos: int = 0, end: int | None = None):
    end = len(data) if end is None else end
    while pos < end:
        tag, pos = _read_varint(data, pos)
        field, wire = tag >> 3, tag & 7
        if wire == 0:
            value, pos = _read_varint(data, pos)
            yield field, wire, value
        elif wire == 2:
            length, pos = _read_varint(data, pos)
            yield field, wire, data[pos:pos + length]
            pos += length
        else:
            raise ValueError(f"不支持的 protobuf 线型: {wire}")


def parse_geosite(data: bytes) -> dict[str, list[tuple[int, str]]]:
    """geosite.dat -> {小写分类名: [(类型, 域名), ...]}。类型 2 Domain、3 Full。"""
    cats: dict[str, list[tuple[int, str]]] = {}
    for field, wire, value in _iter_fields(data):
        if field != 1 or wire != 2:
            raise ValueError(f"geosite.dat 顶层字段异常: field={field} wire={wire}")
        code = None
        domains: list[tuple[int, str]] = []
        for f2, _w2, v2 in _iter_fields(value):
            if f2 == 1:
                code = v2.decode("utf-8")
            elif f2 == 2:
                dtype = None
                dval = None
                for f3, _w3, v3 in _iter_fields(v2):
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
        raise ValueError("geosite.dat 解析出 0 个分类")
    return cats


def parse_geoip(data: bytes) -> dict[str, int]:
    """geoip.dat -> {小写分类名: CIDR 条数}（只计数，不展开地址）。"""
    cats: dict[str, int] = {}
    for field, wire, value in _iter_fields(data):
        if field != 1 or wire != 2:
            raise ValueError(f"geoip.dat 顶层字段异常: field={field} wire={wire}")
        code = None
        count = 0
        for f2, _w2, v2 in _iter_fields(value):
            if f2 == 1:
                code = v2.decode("utf-8")
            elif f2 == 2:
                count += 1
        if code is None:
            raise ValueError("geoip.dat 里有缺 country_code 的分类")
        cats[code.lower()] = count
    if not cats:
        raise ValueError("geoip.dat 解析出 0 个分类")
    return cats


# --- HTTP 小工具 ---

def http_get(url: str, headers: dict | None = None,
             timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except urllib.error.HTTPError as exc:
        raise ValueError(f"下载失败 HTTP {exc.code}: {url}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ValueError(f"下载失败: {url}: {exc}") from exc


def http_get_prefix(url: str, n: int, headers: dict | None = None,
                    timeout: int = 60) -> bytes:
    """只读响应的前 n 字节就关掉：即使服务端忽略 Range 返回整个
    文件，也不会把几 MB 的 .srs 全下载下来。"""
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read(n)
    except urllib.error.HTTPError as exc:
        raise ValueError(f"下载失败 HTTP {exc.code}: {url}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ValueError(f"下载失败: {url}: {exc}") from exc


def github_api(url: str, token: str | None) -> object:
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw = http_get(url, headers=headers)
    try:
        return json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"GitHub API 返回的不是 JSON: {url}: {exc}") from exc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- build_hash 重算（与 scripts/build_hash.py 同算法，独立实现） ---

def compute_build_hash(v2rayn_files: dict[str, bytes],
                       code_files: dict[str, bytes],
                       geodat2srs_ref: str, xray_version: str,
                       singbox_version: str) -> str:
    """按 build_hash.compute 的顺序重算：v2rayN 文件按裸文件名排序
    （名 + \\0 + 内容 + \\0），再 scripts/*.py 与 tests/* 按相对
    路径排序（相对路径 + \\0 + 内容 + \\0），最后三个版本字段。

    v2rayn_files: {裸文件名: 内容}；code_files: {相对路径: 内容}，
    如 "scripts/build_routing.py"、"tests/anchors.json"。
    """
    digest = hashlib.sha256()
    for name in sorted(v2rayn_files):
        digest.update(name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(v2rayn_files[name])
        digest.update(b"\0")
    for rel in sorted(code_files):
        digest.update(rel.encode("utf-8"))
        digest.update(b"\0")
        digest.update(code_files[rel])
        digest.update(b"\0")
    for field in (geodat2srs_ref, xray_version, singbox_version):
        digest.update(field.encode("utf-8"))
        digest.update(b"\0")
    return digest.hexdigest()


def parse_workflow_env(build_yml_text: str) -> dict[str, str]:
    """从 build.yml 文本读 env 块的三个工具版本字段。

    只匹配行首（可缩进）的 `KEY: value` 形式，run 块里出现的
    `$XRAY_VERSION` 这类引用不会被误认；值两边的引号去掉。
    """
    env: dict[str, str] = {}
    for key in ("GEODAT2SRS_REF", "XRAY_VERSION", "SINGBOX_VERSION"):
        m = re.search(rf"(?m)^[ \t]*{key}:[ \t]*[\"']?([0-9A-Za-z._-]+)[\"']?[ \t]*$",
                      build_yml_text)
        if m:
            env[key] = m.group(1)
    return env


# --- 收集路由/DNS 引用的分类（本文件自己写） ---

def collect_categories(routing: dict[str, object],
                       dns_files: dict[str, object]
                       ) -> tuple[set[str], set[str]]:
    geosite: set[str] = set()
    geoip: set[str] = set()

    def add_domain(entry: str) -> None:
        if entry.startswith("geosite:"):
            geosite.add(entry[len("geosite:"):].split("@")[0])

    def add_ip(entry: str) -> None:
        if entry.startswith("geoip:"):
            name = entry[len("geoip:"):].split("@")[0]
            if not name.startswith("!"):
                geoip.add(name)

    for name in ROUTING_FILES:
        rules = routing[name]
        if not isinstance(rules, list):
            raise ValueError(f"{name}: 顶层不是数组")
        for rule in rules:
            for entry in rule.get("domain", []):
                add_domain(entry)
            for entry in rule.get("ip", []):
                add_ip(entry)
    dns_xray = dns_files["dns_v2ray_normal.json"]
    for server in dns_xray.get("servers", []):
        if isinstance(server, dict):
            for entry in server.get("domains", []):
                add_domain(entry)
            for entry in server.get("expectIPs", []):
                add_ip(entry)
    for name in ("dns_singbox_normal.json", "tun_singbox_dns.json"):
        for rule in dns_files[name].get("rules", []):
            for stem in rule.get("rule_set", []):
                if stem.startswith("geosite-"):
                    geosite.add(stem[len("geosite-"):])
                elif stem.startswith("geoip-"):
                    geoip.add(stem[len("geoip-"):])
                else:
                    raise ValueError(f"sing-box DNS rule_set 词干无法识别: {stem!r}")
    if not geosite and not geoip:
        raise ValueError("一个分类都没收集到，收集逻辑可能已失效")
    return geosite, geoip


# --- 锚点抽查（线上子集，本文件自己跑 Xray） ---

def run_anchor_subset(xray_bin: Path, asset_dir: Path,
                      whitelist: list, dns: dict, anchors_path: Path
                      ) -> list[str]:
    """只跑 domain: 条目锚点（不跑 resolve_to 与 IP 锚点，见模块 docstring）。"""
    anchors = json.loads(anchors_path.read_text(encoding="utf-8"))
    if isinstance(anchors, dict):
        anchors = anchors["anchors"]
    subset = [a for a in anchors
              if a.get("kind", "domain") == "domain"
              and not a.get("resolve_to")
              and a.get("routing", "whitelist") == "whitelist"]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    xray_rules = []
    for rule in whitelist:
        item = {"outboundTag": rule["outboundTag"]}
        for key in ("domain", "ip", "port", "network", "protocol"):
            if key in rule:
                item[key] = rule[key]
        xray_rules.append(item)
    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="verify-release-anchors-") as work_str:
        work = Path(work_str)
        config = {
            "log": {"loglevel": "warning",
                    "access": str(work / "access.log")},
            "inbounds": [{"port": port, "listen": "127.0.0.1",
                          "protocol": "socks", "settings": {"udp": True}}],
            "outbounds": [{"tag": "proxy", "protocol": "freedom"},
                          {"tag": "direct", "protocol": "freedom"},
                          {"tag": "block", "protocol": "blackhole"}],
            "routing": {"domainStrategy": "IPOnDemand", "rules": xray_rules},
            "dns": dns,
        }
        cfg_path = work / "xray.json"
        cfg_path.write_text(json.dumps(config, ensure_ascii=False, indent=2),
                            encoding="utf-8")
        env = dict(os.environ)
        env["XRAY_LOCATION_ASSET"] = str(asset_dir)
        log_path = work / "access.log"
        proc = subprocess.Popen([str(xray_bin), "run", "-c", str(cfg_path)],
                                env=env, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        try:
            deadline = time.time() + 20
            while time.time() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        break
                except OSError:
                    time.sleep(0.25)
            else:
                return [f"Xray 20 秒内未在 127.0.0.1:{port} 上监听"]
            for anchor in subset:
                domain = anchor["domain"]
                expect = anchor["expect"]
                offset = log_path.stat().st_size if log_path.is_file() else 0
                subprocess.run(["curl", "-sS", "--socks5-hostname",
                                f"127.0.0.1:{port}", "--max-time", "15",
                                "-o", "/dev/null", f"http://{domain}/"],
                               capture_output=True, text=True, timeout=30)
                time.sleep(0.3)
                lines = []
                if log_path.is_file():
                    lines = (log_path.read_bytes()[offset:]
                             .decode("utf-8", errors="replace").splitlines())
                tag = None
                for line in lines:
                    m = ANCHOR_LOG_RE.search(line)
                    if m and m.group(1).lower() == domain.lower():
                        tag = m.group(3)
                if tag != expect:
                    failures.append(
                        f"锚点 {domain}: 期望 {expect}，实际 {tag}")
                else:
                    print(f"  锚点通过: {domain} -> {tag}")
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)
    print(f"锚点抽查: {len(subset) - len(failures)}/{len(subset)} 条通过")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description="独立验证线上已发布产物")
    parser.add_argument("--repo", default="zhengwuji/V2rayn-rules",
                        help="GitHub 仓库 owner/name")
    parser.add_argument("--release-tag", default=None,
                        help="指定 Release tag（默认最新 Release）")
    parser.add_argument("--routing-dir", default=None,
                        help="本地路由 JSON 目录（默认从 Raw 取线上文件）")
    parser.add_argument("--xray", default=None, help="Xray 可执行文件（可选）")
    parser.add_argument("--anchors", default="tests/anchors.json",
                        help="锚点文件（默认仓库检出里的 tests/anchors.json）")
    parser.add_argument("--github-token", default=None,
                        help="GitHub API token（默认读 GH_TOKEN 环境变量）")
    args = parser.parse_args()

    token = args.github_token or os.environ.get("GH_TOKEN")
    repo = args.repo
    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"[{'PASS' if ok else 'FAIL'}] {label}"
              + (f": {detail}" if detail else ""))
        if not ok:
            failures.append(label + (f": {detail}" if detail else ""))

    try:
        with tempfile.TemporaryDirectory(prefix="verify-release-") as tmp:
            asset_dir = Path(tmp)
            if args.release_tag:
                base = (f"https://github.com/{repo}/releases/download/"
                        f"{args.release_tag}")
                tag = args.release_tag
            else:
                base = (f"https://github.com/{repo}/releases/latest/download")
                tag = "latest"
            # 1. 最新 Release 的 dat：跟随重定向下载 + .sha256sum 校验。
            dats: dict[str, bytes] = {}
            for name in ("geoip.dat", "geosite.dat"):
                dats[name] = http_get(f"{base}/{name}")
                (asset_dir / name).write_bytes(dats[name])
                want = http_get(f"{base}/{name}.sha256sum").decode(
                    "utf-8").split()[0]
                actual = sha256_hex(dats[name])
                check(f"Release {name} SHA256 校验", want == actual,
                      f"期望 {want} / 实际 {actual}")
            geosite = parse_geosite(dats["geosite.dat"])
            geoip = parse_geoip(dats["geoip.dat"])
            print(f"线上 dat: geosite {len(geosite)} 个分类，"
                  f"geoip {len(geoip)} 个分类")

            # 2. Release 与 release 分支的 manifest 比对。
            release_manifest = json.loads(
                http_get(f"{base}/manifest.json").decode("utf-8"))
            branch_manifest = json.loads(http_get(
                "https://raw.githubusercontent.com/"
                f"{repo}/release/manifest.json").decode("utf-8"))
            for key in ("geoip_sha256", "geosite_sha256", "build_hash",
                        "geodat2srs_ref", "xray_version", "singbox_version",
                        "crosscheck_gaps", "repo_commit", "upstream_tag"):
                check(f"manifest 一致: {key}",
                      release_manifest.get(key) == branch_manifest.get(key),
                      f"Release {release_manifest.get(key)} / "
                      f"分支 {branch_manifest.get(key)}")
            check("manifest geoip_sha256 与实际 geoip.dat 一致",
                  release_manifest.get("geoip_sha256")
                  == sha256_hex(dats["geoip.dat"]))
            check("manifest geosite_sha256 与实际 geosite.dat 一致",
                  release_manifest.get("geosite_sha256")
                  == sha256_hex(dats["geosite.dat"]))

            # 3. 路由 JSON 与 DNS 文件（线上 Raw，或本地 --routing-dir）。
            # 同时留一份原始字节，供后面的 build_hash 重算用。
            raw_main = f"https://raw.githubusercontent.com/{repo}/main/v2rayN"
            routing: dict[str, object] = {}
            dns_files: dict[str, object] = {}
            v2rayn_raw: dict[str, bytes] = {}
            if args.routing_dir:
                rdir = Path(args.routing_dir)
                for name in ROUTING_FILES + ("template.json",):
                    raw = (rdir / name).read_bytes()
                    v2rayn_raw[name] = raw
                    routing[name] = json.loads(raw.decode("utf-8"))
                # DNS 文件仍从线上取（--routing-dir 只替换路由文件）。
                for name in DNS_FILES + EXTRA_V2RAYN_FILES:
                    raw = http_get(f"{raw_main}/{name}")
                    v2rayn_raw[name] = raw
                    if name in DNS_FILES:
                        dns_files[name] = json.loads(raw.decode("utf-8"))
            else:
                for name in (ROUTING_FILES + ("template.json",) + DNS_FILES
                             + EXTRA_V2RAYN_FILES):
                    raw = http_get(f"{raw_main}/{name}")
                    v2rayn_raw[name] = raw
                    if name in ROUTING_FILES + ("template.json",):
                        routing[name] = json.loads(raw.decode("utf-8"))
                    elif name in DNS_FILES:
                        dns_files[name] = json.loads(raw.decode("utf-8"))

            # 2b. manifest 字段核对（独立来源）与 build_hash 重算。
            build_yml = http_get(
                "https://raw.githubusercontent.com/"
                f"{repo}/main/.github/workflows/build.yml").decode("utf-8")
            env = parse_workflow_env(build_yml)
            for key in ("GEODAT2SRS_REF", "XRAY_VERSION", "SINGBOX_VERSION"):
                check(f"build.yml env 有 {key}", key in env,
                      f"值={env.get(key)!r}")
            sha40 = re.compile(r"[0-9a-f]{40}")
            check("manifest geodat2srs_ref 是 40 位十六进制",
                  bool(sha40.fullmatch(
                      str(release_manifest.get("geodat2srs_ref") or ""))),
                  f"值={release_manifest.get('geodat2srs_ref')!r}")
            check("manifest geodat2srs_ref 与 build.yml 一致",
                  release_manifest.get("geodat2srs_ref")
                  == env.get("GEODAT2SRS_REF"))
            check("manifest xray_version 与 build.yml 一致",
                  release_manifest.get("xray_version")
                  == env.get("XRAY_VERSION"),
                  f"manifest {release_manifest.get('xray_version')!r} / "
                  f"build.yml {env.get('XRAY_VERSION')!r}")
            check("manifest singbox_version 与 build.yml 一致",
                  release_manifest.get("singbox_version")
                  == env.get("SINGBOX_VERSION"),
                  f"manifest {release_manifest.get('singbox_version')!r} / "
                  f"build.yml {env.get('SINGBOX_VERSION')!r}")
            repo_commit = str(release_manifest.get("repo_commit") or "")
            check("manifest repo_commit 是 40 位十六进制",
                  bool(sha40.fullmatch(repo_commit)),
                  f"值={repo_commit!r}")
            if sha40.fullmatch(repo_commit):
                try:
                    commit = github_api(
                        f"https://api.github.com/repos/{repo}/commits/"
                        f"{repo_commit}", token)
                    check("manifest repo_commit 在 GitHub 上存在",
                          isinstance(commit, dict)
                          and commit.get("sha") == repo_commit)
                except ValueError as exc:
                    check("manifest repo_commit 在 GitHub 上存在", False,
                          str(exc))
            source_hash = release_manifest.get("source_hash") or {}
            check("manifest source_hash.geoip_dat 与实际 geoip.dat 一致",
                  source_hash.get("geoip_dat")
                  == sha256_hex(dats["geoip.dat"]))
            check("manifest source_hash.geosite_dat 与实际 geosite.dat 一致",
                  source_hash.get("geosite_dat")
                  == sha256_hex(dats["geosite.dat"]))
            report = http_get(
                "https://raw.githubusercontent.com/"
                f"{repo}/main/crosscheck-report.md").decode("utf-8")
            m_gaps = re.search(
                r"三表合计缺口（去重）：\*\*(\d+)\*\*", report)
            gaps = int(m_gaps.group(1)) if m_gaps else None
            check("crosscheck-report.md 能读出缺口数",
                  gaps is not None, f"读到 {gaps}")
            check("manifest crosscheck_gaps 是非负整数",
                  isinstance(release_manifest.get("crosscheck_gaps"), int)
                  and release_manifest.get("crosscheck_gaps") >= 0,
                  f"值={release_manifest.get('crosscheck_gaps')!r}")
            # 当跳过发布但三张外部表更新了 main/crosscheck-report.md 时，
            # main 报告的外部表版本可能领先于上次 Release 的 manifest；
            # 仅在来源版本一致时强制比对缺口数相等，避免假报警。
            m_src = re.search(
                r"来源版本：v2fly-geolocation-cn=(\S+) "
                r"felixonmars-accelerated-domains=(\S+) "
                r"acl4ssr-chinadomain=(\S+)", report)
            report_versions = ({
                "v2fly-geolocation-cn": m_src.group(1),
                "felixonmars-accelerated-domains": m_src.group(2),
                "acl4ssr-chinadomain": m_src.group(3),
            } if m_src else None)
            if report_versions and report_versions == release_manifest.get("source_versions"):
                check("manifest crosscheck_gaps 与同版本报告一致",
                      release_manifest.get("crosscheck_gaps") == gaps,
                      f"manifest {release_manifest.get('crosscheck_gaps')} / "
                      f"报告 {gaps}")
            else:
                print(f"提示: main 交叉验证报告已随外部表更新（当前 {gaps}，"
                      f"上次发布 {release_manifest.get('crosscheck_gaps')}），不视为不一致")
            upstream_tag = release_manifest.get("upstream_tag")
            if upstream_tag is None:
                print("提示: manifest 无 upstream_tag（旧版 Release，"
                      "P1-9 之前），本次不拦")
            else:
                check("manifest upstream_tag 非空",
                      isinstance(upstream_tag, str) and bool(upstream_tag.strip()),
                      f"值={upstream_tag!r}")
            # build_hash 重算：从 main 分支文件树按 BUILD_CODE_ALLOWLIST 取文件。
            tree_main = github_api(
                f"https://api.github.com/repos/{repo}/git/trees/"
                f"main?recursive=1", token)
            if isinstance(tree_main, dict) and tree_main.get("message"):
                raise ValueError(
                    "GitHub API 取 main 分支文件树失败: "
                    f"{tree_main.get('message')}")
            if not isinstance(tree_main, dict) or "tree" not in tree_main:
                raise ValueError("GitHub API 返回的文件树格式异常")
            if tree_main.get("truncated"):
                raise ValueError(
                    "GitHub API 返回的文件树被截断，无法准确重算，拒绝裁决")
            code_files: dict[str, bytes] = {}
            for entry in tree_main["tree"]:
                if entry.get("type") != "blob":
                    continue
                path = entry.get("path", "")
                if path in BUILD_CODE_ALLOWLIST:
                    code_files[path] = http_get(
                        "https://raw.githubusercontent.com/"
                        f"{repo}/main/{path}")
            recomputed = compute_build_hash(
                v2rayn_raw, code_files, env.get("GEODAT2SRS_REF", ""),
                env.get("XRAY_VERSION", ""), env.get("SINGBOX_VERSION", ""))
            print(f"build_hash 重算: {recomputed} "
                  f"（v2rayN {len(v2rayn_raw)} 个文件 + "
                  f"scripts/tests {len(code_files)} 个文件）")
            check("build_hash 重算与 Release manifest 一致",
                  recomputed == release_manifest.get("build_hash"),
                  f"重算 {recomputed} / "
                  f"manifest {release_manifest.get('build_hash')}")
            check("build_hash 重算与分支 manifest 一致",
                  recomputed == branch_manifest.get("build_hash"),
                  f"重算 {recomputed} / "
                  f"manifest {branch_manifest.get('build_hash')}")

            geosite_used, geoip_used = collect_categories(routing, dns_files)
            print(f"使用分类: geosite {len(geosite_used)} 个，"
                  f"geoip {len(geoip_used)} 个")
            for name in sorted(geosite_used):
                check(f"路由引用的 geosite:{name} 在 dat 里存在",
                      name in geosite)
            for name in sorted(geoip_used):
                check(f"路由引用的 geoip:{name} 在 dat 里存在",
                      name in geoip)

            # 4. release 分支 SRS 清单（Git Trees API）+ 使用分类魔数。
            # 注意：Contents API 单目录清单上限 1000 条，geosite 有 2032 个
            # 文件时会静默截断、误报缺失；Git Trees API recursive=1 一次
            # 返回整棵树（上限 10 万条），按路径前缀筛选才是准确计数。
            tree = github_api(
                f"https://api.github.com/repos/{repo}/git/trees/"
                f"release?recursive=1", token)
            if isinstance(tree, dict) and tree.get("message"):
                raise ValueError(
                    f"GitHub API 取 release 分支文件树失败: "
                    f"{tree.get('message')}")
            if not isinstance(tree, dict) or "tree" not in tree:
                raise ValueError("GitHub API 返回的文件树格式异常")
            if tree.get("truncated"):
                raise ValueError(
                    "GitHub API 返回的文件树被截断，无法准确计数，拒绝裁决")
            listing: dict[str, list[str]] = {"geosite": [], "geoip": []}
            for entry in tree["tree"]:
                if entry.get("type") != "blob":
                    continue
                path = entry.get("path", "")
                for kind in ("geosite", "geoip"):
                    prefix = f"sing-box/rule-set-{kind}/"
                    if path.startswith(prefix):
                        listing[kind].append(path[len(prefix):])
            for kind in ("geosite", "geoip"):
                print(f"release 分支 rule-set-{kind}: "
                      f"{len(listing[kind])} 个文件")
            srs_total = len(listing["geosite"]) + len(listing["geoip"])
            check("manifest srs_total_count 与分支文件数一致",
                  release_manifest.get("srs_total_count") == srs_total,
                  f"manifest {release_manifest.get('srs_total_count')} / "
                  f"分支 {srs_total}")
            raw_rel = f"https://raw.githubusercontent.com/{repo}/release/sing-box"
            for name in sorted(geosite_used):
                fname = f"geosite-{name}.srs"
                present = fname in listing["geosite"]
                check(f"SRS 存在: {fname}", present)
                if present:
                    first4 = http_get_prefix(
                        f"{raw_rel}/rule-set-geosite/{fname}", 4,
                        headers={"Range": "bytes=0-3"})
                    check(f"SRS 魔数正确: {fname}", first4 == SRS_MAGIC,
                          f"前 4 字节 {first4!r}")
            for name in sorted(geoip_used):
                fname = f"geoip-{name}.srs"
                present = fname in listing["geoip"]
                check(f"SRS 存在: {fname}", present)
                if present:
                    first4 = http_get_prefix(
                        f"{raw_rel}/rule-set-geoip/{fname}", 4,
                        headers={"Range": "bytes=0-3"})
                    check(f"SRS 魔数正确: {fname}", first4 == SRS_MAGIC,
                          f"前 4 字节 {first4!r}")

            # 5. template 版本与 url 指向。
            template = routing["template.json"]
            version = template.get("version")
            check("template version 非空", bool(version), f"version={version!r}")
            routing_items = template.get("routingItems", [])
            check("template routingItems 为 5 项",
                  isinstance(routing_items, list) and len(routing_items) == 5,
                  f"实际 {len(routing_items) if isinstance(routing_items, list) else routing_items} 项")
            want_urls = {
                "智能分流": f"{raw_main}/whitelist.json",
                "智能分流-无广告": f"{raw_main}/whitelist_noad.json",
                "全局代理": f"{raw_main}/global.json",
                "仅代理被墙": f"{raw_main}/blacklist.json",
                "极简AI开发": f"{raw_main}/lite_ai.json",
            }
            seen_remarks = []
            for item in routing_items if isinstance(routing_items, list) else []:
                remarks = item.get("remarks")
                seen_remarks.append(remarks)
                if remarks in want_urls:
                    check(f"template {remarks} 的 url 指向线上路由文件",
                          item.get("url") == want_urls[remarks],
                          f"url={item.get('url')!r}")
                else:
                    check(f"template 备注 {remarks!r} 是已知预设", False,
                          f"未知备注 {remarks!r}")
            check("template 备注覆盖全部 5 个最新预设（无重复、无缺失）",
                  len(seen_remarks) == len(want_urls)
                  and set(seen_remarks) == set(want_urls),
                  f"实际备注 {seen_remarks}")
            print(f"Release tag: {tag}，"
                  f"manifest built_at_utc={release_manifest.get('built_at_utc')}")

            # 6. 锚点抽查（可选 --xray）。
            if args.xray:
                xray_bin = Path(args.xray)
                if not xray_bin.is_file():
                    check("锚点抽查: Xray 可执行文件存在", False,
                          f"找不到 {xray_bin}")
                else:
                    anchors_path = Path(args.anchors)
                    if not anchors_path.is_file():
                        anchors_path = (Path(__file__).resolve().parent.parent
                                        / "tests" / "anchors.json")
                    anchor_failures = run_anchor_subset(
                        xray_bin, asset_dir,
                        routing["whitelist.json"],
                        dns_files["dns_v2ray_normal.json"], anchors_path)
                    for item in anchor_failures:
                        failures.append(f"锚点抽查: {item}")
                    if anchor_failures:
                        print("[FAIL] 锚点抽查（线上 whitelist 子集）: "
                              f"{len(anchor_failures)} 条不符")
                    else:
                        print("[PASS] 锚点抽查（线上 whitelist 子集）: 全部通过")
            else:
                print("提示: 未传 --xray，跳过锚点抽查；"
                      "前面几项失败仍会退出非零。")
    except ValueError as exc:
        fail(str(exc))
        return 1

    if failures:
        print(f"verify_release.py: {len(failures)} 项失败")
        for item in failures:
            print(f"  - {item}")
        return 1
    print("verify_release.py: 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
