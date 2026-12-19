#!/usr/bin/env python3
"""v2 核心校验：路由/DNS 引用的全部分类 + 真实 Xray/sing-box 检查。

在发布 Release / 推 release 分支之前运行，任一失败即退出非零，
CI 构建随之失败，旧版保留。

查三件事，缺一不可：
  1. SRS 完整性：从路由 JSON 与 DNS JSON 里动态收集全部
     geosite:/geoip: 分类（不手写清单，改规则也不会漏检），
     逐个核对对应的 .srs 文件在转换产物里存在且以 SRS 魔数
     （53 52 53 01）开头。随后是 A5 产出 dat 解包断言：
     使用分类在 dat 里存在且条目数 > 0、关键域名在预期
     分类里、dat 与 SRS 分类集合按基底一致。
  2. Xray：三套路由（whitelist / global / blacklist）各拼一个最小
     测试配置（SOCKS 入站，proxy/direct/block 三个出站，geo 文件
     用刚下载的 dat），domainStrategy 与 finalOutboundTag 按
     template.json 里各预设的值取（智能分流 IPOnDemand，其余
     AsIs），跑 `xray run -test` 必须通过。
  3. sing-box：三套路由各翻译一份（见下）+ 新格式 DNS
     （dns_singbox_normal.json）拼最小配置，跑
     `sing-box check -c` 必须通过；再实际启动一次
     （`sing-box run`，等到 "sing-box started" 后停掉），因为
     check 查不出启动时才报的错——实测发现 sing-box 1.14 会在
     启动时拒绝把 DNS 查询 detour 到空的 direct 出站
     （FATAL），而 check 对同一份配置放行。
  4. sing-box 子域名锚点：翻译后的 whitelist 规则里，
     `www.taobao.com` 必须经 sing-box 走 direct（标记 SOCKS
     服务实测，不只看配置文本），`taobao.com` 走 direct、
     `google.com` 走 proxy、`quantserve.com` 被拦截（无出站）。

翻译注意（sing-box 规则内多字段是 AND、同一字段内是 OR）：
  Xray 一条规则里的 domain 列表是 OR；翻成 sing-box 时，
  geosite: 条目进 rule_set、domain: 条目进 domain_suffix、
  full: 条目进 domain（domain: 是后缀匹配、domain 是精确匹配，
  翻反了子域名会漏判——2026-12-10 审计发现旧代码把 domain:
  翻成 domain，www.taobao.com 会漏到 final proxy），三类混在
  一条规则里必须拆成多条同出站规则，否则会变成 AND 而误判。
  ip 列表同理：geoip: 进 rule_set、纯 IP 进 ip_cidr。
  protocol 原样透传（sing-box 的 route 规则支持 protocol，
  如 bittorrent；入站须开 sniff 才能嗅探到协议）。

测试配置里的 proxy 出站用 dummy socks（127.0.0.1:9，无真实节点）：
  只是为了让配置能启动——空的 direct 出站会被 sing-box 1.14
  在启动 DNS transport 时拒绝。direct 出站保持空 direct，
  以便覆盖“仓库 DNS 片段在空 direct 出站下也能启动”这一情形。

用法：
  python3 scripts/verify_cores.py \
    --srs-dir ./tmp/sing-box --asset-dir ./publish \
    --xray ./tools/xray --singbox ./tools/sing-box

路径默认相对仓库根目录。--skip-xray / --skip-singbox 只供本地
排障，CI 里禁止跳过。
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
# A5 产出 dat 解包断言用的解析器：geosite 复用 crosscheck_upstream，
# geoip 复用 check_category_counts 的最小解析（构建内校验）。
from check_category_counts import parse_geoip  # noqa: E402
from common_xray import (  # noqa: E402
    build_xray_config as _build_xray_config_shared,
    load_json,
    load_template_strategies,
    load_versions,
)
from crosscheck_upstream import Cover, parse_geosite  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SRS_MAGIC = b"SRS\x01"

# A5 关键域名夹具（写死为测试夹具）：断言它们在预期的分类里。
# baidu.com 在 geosite:cn 里、google.com 在 geolocation-!cn 里，
# 是 2026-12-09 解析 Loyalsoldier geosite.dat 核实过的事实，
# 不是按常识编的；dat 换了上游版本后若不再成立，断言会如实失败。
KEY_DOMAIN_FIXTURES = (
    ("baidu.com", "cn"),
    ("google.com", "geolocation-!cn"),
)

_VERSIONS = load_versions(ROOT)
XRAY_VERSION = _VERSIONS["xray_version"]
SINGBOX_VERSION = _VERSIONS["singbox_version"]

ROUTING_FILES = (
    "whitelist.json",
    "whitelist_noad.json",
    "global.json",
    "blacklist.json",
    "lite_ai.json",
)
SINGBOX_DNS_FILES = ("dns_singbox_normal.json", "tun_singbox_dns.json")


def fail(msg: str) -> None:
    print(f"verify_cores.py: 失败: {msg}", file=sys.stderr)


def collect_categories(repo: Path) -> tuple[set[str], set[str]]:
    """返回 (geosite 分类名, geoip 分类名)，名字不含 geosite:/geoip: 前缀。"""
    geosite: set[str] = set()
    geoip: set[str] = set()
    v2rayn = repo / "v2rayN"

    def add_domain_entry(entry: str) -> None:
        if entry.startswith("geosite:"):
            geosite.add(entry[len("geosite:"):].split("@")[0])
        # domain: / regex: / keyword: 等不是分类，跳过

    def add_ip_entry(entry: str) -> None:
        if entry.startswith("geoip:"):
            name = entry[len("geoip:"):].split("@")[0]
            if not name.startswith("!"):  # geoip:!cn 是否定，不是分类文件
                geoip.add(name)
        # 纯 IP / CIDR 不是分类，跳过

    for name in ROUTING_FILES:
        rules = load_json(v2rayn / name)
        if not isinstance(rules, list):
            raise ValueError(f"{name}: 顶层不是数组")
        for rule in rules:
            for entry in rule.get("domain", []):
                add_domain_entry(entry)
            for entry in rule.get("ip", []):
                add_ip_entry(entry)

    # Xray DNS：domains 里的 geosite: 也要核对；expectIPs 里的
    # geoip:!cn 是否定，add_ip_entry 已排除。
    dns_xray = load_json(v2rayn / "dns_v2ray_normal.json")
    for server in dns_xray.get("servers", []):
        if isinstance(server, dict):
            for entry in server.get("domains", []):
                add_domain_entry(entry)
            for entry in server.get("expectIPs", []):
                add_ip_entry(entry)

    # sing-box DNS：rule_set 里已经是文件词干，直接收。
    srs_stems: set[str] = set()
    for name in SINGBOX_DNS_FILES:
        dns_sb = load_json(v2rayn / name)
        for rule in dns_sb.get("rules", []):
            for stem in rule.get("rule_set", []):
                srs_stems.add(stem)
    for stem in srs_stems:
        if stem.startswith("geosite-"):
            geosite.add(stem[len("geosite-"):])
        elif stem.startswith("geoip-"):
            geoip.add(stem[len("geoip-"):])
        else:
            raise ValueError(f"sing-box DNS rule_set 词干无法识别: {stem!r}")

    if not geosite and not geoip:
        raise ValueError("一个分类都没收集到，收集逻辑可能已失效")
    return geosite, geoip


def check_srs(repo: Path, srs_dir: Path, geosite: set[str], geoip: set[str]) -> dict[str, Path]:
    """核对每个分类的 .srs 存在且魔数正确；返回 {词干: 绝对路径}。"""
    stems: dict[str, Path] = {}
    checked = 0
    for name in sorted(geosite):
        stems[f"geosite-{name}"] = srs_dir / "rule-set-geosite" / f"geosite-{name}.srs"
    for name in sorted(geoip):
        stems[f"geoip-{name}"] = srs_dir / "rule-set-geoip" / f"geoip-{name}.srs"
    for stem, path in sorted(stems.items()):
        checked += 1
        if not path.is_file():
            raise ValueError(f"缺失 SRS 文件: {stem}（应为 {path}）")
        if path.read_bytes()[:4] != SRS_MAGIC:
            raise ValueError(f"SRS 文件魔数不对: {stem}（{path}）")
    print(f"SRS 完整性: {checked} 个分类全部存在且魔数正确 "
          f"（geosite {len(geosite)} 个，geoip {len(geoip)} 个）")
    return {stem: path.resolve() for stem, path in stems.items()}


def check_dat_assertions(asset_dir: Path, srs_dir: Path,
                         geosite: set[str], geoip: set[str]) -> None:
    """A5 产出 dat 解包断言（构建内校验，SRS 完整性检查之后跑）。

    断言四件事：
      1. 使用分类在 dat 里存在且条目数 > 0；
      2. 关键域名在预期分类里（写死的测试夹具，见
         KEY_DOMAIN_FIXTURES 注释）；
      3. dat 里的每个分类都有对应的 SRS 词干；
      4. 每个 SRS 词干的基底（去 @属性后缀）都是 dat 里的分类。
    第 3、4 条按“基底”比对，不按逐字相等：geodat2srs 会对带 @属性
    的条目多产一批 `@属性` 变体 SRS（如 geosite-geolocation-cn@cn），
    实测线上 release 分支有 464 个这类变体，逐字相等会被误杀——
    这是 2026-12-09 拿已发布分支文件清单对照新 dat 发现的。
    """
    geosite_cats = parse_geosite(asset_dir / "geosite.dat")
    geoip_cats = parse_geoip(asset_dir / "geoip.dat")
    for name in sorted(geosite):
        if name not in geosite_cats or not geosite_cats[name]:
            raise ValueError(f"A5: geosite.dat 里没有使用中的分类 "
                             f"或条目数为 0: {name}")
    for name in sorted(geoip):
        if name not in geoip_cats or not geoip_cats[name]:
            raise ValueError(f"A5: geoip.dat 里没有使用中的分类 "
                             f"或条目数为 0: {name}")
    print(f"A5: 使用分类在 dat 里存在且条目数 > 0 "
          f"（geosite {len(geosite)} 个，geoip {len(geoip)} 个）")
    if "cn" not in geoip_cats or not geoip_cats["cn"]:
        raise ValueError("A5: geoip.dat 里没有 geoip:cn 或条目数为 0")
    print(f"A5: geoip:cn 存在，{len(geoip_cats['cn'])} 条 CIDR")

    for domain, cat in KEY_DOMAIN_FIXTURES:
        cat_cover = Cover(geosite_cats.get(cat, []))
        if not cat_cover.covered(domain):
            raise ValueError(f"A5: 关键域名 {domain} 不在 geosite:{cat} 里")
    print(f"A5: 关键域名夹具通过 "
          f"（{', '.join(f'{d} 在 {c} 里' for d, c in KEY_DOMAIN_FIXTURES)}）")

    def srs_stems(kind: str) -> set[str]:
        sub = srs_dir / f"rule-set-{kind}"
        prefix = f"{kind}-"
        stems = set()
        for path in sub.glob(f"{prefix}*.srs"):
            stems.add(path.name[len(prefix):-len(".srs")])
        return stems

    for kind, dat_cats in (("geosite", geosite_cats), ("geoip", geoip_cats)):
        stems = srs_stems(kind)
        missing = sorted(set(dat_cats) - stems)
        if missing:
            raise ValueError(f"A5: dat 里有、SRS 缺失的 {kind} 分类: "
                             f"{missing[:20]}"
                             f"（共 {len(missing)} 个）")
        orphan_base = sorted({s.split("@")[0] for s in stems} - set(dat_cats))
        if orphan_base:
            raise ValueError(f"A5: SRS 里有、dat 里没有的 {kind} 分类基底: "
                             f"{orphan_base[:20]}"
                             f"（共 {len(orphan_base)} 个）")
        variants = sum(1 for s in stems if "@" in s)
        print(f"A5: dat 与 SRS 分类集合一致（{kind}：dat {len(dat_cats)} 个分类"
              f"都有对应 SRS，SRS {len(stems)} 个词干基底都在 dat 里，"
              f"其中 @属性变体 {variants} 个）")


def build_xray_config(repo: Path, work_dir: Path, routing_name: str,
                      domain_strategy: str) -> Path:
    """用指定路由 JSON + dns_v2ray_normal.json 拼最小 Xray 测试配置。"""
    return _build_xray_config_shared(
        repo,
        work_dir,
        routing_name,
        domain_strategy,
        port=11080,
    )


def build_singbox_config(repo: Path, work_dir: Path,
                         srs_paths: dict[str, Path], routing_name: str,
                         final_tag: str,
                         include_resolve: bool = False) -> Path:
    """用指定路由 JSON 翻译的路由 + 新格式 DNS 拼最小 sing-box 配置。

    domain: → domain_suffix（后缀匹配）、full: → domain（精确匹配）、
    regexp: → domain_regex；任何无前缀或未识别前缀的 domain 条目一律
    fail-closed 报错，防止静默丢弃后退化为无条件兜底规则。
    include_resolve=True 时按 v2rayN IPOnDemand 真实行为在规则顶部插
    {"action": "resolve"}。
    """
    rules = load_json(repo / "v2rayN" / routing_name)
    dns = load_json(repo / "v2rayN" / "dns_singbox_normal.json")

    sb_rules = []
    for idx, rule in enumerate(rules):
        outbound = rule["outboundTag"]
        action = "reject" if outbound == "block" else "route"
        base: dict = {}
        if "port" in rule:
            port = rule["port"]
            # "0-65535" -> port_range，"443" -> port
            if "-" in str(port):
                lo, hi = str(port).split("-", 1)
                base["port_range"] = [f"{lo}:{hi}"]
            else:
                base["port"] = int(port)
        if "network" in rule:
            nets = [n.strip() for n in str(rule["network"]).split(",")]
            base["network"] = nets[0] if len(nets) == 1 else nets
        if "protocol" in rule:
            base["protocol"] = rule["protocol"]

        domains: list[str] = []
        fulls: list[str] = []
        regexes: list[str] = []
        geosites: list[str] = []
        for entry in rule.get("domain", []):
            if entry.startswith("domain:"):
                domains.append(entry[len("domain:"):])
            elif entry.startswith("full:"):
                fulls.append(entry[len("full:"):])
            elif entry.startswith("geosite:"):
                geosites.append(entry[len("geosite:"):].split("@")[0])
            elif entry.startswith("regexp:"):
                regexes.append(entry[len("regexp:"):])
            else:
                raise ValueError(
                    f"{routing_name}[{idx}]: 未识别或无前缀的 domain 条目 "
                    f"{entry!r}（拒绝静默跳过，防止退化为无条件规则）")

        geoips = [e[len("geoip:"):].split("@")[0] for e in rule.get("ip", [])
                  if e.startswith("geoip:")]
        plain_ips = [e for e in rule.get("ip", []) if not e.startswith("geoip:")]

        # 同一字段内 OR、不同字段间 AND：混用必须拆条，否则误判。
        variants: list[dict] = []
        if domains:
            variants.append({"domain_suffix": domains})
        if fulls:
            variants.append({"domain": fulls})
        if regexes:
            variants.append({"domain_regex": regexes})
        if geosites:
            variants.append({"rule_set": [f"geosite-{g}" for g in geosites]})
        if geoips:
            variants.append({"rule_set": [f"geoip-{g}" for g in geoips]})
        if plain_ips:
            variants.append({"ip_cidr": plain_ips})
        if not variants:
            if not base:
                raise ValueError(
                    f"{routing_name}[{idx}]: 规则没有任何匹配条件: {rule!r}")
            variants.append({})
        for variant in variants:
            item = dict(variant)
            item.update(base)
            if action == "reject":
                item["action"] = "reject"
            else:
                item["outbound"] = outbound
            sb_rules.append(item)

    if include_resolve:
        sb_rules.insert(0, {"action": "resolve"})

    # sing-box 1.11 起入站的 sniff 是废弃字段（1.13 起直接拒绝），
    # 嗅探改成路由动作：首条 {"action": "sniff"}（官方迁移文档
    # Migrate legacy inbound fields to rule actions 一节）。它不
    # 终结匹配，嗅探完继续往下走后面的规则；没有它，protocol
    # 规则（如 bittorrent）永远不命中。
    sb_rules.insert(0, {"action": "sniff", "timeout": "1s"})
    dns_stems: set[str] = set()
    for rule in dns.get("rules", []):
        dns_stems.update(rule.get("rule_set", []))
    needed = {f"geosite-{g}" for g in
              [e[len("geosite:"):].split("@")[0] for r in rules for e in r.get("domain", [])
               if e.startswith("geosite:")]}
    needed |= {f"geoip-{g}" for g in
               [e[len("geoip:"):].split("@")[0] for r in rules for e in r.get("ip", [])
                if e.startswith("geoip:")]}
    needed |= dns_stems
    rule_sets = []
    for stem in sorted(needed):
        if stem not in srs_paths:
            raise ValueError(f"sing-box 路由需要 rule_set {stem}，但 SRS 校验未覆盖它")
        rule_sets.append({
            "type": "local",
            "tag": stem,
            "format": "binary",
            "path": str(srs_paths[stem]),
        })

    # sing-box 1.14 起强制要求：出站拨号解析域名必须有 default_domain_resolver
    #（或逐出站 domain_resolver），否则 check 直接 FATAL。测试配置里用 local；
    # 仓库的 DNS 片段本身不含 route 层，v2rayN 生成完整配置时由它负责该字段。
    config = {
        # 日志用 info：smoke 启动靠日志里的 "sing-box started" 判断，
        # warn 级别会把这行压掉。
        "log": {"level": "info"},
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1",
             "listen_port": 11081}
        ],
        "outbounds": [
            # proxy 用 dummy socks（见模块 docstring）：空 direct 出站
            # 会被 sing-box 1.14 在启动 DNS transport 时拒绝。
            {"type": "socks", "tag": "proxy", "server": "127.0.0.1",
             "server_port": 9, "version": "5"},
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"},
        ],
        "route": {"rule_set": rule_sets, "rules": sb_rules, "final": final_tag,
                  "default_domain_resolver": "local"},
        "dns": dns,
    }
    path = work_dir / f"singbox-test-{Path(routing_name).stem}.json"
    path.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def run(cmd: list[str], env: dict | None, label: str) -> None:
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)
    tail = (proc.stdout + proc.stderr).strip().splitlines()[-5:]
    if proc.returncode != 0:
        raise ValueError(f"{label} 失败（退出码 {proc.returncode}）:\n" + "\n".join(tail))
    print(f"{label}: 通过")
    for line in tail:
        if line.strip():
            print(f"  {line.strip()}")


def smoke_start_singbox(sb_bin: Path, cfg: Path, work_dir: Path, version: str,
                        label: str = "") -> None:
    """实际启动 sing-box 再停掉：check 查不出启动时才报的错。

    等日志出现 "sing-box started" 即算通过，随后停掉进程；
    20 秒内没出现、或进程提前退出、或日志出现 FATAL，均算失败。
    label 用于区分三套路由的日志文件。
    """
    import time

    log_path = work_dir / f"singbox-smoke{('-' + label) if label else ''}.log"
    with open(log_path, "w", encoding="utf-8") as log:
        proc = subprocess.Popen([str(sb_bin), "run", "-c", str(cfg)],
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.time() + 20
            while time.time() < deadline:
                if proc.poll() is not None:
                    raise ValueError(
                        f"sing-box {version} 启动失败，提前退出（退出码 {proc.returncode}），"
                        f"见 {log_path}")
                if "sing-box started" in log_path.read_text(encoding="utf-8",
                                                             errors="replace"):
                    print(f"sing-box {version} run 启动"
                          f"{('（' + label + '）') if label else ''}: "
                          f"通过（sing-box started）")
                    return
                time.sleep(0.5)
            raise ValueError(f"sing-box {version} 启动超时，20 秒内未出现 "
                             f"sing-box started，见 {log_path}")
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)


def check_singbox_domain_suffix(repo: Path, work_dir: Path,
                                srs_paths: dict[str, Path], sb_bin: Path) -> None:
    """sing-box 子域名锚点（活测）：翻译后的 whitelist 规则里，
    www.taobao.com 必须经 sing-box 走 direct。

    做法：用 build_singbox_config() 翻出的 whitelist 规则拼最小配置，
    出站换成两个本地标记 SOCKS 服务（direct 与 proxy 各一个）：
    它们只完成 SOCKS5 握手、记下 CONNECT 里的域名、回成功后关闭，
    不真的连外网。经 mixed 入站发探针，看连接落到哪个标记上：
      www.chinaplay.store → direct（判别锚点：该域名只被
        手动直连规则覆盖，上游 cn / geolocation-!cn 均未收录——
        旧翻译用 domain 精确匹配时它会漏到 final proxy）
      www.taobao.com → direct（链路检查；它同时也被 geosite:cn
        覆盖，不能单独证明 manual 规则的翻译）
      taobao.com → direct
      google.com → proxy
      quantserve.com → 哪个标记都不应收到（广告拦截 reject）
    DNS 一节去掉（标记测试不需要解析，解析流量会污染标记记录）；
    default_domain_resolver 保留 local 供出站拨号用。
    """
    import socket
    import socketserver
    import threading
    import time

    hits: list[tuple[str, str]] = []
    hits_lock = threading.Lock()

    class MarkerHandler(socketserver.BaseRequestHandler):
        """最小 SOCKS5 服务端：握手后记下 CONNECT 的目标域名/端口。"""
        marker = ""

        def handle(self) -> None:
            try:
                self.request.settimeout(10)
                head = self._read_exact(2)
                if len(head) < 2 or head[0] != 5:
                    return
                self._read_exact(head[1])
                self.request.sendall(b"\x05\x00")
                req = self._read_exact(4)
                if len(req) < 4 or req[1] != 1:
                    return
                atyp = req[3]
                if atyp == 1:
                    addr = socket.inet_ntoa(self._read_exact(4))
                elif atyp == 3:
                    n = self._read_exact(1)
                    if not n:
                        return
                    addr = self._read_exact(n[0]).decode("utf-8", "replace")
                elif atyp == 4:
                    addr = socket.inet_ntop(socket.AF_INET6,
                                            self._read_exact(16))
                else:
                    return
                port_b = self._read_exact(2)
                if len(port_b) < 2:
                    return
                port = int.from_bytes(port_b, "big")
                with hits_lock:
                    hits.append((self.marker, f"{addr}:{port}"))
                self.request.sendall(
                    b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                time.sleep(0.2)
            except OSError:
                return

        def _read_exact(self, n: int) -> bytes:
            data = b""
            while len(data) < n:
                chunk = self.request.recv(n - len(data))
                if not chunk:
                    break
                data += chunk
            return data

    def make_marker(tag: str) -> tuple[socketserver.ThreadingTCPServer, int]:
        handler = type(f"Marker{tag}", (MarkerHandler,), {"marker": tag})
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, server.server_address[1]

    direct_server, direct_port = make_marker("direct")
    proxy_server, proxy_port = make_marker("proxy")
    try:
        cfg = build_singbox_config(repo, work_dir, srs_paths,
                                   "whitelist.json", "proxy")
        cfg_data = json.loads(cfg.read_text(encoding="utf-8"))
        cfg_data.pop("dns", None)
        cfg_data["outbounds"] = [
            {"type": "socks", "tag": "proxy", "server": "127.0.0.1",
             "server_port": proxy_port, "version": "5"},
            {"type": "socks", "tag": "direct", "server": "127.0.0.1",
             "server_port": direct_port, "version": "5"},
            {"type": "block", "tag": "block"},
        ]
        cfg_data["inbounds"] = [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1",
             "listen_port": 11181}
        ]
        marker_cfg = work_dir / "singbox-marker.json"
        marker_cfg.write_text(json.dumps(cfg_data, ensure_ascii=False,
                                         indent=2), encoding="utf-8")
        marker_port = 11181

        log_path = work_dir / "singbox-marker.log"
        with open(log_path, "w", encoding="utf-8") as log:
            proc = subprocess.Popen([str(sb_bin), "run", "-c", str(marker_cfg)],
                                    stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.time() + 20
                started = False
                while time.time() < deadline:
                    if proc.poll() is not None:
                        raise ValueError(
                            "sing-box 标记测试启动失败，提前退出"
                            f"（退出码 {proc.returncode}），见 {log_path}")
                    if "sing-box started" in log_path.read_text(
                            encoding="utf-8", errors="replace"):
                        started = True
                        break
                    time.sleep(0.5)
                if not started:
                    raise ValueError("sing-box 标记测试启动超时，见 "
                                     f"{log_path}")

                def probe(domain: str) -> None:
                    subprocess.run(
                        ["curl", "-sS", "--socks5-hostname",
                         f"127.0.0.1:{marker_port}", "--max-time", "10",
                         "-o", "/dev/null", f"http://{domain}/"],
                        capture_output=True, text=True, timeout=30)

                def wait_hit(domain: str, timeout: float = 8.0
                             ) -> str | None:
                    deadline = time.time() + timeout
                    while time.time() < deadline:
                        with hits_lock:
                            for marker, target in hits:
                                if target.rsplit(":", 1)[0].lower() \
                                        == domain.lower():
                                    return marker
                        time.sleep(0.25)
                    return None

                cases = [
                    ("www.chinaplay.store", "direct"),
                    ("www.taobao.com", "direct"),
                    ("taobao.com", "direct"),
                    ("google.com", "proxy"),
                ]
                for domain, want in cases:
                    with hits_lock:
                        hits.clear()
                    probe(domain)
                    got = wait_hit(domain)
                    if got != want:
                        actual = got if got else "无出站（未命中任何标记）"
                        raise ValueError(
                            f"sing-box 子域名锚点失败: {domain} 期望走 "
                            f"{want}，实际落到 {actual}")
                    print(f"sing-box 子域名锚点: {domain} -> {got}: 通过")
                with hits_lock:
                    hits.clear()
                probe("quantserve.com")
                time.sleep(3)
                with hits_lock:
                    leaked = list(hits)
                if leaked:
                    raise ValueError(
                        "sing-box 子域名锚点失败: quantserve.com 应被拦截，"
                        f"却落到了标记服务: {leaked}")
                print("sing-box 子域名锚点: quantserve.com 被拦截（无出站）: 通过")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=10)

        # 同时验证 blacklist.json 在 sing-box 下的端到端分流（含 full:api.ip.sb 与 AI 分类）。
        bl_cfg = build_singbox_config(repo, work_dir, srs_paths,
                                      "blacklist.json", "direct")
        bl_data = json.loads(bl_cfg.read_text(encoding="utf-8"))
        bl_data.pop("dns", None)
        bl_data["outbounds"] = [
            {"type": "socks", "tag": "proxy", "server": "127.0.0.1",
             "server_port": proxy_port, "version": "5"},
            {"type": "socks", "tag": "direct", "server": "127.0.0.1",
             "server_port": direct_port, "version": "5"},
            {"type": "block", "tag": "block"},
        ]
        bl_data["inbounds"] = [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1",
             "listen_port": 11182}
        ]
        bl_marker_cfg = work_dir / "singbox-marker-blacklist.json"
        bl_marker_cfg.write_text(json.dumps(bl_data, ensure_ascii=False,
                                            indent=2), encoding="utf-8")
        bl_log = work_dir / "singbox-marker-blacklist.log"
        with open(bl_log, "w", encoding="utf-8") as log:
            proc = subprocess.Popen(
                [str(sb_bin), "run", "-c", str(bl_marker_cfg)],
                stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.time() + 20
                started = False
                while time.time() < deadline:
                    if proc.poll() is not None:
                        raise ValueError(
                            "sing-box 黑名单标记测试启动失败，提前退出"
                            f"（退出码 {proc.returncode}），见 {bl_log}")
                    if "sing-box started" in bl_log.read_text(
                            encoding="utf-8", errors="replace"):
                        started = True
                        break
                    time.sleep(0.5)
                if not started:
                    raise ValueError(f"sing-box 黑名单标记测试启动超时，见 {bl_log}")

                def probe_bl(domain: str) -> None:
                    subprocess.run(
                        ["curl", "-sS", "--socks5-hostname",
                         "127.0.0.1:11182", "--max-time", "10",
                         "-o", "/dev/null", f"http://{domain}/"],
                        capture_output=True, text=True, timeout=30)

                def wait_hit_bl(domain: str, timeout: float = 8.0) -> str | None:
                    deadline = time.time() + timeout
                    while time.time() < deadline:
                        with hits_lock:
                            for marker, target in hits:
                                if target.rsplit(":", 1)[0].lower() == domain.lower():
                                    return marker
                        time.sleep(0.25)
                    return None

                for domain, want in (
                    ("api.ip.sb", "proxy"),
                    ("cursor.sh", "proxy"),
                    ("example.org", "direct"),
                ):
                    with hits_lock:
                        hits.clear()
                    probe_bl(domain)
                    got = wait_hit_bl(domain)
                    if got != want:
                        actual = got if got else "无出站"
                        raise ValueError(
                            f"sing-box 黑名单锚点失败: {domain} 期望 {want}，实际 {actual}")
                    print(f"sing-box 黑名单锚点: {domain} -> {got}: 通过")
                with hits_lock:
                    hits.clear()
                probe_bl("quantserve.com")
                time.sleep(2)
                with hits_lock:
                    leaked = list(hits)
                if leaked:
                    raise ValueError(
                        f"sing-box 黑名单锚点失败: quantserve.com 应被拦截，却落到 {leaked}")
                print("sing-box 黑名单锚点: quantserve.com 被拦截: 通过")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=10)
    finally:
        direct_server.shutdown()
        proxy_server.shutdown()


def _parse_dns_qname(packet: bytes) -> str:
    """从标准 DNS UDP 请求包解析 QNAME（全小写）。"""
    if len(packet) < 12:
        return ""
    pos = 12
    labels: list[str] = []
    while pos < len(packet):
        length = packet[pos]
        if length == 0 or (length & 0xC0):
            break
        pos += 1
        labels.append(packet[pos:pos + length].decode("ascii", "replace"))
        pos += length
    return ".".join(labels).lower()


def _build_dns_response(packet: bytes, ipv4: str) -> bytes:
    """构造最小 DNS A 记录应答包（供本地 Mock DNS 使用）。"""
    import socket
    txid = packet[:2]
    flags = b"\x81\x80"
    pos = 12
    while pos < len(packet) and packet[pos] != 0:
        pos += 1 + packet[pos]
    question = packet[12:pos + 5]
    qtype = int.from_bytes(packet[pos + 1:pos + 3], "big") if pos + 3 <= len(packet) else 1
    if qtype != 1:
        return txid + flags + b"\x00\x01\x00\x00\x00\x00\x00\x00" + question
    answer = (
        b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04"
        + socket.inet_aton(ipv4)
    )
    return txid + flags + b"\x00\x01\x00\x01\x00\x00\x00\x00" + question + answer


def check_singbox_dns_live(repo: Path, work_dir: Path,
                           srs_paths: dict[str, Path], sb_bin: Path) -> None:
    """sing-box 真实 DNS 分流活测（含 IPOnDemand action: resolve 拓扑）。

    起两个本地 Mock UDP DNS（local / remote），保持 dns_singbox_normal.json
    的 rules 与 final 不动，只把两个 server 端点替换为本地端口，验证：
      - www.chinaplay.store / baidu.com 命中 local（不碰 remote）；
      - ip.cn / google.com 命中 remote（不碰 local）；
      - quantserve.com 命中 predefined NOERROR，两个上游 DNS 均不收到查询。
    """
    import socketserver
    import threading
    import time

    dns_hits: list[tuple[str, str]] = []
    dns_lock = threading.Lock()

    class MockDNSHandler(socketserver.BaseRequestHandler):
        tag = ""
        reply_ip = "127.0.0.1"

        def handle(self) -> None:
            data, sock = self.request
            qname = _parse_dns_qname(data)
            if qname:
                with dns_lock:
                    dns_hits.append((self.tag, qname))
            try:
                sock.sendto(_build_dns_response(data, self.reply_ip),
                            self.client_address)
            except OSError:
                pass

    def make_dns(tag: str, ip: str) -> tuple[socketserver.ThreadingUDPServer, int]:
        handler = type(f"MockDNS{tag}", (MockDNSHandler,),
                       {"tag": tag, "reply_ip": ip})
        server = socketserver.ThreadingUDPServer(("127.0.0.1", 0), handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, server.server_address[1]

    local_dns, local_port = make_dns("local", "223.5.5.5")
    remote_dns, remote_port = make_dns("remote", "1.1.1.1")
    try:
        cfg = build_singbox_config(repo, work_dir, srs_paths,
                                   "whitelist.json", "proxy",
                                   include_resolve=True)
        cfg_data = json.loads(cfg.read_text(encoding="utf-8"))
        cfg_data["dns"]["servers"] = [
            {"type": "udp", "tag": "remote", "server": "127.0.0.1",
             "server_port": remote_port},
            {"type": "udp", "tag": "local", "server": "127.0.0.1",
             "server_port": local_port},
        ]
        cfg_data["inbounds"] = [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1",
             "listen_port": 11183}
        ]
        cfg_data["outbounds"] = [
            {"type": "block", "tag": "proxy"},
            {"type": "block", "tag": "direct"},
            {"type": "block", "tag": "block"},
        ]
        dns_cfg = work_dir / "singbox-dns-live.json"
        dns_cfg.write_text(json.dumps(cfg_data, ensure_ascii=False, indent=2),
                           encoding="utf-8")
        log_path = work_dir / "singbox-dns-live.log"
        with open(log_path, "w", encoding="utf-8") as log:
            proc = subprocess.Popen(
                [str(sb_bin), "run", "-c", str(dns_cfg)],
                stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.time() + 20
                started = False
                while time.time() < deadline:
                    if proc.poll() is not None:
                        raise ValueError(
                            "sing-box DNS 活测启动失败，提前退出"
                            f"（退出码 {proc.returncode}），见 {log_path}")
                    if "sing-box started" in log_path.read_text(
                            encoding="utf-8", errors="replace"):
                        started = True
                        break
                    time.sleep(0.5)
                if not started:
                    raise ValueError(f"sing-box DNS 活测启动超时，见 {log_path}")

                def probe_dns(domain: str) -> set[str]:
                    with dns_lock:
                        dns_hits.clear()
                    subprocess.run(
                        ["curl", "-sS", "--socks5-hostname",
                         "127.0.0.1:11183", "--max-time", "5",
                         "-o", "/dev/null", f"http://{domain}/"],
                        capture_output=True, text=True, timeout=20)
                    time.sleep(0.4)
                    with dns_lock:
                        return {tag for tag, q in dns_hits
                                if q == domain.lower()}

                for domain, want in (
                    ("www.chinaplay.store", {"local"}),
                    ("baidu.com", {"local"}),
                    ("ip.cn", {"remote"}),
                    ("google.com", {"remote"}),
                    ("quantserve.com", set()),
                ):
                    got = probe_dns(domain)
                    if got != want:
                        raise ValueError(
                            f"sing-box DNS 活测失败: {domain} 期望命中 {want or '拦截/无查询'}，"
                            f"实际命中 {got or '无查询'}")
                    print(f"sing-box DNS 活测: {domain} -> {sorted(got) or ['predefined/block']}: 通过")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=10)
    finally:
        local_dns.shutdown()
        remote_dns.shutdown()


def main() -> int:
    parser = argparse.ArgumentParser(description="校验 SRS 完整性与真实核心配置")
    parser.add_argument("--repo", default=str(ROOT))
    parser.add_argument("--srs-dir", default="tmp/sing-box")
    parser.add_argument("--asset-dir", default="publish")
    parser.add_argument("--xray", default="tools/xray")
    parser.add_argument("--singbox", default="tools/sing-box")
    parser.add_argument("--work-dir", default="tmp/verify")
    parser.add_argument("--skip-xray", action="store_true")
    parser.add_argument("--skip-singbox", action="store_true")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    srs_dir = (repo / args.srs_dir).resolve() if not Path(args.srs_dir).is_absolute() \
        else Path(args.srs_dir)
    asset_dir = (repo / args.asset_dir).resolve() if not Path(args.asset_dir).is_absolute() \
        else Path(args.asset_dir)
    work_dir = (repo / args.work_dir).resolve() if not Path(args.work_dir).is_absolute() \
        else Path(args.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    try:
        for needed in (asset_dir / "geoip.dat", asset_dir / "geosite.dat"):
            if not needed.is_file():
                raise ValueError(f"缺失 Geo 文件: {needed}（先下载上游 dat）")

        geosite, geoip = collect_categories(repo)
        print(f"收集到分类: geosite {sorted(geosite)}")
        print(f"收集到分类: geoip {sorted(geoip)}")
        srs_paths = check_srs(repo, srs_dir, geosite, geoip)
        check_dat_assertions(asset_dir, srs_dir, geosite, geoip)
        strategies = load_template_strategies(repo)

        if not args.skip_xray:
            xray_bin = Path(args.xray)
            if not xray_bin.is_file():
                raise ValueError(f"找不到 Xray 可执行文件: {xray_bin}")
            import os
            env = dict(os.environ)
            env["XRAY_LOCATION_ASSET"] = str(asset_dir)
            for routing_name in ROUTING_FILES:
                strategy, _final = strategies[routing_name]
                cfg = build_xray_config(repo, work_dir, routing_name,
                                        strategy)
                out = subprocess.run(
                    [str(xray_bin), "run", "-test", "-c", str(cfg)],
                    env=env, capture_output=True, text=True, timeout=120)
                if out.returncode != 0 or "Configuration OK" not in (
                        out.stdout + out.stderr):
                    raise ValueError(
                        f"Xray run -test 失败（{routing_name}）:\n" +
                        (out.stdout + out.stderr).strip()[-2000:])
                print(f"Xray {XRAY_VERSION} run -test（{routing_name}，"
                      f"{strategy}）: 通过（Configuration OK）")

        if not args.skip_singbox:
            sb_bin = Path(args.singbox)
            if not sb_bin.is_file():
                raise ValueError(f"找不到 sing-box 可执行文件: {sb_bin}")
            for routing_name in ROUTING_FILES:
                _strategy, final_tag = strategies[routing_name]
                cfg = build_singbox_config(repo, work_dir, srs_paths,
                                           routing_name, final_tag)
                run([str(sb_bin), "check", "-c", str(cfg)], None,
                    f"sing-box {SINGBOX_VERSION} check（{routing_name}）")
                smoke_start_singbox(sb_bin, cfg, work_dir, SINGBOX_VERSION,
                                    routing_name)
            check_singbox_domain_suffix(repo, work_dir, srs_paths, sb_bin)
            check_singbox_dns_live(repo, work_dir, srs_paths, sb_bin)

        print("verify_cores.py: 全部通过")
        return 0
    except ValueError as exc:
        fail(str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
