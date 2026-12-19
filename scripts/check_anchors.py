#!/usr/bin/env python3
"""O2 锚点断言：用最小 Xray 配置跑真实流量，按 access log 逐条断言出站。

做法：取 v2rayN/whitelist.json（或 blacklist.json）的规则 +
dns_v2ray_normal.json 拼最小 Xray 测试配置（SOCKS 入站，
proxy/direct/block 三个出站，resolve_to 的域名写进 dns.hosts
固定解析），启动 Xray，对每条锚点用 curl 经 SOCKS5 发真实请求，
读 Xray access log 断言出站与 expect 一致；block 锚点断言连接
被拒且日志里是 block；一条不符即退出非零并打印是哪条。

断言依据是 access log，不是 curl 的退出码：沙箱里 HTTP 经常被
中间设备改写（实测 curl 常报 HTTP/0.9 之类），但 Xray 的路由
判定仍会如实写进日志；反过来，只看 curl 通不通会误判。

bittorrent 锚点（kind=bittorrent）：
  先做静态断言——blacklist.json 首条规则必须是 protocol 为
  bittorrent、outboundTag 为 direct 的规则；没有这条规则，活
  探针毫无意义（流量只会落到兜底直连，看起来“通过”却是假的，
  测不出规则本身在不在），所以静态断言不过就直接失败。
  静态通过后，再尝试一次活握手探测（经 SOCKS 发
  \\x13BitTorrent protocol 握手，到一个本地监听端口），只作佐证：
  沙箱里握手探测不稳定（本机实测 HTTP 都会被改写），探不到
  明确结论时降级为静态断言的结果，并打印降级原因。注意 access
  log 只写出站 tag、写不出命中了哪条规则，所以活探针永远只能
  佐证、不能替代静态断言。

用法：
  python3 scripts/check_anchors.py --xray ./tools/xray \
    --asset-dir ./publish --routing whitelist \
    --anchors tests/anchors.json

域名解析策略按路由取自 v2rayN/template.json（唯一源头）：
whitelist 用 IPOnDemand，其余用 AsIs，与模板一致。
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common_xray import (  # noqa: E402
    build_xray_config,
    load_json,
    load_template_strategies as _load_strategies_full,
)

ROOT = Path(__file__).resolve().parent.parent

ROUTING_FILES = (
    "whitelist.json",
    "whitelist_noad.json",
    "global.json",
    "blacklist.json",
    "lite_ai.json",
)

LOG_RE = re.compile(r"accepted (?:tcp|udp):(\S+?):(\d+) \[(direct|proxy|block)\]")


def fail(msg: str) -> None:
    print(f"check_anchors.py: 失败: {msg}", file=sys.stderr)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.25)
    raise ValueError(f"Xray {timeout} 秒内未在 127.0.0.1:{port} 上监听")


def load_template_strategies(repo: Path) -> dict[str, str]:
    """从 v2rayN/template.json 读各预设的 domainStrategy：{路由文件名: 策略}。"""
    return {k: v[0] for k, v in _load_strategies_full(repo).items()}


def build_config(repo: Path, routing_name: str, work_dir: Path,
                 port: int, anchors: list[dict],
                 domain_strategy: str) -> Path:
    extra_hosts = {
        anchor["domain"]: anchor["resolve_to"]
        for anchor in anchors if anchor.get("resolve_to")
    }
    return build_xray_config(
        repo,
        work_dir,
        routing_name,
        domain_strategy,
        port=port,
        access_log=work_dir / "access.log",
        extra_hosts=extra_hosts,
        out_filename=f"xray-anchors-{routing_name}.json",
    )


def read_new_lines(log_path: Path, offset: int) -> tuple[list[str], int]:
    if not log_path.is_file():
        return [], offset
    data = log_path.read_bytes()
    new = data[offset:]
    return (new.decode("utf-8", errors="replace").splitlines(),
            len(data))


def find_outbound(lines: list[str], host: str) -> str | None:
    """在新增日志行里找该目标的出站 tag；有多行取最后一行。"""
    found = None
    for line in lines:
        m = LOG_RE.search(line)
        if m and m.group(1).lower() == host.lower():
            found = m.group(3)
    return found


def probe_domain(port: int, host: str, use_hostname: bool = True) -> int:
    """经 SOCKS 发一次真实请求；只关心 Xray 日志，退出码不作断言。"""
    socks_opt = "--socks5-hostname" if use_hostname else "--socks5"
    proc = subprocess.run(
        ["curl", "-sS", socks_opt, f"127.0.0.1:{port}",
         "--max-time", "15", "-o", "/dev/null", f"http://{host}/"],
        capture_output=True, text=True, timeout=30)
    return proc.returncode


def socks5_connect_via_xray(port: int, dest_host: str, dest_port: int,
                            timeout: float = 10.0) -> socket.socket:
    """最小 SOCKS5 客户端（无认证），连上 Xray 再 CONNECT 到目标。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    resp = s.recv(2)
    if len(resp) != 2 or resp[0] != 5 or resp[1] != 0:
        s.close()
        raise ValueError(f"SOCKS5 握手失败，Xray 回复: {resp!r}")
    host_b = dest_host.encode("utf-8")
    req = (b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b
           + dest_port.to_bytes(2, "big"))
    s.sendall(req)
    resp = s.recv(10)
    if len(resp) < 2 or resp[1] != 0:
        s.close()
        raise ValueError(f"SOCKS5 CONNECT 失败，Xray 回复: {resp!r}")
    return s


def probe_bittorrent_live(port: int, log_path: Path,
                          offset: int) -> str | None:
    """发一个 BitTorrent 握手经 SOCKS，返回日志里的出站 tag。

    在本机开一个监听端口当“对端”，只为让 Xray 把连接建起来、
    把路由判定写进日志；握手内容本身不求对方回应。
    探不到明确结论时返回 None（调用方降级为静态断言）。
    """
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)
    listen_port = listener.getsockname()[1]
    try:
        sock = socks5_connect_via_xray(port, "127.0.0.1", listen_port)
        try:
            handshake = (b"\x13BitTorrent protocol" + b"\x00" * 8
                         + b"\x11" * 20 + b"\x22" * 20)
            sock.sendall(handshake)
            time.sleep(0.5)
        finally:
            sock.close()
        try:
            conn, _ = listener.accept()
            conn.close()
        except OSError:
            pass
    except (OSError, ValueError) as exc:
        print(f"  bittorrent 活探针未完成（沙箱不稳定，降级为静态断言）: {exc}")
        return None
    finally:
        listener.close()
    time.sleep(0.5)
    lines, _ = read_new_lines(log_path, offset)
    return find_outbound(lines, "127.0.0.1")


def check_bittorrent_anchor(anchor: dict, repo: Path, routing_name: str,
                            port: int, log_path: Path) -> tuple[bool, str]:
    """bittorrent 锚点：静态断言为主，活探针为佐证。返回 (通过, 说明)。

    支持 blacklist.json（须为第 1 条）与 whitelist.json（须排在所有 proxy
    规则之前、紧跟广告/手动拦截之后）。
    """
    fname = f"{routing_name}.json"
    rules = load_json(repo / "v2rayN" / fname)
    if not rules:
        return False, f"{fname} 为空，没有任何规则"
    bt_idx = None
    first_proxy_idx = None
    for i, r in enumerate(rules):
        proto = r.get("protocol")
        protos = proto if isinstance(proto, list) else ([proto] if proto else [])
        if bt_idx is None and "bittorrent" in protos and r.get("outboundTag") == "direct":
            bt_idx = i
        if first_proxy_idx is None and r.get("outboundTag") == "proxy":
            first_proxy_idx = i
    if bt_idx is None:
        return False, f"{fname} 缺少 protocol=bittorrent 的 direct 规则"
    if routing_name == "blacklist" and bt_idx != 0:
        return False, f"blacklist.json 首条规则不是 bittorrent 协议直连（实际位置 {bt_idx}）"
    if first_proxy_idx is not None and bt_idx > first_proxy_idx:
        return False, (
            f"{fname} 中 bittorrent 直连（第 {bt_idx + 1} 条）排在代理规则"
            f"（第 {first_proxy_idx + 1} 条）之后，无法防泄露")
    msg = f"静态断言通过：{fname} 第 {bt_idx + 1} 条为 bittorrent 协议直连"
    offset = log_path.stat().st_size if log_path.is_file() else 0
    tag = probe_bittorrent_live(port, log_path, offset)
    if tag is None:
        return True, msg + "；活探针未完成，已按注释降级为静态断言"
    if tag != anchor["expect"]:
        return False, (msg + f"；但活探针日志显示出站为 {tag}，"
                       f"期望 {anchor['expect']}")
    return True, msg + f"；活探针佐证：日志出站为 {tag}"


def main() -> int:
    parser = argparse.ArgumentParser(description="锚点断言：真实流量验分流")
    parser.add_argument("--repo", default=str(ROOT))
    parser.add_argument("--xray", default=None,
                        help="Xray 可执行文件（默认 <repo>/tools/xray）")
    parser.add_argument("--asset-dir", default=None,
                        help="geo dat 目录（默认 <repo>/publish）")
    parser.add_argument("--routing", default="whitelist",
                        choices=["whitelist", "whitelist_noad", "global", "blacklist",
                                 "lite_ai"])
    parser.add_argument("--anchors", default=None,
                        help="锚点文件（默认 <repo>/tests/anchors.json）")
    parser.add_argument("--work-dir", default=None,
                        help="测试配置与日志目录（默认 <repo>/tmp/anchors）")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    xray_bin = Path(args.xray) if args.xray else repo / "tools" / "xray"
    asset_dir = (Path(args.asset_dir) if args.asset_dir
                 else repo / "publish")
    anchors_path = (Path(args.anchors) if args.anchors
                    else repo / "tests" / "anchors.json")
    work_dir = (Path(args.work_dir) if args.work_dir
                else repo / "tmp" / "anchors")
    work_dir.mkdir(parents=True, exist_ok=True)

    try:
        if not xray_bin.is_file():
            raise ValueError(f"找不到 Xray 可执行文件: {xray_bin}")
        for needed in (asset_dir / "geoip.dat", asset_dir / "geosite.dat"):
            if not needed.is_file():
                raise ValueError(f"缺失 Geo 文件: {needed}（先下载上游 dat）")
        anchors_all = load_json(anchors_path)
        if isinstance(anchors_all, dict):
            anchors_all = anchors_all["anchors"]
        anchors = [a for a in anchors_all
                   if a.get("routing", "whitelist") == args.routing]
        if not anchors:
            raise ValueError(
                f"{anchors_path} 里没有 routing={args.routing} 的锚点")
        strategies = load_template_strategies(repo)
        domain_strategy = strategies[f"{args.routing}.json"]

        port = free_port()
        cfg = build_config(repo, args.routing, work_dir, port, anchors,
                           domain_strategy)
        env = dict(os.environ)
        env["XRAY_LOCATION_ASSET"] = str(asset_dir.resolve())
        log_path = work_dir / "access.log"
        stderr_path = work_dir / f"xray-stderr-{args.routing}.log"
        if log_path.is_file():
            log_path.unlink()
        stderr_file = open(stderr_path, "w", encoding="utf-8")
        proc = subprocess.Popen(
            [str(xray_bin), "run", "-c", str(cfg)],
            env=env, stdout=subprocess.DEVNULL, stderr=stderr_file)
        failures: list[str] = []
        try:
            wait_port(port)
            for anchor in anchors:
                domain = anchor["domain"]
                expect = anchor["expect"]
                kind = anchor.get("kind", "domain")
                if kind == "bittorrent":
                    ok, detail = check_bittorrent_anchor(
                        anchor, repo, args.routing, port, log_path)
                    print(f"[{'PASS' if ok else 'FAIL'}] bittorrent "
                          f"expect={expect}: {detail}")
                    if not ok:
                        failures.append(f"bittorrent: {detail}")
                    continue
                offset = (log_path.stat().st_size
                          if log_path.is_file() else 0)
                rc = probe_domain(port, domain,
                                  use_hostname=(kind != "ip"))
                time.sleep(0.3)
                lines, _ = read_new_lines(log_path, offset)
                tag = find_outbound(lines, domain)
                label = (f"{domain} expect={expect}")
                if tag is None:
                    failures.append(f"{label}: 日志里没找到该目标的记录")
                    print(f"[FAIL] {label}: 日志里没找到该目标的记录")
                    continue
                if expect == "block":
                    # block 锚点：连接必须被拒（curl 非零），且日志是 block。
                    if rc == 0:
                        failures.append(
                            f"{label}: 日志是 block，但 curl 居然成功了")
                        print(f"[FAIL] {label}: 日志是 block，"
                              "但 curl 居然成功了")
                        continue
                if tag != expect:
                    failures.append(
                        f"{label}: 实际出站 {tag}")
                    print(f"[FAIL] {label}: 实际出站 {tag}")
                else:
                    print(f"[PASS] {label}: 实际出站 {tag}")
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)
            stderr_file.close()
            if proc.returncode not in (0, None, -15):
                err_tail = ""
                if stderr_path.is_file():
                    err_tail = stderr_path.read_text(
                        encoding="utf-8", errors="replace").strip()[-1000:]
                msg = f"Xray 进程异常退出（退出码 {proc.returncode}）"
                if err_tail:
                    msg += f"\n--- stderr ---\n{err_tail}"
                failures.append(msg)

        if failures:
            print(f"check_anchors.py: {args.routing} 锚点 "
                  f"{len(failures)} 条不符：")
            for item in failures:
                print(f"  - {item}")
            return 1
        print(f"check_anchors.py: {args.routing} 锚点全部通过 "
              f"（{len(anchors)} 条）")
        return 0
    except ValueError as exc:
        fail(str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
