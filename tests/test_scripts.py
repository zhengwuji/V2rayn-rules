#!/usr/bin/env python3
"""零外部依赖的 Python 单元测试套件：秒级拦截脚本回归、边界 Bug 与版本漂移。

覆盖范围：
  1. versions.json / build.yml / sources.txt / verify_cores.py 版本单源一致；
  2. build_hash.py 与 verify_release.py 独立重算结果逐字一致；
  3. check_category_counts.py：IPv4/IPv6 混排不崩溃、同方向承接隔离、配置移除不误报；
  4. build_routing.py：Xray DNS 优先级与无 expectIPs、IPv4/IPv6 广告屏蔽、
     sing-box DNS 拆条无空数组、blacklist 无裸域名且含 AI 分类、whitelist BT 直连与
     国内 QUIC 放行、个人层叠加去重；
  5. verify_cores.py：裸域名 fail-closed、IPOnDemand resolve 插入、Mock DNS 编解码；
  6. crosscheck_upstream.py：忽略清单解析与确定性输出；
  7. diagnose.py：路由与双核 DNS 命中链路诊断；
  8. merge_geosite.py：C1/C2 Protobuf 四种类型 + @属性往返无损合并与差额守卫；
  9. build_offline_bundle.py：离线整合包结构完整性校验。
"""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_hash  # noqa: E402
import build_offline_bundle  # noqa: E402
import build_routing  # noqa: E402
import check_category_counts  # noqa: E402
import common_xray  # noqa: E402
import crosscheck_upstream  # noqa: E402
import diagnose  # noqa: E402
import merge_geosite  # noqa: E402
import verify_cores  # noqa: E402
import verify_release  # noqa: E402


class TestVersionAndHashSync(unittest.TestCase):
    def test_versions_in_sync_across_repo(self) -> None:
        versions = common_xray.load_versions(ROOT)
        build_yml = (ROOT / ".github" / "workflows" / "build.yml").read_text(encoding="utf-8")
        env = verify_release.parse_workflow_env(build_yml)
        self.assertEqual(env["XRAY_VERSION"], versions["xray_version"])
        self.assertEqual(env["SINGBOX_VERSION"], versions["singbox_version"])
        self.assertEqual(env["GEODAT2SRS_REF"], versions["geodat2srs_ref"])
        self.assertIn(f"SINGBOX_SHA256: {versions['singbox_sha256']}", build_yml)
        self.assertEqual(verify_cores.XRAY_VERSION, versions["xray_version"])
        self.assertEqual(verify_cores.SINGBOX_VERSION, versions["singbox_version"])

        health_yml = (ROOT / ".github" / "workflows" / "health.yml").read_text(encoding="utf-8")
        self.assertIn("versions.json", health_yml)
        self.assertIn(f"当前 {versions['xray_version']}", health_yml)

        sources = (ROOT / "sources.txt").read_text(encoding="utf-8")
        self.assertIn(f"/v{versions['xray_version']}/Xray-linux-64.zip", sources)
        self.assertIn(
            f"/v{versions['singbox_version']}/sing-box-{versions['singbox_version']}-linux-amd64.tar.gz",
            sources,
        )

    def test_build_hash_matches_verify_release(self) -> None:
        versions = common_xray.load_versions(ROOT)
        h_build = build_hash.compute(
            ROOT,
            versions["geodat2srs_ref"],
            versions["xray_version"],
            versions["singbox_version"],
        )
        v2rayn_raw = {
            p.name: p.read_bytes() for p in sorted((ROOT / "v2rayN").glob("*.json"))
        }
        code_files = {
            rel: (ROOT / rel).read_bytes()
            for rel in sorted(verify_release.BUILD_CODE_ALLOWLIST)
            if (ROOT / rel).is_file()
        }
        h_verify = verify_release.compute_build_hash(
            v2rayn_raw,
            code_files,
            versions["geodat2srs_ref"],
            versions["xray_version"],
            versions["singbox_version"],
        )
        self.assertEqual(h_build, h_verify)
        # 确认 verify_release 显式拉取的文件集合覆盖全部 v2rayN/*.json
        expected_v2rayn = set(
            verify_release.ROUTING_FILES
            + ("template.json",)
            + verify_release.DNS_FILES
            + verify_release.EXTRA_V2RAYN_FILES
        )
        self.assertEqual(set(v2rayn_raw), expected_v2rayn)


class TestCheckCategoryCounts(unittest.TestCase):
    def test_uncovered_geoip_mixed_ipv4_and_ipv6_no_crash(self) -> None:
        v4_super = ipaddress.ip_network("1.1.0.0/16")
        v4_sub = ipaddress.ip_network("1.1.2.0/24")
        v4_miss = ipaddress.ip_network("8.8.8.0/24")
        v6_super = ipaddress.ip_network("2400:3200::/32")
        v6_sub = ipaddress.ip_network("2400:3200:baba::/48")
        v6_miss = ipaddress.ip_network("2001:4860:4860::/48")

        new_cats = {
            "cn": [
                (v4_super.network_address.packed, v4_super.prefixlen),
                (v6_super.network_address.packed, v6_super.prefixlen),
            ],
        }
        lost = {
            (v4_sub.network_address.packed, v4_sub.prefixlen),
            (v4_miss.network_address.packed, v4_miss.prefixlen),
            (v6_sub.network_address.packed, v6_sub.prefixlen),
            (v6_miss.network_address.packed, v6_miss.prefixlen),
        }
        uncovered = check_category_counts.uncovered_geoip_lost(
            lost, new_cats, allowed_cats={"cn"}
        )
        self.assertEqual(uncovered, ["8.8.8.0/24", "2001:4860:4860::/48"])

    def test_uncovered_geosite_same_direction_only(self) -> None:
        directions = check_category_counts.collect_category_directions(ROOT)
        new_cats = {
            "cn": [(2, "baidu.com")],
            "tld-cn": [(2, "cn")],
            "geolocation-!cn": [(2, "lost-domain.com")],
            "unused-cat": [(2, "lost-domain2.com")],
        }
        allowed = check_category_counts.same_direction_categories(
            "geosite", "cn", directions, set(new_cats)
        )
        self.assertIn("cn", allowed)
        self.assertIn("tld-cn", allowed)
        self.assertNotIn("geolocation-!cn", allowed)
        self.assertNotIn("unused-cat", allowed)
        uncovered = check_category_counts.uncovered_geosite_lost(
            {"lost-domain.com", "lost-domain2.com", "a.cn"},
            new_cats,
            allowed_cats=allowed,
        )
        self.assertEqual(uncovered, ["lost-domain.com", "lost-domain2.com"])

    def test_removed_category_in_config_does_not_fail_compare(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            prev_manifest = td / "manifest.json"
            prev_manifest.write_text(
                json.dumps({
                    "category_counts": {
                        "geosite": {"cn": 100, "example-removed-cat": 20},
                        "geoip": {"cn": 50},
                    }
                }),
                encoding="utf-8",
            )
            current_counts = {
                "geosite": {"cn": 100},
                "geoip": {"cn": 50},
            }
            # 模拟某分类已从配置移除（不在 ROOT 路由里），不应判失败
            rc = check_category_counts.compare(
                prev_manifest, current_counts,
                prev_geosite_dat=None, geosite_dat=None,
                threshold=20.0, repo=ROOT,
            )
            self.assertEqual(rc, 0)


class TestBuildRoutingAndDNS(unittest.TestCase):
    def test_xray_dns_precedence_and_dual_stack_ads(self) -> None:
        direct = ["domain:longbridgehk.com", "domain:linuxdo.org"]
        proxy = ["domain:ip.cn", "geosite:meta"]
        dns_xr = build_routing.build_dns_v2ray(direct, proxy)
        dns_sb = build_routing.build_dns_singbox(direct, proxy)
        build_routing.verify_dns(dns_xr, dns_sb, direct, proxy)

        self.assertEqual(
            dns_xr["hosts"]["geosite:category-ads-all"], ["127.0.0.1", "::1"]
        )
        servers = dns_xr["servers"]
        idx_proxy = next(i for i, s in enumerate(servers) if "domain:ip.cn" in s.get("domains", []))
        idx_direct = next(i for i, s in enumerate(servers) if "domain:longbridgehk.com" in s.get("domains", []))
        idx_noncn = next(i for i, s in enumerate(servers) if "geosite:geolocation-!cn" in s.get("domains", []))
        self.assertLess(idx_proxy, idx_direct)
        self.assertLess(idx_direct, idx_noncn)
        self.assertNotIn("expectIPs", servers[idx_direct])

    def test_singbox_dns_split_and_geosite_only_proxy(self) -> None:
        direct = ["domain:linuxdo.org"]
        proxy_geosite_only = ["geosite:meta", "geosite:binance"]
        dns_xr = build_routing.build_dns_v2ray(direct, proxy_geosite_only)
        dns_sb = build_routing.build_dns_singbox(direct, proxy_geosite_only)
        build_routing.verify_dns(dns_xr, dns_sb, direct, proxy_geosite_only)

        for rule in dns_sb["rules"]:
            self.assertFalse("domain_suffix" in rule and "rule_set" in rule)
            for k in ("domain_suffix", "rule_set"):
                if k in rule:
                    self.assertTrue(len(rule[k]) > 0)

    def test_whitelist_bt_and_quic_order_and_blacklist_ai(self) -> None:
        direct = build_routing.read_custom(ROOT / "custom-direct.txt")
        proxy = build_routing.read_custom(ROOT / "custom-proxy.txt")
        wl = build_routing.build_whitelist(direct, proxy, include_ads=True)
        wl_noad = build_routing.build_whitelist(direct, proxy, include_ads=False)
        gl = build_routing.build_global()
        bl = build_routing.build_blacklist()
        build_routing.verify("whitelist.json", wl, direct, proxy)
        build_routing.verify("whitelist_noad.json", wl_noad, direct, proxy)
        build_routing.verify("global.json", gl, direct, proxy)
        build_routing.verify("blacklist.json", bl, direct, proxy)

        wl_remarks = [r["remarks"] for r in wl]
        self.assertIn("广告与遥测拦截", wl_remarks)
        self.assertLess(wl_remarks.index("bittorrent直连"), wl_remarks.index("手动代理"))
        self.assertGreater(wl_remarks.index("阻断境外UDP443禁QUIC"), wl_remarks.index("国内域名直连"))
        self.assertLess(wl_remarks.index("阻断境外UDP443禁QUIC"), wl_remarks.index("其余全部代理"))
        self.assertIn("组网与内网后缀直连", wl_remarks)
        self.assertIn("组网IP直连", wl_remarks)
        self.assertIn("系统更新直连", wl_remarks)
        self.assertIn("游戏下载CDN直连", wl_remarks)

        # 无广告预设不得含广告/遥测拦截，但须保留 BT、组网与更新/游戏 CDN 直连
        noad_text = json.dumps(wl_noad, ensure_ascii=False)
        self.assertNotIn("category-ads-all", noad_text)
        self.assertNotIn("category-telemetry", noad_text)
        self.assertIn("bittorrent", noad_text)
        self.assertIn("100.64.0.0/10", noad_text)
        self.assertIn("steamcontent.com", noad_text)

        # 黑名单含 AI、开发服务、流媒体与组网直连
        api_rule = next(r for r in bl if r["remarks"] == "api.ip.sb代理")
        self.assertEqual(api_rule["domain"], ["full:api.ip.sb"])
        ai_rule = next(r for r in bl if r["remarks"] == "AI服务代理")
        self.assertEqual(ai_rule["domain"], ["geosite:category-ai-!cn"])
        dev_rule = next(r for r in bl if r["remarks"] == "海外开发服务代理")
        self.assertIn("geosite:github", dev_rule["domain"])
        media_rule = next(r for r in bl if r["remarks"] == "海外流媒体与通讯代理")
        self.assertIn("geosite:netflix", media_rule["domain"])
        self.assertIn("100.64.0.0/10", json.dumps(bl))
        self.assertIn("100.64.0.0/10", json.dumps(gl))

    def test_dns_private_and_lan_suffix_local_without_expectips(self) -> None:
        direct = ["domain:linuxdo.org"]
        proxy = ["domain:ip.cn"]
        dns_xr = build_routing.build_dns_v2ray(direct, proxy)
        dns_sb = build_routing.build_dns_singbox(direct, proxy)
        tun_sb = build_routing.build_dns_singbox(direct, proxy, tun=True)
        build_routing.verify_dns(dns_xr, dns_sb, direct, proxy, tun_singbox=tun_sb)
        sufs = ["ts.net", "local", "lan", "home.arpa", "localdomain", "internal", "intranet"]

        # Xray：内网 / 组网规则排在远程条目之前，且不带 expectIPs。
        xr_servers = dns_xr["servers"]
        private_idx = [i for i, s in enumerate(xr_servers)
                       if "geosite:private" in s.get("domains", [])]
        self.assertTrue(private_idx)
        self.assertNotIn("expectIPs", xr_servers[private_idx[0]])
        noncn_idx = next(i for i, s in enumerate(xr_servers)
                         if "geosite:geolocation-!cn" in s.get("domains", []))
        self.assertLess(private_idx[0], noncn_idx)
        for s in xr_servers:
            dom = s.get("domains", [])
            if any(f"domain:{suf}" in dom for suf in sufs):
                self.assertNotIn("expectIPs", s)
            if "geosite:win-update" in dom or "geosite:apple-update" in dom:
                self.assertNotIn("expectIPs", s)
                self.assertFalse(s.get("skipFallback"))
                self.assertNotIn("geosite:cn", dom)

        # sing-box：local 升级为按 IP 直连的国内 DoH，规则排在远程 final 之前。
        local = next(s for s in dns_sb["servers"] if s.get("tag") == "local")
        self.assertEqual(local["type"], "https")
        self.assertEqual(local["server"], "223.5.5.5")
        self.assertEqual(local["server_port"], 443)
        self.assertEqual(local["path"], "/dns-query")
        self.assertTrue(local["tls"]["enabled"])
        self.assertEqual(local["tls"]["server_name"], "dns.alidns.com")
        self.assertNotIn("detour", local)
        self.assertEqual(dns_sb["final"], "remote")

        rules = dns_sb["rules"]
        cn_idx = next(i for i, r in enumerate(rules)
                      if "geosite-cn" in r.get("rule_set", []))
        priv_idx = next(i for i, r in enumerate(rules)
                        if "geosite-private" in r.get("rule_set", []))
        suf_idx = next(i for i, r in enumerate(rules)
                       if "domain_suffix" in r and set(sufs) <= set(r["domain_suffix"]))
        self.assertLess(priv_idx, cn_idx)
        self.assertLess(suf_idx, cn_idx)
        self.assertEqual(rules[priv_idx].get("server"), "local")

        # TUN 预设与普通预设差异化：开启 reverse_mapping（Avoid sing-box 1.14 deprecated independent_cache）。
        self.assertTrue(tun_sb.get("reverse_mapping"))
        self.assertEqual(tun_sb.get("cache_capacity"), 4096)
        self.assertNotIn("independent_cache", tun_sb)
        self.assertFalse(dns_sb.get("reverse_mapping", False))

    def test_quic_order_bt_in_global_and_lite_ai(self) -> None:
        direct = build_routing.read_custom(ROOT / "custom-direct.txt")
        proxy = build_routing.read_custom(ROOT / "custom-proxy.txt")
        wl = build_routing.build_whitelist(direct, proxy, include_ads=True)
        wl_noad = build_routing.build_whitelist(direct, proxy, include_ads=False)
        gl = build_routing.build_global()
        bl = build_routing.build_blacklist()
        lite = build_routing.build_lite_ai(direct, proxy)
        build_routing.verify("lite_ai.json", lite, direct, proxy)

        for rules in (wl, wl_noad):
            remarks = [r["remarks"] for r in rules]
            q = remarks.index("阻断境外UDP443禁QUIC")
            q_rule = rules[q]
            self.assertEqual(q_rule["domain"], ["geosite:google", "geosite:geolocation-!cn"])
            self.assertGreater(q, remarks.index("Apple/Google中国节点直连"))
            self.assertLess(q, remarks.index("境外域名代理"))
            self.assertLess(q, remarks.index("局域网IP直连"))
            self.assertLess(q, remarks.index("其余全部代理"))

        bl_remarks = [r["remarks"] for r in bl]
        q = bl_remarks.index("阻断UDP443禁QUIC")
        for name in ("局域网域名直连", "组网与内网后缀直连", "局域网IP直连", "组网IP直连"):
            self.assertGreater(q, bl_remarks.index(name))

        gl_remarks = [r["remarks"] for r in gl]
        self.assertLess(gl_remarks.index("广告与遥测拦截"), gl_remarks.index("bittorrent直连"))
        self.assertLess(gl_remarks.index("bittorrent直连"), gl_remarks.index("局域网域名直连"))
        bt_rule = next(r for r in gl if r["remarks"] == "bittorrent直连")
        self.assertEqual(bt_rule["outboundTag"], "direct")
        self.assertEqual(bt_rule["protocol"], ["bittorrent"])

        self.assertEqual([r["remarks"] for r in lite], [
            "广告与遥测拦截", "bittorrent直连", "局域网域名直连",
            "组网与内网后缀直连", "手动直连", "手动代理",
            "AI 与海外开发服务代理", "局域网IP直连", "组网IP直连", "其余全部直连"])
        ai_rule = next(r for r in lite if r["remarks"] == "AI 与海外开发服务代理")
        self.assertEqual(ai_rule["outboundTag"], "proxy")
        self.assertEqual(ai_rule["domain"], [
            "geosite:category-ai-!cn", "geosite:github", "geosite:docker",
            "geosite:npmjs", "domain:pypi.org", "domain:files.pythonhosted.org",
            "geosite:google"])
        final_rule = lite[-1]
        self.assertEqual(final_rule["outboundTag"], "direct")
        self.assertEqual(final_rule["port"], "0-65535")
        self.assertEqual(final_rule["network"], "tcp,udp")

    def test_ad_allow_inserted_before_ads_and_dns(self) -> None:
        ad_allow = ["domain:safe-ads.example", "geosite:category-ads"]
        direct = ["domain:linuxdo.org"]
        proxy = ["domain:ip.cn"]
        block = ["domain:blocked.example"]
        cases = (
            ("whitelist.json", build_routing.build_whitelist(direct, proxy, block, True, ad_allow)),
            ("whitelist_noad.json", build_routing.build_whitelist(direct, proxy, block, False, ad_allow)),
            ("global.json", build_routing.build_global(block, ad_allow)),
            ("blacklist.json", build_routing.build_blacklist(block, ad_allow)),
            ("lite_ai.json", build_routing.build_lite_ai(direct, proxy, block, ad_allow)),
        )
        for name, rules in cases:
            build_routing.verify(name, rules, direct, proxy, block, ad_allow=ad_allow)
            remarks = [r["remarks"] for r in rules]
            if "广告与遥测拦截" in remarks:
                idx = remarks.index("广告防误杀放行")
                self.assertLess(idx, remarks.index("广告与遥测拦截"))
                self.assertEqual(rules[idx]["outboundTag"], "direct")
                self.assertEqual(rules[idx]["domain"], ad_allow)
            else:
                self.assertNotIn("广告防误杀放行", remarks)

        dns_xr = build_routing.build_dns_v2ray(direct, proxy, block, ad_allow=ad_allow)
        dns_sb = build_routing.build_dns_singbox(direct, proxy, block, ad_allow=ad_allow)
        tun_sb = build_routing.build_dns_singbox(direct, proxy, block, ad_allow=ad_allow, tun=True)
        build_routing.verify_dns(dns_xr, dns_sb, direct, proxy,
                                 ad_allow=ad_allow, tun_singbox=tun_sb)
        xr_servers = dns_xr["servers"]
        allow_i = next(i for i, s in enumerate(xr_servers)
                       if "domain:safe-ads.example" in s.get("domains", []))
        # Xray 侧广告拦截靠 hosts（额→127.0.0.1），放行规则必须排在
        # 所有常规服务器（内网 / 远程 / 兜底）之前。
        self.assertEqual(allow_i, 0)
        self.assertIn("geosite:category-ads-all", dns_xr["hosts"])
        priv_i = next(i for i, s in enumerate(xr_servers)
                      if "geosite:private" in s.get("domains", []))
        self.assertLess(allow_i, priv_i)
        sb_rules = dns_sb["rules"]
        sb_allow_i = next(i for i, r in enumerate(sb_rules)
                          if "safe-ads.example" in r.get("domain_suffix", []))
        sb_ads_i = next(i for i, r in enumerate(sb_rules)
                        if "geosite-category-ads-all" in r.get("rule_set", []))
        self.assertLess(sb_allow_i, sb_ads_i)

        # 放行与拦截互斥（fail-closed）。
        with self.assertRaises(ValueError):
            build_routing.check_custom_conflicts(
                direct, proxy, ["domain:safe-ads.example"], ad_allow)

    def test_template_lists_five_latest_presets(self) -> None:
        template = json.loads((ROOT / "v2rayN" / "template.json").read_text(encoding="utf-8"))
        items = template["routingItems"]
        self.assertEqual(len(items), 5)
        self.assertEqual([i["remarks"] for i in items],
                         ["智能分流", "智能分流-无广告", "全局代理", "仅代理被墙", "极简AI开发"])
        self.assertEqual(set(verify_release.ROUTING_FILES),
                         {"whitelist.json", "whitelist_noad.json", "global.json",
                          "blacklist.json", "lite_ai.json"})
        for item, fname in zip(items, verify_release.ROUTING_FILES):
            self.assertTrue(item["url"].endswith("/v2rayN/" + fname))
            self.assertIn("/main/v2rayN/", item["url"])
        lite = items[-1]
        self.assertEqual(lite["domainStrategy"], "AsIs")
        self.assertEqual(lite["finalOutboundTag"], "direct")

    def test_personal_layer_merges_cleanly(self) -> None:
        base_d = build_routing.load_layered_custom(ROOT / "custom-direct.txt", None)
        with tempfile.TemporaryDirectory() as tmpdir:
            pfile = Path(tmpdir) / "personal-direct.txt"
            pfile.write_text(
                "# 示例个人层\ndomain:taobao.com\ndomain:custom-personal.example\n",
                encoding="utf-8",
            )
            merged_d = build_routing.load_layered_custom(ROOT / "custom-direct.txt", pfile)
        self.assertNotIn("domain:custom-personal.example", base_d)
        self.assertIn("domain:custom-personal.example", merged_d)
        self.assertEqual(len(merged_d), len(set(merged_d)))


class TestVerifyCoresGuards(unittest.TestCase):
    def test_singbox_config_rejects_bare_domain(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            v2 = td / "v2rayN"
            v2.mkdir()
            shutil.copy(ROOT / "v2rayN" / "dns_singbox_normal.json", v2 / "dns_singbox_normal.json")
            (v2 / "bad.json").write_text(
                json.dumps([{"outboundTag": "proxy", "domain": ["api.ip.sb"]}]),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                verify_cores.build_singbox_config(td, td, {}, "bad.json", "direct")

    def test_singbox_config_include_resolve_and_dns_packet_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            srs_dir = td / "srs"
            srs_dir.mkdir()
            gs, gi = verify_cores.collect_categories(ROOT)
            srs_paths = {}
            for cat in gs:
                p = srs_dir / f"geosite-{cat}.srs"
                p.write_bytes(b"SRS\x01")
                srs_paths[f"geosite-{cat}"] = p
            for cat in gi:
                p = srs_dir / f"geoip-{cat}.srs"
                p.write_bytes(b"SRS\x01")
                srs_paths[f"geoip-{cat}"] = p
            cfg_path = verify_cores.build_singbox_config(
                ROOT, td, srs_paths, "whitelist.json", "proxy", include_resolve=True
            )
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(cfg["route"]["rules"][0].get("action"), "sniff")
            self.assertEqual(cfg["route"]["rules"][1], {"action": "resolve"})

        # DNS 请求包解析 & A/AAAA 响应构造测试
        q = (
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x03www\x05baidu\x03com\x00\x00\x01\x00\x01"
        )
        self.assertEqual(verify_cores._parse_dns_qname(q), "www.baidu.com")
        resp = verify_cores._build_dns_response(q, "223.5.5.5")
        self.assertEqual(resp[:2], b"\x12\x34")
        self.assertEqual(resp[-4:], bytes([223, 5, 5, 5]))


class TestCrosscheckAndDiagnose(unittest.TestCase):
    def test_read_ignore(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "ignore.txt"
            p.write_text("# comment\n  Example.COM.  # inline\n\nfoo.bar\n", encoding="utf-8")
            self.assertEqual(crosscheck_upstream.read_ignore(p), {"example.com", "foo.bar"})
            # 确保剥掉 domain: 前缀后能被 Cover 正确覆盖
            cov = crosscheck_upstream.Cover([(2, crosscheck_upstream.norm("domain:chaipip.com"[len("domain:"):]))])
            self.assertTrue(cov.covered("chaipip.com"))
            self.assertTrue(cov.covered("www.chaipip.com"))

    def test_diagnose_routing_and_dns(self) -> None:
        res = diagnose.diagnose_targets(
            ["longbridgehk.com", "ip.cn", "api.ip.sb", "223.5.5.5",
             "steamcontent.com", "myhost.ts.net", "100.64.0.1", "pypi.org"],
            ROOT,
        )
        by_t = {r["target"]: r for r in res}
        self.assertEqual(by_t["longbridgehk.com"]["routing"]["whitelist"]["outbound"], "direct")
        self.assertEqual(by_t["longbridgehk.com"]["routing"]["whitelist_noad"]["outbound"], "direct")
        self.assertEqual(by_t["longbridgehk.com"]["dns"]["xray"]["server"], "223.5.5.5")
        self.assertEqual(by_t["longbridgehk.com"]["dns"]["singbox"]["server"], "local")
        self.assertEqual(by_t["ip.cn"]["routing"]["whitelist"]["outbound"], "proxy")
        self.assertEqual(by_t["ip.cn"]["dns"]["singbox"]["server"], "remote")
        self.assertEqual(by_t["api.ip.sb"]["routing"]["blacklist"]["outbound"], "proxy")
        self.assertEqual(by_t["223.5.5.5"]["routing"]["whitelist"]["outbound"], "direct")
        self.assertEqual(by_t["steamcontent.com"]["routing"]["whitelist"]["outbound"], "direct")
        self.assertEqual(by_t["myhost.ts.net"]["routing"]["global"]["outbound"], "direct")
        self.assertEqual(by_t["100.64.0.1"]["routing"]["global"]["outbound"], "direct")
        self.assertEqual(by_t["pypi.org"]["routing"]["blacklist"]["outbound"], "proxy")

        # UDP 443：手动直连国内域名与组网直连 IP 放行；精准限定境外域名阻断，不误拦纯 IP/未收录域名
        udp_res = diagnose.diagnose_targets(
            ["linuxdo.org", "unknown-overseas.example", "100.64.0.1"],
            ROOT, network="udp", port=443
        )
        by_u = {r["target"]: r for r in udp_res}
        self.assertEqual(by_u["linuxdo.org"]["routing"]["whitelist"]["outbound"], "direct")
        self.assertEqual(by_u["100.64.0.1"]["routing"]["whitelist"]["outbound"], "direct")
        self.assertEqual(by_u["unknown-overseas.example"]["routing"]["whitelist"]["outbound"], "proxy")
        self.assertEqual(by_u["unknown-overseas.example"]["routing"]["blacklist"]["outbound"], "block")
        # 已知境外 geosite 域名（用模拟 geosite 覆盖对象）UDP 443 精确阻断
        class _FakeCover:
            def __init__(self, domains):
                self._domains = set(domains)
            def covered(self, domain):
                return domain in self._domains

        wl_rules = json.loads((ROOT / "v2rayN" / "whitelist.json").read_text(encoding="utf-8"))
        hit = diagnose.eval_routing(
            "youtube.com", False, wl_rules,
            {"google": _FakeCover({"youtube.com"})}, {}, "udp", 443
        )
        self.assertEqual(hit["outbound"], "block")
        self.assertEqual(hit["remarks"], "阻断境外UDP443禁QUIC")


class TestMergeGeositeAndOfflineBundle(unittest.TestCase):
    def _sample_geosite_bytes(self) -> bytes:
        sites = [
            merge_geosite.GeoSite(
                country_code="CN",
                domains=[
                    merge_geosite.DomainEntry(merge_geosite.DOMAIN_PLAIN, "keyword-cn"),
                    merge_geosite.DomainEntry(merge_geosite.DOMAIN_REGEX, r"^test\d+\.cn$"),
                    merge_geosite.DomainEntry(
                        merge_geosite.DOMAIN_ROOT,
                        "baidu.com",
                        attributes=(
                            merge_geosite.Attribute(key="cn", bool_value=True),
                            merge_geosite.Attribute(key="rank", int_value=7),
                        ),
                    ),
                    merge_geosite.DomainEntry(merge_geosite.DOMAIN_FULL, "www.qq.com"),
                ],
            ),
            merge_geosite.GeoSite(
                country_code="GEOLOCATION-!CN",
                domains=[merge_geosite.DomainEntry(merge_geosite.DOMAIN_ROOT, "google.com")],
            ),
            merge_geosite.GeoSite(
                country_code="CATEGORY-ADS-ALL",
                domains=[merge_geosite.DomainEntry(merge_geosite.DOMAIN_ROOT, "ads.example")],
            ),
        ]
        return merge_geosite.encode_geosite_list(sites)

    def test_protobuf_roundtrip_preserves_all_types_and_attrs(self) -> None:
        raw = self._sample_geosite_bytes()
        cats, doms = merge_geosite.verify_roundtrip(raw)
        self.assertEqual(cats, 3)
        self.assertEqual(doms, 6)

    def test_complement_registry_merge_and_forbid_new_category(self) -> None:
        raw = self._sample_geosite_bytes()
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            comp = td / "extra-cn.txt"
            comp.write_text("# comment\ndomain:newcn.org\nfull:exact.cn.org\n", encoding="utf-8")
            reg = td / "registry.json"
            reg.write_text(
                json.dumps({
                    "version": 1,
                    "allowed_targets": ["cn", "geolocation-!cn", "category-ads-all"],
                    "complements": [
                        {"name": "extra-cn", "target": "cn", "source": "extra-cn.txt", "enabled": True}
                    ],
                }),
                encoding="utf-8",
            )
            merged, info = merge_geosite.merge_with_registry(raw, reg, td)
            self.assertEqual(info["lost"], [])
            self.assertEqual(info["unmapped"], [])
            self.assertEqual(info["complements"][0]["added"], 2)
            # 确定性：同一输入合并两次逐字节相同
            merged2, _ = merge_geosite.merge_with_registry(raw, reg, td)
            self.assertEqual(merged, merged2)

            # 非法新建分类必须 fail-closed
            bad_reg = td / "bad-registry.json"
            bad_reg.write_text(
                json.dumps({
                    "version": 1,
                    "allowed_targets": ["cn", "geolocation-!cn", "category-ads-all"],
                    "complements": [
                        {"name": "bad", "target": "my-custom-cat", "source": "extra-cn.txt", "enabled": True}
                    ],
                }),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                merge_geosite.merge_with_registry(raw, bad_reg, td)

    def test_build_offline_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            assets = td / "publish"
            srs_root = td / "sing-box"
            (srs_root / "rule-set-geoip").mkdir(parents=True)
            (srs_root / "rule-set-geosite").mkdir(parents=True)
            assets.mkdir()
            (assets / "geoip.dat").write_bytes(b"fake-geoip")
            (assets / "geosite.dat").write_bytes(b"fake-geosite")
            gs, gi = verify_cores.collect_categories(ROOT)
            for c in gs:
                (srs_root / "rule-set-geosite" / f"geosite-{c}.srs").write_bytes(b"SRS\x01")
            for c in gi:
                (srs_root / "rule-set-geoip" / f"geoip-{c}.srs").write_bytes(b"SRS\x01")
            out_zip = td / "v2rayN-offline-bundle.zip"
            counts = build_offline_bundle.build_bundle(ROOT, assets, srs_root, out_zip)
            self.assertEqual(counts["dat"], 2)
            self.assertEqual(counts["srs"], len(gs) + len(gi))
            with zipfile.ZipFile(out_zip) as zf:
                names = set(zf.namelist())
                self.assertIn("v2rayN-offline-bundle/README-OFFLINE.txt", names)
                self.assertIn("v2rayN-offline-bundle/bin/geoip.dat", names)
                self.assertIn("v2rayN-offline-bundle/v2rayN/template.json", names)
                self.assertIn("v2rayN-offline-bundle/v2rayN/simple_dns.json", names)
                self.assertIn("v2rayN-offline-bundle/bin/srss/geosite-category-ai-!cn.srs", names)


if __name__ == "__main__":
    unittest.main()
