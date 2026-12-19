"""新增诊断 / 性能 / 多客户端导出 / Issue 草稿工具的纯标准库测试。"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import benchmark_rules  # noqa: E402
import crosscheck_issue_draft  # noqa: E402
import diagnose  # noqa: E402
import export_clients  # noqa: E402


def run_cli(script: str, *args: str, cwd: Path | None = None):
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    return subprocess.run(
        [sys.executable, str(SCRIPTS / script), *args],
        cwd=str(cwd or ROOT), capture_output=True, text=True,
        encoding="utf-8", errors="replace", env=env, timeout=120)


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")


class DiagnoseToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        v2 = self.repo / "v2rayN"
        v2.mkdir()
        whitelist = [
            {
                "domain": ["geosite:category-ads-all"],
                "outboundTag": "block", "remarks": "ads",
            },
            {
                "protocol": ["bittorrent"],
                "outboundTag": "direct", "remarks": "bt",
            },
            {
                "domain": ["geosite:private"],
                "outboundTag": "direct", "remarks": "lan",
            },
            {
                "domain": ["domain:direct.example"],
                "outboundTag": "direct", "remarks": "direct",
            },
            {
                "ip": ["223.5.5.5/32"],
                "outboundTag": "direct", "remarks": "dns-direct",
            },
            {
                "network": "tcp,udp", "port": "0-65535",
                "outboundTag": "proxy", "remarks": "final",
            },
        ]
        write_json(v2 / "whitelist.json", whitelist)
        write_json(v2 / "whitelist_noad.json", whitelist[1:])
        write_json(v2 / "global.json", [{
            "network": "tcp,udp", "port": "0-65535",
            "outboundTag": "proxy",
        }])
        write_json(v2 / "blacklist.json", [
            {"ip": ["223.5.5.5/32"], "outboundTag": "direct"},
            {
                "network": "tcp,udp", "port": "0-65535",
                "outboundTag": "proxy",
            },
        ])
        write_json(v2 / "dns_v2ray_normal.json", {
            "hosts": {},
            "servers": [{"address": "223.5.5.5"}],
        })
        write_json(v2 / "dns_singbox_normal.json", {
            "rules": [], "final": "remote",
        })
        (self.repo / "custom-direct.txt").write_text(
            "domain:shared.example\n", encoding="utf-8")
        (self.repo / "custom-proxy.txt").write_text("", encoding="utf-8")
        (self.repo / "custom-block.txt").write_text("", encoding="utf-8")
        (self.repo / "rules").mkdir()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_protocol_rule_can_match_via_cli(self) -> None:
        proc = run_cli(
            "diagnose.py", "--repo", str(self.repo), "--json",
            "--network", "udp", "--port", "6881",
            "--protocol", "bittorrent", "plain.example")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        item = data[0]
        self.assertEqual(item["protocol"], "bittorrent")
        hit = item["routing"]["whitelist"]
        self.assertEqual(hit["outbound"], "direct")
        self.assertEqual(hit["rule_index"], 2)
        self.assertTrue(hit["matched"].startswith("protocol:bittorrent:udp:6881"))
        self.assertEqual(item["routing"]["global"]["outbound"], "proxy")

    def test_ip_on_demand_simulation_and_fallback(self) -> None:
        proc = run_cli(
            "diagnose.py", "--repo", str(self.repo), "--json",
            "--ip", "223.5.5.5", "plain.example")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        item = json.loads(proc.stdout)[0]
        self.assertEqual(item["ip_on_demand"]["resolved_ip"], "223.5.5.5")
        self.assertEqual(item["ip_on_demand"]["source"], "manual")
        hit = item["routing"]["whitelist"]
        self.assertEqual(hit["outbound"], "direct")
        self.assertEqual(hit["matched_via"], "IPOnDemand")
        self.assertEqual(hit["resolved_ip"], "223.5.5.5")
        self.assertEqual(item["routing"]["global"]["outbound"], "proxy")
        self.assertEqual(item["routing"]["blacklist"]["outbound"], "proxy")

        proc2 = run_cli(
            "diagnose.py", "--repo", str(self.repo), "--json",
            "plain.example")
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        plain = json.loads(proc2.stdout)[0]
        self.assertIsNone(plain["ip_on_demand"]["resolved_ip"])
        self.assertEqual(plain["routing"]["whitelist"]["outbound"], "proxy")
        self.assertNotIn("matched_via", plain["routing"]["whitelist"])

    def test_dns_views_pollution_comparison(self) -> None:
        with mock.patch.object(diagnose, "resolve_system_dns",
                               return_value=["1.2.3.4"]), \
                mock.patch.object(diagnose, "resolve_doh_dns",
                                  return_value=["1.2.3.4"]):
            same = diagnose.check_dns_views(
                "example.test", use_system=True,
                doh_endpoint="https://dns.example/dns-query")
        self.assertTrue(same["same"])
        self.assertFalse(same["suspected_pollution"])

        with mock.patch.object(diagnose, "resolve_system_dns",
                               return_value=["10.10.10.10"]), \
                mock.patch.object(diagnose, "resolve_doh_dns",
                                  return_value=["93.184.216.34"]):
            diff = diagnose.check_dns_views(
                "example.test", use_system=True,
                doh_endpoint="https://dns.example/dns-query")
        self.assertFalse(diff["same"])
        self.assertTrue(diff["suspected_pollution"])
        self.assertIn("疑似", diff["message"])
        self.assertEqual(
            diagnose.select_simulated_ip(diff)[0], "93.184.216.34")

    def test_export_rule_dry_run_and_append_dedupe(self) -> None:
        personal = self.repo / "isolated-personal"
        proc = run_cli(
            "diagnose.py", "--repo", str(self.repo), "--json",
            "--export-rule", "direct", "--dry-run",
            "--personal-dir", str(personal),
            "New.Example.COM.", "new.example.com", "1.1.1.1",
            "plain.example")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(personal.exists())
        self.assertIn("[dry-run]", proc.stderr)
        self.assertIn("domain:new.example.com", proc.stderr)
        self.assertIn("domain:plain.example", proc.stderr)
        self.assertNotIn("domain:1.1.1.1", proc.stderr)

        proc2 = run_cli(
            "diagnose.py", "--repo", str(self.repo), "--json",
            "--export-rule", "direct",
            "--personal-dir", str(personal),
            "New.Example.COM.", "new.example.com", "1.1.1.1",
            "plain.example")
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        target = personal / "personal-direct.txt"
        self.assertTrue(target.is_file())
        self.assertEqual(
            target.read_text(encoding="utf-8").splitlines(),
            ["domain:new.example.com", "domain:plain.example"])

        proc3 = run_cli(
            "diagnose.py", "--repo", str(self.repo),
            "--export-rule", "direct",
            "--personal-dir", str(personal),
            "new.example.com")
        self.assertEqual(proc3.returncode, 0, proc3.stderr)
        self.assertIn("无新增", proc3.stdout)
        self.assertEqual(
            target.read_text(encoding="utf-8").count("domain:new.example.com"),
            1)

    def test_export_rule_ad_allow(self) -> None:
        personal = self.repo / "personal-ad"
        result = diagnose.export_personal_rules(
            ["ads.example"], "ad-allow", repo=self.repo,
            personal_dir=personal, dry_run=False)
        self.assertEqual(result["added"], 1)
        self.assertTrue((personal / "personal-ad-allow.txt").is_file())
        self.assertIn(
            "domain:ads.example",
            (personal / "personal-ad-allow.txt").read_text(encoding="utf-8"))


class BenchmarkToolTests(unittest.TestCase):
    def test_json_report_counts_baseline_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            v2 = repo / "v2rayN"
            v2.mkdir()
            write_json(v2 / "alpha.json", [
                {
                    "domain": ["domain:a.example", "domain:b.example"],
                    "outboundTag": "direct",
                },
                {"ip": ["1.2.3.4/32"], "outboundTag": "direct"},
                {
                    "network": "tcp,udp", "port": "0-65535",
                    "outboundTag": "proxy",
                },
            ])
            write_json(v2 / "beta.json", [
                {"protocol": ["bittorrent"], "outboundTag": "direct"},
                {"domain": ["geosite:cn"], "outboundTag": "direct"},
                {
                    "network": "tcp,udp", "port": "0-65535",
                    "outboundTag": "proxy",
                },
            ])
            # 以下文件都不应计入预设。
            write_json(v2 / "template.json", [{
                "domain": ["domain:template.example"], "outboundTag": "proxy",
            }])
            write_json(v2 / "dns_singbox_normal.json", {"rules": []})
            write_json(v2 / "simple_entry.json", [{
                "server": "1.1.1.1", "server_port": 443,
            }])

            proc = run_cli(
                "benchmark_rules.py", "--repo", str(repo),
                "--json", "--iterations", "25")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(report["schema"], "benchmark_rules/v1")
            self.assertEqual(report["iterations"], 25)
            self.assertEqual(
                [row["preset"] for row in report["presets"]],
                ["alpha", "beta"])
            alpha = report["presets"][0]
            self.assertEqual(alpha["rule_count"], 3)
            self.assertEqual(alpha["domain_entries"], 2)
            self.assertEqual(alpha["ip_entries"], 1)
            self.assertEqual(alpha["protocol_entries"], 0)
            self.assertEqual(
                alpha["json_bytes"], (v2 / "alpha.json").stat().st_size)
            self.assertGreaterEqual(alpha["ms_per_1000"], 0)
            beta = report["presets"][1]
            self.assertEqual(beta["domain_entries"], 1)
            self.assertEqual(beta["protocol_entries"], 1)
            self.assertEqual(sum(alpha["outbound_hits"].values()), 25)

            baseline = Path(td) / "baseline.json"
            write_json(baseline, {"presets": {
                "alpha": {
                    "rule_count": 2, "domain_entries": 1,
                    "ip_entries": 0, "protocol_entries": 0,
                    "json_bytes": 100, "ms_per_1000": 0.5,
                },
                "old": {"rule_count": 1, "ms_per_1000": 0.1},
            }})
            proc2 = run_cli(
                "benchmark_rules.py", "--repo", str(repo),
                "--json", "--iterations", "10", "--baseline", str(baseline))
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            report2 = json.loads(proc2.stdout)
            alpha2 = report2["presets"][0]
            self.assertEqual(alpha2["delta"]["rule_count"], 1)
            self.assertEqual(alpha2["delta"]["domain_entries"], 1)
            self.assertEqual(alpha2["delta"]["json_bytes"],
                             alpha2["json_bytes"] - 100)
            self.assertIn("ms_per_1000_pct", alpha2["delta"])
            self.assertEqual(report2["baseline"]["missing_in_baseline"], ["beta"])
            self.assertEqual(report2["baseline"]["missing_in_current"], ["old"])

            proc3 = run_cli(
                "benchmark_rules.py", "--repo", str(repo),
                "--iterations", "10")
            self.assertEqual(proc3.returncode, 0, proc3.stderr)
            self.assertIn("| 预设 |", proc3.stdout)
            self.assertIn("alpha", proc3.stdout)
            self.assertIn("ms/千次", proc3.stdout)

            direct = benchmark_rules.benchmark_routing(
                repo, iterations=5)
            again = benchmark_rules.benchmark_routing(
                repo, iterations=5)
            self.assertEqual(
                [row["rule_count"] for row in direct["presets"]],
                [row["rule_count"] for row in again["presets"]])


class ExportClientsToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        v2 = self.repo / "v2rayN"
        v2.mkdir()
        (self.repo / "custom-direct.txt").write_text(
            "domain:direct.test\ndomain:exact.test\ngeosite:cn\n",
            encoding="utf-8")
        (self.repo / "custom-proxy.txt").write_text(
            "domain:proxy.test\n",
            encoding="utf-8")
        (self.repo / "custom-block.txt").write_text(
            "domain:block.test\n", encoding="utf-8")
        (self.repo / "custom-ad-allow.txt").write_text(
            "domain:allowads.test\n", encoding="utf-8")
        (self.repo / "rules").mkdir()
        (self.repo / "rules" / "personal-direct.txt").write_text(
            "domain:personal.test\n", encoding="utf-8")
        write_json(v2 / "whitelist.json", [
            {
                "domain": ["geosite:category-ads-all"],
                "outboundTag": "block",
            },
            {"protocol": ["bittorrent"], "outboundTag": "direct"},
            {
                "domain": ["geosite:private", "domain:ts.net"],
                "outboundTag": "direct",
            },
            {
                "ip": ["geoip:private", "223.5.5.5/32"],
                "outboundTag": "direct",
            },
            {"domain": ["geosite:cn"], "outboundTag": "direct"},
            {
                "domain": ["geosite:google", "geosite:geolocation-!cn"],
                "outboundTag": "proxy",
            },
            {
                "network": "tcp,udp", "port": "0-65535",
                "outboundTag": "proxy",
            },
        ])

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_outputs_are_deterministic_and_have_valid_shapes(self) -> None:
        first = export_clients.generate_outputs(self.repo)
        second = export_clients.generate_outputs(self.repo)
        self.assertEqual(first, second)
        self.assertEqual(set(first), set(export_clients.OUTPUT_FILES))

        clash = first["clash-mihomo-rules.yaml"]
        self.assertIn("rule-providers:", clash)
        self.assertIn("rules:", clash)
        self.assertIn("RULE-SET,ads,REJECT", clash)
        self.assertIn("DOMAIN-SUFFIX,direct.test,DIRECT", clash)
        self.assertIn("DOMAIN-SUFFIX,exact.test,DIRECT", clash)
        self.assertIn("DOMAIN-SUFFIX,proxy.test,PROXY", clash)
        self.assertIn("DOMAIN-SUFFIX,block.test,REJECT", clash)
        self.assertIn("DOMAIN-SUFFIX,allowads.test,DIRECT", clash)
        self.assertIn("RULE-SET,direct,DIRECT", clash)
        self.assertIn("RULE-SET,google,PROXY", clash)
        self.assertIn("RULE-SET,proxy,PROXY", clash)
        self.assertIn("IP-CIDR,223.5.5.5/32,DIRECT,no-resolve", clash)
        self.assertIn("MATCH,PROXY", clash)
        self.assertNotIn("domain:direct.test", clash)
        self.assertNotIn("\t", clash)

        shadow = first["shadowrocket.conf"]
        self.assertIn("[General]", shadow)
        self.assertIn("[Rule]", shadow)
        self.assertIn("DOMAIN-SUFFIX,direct.test,DIRECT", shadow)
        self.assertIn(
            "RULE-SET,https://raw.githubusercontent.com/Loyalsoldier/"
            "clash-rules/release/reject.txt,REJECT", shadow)
        self.assertIn("FINAL,PROXY", shadow)
        self.assertNotIn("[Proxy]", shadow)

        config = json.loads(first["singbox-config-skeleton.json"])
        self.assertIn("dns", config)
        self.assertIn("route", config)
        self.assertIn("servers", config["dns"])
        self.assertTrue(all(
            isinstance(server, dict) and server.get("type")
            for server in config["dns"]["servers"]))
        self.assertNotIn("geosite", config["dns"])
        self.assertEqual(config["route"]["final"], "proxy")
        self.assertNotIn("block-outbound", config["route"])
        self.assertTrue(config["route"]["rule_set"])
        for rule_set in config["route"]["rule_set"]:
            self.assertEqual(rule_set["type"], "remote")
            self.assertEqual(rule_set["format"], "binary")
            self.assertTrue(rule_set["url"].endswith(".srs"))
            self.assertEqual(rule_set["download_detour"], "proxy")
        for outbound in config["outbounds"]:
            self.assertNotEqual(outbound.get("type"), "block")
        for rule in config["route"]["rules"]:
            if rule.get("action") == "reject":
                self.assertNotIn("outbound", rule)
            if rule.get("action") == "route":
                self.assertIn(rule["outbound"], {"direct", "proxy"})
        self.assertIn({
            "action": "sniff",
        }, config["route"]["rules"])
        self.assertIn({
            "protocol": ["dns"], "action": "hijack-dns",
        }, config["route"]["rules"])
        self.assertIn(
            "geosite-category-ads-all",
            [entry["tag"] for entry in config["route"]["rule_set"]])

    def test_include_personal_and_write_check(self) -> None:
        base = export_clients.generate_outputs(self.repo)
        self.assertNotIn("personal.test", base["shadowrocket.conf"])
        personal = export_clients.generate_outputs(
            self.repo, include_personal=True)
        self.assertIn("DOMAIN-SUFFIX,personal.test,DIRECT",
                      personal["shadowrocket.conf"])

        out_dir = self.repo / "dist" / "clients"
        missing = export_clients.check_outputs(out_dir, base)
        self.assertFalse(missing["exists"])
        self.assertTrue(missing["ok"])
        export_clients.write_outputs(out_dir, base)
        checked = export_clients.check_outputs(out_dir, base)
        self.assertTrue(checked["ok"])
        self.assertEqual(checked["missing"], [])
        self.assertEqual(checked["different"], [])
        (out_dir / "shadowrocket.conf").write_text(
            "stale\n", encoding="utf-8")
        stale = export_clients.check_outputs(out_dir, base)
        self.assertFalse(stale["ok"])
        self.assertEqual(stale["different"], ["shadowrocket.conf"])

        proc = run_cli(
            "export_clients.py", "--repo", str(self.repo),
            "--out-dir", str(self.repo / "fresh"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for name in export_clients.OUTPUT_FILES:
            self.assertTrue((self.repo / "fresh" / name).is_file())
        proc_check = run_cli(
            "export_clients.py", "--repo", str(self.repo),
            "--out-dir", str(self.repo / "fresh"), "--check")
        self.assertEqual(proc_check.returncode, 0, proc_check.stderr)
        self.assertIn("一致", proc_check.stdout)
        (self.repo / "fresh" / "clash-mihomo-rules.yaml").write_text(
            "changed\n", encoding="utf-8")
        proc_stale = run_cli(
            "export_clients.py", "--repo", str(self.repo),
            "--out-dir", str(self.repo / "fresh"), "--check")
        self.assertEqual(proc_stale.returncode, 1)
        self.assertIn("不一致", proc_stale.stdout)


class CrosscheckIssueDraftTests(unittest.TestCase):
    def test_parse_select_render_and_cli(self) -> None:
        sample = """# 报告
## 缺口例子
| 域名 | 来源数 | 来源 |
| --- | ---: | --- |
| low.example.xyz | 1 | src-a |
| multi.example.com | 2 | src-a, src-b |
| trusted.example.com | 1 | src-b |
| another.example.top | 1 | src-c |
"""
        rows = crosscheck_issue_draft.parse_gap_rows(sample)
        self.assertEqual(len(rows), 4)
        selected = crosscheck_issue_draft.select_candidates(
            rows, min_sources=2, max_items=10)
        self.assertFalse(selected["fallback"])
        self.assertEqual(
            [item["domain"] for item in selected["selected"]],
            ["multi.example.com"])
        self.assertEqual(
            selected["selected"][0]["confidence"], "high")
        self.assertTrue(selected["selected"][0]["trusted"])

        fallback = crosscheck_issue_draft.select_candidates(
            rows, min_sources=3, max_items=3)
        self.assertTrue(fallback["fallback"])
        self.assertEqual(
            [item["domain"] for item in fallback["selected"]],
            ["multi.example.com", "trusted.example.com", "another.example.top"])
        rendered = crosscheck_issue_draft.render_issue(
            fallback, report_name="sample.md")
        self.assertIn("- [ ] domain:multi.example.com", rendered)
        self.assertIn("置信度标注：低", rendered)
        self.assertIn("常见可信后缀", rendered)
        self.assertEqual(
            len(re.findall(r"^- \[ \] domain:", rendered, re.MULTILINE)), 3)

        with tempfile.TemporaryDirectory() as td:
            report = Path(td) / "report.md"
            out = Path(td) / "nested" / "issue.md"
            report.write_text(sample, encoding="utf-8")
            proc = run_cli(
                "crosscheck_issue_draft.py", "--report", str(report),
                "--out", str(out), "--min-sources", "2", "--max-items", "5")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            text = out.read_text(encoding="utf-8")
            self.assertIn("- [ ] domain:multi.example.com", text)
            self.assertNotIn("domain:low.example.xyz", text)
            self.assertIn("达到最小来源数（>=2）：**1**", text)

    def test_real_report_all_single_source_falls_back_to_top(self) -> None:
        report_path = ROOT / "crosscheck-report.md"
        rows = crosscheck_issue_draft.parse_gap_rows(
            report_path.read_text(encoding="utf-8"))
        self.assertEqual(len(rows), 50)
        self.assertTrue(all(int(row["source_count"]) == 1 for row in rows))
        selection = crosscheck_issue_draft.select_candidates(
            rows, min_sources=2, max_items=5)
        self.assertTrue(selection["fallback"])
        self.assertEqual(len(selection["selected"]), 5)
        self.assertTrue(all(
            item["confidence"] == "low"
            for item in selection["selected"]))
        rendered = crosscheck_issue_draft.render_issue(selection)
        self.assertIn("置信度标注：低", rendered)
        self.assertEqual(
            len(re.findall(r"^- \[ \] domain:", rendered, re.MULTILINE)), 5)


class UpdateScriptSyntaxTests(unittest.TestCase):
    def test_update_ps1_exists_utf8_and_parses(self) -> None:
        script = SCRIPTS / "update_v2rayn.ps1"
        raw = script.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        raw.decode("utf-8-sig")
        pwsh = shutil.which("pwsh") or shutil.which("powershell")
        if not pwsh:
            self.skipTest("PowerShell 不可用")
        command = (
            "$errors = $null; $tokens = $null; "
            f"[System.Management.Automation.Language.Parser]::ParseFile("
            f"'{script}', [ref]$tokens, [ref]$errors) | Out-Null; "
            "if ($errors.Count -gt 0) { "
            "$errors | ForEach-Object { Write-Output $_.Message }; exit 1 }"
        )
        proc = subprocess.run(
            [pwsh, "-NoProfile", "-Command", command],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=60)
        self.assertEqual(proc.returncode, 0,
                         proc.stdout + "\n" + proc.stderr)


if __name__ == "__main__":
    unittest.main()
