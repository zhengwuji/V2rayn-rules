#!/usr/bin/env python3
"""打包大陆离线冷启动一键整合包：v2rayN-offline-bundle.zip。

解决无代理环境下首次安装 v2rayN 无法直连 GitHub Raw 拉取模板、dat
和 sing-box 远程 .srs 的“鸡生蛋”痛点（不引入缓存滞后的第三方 CDN）。

包内结构：
  v2rayN-offline-bundle/
    README-OFFLINE.txt
    bin/geoip.dat
    bin/geosite.dat
    bin/manifest.json（若存在）
    bin/srss/geoip-*.srs（按路由/DNS 实际引用动态打包）
    bin/srss/geosite-*.srs
    v2rayN/*.json（五套路由、模板、DNS 预设）

用法：
  python3 scripts/build_offline_bundle.py \
    --asset-dir ./publish --srs-dir ./publish/sing-box \
    --out ./publish/v2rayN-offline-bundle.zip
"""

from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_cores import collect_categories  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

OFFLINE_README = """\
v2rayN 增强规则 · 离线冷启动整合包
====================================

适用场景：首次配置 v2rayN 且当前网络无法直连 GitHub 下载 Geo / 规则模板。

安装步骤（Windows / Linux 通用）：
1. 解压本压缩包。
2. 将 `bin/geoip.dat` 与 `bin/geosite.dat` 复制到 v2rayN 目录的 `bin/` 下覆盖原文件。
3. 将 `bin/srss/` 里的 `.srs` 文件复制到 v2rayN 目录的 `bin/srss/` 下（供 sing-box / TUN 模式直接离线加载）。
4. 打开 v2rayN → 设置 → 路由设置 → 菜单导入 `v2rayN/whitelist.json`（智能分流）、`global.json`（全局代理）或 `blacklist.json`（仅代理被墙），域名解析策略选 `IPOnDemand`（仅代理被墙选 `AsIs`）。
5. 开启代理连上网后，再按仓库 README 填好三个在线更新地址并开启自动更新即可持续同步。
"""


def build_bundle(
    repo: Path,
    asset_dir: Path,
    srs_dir: Path | None,
    out_zip: Path,
    all_srs: bool = False,
) -> dict[str, int]:
    """构建离线整合包 zip，返回各类型文件计数。"""
    for required in ("geoip.dat", "geosite.dat"):
        if not (asset_dir / required).is_file():
            raise ValueError(f"离线打包缺失核心数据文件: {asset_dir / required}")

    geosite_used, geoip_used = collect_categories(repo)
    out_zip.parent.mkdir(parents=True, exist_ok=True)

    counts = {"dat": 0, "srs": 0, "json": 0}
    prefix = "v2rayN-offline-bundle"
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED,
                         compresslevel=6) as zf:
        zf.writestr(f"{prefix}/README-OFFLINE.txt", OFFLINE_README.encode("utf-8"))

        for fname in ("geoip.dat", "geosite.dat", "geoip.dat.sha256sum",
                      "geosite.dat.sha256sum", "manifest.json"):
            src = asset_dir / fname
            if src.is_file():
                zf.write(src, f"{prefix}/bin/{fname}")
                if fname.endswith(".dat"):
                    counts["dat"] += 1

        for json_file in sorted((repo / "v2rayN").glob("*.json")):
            zf.write(json_file, f"{prefix}/v2rayN/{json_file.name}")
            counts["json"] += 1

        if srs_dir is not None and srs_dir.is_dir():
            if all_srs:
                for sub in ("rule-set-geoip", "rule-set-geosite"):
                    d = srs_dir / sub
                    if d.is_dir():
                        for srs in sorted(d.glob("*.srs")):
                            zf.write(srs, f"{prefix}/bin/srss/{srs.name}")
                            counts["srs"] += 1
            else:
                for cat in sorted(geoip_used):
                    srs = srs_dir / "rule-set-geoip" / f"geoip-{cat}.srs"
                    if not srs.is_file():
                        raise ValueError(f"离线打包缺失使用的 SRS: {srs}")
                    zf.write(srs, f"{prefix}/bin/srss/{srs.name}")
                    counts["srs"] += 1
                for cat in sorted(geosite_used):
                    srs = srs_dir / "rule-set-geosite" / f"geosite-{cat}.srs"
                    if not srs.is_file():
                        raise ValueError(f"离线打包缺失使用的 SRS: {srs}")
                    zf.write(srs, f"{prefix}/bin/srss/{srs.name}")
                    counts["srs"] += 1

    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="打包 v2rayN 离线冷启动整合包")
    parser.add_argument("--repo", default=str(ROOT))
    parser.add_argument("--asset-dir", required=True, help="含 geoip.dat / geosite.dat 的目录")
    parser.add_argument("--srs-dir", default=None, help="含 rule-set-geoip / rule-set-geosite 的目录")
    parser.add_argument("--out", required=True, help="输出 zip 路径")
    parser.add_argument("--all-srs", action="store_true", help="打包全部 SRS（默认仅打包路由/DNS 使用的分类）")
    args = parser.parse_args(argv)

    counts = build_bundle(
        Path(args.repo).resolve(),
        Path(args.asset_dir).resolve(),
        Path(args.srs_dir).resolve() if args.srs_dir else None,
        Path(args.out).resolve(),
        all_srs=args.all_srs,
    )
    print(f"build_offline_bundle.py: 已生成 {args.out} "
          f"（dat={counts['dat']}, srs={counts['srs']}, json={counts['json']}）")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ValueError as exc:
        print(f"build_offline_bundle.py: 失败: {exc}", file=sys.stderr)
        sys.exit(1)
