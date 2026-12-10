#!/usr/bin/env python3
"""算本次构建的 build_hash：路由 + DNS 文件内容 + 脚本与测试内容 + 工具版本。

build_hash 覆盖 v2rayN/ 下全部 JSON（路由三套、DNS 三份、指针与模板），
按文件名排序逐个取内容哈希；再覆盖 scripts/ 下全部 .py 与 tests/
下全部文件（同样按相对路径排序取内容哈希）——改了校验或生成逻辑
即使 JSON 不变，哈希也会变，构建不再跳过；最后混入 geodat2srs
锁定 commit、Xray 与 sing-box 校验版本。任一变化都会改变哈希。

用途：manifest.json 里的 build_hash，以及 build.yml 跳过判断——
只有 source_hash（上游 dat）与 build_hash 都没变，才跳过发布；
上游没变但规则、DNS、脚本或工具变了，仍要重新构建发布。

用法：
  python3 scripts/build_hash.py \
    --geodat2srs-ref 368e4b32... --xray-version 26.11.9 \
    --singbox-version 1.14.8
只打印一行十六进制摘要。
"""

import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# 仅将直接影响发布产物与发布门禁的文件纳入 build_hash；
# 巡检/诊断/单测脚本（verify_release.py / diagnose.py / crosscheck_upstream.py /
# tests/test_*.py）变动不触发无意义的 Release 重发。
# 与 scripts/verify_release.py 中的独立实现保持逐项同步。
BUILD_SCRIPT_FILES = (
    "scripts/build_hash.py",
    "scripts/build_offline_bundle.py",
    "scripts/build_routing.py",
    "scripts/check_anchors.py",
    "scripts/check_category_counts.py",
    "scripts/common_xray.py",
    "scripts/merge_geosite.py",
    "scripts/verify_cores.py",
)
BUILD_EXTRA_FILES = (
    "rules/complement-registry.json",
    "tests/anchors.json",
    "versions.json",
)


def compute(repo: Path, geodat2srs_ref: str, xray_version: str,
            singbox_version: str) -> str:
    digest = hashlib.sha256()
    for path in sorted((repo / "v2rayN").glob("*.json")):
        digest.update(path.name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    code_files: list[Path] = []
    for rel_str in sorted(BUILD_SCRIPT_FILES + BUILD_EXTRA_FILES):
        candidate = repo / rel_str
        if candidate.is_file():
            code_files.append(candidate)
    for path in code_files:
        rel = path.relative_to(repo).as_posix()
        digest.update(rel.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    for field in (geodat2srs_ref, xray_version, singbox_version):
        digest.update(field.encode("utf-8"))
        digest.update(b"\0")
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description="计算 build_hash")
    parser.add_argument("--repo", default=str(ROOT))
    parser.add_argument("--geodat2srs-ref", required=True)
    parser.add_argument("--xray-version", required=True)
    parser.add_argument("--singbox-version", required=True)
    args = parser.parse_args()
    print(compute(Path(args.repo), args.geodat2srs_ref,
                  args.xray_version, args.singbox_version))


if __name__ == "__main__":
    main()
