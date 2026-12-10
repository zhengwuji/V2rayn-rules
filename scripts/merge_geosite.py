#!/usr/bin/env python3
"""C1/C2 路线 B：基于标准 GeoSiteList Protobuf Schema 的无损补集合并与登记表守卫。

严格遵守 docs/ARCHITECTURE.md §4.2 / §4.3：
  1. 完整保留 Domain 全部 4 种类型（Plain=0 / Regex=1 / RootDomain=2 / Full=3）、
     全部 @attribute 字段（key + bool_value / int_value）与任何未知扩展字段；
  2. 只允许并入已有目标分类（cn / geolocation-!cn / category-ads-all），
     严禁新建 geosite: 分类名（避免 XTLS/Xray-core #4105 启动报错面）；
  3. 确定性序列化 + 往返无损校验（verify_roundtrip）：解包再序列化语义 100% 一致；
  4. C2 补集登记表守卫（rules/complement-registry.json）：
     校验每个登记的补集源均落地且非空（lost 为空）、产出 dat 中多出的内容
     全部已在登记表内（unmapped 为空），任一差额非零即 fail-closed 报错。

用法：
  # 往返无损自检（不改内容）
  python3 scripts/merge_geosite.py --in ./publish/geosite.dat --verify-only
  # 按补集登记表合并产出新 dat
  python3 scripts/merge_geosite.py --in ./publish/geosite.dat \
    --registry rules/complement-registry.json --out ./publish/geosite-merged.dat
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DOMAIN_PLAIN = 0
DOMAIN_REGEX = 1
DOMAIN_ROOT = 2
DOMAIN_FULL = 3

PREFIX_TO_TYPE = {
    "plain:": DOMAIN_PLAIN,
    "keyword:": DOMAIN_PLAIN,
    "regexp:": DOMAIN_REGEX,
    "regex:": DOMAIN_REGEX,
    "domain:": DOMAIN_ROOT,
    "full:": DOMAIN_FULL,
}


# --- 低层 Protobuf Wire Format 编解码（零第三方依赖） ---

def encode_varint(value: int) -> bytes:
    if value < 0:
        value &= (1 << 64) - 1
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def decode_varint(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ValueError("protobuf 数据截断（varint）")
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 70:
            raise ValueError("protobuf varint 溢出")


def iter_raw_fields(data: bytes, pos: int = 0, end: int | None = None):
    """遍历原始 wire 字段，返回 (field_num, wire_type, raw_value_bytes_or_int)。"""
    if end is None:
        end = len(data)
    while pos < end:
        tag, pos = decode_varint(data, pos)
        field_num = tag >> 3
        wire_type = tag & 7
        if wire_type == 0:
            val, pos = decode_varint(data, pos)
            yield field_num, wire_type, val
        elif wire_type == 1:
            if pos + 8 > end:
                raise ValueError("protobuf 数据截断（fixed64）")
            yield field_num, wire_type, data[pos:pos + 8]
            pos += 8
        elif wire_type == 2:
            length, pos = decode_varint(data, pos)
            if pos + length > end:
                raise ValueError("protobuf 数据截断（len-delimited）")
            yield field_num, wire_type, data[pos:pos + length]
            pos += length
        elif wire_type == 5:
            if pos + 4 > end:
                raise ValueError("protobuf 数据截断（fixed32）")
            yield field_num, wire_type, data[pos:pos + 4]
            pos += 4
        else:
            raise ValueError(f"不支持的 protobuf wire type: {wire_type}")


def encode_field(field_num: int, wire_type: int, value) -> bytes:
    tag = encode_varint((field_num << 3) | wire_type)
    if wire_type == 0:
        return tag + encode_varint(int(value))
    if wire_type == 2:
        blob = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        return tag + encode_varint(len(blob)) + blob
    if wire_type in (1, 5):
        return tag + bytes(value)
    raise ValueError(f"不支持编码 wire type: {wire_type}")


# --- GeoSiteList 数据模型 ---

@dataclass(frozen=True)
class Attribute:
    key: str
    bool_value: bool | None = None
    int_value: int | None = None
    unknown: tuple[tuple[int, int, object], ...] = ()

    def encode(self) -> bytes:
        parts = []
        if self.key:
            parts.append(encode_field(1, 2, self.key))
        if self.bool_value is not None:
            parts.append(encode_field(2, 0, 1 if self.bool_value else 0))
        if self.int_value is not None:
            parts.append(encode_field(3, 0, self.int_value))
        for fnum, wtype, val in self.unknown:
            parts.append(encode_field(fnum, wtype, val))
        return b"".join(parts)

    @classmethod
    def decode(cls, blob: bytes) -> "Attribute":
        key = ""
        bool_val = None
        int_val = None
        unknown = []
        for fnum, wtype, val in iter_raw_fields(blob):
            if fnum == 1 and wtype == 2:
                key = val.decode("utf-8")
            elif fnum == 2 and wtype == 0:
                bool_val = bool(val)
            elif fnum == 3 and wtype == 0:
                int_val = int(val)
            else:
                unknown.append((fnum, wtype, val))
        return cls(key=key, bool_value=bool_val, int_value=int_val,
                   unknown=tuple(unknown))


@dataclass(frozen=True)
class DomainEntry:
    dtype: int
    value: str
    attributes: tuple[Attribute, ...] = ()
    unknown: tuple[tuple[int, int, object], ...] = ()

    def encode(self) -> bytes:
        parts = []
        if self.dtype != 0:
            parts.append(encode_field(1, 0, self.dtype))
        if self.value:
            parts.append(encode_field(2, 2, self.value))
        for attr in self.attributes:
            parts.append(encode_field(3, 2, attr.encode()))
        for fnum, wtype, val in self.unknown:
            parts.append(encode_field(fnum, wtype, val))
        return b"".join(parts)

    @classmethod
    def decode(cls, blob: bytes) -> "DomainEntry":
        dtype = 0
        value = ""
        attrs: list[Attribute] = []
        unknown = []
        for fnum, wtype, val in iter_raw_fields(blob):
            if fnum == 1 and wtype == 0:
                dtype = int(val)
            elif fnum == 2 and wtype == 2:
                value = val.decode("utf-8")
            elif fnum == 3 and wtype == 2:
                attrs.append(Attribute.decode(val))
            else:
                unknown.append((fnum, wtype, val))
        return cls(dtype=dtype, value=value, attributes=tuple(attrs),
                   unknown=tuple(unknown))


@dataclass
class GeoSite:
    country_code: str
    domains: list[DomainEntry] = field(default_factory=list)
    unknown: list[tuple[int, int, object]] = field(default_factory=list)

    def encode(self) -> bytes:
        parts = []
        if self.country_code:
            parts.append(encode_field(1, 2, self.country_code))
        for dom in self.domains:
            parts.append(encode_field(2, 2, dom.encode()))
        for fnum, wtype, val in self.unknown:
            parts.append(encode_field(fnum, wtype, val))
        return b"".join(parts)

    @classmethod
    def decode(cls, blob: bytes) -> "GeoSite":
        code = ""
        domains: list[DomainEntry] = []
        unknown = []
        for fnum, wtype, val in iter_raw_fields(blob):
            if fnum == 1 and wtype == 2:
                code = val.decode("utf-8")
            elif fnum == 2 and wtype == 2:
                domains.append(DomainEntry.decode(val))
            else:
                unknown.append((fnum, wtype, val))
        return cls(country_code=code, domains=domains, unknown=unknown)


def decode_geosite_list(data: bytes) -> list[GeoSite]:
    sites: list[GeoSite] = []
    for fnum, wtype, val in iter_raw_fields(data):
        if fnum == 1 and wtype == 2:
            sites.append(GeoSite.decode(val))
    return sites


def encode_geosite_list(sites: list[GeoSite]) -> bytes:
    return b"".join(encode_field(1, 2, s.encode()) for s in sites)


def verify_roundtrip(original_bytes: bytes) -> tuple[int, int]:
    """验证 GeoSiteList 解码 → 重编码 → 再解码 100% 语义无损。"""
    first = decode_geosite_list(original_bytes)
    reencoded = encode_geosite_list(first)
    second = decode_geosite_list(reencoded)
    if len(first) != len(second):
        raise ValueError(f"往返校验失败：分类数变化 {len(first)} -> {len(second)}")
    total_domains = 0
    for a, b in zip(first, second):
        if a.country_code != b.country_code or a.domains != b.domains \
                or a.unknown != b.unknown:
            raise ValueError(f"往返校验失败：分类 {a.country_code} 内容漂移")
        total_domains += len(a.domains)
    return len(first), total_domains


def parse_complement_file(path: Path) -> list[DomainEntry]:
    """解析补集文本文件，返回 DomainEntry 列表。"""
    if not path.is_file():
        raise ValueError(f"补集源文件不存在: {path}")
    out: list[DomainEntry] = []
    seen: set[tuple[int, str]] = set()
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        lower = line.lower()
        dtype = DOMAIN_ROOT
        value = line
        for pfx, dt in PREFIX_TO_TYPE.items():
            if lower.startswith(pfx):
                dtype = dt
                value = line[len(pfx):].strip()
                break
        if dtype != DOMAIN_REGEX:
            value = value.lower().rstrip(".")
        if not value:
            raise ValueError(f"{path}:{lineno}: 空补集条目")
        key = (dtype, value)
        if key not in seen:
            seen.add(key)
            out.append(DomainEntry(dtype=dtype, value=value))
    return out


def merge_with_registry(
    base_bytes: bytes,
    registry_path: Path,
    repo_root: Path,
) -> tuple[bytes, dict]:
    """按 C2 补集登记表执行无损合并 + lost/unmapped 差额守卫。"""
    reg = json.loads(registry_path.read_text(encoding="utf-8"))
    allowed_targets = {t.lower() for t in reg.get("allowed_targets", [])}
    if not allowed_targets:
        raise ValueError("complement-registry.json: allowed_targets 不能为空")

    sites = decode_geosite_list(base_bytes)
    by_code: dict[str, GeoSite] = {s.country_code.lower(): s for s in sites}
    orig_keys_by_cat: dict[str, set[tuple[int, str]]] = {
        code: {(d.dtype, d.value.lower() if d.dtype != DOMAIN_REGEX else d.value)
               for d in site.domains}
        for code, site in by_code.items()
    }

    registered_additions: dict[str, set[tuple[int, str]]] = {}
    lost: list[str] = []
    summary: list[dict] = []

    for item in reg.get("complements", []):
        name = item.get("name", "<unnamed>")
        target = str(item.get("target", "")).lower()
        if not item.get("enabled", True):
            continue
        if target not in allowed_targets:
            raise ValueError(
                f"补集 {name!r} 目标分类 {target!r} 不在允许列表 "
                f"{sorted(allowed_targets)}（禁止新建 geosite 分类）")
        if target not in by_code:
            raise ValueError(f"补集 {name!r} 目标分类 {target!r} 在上游 dat 中不存在")
        src_path = (repo_root / item["source"]).resolve()
        entries = parse_complement_file(src_path)
        if not entries:
            lost.append(f"{name}: 源文件为空（0 条有效条目）")
            continue

        site = by_code[target]
        existing = {(d.dtype, d.value.lower() if d.dtype != DOMAIN_REGEX else d.value)
                    for d in site.domains}
        added = 0
        for dom in entries:
            key = (dom.dtype, dom.value.lower() if dom.dtype != DOMAIN_REGEX else dom.value)
            if key not in existing:
                site.domains.append(dom)
                existing.add(key)
                registered_additions.setdefault(target, set()).add(key)
                added += 1
        summary.append({
            "name": name,
            "target": target,
            "parsed": len(entries),
            "added": added,
        })

    # 编码并做 C2 差额守卫（lost / unmapped）
    merged_bytes = encode_geosite_list(sites)
    verified_sites = decode_geosite_list(merged_bytes)
    verified_by_code = {s.country_code.lower(): s for s in verified_sites}

    unmapped: list[str] = []
    if set(verified_by_code) != set(orig_keys_by_cat):
        extra_cats = sorted(set(verified_by_code) - set(orig_keys_by_cat))
        missing_cats = sorted(set(orig_keys_by_cat) - set(verified_by_code))
        if extra_cats:
            unmapped.append(f"多出未登记分类: {extra_cats}")
        if missing_cats:
            lost.append(f"缺失原有分类: {missing_cats}")

    for code, site in verified_by_code.items():
        after_keys = {
            (d.dtype, d.value.lower() if d.dtype != DOMAIN_REGEX else d.value)
            for d in site.domains
        }
        before_keys = orig_keys_by_cat.get(code, set())
        expected_added = registered_additions.get(code, set())
        actual_added = after_keys - before_keys
        extra_unmapped = actual_added - expected_added
        missing_added = expected_added - actual_added
        if extra_unmapped:
            unmapped.append(f"{code}: {len(extra_unmapped)} 条未登记新增条目")
        if missing_added:
            lost.append(f"{code}: {len(missing_added)} 条登记条目未落地")

    if lost or unmapped:
        raise ValueError(
            f"C2 补集差额守卫失败: lost={lost}, unmapped={unmapped}")

    return merged_bytes, {
        "categories": len(verified_sites),
        "complements": summary,
        "lost": lost,
        "unmapped": unmapped,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="GeoSiteList Protobuf 无损补集合并与登记表守卫（C1/C2 路线 B）")
    parser.add_argument("--in", dest="in_dat", required=True, help="输入 geosite.dat")
    parser.add_argument("--registry", default=str(ROOT / "rules" / "complement-registry.json"),
                        help="补集登记表 JSON 路径")
    parser.add_argument("--repo", default=str(ROOT), help="仓库根目录")
    parser.add_argument("--out", default=None, help="输出合并后的 geosite.dat")
    parser.add_argument("--verify-only", action="store_true",
                        help="仅执行往返无损校验，不写输出文件")
    args = parser.parse_args(argv)

    raw = Path(args.in_dat).read_bytes()
    cat_count, dom_count = verify_roundtrip(raw)
    print(f"merge_geosite.py: 往返无损校验通过（{cat_count} 个分类，{dom_count} 条条目）")
    if args.verify_only:
        return 0

    merged, info = merge_with_registry(
        raw, Path(args.registry).resolve(), Path(args.repo).resolve())
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(merged)
        print(f"merge_geosite.py: 已写出 {out_path}（合并 {len(info['complements'])} 个补集，差额为 0）")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ValueError as exc:
        print(f"merge_geosite.py: 失败: {exc}", file=sys.stderr)
        sys.exit(1)
