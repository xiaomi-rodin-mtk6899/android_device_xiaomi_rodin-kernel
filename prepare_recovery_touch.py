#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Author: Κι͢σżż
# Assisted-by: Agy
"""
Prepares recovery touch support for Xiaomi POCO X7 Pro (rodin) from vendor_dlkm blobs.

Instead of hardcoding a fixed symbol list, this inspects the touch modules
(goodix_core_rodin.ko / focaltech_touch_rodin.ko) to discover which `scp_*`
functions they import, builds a minimal non-probing `scp_dummy.ko` (keeping
vermagic and EXPORT_SYMBOL CRCs intact while stubbing `init_module`,
`cleanup_module`, and every imported `scp_*` function), syncs the touch
modules into `modules/vendor_boot/`, and updates `modules.load.recovery`.
"""

import argparse
import re
import shutil
import struct
import sys
from pathlib import Path

ELF_MAGIC = b"\x7fELF"
EM_AARCH64 = 183
SHT_SYMTAB = 2
STT_FUNC = 2

# AArch64 BTI-safe return-zero stub: bti c; mov x0, #0; ret
RET0_STUB = struct.pack("<III", 0xD503245F, 0xD2800000, 0xD65F03C0)

TOUCH_KO = [
    "xiaomi_touch_rodin.ko",
    "goodix_core_rodin.ko",
    "focaltech_touch_rodin.ko",
]

RECOVERY_ENTRIES = [
    "scp_dummy.ko",
    "xiaomi_touch_rodin.ko",
    "goodix_core_rodin.ko",
    "focaltech_touch_rodin.ko",
]


def get_vermagic(blob: bytes) -> str:
    m = re.search(rb"vermagic=([^\x00]+)", blob)
    return m.group(1).decode("ascii", errors="replace") if m else ""


def parse_elf64_symtab(blob: bytes):
    """Return (defined_funcs, undefined_names) from an AArch64 ELF64 object."""
    if len(blob) < 64 or blob[:4] != ELF_MAGIC or blob[4] != 2 or blob[5] != 1:
        raise ValueError("Not a little-endian ELF64 file")
    if struct.unpack_from("<H", blob, 18)[0] != EM_AARCH64:
        raise ValueError("Not an AArch64 ELF")

    e_shoff = struct.unpack_from("<Q", blob, 40)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", blob, 58)
    sections = [
        struct.unpack_from("<IIQQQQIIQQ", blob, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]

    defined_funcs = {}
    undefined = set()

    for sh in sections:
        sh_type, sh_offset, sh_size, sh_link, sh_entsize = sh[1], sh[4], sh[5], sh[6], sh[9]
        if sh_type != SHT_SYMTAB:
            continue
        str_off = sections[sh_link][4]
        for idx in range(sh_size // sh_entsize):
            st_name, st_info, _other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", blob, sh_offset + idx * sh_entsize
            )
            name_end = blob.index(b"\x00", str_off + st_name)
            name = blob[str_off + st_name : name_end].decode("ascii", errors="replace")
            if st_shndx == 0:
                if name:
                    undefined.add(name)
            elif st_shndx < len(sections) and (st_info & 0xF) == STT_FUNC:
                defined_funcs[name] = (sections[st_shndx][4] + st_value, st_size)

    return defined_funcs, undefined


def collect_touch_scp_imports(vdlkm_dir: Path) -> set[str]:
    imports = set()
    for ko in ("goodix_core_rodin.ko", "focaltech_touch_rodin.ko"):
        path = vdlkm_dir / ko
        if not path.is_file():
            raise FileNotFoundError(f"Missing {path}")
        _, undef = parse_elf64_symtab(path.read_bytes())
        imports.update(s for s in undef if s.startswith("scp_"))
    return imports


def build_scp_dummy(vdlkm_dir: Path, vboot_dir: Path, imported_scp: set[str]) -> str:
    src = vdlkm_dir / "scp.ko"
    dst = vboot_dir / "scp_dummy.ko"
    if not src.is_file():
        raise FileNotFoundError(f"Missing {src}")

    raw = bytearray(src.read_bytes())
    vm = get_vermagic(raw)
    funcs, _ = parse_elf64_symtab(raw)

    targets = ["init_module", "cleanup_module"] + sorted(
        s for s in imported_scp if s in funcs
    )
    for fn in targets:
        off, size = funcs[fn]
        if size < len(RET0_STUB):
            raise RuntimeError(f"Symbol {fn} too small ({size} bytes) to stub")
        raw[off : off + len(RET0_STUB)] = RET0_STUB

    out_bytes = bytes(raw)
    if dst.is_file() and dst.read_bytes() == out_bytes:
        print(f"[SKIP] scp_dummy.ko already up to date ({len(targets)} functions stubbed)")
    else:
        dst.write_bytes(out_bytes)
        print(f"[OK]   Generated {dst.name} ({len(targets)} functions stubbed: {', '.join(targets)})")
    return vm


def sync_touch_kos(vdlkm_dir: Path, vboot_dir: Path, expected_vm: str) -> None:
    for ko in TOUCH_KO:
        src = vdlkm_dir / ko
        dst = vboot_dir / ko
        if not src.is_file():
            raise FileNotFoundError(f"Missing {src}")
        data = src.read_bytes()
        vm = get_vermagic(data)
        if expected_vm and vm != expected_vm:
            raise RuntimeError(f"Vermagic mismatch on {ko}: {vm} != {expected_vm}")
        if dst.is_file() and dst.read_bytes() == data:
            print(f"[SKIP] {ko} already up to date")
        else:
            shutil.copy2(src, dst)
            print(f"[OK]   Synced {ko} -> modules/vendor_boot/")


def update_recovery_load(repo_root: Path) -> None:
    load_path = repo_root / "modules.load.recovery"
    raw = load_path.read_bytes()
    eol = "\r\n" if b"\r\n" in raw else "\n"
    lines = raw.decode("utf-8").splitlines()
    existing = {l.strip() for l in lines if l.strip()}
    missing = [m for m in RECOVERY_ENTRIES if m not in existing]
    if not missing:
        print("[SKIP] modules.load.recovery already contains all recovery touch entries")
        return
    lines.extend(missing)
    load_path.write_bytes((eol.join(lines) + eol).encode("utf-8"))
    print(f"[OK]   Added to modules.load.recovery: {', '.join(missing)}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare recovery touch modules for rodin.")
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Path to device/xiaomi/rodin-kernel",
    )
    args = parser.parse_args()
    repo_root = args.repo.resolve()
    vdlkm_dir = repo_root / "modules" / "vendor_dlkm"
    vboot_dir = repo_root / "modules" / "vendor_boot"

    imported_scp = collect_touch_scp_imports(vdlkm_dir)
    vm = build_scp_dummy(vdlkm_dir, vboot_dir, imported_scp)
    sync_touch_kos(vdlkm_dir, vboot_dir, vm)
    update_recovery_load(repo_root)
    return 0


if __name__ == "__main__":
    sys.exit(main())
