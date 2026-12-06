#!/usr/bin/env python3
"""Build a self-contained Windows XP x64 compatibility bundle for agy.exe."""

from __future__ import annotations

import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
XP_MOUNT = Path(os.environ.get("XP_MOUNT", "/mnt/winxpx64"))
XP_SYS32 = XP_MOUNT / "WINDOWS" / "system32"
SUPERMIUM_DIR = Path(os.environ.get("SUPERMIUM_DIR", str(XP_MOUNT / "Supermium")))
SOURCE_AGY = Path(os.environ.get("SOURCE_AGY", str(XP_MOUNT / "AgyCLI" / "agy.exe")))
OUT_DIR = Path(os.environ.get("OUT_DIR", str(REPO_ROOT / "dist")))
XP_K32_CACHE = Path(__file__).resolve().parent / "xp_k32_exports_cache.json"

IMAGE_BASE = 0x180000000
SECTION_ALIGN = 0x1000
FILE_ALIGN = 0x200


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def compute_pe_checksum(data: bytearray) -> int:
    """Compute standard 32-bit Windows PE checksum (MapFileAndCheckSum algorithm)."""
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    csum_off = pe_off + 24 + 64
    struct.pack_into("<I", data, csum_off, 0)

    total = 0
    length = len(data)
    rem = length % 4
    limit = length - rem
    for i in range(0, limit, 4):
        word = struct.unpack_from("<I", data, i)[0]
        total += word
        total = (total & 0xFFFFFFFF) + (total >> 32)
    if rem:
        tail = int.from_bytes(data[limit:], "little")
        total += tail
        total = (total & 0xFFFFFFFF) + (total >> 32)
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + length) & 0xFFFFFFFF


def parse_pe_exports_and_imports(
    path: Path,
) -> tuple[dict[str, int], dict[str, str], dict[str, list[str]]]:
    """Return ({export_name: rva}, {export_name: forwarder}, {import_dll: [symbols]}) via objdump -p."""
    out = subprocess.check_output(
        ["objdump", "-p", str(path)], env={"LC_ALL": "C"}, text=True, errors="replace"
    )
    rvas: dict[str, int] = {}
    fwds: dict[str, str] = {}
    names: dict[str, str] = {}
    imps: dict[str, list[str]] = {}
    in_imp = False
    cur_dll: str | None = None

    for line in out.splitlines():
        ls = line.strip()
        m_rva = re.match(
            r"^\[\s*(\d+)\]\s+\+base\[\s*\d+\]\s+([0-9a-fA-F]+)\s+(Export|Forwarder) RVA(?:\s+--\s+(\S+))?",
            ls,
        )
        if m_rva:
            idx = m_rva.group(1)
            rvas[idx] = int(m_rva.group(2), 16)
            if m_rva.group(3) == "Forwarder" and m_rva.group(4):
                fwds[idx] = m_rva.group(4)
            continue
        m_name = re.match(r"^\[\s*(\d+)\]\s+\+base\[\s*\d+\]\s+[0-9a-fA-F]+\s+(\S+)$", ls)
        if m_name:
            names[m_name.group(1)] = m_name.group(2)
            continue
        if "The Import Tables" in line:
            in_imp = True
            continue
        if in_imp and line.startswith("The "):
            in_imp = False
            continue
        if in_imp:
            m_dll = re.search(r"DLL Name:\s+(\S+)", line)
            if m_dll:
                cur_dll = m_dll.group(1)
                imps.setdefault(cur_dll, [])
            elif cur_dll and line.startswith("\t"):
                parts = line.split()
                if len(parts) >= 4 and parts[3] != "Member-Name":
                    imps[cur_dll].append(parts[3])

    exports = {sym: rvas[idx] for idx, sym in names.items() if idx in rvas}
    forwarders = {sym: fwds[idx] for idx, sym in names.items() if idx in fwds}
    return exports, forwarders, imps


def find_pwrp_implementation_stubs(pwrp_path: Path, exports: dict[str, int]) -> set[str]:
    """Identify exports in pwrp_k32.dll whose code or fallback calls implementation.c MessageBoxA."""
    raw = pwrp_path.read_bytes()
    # Map .text slot -> fallback implementation address
    text = raw[0x400 : 0x400 + 0x3B76E]
    slots_src: dict[int, int] = {}
    for i in range(0, len(text) - 14):
        if text[i : i + 4] == b"\x48\x0f\x45\xc8" and text[i + 4 : i + 7] == b"\x48\x89\x0d":
            slot = 0x180001000 + i + 11 + struct.unpack_from("<i", text, i + 7)[0]
            for j in range(max(0, i - 32), i):
                if text[j : j + 3] == b"\x48\x8d\x0d":
                    impl = 0x180001000 + j + 7 + struct.unpack_from("<i", text, j + 3)[0]
                    slots_src[slot] = impl
                    break

    stubs: set[str] = set()
    impl_c_va = 0x1800473E8
    for sym, rva in exports.items():
        foff = rva - 0x1000 + 0x400
        if foff < 0 or foff + 7 > len(raw):
            continue
        direct = raw[foff : foff + 128]
        for k in range(max(0, len(direct) - 7)):
            if direct[k : k + 3] in (b"\x4c\x8d\x05", b"\x48\x8d\x15", b"\x48\x8d\x0d"):
                target = 0x180000000 + rva + k + 7 + struct.unpack_from("<i", direct, k + 3)[0]
                if target == impl_c_va:
                    stubs.add(sym)
                    break
        ins = raw[foff : foff + 7]
        if ins[:3] != b"\x48\xff\x25":
            continue
        slot = 0x180000000 + rva + 7 + struct.unpack_from("<i", ins, 3)[0]
        impl = slots_src.get(slot)
        if not impl:
            continue
        ioff = impl - 0x180000000 - 0x1000 + 0x400
        chunk = raw[ioff : ioff + 256]
        for k in range(max(0, len(chunk) - 7)):
            if chunk[k : k + 3] == b"\x4c\x8d\x05":
                target = impl + k + 7 + struct.unpack_from("<i", chunk, k + 3)[0]
                if target == impl_c_va:
                    stubs.add(sym)
                    break
    return stubs


def assemble_nasm_with_exports(asm_src: str, export_names: list[str]) -> tuple[bytes, dict[str, int]]:
    """Assemble x86-64 raw binary with nasm and extract exact symbol offsets."""
    trailer = "\n".join([f"    dq {name} - _text_base" for name in export_names])
    full_src = asm_src.rstrip() + "\n" + trailer + "\n"
    with tempfile.TemporaryDirectory() as tmp:
        src_p = Path(tmp) / "code.asm"
        bin_p = Path(tmp) / "code.bin"
        src_p.write_text(full_src, encoding="ascii")
        subprocess.run(["nasm", "-f", "bin", str(src_p), "-o", str(bin_p)], check=True)
        raw = bin_p.read_bytes()
    table_size = 8 * len(export_names)
    text_bytes = raw[:-table_size] if table_size else raw
    offsets = {
        name: struct.unpack_from("<Q", raw, len(text_bytes) + idx * 8)[0]
        for idx, name in enumerate(export_names)
    }
    return text_bytes, offsets


def build_pe64_dll(
    dll_name: str,
    imports: list[tuple[str, list[str]]],
    forward_exports: dict[str, str],
    asm_builder,
    out_path: Path,
    image_base: int = IMAGE_BASE,
    data_size: int = 0,
) -> None:
    """Build a PE32+ x86-64 DLL with NT 5.2 headers, imports, exports, optional .data, and forwarders."""
    # Precompute IAT offsets first; resolve rdata_va/data_va via two-pass assembly so sections stay strictly contiguous.
    iat_offsets: dict[tuple[str, str], int] = {}
    cursor = 0
    for imp_dll, syms in imports:
        for sym in syms:
            iat_offsets[(imp_dll, sym)] = cursor
            cursor += 8
        cursor += 8  # null terminator
    iat_size = cursor

    def assemble(rva_rdata: int, rva_data: int) -> tuple[bytes, dict[str, int]]:
        if data_size:
            return asm_builder(0x1000, rva_rdata, iat_offsets, rva_data)
        return asm_builder(0x1000, rva_rdata, iat_offsets)

    def build_rdata(
        rva_rdata: int, local_exps: dict[str, int]
    ) -> tuple[bytearray, int, int, int, int, int]:
        rdata = bytearray()
        # 1. IAT placeholder (filled once Hint/Name RVAs are known)
        iat_rva = rva_rdata
        rdata.extend(b"\x00" * iat_size)
        # 2. ILT placeholder
        ilt_rva = rva_rdata + len(rdata)
        rdata.extend(b"\x00" * iat_size)
        # 3. Import Descriptors
        idata_rva = rva_rdata + len(rdata)
        idata_size = (len(imports) + 1) * 20
        rdata.extend(b"\x00" * idata_size)

        # 4. Hint/Name entries & Import DLL name strings
        hn_rvas: dict[tuple[str, str], int] = {}
        imp_dll_rvas: dict[str, int] = {}
        for imp_dll, syms in imports:
            if len(rdata) % 2:
                rdata.append(0)
            imp_dll_rvas[imp_dll] = rva_rdata + len(rdata)
            rdata.extend(imp_dll.encode("ascii") + b"\x00")
            for sym in syms:
                if len(rdata) % 2:
                    rdata.append(0)
                hn_rvas[(imp_dll, sym)] = rva_rdata + len(rdata)
                rdata.extend(b"\x00\x00" + sym.encode("ascii") + b"\x00")

        # Fill IAT, ILT, and Import Descriptors
        slot_idx = 0
        for desc_idx, (imp_dll, syms) in enumerate(imports):
            desc_off = (idata_rva - rva_rdata) + desc_idx * 20
            ilt_off_cur = slot_idx * 8
            struct.pack_into(
                "<IIIII",
                rdata,
                desc_off,
                ilt_rva + ilt_off_cur,
                0,
                0,
                imp_dll_rvas[imp_dll],
                iat_rva + ilt_off_cur,
            )
            for sym in syms:
                hn = hn_rvas[(imp_dll, sym)]
                struct.pack_into("<Q", rdata, slot_idx * 8, hn)
                struct.pack_into("<Q", rdata, (ilt_rva - rva_rdata) + slot_idx * 8, hn)
                slot_idx += 1
            slot_idx += 1  # null slot

        # 5. Export Directory (.edata embedded at end of .rdata)
        if len(rdata) % 4:
            rdata.extend(b"\x00" * (4 - len(rdata) % 4))
        edata_rva = rva_rdata + len(rdata)
        all_names = sorted(set(local_exps.keys()) | set(forward_exports.keys()))
        num_exports = len(all_names)

        # Export directory header (40) + EAT (4*N) + NamePtrs (4*N) + Ordinals (2*N)
        eat_off = len(rdata) + 40
        npt_off = eat_off + 4 * num_exports
        ord_off = npt_off + 4 * num_exports
        edata_header_size = 40 + (4 + 4 + 2) * num_exports
        rdata.extend(b"\x00" * edata_header_size)

        dll_name_rva = rva_rdata + len(rdata)
        rdata.extend(dll_name.encode("ascii") + b"\x00")

        for i, sym in enumerate(all_names):
            name_rva = rva_rdata + len(rdata)
            rdata.extend(sym.encode("ascii") + b"\x00")
            struct.pack_into("<I", rdata, npt_off + i * 4, name_rva)
            struct.pack_into("<H", rdata, ord_off + i * 2, i)
            if sym in local_exps:
                func_rva = 0x1000 + local_exps[sym]
            else:
                func_rva = rva_rdata + len(rdata)
                rdata.extend(forward_exports[sym].encode("ascii") + b"\x00")
            struct.pack_into("<I", rdata, eat_off + i * 4, func_rva)

        edata_size = (rva_rdata + len(rdata)) - edata_rva
        struct.pack_into(
            "<IIHHIIIIIII",
            rdata,
            edata_rva - rva_rdata,
            0,  # Characteristics
            0x67500000,  # TimeDateStamp
            0,
            0,
            dll_name_rva,
            1,  # Base
            num_exports,
            num_exports,
            rva_rdata + eat_off,
            rva_rdata + npt_off,
            rva_rdata + ord_off,
        )
        return rdata, iat_rva, idata_rva, idata_size, edata_rva, edata_size

    # Pass 1 probes exact .text/.rdata page counts; Pass 2 assembles at final contiguous RVAs.
    probe_bytes, probe_exports = assemble(0x2000, 0x20000)
    text_pages = align_up(max(len(probe_bytes), 1), SECTION_ALIGN)
    rdata_va = 0x1000 + text_pages
    rdata_probe, *_ = build_rdata(rdata_va, probe_exports)
    data_va = rdata_va + align_up(len(rdata_probe), SECTION_ALIGN)
    text_bytes, local_exports = assemble(rdata_va, data_va)
    actual_pages = align_up(max(len(text_bytes), 1), SECTION_ALIGN)
    if actual_pages != text_pages:
        rdata_va = 0x1000 + actual_pages
        rdata_probe, *_ = build_rdata(rdata_va, local_exports)
        data_va = rdata_va + align_up(len(rdata_probe), SECTION_ALIGN)
        text_bytes, local_exports = assemble(rdata_va, data_va)
        assert align_up(max(len(text_bytes), 1), SECTION_ALIGN) == actual_pages, (
            f".text page count unstable: {len(text_bytes)}"
        )

    rdata, iat_rva, idata_rva, idata_size, edata_rva, edata_size = build_rdata(
        rdata_va, local_exports
    )
    assert rdata_va + align_up(len(rdata), SECTION_ALIGN) == data_va, (
        f".rdata page count unstable: 0x{len(rdata):x}"
    )

    # 6. .reloc (minimal dummy block so DYNAMIC_BASE is valid)
    reloc_data = struct.pack("<IIHH", 0x1000, 12, 0, 0)

    # Section layout
    headers_size = 0x400
    text_raw = text_bytes.ljust(align_up(len(text_bytes), FILE_ALIGN), b"\x00")
    rdata_raw = bytes(rdata).ljust(align_up(len(rdata), FILE_ALIGN), b"\x00")
    data_raw = (b"\x00" * align_up(data_size, FILE_ALIGN)) if data_size else b""
    reloc_raw = reloc_data.ljust(align_up(len(reloc_data), FILE_ALIGN), b"\x00")

    text_vsize = len(text_bytes)
    rdata_vsize = len(rdata)
    data_vsize = data_size
    reloc_vsize = len(reloc_data)

    text_foff = headers_size
    rdata_foff = text_foff + len(text_raw)
    if data_size:
        data_foff = rdata_foff + len(rdata_raw)
        reloc_va = data_va + align_up(data_vsize, SECTION_ALIGN)
        reloc_foff = data_foff + len(data_raw)
        sections = [
            (b".text\x00\x00\x00", text_vsize, 0x1000, len(text_raw), text_foff, 0x60000020),
            (b".rdata\x00\x00", rdata_vsize, rdata_va, len(rdata_raw), rdata_foff, 0x40000040),
            (b".data\x00\x00\x00", data_vsize, data_va, len(data_raw), data_foff, 0xC0000040),
            (b".reloc\x00\x00", reloc_vsize, reloc_va, len(reloc_raw), reloc_foff, 0x42000040),
        ]
    else:
        reloc_va = data_va
        reloc_foff = rdata_foff + len(rdata_raw)
        sections = [
            (b".text\x00\x00\x00", text_vsize, 0x1000, len(text_raw), text_foff, 0x60000020),
            (b".rdata\x00\x00", rdata_vsize, rdata_va, len(rdata_raw), rdata_foff, 0x40000040),
            (b".reloc\x00\x00", reloc_vsize, reloc_va, len(reloc_raw), reloc_foff, 0x42000040),
        ]
    size_of_image = reloc_va + align_up(reloc_vsize, SECTION_ALIGN)

    # Build PE headers
    pe = bytearray(headers_size)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    # COFF FileHeader
    struct.pack_into(
        "<HHIIIHH",
        pe,
        0x84,
        0x8664,  # AMD64
        len(sections),  # NumberOfSections
        0x67500000,
        0,
        0,
        0xF0,  # SizeOfOptionalHeader
        0x2022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL
    )
    # OptionalHeader64
    opt_off = 0x98
    struct.pack_into(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        pe,
        opt_off,
        0x020B,  # Magic PE32+
        14,
        0,
        len(text_raw),
        len(rdata_raw) + len(data_raw) + len(reloc_raw),
        0,
        0x1000,  # AddressOfEntryPoint = DllMain at .text+0
        0x1000,  # BaseOfCode
        image_base,
        SECTION_ALIGN,
        FILE_ALIGN,
        5,
        2,  # OS 5.2 (XP x64)
        0,
        0,
        5,
        2,  # Subsystem 5.2
        0,
        size_of_image,
        headers_size,
        0,  # CheckSum (filled at end)
        2,  # WINDOWS_GUI
        0x0140,  # DYNAMIC_BASE | NX_COMPAT
        0x100000,
        0x1000,
        0x100000,
        0x1000,
        0,
        16,
    )
    dd_off = opt_off + 112
    struct.pack_into("<II", pe, dd_off + 0 * 8, edata_rva, edata_size)
    struct.pack_into("<II", pe, dd_off + 1 * 8, idata_rva, idata_size)
    struct.pack_into("<II", pe, dd_off + 5 * 8, reloc_va, reloc_vsize)
    struct.pack_into("<II", pe, dd_off + 12 * 8, iat_rva, iat_size)

    # Section Headers
    sec_off = opt_off + 0xF0
    # Enforce NT 5.2 MiVerifyImageHeader contiguous virtual & raw section layout.
    next_va = align_up(headers_size, SECTION_ALIGN)
    next_raw = headers_size
    for sname, vsz, va, rsz, foff, _chars in sections:
        assert va == next_va, f"Section {sname!r} VA gap/overlap: expected 0x{next_va:x}, got 0x{va:x}"
        assert foff == next_raw, f"Section {sname!r} raw gap: expected 0x{next_raw:x}, got 0x{foff:x}"
        next_va += align_up(max(vsz, rsz), SECTION_ALIGN)
        next_raw += rsz
    assert next_va == size_of_image, f"SizeOfImage mismatch: 0x{next_va:x} != 0x{size_of_image:x}"
    for idx, (sname, vsz, va, rsz, foff, chars) in enumerate(sections):
        struct.pack_into(
            "<8sIIIIIIHHI", pe, sec_off + idx * 40, sname, vsz, va, rsz, foff, 0, 0, 0, 0, chars
        )

    image = bytearray(pe + text_raw + rdata_raw + data_raw + reloc_raw)
    csum = compute_pe_checksum(image)
    struct.pack_into("<I", image, opt_off + 64, csum)
    out_path.write_bytes(image)


def build_bcrypt_dll(out_path: Path) -> None:
    """Create bcrypt.dll backing BCryptGenRandom via ADVAPI32!SystemFunction036."""
    local_export_names = [
        "BCryptOpenAlgorithmProvider",
        "BCryptCloseAlgorithmProvider",
        "BCryptGenRandom",
    ]

    def make_asm(
        text_va: int, rdata_va: int, iat: dict[tuple[str, str], int]
    ) -> tuple[bytes, dict[str, int]]:
        sysfn_rva = rdata_va + iat[("ADVAPI32.dll", "SystemFunction036")]
        src = f"""
bits 64
default rel
org 0x{text_va:x}
_text_base:
DllMain:
    mov eax, 1
    ret
align 16, db 0xcc

; BCryptOpenAlgorithmProvider(phAlg, pszAlgId, pszImpl, dwFlags)
BCryptOpenAlgorithmProvider:
    test rcx, rcx
    jz .bad_param
    mov rax, 0x524E4701
    mov [rcx], rax
    xor eax, eax
    ret
.bad_param:
    mov eax, 0xC000000D
    ret
align 16, db 0xcc

; BCryptCloseAlgorithmProvider(hAlg, dwFlags)
BCryptCloseAlgorithmProvider:
    xor eax, eax
    ret
align 16, db 0xcc

; BCryptGenRandom(hAlg, pbBuffer, cbBuffer, dwFlags)
BCryptGenRandom:
    test r8d, r8d
    jz .ok
    test rdx, rdx
    jz .bad
    sub rsp, 0x28
    mov rcx, rdx
    mov edx, r8d
    call [_text_base + (0x{sysfn_rva:x} - 0x{text_va:x})]
    add rsp, 0x28
    test al, al
    jz .fail
.ok:
    xor eax, eax
    ret
.bad:
    mov eax, 0xC000000D
    ret
.fail:
    mov eax, 0xC0000001
    ret
"""
        return assemble_nasm_with_exports(src, local_export_names)

    build_pe64_dll(
        "bcrypt.dll",
        [("ADVAPI32.dll", ["SystemFunction036"])],
        {},
        make_asm,
        out_path,
        image_base=0x181000000,
    )


def build_ncrypt_dll(out_path: Path) -> None:
    """Create lightweight ncrypt.dll stub returning NTE_NOT_SUPPORTED for CNG key operations."""
    local_export_names = [
        "NCryptDecrypt",
        "NCryptFreeObject",
        "NCryptGetProperty",
        "NCryptOpenKey",
        "NCryptOpenStorageProvider",
        "NCryptSignHash",
    ]

    def make_asm(
        text_va: int, _rdata_va: int, _iat: dict[tuple[str, str], int]
    ) -> tuple[bytes, dict[str, int]]:
        src = f"""
bits 64
default rel
org 0x{text_va:x}
_text_base:
DllMain:
    mov eax, 1
    ret
align 16, db 0xcc

NCryptFreeObject:
    xor eax, eax
    ret
align 16, db 0xcc

NCryptDecrypt:
NCryptGetProperty:
NCryptOpenKey:
NCryptOpenStorageProvider:
NCryptSignHash:
    mov eax, 0x80090029
    ret
"""
        return assemble_nasm_with_exports(src, local_export_names)

    build_pe64_dll(
        "ncrypt.dll",
        [("KERNEL32.dll", ["SetLastError"])],
        {},
        make_asm,
        out_path,
        image_base=0x181200000,
    )


def load_xp_k32_metadata() -> tuple[dict[str, int], dict[str, str]]:
    """Return XP x64 kernel32 exports and NTDLL forwarders from mount or local cache."""
    xp_k32 = XP_SYS32 / "kernel32.dll"
    if xp_k32.exists():
        exps, fwds, _ = parse_pe_exports_and_imports(xp_k32)
        XP_K32_CACHE.write_text(
            json.dumps({"exports": sorted(exps.keys()), "forwarders": fwds}, indent=2),
            encoding="utf-8",
        )
        return exps, fwds
    if XP_K32_CACHE.exists():
        cached = json.loads(XP_K32_CACHE.read_text(encoding="utf-8"))
        return {s: 1 for s in cached["exports"]}, cached["forwarders"]
    raise FileNotFoundError(f"Neither {xp_k32} nor {XP_K32_CACHE} is available")


def build_k32_xp64_dll(out_path: Path) -> None:
    """Create k32_xp64.dll with XP/pwrp forwarders, safe stubs, realtime API set & interrupt time."""
    xp_k32_exports, xp_k32_fwds = load_xp_k32_metadata()
    pwrp_path = SUPERMIUM_DIR / "pwrp_k32.dll"
    if not pwrp_path.exists():
        pwrp_path = OUT_DIR / "pwrp_k32.dll"
    pwrp_exports, pwrp_fwds, _ = parse_pe_exports_and_imports(pwrp_path)
    pwrp_stubs = find_pwrp_implementation_stubs(pwrp_path, pwrp_exports)

    local_export_names = [
        "GetErrorMode",
        "WerGetFlags",
        "SetDefaultDllDirectories",
        "CancelIoEx",
        "CreateSymbolicLinkW",
        "RaiseFailFastException",
        "InitializeProcThreadAttributeList",
        "UpdateProcThreadAttribute",
        "DeleteProcThreadAttributeList",
        "IsThreadAFiber",
        "SetThreadErrorMode",
        "QueryInterruptTimePrecise",
        "QueryInterruptTime",
        "CreateWaitableTimerExW",
        "LoadLibraryExW",
        "LoadLibraryW",
        "LoadLibraryExA",
        "LoadLibraryA",
        "GetQueuedCompletionStatusEx",
        "InitializeCriticalSectionEx",
        "SleepConditionVariableSRW",
        "WaitOnAddress",
        "GetProcAddress",
        "GetConsoleMode",
        "ReadConsoleW",
        "CreateFileW",
        "ReadFile",
        "WriteConsoleW",
        "CreateWaitableTimerA",
        "SetWaitableTimer",
        "WaitForMultipleObjects",
        "WaitForSingleObject",
        "WaitForSingleObjectEx",
        "ExitProcess",
        "GetVolumeInformationByHandleW",
        "GetFileInformationByHandleEx",
        "SetConsoleMode",
        "PeekConsoleInputW",
        "ReadConsoleInputW",
        "PeekConsoleInputA",
        "ReadConsoleInputA",
        "WriteConsoleA",
        "WriteFile",
        "GetConsoleScreenBufferInfo",
        "FlushConsoleInputBuffer",
        "SetFileInformationByHandle",
        "CreateProcessW",
        "CreateProcessA",
    ]
    local_set = set(local_export_names)

    pwrp_loader_hooks: set[str] = set()

    forward_exports: dict[str, str] = {}
    for sym in xp_k32_exports:
        if sym in local_set:
            continue
        if sym in pwrp_loader_hooks:
            forward_exports[sym] = f"pwrp_k32.{sym}"
        elif sym in xp_k32_fwds:
            forward_exports[sym] = xp_k32_fwds[sym]
        else:
            forward_exports[sym] = f"KERNEL32.{sym}"

    skip_internal = {"TLSInit_DllMain_ProcessAttach", "TLSInit_DllMain_ThreadAttach"}
    for sym in pwrp_exports:
        if sym in local_set or sym in forward_exports or sym in skip_internal:
            continue
        if sym in pwrp_stubs or sym in pwrp_fwds:
            continue
        forward_exports[sym] = f"pwrp_k32.{sym}"

    def make_asm(
        text_va: int, rdata_va: int, iat: dict[tuple[str, str], int], data_va: int
    ) -> tuple[bytes, dict[str, int]]:
        def iat_ref(dll: str, name: str) -> str:
            rva = rdata_va + iat[(dll, name)]
            return f"[_text_base + (0x{rva:x} - 0x{text_va:x})]"

        def data_ref(offset: int) -> str:
            rva = data_va + offset
            return f"[_text_base + (0x{rva:x} - 0x{text_va:x})]"

        k32 = lambda n: iat_ref("KERNEL32.dll", n)
        pwrp = lambda n: iat_ref("pwrp_k32.dll", n)
        ntdll = lambda n: iat_ref("ntdll.dll", n)

        # Shared .data offsets (data_size = 0x15000):
        #   0x0000..0x000F : WSASocketW / WSASocketA original pointers
        #   0x0010..0x14A3F: 4096-record console input ring buffer + 64-record raw scratch
        #   0x14A40..0x14CEF: VT100/ANSI renderer state & output buffer
        OFF_CON_LOCK = 0x0010
        OFF_CON_COUNT = 0x0014
        OFF_CON_HANDLE = 0x0018
        OFF_CON_HEAD = 0x0020
        OFF_CON_TAIL = 0x0024
        OFF_CON_PACE = 0x0028
        OFF_CON_RAW = 0x0040  # 64 * 20 = 0x500 bytes
        OFF_CON_QUEUE = 0x0A40  # 4096 * 20 = 0x14000 bytes

        OFF_VT_LOCK = 0x14A40
        OFF_VT_MODE = 0x14A44
        OFF_VT_STATE = 0x14A48  # +00 state, +04 priv, +08 inter, +0C argc, +10 cur_arg, +14 has_digit, +18 in_sub
        OFF_VT_PRIV = 0x14A4C
        OFF_VT_INTER = 0x14A50
        OFF_VT_ARGC = 0x14A54
        OFF_VT_DEF_FG = 0x14A64  # +00 def_fg, +04 def_bg, +08 fg, +0C bg, +10 bold, +14 dim, +18 rev
        OFF_VT_FG = 0x14A6C
        OFF_VT_BG = 0x14A70
        OFF_VT_BOLD = 0x14A74
        OFF_VT_DIM = 0x14A78
        OFF_VT_REV = 0x14A7C
        OFF_VT_SAVED_X = 0x14A80  # +00 saved_x, +04 saved_y, +08 saved_valid
        OFF_VT_SAVED_V = 0x14A88
        OFF_VT_INIT_AT = 0x14A8C
        OFF_VT_UTF8_CP = 0x14A90  # +00 cp, +04 rem
        OFF_VT_OUTLEN = 0x14A98
        OFF_VT_IRM = 0x14A9C
        OFF_VT_LAST_CH = 0x14AA0
        OFF_VT_SCR_TOP = 0x14AA4
        OFF_VT_SCR_BOT = 0x14AA8
        OFF_VT_STR_PRV = 0x14AAC
        OFF_VT_NOWRAP = 0x14AB0
        OFF_VT_HISURR = 0x14AB4
        OFF_VT_NO_LF_CR = 0x14AB8
        OFF_VT_FG_BOOST = 0x14ABC
        OFF_VT_ARGS = 0x14AC0  # 32 * 4 = 0x80 bytes
        OFF_VT_OUTBUF = 0x14B40  # 256 * 2 = 0x200 bytes
        OFF_VT_OUT_MODE = 0x14D40
        OFF_VT_IN_MODE = 0x14D44

        src = f"""
bits 64
default rel
org 0x{text_va:x}

; Mask XP-invalid flags (>0x1B) and intercept known Vista+/API-set basenames case-insensitively via _ll_rules.
%macro DISPATCH_LL_CALL 4 ; width_op, char_step, repl_struct_off, pwrp_iat_ref
    test rcx, rcx
    jz %%pass
    mov r9, rcx
    mov r10, rcx
%%scan:
    movzx eax, %1 [r9]
    test eax, eax
    jz %%check
    cmp eax, 0x5C
    je %%sep
    cmp eax, 0x2F
    jne %%next
%%sep:
    lea r10, [r9 + %2]
%%next:
    add r9, %2
    jmp %%scan
%%check:
    push rbx
    push rsi
    push rdi
    mov rsi, r10
    lea rdi, [_text_base]
    lea rbx, [_ll_rules]
%%rule_loop:
    mov r9d, dword [rbx]
    test r9d, r9d
    jz %%miss_pop
    lea r11, [rdi + r9]
    mov r10, rsi
%%cmp:
    movzx eax, byte [r11]
    movzx r9d, %1 [r10]
    test eax, eax
    jz %%pat_end
    cmp r9d, 'A'
    jb %%nocase
    cmp r9d, 'Z'
    ja %%nocase
    add r9d, 0x20
%%nocase:
    cmp r9d, eax
    jne %%next_rule
    add r10, %2
    inc r11
    jmp %%cmp
%%pat_end:
    cmp dword [rbx + 12], 0
    jne %%hit_pop
    test r9d, r9d
    jnz %%next_rule
%%hit_pop:
    mov eax, dword [rbx + %3]
    lea rcx, [rdi + rax]
    xor edx, edx
    xor r8d, r8d
%%miss_pop:
    pop rdi
    pop rsi
    pop rbx
%%pass:
    call %4
    jmp %%done
%%next_rule:
    add rbx, 16
    jmp %%rule_loop
%%done:
%endmacro

%macro TRACE_DO 2 ; label_sym, mode (caller already loaded rdx=a1, r8=a2, r9=a3; rsp 16-aligned!)
    sub rsp, 0x30
    mov qword [rsp + 0x20], %2
    lea rcx, [%1]
    call _trace_emit
    add rsp, 0x30
%endmacro

%macro TRACE_IO5 4 ; export_name, lbl_in, lbl_out, k32_iat_ref
%1:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    mov [rsp + 0x18], r8
    mov [rsp + 0x20], r9
    sub rsp, 0x38
    mov rdx, [rsp + 0x40]
    mov r8d, dword [rsp + 0x50]
    mov r9, [rsp + 0x60]
    TRACE_DO %2, 0
    mov rcx, [rsp + 0x40]
    mov rdx, [rsp + 0x48]
    mov r8d, dword [rsp + 0x50]
    mov r9, [rsp + 0x58]
    mov rax, [rsp + 0x60]
    mov [rsp + 0x20], rax
    call %4
    mov dword [rsp + 0x28], eax
    call {k32('GetLastError')}
    mov dword [rsp + 0x30], eax
    xor r9d, r9d
    cmp dword [rsp + 0x28], 0
    je %%no_cnt
    mov rcx, [rsp + 0x58]
    test rcx, rcx
    jz %%no_cnt
    mov r9d, dword [rcx]
%%no_cnt:
    mov edx, dword [rsp + 0x28]
    mov r8d, dword [rsp + 0x30]
    TRACE_DO %3, 0
    mov ecx, dword [rsp + 0x30]
    call {k32('SetLastError')}
    mov eax, dword [rsp + 0x28]
    add rsp, 0x38
    ret
align 16, db 0xcc
%endmacro

_text_base:
DllMain:
    mov eax, 1
    ret
align 16, db 0xcc

; _append_hex(rax=val, rdi=out_ptr, r9d=min_digits_if_zero_hi -> 8 or 4; clobbers rax, rcx, rdx, r9)
_append_hex_full:
    mov rcx, rax
    shr rcx, 32
    test ecx, ecx
    jz .hex8
    mov r9d, 16
    jmp _append_hex_n
.hex8:
    shl rax, 32
    mov r9d, 8
    jmp _append_hex_n
_append_hex_4:
    shl rax, 48
    mov r9d, 4
_append_hex_n:
    rol rax, 4
    mov ecx, eax
    and ecx, 0xF
    cmp cl, 10
    jb .dig
    add cl, ('A' - 10 - '0')
.dig:
    add cl, '0'
    mov [rdi], cl
    inc rdi
    dec r9d
    jnz _append_hex_n
    ret

; _trace_emit(rcx=label, rdx=a1, r8=a2, r9=a3, [rsp+0x28]=mode): preserves LastError & all callee-saved regs
_trace_emit:
    push rbx
    push rbp
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 0x148
    mov r12, rcx
    mov r13, rdx
    mov r14, r8
    mov r15, r9
    mov ebp, dword [rsp + 0x1B0]
    call {k32('GetLastError')}
    mov esi, eax
    call {k32('GetCurrentThreadId')}
    lea rbx, [rsp + 0x40]
    mov rdi, rbx
    mov byte [rdi], '['
    inc rdi
    mov eax, eax
    call _append_hex_4
    mov byte [rdi], ']'
    mov byte [rdi + 1], ' '
    add rdi, 2
.cp_lbl:
    mov al, byte [r12]
    test al, al
    jz .lbl_done
    mov byte [rdi], al
    inc rdi
    inc r12
    jmp .cp_lbl
.lbl_done:
    mov byte [rdi], ' '
    inc rdi
    cmp ebp, 0
    jne .mode_str
    mov rax, r13
    call _append_hex_full
    mov byte [rdi], ' '
    inc rdi
    mov rax, r14
    call _append_hex_full
    mov byte [rdi], ' '
    inc rdi
    mov rax, r15
    call _append_hex_full
    jmp .finish_line
.mode_str:
    mov byte [rdi], '"'
    inc rdi
    test r13, r13
    jz .str_end
    mov r10, r13
    mov r11d, 72
.str_lp:
    cmp ebp, 1
    jne .rd_a
    movzx eax, word [r10]
    add r10, 2
    jmp .chk_ch
.rd_a:
    movzx eax, byte [r10]
    inc r10
.chk_ch:
    test eax, eax
    jz .str_end
    cmp eax, 0x20
    jb .qmark
    cmp eax, 0x7E
    jbe .ok_ch
.qmark:
    mov al, '?'
.ok_ch:
    mov byte [rdi], al
    inc rdi
    dec r11d
    jnz .str_lp
.str_end:
    mov byte [rdi], '"'
    mov byte [rdi + 1], ' '
    add rdi, 2
    mov rax, r14
    call _append_hex_full
    mov byte [rdi], ' '
    inc rdi
    mov rax, r15
    call _append_hex_full
.finish_line:
    mov byte [rdi], 13
    mov byte [rdi + 1], 10
    mov byte [rdi + 2], 0
    add rdi, 2
    mov rcx, rbx
    call {k32('OutputDebugStringA')}
    lea rcx, [str_trace_path]
    mov edx, 0x00100004
    mov r8d, 3
    xor r9d, r9d
    mov dword [rsp + 0x20], 4
    mov dword [rsp + 0x28], 0x80
    mov qword [rsp + 0x30], 0
    call {k32('CreateFileA')}
    cmp rax, -1
    jne .opened
    lea rcx, [str_trace_rel]
    mov edx, 0x00100004
    mov r8d, 3
    xor r9d, r9d
    mov dword [rsp + 0x20], 4
    mov dword [rsp + 0x28], 0x80
    mov qword [rsp + 0x30], 0
    call {k32('CreateFileA')}
    cmp rax, -1
    je .done_log
.opened:
    mov r12, rax
    mov rcx, r12
    xor edx, edx
    call {k32('GetFileSize')}
    cmp eax, 0x80000
    jae .close_log
    mov rcx, r12
    mov rdx, rbx
    mov r8, rdi
    sub r8, rbx
    lea r9, [rsp + 0x38]
    mov qword [rsp + 0x20], 0
    call {k32('WriteFile')}
.close_log:
    mov rcx, r12
    call {k32('CloseHandle')}
.done_log:
    mov ecx, esi
    call {k32('SetLastError')}
    add rsp, 0x148
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
align 16, db 0xcc

; GetErrorMode() -> SetErrorMode(0) + restore
GetErrorMode:
    sub rsp, 0x28
    xor ecx, ecx
    call {k32('SetErrorMode')}
    mov [rsp+0x20], eax
    mov ecx, eax
    call {k32('SetErrorMode')}
    mov eax, [rsp+0x20]
    add rsp, 0x28
    ret
align 16, db 0xcc

; WerGetFlags(hProcess, pdwFlags)
WerGetFlags:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    sub rsp, 0x38
    mov rdx, [rsp + 0x40]
    mov r8, [rsp + 0x48]
    xor r9d, r9d
    TRACE_DO lbl_werg, 0
    mov rdx, [rsp + 0x48]
    add rsp, 0x38
    test rdx, rdx
    jz .bad_wer
    mov dword [rdx], 0
    xor eax, eax
    ret
.bad_wer:
    mov eax, 0x80070057
    ret
align 16, db 0xcc

; SetDefaultDllDirectories(dwFlags)
SetDefaultDllDirectories:
    sub rsp, 0x38
    mov rdx, rcx
    xor r8d, r8d
    xor r9d, r9d
    TRACE_DO lbl_sddd, 0
    add rsp, 0x38
    mov eax, 1
    ret
align 16, db 0xcc

; CancelIoEx(hFile, lpOverlapped) -> CancelIo(hFile)
CancelIoEx:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    sub rsp, 0x38
    mov rdx, [rsp + 0x40]
    mov r8, [rsp + 0x48]
    xor r9d, r9d
    TRACE_DO lbl_cncl, 0
    mov rcx, [rsp + 0x40]
    add rsp, 0x38
    jmp {k32('CancelIo')}
align 16, db 0xcc

; CreateSymbolicLinkW(...) -> SetLastError(50); return FALSE
CreateSymbolicLinkW:
    sub rsp, 0x38
    mov edx, r8d
    xor r8d, r8d
    xor r9d, r9d
    TRACE_DO lbl_syml, 0
    mov ecx, 50
    call {k32('SetLastError')}
    xor eax, eax
    add rsp, 0x38
    ret
align 16, db 0xcc

; RaiseFailFastException(...)
RaiseFailFastException:
    sub rsp, 0x38
    mov r9d, r8d
    mov r8, rdx
    mov rdx, rcx
    TRACE_DO lbl_fail, 0
    call {k32('GetCurrentProcess')}
    mov rcx, rax
    mov edx, 0xC0000409
    call {k32('TerminateProcess')}
    mov ecx, 1
    call {k32('ExitProcess')}
    add rsp, 0x38
    ret
align 16, db 0xcc

; InitializeProcThreadAttributeList(lpAttributeList, dwAttributeCount, dwFlags, lpSize)
; Proper Vista+ two-call contract for NT 5.2 (Go syscall / x/sys/windows CreateProcessW path):
;   1) lpAttributeList == NULL or *lpSize < req_size -> *lpSize = req_size, SetLastError(122), FALSE.
;   2) Non-NULL buffer of sufficient size -> initialize opaque PTAL header, *lpSize = req_size, TRUE.
InitializeProcThreadAttributeList:
    test r9, r9
    jz .iptal_einval
    test r8d, r8d
    jnz .iptal_einval
    cmp edx, 4096
    ja .iptal_einval
    mov eax, edx
    imul rax, rax, 24
    add rax, 16
    cmp rax, 64
    jae .iptal_sz_ok
    mov eax, 64
.iptal_sz_ok:
    test rcx, rcx
    jz .iptal_insuf
    cmp qword [r9], rax
    jb .iptal_insuf
    mov dword [rcx + 0x00], 0x4C415450
    mov dword [rcx + 0x04], edx
    mov dword [rcx + 0x08], 0
    mov dword [rcx + 0x0C], 0
    mov qword [r9], rax
    mov eax, 1
    ret
.iptal_insuf:
    mov qword [r9], rax
    sub rsp, 0x28
    mov ecx, 122
    call {k32('SetLastError')}
    xor eax, eax
    add rsp, 0x28
    ret
.iptal_einval:
    sub rsp, 0x28
    mov ecx, 87
    call {k32('SetLastError')}
    xor eax, eax
    add rsp, 0x28
    ret
align 16, db 0xcc

; UpdateProcThreadAttribute(lpAttributeList, dwFlags, Attribute, lpValue, cbSize, lpPrevValue, lpReturnSize)
; Stores attributes in the opaque PTAL structure and returns TRUE; CreateProcessW/A ignores lpAttributeList on NT 5.2.
UpdateProcThreadAttribute:
    test rcx, rcx
    jz .upta_einval
    test edx, edx
    jnz .upta_einval
    cmp qword [rsp + 0x30], 0
    jne .upta_einval
    cmp qword [rsp + 0x38], 0
    jne .upta_einval
    cmp dword [rcx + 0x00], 0x4C415450
    jne .upta_einval
    mov r10, qword [rsp + 0x28]
    test r10, r10
    jz .upta_val_ok
    test r9, r9
    jz .upta_einval
.upta_val_ok:
    mov eax, dword [rcx + 0x08]
    xor edx, edx
    lea r11, [rcx + 0x10]
.upta_find:
    cmp edx, eax
    jae .upta_append
    cmp qword [r11], r8
    je .upta_store_existing
    add r11, 24
    inc edx
    jmp .upta_find
.upta_store_existing:
    mov qword [r11 + 8], r9
    mov qword [r11 + 16], r10
    mov eax, 1
    ret
.upta_append:
    cmp eax, dword [rcx + 0x04]
    jae .upta_full
    mov qword [r11 + 0], r8
    mov qword [r11 + 8], r9
    mov qword [r11 + 16], r10
    inc eax
    mov dword [rcx + 0x08], eax
    mov eax, 1
    ret
.upta_full:
    sub rsp, 0x28
    mov ecx, 122
    call {k32('SetLastError')}
    xor eax, eax
    add rsp, 0x28
    ret
.upta_einval:
    sub rsp, 0x28
    mov ecx, 87
    call {k32('SetLastError')}
    xor eax, eax
    add rsp, 0x28
    ret
align 16, db 0xcc

; DeleteProcThreadAttributeList(lpAttributeList)
DeleteProcThreadAttributeList:
    test rcx, rcx
    jz .dptal_ret
    cmp dword [rcx + 0x00], 0x4C415450
    jne .dptal_ret
    xor eax, eax
    mov qword [rcx + 0x00], rax
    mov qword [rcx + 0x08], rax
.dptal_ret:
    ret
align 16, db 0xcc

; IsThreadAFiber() -> FALSE
IsThreadAFiber:
    xor eax, eax
    ret
align 16, db 0xcc

; SetThreadErrorMode(dwNewMode, lpOldMode) -> SetErrorMode + TRUE
SetThreadErrorMode:
    sub rsp, 0x28
    mov [rsp+0x20], rdx
    call {k32('SetErrorMode')}
    mov rdx, [rsp+0x20]
    test rdx, rdx
    jz .no_old
    mov [rdx], eax
.no_old:
    mov eax, 1
    add rsp, 0x28
    ret
align 16, db 0xcc

; QueryInterruptTime / QueryInterruptTimePrecise(PULONGLONG lpInterruptTime) -> 100ns via QPC*10^7/QPF
QueryInterruptTime:
QueryInterruptTimePrecise:
    push rbx
    sub rsp, 0x30
    test rcx, rcx
    jz .qit_bad
    mov rbx, rcx
    lea rcx, [rsp+0x20]
    call {k32('QueryPerformanceFrequency')}
    test eax, eax
    jz .qit_zero
    mov r8, [rsp+0x20]
    test r8, r8
    jz .qit_zero
    lea rcx, [rsp+0x28]
    call {k32('QueryPerformanceCounter')}
    test eax, eax
    jz .qit_zero
    mov r8, [rsp+0x20]
    mov rax, [rsp+0x28]
    xor edx, edx
    div r8
    mov r9d, 10000000
    imul rax, r9
    mov r10, rax
    mov rax, rdx
    mul r9
    div r8
    add rax, r10
    mov [rbx], rax
.qit_zero:
    mov eax, 1
    add rsp, 0x30
    pop rbx
    ret
.qit_bad:
    xor eax, eax
    add rsp, 0x30
    pop rbx
    ret
align 16, db 0xcc

; CreateWaitableTimerExW(attr, name, dwFlags, access) -> support flags 0|1; fail cleanly on HIGH_RESOLUTION (2)
CreateWaitableTimerExW:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    mov [rsp + 0x18], r8
    mov [rsp + 0x20], r9
    sub rsp, 0x38
    mov edx, dword [rsp + 0x50]
    mov r8d, dword [rsp + 0x58]
    mov r9, [rsp + 0x48]
    TRACE_DO lbl_cwte_in, 0
    mov rcx, [rsp + 0x40]
    mov rdx, [rsp + 0x48]
    mov r8d, dword [rsp + 0x50]
    test r8d, -2
    jnz .cwte_invalid
    mov eax, r8d
    mov r8, rdx
    mov edx, eax
    call {k32('CreateWaitableTimerW')}
    jmp .cwte_exit
.cwte_invalid:
    mov ecx, 87
    call {k32('SetLastError')}
    xor eax, eax
.cwte_exit:
    mov [rsp + 0x28], rax
    call {k32('GetLastError')}
    mov [rsp + 0x30], eax
    mov rdx, [rsp + 0x28]
    mov r8d, dword [rsp + 0x30]
    xor r9d, r9d
    TRACE_DO lbl_cwte_out, 0
    mov ecx, dword [rsp + 0x30]
    call {k32('SetLastError')}
    mov rax, [rsp + 0x28]
    add rsp, 0x38
    ret
align 16, db 0xcc

; InitializeCriticalSectionEx(lpCS, dwSpinCount, Flags) -> InitializeCriticalSectionAndSpinCount(lpCS, dwSpinCount)
InitializeCriticalSectionEx:
    jmp {k32('InitializeCriticalSectionAndSpinCount')}
align 16, db 0xcc

; SleepConditionVariableSRW(cv, srw, ms, flags) -> traced wrapper to pwrp_k32
SleepConditionVariableSRW:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    mov [rsp + 0x18], r8
    mov [rsp + 0x20], r9
    sub rsp, 0x38
    mov rdx, [rsp + 0x40]
    mov r8d, dword [rsp + 0x50]
    mov r9d, dword [rsp + 0x58]
    TRACE_DO lbl_scvs_in, 0
    mov rcx, [rsp + 0x40]
    mov rdx, [rsp + 0x48]
    mov r8d, dword [rsp + 0x50]
    mov r9d, dword [rsp + 0x58]
    call {pwrp('SleepConditionVariableSRW')}
    mov dword [rsp + 0x28], eax
    call {k32('GetLastError')}
    mov dword [rsp + 0x30], eax
    mov edx, dword [rsp + 0x28]
    mov r8d, dword [rsp + 0x30]
    xor r9d, r9d
    TRACE_DO lbl_scvs_out, 0
    mov ecx, dword [rsp + 0x30]
    call {k32('SetLastError')}
    mov eax, dword [rsp + 0x28]
    add rsp, 0x38
    ret
align 16, db 0xcc

; WaitOnAddress(addr, cmp, size, ms) -> traced wrapper to pwrp_k32
WaitOnAddress:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    mov [rsp + 0x18], r8
    mov [rsp + 0x20], r9
    sub rsp, 0x38
    mov rdx, [rsp + 0x40]
    mov r8, [rsp + 0x50]
    mov r9d, dword [rsp + 0x58]
    TRACE_DO lbl_woa_in, 0
    mov rcx, [rsp + 0x40]
    mov rdx, [rsp + 0x48]
    mov r8, [rsp + 0x50]
    mov r9d, dword [rsp + 0x58]
    call {pwrp('WaitOnAddress')}
    mov dword [rsp + 0x28], eax
    call {k32('GetLastError')}
    mov dword [rsp + 0x30], eax
    mov edx, dword [rsp + 0x28]
    mov r8d, dword [rsp + 0x30]
    xor r9d, r9d
    TRACE_DO lbl_woa_out, 0
    mov ecx, dword [rsp + 0x30]
    call {k32('SetLastError')}
    mov eax, dword [rsp + 0x28]
    add rsp, 0x38
    ret
align 16, db 0xcc

; GetQueuedCompletionStatusEx(CompletionPort, lpEntries, ulCount, ulNumRemoved, dwMs, fAlertable)
GetQueuedCompletionStatusEx:
    test rdx, rdx
    jz .gqcs_einval
    test r9, r9
    jz .gqcs_einval
    test r8d, r8d
    jz .gqcs_einval
    mov dword [r9], 0
    push rbx
    push rbp
    push rsi
    push rdi
    push r12
    push r13
    sub rsp, 0x38
    mov r12, rcx
    mov rbx, rdx
    mov edi, r8d
    mov r13, r9
    xor esi, esi
    mov ebp, dword [rsp + 0x90]
    mov rdx, r12
    mov r8d, edi
    mov r9d, ebp
    TRACE_DO lbl_gqcs_in, 0
.gqcs_loop:
    xor eax, eax
    mov [rbx + 0x00], rax
    mov [rbx + 0x08], rax
    mov [rbx + 0x10], rax
    mov [rbx + 0x18], rax
    mov rcx, r12
    lea rdx, [rbx + 0x18]
    mov r8, rbx
    lea r9, [rbx + 0x08]
    mov dword [rsp + 0x20], ebp
    call {k32('GetQueuedCompletionStatus')}
    test eax, eax
    jnz .gqcs_got_one
    cmp qword [rbx + 0x08], 0
    je .gqcs_no_more
.gqcs_got_one:
    inc esi
    mov dword [r13], esi
    add rbx, 0x20
    xor ebp, ebp
    dec edi
    jnz .gqcs_loop
    mov eax, 1
    jmp .gqcs_done
.gqcs_no_more:
    test esi, esi
    jnz .gqcs_ok
    xor eax, eax
    jmp .gqcs_done
.gqcs_ok:
    mov eax, 1
.gqcs_done:
    mov ebx, eax
    call {k32('GetLastError')}
    mov r12d, eax
    mov edx, ebx
    mov r8d, esi
    mov r9d, r12d
    TRACE_DO lbl_gqcs_out, 0
    mov ecx, r12d
    call {k32('SetLastError')}
    mov eax, ebx
    add rsp, 0x38
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
.gqcs_einval:
    sub rsp, 0x38
    mov r9d, r8d
    mov r8, rdx
    mov rdx, rcx
    TRACE_DO lbl_gqcs_bad, 0
    mov ecx, 87
    call {k32('SetLastError')}
    xor eax, eax
    add rsp, 0x38
    ret
align 16, db 0xcc

; LoadLibraryW / LoadLibraryExW: traced, strip XP-invalid flags (0x800 etc.) and redirect via _ll_rules
LoadLibraryW:
    xor edx, edx
    xor r8d, r8d
LoadLibraryExW:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    mov [rsp + 0x18], r8
    sub rsp, 0x38
    mov rdx, [rsp + 0x40]
    mov r8d, dword [rsp + 0x50]
    xor r9d, r9d
    TRACE_DO lbl_llw_in, 1
    mov rcx, [rsp + 0x40]
    mov rdx, [rsp + 0x48]
    mov r8d, dword [rsp + 0x50]
    and r8d, 0x1B
    DISPATCH_LL_CALL word, 2, 4, {pwrp('LoadLibraryExW')}
    mov [rsp + 0x28], rax
    call {k32('GetLastError')}
    mov [rsp + 0x30], eax
    mov rdx, [rsp + 0x28]
    mov r8d, dword [rsp + 0x30]
    xor r9d, r9d
    TRACE_DO lbl_llw_out, 0
    mov ecx, dword [rsp + 0x30]
    call {k32('SetLastError')}
    mov rax, [rsp + 0x28]
    add rsp, 0x38
    ret
align 16, db 0xcc

; LoadLibraryA / LoadLibraryExA: traced, strip XP-invalid flags (0x800 etc.) and redirect via _ll_rules
LoadLibraryA:
    xor edx, edx
    xor r8d, r8d
LoadLibraryExA:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    mov [rsp + 0x18], r8
    sub rsp, 0x38
    mov rdx, [rsp + 0x40]
    mov r8d, dword [rsp + 0x50]
    xor r9d, r9d
    TRACE_DO lbl_lla_in, 2
    mov rcx, [rsp + 0x40]
    mov rdx, [rsp + 0x48]
    mov r8d, dword [rsp + 0x50]
    and r8d, 0x1B
    DISPATCH_LL_CALL byte, 1, 8, {pwrp('LoadLibraryExA')}
    mov [rsp + 0x28], rax
    call {k32('GetLastError')}
    mov [rsp + 0x30], eax
    mov rdx, [rsp + 0x28]
    mov r8d, dword [rsp + 0x30]
    xor r9d, r9d
    TRACE_DO lbl_lla_out, 0
    mov ecx, dword [rsp + 0x30]
    call {k32('SetLastError')}
    mov rax, [rsp + 0x28]
    add rsp, 0x38
    ret
align 16, db 0xcc

; GetProcAddress: trace symbol lookup (ASCII name if HIWORD != 0, else ordinal hex) -> pwrp_k32!GetProcAddress
GetProcAddress:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    sub rsp, 0x38
    mov rax, [rsp + 0x48]
    shr rax, 16
    test rax, rax
    jz .gpa_ord
    mov rdx, [rsp + 0x48]
    mov r8, [rsp + 0x40]
    xor r9d, r9d
    TRACE_DO lbl_gpa_in, 2
    jmp .gpa_call
.gpa_ord:
    mov rdx, [rsp + 0x40]
    mov r8, [rsp + 0x48]
    xor r9d, r9d
    TRACE_DO lbl_gpa_in, 0
.gpa_call:
    mov rcx, [rsp + 0x40]
    mov rdx, [rsp + 0x48]
    call {pwrp('GetProcAddress')}
    mov [rsp + 0x28], rax
    call {k32('GetLastError')}
    mov [rsp + 0x30], eax
    mov rcx, [rsp + 0x28]
    test rcx, rcx
    jz .gpa_no_hook
    mov rax, [rsp + 0x48]
    shr rax, 16
    test rax, rax
    jz .gpa_no_hook
    mov rdx, [rsp + 0x48]
    lea r8, [str_wsa_prefix]
.gpa_wsa_cmp:
    mov al, byte [r8]
    test al, al
    jz .gpa_wsa_tail
    cmp byte [rdx], al
    jne .gpa_no_hook
    inc rdx
    inc r8
    jmp .gpa_wsa_cmp
.gpa_wsa_tail:
    mov al, byte [rdx]
    cmp al, 'W'
    je .gpa_chk_wsaw
    cmp al, 'A'
    je .gpa_chk_wsaa
    jmp .gpa_no_hook
.gpa_chk_wsaw:
    cmp byte [rdx + 1], 0
    jne .gpa_no_hook
    mov rax, [rsp + 0x28]
    mov qword {data_ref(0)}, rax
    lea rax, [_thunk_wsasocketw]
    mov [rsp + 0x28], rax
    jmp .gpa_no_hook
.gpa_chk_wsaa:
    cmp byte [rdx + 1], 0
    jne .gpa_no_hook
    mov rax, [rsp + 0x28]
    mov qword {data_ref(8)}, rax
    lea rax, [_thunk_wsasocketa]
    mov [rsp + 0x28], rax
.gpa_no_hook:
    mov rdx, [rsp + 0x28]
    mov r8d, dword [rsp + 0x30]
    xor r9d, r9d
    TRACE_DO lbl_gpa_out, 0
    mov ecx, dword [rsp + 0x30]
    call {k32('SetLastError')}
    mov rax, [rsp + 0x28]
    add rsp, 0x38
    ret
align 16, db 0xcc

; Strip WSA_FLAG_NO_HANDLE_INHERIT (0x80) from 6th arg dwFlags ([rsp+0x30]) for NT 5.2
_thunk_wsasocketw:
    and dword [rsp + 0x30], 0xFFFFFF7F
    jmp qword {data_ref(0)}
align 16, db 0xcc
_thunk_wsasocketa:
    and dword [rsp + 0x30], 0xFFFFFF7F
    jmp qword {data_ref(8)}
align 16, db 0xcc

; GetConsoleMode: query OS console mode and OR back emulated Win10 VT bits (0x001C output / 0x0200 input)
; so mid-session read-modify-write callers (e.g. logrus/plugins/consoleOutputSupportsVT) preserve DISABLE_NEWLINE_AUTO_RETURN.
GetConsoleMode:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    sub rsp, 0x58
    mov rdx, [rsp + 0x60]
    mov r8, [rsp + 0x68]
    xor r9d, r9d
    TRACE_DO lbl_gcm_in, 0
    mov rcx, [rsp + 0x60]
    mov rdx, [rsp + 0x68]
    call {k32('GetConsoleMode')}
    mov dword [rsp + 0x38], eax
    call {k32('GetLastError')}
    mov dword [rsp + 0x3C], eax
    xor r9d, r9d
    cmp dword [rsp + 0x38], 0
    je .gcm_no_ptr
    mov rcx, [rsp + 0x68]
    test rcx, rcx
    jz .gcm_no_ptr
    mov rcx, [rsp + 0x60]
    lea rdx, [rsp + 0x20]
    call {k32('GetConsoleScreenBufferInfo')}
    test eax, eax
    jz .gcm_in_h
    lea r10, {data_ref(OFF_VT_OUT_MODE)}
    mov eax, dword [r10]
    jmp .gcm_or_mode
.gcm_in_h:
    lea r10, {data_ref(OFF_VT_IN_MODE)}
    mov eax, dword [r10]
.gcm_or_mode:
    mov rcx, [rsp + 0x68]
    or dword [rcx], eax
    mov r9d, dword [rcx]
.gcm_no_ptr:
    mov edx, dword [rsp + 0x38]
    mov r8d, dword [rsp + 0x3C]
    TRACE_DO lbl_gcm_out, 0
    mov ecx, dword [rsp + 0x3C]
    call {k32('SetLastError')}
    mov eax, dword [rsp + 0x38]
    add rsp, 0x58
    ret
align 16, db 0xcc

; ReadConsoleW: trace blocking console input reads -> KERNEL32!ReadConsoleW
ReadConsoleW:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    mov [rsp + 0x18], r8
    mov [rsp + 0x20], r9
    sub rsp, 0x38
    mov rdx, [rsp + 0x40]
    mov r8d, dword [rsp + 0x50]
    mov r9, [rsp + 0x60]
    TRACE_DO lbl_rcw_in, 0
    mov rcx, [rsp + 0x40]
    mov rdx, [rsp + 0x48]
    mov r8d, dword [rsp + 0x50]
    mov r9, [rsp + 0x58]
    mov rax, [rsp + 0x60]
    mov [rsp + 0x20], rax
    call {k32('ReadConsoleW')}
    mov dword [rsp + 0x28], eax
    call {k32('GetLastError')}
    mov dword [rsp + 0x30], eax
    mov edx, dword [rsp + 0x28]
    mov r8d, dword [rsp + 0x30]
    xor r9d, r9d
    TRACE_DO lbl_rcw_out, 0
    mov ecx, dword [rsp + 0x30]
    call {k32('SetLastError')}
    mov eax, dword [rsp + 0x28]
    add rsp, 0x38
    ret
align 16, db 0xcc

; CreateFileW(lpFileName, dwDesiredAccess, dwShareMode, lpSecAttr, dwDisposition, dwFlags, hTemplate)
CreateFileW:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    mov [rsp + 0x18], r8
    mov [rsp + 0x20], r9
    sub rsp, 0x48
    mov rdx, [rsp + 0x50]
    mov r8d, dword [rsp + 0x58]
    mov r9d, dword [rsp + 0x70]
    TRACE_DO lbl_cfw_in, 1
    mov rax, [rsp + 0x70]
    mov [rsp + 0x20], rax
    mov rax, [rsp + 0x78]
    mov [rsp + 0x28], rax
    mov rax, [rsp + 0x80]
    mov [rsp + 0x30], rax
    mov rcx, [rsp + 0x50]
    mov rdx, [rsp + 0x58]
    mov r8d, dword [rsp + 0x60]
    mov r9, [rsp + 0x68]
    call {k32('CreateFileW')}
    mov [rsp + 0x38], rax
    call {k32('GetLastError')}
    mov dword [rsp + 0x40], eax
    mov rdx, [rsp + 0x38]
    mov r8d, dword [rsp + 0x40]
    xor r9d, r9d
    TRACE_DO lbl_cfw_out, 0
    mov ecx, dword [rsp + 0x40]
    call {k32('SetLastError')}
    mov rax, [rsp + 0x38]
    add rsp, 0x48
    ret
align 16, db 0xcc

TRACE_IO5 ReadFile, lbl_rf_in, lbl_rf_out, {k32('ReadFile')}

; Console output: auto-detect ConEmuANSI=ON (fast zero-trace IAT passthrough to KERNEL32.dll);
; otherwise enable built-in native Win32 Console VT100/ANSI renderer for stock XP x64 cmd.exe.

_vt_acquire:
    lea r10, {data_ref(OFF_VT_LOCK)}
.va_spin:
    xor eax, eax
    mov ecx, 1
    lock cmpxchg dword [r10], ecx
    je .va_got
    pause
    jmp .va_spin
.va_got:
    ret
align 16, db 0xcc

_vt_release:
    lea r10, {data_ref(OFF_VT_LOCK)}
    mov dword [r10], 0
    ret
align 16, db 0xcc

; _vt_check_mode() -> eax (1=native VT enabled, 2=passthrough). Preserves rcx, rdx, r8, r9 on fast path.
_vt_check_mode:
    lea r10, {data_ref(OFF_VT_MODE)}
    mov eax, dword [r10]
    test eax, eax
    jnz .vcm_ret
    push rcx
    push rdx
    push r8
    push r9
    sub rsp, 0x40
    lea rcx, [str_env_conemu]
    lea rdx, [rsp + 0x20]
    mov r8d, 16
    call {k32('GetEnvironmentVariableA')}
    cmp eax, 2
    jne .vcm_chk_novt
    movzx eax, byte [rsp + 0x20]
    or eax, 0x20
    cmp eax, 'o'
    jne .vcm_chk_novt
    movzx eax, byte [rsp + 0x21]
    or eax, 0x20
    cmp eax, 'n'
    je .vcm_pass
.vcm_chk_novt:
    lea rcx, [str_env_novt]
    lea rdx, [rsp + 0x20]
    mov r8d, 16
    call {k32('GetEnvironmentVariableA')}
    test eax, eax
    jz .vcm_enable
    cmp byte [rsp + 0x20], '1'
    je .vcm_pass
.vcm_enable:
    mov eax, 1
    jmp .vcm_store
.vcm_pass:
    mov eax, 2
.vcm_store:
    lea r10, {data_ref(OFF_VT_MODE)}
    mov dword [r10], eax
    add rsp, 0x40
    pop r9
    pop r8
    pop rdx
    pop rcx
.vcm_ret:
    ret
align 16, db 0xcc

; _vt_init_attrs(rcx=hConsole): capture initial console foreground/background once.
_vt_init_attrs:
    lea r10, {data_ref(OFF_VT_INIT_AT)}
    cmp dword [r10], 0
    jne .via_ret
    sub rsp, 0x48
    lea rdx, [rsp + 0x20]
    call {k32('GetConsoleScreenBufferInfo')}
    mov ecx, 7
    xor edx, edx
    test eax, eax
    jz .via_set
    movzx eax, word [rsp + 0x28]
    mov ecx, eax
    and ecx, 0x0F
    mov edx, eax
    shr edx, 4
    and edx, 0x0F
.via_set:
    lea r10, {data_ref(OFF_VT_DEF_FG)}
    mov dword [r10 + 0x00], ecx
    mov dword [r10 + 0x04], edx
    mov dword [r10 + 0x08], ecx
    mov dword [r10 + 0x0C], edx
    mov dword [r10 + 0x10], 0
    mov dword [r10 + 0x14], 0
    mov dword [r10 + 0x18], 0
    lea r10, {data_ref(OFF_VT_FG_BOOST)}
    mov dword [r10], 0
    lea r10, {data_ref(OFF_VT_INIT_AT)}
    mov dword [r10], 1
    add rsp, 0x48
.via_ret:
    ret
align 16, db 0xcc

; _vt_flush(rcx=hConsole): write buffered UTF-16LE chars to KERNEL32!WriteConsoleW,
; honoring logical right margin (srWindow.Right - 1 when width > 20) so auto-wrap occurs
; at logical width (e.g. 79) instead of spilling into physical column 79 on XP cmd.exe.
_vt_flush:
    lea r10, {data_ref(OFF_VT_OUTLEN)}
    mov eax, dword [r10]
    test eax, eax
    jz .vf_ret_fast
    mov dword [r10], 0
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 0x60
    mov r12, rcx
    lea r13, {data_ref(OFF_VT_OUTBUF)}
    mov r14d, eax
    xor r15d, r15d
    mov rcx, r12
    lea rdx, [rsp + 0x30]
    call {k32('GetConsoleScreenBufferInfo')}
    test eax, eax
    jz .vf_write_all
    movsx eax, word [rsp + 0x30 + 0x0A]
    movsx ecx, word [rsp + 0x30 + 0x0E]
    mov edx, ecx
    sub edx, eax
    cmp edx, 20
    jl .vf_write_all
    dec ecx
    mov dword [rsp + 0x4C], eax
    mov dword [rsp + 0x50], ecx
    movsx edx, word [rsp + 0x30 + 0x10]
    mov dword [rsp + 0x54], edx
    movsx ebx, word [rsp + 0x30 + 0x04]
    mov dword [rsp + 0x58], ebx
    movsx edx, word [rsp + 0x30 + 0x06]
    mov dword [rsp + 0x5C], edx
    lea eax, [ebx + r14d]
    lea edx, [ecx + 1]
    cmp eax, edx
    jle .vf_write_all
.vf_loop:
    cmp r15d, r14d
    jae .vf_done
    movzx eax, word [r13 + r15 * 2]
    cmp eax, 0x20
    jb .vf_ctrl_run
    mov edi, r15d
.vf_scan_pr:
    inc edi
    cmp edi, r14d
    jae .vf_scan_pr_end
    cmp word [r13 + rdi * 2], 0x20
    jae .vf_scan_pr
.vf_scan_pr_end:
    mov ebx, edi
    sub ebx, r15d
    mov eax, dword [rsp + 0x50]
    inc eax
    sub eax, dword [rsp + 0x58]
    jg .vf_have_avail
    mov edx, dword [rsp + 0x5C]
    lea r10, {data_ref(OFF_VT_SCR_BOT)}
    mov ecx, dword [r10]
    test ecx, ecx
    jz .vf_wrap_nomargin
    movsx eax, word [rsp + 0x30 + 0x0C]
    add ecx, eax
    cmp ecx, dword [rsp + 0x54]
    jle .vf_wrap_mb_ok
    mov ecx, dword [rsp + 0x54]
.vf_wrap_mb_ok:
    cmp edx, ecx
    jne .vf_wrap_nomargin
    ; Wrapping on bottom row of active DECSTBM region: scroll only [mtop..mbot] up by 1 and keep cur_y = mbot!
    lea r10, {data_ref(OFF_VT_STATE)}
    mov dword [r10 + 0x04], 0
    mov dword [r10 + 0x08], 0
    mov dword [r10 + 0x0C], 0
    mov rcx, r12
    mov edx, 0x82
    call _vt_dispatch_csi
    mov edx, dword [rsp + 0x5C]
    mov eax, dword [rsp + 0x4C]
    mov dword [rsp + 0x58], eax
    shl edx, 16
    and eax, 0xFFFF
    or edx, eax
    mov rcx, r12
    call {k32('SetConsoleCursorPosition')}
    jmp .vf_recalc_avail
.vf_wrap_nomargin:
    cmp edx, dword [rsp + 0x54]
    jge .vf_wrap_scroll
    inc edx
    mov dword [rsp + 0x5C], edx
    mov eax, dword [rsp + 0x4C]
    mov dword [rsp + 0x58], eax
    shl edx, 16
    and eax, 0xFFFF
    or edx, eax
    mov rcx, r12
    call {k32('SetConsoleCursorPosition')}
    jmp .vf_recalc_avail
.vf_wrap_scroll:
    mov word [rsp + 0x48], 0x000D
    mov word [rsp + 0x4A], 0x000A
    mov rcx, r12
    lea rdx, [rsp + 0x48]
    mov r8d, 2
    lea r9, [rsp + 0x28]
    mov qword [rsp + 0x20], 0
    call {k32('WriteConsoleW')}
    mov rcx, r12
    lea rdx, [rsp + 0x30]
    call {k32('GetConsoleScreenBufferInfo')}
    test eax, eax
    jz .vf_write_rest
    movsx eax, word [rsp + 0x30 + 0x0A]
    mov dword [rsp + 0x4C], eax
    movsx ecx, word [rsp + 0x30 + 0x0E]
    mov edx, ecx
    sub edx, eax
    cmp edx, 20
    jl .vf_ws_rok
    dec ecx
.vf_ws_rok:
    mov dword [rsp + 0x50], ecx
    movsx edx, word [rsp + 0x30 + 0x10]
    mov dword [rsp + 0x54], edx
    movsx edx, word [rsp + 0x30 + 0x04]
    mov dword [rsp + 0x58], edx
    movsx edx, word [rsp + 0x30 + 0x06]
    mov dword [rsp + 0x5C], edx
    mov edx, dword [rsp + 0x58]
    cmp edx, eax
    jge .vf_recalc_avail
    mov dword [rsp + 0x58], eax
    mov edx, dword [rsp + 0x5C]
    shl edx, 16
    and eax, 0xFFFF
    or edx, eax
    mov rcx, r12
    call {k32('SetConsoleCursorPosition')}
.vf_recalc_avail:
    mov eax, dword [rsp + 0x50]
    inc eax
    sub eax, dword [rsp + 0x58]
    jg .vf_have_avail
    mov eax, 1
.vf_have_avail:
    cmp ebx, eax
    jbe .vf_chunk_ok
    mov ebx, eax
.vf_chunk_ok:
    mov rcx, r12
    lea rdx, [r13 + r15 * 2]
    mov r8d, ebx
    lea r9, [rsp + 0x28]
    mov qword [rsp + 0x20], 0
    call {k32('WriteConsoleW')}
    add r15d, ebx
    add dword [rsp + 0x58], ebx
    jmp .vf_loop
.vf_ctrl_run:
    mov edi, r15d
.vf_scan_ct:
    inc edi
    cmp edi, r14d
    jae .vf_scan_ct_end
    cmp word [r13 + rdi * 2], 0x20
    jb .vf_scan_ct
.vf_scan_ct_end:
    mov ebx, edi
    sub ebx, r15d
    mov rcx, r12
    lea rdx, [r13 + r15 * 2]
    mov r8d, ebx
    lea r9, [rsp + 0x28]
    mov qword [rsp + 0x20], 0
    call {k32('WriteConsoleW')}
    add r15d, ebx
    cmp r15d, r14d
    jae .vf_done
    mov rcx, r12
    lea rdx, [rsp + 0x30]
    call {k32('GetConsoleScreenBufferInfo')}
    test eax, eax
    jz .vf_write_rest
    movsx eax, word [rsp + 0x30 + 0x0A]
    mov dword [rsp + 0x4C], eax
    movsx ecx, word [rsp + 0x30 + 0x0E]
    mov edx, ecx
    sub edx, eax
    cmp edx, 20
    jl .vf_ct_rok
    dec ecx
.vf_ct_rok:
    mov dword [rsp + 0x50], ecx
    movsx edx, word [rsp + 0x30 + 0x10]
    mov dword [rsp + 0x54], edx
    movsx edx, word [rsp + 0x30 + 0x04]
    mov dword [rsp + 0x58], edx
    movsx edx, word [rsp + 0x30 + 0x06]
    mov dword [rsp + 0x5C], edx
    jmp .vf_loop
.vf_write_rest:
    mov r8d, r14d
    sub r8d, r15d
    jle .vf_done
    mov rcx, r12
    lea rdx, [r13 + r15 * 2]
    lea r9, [rsp + 0x28]
    mov qword [rsp + 0x20], 0
    call {k32('WriteConsoleW')}
    jmp .vf_done
.vf_write_all:
    mov rcx, r12
    mov rdx, r13
    mov r8d, r14d
    lea r9, [rsp + 0x28]
    mov qword [rsp + 0x20], 0
    call {k32('WriteConsoleW')}
.vf_done:
    add rsp, 0x60
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
.vf_ret_fast:
    ret
align 16, db 0xcc

; _vt_handle_lf(rcx=hConsole): emulate DISABLE_NEWLINE_AUTO_RETURN (0x0008) on LF when OFF_VT_NO_LF_CR != 0.
_vt_handle_lf:
    push rbx
    push rsi
    sub rsp, 0x58
    mov rbx, rcx
    call _vt_flush
    mov rcx, rbx
    lea rdx, [rsp + 0x30]
    call {k32('GetConsoleScreenBufferInfo')}
    test eax, eax
    jz .vhl_raw_lf
    movsx esi, word [rsp + 0x30 + 0x04]
    movsx eax, word [rsp + 0x30 + 0x0A]
    movsx ecx, word [rsp + 0x30 + 0x0E]
    mov edx, ecx
    sub edx, eax
    cmp edx, 20
    jl .vhl_xr_ok
    dec ecx
.vhl_xr_ok:
    cmp esi, ecx
    jle .vhl_x_ok
    mov esi, ecx
.vhl_x_ok:
    movsx edx, word [rsp + 0x30 + 0x06]
    movsx ecx, word [rsp + 0x30 + 0x10]
    cmp edx, ecx
    jge .vhl_scroll
    inc edx
    shl edx, 16
    mov eax, esi
    and eax, 0xFFFF
    or edx, eax
    mov rcx, rbx
    call {k32('SetConsoleCursorPosition')}
    jmp .vhl_done
.vhl_scroll:
    mov word [rsp + 0x2C], 0x000A
    mov rcx, rbx
    lea rdx, [rsp + 0x2C]
    mov r8d, 1
    lea r9, [rsp + 0x28]
    mov qword [rsp + 0x20], 0
    call {k32('WriteConsoleW')}
    test esi, esi
    jz .vhl_done
    mov rcx, rbx
    lea rdx, [rsp + 0x30]
    call {k32('GetConsoleScreenBufferInfo')}
    test eax, eax
    jz .vhl_done
    movsx edx, word [rsp + 0x30 + 0x06]
    shl edx, 16
    mov eax, esi
    and eax, 0xFFFF
    or edx, eax
    mov rcx, rbx
    call {k32('SetConsoleCursorPosition')}
    jmp .vhl_done
.vhl_raw_lf:
    mov word [rsp + 0x2C], 0x000A
    mov rcx, rbx
    lea rdx, [rsp + 0x2C]
    mov r8d, 1
    lea r9, [rsp + 0x28]
    mov qword [rsp + 0x20], 0
    call {k32('WriteConsoleW')}
.vhl_done:
    add rsp, 0x58
    pop rsi
    pop rbx
    ret
align 16, db 0xcc

; _vt_rgb_to_win16(ecx=R, edx=G, r8d=B) -> eax (0..15 Win32 console color index)
_vt_rgb_to_win16:
    push rbx
    push rsi
    push rdi
    lea rsi, [_vt_vga_pal]
    mov r9d, 0x7FFFFFFF
    xor r10d, r10d
    xor r11d, r11d
.rgb_lp:
    movzx eax, byte [rsi]
    sub eax, ecx
    imul eax, eax
    lea edi, [eax + eax]
    movzx eax, byte [rsi + 1]
    sub eax, edx
    imul eax, eax
    shl eax, 2
    add edi, eax
    movzx eax, byte [rsi + 2]
    sub eax, r8d
    imul eax, eax
    lea ebx, [eax + eax * 2]
    add edi, ebx
    cmp edi, r9d
    jge .rgb_next
    mov r9d, edi
    mov r10d, r11d
.rgb_next:
    add rsi, 3
    inc r11d
    cmp r11d, 16
    jb .rgb_lp
    mov eax, r10d
    pop rdi
    pop rsi
    pop rbx
    ret
align 16, db 0xcc

; _vt_rgb_to_win16_ext(ecx=R, edx=G, r8d=B, r9d=is_bg) -> eax (raw 0..15), edx (fg_boost: 0, 0x09, or 0x0B)
; Computes exact VGA nearest match in eax and defers blue legibility boost to .sgr_pack (so light backgrounds
; keep crisp dark blue 0x01 while dark/black backgrounds promote blue/navy to 0x09 or 0x0B).
_vt_rgb_to_win16_ext:
    sub rsp, 0x28
    mov dword [rsp + 0x20], r9d
    call _vt_rgb_to_win16
    xor r10d, r10d
    cmp dword [rsp + 0x20], 0
    jne .rgb_ext_ret
    cmp r8d, 140
    jb .rgb_ext_navy
    lea r11d, [ecx + 40]
    cmp r8d, r11d
    jb .rgb_ext_ret
    lea r11d, [edx + 20]
    cmp r8d, r11d
    jb .rgb_ext_ret
    mov r10d, 0x09
    cmp edx, 100
    jb .rgb_ext_ret
    mov r10d, 0x0B
    jmp .rgb_ext_ret
.rgb_ext_navy:
    cmp r8d, 50
    jb .rgb_ext_ret
    cmp edx, 60
    jae .rgb_ext_ret
    lea r11d, [ecx + 40]
    cmp r8d, r11d
    jb .rgb_ext_ret
    lea r11d, [edx + 40]
    cmp r8d, r11d
    jb .rgb_ext_ret
    mov r10d, 0x09
.rgb_ext_ret:
    mov edx, r10d
    add rsp, 0x28
    ret
align 16, db 0xcc

; _vt_color256_to_win16(ecx=n 0..255, edx=is_bg 0/1) -> eax (raw 0..15), edx (fg_boost: 0, 0x09, or 0x0B)
_vt_color256_to_win16:
    mov r11d, edx
    and ecx, 0xFF
    cmp ecx, 16
    jae .c256_hi
    lea r10, [_vt_ansi16]
    movzx eax, byte [r10 + rcx]
    xor edx, edx
    ret
.c256_hi:
    cmp ecx, 232
    jb .c256_cube
    sub rsp, 0x28
    sub ecx, 232
    imul ecx, ecx, 10
    add ecx, 8
    mov edx, ecx
    mov r8d, ecx
    call _vt_rgb_to_win16
    xor edx, edx
    add rsp, 0x28
    ret
.c256_cube:
    mov eax, ecx
    sub eax, 16
    xor edx, edx
    mov r9d, 36
    div r9d
    mov ecx, eax
    mov eax, edx
    xor edx, edx
    mov r9d, 6
    div r9d
    lea r10, [_vt_cube6]
    movzx ecx, byte [r10 + rcx]
    movzx r8d, byte [r10 + rdx]
    movzx edx, byte [r10 + rax]
    mov r9d, r11d
    jmp _vt_rgb_to_win16_ext
align 16, db 0xcc

; _vt_map_glyph(eax=WCHAR) -> eax (XP cmd.exe font-safe WCHAR)
_vt_map_glyph:
    cmp eax, 0x007E
    jbe .mg_ret
    cmp eax, 0x00FF
    ja .mg_hi
    cmp eax, 0x00D7
    jne .mg_ret
    mov eax, 'x'
    ret
.mg_hi:
    cmp eax, 0x2800
    jb .mg_tbl
    cmp eax, 0x28FF
    ja .mg_tbl
    mov ecx, eax
    shr ecx, 3
    xor eax, ecx
    and eax, 3
    lea r10, [_vt_spin4]
    movzx eax, byte [r10 + rax]
    ret
.mg_tbl:
    lea r10, [_vt_glyph_map]
.mg_lp:
    movzx ecx, word [r10]
    test ecx, ecx
    jz .mg_ret
    cmp ecx, eax
    je .mg_hit
    add r10, 4
    jmp .mg_lp
.mg_hit:
    movzx eax, word [r10 + 2]
.mg_ret:
    ret
align 16, db 0xcc

; _vt_apply_sgr(rcx=hConsole): apply parsed CSI ... m parameters via SetConsoleTextAttribute
_vt_apply_sgr:
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp, 0x30
    mov r12, rcx
    lea rsi, {data_ref(OFF_VT_ARGS)}
    lea r10, {data_ref(OFF_VT_ARGC)}
    mov ebx, dword [r10]
    test ebx, ebx
    jnz .sgr_have_args
    mov dword [rsi], 0
    mov ebx, 1
.sgr_have_args:
    xor edi, edi
.sgr_lp:
    cmp edi, ebx
    jae .sgr_commit
    mov eax, dword [rsi + rdi * 4]
    test eax, eax
    jz .sgr_reset
    cmp eax, 1
    je .sgr_bold
    cmp eax, 2
    je .sgr_dim
    cmp eax, 7
    je .sgr_rev
    cmp eax, 22
    je .sgr_norm_int
    cmp eax, 27
    je .sgr_no_rev
    cmp eax, 39
    je .sgr_def_fg
    cmp eax, 49
    je .sgr_def_bg
    cmp eax, 38
    je .sgr_ext_fg
    cmp eax, 48
    je .sgr_ext_bg
    cmp eax, 58
    je .sgr_ext_ul
    cmp eax, 30
    jb .sgr_next
    cmp eax, 37
    jbe .sgr_fg8
    cmp eax, 40
    jb .sgr_next
    cmp eax, 47
    jbe .sgr_bg8
    cmp eax, 90
    jb .sgr_next
    cmp eax, 97
    jbe .sgr_fg_hi
    cmp eax, 100
    jb .sgr_next
    cmp eax, 107
    jbe .sgr_bg_hi
    jmp .sgr_next
.sgr_reset:
    lea r10, {data_ref(OFF_VT_DEF_FG)}
    mov eax, dword [r10 + 0x00]
    mov dword [r10 + 0x08], eax
    mov eax, dword [r10 + 0x04]
    mov dword [r10 + 0x0C], eax
    mov dword [r10 + 0x10], 0
    mov dword [r10 + 0x14], 0
    mov dword [r10 + 0x18], 0
    lea r10, {data_ref(OFF_VT_FG_BOOST)}
    mov dword [r10], 0
    jmp .sgr_next
.sgr_bold:
    lea r10, {data_ref(OFF_VT_BOLD)}
    mov dword [r10], 1
    jmp .sgr_next
.sgr_dim:
    lea r10, {data_ref(OFF_VT_DIM)}
    mov dword [r10], 1
    jmp .sgr_next
.sgr_rev:
    lea r10, {data_ref(OFF_VT_REV)}
    mov dword [r10], 1
    jmp .sgr_next
.sgr_norm_int:
    lea r10, {data_ref(OFF_VT_BOLD)}
    mov dword [r10], 0
    mov dword [r10 + 4], 0
    jmp .sgr_next
.sgr_no_rev:
    lea r10, {data_ref(OFF_VT_REV)}
    mov dword [r10], 0
    jmp .sgr_next
.sgr_def_fg:
    lea r10, {data_ref(OFF_VT_DEF_FG)}
    mov eax, dword [r10 + 0x00]
    mov dword [r10 + 0x08], eax
    lea r10, {data_ref(OFF_VT_FG_BOOST)}
    mov dword [r10], 0
    jmp .sgr_next
.sgr_def_bg:
    lea r10, {data_ref(OFF_VT_DEF_FG)}
    mov eax, dword [r10 + 0x04]
    mov dword [r10 + 0x0C], eax
    jmp .sgr_next
.sgr_fg8:
    sub eax, 30
    lea r10, [_vt_ansi16]
    movzx eax, byte [r10 + rax]
    lea r10, {data_ref(OFF_VT_FG)}
    mov dword [r10], eax
    lea r10, {data_ref(OFF_VT_FG_BOOST)}
    mov dword [r10], 0
    jmp .sgr_next
.sgr_bg8:
    sub eax, 40
    lea r10, [_vt_ansi16]
    movzx eax, byte [r10 + rax]
    lea r10, {data_ref(OFF_VT_BG)}
    mov dword [r10], eax
    jmp .sgr_next
.sgr_fg_hi:
    sub eax, 90
    lea r10, [_vt_ansi16]
    movzx eax, byte [r10 + rax]
    or eax, 8
    lea r10, {data_ref(OFF_VT_FG)}
    mov dword [r10], eax
    lea r10, {data_ref(OFF_VT_FG_BOOST)}
    mov dword [r10], 0
    jmp .sgr_next
.sgr_bg_hi:
    sub eax, 100
    lea r10, [_vt_ansi16]
    movzx eax, byte [r10 + rax]
    or eax, 8
    lea r10, {data_ref(OFF_VT_BG)}
    mov dword [r10], eax
    jmp .sgr_next
.sgr_ext_fg:
    xor r13d, r13d
    jmp .sgr_ext_common
.sgr_ext_bg:
    mov r13d, 1
    jmp .sgr_ext_common
.sgr_ext_ul:
    mov r13d, 2
.sgr_ext_common:
    lea ecx, [edi + 1]
    cmp ecx, ebx
    jae .sgr_next
    mov eax, dword [rsi + rcx * 4]
    cmp eax, 5
    je .sgr_ext5
    cmp eax, 2
    je .sgr_ext2
    jmp .sgr_next
.sgr_ext5:
    lea ecx, [edi + 2]
    cmp ecx, ebx
    jae .sgr_next
    mov ecx, dword [rsi + rcx * 4]
    add edi, 2
    cmp r13d, 2
    je .sgr_next
    mov edx, r13d
    call _vt_color256_to_win16
    jmp .sgr_ext_store
.sgr_ext2:
    lea ecx, [edi + 4]
    cmp ecx, ebx
    jae .sgr_next
    mov ecx, dword [rsi + rdi * 4 + 8]
    mov edx, dword [rsi + rdi * 4 + 12]
    mov r8d, dword [rsi + rdi * 4 + 16]
    add edi, 4
    cmp r13d, 2
    je .sgr_next
    and ecx, 0xFF
    and edx, 0xFF
    and r8d, 0xFF
    mov r9d, r13d
    call _vt_rgb_to_win16_ext
.sgr_ext_store:
    test r13d, r13d
    jnz .sgr_ext_bg_st
    lea r10, {data_ref(OFF_VT_FG)}
    mov dword [r10], eax
    lea r10, {data_ref(OFF_VT_FG_BOOST)}
    mov dword [r10], edx
    jmp .sgr_next
.sgr_ext_bg_st:
    lea r10, {data_ref(OFF_VT_BG)}
    mov dword [r10], eax
.sgr_next:
    inc edi
    jmp .sgr_lp
.sgr_commit:
    lea r10, {data_ref(OFF_VT_FG)}
    mov eax, dword [r10 + 0x00]
    mov edx, dword [r10 + 0x04]
    cmp dword [r10 + 0x08], 0
    je .sgr_chk_dim
    or eax, 8
.sgr_chk_dim:
    cmp dword [r10 + 0x0C], 0
    je .sgr_chk_rev
    cmp eax, 7
    je .sgr_dim_gray
    cmp eax, 15
    je .sgr_dim_gray
    and eax, 7
    jmp .sgr_chk_rev
.sgr_dim_gray:
    mov eax, 8
.sgr_chk_rev:
    cmp dword [r10 + 0x10], 0
    je .sgr_pack
    xchg eax, edx
.sgr_pack:
    ; Adapt RGB/256-color blue foregrounds and dark blue (0x01) to final background polarity:
    ; dark bg (0..6, 8) -> bright blue (0x09) or bright cyan (0x0B); light bg (7, 9..15) -> crisp dark blue (0x01).
    lea r10, {data_ref(OFF_VT_REV)}
    cmp dword [r10], 0
    jne .sgr_chk_dark_blue
    lea r10, {data_ref(OFF_VT_FG_BOOST)}
    mov ecx, dword [r10]
    test ecx, ecx
    jz .sgr_chk_dark_blue
    cmp edx, 7
    je .sgr_boost_light_bg
    cmp edx, 8
    ja .sgr_boost_light_bg
    mov eax, ecx
    jmp .sgr_pack_go
.sgr_boost_light_bg:
    mov eax, 1
    jmp .sgr_pack_go
.sgr_chk_dark_blue:
    cmp eax, 1
    jne .sgr_pack_go
    cmp edx, 7
    je .sgr_pack_go
    cmp edx, 8
    ja .sgr_pack_go
    mov eax, 9
.sgr_pack_go:
    shl edx, 4
    or edx, eax
    mov rcx, r12
    call {k32('SetConsoleTextAttribute')}
    add rsp, 0x30
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
align 16, db 0xcc

; _vt_fill_cells(rcx=hConsole, edx=packed_coord, r8d=count, r9d=wAttributes)
_vt_fill_cells:
    test r8d, r8d
    jle .vfc_ret
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp, 0x40
    mov r12, rcx
    mov ebx, edx
    mov esi, r8d
    mov edi, r9d
    mov rcx, r12
    mov edx, 0x20
    mov r8d, esi
    mov r9d, ebx
    lea rax, [rsp + 0x30]
    mov [rsp + 0x20], rax
    call {k32('FillConsoleOutputCharacterW')}
    mov rcx, r12
    mov edx, edi
    mov r8d, esi
    mov r9d, ebx
    lea rax, [rsp + 0x30]
    mov [rsp + 0x20], rax
    call {k32('FillConsoleOutputAttribute')}
    add rsp, 0x40
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
.vfc_ret:
    ret
align 16, db 0xcc

; _vt_insert_chars(rcx=hConsole, edx=count): insert N blank cells at cursor (ICH / IRM)
; Uses logical right margin (srWindow.Right - 1 when width > 20) to match GetConsoleScreenBufferInfo.
_vt_insert_chars:
    test edx, edx
    jle .vic_ret_fast
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp, 0x60
    mov r12, rcx
    mov edi, edx
    lea rdx, [rsp + 0x28]
    call {k32('GetConsoleScreenBufferInfo')}
    test eax, eax
    jz .vic_done
    movsx eax, word [rsp + 0x28 + 0x04]
    movsx edx, word [rsp + 0x28 + 0x06]
    movsx ecx, word [rsp + 0x28 + 0x0A]
    movsx ebx, word [rsp + 0x28 + 0x0E]
    mov esi, ebx
    sub esi, ecx
    cmp esi, 20
    jl .vic_r_ok
    dec ebx
.vic_r_ok:
    cmp eax, ebx
    jle .vic_x_ok
    mov eax, ebx
.vic_x_ok:
    mov esi, ebx
    sub esi, eax
    inc esi
    jle .vic_done
    cmp edi, esi
    jb .vic_shift
    mov edi, esi
    jmp .vic_fill
.vic_shift:
    mov word [rsp + 0x40 + 0], ax
    mov word [rsp + 0x40 + 2], dx
    mov ecx, ebx
    sub ecx, edi
    mov word [rsp + 0x40 + 4], cx
    mov word [rsp + 0x40 + 6], dx
    mov word [rsp + 0x48 + 0], ax
    mov word [rsp + 0x48 + 2], dx
    mov word [rsp + 0x48 + 4], bx
    mov word [rsp + 0x48 + 6], dx
    mov r9d, edx
    shl r9d, 16
    lea ecx, [eax + edi]
    and ecx, 0xFFFF
    or r9d, ecx
    mov word [rsp + 0x50], 0x20
    mov cx, word [rsp + 0x28 + 0x08]
    mov word [rsp + 0x52], cx
    lea rcx, [rsp + 0x50]
    mov [rsp + 0x20], rcx
    mov rcx, r12
    lea rdx, [rsp + 0x40]
    lea r8, [rsp + 0x48]
    call {k32('ScrollConsoleScreenBufferW')}
    movsx eax, word [rsp + 0x28 + 0x04]
    movsx edx, word [rsp + 0x28 + 0x06]
.vic_fill:
    shl edx, 16
    and eax, 0xFFFF
    or edx, eax
    mov r8d, edi
    movzx r9d, word [rsp + 0x28 + 0x08]
    mov rcx, r12
    call _vt_fill_cells
.vic_done:
    add rsp, 0x60
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
.vic_ret_fast:
    ret
align 16, db 0xcc

; _vt_emit_char(rcx=hConsole, edx=mapped_wchar): emit single WCHAR (tracks vt_last_ch, honors vt_irm & DECAWM ?7l)
_vt_emit_char:
    push rbx
    push rsi
    push rdi
    sub rsp, 0x50
    mov rbx, rcx
    mov esi, edx
    cmp esi, 0x20
    jb .vec_buf
    lea r10, {data_ref(OFF_VT_LAST_CH)}
    mov dword [r10], esi
    lea r10, {data_ref(OFF_VT_NOWRAP)}
    mov eax, dword [r10]
    lea r10, {data_ref(OFF_VT_IRM)}
    or eax, dword [r10]
    jz .vec_buf
    mov rcx, rbx
    call _vt_flush
    lea r10, {data_ref(OFF_VT_IRM)}
    cmp dword [r10], 0
    je .vec_chk_nowrap
    mov rcx, rbx
    mov edx, 1
    call _vt_insert_chars
.vec_chk_nowrap:
    lea r10, {data_ref(OFF_VT_NOWRAP)}
    cmp dword [r10], 0
    je .vec_write_one
    mov rcx, rbx
    lea rdx, [rsp + 0x30]
    call {k32('GetConsoleScreenBufferInfo')}
    test eax, eax
    jz .vec_write_one
    movsx eax, word [rsp + 0x30 + 0x04]
    movsx edx, word [rsp + 0x30 + 0x06]
    movsx ecx, word [rsp + 0x30 + 0x0A]
    movsx r8d, word [rsp + 0x30 + 0x0E]
    mov r9d, r8d
    sub r9d, ecx
    cmp r9d, 20
    jl .vec_nw_r_ok
    dec r8d
.vec_nw_r_ok:
    cmp eax, r8d
    jl .vec_write_one
    ; DECAWM OFF (?7l) at/past logical right margin: overwrite (logical_right, cur_y) without advancing/wrapping!
    mov edi, edx
    shl edi, 16
    mov ecx, r8d
    and ecx, 0xFFFF
    or edi, ecx
    mov dword [rsp + 0x48], eax
    mov dword [rsp + 0x4C], r8d
    mov rcx, rbx
    mov edx, esi
    mov r8d, 1
    mov r9d, edi
    lea rax, [rsp + 0x28]
    mov [rsp + 0x20], rax
    call {k32('FillConsoleOutputCharacterW')}
    mov rcx, rbx
    movzx edx, word [rsp + 0x30 + 0x08]
    mov r8d, 1
    mov r9d, edi
    lea rax, [rsp + 0x28]
    mov [rsp + 0x20], rax
    call {k32('FillConsoleOutputAttribute')}
    mov eax, dword [rsp + 0x48]
    cmp eax, dword [rsp + 0x4C]
    je .vec_ret
    mov rcx, rbx
    mov edx, edi
    call {k32('SetConsoleCursorPosition')}
    jmp .vec_ret
.vec_write_one:
    lea r11, {data_ref(OFF_VT_OUTBUF)}
    mov word [r11], si
    lea r10, {data_ref(OFF_VT_OUTLEN)}
    mov dword [r10], 1
    mov rcx, rbx
    call _vt_flush
    jmp .vec_ret
.vec_buf:
    lea r10, {data_ref(OFF_VT_OUTLEN)}
    mov ecx, dword [r10]
    lea r11, {data_ref(OFF_VT_OUTBUF)}
    mov word [r11 + rcx * 2], si
    inc ecx
    mov dword [r10], ecx
    cmp ecx, 256
    jb .vec_ret
    mov rcx, rbx
    call _vt_flush
.vec_ret:
    add rsp, 0x50
    pop rdi
    pop rsi
    pop rbx
    ret
align 16, db 0xcc

; _vt_emit_supp(rcx=hConsole, edx=codepoint > 0xFFFF): consistent width-aware fallback for UTF-8 & UTF-16LE
_vt_emit_supp:
    lea r10, {data_ref(OFF_VT_STATE)}
    cmp dword [r10], 0
    jne .ves_ret_fast
    ; Supplemental Arrows-C (U+1F800..U+1F8FF, incl. U+1F836 in glamour/chroma): width 1 -> '>'
    cmp edx, 0x1F800
    jb .ves_chk_pic
    cmp edx, 0x1F8FF
    ja .ves_chk_pua
    mov edx, '>'
    jmp _vt_emit_char
.ves_chk_pua:
    ; Supplementary PUA (U+100000..U+10FFFF, incl. Kitty U+10EEEE): width 1 -> ' '
    cmp edx, 0x100000
    jb .ves_wide
    mov edx, ' '
    jmp _vt_emit_char
.ves_chk_pic:
    ; U+1F5BC (Frame with picture, EA=N, width 1): '#'
    cmp edx, 0x1F5BC
    jne .ves_wide
    mov edx, '#'
    jmp _vt_emit_char
.ves_wide:
    push rbx
    sub rsp, 0x20
    mov rbx, rcx
    mov edx, '*'
    call _vt_emit_char
    mov rcx, rbx
    mov edx, ' '
    call _vt_emit_char
    add rsp, 0x20
    pop rbx
.ves_ret_fast:
    ret
align 16, db 0xcc

; _vt_save_cursor(rcx=hConsole)
_vt_save_cursor:
    sub rsp, 0x48
    lea rdx, [rsp + 0x20]
    call {k32('GetConsoleScreenBufferInfo')}
    test eax, eax
    jz .vsc_ret
    movsx eax, word [rsp + 0x24]
    movsx ecx, word [rsp + 0x2A]
    sub eax, ecx
    movsx edx, word [rsp + 0x26]
    movsx ecx, word [rsp + 0x2C]
    sub edx, ecx
    lea r10, {data_ref(OFF_VT_SAVED_X)}
    mov dword [r10 + 0], eax
    mov dword [r10 + 4], edx
    mov dword [r10 + 8], 1
.vsc_ret:
    add rsp, 0x48
    ret
align 16, db 0xcc

; _vt_restore_cursor(rcx=hConsole)
_vt_restore_cursor:
    lea r10, {data_ref(OFF_VT_SAVED_V)}
    cmp dword [r10], 0
    je .vrc_ret_fast
    push rbx
    sub rsp, 0x40
    mov rbx, rcx
    lea rdx, [rsp + 0x20]
    call {k32('GetConsoleScreenBufferInfo')}
    test eax, eax
    jz .vrc_done
    lea r10, {data_ref(OFF_VT_SAVED_X)}
    movsx eax, word [rsp + 0x2A]
    add eax, dword [r10 + 0]
    movsx ecx, word [rsp + 0x2A]
    cmp eax, ecx
    jge .vrc_x1
    mov eax, ecx
.vrc_x1:
    movsx ecx, word [rsp + 0x2E]
    movsx edx, word [rsp + 0x2A]
    mov r8d, ecx
    sub r8d, edx
    cmp r8d, 20
    jl .vrc_xr_ok
    dec ecx
.vrc_xr_ok:
    cmp eax, ecx
    jle .vrc_x2
    mov eax, ecx
.vrc_x2:
    movsx edx, word [rsp + 0x2C]
    add edx, dword [r10 + 4]
    movsx ecx, word [rsp + 0x2C]
    cmp edx, ecx
    jge .vrc_y1
    mov edx, ecx
.vrc_y1:
    movsx ecx, word [rsp + 0x30]
    cmp edx, ecx
    jle .vrc_y2
    mov edx, ecx
.vrc_y2:
    shl edx, 16
    and eax, 0xFFFF
    or edx, eax
    mov rcx, rbx
    call {k32('SetConsoleCursorPosition')}
.vrc_done:
    add rsp, 0x40
    pop rbx
.vrc_ret_fast:
    ret
align 16, db 0xcc

; _vt_dispatch_csi(rcx=hConsole, edx=final_ch)
_vt_dispatch_csi:
    lea r10, {data_ref(OFF_VT_INTER)}
    cmp dword [r10], 0
    jne .csi_ret_fast
    lea r10, {data_ref(OFF_VT_PRIV)}
    mov eax, dword [r10]
    test eax, eax
    jz .csi_std
    cmp eax, '?'
    je .csi_dec
.csi_ret_fast:
    ret

.csi_dec:
    cmp edx, 'h'
    je .csi_dec_hl
    cmp edx, 'l'
    je .csi_dec_hl
    ret
.csi_dec_hl:
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp, 0x50
    mov r12, rcx
    xor r13d, r13d
    cmp edx, 'h'
    sete r13b
    lea rsi, {data_ref(OFF_VT_ARGS)}
    lea r10, {data_ref(OFF_VT_ARGC)}
    mov ebx, dword [r10]
    xor edi, edi
.dec_lp:
    cmp edi, ebx
    jae .dec_done
    mov eax, dword [rsi + rdi * 4]
    cmp eax, 7
    je .dec_7
    cmp eax, 25
    je .dec_25
    cmp eax, 1049
    je .dec_alt
    cmp eax, 1047
    je .dec_alt
    cmp eax, 47
    je .dec_alt
    jmp .dec_next
.dec_7:
    mov eax, r13d
    xor eax, 1
    lea r10, {data_ref(OFF_VT_NOWRAP)}
    mov dword [r10], eax
    jmp .dec_next
.dec_25:
    mov rcx, r12
    lea rdx, [rsp + 0x20]
    call {k32('GetConsoleCursorInfo')}
    test eax, eax
    jz .dec_next
    mov dword [rsp + 0x24], r13d
    mov rcx, r12
    lea rdx, [rsp + 0x20]
    call {k32('SetConsoleCursorInfo')}
    jmp .dec_next
.dec_alt:
    lea r10, {data_ref(OFF_VT_IRM)}
    mov dword [r10], 0
    lea r10, {data_ref(OFF_VT_LAST_CH)}
    mov dword [r10], 0
    lea r10, {data_ref(OFF_VT_SCR_TOP)}
    mov dword [r10], 0
    lea r10, {data_ref(OFF_VT_SCR_BOT)}
    mov dword [r10], 0
    lea r10, {data_ref(OFF_VT_NOWRAP)}
    mov dword [r10], 0
    lea r10, {data_ref(OFF_VT_HISURR)}
    mov dword [r10], 0
    test r13d, r13d
    jz .dec_alt_off
    mov rcx, r12
    call _vt_save_cursor
    mov rcx, r12
    lea rdx, [rsp + 0x28]
    call {k32('GetConsoleScreenBufferInfo')}
    test eax, eax
    jz .dec_next
    movsx eax, word [rsp + 0x28 + 0x10]
    movsx ecx, word [rsp + 0x28 + 0x0C]
    sub eax, ecx
    inc eax
    movsx r8d, word [rsp + 0x28 + 0x00]
    imul r8d, eax
    mov edx, ecx
    shl edx, 16
    movzx r9d, word [rsp + 0x28 + 0x08]
    mov rcx, r12
    call _vt_fill_cells
    movsx edx, word [rsp + 0x28 + 0x0C]
    shl edx, 16
    movzx eax, word [rsp + 0x28 + 0x0A]
    or edx, eax
    mov rcx, r12
    call {k32('SetConsoleCursorPosition')}
    jmp .dec_next
.dec_alt_off:
    mov rcx, r12
    lea rdx, [rsp + 0x28]
    call {k32('GetConsoleScreenBufferInfo')}
    test eax, eax
    jz .dec_alt_rest
    movsx eax, word [rsp + 0x28 + 0x10]
    movsx ecx, word [rsp + 0x28 + 0x0C]
    sub eax, ecx
    inc eax
    movsx r8d, word [rsp + 0x28 + 0x00]
    imul r8d, eax
    mov edx, ecx
    shl edx, 16
    movzx r9d, word [rsp + 0x28 + 0x08]
    mov rcx, r12
    call _vt_fill_cells
.dec_alt_rest:
    mov rcx, r12
    call _vt_restore_cursor
.dec_next:
    inc edi
    jmp .dec_lp
.dec_done:
    add rsp, 0x50
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

.csi_std:
    cmp edx, 'm'
    je _vt_apply_sgr
    cmp edx, 's'
    je _vt_save_cursor
    cmp edx, 'u'
    je _vt_restore_cursor
    cmp edx, 'h'
    je .csi_sm_rm
    cmp edx, 'l'
    je .csi_sm_rm
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp, 0x70
    ; Stack layout:
    ;   [rsp + 0x20..0x27]: 5th arg / scratch
    ;   [rsp + 0x28..0x3F]: CONSOLE_SCREEN_BUFFER_INFO (22 bytes)
    ;   [rsp + 0x40..0x47]: SMALL_RECT scrollRect
    ;   [rsp + 0x48..0x4F]: SMALL_RECT clipRect
    ;   [rsp + 0x50..0x57]: CHAR_INFO fillChar
    ;   [rsp + 0x58..0x5B]: top_row scratch
    ;   [rsp + 0x5C..0x5F]: bot_row scratch
    ;   [rsp + 0x60..0x67]: rep_ch scratch
    mov r12, rcx
    mov r13d, edx
    lea rdx, [rsp + 0x28]
    call {k32('GetConsoleScreenBufferInfo')}
    test eax, eax
    jz .csi_done
    lea rsi, {data_ref(OFF_VT_ARGS)}
    lea r10, {data_ref(OFF_VT_ARGC)}
    mov ebx, dword [r10]
    xor eax, eax
    test ebx, ebx
    jz .csi_a0_done
    mov eax, dword [rsi]
.csi_a0_done:
    mov edi, eax
    cmp r13d, 'H'
    je .csi_cup
    cmp r13d, 'f'
    je .csi_cup
    cmp r13d, 'A'
    je .csi_cuu
    cmp r13d, 'B'
    je .csi_cud
    cmp r13d, 'C'
    je .csi_cuf
    cmp r13d, 'D'
    je .csi_cub
    cmp r13d, 'E'
    je .csi_cnl
    cmp r13d, 'F'
    je .csi_cpl
    cmp r13d, 'G'
    je .csi_cha
    cmp r13d, '`'
    je .csi_cha
    cmp r13d, 'd'
    je .csi_vpa
    cmp r13d, 'I'
    je .csi_cht
    cmp r13d, 'Z'
    je .csi_cbt
    cmp r13d, 'K'
    je .csi_el
    cmp r13d, 'J'
    je .csi_ed
    cmp r13d, 'X'
    je .csi_ech
    cmp r13d, 'P'
    je .csi_dch
    cmp r13d, '@'
    je .csi_ich
    cmp r13d, 'b'
    je .csi_rep
    cmp r13d, 'r'
    je .csi_decstbm
    cmp r13d, 'L'
    je .csi_il
    cmp r13d, 'M'
    je .csi_dl
    cmp r13d, 'S'
    je .csi_su
    cmp r13d, 'T'
    je .csi_sd
    cmp r13d, 0x81
    je .csi_ri
    cmp r13d, 0x82
    je .csi_ind
    jmp .csi_done

.csi_sm_rm:
    ; Standard ANSI SM/RM (CSI ... h / CSI ... l): mode 4 = IRM (Insert/Replace Mode)
    xor eax, eax
    cmp edx, 'h'
    sete al
    lea r10, {data_ref(OFF_VT_ARGC)}
    mov ecx, dword [r10]
    lea r11, {data_ref(OFF_VT_ARGS)}
    xor r8d, r8d
.smrm_lp:
    cmp r8d, ecx
    jae .smrm_done
    cmp dword [r11 + r8 * 4], 4
    jne .smrm_nxt
    lea r9, {data_ref(OFF_VT_IRM)}
    mov dword [r9], eax
.smrm_nxt:
    inc r8d
    jmp .smrm_lp
.smrm_done:
    ret

.csi_cup:
    mov eax, edi
    test eax, eax
    jz .cup_r0
    dec eax
.cup_r0:
    xor ecx, ecx
    cmp ebx, 2
    jb .cup_c0
    mov ecx, dword [rsi + 4]
    test ecx, ecx
    jz .cup_c0
    dec ecx
.cup_c0:
    movsx edx, word [rsp + 0x28 + 0x0C]
    add edx, eax
    movsx eax, word [rsp + 0x28 + 0x0A]
    add eax, ecx
    jmp .csi_setpos_clamp

.csi_cuu:
    test edi, edi
    jnz .cuu_nz
    mov edi, 1
.cuu_nz:
    movsx eax, word [rsp + 0x28 + 0x04]
    movsx edx, word [rsp + 0x28 + 0x06]
    sub edx, edi
    jmp .csi_setpos_clamp

.csi_cud:
    test edi, edi
    jnz .cud_nz
    mov edi, 1
.cud_nz:
    movsx eax, word [rsp + 0x28 + 0x04]
    movsx edx, word [rsp + 0x28 + 0x06]
    add edx, edi
    jmp .csi_setpos_clamp

.csi_cuf:
    test edi, edi
    jnz .cuf_nz
    mov edi, 1
.cuf_nz:
    movsx eax, word [rsp + 0x28 + 0x04]
    add eax, edi
    movsx edx, word [rsp + 0x28 + 0x06]
    jmp .csi_setpos_clamp

.csi_cub:
    test edi, edi
    jnz .cub_nz
    mov edi, 1
.cub_nz:
    movsx eax, word [rsp + 0x28 + 0x04]
    movsx r8d, word [rsp + 0x28 + 0x0A]
    movsx ecx, word [rsp + 0x28 + 0x0E]
    mov r9d, ecx
    sub r9d, r8d
    cmp r9d, 20
    jl .cub_xr_ok
    dec ecx
.cub_xr_ok:
    cmp eax, ecx
    jle .cub_x_ok
    mov eax, ecx
.cub_x_ok:
    sub eax, edi
    movsx edx, word [rsp + 0x28 + 0x06]
    jmp .csi_setpos_clamp

.csi_cnl:
    test edi, edi
    jnz .cnl_nz
    mov edi, 1
.cnl_nz:
    movsx eax, word [rsp + 0x28 + 0x0A]
    movsx edx, word [rsp + 0x28 + 0x06]
    add edx, edi
    jmp .csi_setpos_clamp

.csi_cpl:
    test edi, edi
    jnz .cpl_nz
    mov edi, 1
.cpl_nz:
    movsx eax, word [rsp + 0x28 + 0x0A]
    movsx edx, word [rsp + 0x28 + 0x06]
    sub edx, edi
    jmp .csi_setpos_clamp

.csi_cha:
    test edi, edi
    jz .cha_z
    dec edi
.cha_z:
    movsx eax, word [rsp + 0x28 + 0x0A]
    add eax, edi
    movsx edx, word [rsp + 0x28 + 0x06]
    jmp .csi_setpos_clamp

.csi_vpa:
    test edi, edi
    jz .vpa_z
    dec edi
.vpa_z:
    movsx eax, word [rsp + 0x28 + 0x04]
    movsx edx, word [rsp + 0x28 + 0x0C]
    add edx, edi
    jmp .csi_setpos_clamp

.csi_cht:
    ; CHT (CSI n I): forward n 8-col tab stops without overwriting
    test edi, edi
    jnz .cht_nz
    mov edi, 1
.cht_nz:
    movsx r10d, word [rsp + 0x28 + 0x0A]
    movsx eax, word [rsp + 0x28 + 0x04]
    sub eax, r10d
    jge .cht_pos
    xor eax, eax
.cht_pos:
    shr eax, 3
    add eax, edi
    shl eax, 3
    add eax, r10d
    movsx edx, word [rsp + 0x28 + 0x06]
    jmp .csi_setpos_clamp

.csi_cbt:
    ; CBT (CSI n Z): backward n 8-col tab stops without overwriting
    test edi, edi
    jnz .cbt_nz
    mov edi, 1
.cbt_nz:
    movsx r10d, word [rsp + 0x28 + 0x0A]
    movsx eax, word [rsp + 0x28 + 0x04]
    sub eax, r10d
    jle .cbt_zero
    dec eax
    shr eax, 3
    dec edi
    sub eax, edi
    jge .cbt_ok
.cbt_zero:
    xor eax, eax
.cbt_ok:
    shl eax, 3
    add eax, r10d
    movsx edx, word [rsp + 0x28 + 0x06]

.csi_setpos_clamp:
    ; Clamp eax=X to [srWindow.Left, logical_right], edx=Y to [srWindow.Top, srWindow.Bottom]
    movsx r8d, word [rsp + 0x28 + 0x0A]
    cmp eax, r8d
    jge .sp_x1
    mov eax, r8d
.sp_x1:
    movsx ecx, word [rsp + 0x28 + 0x0E]
    mov r9d, ecx
    sub r9d, r8d
    cmp r9d, 20
    jl .sp_xr_ok
    dec ecx
.sp_xr_ok:
    cmp eax, ecx
    jle .sp_x2
    mov eax, ecx
.sp_x2:
    movsx ecx, word [rsp + 0x28 + 0x0C]
    cmp edx, ecx
    jge .sp_y1
    mov edx, ecx
.sp_y1:
    movsx ecx, word [rsp + 0x28 + 0x10]
    cmp edx, ecx
    jle .sp_y2
    mov edx, ecx
.sp_y2:
    shl edx, 16
    and eax, 0xFFFF
    or edx, eax
    mov rcx, r12
    call {k32('SetConsoleCursorPosition')}
    jmp .csi_done

.csi_el:
    movsx eax, word [rsp + 0x28 + 0x04]
    movsx ecx, word [rsp + 0x28 + 0x0E]
    movsx r8d, word [rsp + 0x28 + 0x0A]
    mov edx, ecx
    sub edx, r8d
    cmp edx, 20
    jl .el_xr_ok
    dec ecx
.el_xr_ok:
    cmp eax, ecx
    jle .el_x_ok
    mov eax, ecx
.el_x_ok:
    movsx edx, word [rsp + 0x28 + 0x06]
    movsx r8d, word [rsp + 0x28 + 0x00]
    movzx r9d, word [rsp + 0x28 + 0x08]
    cmp edi, 1
    je .el_1
    cmp edi, 2
    je .el_2
    test edi, edi
    jnz .csi_done
    sub r8d, eax
    shl edx, 16
    and eax, 0xFFFF
    or edx, eax
    mov rcx, r12
    call _vt_fill_cells
    jmp .csi_done
.el_1:
    lea r8d, [eax + 1]
    shl edx, 16
    mov rcx, r12
    call _vt_fill_cells
    jmp .csi_done
.el_2:
    shl edx, 16
    mov rcx, r12
    call _vt_fill_cells
    jmp .csi_done

.csi_ed:
    movsx r10d, word [rsp + 0x28 + 0x00]
    movzx r9d, word [rsp + 0x28 + 0x08]
    cmp edi, 1
    je .ed_1
    cmp edi, 2
    je .ed_2
    cmp edi, 3
    je .ed_3
    test edi, edi
    jnz .csi_done
    movsx eax, word [rsp + 0x28 + 0x04]
    movsx ecx, word [rsp + 0x28 + 0x0E]
    movsx edx, word [rsp + 0x28 + 0x0A]
    mov r8d, ecx
    sub r8d, edx
    cmp r8d, 20
    jl .ed0_xr_ok
    dec ecx
.ed0_xr_ok:
    cmp eax, ecx
    jle .ed0_x_ok
    mov eax, ecx
.ed0_x_ok:
    movsx edx, word [rsp + 0x28 + 0x06]
    movsx ecx, word [rsp + 0x28 + 0x02]
    dec ecx
    sub ecx, edx
    jl .csi_done
    imul ecx, r10d
    mov r8d, r10d
    sub r8d, eax
    add r8d, ecx
    shl edx, 16
    and eax, 0xFFFF
    or edx, eax
    mov rcx, r12
    call _vt_fill_cells
    jmp .csi_done
.ed_1:
    movsx eax, word [rsp + 0x28 + 0x04]
    movsx ecx, word [rsp + 0x28 + 0x0E]
    movsx edx, word [rsp + 0x28 + 0x0A]
    mov r8d, ecx
    sub r8d, edx
    cmp r8d, 20
    jl .ed1_xr_ok
    dec ecx
.ed1_xr_ok:
    cmp eax, ecx
    jle .ed1_x_ok
    mov eax, ecx
.ed1_x_ok:
    movsx ecx, word [rsp + 0x28 + 0x06]
    movsx edx, word [rsp + 0x28 + 0x0C]
    sub ecx, edx
    jl .csi_done
    imul ecx, r10d
    lea r8d, [ecx + eax + 1]
    shl edx, 16
    mov rcx, r12
    call _vt_fill_cells
    jmp .csi_done
.ed_2:
    movsx edx, word [rsp + 0x28 + 0x0C]
    movsx ecx, word [rsp + 0x28 + 0x02]
    sub ecx, edx
    jle .csi_done
    mov r8d, ecx
    imul r8d, r10d
    shl edx, 16
    mov rcx, r12
    call _vt_fill_cells
    jmp .csi_done
.ed_3:
    movsx ecx, word [rsp + 0x28 + 0x02]
    test ecx, ecx
    jle .csi_done
    mov r8d, ecx
    imul r8d, r10d
    xor edx, edx
    mov rcx, r12
    call _vt_fill_cells
    jmp .csi_done

.csi_ech:
    test edi, edi
    jnz .ech_nz
    mov edi, 1
.ech_nz:
    movsx eax, word [rsp + 0x28 + 0x04]
    movsx ecx, word [rsp + 0x28 + 0x0E]
    movsx r8d, word [rsp + 0x28 + 0x0A]
    mov edx, ecx
    sub edx, r8d
    cmp edx, 20
    jl .ech_xr_ok
    dec ecx
.ech_xr_ok:
    cmp eax, ecx
    jle .ech_x_ok
    mov eax, ecx
.ech_x_ok:
    movsx edx, word [rsp + 0x28 + 0x06]
    movsx r8d, word [rsp + 0x28 + 0x00]
    sub r8d, eax
    cmp edi, r8d
    jae .ech_clamped
    mov r8d, edi
.ech_clamped:
    shl edx, 16
    and eax, 0xFFFF
    or edx, eax
    movzx r9d, word [rsp + 0x28 + 0x08]
    mov rcx, r12
    call _vt_fill_cells
    jmp .csi_done

.csi_dch:
    ; DCH (CSI n P): delete N chars at cursor within logical right margin, shifting left and blanking tail
    test edi, edi
    jnz .dch_nz
    mov edi, 1
.dch_nz:
    movsx eax, word [rsp + 0x28 + 0x04]
    movsx edx, word [rsp + 0x28 + 0x06]
    movsx r8d, word [rsp + 0x28 + 0x0A]
    movsx ebx, word [rsp + 0x28 + 0x0E]
    mov ecx, ebx
    sub ecx, r8d
    cmp ecx, 20
    jl .dch_r_ok
    dec ebx
.dch_r_ok:
    cmp eax, ebx
    jle .dch_x_ok
    mov eax, ebx
.dch_x_ok:
    mov ecx, ebx
    sub ecx, eax
    inc ecx
    jle .csi_done
    cmp edi, ecx
    jb .dch_shift
    mov edi, ecx
    shl edx, 16
    and eax, 0xFFFF
    or edx, eax
    mov r8d, edi
    movzx r9d, word [rsp + 0x28 + 0x08]
    mov rcx, r12
    call _vt_fill_cells
    jmp .csi_done
.dch_shift:
    lea ecx, [eax + edi]
    mov word [rsp + 0x40 + 0], cx
    mov word [rsp + 0x40 + 2], dx
    mov word [rsp + 0x40 + 4], bx
    mov word [rsp + 0x40 + 6], dx
    mov word [rsp + 0x48 + 0], ax
    mov word [rsp + 0x48 + 2], dx
    mov word [rsp + 0x48 + 4], bx
    mov word [rsp + 0x48 + 6], dx
    mov r9d, edx
    shl r9d, 16
    and eax, 0xFFFF
    or r9d, eax
    mov word [rsp + 0x50], 0x20
    mov cx, word [rsp + 0x28 + 0x08]
    mov word [rsp + 0x52], cx
    lea rcx, [rsp + 0x50]
    mov [rsp + 0x20], rcx
    mov rcx, r12
    lea rdx, [rsp + 0x40]
    lea r8, [rsp + 0x48]
    call {k32('ScrollConsoleScreenBufferW')}
    ; Explicitly erase vacated rightmost edi cells [Right + 1 - edi .. Right]
    mov eax, ebx
    inc eax
    sub eax, edi
    movsx edx, word [rsp + 0x28 + 0x06]
    shl edx, 16
    and eax, 0xFFFF
    or edx, eax
    mov r8d, edi
    movzx r9d, word [rsp + 0x28 + 0x08]
    mov rcx, r12
    call _vt_fill_cells
    jmp .csi_done

.csi_ich:
    ; ICH (CSI n @): insert N blank chars at cursor
    test edi, edi
    jnz .ich_nz
    mov edi, 1
.ich_nz:
    mov rcx, r12
    mov edx, edi
    call _vt_insert_chars
    jmp .csi_done

.csi_rep:
    ; REP (CSI n b): repeat preceding printable graphic character N times (honors IRM & DECAWM ?7l)
    lea r10, {data_ref(OFF_VT_LAST_CH)}
    mov eax, dword [r10]
    cmp eax, 0x20
    jb .csi_done
    mov dword [rsp + 0x60], eax
    test edi, edi
    jnz .rep_nz
    mov edi, 1
.rep_nz:
    cmp edi, 4096
    jbe .rep_cnt_ok
    mov edi, 4096
.rep_cnt_ok:
    lea r10, {data_ref(OFF_VT_NOWRAP)}
    cmp dword [r10], 0
    jne .rep_slow
    lea r10, {data_ref(OFF_VT_IRM)}
    cmp dword [r10], 0
    je .rep_lp
    mov rcx, r12
    mov edx, edi
    call _vt_insert_chars
.rep_lp:
    lea r10, {data_ref(OFF_VT_OUTLEN)}
    mov ecx, dword [r10]
    lea r11, {data_ref(OFF_VT_OUTBUF)}
    mov ax, word [rsp + 0x60]
    mov word [r11 + rcx * 2], ax
    inc ecx
    mov dword [r10], ecx
    cmp ecx, 256
    jb .rep_next
    mov rcx, r12
    call _vt_flush
.rep_next:
    dec edi
    jnz .rep_lp
    mov rcx, r12
    call _vt_flush
    jmp .csi_done
.rep_slow:
    mov rcx, r12
    mov edx, dword [rsp + 0x60]
    call _vt_emit_char
    dec edi
    jnz .rep_slow
    jmp .csi_done

.csi_decstbm:
    ; DECSTBM (CSI t;b r): set vertical scroll margins (1-based relative to viewport) & home cursor
    movsx eax, word [rsp + 0x28 + 0x0C]
    movsx ecx, word [rsp + 0x28 + 0x10]
    sub ecx, eax
    inc ecx
    jle .csi_done
    xor edx, edx
    cmp ebx, 1
    jb .stbm_top_ok
    mov r8d, dword [rsi]
    test r8d, r8d
    jz .stbm_top_ok
    lea edx, [r8d - 1]
.stbm_top_ok:
    lea r9d, [ecx - 1]
    cmp ebx, 2
    jb .stbm_bot_ok
    mov r8d, dword [rsi + 4]
    test r8d, r8d
    jz .stbm_bot_ok
    lea r9d, [r8d - 1]
.stbm_bot_ok:
    lea r8d, [ecx - 1]
    cmp r9d, r8d
    jle .stbm_bot_clamped
    mov r9d, r8d
.stbm_bot_clamped:
    cmp edx, r9d
    jge .stbm_home
    test edx, edx
    jnz .stbm_store
    cmp r9d, r8d
    jne .stbm_store
    xor edx, edx
    xor r9d, r9d
.stbm_store:
    lea r10, {data_ref(OFF_VT_SCR_TOP)}
    mov dword [r10], edx
    lea r10, {data_ref(OFF_VT_SCR_BOT)}
    mov dword [r10], r9d
.stbm_home:
    movsx eax, word [rsp + 0x28 + 0x0A]
    movsx edx, word [rsp + 0x28 + 0x0C]
    jmp .csi_setpos_clamp

; Compute active absolute scroll region [r10d=mtop .. r11d=mbot] from caller's CSBI at [rsp+0x30] (+8 for return address)
.csi_get_margins:
    movsx r10d, word [rsp + 0x30 + 0x0C]
    movsx r11d, word [rsp + 0x30 + 0x10]
    lea rax, {data_ref(OFF_VT_SCR_BOT)}
    mov ecx, dword [rax]
    test ecx, ecx
    jz .gm_ret
    lea rax, {data_ref(OFF_VT_SCR_TOP)}
    mov edx, dword [rax]
    add edx, r10d
    add ecx, r10d
    cmp edx, r10d
    jge .gm_t1
    mov edx, r10d
.gm_t1:
    cmp ecx, r11d
    jle .gm_b1
    mov ecx, r11d
.gm_b1:
    cmp edx, ecx
    jg .gm_ret
    mov r10d, edx
    mov r11d, ecx
.gm_ret:
    ret

.csi_ri:
    call .csi_get_margins
    movsx eax, word [rsp + 0x28 + 0x06]
    cmp eax, r10d
    jne .ri_up
    mov edi, 1
    jmp .csi_scrolldown_rows
.ri_up:
    mov edi, 1
    jmp .csi_cuu

.csi_ind:
    call .csi_get_margins
    movsx eax, word [rsp + 0x28 + 0x06]
    cmp eax, r11d
    jne .ind_down
    mov edi, 1
    jmp .csi_scrollup_rows
.ind_down:
    mov edi, 1
    jmp .csi_cud

.csi_il:
    test edi, edi
    jnz .il_nz
    mov edi, 1
.il_nz:
    call .csi_get_margins
    movsx eax, word [rsp + 0x28 + 0x06]
    cmp eax, r10d
    jl .csi_done
    cmp eax, r11d
    jg .csi_done
    mov r10d, eax
    jmp .csi_scrolldown_rows

.csi_sd:
    test edi, edi
    jnz .sd_nz
    mov edi, 1
.sd_nz:
    call .csi_get_margins
    jmp .csi_scrolldown_rows

.csi_dl:
    test edi, edi
    jnz .dl_nz
    mov edi, 1
.dl_nz:
    call .csi_get_margins
    movsx eax, word [rsp + 0x28 + 0x06]
    cmp eax, r10d
    jl .csi_done
    cmp eax, r11d
    jg .csi_done
    mov r10d, eax
    jmp .csi_scrollup_rows

.csi_su:
    test edi, edi
    jnz .su_nz
    mov edi, 1
.su_nz:
    call .csi_get_margins

.csi_scrollup_rows:
    ; Scroll rows [r10d .. r11d] UP by edi rows (non-negative dest + explicit vacated fill)
    mov eax, r11d
    sub eax, r10d
    inc eax
    jle .csi_done
    mov dword [rsp + 0x58], r10d
    mov dword [rsp + 0x5C], r11d
    cmp edi, eax
    jb .su_do_shift
    movsx r8d, word [rsp + 0x28 + 0x00]
    imul r8d, eax
    mov edx, r10d
    shl edx, 16
    movzx r9d, word [rsp + 0x28 + 0x08]
    mov rcx, r12
    call _vt_fill_cells
    jmp .csi_done
.su_do_shift:
    mov word [rsp + 0x40 + 0], 0
    lea ecx, [r10d + edi]
    mov word [rsp + 0x40 + 2], cx
    mov ax, word [rsp + 0x28 + 0x00]
    dec ax
    mov word [rsp + 0x40 + 4], ax
    mov word [rsp + 0x40 + 6], r11w
    mov word [rsp + 0x48 + 0], 0
    mov word [rsp + 0x48 + 2], r10w
    mov word [rsp + 0x48 + 4], ax
    mov word [rsp + 0x48 + 6], r11w
    mov r9d, r10d
    shl r9d, 16
    mov word [rsp + 0x50], 0x20
    mov ax, word [rsp + 0x28 + 0x08]
    mov word [rsp + 0x52], ax
    lea rax, [rsp + 0x50]
    mov [rsp + 0x20], rax
    mov rcx, r12
    lea rdx, [rsp + 0x40]
    lea r8, [rsp + 0x48]
    call {k32('ScrollConsoleScreenBufferW')}
    mov edx, dword [rsp + 0x5C]
    inc edx
    sub edx, edi
    shl edx, 16
    movsx r8d, word [rsp + 0x28 + 0x00]
    imul r8d, edi
    movzx r9d, word [rsp + 0x28 + 0x08]
    mov rcx, r12
    call _vt_fill_cells
    jmp .csi_done

.csi_scrolldown_rows:
    ; Scroll rows [r10d .. r11d] DOWN by edi rows (non-negative dest + explicit vacated fill)
    mov eax, r11d
    sub eax, r10d
    inc eax
    jle .csi_done
    mov dword [rsp + 0x58], r10d
    mov dword [rsp + 0x5C], r11d
    cmp edi, eax
    jb .sd_do_shift
    movsx r8d, word [rsp + 0x28 + 0x00]
    imul r8d, eax
    mov edx, r10d
    shl edx, 16
    movzx r9d, word [rsp + 0x28 + 0x08]
    mov rcx, r12
    call _vt_fill_cells
    jmp .csi_done
.sd_do_shift:
    mov word [rsp + 0x40 + 0], 0
    mov word [rsp + 0x40 + 2], r10w
    mov ax, word [rsp + 0x28 + 0x00]
    dec ax
    mov word [rsp + 0x40 + 4], ax
    mov ecx, r11d
    sub ecx, edi
    mov word [rsp + 0x40 + 6], cx
    mov word [rsp + 0x48 + 0], 0
    mov word [rsp + 0x48 + 2], r10w
    mov word [rsp + 0x48 + 4], ax
    mov word [rsp + 0x48 + 6], r11w
    lea r9d, [r10d + edi]
    shl r9d, 16
    mov word [rsp + 0x50], 0x20
    mov ax, word [rsp + 0x28 + 0x08]
    mov word [rsp + 0x52], ax
    lea rax, [rsp + 0x50]
    mov [rsp + 0x20], rax
    mov rcx, r12
    lea rdx, [rsp + 0x40]
    lea r8, [rsp + 0x48]
    call {k32('ScrollConsoleScreenBufferW')}
    mov edx, dword [rsp + 0x58]
    shl edx, 16
    movsx r8d, word [rsp + 0x28 + 0x00]
    imul r8d, edi
    movzx r9d, word [rsp + 0x28 + 0x08]
    mov rcx, r12
    call _vt_fill_cells

.csi_done:
    add rsp, 0x70
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
align 16, db 0xcc

; _vt_feed_wchar(rcx=hConsole, edx=WCHAR): stateful VT100/ANSI parser (called under vt_lock)
_vt_feed_wchar:
    push rbx
    push rsi
    sub rsp, 0x28
    mov rbx, rcx
    mov esi, edx
    lea r10, {data_ref(OFF_VT_STATE)}
    mov eax, dword [r10]
    test eax, eax
    jz .vfw_norm
    cmp eax, 1
    je .vfw_esc
    cmp eax, 2
    je .vfw_esc_inter
    cmp eax, 3
    je .vfw_csi
    cmp eax, 4
    je .vfw_osc
    cmp eax, 5
    je .vfw_str
    cmp eax, 6
    je .vfw_str_esc
    mov dword [r10], 0
.vfw_norm:
    ; Reassemble pending UTF-16 high surrogate if present
    lea r11, {data_ref(OFF_VT_HISURR)}
    mov eax, dword [r11]
    test eax, eax
    jz .vfw_no_hi
    mov dword [r11], 0
    cmp esi, 0xDC00
    jb .vfw_orphan_hi
    cmp esi, 0xDFFF
    ja .vfw_orphan_hi
    sub eax, 0xD800
    shl eax, 10
    lea edx, [esi - 0xDC00 + 0x10000]
    add edx, eax
    mov rcx, rbx
    call _vt_emit_supp
    jmp .vfw_ret
.vfw_orphan_hi:
    mov rcx, rbx
    mov edx, '*'
    call _vt_emit_char
    lea r10, {data_ref(OFF_VT_STATE)}
.vfw_no_hi:
    cmp esi, 0x1B
    je .vfw_to_esc
    cmp esi, 0x07
    je .vfw_ret
    test esi, esi
    jz .vfw_ret
    cmp esi, 0x08
    je .vfw_bs
    cmp esi, 0x09
    je .vfw_tab
    cmp esi, 0x0A
    je .vfw_lf
    ; Drop zero-width/format/combining codepoints so XP cmd.exe never renders [] or drifts cursor by +1
    cmp esi, 0x00AD
    jb .vfw_chk_bmp
    je .vfw_ret
    cmp esi, 0x0300
    jb .vfw_chk_bmp
    cmp esi, 0x036F
    jbe .vfw_ret
    cmp esi, 0x200B
    jb .vfw_chk_bmp
    cmp esi, 0x200F
    jbe .vfw_ret
    cmp esi, 0x2060
    jb .vfw_chk_bmp
    cmp esi, 0x206F
    jbe .vfw_ret
    cmp esi, 0x20D0
    jb .vfw_chk_surr
    cmp esi, 0x20FF
    jbe .vfw_ret
    cmp esi, 0xFE00
    jb .vfw_chk_surr
    cmp esi, 0xFE0F
    jbe .vfw_ret
    cmp esi, 0xFE20
    jb .vfw_chk_surr
    cmp esi, 0xFE2F
    jbe .vfw_ret
    cmp esi, 0xFEFF
    je .vfw_ret
    cmp esi, 0xFFF9
    jb .vfw_chk_surr
    cmp esi, 0xFFFB
    jbe .vfw_ret
.vfw_chk_surr:
    ; UTF-16 surrogates -> reassemble full 21-bit codepoint via OFF_VT_HISURR
    cmp esi, 0xD800
    jb .vfw_chk_wide_bmp
    cmp esi, 0xDBFF
    jbe .vfw_hi_surr
    cmp esi, 0xDFFF
    jbe .vfw_ret
.vfw_chk_wide_bmp:
    ; BMP Emoji_Presentation=Yes / East-Asian-Wide emoji glyphs (width 2 in ansi.StringWidth): emit 2 cells
    cmp esi, 0x231A
    jb .vfw_chk_bmp
    cmp esi, 0x231B
    jbe .vfw_w2_star
    cmp esi, 0x23F0
    jb .vfw_chk_bmp
    cmp esi, 0x23F3
    jbe .vfw_w2_star
    cmp esi, 0x26A1
    je .vfw_w2_bang
    cmp esi, 0x26D4
    je .vfw_w2_x
    cmp esi, 0x2705
    je .vfw_w2_plus
    cmp esi, 0x2728
    je .vfw_w2_star
    cmp esi, 0x274C
    je .vfw_w2_x
    cmp esi, 0x274E
    je .vfw_w2_x
    cmp esi, 0x2753
    je .vfw_w2_q
    cmp esi, 0x2754
    je .vfw_w2_q
    cmp esi, 0x2755
    je .vfw_w2_bang
    cmp esi, 0x2757
    je .vfw_w2_bang
    cmp esi, 0x2B50
    je .vfw_w2_star
    cmp esi, 0x2B55
    je .vfw_w2_o
.vfw_chk_bmp:
    mov eax, esi
    call _vt_map_glyph
    mov rcx, rbx
    mov edx, eax
    call _vt_emit_char
    jmp .vfw_ret
.vfw_hi_surr:
    lea r11, {data_ref(OFF_VT_HISURR)}
    mov dword [r11], esi
    jmp .vfw_ret
.vfw_w2_plus:
    mov edx, '+'
    jmp .vfw_emit_w2
.vfw_w2_x:
    mov edx, 'x'
    jmp .vfw_emit_w2
.vfw_w2_bang:
    mov edx, '!'
    jmp .vfw_emit_w2
.vfw_w2_q:
    mov edx, '?'
    jmp .vfw_emit_w2
.vfw_w2_o:
    mov edx, 'o'
    jmp .vfw_emit_w2
.vfw_w2_star:
    mov edx, '*'
.vfw_emit_w2:
    mov rcx, rbx
    call _vt_emit_char
    mov rcx, rbx
    mov edx, ' '
    call _vt_emit_char
    jmp .vfw_ret
.vfw_lf:
    lea r11, {data_ref(OFF_VT_SCR_BOT)}
    cmp dword [r11], 0
    je .vfw_lf_chk_nocr
    mov rcx, rbx
    call _vt_flush
    lea r10, {data_ref(OFF_VT_STATE)}
    mov dword [r10 + 0x04], 0
    mov dword [r10 + 0x08], 0
    mov dword [r10 + 0x0C], 0
    mov rcx, rbx
    mov edx, 0x82
    call _vt_dispatch_csi
    jmp .vfw_ret
.vfw_lf_chk_nocr:
    lea r11, {data_ref(OFF_VT_NO_LF_CR)}
    cmp dword [r11], 0
    je .vfw_lf_raw
    mov rcx, rbx
    call _vt_handle_lf
    jmp .vfw_ret
.vfw_lf_raw:
    mov rcx, rbx
    mov edx, 0x0A
    call _vt_emit_char
    jmp .vfw_ret
.vfw_bs:
    mov rcx, rbx
    call _vt_flush
    lea r10, {data_ref(OFF_VT_STATE)}
    mov dword [r10 + 0x04], 0
    mov dword [r10 + 0x08], 0
    mov dword [r10 + 0x0C], 0
    mov rcx, rbx
    mov edx, 'D'
    call _vt_dispatch_csi
    jmp .vfw_ret
.vfw_tab:
    mov rcx, rbx
    call _vt_flush
    lea r10, {data_ref(OFF_VT_STATE)}
    mov dword [r10 + 0x04], 0
    mov dword [r10 + 0x08], 0
    mov dword [r10 + 0x0C], 0
    mov rcx, rbx
    mov edx, 'I'
    call _vt_dispatch_csi
    jmp .vfw_ret
.vfw_to_esc:
    mov rcx, rbx
    call _vt_flush
    lea r10, {data_ref(OFF_VT_STATE)}
    mov dword [r10], 1
    jmp .vfw_ret

.vfw_esc:
    cmp esi, 0x1B
    je .vfw_ret
    cmp esi, '['
    je .vfw_start_csi
    cmp esi, ']'
    je .vfw_start_osc
    cmp esi, 'P'
    je .vfw_start_str
    cmp esi, '_'
    je .vfw_start_str
    cmp esi, '^'
    je .vfw_start_str
    cmp esi, 'X'
    je .vfw_start_str
    cmp esi, '7'
    je .vfw_esc_save
    cmp esi, '8'
    je .vfw_esc_rest
    cmp esi, 'c'
    je .vfw_esc_ris
    cmp esi, 'M'
    je .vfw_esc_ri
    cmp esi, 'D'
    je .vfw_esc_ind
    ; ECMA-48 nF intermediate bytes 0x20..0x2F (covers ESC % G, ESC ( B, ESC $ ) G, ESC # 8, etc.)
    cmp esi, 0x20
    jb .vfw_esc_rst
    cmp esi, 0x2F
    jbe .vfw_to_esc_inter
.vfw_esc_rst:
    mov dword [r10], 0
    jmp .vfw_ret
.vfw_start_csi:
    mov dword [r10 + 0x00], 3
    mov dword [r10 + 0x04], 0
    mov dword [r10 + 0x08], 0
    mov dword [r10 + 0x0C], 0
    mov dword [r10 + 0x10], 0
    mov dword [r10 + 0x14], 0
    mov dword [r10 + 0x18], 0
    jmp .vfw_ret
.vfw_start_osc:
    mov dword [r10], 4
    jmp .vfw_ret
.vfw_start_str:
    mov dword [r10], 5
    jmp .vfw_ret
.vfw_to_esc_inter:
    mov dword [r10], 2
    jmp .vfw_ret
.vfw_esc_save:
    mov dword [r10], 0
    mov rcx, rbx
    call _vt_save_cursor
    jmp .vfw_ret
.vfw_esc_rest:
    mov dword [r10], 0
    mov rcx, rbx
    call _vt_restore_cursor
    jmp .vfw_ret
.vfw_esc_ris:
    mov dword [r10], 0
    mov dword [r10 + 0x0C], 0
    lea r11, {data_ref(OFF_VT_IRM)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_VT_LAST_CH)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_VT_SCR_TOP)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_VT_SCR_BOT)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_VT_NOWRAP)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_VT_HISURR)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_VT_FG_BOOST)}
    mov dword [r11], 0
    mov rcx, rbx
    call _vt_apply_sgr
    jmp .vfw_ret
.vfw_esc_ri:
    mov dword [r10], 0
    mov dword [r10 + 0x04], 0
    mov dword [r10 + 0x08], 0
    mov dword [r10 + 0x0C], 0
    mov rcx, rbx
    mov edx, 0x81
    call _vt_dispatch_csi
    jmp .vfw_ret
.vfw_esc_ind:
    mov dword [r10], 0
    mov dword [r10 + 0x04], 0
    mov dword [r10 + 0x08], 0
    mov dword [r10 + 0x0C], 0
    mov rcx, rbx
    mov edx, 0x82
    call _vt_dispatch_csi
    jmp .vfw_ret
.vfw_esc_inter:
    cmp esi, 0x1B
    je .vfw_to_esc
    cmp esi, 0x20
    jb .vfw_esc_rst
    cmp esi, 0x2F
    jbe .vfw_ret
    mov dword [r10], 0
    jmp .vfw_ret

.vfw_csi:
    cmp esi, 0x1B
    je .vfw_to_esc
    cmp esi, 0x20
    jb .vfw_csi_abort
    cmp esi, 0x2F
    jbe .vfw_csi_inter
    cmp esi, '0'
    jb .vfw_csi_chk_fin
    cmp esi, '9'
    jbe .vfw_csi_digit
    cmp esi, ';'
    je .vfw_csi_semi
    cmp esi, ':'
    je .vfw_csi_colon
    cmp esi, '?'
    je .vfw_csi_priv
    cmp esi, '>'
    je .vfw_csi_priv
    cmp esi, '<'
    je .vfw_csi_priv
    cmp esi, '='
    je .vfw_csi_priv
.vfw_csi_chk_fin:
    cmp esi, 0x40
    jb .vfw_csi_abort
    cmp esi, 0x7E
    ja .vfw_csi_abort
    mov eax, dword [r10 + 0x14]
    or eax, dword [r10 + 0x0C]
    jz .vfw_csi_go
    mov ecx, dword [r10 + 0x0C]
    cmp ecx, 32
    jae .vfw_csi_go
    mov eax, dword [r10 + 0x10]
    lea r11, {data_ref(OFF_VT_ARGS)}
    mov dword [r11 + rcx * 4], eax
    inc ecx
    mov dword [r10 + 0x0C], ecx
.vfw_csi_go:
    mov dword [r10], 0
    mov rcx, rbx
    mov edx, esi
    call _vt_dispatch_csi
    jmp .vfw_ret
.vfw_csi_inter:
    mov dword [r10 + 0x08], esi
    jmp .vfw_ret
.vfw_csi_digit:
    cmp dword [r10 + 0x18], 0
    jne .vfw_ret
    mov eax, dword [r10 + 0x10]
    imul eax, eax, 10
    lea eax, [eax + esi - '0']
    cmp eax, 65535
    jbe .vfw_dig_ok
    mov eax, 65535
.vfw_dig_ok:
    mov dword [r10 + 0x10], eax
    mov dword [r10 + 0x14], 1
    jmp .vfw_ret
.vfw_csi_semi:
    mov ecx, dword [r10 + 0x0C]
    cmp ecx, 32
    jae .vfw_semi_rst
    mov eax, dword [r10 + 0x10]
    lea r11, {data_ref(OFF_VT_ARGS)}
    mov dword [r11 + rcx * 4], eax
    inc ecx
    mov dword [r10 + 0x0C], ecx
.vfw_semi_rst:
    mov dword [r10 + 0x10], 0
    mov dword [r10 + 0x14], 0
    mov dword [r10 + 0x18], 0
    jmp .vfw_ret
.vfw_csi_colon:
    mov dword [r10 + 0x18], 1
    jmp .vfw_ret
.vfw_csi_priv:
    mov eax, dword [r10 + 0x0C]
    or eax, dword [r10 + 0x14]
    jnz .vfw_ret
    mov dword [r10 + 0x04], esi
    jmp .vfw_ret
.vfw_csi_abort:
    mov dword [r10], 0
    jmp .vfw_ret

.vfw_osc:
    cmp esi, 0x07
    je .vfw_csi_abort
    cmp esi, 0x9C
    je .vfw_csi_abort
    cmp esi, 0x1B
    jne .vfw_ret
    lea r11, {data_ref(OFF_VT_STR_PRV)}
    mov dword [r11], 4
    mov dword [r10], 6
    jmp .vfw_ret
.vfw_str:
    cmp esi, 0x9C
    je .vfw_csi_abort
    cmp esi, 0x1B
    jne .vfw_ret
    lea r11, {data_ref(OFF_VT_STR_PRV)}
    mov dword [r11], 5
    mov dword [r10], 6
    jmp .vfw_ret
.vfw_str_esc:
    cmp esi, 0x5C
    je .vfw_csi_abort
    cmp esi, 0x1B
    je .vfw_ret
    cmp esi, '['
    je .vfw_start_csi
    cmp esi, ']'
    je .vfw_start_osc
    lea r11, {data_ref(OFF_VT_STR_PRV)}
    mov eax, dword [r11]
    mov dword [r10], eax
.vfw_ret:
    add rsp, 0x28
    pop rsi
    pop rbx
    ret
align 16, db 0xcc

; _vt_feed_utf8_byte(rcx=hConsole, edx=byte): stateful UTF-8 -> WCHAR -> _vt_feed_wchar
_vt_feed_utf8_byte:
    and edx, 0xFF
    lea r10, {data_ref(OFF_VT_UTF8_CP)}
    cmp edx, 0x80
    jb .u8_ascii
    mov eax, dword [r10 + 4]
    test eax, eax
    jz .u8_lead
    mov r11d, edx
    and r11d, 0xC0
    cmp r11d, 0x80
    jne .u8_lead
    mov r11d, dword [r10]
    shl r11d, 6
    and edx, 0x3F
    or r11d, edx
    dec eax
    mov dword [r10], r11d
    mov dword [r10 + 4], eax
    test eax, eax
    jnz .u8_ret
    cmp r11d, 0xFFFF
    jbe .u8_emit_bmp
    mov edx, r11d
    jmp _vt_emit_supp
.u8_emit_bmp:
    mov edx, r11d
    jmp _vt_feed_wchar
.u8_ascii:
    mov dword [r10 + 4], 0
    jmp _vt_feed_wchar
.u8_lead:
    mov dword [r10 + 4], 0
    cmp edx, 0xE0
    jb .u8_2b
    cmp edx, 0xF0
    jb .u8_3b
    cmp edx, 0xF8
    jae .u8_ret
    and edx, 0x07
    mov dword [r10], edx
    mov dword [r10 + 4], 3
    ret
.u8_2b:
    cmp edx, 0xC2
    jb .u8_ret
    and edx, 0x1F
    mov dword [r10], edx
    mov dword [r10 + 4], 1
    ret
.u8_3b:
    and edx, 0x0F
    mov dword [r10], edx
    mov dword [r10 + 4], 2
.u8_ret:
    ret
align 16, db 0xcc

; WriteConsoleW(hConsoleOutput, lpBuffer, nNumberOfCharsToWrite, lpNumberOfCharsWritten, lpReserved)
WriteConsoleW:
    call _vt_check_mode
    cmp eax, 1
    je .wcw_vt
    jmp {k32('WriteConsoleW')}
.wcw_vt:
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp, 0x30
    mov r12, rcx
    mov rsi, rdx
    mov ebx, r8d
    mov r13, r9
    test ebx, ebx
    jz .wcw_zero
    test rsi, rsi
    jz .wcw_zero
    call _vt_acquire
    mov rcx, r12
    call _vt_init_attrs
    mov edi, ebx
.wcw_lp:
    mov rcx, r12
    movzx edx, word [rsi]
    call _vt_feed_wchar
    add rsi, 2
    dec edi
    jnz .wcw_lp
    mov rcx, r12
    call _vt_flush
    call _vt_release
.wcw_zero:
    test r13, r13
    jz .wcw_done
    mov dword [r13], ebx
.wcw_done:
    mov eax, 1
    add rsp, 0x30
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
align 16, db 0xcc

; WriteConsoleA(hConsoleOutput, lpBuffer, nNumberOfCharsToWrite, lpNumberOfCharsWritten, lpReserved)
WriteConsoleA:
    call _vt_check_mode
    cmp eax, 1
    je _vt_write_ansi
    jmp {k32('WriteConsoleA')}
_vt_write_ansi:
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp, 0x30
    mov r12, rcx
    mov rsi, rdx
    mov ebx, r8d
    mov r13, r9
    test ebx, ebx
    jz .wca_zero
    test rsi, rsi
    jz .wca_zero
    call _vt_acquire
    mov rcx, r12
    call _vt_init_attrs
    mov edi, ebx
.wca_lp:
    mov rcx, r12
    movzx edx, byte [rsi]
    call _vt_feed_utf8_byte
    inc rsi
    dec edi
    jnz .wca_lp
    mov rcx, r12
    call _vt_flush
    call _vt_release
.wca_zero:
    test r13, r13
    jz .wca_done
    mov dword [r13], ebx
.wca_done:
    mov eax, 1
    add rsp, 0x30
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
align 16, db 0xcc

; WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten, lpOverlapped)
WriteFile:
    cmp qword [rsp + 0x28], 0
    jne .wf_pass
    call _vt_check_mode
    cmp eax, 1
    jne .wf_pass
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    mov [rsp + 0x18], r8
    mov [rsp + 0x20], r9
    sub rsp, 0x38
    lea rdx, [rsp + 0x28]
    call {k32('GetConsoleMode')}
    test eax, eax
    jnz .wf_is_con
    mov rcx, [rsp + 0x40]
    mov rdx, [rsp + 0x48]
    mov r8,  [rsp + 0x50]
    mov r9,  [rsp + 0x58]
    add rsp, 0x38
.wf_pass:
    jmp {k32('WriteFile')}
.wf_is_con:
    mov rcx, [rsp + 0x40]
    mov rdx, [rsp + 0x48]
    mov r8d, dword [rsp + 0x50]
    mov r9,  [rsp + 0x58]
    add rsp, 0x38
    jmp _vt_write_ansi
align 16, db 0xcc

; GetConsoleScreenBufferInfo(hConsoleOutput, lpConsoleScreenBufferInfo)
; Keep IAT call through KERNEL32.dll (hookable by ConEmuHk64/ANSI64) and shrink
; reported window width by 1 column (srWindow.Right -= 1 when width > 20) so
; BubbleTea/Ultraviolet never writes to the last physical column (avoiding XP/ConEmu
; immediate EOL auto-wrap pushing the cursor down 1 row every frame).
GetConsoleScreenBufferInfo:
    mov [rsp + 0x08], rdx
    sub rsp, 0x28
    call {k32('GetConsoleScreenBufferInfo')}
    test eax, eax
    jz .gcsbi_ret
    mov rdx, [rsp + 0x30]
    test rdx, rdx
    jz .gcsbi_ret
    movsx r8d, word [rdx + 0x0A]
    movsx r9d, word [rdx + 0x0E]
    mov ecx, r9d
    sub ecx, r8d
    cmp ecx, 20
    jl .gcsbi_ret
    dec r9w
    mov word [rdx + 0x0E], r9w
.gcsbi_ret:
    add rsp, 0x28
    ret
align 16, db 0xcc

; Console input queue & VT key translator for NT 5.2 (Windows XP x64).
; Uses a 4096-entry circular ring buffer in .data (zero O(N) memmove shifts and zero
; overflow on long right-click pastes), draining OS console input in safe <=64-record
; chunks (well below the 64 KB NT 5.2 CSRSS LPC capture buffer limit).

_con_acquire:
    lea r10, {data_ref(OFF_CON_LOCK)}
.ca_spin:
    xor eax, eax
    mov ecx, 1
    lock cmpxchg dword [r10], ecx
    je .ca_got
    pause
    jmp .ca_spin
.ca_got:
    ret
align 16, db 0xcc

_con_release:
    lea r10, {data_ref(OFF_CON_LOCK)}
    mov dword [r10], 0
    ret
align 16, db 0xcc

; _con_push_raw: append 20-byte INPUT_RECORD at [rsi] into con_queue ring (preserves rsi, rdi, rbx, r8, r9)
_con_push_raw:
    lea r10, {data_ref(OFF_CON_COUNT)}
    mov eax, dword [r10]
    cmp eax, 4096
    jae .cpr_full
    lea r11, {data_ref(OFF_CON_TAIL)}
    mov ecx, dword [r11]
    imul ecx, ecx, 20
    lea rdx, {data_ref(OFF_CON_QUEUE)}
    add rdx, rcx
    mov rcx, [rsi]
    mov [rdx], rcx
    mov rcx, [rsi + 8]
    mov [rdx + 8], rcx
    mov ecx, dword [rsi + 16]
    mov dword [rdx + 16], ecx
    mov ecx, dword [r11]
    inc ecx
    and ecx, 0xFFF
    mov dword [r11], ecx
    inc eax
    mov dword [r10], eax
.cpr_full:
    ret
align 16, db 0xcc

; _con_push_key_rep1: append KEY_EVENT at [rsi] with wRepeatCount normalized to 1 (preserves rsi, rdi, rbx, r8, r9)
_con_push_key_rep1:
    lea r10, {data_ref(OFF_CON_COUNT)}
    mov eax, dword [r10]
    cmp eax, 4096
    jae .cpk_full
    lea r11, {data_ref(OFF_CON_TAIL)}
    mov ecx, dword [r11]
    imul ecx, ecx, 20
    lea rdx, {data_ref(OFF_CON_QUEUE)}
    add rdx, rcx
    mov rcx, [rsi]
    mov [rdx], rcx
    mov rcx, [rsi + 8]
    mov [rdx + 8], rcx
    mov word [rdx + 8], 1
    mov ecx, dword [rsi + 16]
    mov dword [rdx + 16], ecx
    mov ecx, dword [r11]
    inc ecx
    and ecx, 0xFFF
    mov dword [r11], ecx
    inc eax
    mov dword [r10], eax
.cpk_full:
    ret
align 16, db 0xcc

; _con_push_char: append synthetic KEY_EVENT (bKeyDown=1, uChar=ax) into con_queue ring (preserves rbx, rsi, rdi, r8, r9)
_con_push_char:
    lea r10, {data_ref(OFF_CON_COUNT)}
    mov edx, dword [r10]
    cmp edx, 4096
    jae .cpc_full
    lea r11, {data_ref(OFF_CON_TAIL)}
    mov ecx, dword [r11]
    imul ecx, ecx, 20
    push r11
    lea r11, {data_ref(OFF_CON_QUEUE)}
    add r11, rcx
    mov dword [r11 + 0x00], 1
    mov dword [r11 + 0x04], 1
    mov dword [r11 + 0x08], 1
    mov word  [r11 + 0x0C], 0
    mov word  [r11 + 0x0E], ax
    mov dword [r11 + 0x10], 0
    pop r11
    mov ecx, dword [r11]
    inc ecx
    and ecx, 0xFFF
    mov dword [r11], ecx
    inc edx
    mov dword [r10], edx
.cpc_full:
    ret
align 16, db 0xcc

; _con_emit_csi_letter: r9d=final ASCII letter, r8d=xterm mod (1=none, 2..8=modified)
_con_emit_csi_letter:
    mov eax, 0x1B
    call _con_push_char
    mov eax, '['
    call _con_push_char
    cmp r8d, 1
    jbe .ecl_fin
    mov eax, '1'
    call _con_push_char
    mov eax, ';'
    call _con_push_char
    lea eax, [r8d + '0']
    call _con_push_char
.ecl_fin:
    mov eax, r9d
    call _con_push_char
    ret
align 16, db 0xcc

; _con_emit_ss3_letter: r9d=final ASCII letter (F1..F4), r8d=xterm mod
_con_emit_ss3_letter:
    cmp r8d, 1
    ja _con_emit_csi_letter
    mov eax, 0x1B
    call _con_push_char
    mov eax, 'O'
    call _con_push_char
    mov eax, r9d
    call _con_push_char
    ret
align 16, db 0xcc

; _con_emit_tilde: r9d=d1|(d2<<8), r8d=xterm mod
_con_emit_tilde:
    mov eax, 0x1B
    call _con_push_char
    mov eax, '['
    call _con_push_char
    movzx eax, r9b
    call _con_push_char
    mov eax, r9d
    shr eax, 8
    test al, al
    jz .cet_chkmod
    movzx eax, al
    call _con_push_char
.cet_chkmod:
    cmp r8d, 1
    jbe .cet_fin
    mov eax, ';'
    call _con_push_char
    lea eax, [r8d + '0']
    call _con_push_char
.cet_fin:
    mov eax, '~'
    call _con_push_char
    ret
align 16, db 0xcc

; _con_translate_event: translate raw 20-byte INPUT_RECORD at [rsi] into con_queue ring
_con_translate_event:
    cmp word [rsi + 0x00], 1
    jne _con_push_raw
    cmp dword [rsi + 0x04], 0
    jne .cte_keydown
    ; Preserve Windows XP cmd.exe Alt+Numpad pasted characters (bKeyDown=0, VK_MENU=0x12, UnicodeChar!=0)
    cmp word [rsi + 0x0A], 0x12
    jne .cte_ret
    movzx eax, word [rsi + 0x0E]
    test eax, eax
    jz .cte_ret
    jmp _con_push_char
.cte_keydown:
    push rbx
    movzx ebx, word [rsi + 0x08]
    test ebx, ebx
    jnz .cte_rep_nz
    mov ebx, 1
.cte_rep_nz:
    cmp ebx, 8
    jbe .cte_rep_ok
    mov ebx, 8
.cte_rep_ok:
    movzx edx, word [rsi + 0x0A]
    movzx eax, word [rsi + 0x0E]
    mov r10d, dword [rsi + 0x10]
    ; Shift+Tab -> ESC [ Z
    cmp edx, 0x09
    jne .cte_chk_senter
    test r10d, 0x10
    jz .cte_chk_senter
    test r10d, 0x0F
    jnz .cte_chk_senter
.cte_stab_loop:
    mov eax, 0x1B
    call _con_push_char
    mov eax, '['
    call _con_push_char
    mov eax, 'Z'
    call _con_push_char
    dec ebx
    jnz .cte_stab_loop
    pop rbx
    ret
.cte_chk_senter:
    ; Shift+Enter (without Ctrl/Alt) -> ESC CR (multiline newline in prompt)
    cmp edx, 0x0D
    jne .cte_chk_bs
    test r10d, 0x10
    jz .cte_chk_bs
    test r10d, 0x0F
    jnz .cte_chk_bs
.cte_senter_loop:
    mov eax, 0x1B
    call _con_push_char
    mov eax, 0x0D
    call _con_push_char
    dec ebx
    jnz .cte_senter_loop
    pop rbx
    ret
.cte_chk_bs:
    ; Plain/Alt Backspace (VK_BACK=0x08 without Ctrl): map 0x08 -> 0x7F (Win10 VT KeyBackspace)
    cmp edx, 0x08
    jne .cte_chk_char
    cmp eax, 0x08
    jne .cte_chk_char
    test r10d, 0x0C
    jnz .cte_chk_char
    mov eax, 0x7F
    test r10d, 0x03
    jz .cte_bs_plain
.cte_bs_alt:
    mov eax, 0x1B
    call _con_push_char
    mov eax, 0x7F
    call _con_push_char
    dec ebx
    jnz .cte_bs_alt
    pop rbx
    ret
.cte_bs_plain:
    mov eax, 0x7F
    call _con_push_char
    dec ebx
    jnz .cte_bs_plain
    pop rbx
    ret
.cte_chk_char:
    test eax, eax
    jz .cte_special
    ; Pure Alt+char (Alt=0x03 set, Ctrl=0x0C clear so AltGr stays intact) -> ESC + char
    test r10d, 0x03
    jz .cte_normal_char
    test r10d, 0x0C
    jnz .cte_normal_char
    cmp eax, 0x1B
    je .cte_normal_char
    mov r9d, eax
.cte_alt_loop:
    mov eax, 0x1B
    call _con_push_char
    mov eax, r9d
    call _con_push_char
    dec ebx
    jnz .cte_alt_loop
    pop rbx
    ret
.cte_normal_char:
    call _con_push_key_rep1
    dec ebx
    jnz .cte_normal_char
    pop rbx
    ret
.cte_special:
    mov r8d, 1
    test r10d, 0x10
    jz .cte_m1
    add r8d, 1
.cte_m1:
    test r10d, 0x03
    jz .cte_m2
    add r8d, 2
.cte_m2:
    test r10d, 0x0C
    jz .cte_m3
    add r8d, 4
.cte_m3:
    cmp edx, 0x26
    je .cvk_up
    cmp edx, 0x28
    je .cvk_down
    cmp edx, 0x27
    je .cvk_right
    cmp edx, 0x25
    je .cvk_left
    cmp edx, 0x24
    je .cvk_home
    cmp edx, 0x23
    je .cvk_end
    cmp edx, 0x2D
    je .cvk_ins
    cmp edx, 0x2E
    je .cvk_del
    cmp edx, 0x21
    je .cvk_pgup
    cmp edx, 0x22
    je .cvk_pgdn
    cmp edx, 0x70
    je .cvk_f1
    cmp edx, 0x71
    je .cvk_f2
    cmp edx, 0x72
    je .cvk_f3
    cmp edx, 0x73
    je .cvk_f4
    cmp edx, 0x74
    je .cvk_f5
    cmp edx, 0x75
    je .cvk_f6
    cmp edx, 0x76
    je .cvk_f7
    cmp edx, 0x77
    je .cvk_f8
    cmp edx, 0x78
    je .cvk_f9
    cmp edx, 0x79
    je .cvk_f10
    cmp edx, 0x7A
    je .cvk_f11
    cmp edx, 0x7B
    je .cvk_f12
    pop rbx
    ret
.cvk_up:    mov r9d, 'A'
            jmp .cemit_csi
.cvk_down:  mov r9d, 'B'
            jmp .cemit_csi
.cvk_right: mov r9d, 'C'
            jmp .cemit_csi
.cvk_left:  mov r9d, 'D'
            jmp .cemit_csi
.cvk_end:   mov r9d, 'F'
            jmp .cemit_csi
.cvk_home:  mov r9d, 'H'
            jmp .cemit_csi
.cvk_f1:    mov r9d, 'P'
            jmp .cemit_ss3
.cvk_f2:    mov r9d, 'Q'
            jmp .cemit_ss3
.cvk_f3:    mov r9d, 'R'
            jmp .cemit_ss3
.cvk_f4:    mov r9d, 'S'
            jmp .cemit_ss3
.cvk_ins:   mov r9d, '2'
            jmp .cemit_tilde
.cvk_del:   mov r9d, '3'
            jmp .cemit_tilde
.cvk_pgup:  mov r9d, '5'
            jmp .cemit_tilde
.cvk_pgdn:  mov r9d, '6'
            jmp .cemit_tilde
.cvk_f5:    mov r9d, '1' | ('5' << 8)
            jmp .cemit_tilde
.cvk_f6:    mov r9d, '1' | ('7' << 8)
            jmp .cemit_tilde
.cvk_f7:    mov r9d, '1' | ('8' << 8)
            jmp .cemit_tilde
.cvk_f8:    mov r9d, '1' | ('9' << 8)
            jmp .cemit_tilde
.cvk_f9:    mov r9d, '2' | ('0' << 8)
            jmp .cemit_tilde
.cvk_f10:   mov r9d, '2' | ('1' << 8)
            jmp .cemit_tilde
.cvk_f11:   mov r9d, '2' | ('3' << 8)
            jmp .cemit_tilde
.cvk_f12:   mov r9d, '2' | ('4' << 8)
.cemit_tilde:
    call _con_emit_tilde
    dec ebx
    jnz .cemit_tilde
    pop rbx
    ret
.cemit_csi:
    call _con_emit_csi_letter
    dec ebx
    jnz .cemit_csi
    pop rbx
    ret
.cemit_ss3:
    call _con_emit_ss3_letter
    dec ebx
    jnz .cemit_ss3
    pop rbx
    ret
.cte_ret:
    ret
align 16, db 0xcc

; _con_drain_os(rcx=hConsoleInput): non-blocking drain of all pending OS console records into con_queue ring.
; Called under con_lock. Enforces max_raw = min(64, free/64) so ring overflow is mathematically impossible.
_con_drain_os:
    push rbx
    push rsi
    push rdi
    push r12
    sub rsp, 0x38
    mov r12, rcx
    mov dword [rsp + 0x24], 256
.cdo_lp:
    lea r10, {data_ref(OFF_CON_COUNT)}
    mov eax, 4096
    sub eax, dword [r10]
    shr eax, 6
    test eax, eax
    jz .cdo_ok
    cmp eax, 64
    jbe .cdo_cap
    mov eax, 64
.cdo_cap:
    mov dword [rsp + 0x20], 0
    mov rcx, r12
    lea rdx, {data_ref(OFF_CON_RAW)}
    mov r8d, eax
    lea r9, [rsp + 0x20]
    call {k32('PeekConsoleInputW')}
    test eax, eax
    jz .cdo_err
    mov r8d, dword [rsp + 0x20]
    test r8d, r8d
    jz .cdo_ok
    mov dword [rsp + 0x20], 0
    mov rcx, r12
    lea rdx, {data_ref(OFF_CON_RAW)}
    lea r9, [rsp + 0x20]
    call {k32('ReadConsoleInputW')}
    test eax, eax
    jz .cdo_err
    mov ebx, dword [rsp + 0x20]
    test ebx, ebx
    jz .cdo_ok
    lea rsi, {data_ref(OFF_CON_RAW)}
.cdo_tr:
    call _con_translate_event
    add rsi, 20
    dec ebx
    jnz .cdo_tr
    dec dword [rsp + 0x24]
    jnz .cdo_lp
.cdo_ok:
    mov eax, 1
    add rsp, 0x38
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
.cdo_err:
    lea r10, {data_ref(OFF_CON_COUNT)}
    cmp dword [r10], 0
    jne .cdo_ok
    xor eax, eax
    add rsp, 0x38
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
align 16, db 0xcc

; _con_copy_from_ring(rcx=dst, edx=count): copy count records from con_queue[con_head..] with wrap-around
_con_copy_from_ring:
    push rsi
    push rdi
    cld
    mov rdi, rcx
    lea r10, {data_ref(OFF_CON_HEAD)}
    mov r8d, dword [r10]
    mov eax, 4096
    sub eax, r8d
    cmp eax, edx
    jbe .ccfr_f_ok
    mov eax, edx
.ccfr_f_ok:
    mov r9d, edx
    sub r9d, eax
    imul r8d, r8d, 20
    lea rsi, {data_ref(OFF_CON_QUEUE)}
    add rsi, r8
    imul ecx, eax, 20
    rep movsb
    test r9d, r9d
    jz .ccfr_done
    lea rsi, {data_ref(OFF_CON_QUEUE)}
    imul ecx, r9d, 20
    rep movsb
.ccfr_done:
    pop rdi
    pop rsi
    ret
align 16, db 0xcc

; FlushConsoleInputBuffer(hConsoleInput)
FlushConsoleInputBuffer:
    mov [rsp + 0x08], rcx
    call _con_acquire
    mov rcx, [rsp + 0x08]
    lea r10, {data_ref(OFF_CON_HANDLE)}
    cmp qword [r10], rcx
    jne .fcib_rel
    lea r11, {data_ref(OFF_CON_COUNT)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_CON_HEAD)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_CON_TAIL)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_CON_PACE)}
    mov dword [r11], 0
.fcib_rel:
    call _con_release
    mov rcx, [rsp + 0x08]
    jmp {k32('FlushConsoleInputBuffer')}
align 16, db 0xcc

; PeekConsoleInputW(hConsoleInput, lpBuffer, nLength, lpNumberOfEventsRead)
PeekConsoleInputW:
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp, 0x40
    mov r12, rcx
    mov r13, rdx
    mov ebx, r8d
    mov [rsp + 0x30], r9
    test ebx, ebx
    jz .pciw_zero
    call _con_acquire
    lea r10, {data_ref(OFF_CON_HANDLE)}
    cmp qword [r10], r12
    je .pciw_same_h
.pciw_reset_h:
    lea r10, {data_ref(OFF_CON_HANDLE)}
    mov qword [r10], r12
    lea r11, {data_ref(OFF_CON_COUNT)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_CON_HEAD)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_CON_TAIL)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_CON_PACE)}
    mov dword [r11], 0
.pciw_same_h:
    ; If ReadConsoleInputW just delivered a batch AND more events are immediately pending (multi-wave
    ; right-click paste or >4032-char paste), sleep 15ms unlocked before returning Batch 2 so
    ; uv.(*TerminalReader).StreamEvents safely copies Batch 1 before streamData overwrites its buffer,
    ; while also coalescing further keystrokes XP csrss.exe DoPaste is still injecting.
    lea r10, {data_ref(OFF_CON_PACE)}
    cmp dword [r10], 0
    je .pciw_no_pace
    mov dword [r10], 0
    lea r10, {data_ref(OFF_CON_COUNT)}
    cmp dword [r10], 0
    jne .pciw_do_pace
    mov rcx, r12
    call _con_drain_os
    test eax, eax
    jz .pciw_fail
    lea r10, {data_ref(OFF_CON_COUNT)}
    cmp dword [r10], 0
    je .pciw_have
.pciw_do_pace:
    call _con_release
    mov ecx, 15
    call {k32('Sleep')}
    call _con_acquire
    lea r10, {data_ref(OFF_CON_HANDLE)}
    cmp qword [r10], r12
    jne .pciw_reset_h
.pciw_no_pace:
    lea r10, {data_ref(OFF_CON_COUNT)}
    mov eax, dword [r10]
    cmp eax, ebx
    jae .pciw_have
    cmp eax, 4032
    ja .pciw_have
    mov rcx, r12
    call _con_drain_os
    test eax, eax
    jz .pciw_fail
.pciw_have:
    lea r10, {data_ref(OFF_CON_COUNT)}
    mov eax, dword [r10]
    cmp eax, ebx
    jbe .pciw_k_ok
    mov eax, ebx
.pciw_k_ok:
    mov dword [rsp + 0x20], eax
    test eax, eax
    jz .pciw_store_n
    test r13, r13
    jz .pciw_store_n
    mov rcx, r13
    mov edx, eax
    call _con_copy_from_ring
.pciw_store_n:
    mov r9, [rsp + 0x30]
    test r9, r9
    jz .pciw_done
    mov eax, dword [rsp + 0x20]
    mov dword [r9], eax
.pciw_done:
    call _con_release
    mov eax, 1
    add rsp, 0x40
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
.pciw_zero:
    test r9, r9
    jz .pciw_zero_ret
    mov dword [r9], 0
.pciw_zero_ret:
    mov eax, 1
    add rsp, 0x40
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
.pciw_fail:
    call _con_release
    xor eax, eax
    add rsp, 0x40
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
align 16, db 0xcc

; ReadConsoleInputW(hConsoleInput, lpBuffer, nLength, lpNumberOfEventsRead)
ReadConsoleInputW:
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp, 0x540
    mov r12, rcx
    mov r13, rdx
    mov ebx, r8d
    mov [rsp + 0x30], r9
    test ebx, ebx
    jz .rciw_zero
.rciw_try:
    call _con_acquire
    lea r10, {data_ref(OFF_CON_HANDLE)}
    cmp qword [r10], r12
    je .rciw_same_h
    mov qword [r10], r12
    lea r11, {data_ref(OFF_CON_COUNT)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_CON_HEAD)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_CON_TAIL)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_CON_PACE)}
    mov dword [r11], 0
.rciw_same_h:
    lea r10, {data_ref(OFF_CON_COUNT)}
    mov eax, dword [r10]
    test eax, eax
    jz .rciw_block
    cmp eax, ebx
    jae .rciw_drain
    cmp eax, 4032
    ja .rciw_drain
    mov rcx, r12
    call _con_drain_os
    jmp .rciw_drain
.rciw_block:
    call _con_release
    mov dword [rsp + 0x20], 0
    mov r8d, ebx
    cmp r8d, 64
    jbe .rciw_cap
    mov r8d, 64
.rciw_cap:
    mov rcx, r12
    lea rdx, [rsp + 0x40]
    lea r9, [rsp + 0x20]
    call {k32('ReadConsoleInputW')}
    test eax, eax
    jz .rciw_fail_unlocked
    mov eax, dword [rsp + 0x20]
    test eax, eax
    jz .rciw_zero_unlocked
    call _con_acquire
    lea r10, {data_ref(OFF_CON_HANDLE)}
    cmp qword [r10], r12
    je .rciw_h2
    mov qword [r10], r12
    lea r11, {data_ref(OFF_CON_COUNT)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_CON_HEAD)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_CON_TAIL)}
    mov dword [r11], 0
    lea r11, {data_ref(OFF_CON_PACE)}
    mov dword [r11], 0
.rciw_h2:
    mov eax, dword [rsp + 0x20]
    mov dword [rsp + 0x28], eax
    lea rsi, [rsp + 0x40]
.rciw_tr_loop:
    call _con_translate_event
    add rsi, 20
    dec dword [rsp + 0x28]
    jnz .rciw_tr_loop
    lea r10, {data_ref(OFF_CON_COUNT)}
    mov eax, dword [r10]
    cmp eax, ebx
    jae .rciw_chk_after
    cmp eax, 4032
    ja .rciw_chk_after
    mov rcx, r12
    call _con_drain_os
.rciw_chk_after:
    lea r10, {data_ref(OFF_CON_COUNT)}
    cmp dword [r10], 0
    jne .rciw_drain
    call _con_release
    jmp .rciw_try
.rciw_drain:
    lea r10, {data_ref(OFF_CON_COUNT)}
    mov eax, dword [r10]
    cmp eax, ebx
    jbe .rciw_m_ok
    mov eax, ebx
.rciw_m_ok:
    mov dword [rsp + 0x20], eax
    test eax, eax
    jz .rciw_done_store
    test r13, r13
    jz .rciw_adv
    mov rcx, r13
    mov edx, eax
    call _con_copy_from_ring
.rciw_adv:
    mov eax, dword [rsp + 0x20]
    lea r10, {data_ref(OFF_CON_HEAD)}
    mov edx, dword [r10]
    add edx, eax
    and edx, 0xFFF
    mov dword [r10], edx
    lea r10, {data_ref(OFF_CON_COUNT)}
    sub dword [r10], eax
    lea r10, {data_ref(OFF_CON_PACE)}
    mov dword [r10], 1
.rciw_done_store:
    mov r9, [rsp + 0x30]
    test r9, r9
    jz .rciw_done_rel
    mov eax, dword [rsp + 0x20]
    mov dword [r9], eax
.rciw_done_rel:
    call _con_release
    mov eax, 1
    add rsp, 0x540
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
.rciw_zero:
    test r9, r9
    jz .rciw_zero_ret
    mov dword [r9], 0
.rciw_zero_ret:
    mov eax, 1
    add rsp, 0x540
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
.rciw_zero_unlocked:
    mov r9, [rsp + 0x30]
    test r9, r9
    jz .rciw_zero_ret
    mov dword [r9], 0
    jmp .rciw_zero_ret
.rciw_fail_unlocked:
    xor eax, eax
    add rsp, 0x540
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
align 16, db 0xcc

PeekConsoleInputA:
    cmp r8d, 256
    jbe .pcia_ok
    mov r8d, 256
.pcia_ok:
    jmp {k32('PeekConsoleInputA')}
align 16, db 0xcc

ReadConsoleInputA:
    cmp r8d, 256
    jbe .rcia_ok
    mov r8d, 256
.rcia_ok:
    jmp {k32('ReadConsoleInputA')}
align 16, db 0xcc

; CreateWaitableTimerA(lpTimerAttributes, bManualReset, lpTimerName)
CreateWaitableTimerA:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    mov [rsp + 0x18], r8
    sub rsp, 0x38
    mov rdx, [rsp + 0x40]
    mov r8d, dword [rsp + 0x48]
    mov r9, [rsp + 0x50]
    TRACE_DO lbl_cwta_in, 0
    mov rcx, [rsp + 0x40]
    mov edx, dword [rsp + 0x48]
    mov r8, [rsp + 0x50]
    call {k32('CreateWaitableTimerA')}
    mov [rsp + 0x28], rax
    call {k32('GetLastError')}
    mov dword [rsp + 0x30], eax
    mov rdx, [rsp + 0x28]
    mov r8d, dword [rsp + 0x30]
    xor r9d, r9d
    TRACE_DO lbl_cwta_out, 0
    mov ecx, dword [rsp + 0x30]
    call {k32('SetLastError')}
    mov rax, [rsp + 0x28]
    add rsp, 0x38
    ret
align 16, db 0xcc

; SetWaitableTimer(hTimer, lpDueTime, lPeriod, pfnCompletion, lpArg, fResume)
SetWaitableTimer:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    mov [rsp + 0x18], r8
    mov [rsp + 0x20], r9
    sub rsp, 0x48
    xor r8d, r8d
    test rdx, rdx
    jz .swt_no_due
    mov r8, [rdx]
.swt_no_due:
    mov rdx, [rsp + 0x50]
    mov r9d, dword [rsp + 0x60]
    TRACE_DO lbl_swt_in, 0
    mov rax, [rsp + 0x70]
    mov [rsp + 0x20], rax
    mov rax, [rsp + 0x78]
    mov [rsp + 0x28], rax
    mov rcx, [rsp + 0x50]
    mov rdx, [rsp + 0x58]
    mov r8d, dword [rsp + 0x60]
    mov r9, [rsp + 0x68]
    call {k32('SetWaitableTimer')}
    mov dword [rsp + 0x38], eax
    call {k32('GetLastError')}
    mov dword [rsp + 0x40], eax
    mov edx, dword [rsp + 0x38]
    mov r8d, dword [rsp + 0x40]
    xor r9d, r9d
    TRACE_DO lbl_swt_out, 0
    mov ecx, dword [rsp + 0x40]
    call {k32('SetLastError')}
    mov eax, dword [rsp + 0x38]
    add rsp, 0x48
    ret
align 16, db 0xcc

; WaitForMultipleObjects(nCount, lpHandles, bWaitAll, dwMilliseconds): trace non-zero timeout waits
WaitForMultipleObjects:
    test r9d, r9d
    jnz .wfmo_trace
    jmp {k32('WaitForMultipleObjects')}
.wfmo_trace:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    mov [rsp + 0x18], r8
    mov [rsp + 0x20], r9
    sub rsp, 0x38
    mov edx, ecx
    mov r8d, dword [rsp + 0x50]
    mov r9d, dword [rsp + 0x58]
    TRACE_DO lbl_wfmo_in, 0
    mov ecx, dword [rsp + 0x40]
    mov rdx, [rsp + 0x48]
    mov r8d, dword [rsp + 0x50]
    mov r9d, dword [rsp + 0x58]
    call {k32('WaitForMultipleObjects')}
    mov dword [rsp + 0x28], eax
    call {k32('GetLastError')}
    mov dword [rsp + 0x30], eax
    mov edx, dword [rsp + 0x28]
    mov r8, [rsp + 0x48]
    mov r9d, dword [rsp + 0x30]
    TRACE_DO lbl_wfmo_out, 0
    mov ecx, dword [rsp + 0x30]
    call {k32('SetLastError')}
    mov eax, dword [rsp + 0x28]
    add rsp, 0x38
    ret
align 16, db 0xcc

; WaitForSingleObject(hHandle, dwMilliseconds): trace non-zero timeout waits
WaitForSingleObject:
    test edx, edx
    jnz .wfso_trace
    jmp {k32('WaitForSingleObject')}
.wfso_trace:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    sub rsp, 0x38
    mov r8d, edx
    mov rdx, rcx
    xor r9d, r9d
    TRACE_DO lbl_wfso_in, 0
    mov rcx, [rsp + 0x40]
    mov edx, dword [rsp + 0x48]
    call {k32('WaitForSingleObject')}
    mov dword [rsp + 0x28], eax
    call {k32('GetLastError')}
    mov dword [rsp + 0x30], eax
    mov edx, dword [rsp + 0x28]
    mov r8, [rsp + 0x40]
    mov r9d, dword [rsp + 0x30]
    TRACE_DO lbl_wfso_out, 0
    mov ecx, dword [rsp + 0x30]
    call {k32('SetLastError')}
    mov eax, dword [rsp + 0x28]
    add rsp, 0x38
    ret
align 16, db 0xcc

; WaitForSingleObjectEx(hHandle, dwMilliseconds, bAlertable): trace non-zero timeout waits
WaitForSingleObjectEx:
    test edx, edx
    jnz .wfse_trace
    jmp {k32('WaitForSingleObjectEx')}
.wfse_trace:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    mov [rsp + 0x18], r8
    sub rsp, 0x38
    mov r9d, r8d
    mov r8d, edx
    mov rdx, rcx
    TRACE_DO lbl_wfse_in, 0
    mov rcx, [rsp + 0x40]
    mov edx, dword [rsp + 0x48]
    mov r8d, dword [rsp + 0x50]
    call {k32('WaitForSingleObjectEx')}
    mov dword [rsp + 0x28], eax
    call {k32('GetLastError')}
    mov dword [rsp + 0x30], eax
    mov edx, dword [rsp + 0x28]
    mov r8, [rsp + 0x40]
    mov r9d, dword [rsp + 0x30]
    TRACE_DO lbl_wfse_out, 0
    mov ecx, dword [rsp + 0x30]
    call {k32('SetLastError')}
    mov eax, dword [rsp + 0x28]
    add rsp, 0x38
    ret
align 16, db 0xcc

; ExitProcess(uExitCode)
ExitProcess:
    mov [rsp + 0x08], rcx
    sub rsp, 0x38
    mov edx, ecx
    xor r8d, r8d
    xor r9d, r9d
    TRACE_DO lbl_exit_in, 0
    mov ecx, dword [rsp + 0x40]
    add rsp, 0x38
    jmp {k32('ExitProcess')}
align 16, db 0xcc

; GetVolumeInformationByHandleW(...) -> SetLastError(ERROR_NOT_SUPPORTED); return FALSE
; Lets Go os.(*dirInfo).init keep FileFullDirectoryRestartInfo (15) -> FileFullDirectoryInfo (14).
GetVolumeInformationByHandleW:
    sub rsp, 0x28
    mov ecx, 50
    call {k32('SetLastError')}
    xor eax, eax
    add rsp, 0x28
    ret
align 16, db 0xcc

; GetFileInformationByHandleEx(hFile, FileInfoClass, lpFileInfo, dwBufSize)
; Implement directory enumeration classes 10/11 (FileIdBothDirectory*) and 14/15 (FileFullDirectory*)
; via ntdll!NtQueryDirectoryFile; delegate all other classes to pwrp_k32!GetFileInformationByHandleEx.
GetFileInformationByHandleEx:
    cmp edx, 14
    je .gfibhe_full
    cmp edx, 15
    je .gfibhe_full
    cmp edx, 10
    je .gfibhe_idboth
    cmp edx, 11
    je .gfibhe_idboth
    jmp {pwrp('GetFileInformationByHandleEx')}
.gfibhe_full:
    mov eax, 2
    jmp .gfibhe_dir
.gfibhe_idboth:
    mov eax, 37
.gfibhe_dir:
    mov [rsp + 0x08], rcx
    sub rsp, 0x78
    and edx, 1
    mov qword [rsp + 0x60], 0
    mov qword [rsp + 0x68], 0
    lea r11, [rsp + 0x60]
    mov [rsp + 0x20], r11
    mov [rsp + 0x28], r8
    mov r9d, r9d
    mov [rsp + 0x30], r9
    mov [rsp + 0x38], rax
    mov qword [rsp + 0x40], 0
    mov qword [rsp + 0x48], 0
    mov [rsp + 0x50], rdx
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    call {ntdll('NtQueryDirectoryFile')}
    cmp eax, 0x00000103
    jne .gfibhe_chk
    mov rcx, [rsp + 0x80]
    mov edx, 0xFFFFFFFF
    call {k32('WaitForSingleObject')}
    mov eax, dword [rsp + 0x60]
.gfibhe_chk:
    test eax, eax
    jnz .gfibhe_err
    mov eax, 1
    add rsp, 0x78
    ret
.gfibhe_err:
    mov ecx, eax
    call {ntdll('RtlNtStatusToDosError')}
    mov ecx, eax
    call {k32('SetLastError')}
    xor eax, eax
    add rsp, 0x78
    ret
align 16, db 0xcc

; SetFileInformationByHandle(hFile, FileInfoClass, lpFileInfo, dwBufSize)
; Implement NT 5.2-compatible file info setters via ntdll!NtSetInformationFile (pwrp_k32's XP fallback is a dummy FALSE stub).
; Supports FileBasicInfo(0)->4, FileDispositionInfo(4)->13, FileAllocationInfo(5)->19,
; FileEndOfFileInfo(6)->20 (Go os.OpenFile O_TRUNC / Ftruncate), and FileDispositionInfoEx(21)->13.
SetFileInformationByHandle:
    mov [rsp + 0x08], rcx
    sub rsp, 0x58
    test r8, r8
    jz .sfibh_einval
    cmp edx, 6
    je .sfibh_eof
    cmp edx, 0
    je .sfibh_basic
    cmp edx, 4
    je .sfibh_disp
    cmp edx, 5
    je .sfibh_alloc
    cmp edx, 21
    je .sfibh_dispex
.sfibh_einval:
    mov ecx, 87
    call {k32('SetLastError')}
    xor eax, eax
    add rsp, 0x58
    ret
.sfibh_eof:
    mov eax, 20
    jmp .sfibh_call
.sfibh_basic:
    mov eax, 4
    jmp .sfibh_call
.sfibh_disp:
    mov eax, 13
    jmp .sfibh_call
.sfibh_alloc:
    mov eax, 19
    jmp .sfibh_call
.sfibh_dispex:
    cmp r9d, 4
    jb .sfibh_einval
    mov eax, dword [r8]
    and eax, 1
    mov byte [rsp + 0x40], al
    lea r8, [rsp + 0x40]
    mov r9d, 1
    mov eax, 13
.sfibh_call:
    mov qword [rsp + 0x30], 0
    mov qword [rsp + 0x38], 0
    lea rdx, [rsp + 0x30]
    mov r9d, r9d
    mov [rsp + 0x20], rax
    call {ntdll('NtSetInformationFile')}
    cmp eax, 0x00000103
    jne .sfibh_chk
    mov rcx, [rsp + 0x60]
    mov edx, 0xFFFFFFFF
    call {k32('WaitForSingleObject')}
    mov eax, dword [rsp + 0x30]
.sfibh_chk:
    test eax, eax
    js .sfibh_err
    mov eax, 1
    add rsp, 0x58
    ret
.sfibh_err:
    mov ecx, eax
    call {ntdll('RtlNtStatusToDosError')}
    mov ecx, eax
    call {k32('SetLastError')}
    xor eax, eax
    add rsp, 0x58
    ret
align 16, db 0xcc

; _cpw_eq_ascii_ci(rcx=wstr, edx=wlen, r8=ascii_lower_z) -> eax (1=match, 0=no)
_cpw_eq_ascii_ci:
    xor eax, eax
.ceac_lp:
    movzx r9d, byte [r8]
    test r9d, r9d
    jz .ceac_end
    test edx, edx
    jz .ceac_no
    movzx r10d, word [rcx]
    cmp r10d, 'A'
    jb .ceac_lc
    cmp r10d, 'Z'
    ja .ceac_lc
    add r10d, 0x20
.ceac_lc:
    cmp r10d, r9d
    jne .ceac_no
    add rcx, 2
    inc r8
    dec edx
    jmp .ceac_lp
.ceac_end:
    test edx, edx
    jnz .ceac_no
    mov eax, 1
.ceac_no:
    ret
align 16, db 0xcc

; _cpw_is_powershell(rcx=lpApplicationName, rdx=lpCommandLine) -> eax (1=powershell/powershell.exe, 0=no)
_cpw_is_powershell:
    push rbx
    push rsi
    test rcx, rcx
    jz .ips_from_cmd
    cmp word [rcx], 0
    je .ips_from_cmd
    mov rbx, rcx
    mov rsi, rcx
.ips_app_end:
    cmp word [rsi], 0
    je .ips_have_span
    add rsi, 2
    jmp .ips_app_end
.ips_from_cmd:
    test rdx, rdx
    jz .ips_no
.ips_skip_ws:
    movzx eax, word [rdx]
    cmp eax, ' '
    je .ips_ws_n
    cmp eax, 9
    jne .ips_tok_st
.ips_ws_n:
    add rdx, 2
    jmp .ips_skip_ws
.ips_tok_st:
    test eax, eax
    jz .ips_no
    cmp eax, '"'
    jne .ips_unq
    add rdx, 2
    mov rbx, rdx
    mov rsi, rdx
.ips_q_lp:
    movzx eax, word [rsi]
    test eax, eax
    jz .ips_have_span
    cmp eax, '"'
    je .ips_have_span
    add rsi, 2
    jmp .ips_q_lp
.ips_unq:
    mov rbx, rdx
    mov rsi, rdx
.ips_u_lp:
    movzx eax, word [rsi]
    test eax, eax
    jz .ips_have_span
    cmp eax, ' '
    je .ips_have_span
    cmp eax, 9
    je .ips_have_span
    add rsi, 2
    jmp .ips_u_lp
.ips_have_span:
    mov r11, rbx
    mov rcx, rbx
.ips_sep_lp:
    cmp rcx, rsi
    jae .ips_chk_base
    movzx eax, word [rcx]
    cmp eax, 0x5C
    je .ips_sep_hit
    cmp eax, 0x2F
    jne .ips_sep_nxt
.ips_sep_hit:
    lea r11, [rcx + 2]
.ips_sep_nxt:
    add rcx, 2
    jmp .ips_sep_lp
.ips_chk_base:
    mov rax, rsi
    sub rax, r11
    shr rax, 1
    mov ebx, eax
    mov rcx, r11
    mov edx, ebx
    lea r8, [str_ps_exe_a]
    call _cpw_eq_ascii_ci
    test eax, eax
    jnz .ips_ret
    mov rcx, r11
    mov edx, ebx
    lea r8, [str_ps_a]
    call _cpw_eq_ascii_ci
    jmp .ips_ret
.ips_no:
    xor eax, eax
.ips_ret:
    pop rsi
    pop rbx
    ret
align 16, db 0xcc

; _cpw_find_ps_cmd(rcx=lpCommandLine) -> rax (ptr to -Command/-c token if eligible, else 0)
; Bails out if -InputFormat / -File already precedes -Command, or if -Command is followed by "-" (stdin mode).
_cpw_find_ps_cmd:
    push rbx
    push rsi
    push rdi
    test rcx, rcx
    jz .fpc_no
    mov rbx, rcx
    ; Skip argv[0]
.fpc_a0_ws:
    movzx eax, word [rbx]
    cmp eax, ' '
    je .fpc_a0_wsn
    cmp eax, 9
    jne .fpc_a0_st
.fpc_a0_wsn:
    add rbx, 2
    jmp .fpc_a0_ws
.fpc_a0_st:
    test eax, eax
    jz .fpc_no
    cmp eax, '"'
    jne .fpc_a0_unq
    add rbx, 2
.fpc_a0_q:
    movzx eax, word [rbx]
    test eax, eax
    jz .fpc_no
    add rbx, 2
    cmp eax, '"'
    jne .fpc_a0_q
    jmp .fpc_tok_lp
.fpc_a0_unq:
    movzx eax, word [rbx]
    test eax, eax
    jz .fpc_no
    cmp eax, ' '
    je .fpc_tok_lp
    cmp eax, 9
    je .fpc_tok_lp
    add rbx, 2
    jmp .fpc_a0_unq
.fpc_tok_lp:
    movzx eax, word [rbx]
    cmp eax, ' '
    je .fpc_wsn
    cmp eax, 9
    jne .fpc_tok_st
.fpc_wsn:
    add rbx, 2
    jmp .fpc_tok_lp
.fpc_tok_st:
    test eax, eax
    jz .fpc_no
    mov r11, rbx
    cmp eax, '"'
    jne .fpc_tok_unq
    add rbx, 2
    mov r10, rbx
.fpc_tok_q:
    movzx eax, word [rbx]
    test eax, eax
    jz .fpc_tok_q_eof
    cmp eax, 0x5C
    jne .fpc_tok_q_chk
    cmp word [rbx + 2], '"'
    jne .fpc_tok_q_chk
    add rbx, 4
    jmp .fpc_tok_q
.fpc_tok_q_chk:
    cmp eax, '"'
    je .fpc_tok_q_end
    add rbx, 2
    jmp .fpc_tok_q
.fpc_tok_q_end:
    mov r9, rbx
    add rbx, 2
    jmp .fpc_tok_have
.fpc_tok_q_eof:
    mov r9, rbx
    jmp .fpc_tok_have
.fpc_tok_unq:
    mov r10, rbx
.fpc_tok_scan:
    movzx eax, word [rbx]
    test eax, eax
    jz .fpc_tok_end
    cmp eax, ' '
    je .fpc_tok_end
    cmp eax, 9
    je .fpc_tok_end
    add rbx, 2
    jmp .fpc_tok_scan
.fpc_tok_end:
    mov r9, rbx
.fpc_tok_have:
    cmp r9, r10
    jbe .fpc_tok_lp
    movzx eax, word [r10]
    cmp eax, '-'
    je .fpc_is_flag
    cmp eax, '/'
    jne .fpc_tok_lp
.fpc_is_flag:
    lea rsi, [r10 + 2]
    mov rax, r9
    sub rax, rsi
    shr rax, 1
    mov edi, eax
    test edi, edi
    jz .fpc_tok_lp
    mov rcx, rsi
    mov edx, edi
    lea r8, [str_ps_if_a]
    call _cpw_eq_ascii_ci
    test eax, eax
    jnz .fpc_no
    mov rcx, rsi
    mov edx, edi
    lea r8, [str_ps_if2_a]
    call _cpw_eq_ascii_ci
    test eax, eax
    jnz .fpc_no
    mov rcx, rsi
    mov edx, edi
    lea r8, [str_ps_file_a]
    call _cpw_eq_ascii_ci
    test eax, eax
    jnz .fpc_no
    mov rcx, rsi
    mov edx, edi
    lea r8, [str_ps_f_a]
    call _cpw_eq_ascii_ci
    test eax, eax
    jnz .fpc_no
    mov rcx, rsi
    mov edx, edi
    lea r8, [str_ps_cmd_a]
    call _cpw_eq_ascii_ci
    test eax, eax
    jnz .fpc_found_cmd
    mov rcx, rsi
    mov edx, edi
    lea r8, [str_ps_c_a]
    call _cpw_eq_ascii_ci
    test eax, eax
    jnz .fpc_found_cmd
    mov rcx, rsi
    mov edx, edi
    lea r8, [str_ps_ecmd_a]
    call _cpw_eq_ascii_ci
    test eax, eax
    jnz .fpc_found_cmd
    mov rcx, rsi
    mov edx, edi
    lea r8, [str_ps_ec_a]
    call _cpw_eq_ascii_ci
    test eax, eax
    jnz .fpc_found_cmd
    mov rcx, rsi
    mov edx, edi
    lea r8, [str_ps_enc_a]
    call _cpw_eq_ascii_ci
    test eax, eax
    jz .fpc_tok_lp
.fpc_found_cmd:
    ; Verify command argument exists and is NOT "-" or "\"-\"" (stdin script mode)
    mov rdx, rbx
.fpc_arg_ws:
    movzx eax, word [rdx]
    cmp eax, ' '
    je .fpc_arg_wsn
    cmp eax, 9
    jne .fpc_arg_chk
.fpc_arg_wsn:
    add rdx, 2
    jmp .fpc_arg_ws
.fpc_arg_chk:
    test eax, eax
    jz .fpc_no
    cmp eax, '"'
    je .fpc_arg_chk_q
    cmp eax, '-'
    jne .fpc_ok
    movzx ecx, word [rdx + 2]
    test ecx, ecx
    jz .fpc_no
    cmp ecx, ' '
    je .fpc_no
    cmp ecx, 9
    je .fpc_no
    jmp .fpc_ok
.fpc_arg_chk_q:
    cmp word [rdx + 2], '-'
    jne .fpc_ok
    cmp word [rdx + 4], '"'
    jne .fpc_ok
    movzx ecx, word [rdx + 6]
    test ecx, ecx
    jz .fpc_no
    cmp ecx, ' '
    je .fpc_no
    cmp ecx, 9
    je .fpc_no
.fpc_ok:
    mov rax, r11
    jmp .fpc_ret
.fpc_no:
    xor eax, eax
.fpc_ret:
    pop rdi
    pop rsi
    pop rbx
    ret
align 16, db 0xcc

; CreateProcessW:
;   1) Strip Vista+ EXTENDED_STARTUPINFO_PRESENT (0x00080000) and clamp STARTUPINFOW.cb to 0x68 on NT 5.2.
;   2) For non-interactive Windows PowerShell 2.0 (-Command <arg>, arg != "-", no -InputFormat),
;      inject "-InputFormat None " and replace pipe hStdInput with inheritable NUL so PowerShell 2.0
;      (Microsoft Connect #572313) exits immediately instead of hanging forever on open stdin pipes.
CreateProcessW:
    test dword [rsp + 0x30], 0x00080000
    jnz .cpw_slow
    mov rax, [rsp + 0x48]
    test rax, rax
    jz .cpw_fast
    cmp dword [rax], 0x68
    ja .cpw_slow
    cmp dword [rsp + 0x28], 0
    je .cpw_fast
    test dword [rax + 0x3C], 0x00000100
    jnz .cpw_slow
.cpw_fast:
    jmp {k32('CreateProcessW')}
.cpw_slow:
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 0x110
    mov [rsp + 0xE8], rcx
    mov [rsp + 0xF0], rdx
    mov [rsp + 0xF8], r8
    mov [rsp + 0x100], r9
    mov qword [rsp + 0xD0], 0
    mov qword [rsp + 0xD8], 0
    mov qword [rsp + 0xE0], 0
    xor r12d, r12d
    mov rsi, [rsp + 0x190]
    test rsi, rsi
    jz .cpw_call
    lea rdi, [rsp + 0x50]
    mov r12, rdi
    xor r10d, r10d
.cpw_copy_si:
    mov rax, [rsi + r10]
    mov [rdi + r10], rax
    add r10, 8
    cmp r10, 0x68
    jb .cpw_copy_si
    cmp dword [rdi], 0x68
    jbe .cpw_chk_ps
    mov dword [rdi], 0x68
.cpw_chk_ps:
    cmp dword [rsp + 0x170], 0
    je .cpw_call
    test dword [r12 + 0x3C], 0x00000100
    jz .cpw_call
    mov rdx, [rsp + 0xF0]
    test rdx, rdx
    jz .cpw_call
    mov rcx, [r12 + 0x50]
    test rcx, rcx
    jz .cpw_call
    cmp rcx, -1
    je .cpw_call
    call {k32('GetFileType')}
    cmp eax, 3
    jne .cpw_call
    mov rcx, [rsp + 0xE8]
    mov rdx, [rsp + 0xF0]
    call _cpw_is_powershell
    test eax, eax
    jz .cpw_call
    mov rcx, [rsp + 0xF0]
    call _cpw_find_ps_cmd
    test rax, rax
    jz .cpw_call
    mov r13, rax
    mov rbx, [rsp + 0xF0]
    mov r14, r13
    sub r14, rbx
    mov rax, r13
.cpw_suf_len:
    cmp word [rax], 0
    je .cpw_suf_done
    add rax, 2
    jmp .cpw_suf_len
.cpw_suf_done:
    add rax, 2
    sub rax, r13
    mov r15, rax
    call {k32('GetProcessHeap')}
    test rax, rax
    jz .cpw_open_nul
    mov [rsp + 0xD0], rax
    mov rcx, rax
    xor edx, edx
    lea r8, [r14 + r15 + 36]
    call {k32('HeapAlloc')}
    test rax, rax
    jz .cpw_open_nul
    mov [rsp + 0xD8], rax
    mov [rsp + 0xF0], rax
    cld
    mov rdi, rax
    mov rsi, rbx
    mov rcx, r14
    rep movsb
    lea rsi, [str_ps_if_none_w]
    mov ecx, 36
    rep movsb
    mov rsi, r13
    mov rcx, r15
    rep movsb
.cpw_open_nul:
    mov dword [rsp + 0xB8], 24
    mov dword [rsp + 0xBC], 0
    mov qword [rsp + 0xC0], 0
    mov dword [rsp + 0xC8], 1
    mov dword [rsp + 0xCC], 0
    lea rcx, [str_nul_w]
    mov edx, 0x80000000
    mov r8d, 3
    lea r9, [rsp + 0xB8]
    mov dword [rsp + 0x20], 3
    mov dword [rsp + 0x28], 0x80
    mov qword [rsp + 0x30], 0
    call {k32('CreateFileW')}
    test rax, rax
    jz .cpw_call
    cmp rax, -1
    je .cpw_call
    mov [rsp + 0xE0], rax
    mov [r12 + 0x50], rax
.cpw_call:
    mov rax, [rsp + 0x170]
    mov [rsp + 0x20], rax
    mov eax, dword [rsp + 0x178]
    and eax, 0xFFF7FFFF
    mov [rsp + 0x28], rax
    mov rax, [rsp + 0x180]
    mov [rsp + 0x30], rax
    mov rax, [rsp + 0x188]
    mov [rsp + 0x38], rax
    mov [rsp + 0x40], r12
    mov rax, [rsp + 0x198]
    mov [rsp + 0x48], rax
    mov rcx, [rsp + 0xE8]
    mov rdx, [rsp + 0xF0]
    mov r8, [rsp + 0xF8]
    mov r9, [rsp + 0x100]
    call {k32('CreateProcessW')}
    mov dword [rsp + 0x108], eax
    call {k32('GetLastError')}
    mov dword [rsp + 0x10C], eax
    mov rcx, [rsp + 0xE0]
    test rcx, rcx
    jz .cpw_free_cmd
    call {k32('CloseHandle')}
.cpw_free_cmd:
    mov r8, [rsp + 0xD8]
    test r8, r8
    jz .cpw_rest_err
    mov rcx, [rsp + 0xD0]
    xor edx, edx
    call {k32('HeapFree')}
.cpw_rest_err:
    mov ecx, dword [rsp + 0x10C]
    call {k32('SetLastError')}
    mov eax, dword [rsp + 0x108]
    add rsp, 0x110
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
align 16, db 0xcc

; CreateProcessA: strip Vista+ EXTENDED_STARTUPINFO_PRESENT (0x00080000) and clamp STARTUPINFOA.cb to 0x68.
CreateProcessA:
    test dword [rsp + 0x30], 0x00080000
    jnz .cpa_sanitize
    mov rax, [rsp + 0x48]
    test rax, rax
    jz .cpa_fast
    cmp dword [rax], 0x68
    ja .cpa_sanitize
.cpa_fast:
    jmp {k32('CreateProcessA')}
.cpa_sanitize:
    push rsi
    push rdi
    sub rsp, 0xC8
    mov rax, [rsp + 0x100]
    mov [rsp + 0x20], rax
    mov eax, dword [rsp + 0x108]
    and eax, 0xFFF7FFFF
    mov [rsp + 0x28], rax
    mov rax, [rsp + 0x110]
    mov [rsp + 0x30], rax
    mov rax, [rsp + 0x118]
    mov [rsp + 0x38], rax
    mov rax, [rsp + 0x128]
    mov [rsp + 0x48], rax
    mov rsi, [rsp + 0x120]
    test rsi, rsi
    jz .cpa_si_null
    lea rdi, [rsp + 0x50]
    mov [rsp + 0x40], rdi
    xor r10d, r10d
.cpa_copy_si:
    mov rax, [rsi + r10]
    mov [rdi + r10], rax
    add r10, 8
    cmp r10, 0x68
    jb .cpa_copy_si
    cmp dword [rdi], 0x68
    jbe .cpa_si_ready
    mov dword [rdi], 0x68
    jmp .cpa_si_ready
.cpa_si_null:
    mov qword [rsp + 0x40], 0
.cpa_si_ready:
    call {k32('CreateProcessA')}
    add rsp, 0xC8
    pop rdi
    pop rsi
    ret
align 16, db 0xcc

; SetConsoleMode(hConsoleHandle, dwMode)
; On NT 5.2, retry without Win10 VT flags (0x0200 input first, then 0x001C output) on ERROR_INVALID_PARAMETER (87).
; Track requested DISABLE_NEWLINE_AUTO_RETURN (0x0008) for console output handles in OFF_VT_NO_LF_CR.
SetConsoleMode:
    mov [rsp + 0x08], rcx
    mov [rsp + 0x10], rdx
    sub rsp, 0x58
    mov dword [rsp + 0x3C], edx
    call {k32('SetConsoleMode')}
    test eax, eax
    jnz .scm_ok
    call {k32('GetLastError')}
    mov dword [rsp + 0x38], eax
    cmp eax, 87
    jne .scm_fail
    mov edx, dword [rsp + 0x3C]
    test edx, 0x0200
    jz .scm_try_out
    and edx, 0xFFFFFDFF
    mov dword [rsp + 0x3C], edx
    mov rcx, [rsp + 0x60]
    call {k32('SetConsoleMode')}
    test eax, eax
    jnz .scm_ok
    call {k32('GetLastError')}
    mov dword [rsp + 0x38], eax
    cmp eax, 87
    jne .scm_fail
    mov edx, dword [rsp + 0x3C]
.scm_try_out:
    test edx, 0x001C
    jz .scm_fail
    and edx, 0xFFFFFFE3
    mov rcx, [rsp + 0x60]
    call {k32('SetConsoleMode')}
    test eax, eax
    jnz .scm_ok
    call {k32('GetLastError')}
    mov dword [rsp + 0x38], eax
.scm_fail:
    mov ecx, dword [rsp + 0x38]
    call {k32('SetLastError')}
    xor eax, eax
    jmp .scm_ret
.scm_ok:
    call {k32('GetLastError')}
    mov dword [rsp + 0x38], eax
    mov rcx, [rsp + 0x60]
    lea rdx, [rsp + 0x20]
    call {k32('GetConsoleScreenBufferInfo')}
    test eax, eax
    jz .scm_ok_in
    mov edx, dword [rsp + 0x68]
    mov eax, edx
    and eax, 0x001C
    lea r10, {data_ref(OFF_VT_OUT_MODE)}
    mov dword [r10], eax
    shr edx, 3
    and edx, 1
    lea r10, {data_ref(OFF_VT_NO_LF_CR)}
    mov dword [r10], edx
    jmp .scm_ok_rest
.scm_ok_in:
    mov edx, dword [rsp + 0x68]
    and edx, 0x0200
    lea r10, {data_ref(OFF_VT_IN_MODE)}
    mov dword [r10], edx
.scm_ok_rest:
    mov ecx, dword [rsp + 0x38]
    call {k32('SetLastError')}
    mov eax, 1
.scm_ret:
    add rsp, 0x58
    ret

align 4, db 0xcc
_ll_rules:
    dd str_pat_rt       - _text_base, str_k32_xp64_w - _text_base, str_k32_xp64_a - _text_base, 1
    dd str_pat_bcprim_d - _text_base, str_p_cryptp_w - _text_base, str_p_cryptp_a - _text_base, 0
    dd str_pat_bcprim   - _text_base, str_p_cryptp_w - _text_base, str_p_cryptp_a - _text_base, 0
    dd str_pat_bcrypt_d - _text_base, str_bcrypt_w   - _text_base, str_bcrypt_a   - _text_base, 0
    dd str_pat_bcrypt   - _text_base, str_bcrypt_w   - _text_base, str_bcrypt_a   - _text_base, 0
    dd str_pat_ncrypt_d - _text_base, str_ncrypt_w   - _text_base, str_ncrypt_a   - _text_base, 0
    dd str_pat_ncrypt   - _text_base, str_ncrypt_w   - _text_base, str_ncrypt_a   - _text_base, 0
    dd 0, 0, 0, 0

str_trace_path:   db "C:\\AgyCLI\\k32_trace.log", 0
str_trace_rel:    db "k32_trace.log", 0

lbl_werg:         db "WERG", 0
lbl_sddd:         db "SDDD", 0
lbl_cncl:         db "CNCL", 0
lbl_syml:         db "SYML", 0
lbl_fail:         db "FAIL", 0
lbl_cwte_in:      db "CWTE>", 0
lbl_cwte_out:     db "CWTE<", 0
lbl_scvs_in:      db "SCVS>", 0
lbl_scvs_out:     db "SCVS<", 0
lbl_woa_in:       db "WOA>", 0
lbl_woa_out:      db "WOA<", 0
lbl_gqcs_in:      db "GQCSE>", 0
lbl_gqcs_out:     db "GQCSE<", 0
lbl_gqcs_bad:     db "GQCSE!", 0
lbl_llw_in:       db "LLW>", 0
lbl_llw_out:      db "LLW<", 0
lbl_lla_in:       db "LLA>", 0
lbl_lla_out:      db "LLA<", 0
lbl_gpa_in:       db "GPA>", 0
lbl_gpa_out:      db "GPA<", 0
lbl_gcm_in:       db "GCM>", 0
lbl_gcm_out:      db "GCM<", 0
lbl_rcw_in:       db "RCW>", 0
lbl_rcw_out:      db "RCW<", 0
lbl_cfw_in:       db "CFW>", 0
lbl_cfw_out:      db "CFW<", 0
lbl_rf_in:        db "RF>", 0
lbl_rf_out:       db "RF<", 0
lbl_wcw_in:       db "WCW>", 0
lbl_wcw_out:      db "WCW<", 0
lbl_cwta_in:      db "CWTA>", 0
lbl_cwta_out:     db "CWTA<", 0
lbl_swt_in:       db "SWT>", 0
lbl_swt_out:      db "SWT<", 0
lbl_wfmo_in:      db "WFMO>", 0
lbl_wfmo_out:     db "WFMO<", 0
lbl_wfso_in:      db "WFSO>", 0
lbl_wfso_out:     db "WFSO<", 0
lbl_wfse_in:      db "WFSE>", 0
lbl_wfse_out:     db "WFSE<", 0
lbl_exit_in:      db "EXIT>", 0

str_pat_rt:       db "api-ms-win-core-realtime-", 0
str_pat_bcprim_d: db "bcryptprimitives.dll", 0
str_pat_bcprim:   db "bcryptprimitives", 0
str_pat_bcrypt_d: db "bcrypt.dll", 0
str_pat_bcrypt:   db "bcrypt", 0
str_pat_ncrypt_d: db "ncrypt.dll", 0
str_pat_ncrypt:   db "ncrypt", 0
str_wsa_prefix:   db "WSASocket", 0

str_k32_xp64_a:   db "k32_xp64.dll", 0
str_p_cryptp_a:   db "p_cryptp.dll", 0
str_bcrypt_a:     db "bcrypt.dll", 0
str_ncrypt_a:     db "ncrypt.dll", 0
str_env_conemu:   db "ConEmuANSI", 0
str_env_novt:     db "AGY_XP_NO_VT", 0
str_ps_exe_a:     db "powershell.exe", 0
str_ps_a:         db "powershell", 0
str_ps_cmd_a:     db "command", 0
str_ps_c_a:       db "c", 0
str_ps_ecmd_a:    db "encodedcommand", 0
str_ps_ec_a:      db "ec", 0
str_ps_enc_a:     db "enc", 0
str_ps_if_a:      db "inputformat", 0
str_ps_if2_a:     db "inputf", 0
str_ps_file_a:    db "file", 0
str_ps_f_a:       db "f", 0

; ANSI 0..15 -> Win32 Console VGA color (B=1, G=2, R=4, I=8)
_vt_ansi16:       db 0, 4, 2, 6, 1, 5, 3, 7, 8, 12, 10, 14, 9, 13, 11, 15
_vt_cube6:        db 0, 95, 135, 175, 215, 255
_vt_spin4:        db '|', '/', '-', 0x5C
; Default Windows XP cmd.exe 16-color VGA palette (indexed by Win32 color 0..15: R, G, B)
_vt_vga_pal:
    db   0,   0,   0
    db   0,   0, 128
    db   0, 128,   0
    db   0, 128, 128
    db 128,   0,   0
    db 128,   0, 128
    db 128, 128,   0
    db 192, 192, 192
    db 128, 128, 128
    db   0,   0, 255
    db   0, 255,   0
    db   0, 255, 255
    db 255,   0,   0
    db 255,   0, 255
    db 255, 255,   0
    db 255, 255, 255

align 2, db 0
; XP cmd.exe font-safe Unicode glyph fallback pairs (src WCHAR, dst WCHAR; 0,0 terminated)
_vt_glyph_map:
    dw 0x256D, 0x250C, 0x256E, 0x2510, 0x256F, 0x2518, 0x2570, 0x2514
    dw 0x2501, 0x2500, 0x2503, 0x2502, 0x2504, 0x2500, 0x2505, 0x2500
    dw 0x2506, 0x2502, 0x2507, 0x2502, 0x2508, 0x2500, 0x2509, 0x2500
    dw 0x250A, 0x2502, 0x250B, 0x2502, 0x254C, 0x2500, 0x254D, 0x2500
    dw 0x254E, 0x2502, 0x254F, 0x2502, 0x2574, 0x2500, 0x2575, 0x2502
    dw 0x2576, 0x2500, 0x2577, 0x2502, 0x2578, 0x2500, 0x2579, 0x2502
    dw 0x257A, 0x2500, 0x257B, 0x2502
    dw 0x2581, 0x2584, 0x2582, 0x2584, 0x2583, 0x2584
    dw 0x2585, 0x2588, 0x2586, 0x2588, 0x2587, 0x2588
    dw 0x2589, 0x2588, 0x258A, 0x2588, 0x258B, 0x2588
    dw 0x258D, 0x2502, 0x258E, 0x2502, 0x258F, 0x2502
    dw 0x2010, '-',    0x2011, '-',    0x2012, '-',    0x2013, '-',    0x2014, '-',    0x2026, '.'
    dw 0x2018, 0x27,   0x2019, 0x27,   0x201A, ',',    0x201C, '"',    0x201D, '"',    0x201E, '"'
    dw 0x2020, '+',    0x2032, 0x27,   0x2033, '"',    0x203E, '-',    0x2044, '/',    0xFFFD, '?'
    dw 0x2022, 0x00B7, 0x2219, 0x00B7, 0x25CF, 0x00B7, 0x25C9, '*',    0x25AA, 0x00B7, 0x25A0, 0x2588
    dw 0x25A1, 'o',    0x25CB, 'o',    0x25CC, 'o',    0x25E6, 'o'
    dw 0x276F, '>',    0x25B8, '>',    0x25B9, '>',    0x25B6, '>',    0x25BA, '>',    0x25BB, '>',    0x203A, '>',    0x2192, '>',    0x21D2, '>',    0x279C, '>',    0x21B3, '>'
    dw 0x276E, '<',    0x25C2, '<',    0x25C3, '<',    0x25C0, '<',    0x25C4, '<',    0x25C5, '<',    0x2039, '<',    0x2190, '<',    0x21D0, '<',    0x232B, '<',    0x23CE, '<',    0x21B5, '<',    0x21A9, '<'
    dw 0x2191, '^',    0x21D1, '^',    0x25B2, '^',    0x25B4, '^',    0x25B5, '^'
    dw 0x2193, 'v',    0x21D3, 'v',    0x25BC, 'v',    0x25BD, 'v',    0x25BE, 'v'
    dw 0x2194, '=',    0x21D4, '='
    dw 0x2713, '+',    0x2714, '+',    0x2715, 'x',    0x2717, 'x',    0x2718, 'x',    0x22A0, 'x'
    dw 0x23BF, '*',    0x2217, '*',    0x265B, '*',    0x2726, '*',    0x2727, '*',    0x2605, '*',    0x2606, '*',    0x25C6, '*',    0x25C7, '*'
    dw 0x273B, '*',    0x2733, '*',    0x273D, '*',    0x2722, '*',    0x2736, '*',    0x2745, '*',    0x2746, '*'
    dw 0x2699, '*',    0x27F3, '*',    0x2318, '*',    0x26A0, '!',    0x26C1, '#',    0x22EE, ':',    0x22EF, '.'
    dw 0x25D0, '|',    0x25D1, '/',    0x25D2, '-',    0x25D3, 0x5C
    dw 0, 0

align 2, db 0
str_k32_xp64_w:   dw 'k','3','2','_','x','p','6','4','.','d','l','l',0
align 2, db 0
str_p_cryptp_w:   dw 'p','_','c','r','y','p','t','p','.','d','l','l',0
align 2, db 0
str_bcrypt_w:     dw 'b','c','r','y','p','t','.','d','l','l',0
align 2, db 0
str_ncrypt_w:     dw 'n','c','r','y','p','t','.','d','l','l',0
align 2, db 0
str_nul_w:        dw 'N','U','L',0
align 2, db 0
str_ps_if_none_w: dw '-','I','n','p','u','t','F','o','r','m','a','t',' ','N','o','n','e',' ',0
"""
        return assemble_nasm_with_exports(src, local_export_names)

    k32_imports = [
        (
            "KERNEL32.dll",
            [
                "SetErrorMode",
                "GetLastError",
                "GetCurrentThreadId",
                "CreateFileA",
                "GetFileSize",
                "WriteFile",
                "CloseHandle",
                "OutputDebugStringA",
                "CancelIo",
                "SetLastError",
                "GetCurrentProcess",
                "TerminateProcess",
                "ExitProcess",
                "QueryPerformanceFrequency",
                "QueryPerformanceCounter",
                "CreateWaitableTimerW",
                "GetQueuedCompletionStatus",
                "InitializeCriticalSectionAndSpinCount",
                "GetConsoleMode",
                "ReadConsoleW",
                "CreateFileW",
                "ReadFile",
                "WriteConsoleW",
                "CreateWaitableTimerA",
                "SetWaitableTimer",
                "WaitForMultipleObjects",
                "WaitForSingleObject",
                "WaitForSingleObjectEx",
                "SetConsoleMode",
                "PeekConsoleInputW",
                "ReadConsoleInputW",
                "PeekConsoleInputA",
                "ReadConsoleInputA",
                "WriteConsoleA",
                "GetConsoleScreenBufferInfo",
                "FlushConsoleInputBuffer",
                "CreateProcessW",
                "CreateProcessA",
                "GetEnvironmentVariableA",
                "SetConsoleTextAttribute",
                "SetConsoleCursorPosition",
                "FillConsoleOutputCharacterW",
                "FillConsoleOutputAttribute",
                "GetConsoleCursorInfo",
                "SetConsoleCursorInfo",
                "ScrollConsoleScreenBufferW",
                "Sleep",
                "GetFileType",
                "GetProcessHeap",
                "HeapAlloc",
                "HeapFree",
            ],
        ),
        (
            "pwrp_k32.dll",
            [
                "LoadLibraryExW",
                "LoadLibraryExA",
                "SleepConditionVariableSRW",
                "WaitOnAddress",
                "GetProcAddress",
                "GetFileInformationByHandleEx",
            ],
        ),
        (
            "ntdll.dll",
            [
                "NtQueryDirectoryFile",
                "NtSetInformationFile",
                "RtlNtStatusToDosError",
            ],
        ),
    ]
    build_pe64_dll(
        "k32_xp64.dll",
        k32_imports,
        forward_exports,
        make_asm,
        out_path,
        image_base=0x181100000,
        data_size=0x15000,
    )


def patch_agy_exe(src_path: Path, dst_path: Path) -> None:
    """Apply minimal in-place NT 5.2 / k32_xp64.dll / p_s232.dll patches to agy.exe."""
    data = bytearray(src_path.read_bytes())

    # 1. Verify PE headers and OS/Subsystem = 5.2; clear Entry 4 Security Directory.
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe_off : pe_off + 4] == b"PE\x00\x00"
    opt_off = pe_off + 24
    struct.pack_into("<HHHH", data, opt_off + 40, 5, 2, 0, 0)
    struct.pack_into("<HH", data, opt_off + 48, 5, 2)
    dd_off = opt_off + 112
    struct.pack_into("<II", data, dd_off + 4 * 8, 0, 0)

    # 2. In-place exact-length DLL name replacements in outer PE only (< 0xdf3c63c).
    replacements: list[tuple[int, bytes, bytes]] = [
        (0x0CC2D01F, b"KERNEL32.dll\x00", b"k32_xp64.dll\x00"),
        (0x0CB0CBB8, "kernel32.dll".encode("utf-16le"), "k32_xp64.dll".encode("utf-16le")),
        (0x04A154D8, b"kernel32.dll", b"k32_xp64.dll"),
        (0x0CB33048, b"kernel32.dll\x00", b"k32_xp64.dll\x00"),
        (0x049DDB45, b"ws2_32.dll", b"p_s232.dll"),
        # Keep windows.(*LazyDLL).Load's inlined "kernel32.dll" guard aligned with modkernel32.Name
        # ("k32_xp64.dll") so modkernel32.Load() never recurses via loadLibraryEx -> AddDllDirectory.
        (0x00434CBB, b"kernel32", b"k32_xp64"),
    ]
    for off, old, new in replacements:
        assert len(old) == len(new), f"Length mismatch at {hex(off)}"
        actual = bytes(data[off : off + len(old)])
        assert actual in (old, new), f"Mismatch at {hex(off)}: expected {old!r} or {new!r}, got {actual!r}"
        data[off : off + len(new)] = new

    # 3. Update PE CheckSum.
    csum = compute_pe_checksum(data)
    struct.pack_into("<I", data, opt_off + 64, csum)
    dst_path.write_bytes(data)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if "--k32-only" in sys.argv[1:]:
        build_k32_xp64_dll(OUT_DIR / "k32_xp64.dll")
        print(f"Rebuilt {OUT_DIR / 'k32_xp64.dll'}")
        return

    build_bcrypt_dll(OUT_DIR / "bcrypt.dll")
    build_ncrypt_dll(OUT_DIR / "ncrypt.dll")
    build_k32_xp64_dll(OUT_DIR / "k32_xp64.dll")

    wrapper_dlls = [
        "pwrp_k32.dll",
        "p_cryptp.dll",
        "p_iphlpa.dll",
        "p_advp32.dll",
        "p_s232.dll",
        "p_cry32.dll",
        "p_usren.dll",
        "p_powrpf.dll",
        "p_dwma.dll",
        "p_dnsa.dll",
    ]
    for dll in wrapper_dlls:
        dst_dll = OUT_DIR / dll
        src_dll = SUPERMIUM_DIR / dll
        if not dst_dll.exists() and src_dll.exists():
            shutil.copy2(src_dll, dst_dll)
        else:
            assert dst_dll.exists(), f"Missing wrapper DLL {dst_dll}"

    out_agy = OUT_DIR / "agy.exe"
    if out_agy.exists():
        patch_agy_exe(out_agy, out_agy)
    elif SOURCE_AGY.exists():
        patch_agy_exe(SOURCE_AGY, out_agy)
    else:
        raise FileNotFoundError(f"Missing {out_agy} and {SOURCE_AGY}")
    (OUT_DIR / "agy.exe.local").write_bytes(b"")
    print(f"Built XP x64 bundle in {OUT_DIR}")


if __name__ == "__main__":
    main()
