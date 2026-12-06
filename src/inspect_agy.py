#!/usr/bin/env python3
"""Inspect agy.exe inittasks[620..645], log/lang/osinit/main functions, and IAT call sites."""

from pathlib import Path
import re
import struct
import subprocess
import sys

EXE_PATH = (
    sys.argv[1]
    if len(sys.argv) > 1
    else str(Path(__file__).resolve().parent.parent / "dist" / "agy.exe")
)
exe = open(EXE_PATH, "rb").read()

pe_off = struct.unpack_from("<I", exe, 0x3C)[0]
nsec = struct.unpack_from("<H", exe, pe_off + 6)[0]
opthdr = struct.unpack_from("<H", exe, pe_off + 20)[0]
imgbase = struct.unpack_from("<Q", exe, pe_off + 24 + 24)[0]
sec_off = pe_off + 24 + opthdr

secs = []
for i in range(nsec):
    s = exe[sec_off + i * 40 : sec_off + (i + 1) * 40]
    name = s[:8].rstrip(b"\x00").decode(errors="replace")
    vsz, va, rsz, rptr = struct.unpack_from("<IIII", s, 8)
    secs.append((name, va, vsz, rptr, rsz))


def va_to_off(va: int) -> int | None:
    rva = va - imgbase
    for _, sva, vsz, rp, rs in secs:
        if sva <= rva < sva + max(vsz, rs):
            off = rp + (rva - sva)
            if off < rp + rs:
                return off
    return None


pcln_off = exe.find(b"\xf1\xff\xff\xff\x00\x00\x01\x08")
nfunc, _ = struct.unpack_from("<QQ", exe, pcln_off + 8)
text_start, funcname_off, _, _, _, pcln_tbl_off = struct.unpack_from("<QQQQQQ", exe, pcln_off + 24)
ftab_base = pcln_off + pcln_tbl_off
funcname_base = pcln_off + funcname_off

entries = []
for i in range(nfunc):
    entry_off = struct.unpack_from("<I", exe, ftab_base + i * 8)[0]
    info_off = struct.unpack_from("<I", exe, ftab_base + i * 8 + 4)[0]
    name_off = struct.unpack_from("<i", exe, ftab_base + info_off + 4)[0]
    end = exe.find(b"\x00", funcname_base + name_off)
    name = exe[funcname_base + name_off : end].decode("utf-8", errors="replace")
    va = (text_start if text_start else imgbase + 0x1000) + entry_off
    entries.append((va, name))

entries.sort()
vas = [v for v, _ in entries]
by_va = {va: name for va, name in entries}


def sym_for(va: int) -> str:
    import bisect
    idx = bisect.bisect_right(vas, va) - 1
    if idx >= 0:
        bva, nm = entries[idx]
        if va - bva < 0x10000:
            return nm if va == bva else f"{nm}+0x{va-bva:x}"
    return hex(va)


# 1. Inspect inittasks at 0x14cd02be0 (count 0x454)
inittasks_off = va_to_off(0x14CD02BE0)
print("=== inittasks[620..640] ===")
for idx in range(620, 642):
    tva = struct.unpack_from("<Q", exe, inittasks_off + idx * 8)[0]
    toff = va_to_off(tva)
    state, nfns = struct.unpack_from("<II", exe, toff)
    fns = []
    for k in range(nfns):
        fva = struct.unpack_from("<Q", exe, toff + 8 + k * 8)[0]
        fns.append(f"{by_va.get(fva, hex(fva))}@{hex(fva)}")
    print(f"[{idx}] state={state} nfns={nfns}:")
    for fn_s in fns:
        print(f"    {fn_s}")

# 2. Check static IAT entries and find RIP-relative references in .text
iat_out = subprocess.check_output(
    ["objdump", "-p", EXE_PATH], env={"LC_ALL": "C"}, text=True, errors="replace"
)
watch = {
    "AcquireSRWLockExclusive",
    "CreateEventA",
    "CreateFileA",
    "CreateFileW",
    "CreateSemaphoreA",
    "CreateThread",
    "CreateWaitableTimerA",
    "CreateWaitableTimerExW",
    "FlushFileBuffers",
    "GetConsoleMode",
    "GetQueuedCompletionStatusEx",
    "GetStdHandle",
    "LockFileEx",
    "PostQueuedCompletionStatus",
    "ReadConsoleW",
    "ReadFile",
    "ReleaseSRWLockExclusive",
    "ResumeThread",
    "SetWaitableTimer",
    "Sleep",
    "SleepConditionVariableSRW",
    "SuspendThread",
    "WaitForMultipleObjects",
    "WaitForSingleObject",
    "WaitForSingleObjectEx",
    "WakeAllConditionVariable",
    "WakeConditionVariable",
    "WriteConsoleW",
    "WriteFile",
}
iat_slots = {}
in_imp = False
cur_dll = None
for line in iat_out.splitlines():
    if "The Import Tables" in line:
        in_imp = True
        continue
    if in_imp and line.startswith("The "):
        break
    if in_imp:
        m = re.search(r"DLL Name:\s+(\S+)", line)
        if m:
            cur_dll = m.group(1)
        elif cur_dll and line.startswith("\t"):
            parts = line.split()
            if len(parts) >= 4 and parts[3] != "Member-Name":
                vma = imgbase + int(parts[0], 16)
                sym = parts[3]
                if sym in watch:
                    iat_slots[vma] = f"{cur_dll}!{sym}"

print("\n=== Static IAT callers in .text ===")
text_va_start = imgbase + secs[0][1]
text_rp = secs[0][3]
text_rs = secs[0][2]
text = exe[text_rp : text_rp + text_rs]
hits = {}
# Scan for RIP-relative memory accesses (modrm 00 xxx 101 -> xx 05/0d/15/1d/25/2d/35/3d):
# specifically CALL [rip+disp32] (ff 15), JMP [rip+disp32] (ff 25), MOV reg, [rip+disp32] (48 8b 05/0d/15/1d/25/2d/35/3d or 4c 8b ...)
for i in range(len(text) - 7):
    b0, b1 = text[i], text[i + 1]
    if b0 == 0xFF and b1 in (0x15, 0x25):
        disp = struct.unpack_from("<i", text, i + 2)[0]
        target = text_va_start + i + 6 + disp
        if target in iat_slots:
            hits.setdefault(iat_slots[target], []).append((text_va_start + i, "call/jmp"))
    elif b0 in (0x48, 0x4C) and b1 == 0x8B and (text[i + 2] & 0xC7) == 0x05:
        disp = struct.unpack_from("<i", text, i + 3)[0]
        target = text_va_start + i + 7 + disp
        if target in iat_slots:
            hits.setdefault(iat_slots[target], []).append((text_va_start + i, "mov"))

for api in sorted(hits):
    callers = [f"{sym_for(va)}@{hex(va)}({kind})" for va, kind in hits[api]]
    print(f"{api} ({len(callers)}): {', '.join(callers[:12])}" + (" ..." if len(callers) > 12 else ""))
