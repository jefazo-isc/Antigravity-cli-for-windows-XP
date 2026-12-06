#!/usr/bin/env python3
"""Build a standalone, zero-CRT Windows XP x64 (NT 5.2) powershell.exe shim.

Translates `powershell.exe [-NoProfile ...] -Command "<cmd>"` into
`%COMSPEC% /d /s /c "<cleaned_cmd>"`, stripping agy.exe's PowerShell UTF-8
and DefaultWebProxy preambles before handing the command to cmd.exe.
"""

from pathlib import Path
import struct
import subprocess
import sys
import tempfile

FILE_ALIGN = 0x200
SECTION_ALIGN = 0x1000
IMAGE_BASE = 0x140000000


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def compute_pe_checksum(data: bytes, csum_off: int) -> int:
    s = 0
    n = len(data)
    for i in range(0, n, 2):
        if i == csum_off or i == csum_off + 2:
            continue
        w = struct.unpack_from("<H", data, i)[0] if i + 1 < n else data[i]
        s += w
        s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return (s + n) & 0xFFFFFFFF


def assemble_nasm(src: str) -> bytes:
    with tempfile.TemporaryDirectory() as td:
        p_asm = Path(td) / "shim.asm"
        p_bin = Path(td) / "shim.bin"
        p_asm.write_text(src, encoding="utf-8")
        res = subprocess.run(
            ["nasm", "-f", "bin", "-o", str(p_bin), str(p_asm)],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"NASM failed:\n{res.stderr}\n{res.stdout}")
        return p_bin.read_bytes()


def build_rdata(rva_rdata: int, imports: list[tuple[str, list[str]]]):
    rdata = bytearray()
    iat_map: dict[tuple[str, str], int] = {}

    # 1. IAT thunks (QWORD per import + NULL terminator per DLL)
    iat_rva = rva_rdata
    iat_offsets: list[int] = []
    for dll, syms in imports:
        iat_offsets.append(len(rdata))
        for sym in syms:
            iat_map[(dll, sym)] = len(rdata)
            rdata.extend(b"\x00" * 8)
        rdata.extend(b"\x00" * 8)
    iat_size = len(rdata)

    # 2. Import Directory Table
    idata_rva = rva_rdata + len(rdata)
    idata_off = len(rdata)
    idata_size = (len(imports) + 1) * 20
    rdata.extend(b"\x00" * idata_size)

    # 3. ILT thunks + Hint/Name entries + DLL names
    for idx, (dll, syms) in enumerate(imports):
        ilt_off = len(rdata)
        rdata.extend(b"\x00" * ((len(syms) + 1) * 8))

        dll_name_rva = rva_rdata + len(rdata)
        rdata.extend(dll.encode("ascii") + b"\x00")
        if len(rdata) & 1:
            rdata.append(0)

        for s_idx, sym in enumerate(syms):
            if len(rdata) & 1:
                rdata.append(0)
            hn_rva = rva_rdata + len(rdata)
            rdata.extend(struct.pack("<H", 0) + sym.encode("ascii") + b"\x00")
            struct.pack_into("<Q", rdata, ilt_off + s_idx * 8, hn_rva)
            struct.pack_into("<Q", rdata, iat_offsets[idx] + s_idx * 8, hn_rva)

        struct.pack_into(
            "<IIIII",
            rdata,
            idata_off + idx * 20,
            rva_rdata + ilt_off,
            0,
            0,
            dll_name_rva,
            rva_rdata + iat_offsets[idx],
        )

    return bytes(rdata), iat_map, iat_rva, iat_size, idata_rva, idata_size


def make_utf16le_db(s: str) -> str:
    bs = (s + "\x00").encode("utf-16le")
    return "db " + ", ".join(f"0x{b:02x}" for b in bs)


def make_asm(text_rva: int, rdata_rva: int, iat_map: dict[tuple[str, str], int]) -> bytes:
    def imp(dll: str, sym: str) -> str:
        rva = rdata_rva + iat_map[(dll, sym)]
        return f"qword [_text_base + (0x{rva:x} - 0x{text_rva:x})]"

    k32 = lambda s: imp("KERNEL32.dll", s)
    sh32 = lambda s: imp("SHELL32.dll", s)

    src = f"""
bits 64
default rel
org 0x{text_rva:x}

_text_base:

; Entry point: _start (no CRT, Windows x64 CUI)
; Stack layout inside _start (after sub rsp, 0x568):
;   [rsp + 0x00 .. 0x57]: call shadow space + CreateProcessW stack args (10 args)
;   [rsp + 0x58 .. 0x5F]: int argc (DWORD at 0x58), DWORD exit_code (0x5C)
;   [rsp + 0x60 .. 0x67]: LPWSTR *argv
;   [rsp + 0x68 .. 0x6F]: HANDLE hHeap
;   [rsp + 0x70 .. 0x77]: LPWSTR raw_cmd
;   [rsp + 0x78 .. 0x7F]: LPWSTR final_cmd
;   [rsp + 0x80 .. 0xE7]: STARTUPINFOW si (104 = 0x68 bytes)
;   [rsp + 0xE8 .. 0xFF]: PROCESS_INFORMATION pi (24 = 0x18 bytes)
;   [rsp + 0x100 .. 0x51F]: WCHAR comspec[528] (1056 bytes)
;   Total sub rsp = 0x568 (entry RSP = 16k+8 -> 16k+8 - 0x568 = 16-byte aligned!)

_start:
    sub rsp, 0x568

    call {k32('GetProcessHeap')}
    mov [rsp + 0x68], rax

    call {k32('GetCommandLineW')}
    mov rcx, rax
    lea rdx, [rsp + 0x58]
    call {sh32('CommandLineToArgvW')}
    mov [rsp + 0x60], rax
    test rax, rax
    jz .launch_interactive

    mov r12d, dword [rsp + 0x58]    ; r12d = argc
    cmp r12d, 1
    jle .launch_interactive

    ; Scan argv[1..argc-1] for -Command / -c (case-insensitive)
    mov r13, rax                    ; r13 = argv
    mov ebx, 1                      ; i = 1
    mov r14d, -1                    ; first positional arg fallback
.scan_argv:
    cmp ebx, r12d
    jge .scan_done
    mov rcx, [r13 + rbx * 8]
    ; Check -Command
    lea rdx, [wstr_flag_command]
    call _wcsicmp_eq
    test eax, eax
    jnz .found_cmd_flag
    ; Check /Command
    mov rcx, [r13 + rbx * 8]
    lea rdx, [wstr_flag_scommand]
    call _wcsicmp_eq
    test eax, eax
    jnz .found_cmd_flag
    ; Check -c
    mov rcx, [r13 + rbx * 8]
    lea rdx, [wstr_flag_c]
    call _wcsicmp_eq
    test eax, eax
    jnz .found_cmd_flag
    ; Check /c
    mov rcx, [r13 + rbx * 8]
    lea rdx, [wstr_flag_sc]
    call _wcsicmp_eq
    test eax, eax
    jnz .found_cmd_flag

    ; Skip flags taking 1 argument (-ExecutionPolicy, -WindowStyle, -InputFormat, -OutputFormat)
    mov rcx, [r13 + rbx * 8]
    lea rdx, [wstr_flag_ep]
    call _wcsicmp_eq
    test eax, eax
    jnz .skip_val_arg
    mov rcx, [r13 + rbx * 8]
    lea rdx, [wstr_flag_ws]
    call _wcsicmp_eq
    test eax, eax
    jnz .skip_val_arg
    mov rcx, [r13 + rbx * 8]
    lea rdx, [wstr_flag_if]
    call _wcsicmp_eq
    test eax, eax
    jnz .skip_val_arg
    mov rcx, [r13 + rbx * 8]
    lea rdx, [wstr_flag_of]
    call _wcsicmp_eq
    test eax, eax
    jnz .skip_val_arg

    ; Ignore other -flag / /flag args; record first positional arg
    mov rcx, [r13 + rbx * 8]
    movzx eax, word [rcx]
    cmp eax, '-'
    je .next_arg
    cmp eax, '/'
    je .next_arg
    cmp r14d, -1
    jne .next_arg
    mov r14d, ebx
    jmp .next_arg
.skip_val_arg:
    inc ebx
.next_arg:
    inc ebx
    jmp .scan_argv

.found_cmd_flag:
    inc ebx
    cmp ebx, r12d
    jge .exit_zero                  ; -Command with no argument -> exit 0
    mov r14d, ebx
    jmp .join_args

.scan_done:
    cmp r14d, -1
    je .launch_interactive

.join_args:
    ; Measure total WCHARs for argv[r14d .. r12d-1] joined by ' '
    xor r15d, r15d                  ; total wchars
    mov ebx, r14d
.meas_loop:
    cmp ebx, r12d
    jge .meas_done
    mov rcx, [r13 + rbx * 8]
    call _wcslen
    add r15, rax
    inc r15                         ; space or NUL
    inc ebx
    jmp .meas_loop
.meas_done:
    lea r8, [r15 * 2 + 32]
    mov rcx, [rsp + 0x68]
    mov edx, 8                      ; HEAP_ZERO_MEMORY
    call {k32('HeapAlloc')}
    test rax, rax
    jz .exit_fail
    mov [rsp + 0x70], rax           ; raw_cmd
    mov rdi, rax
    mov ebx, r14d
.copy_loop:
    cmp ebx, r12d
    jge .copy_done
    cmp ebx, r14d
    je .copy_no_sp
    mov word [rdi], ' '
    add rdi, 2
.copy_no_sp:
    mov rsi, [r13 + rbx * 8]
.copy_ch:
    movzx eax, word [rsi]
    test eax, eax
    jz .copy_next
    mov word [rdi], ax
    add rsi, 2
    add rdi, 2
    jmp .copy_ch
.copy_next:
    inc ebx
    jmp .copy_loop
.copy_done:
    mov word [rdi], 0

    ; Strip agy.exe PowerShell preambles in a loop
    mov rsi, [rsp + 0x70]           ; p = raw_cmd
.strip_loop:
    movzx eax, word [rsi]
    cmp eax, ' '
    je .strip_adv
    cmp eax, 9
    je .strip_adv
    cmp eax, 13
    je .strip_adv
    cmp eax, 10
    je .strip_adv
    cmp eax, ';'
    je .strip_adv
    jmp .strip_chk_p1
.strip_adv:
    add rsi, 2
    jmp .strip_loop

.strip_chk_p1:
    ; Check "try {{ $OutputEncoding"
    mov rcx, rsi
    lea rdx, [wstr_pre_utf8]
    call _wcsnicmp_prefix
    test eax, eax
    jz .strip_chk_p2
    ; Advance past "catch {{}}"
    mov rcx, rsi
    lea rdx, [wstr_catch_empty]
    call _wcsistr
    test rax, rax
    jz .strip_chk_p2
    lea rsi, [rax + 16]             ; skip 8 wchars ("catch {{}}")
    jmp .strip_loop

.strip_chk_p2:
    ; Check "[System.Net.WebRequest]::DefaultWebProxy"
    mov rcx, rsi
    lea rdx, [wstr_pre_proxy]
    call _wcsnicmp_prefix
    test eax, eax
    jz .strip_done
.scan_semi:
    movzx eax, word [rsi]
    test eax, eax
    jz .strip_done
    add rsi, 2
    cmp eax, ';'
    je .strip_loop
    jmp .scan_semi

.strip_done:
    ; Trim trailing whitespace / CR / LF
    mov rcx, rsi
    call _wcslen
    mov r15, rax                    ; len(p)
.trim_tail:
    test r15, r15
    jz .exit_zero
    movzx eax, word [rsi + r15 * 2 - 2]
    cmp eax, ' '
    je .trim_dec
    cmp eax, 9
    je .trim_dec
    cmp eax, 13
    je .trim_dec
    cmp eax, 10
    je .trim_dec
    jmp .trim_done
.trim_dec:
    dec r15
    mov word [rsi + r15 * 2], 0
    jmp .trim_tail
.trim_done:

    ; Normalize interior newlines for cmd.exe:
    ; CR -> ' '; LF -> '&' if prev non-space wasn't &, |, ^, (, else ' '.
    xor ebx, ebx
    xor r14d, r14d                  ; last non-space wchar
.norm_loop:
    cmp rbx, r15
    jge .norm_done
    movzx eax, word [rsi + rbx * 2]
    cmp eax, 13
    je .norm_cr
    cmp eax, 10
    je .norm_lf
    cmp eax, ' '
    je .norm_next
    cmp eax, 9
    je .norm_next
    mov r14d, eax
    jmp .norm_next
.norm_cr:
    mov word [rsi + rbx * 2], ' '
    jmp .norm_next
.norm_lf:
    cmp r14d, '&'
    je .norm_lf_sp
    cmp r14d, '|'
    je .norm_lf_sp
    cmp r14d, '^'
    je .norm_lf_sp
    cmp r14d, '('
    je .norm_lf_sp
    mov word [rsi + rbx * 2], '&'
    mov r14d, '&'
    jmp .norm_next
.norm_lf_sp:
    mov word [rsi + rbx * 2], ' '
.norm_next:
    inc rbx
    jmp .norm_loop
.norm_done:

    ; Resolve %COMSPEC% (fallback C:\\WINDOWS\\system32\\cmd.exe)
    call _get_comspec

    ; Build final_cmd = L"cmd.exe /d /s /c \"" + p + L"\""
    ; Allocate (r15 + 48) * 2 bytes
    lea r8, [r15 * 2 + 96]
    mov rcx, [rsp + 0x68]
    mov edx, 8
    call {k32('HeapAlloc')}
    test rax, rax
    jz .exit_fail
    mov [rsp + 0x78], rax
    mov rdi, rax
    lea rdx, [wstr_cmd_prefix]      ; L"cmd.exe /d /s /c \""
.cp_pfx:
    movzx eax, word [rdx]
    test eax, eax
    jz .cp_body
    mov word [rdi], ax
    add rdx, 2
    add rdi, 2
    jmp .cp_pfx
.cp_body:
    mov rdx, rsi
.cp_b_loop:
    movzx eax, word [rdx]
    test eax, eax
    jz .cp_endq
    mov word [rdi], ax
    add rdx, 2
    add rdi, 2
    jmp .cp_b_loop
.cp_endq:
    mov word [rdi], '"'
    mov word [rdi + 2], 0
    mov rdx, [rsp + 0x78]           ; lpCommandLine = final_cmd
    jmp .run_child

.launch_interactive:
    call _get_comspec
    lea rdx, [rsp + 0x100]          ; lpCommandLine = comspec

.run_child:
    ; Zero STARTUPINFOW (0x68 bytes at rsp+0x80) and PROCESS_INFORMATION (0x18 at rsp+0xE8)
    lea rdi, [rsp + 0x80]
    xor eax, eax
    mov ecx, 0x80
    cld
    rep stosb
    mov dword [rsp + 0x80], 0x68    ; si.cb = sizeof(STARTUPINFOW) = 104

    lea rcx, [rsp + 0x100]          ; lpApplicationName = %COMSPEC%
    ; rdx already holds lpCommandLine
    xor r8d, r8d                    ; lpProcessAttributes = NULL
    xor r9d, r9d                    ; lpThreadAttributes = NULL
    mov qword [rsp + 0x20], 1       ; bInheritHandles = TRUE
    mov qword [rsp + 0x28], 0       ; dwCreationFlags = 0
    mov qword [rsp + 0x30], 0       ; lpEnvironment = NULL
    mov qword [rsp + 0x38], 0       ; lpCurrentDirectory = NULL
    lea rax, [rsp + 0x80]
    mov [rsp + 0x40], rax           ; lpStartupInfo = &si
    lea rax, [rsp + 0xE8]
    mov [rsp + 0x48], rax           ; lpProcessInformation = &pi
    call {k32('CreateProcessW')}
    test eax, eax
    jz .exit_fail

    mov rcx, [rsp + 0xE8]           ; pi.hProcess
    mov edx, 0xFFFFFFFF             ; INFINITE
    call {k32('WaitForSingleObject')}

    mov dword [rsp + 0x5C], 0
    mov rcx, [rsp + 0xE8]
    lea rdx, [rsp + 0x5C]
    call {k32('GetExitCodeProcess')}

    mov rcx, [rsp + 0xE8]
    call {k32('CloseHandle')}
    mov rcx, [rsp + 0xF0]           ; pi.hThread
    call {k32('CloseHandle')}

    mov ecx, dword [rsp + 0x5C]
    call {k32('ExitProcess')}

.exit_zero:
    xor ecx, ecx
    call {k32('ExitProcess')}

.exit_fail:
    mov ecx, 1
    call {k32('ExitProcess')}

; Helper: _get_comspec -> fills [rsp_parent + 0x100] (caller is _start: [rsp + 0x108])
_get_comspec:
    sub rsp, 0x28
    lea rcx, [wstr_comspec_env]
    lea rdx, [rsp + 0x130]          ; _start's [rsp + 0x100] (+0x08 ret + 0x28 sub = 0x130)
    mov r8d, 520
    call {k32('GetEnvironmentVariableW')}
    test eax, eax
    jz .gc_fallback
    cmp eax, 520
    jae .gc_fallback
    add rsp, 0x28
    ret
.gc_fallback:
    lea r8, [wstr_comspec_def]
    lea r9, [rsp + 0x130]
.gc_cp:
    movzx eax, word [r8]
    mov word [r9], ax
    test eax, eax
    jz .gc_done
    add r8, 2
    add r9, 2
    jmp .gc_cp
.gc_done:
    add rsp, 0x28
    ret

; Helper: _wcslen(rcx = wstr) -> rax = length in WCHARs (leaf, preserves rbx/rsi/rdi/r12-r15)
_wcslen:
    xor eax, eax
.wl_loop:
    cmp word [rcx + rax * 2], 0
    je .wl_done
    inc rax
    jmp .wl_loop
.wl_done:
    ret

; Helper: _wcsicmp_eq(rcx = s1, rdx = s2) -> eax = 1 if equal (ASCII case-insensitive), else 0
_wcsicmp_eq:
    xor r8d, r8d
.we_loop:
    movzx eax, word [rcx + r8 * 2]
    movzx r9d, word [rdx + r8 * 2]
    cmp eax, 'A'
    jb .we_c1
    cmp eax, 'Z'
    ja .we_c1
    add eax, 0x20
.we_c1:
    cmp r9d, 'A'
    jb .we_c2
    cmp r9d, 'Z'
    ja .we_c2
    add r9d, 0x20
.we_c2:
    cmp eax, r9d
    jne .we_no
    test eax, eax
    jz .we_yes
    inc r8
    jmp .we_loop
.we_yes:
    mov eax, 1
    ret
.we_no:
    xor eax, eax
    ret

; Helper: _wcsnicmp_prefix(rcx = str, rdx = prefix) -> eax = 1 if str starts with prefix (ASCII ci)
_wcsnicmp_prefix:
    xor r8d, r8d
.wp_loop:
    movzx r9d, word [rdx + r8 * 2]
    test r9d, r9d
    jz .wp_yes
    movzx eax, word [rcx + r8 * 2]
    cmp eax, 'A'
    jb .wp_c1
    cmp eax, 'Z'
    ja .wp_c1
    add eax, 0x20
.wp_c1:
    cmp r9d, 'A'
    jb .wp_c2
    cmp r9d, 'Z'
    ja .wp_c2
    add r9d, 0x20
.wp_c2:
    cmp eax, r9d
    jne .wp_no
    inc r8
    jmp .wp_loop
.wp_yes:
    mov eax, 1
    ret
.wp_no:
    xor eax, eax
    ret

; Helper: _wcsistr(rcx = hay, rdx = needle) -> rax = ptr in hay or 0 (ASCII case-insensitive)
_wcsistr:
    mov r10, rcx
.wi_outer:
    cmp word [r10], 0
    je .wi_none
    mov rcx, r10
    call _wcsnicmp_prefix
    test eax, eax
    jnz .wi_hit
    add r10, 2
    jmp .wi_outer
.wi_hit:
    mov rax, r10
    ret
.wi_none:
    xor eax, eax
    ret

align 2, db 0
wstr_flag_command:  {make_utf16le_db("-Command")}
wstr_flag_scommand: {make_utf16le_db("/Command")}
wstr_flag_c:        {make_utf16le_db("-c")}
wstr_flag_sc:       {make_utf16le_db("/c")}
wstr_flag_ep:       {make_utf16le_db("-ExecutionPolicy")}
wstr_flag_ws:       {make_utf16le_db("-WindowStyle")}
wstr_flag_if:       {make_utf16le_db("-InputFormat")}
wstr_flag_of:       {make_utf16le_db("-OutputFormat")}
wstr_pre_utf8:      {make_utf16le_db("try { $OutputEncoding")}
wstr_catch_empty:   {make_utf16le_db("catch {}")}
wstr_pre_proxy:     {make_utf16le_db("[System.Net.WebRequest]::DefaultWebProxy")}
wstr_comspec_env:   {make_utf16le_db("COMSPEC")}
wstr_comspec_def:   {make_utf16le_db("C:\\WINDOWS\\system32\\cmd.exe")}
wstr_cmd_prefix:    {make_utf16le_db('cmd.exe /d /s /c "')}
"""
    return assemble_nasm(src)


def build_exe(out_path: Path) -> None:
    imports = [
        (
            "KERNEL32.dll",
            [
                "GetCommandLineW",
                "GetEnvironmentVariableW",
                "GetProcessHeap",
                "HeapAlloc",
                "HeapFree",
                "LocalFree",
                "CreateProcessW",
                "WaitForSingleObject",
                "GetExitCodeProcess",
                "CloseHandle",
                "ExitProcess",
            ],
        ),
        (
            "SHELL32.dll",
            [
                "CommandLineToArgvW",
            ],
        ),
    ]

    # Two-pass layout for strict NT 5.2 contiguity
    text_rva = 0x1000
    probe_rdata, probe_iat, *_ = build_rdata(0x2000, imports)
    probe_text = make_asm(text_rva, 0x2000, probe_iat)
    rdata_rva = text_rva + align_up(len(probe_text), SECTION_ALIGN)
    rdata_bytes, iat_map, iat_rva, iat_size, idata_rva, idata_size = build_rdata(
        rdata_rva, imports
    )
    text_bytes = make_asm(text_rva, rdata_rva, iat_map)
    assert text_rva + align_up(len(text_bytes), SECTION_ALIGN) == rdata_rva

    headers_size = 0x400
    text_raw = text_bytes.ljust(align_up(len(text_bytes), FILE_ALIGN), b"\x00")
    rdata_raw = rdata_bytes.ljust(align_up(len(rdata_bytes), FILE_ALIGN), b"\x00")

    text_foff = headers_size
    rdata_foff = text_foff + len(text_raw)
    size_of_image = rdata_rva + align_up(len(rdata_bytes), SECTION_ALIGN)

    sections = [
        (b".text\x00\x00\x00", len(text_bytes), text_rva, len(text_raw), text_foff, 0x60000020),
        (b".rdata\x00\x00", len(rdata_bytes), rdata_rva, len(rdata_raw), rdata_foff, 0x40000040),
    ]

    pe = bytearray(headers_size)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"

    # COFF File Header (20 bytes @ 0x84)
    struct.pack_into(
        "<HHIIIHH",
        pe,
        0x84,
        0x8664,           # Machine: AMD64
        len(sections),    # NumberOfSections
        0,                # TimeDateStamp
        0,                # PointerToSymbolTable
        0,                # NumberOfSymbols
        0xF0,             # SizeOfOptionalHeader (PE32+)
        0x0022,           # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )

    # Optional Header PE32+ (240 bytes @ 0x98)
    opt = 0x98
    struct.pack_into("<HBB", pe, opt, 0x20B, 14, 0)
    struct.pack_into(
        "<IIIII",
        pe,
        opt + 4,
        len(text_raw),    # SizeOfCode
        len(rdata_raw),   # SizeOfInitializedData
        0,                # SizeOfUninitializedData
        text_rva,         # AddressOfEntryPoint (_start)
        text_rva,         # BaseOfCode
    )
    struct.pack_into("<QII", pe, opt + 24, IMAGE_BASE, SECTION_ALIGN, FILE_ALIGN)
    struct.pack_into("<HHHHHH", pe, opt + 40, 5, 2, 0, 0, 5, 2)  # OS/Subsystem 5.2 (XP x64)
    struct.pack_into("<IIII", pe, opt + 56, size_of_image, headers_size, 0, 0)
    struct.pack_into("<HH", pe, opt + 68, 3, 0x0100)             # Subsystem=CUI(3), NX_COMPAT
    struct.pack_into("<QQQQ", pe, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", pe, opt + 104, 0, 16)

    dd = opt + 112
    struct.pack_into("<II", pe, dd + 1 * 8, idata_rva, idata_size)  # Import Table
    struct.pack_into("<II", pe, dd + 12 * 8, iat_rva, iat_size)     # IAT

    sec_off = opt + 0xF0
    for i, (nm, vsz, va, rsz, rp, ch) in enumerate(sections):
        struct.pack_into("<8sIIIIIIHHI", pe, sec_off + i * 40, nm, vsz, va, rsz, rp, 0, 0, 0, 0, ch)

    full = bytearray(pe + text_raw + rdata_raw)
    csum = compute_pe_checksum(bytes(full), opt + 64)
    struct.pack_into("<I", full, opt + 64, csum)
    out_path.write_bytes(full)
    print(f"Built {out_path} ({len(full)} bytes, checksum 0x{csum:x})")


if __name__ == "__main__":
    default_out = Path(__file__).resolve().parent.parent / "dist" / "powershell.exe"
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else default_out
    build_exe(out_path)
