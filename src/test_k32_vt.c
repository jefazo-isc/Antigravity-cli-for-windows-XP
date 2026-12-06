#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define MS __attribute__((ms_abi))

typedef uint16_t WCHAR;
typedef uint32_t DWORD;
typedef uint16_t WORD;
typedef int32_t BOOL;
typedef int16_t SHORT;
typedef void *HANDLE;

typedef struct { SHORT X, Y; } COORD;
typedef struct { SHORT Left, Top, Right, Bottom; } SMALL_RECT;
typedef struct {
    COORD dwSize;
    COORD dwCursorPosition;
    WORD wAttributes;
    SMALL_RECT srWindow;
    COORD dwMaximumWindowSize;
} CONSOLE_SCREEN_BUFFER_INFO;

typedef struct { DWORD dwSize; BOOL bVisible; } CONSOLE_CURSOR_INFO;
typedef struct { WCHAR UnicodeChar; WORD Attributes; } CHAR_INFO;

typedef struct {
    WORD EventType;
    WORD _pad;
    BOOL bKeyDown;
    WORD wRepeatCount;
    WORD wVirtualKeyCode;
    WORD wVirtualScanCode;
    WCHAR UnicodeChar;
    DWORD dwControlKeyState;
} INPUT_RECORD_KEY;

/* Simulated 80x100 console buffer with visible window rows 50..74 (25 rows) */
#define BUF_W 80
#define BUF_H 100
#define WIN_TOP 50
#define WIN_BOT 74

static WCHAR scr_ch[BUF_H][BUF_W];
static WORD  scr_at[BUF_H][BUF_W];
static SHORT cur_x = 0, cur_y = WIN_TOP;
static SHORT win_top = WIN_TOP, win_bot = WIN_BOT;
static WORD  cur_attr = 0x07;
static BOOL  cur_vis = 1;
static DWORD last_err = 0;
static int   mock_conemu = 0;
static int   raw_wcw_calls = 0;
static int   raw_wf_calls = 0;
static char  raw_wf_buf[256];
static int   raw_wf_len = 0;
static int   sleep_calls = 0;
static DWORD last_sleep_ms = 0;
static int   sleep_inject_chars = 0;

static HANDLE H_CON_OUT = (HANDLE)0x100;
static HANDLE H_CON_IN  = (HANDLE)0x104;
static HANDLE H_FILE    = (HANDLE)0x200;
static HANDLE H_PIPE_IN = (HANDLE)0x300;
static HANDLE H_PIPE_OUT= (HANDLE)0x304;
static HANDLE H_NUL     = (HANDLE)0x400;
static HANDLE H_HEAP    = (HANDLE)0x500;

static DWORD last_scm_out_mode = 0x03;
static DWORD last_scm_in_mode  = 0x07;
static int   nul_open_cnt = 0;
static int   nul_close_cnt = 0;
static int   heap_alloc_cnt = 0;
static int   heap_free_cnt = 0;

static void reset_console(void) {
    for (int y = 0; y < BUF_H; y++)
        for (int x = 0; x < BUF_W; x++) {
            scr_ch[y][x] = ' ';
            scr_at[y][x] = 0x07;
        }
    win_top = WIN_TOP; win_bot = WIN_BOT;
    cur_x = 0; cur_y = win_top; cur_attr = 0x07; cur_vis = 1;
    raw_wcw_calls = 0; raw_wf_calls = 0; raw_wf_len = 0;
}

static void advance_line_xp(void) {
    cur_y++;
    if (cur_y > win_bot) {
        if (cur_y < BUF_H) {
            win_top++;
            win_bot++;
        } else {
            memmove(&scr_ch[0][0], &scr_ch[1][0], sizeof(scr_ch[0]) * (BUF_H - 1));
            memmove(&scr_at[0][0], &scr_at[1][0], sizeof(scr_at[0]) * (BUF_H - 1));
            for (int x = 0; x < BUF_W; x++) {
                scr_ch[BUF_H - 1][x] = ' ';
                scr_at[BUF_H - 1][x] = cur_attr;
            }
            cur_y = BUF_H - 1;
        }
    }
}

static MS DWORD mock_GetEnvironmentVariableA(const char *name, char *buf, DWORD sz) {
    if (strcmp(name, "ConEmuANSI") == 0 && mock_conemu) {
        strncpy(buf, "ON", sz);
        return 2;
    }
    return 0;
}
static MS DWORD mock_GetLastError(void) { return last_err; }
static MS void  mock_SetLastError(DWORD e) { last_err = e; }
static void raw_in_push(INPUT_RECORD_KEY ev);
static MS void  mock_Sleep(DWORD ms) {
    sleep_calls++;
    last_sleep_ms = ms;
    if (sleep_inject_chars > 0) {
        int n = sleep_inject_chars;
        sleep_inject_chars = 0;
        for (int i = 0; i < n; i++) {
            WCHAR ch = (WCHAR)('0' + (i % 10));
            raw_in_push((INPUT_RECORD_KEY){1, 0, 1, 1, 0x30, 0x0B, ch, 0});
        }
    }
}
static MS BOOL  mock_GetConsoleMode(HANDLE h, DWORD *mode) {
    if (h == H_CON_OUT) { *mode = last_scm_out_mode; return 1; }
    if (h == H_CON_IN)  { *mode = last_scm_in_mode; return 1; }
    last_err = 6; return 0;
}
static MS BOOL  mock_SetConsoleMode(HANDLE h, DWORD mode) {
    if (h == H_CON_OUT) {
        if (mode & 0x001C) { last_err = 87; return 0; }
        last_scm_out_mode = mode;
        return 1;
    }
    if (h == H_CON_IN) {
        if (mode & 0x0200) { last_err = 87; return 0; }
        last_scm_in_mode = mode;
        return 1;
    }
    last_err = 6;
    return 0;
}
static MS BOOL mock_GetConsoleScreenBufferInfo(HANDLE h, CONSOLE_SCREEN_BUFFER_INFO *p) {
    if (h != H_CON_OUT) { last_err = 6; return 0; }
    p->dwSize = (COORD){BUF_W, BUF_H};
    p->dwCursorPosition = (COORD){cur_x, cur_y};
    p->wAttributes = cur_attr;
    p->srWindow = (SMALL_RECT){0, win_top, BUF_W - 1, win_bot};
    p->dwMaximumWindowSize = (COORD){BUF_W, 25};
    return 1;
}
static MS BOOL mock_SetConsoleTextAttribute(HANDLE h, WORD attr) {
    if (h != H_CON_OUT) return 0;
    cur_attr = attr;
    return 1;
}
static MS BOOL mock_SetConsoleCursorPosition(HANDLE h, uint32_t packed) {
    if (h != H_CON_OUT) return 0;
    cur_x = (SHORT)(packed & 0xFFFF);
    cur_y = (SHORT)(packed >> 16);
    assert(cur_x >= 0 && cur_x < BUF_W && cur_y >= 0 && cur_y < BUF_H);
    return 1;
}
static MS BOOL mock_GetConsoleCursorInfo(HANDLE h, CONSOLE_CURSOR_INFO *p) {
    (void)h;
    p->dwSize = 25; p->bVisible = cur_vis; return 1;
}
static MS BOOL mock_SetConsoleCursorInfo(HANDLE h, const CONSOLE_CURSOR_INFO *p) {
    (void)h;
    cur_vis = p->bVisible; return 1;
}
static MS BOOL mock_WriteConsoleW(HANDLE h, const WCHAR *buf, DWORD n, DWORD *written, void *res) {
    (void)res;
    raw_wcw_calls++;
    if (h != H_CON_OUT) return 0;
    for (DWORD i = 0; i < n; i++) {
        WCHAR c = buf[i];
        if (c == '\r') { cur_x = 0; }
        else if (c == '\n') { cur_x = 0; advance_line_xp(); }
        else if (c == '\b') { if (cur_x > 0) cur_x--; }
        else if (c == '\t') {
            int next = ((cur_x / 8) + 1) * 8;
            if (next >= BUF_W) next = BUF_W - 1;
            while (cur_x < next) { scr_ch[cur_y][cur_x++] = ' '; }
        } else {
            if (cur_y >= 0 && cur_y < BUF_H && cur_x >= 0 && cur_x < BUF_W) {
                scr_ch[cur_y][cur_x] = c;
                scr_at[cur_y][cur_x] = cur_attr;
            }
            cur_x++;
            if (cur_x >= BUF_W) { cur_x = 0; advance_line_xp(); }
        }
    }
    if (written) *written = n;
    return 1;
}
static MS BOOL mock_WriteConsoleA(HANDLE h, const char *buf, DWORD n, DWORD *written, void *res) {
    (void)h; (void)buf; (void)res;
    if (written) *written = n;
    return 1;
}
static MS BOOL mock_WriteFile(HANDLE h, const void *buf, DWORD n, DWORD *written, void *ov) {
    (void)ov;
    raw_wf_calls++;
    if (h == H_FILE && n < sizeof(raw_wf_buf)) {
        memcpy(raw_wf_buf, buf, n);
        raw_wf_len = (int)n;
    }
    if (written) *written = n;
    return 1;
}
static MS BOOL mock_FillConsoleOutputCharacterW(HANDLE h, WCHAR ch, DWORD len, uint32_t packed, DWORD *w) {
    (void)h;
    int x = (SHORT)(packed & 0xFFFF), y = (SHORT)(packed >> 16);
    int idx = y * BUF_W + x;
    for (DWORD i = 0; i < len && idx + (int)i < BUF_W * BUF_H; i++) {
        int p = idx + (int)i;
        scr_ch[p / BUF_W][p % BUF_W] = ch;
    }
    if (w) *w = len;
    return 1;
}
static MS BOOL mock_FillConsoleOutputAttribute(HANDLE h, WORD attr, DWORD len, uint32_t packed, DWORD *w) {
    (void)h;
    int x = (SHORT)(packed & 0xFFFF), y = (SHORT)(packed >> 16);
    int idx = y * BUF_W + x;
    for (DWORD i = 0; i < len && idx + (int)i < BUF_W * BUF_H; i++) {
        int p = idx + (int)i;
        scr_at[p / BUF_W][p % BUF_W] = attr;
    }
    if (w) *w = len;
    return 1;
}
static MS BOOL mock_ScrollConsoleScreenBufferW(HANDLE h, const SMALL_RECT *sr, const SMALL_RECT *cr, uint32_t dest, const CHAR_INFO *fill) {
    (void)h;
    SHORT dst_x = (SHORT)(dest & 0xFFFF);
    SHORT dst_y = (SHORT)(dest >> 16);
    assert(dst_x >= 0 && dst_y >= 0);
    assert(sr->Left >= 0 && sr->Top >= 0 && sr->Right >= sr->Left && sr->Bottom >= sr->Top);
    SHORT dx = dst_x - sr->Left;
    SHORT dy = dst_y - sr->Top;
    WCHAR tmp_ch[BUF_H][BUF_W];
    WORD  tmp_at[BUF_H][BUF_W];
    memcpy(tmp_ch, scr_ch, sizeof(scr_ch));
    memcpy(tmp_at, scr_at, sizeof(scr_at));
    for (int y = sr->Top; y <= sr->Bottom; y++)
        for (int x = sr->Left; x <= sr->Right; x++) {
            if (y >= cr->Top && y <= cr->Bottom && x >= cr->Left && x <= cr->Right) {
                scr_ch[y][x] = fill->UnicodeChar;
                scr_at[y][x] = fill->Attributes;
            }
        }
    for (int y = sr->Top; y <= sr->Bottom; y++)
        for (int x = sr->Left; x <= sr->Right; x++) {
            int ny = y + dy, nx = x + dx;
            if (ny >= cr->Top && ny <= cr->Bottom && nx >= cr->Left && nx <= cr->Right) {
                scr_ch[ny][nx] = tmp_ch[y][x];
                scr_at[ny][nx] = tmp_at[y][x];
            }
        }
    return 1;
}

#define RAW_IN_MAX 12000
static INPUT_RECORD_KEY raw_in[RAW_IN_MAX];
static int raw_in_head = 0;
static int raw_in_cnt = 0;
static void raw_in_reset(void) { raw_in_head = 0; raw_in_cnt = 0; }
static void raw_in_push(INPUT_RECORD_KEY ev) {
    assert(raw_in_cnt < RAW_IN_MAX);
    raw_in[(raw_in_head + raw_in_cnt) % RAW_IN_MAX] = ev;
    raw_in_cnt++;
}
static MS BOOL mock_PeekConsoleInputW(HANDLE h, INPUT_RECORD_KEY *buf, DWORD len, DWORD *n) {
    (void)h;
    assert(len <= 256);
    int k = raw_in_cnt < (int)len ? raw_in_cnt : (int)len;
    for (int i = 0; i < k; i++) buf[i] = raw_in[(raw_in_head + i) % RAW_IN_MAX];
    *n = k;
    return 1;
}
static MS BOOL mock_ReadConsoleInputW(HANDLE h, INPUT_RECORD_KEY *buf, DWORD len, DWORD *n) {
    (void)h;
    assert(len <= 256);
    int k = raw_in_cnt < (int)len ? raw_in_cnt : (int)len;
    for (int i = 0; i < k; i++) buf[i] = raw_in[(raw_in_head + i) % RAW_IN_MAX];
    raw_in_head = (raw_in_head + k) % RAW_IN_MAX;
    raw_in_cnt -= k;
    *n = k;
    return 1;
}
static MS BOOL mock_FlushConsoleInputBuffer(HANDLE h) { (void)h; raw_in_reset(); return 1; }

static uint32_t last_nt_class = 0, last_nt_len = 0;
static uint8_t  last_nt_buf[64];
static int      mock_nt_mode = 0;
static int      mock_wait_called = 0;
static MS int32_t mock_NtSetInformationFile(HANDLE h, uint64_t *iosb, void *info, uint32_t len, uint32_t cls) {
    (void)h;
    last_nt_class = cls; last_nt_len = len;
    if (len <= sizeof(last_nt_buf)) memcpy(last_nt_buf, info, len);
    if (mock_nt_mode == 1) { iosb[0] = 0; return 0x00000103; }
    if (mock_nt_mode == 2) { iosb[0] = 0xC0000022u; return (int32_t)0xC0000022u; }
    iosb[0] = 0;
    return 0;
}
static MS DWORD mock_RtlNtStatusToDosError(int32_t st) { return st == (int32_t)0xC0000022u ? 5 : 1; }
static MS DWORD mock_WaitForSingleObject(HANDLE h, DWORD ms) { (void)h; (void)ms; mock_wait_called++; return 0; }

static DWORD cp_seen_flags = 0;
static DWORD cp_seen_cb = 0;
static void *cp_seen_si = NULL;
static HANDLE cp_seen_stdin = NULL;
static HANDLE cp_seen_stdout = NULL;
static HANDLE cp_seen_stderr = NULL;
static char cp_seen_cmdline[1024];
static int cp_force_fail = 0;
static DWORD cp_fail_err = 2;

static MS DWORD mock_GetFileType(HANDLE h) {
    if (h == H_PIPE_IN || h == H_PIPE_OUT) return 3; /* FILE_TYPE_PIPE */
    if (h == H_CON_IN || h == H_CON_OUT || h == H_NUL) return 2; /* FILE_TYPE_CHAR */
    if (h == H_FILE) return 1; /* FILE_TYPE_DISK */
    return 0;
}
typedef struct {
    DWORD nLength;
    DWORD _pad;
    void *lpSecurityDescriptor;
    BOOL  bInheritHandle;
    DWORD _pad2;
} SECURITY_ATTRIBUTES_X64;
static MS HANDLE mock_CreateFileW(const WCHAR *name, DWORD acc, DWORD share, SECURITY_ATTRIBUTES_X64 *sa, DWORD disp, DWORD flags, HANDLE tmpl) {
    (void)share; (void)flags; (void)tmpl;
    if (name && name[0] == 'N' && name[1] == 'U' && name[2] == 'L' && name[3] == 0) {
        assert(acc == 0x80000000u && disp == 3);
        assert(sa && sa->nLength == 24 && sa->bInheritHandle == 1);
        nul_open_cnt++;
        return H_NUL;
    }
    last_err = 2;
    return (HANDLE)(intptr_t)-1;
}
static MS BOOL mock_CloseHandle(HANDLE h) {
    if (h == H_NUL) { nul_close_cnt++; last_err = 999; return 1; }
    return 1;
}
static MS HANDLE mock_GetProcessHeap(void) { return H_HEAP; }
static MS void *mock_HeapAlloc(HANDLE h, DWORD fl, size_t sz) {
    assert(h == H_HEAP);
    heap_alloc_cnt++;
    return (fl & 8) ? calloc(1, sz) : malloc(sz);
}
static MS BOOL mock_HeapFree(HANDLE h, DWORD fl, void *p) {
    (void)fl;
    assert(h == H_HEAP && p != NULL);
    heap_free_cnt++;
    free(p);
    last_err = 888;
    return 1;
}

static MS BOOL mock_CreateProcessW(void *a, void *b, void *c, void *d, BOOL inh, DWORD flags, void *env, void *cwd, void *si, void *pi) {
    (void)a; (void)c; (void)d; (void)inh; (void)env; (void)cwd; (void)pi;
    cp_seen_flags = flags;
    cp_seen_si = si;
    cp_seen_cb = si ? *(DWORD *)si : 0;
    cp_seen_stdin  = si ? *(HANDLE *)((uint8_t *)si + 0x50) : NULL;
    cp_seen_stdout = si ? *(HANDLE *)((uint8_t *)si + 0x58) : NULL;
    cp_seen_stderr = si ? *(HANDLE *)((uint8_t *)si + 0x60) : NULL;
    cp_seen_cmdline[0] = 0;
    if (b) {
        const WCHAR *ws = (const WCHAR *)b;
        int i = 0;
        while (ws[i] && i < (int)sizeof(cp_seen_cmdline) - 1) {
            cp_seen_cmdline[i] = ws[i] < 128 ? (char)ws[i] : '?';
            i++;
        }
        cp_seen_cmdline[i] = 0;
    }
    if (cp_force_fail) { last_err = cp_fail_err; return 0; }
    return 1;
}
static MS BOOL mock_CreateProcessA(void *a, void *b, void *c, void *d, BOOL inh, DWORD flags, void *env, void *cwd, void *si, void *pi) {
    (void)a; (void)b; (void)c; (void)d; (void)inh; (void)env; (void)cwd; (void)pi;
    cp_seen_flags = flags;
    cp_seen_si = si;
    cp_seen_cb = si ? *(DWORD *)si : 0;
    return 1;
}
static MS DWORD mock_stub(void) { return 0; }

static void *resolve_mock(const char *dll, const char *fn) {
    (void)dll;
    if (!strcmp(fn, "GetEnvironmentVariableA")) return (void *)mock_GetEnvironmentVariableA;
    if (!strcmp(fn, "GetLastError")) return (void *)mock_GetLastError;
    if (!strcmp(fn, "SetLastError")) return (void *)mock_SetLastError;
    if (!strcmp(fn, "Sleep")) return (void *)mock_Sleep;
    if (!strcmp(fn, "GetConsoleMode")) return (void *)mock_GetConsoleMode;
    if (!strcmp(fn, "SetConsoleMode")) return (void *)mock_SetConsoleMode;
    if (!strcmp(fn, "GetConsoleScreenBufferInfo")) return (void *)mock_GetConsoleScreenBufferInfo;
    if (!strcmp(fn, "SetConsoleTextAttribute")) return (void *)mock_SetConsoleTextAttribute;
    if (!strcmp(fn, "SetConsoleCursorPosition")) return (void *)mock_SetConsoleCursorPosition;
    if (!strcmp(fn, "GetConsoleCursorInfo")) return (void *)mock_GetConsoleCursorInfo;
    if (!strcmp(fn, "SetConsoleCursorInfo")) return (void *)mock_SetConsoleCursorInfo;
    if (!strcmp(fn, "WriteConsoleW")) return (void *)mock_WriteConsoleW;
    if (!strcmp(fn, "WriteConsoleA")) return (void *)mock_WriteConsoleA;
    if (!strcmp(fn, "WriteFile")) return (void *)mock_WriteFile;
    if (!strcmp(fn, "FillConsoleOutputCharacterW")) return (void *)mock_FillConsoleOutputCharacterW;
    if (!strcmp(fn, "FillConsoleOutputAttribute")) return (void *)mock_FillConsoleOutputAttribute;
    if (!strcmp(fn, "ScrollConsoleScreenBufferW")) return (void *)mock_ScrollConsoleScreenBufferW;
    if (!strcmp(fn, "PeekConsoleInputW")) return (void *)mock_PeekConsoleInputW;
    if (!strcmp(fn, "ReadConsoleInputW")) return (void *)mock_ReadConsoleInputW;
    if (!strcmp(fn, "FlushConsoleInputBuffer")) return (void *)mock_FlushConsoleInputBuffer;
    if (!strcmp(fn, "NtSetInformationFile")) return (void *)mock_NtSetInformationFile;
    if (!strcmp(fn, "RtlNtStatusToDosError")) return (void *)mock_RtlNtStatusToDosError;
    if (!strcmp(fn, "WaitForSingleObject")) return (void *)mock_WaitForSingleObject;
    if (!strcmp(fn, "CreateProcessW")) return (void *)mock_CreateProcessW;
    if (!strcmp(fn, "CreateProcessA")) return (void *)mock_CreateProcessA;
    if (!strcmp(fn, "GetFileType")) return (void *)mock_GetFileType;
    if (!strcmp(fn, "CreateFileW")) return (void *)mock_CreateFileW;
    if (!strcmp(fn, "CloseHandle")) return (void *)mock_CloseHandle;
    if (!strcmp(fn, "GetProcessHeap")) return (void *)mock_GetProcessHeap;
    if (!strcmp(fn, "HeapAlloc")) return (void *)mock_HeapAlloc;
    if (!strcmp(fn, "HeapFree")) return (void *)mock_HeapFree;
    return (void *)mock_stub;
}

static uint8_t *load_pe(const char *path, uint32_t *out_sz) {
    FILE *f = fopen(path, "rb");
    assert(f);
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *raw = malloc(sz);
    assert(fread(raw, 1, sz, f) == (size_t)sz);
    fclose(f);

    uint32_t pe = *(uint32_t *)(raw + 0x3c);
    uint16_t nsec = *(uint16_t *)(raw + pe + 6);
    uint16_t optsz = *(uint16_t *)(raw + pe + 20);
    uint32_t opt = pe + 24;
    uint32_t imgsz = *(uint32_t *)(raw + opt + 56);
    uint8_t *img = mmap(NULL, imgsz, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(img != MAP_FAILED);
    memcpy(img, raw, *(uint32_t *)(raw + opt + 60));

    for (int i = 0; i < nsec; i++) {
        uint32_t s = opt + optsz + i * 40;
        uint32_t va = *(uint32_t *)(raw + s + 12);
        uint32_t rsz = *(uint32_t *)(raw + s + 16);
        uint32_t ra = *(uint32_t *)(raw + s + 20);
        if (rsz) memcpy(img + va, raw + ra, rsz);
    }

    uint32_t imp_rva = *(uint32_t *)(raw + opt + 112 + 8);
    uint8_t *id = img + imp_rva;
    while (1) {
        uint32_t ilt = *(uint32_t *)(id + 0);
        uint32_t name_rva = *(uint32_t *)(id + 12);
        uint32_t iat_rva = *(uint32_t *)(id + 16);
        if (!name_rva) break;
        const char *dll = (const char *)(img + name_rva);
        uint64_t *ilt_p = (uint64_t *)(img + (ilt ? ilt : iat_rva));
        uint64_t *iat_p = (uint64_t *)(img + iat_rva);
        for (; *ilt_p; ilt_p++, iat_p++) {
            const char *fn = (const char *)(img + (*ilt_p) + 2);
            *iat_p = (uint64_t)(uintptr_t)resolve_mock(dll, fn);
        }
        id += 20;
    }
    free(raw);
    *out_sz = imgsz;
    return img;
}

static void *get_export(uint8_t *img, const char *target) {
    uint32_t pe = *(uint32_t *)(img + 0x3c);
    uint32_t opt = pe + 24;
    uint32_t exp_rva = *(uint32_t *)(img + opt + 112);
    uint32_t nn = *(uint32_t *)(img + exp_rva + 24);
    uint32_t *funcs = (uint32_t *)(img + *(uint32_t *)(img + exp_rva + 28));
    uint32_t *names = (uint32_t *)(img + *(uint32_t *)(img + exp_rva + 32));
    uint16_t *ords  = (uint16_t *)(img + *(uint32_t *)(img + exp_rva + 36));
    for (uint32_t i = 0; i < nn; i++) {
        if (strcmp((const char *)(img + names[i]), target) == 0)
            return img + funcs[ords[i]];
    }
    assert(0 && "export not found");
    return NULL;
}

typedef MS BOOL (*fn_WCW)(HANDLE, const WCHAR *, DWORD, DWORD *, void *);
typedef MS BOOL (*fn_WCA)(HANDLE, const char *, DWORD, DWORD *, void *);
typedef MS BOOL (*fn_WF)(HANDLE, const void *, DWORD, DWORD *, void *);
typedef MS BOOL (*fn_GCSBI)(HANDLE, CONSOLE_SCREEN_BUFFER_INFO *);
typedef MS BOOL (*fn_PCIW)(HANDLE, INPUT_RECORD_KEY *, DWORD, DWORD *);
typedef MS BOOL (*fn_RCIW)(HANDLE, INPUT_RECORD_KEY *, DWORD, DWORD *);
typedef MS BOOL (*fn_FCIB)(HANDLE);
typedef MS BOOL (*fn_SFIBH)(HANDLE, DWORD, void *, DWORD);
typedef MS BOOL (*fn_CPW)(void *, void *, void *, void *, BOOL, DWORD, void *, void *, void *, void *);
typedef MS BOOL (*fn_IPTAL)(void *, DWORD, DWORD, uint64_t *);
typedef MS BOOL (*fn_UPTA)(void *, DWORD, uint64_t, void *, uint64_t, void *, uint64_t *);
typedef MS void (*fn_DPTAL)(void *);
typedef MS BOOL (*fn_SCM)(HANDLE, DWORD);
typedef MS BOOL (*fn_GCM)(HANDLE, DWORD *);

static void ascii_to_w(const char *s, WCHAR *out, int cap) {
    int i = 0;
    while (s[i] && i < cap - 1) { out[i] = (uint8_t)s[i]; i++; }
    out[i] = 0;
}

static void send_wstr(fn_WCW wcw, const WCHAR *ws, int len, int chunk) {
    for (int i = 0; i < len; i += chunk) {
        int n = (i + chunk <= len) ? chunk : (len - i);
        DWORD w = 0;
        assert(wcw(H_CON_OUT, ws + i, n, &w, NULL) == 1);
        assert((int)w == n);
    }
}

static void send_ascii_chunks(fn_WCW wcw, const char *s, int chunk) {
    int len = (int)strlen(s);
    WCHAR tmp[1024];
    assert(len < 1024);
    for (int i = 0; i < len; i++) tmp[i] = (uint8_t)s[i];
    send_wstr(wcw, tmp, len, chunk);
}

static int check_row_prefix(int row_rel, const char *expected, const char *tag) {
    int y = WIN_TOP + row_rel;
    int len = (int)strlen(expected);
    for (int i = 0; i < len; i++) {
        if (scr_ch[y][i] != (WCHAR)(uint8_t)expected[i]) {
            fprintf(stderr, "[FAIL] %s: Row %d col %d mismatch: got '%c' (0x%04x), expected '%c'\n",
                    tag, row_rel, i, scr_ch[y][i] < 128 ? (char)scr_ch[y][i] : '?', scr_ch[y][i], expected[i]);
            return 0;
        }
    }
    return 1;
}

static void assert_row_prefix(int row_rel, const char *expected) {
    assert(check_row_prefix(row_rel, expected, "assert"));
}

int main(int argc, char **argv) {
    const char *dll_path = (argc > 1) ? argv[1] : "../dist/k32_xp64.dll";
    int soft_new = (argc > 2 && strcmp(argv[2], "--soft-new") == 0);
    uint32_t imgsz = 0;
    uint8_t *img = load_pe(dll_path, &imgsz);

    fn_WCW   pWCW   = get_export(img, "WriteConsoleW");
    fn_WCA   pWCA   = get_export(img, "WriteConsoleA");
    fn_WF    pWF    = get_export(img, "WriteFile");
    fn_GCSBI pGCSBI = get_export(img, "GetConsoleScreenBufferInfo");
    fn_PCIW  pPCIW  = get_export(img, "PeekConsoleInputW");
    fn_RCIW  pRCIW  = get_export(img, "ReadConsoleInputW");
    fn_FCIB  pFCIB  = get_export(img, "FlushConsoleInputBuffer");
    fn_SFIBH pSFIBH = get_export(img, "SetFileInformationByHandle");
    fn_CPW   pCPW   = get_export(img, "CreateProcessW");
    fn_CPW   pCPA   = get_export(img, "CreateProcessA");
    fn_IPTAL pIPTAL = get_export(img, "InitializeProcThreadAttributeList");
    fn_UPTA  pUPTA  = get_export(img, "UpdateProcThreadAttribute");
    fn_DPTAL pDPTAL = get_export(img, "DeleteProcThreadAttributeList");
    fn_SCM   pSCM   = get_export(img, "SetConsoleMode");
    fn_GCM   pGCM   = get_export(img, "GetConsoleMode");

    /* Tests 1..13 (all original tests preserved intact) */
    reset_console();
    send_ascii_chunks(pWCW,
        "\x1b[?2026h\x1b[?25l\x1b[>4;1m\x1b]8;;https://example.com\x07"
        "\x1b[1;1H\x1b[31mR\x1b[92mG\x1b[38;2;0;250;250mC\x1b[48;2;250;0;0;38;5;226mY"
        "\x1b[4:3;58;2;7;0;41mU\x1b[0mN\x1b[?25h\x1b[?2026l", 1);
    assert(scr_ch[WIN_TOP][0] == 'R' && scr_at[WIN_TOP][0] == 0x04);
    assert(scr_ch[WIN_TOP][1] == 'G' && scr_at[WIN_TOP][1] == 0x0A);
    assert(scr_ch[WIN_TOP][2] == 'C' && scr_at[WIN_TOP][2] == 0x0B);
    assert(scr_ch[WIN_TOP][3] == 'Y' && scr_at[WIN_TOP][3] == 0xCE);
    assert(scr_ch[WIN_TOP][4] == 'U' && scr_at[WIN_TOP][4] == 0xCE);
    assert(scr_ch[WIN_TOP][5] == 'N' && scr_at[WIN_TOP][5] == 0x07);
    assert(cur_vis == 1);
    printf("[PASS] Test 1: SGR + DEC modes + OSC + 1-wchar split\n");

    reset_console();
    send_ascii_chunks(pWCW, "\x1b[2;5HABCDE\x1b[2D\x1b[K", 3);
    assert(scr_ch[WIN_TOP + 1][4] == 'A' && scr_ch[WIN_TOP + 1][5] == 'B' && scr_ch[WIN_TOP + 1][6] == 'C');
    assert(scr_ch[WIN_TOP + 1][7] == ' ' && scr_ch[WIN_TOP + 1][8] == ' ');
    send_ascii_chunks(pWCW, "\x1b[1;1H111\x1b[2;1H222\x1b[3;1H333\x1b[2;1H\x1b[1M", 5);
    assert(scr_ch[WIN_TOP + 0][0] == '1' && scr_ch[WIN_TOP + 1][0] == '3' && scr_ch[WIN_TOP + 2][0] == ' ');
    send_ascii_chunks(pWCW, "\x1b[2;1H\x1b[1L", 4);
    assert(scr_ch[WIN_TOP + 1][0] == ' ' && scr_ch[WIN_TOP + 2][0] == '3');
    send_ascii_chunks(pWCW, "\x1b[4;10H\x1b""7\x1b[1;1H\x1b""8X", 2);
    assert(scr_ch[WIN_TOP + 3][9] == 'X');
    send_ascii_chunks(pWCW, "\x1b[2J", 4);
    assert(scr_ch[WIN_TOP + 3][9] == ' ' && scr_ch[WIN_TOP][0] == ' ');
    printf("[PASS] Test 2: Cursor moves, EL/ED, IL/DL\n");

    reset_console();
    const char *utf8_box = "\x1b[1;1H\xe2\x95\xad\xe2\x94\x81\xe2\x95\xae\xe2\xa0\x8b\xc3\xb1\xc3\xa1\xe2\x9c\x93";
    DWORD wr = 0;
    assert(pWF(H_CON_OUT, utf8_box, (DWORD)strlen(utf8_box), &wr, NULL) == 1 && wr == strlen(utf8_box));
    assert(scr_ch[WIN_TOP][0] == 0x250C && scr_ch[WIN_TOP][1] == 0x2500 && scr_ch[WIN_TOP][2] == 0x2510);
    assert(scr_ch[WIN_TOP][4] == 0x00F1 && scr_ch[WIN_TOP][5] == 0x00E1 && scr_ch[WIN_TOP][6] == '+');
    const char *file_raw = "\x1b[31mRAW";
    assert(pWF(H_FILE, file_raw, (DWORD)strlen(file_raw), &wr, NULL) == 1 && raw_wf_len == (int)strlen(file_raw));
    assert(memcmp(raw_wf_buf, file_raw, raw_wf_len) == 0);
    reset_console();
    assert(pWCA(H_CON_OUT, "\x1b[36mOK", 7, &wr, NULL) == 1 && wr == 7);
    assert(scr_ch[WIN_TOP][0] == 'O' && scr_at[WIN_TOP][0] == 0x03);
    printf("[PASS] Test 3: Unicode glyph map + WriteFile console vs file + WriteConsoleA\n");

    CONSOLE_SCREEN_BUFFER_INFO csbi = {0};
    assert(pGCSBI(H_CON_OUT, &csbi) == 1 && csbi.srWindow.Right == BUF_W - 2);
    printf("[PASS] Test 4: GetConsoleScreenBufferInfo srWindow.Right=%d\n", csbi.srWindow.Right);

    raw_in_reset();
    raw_in_push((INPUT_RECORD_KEY){1, 0, 1, 1, 0x26, 0x48, 0, 0x100});
    raw_in_push((INPUT_RECORD_KEY){1, 0, 1, 1, 0x25, 0x4B, 0, 0x108});
    raw_in_push((INPUT_RECORD_KEY){1, 0, 1, 1, 0x08, 0x0E, 0x08, 0});
    raw_in_push((INPUT_RECORD_KEY){1, 0, 1, 1, 0x0D, 0x1C, 0x0D, 0x10});
    INPUT_RECORD_KEY out_ev[32];
    DWORD n_ev = 0, n_rd = 0;
    assert(pPCIW(H_CON_IN, out_ev, 32, &n_ev) == 1 && n_ev == 12);
    assert(pRCIW(H_CON_IN, out_ev, 32, &n_rd) == 1 && n_rd == 12);
    WCHAR expected[12] = {0x1B,'[','A', 0x1B,'[','1',';','5','D', 0x7F, 0x1B, 0x0D};
    for (int i = 0; i < 12; i++) assert(out_ev[i].UnicodeChar == expected[i] && out_ev[i].bKeyDown == 1);
    printf("[PASS] Test 5: Arrow/Ctrl+Left/BS/Shift+Enter VT input\n");

    uint64_t zero64 = 0;
    mock_nt_mode = 0;
    assert(pSFIBH(H_FILE, 6, &zero64, 8) == 1 && last_nt_class == 20 && last_nt_len == 8);
    uint32_t disp_ex = 3;
    assert(pSFIBH(H_FILE, 21, &disp_ex, 4) == 1 && last_nt_class == 13 && last_nt_len == 1 && last_nt_buf[0] == 1);
    mock_nt_mode = 1; mock_wait_called = 0;
    assert(pSFIBH(H_FILE, 6, &zero64, 8) == 1 && mock_wait_called == 1);
    mock_nt_mode = 2; last_err = 0;
    assert(pSFIBH(H_FILE, 6, &zero64, 8) == 0 && last_err == 5);
    assert(pSFIBH(H_FILE, 99, &zero64, 8) == 0 && last_err == 87);
    printf("[PASS] Test 6: SetFileInformationByHandle\n");

    uint8_t si_ex[0x70] = {0};
    *(DWORD *)si_ex = 0x70;
    assert(pCPW(NULL, NULL, NULL, NULL, 1, 0x00080400, NULL, NULL, si_ex, NULL) == 1);
    assert(cp_seen_flags == 0x00000400 && cp_seen_cb == 0x68 && cp_seen_si != si_ex && *(DWORD *)si_ex == 0x70);
    assert(pCPA(NULL, NULL, NULL, NULL, 1, 0x00080010, NULL, NULL, si_ex, NULL) == 1);
    assert(cp_seen_flags == 0x00000010 && cp_seen_cb == 0x68);
    printf("[PASS] Test 7: CreateProcessW/A\n");

    {
        uint64_t sz = 0; last_err = 0;
        assert(pIPTAL(NULL, 2, 0, &sz) == 0 && last_err == 122 && sz == 64);
        sz = 0; last_err = 0;
        assert(pIPTAL(NULL, 10, 0, &sz) == 0 && last_err == 122 && sz == 256);
        assert(pIPTAL(NULL, 2, 0, NULL) == 0 && last_err == 87);
        assert(pIPTAL(NULL, 2, 1, &sz) == 0 && last_err == 87);
        assert(pIPTAL(NULL, 5000, 0, &sz) == 0 && last_err == 87);
        uint8_t ptal_buf[128] = {0};
        sz = 16; last_err = 0;
        assert(pIPTAL(ptal_buf, 2, 0, &sz) == 0 && last_err == 122 && sz == 64);
        sz = 64;
        assert(pIPTAL(ptal_buf, 2, 0, &sz) == 1 && sz == 64);
        HANDLE handles[2] = { H_CON_OUT, H_FILE };
        assert(pUPTA(ptal_buf, 0, 0x00020002, handles, sizeof(handles), NULL, NULL) == 1);
        assert(pUPTA(ptal_buf, 0, 0x00020002, handles, sizeof(HANDLE), NULL, NULL) == 1);
        uint64_t val2 = 0x1234;
        assert(pUPTA(ptal_buf, 0, 0x00020000, &val2, sizeof(val2), NULL, NULL) == 1);
        last_err = 0;
        assert(pUPTA(ptal_buf, 0, 0x00020007, &val2, sizeof(val2), NULL, NULL) == 0 && last_err == 122);
        uint8_t si_ex2[0x70] = {0};
        *(DWORD *)si_ex2 = 0x70; *(void **)(si_ex2 + 0x68) = ptal_buf;
        assert(pCPW(NULL, NULL, NULL, NULL, 1, 0x00080000, NULL, NULL, si_ex2, NULL) == 1);
        assert(cp_seen_flags == 0 && cp_seen_cb == 0x68);
        pDPTAL(NULL);
        pDPTAL(ptal_buf);
        last_err = 0;
        assert(pUPTA(ptal_buf, 0, 0x00020002, handles, 8, NULL, NULL) == 0 && last_err == 87);
    }
    printf("[PASS] Test 8: ProcThreadAttributeList + CreateProcessW\n");

    reset_console();
    send_ascii_chunks(pWCW,
        "\x1b%G\x1b$)G\x1b(B\x1b_Ga=d,d=i,i=1,q=2;\x1b\\\x1b[1;1H\x1b[G\x1b[001G\x1b[10GGemini 4 Hydrogen", 1);
    assert_row_prefix(0, "         Gemini 4 Hydrogen");
    send_ascii_chunks(pWCW, "\x1b[2;1H0123456789ABCDEF\x1b[5G!\x1b[12`?\x1b[3C*\x1b[1G#", 2);
    assert_row_prefix(1, "#123!56789A?CDE*");
    send_ascii_chunks(pWCW, "\x1b[2;4H\x1b[1K", 3);
    assert_row_prefix(1, "    !56789A?CDE*");
    send_ascii_chunks(pWCW, "\x1b[2K", 4);
    assert_row_prefix(1, "                ");
    printf("[PASS] Test 9: CSI n G, HPA, CUF, EL, ESC %% G\n");

    reset_console();
    send_ascii_chunks(pWCW, "\x1b[1;1Hr_command\x1b[1;2H\x1b[4hun\x1b[4l", 2);
    assert_row_prefix(0, "run_command");
    send_ascii_chunks(pWCW, "\x1b[2;1HKeyboard shortcuts   enter Save\x1b[2;9H\x1b[12P", 3);
    assert_row_prefix(1, "Keyboard enter Save            ");
    send_ascii_chunks(pWCW, "\x1b[3;1H0123456789\x1b[3;3H\x1b[60P", 3);
    assert_row_prefix(2, "01        ");
    send_ascii_chunks(pWCW, "\x1b[4;1Hposibllistar\x1b[4;7H\x1b[2@e ", 2);
    assert_row_prefix(3, "posible listar");
    send_ascii_chunks(pWCW, "\x1b[5;1H \x1b[7bG\x1b[5;1HA\x1b[3b\x1b[5;2H\x1b[4hB\x1b[2b\x1b[4l", 2);
    assert_row_prefix(4, "ABBBAAA    G");
    send_ascii_chunks(pWCW, "\x1b[6;1H0123456789ABCDEFGH\x1b[6;1H\tX\x1b[1IY\x1b[2ZZ\x1b[2ZW", 1);
    assert_row_prefix(5, "W1234567Z9ABCDEFYH");
    reset_console();
    send_ascii_chunks(pWCW, "\x1b[1;1HROW1\x1b[2;1HROW2\x1b[3;1HROW3\x1b[4;1HROW4\x1b[5;1HROW5", 8);
    send_ascii_chunks(pWCW, "\x1b[2;4r\x1b[1S", 3);
    assert_row_prefix(0, "ROW1"); assert_row_prefix(1, "ROW3"); assert_row_prefix(2, "ROW4"); assert_row_prefix(3, "    "); assert_row_prefix(4, "ROW5");
    send_ascii_chunks(pWCW, "\x1b[1T", 3);
    assert_row_prefix(0, "ROW1"); assert_row_prefix(1, "    "); assert_row_prefix(2, "ROW3"); assert_row_prefix(3, "ROW4"); assert_row_prefix(4, "ROW5");
    send_ascii_chunks(pWCW, "\x1b[2;1H\x1bM", 2);
    assert_row_prefix(0, "ROW1"); assert_row_prefix(1, "    "); assert_row_prefix(2, "    "); assert_row_prefix(3, "ROW3"); assert_row_prefix(4, "ROW5");
    send_ascii_chunks(pWCW, "\x1b[2;1HAAA \x1b[3;1HBBB \x1b[4;1HCCC \x1b[2;1H\x1b[2M", 3);
    assert_row_prefix(0, "ROW1"); assert_row_prefix(1, "CCC "); assert_row_prefix(2, "    "); assert_row_prefix(3, "    "); assert_row_prefix(4, "ROW5");
    send_ascii_chunks(pWCW, "\x1b[10S", 3);
    assert_row_prefix(0, "ROW1"); assert_row_prefix(1, "    "); assert_row_prefix(4, "ROW5");
    send_ascii_chunks(pWCW, "\x1b[r", 3);
    printf("[PASS] Test 10: IRM/DCH/ICH/REP/CHT/CBT/TAB/DECSTBM+SU/SD/RI\n");

    reset_console();
    const char *msg_u8 = "\x1b[1;1H  \xe2\x8e\xbf  Model set to Gemini\x1b[2;1H  \xe2\x8e\xbf  Exited /settings command";
    assert(pWF(H_CON_OUT, msg_u8, (DWORD)strlen(msg_u8), &wr, NULL) == 1);
    assert_row_prefix(0, "  *  Model set to Gemini");
    assert_row_prefix(1, "  *  Exited /settings command");
    const char *zw_u8 = "\x1b[3;1H\xe2\x9a\xa0\xef\xb8\x8f" "A\xe2\x80\x8b" "B\xf0\x9f\x93\x8e" "C\xe2\x9c\x85" "D";
    assert(pWF(H_CON_OUT, zw_u8, (DWORD)strlen(zw_u8), &wr, NULL) == 1);
    assert_row_prefix(2, "!AB* C+ D");
    WCHAR wmsg[] = { 0x1B,'[','4',';','1','H', 0x23BF, 0xFE0F, 0xD83D, 0xDCCE, 0x25BE, 'Z' };
    send_wstr(pWCW, wmsg, (int)(sizeof(wmsg)/sizeof(WCHAR)), 1);
    assert_row_prefix(3, "** vZ");
    printf("[PASS] Test 11: U+23BF -> '*', zero-width drop, wide emoji width-2\n");

    {
        raw_in_reset();
        for (int i = 0; i < 250; i++) {
            WCHAR ch = (WCHAR)(' ' + (i % 95));
            raw_in_push((INPUT_RECORD_KEY){1, 0, 1, 1, 0x41, 0x1E, ch, 0});
            raw_in_push((INPUT_RECORD_KEY){1, 0, 0, 1, 0x41, 0x1E, ch, 0});
        }
        static INPUT_RECORD_KEY big_buf[4096];
        DWORD np = 0, nr = 0;
        assert(pPCIW(H_CON_IN, big_buf, 4096, &np) == 1 && np == 250);
        assert(pRCIW(H_CON_IN, big_buf, np, &nr) == 1 && nr == 250);
        for (int i = 0; i < 250; i++) assert(big_buf[i].UnicodeChar == (WCHAR)(' ' + (i % 95)) && big_buf[i].bKeyDown == 1);

        raw_in_reset();
        for (int i = 0; i < 5000; i++) {
            WCHAR ch = (WCHAR)('0' + (i % 74));
            raw_in_push((INPUT_RECORD_KEY){1, 0, 1, 1, 0x41, 0x1E, ch, 0});
            raw_in_push((INPUT_RECORD_KEY){1, 0, 0, 1, 0x41, 0x1E, ch, 0});
        }
        int total_got = 0;
        while (total_got < 5000) {
            np = 0; nr = 0;
            assert(pPCIW(H_CON_IN, big_buf, 4096, &np) == 1 && np > 0);
            assert(pRCIW(H_CON_IN, big_buf, np, &nr) == 1 && nr == np);
            for (DWORD j = 0; j < nr; j++) assert(big_buf[j].UnicodeChar == (WCHAR)('0' + ((total_got + (int)j) % 74)));
            total_got += (int)nr;
        }
        assert(total_got == 5000 && raw_in_cnt == 0);

        raw_in_reset();
        raw_in_push((INPUT_RECORD_KEY){1, 0, 1, 1, 0x12, 0x38, 0, 0x02});
        raw_in_push((INPUT_RECORD_KEY){1, 0, 1, 1, 0x60, 0x52, 0, 0x02});
        raw_in_push((INPUT_RECORD_KEY){1, 0, 0, 1, 0x12, 0x38, 0x00F1, 0});
        raw_in_push((INPUT_RECORD_KEY){1, 0, 1, 3, 0x41, 0x1E, 'a', 0});
        raw_in_push((INPUT_RECORD_KEY){1, 0, 1, 1, 0x42, 0x30, 'b', 0});
        nr = 0;
        assert(pRCIW(H_CON_IN, big_buf, 64, &nr) == 1 && nr == 5);
        assert(big_buf[0].UnicodeChar == 0x00F1 && big_buf[1].UnicodeChar == 'a' && big_buf[4].UnicodeChar == 'b');
        assert(pFCIB(H_CON_IN) == 1);
    }
    printf("[PASS] Test 12: Burst paste 250 / 5000 ring wrap / Alt+Numpad / Flush\n");

    int new_fails = 0;

    /* === NEW TEST 14 (Bug #1): Burst-paste pacing against uv streamData bytes.Buffer race === */
    {
        static INPUT_RECORD_KEY b[256];
        DWORD np = 0, nr = 0;
        assert(pFCIB(H_CON_IN) == 1);
        sleep_calls = 0; last_sleep_ms = 0;
        /* Single keystroke interactive typing: ZERO Sleep calls! */
        raw_in_push((INPUT_RECORD_KEY){1, 0, 1, 1, 0x41, 0x1E, 'a', 0});
        assert(pPCIW(H_CON_IN, b, 256, &np) == 1 && np == 1);
        assert(pRCIW(H_CON_IN, b, 1, &nr) == 1 && nr == 1);
        assert(pPCIW(H_CON_IN, b, 256, &np) == 1 && np == 0);
        int ok14a = (sleep_calls == 0);
        /* Multi-wave burst paste: Wave 1 (30 chars) -> Read -> Wave 2 (50 chars + 25 arriving DURING Sleep(15)) */
        for (int i = 0; i < 30; i++) raw_in_push((INPUT_RECORD_KEY){1, 0, 1, 1, 0x41, 0x1E, (WCHAR)('a' + (i % 26)), 0});
        assert(pPCIW(H_CON_IN, b, 256, &np) == 1 && np == 30);
        assert(pRCIW(H_CON_IN, b, 30, &nr) == 1 && nr == 30);
        int sc_before = sleep_calls;
        for (int i = 0; i < 50; i++) raw_in_push((INPUT_RECORD_KEY){1, 0, 1, 1, 0x42, 0x30, (WCHAR)('A' + (i % 26)), 0});
        sleep_inject_chars = 25;
        assert(pPCIW(H_CON_IN, b, 256, &np) == 1 && np == 75);
        int ok14b = (sleep_calls == sc_before + 1 && last_sleep_ms == 15);
        assert(pRCIW(H_CON_IN, b, 75, &nr) == 1 && nr == 75);
        for (int i = 0; i < 50; i++) assert(b[i].UnicodeChar == (WCHAR)('A' + (i % 26)));
        for (int i = 0; i < 25; i++) assert(b[50 + i].UnicodeChar == (WCHAR)('0' + (i % 10)));
        if (!ok14a || !ok14b) {
            fprintf(stderr, "[FAIL] Test 14 (Bug #1 burst-paste pacing): ok14a=%d ok14b=%d sleep_calls=%d last_ms=%u\n",
                    ok14a, ok14b, sleep_calls, last_sleep_ms);
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 14: Burst-paste Sleep(15) pacing (0 sleeps on typing, 1 sleep on multi-wave paste)\n");
        }
    }

    /* === NEW TEST 15 (Bug #2): CSI ? 7 l / ? 7 h (DECAWM) for uv putCellLR & paintLine === */
    {
        reset_console();
        send_ascii_chunks(pWCW, "\x1b[25;79H\x1b[?7lX\x1b[?7h", 2);
        int ok15a = (scr_ch[WIN_BOT][78] == 'X' && scr_ch[WIN_BOT][79] == ' ' && cur_x == 78 && cur_y == WIN_BOT);
        send_ascii_chunks(pWCW, "\x1b[1;78H\x1b[?7lABCD\x1b[?7h", 2);
        int ok15b = (scr_ch[WIN_TOP][77] == 'A' && scr_ch[WIN_TOP][78] == 'D' && scr_ch[WIN_TOP][79] == ' ' && cur_x == 78 && cur_y == WIN_TOP);
        send_ascii_chunks(pWCW, "\x1b[2;78H\x1b[?7lQ\x1b[5b\x1b[?7h", 2);
        int ok15c = (scr_ch[WIN_TOP + 1][77] == 'Q' && scr_ch[WIN_TOP + 1][78] == 'Q' && scr_ch[WIN_TOP + 1][79] == ' ' && cur_x == 78 && cur_y == WIN_TOP + 1);
        if (!ok15a || !ok15b || !ok15c) {
            fprintf(stderr, "[FAIL] Test 15 (Bug #2 DECAWM ?7l/?7h): ok15a=%d ok15b=%d ok15c=%d (cur_x=%d cur_y=%d ch78=%c ch79=%c)\n",
                    ok15a, ok15b, ok15c, cur_x, cur_y, (char)scr_ch[WIN_BOT][78], (char)scr_ch[WIN_BOT][79]);
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 15: DECAWM (?7l/?7h) putCellLR, paintLine right-edge clamp & REP\n");
        }
    }

    /* === NEW TEST 16 (Bug #3): Logical right margin (col 78) in ICH/IRM/DCH/CHA/CUF === */
    {
        reset_console();
        send_ascii_chunks(pWCW, "\x1b[1;1HA\x1b[1;79HZ\x1b[1;1H\x1b[1@", 3);
        int ok16a = (scr_ch[WIN_TOP][79] == ' ');
        send_ascii_chunks(pWCW, "\x1b[1;1H\x1b[1P", 3);
        int ok16b = (scr_ch[WIN_TOP][78] == ' ' && scr_ch[WIN_TOP][79] == ' ');
        send_ascii_chunks(pWCW, "\x1b[1;1H\x1b[999G", 3);
        int ok16c = (cur_x == 78);
        send_ascii_chunks(pWCW, "\x1b[1;1H\x1b[999C", 3);
        int ok16d = (cur_x == 78);
        if (!ok16a || !ok16b || !ok16c || !ok16d) {
            fprintf(stderr, "[FAIL] Test 16 (Bug #3 logical right margin 78): ok16a=%d(ch79='%c') ok16b=%d(ch78='%c') ok16c=%d ok16d=%d(cur_x=%d)\n",
                    ok16a, (char)scr_ch[WIN_TOP][79], ok16b, (char)scr_ch[WIN_TOP][78], ok16c, ok16d, cur_x);
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 16: Logical right margin (col 78) consistent across ICH/DCH/CHA/CUF\n");
        }
    }

    /* === NEW TEST 17 (Bug #4): Literal '\n' (LF) & ESC D (IND) inside DECSTBM scroll region === */
    {
        reset_console();
        send_ascii_chunks(pWCW, "\x1b[1;1HROW1\x1b[2;1HROW2\x1b[3;1HROW3\x1b[4;1HROW4\x1b[5;1HROW5", 8);
        send_ascii_chunks(pWCW, "\x1b[2;4r\x1b[4;1H\n", 2);
        int ok17a = check_row_prefix(0, "ROW1", "T17a") && check_row_prefix(1, "ROW3", "T17a") &&
                    check_row_prefix(2, "ROW4", "T17a") && check_row_prefix(3, "    ", "T17a") &&
                    check_row_prefix(4, "ROW5", "T17a") && (cur_y == WIN_TOP + 3);
        send_ascii_chunks(pWCW, "\x1b""D", 1);
        int ok17b = check_row_prefix(0, "ROW1", "T17b") && check_row_prefix(1, "ROW4", "T17b") &&
                    check_row_prefix(2, "    ", "T17b") && check_row_prefix(4, "ROW5", "T17b") &&
                    (cur_y == WIN_TOP + 3);
        send_ascii_chunks(pWCW, "\x1b[r", 3);
        if (!ok17a || !ok17b) {
            fprintf(stderr, "[FAIL] Test 17 (Bug #4 LF/IND in DECSTBM): ok17a=%d ok17b=%d cur_y=%d\n", ok17a, ok17b, cur_y - WIN_TOP);
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 17: Literal '\\n' (LF) & ESC D (IND) scroll inside DECSTBM region\n");
        }
    }

    /* === NEW TEST 18 (Bug #5): UTF-16 surrogate pair decoding in WriteConsoleW (U+1F836 width 1 vs U+1F4CE width 2) === */
    {
        reset_console();
        WCHAR wsurr[] = {
            0x1B,'[','1',';','1','H',
            0xD83E, 0xDC36, 'A',          /* U+1F836 (width 1) -> ">A" */
            0xDBFB, 0xDEEE, 'B',          /* U+10EEEE (width 1) -> " B" */
            0xD83D, 0xDCCE, 'C',          /* U+1F4CE (width 2) -> "* C" */
            0xD83D, 0xDDBC, 'D',          /* U+1F5BC (width 1) -> "#D" */
            0xD83D, 'E',                  /* orphan high surrogate -> "*E" */
            0xD83D, 0xD83E, 0xDC36, 'F'   /* orphan high + valid U+1F836 -> "*>F" */
        };
        send_wstr(pWCW, wsurr, (int)(sizeof(wsurr)/sizeof(WCHAR)), 1);
        int ok18a = check_row_prefix(0, ">A B* C#D*E*>F", "T18a");
        /* Emoji inside OSC title via UTF-8 WriteFile MUST NOT leak "* " */
        const char *osc_em = "\x1b[2;1H\x1b]2;\xf0\x9f\x93\x8eTitle\x07OK";
        assert(pWF(H_CON_OUT, osc_em, (DWORD)strlen(osc_em), &wr, NULL) == 1);
        int ok18b = check_row_prefix(1, "OK  ", "T18b");
        if (!ok18a || !ok18b) {
            fprintf(stderr, "[FAIL] Test 18 (Bug #5 UTF-16 surrogates / OSC emoji): ok18a=%d ok18b=%d\n", ok18a, ok18b);
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 18: UTF-16 surrogate reassembly (U+1F836 -> 1-cell '>') + OSC emoji safety\n");
        }
    }

    /* === NEW TEST 19 (Bug #6): Zero-width Cf drops, new Lucida glyphs, >16-param SGR, invalid EL/ED === */
    {
        reset_console();
        WCHAR wmisc[] = {
            0x1B,'[','1',';','1','H',
            'A', 0x2063, 0x2064, 0x206A, 0x206B, 0xFFF9, 0xFFFA, 0xFFFB, 'B',
            0x2715, 0x2194, 0x21D0, 0x21D1, 0x21D2, 0x21D3, 0x21D4, 0x265B, 0xFFFD
        };
        send_wstr(pWCW, wmisc, (int)(sizeof(wmisc)/sizeof(WCHAR)), 2);
        int ok19a = check_row_prefix(0, "ABx=<^>v=*?", "T19a");
        /* 20-param SGR: trailing 38;2;0;250;250 (params 16..20) must apply cyan fg on red bg (0xCB) */
        send_ascii_chunks(pWCW, "\x1b[2;1H\x1b[0;1;3;4;5;9;58;2;1;2;3;48;2;250;0;0;38;2;0;250;250mX\x1b[0m", 3);
        int ok19b = (scr_ch[WIN_TOP + 1][0] == 'X' && scr_at[WIN_TOP + 1][0] == 0xCB);
        /* Invalid EL 3 / ED 4 must NOT erase existing text */
        send_ascii_chunks(pWCW, "\x1b[3;1HKEEP\x1b[3;1H\x1b[3K\x1b[4J", 3);
        int ok19c = check_row_prefix(2, "KEEP", "T19c");
        if (!ok19a || !ok19b || !ok19c) {
            fprintf(stderr, "[FAIL] Test 19 (Bug #6 Cf/glyphs/20-param SGR/invalid EL): ok19a=%d ok19b=%d(attr=0x%02x) ok19c=%d\n",
                    ok19a, ok19b, scr_at[WIN_TOP + 1][0], ok19c);
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 19: Zero-width Cf drops, Lucida glyphs, 20-param SGR, invalid EL/ED guards\n");
        }
    }

    /* === NEW TEST 20 (Live Bug #1 & #4a): DISABLE_NEWLINE_AUTO_RETURN (0x0008) emulation === */
    {
        reset_console();
        /* 20a: Input handle ENABLE_WINDOW_INPUT (0x0008) MUST NOT enable output NO_LF_CR */
        assert(pSCM(H_CON_OUT, 0x0003) == 1);
        assert(pSCM(H_CON_IN, 0x0208) == 1);
        send_ascii_chunks(pWCW, "\x1b[1;10H\nX", 2);
        int ok20a = (scr_ch[win_top + 1][0] == 'X' && cur_x == 1);
        /* 20b: Output handle DISABLE_NEWLINE_AUTO_RETURN (0x0008 | 0x0004 | 0x0003 = 0x000F) preserves cur_x on LF */
        reset_console();
        assert(pSCM(H_CON_OUT, 0x000F) == 1 && last_scm_out_mode == 0x0003);
        /* Reproduce uv.relativeCursorMove styled-span update across lines: LF keeps cur_x! */
        send_ascii_chunks(pWCW,
            "\x1b[1;1HListo. Cree D:\\prueba_xp.txt con el texto \"hola\" y luego lo edite para que"
            "\x1b[2;1Hdiga \"hola mundo\""
            "\x1b[1;11H\n\x1b[7C."
            "\x1b[3;1H  Comparticion mismo esto"
            "\x1b[4;1H  PowerShell 2."
            "\x1b[3;16H\n0.", 3);
        int ok20b = check_row_prefix(0, "Listo. Cree D:\\prueba_xp.txt con el texto \"hola\" y luego lo edite para que", "T20b0") &&
                    check_row_prefix(1, "diga \"hola mundo\".", "T20b1") &&
                    check_row_prefix(2, "  Comparticion mismo esto", "T20b2") &&
                    check_row_prefix(3, "  PowerShell 2.0.", "T20b3");
        /* 20c: LF at bottom row (cur_y == win_bot) scrolls XP viewport AND preserves cur_x != 0 */
        reset_console();
        send_ascii_chunks(pWCW, "\x1b[25;13H\nZ", 2);
        int ok20c = (win_top == WIN_TOP + 1 && win_bot == WIN_BOT + 1 &&
                     cur_y == win_bot && cur_x == 13 && scr_ch[win_bot][12] == 'Z' && scr_ch[win_bot][0] == ' ');
        /* 20d: Explicit CR+LF still resets cur_x = 0 even when NO_LF_CR == 1 */
        reset_console();
        send_ascii_chunks(pWCW, "\x1b[1;10H\r\nQ", 3);
        int ok20d = (cur_y == win_top + 1 && cur_x == 1 && scr_ch[win_top + 1][0] == 'Q');
        /* 20e: Restoring SetConsoleMode(H_CON_OUT, 0x0003) (TUI exit / chat.bat) restores CR+LF */
        reset_console();
        assert(pSCM(H_CON_OUT, 0x0003) == 1);
        send_ascii_chunks(pWCW, "\x1b[1;10H\nW", 2);
        int ok20e = (cur_y == win_top + 1 && cur_x == 1 && scr_ch[win_top + 1][0] == 'W');
        if (!ok20a || !ok20b || !ok20c || !ok20d || !ok20e) {
            fprintf(stderr, "[FAIL] Test 20 (DISABLE_NEWLINE_AUTO_RETURN): ok20a=%d ok20b=%d ok20c=%d ok20d=%d ok20e=%d\n",
                    ok20a, ok20b, ok20c, ok20d, ok20e);
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 20: DISABLE_NEWLINE_AUTO_RETURN (0x0008) mid-screen, bottom-scroll, CR+LF & restore\n");
        }
    }

    /* === NEW TEST 21 (Live Bug #1b & #4b): Logical 79-col auto-wrap, xenl CUB, double-ESC, combining marks, BMP emojis === */
    {
        reset_console();
        /* 21a: Exact 79-char line stops at pending-wrap (cur_x==79, col 79 clean); 80th char wraps to (0, row+1) */
        char line105[128];
        for (int i = 0; i < 79; i++) line105[i] = (char)('a' + (i % 26));
        memcpy(line105 + 79, "Win32_LogicalDisk_Format_!", 26);
        line105[105] = 0;
        send_ascii_chunks(pWCW, "\x1b[1;1H", 6);
        send_ascii_chunks(pWCW, line105, 105);
        int ok21a = (scr_ch[win_top][78] == (WCHAR)line105[78] &&
                     scr_ch[win_top][79] == ' ' &&
                     check_row_prefix(1, "Win32_LogicalDisk_Format_!", "T21a"));
        /* 21b: Writing 79 chars at bottom row does NOT scroll; CR after 79th char stays on same row! */
        reset_console();
        char line79[80];
        memset(line79, 'M', 79);
        line79[79] = 0;
        send_ascii_chunks(pWCW, "\x1b[25;1H", 7);
        send_ascii_chunks(pWCW, line79, 79);
        int ok21b_pre = (win_top == WIN_TOP && cur_y == WIN_BOT && cur_x == 79 && scr_ch[WIN_BOT][79] == ' ');
        send_ascii_chunks(pWCW, "\rA", 2);
        int ok21b = ok21b_pre && (win_top == WIN_TOP && cur_y == WIN_BOT && cur_x == 1 && scr_ch[WIN_BOT][0] == 'A');
        /* 21c: CUB 1 from pending-wrap col 79 lands on col 77 (VT100 xenl) */
        reset_console();
        send_ascii_chunks(pWCW, "\x1b[1;1H", 6);
        send_ascii_chunks(pWCW, line79, 79);
        send_ascii_chunks(pWCW, "\x1b[1DZ", 5);
        int ok21c = (scr_ch[win_top][77] == 'Z' && scr_ch[win_top][78] == 'M' && scr_ch[win_top][79] == ' ');
        /* 21d: Double ESC + combining marks dropped + BMP width-2 emojis */
        reset_console();
        WCHAR w21d[] = {
            0x1B,'[','1',';','1','H',
            0x1B, 0x1B, '[','3','1','m', 'R', 0x1B,'[','0','m',
            'e', 0x0301, 'A', 0x20DD, 'B', 0xFE20, 'C',
            0x26A1, 0x26D4, 0x274E, 0x2753, 0x2B50, 0x2B55, '!'
        };
        send_wstr(pWCW, w21d, (int)(sizeof(w21d)/sizeof(WCHAR)), 1);
        int ok21d = (scr_at[win_top][0] == 0x04 &&
                     check_row_prefix(0, "ReABC! x x ? * o !", "T21d"));
        if (!ok21a || !ok21b || !ok21c || !ok21d) {
            fprintf(stderr, "[FAIL] Test 21 (wrap/xenl/ESC/combining/emoji): ok21a=%d ok21b=%d ok21c=%d ok21d=%d\n",
                    ok21a, ok21b, ok21c, ok21d);
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 21: Logical 79-col auto-wrap, xenl CUB, double-ESC, combining marks & BMP emojis\n");
        }
    }

    /* === NEW TEST 22 (Live Bug #2): Readable bright blue/cyan on dark bg vs preserved dark blue on light bg === */
    {
        reset_console();
        send_ascii_chunks(pWCW,
            "\x1b[1;1H"
            "\x1b[0;34mA"                 /* SGR 34 on black -> 0x09 */
            "\x1b[0;2;34mB"               /* dim SGR 34 on black -> 0x09 */
            "\x1b[0;2;94mC"               /* dim SGR 94 on black -> 0x09 */
            "\x1b[0;38;5;4mD"             /* 256-color 4 -> 0x09 */
            "\x1b[0;38;5;18mE"            /* 256-color navy #000087 -> 0x09 */
            "\x1b[0;38;2;0;0;140mF"       /* RGB dark blue -> 0x09 */
            "\x1b[0;38;2;66;133;244mG"    /* Google Blue #4285F4 -> 0x0B */
            "\x1b[0;38;2;138;180;248mH"   /* Light Blue #8AB4F8 -> 0x0B */
            "\x1b[0;38;2;26;115;232mI"    /* Link Blue #1A73E8 -> 0x0B */
            "\x1b[0;38;5;68mJ"            /* xterm 68 #5F87D7 -> 0x0B */
            "\x1b[0;38;5;26mK"            /* xterm 26 #005FD7 -> 0x09 */
            "\x1b[0;100;34mL"             /* SGR 34 on dark gray bg (8) -> 0x89 */
            "\x1b[0;47;34mM"              /* SGR 34 on light gray bg (7) -> 0x71 */
            "\x1b[0;107;34mN"             /* SGR 34 on bright white bg (15) -> 0xF1 */
            "\x1b[0;7;44mO"               /* reverse video fg=7,bg=1 -> fg=1,bg=7 -> 0x71 */
            "\x1b[0;48;2;66;133;244;37mP" /* bg RGB blue stays unboosted -> 0x87 */
            "\x1b[0;38;2;100;116;139mQ"   /* muted slate gray stays 0x08 */
            "\x1b[0m", 4);
        WORD exp22[17] = {
            0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x0B, 0x0B,
            0x0B, 0x0B, 0x09, 0x89, 0x71, 0xF1, 0x71, 0x87, 0x08
        };
        int ok22 = 1;
        for (int i = 0; i < 17; i++) {
            if (scr_at[win_top][i] != exp22[i]) {
                fprintf(stderr, "[FAIL] Test 22 col %d ('%c'): got 0x%02x, expected 0x%02x\n",
                        i, (char)scr_ch[win_top][i], scr_at[win_top][i], exp22[i]);
                ok22 = 0;
            }
        }
        if (!ok22) {
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 22: SGR 34 / 256-color / RGB blue legibility on dark bg & light-bg preservation\n");
        }
    }

    /* === NEW TEST 23 (Live Bug #3): CreateProcessW PowerShell 2.0 -InputFormat None & pipe stdin -> NUL === */
    {
        WCHAR app[256], cmd[512];
        uint8_t si_buf[0x70];
        nul_open_cnt = nul_close_cnt = heap_alloc_cnt = heap_free_cnt = 0;
        cp_force_fail = 0;

        /* 23a: agy.exe exact invocation (extended SI + STARTF_USESTDHANDLES + pipe stdin) */
        memset(si_buf, 0, sizeof(si_buf));
        *(DWORD *)si_buf = 0x70;
        *(DWORD *)(si_buf + 0x3C) = 0x100; /* STARTF_USESTDHANDLES */
        *(HANDLE *)(si_buf + 0x50) = H_PIPE_IN;
        *(HANDLE *)(si_buf + 0x58) = H_PIPE_OUT;
        *(HANDLE *)(si_buf + 0x60) = H_PIPE_OUT;
        ascii_to_w("C:\\WINDOWS\\system32\\WindowsPowerShell\\v1.0\\powershell.exe", app, 256);
        ascii_to_w("\"C:\\WINDOWS\\system32\\WindowsPowerShell\\v1.0\\powershell.exe\" -Command \"Get-ChildItem\"", cmd, 512);
        assert(pCPW(app, cmd, NULL, NULL, 1, 0x00080000, NULL, NULL, si_buf, NULL) == 1);
        int ok23a = (strcmp(cp_seen_cmdline,
                            "\"C:\\WINDOWS\\system32\\WindowsPowerShell\\v1.0\\powershell.exe\" -InputFormat None -Command \"Get-ChildItem\"") == 0 &&
                     cp_seen_stdin == H_NUL && cp_seen_stdout == H_PIPE_OUT && cp_seen_stderr == H_PIPE_OUT &&
                     *(HANDLE *)(si_buf + 0x50) == H_PIPE_IN &&
                     nul_open_cnt == 1 && nul_close_cnt == 1 && heap_alloc_cnt == 1 && heap_free_cnt == 1);

        /* 23b: Plain STARTUPINFOW (cb=0x68, no EXTENDED_STARTUPINFO_PRESENT), lpAppName=NULL, -NoProfile -c */
        *(DWORD *)si_buf = 0x68;
        ascii_to_w("powershell -NoProfile -c \"echo hi\"", cmd, 512);
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 1);
        int ok23b = (strcmp(cp_seen_cmdline, "powershell -NoProfile -InputFormat None -c \"echo hi\"") == 0 &&
                     cp_seen_stdin == H_NUL);

        /* 23c: -Command -1 (negative expression) + -InputFormat inside script body AFTER -Command */
        ascii_to_w("powershell.exe -Command -1 -InputFormat", cmd, 512);
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 1);
        int ok23c = (strcmp(cp_seen_cmdline, "powershell.exe -InputFormat None -Command -1 -InputFormat") == 0 &&
                     cp_seen_stdin == H_NUL);

        /* 23d: Negative guards — MUST NOT touch -Command -, existing -InputFormat, -File, interactive, cmd.exe, non-pipe, bInherit=0 */
        ascii_to_w("powershell.exe -Command -", cmd, 512);
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 1);
        int ok23d = (strcmp(cp_seen_cmdline, "powershell.exe -Command -") == 0 && cp_seen_stdin == H_PIPE_IN);

        ascii_to_w("powershell.exe -InputFormat Text -Command \"dir\"", cmd, 512);
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 1);
        ok23d = ok23d && (strcmp(cp_seen_cmdline, "powershell.exe -InputFormat Text -Command \"dir\"") == 0 && cp_seen_stdin == H_PIPE_IN);

        ascii_to_w("powershell.exe -File foo.ps1 -Command bar", cmd, 512);
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 1);
        ok23d = ok23d && (strcmp(cp_seen_cmdline, "powershell.exe -File foo.ps1 -Command bar") == 0 && cp_seen_stdin == H_PIPE_IN);

        ascii_to_w("powershell.exe -NoLogo", cmd, 512);
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 1);
        ok23d = ok23d && (strcmp(cp_seen_cmdline, "powershell.exe -NoLogo") == 0 && cp_seen_stdin == H_PIPE_IN);

        ascii_to_w("cmd.exe /c powershell.exe -Command dir", cmd, 512);
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 1);
        ok23d = ok23d && (strcmp(cp_seen_cmdline, "cmd.exe /c powershell.exe -Command dir") == 0 && cp_seen_stdin == H_PIPE_IN);

        *(HANDLE *)(si_buf + 0x50) = H_FILE;
        ascii_to_w("powershell.exe -Command \"dir\"", cmd, 512);
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 1);
        ok23d = ok23d && (strcmp(cp_seen_cmdline, "powershell.exe -Command \"dir\"") == 0 && cp_seen_stdin == H_FILE);

        *(HANDLE *)(si_buf + 0x50) = H_PIPE_IN;
        assert(pCPW(NULL, cmd, NULL, NULL, 0, 0, NULL, NULL, si_buf, NULL) == 1);
        ok23d = ok23d && (strcmp(cp_seen_cmdline, "powershell.exe -Command \"dir\"") == 0 && cp_seen_stdin == H_PIPE_IN);

        /* 23e: Failure path preserves LastError and leaks zero handles/memory */
        cp_force_fail = 1; cp_fail_err = 2; last_err = 0;
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 0);
        int ok23e = (last_err == 2 && nul_open_cnt == nul_close_cnt && heap_alloc_cnt == heap_free_cnt);
        cp_force_fail = 0;

        if (!ok23a || !ok23b || !ok23c || !ok23d || !ok23e) {
            fprintf(stderr, "[FAIL] Test 23 (CreateProcessW PowerShell 2.0): a=%d b=%d c=%d d=%d e=%d cmd='%s' err=%u\n",
                    ok23a, ok23b, ok23c, ok23d, ok23e, cp_seen_cmdline, last_err);
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 23: CreateProcessW PowerShell 2.0 -InputFormat None + NUL stdin + guards + zero leaks\n");
        }
    }

    /* === NEW TEST 24 (Live Bug #5): /new screen clear CSI 0 J / CSI 2 J / CSI 3 J across full buffer === */
    {
        /* 24a: ED 0 clears through dwSize.Y - 1 (including stale rows below win_bot) */
        reset_console();
        for (int y = 0; y < BUF_H; y++) for (int x = 0; x < BUF_W; x++) scr_ch[y][x] = 'X';
        cur_x = 5; cur_y = win_top + 20;
        send_ascii_chunks(pWCW, "\x1b[0J", 4);
        int ok24a = (scr_ch[0][0] == 'X' && scr_ch[win_top + 20][4] == 'X' &&
                     scr_ch[win_top + 20][5] == ' ' && scr_ch[win_bot][79] == ' ' &&
                     scr_ch[win_bot + 1][0] == ' ' && scr_ch[BUF_H - 1][79] == ' ');

        /* 24b: ED 0 even when cur_y > win_bot still clears to dwSize.Y - 1 */
        reset_console();
        for (int y = 0; y < BUF_H; y++) for (int x = 0; x < BUF_W; x++) scr_ch[y][x] = 'Y';
        cur_x = 0; cur_y = win_bot + 4;
        send_ascii_chunks(pWCW, "\x1b[J", 3);
        int ok24b = (scr_ch[win_bot + 3][0] == 'Y' && scr_ch[win_bot + 4][0] == ' ' && scr_ch[BUF_H - 1][79] == ' ');

        /* 24c: ED 2 clears [win_top .. BUF_H - 1] (preserves scrollback 0..win_top-1, clears below win_bot!) */
        reset_console();
        for (int y = 0; y < BUF_H; y++) for (int x = 0; x < BUF_W; x++) scr_ch[y][x] = 'Z';
        send_ascii_chunks(pWCW, "\x1b[2J", 4);
        int ok24c = (scr_ch[0][0] == 'Z' && scr_ch[win_top - 1][79] == 'Z' &&
                     scr_ch[win_top][0] == ' ' && scr_ch[win_bot][79] == ' ' &&
                     scr_ch[win_bot + 1][0] == ' ' && scr_ch[BUF_H - 1][79] == ' ');

        /* 24d: Exact InlineStrategy.Reset /new sequence: CSI 2 J + CSI 3 J + CSI H clears ALL 0..BUF_H-1 */
        reset_console();
        for (int y = 0; y < BUF_H; y++) for (int x = 0; x < BUF_W; x++) scr_ch[y][x] = '#';
        cur_x = 15; cur_y = win_bot;
        send_ascii_chunks(pWCW, "\x1b[2J\x1b[3J\x1b[H", 3);
        int ok24d = (cur_x == 0 && cur_y == win_top);
        for (int y = 0; y < BUF_H && ok24d; y++)
            for (int x = 0; x < BUF_W; x++)
                if (scr_ch[y][x] != ' ') { ok24d = 0; break; }

        if (!ok24a || !ok24b || !ok24c || !ok24d) {
            fprintf(stderr, "[FAIL] Test 24 (/new ED 0/2/3): a=%d b=%d c=%d d=%d\n", ok24a, ok24b, ok24c, ok24d);
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 24: /new screen clear (CSI 0 J / 2 J / 3 J / H across full console buffer)\n");
        }
    }

    /* === ADVERSARIAL TEST 25: GetConsoleMode returns emulated VT flags so mid-session RMW preserves NO_LF_CR === */
    {
        reset_console();
        DWORD mode = 0, inmode = 0;
        /* 25a: Enable Win10 VT + DISABLE_NEWLINE_AUTO_RETURN on output, Win10 VT input on input */
        assert(pSCM(H_CON_OUT, 0x000F) == 1);
        assert(pSCM(H_CON_IN,  0x0207) == 1);
        last_err = 0x1234;
        assert(pGCM(H_CON_OUT, &mode) == 1);
        int ok25a = (mode == 0x000F && last_err == 0x1234);
        assert(pGCM(H_CON_IN, &inmode) == 1);
        int ok25b = (inmode == 0x0207);
        /* 25c: Simulate store.consoleOutputSupportsVT / logrus / plugins RMW: GetConsoleMode -> SetConsoleMode(mode | 4) */
        assert(pSCM(H_CON_OUT, mode | 0x0004) == 1);
        send_ascii_chunks(pWCW, "\x1b[1;10H\nK", 2);
        int ok25c = (cur_y == win_top + 1 && cur_x == 10 && scr_ch[win_top + 1][9] == 'K' && scr_ch[win_top + 1][0] == ' ');
        /* 25d: Restoring original mode 0x0003 clears emulated output VT flags & NO_LF_CR, leaving input mode intact */
        assert(pSCM(H_CON_OUT, 0x0003) == 1);
        assert(pGCM(H_CON_OUT, &mode) == 1);
        assert(pGCM(H_CON_IN, &inmode) == 1);
        reset_console();
        send_ascii_chunks(pWCW, "\x1b[1;10H\nL", 2);
        int ok25d = (mode == 0x0003 && inmode == 0x0207 && cur_x == 1 && scr_ch[win_top + 1][0] == 'L');
        /* 25e: Non-console handle still fails GetConsoleMode with ERROR_INVALID_HANDLE (6) */
        last_err = 0;
        DWORD badmode = 0xDEADBEEF;
        int ok25e = (pGCM(H_FILE, &badmode) == 0 && last_err == 6 && badmode == 0xDEADBEEF);
        if (!ok25a || !ok25b || !ok25c || !ok25d || !ok25e) {
            fprintf(stderr, "[FAIL] Test 25 (GetConsoleMode VT RMW): a=%d(mode=0x%x) b=%d(in=0x%x) c=%d(cx=%d) d=%d e=%d\n",
                    ok25a, mode, ok25b, inmode, ok25c, cur_x, ok25d, ok25e);
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 25: GetConsoleMode reports emulated VT flags & preserves NO_LF_CR across RMW\n");
        }
    }

    /* === ADVERSARIAL TEST 26: Backspace ('\b', 0x08) at pending-wrap col 79 (VT100 xenl) === */
    {
        reset_console();
        char line79[80];
        memset(line79, 'M', 79);
        line79[79] = 0;
        send_ascii_chunks(pWCW, "\x1b[1;1H", 6);
        send_ascii_chunks(pWCW, line79, 79);
        /* uv.relativeCursorMove emits raw '\b' even in conservative mode! At pending-wrap (col 79), \b must land on col 77 */
        send_ascii_chunks(pWCW, "\bZ", 2);
        int ok26a = (scr_ch[win_top][77] == 'Z' && scr_ch[win_top][78] == 'M' && scr_ch[win_top][79] == ' ' && cur_x == 78);
        /* Normal mid-line '\b' still moves left by 1 */
        send_ascii_chunks(pWCW, "\x1b[2;1HABCD\bX", 3);
        int ok26b = check_row_prefix(1, "ABCX", "T26b");
        if (!ok26a || !ok26b) {
            fprintf(stderr, "[FAIL] Test 26 (xenl BS): a=%d(c77='%c',c78='%c',cx=%d) b=%d\n",
                    ok26a, (char)scr_ch[win_top][77], (char)scr_ch[win_top][78], cur_x, ok26b);
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 26: Backspace (0x08) at pending-wrap col 79 honors VT100 xenl\n");
        }
    }

    /* === ADVERSARIAL TEST 27: EL 0, ECH 1, DCH 1, ICH 1, ED 0 at pending-wrap col 79 === */
    {
        char line79[80];
        memset(line79, 'M', 79);
        line79[79] = 0;

        /* 27a: EL 0 (CSI K) at pending-wrap col 79 must erase col 78 */
        reset_console();
        send_ascii_chunks(pWCW, "\x1b[1;1H", 6);
        send_ascii_chunks(pWCW, line79, 79);
        send_ascii_chunks(pWCW, "\x1b[K", 3);
        int ok27a = (scr_ch[win_top][77] == 'M' && scr_ch[win_top][78] == ' ' && scr_ch[win_top][79] == ' ');

        /* 27b: ECH 1 (CSI 1 X) at pending-wrap col 79 must erase col 78 */
        reset_console();
        send_ascii_chunks(pWCW, "\x1b[1;1H", 6);
        send_ascii_chunks(pWCW, line79, 79);
        send_ascii_chunks(pWCW, "\x1b[1X", 4);
        int ok27b = (scr_ch[win_top][77] == 'M' && scr_ch[win_top][78] == ' ');

        /* 27c: DCH 1 (CSI 1 P) at pending-wrap col 79 must delete col 78 */
        reset_console();
        send_ascii_chunks(pWCW, "\x1b[1;1H", 6);
        send_ascii_chunks(pWCW, line79, 79);
        send_ascii_chunks(pWCW, "\x1b[1P", 4);
        int ok27c = (scr_ch[win_top][77] == 'M' && scr_ch[win_top][78] == ' ');

        /* 27d: ICH 1 (CSI 1 @) at pending-wrap col 79 must blank col 78 */
        reset_console();
        send_ascii_chunks(pWCW, "\x1b[1;1H", 6);
        send_ascii_chunks(pWCW, line79, 79);
        send_ascii_chunks(pWCW, "\x1b[1@", 4);
        int ok27d = (scr_ch[win_top][77] == 'M' && scr_ch[win_top][78] == ' ');

        /* 27e: ED 0 (CSI J) at pending-wrap col 79 must erase col 78 and rows below */
        reset_console();
        send_ascii_chunks(pWCW, "\x1b[2;1HBELOW\x1b[1;1H", 13);
        send_ascii_chunks(pWCW, line79, 79);
        send_ascii_chunks(pWCW, "\x1b[J", 3);
        int ok27e = (scr_ch[win_top][77] == 'M' && scr_ch[win_top][78] == ' ' && scr_ch[win_top + 1][0] == ' ');

        if (!ok27a || !ok27b || !ok27c || !ok27d || !ok27e) {
            fprintf(stderr, "[FAIL] Test 27 (pending-wrap erase/edit): EL=%d ECH=%d DCH=%d ICH=%d ED=%d\n",
                    ok27a, ok27b, ok27c, ok27d, ok27e);
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 27: EL 0, ECH 1, DCH 1, ICH 1, ED 0 at pending-wrap col 79\n");
        }
    }

    /* === ADVERSARIAL TEST 28: _vt_flush auto-wrap honors DECSTBM scroll region === */
    {
        reset_console();
        char wrapline[96];
        memset(wrapline, 'A', 79);
        memcpy(wrapline + 79, "WRAP", 5);
        send_ascii_chunks(pWCW, "\x1b[2;1HROW2\x1b[3;1HROW3\x1b[5;1HKEYP_ROW5\x1b[2;4r\x1b[4;1H", 8);
        send_ascii_chunks(pWCW, wrapline, 83);
        send_ascii_chunks(pWCW, "\x1b[r", 3);
        int ok28 = check_row_prefix(1, "ROW3", "T28_r2") &&
                   (scr_ch[win_top + 2][0] == 'A' && scr_ch[win_top + 2][78] == 'A' && scr_ch[win_top + 2][79] == ' ') &&
                   check_row_prefix(3, "WRAP", "T28_r4") &&
                   check_row_prefix(4, "KEYP_ROW5", "T28_r5");
        /* 28b: Multi-line wrap starting above mbot and scrolling twice inside [2..4] preserves row 1 & row 5 */
        reset_console();
        char longwrap[170];
        memset(longwrap, 'X', 79);
        memset(longwrap + 79, 'Y', 79);
        memcpy(longwrap + 158, "END5!", 6);
        send_ascii_chunks(pWCW, "\x1b[1;1HTOP_FIXED\x1b[5;1HBOT_FIXED\x1b[2;4r\x1b[3;1H", 8);
        send_ascii_chunks(pWCW, longwrap, 163);
        send_ascii_chunks(pWCW, "\x1b[r", 3);
        int ok28b = check_row_prefix(0, "TOP_FIXED", "T28b_top") &&
                    (scr_ch[win_top + 1][0] == 'X' && scr_ch[win_top + 1][78] == 'X') &&
                    (scr_ch[win_top + 2][0] == 'Y' && scr_ch[win_top + 2][78] == 'Y') &&
                    check_row_prefix(3, "END5!", "T28b_r4") &&
                    check_row_prefix(4, "BOT_FIXED", "T28b_bot");
        if (!ok28 || !ok28b) {
            fprintf(stderr, "[FAIL] Test 28 (DECSTBM auto-wrap): ok28=%d ok28b=%d r2='%c' r3='%c' r4='%c' r5='%c'\n",
                    ok28, ok28b, (char)scr_ch[win_top + 1][0], (char)scr_ch[win_top + 2][0],
                    (char)scr_ch[win_top + 3][0], (char)scr_ch[win_top + 4][0]);
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 28: _vt_flush auto-wrap honors DECSTBM scroll margins\n");
        }
    }

    /* === ADVERSARIAL TEST 29: RGB/256 blue stays dark on light bg (47m/107m) & navy (0,0,60) visible on black === */
    {
        reset_console();
        send_ascii_chunks(pWCW,
            "\x1b[1;1H"
            "\x1b[0;47;38;2;66;133;244mA"   /* Google Blue on light gray bg -> 0x71 (NOT 0x7B!) */
            "\x1b[0;38;2;66;133;244;47mB"   /* fg before bg in same SGR -> 0x71 */
            "\x1b[0;107;38;2;138;180;248mC" /* Light Blue on white bg -> 0xF1 (NOT 0xFB!) */
            "\x1b[0;47;38;5;68mD"           /* xterm 68 on light gray bg -> 0x71 */
            "\x1b[0;38;2;0;0;60mE"          /* very dark navy on black -> 0x09 (NOT 0x00!) */
            "\x1b[0;38;2;66;133;244mF"      /* Google Blue on black -> 0x0B */
            "\x1b[47mG"                     /* bg changes to light gray keeping same fg -> 0x71 */
            "\x1b[40mH"                     /* bg returns to black keeping same fg -> 0x0B */
            "\x1b[32mI"                     /* fg changes to green clears blue boost -> 0x02 */
            "\x1b[0m", 4);
        WORD exp29[9] = { 0x71, 0x71, 0xF1, 0x71, 0x09, 0x0B, 0x71, 0x0B, 0x02 };
        int ok29 = 1;
        for (int i = 0; i < 9; i++) {
            if (scr_at[win_top][i] != exp29[i]) {
                fprintf(stderr, "[FAIL] Test 29 col %d ('%c'): got 0x%02x, expected 0x%02x\n",
                        i, (char)scr_ch[win_top][i], scr_at[win_top][i], exp29[i]);
                ok29 = 0;
            }
        }
        if (!ok29) {
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 29: RGB/256 blue adapts to light/dark bg & dark navy (0,0,60) visible on black\n");
        }
    }

    /* === ADVERSARIAL TEST 30: CreateProcessW quoted PowerShell flags & -EncodedCommand / -ec / -enc === */
    {
        WCHAR cmd[512];
        uint8_t si_buf[0x68];
        memset(si_buf, 0, sizeof(si_buf));
        *(DWORD *)si_buf = 0x68;
        *(DWORD *)(si_buf + 0x3C) = 0x100;
        *(HANDLE *)(si_buf + 0x50) = H_PIPE_IN;
        *(HANDLE *)(si_buf + 0x58) = H_PIPE_OUT;
        *(HANDLE *)(si_buf + 0x60) = H_PIPE_OUT;
        nul_open_cnt = nul_close_cnt = heap_alloc_cnt = heap_free_cnt = 0;

        /* 30a: Quoted "-Command" */
        ascii_to_w("powershell.exe \"-Command\" \"Get-Date\"", cmd, 512);
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 1);
        int ok30a = (strcmp(cp_seen_cmdline, "powershell.exe -InputFormat None \"-Command\" \"Get-Date\"") == 0 &&
                     cp_seen_stdin == H_NUL);

        /* 30b: Quoted "-c" after -NoProfile */
        ascii_to_w("powershell.exe -NoProfile \"-c\" \"echo hi\"", cmd, 512);
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 1);
        int ok30b = (strcmp(cp_seen_cmdline, "powershell.exe -NoProfile -InputFormat None \"-c\" \"echo hi\"") == 0 &&
                     cp_seen_stdin == H_NUL);

        /* 30c: -EncodedCommand and -ec */
        ascii_to_w("powershell.exe -NoProfile -EncodedCommand ZQBjAGgAbwAgADIA", cmd, 512);
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 1);
        int ok30c = (strcmp(cp_seen_cmdline, "powershell.exe -NoProfile -InputFormat None -EncodedCommand ZQBjAGgAbwAgADIA") == 0 &&
                     cp_seen_stdin == H_NUL);

        ascii_to_w("powershell.exe -ec ZQBjAGgAbwAgADIA", cmd, 512);
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 1);
        ok30c = ok30c && (strcmp(cp_seen_cmdline, "powershell.exe -InputFormat None -ec ZQBjAGgAbwAgADIA") == 0 &&
                          cp_seen_stdin == H_NUL);

        /* 30d: Quoted "-InputFormat" / "-File" guards must NOT double-inject */
        ascii_to_w("powershell.exe \"-InputFormat\" Text -Command \"dir\"", cmd, 512);
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 1);
        int ok30d = (strcmp(cp_seen_cmdline, "powershell.exe \"-InputFormat\" Text -Command \"dir\"") == 0 &&
                     cp_seen_stdin == H_PIPE_IN);

        ascii_to_w("powershell.exe \"-File\" foo.ps1 -Command bar", cmd, 512);
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 1);
        ok30d = ok30d && (strcmp(cp_seen_cmdline, "powershell.exe \"-File\" foo.ps1 -Command bar") == 0 &&
                          cp_seen_stdin == H_PIPE_IN);

        ascii_to_w("powershell.exe -Command \"-\"", cmd, 512);
        assert(pCPW(NULL, cmd, NULL, NULL, 1, 0, NULL, NULL, si_buf, NULL) == 1);
        ok30d = ok30d && (strcmp(cp_seen_cmdline, "powershell.exe -Command \"-\"") == 0 &&
                          cp_seen_stdin == H_PIPE_IN);

        int ok30_leaks = (nul_open_cnt == nul_close_cnt && heap_alloc_cnt == heap_free_cnt);
        if (!ok30a || !ok30b || !ok30c || !ok30d || !ok30_leaks) {
            fprintf(stderr, "[FAIL] Test 30 (PS quoted flags & EncodedCommand): a=%d b=%d c=%d d=%d leaks=%d last='%s'\n",
                    ok30a, ok30b, ok30c, ok30d, ok30_leaks, cp_seen_cmdline);
            new_fails++;
            if (!soft_new) assert(0);
        } else {
            printf("[PASS] Test 30: CreateProcessW quoted flags (-Command/-c/-InputFormat/-File) & -EncodedCommand/-ec\n");
        }
    }

    /* Test 13: ConEmuANSI=ON passthrough on fresh DLL image */
    munmap(img, imgsz);
    mock_conemu = 1;
    img = load_pe(dll_path, &imgsz);
    pWCW = get_export(img, "WriteConsoleW");
    reset_console();
    WCHAR raw_esc[5] = {0x1B, '[', '3', '1', 'm'};
    assert(pWCW(H_CON_OUT, raw_esc, 5, &wr, NULL) == 1 && raw_wcw_calls == 1 && scr_ch[WIN_TOP][0] == 0x1B);
    printf("[PASS] Test 13: ConEmuANSI=ON passthrough\n");

    munmap(img, imgsz);
    if (new_fails > 0) {
        printf("\nFAILED %d NEW REGRESSION TESTS!\n", new_fails);
        return 1;
    }
    printf("\nALL 30 LIVE X86-64 MACHINE-CODE TESTS PASSED!\n");
    return 0;
}
