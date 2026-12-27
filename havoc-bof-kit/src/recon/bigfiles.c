/*
 * bigfiles - find the largest files below a directory tree.
 *
 * Usage:
 *   bigfiles [path] [count] [maxdepth]
 *
 *   path      root directory, default C:\Users
 *   count     how many files to keep, default 20 (clamped 1..100)
 *   maxdepth  recursion depth, default 6 (clamped 1..12)
 *
 * Walks the tree with FindFirstFileA/FindNextFileA (no shell, no
 * subprocess), keeps the top N largest files in a small heap array and
 * prints them sorted largest first with exact bytes and a human-readable
 * size (B / KB / MB / GB).  Hidden and system files are included;
 * directory reparse points (junctions/symlinks) are skipped to avoid
 * loops.  Unreadable files/directories are skipped silently.
 *
 * Bounded work: stops after 500000 files scanned (warning printed) so a
 * full-drive scan does not run forever.  Strictly read-only; no admin
 * rights required (some system files may be inaccessible without it).
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define BG_MAX_SCAN   500000ULL
#define BG_MAX_COUNT  100
#define BG_MAX_DEPTH  12

typedef struct {
    ULONGLONG size;
    char      path[520];
} BG_ENTRY;

typedef struct {
    BG_ENTRY  *top;
    int        cap;
    int        count;
    int        maxdepth;
    ULONGLONG  scanned;
    ULONGLONG  dirs;
    int        cap_hit;
} BG_CTX;

WINBASEAPI HANDLE WINAPI KERNEL32$FindFirstFileA(LPCSTR lpFileName, LPWIN32_FIND_DATAA lpFindFileData);
WINBASEAPI WINBOOL WINAPI KERNEL32$FindNextFileA(HANDLE hFindFile, LPWIN32_FIND_DATAA lpFindFileData);
WINBASEAPI WINBOOL WINAPI KERNEL32$FindClose(HANDLE hFindFile);
WINBASEAPI DWORD WINAPI KERNEL32$GetFileAttributesA(LPCSTR lpFileName);
WINBASEAPI DWORD WINAPI KERNEL32$GetLastError(VOID);
WINBASEAPI HANDLE WINAPI KERNEL32$GetProcessHeap(VOID);
WINBASEAPI LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
WINBASEAPI WINBOOL WINAPI KERNEL32$HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);

static void bg_join(char *out, size_t cap, const char *dir, const char *name)
{
    size_t n;

    bof_scpy(out, cap, dir);
    n = bof_slen(out);
    if (n > 0 && out[n - 1] != '\\' && out[n - 1] != '/') {
        bof_scat(out, cap, "\\");
    }
    bof_scat(out, cap, name);
}

static int bg_min_index(const BG_CTX *c)
{
    int i;
    int min = 0;

    for (i = 1; i < c->count; i++) {
        if (c->top[i].size < c->top[min].size) {
            min = i;
        }
    }
    return min;
}

static void bg_offer(BG_CTX *c, ULONGLONG size, const char *path)
{
    int idx;

    if (c->count < c->cap) {
        idx = c->count++;
    } else {
        idx = bg_min_index(c);
        if (size <= c->top[idx].size) {
            return;
        }
    }
    c->top[idx].size = size;
    bof_scpy(c->top[idx].path, sizeof(c->top[idx].path), path);
}

static void bg_sort(BG_CTX *c)
{
    int gap, i, j;

    for (gap = c->count / 2; gap > 0; gap /= 2) {
        for (i = gap; i < c->count; i++) {
            BG_ENTRY tmp = c->top[i];
            for (j = i; j >= gap && c->top[j - gap].size < tmp.size; j -= gap) {
                c->top[j] = c->top[j - gap];
            }
            c->top[j] = tmp;
        }
    }
}

static void bg_human(ULONGLONG b, char *out, size_t cap)
{
    static const char *units[] = { "B", "KB", "MB", "GB", "TB" };
    ULONGLONG scale = 1;
    int unit = 0;
    char whole[24];

    while (unit < 4 && b / scale >= 1024ULL) {
        scale *= 1024ULL;
        unit++;
    }
    bof_utoa_u64(b / scale, whole);
    bof_scpy(out, cap, whole);
    if (unit > 0) {
        ULONGLONG rem = b % scale;
        unsigned int frac = (unsigned int)((rem * 100ULL) / scale);
        char f[4];
        f[0] = '.';
        f[1] = (char)('0' + (frac / 10u) % 10u);
        f[2] = (char)('0' + (frac % 10u));
        f[3] = 0;
        bof_scat(out, cap, f);
    }
    bof_scat(out, cap, " ");
    bof_scat(out, cap, units[unit]);
}

static void bg_walk(BG_CTX *c, const char *dir, int depth)
{
    WIN32_FIND_DATAA fd;
    char            search[1024];
    HANDLE          h;

    if (c->cap_hit || depth > c->maxdepth) {
        return;
    }
    bg_join(search, sizeof(search), dir, "*");
    h = KERNEL32$FindFirstFileA(search, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        return;
    }
    c->dirs++;

    do {
        if (bof_scmp(fd.cFileName, ".") == 0 || bof_scmp(fd.cFileName, "..") == 0) {
            continue;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            char child[1024];
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                continue;
            }
            if (depth == c->maxdepth) {
                continue;
            }
            bg_join(child, sizeof(child), dir, fd.cFileName);
            bg_walk(c, child, depth + 1);
            if (c->cap_hit) {
                break;
            }
        } else {
            ULONGLONG size;
            char full[1024];

            if (c->scanned >= BG_MAX_SCAN) {
                c->cap_hit = 1;
                break;
            }
            c->scanned++;
            size = ((ULONGLONG)fd.nFileSizeHigh << 32) | (ULONGLONG)fd.nFileSizeLow;
            if (c->count < c->cap) {
                bg_join(full, sizeof(full), dir, fd.cFileName);
                bg_offer(c, size, full);
            } else if (size > c->top[bg_min_index(c)].size) {
                bg_join(full, sizeof(full), dir, fd.cFileName);
                bg_offer(c, size, full);
            }
        }
    } while (KERNEL32$FindNextFileA(h, &fd));
    KERNEL32$FindClose(h);
}

void go(char *args, int len)
{
    BG_CTX ctx;
    char  *path;
    char  *count_s;
    char  *depth_s;
    char   base[1024];
    HANDLE heap;
    int    i;

    ba_init(args, len);
    path = ba_str();
    count_s = ba_str();
    depth_s = ba_str();

    bof_scpy(base, sizeof(base), (path && path[0]) ? path : "C:\\Users");
    {
        size_t n = bof_slen(base);
        while (n > 1 && (base[n - 1] == '\\' || base[n - 1] == '/')) {
            base[--n] = 0;
        }
    }
    if (bof_scmp(base, "/") == 0) {
        bof_scpy(base, sizeof(base), "\\");
    }

    {
        DWORD attr = KERNEL32$GetFileAttributesA(base);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            BeaconPrintf(CALLBACK_ERROR, "[-] cannot access %s: %lu\n",
                         base, (unsigned long)KERNEL32$GetLastError());
            return;
        }
        if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            BeaconPrintf(CALLBACK_ERROR, "[-] %s is not a directory\n", base);
            return;
        }
    }

    bof_zero(&ctx, sizeof(ctx));
    ctx.cap = (int)bof_parse_uint(count_s, 20, 1, BG_MAX_COUNT);
    ctx.maxdepth = (int)bof_parse_uint(depth_s, 6, 1, BG_MAX_DEPTH);

    heap = KERNEL32$GetProcessHeap();
    ctx.top = (BG_ENTRY *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY,
                                             sizeof(BG_ENTRY) * (SIZE_T)ctx.cap);
    if (!ctx.top) {
        BeaconPrintf(CALLBACK_ERROR, "[-] out of memory\n");
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Largest files under %s (top %d, maxdepth %d) ===\n",
                 base, ctx.cap, ctx.maxdepth);

    bg_walk(&ctx, base, 0);
    bg_sort(&ctx);

    for (i = 0; i < ctx.count; i++) {
        char human[32];
        bg_human(ctx.top[i].size, human, sizeof(human));
        BeaconPrintf(CALLBACK_OUTPUT, "%3d. %14I64u  %10s  %s\n",
                     i + 1, ctx.top[i].size, human, ctx.top[i].path);
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %I64u file(s) examined in %I64u directory visit(s)%s\n",
                 ctx.scanned, ctx.dirs,
                 ctx.cap_hit ? " - stopped at 500000 files (scan capped)" : "");

    KERNEL32$HeapFree(heap, 0, ctx.top);
}
