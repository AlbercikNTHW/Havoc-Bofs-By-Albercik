/*
 * find - fast pattern-based file search (find-like) without spawning a shell.
 *
 * Usage:
 *   find <path> <pattern> [maxdepth]
 *
 * Examples:
 *   find C:\Users alber *.kdbx
 *   find C:\inetpub\wwwroot web.config
 *   find C:\Users *.log 6
 *
 * <path>      root directory (absolute recommended)
 * <pattern>   wildcard mask accepted by FindFirstFile, e.g. *.conf or *.kdbx
 * [maxdepth]  recursion depth, default 4, clamped to 0..16
 *
 * Output: size, last-write time (local) and full path for every matching
 * file.  Directory reparse points (junctions/symlinks) are not followed to
 * avoid loops; hidden/system files are included.  Results are capped at 500
 * to keep C2 output bounded.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define FIND_MAX_RESULTS 500
#define FIND_MAX_DEPTH   16

WINBASEAPI HANDLE WINAPI KERNEL32$FindFirstFileA(LPCSTR lpFileName, LPWIN32_FIND_DATAA lpFindFileData);
WINBASEAPI WINBOOL WINAPI KERNEL32$FindNextFileA(HANDLE hFindFile, LPWIN32_FIND_DATAA lpFindFileData);
WINBASEAPI WINBOOL WINAPI KERNEL32$FindClose(HANDLE hFindFile);
WINBASEAPI BOOL WINAPI KERNEL32$FileTimeToLocalFileTime(const FILETIME *lpFileTime, LPFILETIME lpLocalFileTime);
WINBASEAPI BOOL WINAPI KERNEL32$FileTimeToSystemTime(const FILETIME *lpFileTime, LPSYSTEMTIME lpSystemTime);
WINBASEAPI DWORD WINAPI KERNEL32$GetFileAttributesA(LPCSTR lpFileName);
WINBASEAPI DWORD WINAPI KERNEL32$GetLastError(VOID);

typedef struct {
    const char   *pattern;
    int           maxdepth;
    unsigned long found;
    int           truncated;
} FIND_CTX;

static void path_join(char *out, size_t cap, const char *dir, const char *name)
{
    size_t n;

    bof_scpy(out, cap, dir);
    n = bof_slen(out);
    if (n > 0 && out[n - 1] != '\\' && out[n - 1] != '/') {
        bof_scat(out, cap, "\\");
    }
    bof_scat(out, cap, name);
}

static void print_hit(const FIND_CTX *c, const char *dir, const WIN32_FIND_DATAA *fd)
{
    FILETIME    local_ft;
    SYSTEMTIME  st;
    ULONGLONG   size;
    char        full[1024];

    if (c->found >= FIND_MAX_RESULTS) {
        ((FIND_CTX *)c)->truncated = 1;
        return;
    }

    bof_zero(&st, sizeof(st));
    if (KERNEL32$FileTimeToLocalFileTime(&fd->ftLastWriteTime, &local_ft)
        && KERNEL32$FileTimeToSystemTime(&local_ft, &st)) {
        /* st is valid */
    } else {
        bof_zero(&st, sizeof(st));
    }

    size = ((ULONGLONG)fd->nFileSizeHigh << 32) | (ULONGLONG)fd->nFileSizeLow;
    path_join(full, sizeof(full), dir, fd->cFileName);

    BeaconPrintf(CALLBACK_OUTPUT, "%10I64u  %04u-%02u-%02u %02u:%02u  %s\n",
                 size,
                 (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
                 (unsigned)st.wHour, (unsigned)st.wMinute,
                 full);
    ((FIND_CTX *)c)->found++;
}

static void walk(FIND_CTX *c, const char *dir, int depth)
{
    WIN32_FIND_DATAA fd;
    char            search[1024];
    HANDLE          h;

    if (c->truncated || depth > c->maxdepth) {
        return;
    }

    /* Pass 1: matching files in this directory. */
    path_join(search, sizeof(search), dir, c->pattern);
    h = KERNEL32$FindFirstFileA(search, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                continue;
            }
            print_hit(c, dir, &fd);
            if (c->truncated) {
                break;
            }
        } while (KERNEL32$FindNextFileA(h, &fd));
        KERNEL32$FindClose(h);
    }

    if (c->truncated || depth == c->maxdepth) {
        return;
    }

    /* Pass 2: recurse into real subdirectories (not reparse points). */
    path_join(search, sizeof(search), dir, "*");
    h = KERNEL32$FindFirstFileA(search, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        return;
    }
    do {
        char child[1024];

        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            continue;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            continue;
        }
        if (bof_scmp(fd.cFileName, ".") == 0 || bof_scmp(fd.cFileName, "..") == 0) {
            continue;
        }

        path_join(child, sizeof(child), dir, fd.cFileName);
        walk(c, child, depth + 1);
        if (c->truncated) {
            break;
        }
    } while (KERNEL32$FindNextFileA(h, &fd));
    KERNEL32$FindClose(h);
}

void go(char *args, int len)
{
    FIND_CTX    ctx;
    char       *path;
    char       *pattern;
    char       *depth_s;
    int         depth = 4;
    char        base[1024];

    ba_init(args, len);
    path = ba_str();
    pattern = ba_str();
    depth_s = ba_str();

    if (!path || !pattern) {
        BeaconPrintf(CALLBACK_OUTPUT, "Usage: find <path> <pattern> [maxdepth]\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  find C:\\Users alber *.kdbx\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  find C:\\inetpub\\wwwroot *.config 6\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  maxdepth defaults to 4, max %d, results capped at %d\n",
                     FIND_MAX_DEPTH, FIND_MAX_RESULTS);
        return;
    }

    if (depth_s && depth_s[0]) {
        const char *p = depth_s;
        int neg = 0, any = 0, v = 0;
        if (*p == '-') {
            neg = 1;
            p++;
        }
        while (*p >= '0' && *p <= '9') {
            v = v * 10 + (*p - '0');
            any = 1;
            p++;
        }
        if (any && *p == 0) {
            depth = neg ? -v : v;
        }
    }
    if (depth < 0) {
        depth = 0;
    }
    if (depth > FIND_MAX_DEPTH) {
        depth = FIND_MAX_DEPTH;
    }

    bof_zero(&ctx, sizeof(ctx));
    ctx.pattern = pattern;
    ctx.maxdepth = depth;

    bof_scpy(base, sizeof(base), path);
    {
        size_t n = bof_slen(base);
        while (n > 1 && (base[n - 1] == '\\' || base[n - 1] == '/')) {
            base[--n] = 0;
        }
    }

    {
        DWORD attr = KERNEL32$GetFileAttributesA(base);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            BeaconPrintf(CALLBACK_ERROR, "[-] Cannot access %s: %lu\n", base, KERNEL32$GetLastError());
            return;
        }
        if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            BeaconPrintf(CALLBACK_ERROR, "[-] %s is not a directory (use hashfile for single files)\n", base);
            return;
        }
    }

    BeaconPrintf(CALLBACK_OUTPUT, "%-10s  %-16s  %s\n", "SIZE", "MODIFIED", "PATH");
    BeaconPrintf(CALLBACK_OUTPUT, "%-10s  %-16s  %s\n", "----------", "----------------", "----");

    walk(&ctx, base, 0);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %lu file(s) matching \"%s\" under %s (maxdepth %d)%s\n",
                 ctx.found, pattern, base, depth,
                 ctx.truncated ? " - limit reached, narrow the search" : "");
}
