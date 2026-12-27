/*
 * schtasks - parse Scheduled Tasks XML definitions from disk.
 *
 * Usage:
 *   schtasks                 list all task definitions found
 *   schtasks <substring>     filter on task path, user, command or arguments
 *
 * Walks %SystemRoot%\System32\Tasks recursively (the same XML task store
 * the Task Scheduler service uses) and extracts from each task file:
 *   - UserId      (principal that runs the task)
 *   - RunLevel    (LeastPrivilege / HighestAvailable)
 *   - Enabled     (task-level, from <Settings>)
 *   - Command     (first <Exec> action)
 *   - Arguments   (first <Exec> action)
 *
 * Unlike `schtasks /query` this does not start a process and also shows
 * tasks hidden from the standard view (as long as the current token can
 * read the files).  XML entities (&amp;, &lt;, ...) are decoded.
 *
 * Limits: max depth 8, 4000 task files parsed, 400 tasks printed, 512 KiB
 * per XML file (larger files are skipped).  Only the first <Exec> action
 * of a task is reported.  Strictly read-only.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define SCH_MAX_OUT   400
#define SCH_MAX_DEPTH 8
#define SCH_MAX_FILES 4000
#define SCH_MAX_XML   (512u * 1024u)

typedef struct {
    const char *filter;
    int shown;
    int files;
    int truncated;
} SCH_CTX;

WINBASEAPI DWORD WINAPI KERNEL32$GetEnvironmentVariableA(LPCSTR lpName, LPSTR lpBuffer, DWORD nSize);
WINBASEAPI DWORD WINAPI KERNEL32$GetFileAttributesA(LPCSTR lpFileName);
WINBASEAPI HANDLE WINAPI KERNEL32$FindFirstFileA(LPCSTR lpFileName, LPWIN32_FIND_DATAA lpFindFileData);
WINBASEAPI WINBOOL WINAPI KERNEL32$FindNextFileA(HANDLE hFindFile, LPWIN32_FIND_DATAA lpFindFileData);
WINBASEAPI WINBOOL WINAPI KERNEL32$FindClose(HANDLE hFindFile);
WINBASEAPI HANDLE WINAPI KERNEL32$CreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile);
WINBASEAPI WINBOOL WINAPI KERNEL32$ReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead, LPDWORD lpNumberOfBytesRead, LPOVERLAPPED lpOverlapped);
WINBASEAPI DWORD WINAPI KERNEL32$GetFileSize(HANDLE hFile, LPDWORD lpFileSizeHigh);
WINBASEAPI WINBOOL WINAPI KERNEL32$CloseHandle(HANDLE hObject);
WINBASEAPI HANDLE WINAPI KERNEL32$GetProcessHeap(VOID);
WINBASEAPI LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
WINBASEAPI WINBOOL WINAPI KERNEL32$HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);
WINBASEAPI DWORD WINAPI KERNEL32$GetLastError(VOID);

static const char *sch_find(const char *hay, const char *needle)
{
    size_t nl;

    if (!hay || !needle) {
        return NULL;
    }
    nl = bof_slen(needle);
    if (nl == 0) {
        return hay;
    }
    for (; *hay; hay++) {
        if (bof_sicmpn(hay, needle, nl) == 0) {
            return hay;
        }
    }
    return NULL;
}

static void sch_trim(char *s)
{
    size_t n = bof_slen(s);
    size_t i;
    char  *p = s;

    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    if (p != s) {
        n = bof_slen(p);
        for (i = 0; i <= n; i++) {
            s[i] = p[i];
        }
    }
    n = bof_slen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t'
                     || s[n - 1] == '\r' || s[n - 1] == '\n')) {
        s[--n] = 0;
    }
    for (i = 0; s[i]; i++) {
        if (s[i] == '\r' || s[i] == '\n' || s[i] == '\t') {
            s[i] = ' ';
        }
    }
}

static void sch_decode(char *s)
{
    char *r = s;
    char *w = s;

    while (*r) {
        if (*r == '&') {
            if (bof_sicmpn(r, "&amp;", 5) == 0) {
                *w++ = '&';
                r += 5;
                continue;
            }
            if (bof_sicmpn(r, "&lt;", 4) == 0) {
                *w++ = '<';
                r += 4;
                continue;
            }
            if (bof_sicmpn(r, "&gt;", 4) == 0) {
                *w++ = '>';
                r += 4;
                continue;
            }
            if (bof_sicmpn(r, "&quot;", 6) == 0) {
                *w++ = '"';
                r += 6;
                continue;
            }
            if (bof_sicmpn(r, "&apos;", 6) == 0) {
                *w++ = '\'';
                r += 6;
                continue;
            }
            if (r[1] == '#') {
                unsigned int v = 0;
                int any = 0;
                const char *q = r + (r[2] == 'x' || r[2] == 'X' ? 3 : 2);
                while (*q) {
                    int d;
                    if (*q >= '0' && *q <= '9') {
                        d = *q - '0';
                    } else if ((r[2] == 'x' || r[2] == 'X')
                               && *q >= 'a' && *q <= 'f') {
                        d = *q - 'a' + 10;
                    } else if ((r[2] == 'x' || r[2] == 'X')
                               && *q >= 'A' && *q <= 'F') {
                        d = *q - 'A' + 10;
                    } else {
                        break;
                    }
                    v = v * (r[2] == 'x' || r[2] == 'X' ? 16u : 10u) + (unsigned int)d;
                    if (v > 0x10FFFFu) {
                        break;
                    }
                    any = 1;
                    q++;
                }
                if (any && *q == ';') {
                    *w++ = (v >= 0x20u && v < 0x7Fu) ? (char)v : '?';
                    r = (char *)q + 1;
                    continue;
                }
            }
        }
        *w++ = *r++;
    }
    *w = 0;
}

/* Extract the text content of the first <tag>...</tag> at or after start. */
static int sch_tag(const char *start, const char *tag, char *out, size_t cap)
{
    char        open[40];
    const char *p;
    const char *gt;
    const char *end;
    size_t      len;
    size_t      tl;

    if (!out || cap == 0) {
        return 0;
    }
    out[0] = 0;
    if (!start) {
        return 0;
    }
    bof_scpy(open, sizeof(open), "<");
    bof_scat(open, sizeof(open), tag);
    tl = bof_slen(open);

    p = sch_find(start, open);
    if (!p) {
        return 0;
    }
    {
        char nx = p[tl];
        if (!(nx == '>' || nx == ' ' || nx == '\t' || nx == '\r'
              || nx == '\n')) {
            return 0;
        }
    }
    gt = p + tl;
    while (*gt && *gt != '>') {
        gt++;
    }
    if (*gt != '>') {
        return 0;
    }
    gt++;
    end = gt;
    while (*end && *end != '<') {
        end++;
    }
    len = (size_t)(end - gt);
    if (len >= cap) {
        len = cap - 1;
    }
    bof_memcopy(out, gt, len);
    out[len] = 0;
    sch_trim(out);
    sch_decode(out);
    return 1;
}

static __attribute__((noinline)) void sch_parse_file(SCH_CTX *ctx, const char *full, const char *rel)
{
    HANDLE heap = KERNEL32$GetProcessHeap();
    HANDLE h;
    DWORD  size;
    DWORD  got = 0;
    char  *xml;
    char  *text;
    char  *conv = NULL;
    int    match;

    if (ctx->truncated) {
        return;
    }
    h = KERNEL32$CreateFileA(full, GENERIC_READ,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return;
    }
    size = KERNEL32$GetFileSize(h, NULL);
    if (size == INVALID_FILE_SIZE || size == 0 || size > SCH_MAX_XML) {
        KERNEL32$CloseHandle(h);
        return;
    }
    /* +2 so a UTF-16 string is always NUL-terminated even without a BOM. */
    xml = (char *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, (SIZE_T)size + 2);
    if (!xml) {
        KERNEL32$CloseHandle(h);
        return;
    }
    if (!KERNEL32$ReadFile(h, xml, size, &got, NULL)) {
        got = 0;
    }
    KERNEL32$CloseHandle(h);
    xml[got] = 0;
    xml[got + 1] = 0;
    if (got == 0) {
        KERNEL32$HeapFree(heap, 0, xml);
        return;
    }

    /* Task Scheduler stores most task files as UTF-16 LE (with BOM), but
     * accept ANSI/UTF-8 as well. */
    text = xml;
    {
        const unsigned char *ub = (const unsigned char *)xml;
        int is_utf16 = (got >= 2)
                    && ((ub[0] == 0xFF && ub[1] == 0xFE)
                        || (ub[0] == '<' && ub[1] == 0));
        if (is_utf16) {
            const WCHAR *w = (const WCHAR *)xml;
            SIZE_T cap = (SIZE_T)size * 2 + 4;
            conv = (char *)KERNEL32$HeapAlloc(heap, 0, cap);
            if (!conv) {
                KERNEL32$HeapFree(heap, 0, xml);
                return;
            }
            if (got >= 2 && w[0] == 0xFEFF) {
                w++;
            }
            bof_w2a(w, conv, cap);
            text = conv;
        } else if (got >= 3 && ub[0] == 0xEF && ub[1] == 0xBB && ub[2] == 0xBF) {
            text = xml + 3;
        }
    }

    {
        char user[160];
        char runlevel[48];
        char enabled[24];
        char command[520];
        char args[700];
        const char *settings;

        user[0] = runlevel[0] = enabled[0] = command[0] = args[0] = 0;
        sch_tag(text, "UserId", user, sizeof(user));
        sch_tag(text, "RunLevel", runlevel, sizeof(runlevel));
        sch_tag(text, "Command", command, sizeof(command));
        sch_tag(text, "Arguments", args, sizeof(args));

        settings = sch_find(text, "<Settings>");
        if (!settings) {
            settings = text;
        }
        sch_tag(settings, "Enabled", enabled, sizeof(enabled));
        if (!enabled[0]) {
            bof_scpy(enabled, sizeof(enabled), "-");
        }

        match = 1;
        if (ctx->filter && ctx->filter[0]) {
            match = bof_contains_ci(rel, ctx->filter)
                 || bof_contains_ci(user, ctx->filter)
                 || bof_contains_ci(command, ctx->filter)
                 || bof_contains_ci(args, ctx->filter);
        }
        if (match) {
            if (ctx->shown >= SCH_MAX_OUT) {
                ctx->truncated = 1;
            } else {
                ctx->shown++;
                BeaconPrintf(CALLBACK_OUTPUT, "[Task] %s\n", rel[0] ? rel : "\\");
                BeaconPrintf(CALLBACK_OUTPUT, "  User     : %s\n", user[0] ? user : "(not specified)");
                BeaconPrintf(CALLBACK_OUTPUT, "  RunLevel : %s   Enabled: %s\n",
                             runlevel[0] ? runlevel : "-", enabled);
                BeaconPrintf(CALLBACK_OUTPUT, "  Command  : %s\n",
                             command[0] ? command : "(none / non-Exec action)");
                if (args[0]) {
                    BeaconPrintf(CALLBACK_OUTPUT, "  Arguments: %s\n", args);
                }
            }
        }
    }

    if (conv) {
        KERNEL32$HeapFree(heap, 0, conv);
    }
    KERNEL32$HeapFree(heap, 0, xml);
}

static void sch_walk(SCH_CTX *ctx, const char *dir, const char *rel, int depth)
{
    WIN32_FIND_DATAA fd;
    char            search[900];
    HANDLE          h;

    if (ctx->truncated || depth > SCH_MAX_DEPTH) {
        return;
    }
    bof_scpy(search, sizeof(search), dir);
    bof_scat(search, sizeof(search), "\\*");
    h = KERNEL32$FindFirstFileA(search, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        return;
    }

    do {
        char child_dir[900];
        char child_rel[512];

        if (bof_scmp(fd.cFileName, ".") == 0 || bof_scmp(fd.cFileName, "..") == 0) {
            continue;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                continue;
            }
            if (depth == SCH_MAX_DEPTH) {
                continue;
            }
            bof_scpy(child_dir, sizeof(child_dir), dir);
            bof_scat(child_dir, sizeof(child_dir), "\\");
            bof_scat(child_dir, sizeof(child_dir), fd.cFileName);
            bof_scpy(child_rel, sizeof(child_rel), rel);
            bof_scat(child_rel, sizeof(child_rel), "\\");
            bof_scat(child_rel, sizeof(child_rel), fd.cFileName);
            sch_walk(ctx, child_dir, child_rel, depth + 1);
            if (ctx->truncated) {
                break;
            }
        } else {
            if (ctx->files >= SCH_MAX_FILES) {
                ctx->truncated = 1;
                break;
            }
            ctx->files++;
            bof_scpy(child_dir, sizeof(child_dir), dir);
            bof_scat(child_dir, sizeof(child_dir), "\\");
            bof_scat(child_dir, sizeof(child_dir), fd.cFileName);
            bof_scpy(child_rel, sizeof(child_rel), rel);
            bof_scat(child_rel, sizeof(child_rel), "\\");
            bof_scat(child_rel, sizeof(child_rel), fd.cFileName);
            sch_parse_file(ctx, child_dir, child_rel);
        }
    } while (KERNEL32$FindNextFileA(h, &fd));
    KERNEL32$FindClose(h);
}

void go(char *args, int len)
{
    SCH_CTX ctx;
    char   *filter;
    char    root[420];
    char    sysroot[300];
    DWORD   n;

    ba_init(args, len);
    filter = ba_str();

    bof_zero(&ctx, sizeof(ctx));
    ctx.filter = filter;

    n = KERNEL32$GetEnvironmentVariableA("SystemRoot", sysroot, sizeof(sysroot));
    if (n == 0 || n >= sizeof(sysroot)) {
        bof_scpy(sysroot, sizeof(sysroot), "C:\\Windows");
    }
    bof_scpy(root, sizeof(root), sysroot);
    bof_scat(root, sizeof(root), "\\System32\\Tasks");

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Scheduled task definitions under %s%s%s%s ===\n",
                 root, filter && filter[0] ? " (filter: " : "",
                 filter && filter[0] ? filter : "",
                 filter && filter[0] ? ")" : "");

    if (KERNEL32$GetFileAttributesA(root) == INVALID_FILE_ATTRIBUTES) {
        BeaconPrintf(CALLBACK_ERROR, "[-] task folder not readable: %s (error %lu)\n",
                     root, (unsigned long)KERNEL32$GetLastError());
        return;
    }

    sch_walk(&ctx, root, "", 0);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d task file(s) parsed, %d task(s) shown%s\n",
                 ctx.files, ctx.shown,
                 ctx.truncated ? " (cap reached - output truncated)" : "");
}
