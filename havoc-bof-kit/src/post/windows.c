/*
 * windows - top-level desktop window inventory.
 *
 * Usage:
 *   windows                 visible top-level windows
 *   windows <substr>        filter by title, class or process name
 *   windows -a [substr]     include hidden windows
 *
 * EnumWindows only reaches windows on the current desktop / session.  Useful
 * to see which user-facing applications (browsers, terminals, password
 * managers, RDP clients) are open in the interactive session.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

WINUSERAPI WINBOOL WINAPI USER32$EnumWindows(WNDENUMPROC lpEnumFunc, LPARAM lParam);
WINUSERAPI WINBOOL WINAPI USER32$IsWindowVisible(HWND hWnd);
WINUSERAPI int WINAPI USER32$GetWindowTextA(HWND hWnd, LPSTR lpString, int nMaxCount);
WINUSERAPI int WINAPI USER32$GetClassNameA(HWND hWnd, LPSTR lpClassName, int nMaxCount);
WINUSERAPI DWORD WINAPI USER32$GetWindowThreadProcessId(HWND hWnd, LPDWORD lpdwProcessId);

WINBASEAPI HANDLE WINAPI KERNEL32$OpenProcess(DWORD dwDesiredAccess, WINBOOL bInheritHandle, DWORD dwProcessId);
WINBASEAPI BOOL WINAPI KERNEL32$QueryFullProcessImageNameA(HANDLE hProcess, DWORD dwFlags, LPSTR lpExeName, PDWORD lpdwSize);
WINBASEAPI BOOL WINAPI KERNEL32$CloseHandle(HANDLE hObject);

typedef struct {
    const char   *filter;
    int           show_all;
    unsigned long count;
} WCTX;

static WINBOOL WINAPI enum_cb(HWND hwnd, LPARAM lParam)
{
    WCTX  *c = (WCTX *)lParam;
    char   title[256];
    char   cls[128];
    char   path[520];
    char   pname[128];
    DWORD  pid = 0;
    HANDLE h;

    if (!c) {
        return FALSE;
    }
    if (!c->show_all && !USER32$IsWindowVisible(hwnd)) {
        return TRUE;
    }

    bof_zero(title, sizeof(title));
    bof_zero(cls, sizeof(cls));
    USER32$GetWindowTextA(hwnd, title, sizeof(title));
    USER32$GetClassNameA(hwnd, cls, sizeof(cls));
    if (!title[0] && !cls[0]) {
        return TRUE;
    }

    USER32$GetWindowThreadProcessId(hwnd, &pid);
    bof_scpy(pname, sizeof(pname), "?");
    bof_zero(path, sizeof(path));
    h = KERNEL32$OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (h) {
        DWORD size = sizeof(path);
        if (KERNEL32$QueryFullProcessImageNameA(h, 0, path, &size)) {
            bof_scpy(pname, sizeof(pname), bof_basename(path));
        }
        KERNEL32$CloseHandle(h);
    }

    if (c->filter && c->filter[0]) {
        if (!bof_contains_ci(title, c->filter)
            && !bof_contains_ci(cls, c->filter)
            && !bof_contains_ci(pname, c->filter)
            && !bof_contains_ci(path, c->filter)) {
            return TRUE;
        }
    }

    if (!title[0]) {
        bof_scpy(title, sizeof(title), "(no title)");
    }

    BeaconPrintf(CALLBACK_OUTPUT, "%p  %-6lu  %-22.22s  %-22.22s  %s\n",
                 (void *)hwnd, pid, pname, cls, title);
    c->count++;
    return TRUE;
}

void go(char *args, int len)
{
    WCTX        ctx;
    const char *a;

    bof_zero(&ctx, sizeof(ctx));
    ba_init(args, len);
    a = ba_str();
    if (a && (bof_scmp(a, "-a") == 0 || bof_scmp(a, "--all") == 0)) {
        ctx.show_all = 1;
        a = ba_str();
    }
    ctx.filter = a;

    BeaconPrintf(CALLBACK_OUTPUT, "%-18s %-6s %-22s %-22s %s\n",
                 "HWND", "PID", "PROCESS", "CLASS", "TITLE");
    BeaconPrintf(CALLBACK_OUTPUT, "%-18s %-6s %-22s %-22s %s\n",
                 "------------------", "------", "----------------------", "----------------------", "-----");

    USER32$EnumWindows(enum_cb, (LPARAM)&ctx);
    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %lu window(s) listed%s\n", ctx.count,
                 ctx.show_all ? " (including hidden)" : " (visible only)");
}
