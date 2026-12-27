/*
 * patches - best-effort inventory of installed Windows updates (KB numbers).
 *
 * Usage:
 *   patches
 *
 * Collects KB numbers from read-only registry sources:
 *   - HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based
 *     Servicing\Packages   (subkeys named Package_for_KB<number>~...)
 *   - HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\HotFix (legacy)
 *   - HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\HotFix
 *   - Uninstall keys (64/32-bit + HKCU): DisplayName values containing
 *     "KB<number>"
 *
 * Also prints the OS product name, display version and build (including
 * UBR) from HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion so the patch
 * level can be compared against the current build.
 *
 * Results are de-duplicated, sorted newest (highest KB number) first and
 * capped at 500 entries.  This is an inventory helper, not a patch
 * compliance scanner: superseded updates may remain listed and some
 * updates are installed without a KB entry.  Strictly read-only; no admin
 * rights required for the HKLM keys on standard systems.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define PT_MAX 500
#define PT_SCAN_MAX 60000
#define PT_WOW64_64KEY 0x0100

typedef struct {
    DWORD *kbs;
    int    count;
    int    scanned;
    int    scan_capped;
    int    truncated;
} PT_CTX;

WINBASEAPI LSTATUS WINAPI ADVAPI32$RegOpenKeyExA(HKEY hKey, LPCSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegEnumKeyExA(HKEY hKey, DWORD dwIndex, LPSTR lpName, LPDWORD lpcchName, LPDWORD lpReserved, LPSTR lpClass, LPDWORD lpcchClass, PFILETIME lpftLastWriteTime);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegQueryValueExA(HKEY hKey, LPCSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegCloseKey(HKEY hKey);
WINBASEAPI HANDLE WINAPI KERNEL32$GetProcessHeap(VOID);
WINBASEAPI LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
WINBASEAPI WINBOOL WINAPI KERNEL32$HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);

static void pt_add(PT_CTX *c, DWORD kb)
{
    int i;

    if (kb == 0) {
        return;
    }
    for (i = 0; i < c->count; i++) {
        if (c->kbs[i] == kb) {
            return;
        }
    }
    if (c->count >= PT_MAX) {
        c->truncated = 1;
        return;
    }
    c->kbs[c->count++] = kb;
}

/* Parse digits immediately following "KB" in s; add all valid KB numbers. */
static void pt_scan_kb(PT_CTX *c, const char *s)
{
    const char *p = s;

    if (!p) {
        return;
    }
    while (*p) {
        if ((p[0] == 'K' || p[0] == 'k') && (p[1] == 'B' || p[1] == 'b')) {
            const char *d = p + 2;
            DWORD v = 0;
            int nd = 0;
            while (*d >= '0' && *d <= '9' && nd < 9) {
                v = v * 10u + (DWORD)(*d - '0');
                nd++;
                d++;
            }
            if (nd >= 4 && nd <= 8) {
                pt_add(c, v);
                p = d;
                continue;
            }
        }
        p++;
    }
}

static void pt_enum_packages(PT_CTX *c, HKEY root, LPCSTR path, REGSAM sam)
{
    HKEY parent = NULL;
    DWORD idx = 0;

    if (ADVAPI32$RegOpenKeyExA(root, path, 0, KEY_READ | sam, &parent) != 0 || !parent) {
        return;
    }
    for (;;) {
        char  name[256];
        DWORD len = sizeof(name) - 1;
        LSTATUS rc;

        if (c->scanned >= PT_SCAN_MAX) {
            c->scan_capped = 1;
            break;
        }
        len = sizeof(name) - 1;
        name[0] = 0;
        rc = ADVAPI32$RegEnumKeyExA(parent, idx++, name, &len, NULL, NULL, NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (rc != ERROR_SUCCESS) {
            continue;
        }
        name[len] = 0;
        c->scanned++;
        if (bof_sicmpn(name, "Package_for_KB", 14) == 0) {
            pt_scan_kb(c, name + 12);
        }
    }
    ADVAPI32$RegCloseKey(parent);
}

static void pt_enum_hotfix(PT_CTX *c, HKEY root, LPCSTR path, REGSAM sam)
{
    HKEY parent = NULL;
    DWORD idx = 0;

    if (ADVAPI32$RegOpenKeyExA(root, path, 0, KEY_READ | sam, &parent) != 0 || !parent) {
        return;
    }
    for (;;) {
        char  name[256];
        DWORD len = sizeof(name) - 1;
        LSTATUS rc;

        len = sizeof(name) - 1;
        name[0] = 0;
        rc = ADVAPI32$RegEnumKeyExA(parent, idx++, name, &len, NULL, NULL, NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (rc != ERROR_SUCCESS) {
            continue;
        }
        name[len] = 0;
        if ((name[0] == 'K' || name[0] == 'k') && (name[1] == 'B' || name[1] == 'b')) {
            pt_scan_kb(c, name);
        }
    }
    ADVAPI32$RegCloseKey(parent);
}

static void pt_enum_uninstall(PT_CTX *c, HKEY root, LPCSTR path, REGSAM sam)
{
    HKEY parent = NULL;
    DWORD idx = 0;

    if (ADVAPI32$RegOpenKeyExA(root, path, 0, KEY_READ | sam, &parent) != 0 || !parent) {
        return;
    }
    for (;;) {
        char  sub[256];
        DWORD len = sizeof(sub) - 1;
        LSTATUS rc;
        HKEY  key = NULL;

        len = sizeof(sub) - 1;
        sub[0] = 0;
        rc = ADVAPI32$RegEnumKeyExA(parent, idx++, sub, &len, NULL, NULL, NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (rc != ERROR_SUCCESS) {
            continue;
        }
        sub[len] = 0;
        if (ADVAPI32$RegOpenKeyExA(parent, sub, 0, KEY_READ | sam, &key) == 0 && key) {
            char  disp[512];
            DWORD type = 0;
            DWORD size = sizeof(disp) - 1;
            disp[0] = 0;
            if (ADVAPI32$RegQueryValueExA(key, "DisplayName", NULL, &type,
                                          (LPBYTE)disp, &size) == ERROR_SUCCESS
                && (type == REG_SZ || type == REG_EXPAND_SZ)) {
                disp[sizeof(disp) - 1] = 0;
                pt_scan_kb(c, disp);
            }
            ADVAPI32$RegCloseKey(key);
        }
    }
    ADVAPI32$RegCloseKey(parent);
}

static void pt_sort_desc(DWORD *a, int n)
{
    int gap, i, j;

    for (gap = n / 2; gap > 0; gap /= 2) {
        for (i = gap; i < n; i++) {
            DWORD tmp = a[i];
            for (j = i; j >= gap && a[j - gap] < tmp; j -= gap) {
                a[j] = a[j - gap];
            }
            a[j] = tmp;
        }
    }
}

static void pt_reg_sz(HKEY root, LPCSTR path, LPCSTR value, char *out, size_t cap)
{
    HKEY  key = NULL;
    DWORD type = 0;
    DWORD size = (DWORD)cap;

    out[0] = 0;
    if (ADVAPI32$RegOpenKeyExA(root, path, 0, KEY_READ | PT_WOW64_64KEY, &key) == 0 && key) {
        if (ADVAPI32$RegQueryValueExA(key, value, NULL, &type, (LPBYTE)out, &size) == 0
            && (type == REG_SZ || type == REG_EXPAND_SZ)) {
            out[cap - 1] = 0;
        } else {
            out[0] = 0;
        }
        ADVAPI32$RegCloseKey(key);
    }
}

static DWORD pt_reg_dword(HKEY root, LPCSTR path, LPCSTR value, DWORD defval)
{
    HKEY  key = NULL;
    DWORD type = 0;
    DWORD size = sizeof(DWORD);
    DWORD val = 0;

    if (ADVAPI32$RegOpenKeyExA(root, path, 0, KEY_READ | PT_WOW64_64KEY, &key) == 0 && key) {
        if (ADVAPI32$RegQueryValueExA(key, value, NULL, &type, (LPBYTE)&val, &size) != 0
            || type != REG_DWORD) {
            val = defval;
        }
        ADVAPI32$RegCloseKey(key);
    } else {
        val = defval;
    }
    return val;
}

void go(char *args, int len)
{
    PT_CTX ctx;
    HANDLE heap;
    char   product[128];
    char   display[64];
    char   build[64];
    DWORD  ubr;
    int    i;

    (void)args;
    (void)len;

    bof_zero(&ctx, sizeof(ctx));
    heap = KERNEL32$GetProcessHeap();
    ctx.kbs = (DWORD *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY,
                                          sizeof(DWORD) * PT_MAX);
    if (!ctx.kbs) {
        BeaconPrintf(CALLBACK_ERROR, "[-] out of memory\n");
        return;
    }

    pt_enum_packages(&ctx, HKEY_LOCAL_MACHINE,
                     "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages",
                     PT_WOW64_64KEY);
    pt_enum_hotfix(&ctx, HKEY_LOCAL_MACHINE,
                   "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\HotFix",
                   PT_WOW64_64KEY);
    pt_enum_hotfix(&ctx, HKEY_LOCAL_MACHINE,
                   "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\HotFix",
                   0);
    pt_enum_uninstall(&ctx, HKEY_LOCAL_MACHINE,
                      "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
                      PT_WOW64_64KEY);
    pt_enum_uninstall(&ctx, HKEY_LOCAL_MACHINE,
                      "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
                      0);
    pt_enum_uninstall(&ctx, HKEY_CURRENT_USER,
                      "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
                      0);

    pt_sort_desc(ctx.kbs, ctx.count);

    pt_reg_sz(HKEY_LOCAL_MACHINE,
              "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductName",
              product, sizeof(product));
    pt_reg_sz(HKEY_LOCAL_MACHINE,
              "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "DisplayVersion",
              display, sizeof(display));
    pt_reg_sz(HKEY_LOCAL_MACHINE,
              "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuildNumber",
              build, sizeof(build));
    ubr = pt_reg_dword(HKEY_LOCAL_MACHINE,
                       "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "UBR",
                       0xFFFFFFFFu);

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Installed updates / patches (best effort) ===\n");
    BeaconPrintf(CALLBACK_OUTPUT, "OS : %s | %s | build %s.%lu\n",
                 product[0] ? product : "-",
                 display[0] ? display : "-",
                 build[0] ? build : "-",
                 (unsigned long)(ubr == 0xFFFFFFFFu ? 0 : ubr));
    BeaconPrintf(CALLBACK_OUTPUT, "Unique KB numbers: %d%s\n",
                 ctx.count, ctx.truncated ? " (capped at 500)" : "");

    for (i = 0; i < ctx.count; i++) {
        BeaconPrintf(CALLBACK_OUTPUT, "KB%-9lu", (unsigned long)ctx.kbs[i]);
        if ((i % 8) == 7 || i + 1 == ctx.count) {
            BeaconPrintf(CALLBACK_OUTPUT, "\n");
        } else {
            BeaconPrintf(CALLBACK_OUTPUT, "  ");
        }
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] Sources: CBS Packages, HotFix and Uninstall KB entries%s\n",
                 ctx.scan_capped ? " (package scan capped at 60000 keys)" : "");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] Note: best-effort inventory - superseded updates may remain listed\n");

    KERNEL32$HeapFree(heap, 0, ctx.kbs);
}
