/*
 * regq - registry key/value viewer with optional recursion.
 *
 * Usage:
 *   regq <hive> <subkey>                  list values and immediate subkeys
 *   regq <hive> <subkey> <value>          show one value (exact name)
 *   regq -r <hive> <subkey> [substr]      recurse; optionally only show values
 *                                         whose name contains <substr>
 *
 * Hives: HKLM, HKCU, HKCR, HKU, HKCC or full HKEY_* names.
 * Runs in the 64-bit registry view (the BOF executes in a 64-bit process).
 * Output is capped at 5000 lines to keep C2 traffic sane.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define REGQ_MAX_DEPTH 12
#define REGQ_MAX_LINES 5000
#define REGQ_MAX_DATA  (4u * 1024u * 1024u)

WINADVAPI LONG WINAPI ADVAPI32$RegOpenKeyExA(HKEY hKey, LPCSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult);
WINADVAPI LONG WINAPI ADVAPI32$RegEnumValueA(HKEY hKey, DWORD dwIndex, LPSTR lpValueName, LPDWORD lpcchValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
WINADVAPI LONG WINAPI ADVAPI32$RegEnumKeyExA(HKEY hKey, DWORD dwIndex, LPSTR lpName, LPDWORD lpcchName, LPDWORD lpReserved, LPSTR lpClass, LPDWORD lpcchClass, PFILETIME lpftLastWriteTime);
WINADVAPI LONG WINAPI ADVAPI32$RegCloseKey(HKEY hKey);

WINBASEAPI HANDLE WINAPI KERNEL32$GetProcessHeap(VOID);
WINBASEAPI LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
WINBASEAPI WINBOOL WINAPI KERNEL32$HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);

static DWORD g_lines BOF_DATA;
static int   g_trunc BOF_DATA;

static int line_ok(void)
{
    if (g_lines >= REGQ_MAX_LINES) {
        g_trunc = 1;
        return 0;
    }
    g_lines++;
    return 1;
}

static HKEY hive_handle(const char *s)
{
    if (bof_sicmp(s, "HKLM") == 0 || bof_sicmp(s, "HKEY_LOCAL_MACHINE") == 0) {
        return (HKEY)(ULONG_PTR)0x80000002u;
    }
    if (bof_sicmp(s, "HKCU") == 0 || bof_sicmp(s, "HKEY_CURRENT_USER") == 0) {
        return (HKEY)(ULONG_PTR)0x80000001u;
    }
    if (bof_sicmp(s, "HKCR") == 0 || bof_sicmp(s, "HKEY_CLASSES_ROOT") == 0) {
        return (HKEY)(ULONG_PTR)0x80000000u;
    }
    if (bof_sicmp(s, "HKU") == 0 || bof_sicmp(s, "HKEY_USERS") == 0) {
        return (HKEY)(ULONG_PTR)0x80000003u;
    }
    if (bof_sicmp(s, "HKCC") == 0 || bof_sicmp(s, "HKEY_CURRENT_CONFIG") == 0) {
        return (HKEY)(ULONG_PTR)0x80000005u;
    }
    return NULL;
}

static const char *reg_type_name(DWORD t)
{
    switch (t) {
    case 0:  return "REG_NONE";
    case 1:  return "REG_SZ";
    case 2:  return "REG_EXPAND_SZ";
    case 3:  return "REG_BINARY";
    case 4:  return "REG_DWORD";
    case 5:  return "REG_DWORD_BE";
    case 6:  return "REG_LINK";
    case 7:  return "REG_MULTI_SZ";
    case 8:  return "REG_RESOURCE_LIST";
    case 9:  return "REG_FULL_RES_DESC";
    case 10: return "REG_RES_REQ_LIST";
    case 11: return "REG_QWORD";
    default: return "REG_UNKNOWN";
    }
}

static void make_indent(int depth, char *out, size_t cap)
{
    size_t n = 0;
    int i;
    for (i = 0; i < depth && n + 1 < cap; i++) {
        out[n++] = ' ';
        if (n + 1 < cap) {
            out[n++] = ' ';
        }
    }
    out[n] = 0;
}

static void print_string_value(const char *indent, const char *label, const char *tname, const BYTE *data, DWORD len)
{
    HANDLE heap = KERNEL32$GetProcessHeap();
    DWORD  n = len;
    char  *s;
    DWORD  i;

    while (n > 0 && data[n - 1] == 0) {
        n--;
    }
    for (i = 0; i < n; i++) {
        if (data[i] == 0) {
            n = i;
            break;
        }
    }
    s = (char *)KERNEL32$HeapAlloc(heap, 0, (SIZE_T)n + 1);
    if (!s) {
        return;
    }
    bof_memcopy(s, data, n);
    s[n] = 0;
    if (line_ok()) {
        BeaconPrintf(CALLBACK_OUTPUT, "%s%-32.32s %-14s = %s\n", indent, label, tname, s);
    }
    KERNEL32$HeapFree(heap, 0, s);
}

static void print_multi_sz(const char *indent, const char *label, const char *tname, const BYTE *data, DWORD len)
{
    HANDLE heap = KERNEL32$GetProcessHeap();
    SIZE_T cap = (SIZE_T)len + 16;
    char  *out = (char *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, cap);
    DWORD  pos = 0;
    size_t o = 0;

    if (!out) {
        return;
    }
    out[0] = 0;
    while (pos < len) {
        const char *s = (const char *)(data + pos);
        size_t l = 0;
        while (pos + l < len && s[l]) {
            l++;
        }
        if (l == 0) {
            break;
        }
        if (o > 0 && o + 1 < (size_t)cap) {
            out[o++] = '|';
        }
        {
            size_t k;
            for (k = 0; k < l && o + 1 < (size_t)cap; k++) {
                out[o++] = s[k];
            }
        }
        out[o] = 0;
        pos += (DWORD)l + 1;
    }
    if (o == 0) {
        bof_scpy(out, cap, "(empty)");
    }
    if (line_ok()) {
        BeaconPrintf(CALLBACK_OUTPUT, "%s%-32.32s %-14s = %s\n", indent, label, tname, out);
    }
    KERNEL32$HeapFree(heap, 0, out);
}

static void print_value(int depth, const char *name, DWORD type, const BYTE *data, DWORD len)
{
    char        indent[40];
    char        label[64];
    char        buf[140];
    const char *tname = reg_type_name(type);
    HANDLE      heap = KERNEL32$GetProcessHeap();

    make_indent(depth, indent, sizeof(indent));
    if (name && name[0]) {
        bof_scpy(label, sizeof(label), name);
    } else {
        bof_scpy(label, sizeof(label), "(Default)");
    }

    if (type == 1 || type == 2) {
        print_string_value(indent, label, tname, data, len);
        return;
    }
    if (type == 7) {
        print_multi_sz(indent, label, tname, data, len);
        return;
    }
    if ((type == 4 || type == 5) && len >= 4) {
        DWORD v;
        if (type == 4) {
            bof_memcopy(&v, data, 4);
        } else {
            v = ((DWORD)data[0] << 24) | ((DWORD)data[1] << 16) | ((DWORD)data[2] << 8) | (DWORD)data[3];
        }
        if (line_ok()) {
            BeaconPrintf(CALLBACK_OUTPUT, "%s%-32.32s %-14s = 0x%08lX (%lu)\n", indent, label, tname, v, v);
        }
        return;
    }
    if (type == 11 && len >= 8) {
        ULONGLONG q = 0;
        int i;
        for (i = 7; i >= 0; i--) {
            q = (q << 8) | (ULONGLONG)data[i];
        }
        if (line_ok()) {
            BeaconPrintf(CALLBACK_OUTPUT, "%s%-32.32s %-14s = 0x%08I64X (%I64u)\n", indent, label, tname, q, q);
        }
        return;
    }

    /* REG_BINARY and everything else: hex preview, up to 32 bytes. */
    {
        DWORD n = len > 32 ? 32 : len;
        DWORD i;
        size_t o = 0;
        static const char hexd[] = "0123456789abcdef";
        for (i = 0; i < n && o + 3 < sizeof(buf); i++) {
            buf[o++] = hexd[(data[i] >> 4) & 0x0f];
            buf[o++] = hexd[data[i] & 0x0f];
            if (i + 1 < n && o + 1 < sizeof(buf)) {
                buf[o++] = ' ';
            }
        }
        if (len > 32 && o + 4 < sizeof(buf)) {
            buf[o++] = ' ';
            buf[o++] = '.';
            buf[o++] = '.';
            buf[o++] = '.';
        }
        buf[o] = 0;
        if (line_ok()) {
            BeaconPrintf(CALLBACK_OUTPUT, "%s%-32.32s %-14s = [%lu bytes] %s\n", indent, label, tname, len, buf);
        }
    }
    (void)heap;
}

static int name_matches(const char *name, const char *filter, int exact)
{
    const char *disp = (name && name[0]) ? name : "(Default)";
    if (!filter || !filter[0]) {
        return 1;
    }
    if (exact) {
        if (bof_sicmp(disp, filter) == 0) {
            return 1;
        }
        if ((!name || !name[0]) && (bof_sicmp(filter, "@") == 0 || bof_sicmp(filter, "(Default)") == 0)) {
            return 1;
        }
        return 0;
    }
    return bof_contains_ci(disp, filter);
}

static void dump_values(HKEY hKey, int depth, const char *filter, int exact)
{
    DWORD index;

    for (index = 0; ; index++) {
        char   name[512];
        DWORD  nameLen = sizeof(name) - 1;
        DWORD  type = 0;
        BYTE   stackData[1024];
        DWORD  dataLen = sizeof(stackData);
        LONG   r;

        bof_zero(name, sizeof(name));
        bof_zero(stackData, sizeof(stackData));
        r = ADVAPI32$RegEnumValueA(hKey, index, name, &nameLen, NULL, &type, stackData, &dataLen);
        if (r == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (r == ERROR_MORE_DATA) {
            DWORD need = dataLen;
            if (need > REGQ_MAX_DATA) {
                if (line_ok()) {
                    BeaconPrintf(CALLBACK_OUTPUT, "%*s%-32.32s (value too large: %lu bytes)\n",
                                 (depth + 1) * 2, "", name, need);
                }
                continue;
            }
            {
                BYTE *big = (BYTE *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)need + 8);
                if (big) {
                    DWORD  dl = need;
                    DWORD  t2 = 0;
                    LONG   r2;
                    nameLen = sizeof(name) - 1;
                    r2 = ADVAPI32$RegEnumValueA(hKey, index, name, &nameLen, NULL, &t2, big, &dl);
                    if (r2 == ERROR_SUCCESS) {
                        name[nameLen < sizeof(name) ? nameLen : sizeof(name) - 1] = 0;
                        if (name_matches(name, filter, exact)) {
                            print_value(depth + 1, name, t2, big, dl);
                        }
                    }
                    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, big);
                }
            }
            continue;
        }
        if (r != ERROR_SUCCESS) {
            break;
        }
        name[nameLen < sizeof(name) ? nameLen : sizeof(name) - 1] = 0;
        if (name_matches(name, filter, exact)) {
            print_value(depth + 1, name, type, stackData, dataLen);
        }
    }
}

static void dump_key(HKEY hKey, const char *fullpath, int depth, int recursive, const char *vfilter, int exact)
{
    char indent[40];
    DWORD index;

    if (g_trunc) {
        return;
    }
    make_indent(depth, indent, sizeof(indent));
    if (!line_ok()) {
        return;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "\n%s[%s]\n", indent, fullpath);

    dump_values(hKey, depth, vfilter, exact);
    if (exact) {
        return;
    }

    for (index = 0; ; index++) {
        char  sub[512];
        DWORD subLen = sizeof(sub) - 1;
        LONG  r;

        bof_zero(sub, sizeof(sub));
        r = ADVAPI32$RegEnumKeyExA(hKey, index, sub, &subLen, NULL, NULL, NULL, NULL);
        if (r == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (r != ERROR_SUCCESS) {
            break;
        }
        sub[subLen < sizeof(sub) ? subLen : sizeof(sub) - 1] = 0;

        if (!recursive) {
            if (line_ok()) {
                BeaconPrintf(CALLBACK_OUTPUT, "%s  [subkey] %s\n", indent, sub);
            }
            continue;
        }

        if (depth + 1 > REGQ_MAX_DEPTH) {
            if (line_ok()) {
                BeaconPrintf(CALLBACK_OUTPUT, "%s  [!] max depth %d reached at %s\n", indent, REGQ_MAX_DEPTH, sub);
            }
            continue;
        }

        {
            HKEY hSub = NULL;
            char child[1024];
            LONG or;

            bof_scpy(child, sizeof(child), fullpath);
            bof_scat(child, sizeof(child), "\\");
            bof_scat(child, sizeof(child), sub);

            or = ADVAPI32$RegOpenKeyExA(hKey, sub, 0, KEY_READ, &hSub);
            if (or == ERROR_SUCCESS && hSub) {
                dump_key(hSub, child, depth + 1, 1, vfilter, 0);
                ADVAPI32$RegCloseKey(hSub);
            } else if (line_ok()) {
                BeaconPrintf(CALLBACK_OUTPUT, "%s  [!] cannot open %s (error %ld)\n", indent, child, or);
            }
            if (g_trunc) {
                break;
            }
        }
    }
}

void go(char *args, int len)
{
    char *a;
    char *hive_s;
    char *path;
    char *val = NULL;
    HKEY  root;
    HKEY  hKey = NULL;
    int   recursive = 0;
    int   exact = 0;
    char  fullpath[1024];
    LONG  r;

    ba_init(args, len);
    a = ba_str();
    if (a && bof_scmp(a, "-r") == 0) {
        recursive = 1;
        a = ba_str();
    }
    hive_s = a;
    path = ba_str();
    val = ba_str();

    if (!hive_s || !path) {
        BeaconPrintf(CALLBACK_OUTPUT, "Usage: regq [-r] <hive> <subkey> [value]\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  hives: HKLM HKCU HKCR HKU HKCC\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  -r   : recurse into subkeys; optional argument filters value names by substring\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  no -r: optional argument selects one exact value name\n");
        return;
    }

    root = hive_handle(hive_s);
    if (!root) {
        BeaconPrintf(CALLBACK_ERROR, "[-] Unknown hive: %s\n", hive_s);
        return;
    }

    if (val && val[0]) {
        exact = recursive ? 0 : 1;
    }

    r = ADVAPI32$RegOpenKeyExA(root, path, 0, KEY_READ, &hKey);
    if (r != ERROR_SUCCESS || !hKey) {
        BeaconPrintf(CALLBACK_ERROR, "[-] RegOpenKeyEx(%s\\%s) failed: %ld\n", hive_s, path, r);
        return;
    }

    bof_scpy(fullpath, sizeof(fullpath), hive_s);
    if (path[0]) {
        bof_scat(fullpath, sizeof(fullpath), "\\");
        bof_scat(fullpath, sizeof(fullpath), path);
    }

    g_lines = 0;
    g_trunc = 0;
    BeaconPrintf(CALLBACK_OUTPUT, "[*] Registry query: %s%s%s%s\n", fullpath,
                 recursive ? " (recursive)" : "",
                 val && val[0] ? (recursive ? " value~" : " value=") : "",
                 val && val[0] ? val : "");

    dump_key(hKey, fullpath, 0, recursive, val, exact);
    ADVAPI32$RegCloseKey(hKey);

    if (g_trunc) {
        BeaconPrintf(CALLBACK_OUTPUT, "\n[!] Output capped at %d lines - narrow the query.\n", REGQ_MAX_LINES);
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[*] %lu line(s) emitted.\n", g_lines);
}
