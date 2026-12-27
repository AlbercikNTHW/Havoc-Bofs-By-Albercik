/*
 * software - inventory installed programs from the Uninstall registry keys.
 *
 * Usage:
 *   software                 list everything found
 *   software <substring>     filter on display name, publisher or version
 *                            (e.g. "chrome", "microsoft", "7-zip")
 *
 * Reads (read-only):
 *   HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall         (64-bit)
 *   HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall
 *   HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall
 *
 * For each subkey: DisplayName, DisplayVersion, Publisher, InstallDate.
 * Entries without a DisplayName, with SystemComponent=1, or with a
 * ParentKeyName (updates/patches) are skipped.  Duplicates across the two
 * HKLM views (same name + version) are collapsed, results are sorted by
 * name and capped at 600 entries.  No admin rights required; takes a
 * second or two because every uninstall subkey is queried.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define SW_MAX_ENTRIES 600
#define SW_ERROR_NO_MORE_ITEMS 259
#define SW_KEY_WOW64_64KEY 0x0100

typedef struct {
    char name[180];
    char ver[56];
    char pub[140];
    char date[24];
} SW_ENTRY;

WINBASEAPI LSTATUS WINAPI ADVAPI32$RegOpenKeyExA(HKEY hKey, LPCSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegEnumKeyExA(HKEY hKey, DWORD dwIndex, LPSTR lpName, LPDWORD lpcchName, LPDWORD lpReserved, LPSTR lpClass, LPDWORD lpcchClass, PFILETIME lpftLastWriteTime);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegQueryValueExA(HKEY hKey, LPCSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegCloseKey(HKEY hKey);
WINBASEAPI HANDLE WINAPI KERNEL32$GetProcessHeap(VOID);
WINBASEAPI LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
WINBASEAPI WINBOOL WINAPI KERNEL32$HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);

static void sw_trim(char *s)
{
    size_t n = bof_slen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n')) {
        s[--n] = 0;
    }
    while (*s == ' ' || *s == '\t') {
        size_t i;
        for (i = 0; s[i]; i++) {
            s[i] = s[i + 1];
        }
    }
}

static void sw_query_str(HKEY key, LPCSTR value, char *out, size_t cap)
{
    DWORD type = 0;
    DWORD size = (DWORD)cap;
    out[0] = 0;
    if (ADVAPI32$RegQueryValueExA(key, value, NULL, &type, (LPBYTE)out, &size) == 0) {
        if (type != REG_SZ && type != REG_EXPAND_SZ) {
            out[0] = 0;
        } else {
            out[cap - 1] = 0;
            sw_trim(out);
        }
    } else {
        out[0] = 0;
    }
}

static int sw_query_dword(HKEY key, LPCSTR value, DWORD *out)
{
    DWORD type = 0;
    DWORD size = (DWORD)sizeof(DWORD);
    DWORD val = 0;
    if (ADVAPI32$RegQueryValueExA(key, value, NULL, &type, (LPBYTE)&val, &size) == 0 && type == REG_DWORD) {
        *out = val;
        return 1;
    }
    return 0;
}

static int sw_has_value(HKEY key, LPCSTR value)
{
    DWORD type = 0;
    DWORD size = 0;
    LSTATUS rc = ADVAPI32$RegQueryValueExA(key, value, NULL, &type, NULL, &size);
    return rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA;
}

static void sw_sort(SW_ENTRY *e, int n)
{
    int gap, i, j;

    for (gap = n / 2; gap > 0; gap /= 2) {
        for (i = gap; i < n; i++) {
            SW_ENTRY tmp = e[i];
            for (j = i; j >= gap; j -= gap) {
                if (bof_sicmp(e[j - gap].name, tmp.name) <= 0) {
                    break;
                }
                e[j] = e[j - gap];
            }
            e[j] = tmp;
        }
    }
}

static void sw_collect(HKEY root, LPCSTR path, REGSAM sam, SW_ENTRY *entries, int *count, int *truncated)
{
    HKEY parent = NULL;
    DWORD idx = 0;

    if (ADVAPI32$RegOpenKeyExA(root, path, 0, sam, &parent) != 0 || !parent) {
        return;
    }

    for (;;) {
        char sub[256];
        DWORD sublen = sizeof(sub) - 1;
        HKEY key = NULL;
        LSTATUS rc;

        sublen = sizeof(sub) - 1;
        rc = ADVAPI32$RegEnumKeyExA(parent, idx, sub, &sublen, NULL, NULL, NULL, NULL);
        if (rc == SW_ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (rc != 0) {
            idx++;
            continue;
        }
        idx++;
        sub[sublen] = 0;

        if (ADVAPI32$RegOpenKeyExA(parent, sub, 0, KEY_READ | sam, &key) == 0 && key) {
            char name[180], ver[56], pub[140], date[24];
            DWORD syscomp = 0;

            name[0] = ver[0] = pub[0] = date[0] = 0;
            sw_query_str(key, "DisplayName", name, sizeof(name));
            if (name[0]
                && !(sw_query_dword(key, "SystemComponent", &syscomp) && syscomp != 0)
                && !sw_has_value(key, "ParentKeyName")) {
                sw_query_str(key, "DisplayVersion", ver, sizeof(ver));
                sw_query_str(key, "Publisher", pub, sizeof(pub));
                sw_query_str(key, "InstallDate", date, sizeof(date));

                if (*count < SW_MAX_ENTRIES) {
                    int dup = 0;
                    int i;
                    for (i = 0; i < *count; i++) {
                        if (bof_sicmp(entries[i].name, name) == 0 && bof_sicmp(entries[i].ver, ver) == 0) {
                            dup = 1;
                            break;
                        }
                    }
                    if (!dup) {
                        SW_ENTRY *e = &entries[*count];
                        bof_scpy(e->name, sizeof(e->name), name);
                        bof_scpy(e->ver, sizeof(e->ver), ver);
                        bof_scpy(e->pub, sizeof(e->pub), pub);
                        bof_scpy(e->date, sizeof(e->date), date);
                        (*count)++;
                    }
                } else {
                    *truncated = 1;
                }
            }
            ADVAPI32$RegCloseKey(key);
        }
    }
    ADVAPI32$RegCloseKey(parent);
}

void go(char *args, int len)
{
    char *filter;
    HANDLE heap;
    SW_ENTRY *entries;
    int count = 0;
    int truncated = 0;
    int shown = 0;
    int i;

    ba_init(args, len);
    filter = ba_str();

    heap = KERNEL32$GetProcessHeap();
    entries = (SW_ENTRY *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(SW_ENTRY) * SW_MAX_ENTRIES);
    if (!entries) {
        BeaconPrintf(CALLBACK_ERROR, "[-] out of memory\n");
        return;
    }

    sw_collect(HKEY_LOCAL_MACHINE,
               "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
               SW_KEY_WOW64_64KEY, entries, &count, &truncated);
    sw_collect(HKEY_LOCAL_MACHINE,
               "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
               0, entries, &count, &truncated);
    sw_collect(HKEY_CURRENT_USER,
               "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
               0, entries, &count, &truncated);

    sw_sort(entries, count);

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Installed software (%d entries%s%s) ===\n",
                 count, filter && filter[0] ? ", filter: " : "",
                 filter && filter[0] ? filter : "");

    for (i = 0; i < count; i++) {
        if (filter && filter[0]
            && !bof_contains_ci(entries[i].name, filter)
            && !bof_contains_ci(entries[i].pub, filter)
            && !bof_contains_ci(entries[i].ver, filter)) {
            continue;
        }
        shown++;
        if (entries[i].ver[0]) {
            BeaconPrintf(CALLBACK_OUTPUT, "  %s (%s)", entries[i].name, entries[i].ver);
        } else {
            BeaconPrintf(CALLBACK_OUTPUT, "  %s", entries[i].name);
        }
        if (entries[i].pub[0]) {
            BeaconPrintf(CALLBACK_OUTPUT, " - %s", entries[i].pub);
        }
        if (entries[i].date[0]) {
            BeaconPrintf(CALLBACK_OUTPUT, " [%s]", entries[i].date);
        }
        BeaconPrintf(CALLBACK_OUTPUT, "\n");
    }
    if (shown == 0) {
        BeaconPrintf(CALLBACK_OUTPUT, "  (no matching software)\n");
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[*] %d shown of %d collected%s\n", shown, count,
                 truncated ? " (entry cap reached, list truncated)" : "");

    KERNEL32$HeapFree(heap, 0, entries);
}
