/*
 * autoruns - read-only inventory of common Windows autostart locations.
 *
 * Usage:
 *   autoruns                 list every entry found
 *   autoruns <substring>     filter on location, value name or command
 *
 * Registry keys checked (64-bit and 32-bit views):
 *   HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run          [64]
 *   HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce      [64]
 *   HKLM\SOFTWARE\WOW6432Node\...\Run                           [32]
 *   HKLM\SOFTWARE\WOW6432Node\...\RunOnce                       [32]
 *   HKCU\Software\Microsoft\Windows\CurrentVersion\Run
 *   HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
 *   HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run
 *   HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run
 *   HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon  (Userinit, Shell)
 *   HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows   (load, run)
 *
 * Startup folders (all users and current user) are enumerated with
 * FindFirstFileA; shortcuts are listed by file name (targets inside .lnk
 * files are not resolved).  Values are shown raw (REG_EXPAND_SZ variables
 * are not expanded).  Strictly read-only; nothing is created or modified.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define AR_MAX_OUT 400
#define AR_WOW64_64KEY 0x0100
#define AR_WOW64_32KEY 0x0200

typedef struct {
    const char *filter;
    int shown;
    int truncated;
} AR_CTX;

WINBASEAPI LSTATUS WINAPI ADVAPI32$RegOpenKeyExA(HKEY hKey, LPCSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegEnumValueA(HKEY hKey, DWORD dwIndex, LPSTR lpValueName, LPDWORD lpcchValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegQueryValueExA(HKEY hKey, LPCSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegCloseKey(HKEY hKey);
WINBASEAPI DWORD WINAPI KERNEL32$GetEnvironmentVariableA(LPCSTR lpName, LPSTR lpBuffer, DWORD nSize);
WINBASEAPI HANDLE WINAPI KERNEL32$FindFirstFileA(LPCSTR lpFileName, LPWIN32_FIND_DATAA lpFindFileData);
WINBASEAPI WINBOOL WINAPI KERNEL32$FindNextFileA(HANDLE hFindFile, LPWIN32_FIND_DATAA lpFindFileData);
WINBASEAPI WINBOOL WINAPI KERNEL32$FindClose(HANDLE hFindFile);
WINBASEAPI DWORD WINAPI KERNEL32$GetLastError(VOID);

static void ar_trim(char *s)
{
    size_t n = bof_slen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n')) {
        s[--n] = 0;
    }
}

static void ar_emit(AR_CTX *c, const char *tag, const char *name, const char *data)
{
    if (c->filter && c->filter[0]
        && !bof_contains_ci(tag, c->filter)
        && !bof_contains_ci(name, c->filter)
        && !bof_contains_ci(data, c->filter)) {
        return;
    }
    if (c->shown >= AR_MAX_OUT) {
        c->truncated = 1;
        return;
    }
    c->shown++;
    BeaconPrintf(CALLBACK_OUTPUT, "[%-27s] %-28.28s = %s\n", tag, name, data);
}

static void ar_enum_key(AR_CTX *c, HKEY root, LPCSTR path, const char *tag, REGSAM sam)
{
    HKEY parent = NULL;
    DWORD idx = 0;

    if (ADVAPI32$RegOpenKeyExA(root, path, 0, KEY_READ | sam, &parent) != 0 || !parent) {
        return;
    }

    for (;;) {
        char  name[256];
        char  data[1024];
        DWORD name_len = sizeof(name) - 1;
        DWORD data_len = sizeof(data) - 1;
        DWORD type = 0;
        DWORD rc;
        char  num[24];

        name[0] = 0;
        data[0] = 0;
        rc = ADVAPI32$RegEnumValueA(parent, idx++, name, &name_len, NULL,
                                    &type, (LPBYTE)data, &data_len);
        if (rc == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA) {
            continue;
        }
        if (name_len >= sizeof(name)) {
            name_len = sizeof(name) - 1;
        }
        name[name_len] = 0;
        if (data_len >= sizeof(data)) {
            data_len = sizeof(data) - 1;
        }
        data[data_len] = 0;

        if (type == REG_SZ || type == REG_EXPAND_SZ) {
            ar_trim(data);
            if (!data[0]) {
                bof_scpy(data, sizeof(data), "(empty)");
            }
            ar_emit(c, tag, name, data);
        } else if (type == REG_DWORD && data_len >= sizeof(DWORD)) {
            bof_utoa_u64((unsigned long long)(*(DWORD *)data), num);
            ar_emit(c, tag, name, num);
        }
    }
    ADVAPI32$RegCloseKey(parent);
}

static void ar_reg_value(AR_CTX *c, HKEY root, LPCSTR path, LPCSTR value, const char *tag)
{
    HKEY  key = NULL;
    DWORD type = 0;
    DWORD size = 1024;
    char  data[1024];
    char  name[128];

    if (ADVAPI32$RegOpenKeyExA(root, path, 0, KEY_READ | AR_WOW64_64KEY, &key) != 0 || !key) {
        return;
    }
    bof_scpy(name, sizeof(name), value);
    data[0] = 0;
    if (ADVAPI32$RegQueryValueExA(key, value, NULL, &type, (LPBYTE)data, &size) == ERROR_SUCCESS
        && (type == REG_SZ || type == REG_EXPAND_SZ)) {
        data[sizeof(data) - 1] = 0;
        ar_trim(data);
        if (data[0]) {
            ar_emit(c, tag, name, data);
        }
    }
    ADVAPI32$RegCloseKey(key);
}

static void ar_startup_folder(AR_CTX *c, const char *env_name, const char *fallback,
                              const char *tag)
{
    char   base[260];
    char   dir[420];
    char   search[440];
    char   full[920];
    DWORD  n;
    HANDLE h;
    WIN32_FIND_DATAA fd;

    n = KERNEL32$GetEnvironmentVariableA(env_name, base, sizeof(base));
    if (n == 0 || n >= sizeof(base)) {
        bof_scpy(base, sizeof(base), fallback);
    }
    bof_scpy(dir, sizeof(dir), base);
    bof_scat(dir, sizeof(dir), "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup");

    bof_scpy(search, sizeof(search), dir);
    bof_scat(search, sizeof(search), "\\*");
    h = KERNEL32$FindFirstFileA(search, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        if (KERNEL32$GetLastError() != ERROR_FILE_NOT_FOUND) {
            BeaconPrintf(CALLBACK_OUTPUT, "[!] cannot open startup folder: %s\n", dir);
        }
        return;
    }

    do {
        size_t dl;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            continue;
        }
        if (bof_sicmp(fd.cFileName, "desktop.ini") == 0) {
            continue;
        }
        bof_scpy(full, sizeof(full), dir);
        dl = bof_slen(full);
        if (dl > 0 && full[dl - 1] != '\\') {
            bof_scat(full, sizeof(full), "\\");
        }
        bof_scat(full, sizeof(full), fd.cFileName);
        ar_emit(c, tag, fd.cFileName, full);
    } while (KERNEL32$FindNextFileA(h, &fd));
    KERNEL32$FindClose(h);
}

void go(char *args, int len)
{
    AR_CTX ctx;
    char  *filter;

    ba_init(args, len);
    filter = ba_str();

    bof_zero(&ctx, sizeof(ctx));
    ctx.filter = filter;

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Autoruns%s%s%s ===\n",
                 filter && filter[0] ? " (filter: " : "",
                 filter && filter[0] ? filter : "",
                 filter && filter[0] ? ")" : "");

    ar_enum_key(&ctx, HKEY_LOCAL_MACHINE,
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                "HKLM Run [64]", AR_WOW64_64KEY);
    ar_enum_key(&ctx, HKEY_LOCAL_MACHINE,
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                "HKLM RunOnce [64]", AR_WOW64_64KEY);
    ar_enum_key(&ctx, HKEY_LOCAL_MACHINE,
                "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
                "HKLM Run [32]", AR_WOW64_32KEY);
    ar_enum_key(&ctx, HKEY_LOCAL_MACHINE,
                "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                "HKLM RunOnce [32]", AR_WOW64_32KEY);
    ar_enum_key(&ctx, HKEY_CURRENT_USER,
                "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "HKCU Run", 0);
    ar_enum_key(&ctx, HKEY_CURRENT_USER,
                "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                "HKCU RunOnce", 0);
    ar_enum_key(&ctx, HKEY_LOCAL_MACHINE,
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
                "HKLM Policies Run", AR_WOW64_64KEY);
    ar_enum_key(&ctx, HKEY_CURRENT_USER,
                "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
                "HKCU Policies Run", 0);

    ar_reg_value(&ctx, HKEY_LOCAL_MACHINE,
                 "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                 "Userinit", "Winlogon Userinit");
    ar_reg_value(&ctx, HKEY_LOCAL_MACHINE,
                 "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                 "Shell", "Winlogon Shell");
    ar_reg_value(&ctx, HKEY_CURRENT_USER,
                 "Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
                 "load", "Win.ini load");
    ar_reg_value(&ctx, HKEY_CURRENT_USER,
                 "Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
                 "run", "Win.ini run");

    ar_startup_folder(&ctx, "ProgramData", "C:\\ProgramData", "Startup (all users)");
    ar_startup_folder(&ctx, "APPDATA", "C:\\Users\\Default\\AppData\\Roaming",
                      "Startup (current user)");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d autorun entry/entries listed%s\n",
                 ctx.shown, ctx.truncated ? " (output cap reached)" : "");
}
