/*
 * env - show process, machine and user environment variables.
 *
 * Usage:
 *   env                    all variables from all three scopes
 *   env <substring>        only NAME=VALUE lines containing substring
 *
 * Sources:
 *   - current process environment block (GetEnvironmentStringsA)
 *   - persistent machine variables:
 *       HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment
 *   - persistent user variables:
 *       HKCU\Environment
 *
 * Helps spot credentials or tokens accidentally stored in environment
 * variables (e.g. cloud CLI keys, proxy credentials, build secrets),
 * interesting PATH entries, proxy configuration and development tooling.
 * Registry REG_SZ / REG_EXPAND_SZ values are shown raw (unexpanded),
 * REG_MULTI_SZ values are joined with ';', REG_DWORD values in decimal.
 * Read-only; no admin rights required.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define ENV_WOW64_64KEY 0x0100

typedef struct {
    const char *filter;
    int shown;
} ENV_CTX;

WINBASEAPI LPSTR WINAPI KERNEL32$GetEnvironmentStringsA(VOID);
WINBASEAPI WINBOOL WINAPI KERNEL32$FreeEnvironmentStringsA(LPCH lpEnvironment);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegOpenKeyExA(HKEY hKey, LPCSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegEnumValueA(HKEY hKey, DWORD dwIndex, LPSTR lpValueName, LPDWORD lpcchValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegCloseKey(HKEY hKey);

static void env_trim(char *s)
{
    size_t n = bof_slen(s);
    while (n > 0 && (s[n - 1] == '\r' || s[n - 1] == '\n' || s[n - 1] == '\t')) {
        s[--n] = 0;
    }
}

static void env_emit(ENV_CTX *c, const char *tag, const char *name, const char *value)
{
    char line[1300];

    bof_scpy(line, sizeof(line), name);
    bof_scat(line, sizeof(line), "=");
    bof_scat(line, sizeof(line), value);
    if (c->filter && c->filter[0] && !bof_contains_ci(line, c->filter)) {
        return;
    }
    c->shown++;
    BeaconPrintf(CALLBACK_OUTPUT, "[%-7s] %s\n", tag, line);
}

static void env_dump_process(ENV_CTX *c)
{
    LPSTR block = KERNEL32$GetEnvironmentStringsA();
    const char *p;

    if (!block) {
        BeaconPrintf(CALLBACK_ERROR, "[-] GetEnvironmentStringsA failed\n");
        return;
    }
    p = block;
    while (*p) {
        size_t len = bof_slen(p);
        char   entry[1300];

        bof_scpy(entry, sizeof(entry), p);
        env_trim(entry);
        if (entry[0]) {
            if (!c->filter || !c->filter[0] || bof_contains_ci(entry, c->filter)) {
                c->shown++;
                BeaconPrintf(CALLBACK_OUTPUT, "[process] %s\n", entry);
            }
        }
        p += len + 1;
    }
    KERNEL32$FreeEnvironmentStringsA(block);
}

static void env_dump_reg(ENV_CTX *c, HKEY root, LPCSTR path, const char *tag, REGSAM sam)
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
            env_trim(data);
            env_emit(c, tag, name, data);
        } else if (type == REG_MULTI_SZ) {
            DWORD i;
            for (i = 0; i < data_len; i++) {
                if (data[i] == 0) {
                    data[i] = ';';
                }
            }
            while (data_len > 0 && data[data_len - 1] == ';') {
                data[--data_len] = 0;
            }
            data[data_len] = 0;
            env_trim(data);
            env_emit(c, tag, name, data);
        } else if (type == REG_DWORD && data_len >= sizeof(DWORD)) {
            char num[24];
            bof_utoa_u64((unsigned long long)(*(DWORD *)data), num);
            env_emit(c, tag, name, num);
        }
    }
    ADVAPI32$RegCloseKey(parent);
}

void go(char *args, int len)
{
    ENV_CTX ctx;
    char   *filter;

    ba_init(args, len);
    filter = ba_str();

    bof_zero(&ctx, sizeof(ctx));
    ctx.filter = filter;

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Environment variables%s%s%s ===\n",
                 filter && filter[0] ? " (filter: " : "",
                 filter && filter[0] ? filter : "",
                 filter && filter[0] ? ")" : "");

    env_dump_process(&ctx);
    env_dump_reg(&ctx, HKEY_LOCAL_MACHINE,
                 "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
                 "machine", ENV_WOW64_64KEY);
    env_dump_reg(&ctx, HKEY_CURRENT_USER, "Environment", "user", 0);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d variable(s) listed (process, machine, user)\n",
                 ctx.shown);
}
