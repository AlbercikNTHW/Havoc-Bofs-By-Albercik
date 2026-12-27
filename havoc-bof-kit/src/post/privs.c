/*
 * privs - current token report: user, SID, groups, privileges, integrity.
 *
 * Usage: privs            (no arguments)
 *
 * Prefers the thread impersonation token (after token make / impersonation)
 * and falls back to the process primary token.  Equivalent of whoami /all
 * without spawning a process.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

WINADVAPI BOOL WINAPI ADVAPI32$OpenThreadToken(HANDLE ThreadHandle, DWORD DesiredAccess, BOOL OpenAsSelf, PHANDLE TokenHandle);
WINADVAPI BOOL WINAPI ADVAPI32$OpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess, PHANDLE TokenHandle);
WINADVAPI BOOL WINAPI ADVAPI32$GetTokenInformation(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass, LPVOID TokenInformation, DWORD TokenInformationLength, PDWORD ReturnLength);
WINADVAPI BOOL WINAPI ADVAPI32$LookupAccountSidA(LPCSTR lpSystemName, PSID lpSid, LPSTR lpName, LPDWORD cchName, LPSTR lpReferencedDomainName, LPDWORD cchReferencedDomainName, PSID_NAME_USE peUse);
WINADVAPI BOOL WINAPI ADVAPI32$LookupPrivilegeNameA(LPCSTR lpSystemName, PLUID lpLuid, LPSTR lpName, LPDWORD cchName);
WINADVAPI BOOL WINAPI ADVAPI32$ConvertSidToStringSidA(PSID Sid, LPSTR *StringSid);
WINADVAPI PDWORD WINAPI ADVAPI32$GetSidSubAuthority(PSID pSid, DWORD nSubAuthority);
WINADVAPI PUCHAR WINAPI ADVAPI32$GetSidSubAuthorityCount(PSID pSid);

WINBASEAPI HANDLE WINAPI KERNEL32$GetCurrentThread(VOID);
WINBASEAPI HANDLE WINAPI KERNEL32$GetCurrentProcess(VOID);
WINBASEAPI BOOL WINAPI KERNEL32$CloseHandle(HANDLE hObject);
WINBASEAPI HANDLE WINAPI KERNEL32$GetProcessHeap(VOID);
WINBASEAPI LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
WINBASEAPI WINBOOL WINAPI KERNEL32$HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);
WINBASEAPI HLOCAL WINAPI KERNEL32$LocalFree(HLOCAL hMem);

static void *tok_alloc(HANDLE hTok, TOKEN_INFORMATION_CLASS cls, DWORD *out_len)
{
    DWORD need = 0;
    void *buf;

    if (out_len) {
        *out_len = 0;
    }
    ADVAPI32$GetTokenInformation(hTok, cls, NULL, 0, &need);
    if (need == 0) {
        return NULL;
    }
    buf = KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, need);
    if (!buf) {
        return NULL;
    }
    if (!ADVAPI32$GetTokenInformation(hTok, cls, buf, need, &need)) {
        KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, buf);
        return NULL;
    }
    if (out_len) {
        *out_len = need;
    }
    return buf;
}

static const char *integrity_name(DWORD rid)
{
    switch (rid) {
    case 0x0000: return "Untrusted";
    case 0x1000: return "Low";
    case 0x2000: return "Medium";
    case 0x2100: return "Medium Plus";
    case 0x3000: return "High";
    case 0x4000: return "System";
    case 0x5000: return "Protected Process";
    default:     return "Unknown";
    }
}

static const char *elevation_type_name(TOKEN_ELEVATION_TYPE t)
{
    switch (t) {
    case TokenElevationTypeDefault: return "Default";
    case TokenElevationTypeFull:    return "Full";
    case TokenElevationTypeLimited: return "Limited";
    default:                        return "Unknown";
    }
}

static void group_attrs(DWORD a, char *out, size_t cap)
{
    out[0] = 0;
    if (a & 0x00000001u) bof_scat(out, cap, "MANDATORY,");
    if (a & 0x00000002u) bof_scat(out, cap, "DEFAULT,");
    if (a & 0x00000004u) bof_scat(out, cap, "ENABLED,");
    if (a & 0x00000008u) bof_scat(out, cap, "OWNER,");
    if (a & 0x00000010u) bof_scat(out, cap, "DENY_ONLY,");
    if (a & 0x00000020u) bof_scat(out, cap, "INTEGRITY,");
    if (a & 0x20000000u) bof_scat(out, cap, "RESOURCE,");
    if ((a & 0xC0000000u) == 0xC0000000u) bof_scat(out, cap, "LOGON_ID,");
    if (out[0]) {
        out[bof_slen(out) - 1] = 0;
    } else {
        bof_scpy(out, cap, "none");
    }
}

static void priv_attrs(DWORD a, char *out, size_t cap)
{
    out[0] = 0;
    if (a & 0x00000002u) bof_scat(out, cap, "ENABLED,");
    if (a & 0x00000001u) bof_scat(out, cap, "DEFAULT,");
    if (a & 0x00000004u) bof_scat(out, cap, "REMOVED,");
    if (a & 0x00000008u) bof_scat(out, cap, "USED,");
    if (out[0]) {
        out[bof_slen(out) - 1] = 0;
    } else {
        bof_scpy(out, cap, "DISABLED");
    }
}

static void print_user(HANDLE hTok)
{
    DWORD   len = 0;
    void   *buf = tok_alloc(hTok, TokenUser, &len);
    TOKEN_USER *tu;
    char    name[128], dom[128];
    char   *sidstr = NULL;

    if (!buf) {
        BeaconPrintf(CALLBACK_ERROR, "  User         : (GetTokenInformation(TokenUser) failed)\n");
        return;
    }
    tu = (TOKEN_USER *)buf;
    bof_zero(name, sizeof(name));
    bof_zero(dom, sizeof(dom));
    {
        DWORD nl = sizeof(name), dl = sizeof(dom);
        SID_NAME_USE use = SidTypeUnknown;
        if (ADVAPI32$LookupAccountSidA(NULL, tu->User.Sid, name, &nl, dom, &dl, &use)) {
            BeaconPrintf(CALLBACK_OUTPUT, "  User         : %s\\%s\n", dom, name);
        } else {
            BeaconPrintf(CALLBACK_OUTPUT, "  User         : (LookupAccountSid failed)\n");
        }
    }
    if (ADVAPI32$ConvertSidToStringSidA(tu->User.Sid, &sidstr) && sidstr) {
        BeaconPrintf(CALLBACK_OUTPUT, "  User SID     : %s\n", sidstr);
        KERNEL32$LocalFree(sidstr);
    }
    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, buf);
}

static void print_groups(HANDLE hTok)
{
    DWORD len = 0;
    void *buf = tok_alloc(hTok, TokenGroups, &len);
    TOKEN_GROUPS *tg;
    DWORD i, enabled = 0;

    BeaconPrintf(CALLBACK_OUTPUT, "\n--- Groups (%s = enabled) ---\n", "*");
    if (!buf) {
        BeaconPrintf(CALLBACK_ERROR, "[-] GetTokenInformation(TokenGroups) failed\n");
        return;
    }
    tg = (TOKEN_GROUPS *)buf;
    for (i = 0; i < tg->GroupCount; i++) {
        SID_AND_ATTRIBUTES *g = &tg->Groups[i];
        char name[128], dom[128], attrs[128];
        DWORD nl = sizeof(name), dl = sizeof(dom);
        SID_NAME_USE use = SidTypeUnknown;

        bof_zero(name, sizeof(name));
        bof_zero(dom, sizeof(dom));
        group_attrs(g->Attributes, attrs, sizeof(attrs));
        if (g->Attributes & 0x00000004u) {
            enabled++;
        }
        if (ADVAPI32$LookupAccountSidA(NULL, g->Sid, name, &nl, dom, &dl, &use)) {
            BeaconPrintf(CALLBACK_OUTPUT, "  [%s] %s\\%s  (%s)\n",
                         (g->Attributes & 0x00000004u) ? "*" : " ", dom, name, attrs);
        } else {
            char *sidstr = NULL;
            if (ADVAPI32$ConvertSidToStringSidA(g->Sid, &sidstr) && sidstr) {
                BeaconPrintf(CALLBACK_OUTPUT, "  [%s] %s  (%s)\n",
                             (g->Attributes & 0x00000004u) ? "*" : " ", sidstr, attrs);
                KERNEL32$LocalFree(sidstr);
            } else {
                BeaconPrintf(CALLBACK_OUTPUT, "  [%s] (unresolved SID)  (%s)\n",
                             (g->Attributes & 0x00000004u) ? "*" : " ", attrs);
            }
        }
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[*] %lu group(s), %lu enabled\n", tg->GroupCount, enabled);
    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, buf);
}

static void print_privileges(HANDLE hTok)
{
    DWORD len = 0;
    void *buf = tok_alloc(hTok, TokenPrivileges, &len);
    TOKEN_PRIVILEGES *tp;
    DWORD i, enabled = 0;

    BeaconPrintf(CALLBACK_OUTPUT, "\n--- Privileges ---\n");
    if (!buf) {
        BeaconPrintf(CALLBACK_ERROR, "[-] GetTokenInformation(TokenPrivileges) failed\n");
        return;
    }
    tp = (TOKEN_PRIVILEGES *)buf;
    for (i = 0; i < tp->PrivilegeCount; i++) {
        LUID_AND_ATTRIBUTES *p = &tp->Privileges[i];
        char name[128], attrs[128];
        DWORD nl = sizeof(name);

        bof_zero(name, sizeof(name));
        if (!ADVAPI32$LookupPrivilegeNameA(NULL, &p->Luid, name, &nl)) {
            bof_scpy(name, sizeof(name), "(unknown privilege)");
        }
        priv_attrs(p->Attributes, attrs, sizeof(attrs));
        if (p->Attributes & 0x00000002u) {
            enabled++;
        }
        BeaconPrintf(CALLBACK_OUTPUT, "  [%s] %-34s (%s)\n",
                     (p->Attributes & 0x00000002u) ? "*" : " ", name, attrs);
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[*] %lu privilege(s), %lu enabled\n", tp->PrivilegeCount, enabled);
    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, buf);
}

void go(char *args, int len)
{
    HANDLE hTok = NULL;
    int    threadTok = 0;

    (void)args;
    (void)len;

    if (ADVAPI32$OpenThreadToken(KERNEL32$GetCurrentThread(), TOKEN_QUERY, TRUE, &hTok)) {
        threadTok = 1;
    } else if (!ADVAPI32$OpenProcessToken(KERNEL32$GetCurrentProcess(), TOKEN_QUERY, &hTok)) {
        BeaconPrintf(CALLBACK_ERROR, "[-] Cannot open current token\n");
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n==================== TOKEN ====================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "  Token source : %s\n", threadTok ? "thread (impersonation)" : "process (primary)");
    print_user(hTok);

    {
        TOKEN_ELEVATION elev;
        TOKEN_ELEVATION_TYPE etype;
        DWORD need = 0;
        bof_zero(&elev, sizeof(elev));
        if (ADVAPI32$GetTokenInformation(hTok, TokenElevation, &elev, sizeof(elev), &need)) {
            bof_zero(&etype, sizeof(etype));
            if (ADVAPI32$GetTokenInformation(hTok, TokenElevationType, &etype, sizeof(etype), &need)) {
                BeaconPrintf(CALLBACK_OUTPUT, "  Elevated     : %s (type: %s)\n",
                             elev.TokenIsElevated ? "yes" : "no", elevation_type_name(etype));
            } else {
                BeaconPrintf(CALLBACK_OUTPUT, "  Elevated     : %s\n", elev.TokenIsElevated ? "yes" : "no");
            }
        }
    }

    {
        BYTE ibuf[256];
        DWORD need = 0;
        bof_zero(ibuf, sizeof(ibuf));
        if (ADVAPI32$GetTokenInformation(hTok, TokenIntegrityLevel, ibuf, sizeof(ibuf), &need)) {
            TOKEN_MANDATORY_LABEL *tml = (TOKEN_MANDATORY_LABEL *)ibuf;
            PUCHAR cnt = ADVAPI32$GetSidSubAuthorityCount(tml->Label.Sid);
            if (cnt && *cnt > 0) {
                DWORD rid = *ADVAPI32$GetSidSubAuthority(tml->Label.Sid, (DWORD)(*cnt - 1));
                BeaconPrintf(CALLBACK_OUTPUT, "  Integrity    : %s (0x%04lX)\n", integrity_name(rid), rid);
            }
        }
    }
    BeaconPrintf(CALLBACK_OUTPUT, "  Admin        : %s (BeaconIsAdmin)\n", BeaconIsAdmin() ? "yes" : "no");

    print_groups(hTok);
    print_privileges(hTok);

    KERNEL32$CloseHandle(hTok);
    BeaconPrintf(CALLBACK_OUTPUT, "===============================================\n\n");
}
