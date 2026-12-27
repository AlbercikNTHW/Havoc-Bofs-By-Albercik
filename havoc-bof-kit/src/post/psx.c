/*
 * psx - process enumeration with user, session, architecture and image path.
 *
 * Usage:
 *   psx                 list every process
 *   psx <substring>     filter by image name or full path (case-insensitive)
 *   psx <pid>           show a single PID
 *
 * Uses Toolhelp32 for the process list and query-only process handles for
 * token user, WOW64 state and the full image path.  Processes that cannot be
 * opened (protected / system) are still listed with '-' placeholders.
 */
#include <windows.h>
#include "beacon.h"
#include <tlhelp32.h>
#include "bofcommon.h"

WINBASEAPI HANDLE WINAPI KERNEL32$CreateToolhelp32Snapshot(DWORD dwFlags, DWORD th32ProcessID);
WINBASEAPI WINBOOL WINAPI KERNEL32$Process32First(HANDLE hSnapshot, LPPROCESSENTRY32 lppe);
WINBASEAPI WINBOOL WINAPI KERNEL32$Process32Next(HANDLE hSnapshot, LPPROCESSENTRY32 lppe);
WINBASEAPI BOOL WINAPI KERNEL32$CloseHandle(HANDLE hObject);
WINBASEAPI DWORD WINAPI KERNEL32$GetLastError(VOID);
WINBASEAPI HANDLE WINAPI KERNEL32$OpenProcess(DWORD dwDesiredAccess, WINBOOL bInheritHandle, DWORD dwProcessId);
WINBASEAPI BOOL WINAPI KERNEL32$IsWow64Process(HANDLE hProcess, PBOOL Wow64Process);
WINBASEAPI BOOL WINAPI KERNEL32$QueryFullProcessImageNameA(HANDLE hProcess, DWORD dwFlags, LPSTR lpExeName, PDWORD lpdwSize);
WINBASEAPI BOOL WINAPI KERNEL32$ProcessIdToSessionId(DWORD dwProcessId, DWORD *pSessionId);

WINADVAPI BOOL WINAPI ADVAPI32$OpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess, PHANDLE TokenHandle);
WINADVAPI BOOL WINAPI ADVAPI32$GetTokenInformation(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass, LPVOID TokenInformation, DWORD TokenInformationLength, PDWORD ReturnLength);
WINADVAPI BOOL WINAPI ADVAPI32$LookupAccountSidA(LPCSTR lpSystemName, PSID lpSid, LPSTR lpName, LPDWORD cchName, LPSTR lpReferencedDomainName, LPDWORD cchReferencedDomainName, PSID_NAME_USE peUse);

static int all_digits(const char *s)
{
    if (!s || !s[0]) {
        return 0;
    }
    while (*s) {
        if (*s < '0' || *s > '9') {
            return 0;
        }
        s++;
    }
    return 1;
}

static int parse_pid(const char *s)
{
    unsigned int v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (unsigned int)(*s - '0');
        s++;
    }
    return (int)v;
}

static void proc_user(HANDLE hProc, char *out, size_t cap)
{
    HANDLE  hTok = NULL;
    BYTE    buf[512];
    DWORD   need = 0;

    out[0] = 0;
    if (!hProc || !ADVAPI32$OpenProcessToken(hProc, TOKEN_QUERY, &hTok)) {
        return;
    }
    bof_zero(buf, sizeof(buf));
    if (ADVAPI32$GetTokenInformation(hTok, TokenUser, buf, sizeof(buf), &need)) {
        TOKEN_USER *tu = (TOKEN_USER *)buf;
        char name[80];
        char dom[80];
        DWORD nl = sizeof(name), dl = sizeof(dom);
        SID_NAME_USE use = SidTypeUnknown;

        bof_zero(name, sizeof(name));
        bof_zero(dom, sizeof(dom));
        if (ADVAPI32$LookupAccountSidA(NULL, tu->User.Sid, name, &nl, dom, &dl, &use)) {
            if (dom[0]) {
                bof_scpy(out, cap, dom);
                bof_scat(out, cap, "\\");
                bof_scat(out, cap, name);
            } else {
                bof_scpy(out, cap, name);
            }
        }
    }
    KERNEL32$CloseHandle(hTok);
}

void go(char *args, int len)
{
    const char *filter = NULL;
    int         pid_filter = -1;
    HANDLE      snap;
    PROCESSENTRY32 pe;
    unsigned long total = 0, shown = 0;

    ba_init(args, len);
    filter = ba_str();
    if (filter && filter[0] && all_digits(filter)) {
        pid_filter = parse_pid(filter);
    }

    snap = KERNEL32$CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        BeaconPrintf(CALLBACK_ERROR, "[-] CreateToolhelp32Snapshot failed (%lu)\n", KERNEL32$GetLastError());
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "%-6s %-6s %-4s %-5s %-30s %s\n",
                 "PID", "PPID", "SID", "ARCH", "USER", "PATH");
    BeaconPrintf(CALLBACK_OUTPUT, "%-6s %-6s %-4s %-5s %-30s %s\n",
                 "------", "------", "----", "-----", "------------------------------", "----");

    bof_zero(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (KERNEL32$Process32First(snap, &pe)) {
        do {
            HANDLE  hProc;
            BOOL    wow = FALSE;
            DWORD   sid = 0;
            char    path[520];
            char    user[160];
            const char *arch = "?";
            DWORD   psize;
            int     match = 1;

            total++;

            bof_zero(path, sizeof(path));
            bof_scpy(path, sizeof(path), pe.szExeFile);
            bof_scpy(user, sizeof(user), "-");

            hProc = KERNEL32$OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (hProc) {
                psize = sizeof(path);
                if (!KERNEL32$QueryFullProcessImageNameA(hProc, 0, path, &psize)) {
                    bof_scpy(path, sizeof(path), pe.szExeFile);
                }
                if (KERNEL32$IsWow64Process(hProc, &wow)) {
                    arch = wow ? "x86" : "x64";
                }
                proc_user(hProc, user, sizeof(user));
                KERNEL32$CloseHandle(hProc);
            }
            KERNEL32$ProcessIdToSessionId(pe.th32ProcessID, &sid);

            if (pid_filter >= 0) {
                match = ((DWORD)pid_filter == pe.th32ProcessID);
            } else if (filter && filter[0]) {
                match = bof_contains_ci(pe.szExeFile, filter) || bof_contains_ci(path, filter);
            }

            if (!match) {
                continue;
            }

            BeaconPrintf(CALLBACK_OUTPUT, "%-6lu %-6lu %-4lu %-5s %-30.30s %s\n",
                         pe.th32ProcessID, pe.th32ParentProcessID, sid, arch, user, path);
            shown++;
        } while (KERNEL32$Process32Next(snap, &pe));
    }

    KERNEL32$CloseHandle(snap);
    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %lu of %lu process(es) shown\n", shown, total);
}
