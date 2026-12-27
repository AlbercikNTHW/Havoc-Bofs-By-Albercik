/*
 * sitrep - one-shot host / token / process situational awareness.
 *
 * Usage: sitrep            (no arguments)
 *
 * Prints the current user, elevation state, integrity level, host, OS build,
 * session, process tree ids, architecture and uptime in a single report.
 */
#include <windows.h>
#include "beacon.h"
#include <tlhelp32.h>
#include "bofcommon.h"

WINADVAPI BOOL WINAPI ADVAPI32$OpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess, PHANDLE TokenHandle);
WINADVAPI BOOL WINAPI ADVAPI32$GetTokenInformation(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass, LPVOID TokenInformation, DWORD TokenInformationLength, PDWORD ReturnLength);
WINADVAPI BOOL WINAPI ADVAPI32$LookupAccountSidA(LPCSTR lpSystemName, PSID lpSid, LPSTR lpName, LPDWORD cchName, LPSTR lpReferencedDomainName, LPDWORD cchReferencedDomainName, PSID_NAME_USE peUse);
WINADVAPI PDWORD WINAPI ADVAPI32$GetSidSubAuthority(PSID pSid, DWORD nSubAuthority);
WINADVAPI PUCHAR WINAPI ADVAPI32$GetSidSubAuthorityCount(PSID pSid);

WINBASEAPI HANDLE WINAPI KERNEL32$GetCurrentProcess(VOID);
WINBASEAPI DWORD WINAPI KERNEL32$GetCurrentProcessId(VOID);
WINBASEAPI DWORD WINAPI KERNEL32$GetCurrentThreadId(VOID);
WINBASEAPI BOOL WINAPI KERNEL32$CloseHandle(HANDLE hObject);
WINBASEAPI BOOL WINAPI KERNEL32$GetComputerNameExA(COMPUTER_NAME_FORMAT NameType, LPSTR lpBuffer, LPDWORD nSize);
WINBASEAPI VOID WINAPI KERNEL32$GetNativeSystemInfo(LPSYSTEM_INFO lpSystemInfo);
WINBASEAPI BOOL WINAPI KERNEL32$IsWow64Process(HANDLE hProcess, PBOOL Wow64Process);
WINBASEAPI BOOL WINAPI KERNEL32$ProcessIdToSessionId(DWORD dwProcessId, DWORD *pSessionId);
WINBASEAPI ULONGLONG WINAPI KERNEL32$GetTickCount64(VOID);
WINBASEAPI DWORD WINAPI KERNEL32$GetCurrentDirectoryA(DWORD nBufferLength, LPSTR lpBuffer);
WINBASEAPI LPSTR WINAPI KERNEL32$GetCommandLineA(VOID);
WINBASEAPI HANDLE WINAPI KERNEL32$CreateToolhelp32Snapshot(DWORD dwFlags, DWORD th32ProcessID);
WINBASEAPI WINBOOL WINAPI KERNEL32$Process32First(HANDLE hSnapshot, LPPROCESSENTRY32 lppe);
WINBASEAPI WINBOOL WINAPI KERNEL32$Process32Next(HANDLE hSnapshot, LPPROCESSENTRY32 lppe);

typedef struct {
    ULONG dwOSVersionInfoSize;
    ULONG dwMajorVersion;
    ULONG dwMinorVersion;
    ULONG dwBuildNumber;
    ULONG dwPlatformId;
    WCHAR szCSDVersion[128];
} BOF_OSVERSIONINFO;

WINBASEAPI LONG WINAPI NTDLL$RtlGetVersion(BOF_OSVERSIONINFO *lpVersionInformation);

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

void go(char *args, int len)
{
    DWORD   pid = 0, tid = 0, ppid = 0, session = 0;
    HANDLE  hTok = NULL;
    HANDLE  hSnap = INVALID_HANDLE_VALUE;
    PROCESSENTRY32 pe;
    BOF_OSVERSIONINFO osv;
    SYSTEM_INFO si;
    BOOL    wow = FALSE;
    char    host[256];
    char    domain[256];
    char    user[128];
    char    sdom[128];
    char    cwd[512];
    DWORD   sz;
    ULONGLONG uptime;
    int     has_user = 0;

    (void)args;
    (void)len;

    pid = KERNEL32$GetCurrentProcessId();
    tid = KERNEL32$GetCurrentThreadId();
    KERNEL32$ProcessIdToSessionId(pid, &session);
    if (session == 0) {
        /* Session 0 is valid for services; keep value. */
    }

    bof_zero(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    hSnap = KERNEL32$CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap != INVALID_HANDLE_VALUE) {
        if (KERNEL32$Process32First(hSnap, &pe)) {
            do {
                if (pe.th32ProcessID == pid) {
                    ppid = pe.th32ParentProcessID;
                    break;
                }
            } while (KERNEL32$Process32Next(hSnap, &pe));
        }
        KERNEL32$CloseHandle(hSnap);
    }

    bof_zero(host, sizeof(host));
    sz = sizeof(host);
    if (!KERNEL32$GetComputerNameExA(ComputerNameDnsHostname, host, &sz)) {
        sz = sizeof(host);
        KERNEL32$GetComputerNameExA(ComputerNameNetBIOS, host, &sz);
    }
    bof_zero(domain, sizeof(domain));
    sz = sizeof(domain);
    if (!KERNEL32$GetComputerNameExA(ComputerNameDnsDomain, domain, &sz)) {
        domain[0] = 0;
    }

    bof_zero(&osv, sizeof(osv));
    osv.dwOSVersionInfoSize = sizeof(osv);

    bof_zero(&si, sizeof(si));
    KERNEL32$GetNativeSystemInfo(&si);
    KERNEL32$IsWow64Process(KERNEL32$GetCurrentProcess(), &wow);

    if (ADVAPI32$OpenProcessToken(KERNEL32$GetCurrentProcess(), TOKEN_QUERY, &hTok)) {
        BYTE    buf[512];
        DWORD   need = 0;

        bof_zero(buf, sizeof(buf));
        if (ADVAPI32$GetTokenInformation(hTok, TokenUser, buf, sizeof(buf), &need)) {
            TOKEN_USER *tu = (TOKEN_USER *)buf;
            DWORD nl = sizeof(user), dl = sizeof(sdom);
            SID_NAME_USE use = SidTypeUnknown;
            bof_zero(user, sizeof(user));
            bof_zero(sdom, sizeof(sdom));
            if (ADVAPI32$LookupAccountSidA(NULL, tu->User.Sid, user, &nl, sdom, &dl, &use)) {
                has_user = 1;
            }
        }
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n==================== SITREP ====================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "  Host         : %s%s%s\n",
                 host[0] ? host : "(unknown)",
                 domain[0] ? " / " : "",
                 domain[0] ? domain : "");
    if (NTDLL$RtlGetVersion(&osv) == 0) {
        BeaconPrintf(CALLBACK_OUTPUT, "  OS           : Windows %lu.%lu.%lu (%s)\n",
                     osv.dwMajorVersion, osv.dwMinorVersion, osv.dwBuildNumber,
                     si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 ? "x64" :
                     si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL ? "x86" :
                     si.wProcessorArchitecture == 12 ? "arm64" : "other");
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "  OS           : (RtlGetVersion failed)\n");
    }
    BeaconPrintf(CALLBACK_OUTPUT, "  Process      : PID %lu  PPID %lu  TID %lu  Session %lu\n",
                 pid, ppid, tid, session);
    BeaconPrintf(CALLBACK_OUTPUT, "  Architecture : process=%s  os=%s  wow64=%s\n",
                 sizeof(void *) == 8 ? "x64" : "x86",
                 si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 ? "x64" :
                 si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL ? "x86" :
                 si.wProcessorArchitecture == 12 ? "arm64" : "other",
                 wow ? "yes" : "no");

    if (has_user) {
        BeaconPrintf(CALLBACK_OUTPUT, "  User         : %s\\%s\n", sdom, user);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "  User         : (unavailable)\n");
    }

    if (hTok) {
        TOKEN_ELEVATION elev;
        TOKEN_ELEVATION_TYPE etype;
        BYTE ibuf[256];
        DWORD need = 0;

        bof_zero(&elev, sizeof(elev));
        if (ADVAPI32$GetTokenInformation(hTok, TokenElevation, &elev, sizeof(elev), &need)) {
            bof_zero(&etype, sizeof(etype));
            if (ADVAPI32$GetTokenInformation(hTok, TokenElevationType, &etype, sizeof(etype), &need)) {
                BeaconPrintf(CALLBACK_OUTPUT, "  Elevated     : %s  (elevation type: %s)\n",
                             elev.TokenIsElevated ? "yes" : "no", elevation_type_name(etype));
            } else {
                BeaconPrintf(CALLBACK_OUTPUT, "  Elevated     : %s\n",
                             elev.TokenIsElevated ? "yes" : "no");
            }
        }

        bof_zero(ibuf, sizeof(ibuf));
        need = 0;
        if (ADVAPI32$GetTokenInformation(hTok, TokenIntegrityLevel, ibuf, sizeof(ibuf), &need)) {
            TOKEN_MANDATORY_LABEL *tml = (TOKEN_MANDATORY_LABEL *)ibuf;
            PUCHAR cnt = ADVAPI32$GetSidSubAuthorityCount(tml->Label.Sid);
            if (cnt && *cnt > 0) {
                DWORD rid = *ADVAPI32$GetSidSubAuthority(tml->Label.Sid, (DWORD)(*cnt - 1));
                BeaconPrintf(CALLBACK_OUTPUT, "  Integrity    : %s (0x%04lX)\n", integrity_name(rid), rid);
            }
        }
        KERNEL32$CloseHandle(hTok);
    }

    BeaconPrintf(CALLBACK_OUTPUT, "  Admin        : %s (BeaconIsAdmin)\n", BeaconIsAdmin() ? "yes" : "no");

    uptime = KERNEL32$GetTickCount64();
    BeaconPrintf(CALLBACK_OUTPUT, "  Uptime       : %lu d %lu h %lu m\n",
                 (unsigned long)(uptime / 86400000ULL),
                 (unsigned long)((uptime / 3600000ULL) % 24ULL),
                 (unsigned long)((uptime / 60000ULL) % 60ULL));

    bof_zero(cwd, sizeof(cwd));
    if (KERNEL32$GetCurrentDirectoryA(sizeof(cwd), cwd)) {
        BeaconPrintf(CALLBACK_OUTPUT, "  CWD          : %s\n", cwd);
    }
    BeaconPrintf(CALLBACK_OUTPUT, "  CommandLine  : %s\n", KERNEL32$GetCommandLineA());
    BeaconPrintf(CALLBACK_OUTPUT, "================================================\n\n");
}
