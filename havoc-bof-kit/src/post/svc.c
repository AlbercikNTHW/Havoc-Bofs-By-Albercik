/*
 * svc - Windows service inventory: state, start type, account, binary path.
 *
 * Usage:
 *   svc                 list all Win32 services
 *   svc <substring>     filter by service name, display name, account or path
 *
 * Uses OpenSCManager / EnumServicesStatusEx / QueryServiceConfig (advapi32).
 * Read-only: requests SC_MANAGER_ENUMERATE_SERVICE and SERVICE_QUERY_CONFIG.
 */
#include <windows.h>
#include "beacon.h"
#include <winsvc.h>
#include "bofcommon.h"

WINADVAPI SC_HANDLE WINAPI ADVAPI32$OpenSCManagerA(LPCSTR lpMachineName, LPCSTR lpDatabaseName, DWORD dwDesiredAccess);
WINADVAPI SC_HANDLE WINAPI ADVAPI32$OpenServiceA(SC_HANDLE hSCManager, LPCSTR lpServiceName, DWORD dwDesiredAccess);
WINADVAPI BOOL WINAPI ADVAPI32$CloseServiceHandle(SC_HANDLE hSCObject);
WINADVAPI BOOL WINAPI ADVAPI32$EnumServicesStatusExA(SC_HANDLE hSCManager, SC_ENUM_TYPE InfoLevel, DWORD dwServiceType, DWORD dwServiceState, LPBYTE lpServices, DWORD cbBufSize, LPDWORD pcbBytesNeeded, LPDWORD lpServicesReturned, LPDWORD lpResumeHandle, LPCSTR pszGroupName);
WINADVAPI BOOL WINAPI ADVAPI32$QueryServiceConfigA(SC_HANDLE hService, LPQUERY_SERVICE_CONFIGA lpServiceConfig, DWORD cbBufSize, LPDWORD pcbBytesNeeded);

WINBASEAPI HANDLE WINAPI KERNEL32$GetProcessHeap(VOID);
WINBASEAPI LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
WINBASEAPI WINBOOL WINAPI KERNEL32$HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);
WINBASEAPI DWORD WINAPI KERNEL32$GetLastError(VOID);

static const char *svc_state(DWORD s)
{
    switch (s) {
    case SERVICE_STOPPED:          return "STOPPED";
    case SERVICE_START_PENDING:    return "START_PEND";
    case SERVICE_STOP_PENDING:     return "STOP_PEND";
    case SERVICE_RUNNING:          return "RUNNING";
    case SERVICE_CONTINUE_PENDING: return "CONT_PEND";
    case SERVICE_PAUSE_PENDING:    return "PAUSE_PEND";
    case SERVICE_PAUSED:           return "PAUSED";
    default:                       return "UNKNOWN";
    }
}

static const char *svc_start(DWORD s)
{
    switch (s) {
    case SERVICE_BOOT_START:   return "BOOT";
    case SERVICE_SYSTEM_START: return "SYSTEM";
    case SERVICE_AUTO_START:   return "AUTO";
    case SERVICE_DEMAND_START: return "DEMAND";
    case SERVICE_DISABLED:     return "DISABLED";
    default:                   return "?";
    }
}

void go(char *args, int len)
{
    const char *filter;
    SC_HANDLE   hSCM;
    HANDLE      heap;
    DWORD       bufSize = 512 * 1024;
    BYTE       *buf;
    DWORD       resume = 0;
    unsigned long shown = 0, total = 0;

    ba_init(args, len);
    filter = ba_str();

    hSCM = ADVAPI32$OpenSCManagerA(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT);
    if (!hSCM) {
        BeaconPrintf(CALLBACK_ERROR, "[-] OpenSCManager failed: %lu\n", KERNEL32$GetLastError());
        return;
    }

    heap = KERNEL32$GetProcessHeap();
    buf = (BYTE *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, bufSize);
    if (!buf) {
        BeaconPrintf(CALLBACK_ERROR, "[-] HeapAlloc(%lu) failed\n", bufSize);
        ADVAPI32$CloseServiceHandle(hSCM);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "%s\n", filter && filter[0] ? "[*] Filtered service list" : "[*] All Win32 services");
    BeaconPrintf(CALLBACK_OUTPUT, "%-28s %-11s %-7s %-24s %s\n", "NAME", "STATE", "START", "ACCOUNT", "BINARY PATH");
    BeaconPrintf(CALLBACK_OUTPUT, "%-28s %-11s %-7s %-24s %s\n", "----------------------------", "-----------", "-------", "------------------------", "-----------");

    for (;;) {
        DWORD needed = 0, returned = 0;
        BOOL  ok;
        DWORD err;

        ok = ADVAPI32$EnumServicesStatusExA(hSCM, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                            buf, bufSize, &needed, &returned, &resume, NULL);
        err = ok ? 0 : KERNEL32$GetLastError();
        if (!ok && err != ERROR_MORE_DATA) {
            BeaconPrintf(CALLBACK_ERROR, "[-] EnumServicesStatusEx failed: %lu\n", err);
            break;
        }

        {
            ENUM_SERVICE_STATUS_PROCESSA *entries = (ENUM_SERVICE_STATUS_PROCESSA *)buf;
            DWORD i;
            for (i = 0; i < returned; i++) {
                ENUM_SERVICE_STATUS_PROCESSA *e = &entries[i];
                char  path[512];
                char  acct[160];
                DWORD start = 0xFFFFFFFFu;
                int   match = 1;

                bof_scpy(path, sizeof(path), "-");
                bof_scpy(acct, sizeof(acct), "-");
                total++;

                {
                    SC_HANDLE hSvc = ADVAPI32$OpenServiceA(hSCM, e->lpServiceName, SERVICE_QUERY_CONFIG);
                    if (hSvc) {
                        DWORD need = 0;
                        ADVAPI32$QueryServiceConfigA(hSvc, NULL, 0, &need);
                        if (need) {
                            QUERY_SERVICE_CONFIGA *cfg = (QUERY_SERVICE_CONFIGA *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, need);
                            if (cfg) {
                                if (ADVAPI32$QueryServiceConfigA(hSvc, cfg, need, &need)) {
                                    start = cfg->dwStartType;
                                    if (cfg->lpBinaryPathName) {
                                        bof_scpy(path, sizeof(path), cfg->lpBinaryPathName);
                                    }
                                    if (cfg->lpServiceStartName) {
                                        bof_scpy(acct, sizeof(acct), cfg->lpServiceStartName);
                                    }
                                }
                                KERNEL32$HeapFree(heap, 0, cfg);
                            }
                        }
                        ADVAPI32$CloseServiceHandle(hSvc);
                    }
                }

                if (filter && filter[0]) {
                    match = bof_contains_ci(e->lpServiceName, filter)
                         || bof_contains_ci(e->lpDisplayName, filter)
                         || bof_contains_ci(path, filter)
                         || bof_contains_ci(acct, filter);
                }
                if (!match) {
                    continue;
                }

                BeaconPrintf(CALLBACK_OUTPUT, "%-28.28s %-11s %-7s %-24.24s %s\n",
                             e->lpServiceName ? e->lpServiceName : "",
                             svc_state(e->ServiceStatusProcess.dwCurrentState),
                             svc_start(start),
                             acct,
                             path);
                shown++;
            }
        }

        if (ok) {
            break;
        }
        if (needed > bufSize) {
            DWORD newSize = needed + 4096;
            KERNEL32$HeapFree(heap, 0, buf);
            buf = (BYTE *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, newSize);
            if (!buf) {
                BeaconPrintf(CALLBACK_ERROR, "[-] HeapAlloc(%lu) failed\n", newSize);
                break;
            }
            bufSize = newSize;
        }
    }

    if (buf) {
        KERNEL32$HeapFree(heap, 0, buf);
    }
    ADVAPI32$CloseServiceHandle(hSCM);
    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %lu of %lu service(s) shown\n", shown, total);
}
