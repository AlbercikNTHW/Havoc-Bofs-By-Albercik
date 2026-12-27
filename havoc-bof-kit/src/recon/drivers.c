/*
 * drivers - enumerate kernel and file-system drivers with state, start type
 * and image path.
 *
 * Usage:
 *   drivers                 all drivers (EnumServicesStatusEx, SERVICE_DRIVER)
 *   drivers <substring>     filter on service name, display name, path,
 *                           state, start type or type
 *                           (e.g. "running", "filesys", "defender", "\\temp\\")
 *   drivers running         only running drivers
 *
 * For every entry the service configuration is queried for its start type
 * and binary path.  Handy for spotting third-party / unsigned-looking
 * driver paths, filesystem filters (EDR hooks) and drivers loaded from
 * unusual directories.  Read-only, no admin rights needed to enumerate;
 * QueryServiceConfig is allowed for SERVICE_QUERY_CONFIG to all users.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define DRV_MAX_ENTRIES 600
#define DRV_ENUM_BUFFER 262144
#define DRV_CFG_BUFFER  8192

typedef struct {
    char  name[80];
    char  display[140];
    char  path[320];
    char  start[12];
    char  state[16];
    char  type[12];
    DWORD state_id;
} DRV_ENTRY;

WINBASEAPI SC_HANDLE WINAPI ADVAPI32$OpenSCManagerA(LPCSTR lpMachineName, LPCSTR lpDatabaseName, DWORD dwDesiredAccess);
WINBASEAPI SC_HANDLE WINAPI ADVAPI32$OpenServiceA(SC_HANDLE hSCManager, LPCSTR lpServiceName, DWORD dwDesiredAccess);
WINBASEAPI WINBOOL WINAPI ADVAPI32$QueryServiceConfigA(SC_HANDLE hService, LPQUERY_SERVICE_CONFIGA lpServiceConfig, DWORD cbBufSize, LPDWORD pcbBytesNeeded);
WINBASEAPI WINBOOL WINAPI ADVAPI32$EnumServicesStatusExA(SC_HANDLE hSCManager, SC_ENUM_TYPE InfoLevel, DWORD dwServiceType, DWORD dwServiceState, LPBYTE lpServices, DWORD cbBufSize, LPDWORD pcbBytesNeeded, LPDWORD lpServicesReturned, LPDWORD lpResumeHandle, LPCSTR pszGroupName);
WINBASEAPI WINBOOL WINAPI ADVAPI32$CloseServiceHandle(SC_HANDLE hSCObject);
WINBASEAPI DWORD WINAPI KERNEL32$GetLastError(VOID);
WINBASEAPI HANDLE WINAPI KERNEL32$GetProcessHeap(VOID);
WINBASEAPI LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
WINBASEAPI WINBOOL WINAPI KERNEL32$HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);

static const char *drv_state_str(DWORD s)
{
    switch (s) {
    case 1: return "STOPPED";
    case 2: return "START_PENDING";
    case 3: return "STOP_PENDING";
    case 4: return "RUNNING";
    case 5: return "CONTINUE_PENDING";
    case 6: return "PAUSE_PENDING";
    case 7: return "PAUSED";
    default: return "?";
    }
}

static const char *drv_start_str(DWORD s)
{
    switch (s) {
    case 0: return "BOOT";
    case 1: return "SYSTEM";
    case 2: return "AUTO";
    case 3: return "DEMAND";
    case 4: return "DISABLED";
    default: return "?";
    }
}

static void drv_type_str(DWORD t, char *out, size_t cap)
{
    out[0] = 0;
    if (t & 0x00000001u) bof_scat(out, cap, "kernel");
    if (t & 0x00000002u) { if (out[0]) bof_scat(out, cap, "+"); bof_scat(out, cap, "fs"); }
    if (t & 0x00000004u) { if (out[0]) bof_scat(out, cap, "+"); bof_scat(out, cap, "adapter"); }
    if (t & 0x00000008u) { if (out[0]) bof_scat(out, cap, "+"); bof_scat(out, cap, "recognizer"); }
    if (!out[0]) bof_scpy(out, cap, "?");
}

static void drv_sort(DRV_ENTRY *e, int n)
{
    int gap, i, j;

    for (gap = n / 2; gap > 0; gap /= 2) {
        for (i = gap; i < n; i++) {
            DRV_ENTRY tmp = e[i];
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

void go(char *args, int len)
{
    char *filter;
    HANDLE heap;
    SC_HANDLE scm;
    LPBYTE buf;
    DRV_ENTRY *entries;
    QUERY_SERVICE_CONFIGA *cfg;
    DWORD resume = 0;
    int count = 0;
    int truncated = 0;
    int iterations;
    int shown = 0;
    int i;
    DWORD status = 0;

    ba_init(args, len);
    filter = ba_str();

    heap = KERNEL32$GetProcessHeap();
    entries = (DRV_ENTRY *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(DRV_ENTRY) * DRV_MAX_ENTRIES);
    cfg = (QUERY_SERVICE_CONFIGA *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, DRV_CFG_BUFFER);
    buf = (LPBYTE)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, DRV_ENUM_BUFFER);
    if (!entries || !cfg || !buf) {
        BeaconPrintf(CALLBACK_ERROR, "[-] out of memory\n");
        goto done;
    }

    scm = ADVAPI32$OpenSCManagerA(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) {
        status = KERNEL32$GetLastError();
        BeaconPrintf(CALLBACK_ERROR, "[-] OpenSCManagerA failed: %lu\n", (unsigned long)status);
        goto done;
    }

    for (iterations = 0; iterations < 64; iterations++) {
        DWORD returned = 0;
        DWORD needed = 0;
        WINBOOL ok;

        returned = 0;
        needed = 0;
        ok = ADVAPI32$EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER,
                                            SERVICE_STATE_ALL, buf, DRV_ENUM_BUFFER,
                                            &needed, &returned, &resume, NULL);
        status = ok ? 0 : KERNEL32$GetLastError();

        if (returned > 0 && buf) {
            ENUM_SERVICE_STATUS_PROCESSA *svc = (ENUM_SERVICE_STATUS_PROCESSA *)buf;
            for (DWORD k = 0; k < returned; k++) {
                DRV_ENTRY *e;
                DWORD cneeded = 0;
                SC_HANDLE hsvc;

                if (count >= DRV_MAX_ENTRIES) {
                    truncated = 1;
                    break;
                }
                e = &entries[count];
                bof_scpy(e->name, sizeof(e->name), svc[k].lpServiceName ? svc[k].lpServiceName : "");
                bof_scpy(e->display, sizeof(e->display), svc[k].lpDisplayName ? svc[k].lpDisplayName : "");
                e->state_id = svc[k].ServiceStatusProcess.dwCurrentState;
                bof_scpy(e->state, sizeof(e->state), drv_state_str(e->state_id));
                drv_type_str(svc[k].ServiceStatusProcess.dwServiceType, e->type, sizeof(e->type));
                bof_scpy(e->path, sizeof(e->path), "?");
                bof_scpy(e->start, sizeof(e->start), "?");

                hsvc = ADVAPI32$OpenServiceA(scm, e->name, SERVICE_QUERY_CONFIG);
                if (hsvc) {
                    if (ADVAPI32$QueryServiceConfigA(hsvc, cfg, DRV_CFG_BUFFER, &cneeded) && cfg) {
                        bof_scpy(e->start, sizeof(e->start), drv_start_str(cfg->dwStartType));
                        if (cfg->lpBinaryPathName) {
                            bof_scpy(e->path, sizeof(e->path), cfg->lpBinaryPathName);
                        }
                        if (!e->display[0] && cfg->lpDisplayName) {
                            bof_scpy(e->display, sizeof(e->display), cfg->lpDisplayName);
                        }
                    }
                    ADVAPI32$CloseServiceHandle(hsvc);
                }
                count++;
            }
        }

        if (ok) {
            if (resume == 0 || returned == 0) {
                break;
            }
            continue;
        }
        if (status == ERROR_MORE_DATA && returned > 0) {
            continue;
        }
        if (status == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (status == ERROR_MORE_DATA || status == ERROR_INSUFFICIENT_BUFFER) {
            BeaconPrintf(CALLBACK_ERROR, "[-] EnumServicesStatusExA buffer too small (needed %lu bytes)\n",
                         (unsigned long)needed);
            break;
        }
        BeaconPrintf(CALLBACK_ERROR, "[-] EnumServicesStatusExA failed: %lu (0x%lx)\n",
                     (unsigned long)status, (unsigned long)status);
        break;
    }
    ADVAPI32$CloseServiceHandle(scm);

    drv_sort(entries, count);

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Drivers (%d entr%s%s%s) ===\n",
                 count, count == 1 ? "y" : "ies",
                 filter && filter[0] ? ", filter: " : "",
                 filter && filter[0] ? filter : "");
    BeaconPrintf(CALLBACK_OUTPUT, "%-9s %-7s %-8s %-30s %s\n", "STATE", "START", "TYPE", "NAME", "PATH / DISPLAY");
    BeaconPrintf(CALLBACK_OUTPUT, "%-9s %-7s %-8s %-30s %s\n",
                 "---------", "-------", "--------", "------------------------------", "---------------");

    for (i = 0; i < count; i++) {
        DRV_ENTRY *e = &entries[i];
        int match = 1;

        if (filter && filter[0]) {
            match = bof_contains_ci(e->name, filter)
                 || bof_contains_ci(e->display, filter)
                 || bof_contains_ci(e->path, filter)
                 || bof_contains_ci(e->state, filter)
                 || bof_contains_ci(e->start, filter)
                 || bof_contains_ci(e->type, filter);
        }
        if (!match) {
            continue;
        }
        shown++;
        if (e->display[0] && bof_sicmp(e->display, e->name) != 0) {
            BeaconPrintf(CALLBACK_OUTPUT, "%-9s %-7s %-8s %-30.30s %s  [%s]\n",
                         e->state, e->start, e->type, e->name, e->path, e->display);
        } else {
            BeaconPrintf(CALLBACK_OUTPUT, "%-9s %-7s %-8s %-30.30s %s\n",
                         e->state, e->start, e->type, e->name, e->path);
        }
    }
    if (shown == 0) {
        BeaconPrintf(CALLBACK_OUTPUT, "(no matching drivers)\n");
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[*] %d shown of %d driver(s)%s\n", shown, count,
                 truncated ? " (entry cap reached, list truncated)" : "");

done:
    KERNEL32$HeapFree(heap, 0, buf);
    KERNEL32$HeapFree(heap, 0, cfg);
    KERNEL32$HeapFree(heap, 0, entries);
}
