/*
 * sessions - enumerate Terminal Services / RDP logon sessions.
 *
 * Usage:
 *   sessions
 *
 * Wraps WTSEnumerateSessionsA (wtsapi32) and then for every session ID
 * queries WTSUserName, WTSDomainName, WTSClientName, WTSClientAddress and
 * WTSClientProtocolType with WTSQuerySessionInformationA.
 *
 * Output: session ID, window station (console, RDP-Tcp#N, ...), state,
 * DOMAIN\user, client computer name and client IPv4 address (for RDP
 * sessions).  Sessions with no logged-on user (services, listener) are
 * still listed.  Each information class is queried independently, so a
 * denied field is shown as "-" instead of aborting the row.
 *
 * Read-only; no arguments; no admin rights required to list local
 * sessions (some fields on other sessions may be unavailable).
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define WTS_CURRENT_SERVER ((HANDLE)NULL)
#define WTS_INFO_USERNAME       5
#define WTS_INFO_DOMAINNAME     7
#define WTS_INFO_CLIENTNAME     10
#define WTS_INFO_CLIENTADDRESS  14
#define WTS_INFO_PROTOCOL       16

typedef struct {
    DWORD  SessionId;
    LPSTR  pWinStationName;
    DWORD  State;
} BOF_WTS_SESSION_INFOA;

typedef struct {
    DWORD AddressFamily;
    BYTE  Address[20];
} BOF_WTS_CLIENT_ADDRESS;

WINBASEAPI WINBOOL WINAPI WTSAPI32$WTSEnumerateSessionsA(HANDLE hServer, DWORD Reserved, DWORD Version, BOF_WTS_SESSION_INFOA **ppSessionInfo, DWORD *pCount);
WINBASEAPI WINBOOL WINAPI WTSAPI32$WTSQuerySessionInformationA(HANDLE hServer, DWORD SessionId, int WTSInfoClass, LPSTR *ppBuffer, DWORD *pBytesReturned);
WINBASEAPI VOID WINAPI WTSAPI32$WTSFreeMemory(PVOID pMemory);
WINBASEAPI DWORD WINAPI KERNEL32$GetLastError(VOID);

static const char *wts_state_name(DWORD state)
{
    switch (state) {
    case 0: return "Active";
    case 1: return "Connected";
    case 2: return "ConnectQuery";
    case 3: return "Shadow";
    case 4: return "Disconnected";
    case 5: return "Idle";
    case 6: return "Listen";
    case 7: return "Reset";
    case 8: return "Down";
    case 9: return "Init";
    default: return "Unknown";
    }
}

/* Query an ANSI string field; returns 1 and sets out (possibly empty). */
static int wts_query_str(DWORD sid, int cls, char *out, size_t cap)
{
    LPSTR buf = NULL;
    DWORD bytes = 0;

    if (!out || cap == 0) {
        return 0;
    }
    out[0] = 0;
    if (!WTSAPI32$WTSQuerySessionInformationA(WTS_CURRENT_SERVER, sid, cls, &buf, &bytes)) {
        return 0;
    }
    if (buf) {
        if (bytes > 0) {
            bof_scpy(out, cap, buf);
        }
        WTSAPI32$WTSFreeMemory(buf);
    }
    return 1;
}

/* Build the client column: optional IPv4, then "(clientname)" if known. */
static void wts_client_col(DWORD sid, const char *client_name, char *out, size_t cap)
{
    LPSTR buf = NULL;
    DWORD bytes = 0;

    out[0] = 0;
    if (WTSAPI32$WTSQuerySessionInformationA(WTS_CURRENT_SERVER, sid,
                                              WTS_INFO_CLIENTADDRESS, &buf, &bytes)
        && buf) {
        if (bytes >= sizeof(BOF_WTS_CLIENT_ADDRESS)) {
            BOF_WTS_CLIENT_ADDRESS *ca = (BOF_WTS_CLIENT_ADDRESS *)buf;
            if (ca->AddressFamily == 2) {
                char num[8];
                int k;
                for (k = 2; k <= 5; k++) {
                    bof_utoa_u64((unsigned long long)ca->Address[k], num);
                    bof_scat(out, cap, num);
                    if (k < 5) {
                        bof_scat(out, cap, ".");
                    }
                }
            } else if (ca->AddressFamily == 23) {
                bof_scpy(out, cap, "IPv6");
            } else if (ca->AddressFamily != 0) {
                bof_scpy(out, cap, "af");
                {
                    char num[16];
                    bof_utoa_u64((unsigned long long)ca->AddressFamily, num);
                    bof_scat(out, cap, num);
                }
            }
        }
        WTSAPI32$WTSFreeMemory(buf);
    }

    if (client_name && client_name[0] && bof_scmp(client_name, "-") != 0) {
        if (out[0]) {
            bof_scat(out, cap, " (");
            bof_scat(out, cap, client_name);
            bof_scat(out, cap, ")");
        } else {
            bof_scpy(out, cap, client_name);
        }
    }
    if (!out[0]) {
        bof_scpy(out, cap, "-");
    }
}

static void wts_protocol_col(DWORD sid, char *out, size_t cap)
{
    LPSTR buf = NULL;
    DWORD bytes = 0;

    out[0] = 0;
    if (WTSAPI32$WTSQuerySessionInformationA(WTS_CURRENT_SERVER, sid,
                                              WTS_INFO_PROTOCOL, &buf, &bytes)
        && buf) {
        if (bytes >= sizeof(DWORD)) {
            DWORD proto = *(DWORD *)buf;
            switch (proto) {
            case 0: bof_scpy(out, cap, "console"); break;
            case 1: bof_scpy(out, cap, "rdp"); break;
            default:
                bof_scpy(out, cap, "proto ");
                {
                    char num[16];
                    bof_utoa_u64((unsigned long long)proto, num);
                    bof_scat(out, cap, num);
                }
                break;
            }
        }
        WTSAPI32$WTSFreeMemory(buf);
    }
    if (!out[0]) {
        bof_scpy(out, cap, "-");
    }
}

void go(char *args, int len)
{
    BOF_WTS_SESSION_INFOA *list = NULL;
    DWORD count = 0;
    DWORD i;

    (void)args;
    (void)len;

    if (!WTSAPI32$WTSEnumerateSessionsA(WTS_CURRENT_SERVER, 0, 1, &list, &count) || !list) {
        BeaconPrintf(CALLBACK_ERROR, "[-] WTSEnumerateSessionsA failed: %lu\n",
                     (unsigned long)KERNEL32$GetLastError());
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Terminal Services sessions (%lu) ===\n",
                 (unsigned long)count);
    BeaconPrintf(CALLBACK_OUTPUT, "%-5s  %-16s %-13s %-28s %-26s %s\n",
                 "ID", "STATION", "STATE", "USER", "CLIENT", "PROTOCOL");
    BeaconPrintf(CALLBACK_OUTPUT, "%-5s  %-16s %-13s %-28s %-26s %s\n",
                 "-----", "----------------", "-------------",
                 "----------------------------", "--------------------------", "--------");

    for (i = 0; i < count; i++) {
        DWORD sid = list[i].SessionId;
        const char *station = list[i].pWinStationName ? list[i].pWinStationName : "-";
        char user[128];
        char domain[128];
        char who[300];
        char client_name[128];
        char client_col[200];
        char proto_col[32];

        user[0] = 0;
        domain[0] = 0;
        if (wts_query_str(sid, WTS_INFO_USERNAME, user, sizeof(user))
            && wts_query_str(sid, WTS_INFO_DOMAINNAME, domain, sizeof(domain))
            && user[0] && domain[0]) {
            bof_scpy(who, sizeof(who), domain);
            bof_scat(who, sizeof(who), "\\");
            bof_scat(who, sizeof(who), user);
        } else if (user[0]) {
            bof_scpy(who, sizeof(who), user);
        } else {
            bof_scpy(who, sizeof(who), "-");
        }

        client_name[0] = 0;
        if (!wts_query_str(sid, WTS_INFO_CLIENTNAME, client_name, sizeof(client_name))) {
            client_name[0] = 0;
        }
        wts_client_col(sid, client_name, client_col, sizeof(client_col));
        wts_protocol_col(sid, proto_col, sizeof(proto_col));

        BeaconPrintf(CALLBACK_OUTPUT, "%-5lu  %-16.16s %-13s %-28.28s %-26.26s %s\n",
                     (unsigned long)sid, station,
                     wts_state_name(list[i].State), who, client_col, proto_col);
    }

    WTSAPI32$WTSFreeMemory(list);
}
