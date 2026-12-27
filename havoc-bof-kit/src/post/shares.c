/*
 * shares - SMB shares, active sessions and logged-on users (local or remote).
 *
 * Usage:
 *   shares              local computer (NULL server)
 *   shares <host>       remote host (\\host or just host)
 *
 * Wraps NetShareEnum (level 1), NetSessionEnum (level 10) and
 * NetWkstaUserEnum (level 1) from netapi32.  The unsuffixed Net* exports of
 * netapi32.dll are the Unicode (wide-string) entry points, so the server
 * name and the returned strings are UTF-16 and converted to UTF-8 for
 * output.  Session and logon enumeration normally needs local admin rights
 * on the target.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define BOF_MAX_PREFERRED_LENGTH ((DWORD)0xFFFFFFFF)
#define BOF_NERR_SUCCESS 0
#define BOF_ERROR_MORE_DATA 234

typedef struct {
    LPWSTR netname;
    DWORD  type;
    LPWSTR remark;
} BOF_SHARE_INFO_1;

typedef struct {
    LPWSTR client;
    LPWSTR user;
    DWORD  time;
    DWORD  idle;
} BOF_SESSION_INFO_10;

typedef struct {
    LPWSTR username;
    LPWSTR logondomain;
    LPWSTR othdomains;
    LPWSTR logonserver;
} BOF_WKSTA_USER_INFO_1;

WINBASEAPI DWORD WINAPI NETAPI32$NetShareEnum(LPCWSTR servername, DWORD level, LPBYTE *bufptr, DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resume_handle);
WINBASEAPI DWORD WINAPI NETAPI32$NetSessionEnum(LPCWSTR servername, LPCWSTR unc_clientname, LPCWSTR username, DWORD level, LPBYTE *bufptr, DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resume_handle);
WINBASEAPI DWORD WINAPI NETAPI32$NetWkstaUserEnum(LPCWSTR servername, DWORD level, LPBYTE *bufptr, DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resume_handle);
WINBASEAPI DWORD WINAPI NETAPI32$NetApiBufferFree(LPVOID Buffer);

static void share_type_str(DWORD type, char *out, size_t cap)
{
    switch (type & 0xFFFFu) {
    case 0: bof_scpy(out, cap, "Disk"); break;
    case 1: bof_scpy(out, cap, "Printer"); break;
    case 2: bof_scpy(out, cap, "Device"); break;
    case 3: bof_scpy(out, cap, "IPC"); break;
    default: bof_scpy(out, cap, "Unknown"); break;
    }
    if (type & 0x80000000u) {
        bof_scat(out, cap, " (special)");
    }
}

static void enum_shares(LPCWSTR server, const char *label)
{
    DWORD resume = 0;
    DWORD status;

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== SMB Shares on %s ===\n", label);
    BeaconPrintf(CALLBACK_OUTPUT, "%-22s %-24s %s\n", "SHARE", "TYPE", "REMARK");
    BeaconPrintf(CALLBACK_OUTPUT, "%-22s %-24s %s\n", "----------------------", "------------------------", "------");

    for (;;) {
        LPBYTE buf = NULL;
        DWORD  read = 0, total = 0;

        status = NETAPI32$NetShareEnum(server, 1, &buf, BOF_MAX_PREFERRED_LENGTH, &read, &total, &resume);
        if (buf) {
            BOF_SHARE_INFO_1 *info = (BOF_SHARE_INFO_1 *)buf;
            for (DWORD i = 0; i < read; i++) {
                char tbuf[48];
                char name[160];
                char remark[300];
                share_type_str(info[i].type, tbuf, sizeof(tbuf));
                bof_w2a(info[i].netname, name, sizeof(name));
                bof_w2a(info[i].remark, remark, sizeof(remark));
                BeaconPrintf(CALLBACK_OUTPUT, "%-22.22s %-24.24s %s\n", name, tbuf, remark);
            }
            NETAPI32$NetApiBufferFree(buf);
        }
        if (status == BOF_NERR_SUCCESS) {
            break;
        }
        if (status == BOF_ERROR_MORE_DATA) {
            continue;
        }
        BeaconPrintf(CALLBACK_ERROR, "[-] NetShareEnum failed: %lu (0x%lx)\n", status, status);
        break;
    }
}

static void enum_sessions(LPCWSTR server, const char *label)
{
    DWORD resume = 0;
    DWORD status;

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== SMB Sessions on %s ===\n", label);
    BeaconPrintf(CALLBACK_OUTPUT, "%-24s %-24s %-10s %-10s\n", "CLIENT", "USER", "TIME", "IDLE");
    BeaconPrintf(CALLBACK_OUTPUT, "%-24s %-24s %-10s %-10s\n", "------------------------", "------------------------", "----------", "----------");

    for (;;) {
        LPBYTE buf = NULL;
        DWORD  read = 0, total = 0;

        status = NETAPI32$NetSessionEnum(server, NULL, NULL, 10, &buf, BOF_MAX_PREFERRED_LENGTH, &read, &total, &resume);
        if (buf) {
            BOF_SESSION_INFO_10 *info = (BOF_SESSION_INFO_10 *)buf;
            for (DWORD i = 0; i < read; i++) {
                char client[160];
                char user[160];
                bof_w2a(info[i].client, client, sizeof(client));
                bof_w2a(info[i].user, user, sizeof(user));
                BeaconPrintf(CALLBACK_OUTPUT, "%-24.24s %-24.24s %lu:%02lu      %lu:%02lu\n",
                             client, user,
                             (unsigned long)(info[i].time / 3600), (unsigned long)((info[i].time % 3600) / 60),
                             (unsigned long)(info[i].idle / 3600), (unsigned long)((info[i].idle % 3600) / 60));
            }
            NETAPI32$NetApiBufferFree(buf);
        }
        if (status == BOF_NERR_SUCCESS) {
            break;
        }
        if (status == BOF_ERROR_MORE_DATA) {
            continue;
        }
        BeaconPrintf(CALLBACK_ERROR, "[-] NetSessionEnum failed: %lu (0x%lx)%s\n", status, status,
                     status == ERROR_ACCESS_DENIED ? " - access denied (admin required on remote hosts)" : "");
        break;
    }
}

static void enum_logons(LPCWSTR server, const char *label)
{
    DWORD resume = 0;
    DWORD status;

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Logged-on Users on %s ===\n", label);
    BeaconPrintf(CALLBACK_OUTPUT, "%-24s %-24s %-28s %s\n", "USER", "LOGON DOMAIN", "LOGON SERVER", "OTHER DOMAINS");
    BeaconPrintf(CALLBACK_OUTPUT, "%-24s %-24s %-28s %s\n", "------------------------", "------------------------", "----------------------------", "-------------");

    for (;;) {
        LPBYTE buf = NULL;
        DWORD  read = 0, total = 0;

        status = NETAPI32$NetWkstaUserEnum(server, 1, &buf, BOF_MAX_PREFERRED_LENGTH, &read, &total, &resume);
        if (buf) {
            BOF_WKSTA_USER_INFO_1 *info = (BOF_WKSTA_USER_INFO_1 *)buf;
            for (DWORD i = 0; i < read; i++) {
                char user[160];
                char domain[160];
                char logonserver[160];
                char other[256];
                bof_w2a(info[i].username, user, sizeof(user));
                bof_w2a(info[i].logondomain, domain, sizeof(domain));
                bof_w2a(info[i].logonserver, logonserver, sizeof(logonserver));
                bof_w2a(info[i].othdomains, other, sizeof(other));
                BeaconPrintf(CALLBACK_OUTPUT, "%-24.24s %-24.24s %-28.28s %s\n",
                             user, domain, logonserver, other);
            }
            NETAPI32$NetApiBufferFree(buf);
        }
        if (status == BOF_NERR_SUCCESS) {
            break;
        }
        if (status == BOF_ERROR_MORE_DATA) {
            continue;
        }
        BeaconPrintf(CALLBACK_ERROR, "[-] NetWkstaUserEnum failed: %lu (0x%lx)%s\n", status, status,
                     status == ERROR_ACCESS_DENIED ? " - access denied (admin required on remote hosts)" : "");
        break;
    }
}

void go(char *args, int len)
{
    char   *host;
    WCHAR   server[300];
    LPCWSTR srv = NULL;
    char    label[300];

    ba_init(args, len);
    host = ba_str();

    if (host && host[0] && bof_scmp(host, ".") != 0) {
        char ansi[280];
        if (host[0] == '\\' && host[1] == '\\') {
            bof_scpy(ansi, sizeof(ansi), host);
        } else {
            bof_scpy(ansi, sizeof(ansi), "\\\\");
            bof_scat(ansi, sizeof(ansi), host);
        }
        bof_a2w(ansi, server, sizeof(server) / sizeof(server[0]));
        srv = server;
        bof_scpy(label, sizeof(label), ansi);
    } else {
        bof_scpy(label, sizeof(label), "(local machine)");
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] Target: %s\n", label);
    enum_shares(srv, label);
    enum_sessions(srv, label);
    enum_logons(srv, label);
}
