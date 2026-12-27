/*
 * hostinfo - OS version, role and domain/workgroup of a local or remote host.
 *
 * Usage:
 *   hostinfo            local computer
 *   hostinfo <host>     remote host (name or IP; "." also means local)
 *
 * Wraps NetServerGetInfo(level 101) and NetWkstaGetInfo(level 100) from
 * netapi32 (wide entry points).  This is the classic "what is this box"
 * fingerprint: Windows version, server role bitmask (workstation, server,
 * domain controller, terminal server, cluster node, ...), comment, and the
 * workstation's domain/workgroup.  Works without admin rights on most
 * member workstations; domain controllers and hardened hosts may return
 * ERROR_ACCESS_DENIED.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

typedef struct {
    DWORD  platform_id;
    LPWSTR name;
    DWORD  ver_major;
    DWORD  ver_minor;
    DWORD  type;
    LPWSTR comment;
} BOF_SERVER_INFO_101;

typedef struct {
    DWORD  platform_id;
    LPWSTR computername;
    LPWSTR langroup;
    DWORD  ver_major;
    DWORD  ver_minor;
} BOF_WKSTA_INFO_100;

WINBASEAPI DWORD WINAPI NETAPI32$NetServerGetInfo(LPCWSTR servername, DWORD level, LPBYTE *bufptr);
WINBASEAPI DWORD WINAPI NETAPI32$NetWkstaGetInfo(LPCWSTR servername, DWORD level, LPBYTE *bufptr);
WINBASEAPI DWORD WINAPI NETAPI32$NetApiBufferFree(LPVOID Buffer);
WINBASEAPI DWORD WINAPI KERNEL32$GetLastError(VOID);

static const char *platform_name(DWORD id)
{
    switch (id) {
    case 300: return "LAN Manager 2.x";
    case 400: return "IBM OS/2";
    case 500: return "Windows NT family";
    default:  return "unknown";
    }
}

static void add_type(char *out, size_t cap, DWORD type, DWORD bit, const char *name)
{
    if ((type & bit) == bit && (type & bit) != 0) {
        if (out[0]) {
            bof_scat(out, cap, ", ");
        }
        bof_scat(out, cap, name);
    }
}

static void server_type_str(DWORD t, char *out, size_t cap)
{
    out[0] = 0;
    add_type(out, cap, t, 0x00000001u, "Workstation");
    add_type(out, cap, t, 0x00000002u, "Server");
    add_type(out, cap, t, 0x00000004u, "SQLServer");
    add_type(out, cap, t, 0x00000008u, "DomainController");
    add_type(out, cap, t, 0x00000010u, "BackupDomainController");
    add_type(out, cap, t, 0x00000020u, "TimeSource");
    add_type(out, cap, t, 0x00000040u, "AFP");
    add_type(out, cap, t, 0x00000080u, "Novell");
    add_type(out, cap, t, 0x00000100u, "DomainMember");
    add_type(out, cap, t, 0x00000200u, "PrintQueueServer");
    add_type(out, cap, t, 0x00000400u, "DialInServer");
    add_type(out, cap, t, 0x00001000u, "NT");
    add_type(out, cap, t, 0x00008000u, "ServerNT");
    add_type(out, cap, t, 0x00010000u, "PotentialBrowser");
    add_type(out, cap, t, 0x00020000u, "BackupBrowser");
    add_type(out, cap, t, 0x00040000u, "MasterBrowser");
    add_type(out, cap, t, 0x00080000u, "DomainMaster");
    add_type(out, cap, t, 0x00400000u, "Windows");
    add_type(out, cap, t, 0x00800000u, "DFS");
    add_type(out, cap, t, 0x01000000u, "ClusterNT");
    add_type(out, cap, t, 0x02000000u, "TerminalServer");
    add_type(out, cap, t, 0x04000000u, "ClusterVirtualServer");
    add_type(out, cap, t, 0x10000000u, "DCE");
    add_type(out, cap, t, 0x80000000u, "DomainEnum");
    if (!out[0]) {
        bof_scpy(out, cap, "(none)");
    }
}

void go(char *args, int len)
{
    char   *host;
    char    ansi[280];
    WCHAR   server[300];
    LPCWSTR srv = NULL;
    char    label[300];
    LPBYTE  buf = NULL;
    DWORD   status;

    ba_init(args, len);
    host = ba_str();

    if (host && host[0] && bof_scmp(host, ".") != 0) {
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
        bof_scpy(label, sizeof(label), "(local)");
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Host info: %s ===\n", label);

    /* --- server info (level 101) --- */
    if (host && host[0] && bof_scmp(host, ".") != 0) {
        WCHAR *srv_unc = server;
        status = NETAPI32$NetServerGetInfo(srv_unc, 101, &buf);
    } else {
        status = NETAPI32$NetServerGetInfo(NULL, 101, &buf);
    }
    if (status == 0 && buf) {
        BOF_SERVER_INFO_101 *si = (BOF_SERVER_INFO_101 *)buf;
        char name[160], comment[400], types[400];

        bof_w2a(si->name, name, sizeof(name));
        bof_w2a(si->comment, comment, sizeof(comment));
        server_type_str(si->type, types, sizeof(types));

        BeaconPrintf(CALLBACK_OUTPUT, "Computer name : %s\n", name);
        BeaconPrintf(CALLBACK_OUTPUT, "Comment       : %s\n", comment[0] ? comment : "(none)");
        BeaconPrintf(CALLBACK_OUTPUT, "OS version    : %lu.%lu\n",
                     (unsigned long)si->ver_major, (unsigned long)si->ver_minor);
        BeaconPrintf(CALLBACK_OUTPUT, "Platform      : %s (%lu)\n",
                     platform_name(si->platform_id), (unsigned long)si->platform_id);
        BeaconPrintf(CALLBACK_OUTPUT, "Server type   : 0x%08lx (%s)\n",
                     (unsigned long)si->type, types);
        NETAPI32$NetApiBufferFree(buf);
        buf = NULL;
    } else {
        BeaconPrintf(CALLBACK_ERROR, "[-] NetServerGetInfo failed: %lu (0x%lx)%s\n",
                     (unsigned long)status, (unsigned long)status,
                     status == ERROR_ACCESS_DENIED ? " - access denied" : "");
    }

    /* --- workstation info (level 100) --- */
    status = NETAPI32$NetWkstaGetInfo(srv, 100, &buf);
    if (status == 0 && buf) {
        BOF_WKSTA_INFO_100 *wi = (BOF_WKSTA_INFO_100 *)buf;
        char name[160], group[160];

        bof_w2a(wi->computername, name, sizeof(name));
        bof_w2a(wi->langroup, group, sizeof(group));

        BeaconPrintf(CALLBACK_OUTPUT, "Workstation   : %s\n", name);
        BeaconPrintf(CALLBACK_OUTPUT, "Domain/group  : %s\n", group);
        BeaconPrintf(CALLBACK_OUTPUT, "Wksta version : %lu.%lu (platform %lu)\n",
                     (unsigned long)wi->ver_major, (unsigned long)wi->ver_minor,
                     (unsigned long)wi->platform_id);
        NETAPI32$NetApiBufferFree(buf);
        buf = NULL;
    } else {
        BeaconPrintf(CALLBACK_ERROR, "[-] NetWkstaGetInfo failed: %lu (0x%lx)%s\n",
                     (unsigned long)status, (unsigned long)status,
                     status == ERROR_ACCESS_DENIED ? " - access denied" : "");
    }
}
