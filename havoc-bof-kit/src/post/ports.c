/*
 * ports - IPv4 TCP/UDP endpoints with owning process (netstat -ano style).
 *
 * Usage:
 *   ports                  all TCP and UDP endpoints
 *   ports tcp              TCP only
 *   ports udp              UDP only
 *   ports tcp <substr>     additionally filter by process name/path
 *
 * Uses GetExtendedTcpTable / GetExtendedUdpTable (iphlpapi) and resolves the
 * owning PID to an executable name.  IPv4 only; IPv6 is intentionally out of
 * scope so the BOF stays small and dependency-light.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define BOF_AF_INET 2
#define BOF_TCP_TABLE_OWNER_PID_ALL 5
#define BOF_UDP_TABLE_OWNER_PID 1

typedef struct {
    DWORD dwState;
    DWORD dwLocalAddr;
    DWORD dwLocalPort;
    DWORD dwRemoteAddr;
    DWORD dwRemotePort;
    DWORD dwOwningPid;
} BOF_TCPROW;

typedef struct {
    DWORD        dwNumEntries;
    BOF_TCPROW   table[1];
} BOF_TCPTABLE;

typedef struct {
    DWORD dwLocalAddr;
    DWORD dwLocalPort;
    DWORD dwOwningPid;
} BOF_UDPROW;

typedef struct {
    DWORD        dwNumEntries;
    BOF_UDPROW   table[1];
} BOF_UDPTABLE;

WINBASEAPI DWORD WINAPI IPHLPAPI$GetExtendedTcpTable(PVOID pTcpTable, PDWORD pdwSize, BOOL bOrder, ULONG ulAf, DWORD TableClass, ULONG Reserved);
WINBASEAPI DWORD WINAPI IPHLPAPI$GetExtendedUdpTable(PVOID pUdpTable, PDWORD pdwSize, BOOL bOrder, ULONG ulAf, DWORD TableClass, ULONG Reserved);

WINBASEAPI HANDLE WINAPI KERNEL32$GetProcessHeap(VOID);
WINBASEAPI LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
WINBASEAPI WINBOOL WINAPI KERNEL32$HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);
WINBASEAPI HANDLE WINAPI KERNEL32$OpenProcess(DWORD dwDesiredAccess, WINBOOL bInheritHandle, DWORD dwProcessId);
WINBASEAPI BOOL WINAPI KERNEL32$QueryFullProcessImageNameA(HANDLE hProcess, DWORD dwFlags, LPSTR lpExeName, PDWORD lpdwSize);
WINBASEAPI BOOL WINAPI KERNEL32$CloseHandle(HANDLE hObject);

static void put_dec(char *buf, int *pos, int cap, unsigned int v)
{
    char tmp[12];
    int n = 0;
    if (v == 0) {
        tmp[n++] = '0';
    }
    while (v) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n > 0 && *pos < cap - 1) {
        buf[(*pos)++] = tmp[--n];
    }
}

static void fmt_ep(DWORD addr, DWORD raw_port, char *out, int cap)
{
    int pos = 0;
    unsigned int port = ((raw_port & 0xffu) << 8) | ((raw_port >> 8) & 0xffu);

    put_dec(out, &pos, cap, addr & 0xffu);
    if (pos < cap - 1) out[pos++] = '.';
    put_dec(out, &pos, cap, (addr >> 8) & 0xffu);
    if (pos < cap - 1) out[pos++] = '.';
    put_dec(out, &pos, cap, (addr >> 16) & 0xffu);
    if (pos < cap - 1) out[pos++] = '.';
    put_dec(out, &pos, cap, (addr >> 24) & 0xffu);
    if (pos < cap - 1) out[pos++] = ':';
    put_dec(out, &pos, cap, port);
    out[pos] = 0;
}

static const char *tcp_state(DWORD s)
{
    switch (s) {
    case 1:  return "CLOSED";
    case 2:  return "LISTEN";
    case 3:  return "SYN_SENT";
    case 4:  return "SYN_RCVD";
    case 5:  return "ESTABLISHED";
    case 6:  return "FIN_WAIT1";
    case 7:  return "FIN_WAIT2";
    case 8:  return "CLOSE_WAIT";
    case 9:  return "CLOSING";
    case 10: return "LAST_ACK";
    case 11: return "TIME_WAIT";
    case 12: return "DELETE_TCB";
    default: return "UNKNOWN";
    }
}

static const char *proc_name(DWORD pid, char *out, int cap)
{
    HANDLE h;
    DWORD  size = (DWORD)cap;

    if (pid == 0) {
        bof_scpy(out, (size_t)cap, "System Idle Process");
        return out;
    }
    if (pid == 4) {
        bof_scpy(out, (size_t)cap, "System");
        return out;
    }
    bof_scpy(out, (size_t)cap, "?");
    h = KERNEL32$OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) {
        return out;
    }
    if (KERNEL32$QueryFullProcessImageNameA(h, 0, out, &size)) {
        const char *base = bof_basename(out);
        if (base != out) {
            char tmp[128];
            bof_scpy(tmp, sizeof(tmp), base);
            bof_scpy(out, (size_t)cap, tmp);
        }
    }
    KERNEL32$CloseHandle(h);
    return out;
}

static int proc_matches(DWORD pid, const char *filter)
{
    char name[520];
    if (!filter || !filter[0]) {
        return 1;
    }
    proc_name(pid, name, sizeof(name));
    return bof_contains_ci(name, filter);
}

static void dump_tcp(const char *proc_filter)
{
    DWORD   size = 0;
    DWORD   status;
    PVOID   buf;
    BOF_TCPTABLE *tbl;

    status = IPHLPAPI$GetExtendedTcpTable(NULL, &size, FALSE, BOF_AF_INET, BOF_TCP_TABLE_OWNER_PID_ALL, 0);
    if (status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR) {
        BeaconPrintf(CALLBACK_ERROR, "[-] GetExtendedTcpTable(size) failed: %lu\n", status);
        return;
    }
    if (size == 0) {
        return;
    }
    buf = KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, size);
    if (!buf) {
        BeaconPrintf(CALLBACK_ERROR, "[-] HeapAlloc(%lu) failed\n", size);
        return;
    }
    status = IPHLPAPI$GetExtendedTcpTable(buf, &size, FALSE, BOF_AF_INET, BOF_TCP_TABLE_OWNER_PID_ALL, 0);
    if (status != NO_ERROR) {
        BeaconPrintf(CALLBACK_ERROR, "[-] GetExtendedTcpTable failed: %lu\n", status);
        KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, buf);
        return;
    }

    tbl = (BOF_TCPTABLE *)buf;
    for (DWORD i = 0; i < tbl->dwNumEntries; i++) {
        BOF_TCPROW *r = &tbl->table[i];
        char local[32], remote[32], proc[128];

        if (!proc_matches(r->dwOwningPid, proc_filter)) {
            continue;
        }
        fmt_ep(r->dwLocalAddr, r->dwLocalPort, local, sizeof(local));
        fmt_ep(r->dwRemoteAddr, r->dwRemotePort, remote, sizeof(remote));
        proc_name(r->dwOwningPid, proc, sizeof(proc));
        BeaconPrintf(CALLBACK_OUTPUT, "%-5s %-21s %-21s %-12s %-6lu %s\n",
                     "TCP", local, remote, tcp_state(r->dwState), r->dwOwningPid, proc);
    }
    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, buf);
}

static void dump_udp(const char *proc_filter)
{
    DWORD   size = 0;
    DWORD   status;
    PVOID   buf;
    BOF_UDPTABLE *tbl;

    status = IPHLPAPI$GetExtendedUdpTable(NULL, &size, FALSE, BOF_AF_INET, BOF_UDP_TABLE_OWNER_PID, 0);
    if (status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR) {
        BeaconPrintf(CALLBACK_ERROR, "[-] GetExtendedUdpTable(size) failed: %lu\n", status);
        return;
    }
    if (size == 0) {
        return;
    }
    buf = KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, size);
    if (!buf) {
        BeaconPrintf(CALLBACK_ERROR, "[-] HeapAlloc(%lu) failed\n", size);
        return;
    }
    status = IPHLPAPI$GetExtendedUdpTable(buf, &size, FALSE, BOF_AF_INET, BOF_UDP_TABLE_OWNER_PID, 0);
    if (status != NO_ERROR) {
        BeaconPrintf(CALLBACK_ERROR, "[-] GetExtendedUdpTable failed: %lu\n", status);
        KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, buf);
        return;
    }

    tbl = (BOF_UDPTABLE *)buf;
    for (DWORD i = 0; i < tbl->dwNumEntries; i++) {
        BOF_UDPROW *r = &tbl->table[i];
        char local[32], proc[128];

        if (!proc_matches(r->dwOwningPid, proc_filter)) {
            continue;
        }
        fmt_ep(r->dwLocalAddr, r->dwLocalPort, local, sizeof(local));
        proc_name(r->dwOwningPid, proc, sizeof(proc));
        BeaconPrintf(CALLBACK_OUTPUT, "%-5s %-21s %-21s %-12s %-6lu %s\n",
                     "UDP", local, "*:*", "UNCONN", r->dwOwningPid, proc);
    }
    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, buf);
}

void go(char *args, int len)
{
    char *proto;
    char *pfilter;
    int   do_tcp = 1, do_udp = 1;

    ba_init(args, len);
    proto = ba_str();
    pfilter = ba_str();

    if (proto && proto[0]) {
        if (bof_sicmp(proto, "tcp") == 0) {
            do_udp = 0;
        } else if (bof_sicmp(proto, "udp") == 0) {
            do_tcp = 0;
        } else if (bof_sicmp(proto, "all") == 0) {
            /* both */
        } else {
            /* Treat the first token as a process filter when it is not a proto. */
            pfilter = proto;
        }
    }

    BeaconPrintf(CALLBACK_OUTPUT, "%-5s %-21s %-21s %-12s %-6s %s\n",
                 "PROTO", "LOCAL", "REMOTE", "STATE", "PID", "PROCESS");
    BeaconPrintf(CALLBACK_OUTPUT, "%-5s %-21s %-21s %-12s %-6s %s\n",
                 "-----", "---------------------", "---------------------", "------------", "------", "-------");

    if (do_tcp) {
        dump_tcp(pfilter);
    }
    if (do_udp) {
        dump_udp(pfilter);
    }
}
