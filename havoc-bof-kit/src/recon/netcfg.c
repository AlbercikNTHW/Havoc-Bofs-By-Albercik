/*
 * netcfg - local IPv4 network configuration: hostname, DNS, interfaces,
 * routes.
 *
 * Usage:
 *   netcfg
 *
 * Wraps three iphlpapi calls (read-only, no admin rights required):
 *   - GetNetworkParams   : hostname, domain, DNS servers, node type,
 *                          routing/proxy/DNS enable flags
 *   - GetIpAddrTable     : IPv4 interfaces (index, address, mask, broadcast)
 *   - GetIpForwardTable  : IPv4 routing table (destination, mask, gateway,
 *                          interface index, route type, metric)
 *
 * Complements `hostinfo` (OS/role) and `arp` (neighbours) with the local
 * network stack view.  IPv4 only; the tables are fetched with the sizing
 * retry loop and displayed up to 64 interfaces / 100 routes.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

typedef struct BOF_IP_ADDR_STRING {
    struct BOF_IP_ADDR_STRING *Next;
    char  IpAddress[16];
    char  IpMask[16];
    DWORD Context;
} BOF_IP_ADDR_STRING;

typedef struct {
    char HostName[132];
    char DomainName[132];
    BOF_IP_ADDR_STRING *CurrentDnsServer;
    BOF_IP_ADDR_STRING DnsServerList;
    UINT NodeType;
    char ScopeId[260];
    UINT EnableRouting;
    UINT EnableProxy;
    UINT EnableDns;
} BOF_FIXED_INFO;

typedef struct {
    DWORD dwAddr;
    DWORD dwIndex;
    DWORD dwMask;
    DWORD dwBCastAddr;
    DWORD dwReasmSize;
    unsigned short unused1;
    unsigned short wType;
} BOF_MIB_IPADDRROW;

typedef struct {
    DWORD dwNumEntries;
    BOF_MIB_IPADDRROW table[1];
} BOF_MIB_IPADDRTABLE;

typedef struct {
    DWORD dwForwardDest;
    DWORD dwForwardMask;
    DWORD dwForwardPolicy;
    DWORD dwForwardNextHop;
    DWORD dwForwardIfIndex;
    DWORD dwForwardType;
    DWORD dwForwardProto;
    DWORD dwForwardAge;
    DWORD dwForwardNextHopAS;
    DWORD dwForwardMetric1;
    DWORD dwForwardMetric2;
    DWORD dwForwardMetric3;
    DWORD dwForwardMetric4;
    DWORD dwForwardMetric5;
} BOF_MIB_IPFORWARDROW;

typedef struct {
    DWORD dwNumEntries;
    BOF_MIB_IPFORWARDROW table[1];
} BOF_MIB_IPFORWARDTABLE;

WINBASEAPI DWORD WINAPI IPHLPAPI$GetNetworkParams(BOF_FIXED_INFO *pFixedInfo, PULONG pOutBufLen);
WINBASEAPI DWORD WINAPI IPHLPAPI$GetIpAddrTable(BOF_MIB_IPADDRTABLE *pIpAddrTable, PULONG pdwSize, WINBOOL bOrder);
WINBASEAPI DWORD WINAPI IPHLPAPI$GetIpForwardTable(BOF_MIB_IPFORWARDTABLE *pIpForwardTable, PULONG pdwSize, WINBOOL bOrder);
WINBASEAPI HANDLE WINAPI KERNEL32$GetProcessHeap(VOID);
WINBASEAPI LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
WINBASEAPI WINBOOL WINAPI KERNEL32$HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);

static void ncf_dotted(DWORD addr, char *out, size_t cap)
{
    char num[8];
    int  i;

    out[0] = 0;
    for (i = 0; i < 4; i++) {
        bof_utoa_u64((unsigned long long)((addr >> (i * 8)) & 0xFFu), num);
        bof_scat(out, cap, num);
        if (i < 3) {
            bof_scat(out, cap, ".");
        }
    }
}

static const char *ncf_node_type(UINT t)
{
    switch (t) {
    case 1: return "broadcast";
    case 2: return "peer-to-peer";
    case 4: return "mixed";
    case 8: return "hybrid";
    default: return "unknown";
    }
}

static const char *ncf_route_type(DWORD t)
{
    switch (t) {
    case 1: return "other";
    case 2: return "invalid";
    case 3: return "direct";
    case 4: return "indirect";
    default: return "?";
    }
}

static BOF_FIXED_INFO *ncf_get_fixed(HANDLE heap, DWORD *err)
{
    ULONG size = 4096;
    int   tries;

    for (tries = 0; tries < 3; tries++) {
        BOF_FIXED_INFO *p = (BOF_FIXED_INFO *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, size);
        DWORD rc;
        if (!p) {
            *err = ERROR_NOT_ENOUGH_MEMORY;
            return NULL;
        }
        rc = IPHLPAPI$GetNetworkParams(p, &size);
        if (rc == 0) {
            *err = 0;
            return p;
        }
        KERNEL32$HeapFree(heap, 0, p);
        *err = rc;
        if (rc != ERROR_INSUFFICIENT_BUFFER && rc != ERROR_BUFFER_OVERFLOW) {
            return NULL;
        }
        if (size < 4096) {
            size = 4096;
        }
    }
    return NULL;
}

static BOF_MIB_IPADDRTABLE *ncf_get_addrs(HANDLE heap, DWORD *err)
{
    ULONG size = 16384;
    int   tries;

    for (tries = 0; tries < 3; tries++) {
        BOF_MIB_IPADDRTABLE *p = (BOF_MIB_IPADDRTABLE *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, size);
        DWORD rc;
        if (!p) {
            *err = ERROR_NOT_ENOUGH_MEMORY;
            return NULL;
        }
        rc = IPHLPAPI$GetIpAddrTable(p, &size, FALSE);
        if (rc == 0) {
            *err = 0;
            return p;
        }
        KERNEL32$HeapFree(heap, 0, p);
        *err = rc;
        if (rc != ERROR_INSUFFICIENT_BUFFER && rc != ERROR_BUFFER_OVERFLOW) {
            return NULL;
        }
        if (size < 16384) {
            size = 16384;
        }
    }
    return NULL;
}

static BOF_MIB_IPFORWARDTABLE *ncf_get_routes(HANDLE heap, DWORD *err)
{
    ULONG size = 16384;
    int   tries;

    for (tries = 0; tries < 3; tries++) {
        BOF_MIB_IPFORWARDTABLE *p = (BOF_MIB_IPFORWARDTABLE *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, size);
        DWORD rc;
        if (!p) {
            *err = ERROR_NOT_ENOUGH_MEMORY;
            return NULL;
        }
        rc = IPHLPAPI$GetIpForwardTable(p, &size, FALSE);
        if (rc == 0) {
            *err = 0;
            return p;
        }
        KERNEL32$HeapFree(heap, 0, p);
        *err = rc;
        if (rc != ERROR_INSUFFICIENT_BUFFER && rc != ERROR_BUFFER_OVERFLOW) {
            return NULL;
        }
        if (size < 16384) {
            size = 16384;
        }
    }
    return NULL;
}

void go(char *args, int len)
{
    HANDLE heap;
    DWORD  err = 0;
    BOF_FIXED_INFO *fi;
    BOF_MIB_IPADDRTABLE *at;
    BOF_MIB_IPFORWARDTABLE *rt;

    (void)args;
    (void)len;

    heap = KERNEL32$GetProcessHeap();
    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Local network configuration (IPv4) ===\n");

    fi = ncf_get_fixed(heap, &err);
    if (fi) {
        BeaconPrintf(CALLBACK_OUTPUT, "Host name   : %s\n", fi->HostName);
        BeaconPrintf(CALLBACK_OUTPUT, "Domain      : %s\n",
                     fi->DomainName[0] ? fi->DomainName : "(none / workgroup)");
        BeaconPrintf(CALLBACK_OUTPUT, "Node type   : %s (%lu)\n",
                     ncf_node_type(fi->NodeType), (unsigned long)fi->NodeType);
        BeaconPrintf(CALLBACK_OUTPUT, "Flags       : routing=%s proxy=%s dns=%s\n",
                     fi->EnableRouting ? "on" : "off",
                     fi->EnableProxy ? "on" : "off",
                     fi->EnableDns ? "on" : "off");
        {
            const BOF_IP_ADDR_STRING *d = &fi->DnsServerList;
            int n = 0;
            BeaconPrintf(CALLBACK_OUTPUT, "DNS servers :");
            while (d && d->IpAddress[0] && n < 16) {
                BeaconPrintf(CALLBACK_OUTPUT, " %s", d->IpAddress);
                d = d->Next;
                n++;
            }
            if (n == 0) {
                BeaconPrintf(CALLBACK_OUTPUT, " (none)");
            }
            BeaconPrintf(CALLBACK_OUTPUT, "\n");
        }
        KERNEL32$HeapFree(heap, 0, fi);
    } else {
        BeaconPrintf(CALLBACK_ERROR, "[-] GetNetworkParams failed: %lu\n", (unsigned long)err);
    }

    at = ncf_get_addrs(heap, &err);
    if (at) {
        DWORD i;
        DWORD n = at->dwNumEntries;
        BeaconPrintf(CALLBACK_OUTPUT, "\nInterfaces (%lu):\n", (unsigned long)n);
        BeaconPrintf(CALLBACK_OUTPUT, "  %-5s %-15s %-15s %-15s\n",
                     "INDEX", "ADDRESS", "NETMASK", "BROADCAST");
        for (i = 0; i < n && i < 64; i++) {
            char ip[16], mask[16], bcast[16];
            ncf_dotted(at->table[i].dwAddr, ip, sizeof(ip));
            ncf_dotted(at->table[i].dwMask, mask, sizeof(mask));
            ncf_dotted(at->table[i].dwBCastAddr, bcast, sizeof(bcast));
            BeaconPrintf(CALLBACK_OUTPUT, "  %-5lu %-15s %-15s %-15s\n",
                         (unsigned long)at->table[i].dwIndex, ip, mask, bcast);
        }
        if (n > 64) {
            BeaconPrintf(CALLBACK_OUTPUT, "  ... %lu more interface(s) not shown\n",
                         (unsigned long)(n - 64));
        }
        KERNEL32$HeapFree(heap, 0, at);
    } else {
        BeaconPrintf(CALLBACK_ERROR, "[-] GetIpAddrTable failed: %lu\n", (unsigned long)err);
    }

    rt = ncf_get_routes(heap, &err);
    if (rt) {
        DWORD i;
        DWORD n = rt->dwNumEntries;
        BeaconPrintf(CALLBACK_OUTPUT, "\nRoutes (%lu):\n", (unsigned long)n);
        BeaconPrintf(CALLBACK_OUTPUT, "  %-15s %-15s %-15s %-5s %-8s %-6s %s\n",
                     "DESTINATION", "NETMASK", "GATEWAY", "IF", "TYPE", "METRIC", "PROTO");
        for (i = 0; i < n && i < 100; i++) {
            BOF_MIB_IPFORWARDROW *r = &rt->table[i];
            char dst[16], mask[16], gw[16];
            ncf_dotted(r->dwForwardDest, dst, sizeof(dst));
            ncf_dotted(r->dwForwardMask, mask, sizeof(mask));
            ncf_dotted(r->dwForwardNextHop, gw, sizeof(gw));
            BeaconPrintf(CALLBACK_OUTPUT, "  %-15s %-15s %-15s %-5lu %-8s %-6lu %lu\n",
                         dst, mask, gw,
                         (unsigned long)r->dwForwardIfIndex,
                         ncf_route_type(r->dwForwardType),
                         (unsigned long)r->dwForwardMetric1,
                         (unsigned long)r->dwForwardProto);
        }
        if (n > 100) {
            BeaconPrintf(CALLBACK_OUTPUT, "  ... %lu more route(s) not shown\n",
                         (unsigned long)(n - 100));
        }
        KERNEL32$HeapFree(heap, 0, rt);
    } else {
        BeaconPrintf(CALLBACK_ERROR, "[-] GetIpForwardTable failed: %lu\n", (unsigned long)err);
    }
}
