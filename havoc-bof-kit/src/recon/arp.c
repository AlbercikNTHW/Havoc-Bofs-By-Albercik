/*
 * arp - print the IPv4 ARP/neighbour cache with interface index and vendor.
 *
 * Usage:
 *   arp                 whole table
 *   arp <substring>     filter on IP, MAC, vendor, type or interface index
 *                       (e.g. "192.168.1", "00:0c:29", "vmware", "dynamic")
 *
 * Uses GetIpNetTable (iphlpapi).  Entries are sorted by IP address.  The
 * vendor column is a small built-in OUI table of common VM, router, NAS,
 * printer and SBC prefixes - it is a convenience hint, not a full IEEE
 * registry lookup.  No administrator rights required.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define ARP_MAX_ENTRIES 4096
#define ARP_ERROR_INSUFFICIENT_BUFFER 122

typedef struct {
    DWORD dwIndex;
    DWORD dwPhysAddrLen;
    BYTE  bPhysAddr[8];
    DWORD dwAddr;
    DWORD dwType;
} ARP_MIB_IPNETROW;

typedef struct {
    DWORD index;
    DWORD ip;      /* network byte order as stored by the API */
    DWORD type;
    DWORD maclen;
    BYTE  mac[8];
} ARP_ENTRY;

typedef struct {
    BYTE oui[3];
    const char *name;
} ARP_OUI;

WINBASEAPI DWORD WINAPI IPHLPAPI$GetIpNetTable(PVOID pIpNetTable, PULONG pdwSize, WINBOOL bOrder);
WINBASEAPI HANDLE WINAPI KERNEL32$GetProcessHeap(VOID);
WINBASEAPI LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
WINBASEAPI WINBOOL WINAPI KERNEL32$HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);
WINBASEAPI DWORD WINAPI KERNEL32$GetLastError(VOID);
WINBASEAPI ULONGLONG WINAPI KERNEL32$GetTickCount64(VOID);

static const ARP_OUI g_oui[] = {
    { {0x00,0x50,0x56}, "VMware" },
    { {0x00,0x0C,0x29}, "VMware" },
    { {0x00,0x05,0x69}, "VMware" },
    { {0x00,0x1C,0x14}, "VMware" },
    { {0x08,0x00,0x27}, "VirtualBox" },
    { {0x00,0x15,0x5D}, "Microsoft Hyper-V" },
    { {0x00,0x16,0x3E}, "Xen" },
    { {0x52,0x54,0x00}, "QEMU/KVM" },
    { {0x00,0x03,0xFF}, "Microsoft Virtual PC" },
    { {0x00,0x0D,0x3A}, "Microsoft" },
    { {0x00,0x17,0xFA}, "Microsoft" },
    { {0x00,0x1D,0xD8}, "Microsoft" },
    { {0x00,0x22,0x48}, "Microsoft" },
    { {0x00,0x25,0xAE}, "Microsoft" },
    { {0x00,0x50,0xF2}, "Microsoft" },
    { {0x00,0x00,0x0C}, "Cisco" },
    { {0x00,0x1B,0x0C}, "Cisco" },
    { {0x00,0x1C,0x0E}, "Cisco" },
    { {0x00,0x25,0x45}, "Cisco" },
    { {0x00,0x26,0x0B}, "Cisco" },
    { {0x00,0x15,0x17}, "Intel" },
    { {0x00,0x1B,0x21}, "Intel" },
    { {0x00,0x1E,0x67}, "Intel" },
    { {0x00,0x21,0x6A}, "Intel" },
    { {0x3C,0x97,0x0E}, "Intel" },
    { {0xA4,0xBB,0x6D}, "Intel" },
    { {0x8C,0x16,0x45}, "Intel" },
    { {0x00,0x14,0x22}, "Dell" },
    { {0x00,0x1C,0x23}, "Dell" },
    { {0x00,0x21,0x9B}, "Dell" },
    { {0x00,0x24,0xE8}, "Dell" },
    { {0xB8,0x2A,0x72}, "Dell" },
    { {0x18,0x03,0x73}, "Dell" },
    { {0xF8,0xBC,0x12}, "Dell" },
    { {0x00,0x1F,0x29}, "HP" },
    { {0x00,0x21,0x5A}, "HP" },
    { {0x00,0x23,0x7D}, "HP" },
    { {0x00,0x25,0xB3}, "HP" },
    { {0x3C,0xD9,0x2B}, "HP" },
    { {0xA0,0xB3,0xCC}, "HP" },
    { {0x00,0x03,0x93}, "Apple" },
    { {0x00,0x0A,0x27}, "Apple" },
    { {0x3C,0x07,0x54}, "Apple" },
    { {0xA4,0x5E,0x60}, "Apple" },
    { {0xF0,0x18,0x98}, "Apple" },
    { {0x00,0x09,0xAB}, "Netgear" },
    { {0x00,0x14,0x6C}, "Netgear" },
    { {0x00,0x1B,0x2F}, "Netgear" },
    { {0x00,0x24,0xB2}, "Netgear" },
    { {0x00,0x27,0x19}, "TP-Link" },
    { {0x50,0xC7,0xBF}, "TP-Link" },
    { {0xA4,0x2B,0xB0}, "TP-Link" },
    { {0xEC,0x08,0x6B}, "TP-Link" },
    { {0xF4,0xF2,0x6D}, "TP-Link" },
    { {0x00,0xE0,0x4C}, "Realtek" },
    { {0xB8,0x27,0xEB}, "Raspberry Pi" },
    { {0xDC,0xA6,0x32}, "Raspberry Pi" },
    { {0xE4,0x5F,0x01}, "Raspberry Pi" },
    { {0x24,0xA4,0x3C}, "Ubiquiti" },
    { {0x44,0xD9,0xE7}, "Ubiquiti" },
    { {0x68,0xD7,0x9A}, "Ubiquiti" },
    { {0x78,0x8A,0x20}, "Ubiquiti" },
    { {0xF4,0x92,0xBF}, "Ubiquiti" },
    { {0x00,0x0C,0x42}, "MikroTik" },
    { {0x4C,0x5E,0x0C}, "MikroTik" },
    { {0x6C,0x3B,0x6B}, "MikroTik" },
    { {0x74,0x4D,0x28}, "MikroTik" },
    { {0xCC,0x2D,0xE0}, "MikroTik" },
    { {0x00,0x09,0x0F}, "Fortinet" },
    { {0x90,0x6C,0xAC}, "Fortinet" },
    { {0x00,0x1B,0x17}, "Palo Alto" },
    { {0xB4,0x0C,0x25}, "Palo Alto" },
    { {0x24,0x0A,0xC4}, "Espressif (ESP)" },
    { {0x30,0xAE,0xA4}, "Espressif (ESP)" },
    { {0x3C,0x61,0x05}, "Espressif (ESP)" },
    { {0x84,0xF3,0xEB}, "Espressif (ESP)" },
    { {0xA4,0xCF,0x12}, "Espressif (ESP)" },
};

static void arp_utoa(unsigned int v, char *out)
{
    char tmp[12];
    int n = 0;

    if (v == 0) {
        out[0] = '0';
        out[1] = 0;
        return;
    }
    while (v && n < (int)sizeof(tmp)) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n > 0) {
        *out++ = tmp[--n];
    }
    *out = 0;
}

/* dwAddr is stored in network byte order: bytes in memory are the octets */
static void arp_ip_str(DWORD ip_net, char *out, size_t cap)
{
    const unsigned char *b = (const unsigned char *)&ip_net;
    char num[12];
    char tmp[24];
    int i;

    out[0] = 0;
    for (i = 0; i < 4; i++) {
        arp_utoa(b[i], num);
        bof_scpy(tmp, sizeof(tmp), num);
        if (i < 3) {
            bof_scat(tmp, sizeof(tmp), ".");
        }
        bof_scat(out, cap, tmp);
    }
}

static void arp_mac_str(const BYTE *mac, DWORD len, char *out, size_t cap)
{
    static const char hex[] = "0123456789abcdef";
    DWORD i;
    size_t o = 0;

    if (!out || cap == 0) {
        return;
    }
    if (len > 8) {
        len = 8;
    }
    for (i = 0; i < len && o + 3 < cap; i++) {
        if (i > 0) {
            out[o++] = ':';
        }
        out[o++] = hex[(mac[i] >> 4) & 0xF];
        out[o++] = hex[mac[i] & 0xF];
    }
    out[o] = 0;
}

static const char *arp_vendor(const BYTE *mac, DWORD len)
{
    size_t i;

    if (len < 3) {
        return "";
    }
    if (mac[0] == 0xFF && mac[1] == 0xFF && mac[2] == 0xFF) {
        return "broadcast";
    }
    if ((mac[0] & 0x01) && !(mac[0] == 0x01 && mac[1] == 0x00 && mac[2] == 0x5E)) {
        return "multicast";
    }
    for (i = 0; i < sizeof(g_oui) / sizeof(g_oui[0]); i++) {
        if (g_oui[i].oui[0] == mac[0] && g_oui[i].oui[1] == mac[1] && g_oui[i].oui[2] == mac[2]) {
            return g_oui[i].name;
        }
    }
    if (mac[0] & 0x02) {
        return "locally administered";
    }
    return "unknown";
}

static const char *arp_type_str(DWORD type)
{
    switch (type) {
    case 1: return "other";
    case 2: return "invalid";
    case 3: return "dynamic";
    case 4: return "static";
    default: return "?";
    }
}

static void arp_sort(ARP_ENTRY *e, int n)
{
    int gap, i, j;

    for (gap = n / 2; gap > 0; gap /= 2) {
        for (i = gap; i < n; i++) {
            ARP_ENTRY tmp = e[i];
            for (j = i; j >= gap; j -= gap) {
                ARP_ENTRY *a = &e[j - gap];
                /* ip is network order; compare by numeric host value */
                DWORD ta = ((a->ip & 0xFF) << 24) | ((a->ip & 0xFF00) << 8)
                         | ((a->ip >> 8) & 0xFF00) | ((a->ip >> 24) & 0xFF);
                DWORD tt = ((tmp.ip & 0xFF) << 24) | ((tmp.ip & 0xFF00) << 8)
                         | ((tmp.ip >> 8) & 0xFF00) | ((tmp.ip >> 24) & 0xFF);
                if (ta < tt || (ta == tt && a->index <= tmp.index)) {
                    break;
                }
                e[j] = *a;
            }
            e[j] = tmp;
        }
    }
}

void go(char *args, int len)
{
    char *filter;
    HANDLE heap;
    BYTE *buf = NULL;
    ULONG size = 0;
    DWORD status;
    ARP_ENTRY *entries = NULL;
    int count = 0;
    int i, shown = 0;
    DWORD attempts;
    ULONGLONG start = KERNEL32$GetTickCount64();

    ba_init(args, len);
    filter = ba_str();

    heap = KERNEL32$GetProcessHeap();
    entries = (ARP_ENTRY *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(ARP_ENTRY) * ARP_MAX_ENTRIES);
    if (!entries) {
        BeaconPrintf(CALLBACK_ERROR, "[-] out of memory\n");
        return;
    }

    size = 16384;
    for (attempts = 0; attempts < 6; attempts++) {
        buf = (BYTE *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, size);
        if (!buf) {
            BeaconPrintf(CALLBACK_ERROR, "[-] out of memory\n");
            goto done;
        }
        status = IPHLPAPI$GetIpNetTable(buf, &size, TRUE);
        if (status == 0) {
            break;
        }
        KERNEL32$HeapFree(heap, 0, buf);
        buf = NULL;
        if (status != ARP_ERROR_INSUFFICIENT_BUFFER) {
            BeaconPrintf(CALLBACK_ERROR, "[-] GetIpNetTable failed: %lu (0x%lx)\n",
                         (unsigned long)status, (unsigned long)status);
            goto done;
        }
        if (size < 16384) {
            size = 16384;
        }
    }
    if (!buf) {
        BeaconPrintf(CALLBACK_ERROR, "[-] GetIpNetTable kept growing, giving up\n");
        goto done;
    }

    {
        DWORD n = *(DWORD *)buf;
        const ARP_MIB_IPNETROW *rows = (const ARP_MIB_IPNETROW *)(buf + 4);
        DWORD r;

        if (n > ARP_MAX_ENTRIES) {
            n = ARP_MAX_ENTRIES;
        }
        for (r = 0; r < n; r++) {
            entries[count].index = rows[r].dwIndex;
            entries[count].ip = rows[r].dwAddr;
            entries[count].type = rows[r].dwType;
            entries[count].maclen = rows[r].dwPhysAddrLen;
            if (entries[count].maclen > 8) {
                entries[count].maclen = 8;
            }
            bof_memcopy(entries[count].mac, rows[r].bPhysAddr, (size_t)entries[count].maclen);
            count++;
        }
    }
    arp_sort(entries, count);

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== ARP cache (%d entr%s%s%s) ===\n",
                 count, count == 1 ? "y" : "ies",
                 filter && filter[0] ? ", filter: " : "",
                 filter && filter[0] ? filter : "");
    BeaconPrintf(CALLBACK_OUTPUT, "%-5s %-15s %-17s %-8s %s\n", "IF", "IP", "MAC", "TYPE", "VENDOR");
    BeaconPrintf(CALLBACK_OUTPUT, "%-5s %-15s %-17s %-8s %s\n", "-----", "---------------", "-----------------", "--------", "------");

    for (i = 0; i < count; i++) {
        char ip[20];
        char mac[32];
        char ifbuf[16];
        const char *type = arp_type_str(entries[i].type);
        const char *vendor = arp_vendor(entries[i].mac, entries[i].maclen);
        int match = 1;

        arp_ip_str(entries[i].ip, ip, sizeof(ip));
        arp_mac_str(entries[i].mac, entries[i].maclen, mac, sizeof(mac));
        arp_utoa(entries[i].index, ifbuf);

        if (filter && filter[0]) {
            match = bof_contains_ci(ip, filter)
                 || bof_contains_ci(mac, filter)
                 || bof_contains_ci(vendor, filter)
                 || bof_contains_ci(type, filter)
                 || bof_scmp(ifbuf, filter) == 0;
        }
        if (!match) {
            continue;
        }
        shown++;
        BeaconPrintf(CALLBACK_OUTPUT, "%-5lu %-15s %-17s %-8s %s\n",
                     (unsigned long)entries[i].index, ip, mac, type, vendor);
    }
    if (shown == 0) {
        BeaconPrintf(CALLBACK_OUTPUT, "(no matching entries)\n");
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[*] %d shown, %I64u ms\n", shown, KERNEL32$GetTickCount64() - start);

done:
    KERNEL32$HeapFree(heap, 0, buf);
    KERNEL32$HeapFree(heap, 0, entries);
}
