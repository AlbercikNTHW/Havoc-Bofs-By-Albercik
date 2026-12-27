/*
 * dnsq - DNS record query via the Windows DNS Client API (DnsQuery_A).
 *
 * Usage:
 *   dnsq <name> [type] [server]
 *
 *   name    hostname, FQDN or reverse name (e.g. 10.1.168.192.in-addr.arpa)
 *   type    A (default), AAAA, CNAME, MX, TXT, NS, PTR, SRV, SOA, ANY
 *   server  optional DNS server IPv4 address (e.g. 8.8.8.8, 10.0.0.10);
 *           without it the system resolver list is used
 *
 * Calls DnsQuery_A with DNS_QUERY_BYPASS_CACHE | DNS_QUERY_NO_HOSTS_FILE
 * so answers come from DNS and not from the local cache or hosts file.
 * Records are freed with DnsRecordListFree.  Output: record name, TTL,
 * type and decoded data (up to 64 records displayed).
 *
 * Read-only and passive (normal recursive DNS lookups).  Works without
 * admin rights.  Note that internal DNS queries are visible to the
 * configured DNS server and may be logged.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define DNS_TYPE_A     1
#define DNS_TYPE_NS    2
#define DNS_TYPE_CNAME 5
#define DNS_TYPE_SOA   6
#define DNS_TYPE_PTR   12
#define DNS_TYPE_MX    15
#define DNS_TYPE_TXT   16
#define DNS_TYPE_AAAA  28
#define DNS_TYPE_SRV   33
#define DNS_TYPE_ANY   255
#define DNS_QUERY_FLAGS (0x00000008u | 0x00000040u) /* BYPASS_CACHE | NO_HOSTS_FILE */

typedef struct BOF_DNS_RECORD {
    struct BOF_DNS_RECORD *pNext;
    char  *pName;
    WORD   wType;
    WORD   wDataLength;
    DWORD  Flags;
    DWORD  dwTtl;
    DWORD  dwReserved;
    union {
        struct { DWORD IpAddress; } A;
        struct { unsigned char Bytes[16]; } AAAA;
        struct { char *pNameHost; } PTR, CNAME, NS;
        struct { char *pNameExchange; WORD wPreference; WORD Pad; } MX;
        struct { DWORD dwStringCount; char **pStringArray; } TXT;
        struct { char *pNameTarget; WORD wPriority; WORD wWeight; WORD wPort; WORD Pad; } SRV;
        struct {
            char *pNamePrimaryServer;
            char *pNameAdministrator;
            DWORD dwSerialNo;
            DWORD dwRefresh;
            DWORD dwRetry;
            DWORD dwExpire;
            DWORD dwDefaultTtl;
        } SOA;
        unsigned char *pDataPtr;
    } Data;
} BOF_DNS_RECORD;

typedef struct {
    DWORD AddrCount;
    DWORD AddrArray[1];
} BOF_IP4_ARRAY;

WINBASEAPI LONG WINAPI DNSAPI$DnsQuery_A(const char *pszName, WORD wType, DWORD Options, BOF_IP4_ARRAY *aipServers, BOF_DNS_RECORD **ppQueryResults, void **pReserved);
WINBASEAPI VOID WINAPI DNSAPI$DnsRecordListFree(BOF_DNS_RECORD *pRecordList, int FreeType);

static const char *dq_type_name(WORD t)
{
    switch (t) {
    case DNS_TYPE_A: return "A";
    case DNS_TYPE_NS: return "NS";
    case DNS_TYPE_CNAME: return "CNAME";
    case DNS_TYPE_SOA: return "SOA";
    case DNS_TYPE_PTR: return "PTR";
    case DNS_TYPE_MX: return "MX";
    case DNS_TYPE_TXT: return "TXT";
    case DNS_TYPE_AAAA: return "AAAA";
    case DNS_TYPE_SRV: return "SRV";
    default: return "TYPE";
    }
}

static int dq_parse_type(const char *s, WORD *out)
{
    if (!s || !s[0] || bof_sicmp(s, "A") == 0) {
        *out = DNS_TYPE_A;
    } else if (bof_sicmp(s, "AAAA") == 0) {
        *out = DNS_TYPE_AAAA;
    } else if (bof_sicmp(s, "CNAME") == 0) {
        *out = DNS_TYPE_CNAME;
    } else if (bof_sicmp(s, "MX") == 0) {
        *out = DNS_TYPE_MX;
    } else if (bof_sicmp(s, "TXT") == 0) {
        *out = DNS_TYPE_TXT;
    } else if (bof_sicmp(s, "NS") == 0) {
        *out = DNS_TYPE_NS;
    } else if (bof_sicmp(s, "PTR") == 0) {
        *out = DNS_TYPE_PTR;
    } else if (bof_sicmp(s, "SRV") == 0) {
        *out = DNS_TYPE_SRV;
    } else if (bof_sicmp(s, "SOA") == 0) {
        *out = DNS_TYPE_SOA;
    } else if (bof_sicmp(s, "ANY") == 0) {
        *out = DNS_TYPE_ANY;
    } else {
        return 0;
    }
    return 1;
}

static void dq_dotted(DWORD addr, char *out, size_t cap)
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

static void dq_hex16(unsigned int v, char *out)
{
    static const char hex[] = "0123456789abcdef";
    char tmp[8];
    int  n = 0;
    int  i;

    if (v == 0) {
        out[0] = '0';
        out[1] = 0;
        return;
    }
    while (v && n < 8) {
        tmp[n++] = hex[v & 15u];
        v >>= 4;
    }
    for (i = 0; i < n; i++) {
        out[i] = tmp[n - 1 - i];
    }
    out[n] = 0;
}

static void dq_ipv6(const unsigned char *b, char *out, size_t cap)
{
    char num[8];
    int  i;

    out[0] = 0;
    for (i = 0; i < 8; i++) {
        unsigned int v = ((unsigned int)b[i * 2] << 8) | (unsigned int)b[i * 2 + 1];
        dq_hex16(v, num);
        bof_scat(out, cap, num);
        if (i < 7) {
            bof_scat(out, cap, ":");
        }
    }
}

static int dq_parse_ipv4(const char *s, DWORD *out)
{
    DWORD parts[4];
    int   idx = 0;
    int   digits = 0;
    DWORD cur = 0;
    const char *p = s;

    if (!s || !s[0]) {
        return 0;
    }
    for (;; p++) {
        if (*p >= '0' && *p <= '9') {
            if (digits >= 3) {
                return 0;
            }
            cur = cur * 10u + (DWORD)(*p - '0');
            digits++;
            if (cur > 255u) {
                return 0;
            }
        } else if (*p == '.' || *p == 0) {
            if (digits == 0 || idx >= 4) {
                return 0;
            }
            parts[idx++] = cur;
            cur = 0;
            digits = 0;
            if (*p == 0) {
                break;
            }
        } else {
            return 0;
        }
    }
    if (idx != 4) {
        return 0;
    }
    /* Network byte order as stored in memory: byte 0 is the first octet. */
    *out = parts[0] | (parts[1] << 8) | (parts[2] << 16) | (parts[3] << 24);
    return 1;
}

static void dq_format(const BOF_DNS_RECORD *r, char *val, size_t cap)
{
    char num[24];

    val[0] = 0;
    switch (r->wType) {
    case DNS_TYPE_A:
        dq_dotted(r->Data.A.IpAddress, val, cap);
        break;
    case DNS_TYPE_AAAA:
        dq_ipv6(r->Data.AAAA.Bytes, val, cap);
        break;
    case DNS_TYPE_CNAME:
    case DNS_TYPE_NS:
    case DNS_TYPE_PTR:
        bof_scpy(val, cap, r->Data.PTR.pNameHost ? r->Data.PTR.pNameHost : "(null)");
        break;
    case DNS_TYPE_MX:
        bof_utoa_u64((unsigned long long)r->Data.MX.wPreference, num);
        bof_scpy(val, cap, num);
        bof_scat(val, cap, " ");
        bof_scat(val, cap, r->Data.MX.pNameExchange ? r->Data.MX.pNameExchange : "(null)");
        break;
    case DNS_TYPE_TXT: {
        DWORD i;
        DWORD cnt = r->Data.TXT.dwStringCount;
        for (i = 0; i < cnt && i < 12; i++) {
            const char *s = r->Data.TXT.pStringArray ? r->Data.TXT.pStringArray[i] : NULL;
            if (i > 0) {
                bof_scat(val, cap, " ");
            }
            bof_scat(val, cap, "\"");
            if (s) {
                while (*s) {
                    char c = (*s >= 0x20 && *s <= 0x7e) ? *s : '.';
                    size_t n = bof_slen(val);
                    if (n + 1 >= cap) {
                        break;
                    }
                    val[n] = c;
                    val[n + 1] = 0;
                    s++;
                }
            }
            bof_scat(val, cap, "\"");
        }
        break;
    }
    case DNS_TYPE_SRV:
        bof_utoa_u64((unsigned long long)r->Data.SRV.wPriority, num);
        bof_scpy(val, cap, num);
        bof_scat(val, cap, " ");
        bof_utoa_u64((unsigned long long)r->Data.SRV.wWeight, num);
        bof_scat(val, cap, num);
        bof_scat(val, cap, " ");
        bof_utoa_u64((unsigned long long)r->Data.SRV.wPort, num);
        bof_scat(val, cap, num);
        bof_scat(val, cap, " ");
        bof_scat(val, cap, r->Data.SRV.pNameTarget ? r->Data.SRV.pNameTarget : "(null)");
        break;
    case DNS_TYPE_SOA:
        bof_scpy(val, cap, r->Data.SOA.pNamePrimaryServer ? r->Data.SOA.pNamePrimaryServer : "-");
        bof_scat(val, cap, " ");
        bof_scat(val, cap, r->Data.SOA.pNameAdministrator ? r->Data.SOA.pNameAdministrator : "-");
        bof_scat(val, cap, " serial ");
        bof_utoa_u64((unsigned long long)r->Data.SOA.dwSerialNo, num);
        bof_scat(val, cap, num);
        break;
    default:
        bof_scpy(val, cap, "(unparsed: type ");
        bof_utoa_u64((unsigned long long)r->wType, num);
        bof_scat(val, cap, num);
        bof_scat(val, cap, ", ");
        bof_utoa_u64((unsigned long long)r->wDataLength, num);
        bof_scat(val, cap, num);
        bof_scat(val, cap, " bytes)");
        break;
    }
}

void go(char *args, int len)
{
    char   *name;
    char   *type_s;
    char   *server_s;
    WORD    qtype;
    BOF_IP4_ARRAY srv;
    BOF_IP4_ARRAY *srv_ptr = NULL;
    char    server_label[32];
    BOF_DNS_RECORD *rec = NULL;
    LONG    status;
    const BOF_DNS_RECORD *r;
    int     shown = 0;

    ba_init(args, len);
    name = ba_str();
    type_s = ba_str();
    server_s = ba_str();

    if (!name || !name[0]) {
        BeaconPrintf(CALLBACK_OUTPUT, "Usage: dnsq <name> [A|AAAA|CNAME|MX|TXT|NS|PTR|SRV|SOA|ANY] [server]\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  dnsq example.com\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  dnsq example.com MX 8.8.8.8\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  dnsq 10.1.168.192.in-addr.arpa PTR 10.0.0.10\n");
        return;
    }
    if (!dq_parse_type(type_s, &qtype)) {
        BeaconPrintf(CALLBACK_ERROR, "[-] unknown record type: %s\n", type_s);
        return;
    }

    bof_scpy(server_label, sizeof(server_label), "(system resolver)");
    if (server_s && server_s[0]) {
        if (!dq_parse_ipv4(server_s, &srv.AddrArray[0])) {
            BeaconPrintf(CALLBACK_ERROR, "[-] invalid DNS server IPv4 address: %s\n", server_s);
            return;
        }
        srv.AddrCount = 1;
        srv_ptr = &srv;
        bof_scpy(server_label, sizeof(server_label), server_s);
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== DNS query: %s (%s) via %s ===\n",
                 name, dq_type_name(qtype), server_label);

    status = DNSAPI$DnsQuery_A(name, qtype, DNS_QUERY_FLAGS, srv_ptr, &rec, NULL);
    if (status != 0) {
        const char *hint = "";
        if (status == 9003) {
            hint = " - name does not exist (NXDOMAIN)";
        } else if (status == 9501) {
            hint = " - no records found for this type";
        } else if (status == 9002) {
            hint = " - server failure (SERVFAIL)";
        } else if (status == 9005) {
            hint = " - query refused";
        }
        BeaconPrintf(CALLBACK_ERROR, "[-] DnsQuery_A failed: %ld (0x%lx)%s\n",
                     (long)status, (unsigned long)status, hint);
        if (rec) {
            DNSAPI$DnsRecordListFree(rec, 1);
        }
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "%-36s %-7s %-6s %s\n", "NAME", "TTL", "TYPE", "DATA");
    for (r = rec; r && shown < 64; r = r->pNext) {
        char val[700];
        dq_format(r, val, sizeof(val));
        BeaconPrintf(CALLBACK_OUTPUT, "%-36.36s %-7lu %-6s %s\n",
                     r->pName ? r->pName : name,
                     (unsigned long)r->dwTtl,
                     r->wType == DNS_TYPE_ANY ? "ANY" : dq_type_name(r->wType),
                     val);
        shown++;
    }
    if (r) {
        BeaconPrintf(CALLBACK_OUTPUT, "[!] more than 64 records - output truncated\n");
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[*] %d record(s) returned\n", shown);
    if (rec) {
        DNSAPI$DnsRecordListFree(rec, 1);
    }
}
