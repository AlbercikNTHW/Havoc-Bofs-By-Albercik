/*
 * portscan - asynchronous TCP connect() port scanner.
 *
 * Usage:
 *   portscan <target> [ports] [timeout_ms] [parallel]
 *
 * target   one of:
 *            192.168.1.10              single IPv4 address
 *            192.168.1.0/24            CIDR (/20../32; network+broadcast
 *                                      skipped for /30 and larger)
 *            192.168.1.1-192.168.1.50  full IPv4 range
 *            192.168.1.1-254           last-octet range
 *            hostname                  all IPv4 addresses returned by DNS
 * ports    "top" (default, 32 common ports), "top100" (~100 ports),
 *          "web", "win", "db", "all" (1-65535) or a custom list/range
 *          such as "22,80,443,8000-8100".  Ports are de-duplicated and
 *          sorted.
 * timeout  per-port connect timeout in ms, default 400 (clamped 20..5000)
 * parallel concurrent sockets, default 256 (clamped 1..512)
 *
 * How it works: up to `parallel` non-blocking sockets are kept in flight
 * and multiplexed with select(); a port is reported when connect() finishes
 * with SO_ERROR == 0.  Nothing is sent after the handshake and the socket
 * is closed immediately (a full TCP connect scan is fast but noisy - every
 * probe shows up in host/network logs).
 *
 * Safety limits: 4096 hosts, 200000 total probes per run and 65536 stored
 * results.  Larger requests are truncated with a warning.  Only IPv4.
 */
#define FD_SETSIZE 1024
#include <winsock2.h>
#include "beacon.h"
#include "bofcommon.h"

#define PS_MAX_HOSTS   4096
#define PS_MAX_PORTS   65535
#define PS_MAX_PAR     512
#define PS_MAX_PROBES  200000
#define PS_MAX_RESULTS 65536

WINBASEAPI int WINAPI WS2_32$WSAStartup(WORD wVersionRequested, LPWSADATA lpWSAData);
WINBASEAPI int WINAPI WS2_32$WSACleanup(void);
WINBASEAPI SOCKET WINAPI WS2_32$socket(int af, int type, int protocol);
WINBASEAPI int WINAPI WS2_32$ioctlsocket(SOCKET s, long cmd, u_long *argp);
WINBASEAPI int WINAPI WS2_32$connect(SOCKET s, const struct sockaddr *name, int namelen);
WINBASEAPI int WINAPI WS2_32$select(int nfds, fd_set *readfds, fd_set *writefds, fd_set *exceptfds, const struct timeval *timeout);
WINBASEAPI int WINAPI WS2_32$closesocket(SOCKET s);
WINBASEAPI int WINAPI WS2_32$getsockopt(SOCKET s, int level, int optname, char *optval, int *optlen);
WINBASEAPI int WINAPI WS2_32$WSAGetLastError(void);
WINBASEAPI struct hostent *WINAPI WS2_32$gethostbyname(const char *name);
WINBASEAPI HANDLE WINAPI KERNEL32$GetProcessHeap(VOID);
WINBASEAPI LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
WINBASEAPI WINBOOL WINAPI KERNEL32$HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);
WINBASEAPI ULONGLONG WINAPI KERNEL32$GetTickCount64(VOID);

static const char PS_TOP[] =
    "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1433,1521,1723,"
    "2049,3306,3389,5432,5900,5985,5986,6379,8080,8443,8888,9200,11211,27017";

static const char PS_TOP100[] =
    "7,9,13,19,21,22,23,25,37,49,53,79,80,88,102,110,111,113,119,135,139,143,"
    "161,179,389,427,443,445,464,465,500,514,515,548,554,587,593,631,636,873,"
    "990,993,995,1025,1080,1194,1241,1433,1434,1521,1723,1900,2000,2049,2181,"
    "2375,2376,3000,3128,3268,3269,3306,3389,4444,4505,4506,5000,5060,5222,"
    "5353,5432,5601,5672,5800,5900,5984,5985,5986,6000,6379,6443,7001,7070,"
    "7199,8000,8008,8009,8080,8081,8088,8443,8500,8888,9000,9001,9042,9090,"
    "9092,9100,9200,9418,9443,10000,11211,27017";

static const char PS_WEB[] =
    "80,443,8000,8008,8080,8081,8088,8181,8443,8888,9000,9090,9443,3000,5000,"
    "7001,8009,10000";

static const char PS_WIN[] =
    "53,88,135,139,389,445,464,593,636,1433,3268,3269,3389,5985,5986,9389,47001";

static const char PS_DB[] =
    "1433,1521,2181,2375,2376,3306,5432,5672,5984,6379,9042,9200,11211,27017";

typedef struct {
    DWORD ip;     /* host byte order */
    WORD  port;   /* host byte order */
} PS_RESULT;

typedef struct {
    DWORD     *hosts;
    int        nhosts;
    WORD      *ports;
    int        nports;
    int        timeout_ms;
    int        parallel;
    PS_RESULT *res;
    int        nres;
    int        rescap;
    int        dropped;
    ULONGLONG  elapsed_ms;
    SOCKET     fd[PS_MAX_PAR];
    int        pidx[PS_MAX_PAR];
    ULONGLONG  deadline[PS_MAX_PAR];
    fd_set     wfds;
    fd_set     efds;
} PS_CTX;

static void ps_utoa(unsigned int v, char *out)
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

static void ps_dotted(DWORD ip, char *out, size_t cap)
{
    char num[12];
    char tmp[24];
    int i;

    if (!out || cap == 0) {
        return;
    }
    out[0] = 0;
    for (i = 3; i >= 0; i--) {
        ps_utoa((ip >> (i * 8)) & 0xFFu, num);
        bof_scpy(tmp, sizeof(tmp), num);
        if (i > 0) {
            bof_scat(tmp, sizeof(tmp), ".");
        }
        bof_scat(out, cap, tmp);
    }
}

static unsigned short ps_bswap16(unsigned short x)
{
    return (unsigned short)((x >> 8) | (x << 8));
}

static DWORD ps_bswap32(DWORD x)
{
    return ((x & 0x000000FFu) << 24)
         | ((x & 0x0000FF00u) << 8)
         | ((x & 0x00FF0000u) >> 8)
         | ((x & 0xFF000000u) >> 24);
}

/* strict dotted-quad parser, returns IPv4 in host byte order */
static int ps_parse_ip(const char *s, DWORD *out)
{
    DWORD parts[4];
    int idx = 0;
    int digits = 0;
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
    *out = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return 1;
}

/* decimal string to int with range check */
static int ps_parse_int(const char *s, int defval, int lo, int hi)
{
    long v = 0;
    int any = 0;

    if (!s) {
        return defval;
    }
    while (*s == ' ' || *s == '\t') {
        s++;
    }
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (*s - '0');
        if (v > 1000000000L) {
            return defval;
        }
        any = 1;
        s++;
    }
    if (!any) {
        return defval;
    }
    if (v < lo) {
        v = lo;
    }
    if (v > hi) {
        v = hi;
    }
    return (int)v;
}

static void ps_port_range(const char *spec, WORD *ports, int *count)
{
    const char *p = spec;
    int n = 0;

    while (*p) {
        unsigned int a = 0, b = 0;
        int da = 0, db = 0;
        unsigned int v;

        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (!*p) {
            break;
        }
        while (*p >= '0' && *p <= '9') {
            a = a * 10u + (unsigned int)(*p - '0');
            da++;
            p++;
            if (a > 65535u) {
                *count = 0;
                return;
            }
        }
        if (!da) {
            *count = 0;
            return;
        }
        if (*p == '-') {
            p++;
            while (*p >= '0' && *p <= '9') {
                b = b * 10u + (unsigned int)(*p - '0');
                db++;
                p++;
                if (b > 65535u) {
                    *count = 0;
                    return;
                }
            }
            if (!db) {
                *count = 0;
                return;
            }
        } else {
            b = a;
        }
        if (a < 1u || b < 1u || a > 65535u || b > 65535u || a > b) {
            *count = 0;
            return;
        }
        for (v = a; v <= b && n < PS_MAX_PORTS; v++) {
            ports[n++] = (WORD)v;
        }
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == ',') {
            p++;
            continue;
        }
        if (*p == 0) {
            break;
        }
        *count = 0;
        return;
    }
    *count = n;
}

static void ps_sort_ports(WORD *ports, int n)
{
    int gap, i, j;

    for (gap = n / 2; gap > 0; gap /= 2) {
        for (i = gap; i < n; i++) {
            WORD tmp = ports[i];
            for (j = i; j >= gap && ports[j - gap] > tmp; j -= gap) {
                ports[j] = ports[j - gap];
            }
            ports[j] = tmp;
        }
    }
    /* de-duplicate in place */
    if (n > 0) {
        int w = 1;
        for (i = 1; i < n; i++) {
            if (ports[i] != ports[w - 1]) {
                ports[w++] = ports[i];
            }
        }
    }
}

static int ps_parse_ports(const char *spec, WORD *ports, int *count)
{
    const char *use = spec;

    *count = 0;
    if (!spec || !spec[0] || bof_sicmp(spec, "top") == 0) {
        use = PS_TOP;
    } else if (bof_sicmp(spec, "top100") == 0) {
        use = PS_TOP100;
    } else if (bof_sicmp(spec, "web") == 0) {
        use = PS_WEB;
    } else if (bof_sicmp(spec, "win") == 0) {
        use = PS_WIN;
    } else if (bof_sicmp(spec, "db") == 0) {
        use = PS_DB;
    } else if (bof_sicmp(spec, "all") == 0) {
        use = "1-65535";
    }
    ps_port_range(use, ports, count);
    if (*count <= 0) {
        return 0;
    }
    ps_sort_ports(ports, *count);
    /* recompute count after de-duplication */
    {
        int n = *count;
        int w = 1;
        int i;
        for (i = 1; i < n; i++) {
            if (ports[i] != ports[w - 1]) {
                ports[w++] = ports[i];
            }
        }
        *count = w;
    }
    return 1;
}

static int ps_add_host(DWORD *hosts, int *n, DWORD ip)
{
    if (*n >= PS_MAX_HOSTS) {
        return 0;
    }
    hosts[(*n)++] = ip;
    return 1;
}

/*
 * Expand one target expression into the host array.
 * Returns number of hosts added; *trunc set when a limit was hit.
 * Returns -1 on syntax error.
 */
static int ps_expand_target(const char *target, DWORD *hosts, int *n, int *trunc, char *err, size_t errcap)
{
    const char *slash;
    const char *dash;
    int added = 0;

    if (!target || !target[0]) {
        bof_scpy(err, errcap, "empty target");
        return -1;
    }

    slash = target;
    while (*slash && *slash != '/') {
        slash++;
    }
    if (*slash == '/') {
        char ipbuf[32];
        DWORD ip, base, mask, count, i;
        int prefix = 0;
        int any = 0;
        size_t l = (size_t)(slash - target);
        const char *q = slash + 1;

        if (l == 0 || l >= sizeof(ipbuf)) {
            bof_scpy(err, errcap, "bad CIDR");
            return -1;
        }
        bof_memcopy(ipbuf, target, l);
        ipbuf[l] = 0;
        while (*q >= '0' && *q <= '9') {
            prefix = prefix * 10 + (*q - '0');
            any = 1;
            q++;
        }
        if (!any || *q != 0 || prefix < 20 || prefix > 32 || !ps_parse_ip(ipbuf, &ip)) {
            bof_scpy(err, errcap, "bad CIDR (use a.b.c.d/20..32)");
            return -1;
        }
        if (prefix == 32) {
            count = 1;
            base = ip;
        } else {
            mask = 0xFFFFFFFFu << (32 - prefix);
            base = ip & mask;
            count = (1u << (32 - prefix));
            if (prefix <= 30) {
                base += 1;
                count -= 2;
            }
        }
        for (i = 0; i < count; i++) {
            if (!ps_add_host(hosts, n, base + i)) {
                *trunc = 1;
                break;
            }
            added++;
        }
        return added;
    }

    dash = target;
    while (*dash && *dash != '-') {
        dash++;
    }
    if (*dash == '-') {
        char leftbuf[32];
        DWORD left, right;
        size_t l = (size_t)(dash - target);
        const char *r = dash + 1;

        if (l == 0 || l >= sizeof(leftbuf)) {
            bof_scpy(err, errcap, "bad range");
            return -1;
        }
        bof_memcopy(leftbuf, target, l);
        leftbuf[l] = 0;
        if (!ps_parse_ip(leftbuf, &left)) {
            bof_scpy(err, errcap, "bad range start IP");
            return -1;
        }
        if (ps_parse_ip(r, &right)) {
            /* full IP range */
        } else if (*r >= '0' && *r <= '9') {
            int v = 0, any = 0;
            while (*r >= '0' && *r <= '9') {
                v = v * 10 + (*r - '0');
                any = 1;
                r++;
            }
            if (!any || *r != 0 || v < 0 || v > 255) {
                bof_scpy(err, errcap, "bad last-octet range");
                return -1;
            }
            right = (left & 0xFFFFFF00u) | (DWORD)v;
        } else {
            bof_scpy(err, errcap, "bad range end");
            return -1;
        }
        if (right < left) {
            bof_scpy(err, errcap, "range end is before start");
            return -1;
        }
        if ((ULONGLONG)(right - left) + 1 > PS_MAX_HOSTS) {
            *trunc = 1;
        }
        for (;; left++) {
            if (!ps_add_host(hosts, n, left)) {
                *trunc = 1;
                break;
            }
            added++;
            if (left == right) {
                break;
            }
        }
        return added;
    }

    {
        DWORD ip;
        if (ps_parse_ip(target, &ip)) {
            if (!ps_add_host(hosts, n, ip)) {
                *trunc = 1;
                return 0;
            }
            return 1;
        }
    }

    /* hostname */
    {
        struct hostent *he = WS2_32$gethostbyname(target);
        int i;
        if (!he || he->h_addrtype != AF_INET || !he->h_addr_list) {
            bof_scpy(err, errcap, "DNS resolution failed");
            return -1;
        }
        for (i = 0; he->h_addr_list[i] && he->h_length == 4; i++) {
            DWORD ip;
            bof_memcopy(&ip, he->h_addr_list[i], 4);
            if (!ps_add_host(hosts, n, ps_bswap32(ip))) {
                *trunc = 1;
                break;
            }
            added++;
        }
        if (added == 0) {
            bof_scpy(err, errcap, "hostname has no IPv4 address");
            return -1;
        }
        return added;
    }
}

static const char *ps_service_name(WORD port)
{
    switch (port) {
    case 21: return "ftp";
    case 22: return "ssh";
    case 23: return "telnet";
    case 25: return "smtp";
    case 49: return "tacacs";
    case 53: return "dns";
    case 80: return "http";
    case 88: return "kerberos";
    case 110: return "pop3";
    case 111: return "rpcbind";
    case 119: return "nntp";
    case 135: return "msrpc";
    case 139: return "netbios-ssn";
    case 143: return "imap";
    case 161: return "snmp";
    case 389: return "ldap";
    case 443: return "https";
    case 445: return "smb";
    case 465: return "smtps";
    case 500: return "isakmp";
    case 514: return "syslog";
    case 515: return "lpd";
    case 548: return "afp";
    case 554: return "rtsp";
    case 587: return "submission";
    case 593: return "http-rpc-epmap";
    case 631: return "ipp";
    case 636: return "ldaps";
    case 873: return "rsync";
    case 993: return "imaps";
    case 995: return "pop3s";
    case 1080: return "socks";
    case 1194: return "openvpn";
    case 1433: return "mssql";
    case 1434: return "mssql-browser";
    case 1521: return "oracle";
    case 1723: return "pptp";
    case 1883: return "mqtt";
    case 2049: return "nfs";
    case 2181: return "zookeeper";
    case 2375: return "docker";
    case 2376: return "docker-tls";
    case 2379: return "etcd";
    case 2380: return "etcd-peer";
    case 3000: return "grafana/dev";
    case 3128: return "squid";
    case 3268: return "globalcat-ldap";
    case 3269: return "globalcat-ldaps";
    case 3306: return "mysql";
    case 3389: return "rdp";
    case 4444: return "msf-listener?";
    case 5000: return "upnp/dev";
    case 5060: return "sip";
    case 5222: return "xmpp";
    case 5353: return "mdns";
    case 5432: return "postgres";
    case 5601: return "kibana";
    case 5672: return "amqp";
    case 5800: return "vnc-http";
    case 5900: return "vnc";
    case 5984: return "couchdb";
    case 5985: return "winrm-http";
    case 5986: return "winrm-https";
    case 6379: return "redis";
    case 6443: return "kube-apiserver";
    case 7001: return "weblogic";
    case 7070: return "realserver";
    case 7199: return "cassandra-jmx";
    case 8000: return "http-alt";
    case 8008: return "http-alt";
    case 8009: return "ajp";
    case 8080: return "http-proxy";
    case 8081: return "http-alt";
    case 8088: return "http-alt";
    case 8181: return "http-alt";
    case 8443: return "https-alt";
    case 8500: return "consul";
    case 8888: return "http-alt";
    case 9000: return "http-alt";
    case 9001: return "http-alt";
    case 9042: return "cassandra";
    case 9090: return "http-alt";
    case 9092: return "kafka";
    case 9100: return "jetdirect";
    case 9200: return "elasticsearch";
    case 9300: return "elasticsearch";
    case 9418: return "git";
    case 9443: return "https-alt";
    case 10000: return "webmin";
    case 11211: return "memcached";
    case 27017: return "mongodb";
    case 47001: return "winrm";
    default: return NULL;
    }
}

/* FD_ISSET expands to __WSAFDIsSet (an undefined import outside our
 * __imp_ convention), so test the set directly instead. */
static int ps_fd_isset(SOCKET s, const fd_set *set)
{
    u_int i;
    for (i = 0; i < set->fd_count; i++) {
        if (set->fd_array[i] == s) {
            return 1;
        }
    }
    return 0;
}

static void ps_record(PS_CTX *c, int pidx)
{
    if (c->nres >= c->rescap) {
        c->dropped++;
        return;
    }
    c->res[c->nres].ip = c->hosts[pidx / c->nports];
    c->res[c->nres].port = c->ports[pidx % c->nports];
    c->nres++;
}

static void ps_sort_results(PS_RESULT *r, int n)
{
    int gap, i, j;

    for (gap = n / 2; gap > 0; gap /= 2) {
        for (i = gap; i < n; i++) {
            PS_RESULT tmp = r[i];
            for (j = i; j >= gap; j -= gap) {
                PS_RESULT *a = &r[j - gap];
                if (a->ip < tmp.ip || (a->ip == tmp.ip && a->port <= tmp.port)) {
                    break;
                }
                r[j] = *a;
            }
            r[j] = tmp;
        }
    }
}

static void ps_scan(PS_CTX *c, int total)
{
    int next = 0;
    int i;
    ULONGLONG start = KERNEL32$GetTickCount64();

    for (i = 0; i < c->parallel; i++) {
        c->fd[i] = INVALID_SOCKET;
    }

    for (;;) {
        ULONGLONG now = KERNEL32$GetTickCount64();
        ULONGLONG earliest = 0;
        int active = 0;

        for (i = 0; i < c->parallel; i++) {
            if (c->fd[i] == INVALID_SOCKET) {
                continue;
            }
            if (now >= c->deadline[i]) {
                WS2_32$closesocket(c->fd[i]);
                c->fd[i] = INVALID_SOCKET;
                continue;
            }
            active++;
            if (earliest == 0 || c->deadline[i] < earliest) {
                earliest = c->deadline[i];
            }
        }

        for (i = 0; i < c->parallel && next < total; i++) {
            SOCKET s;
            int r;
            struct sockaddr_in sa;

            if (c->fd[i] != INVALID_SOCKET) {
                continue;
            }
            s = WS2_32$socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s == INVALID_SOCKET) {
                next++;
                continue;
            }
            {
                u_long nb = 1;
                WS2_32$ioctlsocket(s, FIONBIO, &nb);
            }
            bof_zero(&sa, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_port = ps_bswap16(c->ports[next % c->nports]);
            sa.sin_addr.s_addr = ps_bswap32(c->hosts[next / c->nports]);
            r = WS2_32$connect(s, (const struct sockaddr *)&sa, (int)sizeof(sa));
            if (r == 0) {
                ps_record(c, next);
                WS2_32$closesocket(s);
                next++;
                continue;
            }
            if (WS2_32$WSAGetLastError() == WSAEWOULDBLOCK) {
                c->fd[i] = s;
                c->pidx[i] = next;
                c->deadline[i] = now + (ULONGLONG)c->timeout_ms;
                active++;
                if (earliest == 0 || c->deadline[i] < earliest) {
                    earliest = c->deadline[i];
                }
            } else {
                WS2_32$closesocket(s);
            }
            next++;
        }

        if (active == 0) {
            if (next >= total) {
                break;
            }
            continue;
        }

        FD_ZERO(&c->wfds);
        FD_ZERO(&c->efds);
        for (i = 0; i < c->parallel; i++) {
            if (c->fd[i] != INVALID_SOCKET) {
                FD_SET(c->fd[i], &c->wfds);
                FD_SET(c->fd[i], &c->efds);
            }
        }

        now = KERNEL32$GetTickCount64();
        {
            struct timeval tv;
            ULONGLONG rem = earliest > now ? earliest - now : 0;
            if (rem < 1) {
                rem = 1;
            }
            if (rem > 1000) {
                rem = 1000;
            }
            tv.tv_sec = (long)(rem / 1000);
            tv.tv_usec = (long)((rem % 1000) * 1000);
            i = WS2_32$select(0, NULL, &c->wfds, &c->efds, &tv);
        }
        if (i > 0) {
            for (i = 0; i < c->parallel; i++) {
                if (c->fd[i] == INVALID_SOCKET) {
                    continue;
                }
                if (ps_fd_isset(c->fd[i], &c->wfds) || ps_fd_isset(c->fd[i], &c->efds)) {
                    int err = 0;
                    int elen = (int)sizeof(err);
                    WS2_32$getsockopt(c->fd[i], SOL_SOCKET, SO_ERROR, (char *)&err, &elen);
                    if (err == 0) {
                        ps_record(c, c->pidx[i]);
                    }
                    WS2_32$closesocket(c->fd[i]);
                    c->fd[i] = INVALID_SOCKET;
                }
            }
        }
    }

    c->elapsed_ms = KERNEL32$GetTickCount64() - start;
}

static void ps_usage(void)
{
    BeaconPrintf(CALLBACK_OUTPUT,
        "usage: portscan <target> [ports] [timeout_ms] [parallel]\n"
        "  target : IP | host | CIDR (/20../32) | a.b.c.d-a.b.c.e | a.b.c.d-N\n"
        "  ports  : top (default) | top100 | web | win | db | all | 22,80,8000-8100\n"
        "  example: portscan 192.168.1.0/24 top 300 128\n");
}

void go(char *args, int len)
{
    char *target;
    char *pspec;
    char *stimeout;
    char *spar;
    char  err[96];
    char  ipstr[20];
    PS_CTX *c = NULL;
    HANDLE heap;
    WSADATA wsa;
    int total, i;
    int trunc_hosts = 0;
    int port_err = 0;
    int budget_hosts;

    err[0] = 0;
    ba_init(args, len);
    target  = ba_str();
    pspec   = ba_str();
    stimeout = ba_str();
    spar    = ba_str();

    if (!target || !target[0]) {
        ps_usage();
        return;
    }

    heap = KERNEL32$GetProcessHeap();
    c = (PS_CTX *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(PS_CTX));
    if (!c) {
        BeaconPrintf(CALLBACK_ERROR, "[-] out of memory\n");
        return;
    }
    c->hosts = (DWORD *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(DWORD) * PS_MAX_HOSTS);
    c->ports = (WORD *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(WORD) * (PS_MAX_PORTS + 1));
    if (!c->hosts || !c->ports) {
        BeaconPrintf(CALLBACK_ERROR, "[-] out of memory\n");
        KERNEL32$HeapFree(heap, 0, c->hosts);
        KERNEL32$HeapFree(heap, 0, c->ports);
        KERNEL32$HeapFree(heap, 0, c);
        return;
    }

    c->timeout_ms = ps_parse_int(stimeout, 400, 20, 5000);
    c->parallel   = ps_parse_int(spar, 256, 1, PS_MAX_PAR);

    if (WS2_32$WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        BeaconPrintf(CALLBACK_ERROR, "[-] WSAStartup failed\n");
        KERNEL32$HeapFree(heap, 0, c->hosts);
        KERNEL32$HeapFree(heap, 0, c->ports);
        KERNEL32$HeapFree(heap, 0, c);
        return;
    }

    if (!ps_expand_target(target, c->hosts, &c->nhosts, &trunc_hosts, err, sizeof(err))) {
        BeaconPrintf(CALLBACK_ERROR, "[-] %s: %s\n", target, err);
        goto done;
    }
    if (!ps_parse_ports(pspec, c->ports, &c->nports)) {
        BeaconPrintf(CALLBACK_ERROR, "[-] invalid port list: %s\n", pspec ? pspec : "(null)");
        BeaconPrintf(CALLBACK_OUTPUT, "[*] Hint: top, top100, web, win, db, all or 22,80,8000-8100\n");
        goto done;
    }

    total = c->nhosts * c->nports;
    if (total > PS_MAX_PROBES) {
        budget_hosts = PS_MAX_PROBES / c->nports;
        if (budget_hosts < 1) {
            c->nports = PS_MAX_PROBES;
            budget_hosts = 1;
            port_err = 1;
        }
        if (c->nhosts > budget_hosts) {
            c->nhosts = budget_hosts;
        }
        total = c->nhosts * c->nports;
    }
    c->rescap = total < PS_MAX_RESULTS ? total : PS_MAX_RESULTS;
    c->res = (PS_RESULT *)KERNEL32$HeapAlloc(heap, HEAP_ZERO_MEMORY,
                                             sizeof(PS_RESULT) * (SIZE_T)(c->rescap > 0 ? c->rescap : 1));
    if (!c->res) {
        BeaconPrintf(CALLBACK_ERROR, "[-] out of memory\n");
        goto done;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
        "\n[*] portscan: %s -> %d host(s) x %d port(s) = %d probes (timeout %d ms, parallel %d)\n",
        target, c->nhosts, c->nports, total, c->timeout_ms, c->parallel);
    if (trunc_hosts) {
        BeaconPrintf(CALLBACK_OUTPUT, "[!] host list truncated at %d hosts\n", c->nhosts);
    }
    if (port_err) {
        BeaconPrintf(CALLBACK_OUTPUT, "[!] port list truncated to first %d ports (probe budget)\n", c->nports);
    }
    if (total == PS_MAX_PROBES && (trunc_hosts || port_err)) {
        BeaconPrintf(CALLBACK_OUTPUT, "[!] probe budget of %d reached\n", PS_MAX_PROBES);
    }

    ps_scan(c, total);
    ps_sort_results(c->res, c->nres);

    for (i = 0; i < c->nres; i++) {
        const char *svc = ps_service_name(c->res[i].port);
        ps_dotted(c->res[i].ip, ipstr, sizeof(ipstr));
        if (svc) {
            BeaconPrintf(CALLBACK_OUTPUT, "[+] %-15s %5u/tcp open  %s\n",
                         ipstr, (unsigned)c->res[i].port, svc);
        } else {
            BeaconPrintf(CALLBACK_OUTPUT, "[+] %-15s %5u/tcp open\n",
                         ipstr, (unsigned)c->res[i].port);
        }
    }
    if (c->dropped) {
        BeaconPrintf(CALLBACK_OUTPUT, "[!] result storage full, %d open port(s) not shown\n", c->dropped);
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[*] done: %d open port(s) on %d host(s), %d probe(s), %I64u ms\n",
                 c->nres, c->nhosts, total, c->elapsed_ms);

done:
    WS2_32$WSACleanup();
    KERNEL32$HeapFree(heap, 0, c->res);
    KERNEL32$HeapFree(heap, 0, c->hosts);
    KERNEL32$HeapFree(heap, 0, c->ports);
    KERNEL32$HeapFree(heap, 0, c);
}
