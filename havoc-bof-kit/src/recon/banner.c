/*
 * banner - TCP connect + banner grab (read-only service banner / HTTP head).
 *
 * Usage:
 *   banner <host> <port> [read|http|get] [timeout_ms]
 *
 *   host       hostname or IPv4 address
 *   port       TCP port (1-65535)
 *   mode       read  (default) connect and wait for the service banner
 *              http  send "HEAD / HTTP/1.0" and read response headers
 *              get   send "GET / HTTP/1.0" and read the response start
 *   timeout_ms connect/idle timeout, default 1500 (clamped 100..10000)
 *
 * Connects with a non-blocking connect() bounded by select(), then receives
 * up to 1024 bytes.  In http/get mode the capture stops once the header
 * terminator (\r\n\r\n) is received; in read mode it stops after 250 ms of
 * silence following the first bytes.  Output is sanitized (control bytes
 * become '.') before printing.
 *
 * Active reconnaissance: the connection appears in the target's logs.
 * Nothing is brute-forced, no payloads beyond the HTTP request are sent.
 * IPv4 only.
 */
#define FD_SETSIZE 8
#include <winsock2.h>
#include "beacon.h"
#include "bofcommon.h"

#define BN_MAX_CAPTURE 1024
#define BN_WSAEWOULDBLOCK 10035
#define BN_WSAEINPROGRESS 10036

WINBASEAPI int WINAPI WS2_32$WSAStartup(WORD wVersionRequested, LPWSADATA lpWSAData);
WINBASEAPI int WINAPI WS2_32$WSACleanup(void);
WINBASEAPI SOCKET WINAPI WS2_32$socket(int af, int type, int protocol);
WINBASEAPI int WINAPI WS2_32$ioctlsocket(SOCKET s, long cmd, u_long *argp);
WINBASEAPI int WINAPI WS2_32$connect(SOCKET s, const struct sockaddr *name, int namelen);
WINBASEAPI int WINAPI WS2_32$select(int nfds, fd_set *readfds, fd_set *writefds, fd_set *exceptfds, const struct timeval *timeout);
WINBASEAPI int WINAPI WS2_32$closesocket(SOCKET s);
WINBASEAPI int WINAPI WS2_32$getsockopt(SOCKET s, int level, int optname, char *optval, int *optlen);
WINBASEAPI int WINAPI WS2_32$send(SOCKET s, const char *buf, int len, int flags);
WINBASEAPI int WINAPI WS2_32$recv(SOCKET s, char *buf, int len, int flags);
WINBASEAPI int WINAPI WS2_32$WSAGetLastError(void);
WINBASEAPI struct hostent *WINAPI WS2_32$gethostbyname(const char *name);
WINBASEAPI ULONGLONG WINAPI KERNEL32$GetTickCount64(VOID);

static unsigned short bn_bswap16(unsigned short x)
{
    return (unsigned short)((x >> 8) | (x << 8));
}

static int bn_connect_timeout(SOCKET s, const struct sockaddr *addr, int addrlen,
                              unsigned int timeout_ms, int *wsa_err)
{
    u_long one = 1;
    u_long zero = 0;
    int    rc;
    int    err = 0;
    int    errlen = (int)sizeof(err);
    fd_set wfds, efds;
    struct timeval tv;

    if (WS2_32$ioctlsocket(s, FIONBIO, &one) != 0) {
        *wsa_err = WS2_32$WSAGetLastError();
        return 0;
    }
    rc = WS2_32$connect(s, addr, addrlen);
    if (rc == SOCKET_ERROR) {
        int e = WS2_32$WSAGetLastError();
        if (e != BN_WSAEWOULDBLOCK && e != BN_WSAEINPROGRESS) {
            *wsa_err = e;
            return 0;
        }
        FD_ZERO(&wfds);
        FD_ZERO(&efds);
        FD_SET(s, &wfds);
        FD_SET(s, &efds);
        tv.tv_sec = (long)(timeout_ms / 1000u);
        tv.tv_usec = (long)((timeout_ms % 1000u) * 1000u);
        rc = WS2_32$select(0, NULL, &wfds, &efds, &tv);
        if (rc <= 0) {
            *wsa_err = (rc == 0) ? 10060 /* WSAETIMEDOUT */ : WS2_32$WSAGetLastError();
            return 0;
        }
        if (WS2_32$getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &errlen) != 0) {
            *wsa_err = WS2_32$WSAGetLastError();
            return 0;
        }
        if (err != 0) {
            *wsa_err = err;
            return 0;
        }
    }
    WS2_32$ioctlsocket(s, FIONBIO, &zero);
    return 1;
}

static int bn_has_headers(const char *buf, int len)
{
    int i;

    for (i = 0; i + 3 < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            return 1;
        }
    }
    return 0;
}

static int bn_send_all(SOCKET s, const char *data, int len)
{
    int sent = 0;

    while (sent < len) {
        int r = WS2_32$send(s, data + sent, len - sent, 0);
        if (r <= 0) {
            return 0;
        }
        sent += r;
    }
    return 1;
}

void go(char *args, int len)
{
    char   *host;
    char   *port_s;
    char   *mode_s;
    char   *timeout_s;
    unsigned int port;
    unsigned int timeout_ms;
    const char *mode = "read";
    struct hostent *he;
    struct sockaddr_in sa;
    SOCKET s;
    WSADATA wsa;
    int    wsa_err = 0;
    char   ipstr[16];
    static const char REQ_HEAD[] = "HEAD / HTTP/1.0\r\nHost: ";
    static const char REQ_GET[] = "GET / HTTP/1.0\r\nHost: ";
    static const char REQ_TAIL[] = "\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n";

    ba_init(args, len);
    host = ba_str();
    port_s = ba_str();
    mode_s = ba_str();
    timeout_s = ba_str();

    if (!host || !host[0] || !port_s || !port_s[0]) {
        BeaconPrintf(CALLBACK_OUTPUT, "Usage: banner <host> <port> [read|http|get] [timeout_ms]\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  banner 192.168.1.10 22\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  banner example.com 80 http 2000\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  banner 10.0.0.5 8080 get 3000\n");
        return;
    }

    port = bof_parse_uint(port_s, 0, 0, 65535);
    if (port == 0) {
        BeaconPrintf(CALLBACK_ERROR, "[-] invalid port: %s\n", port_s);
        return;
    }
    timeout_ms = bof_parse_uint(timeout_s, 1500, 100, 10000);

    if (mode_s && mode_s[0]) {
        if (bof_sicmp(mode_s, "read") == 0) {
            mode = "read";
        } else if (bof_sicmp(mode_s, "http") == 0) {
            mode = "http";
        } else if (bof_sicmp(mode_s, "get") == 0) {
            mode = "get";
        } else {
            BeaconPrintf(CALLBACK_ERROR, "[-] invalid mode: %s (use read, http or get)\n", mode_s);
            return;
        }
    }

    if (WS2_32$WSAStartup(0x0202, &wsa) != 0) {
        BeaconPrintf(CALLBACK_ERROR, "[-] WSAStartup failed\n");
        return;
    }

    he = WS2_32$gethostbyname(host);
    if (!he || !he->h_addr_list || !he->h_addr_list[0] || he->h_length != 4) {
        BeaconPrintf(CALLBACK_ERROR, "[-] cannot resolve IPv4 address for %s\n", host);
        WS2_32$WSACleanup();
        return;
    }

    bof_zero(&sa, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = bn_bswap16((unsigned short)port);
    bof_memcopy(&sa.sin_addr, he->h_addr_list[0], 4);
    {
        const unsigned char *b = (const unsigned char *)&sa.sin_addr;
        char num[8];
        int  i;
        bof_scpy(ipstr, sizeof(ipstr), "");
        for (i = 0; i < 4; i++) {
            bof_utoa_u64((unsigned long long)b[i], num);
            bof_scat(ipstr, sizeof(ipstr), num);
            if (i < 3) {
                bof_scat(ipstr, sizeof(ipstr), ".");
            }
        }
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Banner grab: %s (%s):%u [%s, timeout %u ms] ===\n",
                 host, ipstr, port, mode, timeout_ms);

    s = WS2_32$socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        BeaconPrintf(CALLBACK_ERROR, "[-] socket() failed: %d\n", WS2_32$WSAGetLastError());
        WS2_32$WSACleanup();
        return;
    }

    if (!bn_connect_timeout(s, (const struct sockaddr *)&sa, (int)sizeof(sa),
                            timeout_ms, &wsa_err)) {
        BeaconPrintf(CALLBACK_ERROR, "[-] connect to %s:%u failed (WSA error %d)\n",
                     ipstr, port, wsa_err);
        WS2_32$closesocket(s);
        WS2_32$WSACleanup();
        return;
    }

    if (bof_scmp(mode, "read") != 0) {
        char payload[700];
        bof_scpy(payload, sizeof(payload), bof_scmp(mode, "get") == 0 ? REQ_GET : REQ_HEAD);
        bof_scat(payload, sizeof(payload), host);
        bof_scat(payload, sizeof(payload), REQ_TAIL);
        if (!bn_send_all(s, payload, (int)bof_slen(payload))) {
            BeaconPrintf(CALLBACK_ERROR, "[-] send() failed: %d\n", WS2_32$WSAGetLastError());
            WS2_32$closesocket(s);
            WS2_32$WSACleanup();
            return;
        }
    }

    {
        char raw[BN_MAX_CAPTURE];
        char out[1400];
        int  total = 0;
        ULONGLONG start = KERNEL32$GetTickCount64();
        ULONGLONG deadline = start + timeout_ms;

        while (total < BN_MAX_CAPTURE) {
            fd_set rfds;
            struct timeval tv;
            ULONGLONG now = KERNEL32$GetTickCount64();
            ULONGLONG limit = deadline;
            int rc;

            if (total > 0) {
                ULONGLONG idle = now + 250;
                if (idle < limit) {
                    limit = idle;
                }
            }
            if (now >= limit) {
                break;
            }
            tv.tv_sec = (long)((limit - now) / 1000);
            tv.tv_usec = (long)(((limit - now) % 1000) * 1000);
            FD_ZERO(&rfds);
            FD_SET(s, &rfds);
            rc = WS2_32$select(0, &rfds, NULL, NULL, &tv);
            if (rc <= 0) {
                break;
            }
            {
                int n = WS2_32$recv(s, raw + total, BN_MAX_CAPTURE - total, 0);
                if (n <= 0) {
                    break;
                }
                total += n;
            }
            if ((bof_scmp(mode, "http") == 0 || bof_scmp(mode, "get") == 0)
                && bn_has_headers(raw, total)) {
                break;
            }
        }

        {
            ULONGLONG elapsed = KERNEL32$GetTickCount64() - start;
            if (total <= 0) {
                BeaconPrintf(CALLBACK_OUTPUT,
                             "[!] connected, but no data received within %u ms\n", timeout_ms);
            } else {
                int i;
                size_t o = 0;
                for (i = 0; i < total && o + 1 < sizeof(out); i++) {
                    unsigned char c = (unsigned char)raw[i];
                    if (c == '\r') {
                        continue;
                    } else if (c == '\n' || c == '\t') {
                        out[o++] = (c == '\t') ? ' ' : '\n';
                    } else if (c >= 0x20 && c <= 0x7e) {
                        out[o++] = (char)c;
                    } else {
                        out[o++] = '.';
                    }
                }
                out[o] = 0;
                while (o > 0 && (out[o - 1] == '\n' || out[o - 1] == ' ')) {
                    out[--o] = 0;
                }
                BeaconPrintf(CALLBACK_OUTPUT, "[+] %d byte(s) in %I64u ms:\n%s\n",
                             total, elapsed, out);
            }
        }
    }

    WS2_32$closesocket(s);
    WS2_32$WSACleanup();
}
