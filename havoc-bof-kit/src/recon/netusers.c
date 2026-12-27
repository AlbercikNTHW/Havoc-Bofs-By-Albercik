/*
 * netusers - list local user accounts with privilege level, password age
 * and account flags.
 *
 * Usage:
 *   netusers                       local normal user accounts
 *   netusers <host>                remote host
 *   netusers <host> <substring>    only names/comments containing substring
 *   netusers <host> all            include computer/trust accounts, no filter
 *   netusers . all                 local, every account type
 *
 * Uses NetUserEnum level 1 (wide).  Shows: account name, privilege
 * (Guest/User/Admin), password age in days, flags (DISABLED, LOCKOUT,
 * PWD_NOTREQD, PWD_CANT_CHANGE, DONT_EXPIRE, SMARTCARD_REQUIRED, computer$)
 * and the account comment.  No password hashes or secrets are touched.
 * Remote enumeration requires admin rights on the target.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define NU_MAX_PREFERRED_LENGTH ((DWORD)0xFFFFFFFF)
#define NU_ERROR_MORE_DATA      234
#define NU_NERR_SUCCESS         0
#define NU_FILTER_NORMAL_ACCOUNT 0x0002
#define NU_MAX_PRINT            1000

typedef struct {
    LPWSTR name;
    LPWSTR password;
    DWORD  password_age;
    DWORD  priv;
    LPWSTR home_dir;
    LPWSTR comment;
    DWORD  flags;
    LPWSTR script_path;
} BOF_USER_INFO_1;

WINBASEAPI DWORD WINAPI NETAPI32$NetUserEnum(LPCWSTR servername, DWORD level, DWORD filter, LPBYTE *bufptr, DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resume_handle);
WINBASEAPI DWORD WINAPI NETAPI32$NetApiBufferFree(LPVOID Buffer);

static const char *nu_priv_str(DWORD priv)
{
    switch (priv) {
    case 0: return "Guest";
    case 1: return "User";
    case 2: return "Admin";
    default: return "?";
    }
}

static void nu_flags_str(DWORD f, char *out, size_t cap)
{
    out[0] = 0;
#define NU_FLAG(bit, text) do { \
        if (f & (bit)) { \
            if (out[0]) bof_scat(out, cap, "|"); \
            bof_scat(out, cap, text); \
        } \
    } while (0)

    NU_FLAG(0x0001u, "SCRIPT");
    NU_FLAG(0x0002u, "DISABLED");
    NU_FLAG(0x0008u, "HOMEDIR_REQUIRED");
    NU_FLAG(0x0010u, "LOCKOUT");
    NU_FLAG(0x0020u, "PASSWD_NOTREQD");
    NU_FLAG(0x0040u, "PASSWD_CANT_CHANGE");
    NU_FLAG(0x0080u, "ENCRYPTED_TEXT_PWD_ALLOWED");
    NU_FLAG(0x0200u, "NORMAL_ACCOUNT");
    NU_FLAG(0x0800u, "INTERDOMAIN_TRUST");
    NU_FLAG(0x1000u, "WORKSTATION_TRUST");
    NU_FLAG(0x2000u, "SERVER_TRUST");
    NU_FLAG(0x10000u, "DONT_EXPIRE_PASSWORD");
    NU_FLAG(0x40000u, "SMARTCARD_REQUIRED");
    NU_FLAG(0x80000u, "TRUSTED_FOR_DELEGATION");
    NU_FLAG(0x100000u, "NOT_DELEGATED");
    NU_FLAG(0x400000u, "DONT_REQ_PREAUTH");
    NU_FLAG(0x800000u, "PASSWORD_EXPIRED");
    NU_FLAG(0x1000000u, "TRUSTED_TO_AUTH_FOR_DELEGATION");
#undef NU_FLAG
    if (!out[0]) {
        bof_scpy(out, cap, "-");
    }
}

static const char *nu_kind(DWORD f)
{
    if (f & 0x1000u) {
        return "computer";
    }
    if (f & 0x2000u) {
        return "domain-ctrl";
    }
    if (f & 0x0800u) {
        return "trust";
    }
    return "user";
}

void go(char *args, int len)
{
    char   *host;
    char   *filter;
    char    ansi[280];
    char    label[300];
    WCHAR   server[300];
    LPCWSTR srv = NULL;
    DWORD   enum_filter = NU_FILTER_NORMAL_ACCOUNT;
    int     show_all = 0;
    const char *match = NULL;
    DWORD   resume = 0;
    DWORD   status = 0;
    int     shown = 0;
    int     read_total = 0;
    int     hit_cap = 0;

    ba_init(args, len);
    host = ba_str();
    filter = ba_str();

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

    if (filter && filter[0]) {
        if (bof_sicmp(filter, "all") == 0) {
            show_all = 1;
            enum_filter = 0;
        } else if (bof_sicmp(filter, "normal") != 0) {
            match = filter;
        }
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Local users on %s (%s%s%s%s) ===\n", label,
                 show_all ? "all account types" : "normal accounts",
                 match ? ", filter: " : "", match ? match : "",
                 match ? "" : "");
    BeaconPrintf(CALLBACK_OUTPUT, "%-22s %-6s %-8s %-8s %s\n",
                 "USERNAME", "PRIV", "PW_AGE", "KIND", "FLAGS  [comment]");
    BeaconPrintf(CALLBACK_OUTPUT, "%-22s %-6s %-8s %-8s %s\n",
                 "----------------------", "------", "--------", "--------",
                 "-----------------------");

    for (;;) {
        LPBYTE buf = NULL;
        DWORD  read = 0, total = 0;

        status = NETAPI32$NetUserEnum(srv, 1, enum_filter, &buf, NU_MAX_PREFERRED_LENGTH,
                                      &read, &total, &resume);
        if (buf) {
            BOF_USER_INFO_1 *info = (BOF_USER_INFO_1 *)buf;
            for (DWORD i = 0; i < read; i++) {
                char name[160];
                char comment[300];
                char flags[260];
                char age[24];
                const char *priv;

                read_total++;
                bof_w2a(info[i].name, name, sizeof(name));
                bof_w2a(info[i].comment, comment, sizeof(comment));
                if (match && !bof_contains_ci(name, match) && !bof_contains_ci(comment, match)) {
                    continue;
                }
                if (shown >= NU_MAX_PRINT) {
                    hit_cap = 1;
                    continue;
                }
                nu_flags_str(info[i].flags, flags, sizeof(flags));
                priv = nu_priv_str(info[i].priv);
                if (info[i].password_age == 0xFFFFFFFFu || info[i].password_age > 0x7FFFFFFFu) {
                    bof_scpy(age, sizeof(age), "-");
                } else {
                    char num[16];
                    DWORD days = info[i].password_age / 86400u;
                    int n = 0;
                    if (days == 0) {
                        num[n++] = '0';
                    } else {
                        char tmp[16];
                        int k = 0;
                        while (days && k < (int)sizeof(tmp)) {
                            tmp[k++] = (char)('0' + (days % 10u));
                            days /= 10u;
                        }
                        while (k > 0 && n < (int)sizeof(num) - 2) {
                            num[n++] = tmp[--k];
                        }
                    }
                    num[n++] = 'd';
                    num[n] = 0;
                    bof_scpy(age, sizeof(age), num);
                }
                if (comment[0]) {
                    BeaconPrintf(CALLBACK_OUTPUT, "%-22.22s %-6s %-8s %-8s %s  [%s]\n",
                                 name, priv, age, nu_kind(info[i].flags), flags, comment);
                } else {
                    BeaconPrintf(CALLBACK_OUTPUT, "%-22.22s %-6s %-8s %-8s %s\n",
                                 name, priv, age, nu_kind(info[i].flags), flags);
                }
                shown++;
            }
            NETAPI32$NetApiBufferFree(buf);
        }

        if (status == NU_NERR_SUCCESS) {
            break;
        }
        if (status != NU_ERROR_MORE_DATA) {
            BeaconPrintf(CALLBACK_ERROR, "[-] NetUserEnum failed: %lu (0x%lx)%s\n",
                         (unsigned long)status, (unsigned long)status,
                         status == ERROR_ACCESS_DENIED ? " - access denied (admin required on remote hosts)" : "");
            break;
        }
    }

    BeaconPrintf(CALLBACK_OUTPUT, "[*] %d account(s) listed (%d read from API)%s\n",
                 shown, read_total, hit_cap ? ", output capped" : "");
}
