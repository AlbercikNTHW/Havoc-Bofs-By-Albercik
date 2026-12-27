/*
 * passwordpolicy - read-only audit of the account password / lockout policy.
 *
 * Usage:
 *   passwordpolicy            local computer
 *   passwordpolicy <host>     remote host (or "." for local)
 *
 * Calls NetUserModalsGet (wide netapi32):
 *   - level 0: minimum password length, maximum/minimum password age,
 *              password history length, force-logoff time
 *   - level 3: lockout threshold, lockout duration, lockout observation
 *              window
 *
 * Produces [ OK ] / [WARN] / [INFO] lines plus a summary, so a defender
 * or auditor can see weak password rules (no minimum length, no history,
 * no lockout, short lockout window).  No passwords, hashes or user data
 * are read.  Nothing is modified.  Local enumeration works as any user;
 * remote enumeration may require admin rights on the target.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

typedef struct {
    DWORD min_passwd_len;
    DWORD max_passwd_age;
    DWORD min_passwd_age;
    DWORD force_logoff;
    DWORD password_hist_len;
} BOF_USER_MODALS_INFO_0;

typedef struct {
    DWORD lockout_duration;
    DWORD lockout_observation_window;
    DWORD lockout_threshold;
} BOF_USER_MODALS_INFO_3;

WINBASEAPI DWORD WINAPI NETAPI32$NetUserModalsGet(LPCWSTR servername, DWORD level, LPBYTE *bufptr);
WINBASEAPI DWORD WINAPI NETAPI32$NetApiBufferFree(LPVOID Buffer);

static void pp_duration(DWORD sec, char *out, size_t cap)
{
    char  num[24];
    DWORD v;
    const char *unit;

    if (sec == 0xFFFFFFFFu) {
        bof_scpy(out, cap, "Never");
        return;
    }
    if (sec == 0) {
        bof_scpy(out, cap, "0 second(s)");
        return;
    }
    if ((sec % 86400u) == 0) {
        v = sec / 86400u;
        unit = " day(s)";
    } else if ((sec % 3600u) == 0) {
        v = sec / 3600u;
        unit = " hour(s)";
    } else if ((sec % 60u) == 0) {
        v = sec / 60u;
        unit = " minute(s)";
    } else {
        v = sec;
        unit = " second(s)";
    }
    bof_utoa_u64((unsigned long long)v, num);
    bof_scpy(out, cap, num);
    bof_scat(out, cap, unit);
}

void go(char *args, int len)
{
    char   *host;
    char    ansi[280];
    char    label[300];
    WCHAR   server[300];
    LPCWSTR srv = NULL;
    LPBYTE  buf = NULL;
    DWORD   status;
    int     n_ok = 0, n_warn = 0, n_info = 0;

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

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Password and lockout policy: %s ===\n", label);

    /* ---------------- level 0: password policy ---------------- */
    status = NETAPI32$NetUserModalsGet(srv, 0, &buf);
    if (status == 0 && buf) {
        BOF_USER_MODALS_INFO_0 *m = (BOF_USER_MODALS_INFO_0 *)buf;
        DWORD min_len = m->min_passwd_len;
        DWORD max_age = m->max_passwd_age;
        DWORD min_age = m->min_passwd_age;
        DWORD force_logoff = m->force_logoff;
        DWORD hist = m->password_hist_len;
        char  dur[48];

        if (min_len == 0) {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] Minimum password length = 0 - no minimum length enforced\n");
        } else if (min_len < 8) {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] Minimum password length = %lu - below 8 characters (weak against guessing)\n",
                         (unsigned long)min_len);
        } else {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Minimum password length = %lu character(s)\n",
                         (unsigned long)min_len);
        }

        if (max_age == 0xFFFFFFFFu) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Maximum password age = Never (no forced rotation; consistent with modern guidance)\n");
        } else if (max_age == 0) {
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Maximum password age = 0\n");
        } else {
            DWORD days = max_age / 86400u;
            pp_duration(max_age, dur, sizeof(dur));
            if (days < 30) {
                n_warn++;
                BeaconPrintf(CALLBACK_OUTPUT, "[WARN] Maximum password age = %s - very frequent forced rotation (users pick weak passwords)\n",
                             dur);
            } else if (days > 365) {
                n_info++;
                BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Maximum password age = %s (long rotation interval)\n", dur);
            } else {
                n_ok++;
                BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Maximum password age = %s\n", dur);
            }
        }

        if (min_age == 0) {
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Minimum password age = 0 (password can be changed immediately; default on standalone hosts)\n");
        } else {
            n_ok++;
            pp_duration(min_age, dur, sizeof(dur));
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Minimum password age = %s\n", dur);
        }

        if (hist == 0) {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] Password history length = 0 - old passwords can be reused immediately\n");
        } else if (hist < 5) {
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Password history length = %lu - short history (5+ recommended, 24 in AD)\n",
                         (unsigned long)hist);
        } else {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Password history length = %lu\n", (unsigned long)hist);
        }

        if (force_logoff == 0xFFFFFFFFu || force_logoff == 0) {
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Force logoff when logon hours expire = Never/disabled\n");
        } else {
            n_info++;
            pp_duration(force_logoff, dur, sizeof(dur));
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Force logoff when logon hours expire = after %s\n", dur);
        }

        NETAPI32$NetApiBufferFree(buf);
        buf = NULL;
    } else {
        BeaconPrintf(CALLBACK_ERROR, "[-] NetUserModalsGet(level 0) failed: %lu (0x%lx)%s\n",
                     (unsigned long)status, (unsigned long)status,
                     status == ERROR_ACCESS_DENIED ? " - access denied" : "");
    }

    /* ---------------- level 3: lockout policy ---------------- */
    status = NETAPI32$NetUserModalsGet(srv, 3, &buf);
    if (status == 0 && buf) {
        BOF_USER_MODALS_INFO_3 *l = (BOF_USER_MODALS_INFO_3 *)buf;
        DWORD threshold = l->lockout_threshold;
        DWORD duration = l->lockout_duration;
        DWORD window = l->lockout_observation_window;
        char  dur[48];

        if (threshold == 0) {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] Lockout threshold = 0 - accounts never lock out (unlimited password guessing)\n");
        } else if (threshold <= 10) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Lockout threshold = %lu invalid attempt(s)\n",
                         (unsigned long)threshold);
        } else {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] Lockout threshold = %lu - high, many attempts allowed before lockout\n",
                         (unsigned long)threshold);
        }

        if (duration == 0) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Lockout duration = until administrator unlocks\n");
        } else if (duration == 0xFFFFFFFFu) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Lockout duration = forever (requires administrator unlock)\n");
        } else {
            n_info++;
            pp_duration(duration, dur, sizeof(dur));
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Lockout duration = %s\n", dur);
        }

        if (window == 0xFFFFFFFFu) {
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Lockout observation window = forever\n");
        } else {
            n_info++;
            pp_duration(window, dur, sizeof(dur));
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Lockout observation window = %s\n", dur);
        }

        NETAPI32$NetApiBufferFree(buf);
        buf = NULL;
    } else {
        BeaconPrintf(CALLBACK_ERROR, "[-] NetUserModalsGet(level 3) failed: %lu (0x%lx)%s\n",
                     (unsigned long)status, (unsigned long)status,
                     status == ERROR_ACCESS_DENIED ? " - access denied" : "");
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] Summary: %d OK, %d WARN, %d INFO - read-only policy audit, nothing changed\n",
                 n_ok, n_warn, n_info);
}
