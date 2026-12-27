/*
 * credposture - read-only credential-hygiene audit of local registry settings.
 *
 * Usage:
 *   credposture
 *
 * Checks (read-only, no secrets are printed):
 *   - LmCompatibilityLevel        NTLMv1/LM allowed? (>=3 is good)
 *   - NoLmHash                    LM hash not stored (default 1)
 *   - RunAsPPL                    LSA runs as a protected process (PPL)
 *   - Credential Guard            LsaCfgFlags / DeviceGuard / VBS / scenario
 *   - WDigest UseLogonCredential  plaintext password caching in LSASS
 *   - CachedLogonsCount           cached domain logons (DCC2 exposure)
 *   - Winlogon AutoAdminLogon     automatic logon configured?
 *   - Winlogon DefaultPassword    password present in registry? (never shown)
 *
 * Produces [ OK ] / [WARN] / [INFO] lines plus a summary, so a defender or
 * auditor gets a quick picture of where credentials could leak in plaintext
 * or be abused after a host compromise.  It changes nothing and works
 * without admin rights.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define RP_KEY_WOW64_64KEY 0x0100

WINBASEAPI LSTATUS WINAPI ADVAPI32$RegOpenKeyExA(HKEY hKey, LPCSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegQueryValueExA(HKEY hKey, LPCSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegCloseKey(HKEY hKey);

static int rp_dword(HKEY root, LPCSTR sub, LPCSTR value, DWORD *out)
{
    HKEY  k = NULL;
    DWORD type = 0;
    DWORD size = (DWORD)sizeof(DWORD);
    DWORD v = 0;
    int   ok = 0;

    if (ADVAPI32$RegOpenKeyExA(root, sub, 0, KEY_READ | RP_KEY_WOW64_64KEY, &k) == 0 && k) {
        if (ADVAPI32$RegQueryValueExA(k, value, NULL, &type, (LPBYTE)&v, &size) == 0
            && type == REG_DWORD && size == sizeof(DWORD)) {
            *out = v;
            ok = 1;
        }
        ADVAPI32$RegCloseKey(k);
    }
    return ok;
}

/* Returns 1 when the value exists and is a REG_SZ / REG_EXPAND_SZ. */
static int rp_sz(HKEY root, LPCSTR sub, LPCSTR value, char *out, size_t cap)
{
    HKEY  k = NULL;
    DWORD type = 0;
    DWORD size = (DWORD)cap;
    int   ok = 0;

    if (!out || cap == 0) {
        return 0;
    }
    out[0] = 0;
    if (ADVAPI32$RegOpenKeyExA(root, sub, 0, KEY_READ | RP_KEY_WOW64_64KEY, &k) == 0 && k) {
        if (ADVAPI32$RegQueryValueExA(k, value, NULL, &type, (LPBYTE)out, &size) == 0
            && (type == REG_SZ || type == REG_EXPAND_SZ)) {
            out[cap - 1] = 0;
            ok = 1;
        } else {
            out[0] = 0;
        }
        ADVAPI32$RegCloseKey(k);
    }
    return ok;
}

static int rp_str_eq(const char *s, const char *lit)
{
    return bof_sicmp(s, lit) == 0;
}

/* Read a flag that may be stored as REG_SZ "0"/"1" or REG_DWORD. */
static int rp_flag(HKEY root, LPCSTR sub, LPCSTR value, int *present, int *enabled)
{
    char  s[32];
    DWORD d = 0;

    *present = 0;
    *enabled = 0;
    if (rp_sz(root, sub, value, s, sizeof(s))) {
        *present = 1;
        *enabled = rp_str_eq(s, "1");
        return 1;
    }
    if (rp_dword(root, sub, value, &d)) {
        *present = 1;
        *enabled = d != 0;
        return 1;
    }
    return 0;
}

static void rp_num_or_dash(int present, DWORD v, char *out)
{
    char tmp[16];
    int n = 0;
    unsigned int u = (unsigned int)v;

    if (!present) {
        bof_scpy(out, 12, "-");
        return;
    }
    if (u == 0) {
        tmp[n++] = '0';
    } else {
        char rev[16];
        int k = 0;
        while (u && k < (int)sizeof(rev)) {
            rev[k++] = (char)('0' + (u % 10u));
            u /= 10u;
        }
        while (k > 0) {
            tmp[n++] = rev[--k];
        }
    }
    tmp[n] = 0;
    bof_scpy(out, 12, tmp);
}

void go(char *args, int len)
{
    static const LPCSTR LSA = "SYSTEM\\CurrentControlSet\\Control\\Lsa";
    static const LPCSTR WINLOGON = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    static const LPCSTR WDIGEST = "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest";
    static const LPCSTR DEVGUARD = "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard";
    static const LPCSTR DEVGUARD_CG = "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\CredentialGuard";

    DWORD d = 0;
    int present, enabled;
    int n_ok = 0, n_warn = 0, n_info = 0;

    (void)args;
    (void)len;

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Credential posture (read-only registry audit) ===\n");

    /* 1. LmCompatibilityLevel */
    if (rp_dword(HKEY_LOCAL_MACHINE, LSA, "LmCompatibilityLevel", &d)) {
        const char *desc;
        int good = 1;
        switch (d) {
        case 0: desc = "send LM and NTLM responses (very weak)"; good = 0; break;
        case 1: desc = "send LM and NTLM, use NTLMv2 if negotiated"; good = 0; break;
        case 2: desc = "send only NTLM (no NTLMv2)"; good = 0; break;
        case 3: desc = "send only NTLMv2, refuse LM"; break;
        case 4: desc = "send only NTLMv2, refuse LM and NTLM"; break;
        case 5: desc = "send only NTLMv2, refuse LM and NTLM (same as 4)"; break;
        default: desc = "unrecognized value"; good = 0; break;
        }
        if (good) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] LmCompatibilityLevel = %lu - %s\n", (unsigned long)d, desc);
        } else {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] LmCompatibilityLevel = %lu - %s (set to 3..5)\n", (unsigned long)d, desc);
        }
    } else {
        n_ok++;
        BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] LmCompatibilityLevel not set - Windows default is 3 (NTLMv2 only, refuse LM)\n");
    }

    /* 2. NoLmHash */
    if (rp_dword(HKEY_LOCAL_MACHINE, LSA, "NoLmHash", &d)) {
        if (d != 0) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] NoLmHash = %lu - LM hash is not stored in SAM/AD\n", (unsigned long)d);
        } else {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] NoLmHash = 0 - LM password hashes may be stored (weak, trivially crackable)\n");
        }
    } else {
        n_ok++;
        BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] NoLmHash not set - default since Vista is 1 (no LM hash stored)\n");
    }

    /* 3. RunAsPPL */
    if (rp_dword(HKEY_LOCAL_MACHINE, LSA, "RunAsPPL", &d) && d != 0) {
        n_ok++;
        BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] RunAsPPL = %lu - LSA runs as a protected process (PPL)\n", (unsigned long)d);
    } else {
        n_warn++;
        BeaconPrintf(CALLBACK_OUTPUT, "[WARN] RunAsPPL is not enabled - LSASS is not a protected process; credential-dumping tools can open it\n");
    }

    /* 4. Credential Guard (LsaCfgFlags + DeviceGuard scenario) */
    {
        DWORD lsa_cfg = 0, vbs = 0, cg = 0;
        int has_lsa, has_vbs, has_cg;
        int cg_on;
        char s_lsa[12], s_vbs[12], s_cg[12];

        has_lsa = rp_dword(HKEY_LOCAL_MACHINE, LSA, "LsaCfgFlags", &lsa_cfg);
        has_vbs = rp_dword(HKEY_LOCAL_MACHINE, DEVGUARD, "EnableVirtualizationBasedSecurity", &vbs);
        has_cg  = rp_dword(HKEY_LOCAL_MACHINE, DEVGUARD_CG, "Enabled", &cg);
        rp_num_or_dash(has_lsa, lsa_cfg, s_lsa);
        rp_num_or_dash(has_vbs, vbs, s_vbs);
        rp_num_or_dash(has_cg, cg, s_cg);
        cg_on = (has_lsa && (lsa_cfg == 1 || lsa_cfg == 2))
             || (has_cg && (cg == 1 || cg == 2));

        if (cg_on) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Credential Guard enabled (LsaCfgFlags=%s, VBS=%s, Scenario\\CredentialGuard Enabled=%s)\n",
                         s_lsa, s_vbs, s_cg);
        } else {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] Credential Guard not enabled (LsaCfgFlags=%s, VBS=%s, Scenario\\CredentialGuard Enabled=%s) - LSA secrets derivable from memory\n",
                         s_lsa, s_vbs, s_cg);
        }
    }

    /* 5. WDigest UseLogonCredential */
    if (rp_dword(HKEY_LOCAL_MACHINE, WDIGEST, "UseLogonCredential", &d)) {
        if (d != 0) {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] WDigest UseLogonCredential = %lu - plaintext passwords can be cached in LSASS memory\n", (unsigned long)d);
        } else {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] WDigest UseLogonCredential = 0 - plaintext WDigest caching disabled\n");
        }
    } else {
        n_ok++;
        BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] WDigest UseLogonCredential not set - off by default on Windows 8.1/2012 R2 and newer\n");
    }

    /* 6. CachedLogonsCount */
    {
        char s[32];
        if (rp_sz(HKEY_LOCAL_MACHINE, WINLOGON, "CachedLogonsCount", s, sizeof(s))) {
            int v = -1, any = 0;
            const char *p = s;
            if (*p == '-') {
                p++;
            }
            v = 0;
            while (*p >= '0' && *p <= '9') {
                v = v * 10 + (*p - '0');
                any = 1;
                p++;
            }
            if (!any) {
                n_info++;
                BeaconPrintf(CALLBACK_OUTPUT, "[INFO] CachedLogonsCount = \"%s\" (unrecognized)\n", s);
            } else if (v <= 0) {
                n_ok++;
                BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] CachedLogonsCount = %d - no domain logons cached locally\n", v);
            } else if (v <= 4) {
                n_ok++;
                BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] CachedLogonsCount = %d - up to %d domain logon(s) cached (DCC2 hashes)\n", v, v);
            } else {
                n_warn++;
                BeaconPrintf(CALLBACK_OUTPUT, "[WARN] CachedLogonsCount = %d - up to %d domain logon hashes cached; lower to 0..4 on sensitive hosts\n", v, v);
            }
        } else {
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] CachedLogonsCount not set - Windows default is 10 on domain-joined machines\n");
        }
    }

    /* 7. Winlogon AutoAdminLogon / DefaultUserName / DefaultPassword */
    {
        int user_present = 0, pass_present = 0;
        char user[128];
        char pass[256]; /* never printed */

        rp_flag(HKEY_LOCAL_MACHINE, WINLOGON, "AutoAdminLogon", &present, &enabled);
        if (present && enabled) {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] Winlogon AutoAdminLogon = 1 - automatic interactive logon is configured\n");
        } else {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Winlogon AutoAdminLogon is not enabled\n");
        }

        user[0] = 0;
        if (rp_sz(HKEY_LOCAL_MACHINE, WINLOGON, "DefaultUserName", user, sizeof(user)) && user[0]) {
            user_present = 1;
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Winlogon DefaultUserName = %s\n", user);
        }

        pass[0] = 0;
        if (rp_sz(HKEY_LOCAL_MACHINE, WINLOGON, "DefaultPassword", pass, sizeof(pass)) && pass[0]) {
            pass_present = 1;
        }
        /* wipe local copy - the value is never printed */
        bof_zero(pass, sizeof(pass));

        if (pass_present) {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] Winlogon DefaultPassword is PRESENT in the registry (plaintext, value hidden) - remove it\n");
        } else {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Winlogon DefaultPassword is not stored in the registry\n");
        }
        (void)user_present;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] Summary: %d OK, %d WARN, %d INFO - audit only, nothing was changed\n",
                 n_ok, n_warn, n_info);
}
