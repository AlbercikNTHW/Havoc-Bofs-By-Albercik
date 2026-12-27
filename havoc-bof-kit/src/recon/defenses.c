/*
 * defenses - read-only registry audit of local defensive posture.
 *
 * Usage:
 *   defenses
 *
 * Checks (all read-only, nothing is modified):
 *   - Microsoft Defender : DisableAntiSpyware / real-time protection policy
 *                          flags, local real-time disable flags, Policy
 *                          Manager key presence, TamperProtection, readable
 *                          exclusion lists (Paths/Extensions/Processes)
 *   - Windows Firewall   : EnableFirewall, DefaultInboundAction and
 *                          DefaultOutboundAction for Domain, Private
 *                          (StandardProfile) and Public profiles
 *   - UAC                : EnableLUA, ConsentPromptBehaviorAdmin,
 *                          PromptOnSecureDesktop, FilterAdministratorToken,
 *                          LocalAccountTokenFilterPolicy
 *   - PowerShell         : ExecutionPolicy (machine policy + preference)
 *   - SmartScreen        : EnableSmartScreen / ShellSmartScreenLevel
 *                          (policy + Explorer preference)
 *
 * Each check prints [ OK ], [WARN] or [INFO] and a summary.  This is a
 * registry posture snapshot, not a live service check: Defender can be
 * enabled in the registry while its service is stopped, and some keys are
 * unreadable without admin rights / under Tamper Protection (reported as
 * INFO rather than guessed).
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define DF_WOW64_64KEY 0x0100

typedef struct {
    const char *sub;
    const char *value;
    const char *label;
} DF_FLAG_CHECK;

WINBASEAPI LSTATUS WINAPI ADVAPI32$RegOpenKeyExA(HKEY hKey, LPCSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegQueryValueExA(HKEY hKey, LPCSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegEnumValueA(HKEY hKey, DWORD dwIndex, LPSTR lpValueName, LPDWORD lpcchValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
WINBASEAPI LSTATUS WINAPI ADVAPI32$RegCloseKey(HKEY hKey);

static void df_trim(char *s)
{
    size_t n = bof_slen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n')) {
        s[--n] = 0;
    }
    while (*s == ' ' || *s == '\t') {
        size_t i;
        for (i = 0; s[i]; i++) {
            s[i] = s[i + 1];
        }
    }
}

static int df_dword(HKEY root, LPCSTR sub, LPCSTR value, DWORD *out)
{
    HKEY  k = NULL;
    DWORD type = 0;
    DWORD size = (DWORD)sizeof(DWORD);
    DWORD v = 0;
    int   ok = 0;

    if (ADVAPI32$RegOpenKeyExA(root, sub, 0, KEY_READ | DF_WOW64_64KEY, &k) == 0 && k) {
        if (ADVAPI32$RegQueryValueExA(k, value, NULL, &type, (LPBYTE)&v, &size) == 0
            && type == REG_DWORD && size == sizeof(DWORD)) {
            if (out) {
                *out = v;
            }
            ok = 1;
        }
        ADVAPI32$RegCloseKey(k);
    }
    return ok;
}

static int df_sz(HKEY root, LPCSTR sub, LPCSTR value, char *out, size_t cap)
{
    HKEY  k = NULL;
    DWORD type = 0;
    DWORD size = (DWORD)cap;
    int   ok = 0;

    if (!out || cap == 0) {
        return 0;
    }
    out[0] = 0;
    if (ADVAPI32$RegOpenKeyExA(root, sub, 0, KEY_READ | DF_WOW64_64KEY, &k) == 0 && k) {
        if (ADVAPI32$RegQueryValueExA(k, value, NULL, &type, (LPBYTE)out, &size) == 0
            && (type == REG_SZ || type == REG_EXPAND_SZ)) {
            out[cap - 1] = 0;
            df_trim(out);
            ok = 1;
        } else {
            out[0] = 0;
        }
        ADVAPI32$RegCloseKey(k);
    }
    return ok;
}

/* Read a flag stored as REG_DWORD or as REG_SZ "0"/"1". */
static int df_flag(HKEY root, LPCSTR sub, LPCSTR value, int *present, int *enabled)
{
    char  s[32];
    DWORD d = 0;

    *present = 0;
    *enabled = 0;
    if (df_dword(root, sub, value, &d)) {
        *present = 1;
        *enabled = d != 0;
        return 1;
    }
    if (df_sz(root, sub, value, s, sizeof(s))) {
        *present = 1;
        *enabled = bof_scmp(s, "1") == 0;
        return 1;
    }
    return 0;
}

static int df_key_exists(HKEY root, LPCSTR sub)
{
    HKEY k = NULL;
    if (ADVAPI32$RegOpenKeyExA(root, sub, 0, KEY_READ | DF_WOW64_64KEY, &k) == 0 && k) {
        ADVAPI32$RegCloseKey(k);
        return 1;
    }
    return 0;
}

static void df_excl_list(HKEY root, LPCSTR sub, const char *label,
                         int *n_warn, int *n_info, int *n_ok)
{
    HKEY k = NULL;
    DWORD idx = 0;
    int count = 0;
    int hidden = 0;

    if (ADVAPI32$RegOpenKeyExA(root, sub, 0, KEY_READ | DF_WOW64_64KEY, &k) != 0 || !k) {
        return;
    }

    for (;;) {
        char  name[512];
        DWORD name_len = sizeof(name) - 1;
        BYTE  dummy[16];
        DWORD data_len = sizeof(dummy);
        DWORD rc;

        name[0] = 0;
        rc = ADVAPI32$RegEnumValueA(k, idx++, name, &name_len, NULL, NULL,
                                    dummy, &data_len);
        if (rc == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA) {
            continue;
        }
        if (name_len >= sizeof(name)) {
            name_len = sizeof(name) - 1;
        }
        name[name_len] = 0;
        if (!name[0]) {
            continue;
        }
        if (count == 0) {
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Defender exclusions - %s:\n", label);
            (*n_info)++;
        }
        if (count < 20) {
            BeaconPrintf(CALLBACK_OUTPUT, "        - %s\n", name);
        } else {
            hidden = 1;
        }
        count++;
    }
    ADVAPI32$RegCloseKey(k);

    if (count == 0) {
        (*n_ok)++;
        BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Defender exclusions - %s: none configured\n", label);
    } else if (hidden) {
        BeaconPrintf(CALLBACK_OUTPUT, "        ... and %d more\n", count - 20);
    }
    (void)n_warn;
}

static void df_firewall_profile(const char *profile, const char *label,
                                int *n_ok, int *n_warn, int *n_info)
{
    char  path[220];
    DWORD d = 0;
    int   has;

    bof_scpy(path, sizeof(path),
             "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\");
    bof_scat(path, sizeof(path), profile);

    has = df_dword(HKEY_LOCAL_MACHINE, path, "EnableFirewall", &d);
    if (!has) {
        (*n_info)++;
        BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Firewall %s: EnableFirewall not set (Windows default: on)\n", label);
    } else if (d != 0) {
        (*n_ok)++;
        BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Firewall %s: EnableFirewall = 1 (enabled)\n", label);
    } else {
        (*n_warn)++;
        BeaconPrintf(CALLBACK_OUTPUT, "[WARN] Firewall %s: EnableFirewall = 0 (profile disabled)\n", label);
    }

    has = df_dword(HKEY_LOCAL_MACHINE, path, "DefaultInboundAction", &d);
    if (!has) {
        (*n_info)++;
        BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Firewall %s: DefaultInboundAction not set (default: block)\n", label);
    } else if (d == 0) {
        (*n_warn)++;
        BeaconPrintf(CALLBACK_OUTPUT, "[WARN] Firewall %s: DefaultInboundAction = 0 (allow inbound by default)\n", label);
    } else if (d == 1) {
        (*n_ok)++;
        BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Firewall %s: DefaultInboundAction = 1 (block inbound by default)\n", label);
    } else {
        (*n_info)++;
        BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Firewall %s: DefaultInboundAction = %lu\n", label, (unsigned long)d);
    }

    has = df_dword(HKEY_LOCAL_MACHINE, path, "DefaultOutboundAction", &d);
    if (!has) {
        (*n_info)++;
        BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Firewall %s: DefaultOutboundAction not set (default: allow)\n", label);
    } else if (d == 1) {
        (*n_ok)++;
        BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Firewall %s: DefaultOutboundAction = 1 (block outbound by default)\n", label);
    } else {
        (*n_info)++;
        BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Firewall %s: DefaultOutboundAction = %lu (allow outbound by default)\n",
                     label, (unsigned long)d);
    }
}

void go(char *args, int len)
{
    static const LPCSTR DEF_POL = "SOFTWARE\\Policies\\Microsoft\\Windows Defender";
    static const LPCSTR DEF_RTP = "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection";
    static const LPCSTR DEF_LOCAL_RTP = "SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection";
    static const LPCSTR DEF_FEATURES = "SOFTWARE\\Microsoft\\Windows Defender\\Features";
    static const LPCSTR SYS_POL = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
    static const LPCSTR PS_PREF = "SOFTWARE\\Microsoft\\PowerShell\\1\\ShellIds\\Microsoft.PowerShell";
    static const LPCSTR PS_POL = "SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell";
    static const LPCSTR EXPLORER = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer";
    static const LPCSTR SS_POL = "SOFTWARE\\Policies\\Microsoft\\Windows\\System";
    static const DF_FLAG_CHECK def_checks[] = {
        { DEF_POL,     "DisableAntiSpyware",                "DisableAntiSpyware policy" },
        { DEF_POL,     "DisableRealtimeMonitoring",         "DisableRealtimeMonitoring policy" },
        { DEF_POL,     "DisableBehaviorMonitoring",         "DisableBehaviorMonitoring policy" },
        { DEF_POL,     "DisableIOAVProtection",             "DisableIOAVProtection policy" },
        { DEF_POL,     "DisableScriptScanning",             "DisableScriptScanning policy" },
        { DEF_RTP,     "DisableRealtimeMonitoring",         "Real-Time Protection\\DisableRealtimeMonitoring policy" },
        { DEF_RTP,     "DisableBehaviorMonitoring",         "Real-Time Protection\\DisableBehaviorMonitoring policy" },
        { DEF_RTP,     "DisableOnAccessProtection",         "Real-Time Protection\\DisableOnAccessProtection policy" },
        { DEF_RTP,     "DisableScanOnRealtimeEnable",       "Real-Time Protection\\DisableScanOnRealtimeEnable policy" },
        { DEF_LOCAL_RTP, "DisableRealtimeMonitoring",       "local Real-Time Protection\\DisableRealtimeMonitoring" },
        { DEF_LOCAL_RTP, "DisableBehaviorMonitoring",       "local Real-Time Protection\\DisableBehaviorMonitoring" },
        { DEF_LOCAL_RTP, "DisableIOAVProtection",           "local Real-Time Protection\\DisableIOAVProtection" },
        { DEF_LOCAL_RTP, "DisableScriptScanning",           "local Real-Time Protection\\DisableScriptScanning" },
        { DEF_LOCAL_RTP, "DisableOnAccessProtection",       "local Real-Time Protection\\DisableOnAccessProtection" },
    };
    DWORD d = 0;
    int   n_ok = 0, n_warn = 0, n_info = 0;
    int   i;
    int   disabled_flags = 0;

    (void)args;
    (void)len;

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Defensive posture (read-only registry audit) ===\n");

    /* ---------------- Microsoft Defender ---------------- */
    BeaconPrintf(CALLBACK_OUTPUT, "\n-- Microsoft Defender --\n");
    for (i = 0; i < (int)(sizeof(def_checks) / sizeof(def_checks[0])); i++) {
        DWORD v = 0;
        if (df_dword(HKEY_LOCAL_MACHINE, def_checks[i].sub, def_checks[i].value, &v)
            && v != 0) {
            disabled_flags++;
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] Defender %s = %lu (protection disabled by registry)\n",
                         def_checks[i].label, (unsigned long)v);
        }
    }
    if (disabled_flags == 0) {
        n_ok++;
        BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] No Defender disable policy / real-time disable flag is set\n");
    }

    if (df_key_exists(HKEY_LOCAL_MACHINE,
                      "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Policy Manager")
        || df_key_exists(HKEY_LOCAL_MACHINE,
                         "SOFTWARE\\Microsoft\\Windows Defender\\Policy Manager")) {
        n_info++;
        BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Defender Policy Manager key is present (settings managed centrally)\n");
    }

    if (df_dword(HKEY_LOCAL_MACHINE, DEF_FEATURES, "TamperProtection", &d)) {
        if (d == 5) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Defender TamperProtection = 5 (enabled)\n");
        } else {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] Defender TamperProtection = %lu - not the enabled value (5); Tamper Protection may be off or not yet initialized\n",
                         (unsigned long)d);
        }
    } else {
        n_info++;
        BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Defender TamperProtection value not present (older build or hidden)\n");
    }

    /* Exclusions (often ACL-protected on modern Windows). */
    df_excl_list(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths",
                 "local Paths", &n_warn, &n_info, &n_ok);
    df_excl_list(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Extensions",
                 "local Extensions", &n_warn, &n_info, &n_ok);
    df_excl_list(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes",
                 "local Processes", &n_warn, &n_info, &n_ok);
    df_excl_list(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\IPAddresses",
                 "local IPAddresses", &n_warn, &n_info, &n_ok);
    df_excl_list(HKEY_LOCAL_MACHINE, "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Paths",
                 "policy Paths", &n_warn, &n_info, &n_ok);
    df_excl_list(HKEY_LOCAL_MACHINE, "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Extensions",
                 "policy Extensions", &n_warn, &n_info, &n_ok);
    df_excl_list(HKEY_LOCAL_MACHINE, "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Processes",
                 "policy Processes", &n_warn, &n_info, &n_ok);

    /* ---------------- Windows Firewall ---------------- */
    BeaconPrintf(CALLBACK_OUTPUT, "\n-- Windows Firewall --\n");
    df_firewall_profile("DomainProfile", "Domain", &n_ok, &n_warn, &n_info);
    df_firewall_profile("StandardProfile", "Private", &n_ok, &n_warn, &n_info);
    df_firewall_profile("PublicProfile", "Public", &n_ok, &n_warn, &n_info);

    /* ---------------- UAC ---------------- */
    BeaconPrintf(CALLBACK_OUTPUT, "\n-- User Account Control --\n");
    if (df_dword(HKEY_LOCAL_MACHINE, SYS_POL, "EnableLUA", &d)) {
        if (d != 0) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] EnableLUA = %lu (UAC enabled)\n", (unsigned long)d);
        } else {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] EnableLUA = 0 (UAC disabled)\n");
        }
    } else {
        n_info++;
        BeaconPrintf(CALLBACK_OUTPUT, "[INFO] EnableLUA not set (Windows default: 1)\n");
    }

    if (df_dword(HKEY_LOCAL_MACHINE, SYS_POL, "ConsentPromptBehaviorAdmin", &d)) {
        if (d == 0) {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] ConsentPromptBehaviorAdmin = 0 (elevate without prompting)\n");
        } else if (d == 1) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] ConsentPromptBehaviorAdmin = 1 (prompt for credentials on secure desktop)\n");
        } else if (d == 2) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] ConsentPromptBehaviorAdmin = 2 (prompt for consent on secure desktop)\n");
        } else if (d == 3 || d == 4) {
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] ConsentPromptBehaviorAdmin = %lu (prompt for %s without secure desktop)\n",
                         (unsigned long)d, d == 3 ? "credentials" : "consent");
        } else if (d == 5) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] ConsentPromptBehaviorAdmin = 5 (default: prompt for consent for non-Windows binaries)\n");
        } else {
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] ConsentPromptBehaviorAdmin = %lu\n", (unsigned long)d);
        }
    } else {
        n_info++;
        BeaconPrintf(CALLBACK_OUTPUT, "[INFO] ConsentPromptBehaviorAdmin not set (Windows default: 5)\n");
    }

    if (df_dword(HKEY_LOCAL_MACHINE, SYS_POL, "PromptOnSecureDesktop", &d)) {
        if (d != 0) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] PromptOnSecureDesktop = 1 (UAC prompts on secure desktop)\n");
        } else {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] PromptOnSecureDesktop = 0 (UAC prompts can be spoofed by user-mode apps)\n");
        }
    } else {
        n_ok++;
        BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] PromptOnSecureDesktop not set (Windows default: 1)\n");
    }

    if (df_dword(HKEY_LOCAL_MACHINE, SYS_POL, "FilterAdministratorToken", &d) && d != 0) {
        n_ok++;
        BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] FilterAdministratorToken = 1 (built-in Administrator uses filtered token)\n");
    } else {
        n_info++;
        BeaconPrintf(CALLBACK_OUTPUT, "[INFO] FilterAdministratorToken not enabled - built-in Administrator runs elevated without filtering (default)\n");
    }

    if (df_dword(HKEY_LOCAL_MACHINE, SYS_POL, "LocalAccountTokenFilterPolicy", &d) && d != 0) {
        n_warn++;
        BeaconPrintf(CALLBACK_OUTPUT, "[WARN] LocalAccountTokenFilterPolicy = %lu - remote UAC token filtering disabled for local admins\n",
                     (unsigned long)d);
    } else {
        n_ok++;
        BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] LocalAccountTokenFilterPolicy not enabled (remote UAC filtering active)\n");
    }

    /* ---------------- PowerShell ---------------- */
    BeaconPrintf(CALLBACK_OUTPUT, "\n-- PowerShell --\n");
    {
        char pref[64];
        char pol[64];
        int  has_pref = df_sz(HKEY_LOCAL_MACHINE, PS_PREF, "ExecutionPolicy", pref, sizeof(pref));
        int  has_pol = df_sz(HKEY_LOCAL_MACHINE, PS_POL, "ExecutionPolicy", pol, sizeof(pol));
        const char *eff = NULL;

        if (has_pref) {
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] PowerShell preference ExecutionPolicy = %s\n", pref);
        }
        if (has_pol) {
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] PowerShell policy ExecutionPolicy = %s\n", pol);
            eff = pol;
        } else if (has_pref) {
            eff = pref;
        }

        if (!eff) {
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] PowerShell ExecutionPolicy not set in registry (default: Restricted on clients, RemoteSigned on servers)\n");
        } else if (bof_sicmp(eff, "Bypass") == 0 || bof_sicmp(eff, "Unrestricted") == 0) {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] Effective PowerShell ExecutionPolicy = %s (any script runs)\n", eff);
        } else if (bof_sicmp(eff, "Restricted") == 0 || bof_sicmp(eff, "AllSigned") == 0
                   || bof_sicmp(eff, "RemoteSigned") == 0) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] Effective PowerShell ExecutionPolicy = %s\n", eff);
        } else {
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] Effective PowerShell ExecutionPolicy = %s (unrecognized)\n", eff);
        }
    }

    /* ---------------- SmartScreen ---------------- */
    BeaconPrintf(CALLBACK_OUTPUT, "\n-- SmartScreen --\n");
    {
        int pol_present = 0, pol_enabled = 0;
        int exp_present = 0, exp_enabled = 0;
        char level[64];
        int  has_level = 0;
        int  eff_present = 0, eff_enabled = 0;

        df_flag(HKEY_LOCAL_MACHINE, SS_POL, "EnableSmartScreen", &pol_present, &pol_enabled);
        df_flag(HKEY_LOCAL_MACHINE, EXPLORER, "EnableSmartScreen", &exp_present, &exp_enabled);

        if (pol_present) {
            eff_present = 1;
            eff_enabled = pol_enabled;
        } else if (exp_present) {
            eff_present = 1;
            eff_enabled = exp_enabled;
        }

        if (eff_present && eff_enabled) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] SmartScreen enabled (%s)\n",
                         pol_present ? "policy" : "Explorer preference");
        } else if (eff_present) {
            n_warn++;
            BeaconPrintf(CALLBACK_OUTPUT, "[WARN] SmartScreen disabled (%s EnableSmartScreen = 0)\n",
                         pol_present ? "policy" : "Explorer");
        } else {
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] SmartScreen EnableSmartScreen not set in registry (default: on for Windows 8.1+)\n");
        }

        level[0] = 0;
        if (df_sz(HKEY_LOCAL_MACHINE, SS_POL, "ShellSmartScreenLevel", level, sizeof(level))) {
            has_level = 1;
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] SmartScreen policy ShellSmartScreenLevel = %s\n", level);
        } else if (df_sz(HKEY_LOCAL_MACHINE, EXPLORER, "ShellSmartScreenLevel", level, sizeof(level))) {
            has_level = 1;
            n_info++;
            BeaconPrintf(CALLBACK_OUTPUT, "[INFO] SmartScreen ShellSmartScreenLevel = %s\n", level);
        }
        if (has_level && bof_sicmp(level, "Block") == 0) {
            n_ok++;
            BeaconPrintf(CALLBACK_OUTPUT, "[ OK ] SmartScreen level = Block (blocks unverified apps)\n");
        }
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] Summary: %d OK, %d WARN, %d INFO - read-only registry audit, nothing changed\n",
                 n_ok, n_warn, n_info);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] Note: live service state (Defender/MPSSVC) is not queried; unreadable keys are skipped\n");
}
