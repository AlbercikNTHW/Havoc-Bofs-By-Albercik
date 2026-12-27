/*
 * localadmins - enumerate members of a local group, default Administrators.
 *
 * Usage:
 *   localadmins                       local Administrators
 *   localadmins <host>                remote Administrators
 *   localadmins <host> <group>        remote group (e.g. "Remote Desktop Users")
 *   localadmins . "Backup Operators"  local group
 *
 * Uses NetLocalGroupGetMembers (level 0 = SIDs), then resolves each SID with
 * LookupAccountSid and prints account type + SID string.  When no group is
 * given, the default Administrators alias is tried under its localized
 * names (Administrators, Administratorzy, Administrateurs, ...) so the BOF
 * also works on non-English Windows.  Remote enumeration normally requires
 * administrator rights on the target; local enumeration works for any user.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define LA_MAX_PREFERRED_LENGTH ((DWORD)0xFFFFFFFF)
#define LA_ERROR_MORE_DATA      234
#define LA_NERR_SUCCESS         0
#define LA_ERROR_NO_SUCH_ALIAS  1376
#define LA_NERR_GROUP_NOT_FOUND 2220

typedef struct {
    PSID sid;
} BOF_LOCALGROUP_MEMBERS_INFO_0;

WINBASEAPI DWORD WINAPI NETAPI32$NetLocalGroupGetMembers(LPCWSTR servername, LPCWSTR localgroupname, DWORD level, LPBYTE *bufptr, DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, PDWORD_PTR resumehandle);
WINBASEAPI DWORD WINAPI NETAPI32$NetApiBufferFree(LPVOID Buffer);
WINBASEAPI WINBOOL WINAPI ADVAPI32$LookupAccountSidW(LPCWSTR lpSystemName, PSID lpSid, LPWSTR lpName, LPDWORD cchName, LPWSTR lpReferencedDomainName, LPDWORD cchReferencedDomainName, PSID_NAME_USE peUse);
WINBASEAPI WINBOOL WINAPI ADVAPI32$ConvertSidToStringSidW(PSID Sid, LPWSTR *StringSid);
WINBASEAPI HLOCAL WINAPI KERNEL32$LocalFree(HLOCAL hMem);
WINBASEAPI DWORD WINAPI KERNEL32$GetLastError(VOID);

static const char *sid_type_name(int use)
{
    switch (use) {
    case 1: return "user";
    case 2: return "group";
    case 3: return "domain";
    case 4: return "alias";
    case 5: return "well-known";
    case 6: return "deleted";
    case 7: return "invalid";
    case 9: return "computer";
    case 10: return "label";
    case 11: return "logon-session";
    default: return "unknown";
    }
}

/* Print one group; returns 1 if the group exists (even when empty). */
static int dump_group(LPCWSTR srv, LPCWSTR srv_lookup, LPCWSTR group_wide, const char *label)
{
    ULONG_PTR resume = 0;
    DWORD status = 0;
    int printed_header = 0;
    int total_members = 0;
    char group_a[160];

    bof_w2a(group_wide, group_a, sizeof(group_a));

    for (;;) {
        LPBYTE buf = NULL;
        DWORD  read = 0, total = 0;

        status = NETAPI32$NetLocalGroupGetMembers(srv, group_wide, 0, &buf,
                                                  LA_MAX_PREFERRED_LENGTH, &read, &total, &resume);
        if (!printed_header) {
            if (status != LA_NERR_SUCCESS && status != LA_ERROR_MORE_DATA) {
                if (buf) {
                    NETAPI32$NetApiBufferFree(buf);
                }
                return 0;
            }
            BeaconPrintf(CALLBACK_OUTPUT, "\n=== Local group \"%s\" on %s (about %lu member(s)) ===\n",
                         group_a, label, (unsigned long)total);
            BeaconPrintf(CALLBACK_OUTPUT, "%-44s %-12s %s\n", "ACCOUNT", "TYPE", "SID");
            BeaconPrintf(CALLBACK_OUTPUT, "%-44s %-12s %s\n",
                         "--------------------------------------------", "------------",
                         "----------------------------------------");
            printed_header = 1;
        }

        if (buf) {
            BOF_LOCALGROUP_MEMBERS_INFO_0 *info = (BOF_LOCALGROUP_MEMBERS_INFO_0 *)buf;
            for (DWORD i = 0; i < read; i++) {
                PSID sid = info[i].sid;
                LPWSTR sid_w = NULL;
                WCHAR name_w[256];
                WCHAR dom_w[256];
                DWORD cch_name = 256;
                DWORD cch_dom = 256;
                int use = 0;
                char sid_a[160];
                char name_a[260];
                char dom_a[260];
                char account[560];

                if (!sid) {
                    continue;
                }
                sid_a[0] = 0;
                if (ADVAPI32$ConvertSidToStringSidW(sid, &sid_w) && sid_w) {
                    bof_w2a(sid_w, sid_a, sizeof(sid_a));
                    KERNEL32$LocalFree(sid_w);
                }
                name_w[0] = 0;
                dom_w[0] = 0;
                if (ADVAPI32$LookupAccountSidW(srv_lookup, sid, name_w, &cch_name,
                                               dom_w, &cch_dom, (PSID_NAME_USE)&use)) {
                    bof_w2a(dom_w, dom_a, sizeof(dom_a));
                    bof_w2a(name_w, name_a, sizeof(name_a));
                    if (dom_a[0]) {
                        bof_scpy(account, sizeof(account), dom_a);
                        bof_scat(account, sizeof(account), "\\");
                        bof_scat(account, sizeof(account), name_a);
                    } else {
                        bof_scpy(account, sizeof(account), name_a);
                    }
                } else {
                    bof_scpy(account, sizeof(account), "(unresolved)");
                    use = 0;
                }
                BeaconPrintf(CALLBACK_OUTPUT, "%-44.44s %-12s %s\n", account, sid_type_name(use), sid_a);
                total_members++;
            }
            NETAPI32$NetApiBufferFree(buf);
        }

        if (status == LA_NERR_SUCCESS) {
            break;
        }
        if (status != LA_ERROR_MORE_DATA) {
            BeaconPrintf(CALLBACK_ERROR, "[-] NetLocalGroupGetMembers failed: %lu (0x%lx)%s\n",
                         (unsigned long)status, (unsigned long)status,
                         status == ERROR_ACCESS_DENIED ? " - access denied" : "");
            break;
        }
        /* ERROR_MORE_DATA: keep the entries already printed and continue */
    }
    if (printed_header) {
        BeaconPrintf(CALLBACK_OUTPUT, "[*] %d member(s) listed for \"%s\"\n", total_members, group_a);
    }
    return printed_header;
}

void go(char *args, int len)
{
    char   *host;
    char   *group;
    char    ansi[280];
    char    label[300];
    WCHAR   server[300];
    LPCWSTR srv = NULL;
    WCHAR   group_w[160];
    int     ok = 0;
    DWORD   last_status = 0;

    static const char *default_groups[] = {
        "Administrators", "Administratorzy", "Administrateurs",
        "Administratoren", "Administradores", "Amministratori",
        "Beheerders", "Administrat\xc3\xb6rer", "Administratorer",
        "\xd0\x90\xd0\xb4\xd0\xbc\xd0\xb8\xd0\xbd\xd0\xb8\xd1\x81\xd1\x82\xd1\x80\xd0\xb0\xd1\x82\xd0\xbe\xd1\x80\xd1\x8b"
    };

    ba_init(args, len);
    host = ba_str();
    group = ba_str();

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

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] localadmins: target %s\n", label);

    if (group && group[0]) {
        bof_a2w(group, group_w, sizeof(group_w) / sizeof(group_w[0]));
        ok = dump_group(srv, srv, group_w, label);
        if (!ok) {
            BeaconPrintf(CALLBACK_ERROR, "[-] group \"%s\" not found or not accessible on %s\n", group, label);
        }
        return;
    }

    /* Try the localized names of the built-in Administrators alias (RID 544). */
    for (size_t i = 0; i < sizeof(default_groups) / sizeof(default_groups[0]); i++) {
        /* skip duplicate spelling (kept list simple) */
        int dup = 0;
        for (size_t j = 0; j < i; j++) {
            if (bof_scmp(default_groups[i], default_groups[j]) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup) {
            continue;
        }
        bof_a2w(default_groups[i], group_w, sizeof(group_w) / sizeof(group_w[0]));
        /* Probe existence with a cheap call first? dump_group returns 0 when
         * it does not exist and prints nothing, so just call it. */
        {
            LPBYTE probe = NULL;
            DWORD  read = 0, total = 0;
            ULONG_PTR resume = 0;
            last_status = NETAPI32$NetLocalGroupGetMembers(srv, group_w, 0, &probe,
                                                           LA_MAX_PREFERRED_LENGTH, &read, &total, &resume);
            if (probe) {
                NETAPI32$NetApiBufferFree(probe);
            }
            if (last_status == LA_NERR_SUCCESS || last_status == LA_ERROR_MORE_DATA) {
                ok = dump_group(srv, srv, group_w, label);
                break;
            }
            if (last_status == ERROR_ACCESS_DENIED) {
                break;
            }
            if (last_status != LA_ERROR_NO_SUCH_ALIAS && last_status != LA_NERR_GROUP_NOT_FOUND) {
                /* unexpected error: report it, but still try other spellings */
            }
        }
    }
    if (!ok) {
        BeaconPrintf(CALLBACK_ERROR, "[-] could not open the Administrators group on %s: %lu (0x%lx)%s\n",
                     label, (unsigned long)last_status, (unsigned long)last_status,
                     last_status == ERROR_ACCESS_DENIED ? " - access denied (admin rights required on remote hosts)" : "");
        BeaconPrintf(CALLBACK_OUTPUT, "[*] Tip: pass the localized group name explicitly, e.g. localadmins %s \"Administratorzy\"\n",
                     (host && host[0]) ? host : ".");
    }
}
