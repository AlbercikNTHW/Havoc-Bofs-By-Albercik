/*
 * credman - metadata inventory of Windows Credential Manager vault entries.
 *
 * Usage:
 *   credman               list every stored credential in the current user's
 *                         vault (all types)
 *   credman <substring>   filter by target, username, comment or type name
 *
 * SECURITY / ETHICS: this BOF is deliberately metadata-only.  It calls
 * CredEnumerateA(CRED_ENUMERATE_ALL_CREDENTIALS) and prints target name,
 * type, username, persistence, LastWritten time, comment and blob length.
 * It never reads, decrypts or prints CredentialBlob - saved passwords,
 * certificates and tokens stay where they are.  The purpose is defensive
 * visibility: which saved credentials exist on a workstation and how old
 * they are.  CredEnumerateA returns the current logon session's vault and
 * normally works without elevation.
 */
#include <windows.h>
#include <wincred.h>
#include "beacon.h"
#include "bofcommon.h"

#ifndef CRED_ENUMERATE_ALL_CREDENTIALS
#define CRED_ENUMERATE_ALL_CREDENTIALS 0x1
#endif
#ifndef CRED_TYPE_GENERIC_CERTIFICATE
#define CRED_TYPE_GENERIC_CERTIFICATE 5
#endif
#ifndef CRED_TYPE_DOMAIN_EXTENDED
#define CRED_TYPE_DOMAIN_EXTENDED 6
#endif

WINBASEAPI WINBOOL WINAPI ADVAPI32$CredEnumerateA(LPCSTR Filter, DWORD Flags, DWORD *Count, PCREDENTIALA **Credential);
WINBASEAPI VOID WINAPI ADVAPI32$CredFree(PVOID Buffer);
WINBASEAPI BOOL WINAPI KERNEL32$FileTimeToLocalFileTime(const FILETIME *lpFileTime, LPFILETIME lpLocalFileTime);
WINBASEAPI BOOL WINAPI KERNEL32$FileTimeToSystemTime(const FILETIME *lpFileTime, LPSYSTEMTIME lpSystemTime);
WINBASEAPI DWORD WINAPI KERNEL32$GetLastError(VOID);

static const char *cm_type_name(DWORD type)
{
    switch (type) {
    case CRED_TYPE_GENERIC: return "Generic";
    case CRED_TYPE_DOMAIN_PASSWORD: return "DomainPassword";
    case CRED_TYPE_DOMAIN_CERTIFICATE: return "DomainCertificate";
    case CRED_TYPE_DOMAIN_VISIBLE_PASSWORD: return "DomainVisiblePassword";
    case CRED_TYPE_GENERIC_CERTIFICATE: return "GenericCertificate";
    case CRED_TYPE_DOMAIN_EXTENDED: return "DomainExtended";
    default:
        if (type >= 1000) {
            return "Generic(custom)";
        }
        return "Unknown";
    }
}

static const char *cm_persist_name(DWORD p)
{
    switch (p) {
    case CRED_PERSIST_SESSION: return "Session";
    case CRED_PERSIST_LOCAL_MACHINE: return "LocalMachine";
    case CRED_PERSIST_ENTERPRISE: return "Enterprise";
    case CRED_PERSIST_NONE: return "None";
    default: return "Unknown";
    }
}

void go(char *args, int len)
{
    char *filter;
    DWORD count = 0;
    PCREDENTIALA *creds = NULL;
    DWORD i;
    int shown = 0;
    DWORD err;

    ba_init(args, len);
    filter = ba_str();

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Credential Manager vault (metadata only%s%s) ===\n",
                 filter && filter[0] ? ", filter: " : "",
                 filter && filter[0] ? filter : "");

    if (!ADVAPI32$CredEnumerateA(NULL, CRED_ENUMERATE_ALL_CREDENTIALS, &count, &creds)) {
        err = KERNEL32$GetLastError();
        if (err == ERROR_NOT_FOUND) {
            BeaconPrintf(CALLBACK_OUTPUT, "[*] vault is empty - no stored credentials for this logon session\n");
        } else {
            BeaconPrintf(CALLBACK_ERROR, "[-] CredEnumerateA failed: %lu (0x%lx)\n",
                         (unsigned long)err, (unsigned long)err);
        }
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "%-28s %-8s %-20s %-13s %-7s %-19s %s\n",
                 "TARGET", "TYPE", "USERNAME", "PERSIST", "BLOB", "WRITTEN (local)", "COMMENT");
    BeaconPrintf(CALLBACK_OUTPUT, "%-28s %-8s %-20s %-13s %-7s %-19s %s\n",
                 "----------------------------", "--------", "--------------------",
                 "-------------", "-------", "-------------------", "-------");

    for (i = 0; i < count; i++) {
        CREDENTIALA *c = creds[i];
        const char *type;
        const char *persist;
        FILETIME local_ft;
        SYSTEMTIME st;
        char when[32];
        const char *target;
        const char *user;
        const char *comment;

        if (!c) {
            continue;
        }
        type = cm_type_name(c->Type);
        persist = cm_persist_name(c->Persist);
        target = c->TargetName ? c->TargetName : "";
        user = c->UserName ? c->UserName : "";
        comment = c->Comment ? c->Comment : "";

        if (filter && filter[0]
            && !bof_contains_ci(target, filter)
            && !bof_contains_ci(user, filter)
            && !bof_contains_ci(comment, filter)
            && !bof_contains_ci(type, filter)) {
            continue;
        }

        bof_zero(&st, sizeof(st));
        bof_zero(&local_ft, sizeof(local_ft));
        if (KERNEL32$FileTimeToLocalFileTime(&c->LastWritten, &local_ft)
            && KERNEL32$FileTimeToSystemTime(&local_ft, &st)) {
            /* valid st */
        } else {
            bof_zero(&st, sizeof(st));
        }
        if (st.wYear) {
            /* format YYYY-MM-DD HH:MM:SS without libc */
            when[0]  = (char)('0' + (st.wYear / 1000) % 10);
            when[1]  = (char)('0' + (st.wYear / 100) % 10);
            when[2]  = (char)('0' + (st.wYear / 10) % 10);
            when[3]  = (char)('0' + st.wYear % 10);
            when[4]  = '-';
            when[5]  = (char)('0' + st.wMonth / 10);
            when[6]  = (char)('0' + st.wMonth % 10);
            when[7]  = '-';
            when[8]  = (char)('0' + st.wDay / 10);
            when[9]  = (char)('0' + st.wDay % 10);
            when[10] = ' ';
            when[11] = (char)('0' + st.wHour / 10);
            when[12] = (char)('0' + st.wHour % 10);
            when[13] = ':';
            when[14] = (char)('0' + st.wMinute / 10);
            when[15] = (char)('0' + st.wMinute % 10);
            when[16] = ':';
            when[17] = (char)('0' + st.wSecond / 10);
            when[18] = (char)('0' + st.wSecond % 10);
            when[19] = 0;
        } else {
            bof_scpy(when, sizeof(when), "?");
        }

        BeaconPrintf(CALLBACK_OUTPUT, "%-28.28s %-8.8s %-20.20s %-13.13s %6luB %-19s %s\n",
                     target, type, user, persist, (unsigned long)c->CredentialBlobSize, when, comment);
        shown++;
    }

    if (shown == 0) {
        BeaconPrintf(CALLBACK_OUTPUT, "(no matching credentials; %lu in vault)\n", (unsigned long)count);
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[*] %d of %lu credential(s) shown - blob contents intentionally NOT read\n",
                 shown, (unsigned long)count);

    ADVAPI32$CredFree(creds);
}
