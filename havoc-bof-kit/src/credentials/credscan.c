/*
 * credscan - metadata-only sweep for credential artifacts on disk.
 *
 * Usage:
 *   credscan                        scan C:\Users, depth 5 (defaults)
 *   credscan <path> [maxdepth]      e.g. credscan C:\Users\alber 6
 *
 * WHAT IT DOES: recursively lists files whose *names* match a curated list
 * of credential-related artifacts and tags each hit with a category:
 *   SSH key        id_rsa, id_dsa, id_ecdsa, id_ed25519 (not *.pub)
 *   KeePass        *.kdbx, *.kdb
 *   PasswordSafe   *.psafe3
 *   PuTTY key      *.ppk
 *   VPN config     *.ovpn
 *   Key/cert       *.p12, *.pfx, *.pem, *.key, *.jks, *.keystore
 *   Cloud/CLI      .npmrc, .pypirc, .netrc, _netrc, .git-credentials,
 *                  .htpasswd, credentials(.db/.json), accessTokens.json,
 *                  azureProfile.json, application_default_credentials.json,
 *                  .aws\credentials, .kube\config, .docker\config.json,
 *                  client_secret*.json
 *   Dotenv         .env
 *   Unattend       unattend.xml, autounattend.xml, sysprep.xml/.inf
 *   PS history     ConsoleHost_history.txt
 *   App creds      winscp.ini, filezilla.xml, recentservers.xml,
 *                  sitemanager.xml
 *
 * WHAT IT DOES NOT DO: it never opens, reads, decrypts or exfiltrates the
 * matched files.  Only directory entries are read: name, size, mtime.
 * The goal is to show where credential material is stored so it can be
 * protected, rotated or moved into a vault.  Reparse points (junctions and
 * symlinks) are not followed; cache/build directories are skipped for
 * speed.  Results are capped at 300 hits, 8000 directories, depth 0..12.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define CS_MAX_RESULTS 300
#define CS_MAX_DEPTH   12
#define CS_MAX_DIRS    8000

WINBASEAPI HANDLE WINAPI KERNEL32$FindFirstFileA(LPCSTR lpFileName, LPWIN32_FIND_DATAA lpFindFileData);
WINBASEAPI WINBOOL WINAPI KERNEL32$FindNextFileA(HANDLE hFindFile, LPWIN32_FIND_DATAA lpFindFileData);
WINBASEAPI WINBOOL WINAPI KERNEL32$FindClose(HANDLE hFindFile);
WINBASEAPI BOOL WINAPI KERNEL32$FileTimeToLocalFileTime(const FILETIME *lpFileTime, LPFILETIME lpLocalFileTime);
WINBASEAPI BOOL WINAPI KERNEL32$FileTimeToSystemTime(const FILETIME *lpFileTime, LPSYSTEMTIME lpSystemTime);
WINBASEAPI DWORD WINAPI KERNEL32$GetFileAttributesA(LPCSTR lpFileName);
WINBASEAPI DWORD WINAPI KERNEL32$GetLastError(VOID);

typedef struct {
    int maxdepth;
    int files;
    int dirs;
    int found;
    int truncated;
} CS_CTX;

static int cs_ends_with_ci(const char *s, const char *suffix)
{
    size_t ls = bof_slen(s);
    size_t lf = bof_slen(suffix);
    if (lf > ls) {
        return 0;
    }
    return bof_sicmp(s + ls - lf, suffix) == 0;
}

static int cs_starts_with_ci(const char *s, const char *prefix)
{
    size_t lf = bof_slen(prefix);
    return bof_sicmpn(s, prefix, lf) == 0;
}

/* Classify a file name; returns category label or NULL when not interesting. */
static const char *cs_category(const char *path, const char *name)
{
    /* --- SSH private keys --- */
    if (!cs_ends_with_ci(name, ".pub")
        && (cs_starts_with_ci(name, "id_rsa")
            || cs_starts_with_ci(name, "id_dsa")
            || cs_starts_with_ci(name, "id_ecdsa")
            || cs_starts_with_ci(name, "id_ed25519"))) {
        return "SSH key";
    }

    /* --- well-known vault / key / config file names --- */
    if (bof_sicmp(name, ".npmrc") == 0
        || bof_sicmp(name, ".pypirc") == 0
        || bof_sicmp(name, ".netrc") == 0
        || bof_sicmp(name, "_netrc") == 0
        || bof_sicmp(name, ".git-credentials") == 0
        || bof_sicmp(name, ".htpasswd") == 0
        || bof_sicmp(name, "credentials.db") == 0
        || bof_sicmp(name, "credentials.json") == 0
        || bof_sicmp(name, "accesstokens.json") == 0
        || bof_sicmp(name, "azureprofile.json") == 0
        || bof_sicmp(name, "application_default_credentials.json") == 0) {
        return "Cloud/CLI";
    }
    if (bof_sicmp(name, ".env") == 0) {
        return "Dotenv";
    }
    if (bof_sicmp(name, "unattend.xml") == 0
        || bof_sicmp(name, "autounattend.xml") == 0
        || bof_sicmp(name, "sysprep.xml") == 0
        || bof_sicmp(name, "sysprep.inf") == 0) {
        return "Unattend";
    }
    if (bof_sicmp(name, "ConsoleHost_history.txt") == 0) {
        return "PS history";
    }
    if (bof_sicmp(name, "winscp.ini") == 0
        || bof_sicmp(name, "filezilla.xml") == 0
        || bof_sicmp(name, "recentservers.xml") == 0
        || bof_sicmp(name, "sitemanager.xml") == 0) {
        return "App creds";
    }
    if (cs_starts_with_ci(name, "client_secret") && cs_ends_with_ci(name, ".json")) {
        return "OAuth secret";
    }

    /* --- path-qualified cloud/CLI config files --- */
    if (cs_ends_with_ci(path, "\\.aws\\credentials")
        || cs_ends_with_ci(path, "\\.kube\\config")
        || cs_ends_with_ci(path, "\\.docker\\config.json")) {
        return "Cloud/CLI";
    }

    /* --- extensions --- */
    if (cs_ends_with_ci(name, ".kdbx") || cs_ends_with_ci(name, ".kdb")) {
        return "KeePass";
    }
    if (cs_ends_with_ci(name, ".psafe3")) {
        return "PasswordSafe";
    }
    if (cs_ends_with_ci(name, ".ppk")) {
        return "PuTTY key";
    }
    if (cs_ends_with_ci(name, ".ovpn")) {
        return "VPN config";
    }
    if (cs_ends_with_ci(name, ".p12") || cs_ends_with_ci(name, ".pfx")
        || cs_ends_with_ci(name, ".pem") || cs_ends_with_ci(name, ".key")
        || cs_ends_with_ci(name, ".jks") || cs_ends_with_ci(name, ".keystore")) {
        return "Key/cert";
    }
    return NULL;
}

static int cs_skip_dir(const char *name)
{
    static const char *skip[] = {
        "$Recycle.Bin", "System Volume Information", "WinSxS",
        ".git", "node_modules", "Cache", "Code Cache", "GPUCache",
        "INetCache", "Service Worker"
    };
    size_t i;

    for (i = 0; i < sizeof(skip) / sizeof(skip[0]); i++) {
        if (bof_sicmp(name, skip[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static void cs_join(char *out, size_t cap, const char *dir, const char *name)
{
    size_t n;

    bof_scpy(out, cap, dir);
    n = bof_slen(out);
    if (n > 0 && out[n - 1] != '\\' && out[n - 1] != '/') {
        bof_scat(out, cap, "\\");
    }
    bof_scat(out, cap, name);
}

static void cs_print_hit(CS_CTX *c, const char *dir, const WIN32_FIND_DATAA *fd, const char *cat)
{
    FILETIME local_ft;
    SYSTEMTIME st;
    ULONGLONG size;
    char full[1024];

    bof_zero(&st, sizeof(st));
    bof_zero(&local_ft, sizeof(local_ft));
    if (KERNEL32$FileTimeToLocalFileTime(&fd->ftLastWriteTime, &local_ft)
        && KERNEL32$FileTimeToSystemTime(&local_ft, &st)) {
        /* valid */
    } else {
        bof_zero(&st, sizeof(st));
    }

    size = ((ULONGLONG)fd->nFileSizeHigh << 32) | (ULONGLONG)fd->nFileSizeLow;
    cs_join(full, sizeof(full), dir, fd->cFileName);

    BeaconPrintf(CALLBACK_OUTPUT, "%8I64u  %04u-%02u-%02u %02u:%02u  %-13s %s\n",
                 size,
                 (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
                 (unsigned)st.wHour, (unsigned)st.wMinute,
                 cat, full);
    c->found++;
}

static void cs_walk(CS_CTX *c, const char *dir, int depth)
{
    WIN32_FIND_DATAA fd;
    char            search[1024];
    HANDLE          h;

    if (c->truncated || depth > c->maxdepth) {
        return;
    }
    if (c->dirs >= CS_MAX_DIRS) {
        c->truncated = 1;
        return;
    }
    c->dirs++;

    cs_join(search, sizeof(search), dir, "*");
    h = KERNEL32$FindFirstFileA(search, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        return;
    }

    do {
        char child[1024];

        if (bof_scmp(fd.cFileName, ".") == 0 || bof_scmp(fd.cFileName, "..") == 0) {
            continue;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (c->truncated || depth >= c->maxdepth) {
                continue;
            }
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                continue;
            }
            if (cs_skip_dir(fd.cFileName)) {
                continue;
            }
            cs_join(child, sizeof(child), dir, fd.cFileName);
            if (bof_slen(child) + 3 < sizeof(child)) {
                cs_walk(c, child, depth + 1);
            }
            continue;
        }

        c->files++;
        {
            char full[1024];
            const char *cat;

            /* Classify using the full path only where needed (cloud configs). */
            cs_join(full, sizeof(full), dir, fd.cFileName);
            cat = cs_category(full, fd.cFileName);
            if (cat) {
                if (c->found >= CS_MAX_RESULTS) {
                    c->truncated = 1;
                    break;
                }
                cs_print_hit(c, dir, &fd, cat);
            }
        }
    } while (KERNEL32$FindNextFileA(h, &fd));

    KERNEL32$FindClose(h);
}

void go(char *args, int len)
{
    CS_CTX ctx;
    char  *path;
    char  *depth_s;
    int    depth = 5;
    char   base[1024];

    ba_init(args, len);
    path = ba_str();
    depth_s = ba_str();

    if (path && path[0]) {
        bof_scpy(base, sizeof(base), path);
    } else {
        bof_scpy(base, sizeof(base), "C:\\Users");
    }
    {
        size_t n = bof_slen(base);
        while (n > 3 && (base[n - 1] == '\\' || base[n - 1] == '/')) {
            base[--n] = 0;
        }
    }

    if (depth_s && depth_s[0]) {
        const char *p = depth_s;
        int neg = 0, any = 0, v = 0;
        if (*p == '-') {
            neg = 1;
            p++;
        }
        while (*p >= '0' && *p <= '9') {
            v = v * 10 + (*p - '0');
            any = 1;
            p++;
        }
        if (any && *p == 0) {
            depth = neg ? -v : v;
        }
    }
    if (depth < 0) {
        depth = 0;
    }
    if (depth > CS_MAX_DEPTH) {
        depth = CS_MAX_DEPTH;
    }

    {
        DWORD attr = KERNEL32$GetFileAttributesA(base);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            BeaconPrintf(CALLBACK_ERROR, "[-] Cannot access %s: %lu\n", base, KERNEL32$GetLastError());
            return;
        }
        if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            BeaconPrintf(CALLBACK_ERROR, "[-] %s is not a directory\n", base);
            return;
        }
    }

    bof_zero(&ctx, sizeof(ctx));
    ctx.maxdepth = depth;

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] credscan: %s (maxdepth %d) - metadata only, files are NOT opened\n", base, depth);
    BeaconPrintf(CALLBACK_OUTPUT, "%8s  %-16s  %-13s %s\n", "SIZE", "MODIFIED", "CATEGORY", "PATH");
    BeaconPrintf(CALLBACK_OUTPUT, "%8s  %-16s  %-13s %s\n", "--------", "----------------", "-------------", "----");

    cs_walk(&ctx, base, 0);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d artifact(s) in %d dir(s), %d file(s) examined%s\n",
                 ctx.found, ctx.dirs, ctx.files,
                 ctx.truncated ? " - limit reached (results/dirs), narrow the path" : "");
    if (ctx.found == 0) {
        BeaconPrintf(CALLBACK_OUTPUT, "[*] nothing matched - try a deeper maxdepth or a user profile path\n");
    }
}
