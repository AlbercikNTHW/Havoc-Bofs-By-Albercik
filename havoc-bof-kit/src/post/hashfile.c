/*
 * hashfile - compute MD5 / SHA-1 / SHA-256 / SHA-512 of a file (CryptoAPI).
 *
 * Usage:
 *   hashfile <path> [md5|sha1|sha256|sha512]
 *
 * Default algorithm is sha256.  The file is streamed through a 64 KB heap
 * buffer, so large files do not need to fit in memory.  Uses the Microsoft
 * Enhanced RSA and AES provider with CRYPT_VERIFYCONTEXT (no key container).
 *
 * Example:
 *   hashfile C:\Windows\System32\ntds.dit sha256
 *   hashfile "C:\Users\alber\Desktop\dump.zip" md5
 */
#include <windows.h>
#include "beacon.h"
#include <wincrypt.h>
#include "bofcommon.h"

#ifndef PROV_RSA_AES
#define PROV_RSA_AES 24
#endif
#ifndef CRYPT_VERIFYCONTEXT
#define CRYPT_VERIFYCONTEXT 0xF0000000u
#endif
#ifndef MS_ENH_RSA_AES_PROV
#define MS_ENH_RSA_AES_PROV "Microsoft Enhanced RSA and AES Cryptographic Provider"
#endif
#ifndef CALG_MD5
#define CALG_MD5 0x00008003u
#endif
#ifndef CALG_SHA1
#define CALG_SHA1 0x00008004u
#endif
#ifndef CALG_SHA_256
#define CALG_SHA_256 0x0000800Cu
#endif
#ifndef CALG_SHA_512
#define CALG_SHA_512 0x0000800Eu
#endif

#define HASH_CHUNK 65536

WINADVAPI BOOL WINAPI ADVAPI32$CryptAcquireContextA(HCRYPTPROV *phProv, LPCSTR szContainer, LPCSTR szProvider, DWORD dwProvType, DWORD dwFlags);
WINADVAPI BOOL WINAPI ADVAPI32$CryptReleaseContext(HCRYPTPROV hProv, DWORD dwFlags);
WINADVAPI BOOL WINAPI ADVAPI32$CryptCreateHash(HCRYPTPROV hProv, ALG_ID Algid, HCRYPTKEY hKey, DWORD dwFlags, HCRYPTHASH *phHash);
WINADVAPI BOOL WINAPI ADVAPI32$CryptHashData(HCRYPTHASH hHash, const BYTE *pbData, DWORD dwDataLen, DWORD dwFlags);
WINADVAPI BOOL WINAPI ADVAPI32$CryptGetHashParam(HCRYPTHASH hHash, DWORD dwParam, BYTE *pbData, DWORD *pdwDataLen, DWORD dwFlags);
WINADVAPI BOOL WINAPI ADVAPI32$CryptDestroyHash(HCRYPTHASH hHash);

WINBASEAPI HANDLE WINAPI KERNEL32$CreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile);
WINBASEAPI BOOL WINAPI KERNEL32$GetFileSizeEx(HANDLE hFile, PLARGE_INTEGER lpFileSize);
WINBASEAPI BOOL WINAPI KERNEL32$ReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead, LPDWORD lpNumberOfBytesRead, LPOVERLAPPED lpOverlapped);
WINBASEAPI BOOL WINAPI KERNEL32$CloseHandle(HANDLE hObject);
WINBASEAPI DWORD WINAPI KERNEL32$GetLastError(VOID);
WINBASEAPI HANDLE WINAPI KERNEL32$GetProcessHeap(VOID);
WINBASEAPI LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
WINBASEAPI WINBOOL WINAPI KERNEL32$HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);

typedef struct {
    const char *name;
    ALG_ID      alg;
    DWORD       bytes;
} HASH_ALG;

static const HASH_ALG g_algs[] = {
    { "md5",    CALG_MD5,     16 },
    { "sha1",   CALG_SHA1,    20 },
    { "sha256", CALG_SHA_256, 32 },
    { "sha512", CALG_SHA_512, 64 },
};

static const HASH_ALG *pick_alg(const char *name)
{
    size_t i;
    if (!name || !name[0]) {
        return &g_algs[2];
    }
    for (i = 0; i < sizeof(g_algs) / sizeof(g_algs[0]); i++) {
        if (bof_sicmp(name, g_algs[i].name) == 0) {
            return &g_algs[i];
        }
    }
    if (bof_sicmp(name, "sha-1") == 0) {
        return &g_algs[1];
    }
    if (bof_sicmp(name, "sha-256") == 0) {
        return &g_algs[2];
    }
    if (bof_sicmp(name, "sha-512") == 0) {
        return &g_algs[3];
    }
    return NULL;
}

void go(char *args, int len)
{
    char           *path;
    char           *alg_s;
    const HASH_ALG *alg;
    HANDLE          hFile = INVALID_HANDLE_VALUE;
    HCRYPTPROV      hProv = 0;
    HCRYPTHASH      hHash = 0;
    BYTE           *buf = NULL;
    HANDLE          heap;
    LARGE_INTEGER   fsize;
    ULONGLONG       total = 0;
    BYTE            digest[64];
    DWORD           dlen;
    char            hex[2 * 64 + 1];
    DWORD           i;
    int             ok = 0;

    ba_init(args, len);
    path = ba_str();
    alg_s = ba_str();

    if (!path || !path[0]) {
        BeaconPrintf(CALLBACK_OUTPUT, "Usage: hashfile <path> [md5|sha1|sha256|sha512]\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  default algorithm: sha256\n");
        return;
    }

    alg = pick_alg(alg_s);
    if (!alg) {
        BeaconPrintf(CALLBACK_ERROR, "[-] Unsupported algorithm: %s (use md5, sha1, sha256 or sha512)\n", alg_s);
        return;
    }

    hFile = KERNEL32$CreateFileA(path, GENERIC_READ,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        BeaconPrintf(CALLBACK_ERROR, "[-] CreateFile(%s) failed: %lu\n", path, KERNEL32$GetLastError());
        return;
    }

    bof_zero(&fsize, sizeof(fsize));
    if (!KERNEL32$GetFileSizeEx(hFile, &fsize)) {
        BeaconPrintf(CALLBACK_ERROR, "[-] GetFileSizeEx failed: %lu\n", KERNEL32$GetLastError());
        KERNEL32$CloseHandle(hFile);
        return;
    }
    if (fsize.HighPart != 0 || fsize.LowPart == 0xFFFFFFFFu) {
        /* Not an error: just print size via streamed counter. */
    }

    heap = KERNEL32$GetProcessHeap();
    buf = (BYTE *)KERNEL32$HeapAlloc(heap, 0, HASH_CHUNK);
    if (!buf) {
        BeaconPrintf(CALLBACK_ERROR, "[-] HeapAlloc(%u) failed\n", HASH_CHUNK);
        goto cleanup;
    }

    if (!ADVAPI32$CryptAcquireContextA(&hProv, NULL, MS_ENH_RSA_AES_PROV, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        BeaconPrintf(CALLBACK_ERROR, "[-] CryptAcquireContext failed: %lu\n", KERNEL32$GetLastError());
        goto cleanup;
    }
    if (!ADVAPI32$CryptCreateHash(hProv, alg->alg, 0, 0, &hHash)) {
        BeaconPrintf(CALLBACK_ERROR, "[-] CryptCreateHash failed: %lu\n", KERNEL32$GetLastError());
        goto cleanup;
    }

    for (;;) {
        DWORD got = 0;
        if (!KERNEL32$ReadFile(hFile, buf, HASH_CHUNK, &got, NULL)) {
            BeaconPrintf(CALLBACK_ERROR, "[-] ReadFile failed at offset %I64u: %lu\n", total, KERNEL32$GetLastError());
            goto cleanup;
        }
        if (got == 0) {
            break;
        }
        if (!ADVAPI32$CryptHashData(hHash, buf, got, 0)) {
            BeaconPrintf(CALLBACK_ERROR, "[-] CryptHashData failed: %lu\n", KERNEL32$GetLastError());
            goto cleanup;
        }
        total += got;
    }

    dlen = sizeof(digest);
    bof_zero(digest, sizeof(digest));
    if (!ADVAPI32$CryptGetHashParam(hHash, HP_HASHVAL, digest, &dlen, 0)) {
        BeaconPrintf(CALLBACK_ERROR, "[-] CryptGetHashParam failed: %lu\n", KERNEL32$GetLastError());
        goto cleanup;
    }
    if (dlen > alg->bytes) {
        dlen = alg->bytes;
    }
    {
        static const char hexd[] = "0123456789abcdef";
        for (i = 0; i < dlen; i++) {
            hex[i * 2]     = hexd[(digest[i] >> 4) & 0x0f];
            hex[i * 2 + 1] = hexd[digest[i] & 0x0f];
        }
        hex[dlen * 2] = 0;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[+] %s (%s)\n", path, alg->name);
    BeaconPrintf(CALLBACK_OUTPUT, "    size : %I64u bytes\n", total);
    BeaconPrintf(CALLBACK_OUTPUT, "    hash : %s\n", hex);
    ok = 1;

cleanup:
    if (hHash) {
        ADVAPI32$CryptDestroyHash(hHash);
    }
    if (hProv) {
        ADVAPI32$CryptReleaseContext(hProv, 0);
    }
    if (buf) {
        KERNEL32$HeapFree(heap, 0, buf);
    }
    if (hFile != INVALID_HANDLE_VALUE) {
        KERNEL32$CloseHandle(hFile);
    }
    if (!ok) {
        BeaconPrintf(CALLBACK_OUTPUT, "[-] Hashing did not complete for %s\n", path);
    }
}
