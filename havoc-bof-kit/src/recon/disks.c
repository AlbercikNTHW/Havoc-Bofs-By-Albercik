/*
 * disks - list logical drives with type, filesystem, label, serial, capacity
 * and free space.
 *
 * Usage:
 *   disks
 *
 * Uses GetLogicalDriveStringsA, GetDriveTypeA, GetVolumeInformationA and
 * GetDiskFreeSpaceExA.  Works as any user.  Empty optical drives and
 * disconnected network drives are shown without volume details; the
 * FILE_READ_ONLY_VOLUME / FILE_VOLUME_IS_COMPRESSED / encryption-support
 * flags are decoded when available.  Useful for spotting BitLocker volumes,
 * removable media, mapped shares and data drives worth mounting.
 */
#include <windows.h>
#include "beacon.h"
#include "bofcommon.h"

#define DISK_MAX_DRIVES 64

WINBASEAPI DWORD WINAPI KERNEL32$GetLogicalDriveStringsA(DWORD nBufferLength, LPSTR lpBuffer);
WINBASEAPI UINT WINAPI KERNEL32$GetDriveTypeA(LPCSTR lpRootPathName);
WINBASEAPI WINBOOL WINAPI KERNEL32$GetVolumeInformationA(LPCSTR lpRootPathName, LPSTR lpVolumeNameBuffer, DWORD nVolumeNameSize, LPDWORD lpVolumeSerialNumber, LPDWORD lpMaximumComponentLength, LPDWORD lpFileSystemFlags, LPSTR lpFileSystemNameBuffer, DWORD nFileSystemNameSize);
WINBASEAPI WINBOOL WINAPI KERNEL32$GetDiskFreeSpaceExA(LPCSTR lpDirectoryName, PULARGE_INTEGER lpFreeBytesAvailableToCaller, PULARGE_INTEGER lpTotalNumberOfBytes, PULARGE_INTEGER lpTotalNumberOfFreeBytes);

static const char *disk_type_name(UINT t)
{
    switch (t) {
    case 0: return "Unknown";
    case 1: return "NoRoot";
    case 2: return "Removable";
    case 3: return "Fixed";
    case 4: return "Network";
    case 5: return "CD-ROM";
    case 6: return "RAMDisk";
    default: return "?";
    }
}

void go(char *args, int len)
{
    char roots[512];
    DWORD got;
    char *p;
    int count = 0;
    int shown = 0;

    (void)args;
    (void)len;

    bof_zero(roots, sizeof(roots));
    got = KERNEL32$GetLogicalDriveStringsA(sizeof(roots) - 1, roots);
    if (got == 0 || got >= sizeof(roots)) {
        BeaconPrintf(CALLBACK_ERROR, "[-] GetLogicalDriveStringsA failed\n");
        return;
    }

    /* first pass: count drive roots */
    p = roots;
    while (*p) {
        count++;
        p += bof_slen(p) + 1;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n=== Logical drives (%d) ===\n", count);

    p = roots;
    while (*p && shown < DISK_MAX_DRIVES) {
        char root[8];
        char vol[261];
        char fs[64];
        char fsflags[200];
        char serial[32];
        DWORD serial_no = 0;
        DWORD maxcomp = 0;
        DWORD flags = 0;
        UINT  dtype;
        BOOL  have_vol;
        ULARGE_INTEGER avail, total, free_total;

        bof_scpy(root, sizeof(root), p);
        dtype = KERNEL32$GetDriveTypeA(root);

        vol[0] = 0;
        fs[0] = 0;
        have_vol = KERNEL32$GetVolumeInformationA(root, vol, sizeof(vol), &serial_no,
                                                  &maxcomp, &flags, fs, sizeof(fs));

        if (have_vol) {
            static const char hex[] = "0123456789ABCDEF";
            int si = 0;
            si += 0;
            serial[si++] = hex[(serial_no >> 28) & 0xF];
            serial[si++] = hex[(serial_no >> 24) & 0xF];
            serial[si++] = hex[(serial_no >> 20) & 0xF];
            serial[si++] = hex[(serial_no >> 16) & 0xF];
            serial[si++] = '-';
            serial[si++] = hex[(serial_no >> 12) & 0xF];
            serial[si++] = hex[(serial_no >> 8) & 0xF];
            serial[si++] = hex[(serial_no >> 4) & 0xF];
            serial[si++] = hex[serial_no & 0xF];
            serial[si] = 0;
        } else {
            bof_scpy(serial, sizeof(serial), "-");
            bof_scpy(fs, sizeof(fs), "?");
        }

        fsflags[0] = 0;
        if (have_vol) {
            if (flags & 0x8000u) {
                bof_scat(fsflags, sizeof(fsflags), "compressed");
            }
            if (flags & 0x00080000u) {
                if (fsflags[0]) bof_scat(fsflags, sizeof(fsflags), ",");
                bof_scat(fsflags, sizeof(fsflags), "read-only");
            }
            if (flags & 0x00020000u) {
                if (fsflags[0]) bof_scat(fsflags, sizeof(fsflags), ",");
                bof_scat(fsflags, sizeof(fsflags), "encryption");
            }
            if (flags & 0x00040000u) {
                if (fsflags[0]) bof_scat(fsflags, sizeof(fsflags), ",");
                bof_scat(fsflags, sizeof(fsflags), "named-streams");
            }
            if (!fsflags[0]) {
                bof_scpy(fsflags, sizeof(fsflags), "-");
            }
        } else {
            bof_scpy(fsflags, sizeof(fsflags), "-");
        }

        BeaconPrintf(CALLBACK_OUTPUT, "\n[%s] %s  label=\"%s\"  serial=%s  flags=%s\n",
                     disk_type_name(dtype), fs, have_vol ? vol : "(n/a)", serial, fsflags);

        avail.QuadPart = 0;
        total.QuadPart = 0;
        free_total.QuadPart = 0;
        if (KERNEL32$GetDiskFreeSpaceExA(root, &avail, &total, &free_total) && total.QuadPart > 0) {
            unsigned long long total_gb = total.QuadPart >> 30;
            unsigned long long avail_gb = avail.QuadPart >> 30;
            unsigned int total_t = (unsigned int)(((total.QuadPart >> 20) & 0x3FFu) * 10u >> 10);
            unsigned int avail_t = (unsigned int)(((avail.QuadPart >> 20) & 0x3FFu) * 10u >> 10);
            unsigned long long pct = (avail.QuadPart * 100u) / total.QuadPart;

            BeaconPrintf(CALLBACK_OUTPUT, "    capacity: %I64u.%u GB   free: %I64u.%u GB (%I64u%%)\n",
                         total_gb, total_t, avail_gb, avail_t, pct);
        } else {
            BeaconPrintf(CALLBACK_OUTPUT, "    capacity: (not available - empty media or disconnected share)\n");
        }
        shown++;
        p += bof_slen(p) + 1;
    }
}
