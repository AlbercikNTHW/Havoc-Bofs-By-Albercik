"""
bofkit.py - Havoc Python module for havoc-bof-kit.

Registers one operator command per BOF and sends arguments in the packed
format Havoc's Demon expects: <u32 total_size> followed by length-prefixed
NUL-terminated strings.  bofcommon.h also accepts raw console arguments, so
`inline-execute` works for zero-argument BOFs without this module; use this
module for BOFs with arguments, because some Havoc client builds mis-join
raw `inline-execute` console arguments before sending them.

Install:
    1. Build the BOFs:  make  (in the repository root)
    2. Copy or symlink the dist/ directory somewhere persistent, e.g.:
           sudo mkdir -p /opt/havoc-bof-kit
           sudo cp -r dist /opt/havoc-bof-kit/dist
       or point BOFKIT_DIR at your checkout's dist/ directory.
    3. Add this file to `[scripts] files = [...]` in Havoc's config.toml, e.g.
           "/path/to/havoc-bof-kit/havoc/bofkit.py",
    4. Restart the Havoc client.

    POST        sitrep, psx, ports, shares, privs, svc, winlist, regq,
                findfile, hashfile, sessions, autoruns, schtasks, env,
                patches
    RECON       portscan, arp, hostinfo, localadmins, netusers, disks,
                software, drivers, netcfg, dnsq, banner, bigfiles,
                defenses
    CREDENTIALS credman, credscan, credposture, passwordpolicy
                (metadata / hygiene only)

The module reads os.environ["BOFKIT_DIR"] at command dispatch time, defaulting
to /opt/havoc-bof-kit/dist, because Havoc resolves relative paths against its
working directory rather than the script location.
"""

import os
import struct

from havoc import Demon, RegisterCommand

DEFAULT_BOF_DIR = "/opt/havoc-bof-kit/dist"


def _bof_dir():
    return os.environ.get("BOFKIT_DIR", DEFAULT_BOF_DIR)


def _pack_str(value):
    raw = ("" if value is None else str(value)).encode("utf-8", "replace") + b"\x00"
    return struct.pack("<I", len(raw)) + raw


def _pack(*values):
    """Havoc Packer-compatible buffer: 4-byte total size + length-prefixed strings."""
    body = b"".join(_pack_str(v) for v in values)
    return struct.pack("<I", len(body)) + body


def _clean(value):
    """Strip one layer of surrounding single/double quotes from a console token."""
    if value is None:
        return ""
    value = str(value)
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _join_clean(params):
    return " ".join(_clean(p) for p in params).strip()


def _run(demon_id, task_message, bof_name, packed):
    demon = Demon(demon_id)
    task_id = demon.ConsoleWrite(demon.CONSOLE_TASK, task_message)

    arch = getattr(demon, "ProcessArch", "x64")
    if arch != "x64":
        demon.ConsoleWrite(
            demon.CONSOLE_ERROR,
            "[bofkit] {} is x64-only; demon architecture is {}".format(bof_name, arch),
        )
        return task_id

    path = os.path.join(_bof_dir(), "{}.x64.o".format(bof_name))
    if not os.path.isfile(path):
        demon.ConsoleWrite(
            demon.CONSOLE_ERROR,
            "[bofkit] object not found: {} (run 'make' and set BOFKIT_DIR)".format(path),
        )
        return task_id

    demon.InlineExecute(task_id, "go", path, packed, False)
    return task_id


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------

def bof_sitrep(demon_id, *params):
    return _run(demon_id, "Tasked demon to collect host/user situational awareness", "sitrep", _pack())


def bof_psx(demon_id, *params):
    filt = _join_clean(params)
    packed = _pack(filt) if filt else _pack()
    return _run(demon_id, "Tasked demon to enumerate processes ({})".format(filt or "all"), "psx", packed)


def bof_ports(demon_id, *params):
    cleaned = [_clean(p) for p in params if _clean(p)]
    packed = _pack(*cleaned) if cleaned else _pack()
    return _run(demon_id, "Tasked demon to list network endpoints ({})".format(" ".join(cleaned) or "all"), "ports", packed)


def bof_shares(demon_id, *params):
    host = _join_clean(params)
    packed = _pack(host) if host else _pack()
    return _run(demon_id, "Tasked demon to enumerate SMB shares/sessions ({})".format(host or "local"), "shares", packed)


def bof_privs(demon_id, *params):
    return _run(demon_id, "Tasked demon to report the current token", "privs", _pack())


def bof_svc(demon_id, *params):
    filt = _join_clean(params)
    packed = _pack(filt) if filt else _pack()
    return _run(demon_id, "Tasked demon to enumerate services ({})".format(filt or "all"), "svc", packed)


def bof_winlist(demon_id, *params):
    cleaned = [_clean(p) for p in params if _clean(p)]
    packed = _pack(*cleaned) if cleaned else _pack()
    return _run(demon_id, "Tasked demon to list desktop windows ({})".format(" ".join(cleaned) or "visible only"), "windows", packed)


def bof_regq(demon_id, *params):
    cleaned = [_clean(p) for p in params if _clean(p)]
    packed = _pack(*cleaned) if cleaned else _pack()
    return _run(demon_id, "Tasked demon to query the registry ({})".format(" ".join(cleaned) or "usage"), "regq", packed)


def bof_findfile(demon_id, *params):
    cleaned = [_clean(p) for p in params if _clean(p)]
    packed = _pack(*cleaned) if cleaned else _pack()
    return _run(demon_id, "Tasked demon to search files ({})".format(" ".join(cleaned) or "usage"), "find", packed)


def bof_hashfile(demon_id, *params):
    cleaned = [_clean(p) for p in params if _clean(p)]
    packed = _pack(*cleaned) if cleaned else _pack()
    return _run(demon_id, "Tasked demon to hash a file ({})".format(" ".join(cleaned) or "usage"), "hashfile", packed)


def bof_sessions(demon_id, *params):
    return _run(demon_id, "Tasked demon to enumerate Terminal Services/RDP sessions", "sessions", _pack())


def bof_autoruns(demon_id, *params):
    filt = _join_clean(params)
    packed = _pack(filt) if filt else _pack()
    return _run(demon_id, "Tasked demon to inventory autorun locations ({})".format(filt or "all"), "autoruns", packed)


def bof_schtasks(demon_id, *params):
    filt = _join_clean(params)
    packed = _pack(filt) if filt else _pack()
    return _run(demon_id, "Tasked demon to parse Scheduled Tasks from disk ({})".format(filt or "all"), "schtasks", packed)


def bof_env(demon_id, *params):
    filt = _join_clean(params)
    packed = _pack(filt) if filt else _pack()
    return _run(demon_id, "Tasked demon to list environment variables ({})".format(filt or "all scopes"), "env", packed)


def bof_patches(demon_id, *params):
    return _run(demon_id, "Tasked demon to inventory installed updates/KBs (best effort)", "patches", _pack())


# --------------------------------------------------------------------------
# RECON
# --------------------------------------------------------------------------

def bof_portscan(demon_id, *params):
    cleaned = [_clean(p) for p in params if _clean(p)]
    packed = _pack(*cleaned) if cleaned else _pack()
    return _run(demon_id, "Tasked demon to port-scan ({})".format(" ".join(cleaned) or "no target"), "portscan", packed)


def bof_arp(demon_id, *params):
    filt = _join_clean(params)
    packed = _pack(filt) if filt else _pack()
    return _run(demon_id, "Tasked demon to dump the ARP cache ({})".format(filt or "all"), "arp", packed)


def bof_hostinfo(demon_id, *params):
    host = _join_clean(params)
    packed = _pack(host) if host else _pack()
    return _run(demon_id, "Tasked demon to fingerprint host info ({})".format(host or "local"), "hostinfo", packed)


def bof_localadmins(demon_id, *params):
    cleaned = [_clean(p) for p in params if _clean(p)]
    if not cleaned:
        packed = _pack()
        target = "local Administrators"
    else:
        host = cleaned[0]
        group = " ".join(cleaned[1:])
        packed = _pack(host, group) if group else _pack(host)
        target = "{} ({})".format(host, group or "Administrators")
    return _run(demon_id, "Tasked demon to enumerate local group members ({})".format(target), "localadmins", packed)


def bof_netusers(demon_id, *params):
    cleaned = [_clean(p) for p in params if _clean(p)]
    if not cleaned:
        packed = _pack()
        target = "local users"
    else:
        host = cleaned[0]
        filt = " ".join(cleaned[1:])
        packed = _pack(host, filt) if filt else _pack(host)
        target = "{} {}".format(host, filt)
    return _run(demon_id, "Tasked demon to enumerate local users ({})".format(target.strip()), "netusers", packed)


def bof_disks(demon_id, *params):
    return _run(demon_id, "Tasked demon to list logical drives", "disks", _pack())


def bof_software(demon_id, *params):
    filt = _join_clean(params)
    packed = _pack(filt) if filt else _pack()
    return _run(demon_id, "Tasked demon to inventory installed software ({})".format(filt or "all"), "software", packed)


def bof_drivers(demon_id, *params):
    filt = _join_clean(params)
    packed = _pack(filt) if filt else _pack()
    return _run(demon_id, "Tasked demon to enumerate kernel/fs drivers ({})".format(filt or "all"), "drivers", packed)


def bof_netcfg(demon_id, *params):
    return _run(demon_id, "Tasked demon to report local IPv4 network configuration", "netcfg", _pack())


def bof_dnsq(demon_id, *params):
    cleaned = [_clean(p) for p in params if _clean(p)]
    packed = _pack(*cleaned) if cleaned else _pack()
    return _run(demon_id, "Tasked demon to query DNS ({})".format(" ".join(cleaned) or "usage"), "dnsq", packed)


def bof_banner(demon_id, *params):
    cleaned = [_clean(p) for p in params if _clean(p)]
    packed = _pack(*cleaned) if cleaned else _pack()
    return _run(demon_id, "Tasked demon to grab a service banner ({})".format(" ".join(cleaned) or "usage"), "banner", packed)


def bof_bigfiles(demon_id, *params):
    cleaned = [_clean(p) for p in params if _clean(p)]
    packed = _pack(*cleaned) if cleaned else _pack()
    return _run(demon_id, "Tasked demon to find the largest files ({})".format(" ".join(cleaned) or "C:\\Users"), "bigfiles", packed)


def bof_defenses(demon_id, *params):
    return _run(demon_id, "Tasked demon to audit local defensive posture (registry)", "defenses", _pack())


# --------------------------------------------------------------------------
# CREDENTIALS (metadata / hygiene only - no secret extraction)
# --------------------------------------------------------------------------

def bof_credman(demon_id, *params):
    filt = _join_clean(params)
    packed = _pack(filt) if filt else _pack()
    return _run(demon_id, "Tasked demon to inventory Credential Manager metadata ({})".format(filt or "all"), "credman", packed)


def bof_credscan(demon_id, *params):
    cleaned = [_clean(p) for p in params if _clean(p)]
    packed = _pack(*cleaned) if cleaned else _pack()
    return _run(demon_id, "Tasked demon to scan for credential artifacts, metadata only ({})".format(" ".join(cleaned) or "C:\\Users"), "credscan", packed)


def bof_credposture(demon_id, *params):
    return _run(demon_id, "Tasked demon to audit credential hygiene posture", "credposture", _pack())


def bof_passwordpolicy(demon_id, *params):
    host = _join_clean(params)
    packed = _pack(host) if host else _pack()
    return _run(demon_id, "Tasked demon to audit password/lockout policy ({})".format(host or "local"), "passwordpolicy", packed)


RegisterCommand(bof_sitrep, "", "sitrep", "Host, user, elevation and process situational awareness in one report", 0, "", "")
RegisterCommand(bof_psx, "", "psx", "Enumerate processes with user, session, architecture and image path", 0, "[opt: pid|substring]", "chrome")
RegisterCommand(bof_ports, "", "ports", "List IPv4 TCP/UDP endpoints with owning process", 0, "[opt: tcp|udp|all] [opt: process filter]", "tcp")
RegisterCommand(bof_shares, "", "shares", "Enumerate SMB shares, sessions and logged-on users (local or remote)", 0, "[opt: host]", "\\\\HOST")
RegisterCommand(bof_privs, "", "privs", "Token report: user, SID, groups, privileges and integrity level", 0, "", "")
RegisterCommand(bof_svc, "", "svc", "Enumerate Windows services with state, start type, account and path", 0, "[opt: substring]", "Defender")
RegisterCommand(bof_winlist, "", "winlist", "List top-level windows on the current desktop", 0, "[-a] [opt: filter]", "-a chrome")
RegisterCommand(bof_regq, "", "regq", "Query registry values and subkeys, optionally recursive", 0, "[-r] <hive> <subkey> [value|substr]", "HKLM SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run")
RegisterCommand(bof_findfile, "", "findfile", "Recursively find files by wildcard pattern", 0, "<path> <pattern> [maxdepth]", "C:\\Users *.kdbx 5")
RegisterCommand(bof_hashfile, "", "hashfile", "Hash a file with MD5, SHA-1, SHA-256 or SHA-512", 0, "<path> [md5|sha1|sha256|sha512]", "C:\\Windows\\win.ini sha256")
RegisterCommand(bof_portscan, "", "portscan", "Async TCP connect port scanner (IP/host/CIDR/range, port profiles, parallel)", 0, "<target> [ports] [timeout_ms] [parallel]", "192.168.1.0/24 top 300 128")
RegisterCommand(bof_arp, "", "arp", "Dump the IPv4 ARP cache with interface index and OUI vendor hint", 0, "[opt: substring]", "192.168.1")
RegisterCommand(bof_hostinfo, "", "hostinfo", "OS version, server role and domain/workgroup of local or remote host", 0, "[opt: host]", "\\\\HOST")
RegisterCommand(bof_localadmins, "", "localadmins", "Enumerate members of a local group (default Administrators), resolved SIDs", 0, "[opt: host] [opt: group]", "\\\\HOST \"Remote Desktop Users\"")
RegisterCommand(bof_netusers, "", "netusers", "List local users with privilege, password age, flags and comment", 0, "[opt: host] [opt: filter|all]", "\\\\HOST all")
RegisterCommand(bof_disks, "", "disks", "List logical drives with type, filesystem, label, serial and free space", 0, "", "")
RegisterCommand(bof_software, "", "software", "Inventory installed software from Uninstall registry keys", 0, "[opt: substring]", "7-zip")
RegisterCommand(bof_drivers, "", "drivers", "Enumerate kernel/filesystem drivers with state, start type and path", 0, "[opt: substring]", "running")
RegisterCommand(bof_credman, "", "credman", "Inventory Credential Manager entries (metadata only, never reads secrets)", 0, "[opt: substring]", "")
RegisterCommand(bof_credscan, "", "credscan", "Metadata-only scan for credential artifact files (keys, vaults, configs)", 0, "[opt: path] [opt: maxdepth]", "C:\\Users 5")
RegisterCommand(bof_credposture, "", "credposture", "Read-only credential hygiene audit (LmCompat, PPL, Credential Guard, WDigest, Winlogon)", 0, "", "")
RegisterCommand(bof_sessions, "", "sessions", "Enumerate Terminal Services/RDP sessions with user, state, client name and IP", 0, "", "")
RegisterCommand(bof_autoruns, "", "autoruns", "Read-only inventory of Run/RunOnce, Winlogon, Policies and Startup folder autostarts", 0, "[opt: substring]", "run")
RegisterCommand(bof_schtasks, "", "schtasks", "Parse Scheduled Task XML definitions from System32\\Tasks (user, command, args)", 0, "[opt: substring]", "update")
RegisterCommand(bof_env, "", "env", "Show process, machine and user environment variables", 0, "[opt: substring]", "proxy")
RegisterCommand(bof_patches, "", "patches", "Best-effort inventory of installed KB updates from CBS/HotFix/Uninstall keys", 0, "", "")
RegisterCommand(bof_netcfg, "", "netcfg", "Local IPv4 config: hostname, DNS servers, interfaces and routing table", 0, "", "")
RegisterCommand(bof_dnsq, "", "dnsq", "Query DNS records via DnsQuery_A (A, AAAA, CNAME, MX, TXT, NS, PTR, SRV, SOA, ANY)", 0, "<name> [opt: type] [opt: server]", "example.com MX 8.8.8.8")
RegisterCommand(bof_banner, "", "banner", "TCP connect and banner grab (read, HTTP HEAD or GET)", 0, "<host> <port> [opt: read|http|get] [opt: timeout_ms]", "example.com 80 http 2000")
RegisterCommand(bof_bigfiles, "", "bigfiles", "Find the largest files under a directory tree", 0, "[opt: path] [opt: count] [opt: maxdepth]", "C:\\Users 20 6")
RegisterCommand(bof_defenses, "", "defenses", "Read-only registry audit: Defender, Firewall, UAC, PowerShell, SmartScreen", 0, "", "")
RegisterCommand(bof_passwordpolicy, "", "passwordpolicy", "Read-only password and lockout policy audit (local or remote host)", 0, "[opt: host]", "\\\\HOST")
