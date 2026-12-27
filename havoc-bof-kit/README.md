# havoc-bof-kit

Thirty-two focused Beacon Object Files (BOFs) for situational awareness, host
assessment and defensive credential hygiene during **authorized** red-team
engagements, with first-class support for
[Havoc](https://github.com/HavocFramework/Havoc) and full compatibility with
the Cobalt Strike BOF ABI.

The kit is organised into three tabs/categories:

| Tab | Count | Purpose |
|-----|------:|---------|
| **POST** | 15 | Host/user/process/session/autostart/patch situational awareness and local discovery |
| **RECON** | 13 | Network and host reconnaissance (port scanner, ARP, host info, users, groups, disks, software, drivers, network config, DNS, banners, big files, defensive posture) |
| **CREDENTIALS** | 4 | Credential exposure assessment - metadata and hygiene only, **never** secret extraction |

Built on Linux with MinGW-w64, compiled against the official HelpSystems
`beacon.h` (Cobalt Strike 4.12), x64 COFF, no C runtime, no external
dependencies.

```
32 BOFs  •  3 categories  •  x64 COFF  •  Linux build (make)  •  Havoc CoffeeLdr + Cobalt Strike  •  beacon.h 4.12
```

---

> ## Legal and ethical notice
>
> **This project is provided for educational purposes and for use only in
> environments you own or have explicit, written authorization to test**
> (for example your own lab, a CTF, or a signed red-team engagement with a
> defined scope and rules of engagement).
>
> Running these BOFs against systems without permission is illegal in most
> jurisdictions and violates this project's intended use. You are solely
> responsible for complying with all applicable laws, contracts, and
> policies. The authors accept no liability for misuse or damage.
>
> These BOFs are deliberately **read-only and non-destructive**. They do not
> implement persistence, credential dumping, token theft/manipulation,
> process injection, lateral movement, or AV/EDR evasion. They enumerate
> information that the current token can already read.
>
> The **CREDENTIALS** tab follows a strict non-theft rule: it lists credential
> *metadata* (vault entry names, artifact file names/sizes/timestamps) and
> audits credential-hygiene registry settings. It does **not** dump LSASS, read
> DPAPI secrets, decrypt password blobs, parse hives for hashes, or print
> passwords. The single `DefaultPassword` registry value that is checked for
> presence is explicitly **not** displayed.
>
> The **RECON** tab includes active network probes: a TCP port scanner
> (`portscan`), service banner grabbing (`banner`) and DNS queries (`dnsq`).
> Even read-only probes are noisy: every connect, banner request and DNS
> lookup can appear in target host logs, firewall logs, DNS server logs and
> network telemetry. Plan your OPSEC and scope accordingly, and only use these
> BOFs where the engagement allows it.

---

## Table of contents

1. [The BOFs](#the-bofs)
2. [Quick start](#quick-start)
3. [Using with Havoc](#using-with-havoc)
4. [Command reference - POST](#command-reference---post)
5. [Command reference - RECON](#command-reference---recon)
6. [Command reference - CREDENTIALS](#command-reference---credentials)
7. [Using with Cobalt Strike / other loaders](#using-with-cobalt-strike--other-loaders)
8. [Building](#building)
9. [How it works (design notes)](#how-it-works-design-notes)
10. [Compatibility and limitations](#compatibility-and-limitations)
11. [Verification status](#verification-status)
12. [Repository layout](#repository-layout)
13. [Credits and license](#credits-and-license)

---

## The BOFs

### Tab: POST

| # | Source | Output | Havoc module command | What it answers |
|---|--------|--------|----------------------|-----------------|
| 1 | `src/post/sitrep.c` | `dist/sitrep.x64.o` | `sitrep` | Who am I, where am I, elevated or not, which session/process? |
| 2 | `src/post/psx.c` | `dist/psx.x64.o` | `psx` | Which processes run, under which user, session, arch and path? |
| 3 | `src/post/ports.c` | `dist/ports.x64.o` | `ports` | Which IPv4 TCP/UDP endpoints are open and which process owns them? |
| 4 | `src/post/shares.c` | `dist/shares.x64.o` | `shares` | Which SMB shares, sessions and logged-on users exist locally/remotely? |
| 5 | `src/post/privs.c` | `dist/privs.x64.o` | `privs` | Full token report: user, SID, groups, privileges, integrity. |
| 6 | `src/post/svc.c` | `dist/svc.x64.o` | `svc` | Which services exist, their state, start type, account and binary path? |
| 7 | `src/post/windows.c` | `dist/windows.x64.o` | `winlist` | Which desktop windows are open in the interactive session? |
| 8 | `src/post/regq.c` | `dist/regq.x64.o` | `regq` | What is stored in a registry key (values, subkeys, recursive)? |
| 9 | `src/post/find.c` | `dist/find.x64.o` | `findfile` | Where are files matching a wildcard (e.g. `*.kdbx`, `web.config`)? |
| 10 | `src/post/hashfile.c` | `dist/hashfile.x64.o` | `hashfile` | What are the MD5/SHA-1/SHA-256/SHA-512 hashes of a file? |
| 11 | `src/post/sessions.c` | `dist/sessions.x64.o` | `sessions` | Which console/RDP sessions exist, who is logged on, from which client IP? |
| 12 | `src/post/autoruns.c` | `dist/autoruns.x64.o` | `autoruns` | What starts automatically (Run/RunOnce, Winlogon, Policies, Startup folders)? |
| 13 | `src/post/schtasks.c` | `dist/schtasks.x64.o` | `schtasks` | Which scheduled tasks exist on disk, as whom and with which command/arguments? |
| 14 | `src/post/env.c` | `dist/env.x64.o` | `env` | Which process, machine and user environment variables are set? |
| 15 | `src/post/patches.c` | `dist/patches.x64.o` | `patches` | Which Windows updates (KB numbers) and OS build are installed? (best effort) |

### Tab: RECON

| # | Source | Output | Havoc module command | What it answers |
|---|--------|--------|----------------------|-----------------|
| 16 | `src/recon/portscan.c` | `dist/portscan.x64.o` | `portscan` | Which TCP ports are open on an IP, hostname, CIDR, range or subnet? |
| 17 | `src/recon/arp.c` | `dist/arp.x64.o` | `arp` | Which neighbours are in the ARP cache, on which interface, and who made the NIC? |
| 18 | `src/recon/hostinfo.c` | `dist/hostinfo.x64.o` | `hostinfo` | What OS version, server role and domain/workgroup does a host report? |
| 19 | `src/recon/localadmins.c` | `dist/localadmins.x64.o` | `localadmins` | Who is in the local Administrators (or any chosen) group? |
| 20 | `src/recon/netusers.c` | `dist/netusers.x64.o` | `netusers` | Which local accounts exist, their privilege, password age and flags? |
| 21 | `src/recon/disks.c` | `dist/disks.x64.o` | `disks` | Which drives are mounted, filesystem, label, serial, free space? |
| 22 | `src/recon/software.c` | `dist/software.x64.o` | `software` | What software is installed (name, version, publisher, install date)? |
| 23 | `src/recon/drivers.c` | `dist/drivers.x64.o` | `drivers` | Which kernel/filesystem drivers are loaded or present, from which paths? |
| 24 | `src/recon/netcfg.c` | `dist/netcfg.x64.o` | `netcfg` | What are the host's DNS servers, interfaces, netmasks and IPv4 routes? |
| 25 | `src/recon/dnsq.c` | `dist/dnsq.x64.o` | `dnsq` | What do DNS records (A, AAAA, CNAME, MX, TXT, NS, PTR, SRV, SOA) resolve to? |
| 26 | `src/recon/banner.c` | `dist/banner.x64.o` | `banner` | Which service banner or HTTP response headers does a TCP port return? |
| 27 | `src/recon/bigfiles.c` | `dist/bigfiles.x64.o` | `bigfiles` | Which are the largest files under a directory tree? |
| 28 | `src/recon/defenses.c` | `dist/defenses.x64.o` | `defenses` | What is the local defensive posture (Defender, Firewall, UAC, PowerShell, SmartScreen)? |

### Tab: CREDENTIALS (metadata and hygiene only)

| # | Source | Output | Havoc module command | What it answers |
|---|--------|--------|----------------------|-----------------|
| 29 | `src/credentials/credman.c` | `dist/credman.x64.o` | `credman` | Which saved credentials exist in Credential Manager, how old are they? (blob never read) |
| 30 | `src/credentials/credscan.c` | `dist/credscan.x64.o` | `credscan` | Where are credential artifact files (SSH keys, vaults, `.env`, unattend files)? (metadata only) |
| 31 | `src/credentials/credposture.c` | `dist/credposture.x64.o` | `credposture` | Is LM/NTLMv1, WDigest, autologon or cached logons exposing credentials? Is PPL/Credential Guard on? |
| 32 | `src/credentials/passwordpolicy.c` | `dist/passwordpolicy.x64.o` | `passwordpolicy` | Are minimum password length, history and lockout policy weak or missing? |

All 32 accept the same calling conventions: raw console arguments
(`inline-execute`) and Havoc's Python `Packer` format. Details and a Havoc
client caveat for raw console arguments are in [Using with
Havoc](#using-with-havoc).

---

## Quick start

```bash
# 1. Install toolchain (Kali / Debian / Ubuntu)
sudo apt install gcc-mingw-w64-x86-64 binutils-mingw-w64-x86-64 make

# 2. Build all 32 BOFs into dist/*.x64.o
cd havoc-bof-kit
make

# 3. Static sanity checks (entry point, imports, no .bss)
make check
```

Expected result (sizes vary with compiler version):

```
ok    arp.x64.o          text=0x00000a00 data=0x00000820 rdata=0x00000760 size=8940 bytes
ok    credman.x64.o      text=0x000007e0 data=0x00000820 rdata=0x000002c0 size=6251 bytes
...
ok    windows.x64.o      text=0x00000660 data=0x00000820 rdata=0x000000f0 size=5583 bytes

PASS: 32 object(s) look loadable by Havoc's CoffeeLdr and Cobalt Strike
```

Then in the Havoc console on a session you are authorized to assess:

```
inline-execute /home/kali/Desktop/crystal-palace/havoc-bof-kit/dist/sitrep.x64.o
inline-execute /home/kali/Desktop/crystal-palace/havoc-bof-kit/dist/credposture.x64.o
```

(Use an **absolute path**, and quote arguments that contain spaces. For BOFs
with arguments prefer the Python module - see the caveat below.)

---

## Using with Havoc

Havoc runs BOFs in-process through its COFF loader (`CoffeeLdr`). There are
two ways to use this kit:

- **Option A - raw `inline-execute`**: zero setup, ideal for the BOFs that
  take no arguments (`sitrep`, `privs`, `winlist`, `disks`, `credposture`,
  `sessions`, `patches`, `netcfg`, `defenses`). See the caveat below for
  commands with arguments.
- **Option B - Havoc Python module** (`havoc/bofkit.py`, recommended for
  anything with arguments): registers short commands such as `psx`,
  `portscan` and `credscan`, sends arguments in Havoc's packed format, checks
  architecture and reports missing files clearly.

### Option A - raw `inline-execute` (no setup)

```
inline-execute /abs/path/dist/<bof>.x64.o [arguments]
```

No-argument BOFs work immediately:

```
inline-execute /opt/havoc-bof-kit/dist/sitrep.x64.o
inline-execute /opt/havoc-bof-kit/dist/privs.x64.o
inline-execute /opt/havoc-bof-kit/dist/windows.x64.o
inline-execute /opt/havoc-bof-kit/dist/disks.x64.o
inline-execute /opt/havoc-bof-kit/dist/credposture.x64.o
inline-execute /opt/havoc-bof-kit/dist/sessions.x64.o
inline-execute /opt/havoc-bof-kit/dist/patches.x64.o
inline-execute /opt/havoc-bof-kit/dist/netcfg.x64.o
inline-execute /opt/havoc-bof-kit/dist/defenses.x64.o
```

The BOFs themselves also parse raw text arguments (whitespace separated,
single or double quotes supported), for example:

```
inline-execute /opt/havoc-bof-kit/dist/psx.x64.o chrome
inline-execute /opt/havoc-bof-kit/dist/portscan.x64.o 192.168.1.0/24 top 300 128
inline-execute /opt/havoc-bof-kit/dist/regq.x64.o HKLM SOFTWARE\Microsoft\Windows\CurrentVersion\Run
inline-execute /opt/havoc-bof-kit/dist/find.x64.o "C:\Users" *.kdbx 5
```

> **Havoc client caveat for arguments:** in the Havoc client source (main
> branch at the time of writing), the console `inline-execute` handler joins
> the raw argument string starting at token index 3 of the command line
> instead of index 2. With one argument the argument is dropped; with
> several arguments the first one is dropped. This is a client-side bug, not
> a loader limitation - the BOF receives whatever the client sends in the
> command package. Zero-argument BOFs are unaffected. **For any BOF that
> takes arguments, use Option B**, or verify on your Havoc build that
> arguments arrive intact (for example, `ports tcp` should print only TCP
> rows; if it prints both TCP and UDP, the argument was lost).

### Option B - Havoc Python module (`havoc/bofkit.py`, recommended)

The module registers one command per BOF, sends arguments in Havoc's packed
format, checks the target architecture, and prints a clear error if the
object file or directory is missing. It bypasses the console argument
joining entirely because it calls `Demon.InlineExecute` directly with a
pre-packed buffer.

**Install:**

```bash
# 1. Build
make

# 2. Put dist/ where the Havoc client can read it (or set BOFKIT_DIR later)
sudo mkdir -p /opt/havoc-bof-kit
sudo cp -r dist /opt/havoc-bof-kit/dist

# 3. Add the script to Havoc's config.toml under [scripts] files = [ ... ]
#    Config on Kali package installs: /usr/share/havoc/client/config.toml
#    If you run Havoc from a git clone, edit client/config.toml in the clone.
```

Example `config.toml` entry (absolute path recommended):

```toml
[scripts]
files = [
  "client/Modules/Packer/packer.py",
  # ... existing entries ...
  "/home/kali/Desktop/crystal-palace/havoc-bof-kit/havoc/bofkit.py",
]
```

Alternatively, if you do not want to copy files, keep using your checkout's
`dist/` and launch the client with `BOFKIT_DIR` set:

```bash
export BOFKIT_DIR=/home/kali/Desktop/crystal-palace/havoc-bof-kit/dist
havoc client
```

The variable is read from the environment of the Havoc client process at
command dispatch time. Default: `/opt/havoc-bof-kit/dist`.

**Restart the Havoc client, then use the commands:**

```
# POST
sitrep
psx chrome
ports tcp
shares \\FILESRV01
privs
svc defender
winlist -a
regq HKLM SOFTWARE\Microsoft\Windows\CurrentVersion\Run
regq -r HKCU SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer value
findfile C:\Users *.kdbx 5
hashfile C:\Windows\System32\drivers\etc\hosts sha256
sessions
autoruns
autoruns run
schtasks
schtasks update
env
env proxy
patches

# RECON
portscan 192.168.1.0/24 top 300 128
portscan 10.0.0.5 22,80,443,445,3389,8000-8100 500 64
arp 192.168.1
hostinfo \\FILESRV01
localadmins
localadmins \\FILESRV01 "Remote Desktop Users"
netusers \\FILESRV01 all
disks
software 7-zip
drivers running
netcfg
dnsq example.com
dnsq example.com MX 8.8.8.8
banner example.com 80 http 2000
bigfiles C:\Users 20 6
defenses

# CREDENTIALS (metadata / hygiene only)
credman
credman github
credscan C:\Users 5
credposture
passwordpolicy
passwordpolicy \\FILESRV01
```

Notes:

- The module only ships x64 objects. If the Demon runs as x86 it prints an
  error and does not execute anything.
- Quotes around individual tokens are stripped (`regq HKLM "SOFTWARE\Foo Bar"`
  works; `localadmins \\HOST "Remote Desktop Users"` works). The optional
  filter for `psx`, `svc`, `shares`, `winlist`, `software`, `drivers`, `arp`
  and `credman` is the join of the remaining tokens.
- Argument shapes handled by the module:
  - `localadmins [host] [group...]` - first token is the host (use `.` for
    local when also passing a group), the rest is joined as the group name.
  - `netusers [host] [filter|all]` - first token host, rest joined as filter.
  - `portscan <target> [ports] [timeout_ms] [parallel]` - up to four string
    arguments; omitted ones fall back to the BOF defaults.
  - `credscan [path] [maxdepth]` - path defaults to `C:\Users`, depth to 5.
  - `autoruns [filter]`, `schtasks [filter]`, `env [filter]` - all
    remaining tokens are joined into one optional case-insensitive substring
    filter.
  - `dnsq <name> [type] [server]` - up to three string arguments; type
    defaults to `A`, server to the system resolver list.
  - `banner <host> <port> [read|http|get] [timeout_ms]` - up to four string
    arguments; timeout defaults to 1500 ms (clamped 100..10000).
  - `bigfiles [path] [count] [maxdepth]` - up to three string arguments;
    defaults `C:\Users`, 20, 6 (count clamped 1..100, depth 1..12).
  - `passwordpolicy [host]` - optional remote host; empty means local.
  - `sessions`, `patches`, `netcfg`, `defenses` take no arguments.
- Registered command names: `sitrep`, `psx`, `ports`, `shares`, `privs`,
  `svc`, `winlist`, `regq`, `findfile`, `hashfile`, `sessions`, `autoruns`,
  `schtasks`, `env`, `patches`, `portscan`, `arp`, `hostinfo`, `localadmins`,
  `netusers`, `disks`, `software`, `drivers`, `netcfg`, `dnsq`, `banner`,
  `bigfiles`, `defenses`, `credman`, `credscan`, `credposture`,
  `passwordpolicy`.

---

## Command reference - POST

Arguments in `[square brackets]` are optional. In raw console mode, quote
values containing spaces. In all examples below, `<dir>` stands for the
absolute path to `dist/` (or drop the directory and use the module command
shown in each heading).

### 1. `sitrep` - host / user / process overview

```
sitrep
```

Collects, in one call: computer name and domain (`GetComputerNameExA`),
Windows version and build (`RtlGetVersion`), OS/process architecture, WOW64
state, PID/TID/parent PID, session ID, current token user, elevation and
elevation type, integrity level, `BeaconIsAdmin()`, system uptime, current
directory and process command line. No arguments, no admin required.

### 2. `psx` - process list

```
psx                      all processes
psx chrome               filter: PID, name, user, path, session
```

Uses a Toolhelp process snapshot plus `OpenProcess` +
`QueryFullProcessImageNameA` and token lookup. Columns: PID, PPID, session,
arch (x64/x86), user, image path, command line where accessible. Processes
that cannot be opened (protected/PPL, System) are shown with reduced detail
instead of failing. Optional filter is a case-insensitive substring or exact
PID.

### 3. `ports` - IPv4 endpoints with owning process

```
ports                    TCP and UDP
ports tcp                TCP only
ports udp                UDP only
ports tcp chrome         endpoint filter "chrome" (process name/path)
```

Uses `GetExtendedTcpTable` / `GetExtendedUdpTable` (`TCP_TABLE_OWNER_PID_ALL`,
`UDP_TABLE_OWNER_PID`) and maps PIDs to image names. Shows protocol, local
address:port, remote address:port, state and owning process. IPv4 only.
Non-admin users see all listeners/connections but may not be able to resolve
every process path.

### 4. `shares` - SMB shares, sessions, logged-on users

```
shares                   local computer
shares \\FILESRV01       remote host (\\host or just host)
```

Wraps `NetShareEnum` (level 1), `NetSessionEnum` (level 10) and
`NetWkstaUserEnum` (level 1) from netapi32. These unsuffixed netapi32 exports
are the **Unicode (wide-string)** entry points; the BOF converts UTF-16 to
UTF-8 for output. Three sections: shares (name, type, remark), SMB sessions
(client, user, connect/idle time) and logged-on users (user, logon domain,
logon server, other domains). Session/logon enumeration on a remote host
normally needs administrator rights; access denied is reported per section
and the remaining sections still run.

### 5. `privs` - complete token report

```
privs
```

Opens the current thread token (`OpenThreadToken`, falling back to
`OpenProcessToken`). Reports user `DOMAIN\name`, SID, token type, impersonation
level, elevation and elevation type, integrity level, group list with
attributes, enabled/disabled privileges (`LookupPrivilegeNameA`) and
`BeaconIsAdmin()`. No arguments, no admin required.

### 6. `svc` - Windows service inventory

```
svc                      all services
svc Defender             filter on name, display name, account, path or state
```

Uses `EnumServicesStatusExA` with `SC_ENUM_PROCESS_INFO` and
`QueryServiceConfigA` for start type, binary path, account and display name.
Shows state, start type, service name, account, path, PID (if running) and
display name. Read-only; does not start/stop/modify services. The filter is a
case-insensitive substring (e.g. `svc running`).

### 7. `winlist` - desktop window inventory (`windows.c`)

```
winlist                  visible top-level windows
winlist -a               include hidden windows
winlist -a chrome        filter on title, class or process name
```

Uses `EnumWindows` + `GetWindowTextA`/`GetClassNameA`/
`GetWindowThreadProcessId`, resolves the owning process image. Shows HWND,
PID, process name, visibility, window title and class. Only the current
window station/desktop (normally the interactive session) is visible.

### 8. `regq` - registry query

```
regq HKLM SOFTWARE\Microsoft\Windows\CurrentVersion\Run
regq HKLM SOFTWARE\Microsoft\Windows\CurrentVersion\Run SecurityHealth
regq -r HKCU SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer value
regq -r HKLM SYSTEM\CurrentControlSet\Services\Tcpip\Parameters
```

Hives: `HKLM`, `HKCU`, `HKCR`, `HKU`, `HKCC`. `-r` recurses into subkeys
(depth capped at 12). Optional fourth argument filters value names by case-
insensitive substring (or exact value name). Output: value name, type, data.
`REG_SZ`/`REG_EXPAND_SZ`/`REG_MULTI_SZ` printed as text (multi-sz newlines
flattened), `REG_DWORD` decimal + hex, `REG_QWORD` decimal, binary previewed
up to 32 bytes. Reads the 64-bit view; use `WOW6432Node` explicitly for
32-bit settings. Output capped at 5000 lines.

### 9. `findfile` - wildcard file search (`find.c`)

```
findfile C:\Users *.kdbx 5
findfile C:\inetpub\wwwroot web.config
findfile C:\Users *.log 6
```

Root directory, `FindFirstFile` wildcard pattern, optional max depth
(default 4, max 16). Shows size, local modified time and full path. Hidden
and system files are included; reparse points (junctions/symlinks) are not
followed. Results capped at 500. It is a generic wildcard search - see
`credscan` for a curated credential-artifact sweep with categories.

### 10. `hashfile` - file hashing (`hashfile.c`)

```
hashfile C:\Windows\win.ini sha256
hashfile C:\Users\alber\Documents\sample.docx md5
```

Algorithms: `md5` (default), `sha1`, `sha256`, `sha512`, via CryptoAPI
(`CryptAcquireContextA` with the AES provider). Streams the file in chunks
(64 KB heap buffer), handles files >4 GB (`GetFileSizeEx`), prints hash in
lowercase hex and file size. Read-only; fails cleanly on locked files.

### 11. `sessions` - Terminal Services / RDP sessions (`sessions.c`)

```
sessions
```

Calls `WTSEnumerateSessionsA` (wtsapi32) and then, for every session ID,
`WTSQuerySessionInformationA` for `WTSUserName`, `WTSDomainName`,
`WTSClientName`, `WTSClientAddress` and `WTSClientProtocolType`. Columns:
session ID, window station (`Console`, `RDP-Tcp#N`, ...), state (`Active`,
`Connected`, `Disconnected`, `Listen`, ...), `DOMAIN\user`, client
(`IPv4 (clientname)` for RDP, `-` when unknown) and protocol (`console`,
`rdp`). Sessions without a logged-on user (services, listener) are still
listed. Each field is queried independently, so a denied field becomes `-`
instead of aborting the row. Read-only, no arguments, no admin required to
list local sessions; some details of other users' sessions may be hidden.
Buffers returned by WTS are freed with `WTSFreeMemory`.

### 12. `autoruns` - autostart location inventory (`autoruns.c`)

```
autoruns                 list every entry found
autoruns run             filter on location, value name or command
autoruns startup
```

Read-only enumeration of common autostart points (64-bit and 32-bit views
where relevant):

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` and `RunOnce`
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run` and `RunOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` and `RunOnce`
- `HKLM`/`HKCU\...\CurrentVersion\Policies\Explorer\Run`
- `HKLM\...\Windows NT\CurrentVersion\Winlogon` values `Userinit`, `Shell`
- `HKCU\...\Windows NT\CurrentVersion\Windows` values `load`, `run`
- Startup folders for all users (`%ProgramData%`) and the current user
  (`%APPDATA%`)

Output: `[location] name = command`, capped at 400 entries. Values are shown
raw (`REG_EXPAND_SZ` variables are not expanded). Shortcuts in the Startup
folders are listed by file name only - the `.lnk` targets are **not**
resolved. Optional filter is a case-insensitive substring matched against
location, name and command. Strictly read-only.

### 13. `schtasks` - Scheduled Task definitions from disk (`schtasks.c`)

```
schtasks                 list all task definitions found
schtasks update          filter on task path, user, command or arguments
schtasks powershell
```

Walks `%SystemRoot%\System32\Tasks` (the XML task store used by the Task
Scheduler service) and parses each task file directly, without starting a
process. For each task it extracts:

- `UserId` - the principal that runs the task
- `RunLevel` - `LeastPrivilege` / `HighestAvailable`
- `Enabled` - task-level value from `<Settings>`
- `Command` and `Arguments` - from the **first** `<Exec>` action

Task files are usually UTF-16 LE with a BOM; the BOF also accepts UTF-16
without BOM (detected by `<` followed by NUL), UTF-8 with BOM and plain
ANSI, converting to UTF-8 internally. XML entities (`&amp;`, `&lt;`,
`&gt;`, `&quot;`, `&apos;`, numeric `&#...;`) are decoded and whitespace is
flattened. Unlike `schtasks /query`, this also shows tasks hidden from the
standard view, as long as the current token can read the files.

Limits: recursion depth 8, 4000 task files parsed, 400 tasks printed, 512 KiB
per XML file (larger files skipped). Only the first `<Exec>` action is
reported; non-Exec actions (COM handlers, email, show message) appear as
`(none / non-Exec action)`. Files the token cannot open are skipped silently.
Read-only.

### 14. `env` - environment variables (`env.c`)

```
env                      all variables from all three scopes
env proxy                only lines containing "proxy"
env path
```

Three scopes are shown:

- `[process]` - the beacon process environment block
  (`GetEnvironmentStringsA`, freed with `FreeEnvironmentStringsA`)
- `[machine]` - persistent machine variables in
  `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
- `[user]` - persistent current-user variables in `HKCU\Environment`

Registry values are printed raw (`REG_EXPAND_SZ` not expanded),
`REG_MULTI_SZ` entries are joined with `;` (trailing separator trimmed),
`REG_DWORD` in decimal. Output format `[scope] NAME=VALUE`, optional
case-insensitive substring filter over the whole `NAME=VALUE` line. Useful
for spotting credentials or tokens accidentally kept in environment
variables (cloud CLI keys, proxy passwords, build secrets), proxy settings
and interesting `PATH` entries. Read-only, no admin required. Note that the
output can itself contain secrets, so handle the console log accordingly.

### 15. `patches` - installed updates / KB inventory (`patches.c`)

```
patches
```

Best-effort, read-only inventory of installed Windows updates. Collects KB
numbers from:

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`
  (subkeys named `Package_for_KB<number>~...`)
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\HotFix`
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\HotFix`
- Uninstall keys (64-bit, 32-bit and HKCU) - `DisplayName` values
  containing `KB<number>`

It also prints the OS product name, display version and build including
UBR from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`. KB numbers are
de-duplicated, sorted newest (highest KB number) first, printed 8 per line
and capped at 500. The CBS package key scan is capped at 60000 subkeys.

This is an inventory helper, **not** a patch-compliance scanner: superseded
updates may remain listed, some updates install without a KB entry, and
third-party product KBs found in Uninstall keys can appear. Use the OS build
and UBR together with the KB list when comparing against vendor bulletins.
No admin rights required for the standard HKLM keys.

---

## Command reference - RECON

### 16. `portscan` - asynchronous TCP connect port scanner

```
portscan <target> [ports] [timeout_ms] [parallel]

portscan 192.168.1.10
portscan 192.168.1.0/24 top 300 128
portscan 192.168.1.1-192.168.1.50 22,80,443,445,3389 400 256
portscan 192.168.1.1-254 top100
portscan dc01.corp.local win
portscan 10.0.0.5 8000-8100 200 64
```

**Target syntax:**

| Form | Meaning |
|------|---------|
| `192.168.1.10` | single IPv4 address |
| `dc01.corp.local` | hostname - all IPv4 addresses returned by `gethostbyname` are scanned |
| `192.168.1.0/24` | CIDR `/20`..`/32`; for `/20`..`/30` network and broadcast addresses are skipped (a `/24` scans `.1`-`.254`) |
| `192.168.1.1-192.168.1.50` | full IPv4 range |
| `192.168.1.1-254` | last-octet shorthand for the same subnet |

**Port profiles** (`[ports]`):

| Name | Contents |
|------|----------|
| `top` (default) | 32 common ports: 21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1433,1521,1723,2049,3306,3389,5432,5900,5985,5986,6379,8080,8443,8888,9200,11211,27017 |
| `top100` | 105 common TCP ports (listed in `src/recon/portscan.c`) |
| `web` | web/admin/HTTP-alt ports |
| `win` | AD/Windows/SMB/RPC/RDP/WinRM/MSSQL ports |
| `db` | database and data-store ports |
| `all` | 1-65535 |
| custom | e.g. `22,80,443,8000-8100` - comma-separated ports and inclusive ranges |

Ports are de-duplicated and sorted before scanning. `timeout_ms` defaults to
400 ms (clamped 20..5000); `parallel` defaults to 256 concurrent non-blocking
sockets (clamped 1..512). Up to `parallel` sockets are kept in flight and
multiplexed with `select()`; a port is open when `connect()` completes with
`SO_ERROR == 0`. Nothing is sent after the TCP handshake and each socket is
closed immediately.

**Output:** one line per open port, sorted by IP then port, with a service
hint for well-known ports, followed by a summary:

```
[*] portscan: 192.168.1.0/24 -> 254 host(s) x 32 port(s) = 8128 probes (timeout 300 ms, parallel 128)
[+] 192.168.1.1      22/tcp open  ssh
[+] 192.168.1.1      445/tcp open  smb
[+] 192.168.1.20     3389/tcp open  rdp
[+] 192.168.1.20     5985/tcp open  winrm-http
[*] done: 4 open port(s) on 254 host(s), 8128 probe(s), 4120 ms
```

**Limits and OPSEC:**

- IPv4 only, TCP only (no SYN/half-open scan, no UDP, no banner grabbing,
  no version detection).
- Caps per run: 4096 hosts, 200000 total probes, 65536 stored results.
  Larger subnet/port combinations are truncated with a `[!]` warning (for
  example `/24` + `all` scans only the first hosts until the probe budget is
  exhausted).
- A connect scan is fast but **loud**: every probe produces a connection
  attempt visible in host, firewall and network logs. Closed/filtered ports
  simply time out after `timeout_ms`; very low timeouts increase false
  negatives on slow links.

### 17. `arp` - ARP / neighbour cache

```
arp                      whole table
arp 192.168.1            filter on IP, MAC, vendor, type or interface index
arp vmware
```

Calls `GetIpNetTable` (iphlpapi), sorts entries by IP and prints interface
index, IP, MAC, entry type (`dynamic`, `static`, `other`, `invalid`) and a
vendor hint. The OUI table is a small built-in list of common virtualization
(VMware, VirtualBox, Hyper-V, Xen, QEMU/KVM), network gear (Cisco, Netgear,
TP-Link, Ubiquiti, MikroTik, Fortinet, Palo Alto), SBC/IoT (Raspberry Pi,
Espressif) and common NIC prefixes (Intel, Dell, HP, Apple, Realtek).
Unmatched locally-administered (randomized) MACs are labelled as such. Useful for
finding hosts that do not respond to scans, identifying gateways and VM
infrastructure, and spotting rogue devices on the local segment. Works
without admin rights; only shows neighbours this host has recently talked to.

### 18. `hostinfo` - remote/local OS fingerprint

```
hostinfo                 local computer
hostinfo \\FILESRV01     remote host (or just FILESRV01, "." = local)
```

Wraps `NetServerGetInfo` (level 101) and `NetWkstaGetInfo` (level 100)
(wide netapi32). Prints computer name, comment, OS major.minor version,
platform (`Windows NT family`), server type bitmask decoded into roles
(Workstation, Server, DomainController, BackupDomainController,
TerminalServer, ClusterNT, SQLServer, TimeSource, DFS, ...), plus the
workstation's computer name, domain/workgroup and workstation version.
Works unauthenticated on many member workstations; hardened hosts/DCs may
return `ERROR_ACCESS_DENIED` and the BOF reports which call failed.

### 19. `localadmins` - local group membership

```
localadmins                              local Administrators
localadmins \\FILESRV01                  remote Administrators
localadmins \\FILESRV01 "Remote Desktop Users"
localadmins . "Backup Operators"         local, explicit group
```

Calls `NetLocalGroupGetMembers` (level 0 = SIDs), resolves each SID with
`LookupAccountSidW` and prints `DOMAIN\account`, account type (user, alias,
well-known, computer, ...) and the string SID (`ConvertSidToStringSidW`).
When no group is given the built-in Administrators alias is tried under its
localized names (`Administrators`, `Administratorzy`, `Administrateurs`,
`Administratoren`, `Administradores`, `Amministratori`, `Beheerders`,
`Administratörer`, `Administratorer`, `Администраторы`, ...), so it works on
non-English Windows too; if it still fails, pass the localized group name
explicitly. Unresolvable SIDs (deleted accounts, orphaned domain SIDs) are
shown as `(unresolved)` with their SID. Local enumeration works for any
user; remote enumeration normally requires admin rights on the target.

### 20. `netusers` - local user accounts

```
netusers                         local normal accounts
netusers \\FILESRV01             remote normal accounts
netusers \\FILESRV01 all         include computer/trust accounts, no filter
netusers . admin                 local, name/comment contains "admin"
```

Uses `NetUserEnum` level 1 (wide). Columns: username, privilege
(`Guest`/`User`/`Admin`), password age in days (`d`), kind (`user`,
`computer`, `domain-ctrl`, `trust`) and flags (`DISABLED`, `LOCKOUT`,
`PASSWORD_EXPIRED`, `DONT_EXPIRE_PASSWORD`, `PASSWD_NOTREQD`,
`PASSWD_CANT_CHANGE`, `SMARTCARD_REQUIRED`, `TRUSTED_FOR_DELEGATION`, ...)
with the account comment in brackets. By default only normal user accounts
are enumerated (`FILTER_NORMAL_ACCOUNT`); `all` removes that filter. Password
hashes are never accessed - only the password-age metadata returned by the
API. Output capped at 1000 accounts. Remote enumeration requires admin rights
on the target.

### 21. `disks` - logical drives

```
disks
```

Uses `GetLogicalDriveStringsA`, `GetDriveTypeA`, `GetVolumeInformationA` and
`GetDiskFreeSpaceExA`. For each drive: type (`Fixed`, `Removable`, `Network`,
`CD-ROM`, `RAMDisk`), filesystem (NTFS, FAT32, exFAT, ...), volume label,
serial number, volume flags (compressed, read-only, encryption support,
named streams) and capacity/free space in GB with free percentage. Empty
optical drives and disconnected network shares are shown with `(n/a)` volume
details instead of failing. Works as any user; useful for spotting BitLocker
volumes, removable media, mapped shares and data drives.

### 22. `software` - installed software inventory

```
software                 everything found
software 7-zip           filter on name, publisher or version
software microsoft
```

Reads the Uninstall registry keys (read-only):

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` (64-bit view)
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall`

For every subkey it reads `DisplayName`, `DisplayVersion`, `Publisher` and
`InstallDate`. Entries without a `DisplayName`, with `SystemComponent=1`, or
with a `ParentKeyName` (updates/patches) are skipped. Identical name+version
entries across the 64-bit and 32-bit HKLM views are collapsed, results are
sorted by name and capped at 600 entries. Output:
`Name (Version) - Publisher [InstallDate]`. Useful for spotting vulnerable
or remote-access software (VPN clients, password managers, remote admin
tools, outdated browsers/runtimes).

### 23. `drivers` - kernel and filesystem drivers

```
drivers                  all drivers
drivers running          only running drivers
drivers filesys
drivers \temp\
drivers defender
```

Calls `EnumServicesStatusExA` with `SC_ENUM_PROCESS_INFO`, `SERVICE_DRIVER`
(kernel, filesystem, adapter and recognizer drivers) and `SERVICE_STATE_ALL`.
For each driver `OpenServiceA` + `QueryServiceConfigA` fetches the start type
(`BOOT`, `SYSTEM`, `AUTO`, `DEMAND`, `DISABLED`) and binary path. Output:
state, start, type (`kernel`, `fs`, `kernel+fs`, ...), service name and image
path, with the display name in brackets when it differs. The filter is a
case-insensitive substring matched against name, display name, path, state,
start type and type (so `running`, `filesys`, `defender`, `\\temp\\` all
work). Read-only, no admin rights needed. Handy for spotting third-party
drivers, filesystem filter drivers (EDR/AV hooks) and images loaded from
unusual directories. Output capped at 600 entries.

### 24. `netcfg` - local IPv4 network configuration (`netcfg.c`)

```
netcfg
```

Wraps three read-only iphlpapi calls:

- `GetNetworkParams` - host name, domain, node type (broadcast, peer-to-peer,
  mixed, hybrid), routing/proxy/DNS enable flags, configured DNS servers
- `GetIpAddrTable` - IPv4 interfaces: index, address, netmask, broadcast
- `GetIpForwardTable` - IPv4 routes: destination, netmask, gateway,
  interface index, route type (`direct`, `indirect`, ...), metric, protocol

Tables are allocated with the standard sizing-retry loop (`HeapAlloc` +
`ERROR_INSUFFICIENT_BUFFER`), up to three attempts, and freed afterwards.
Shows up to 64 interfaces and 100 routes with a `... N more` note beyond the
cap. IPv4 only, no admin rights needed. Complements `hostinfo` (OS/role),
`arp` (neighbours) and `portscan` (open ports) with the local routing view.

### 25. `dnsq` - DNS record query (`dnsq.c`)

```
dnsq example.com
dnsq example.com MX 8.8.8.8
dnsq 10.1.168.192.in-addr.arpa PTR 10.0.0.10
dnsq corp.local SRV
dnsq example.com ANY
```

Arguments: `<name>` (hostname, FQDN or reverse name), optional `[type]`
(`A` default, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `PTR`, `SRV`, `SOA`, `ANY`)
and optional `[server]` (DNS server IPv4 address; uses the system resolver
list when omitted).

Calls `DNSAPI!DnsQuery_A` with `DNS_QUERY_BYPASS_CACHE |
DNS_QUERY_NO_HOSTS_FILE`, so answers come from DNS rather than the local
resolver cache or `hosts` file, passing a one-address `IP4_ARRAY` when a
server is specified. Results are freed with `DnsRecordListFree`. Output:
record name, TTL, type and decoded data (A dotted quad, AAAA, target name
for CNAME/NS/PTR, `preference exchange` for MX, quoted strings for TXT,
`priority weight port target` for SRV, primary/admin/serial for SOA; other
types show type and byte length). Up to 64 records printed. Common Windows
DNS error codes (NXDOMAIN 9003, no records 9501, SERVFAIL 9002, refused
9005) get a short hint.

Read-only (ordinary recursive DNS lookups) and works without admin rights.
Queries are visible to the DNS server and may be logged. The hand-written
`DNS_RECORD` struct was ABI-checked against MinGW's `DNS_RECORDA` for every
field offset the BOF reads; the real union is larger, which is safe because
the BOF never allocates the structure itself.

### 26. `banner` - TCP banner / HTTP header grab (`banner.c`)

```
banner 192.168.1.10 22
banner example.com 80 http 2000
banner 10.0.0.5 8080 get 3000
```

Arguments: `<host>` (IPv4 or hostname resolved with
`WS2_32!gethostbyname`, IPv4 only), `<port>` (1-65535), optional
`[read|http|get]` (default `read`) and optional `[timeout_ms]` (default
1500, clamped 100..10000).

- `read` - connect and wait for the service banner (SSH, SMTP, FTP, POP3,
  MySQL, ...)
- `http` - send `HEAD / HTTP/1.0` with a `Host` header and read response
  headers
- `get` - send `GET / HTTP/1.0` and read the start of the response

Connect uses a non-blocking `connect()` bounded by `select()` and checks
`SO_ERROR` via `getsockopt`, then captures up to 1024 bytes. In `http`/`get`
mode capture stops after `\r\n\r\n`; in `read` mode it stops after 250 ms of
silence following the first bytes or at the timeout, whichever comes first.
Output is sanitized: `\r` is dropped, control bytes become `.`, and the
capture is printed with byte count and elapsed milliseconds.

Active reconnaissance: the connection and HTTP request appear in target
logs. Nothing is brute-forced and nothing beyond the single HTTP request is
sent. IPv4 only.

### 27. `bigfiles` - largest files under a directory (`bigfiles.c`)

```
bigfiles                         C:\Users, top 20, depth 6
bigfiles D:\Data 50 8            explicit path, count and depth
bigfiles C:\ 100 3               top 100, only three levels deep
```

Arguments: optional `[path]` (default `C:\Users`), `[count]` (default 20,
clamped 1..100), `[maxdepth]` (default 6, clamped 1..12).

Walks the tree with `FindFirstFileA`/`FindNextFileA` (no shell, no
subprocess), keeps the top N largest files in a heap array (insertion by
smallest-element replacement, then Shell sort descending) and prints rank,
exact bytes, human-readable size (B/KB/MB/GB/TB) and full path. Hidden and
system files are included; directory reparse points (junctions/symlinks) are
skipped to avoid loops; unreadable directories are skipped silently. Work is
capped at 500000 scanned files with a warning note, and the heap array is
freed at the end. Strictly read-only. Handy for spotting large archives,
backups, databases, disk images and forgotten installers.

### 28. `defenses` - local defensive posture audit (`defenses.c`)

```
defenses
```

Read-only registry audit of local defensive settings, printed as `[ OK ]`,
`[WARN]` or `[INFO]` with a summary line. Nothing is modified.

| Section | What is checked |
|---------|-----------------|
| **Microsoft Defender** | `DisableAntiSpyware`, `DisableRealtimeMonitoring`, `DisableBehaviorMonitoring`, `DisableIOAVProtection`, `DisableScriptScanning` under policy keys; `Real-Time Protection\Disable*` policy and local values; presence of the `Policy Manager` key; `Features\TamperProtection` (5 = enabled); readable exclusion lists (`Paths`, `Extensions`, `Processes`, `IPAddresses`) for local and policy keys |
| **Windows Firewall** | per profile (`DomainProfile`, `StandardProfile` = Private, `PublicProfile`): `EnableFirewall`, `DefaultInboundAction`, `DefaultOutboundAction` (`0` = allow, `1` = block) |
| **UAC** | `EnableLUA`, `ConsentPromptBehaviorAdmin`, `PromptOnSecureDesktop`, `FilterAdministratorToken`, `LocalAccountTokenFilterPolicy` |
| **PowerShell** | `ExecutionPolicy` preference and machine policy; Bypass/Unrestricted flagged as WARN |
| **SmartScreen** | `EnableSmartScreen` policy/Explorer preference and `ShellSmartScreenLevel` |

This is a registry posture snapshot, **not** a live service check: Defender
can be enabled in the registry while its service is stopped. Exclusion keys
are often ACL-protected on modern Windows or hidden by Tamper Protection;
unreadable values are skipped, and a missing value is reported as INFO with
the usual Windows default rather than guessed. No admin rights required for
the values a standard user can read.

---

## Command reference - CREDENTIALS

> **Design rule for this tab:** metadata, inventory and hygiene only. No
> credential theft, no LSASS access, no secret extraction, no decryption.
> Every tool here is read-only and intended to show defenders and auditors
> where credential risk lives.

### 29. `credman` - Credential Manager vault metadata

```
credman                 all vault entries for the current logon session
credman github          filter on target, username, comment or type
```

Calls `CredEnumerateA(NULL, CRED_ENUMERATE_ALL_CREDENTIALS, ...)` and prints
per entry: target name, type (`Generic`, `DomainPassword`,
`DomainCertificate`, `DomainVisiblePassword`, `GenericCertificate`,
`DomainExtended`), username, persistence (`Session`, `LocalMachine`,
`Enterprise`), **blob length only**, last-written local time and comment.
The `CredentialBlob` is **never read, decrypted or printed** - the BOF only
reads the length field to show that a secret is stored. An empty vault is
reported as `ERROR_NOT_FOUND`. Works in the current user's context without
elevation (Credential Manager is per-user). Useful for finding stale saved
credentials (e.g. old RDP/UNC/OneDrive/legacy app entries) and old
last-written dates that should be rotated or removed.

### 30. `credscan` - metadata-only credential artifact sweep

```
credscan                        scan C:\Users, depth 5 (defaults)
credscan C:\Users\alber 6       explicit path and depth
credscan D:\ 4                  another volume
```

Recursively lists files whose **names** match a curated list of
credential-related artifacts and tags each hit with a category:

| Category | Matches |
|----------|---------|
| `SSH key` | `id_rsa*`, `id_dsa*`, `id_ecdsa*`, `id_ed25519*` (excluding `*.pub`) |
| `KeePass` | `*.kdbx`, `*.kdb` |
| `PasswordSafe` | `*.psafe3` |
| `PuTTY key` | `*.ppk` |
| `VPN config` | `*.ovpn` |
| `Key/cert` | `*.p12`, `*.pfx`, `*.pem`, `*.key`, `*.jks`, `*.keystore` |
| `Cloud/CLI` | `.npmrc`, `.pypirc`, `.netrc`, `_netrc`, `.git-credentials`, `.htpasswd`, `credentials.db`, `credentials.json`, `accessTokens.json`, `azureProfile.json`, `application_default_credentials.json`, `\.aws\credentials`, `\.kube\config`, `\.docker\config.json` |
| `OAuth secret` | `client_secret*.json` |
| `Dotenv` | `.env` |
| `Unattend` | `unattend.xml`, `autounattend.xml`, `sysprep.xml`, `sysprep.inf` |
| `PS history` | `ConsoleHost_history.txt` |
| `App creds` | `winscp.ini`, `filezilla.xml`, `recentservers.xml`, `sitemanager.xml` |

Output per hit: size, local modified time, category and full path, followed
by a summary (artifacts found, directories visited, files examined).

**It never opens, reads, decrypts or exfiltrates matched files** - only
directory entries are read (name, size, mtime). Reparse points (junctions,
symlinks) are not followed; cache/build directories (`$Recycle.Bin`,
`System Volume Information`, `WinSxS`, `.git`, `node_modules`, browser
caches, etc.) are skipped for speed. Defaults: path `C:\Users`, max depth 5
(clamped 0..12), caps of 300 hits and 8000 directories (with a `[!]`
truncation note). Unreadable directories are skipped silently, like
`findfile`. The generic wildcard search in `findfile` remains available if
you need other file names.

### 31. `credposture` - credential-hygiene registry audit

```
credposture
```

Read-only checks of local registry settings, each printed as `[ OK ]`,
`[WARN]` or `[INFO]`, with an `[ OK ] / [WARN] / [INFO]` summary:

| Check | Registry location | Good / bad |
|-------|-------------------|------------|
| `LmCompatibilityLevel` | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` | `>= 3` OK; `0..2` WARN (LM/NTLMv1 allowed); missing = default 3 OK |
| `NoLmHash` | same | `!= 0` OK; missing = default 1 OK; `0` WARN |
| `RunAsPPL` | same | `1` OK (LSA protected process); missing/`0` WARN |
| Credential Guard | `LsaCfgFlags` under Lsa + `EnableVirtualizationBasedSecurity` under `...\Control\DeviceGuard` + `Scenarios\CredentialGuard\Enabled` | enabled via either flag (`1`/`2`) OK; otherwise WARN |
| WDigest `UseLogonCredential` | `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest` | `1` WARN (plaintext caching possible); `0`/missing OK |
| `CachedLogonsCount` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` | `0` OK; `1..4` OK; `> 4` WARN; missing = INFO (Windows default 10 on domain-joined hosts) |
| `AutoAdminLogon` | Winlogon | `1` WARN; otherwise OK |
| `DefaultUserName` | Winlogon | INFO (shown, not secret) |
| `DefaultPassword` | Winlogon | **presence only** - WARN if set, value never printed |

Nothing is modified. Works without admin rights (all values are readable by
standard users). Registry defaults differ across Windows versions; the BOF
states when a missing value is assumed to be the modern default.

### 32. `passwordpolicy` - password and lockout policy audit (`passwordpolicy.c`)

```
passwordpolicy                   local computer
passwordpolicy \\FILESRV01       remote host ("." also means local)
```

Calls `NETAPI32!NetUserModalsGet` (wide netapi32) with `NetApiBufferFree`:

- **level 0** - minimum password length, maximum password age, minimum
  password age, password history length, force-logoff time
- **level 3** - lockout threshold, lockout duration, lockout observation
  window

Each item is printed as `[ OK ]`, `[WARN]` or `[INFO]` with a summary:

| Setting | Verdict |
|---------|---------|
| Minimum password length | `0` WARN; `1..7` WARN; `>= 8` OK |
| Maximum password age | `Never` OK (modern guidance); `< 30` days WARN; `30..365` OK; `> 365` INFO |
| Minimum password age | `0` INFO (default on standalone hosts); otherwise OK |
| Password history | `0` WARN; `1..4` INFO; `>= 5` OK |
| Lockout threshold | `0` WARN (never locks out); `1..10` OK; `> 10` WARN |
| Lockout duration | `0` or `forever` OK; timed INFO |
| Lockout observation window | INFO |

No passwords, hashes or user data are read and nothing is modified. Local
enumeration works as any user; remote enumeration may require admin rights
on the target (access denied is reported explicitly).

---

## Using with Cobalt Strike / other loaders

The objects are standard x64 COFF files whose only undefined symbols are
`__imp_Beacon*` and `__imp_<DLL>$<Function>` - the convention expected by
Cobalt Strike Beacon and reproduced by Havoc's `CoffeeLdr`. The BOFs call
only two Beacon APIs, both long-standing:

- `BeaconPrintf` (`CALLBACK_OUTPUT`, `CALLBACK_ERROR`)
- `BeaconIsAdmin` (`sitrep`, `privs`)

Arguments are parsed by the kit's own parser (`include/bofcommon.h`), which
accepts:

1. raw console text (`inline-execute file.o arg1 arg2`),
2. Havoc Python `Packer` buffers (`<u32 total_size>` + length-prefixed strings),
3. Cobalt Strike `bof_pack` string buffers (no total-size header).

So in Cobalt Strike you can either pass raw arguments from the Beacon console
or pack strings with `bof_pack` in an Aggressor script and register commands
the same way as any other BOF. All new BOFs take only string arguments (the
numeric `timeout`/`parallel`/`maxdepth` values are passed as decimal strings
and parsed inside the BOF), so they work with plain string packing in any
loader. Cobalt Strike was not available in the authoring environment, so this
path is supported by design and by the compatible symbol/import format, but
has not been run against a live Cobalt Strike team server.

---

## Building

### Requirements

- Linux with `x86_64-w64-mingw32-gcc` (MinGW-w64 GCC; tested with GCC 16)
- `x86_64-w64-mingw32-objdump` and `stat` (for `make check`)
- `make`

On Kali/Debian/Ubuntu: `sudo apt install gcc-mingw-w64-x86-64 binutils-mingw-w64-x86-64 make`

### Make targets

| Command | Effect |
|---------|--------|
| `make` | Compile every `src/post/*.c`, `src/recon/*.c`, `src/credentials/*.c` into `dist/<name>.x64.o` |
| `make check` | Build, then run `scripts/check.sh` on all objects |
| `make clean` | Remove `dist/*.x64.o` |

Object files are placed flat in `dist/` regardless of their source category,
so the Havoc module and `inline-execute` paths stay simple
(`dist/<name>.x64.o`). Build artifacts are git-ignored; run `make` after
cloning.

### Manual one-file build

The Makefile is a thin wrapper around the same simple command shown in the
BOF tutorial. To build a single file by hand:

```bash
cd src/post
x86_64-w64-mingw32-gcc -I../../include -c psx.c -o psx.o
```

or with the smaller freestanding flags used by the Makefile:

```bash
x86_64-w64-mingw32-gcc -Os -fno-stack-protector -fno-asynchronous-unwind-tables \
  -fno-unwind-tables -fno-jump-tables -fno-ident -ffreestanding -fno-builtin \
  -fno-tree-loop-distribute-patterns -fno-common -Iinclude -c src/post/psx.c -o dist/psx.x64.o
```

`make` is recommended: it keeps flags consistent across files and lets
`make check` validate the result.

### Adding your own BOF

1. Create `src/<category>/<name>.c` where `<category>` is `post`, `recon` or
   `credentials`, with `#include "beacon.h"` and `#include "bofcommon.h"`.
2. Export `void go(char *args, int len)`.
3. Never use libc (`memcpy`, `strlen`, `snprintf`, ...); use the helpers in
   `bofcommon.h` and `BeaconPrintf`.
4. Declare every Windows API you call as an `__imp_`-style import, e.g.
   `WINBASEAPI BOOL WINAPI KERNEL32$CloseHandle(HANDLE);` and call it as
   `KERNEL32$CloseHandle(h);`.
5. Do not declare zero-initialized mutable globals unless they are annotated
   with `BOF_DATA` (or allocated on the heap).
6. Run `make check`. It must report `ok` for your object.

The Makefile has one pattern rule per category directory; adding a new
category means adding one pattern rule and extending the `SRCS` wildcard
list.

---

## How it works (design notes)

These details are what make the difference between a BOF that works in one
loader and a BOF that crashes or prints garbage in another.

### Symbol convention

Each Windows API call is declared with the library prefix, for example:

```c
WINBASEAPI BOOL WINAPI KERNEL32$CloseHandle(HANDLE hObject);
WINADVAPI  LONG WINAPI ADVAPI32$RegOpenKeyExA(HKEY, LPCSTR, DWORD, REGSAM, PHKEY);
```

The compiler emits an undefined symbol named `__imp_KERNEL32$CloseHandle`.
The loader (Havoc `CoffeeLdr` or Cobalt Strike Beacon) resolves
`__imp_<LIB>$<FUNC>` by loading `<LIB>` (here `KERNEL32`, `ADVAPI32`,
`NETAPI32`, `IPHLPAPI`, `WS2_32`, `USER32`, `NTDLL`, `WTSAPI32`, `DNSAPI`)
and calling
`GetProcAddress` for `<FUNC>`; `__imp_Beacon*` resolves to the loader's own
Beacon API table. `make check` fails the build if any undefined symbol does
not start with `__imp_`, which catches accidental libc calls such as
`memcpy`, `__stack_chk_fail` or `__WSAFDIsSet`.

**`FD_ISSET` caveat:** the Winsock `FD_ISSET` macro expands to a call to
`__WSAFDIsSet`, which is an ordinary undefined symbol (not `__imp_*`) and
would fail both the static check and some loaders. `portscan.c` therefore
tests `fd_set.fd_array[]` directly with its own `ps_fd_isset()` helper;
`FD_ZERO` and `FD_SET` are plain macros and are safe to use. `banner.c`
only ever watches one socket at a time, so it defines `FD_SETSIZE 8` before
including `winsock2.h` instead of the default 1024 - the Winsock `fd_set`
stores socket handles (not bit indexes), and a 1024-entry `fd_set` would
blow past the 4 KB stack-probe threshold.

### The Havoc `.bss` trap

COFF has `.bss` sections with `SizeOfRawData = 0` and a non-zero `VirtualSize`
meant to be zero-filled by a linker. Havoc's `CoffeeLdr` allocates memory by
summing `SizeOfRawData` of all sections and copying raw data; `.bss` is not
backed at all. A zero-initialized global therefore points into whatever
memory follows the copied image - in practice the `.bss` symbol overlaps
`.rdata` or other data, and writes corrupt it silently.

`-fno-zero-initialized-in-bss` does **not** fix this with MinGW GCC 16:
zero-initialized statics still land in `.bss`. The kit solves it by placing
every zero-initialized mutable global in `.data` explicitly:

```c
static bof_args_state g_bof_args BOF_DATA;   /* __attribute__((section(".data"))) */
```

`.data` has raw contents (the zeros are stored in the object file), so
`SizeOfRawData` covers it and the loader copies it normally. For the same
reason `regq.c` marks its output counters with `BOF_DATA`. `scripts/check.sh`
verifies that `.bss` is empty and contains no symbols for every object.

Mutable locals on the stack are fine. Any per-run state larger than a few
hundred bytes (portscan sockets/fd_sets/results, ARP entries, software
entries, driver entries, Credential Manager time buffers, recursion path
buffers where practical) is heap-allocated. The largest single stack frame
across all 32 objects is 3528 bytes (`credscan.x64.o`), below the 4 KB
Windows stack-probe threshold, and no object imports a `chkstk` helper.
Among the new BOFs the largest frames are 2960 bytes (`banner.x64.o`),
2680 bytes (`schtasks.x64.o`, `sch_walk`), 2408 (`autoruns.x64.o` and
`bigfiles.x64.o`); `schtasks.c` marks `sch_parse_file` `noinline` so its
seven XML buffers stay out of the recursive `sch_walk` frame. Recursion in
`find.c` (`maxdepth` <= 16), `credscan.c` (`maxdepth` <= 12), `bigfiles.c`
(`maxdepth` <= 12) and `schtasks.c` (`depth` <= 8) is bounded and does not
follow reparse points.

### Argument handling

`include/bofcommon.h` implements `ba_init(args, len)`, `ba_str()` and
`ba_int()`. Detection on init:

| Payload | Detected mode |
|---------|---------------|
| `<u32 N>` header where `N == len - 4` **and** the rest parses exactly as length-prefixed items | Havoc `Packer` (mode 1) |
| first 4 bytes look like a valid small length (`0 < w0 <= len - 4`) | Cobalt Strike `bof_pack` strings, or Havoc fallback (mode 2) |
| anything else (normal console text, empty, < 4 bytes) | raw text (mode 0) |

The strict "parses exactly" check for mode 1 matters: a Cobalt Strike payload
whose first string length happens to equal `len - 4` would otherwise be
misread as a Havoc buffer. Mode 2 is the fallback for both Havoc and CS
buffers without a header. Raw mode splits on whitespace and supports single
and double quotes; all modes decode into a ring of 4 slots of 512 bytes each
(`BA_SLOTS`, `BA_LEN`), so a BOF can hold at most four arguments and each
argument is truncated to 511 characters. (`regq` and `portscan` use exactly
four; `localadmins`/`netusers`/`credscan`/`dnsq`/`bigfiles` use three,
`autoruns`/`schtasks`/`env`/`passwordpolicy` one.) The module packs numeric
parameters as decimal strings, so every BOF reads all its arguments with
`ba_str()` and parses numbers itself via `bof_parse_uint()` (clamping to a
safe range) or `bof_utoa_u64()` for unsigned 64-bit output.

Because the parser ignores the loader's own `BeaconDataParse`, it is
unaffected by the fact that Havoc's `BeaconDataParse` skips four bytes
unconditionally (it expects the `Packer` total-size header) and by the
difference in CS `bof_pack` output. The same object works with raw console
arguments (when the client forwards them intact - see the caveat in [Using
with Havoc](#using-with-havoc)) and with packed buffers sent by the Python
module or an Aggressor script.

### Unicode (wide) APIs and netapi32

`bofcommon.h` provides `bof_w2a()` (UTF-16 to UTF-8) and `bof_a2w()`
(UTF-8 to UTF-16) so BOFs can call Unicode Win32 APIs and still print
readable console output.

The unsuffixed exports of `netapi32.dll` (`NetShareEnum`, `NetSessionEnum`,
`NetWkstaUserEnum`, `NetServerGetInfo`, `NetWkstaGetInfo`, `NetUserEnum`,
`NetLocalGroupGetMembers`, `NetUserModalsGet`) are the **Unicode** entry
points: they take wide
server/group names and return structures with `LPWSTR` string fields. This
was verified against MinGW's declarations/import library, Wine/ReactOS
`netapi32.spec` (`wstr` arguments), and Havoc Demon's own usage (which passes
`LPWSTR` to `NetUserEnum`/`NetShareEnum`). All netapi32 BOFs in this kit -
including the updated `shares.c` - therefore use `WCHAR` buffers and custom
wide `*_INFO_*` structs (the ANSI variants are not exported by Windows
netapi32). The earlier ANSI-string version of `shares.c` was corrected in
this batch; its output now decodes UTF-16 names properly (non-ASCII share
names/comments print as UTF-8).

`schtasks.c` uses `bof_w2a()` to convert the UTF-16 LE task XML files read
from `System32\Tasks` into UTF-8 before parsing; BOM-less UTF-16 (detected
by `<` followed by a NUL byte), UTF-8 with BOM and plain ANSI are handled as
well. `sessions.c` and `passwordpolicy.c` use the ANSI/WTS and wide NetAPI
entry points respectively.

### Output

Only `BeaconPrintf` is used (`CALLBACK_OUTPUT` for data, `CALLBACK_ERROR` for
errors). Havoc implements it on top of MSVCRT `vsnprintf`, so format
specifiers follow MSVCRT rules: `%I64u` / `%I64X` for 64-bit values, `%lu`
for `DWORD`, `%p` for pointers. The BOFs do not use `BeaconFormat*` because
Havoc's implementation of those functions has had correctness issues, and
they do not rely on output flushing between calls.

### Memory and handles

All dynamic buffers come from `GetProcessHeap`/`HeapAlloc` and are freed on
every path, including error paths. Registry, service, file, socket and token
handles are closed (`closesocket`, `CloseServiceHandle`, `RegCloseKey`,
`CloseHandle`); `WSACleanup` is called after `WSAStartup`. NetAPI buffers are
released with `NetApiBufferFree`; SID strings with `LocalFree`; Credential
Manager arrays with `CredFree`. `portscan` closes every socket either when
the connection completes, times out, or fails.

---

## Compatibility and limitations

- **Architecture: x64 only.** Only `dist/*.x64.o` are built and tested. The
  Havoc module detects x86 Demons and refuses to run them. An x86 build would
  need its own objects and testing; none are shipped.
- **API availability:** targets 64-bit Windows 7/Server 2008 R2 or newer
  (uses `QueryFullProcessImageNameA`, `GetTickCount64`,
  `GetExtendedTcpTable`, `TokenElevation`, `RtlGetVersion`, CryptoAPI
  AES provider, `CredEnumerateA`, `GetIpNetTable`, `WTSEnumerateSessionsA`,
  `DnsQuery_A`, `NetUserModalsGet`). Windows 10/11 and Server 2016+ is the
  expected environment; `credposture`'s and `defenses`' newer registry
  values are reported as INFO with defaults when absent on older systems.
- **`ports` and `portscan` are IPv4-only** by design; IPv6 is not handled.
- **`winlist` sees only the current window station/desktop** (normally the
  interactive session where the process runs). It does not enumerate windows
  in other sessions.
- **`shares` remote session/logon enumeration needs admin rights** on the
  remote host; the BOF reports access denied and continues. `hostinfo`,
  `localadmins` and `netusers` also depend on remote RPC access/permissions
  and report access denied clearly.
- **`portscan` is a TCP connect scan only** - no SYN/UDP scans, no banner
  grabbing, no OS detection. It is noisy and generates connection attempts
  on every probe. Default timeout 400 ms can miss heavily filtered hosts;
  caps are 4096 hosts / 200000 probes / 65536 results per run. CIDR prefixes
  below `/20` are rejected.
- **`arp`'s vendor column is a small built-in OUI hint table**, not a full
  IEEE registry lookup; unknown prefixes show `unknown` or `locally
  administered`. The table only reflects recent local neighbour traffic.
- **`drivers` and `software` cap output at 600 entries**; software skips
  entries with `SystemComponent=1` or `ParentKeyName` and needs the Uninstall
  keys to be populated by the installers. `drivers` relies on
  `EnumServicesStatusExA(SERVICE_DRIVER)` and `QueryServiceConfigA`, so
  unusual drivers not registered as services will not appear.
- **`disks` shows `(n/a)`** for empty optical drives and disconnected network
  shares where `GetVolumeInformationA`/`GetDiskFreeSpaceExA` fail.
- **`regq` reads the 64-bit registry view.** Use `WOW6432Node` explicitly to
  reach 32-bit settings. Recursion depth is capped at 12 and output at 5000
  lines; binary values are previewed (32 bytes), not dumped.
- **`hashfile` requires the Enhanced RSA and AES provider** (present on
  Windows Vista+ with normal CryptoAPI configuration). It will fail cleanly
  with the provider error if unavailable.
- **`findfile`** caps results at 500, does not follow reparse points, and
  silently skips directories the token cannot open. Pattern matching is the
  `FindFirstFile` wildcard syntax, not regular expressions.
- **`credman` never reads `CredentialBlob`** - it prints only its length and
  other metadata. It enumerates the credentials of the logon session running
  the BOF (normally the current user); credentials of other users are not
  visible without their context. Some enterprise-managed or certificate
  entries may be hidden by policy.
- **`credscan` is filename/path-pattern based and metadata-only**: it never
  opens matched files, so it cannot confirm whether a file actually contains
  a usable secret (a `.env` may be a template, an `id_rsa` may be public or
  encrypted). Caps: 300 hits, 8000 directories, depth 0..12; unreadable
  directories are skipped silently; reparse points and cache/build directories
  are skipped by design.
- **`credposture` is a registry heuristic**, not a full security baseline:
  it reports configured values and their common interpretations, cannot
  detect GPO/Intune enforcement state, whether Credential Guard is actually
  running (only registry intent), or non-default OS-specific defaults. The
  `DefaultPassword` value is checked for presence only and never printed.
- **`sessions` relies on WTS APIs**: on hardened hosts or for sessions
  owned by other users some fields (user, client address/name, protocol) may
  be unavailable and are shown as `-`. RDP client IP extraction is IPv4
  only; IPv6 clients show `IPv6`.
- **`autoruns` reads the well-known Run/RunOnce, Policies, Winlogon and
  Startup locations only** (not scheduled tasks, services, WMI
  subscriptions or shell extensions - use `schtasks`/`svc` for two of
  those). Startup-folder `.lnk` targets are not resolved; values are printed
  raw without expanding environment variables; output is capped at 400
  entries.
- **`schtasks` parses the XML task store directly** and therefore needs read
  access to `%SystemRoot%\System32\Tasks` (some tasks/subfolders are
  ACL-restricted and skipped silently). Only the first `<Exec>` action is
  reported, at most 400 tasks / 4000 files / depth 8 / 512 KiB per file; it
  does not contact the Task Scheduler service, so dynamic registration and
  running state are not shown.
- **`env` prints raw environment values**, which may themselves contain
  secrets (tokens, proxy passwords). Machine/user registry values are
  unexpanded; process values are whatever the beacon process inherited.
- **`patches` is a best-effort inventory**, not a compliance scanner:
  superseded updates may remain listed, KB numbers can be missing, and
  third-party product KBs from Uninstall keys can appear. CBS scanning is
  capped at 60000 subkeys and output at 500 KB numbers.
- **`netcfg` is IPv4-only** and shows the first 64 interfaces / 100 routes.
  Interface names and IPv6 configuration are not included (use `arp`/
  `portscan`/`dnsq` for related views).
- **`dnsq` and `banner` are active network probes.** DNS queries are visible
  to the configured or specified DNS server and may be logged; `banner`
  opens a TCP connection (and optionally sends one `HEAD`/`GET` request)
  that appears in target logs. `banner` is IPv4-only, captures at most 1024
  bytes and sanitizes control characters to `.`; it does not perform
  protocol-specific parsing beyond stopping HTTP capture at the end of
  headers.
- **`bigfiles` is bounded**: at most 500000 files examined, depth 1..12,
  top 1..100, reparse points skipped, unreadable directories skipped
  silently. Timestamps, owners and hashes are not collected.
- **`defenses` is a registry heuristic**, not a live service check:
  Defender/MPSSVC service state, GPO/Intune enforcement and Tamper
  Protection behaviour are not queried directly; exclusion keys are often
  unreadable and are skipped. Firewall default actions assume the documented
  `0 = allow`, `1 = block` mapping.
- **`passwordpolicy` reads policy metadata only** (no passwords, hashes or
  account data). Remote enumeration via `NetUserModalsGet` may require admin
  rights on the target; thresholds (8+ chars, 5+ history, 30-365 days) are
  common-practice heuristics, not a compliance verdict.
- **BOFs are x64 COFF, not PIC shellcode.** They must be loaded by a BOF
  loader (Havoc `inline-execute`, Cobalt Strike, or a compatible one). They
  are not standalone executables and cannot be used with `shellcode`-style
  loaders.
- **No evasion.** These are plain API calls from the beacon process. Use
  only where the rules of engagement permit read-only enumeration, and
  consider the noise produced by process, registry, file, network and SMB
  APIs.
- **Havoc `Packer` + `Demon.InlineExecute` notes:** the module passes the
  packed buffer with a 4-byte total-size prefix and calls
  `InlineExecute(task, "go", path, args, False)` (non-threaded). If your
  Havoc build resolves relative object paths differently, use the absolute
  path via `BOFKIT_DIR` as described above.

---

## Verification status

What was done in the authoring environment (Linux):

- All 32 BOFs compile with `x86_64-w64-mingw32-gcc` (MinGW-w64 GCC 16) with
  `-Wall -Wextra` and no warnings.
- `make clean && make -j4` succeeds; `make check` passes for all 32 objects:
  `go` is exported, every undefined symbol is `__imp_*` (resolved by Havoc's
  `CoffeeLdr` and Cobalt Strike), `.bss` is empty, and `.text` is non-empty.
  A negative test confirmed that `check.sh` rejects an object with a
  non-empty `.bss` or a non-`__imp_` undefined symbol.
- Hand-written structures used by the new BOFs (`FIXED_INFO`,
  `MIB_IPADDRTABLE`, `MIB_IPFORWARDTABLE`, `WTS_SESSION_INFOA`,
  `WTS_CLIENT_ADDRESS`, `DNS_RECORDA` field offsets, `USER_MODALS_INFO_0/3`)
  were compiled in a static-assert test against MinGW's headers; all sizes
  and offsets the BOFs rely on matched.
- New imports were checked per object; the new DLL modules used are
  `WTSAPI32` (`sessions`) and `DNSAPI` (`dnsq`).
- The argument parser (`include/bofcommon.h`) was compiled with the host
  compiler and exercised against raw text (including quoted arguments),
  Havoc `Packer` buffers (empty, single, multiple items), Cobalt Strike
  `bof_pack` buffers (including the ambiguous "first length equals total - 4"
  case), and exhausted-iterator behavior. All cases parsed as intended.
- The wide-string helpers (`bof_w2a`/`bof_a2w`) and the new parser paths for
  two- to four-argument commands were reviewed by hand; the Havoc module was
  syntax-checked with `python3 -m py_compile` and all 32 commands are
  registered.
- The largest single stack frame allocation across the 32 objects is
  3528 bytes (`credscan.x64.o`), below the 4 KB Windows stack-probe
  threshold; no object imports a `chkstk` helper. New largest frames:
  `banner` 2960, `schtasks` 2680, `bigfiles`/`autoruns` 2408.
- The netapi32 ANSI-vs-Unicode ABI question was settled from MinGW headers
  and import library, Wine/ReactOS spec files, and Havoc Demon's usage; all
  netapi32 BOFs (including the corrected `shares.c`) use wide strings.

What was **not** done:

- **No runtime execution on a live Windows host was performed as part of
  this repository's build.** The BOFs have been compiled and statically
  validated only, and no Windows runtime or Wine was available in the
  authoring environment. **This includes all 11 BOFs added in the latest
  batch** (`sessions`, `autoruns`, `schtasks`, `env`, `patches`, `netcfg`,
  `dnsq`, `banner`, `bigfiles`, `defenses`, `passwordpolicy`) as well as the
  earlier batch: their logic was desk-checked and compile-tested, not run on
  Windows. Before relying on them in an engagement, run them in an isolated
  Windows lab VM matching your target
  (ideally x64 Windows 10/11 with a non-English locale too), confirm the
  output for your case, and observe how your EDR reacts.
- No testing against a live Cobalt Strike team server was performed.
- No packet capture was taken of `portscan` traffic; behavior is as designed
  in code (non-blocking `connect` + `select` + `SO_ERROR`).

If something fails at runtime, please capture the Windows build number
(`winver`), process architecture (x64 vs x86), loader (Havoc version /
Cobalt Strike version), the exact arguments, and any error text printed by
the BOF, and open an issue.

---

## Repository layout

```
havoc-bof-kit/
├── include/
│   ├── beacon.h          official HelpSystems beacon.h (unmodified, CS 4.12)
│   └── bofcommon.h       freestanding helpers, wide-string conversion + argument parser
├── src/
│   ├── post/             TAB: POST (#1-#15)
│   │   ├── sitrep.c      #1  sitrep
│   │   ├── psx.c         #2  psx
│   │   ├── ports.c       #3  ports
│   │   ├── shares.c      #4  shares
│   │   ├── privs.c       #5  privs
│   │   ├── svc.c         #6  svc
│   │   ├── windows.c     #7  winlist
│   │   ├── regq.c        #8  regq
│   │   ├── find.c        #9  findfile
│   │   ├── hashfile.c    #10 hashfile
│   │   ├── sessions.c    #11 sessions
│   │   ├── autoruns.c    #12 autoruns
│   │   ├── schtasks.c    #13 schtasks
│   │   ├── env.c         #14 env
│   │   └── patches.c     #15 patches
│   ├── recon/            TAB: RECON (#16-#28)
│   │   ├── portscan.c    #16 portscan
│   │   ├── arp.c         #17 arp
│   │   ├── hostinfo.c    #18 hostinfo
│   │   ├── localadmins.c #19 localadmins
│   │   ├── netusers.c    #20 netusers
│   │   ├── disks.c       #21 disks
│   │   ├── software.c    #22 software
│   │   ├── drivers.c     #23 drivers
│   │   ├── netcfg.c      #24 netcfg
│   │   ├── dnsq.c        #25 dnsq
│   │   ├── banner.c      #26 banner
│   │   ├── bigfiles.c    #27 bigfiles
│   │   └── defenses.c    #28 defenses
│   └── credentials/      TAB: CREDENTIALS (#29-#32), metadata/hygiene only
│       ├── credman.c     #29 credman
│       ├── credscan.c    #30 credscan
│       ├── credposture.c #31 credposture
│       └── passwordpolicy.c #32 passwordpolicy
├── dist/                 build output: <name>.x64.o (git-ignored, flat)
├── havoc/
│   └── bofkit.py         optional Havoc Python module (registers all 32 commands)
├── scripts/
│   └── check.sh          static COFF validation (used by `make check`)
├── Makefile
├── LICENSE
└── README.md
```

---

## Credits and license

- `include/beacon.h` is copied verbatim from the official HelpSystems
  Cobalt Strike documentation:
  <https://hstechdocs.helpsystems.com/kbfiles/cobaltstrike/attachments/beacon.h>
  (SHA-256 `11573d4e6a2883be8a1371faa4f0f2c371ed0eb35b15f999d67ef670648a91c9`).
  Copyright and license for that header belong to HelpSystems/Fortra.
- Havoc compatibility details (COFF loader symbol format, `SizeOfRawData`
  allocation, `BeaconDataParse` behavior, `Packer` format) were checked
  against the open-source Havoc repository:
  <https://github.com/HavocFramework/Havoc>.
- The netapi32 Unicode ABI details were cross-checked against MinGW-w64
  headers, Wine/ReactOS `netapi32.spec`, and Havoc Demon's command
  implementations.
- Everything else in this repository is released under the MIT License; see
  [LICENSE](LICENSE).

Use responsibly and only within explicit authorization.
