# Intention.py
<img width="1165" height="765" alt="image" src="https://github.com/user-attachments/assets/1a951fa6-62f6-4ffc-b0cc-1e4a457d88b2" />

# Intention.py

**A read-only collector of the commands people typed at a shell prompt on
Windows:** CMD, PowerShell, Git Bash, MSYS2, Cygwin, WSL, and a handful of less
common shells, with the installation and configuration facts needed to read
them correctly.

For every shell it looks for, Intention.py reports whether it recovered history,
confirmed there was none, or **could not establish either**. Then it shows
exactly where each timestamp came from.

- Version 1.4.1 · Python 3.10+ · a single file, standard library only
- Optional: [`rich`](https://github.com/Textualize/rich) for nicer terminal
  tables; `python-registry` to read an offline `NTUSER.DAT` without Windows
- Read-only, with the exceptions listed under
  [What it will never do](#what-it-will-never-do-and-where-that-has-limits)
- One plaintext report per run, with optional JSON, CSV and HTML exports

> **Status:** verified on Windows 11 Home 26H2 (build 26300) with Python 3.14,
> elevated and unelevated. Several shells and modes have been tested only
> against fixtures built from their documented file formats. See
> [Verified vs. not yet verified](#verified-vs-not-yet-verified).

---

## Why it exists

Shell history is some of the most revealing evidence on a machine, and some of
the most misread. Most of it carries **no timestamp per command**, yet it's
routinely shown as if every line happened when the file was last saved. And
when a tool finds nothing, it usually can't tell you whether nothing was there
or whether it couldn't look.

Intention.py is built around three refusals:

1. **It never invents a time.** Every row says where its timestamp came from,
   if it has one. A blank time means the artifact recorded none.
2. **It never turns "couldn't read" into "nothing there".** A denied,
   unreadable, oversized or link-refused file is reported as unanswered, for
   every shell, never as absent.
3. **It never claims more than the evidence supports.** It maps what it sees to
   MITRE ATT&CK techniques, names no threat groups, and treats a shell being
   present as a fact about the machine, not evidence of an intrusion.

---

## What it collects

Strings a human typed, pasted or entered at an **interactive** shell prompt.

| Family | Sources |
|---|---|
| **CMD** | The command list of the `cmd.exe` window the tool is run from (what `doskey /history` shows); Clink; Cmder; ConEmu (only a Clink history file beside it, never its settings XML); Windows Terminal (only files clearly named as history) |
| **PowerShell** | PSReadLine history for each host: ConsoleHost, VS Code, ISE, Windows Terminal, one table per host |
| **POSIX shells on Windows** | bash, zsh, fish, ash and sh history under Git for Windows, MSYS2 and Cygwin |
| **WSL** | Registered distros from the `Lxss` registry key; WSL1 history read directly from NTFS; WSL2 through `\\wsl$` only when that share is already responding |
| **Less common shells** | nushell (plain text and SQLite), xonsh (JSON), elvish, Oils (OSH/YSH), ion. Stores it can see but doesn't decode (xonsh SQLite, the elvish database, nushell XML) are listed as present but unparsed |
| **Atuin** | The SQLite database Atuin uses in place of shell history |
| **Installations** | Whether each terminal was ever installed, from the registry and from package managers |
| **Configuration** | Where each shell is told to write its history, and whether history is suppressed, filtered, limited or cleared |

**Opt-in only:** Explorer MRU (`--legacy-explorer`), which is UI activity rather
than command-line history, and language REPLs (`--include-repls`).

**Never collected:** ShellBags, UserAssist, Jump Lists, LNK files, Prefetch,
BAM/DAM, AmCache, Shimcache, SRUM, Event Log 4688/4103/4104, script-block
logging, transcripts, browser or Office MRU, and the clipboard. No hooking, no
keylogging, no access to process memory. From shell configuration files it
keeps **only** lines that control where history goes or whether it survives;
`$PATH`, aliases, functions, prompts and exported credentials are never
captured.

---

## Reading the output

The output carries **data only**. Everything that explains how to read it is in
this README.

- **Terminal:** the run header, the shell inventory, the ATT&CK techniques
  observed, a count of collection errors, and the path to the report.
- **`.txt` report (the record):** the header, the shell inventory, installation
  records, the timeline, the ATT&CK techniques, a contents list, every
  recovered command grouped by shell and file, and any collection errors.
- **JSON:** everything, including the presence table and explanatory fields,
  for tooling.

### Presence

| Value | Meaning |
|---|---|
| `Present (n entries)` | History recovered |
| `None detected` | Every candidate location was checked and none existed. A result, not a gap |
| `None recovered (n empty artifact(s) present)` | A history file exists but is empty: truncated or cleared, not the same as never existing |
| `Unreadable - not answered (n path(s))` | Something exists that couldn't be read: denied, unreadable, over 32 MB, not a regular file, content the parser didn't recognise, or a link refused for pointing outside its folder. **Never the same as absence** |
| `Not checked` | Excluded with `--sources` |
| `Volatile - not persisted` | Native `cmd.exe`: history lives only in its window and never reaches disk |

**The live CMD session row** reads the command list of the console window the
tool runs in. If no `cmd.exe` is attached to that window, for example when
launched from PowerShell, it shows `None detected`: there is no CMD session
there to read. Other Command Prompt windows are never visible to it.

### Installed and LastWrite

Both columns are **leads, not facts.** `Installed` means an installation
record was found, either in the registry (HKLM/HKCU Uninstall, WOW6432Node, MSI
InstallProperties) or in a package manager (scoop, winget portable,
chocolatey, cargo, pip/conda). A registry date is the installer's own
`InstallDate`; a package-manager date is when the package folder was created.
`yes` means a record without a date, and `built-in` means it ships with Windows.
Package-manager entries are also marked `installed`, `remnant` or `ambiguous`
from what the folder actually contains.

Install dates and file times shift with updates and are easy to change.
Confirming one needs a Volume Shadow Copy or `windows.old` comparison, which
this tool doesn't do. **A dash is not proof the software was never installed:**
a clean uninstall removes its registry entry, and portable builds never
register anywhere. Registry install records need live access, so the column
stays blank against an offline hive.

### Who: privilege and account

Each row shows `<privilege>:<account>`, for example `usr:jdoe`.

| Label | Meaning |
|---|---|
| `system` | SYSTEM (S-1-5-18) |
| `service` | LocalService or NetworkService (S-1-5-19, S-1-5-20) |
| `adm` | The built-in Administrator account (RID 500) |
| `usr` | Any other account |
| `unk` | SID unknown |

History under the SYSTEM profile can only have been written by something
running as SYSTEM, which makes it the artifact to look for after a privilege
escalation. **There is deliberately no "elevated" label.** An administrator's
elevated and normal shells write to the *same* history file, so whether a
session was elevated can't be recovered. A SID identifies an account, not a
person. The header's `Collector elevated` field describes this tool's own
process, never a collected session.

### Timestamps: read this before trusting any time

The `t` column shows where each row's time came from.

| Tag | Provenance | Meaning |
|---|---|---|
| `exact` | `histtimeformat_epoch`, `db_recorded_epoch` | The shell or its database wrote a time for this command (bash `HISTTIMEFORMAT`, zsh `EXTENDED_HISTORY`, fish `when:`, nushell SQLite, Atuin) |
| `exact*` | `clink_embedded_epoch` | Clink wrote a time, but the format is an **unverified assumption** (see Limits). The timeline marks these times with `*` too |
| `~last` | `file_mtime_last_append_only` | The file's modified time, true for the **last line only** |
| `~key` | `key_lastwrite_most_recent_only` | A registry key's last-write time, true for the newest MRU entry only |
| `~ctime` | `file_ctime` | When the file was created |
| `order` | `order_only`, `mru_index_only_no_time` | Position only; no time was recorded |
| `live` | `collection_time_only` | Seen at collection time (the live CMD session) |
| `n/a` | `unavailable` | An inventory or configuration row, not a typed command |

Giving every line of a history file the file's modified time is the most common
way these artifacts get misread, and this tool won't do it. The timeline holds
only rows the shell itself timestamped, and its header says how many rows were
left out. Other marks: `!` is a recoverable deleted entry (Clink keeps deleted
lines until `clink history compact` runs, with the lost first character shown
as `?`), and `?` alone flags an artifact present but not parsed.

### WSL history state

| State | Meaning |
|---|---|
| `history_confirmed_read` | History was found and read |
| `history_confirmed_absent` | Reachable locations were searched and held nothing |
| `history_present_empty` | A history file exists but is empty |
| `history_present_unreadable` | A history file, or the folder holding it, exists but couldn't be read |
| `existence_not_determined` | The WSL2 disk image was listed but never opened |

### History location and policy

**Location** shows where each shell is *told* to write history, and on what
kind of drive: `fixed`, `removable`, `remote`, `cloud-sync`, `null-device`,
`absent/unmounted` or `unknown`. A `(*)` marks a declared path that wasn't among
the files collected, so the history may live on a USB stick or a share.
**Policy** lists settings that change what survives: `relocates`,
`suppresses`, `clears-on-exit`, `filters`, `limits`, `preserves` and `default`.
Both are declared settings; conditions and shell precedence aren't evaluated.

### ATT&CK techniques

| Observation | Technique |
|---|---|
| CMD, Clink, Cmder or ConEmu history | T1059.003 Windows Command Shell |
| PSReadLine history | T1059.001 PowerShell |
| bash, zsh, fish, ash or sh history | T1059.004 Unix Shell |
| nushell, xonsh, elvish, Oils or ion history | T1059 Command and Scripting Interpreter |
| A WSL distro is registered | T1202 Indirect Command Execution |
| Configuration suppresses or clears history | T1070.003 Clear Command History |
| Any shell history recovered, including Atuin | T1552.003 Shell History |

- Only **decoded commands** count. A store the tool can see but not decode
  isn't recovered history.
- Settings that only change *when* history is saved (bash
  `shopt -u histappend`, zsh `unsetopt INC_APPEND_HISTORY`/`SHARE_HISTORY`) are
  classed `default` and don't trigger T1070.003.
- Recovered history may contain credentials, tokens and connection strings,
  which is why it maps to T1552.003.
- **Techniques only:** no threat groups, group IDs or campaign names anywhere.
- **Presence is not malice.** Most machines with Git Bash are just running Git
  Bash.

The less common shells are a **detection gap**, not a known attacker tool:
built-in commands inside them start no new process, so they leave no
process-creation event (4688, Sysmon 1), and standard tools don't parse their
history.

---

## What absence means

- **No rows doesn't mean no shell ran.** Non-interactive, service,
  scheduled-task, WinRM and in-process PowerShell activity leave no history.
- **bash writes history on a clean `exit`.** A window closed with the X button
  can lose the whole session.
- **A command typed with a leading space** is often never recorded (bash
  `HISTCONTROL`, Clink `history.ignore_space`).
- **No suppression setting doesn't mean nothing was suppressed.** Typing
  `unset HISTFILE` at the prompt leaves no trace in any file.

---

## Requirements

- **Windows 10 or 11** for real collection. Elsewhere, only `--selftest` does
  useful work.
- **Python 3.10 or later.**
- **Elevation:** needed for `--all-users` and for loading any offline registry
  hive. Unelevated, Windows refused to load a hive copy that loaded fine
  elevated (error 1009). Anything the run can't read is reported as
  unanswered, never absent.

## Usage

```
python Intention.py                       # current user; report in the current folder
python Intention.py --all-users           # every profile, plus SYSTEM and service accounts
python Intention.py --outdir C:\cases\01  # report, JSON and CSV in that folder
python Intention.py --profile D:\img\Users\jdoe --hive D:\img\Users\jdoe\NTUSER.DAT
python Intention.py --diagnose            # test the Windows-specific code paths, then exit
python Intention.py --selftest            # built-in tests; no access to the machine
```

| Option | Purpose |
|---|---|
| `--all-users` | Every profile under `C:\Users`, plus SYSTEM and service profiles found in the registry; skips Default, Public and similar |
| `--include-system-profiles` | With `--all-users`, also include Default, Public and similar |
| `--hive PATH`, `--profile PATH` | Read an offline `NTUSER.DAT` and/or treat a folder as a user profile |
| `--sources LIST` | Any of `cmd`, `powershell`, `bash`, `wsl`, `esoteric`, `config`, `legacy-explorer`, `repls` (default: the first six) |
| `--outdir DIR` | Where output goes; also turns on JSON and CSV |
| `--json`, `--csv`, `--html` | Extra exports next to the report |
| `--tables`, `--max-rows N` | Print every per-source table in the terminal, optionally capped (the report is never capped) |
| `--chronological`, `--localtime` | Oldest first; add a local-time column |
| `--redact-secrets` | Mask common password and token patterns. Off by default; the forensic default is verbatim |
| `--wsl-online` | Try `\\wsl$\<distro>` even if the share isn't listed |
| `--wsl-offline` | Try read-only extraction from `ext4.vhdx` with `7z`, `virt-copy-out` or libguestfs |
| `--wsl-exec` | Read each distro's default user's `~/.bash_history` through `wsl.exe`. **Starts a stopped distro** |
| `--no-color`, `--verbose`, `--txt` | Plain output; debug logging; `--txt` is kept for old command lines |

Output files are named `intention_<host>_<UTC time>` and never overwrite an
existing file. **Exit codes:** `0` success, `1` an error (including a report
that couldn't be written), `2` a bad command line. In the **CSV only**, cells
starting with `=`, `+`, `-`, `@`, tab or carriage return get a leading
apostrophe, so planted formulas can't run in a spreadsheet; the JSON keeps the
exact original. Control characters are shown escaped in the terminal, the
report and the HTML.

---

## What it will never do, and where that has limits

- No registry writes, no history truncation, no `wsl --shutdown`, no writing
  into `\\wsl$`, no mounting or compacting of virtual disks.
- **Links are refused before they're opened.** A history file, database or
  folder reached through a link pointing outside the folder it was found in is
  never opened, for any shell, and the refusal is reported. Following such a
  link, even to test it, could reach a network share and leak the account's
  credentials.
- **Offline registry hives are loaded from a copy, never in place.** Loading a
  hive through Windows was measured changing the hive file and its `.LOG1`
  transaction log, so the hive and its logs are copied to a private temporary
  folder, the copy is loaded, and then it's deleted. The original is only read.
- **SQLite databases** are opened read-only and immutable. If a write-ahead log
  exists, the database and its log are copied to a temporary folder and the
  copy is read.
- System programs (`cmd.exe`, `wsl.exe`) are run from `%SystemRoot%`, never
  found through `PATH`.

**Where those promises stop:**

- **Temporary copies:** hive and SQLite copies are written to your temp folder
  during the run and deleted afterwards. They hold the same sensitive data as
  the originals.
- **Access times:** reading a file on a live machine updates its access time.
  Run against an image if that matters.
- **`--wsl-exec` changes state:** it starts a stopped distro. It warns first.

---

## Verified vs. not yet verified

### Verified on Windows

Windows 11 Home 26H2, build 26300, Python 3.14, elevated and unelevated:

| Area | Evidence |
|---|---|
| Self-test | Passed on Windows. Windows testing found six bugs, all fixed: a folder read as an empty history file, duplicate reads of one file under two spellings, a denied file retried under another spelling, Windows 11 labelled as Windows 10, live CMD capture that couldn't work, and a miscounting diagnostic. The latest changes (refused-junction recording, presence in JSON) have been self-tested on Linux only |
| PowerShell (ConsoleHost) history | Read in full (183 entries) |
| Live CMD session | The window's command list was read in-process, elevated and unelevated. Reading it through a child `cmd.exe` was shown not to work |
| Offline hive loading | `--diagnose` loaded a hive copy elevated, leaving the original untouched; unelevated, Windows refused the copy (error 1009) |
| System binary resolution | `cmd.exe` and `wsl.exe` resolved under `C:\Windows\System32` |
| Junction detection | All four stock Windows junctions detected |
| Registry enumeration | Uninstall, WOW6432Node, per-user and MSI records |
| Profile discovery | SYSTEM and service profiles found through the registry, outside `C:\Users` |
| Fixed-drive classification | `C:` classified `fixed` |
| Windows 11 naming | Header shows "Windows 11 Home 26H2 (NT 10.0, build 26300…)" |

### Verified against test fixtures only

The self-test (982 checks) puts **every catalogued shell**, at its documented
location and in its documented file format, through every outcome: read,
missing, empty, denied, unreadable, oversized, not a regular file, link
refused, and folder unlistable. These shells have **not yet been read from a
real installation**:

- Git Bash, MSYS2 and Cygwin history (bash, zsh, fish, ash, sh)
- WSL: WSL1 rootfs, `\\wsl$`, offline VHDX extraction and `--wsl-exec`
- Clink, Cmder, ConEmu and Windows Terminal history files
- PowerShell VS Code, ISE and Windows Terminal host files
- nushell (text and SQLite), xonsh, elvish, Oils, ion and Atuin. Real database
  layouts can vary by version.

### Not yet verified

- **The planted-state test** (`Gate2-Intention.ps1`): ten known states planted
  on Windows and checked against the report. Written, not yet run.
- **`--all-users` end to end:** several profiles, plus loading a
  not-logged-in user's hive from a copy.
- **Clink timestamps:** the parser assumes `history.time_stamp` writes
  `# <epoch>` lines. Clink doesn't document the on-disk format and no sample has
  been examined, so these rows are tagged `exact*`.
- **PowerShell 7:** its history probably lands in `ConsoleHost_history.txt` and
  appears under PowerShell (ConsoleHost), leaving the "PowerShell 7 / pwsh" row
  empty.
- **Removable, network and cloud-sync drives:** only a fixed drive has been
  classified on real hardware.
- **Windows 10** and Python 3.10–3.13 on Windows.

---

## Known issues

- **`--wsl-offline` finds its image tools (`7z`, `virt-copy-out`) through
  `PATH`.** In an elevated run, a planted program with that name would run as
  administrator. Avoid the option on an untrusted machine until this is fixed.
- **Report files aren't permission-restricted on Windows.** The tool requests
  owner-only access, which Windows ignores. Reports contain recovered commands,
  which can include credentials, so write them to a folder only you can read.
- **The configuration scanner** hasn't been audited for silent read failures
  the way the history collectors have.
- **History files over 32 MB aren't read.** They're reported as unanswered,
  never as absent.

---

## How it's tested

- **`--selftest`** runs on any platform with no access to the machine. It covers
  the parsers, the timestamp policy, every shell through every outcome, link
  refusal, copy-only hive loading, redaction, CSV defusing, read-only SQLite
  access, the data-only output, Windows naming and the ATT&CK mapping. Expected
  values come from each shell's documented format, never from the tool's own
  output. It ends in `SELFTEST OK` (982 checks).
- **`--diagnose`** exercises what a test can't: console encoding, system binary
  resolution, drive types, junction detection, live registry access, `\\wsl$`,
  the Clink format, profile discovery, the live CMD session (run it from
  `cmd.exe` after typing a few commands), offline hive loading on a temporary
  copy, and per-shell collection coverage with the outcome of every path
  checked. It prints no command text: history files are read only to count
  them. Its output **identifies the machine** (hostname, account names in
  paths, installed software), so share it accordingly.
- **`Gate2-Intention.ps1`** plants known states (readable, empty, denied,
  oversized, folder-in-place, junction-escaping and duplicate-path histories)
  in a scratch profile, runs the tool, checks every shell, confirms nothing
  behind the junction leaked into any output, and cleans up.

---

## Authorized use

Incident response, insider-threat review and triage of machines you're
authorized to examine. Shell history routinely contains passwords, connection
strings and tokens: **treat every output file as sensitive evidence.**

