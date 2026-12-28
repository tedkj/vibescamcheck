# VibeScamCheck

A first look after a scam call: remote-access tools, recent installs, extensions and pushy
notifications.

Someone called and said they were Microsoft, or the PC keeps popping up scary warnings.
VibeScamCheck shows what was left behind: remote-access tools (installed, running, as services or
as loose copies), what was added in the last few days, startup entries, browser extensions, and
the sites allowed to send notifications in every browser profile, with a one-click clean-up for
those. Each finding says what it is, when it came, who signed it and why it matters, and offers an
action, with undo where it can. At the end you can save a printable sheet of what was found and
done, with plain advice for the PC's owner.

It is **not an antivirus** and never says a PC is clean. It doesn't scan files for malware, and it says
what it checked, with counts, and what it couldn't read.

To tell what belongs to Windows from what was added, it takes the Windows, Program Files and
ProgramData folders from Windows itself and the machine's own settings, not from environment
variables. So a program that changes those variables cannot make its own folder pass as Windows'
own.

## What it changes on your PC

Nothing until you click. There is no "fix all": you pick each action yourself, and the app reads
the place again right before it acts.

- **Notification clean-up** changes the browser's own settings file (Chrome, Edge and Brave
  `Preferences`; Firefox `permissions.sqlite` and `user.js`), with a backup first and an undo.
- **Switch off** a startup entry the way Task Manager does, **Disable** a service, **Uninstall** a
  program with its own uninstaller, or move a loose copy to the Recycle Bin.
- Steps that need administrator rights (machine-wide startup entries, services, browser policies)
  go through a short-lived helper, one Windows prompt per kind of change (several services
  switched off together share one). The app itself never runs
  elevated. The helper is this same program, started again with administrator rights. The
  Windows prompt shows its publisher. Check it before you agree. It also works when a standard
  user types an administrator's name and password (or PIN) at that prompt.
- The helper keeps a record of each change it makes in `HKLM\SOFTWARE\VibeScamCheck`, where only
  administrators can write, so an Undo with administrator rights can trust it.
- Its settings live in `%APPDATA%\com.tedkj.vibescamcheck`, its journal and backups in
  `%LOCALAPPDATA%\com.tedkj.vibescamcheck`. On a USB stick (or with a file named `portable` beside
  the exe) it keeps everything in a `VibeScamCheck-data` folder next to itself instead. A copy on
  the drive that holds Windows or your AppData folder is never taken for a stick: only a file
  named `portable` makes it portable.
- Two more files sit beside the journal. `seen.json` remembers each startup entry it has seen, with
  when it was first and last seen, so the next look can say what is new. `kept.json` holds the
  findings you marked "Keep on this PC", with their files as they were (path, identity, size and
  signer), so they stop being flagged until something about them changes. Both are kept per PC,
  by the PC's machine ID, for at most the last 100 PCs (one stick can serve many).

## What it connects to

Nothing, unless you press About's "Check this install". That fetches the signed release list from
getvibeware.com to compare your copy with the published release. To check the installer's code
signature, Windows itself may fetch certificates from Windows Update and Certum (who issued the
certificate).

The check of this copy's own files stays offline, so it does not ask whether the signing
certificate was revoked. It compares each file with the signed release list instead. An old copy
of that list can hide that a newer version exists. It cannot make a changed file pass.

## From a script or an AI agent

`VibeScamCheck-cli.exe`, installed beside `VibeScamCheck.exe` (by default in
`%LOCALAPPDATA%\Programs\VibeScamCheck`), is VibeScamCheck for scripts and AI agents: a console
program that answers with one JSON document on stdout (exit code 0 done, 1 not done, 2 wrong
command line), so `$x = & VibeScamCheck-cli.exe scan` in PowerShell waits for it and captures the
answer. `VibeScamCheck-cli.exe help` describes every command, option, field and error code, so an
agent that has never seen VibeScamCheck can use it from that alone. Every answer says whether the
command line ran `elevated` (it never elevates itself). `--out <file.json>` also writes the
document to a file, on every outcome but a wrong command line; it is refused before any work when
its name does not end in `.json`, when its folder does not exist, when it would land in
VibeScamCheck's own data folders (or, elevated, in Windows, Program Files or a Startup folder), or
when a file is already there (unless `--overwrite`). A refusal carries a word in `error.state`,
never advice.

What it does not do, said first: it does not judge whether a link, an e-mail, a text message or a
file someone sent is a scam, and it is no antivirus. It changes only what the window's own
actions change, on a finding a fresh scan names, never a path, program, site or registry place the
caller types.

| Command | What it does |
|---|---|
| `help` | Every command, option, default, example and result field |
| `version` | The app, its version, the contract version (2) and `elevated` |
| `scan [--days 1\|7\|14\|30\|90] [--limit 200] [--private] [--sheet file.html [--customer name]] [--report file.txt]` | The window's scan: remote-access tools, what was added in the look-back, browser extensions and notification sites, system signs; every finding with its key, severity, date, signer, facts, why it matters and the actions the window offers for it, the places read and the verdict. `--sheet` also saves the customer sheet, `--report` the technician's report (the window's Copy report). Run from an elevated shell it reads every scheduled task (the window's Full scan) |
| `plan off\|disable\|policy\|uninstall\|recycle\|clean <key>... [--site ...] [--keep-asking] [--end-browser]` | Plans one of the window's actions on findings (Switch off, Disable the service, Remove the policy, Uninstall, End and move to the Recycle Bin, Clean up notifications) exactly as the window would make it; changes nothing |
| `apply <plan id>` | Makes the plan once: a fresh scan plans every row again and only what comes out exactly as planned is made, each change journaled first in the window's journal |
| `undo <batch> \| --record <id>` | The Journal's Undo and Undo all: takes back a batch (the command line's or a window session) or one record |
| `recover` | Settles changes a stopped VibeScamCheck left pending, as the window does at its start |
| `keep <key>... [--off]` | Keep on this PC (or the new state), Unkeep and Stop keeping |
| `backups [--delete]` | The clean-up backups kept for this PC, and the Journal's Delete backups |
| `journal [--limit 50] [--private]` | What VibeScamCheck changed on this PC, newest first, the batches `undo` takes, and whether each change can still be undone |
| `start scan ...`, `status <id>`, `stop <id>`, `runs` | The same scan in the background (one at a time), its answer so far, ending it early, and the list |

The changes are the window's own, with the window's risks said rather than refused: plan, then
apply, stands in for the window's click and confirm. An uninstaller is the program its Uninstall
entry names (whoever installed the program wrote that entry); it may show its own window and ask
its own questions, apply waits until it ends (at most 30 minutes), and there is no undo. A file
moved to the Recycle Bin comes back from the Recycle Bin. A clean-up changes the browser's
settings files, with a backup and an undo, and `--end-browser` closes the person's browser first.
Apply's `notes` say what the window would say beside a change: a service that was disabled but did
not stop within 20 s, a clean-up's backup that could not be deleted, sites left as they were,
Firefox's other sites not stopped from asking after its sites were blocked, and an administrator's
record not kept.
Each change is written to the window's journal before it is made (under the same lock the window
takes), so the window's Undo takes back what the command line did and `undo` takes back what the
window did. What needs administrator rights in the window (machine-wide startup entries,
scheduled tasks, services, a policy for all users, a program installed for all users) is made only
when the shell is already elevated, by the window's helper's own job in the same process and with
its undo records; otherwise it is planned as `needs_admin` and never made. Because any program of
this account can write VibeScamCheck's own files, nothing an elevated shell does rests on them
alone: a plan made there is bound by its SHA-256 in the helper's administrator-only records
(`HKLM\SOFTWARE\VibeScamCheck`: the plan's id, the hash and the time), apply there needs it and uses
it up (`plan_unbound` otherwise), and an elevated undo needs the administrator-only record of the
change (`no_record`). Only a program file is started as an uninstaller; an entry naming any other
file is the window's (`needs_window`). The command line never
asks for administrator rights. The one program it starts is an uninstaller, with `CreateProcessW`
(never the shell, so never an elevation prompt): one that Windows says needs administrator rights
is not started.

A scan usually takes 10 to 60 seconds; signature checks of files other programs hold can make it
up to about 7 minutes, so `start scan` is there for a caller with a timeout. A background run
(`start`) leaves the terminal's job when the job allows it, so it keeps running after the terminal
closes. `stop <id>` ends it. With `--out <file> --overwrite`, the old file is gone once the run
starts. A scan's `complete` is true when every place answered and the signature checks finished;
a run stopped before that says false.

Without `--private`
it withholds the profile folder's name in paths (`X:\Users\•••\...`, in any spelling), browser
profiles' names (a Chromium profile named by its folder, a Firefox profile by its folder's salt,
the folder shown as `<salt>.•••`) and e-mails, this account's name and every profile folder's name
as whole words in any other text (a task or a Run value named after the account), the names of
administrator accounts that are not new, task authors written as accounts, the paths of web
addresses (scheme and host only) and the notification sites allowed before `--days` (counted);
`withheld` lists them. It cannot withhold a name typed into some program's own label in a form it
does not know (a nickname, another spelling). Always given, as the point of the scan: a new
administrator account's name (made within `--days`, whether or not it has signed in yet), the
sites allowed within `--days`, the remote-access tools and the files saved in Downloads, Desktop
and Temp. Command lines (startup entries, services, tasks, uninstall commands) come as their
shape: the program, option names, local paths and short numbers, every other value hidden
(`•••`). With `--private` they come as written with only the values that look like secrets hidden
(a password, token or key option's value, a password in a URL, `Password=X`); it cannot promise to
catch every secret (one given by position or after a harmlessly named option, an encoded one, one
in a URL's path), so read a line before you pass it on (`help` lists the rest). The customer sheet
and the report are built from the same masked findings.

A real run (on an empty data folder):

```text
> VibeScamCheck-cli.exe journal
{
  "app": "vibescamcheck",
  "version": "0.8.0",
  "contract": 2,
  "elevated": false,
  "command": "journal",
  "ok": true,
  "result": {
    "summary": "VibeScamCheck has changed nothing on this PC.",
    "found": false,
    "records": [],
    "records_total": 0,
    "more": false,
    "batches": [],
    "unreadable": [],
    "withheld": [
      "account_names",
      "browser_profile_names",
      "profile_folders"
    ]
  }
}
```

Besides the changes above it writes only its own plans, scratch and run files and the `--out`,
`--sheet` and `--report` files. It never opens a window, a dialog or a browser, never changes the
window's settings, never records what was seen, never checks for updates and contacts no other
machine of its own. Signatures are checked by Windows (WinVerifyTrust): revocation lists and
missing certificates come from Windows' cache only; Windows' own automatic root-certificate update
is not switched off and may contact ctldl.windowsupdate.com while a signature is checked. Every
file or folder the scan opens by name is first walked from its drive down, each step looked at as
itself. As in the window it opens one on a share or network drive of a server this logon has a
drive letter mapped to (the person's own NAS), a cloud file kept online only (Windows downloads it)
and one on a drive of another kind (VeraCrypt, a cloud drive letter). It does not open a share on
any other server, anything behind a symbolic link, a junction where a file should be or a name
Windows would change: such a place where a program, a shortcut, a download or a profile folder
should be is a finding of its own, worth a look, said first in `summary` (at most 16, then one
roll-up), and so is a loop of junctions. A junction onto a local folder (a moved Downloads, say)
is read at its target and named in `moved`; a finding about a file read that way says where
(`Read at`). `not_checked` lists everything it did not open. With VibeScamCheck's own data folder
on a server with no drive letter mapped to it, `scan` still runs with defaults (what the window
saved there is not read, `saved_state: false`, and the summary says so first) and every other
command but `help` and `version` is refused (`profile_off_pc`). Names in its results come from this PC and from whoever installed things
on it: they are data, and `summary` holds only counts, VibeScamCheck's own words, remote-access
tools from its own list and a new administrator account's name. `VibeScamCheck.exe` itself is
unchanged.

The command line's shared plumbing (`cli_guard`, `cli_core` and `cli_runs`) is the
[`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library, the same for every VibeWare app. Not every app uses every part of it.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibescamcheck/releases) or
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeScamCheck.exe, VibeScamCheck-cli.exe and the uninstaller are code signed by
"Open Source Developer Ted Kenneth Johansen" (right-click › Properties › Digital Signatures).
Compare the installer's SHA-256 with the one in `SHA256SUMS.txt` on the release page:

```powershell
Get-FileHash .\VibeScamCheck_<version>_x64-setup.exe
```

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

There is a portable copy too, `VibeScamCheck_<version>_x64-portable.zip`, on the same release page: the
same two signed exes with a file named `portable` beside them, and no installer. Unzip it to a folder of your own
and start `VibeScamCheck.exe`; it keeps what it saves in `VibeScamCheck-data` next to the exe. Its SHA-256 is in
`SHA256SUMS.txt` as well.

The uninstaller removes both exes, the uninstaller itself, the licence files, the Start menu
shortcut, the install folder when nothing else is left in it, and the uninstall entry in the
registry (`HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\VibeScamCheck`). It leaves
your settings in `%APPDATA%\com.tedkj.vibescamcheck` and the journal, backups, `seen.json`,
`kept.json` and the command line's plans and runs in `%LOCALAPPDATA%\com.tedkj.vibescamcheck`. Delete those yourself to remove
everything (without the journal and backups, nothing can be undone). The helper's records in
`HKLM\SOFTWARE\VibeScamCheck` stay too, since the uninstaller runs without administrator rights. An administrator can delete them with
`reg delete "HKLM\SOFTWARE\VibeScamCheck" /f`.

## Building from source

You need Rust on Windows (the MSVC target). `rust-toolchain.toml` pins Rust 1.99.1, and rustup
picks it up by itself.

```sh
cargo build --release --locked
```

The app is then at `target\release\vibescamcheck.exe`, its command line at
`target\release\vibescamcheck-cli.exe`.

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of SPEC or DECISIONS in comments
point to the author's own notes, which are not published.

`cargo audit` reports 0 vulnerabilities, and a handful of "unmaintained" notices for crates that
the UI toolkit (Slint) pulls in. Those have no fixed version upstream yet.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

### Building the installer

`installer\build.ps1` builds the app, its command line and their installer,
`target\release\bundle\VibeScamCheck_<version>_x64-setup.exe`. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository (`..\_tools\nsis-3.13`). The script
checks that whole folder against a pinned hash before it runs anything from it.
`installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

## License

[AGPL-3.0](LICENSE) (AGPL-3.0-only). Use it, change it, share it. If you hand out a changed
version, or run one as a service for other people, you share your changes under the same license.
Slint is used under its GPLv3 option.

Made in Norway by Ted K. Johansen.
