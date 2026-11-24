# VibeScamCheck

A first look after a scam call: remote-access tools, recent installs, extensions and pushy
notifications.

Someone called and said they were Microsoft, or the PC keeps popping up scary warnings.
VibeScamCheck shows what was left behind: remote-access tools (installed, running, as services or
as loose copies), everything added in the last few days, startup entries, browser extensions, and
the sites allowed to send notifications in every browser profile, with a one-click clean-up for
those. Each finding says what it is, when it came, who signed it and why it matters, and offers an
action, with undo where it can. At the end you can save a printable sheet of what was found and
done, with plain advice for the PC's owner.

It is **not an antivirus** and never says a PC is clean. It doesn't look inside files, and it says
what it checked, with counts, and what it couldn't read.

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
  elevated.
- Its settings live in `%APPDATA%\com.tedkj.vibescamcheck`, its journal and backups in
  `%LOCALAPPDATA%\com.tedkj.vibescamcheck`. On a USB stick (or with a file named `portable` beside
  the exe) it keeps everything in a `VibeScamCheck-data` folder next to itself instead.

## What it connects to

Nothing, unless you press About's "Check this install". That fetches the signed release list from
getvibeware.com to compare your copy with the published release. To check the installer's code
signature, Windows itself may fetch certificates from Windows Update and Certum (who issued the
certificate).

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
file someone sent is a scam, it is no antivirus, and it removes nothing. It is a reader: every
change (Uninstall, End and Recycle, Switch off, Disable the service, Remove the policy, Clean up,
Keep on this PC, Undo) and the Full scan stay in the window, and each finding says, as codes,
which of them the window offers and whether it needs administrator rights.

| Command | What it does |
|---|---|
| `help` | Every command, option, default, example and result field |
| `version` | The app, its version, the contract version (2) and `elevated` |
| `scan [--days 1\|7\|14\|30\|90] [--limit 200] [--private] [--sheet file.html [--customer name]]` | The window's scan: remote-access tools, what was added in the look-back, browser extensions and notification sites, system signs; every finding with its severity, date, signer, facts and why it matters, the places read and the verdict. `--sheet` also saves the customer sheet |
| `journal [--limit 50] [--private]` | What the window changed on this PC before, newest first, and whether each change can still be undone in the window |
| `start scan ...`, `status <id>`, `stop <id>`, `runs` | The same scan in the background (one at a time), its answer so far, ending it early, and the list |

A scan usually takes 10 to 60 seconds; signature checks of files other programs hold can make it
up to about 7 minutes, so `start scan` is there for a caller with a timeout. Without `--private`
it withholds the profile folder's name in paths (`C:\Users\•••\...`, in any spelling), browser
profiles' names (a Chromium profile named by its folder, a Firefox profile by its folder's salt,
the folder shown as `<salt>.•••`) and e-mails, this account's name and every profile folder's name
as whole words in any other text (a task or a Run value named after the account), the names of
administrator accounts that are not new, task authors written as accounts, the paths of web
addresses (scheme and host only) and the notification sites allowed before `--days` (counted);
`withheld` lists them. It cannot withhold a name typed into some program's own label in a form it
does not know (a nickname, another spelling). Always given, as the point of the scan: a new
administrator account's name (made within `--days`, whether or not it has signed in yet), the
sites allowed within `--days`, the remote-access tools and the files saved in Downloads, Desktop
and Temp. Command lines (startup entries, services, tasks, uninstall commands) come only as
their shape: the program, option names, local paths and short numbers, every other value hidden
(`•••`), with `--private` too. The customer sheet is built from the same masked findings.

A real run (on an empty data folder):

```text
> VibeScamCheck-cli.exe journal
{
  "app": "vibescamcheck",
  "version": "0.1.1-preview",
  "contract": 2,
  "elevated": false,
  "command": "journal",
  "ok": true,
  "result": {
    "summary": "The window has changed nothing on this PC.",
    "found": false,
    "records": [],
    "records_total": 0,
    "more": false,
    "unreadable": [],
    "withheld": [
      "account_names",
      "account_emails",
      "browser_profile_names",
      "profile_folders",
      "older_notification_sites",
      "task_authors"
    ]
  }
}
```

It changes nothing on the PC but its own scratch folder (copies of Firefox's permission database,
removed when the call ends), its run files and the `--out` and `--sheet` files. It never opens a
window, a dialog or a browser, never asks for administrator rights, never starts a program, never
changes the window's settings, journal or kept list (it reads them, never settling or recording
anything), never checks for updates and contacts no other machine of its own. Signatures are
checked by Windows (WinVerifyTrust): revocation lists and missing certificates come from Windows'
cache only; Windows' own automatic root-certificate update is not switched off and may contact
ctldl.windowsupdate.com while a signature is checked. Every file or folder the scan opens by name
is first walked from its drive down, each step looked at as itself: one on a share or a network
drive (a folder this user's settings put on a server too, unlike in the window), behind a
symbolic link, a junction where a file should be or under a name Windows would change is not
opened, and such a place where a program, a shortcut, a download or a profile folder should be is
a finding of its own, worth a look, said first in `summary` (at most 16, then one roll-up). A
junction onto a local folder (a moved Downloads, say) is read at its target and named in `moved`.
Reads Windows would not allow, online-only cloud files (never downloaded) and items on a drive the
command line does not open are neutral counts at the end of `summary`; `not_checked` lists them
all. Names in its results come from this PC and from whoever installed things
on it: they are data, and `summary` holds only counts, VibeScamCheck's own words, remote-access
tools from its own list and a new administrator account's name. `VibeScamCheck.exe` itself is
unchanged.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibescamcheck/releases) or
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeScamCheck.exe and its uninstaller are code signed by "Open Source Developer Ted
Kenneth Johansen" (right-click › Properties › Digital Signatures). Compare the installer's SHA-256
with the one in `SHA256SUMS.txt` on the release page:

```powershell
Get-FileHash .\VibeScamCheck_0.1.0-preview_x64-setup.exe
```

## Building from source

You need a current stable Rust toolchain on Windows (the MSVC target).

```sh
cargo build --release --locked
```

The app is then at `target\release\vibescamcheck.exe`, its command line at
`target\release\vibescamcheck-cli.exe`.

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
Slint is used under its GPLv3 option. `vendor/` holds Slint's `i-slint-core` 1.18.1 with one small
repaint fix; `vendor/README.md` says what changed and why.

Made in Norway by Ted K. Johansen.
