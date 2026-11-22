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

The app is then at `target\release\vibescamcheck.exe`.

### Building the installer

`installer\build.ps1` builds the app and its installer,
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
