<h1 align="center">🛡️ Protect</h1>

<p align="center">
  A simple, friendly antivirus for Linux, built on ClamAV.<br>
  One command, a desktop app, and scans that run by themselves.
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Linux-informational">
  <img alt="Engine" src="https://img.shields.io/badge/engine-ClamAV-blue">
  <img alt="Python" src="https://img.shields.io/badge/python-3-yellow">
  <img alt="UI" src="https://img.shields.io/badge/UI-GTK%204-green">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-lightgrey">
</p>

---

## Why

Linux doesn't have a good, easy-to-use antivirus. ClamAV is solid, but on its own it's a bare command line with no schedule, no quarantine you can manage and no history.

Protect wraps ClamAV so you can just run `protect_scan full` and forget about the rest.

## Features

- **Full scan** of the whole system, spread across several CPU cores
- **Changed-files scan** that only checks what is new, modified or installed since the last scan, so it's fast enough to run all the time
- **Quick scan** of the usual malware drop spots: Downloads, Desktop, Documents, `/tmp`, autostart folders
- **Automatic scans**: after every login, every 6 hours, and a full rescan once a week
- **Live progress**: files scanned, total, percent and time left
- **Temperature control**: scans slow down near your CPU temperature limit and speed up again when it cools. They never stop.
- **Quarantine** with restore, delete and "mark as safe"
- **Safe by default**: files in system paths (`/usr`, `/bin`, `/etc`, ...) are flagged for review, never moved automatically, so a false positive can't break your OS
- **Desktop app** (GTK 4) with status, quarantine and history
- **Desktop notifications** when something needs your attention

## Quick start

```bash
git clone https://github.com/<your-username>/protect.git
cd protect
sudo bash install-protect.sh
protect_scan test
```

Run the installer with `sudo` from your normal user account, because that user receives the notifications. `protect_scan test` scans the harmless [EICAR](https://www.eicar.org/) test file and quarantines it, so you know everything works.

### Requirements

| | Fedora | Debian / Ubuntu |
| --- | --- | --- |
| ClamAV + multi-threading | `sudo dnf install clamav clamav-update clamd` | `sudo apt install clamav clamav-daemon` |
| Desktop app (optional) | `sudo dnf install python3-gobject gtk4` | `sudo apt install python3-gi gir1.2-gtk-4.0` |
| Notifications (optional) | `sudo dnf install libnotify` | `sudo apt install libnotify-bin` |

You also need Python 3, systemd and polkit (`pkexec`). Without `clamd`, Protect falls back to single-threaded `clamscan`, which still works but is slower.

## Usage

### Scan

```bash
protect_scan full             # the whole system, every file
protect_scan now              # only new or changed files since the last scan
protect_scan quick            # Downloads, Desktop, Documents, /tmp, ...
protect_scan scan PATH...     # specific files or folders
protect_scan cancel           # stop a running scan
protect_scan update           # update virus signatures
```

### Results

```bash
protect_scan status           # protection summary, live progress during a scan
protect_scan history          # past scans
protect_scan list             # quarantine (add --all for restored/deleted too)
protect_scan log -f           # follow the scan log live
```

### Quarantine

IDs come from `protect_scan list`.

```bash
protect_scan restore ID...    # put a file back and trust it
protect_scan delete ID...     # delete it permanently
protect_scan isolate ID...    # quarantine a file that was only flagged
protect_scan safe ID...       # mark a flagged file as safe
protect_scan clear-pua        # dismiss old PUA warnings
```

Run `protect_scan` with no arguments to open the desktop app.

## Daily and weekly scans

Nothing to set up. After install, this is what happens:

| When | What runs |
| --- | --- |
| 2 minutes after login | New and changed files |
| Every 6 hours | New and changed files, or a full scan if the last one is older than `FULL_SCAN_DAYS` |
| Every 7 days (default) | Full scan, started by the checks above |

A scan that finished less than an hour ago is skipped, and two scans never run at once.

Prefer fixed times? Add cron jobs with `sudo crontab -e`:

```cron
# every day at 02:00, new and changed files
0 2 * * *  /usr/local/bin/protect-engine scan --type changed

# every Sunday at 03:00, full scan
0 3 * * 0  /usr/local/bin/protect-engine scan --type full
```

If you do, set `FULL_SCAN_DAYS=0` in the config so the built-in weekly scan doesn't run as well.

## Configuration

Edit `/etc/protect.conf`:

| Setting | Default | What it does |
| --- | --- | --- |
| `USER_NAME` | installing user | Who gets desktop notifications |
| `FULL_SCAN_DAYS` | `7` | Days between automatic full scans. `0` turns them off |
| `FULL_THREADS` | `7` | CPU cores used by a full scan |
| `CHANGED_THREADS` | `3` | CPU cores used by new/changed-files scans |
| `TEMP_LIMIT` | `90` | CPU temperature (°C) near which scans slow down |
| `THERMAL_CONTROL` | `yes` | Turn temperature control on or off |
| `DETECT_PUA` | `no` | Also warn about potentially unwanted applications (noisy: Wine/Proton DLLs, browser caches) |
| `EXCLUDE_EXTRA` | empty | Comma-separated absolute paths to never scan |

Always skipped: `/proc`, `/sys`, `/dev`, `/run`, `/mnt`, `/media`, `/var/lib/clamav` and `/var/log/journal`.

## How it works

```
protect_scan (terminal) ─┐
Protect app (GTK 4) ─────┤
systemd timer ───────────┼──► protect-engine ──► clamdscan / clamscan
login autostart ─────────┘          │
                                    └──► /var/lib/protect  (quarantine, history, state)
```

- **`protect-engine`** (Python, runs as root) builds the file list, runs ClamAV, quarantines threats and records history
- **`protect_scan`** is a thin shell wrapper that adds `sudo` where needed
- **`protect-gui`** is the GTK 4 app. It reads the state files and calls the engine through `pkexec`
- **New or changed** means the file's inode change time is newer than the start of the last scan. Installs, updates and edits are all caught, and files that change during a scan are picked up next time

Files are installed to `/usr/local/bin`. State lives in `/var/lib/protect`, the log in `/var/log/protect-fullscan.log`.

## What the installer changes

Protect touches system configuration, so here's the full list:

- Copies four scripts to `/usr/local/bin`
- Creates `/etc/protect.conf` (kept on re-install)
- Edits your `clamd` config for multi-threading. The original is saved as `<file>.protect-backup`
- Adds `/etc/sudoers.d/protect-login`, letting your user run only `protect-engine scheduled` without a password
- Installs and enables `protect-fullscan.timer` (systemd)
- Adds a login autostart entry and an app-menu entry

Reading `install-protect.sh` before running it is a good idea.

## Uninstall

```bash
sudo systemctl disable --now protect-fullscan.timer
sudo rm -f /usr/local/bin/{protect-engine,protect_scan,protect-gui,protect-login-scan}
sudo rm -f /etc/systemd/system/protect-fullscan.{service,timer}
sudo rm -f /etc/xdg/autostart/protect-login-scan.desktop
sudo rm -f /usr/share/applications/local.protect.Antivirus.desktop
sudo rm -f /etc/sudoers.d/protect-login
sudo rm -f /etc/systemd/system/{clamd@scan,clamav-daemon}.service.d/protect.conf
sudo systemctl daemon-reload
```

To also remove settings, history and quarantine:

```bash
sudo rm -rf /var/lib/protect /etc/protect.conf /var/log/protect-fullscan.log
```

To restore your original `clamd` config, move `<file>.protect-backup` back over `/etc/clamd.d/scan.conf` or `/etc/clamav/clamd.conf`.

## FAQ

**Is this a replacement for a full security suite?**
No. ClamAV is signature-based. It catches known malware, but it won't stop everything. Think of Protect as a convenient scanner, not a complete endpoint product.

**Why does it need root?**
Scanning `/` and moving files into quarantine require it. Protect uses `sudo` for the terminal and `pkexec` for the app.

**A scan flagged something in `/usr`. Why wasn't it quarantined?**
System paths are never moved automatically, because a false positive could break your system. The file shows up as "needs review".

**I get lots of PUA warnings.**
They're off by default. If you turned them on, `protect_scan clear-pua` dismisses the old ones.

**My laptop gets hot during a full scan.**
Lower `FULL_THREADS` or `TEMP_LIMIT` in `/etc/protect.conf`.

## Contributing

Issues and pull requests are welcome. If you test it on a distro other than Fedora, please say how it went.

## License

MIT, see [LICENSE](LICENSE).
