# 🛡️ Protect

A simple antivirus for Linux, built on [ClamAV](https://www.clamav.net/), with a terminal command, a GTK 4 app and automatic scans.

## Features

- Full, quick and changed-files scans
- Automatic scans after login and every 6 hours, plus a weekly full scan
- Quarantine with restore and delete (files in system paths are only flagged, never moved automatically)
- Live progress, history and desktop notifications
- Slows down scans when your CPU gets hot

## Install

Requirements: Python 3, systemd, polkit and ClamAV.

```bash
# Fedora
sudo dnf install clamav clamav-update clamd python3-gobject gtk4 libnotify
# Debian / Ubuntu
sudo apt install clamav clamav-daemon python3-gi gir1.2-gtk-4.0 libnotify-bin
```

Then, from your normal user account:

```bash
git clone https://github.com/jjainam529/Protect-antivirus.git
cd Protect-antivirus
sudo bash install-protect.sh
protect_scan test   # checks setup with the harmless EICAR test file
```

The installer changes your `clamd` config (with a backup) and adds a systemd timer, a limited sudoers rule and autostart entries. Read `install-protect.sh` before running it.

## Usage

```bash
protect_scan            # open the desktop app
protect_scan full       # scan everything
protect_scan now        # scan new and changed files
protect_scan quick      # scan Downloads, Desktop, /tmp, etc.
protect_scan scan PATH  # scan a file or folder
protect_scan status     # status and progress
protect_scan list       # show quarantine
protect_scan restore ID # restore a file and trust it
protect_scan delete ID  # delete permanently
protect_scan update     # update virus signatures
```

Settings such as scan frequency, CPU cores, temperature limit and exclusions are in `/etc/protect.conf`.

## Uninstall

```bash
sudo systemctl disable --now protect-fullscan.timer
sudo rm -f /usr/local/bin/{protect-engine,protect_scan,protect-gui,protect-login-scan}
sudo rm -f /etc/systemd/system/protect-fullscan.{service,timer}
sudo rm -f /etc/xdg/autostart/protect-login-scan.desktop /usr/share/applications/local.protect.Antivirus.desktop
sudo rm -f /etc/sudoers.d/protect-login /etc/systemd/system/{clamd@scan,clamav-daemon}.service.d/protect.conf
sudo systemctl daemon-reload
```

To restore your old `clamd` config, move its `.protect-backup` file back.

## Note

ClamAV is signature-based, so it won't catch everything. Protect is a convenient scanner, not a full security suite.

Issues and pull requests are welcome. Licensed under MIT.
