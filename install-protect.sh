#!/bin/bash
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Run as root:  sudo ./install.sh"; exit 1; }

USER_NAME="${SUDO_USER:-}"
if [ -z "$USER_NAME" ] || [ "$USER_NAME" = "root" ]; then
  echo "Run this with sudo from your normal user account (it is used for desktop notifications)."
  exit 1
fi

command -v clamscan >/dev/null 2>&1 || {
  echo "ClamAV is not installed."
  echo "  Fedora:        sudo dnf install clamav clamav-update"
  echo "  Debian/Ubuntu: sudo apt install clamav"
  exit 1
}
command -v python3 >/dev/null 2>&1 || { echo "python3 is required."; exit 1; }

python3 -c 'import gi; gi.require_version("Gtk", "4.0")' 2>/dev/null || {
  echo "WARNING: GTK4 Python bindings are missing, so the app won't open (the terminal commands still work)."
  echo "         Fedora: sudo dnf install python3-gobject gtk4"
  echo "         Debian/Ubuntu: sudo apt install python3-gi gir1.2-gtk-4.0"
}
command -v pkexec >/dev/null 2>&1 || echo "WARNING: pkexec (polkit) is missing; the app needs it to run scans and restore files."
command -v notify-send >/dev/null 2>&1 || echo "WARNING: notify-send is missing, so there will be no desktop notifications. Fedora: sudo dnf install libnotify"

echo "Installing Protect for user: $USER_NAME"

install -d -m 755 /usr/local/bin /var/lib/protect /etc/xdg/autostart /usr/share/applications
cat > /usr/local/bin/protect-engine <<'PROTECT_ENGINE_EOF'
#!/usr/bin/python3
"""protect-engine: ClamAV scan + quarantine engine behind `protect_scan` and the Protect app.

Scanning / quarantine actions need root (sudo, pkexec or systemd).
Read-only commands (list, history, status) work for any user.
"""
import argparse
import fcntl
import glob
import hashlib
import json
import os
import pwd
import queue
import re
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime

STATE = os.environ.get("PROTECT_STATE", "/var/lib/protect")
QDIR = os.path.join(STATE, "quarantine")
INDEX = os.path.join(STATE, "quarantine.json")
ALLOW = os.path.join(STATE, "allowlist.json")
HISTORY = os.path.join(STATE, "history.json")
STAMP = os.path.join(STATE, "stamp")
BASELINE = os.path.join(STATE, "baseline")
CHANGED_LIST = os.path.join(STATE, "changed.list")
LOCK = os.path.join(STATE, "scan.lock")
PIDFILE = os.path.join(STATE, "scan.pid")
PROGRESS = os.path.join(STATE, "progress.json")
LOG = os.environ.get("PROTECT_LOG", "/var/log/protect-fullscan.log")
CONF = os.environ.get("PROTECT_CONF", "/etc/protect.conf")
CLAMSCAN = os.environ.get("PROTECT_CLAMSCAN", "clamscan")
CLAMDSCAN = os.environ.get("PROTECT_CLAMDSCAN", "clamdscan")
CLAMD_UNITS = [("clamd@scan", "/etc/clamd.d/scan.conf"),
               ("clamav-daemon", "/etc/clamav/clamd.conf")]
CLAMD = {"unit": None, "conf": None, "started": False}
TEMP_OVERRIDE = os.environ.get("PROTECT_TEMP_FILE")

SCAN_ROOT = os.environ.get("PROTECT_SCAN_ROOT", "/")
MIN_GAP = 3600
EXCLUDE_PATHS = ["/sys", "/proc", "/dev", "/run", "/mnt", "/media",
                 "/var/lib/clamav", "/var/log/journal"]
ACTIVE = ("quarantined", "needs_review", "failed")
EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

FOUND_RE = re.compile(r"^(.*): (\S+) FOUND$")
SCANNED_RE = re.compile(r"^Scanned files:\s*(\d+)")
ERRTOTAL_RE = re.compile(r"^Total errors:\s*(\d+)")

FLAGS = {"cancel": False, "proc": None, "count_proc": None}

def say(msg=""):
    try:
        print(msg, flush=True)
    except UnicodeEncodeError:
        print(msg.encode("utf-8", "replace").decode("utf-8"), flush=True)

def die(msg, code=1):
    print(f"protect: {msg}", file=sys.stderr)
    sys.exit(code)

def now_iso():
    return datetime.now().isoformat(timespec="seconds")

def require_root():
    if os.geteuid() != 0:
        die("this action needs root (use `protect_scan`, which runs sudo for you).")

def ensure_state():
    os.makedirs(STATE, exist_ok=True)
    os.makedirs(QDIR, exist_ok=True)
    os.chmod(STATE, 0o755)
    os.chmod(QDIR, 0o700)

def load(path, default):
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default

def save(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", errors="surrogateescape") as f:
        json.dump(data, f, indent=2, ensure_ascii=True)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)

def read_conf():
    conf = {}
    try:
        with open(CONF) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    conf[k.strip()] = v.strip().strip('"')
    except OSError:
        pass
    return conf

def target_user(explicit=None):
    """Which desktop user should get notifications."""
    if explicit:
        return explicit
    su = os.environ.get("SUDO_USER")
    if su and su != "root":
        return su
    uid = os.environ.get("PKEXEC_UID")
    if uid and uid.isdigit():
        try:
            return pwd.getpwuid(int(uid)).pw_name
        except KeyError:
            pass
    return read_conf().get("USER_NAME") or None

def notify(user, title, body, urgency="normal", icon="security-high"):
    if not user:
        return
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        return
    bus = f"/run/user/{pw.pw_uid}/bus"
    if not os.path.exists(bus):
        return
    addr = f"unix:path={bus}"
    cmd = ["notify-send", "-a", "Protect", "-u", urgency, "-i", icon, title, body]
    env = None
    if os.geteuid() == 0:
        cmd = ["runuser", "-u", user, "--", "env", f"DBUS_SESSION_BUS_ADDRESS={addr}"] + cmd
    else:
        env = dict(os.environ, DBUS_SESSION_BUS_ADDRESS=addr)
    try:
        subprocess.run(cmd, timeout=15, env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        pass

def fmt_dur(sec):
    sec = int(sec)
    if sec >= 86400:
        return f"{sec // 86400}d {(sec % 86400) // 3600}h"
    if sec >= 3600:
        return f"{sec // 3600}h {(sec % 3600) // 60}m"
    if sec >= 60:
        return f"{sec // 60}m {sec % 60}s"
    return f"{sec}s"

def plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"

def clean(s):
    """Make a path safe to show / put in JSON (file names may contain invalid UTF-8)."""
    return s.encode("utf-8", "replace").decode("utf-8")

def read_progress():
    return load(PROGRESS, {})

def write_progress(snap):
    tmp = PROGRESS + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(snap, f, ensure_ascii=True)
        os.chmod(tmp, 0o644)
        os.replace(tmp, PROGRESS)
    except OSError:
        pass

def count_worker(prog, targets, excludes):
    """Count the files the scan will visit (runs next to the scan, gives the progress bar its total).

    It is an estimate: clamscan may skip or add a few files (symlinks, files that appear meanwhile)."""
    prune = []
    for x in excludes:
        p = re.sub(r"\\(.)", r"\1", x.lstrip("^").rstrip("/"))
        if p:
            prune += ["-path", p, "-o"]
    cmd = ["nice", "-n", "15", "find"] + list(targets)
    if prune:
        cmd += ["("] + prune[:-1] + [")", "-prune", "-o"]
    cmd += ["-type", "f", "-printf", "."]
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return
    FLAGS["count_proc"] = p
    n = 0
    for chunk in iter(lambda: p.stdout.read(65536), b""):
        n += len(chunk)
    p.wait()
    FLAGS["count_proc"] = None
    if not FLAGS["cancel"] and p.returncode >= 0:
        prog["total"] = max(n, 1)

def eta_text(prog):
    n, total = prog.get("scanned", 0), prog.get("total", 0)
    el = time.time() - prog.get("scan_started", prog.get("started", time.time()))
    if total and n >= 20 and el > 5 and n < total:
        return fmt_dur(el * (total - n) / n)
    return None

def report_loop(prog, stop, tty):
    """Every half second: save the live numbers for the app, and draw the status line in a terminal."""
    while not stop.wait(0.5):
        snap = dict(prog)
        snap["current"] = clean(snap.get("current", ""))
        snap["updated"] = time.time()
        write_progress(snap)
        if not tty:
            continue
        e = int(time.time() - snap["started"])
        n, total, ph = snap["scanned"], snap["total"], snap["phase"]
        if ph == "updating":
            txt = "updating virus signatures..."
        elif ph == "starting engine":
            txt = "starting the scan engine..."
        elif ph == "preparing":
            txt = ("looking for new and changed files..." if snap.get("kind") == "changed-files"
                   else "listing all files...")
        elif total:
            eta = eta_text(snap)
            txt = (f"scanned {n:,} of {total:,} files ({min(99, n * 100 // total)}%)   "
                   + (f"about {eta} left" if eta else "estimating time..."))
        else:
            txt = f"scanned {n:,} files (counting the rest...)"
        txt += f"   {e // 60:02d}:{e % 60:02d}"
        if snap.get("temp"):
            txt += f"   CPU {snap['temp']}C"
            if snap.get("duty", 1) < 0.99:
                txt += f" (cooling: {int(snap['duty'] * 100)}% speed)"
        if ph == "scanning" and snap["found"]:
            txt += f"   threats: {snap['found']}"
        cols = shutil.get_terminal_size((80, 24)).columns
        room = cols - 6 - len(txt)
        if ph == "scanning" and snap["current"] and room > 20:
            cur = snap["current"]
            txt += "   " + (cur if len(cur) <= room else "..." + cur[-(room - 3):])
        sys.stderr.write("\r\033[K  " + txt[:cols - 3])
        sys.stderr.flush()

def sha256_of(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""

def classify(sig):
    """malware -> auto-quarantined. suspicious -> flagged for your review."""
    if sig.startswith(("PUA.", "Heuristics.")) or "Phishing" in sig or "Heuristic" in sig:
        return "suspicious"
    return "malware"

def is_protected(path):
    """Package-managed system paths: never auto-moved (a false positive could break the OS)."""
    return path.startswith(("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/boot/", "/etc/")) \
        and not path.startswith("/usr/local/")

def allowed_hashes():
    return {a.get("sha256") for a in load(ALLOW, []) if a.get("sha256")}

def allow_add(sha, path):
    if not sha:
        return
    items = load(ALLOW, [])
    if not any(a.get("sha256") == sha for a in items):
        items.append({"sha256": sha, "path": path, "added": now_iso()})
        save(ALLOW, items)

def signature_time():
    best = 0
    for ext in ("cvd", "cld"):
        p = f"/var/lib/clamav/daily.{ext}"
        if os.path.exists(p):
            best = max(best, os.path.getmtime(p))
    return best or None

def touch_at(path, t):
    with open(path, "a"):
        pass
    os.utime(path, (t, t))

def _hist_times(kinds):
    best = None
    for h in load(HISTORY, []):
        if h.get("type") in kinds and h.get("result") in ("clean", "threats", "suspicious"):
            try:
                t = datetime.fromisoformat(h["start"]).timestamp()
            except (KeyError, ValueError):
                continue
            best = t if best is None else max(best, t)
    return best

def last_full_time():
    cands = [t for t in (_hist_times(("full",)),
                         os.path.getmtime(STAMP) if os.path.exists(STAMP) else None) if t]
    return max(cands) if cands else None

def baseline_time():
    """Everything whose inode changed after this moment has not been scanned yet."""
    cands = [t for t in (_hist_times(("full", "changed")),
                         os.path.getmtime(BASELINE) if os.path.exists(BASELINE) else None) if t]
    return max(cands) if cands else None

def pua_enabled():
    """PUA = 'potentially unwanted applications'. Very noisy (flags Wine/Proton DLLs, browser
    caches...), so it is OFF unless DETECT_PUA=yes is set in /etc/protect.conf."""
    return read_conf().get("DETECT_PUA", "no").lower() in ("yes", "true", "1", "on")

def extra_excludes():
    """Folders you listed in EXCLUDE_EXTRA (comma separated, absolute paths)."""
    raw = read_conf().get("EXCLUDE_EXTRA", "")
    return [x.strip().rstrip("/") for x in raw.split(",") if x.strip().startswith("/")]

def full_scan_days():
    try:
        return max(0, int(read_conf().get("FULL_SCAN_DAYS", "7")))
    except ValueError:
        return 7

def scan_running():
    try:
        with open(LOCK, "r") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            fcntl.flock(f, fcntl.LOCK_UN)
    except OSError:
        pass
    return False

def quarantine_entry(e):
    src = e["path"]
    qfile = os.path.join(QDIR, e["id"] + ".quar")
    try:
        shutil.move(src, qfile)
        os.chmod(qfile, 0o000)
        e["qfile"] = qfile
        e["status"] = "quarantined"
        e.pop("error", None)
        return True
    except OSError as ex:
        if os.path.exists(qfile) and os.path.exists(src):
            try:
                os.unlink(qfile)
            except OSError:
                pass
        e["status"] = "failed"
        e["error"] = str(ex)
        return False

def handle_detection(path, sig, entries, allow, test=False):
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    sha = sha256_of(path)
    if sha and sha in allow and not test:
        return None
    sev = classify(sig)
    existing = next((x for x in entries
                     if x["status"] in ("needs_review", "failed")
                     and x["path"] == path and x["sha256"] == sha), None)
    e = existing or {
        "id": uuid.uuid4().hex[:8], "path": path, "sha256": sha, "size": st.st_size,
        "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
        "protected": is_protected(path), "status": "", "qfile": "",
    }
    e.update(detected=now_iso(), threat=sig, severity=sev)
    if sev == "malware" and not is_protected(path):
        quarantine_entry(e)
    elif e["status"] != "failed":
        e["status"] = "needs_review"
    if not existing:
        entries.append(e)
    return e

def find_entries(prefixes, allowed):
    entries = load(INDEX, [])
    chosen = []
    for p in prefixes:
        hits = [e for e in entries if e["id"].startswith(p)]
        if len(hits) != 1:
            print(f"protect: no unique item matches '{p}'", file=sys.stderr)
            continue
        if hits[0]["status"] not in allowed:
            print(f"protect: item {hits[0]['id']} is '{hits[0]['status']}', can't do that", file=sys.stderr)
            continue
        chosen.append(hits[0])
    return entries, chosen

def cmd_restore(args):
    require_root(); ensure_state()
    entries, chosen = find_entries(args.ids, ("quarantined",))
    bad = len(args.ids) - len(chosen)
    for e in chosen:
        dest = e["path"]
        if os.path.lexists(dest):
            dest += ".restored"
        try:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.move(e["qfile"], dest)
            os.chmod(dest, e["mode"])
            os.chown(dest, e["uid"], e["gid"])
        except OSError as ex:
            print(f"protect: could not restore {e['id']}: {ex}", file=sys.stderr)
            bad += 1
            continue
        allow_add(e["sha256"], e["path"])
        e.update(status="restored", resolved=now_iso(), restored_to=dest)
        say(f"Restored {e['id']} -> {dest}")
    save(INDEX, entries)
    return 1 if bad else 0

def cmd_delete(args):
    require_root(); ensure_state()
    entries, chosen = find_entries(args.ids, ("quarantined",))
    bad = len(args.ids) - len(chosen)
    for e in chosen:
        try:
            os.unlink(e["qfile"])
        except FileNotFoundError:
            pass
        except OSError as ex:
            print(f"protect: could not delete {e['id']}: {ex}", file=sys.stderr)
            bad += 1
            continue
        e.update(status="deleted", resolved=now_iso())
        say(f"Permanently deleted {e['id']} ({e['path']})")
    save(INDEX, entries)
    return 1 if bad else 0

def cmd_quarantine(args):
    require_root(); ensure_state()
    entries, chosen = find_entries(args.ids, ("needs_review", "failed"))
    bad = len(args.ids) - len(chosen)
    for e in chosen:
        if not os.path.exists(e["path"]):
            e.update(status="dismissed", resolved=now_iso())
            say(f"{e['path']} no longer exists.")
            continue
        if sha256_of(e["path"]) != e["sha256"]:
            print(f"protect: {e['path']} changed since detection; rescan first.", file=sys.stderr)
            bad += 1
            continue
        if quarantine_entry(e):
            say(f"Quarantined {e['id']} ({e['path']})")
        else:
            print(f"protect: failed: {e.get('error')}", file=sys.stderr)
            bad += 1
    save(INDEX, entries)
    return 1 if bad else 0

def cmd_clear_pua(args):
    """Dismiss every 'needs review' item that is only a PUA warning (nothing is moved or trusted)."""
    require_root(); ensure_state()
    entries = load(INDEX, [])
    n = 0
    for e in entries:
        if e["status"] == "needs_review" and e.get("threat", "").startswith("PUA."):
            e.update(status="dismissed", resolved=now_iso())
            n += 1
    save(INDEX, entries)
    say(f"Cleared {plural(n, 'PUA warning')}.")
    return 0

def cmd_ignore(args):
    require_root(); ensure_state()
    entries, chosen = find_entries(args.ids, ("needs_review", "failed"))
    bad = len(args.ids) - len(chosen)
    for e in chosen:
        allow_add(e["sha256"], e["path"])
        e.update(status="dismissed", resolved=now_iso())
        say(f"Marked safe: {e['path']}")
    save(INDEX, entries)
    return 1 if bad else 0

def cmd_list(args):
    entries = load(INDEX, [])
    if not args.all:
        entries = [e for e in entries if e["status"] in ACTIVE]
    if args.json:
        say(json.dumps(entries, indent=2))
        return 0
    if not entries:
        say("Quarantine is empty. Nothing needs your attention.")
        return 0
    say(f"{'ID':<10}{'STATUS':<13}{'THREAT':<34}FILE")
    protected = False
    for e in sorted(entries, key=lambda x: x["detected"], reverse=True):
        label = {"needs_review": "REVIEW", "failed": "FAILED"}.get(e["status"], e["status"])
        mark = " *" if e.get("protected") and e["status"] != "quarantined" else ""
        protected = protected or bool(mark)
        say(f"{e['id']:<10}{label:<13}{e['threat'][:32]:<34}{e['path']}{mark}")
    say()
    say("restore ID   put a quarantined file back      delete ID   remove it for good")
    say("isolate ID   quarantine a flagged file         safe ID     mark a flagged file as safe")
    if protected:
        say("* system file: a false positive is likely. Check with: rpm -V $(rpm -qf FILE)")
    return 0

def cmd_history(args):
    hist = load(HISTORY, [])[-args.n:]
    if not hist:
        say("No scans yet. Run: protect_scan full")
        return 0
    say(f"{'WHEN':<18}{'TYPE':<8}{'DURATION':<10}{'FILES':>10}  {'THREATS':<8}{'SUSPICIOUS':<11}RESULT")
    for h in reversed(hist):
        when = datetime.fromisoformat(h["start"]).strftime("%d %b %Y %H:%M")
        say(f"{when:<18}{h['type']:<8}{fmt_dur(h['duration']):<10}{h['scanned']:>10,}  "
            f"{h['threats']:<8}{h['suspicious']:<11}{h['result']}")
    return 0

def cmd_status(args):
    entries = load(INDEX, [])
    hist = load(HISTORY, [])
    pending = sum(1 for e in entries if e["status"] in ("needs_review", "failed"))
    quar = sum(1 for e in entries if e["status"] == "quarantined")
    sig = signature_time()
    say("Protect status")
    if scan_running():
        pr = read_progress()
        extra = ""
        if pr.get("phase") == "scanning":
            n, total = pr.get("scanned", 0), pr.get("total", 0)
            extra = f": {n:,} files scanned" + (f" of ~{total:,} ({min(99, n * 100 // total)}%)" if total else "")
            eta = eta_text(pr)
            if eta:
                extra += f", about {eta} left"
            if pr.get("temp"):
                extra += f", CPU {pr['temp']}C"
                if pr.get("duty", 1) < 0.99:
                    extra += f" (slowed to {int(pr['duty'] * 100)}% to cool down)"
        elif pr.get("phase") == "updating":
            extra = ": updating signatures"
        elif pr.get("phase") in ("preparing", "starting engine"):
            extra = ": getting ready"
        say("  Scan:        RUNNING now" + extra)
    if hist:
        h = hist[-1]
        when = datetime.fromisoformat(h["start"]).strftime("%d %b %Y %H:%M")
        say(f"  Last scan:   {when} ({h['type']}, {fmt_dur(h['duration'])}): {h['result']}, "
            f"{h['scanned']:,} files")
    else:
        say("  Last scan:   never")
    say(f"  Signatures:  {datetime.fromtimestamp(sig).strftime('%d %b %Y %H:%M') if sig else 'unknown'}")
    say(f"  Quarantined: {quar}      Needs review: {pending}")
    lf = last_full_time()
    days = full_scan_days()
    if lf is None:
        say("  Auto scans:  no full scan yet. Run: protect_scan full"
            + (" (or it starts at your next login)" if days else ""))
    elif days:
        left = lf + days * 86400 - time.time()
        nxt = "due at your next login" if left <= 0 else f"in {fmt_dur(left)}"
        say(f"  Auto scans:  at every login, new/changed files only; next full scan {nxt}")
    else:
        say("  Auto scans:  at every login, new/changed files only (automatic full scans are off)")
    return 0

def update_signatures(log=None):
    if not shutil.which("freshclam"):
        return
    active = subprocess.run(["systemctl", "is-active", "--quiet", "clamav-freshclam"]).returncode == 0
    if active:
        if log:
            log.write("Signatures are kept fresh by the clamav-freshclam service.\n")
        return
    try:
        r = subprocess.run(["freshclam", "--quiet"], capture_output=True, text=True,
                           errors="replace", timeout=900)
        if log:
            log.write((r.stdout or "") + (r.stderr or ""))
            if r.returncode != 0:
                log.write("freshclam failed, using existing signatures\n")
    except (OSError, subprocess.SubprocessError):
        if log:
            log.write("freshclam failed, using existing signatures\n")

def cmd_update(args):
    require_root()
    if subprocess.run(["systemctl", "is-active", "--quiet", "clamav-freshclam"]).returncode == 0:
        say("The clamav-freshclam service already keeps signatures up to date automatically.")
    else:
        say("Updating virus signatures...")
        r = subprocess.run(["freshclam"])
        if r.returncode != 0:
            return r.returncode
    sig = signature_time()
    if sig:
        say("Signatures last updated: " + datetime.fromtimestamp(sig).strftime("%d %b %Y %H:%M"))
    return 0

def default_excludes():
    return ["^" + re.escape(p) + "/" for p in EXCLUDE_PATHS + [STATE.rstrip("/")] + extra_excludes()]

def quick_targets(user):
    cands = ["/tmp", "/var/tmp", "/usr/local/bin", "/usr/local/sbin"]
    if user:
        try:
            home = pwd.getpwnam(user).pw_dir
            cands += [os.path.join(home, d) for d in
                      ("Downloads", "Desktop", "Documents", ".local/bin", ".config/autostart")]
        except KeyError:
            pass
    found = [c for c in cands if os.path.isdir(c)]
    return found or ["/tmp"]

def on_signal(signum, frame):
    FLAGS["cancel"] = True
    for key in ("proc", "count_proc"):
        p = FLAGS[key]
        if p is not None and p.poll() is None:
            p.terminate()
            if isinstance(p, subprocess.Popen):
                try:
                    p.send_signal(signal.SIGCONT)
                except OSError:
                    pass

THERMAL_MIN_DUTY = 0.10
THERMAL_PERIOD = 1.0
HWMON_CPU = {"coretemp", "k10temp", "zenpower", "k8temp", "cpu_thermal", "soc_thermal"}

def cpu_sensor_files():
    if TEMP_OVERRIDE:
        return [TEMP_OVERRIDE]
    files = []
    for hw in sorted(glob.glob("/sys/class/hwmon/hwmon*")):
        try:
            with open(hw + "/name") as f:
                name = f.read().strip()
        except OSError:
            continue
        if name in HWMON_CPU:
            files += sorted(glob.glob(hw + "/temp*_input"))
    if not files:
        for z in sorted(glob.glob("/sys/class/thermal/thermal_zone*")):
            try:
                with open(z + "/type") as f:
                    kind = f.read().strip().lower()
            except OSError:
                continue
            if kind.startswith(("x86_pkg_temp", "cpu", "tcpu", "soc")):
                files.append(z + "/temp")
    return files

def read_cpu_temp(files):
    """Hottest CPU sensor in degrees C (None if unreadable)."""
    best = None
    for path in files:
        try:
            with open(path) as f:
                v = int(f.read().strip()) / 1000.0
        except (OSError, ValueError):
            continue
        if 0 < v < 130:
            best = v if best is None else max(best, v)
    return best

def temp_limit():
    try:
        return max(60, min(100, int(read_conf().get("TEMP_LIMIT", "90"))))
    except ValueError:
        return 90

def scan_children():
    p = FLAGS["proc"]
    if p is None:
        return []
    if hasattr(p, "procs"):
        return [c for c in p.procs if c.poll() is None]
    if isinstance(p, subprocess.Popen) and p.poll() is None:
        return [p]
    return []

def _signal_all(procs, sig):
    for p in procs:
        try:
            p.send_signal(sig)
        except OSError:
            pass

def thermal_governor(prog, stop, log):
    """Keep the CPU under TEMP_LIMIT (default 90 C) WITHOUT stopping the scan.

    Once a second the temperature is read. Near the limit the scan processes are paused for
    part of every second (duty cycle), which lowers the load; when the CPU has cooled the
    duty climbs back to full speed. Never below 10% speed, so the scan always keeps moving."""
    if read_conf().get("THERMAL_CONTROL", "yes").lower() in ("no", "off", "0", "false"):
        prog["thermal"] = "off"
        return
    files = cpu_sensor_files()
    if not files or read_cpu_temp(files) is None:
        prog["thermal"] = "no sensor"
        log.write("No CPU temperature sensor found: temperature control is OFF.\n")
        return
    limit = temp_limit()
    log.write(f"Temperature control on: the scan slows down near {limit} C and never stops.\n")
    prog["thermal"] = "on"
    duty = 1.0
    while not stop.is_set():
        temp = read_cpu_temp(files)
        if temp is not None:
            if temp >= limit:
                duty = max(THERMAL_MIN_DUTY, duty * 0.5)
            elif temp >= limit - 2:
                duty = max(THERMAL_MIN_DUTY, duty * 0.9)
            elif temp < limit - 4:
                duty = min(1.0, duty + 0.05)
            prog["temp"] = round(temp)
            prog["duty"] = round(duty, 2)
        procs = scan_children() if prog.get("phase") == "scanning" else []
        if FLAGS["cancel"] or duty >= 0.99:
            _signal_all(procs, signal.SIGCONT)
            stop.wait(THERMAL_PERIOD)
            continue
        run = duty * THERMAL_PERIOD
        _signal_all(procs, signal.SIGCONT)
        if stop.wait(run):
            break
        _signal_all(procs, signal.SIGSTOP)
        if stop.wait(THERMAL_PERIOD - run):
            break
    _signal_all(scan_children(), signal.SIGCONT)

class NoScan:
    """Stand-in for a scan that has nothing to do (or was cancelled before it started)."""
    stdout = iter(())

    def poll(self):
        return 0

    def terminate(self):
        pass

    def wait(self):
        return 0

class ParallelScan:
    """Runs N `clamdscan` clients side by side, each on its own slice of the file list.

    Looks like a single Popen to the caller (stdout lines, poll, terminate, wait). The number
    of clients is the number of clamd scan threads busy at once, so it caps the CPU use."""

    def __init__(self, lst, workers, base_cmd, delete_list=False):
        self.lst, self.delete_list = lst, delete_list
        self.chunks, self.procs = [], []
        self.q = queue.Queue(maxsize=20000)
        try:
            outs = []
            try:
                for i in range(workers):
                    path = f"{lst}.{i}"
                    self.chunks.append(path)
                    outs.append(open(path, "wb"))
                with open(lst, "rb") as f:
                    for i, line in enumerate(f):
                        outs[i % workers].write(line)
            finally:
                for o in outs:
                    o.close()
            for path in self.chunks:
                self.procs.append(subprocess.Popen(base_cmd + ["-f", path],
                                                   stdout=subprocess.PIPE,
                                                   stderr=subprocess.STDOUT))
        except BaseException:
            self.terminate()
            self._cleanup()
            raise
        for p in self.procs:
            threading.Thread(target=self._read, args=(p,), daemon=True).start()

    def _read(self, p):
        try:
            for line in p.stdout:
                self.q.put(line)
        finally:
            self.q.put(None)

    @property
    def stdout(self):
        done = 0
        while done < len(self.procs):
            item = self.q.get()
            if item is None:
                done += 1
            else:
                yield item

    def poll(self):
        return None if any(p.poll() is None for p in self.procs) else 0

    def terminate(self):
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.send_signal(signal.SIGCONT)
                except OSError:
                    pass

    def _cleanup(self):
        paths = list(self.chunks) + ([self.lst] if self.delete_list else [])
        for path in paths:
            try:
                os.unlink(path)
            except OSError:
                pass

    def wait(self):
        rcs = [p.wait() for p in self.procs]
        self._cleanup()
        return max(rcs) if rcs else 0

def thread_count(kind):
    """FULL_THREADS for full scans, CHANGED_THREADS for the quick changed-files scans."""
    key, default = ("CHANGED_THREADS", 3) if kind == "changed" else ("FULL_THREADS", 7)
    try:
        want = int(read_conf().get(key, default))
    except ValueError:
        want = default
    return max(1, min(want, os.cpu_count() or 2))

def clamd_ping(conf):
    try:
        r = subprocess.run([CLAMDSCAN, "-c", conf, "--ping", "1:1"], timeout=15,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False

def clamd_acquire(log):
    """Make sure clamd answers. If we had to start it, we stop it again after the scan
    (it keeps ~1 GB of signatures in RAM). Returns False -> use plain clamscan instead."""
    if pua_enabled():
        log.write("DETECT_PUA is on: using clamscan (clamd's PUA setting is daemon-wide).\n")
        return False
    if not shutil.which(CLAMDSCAN):
        log.write("clamdscan not installed: using clamscan.\n")
        return False
    for unit, conf in CLAMD_UNITS:
        try:
            ok = os.path.exists(conf) and subprocess.run(
                ["systemctl", "cat", unit], stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL).returncode == 0
        except OSError:
            ok = False
        if ok:
            CLAMD.update(unit=unit, conf=conf)
            break
    else:
        log.write("No clamd service found: using clamscan.\n")
        return False
    if clamd_ping(CLAMD["conf"]):
        return True
    log.write(f"Starting {CLAMD['unit']} ...\n")
    try:
        subprocess.run(["systemctl", "start", CLAMD["unit"]], timeout=180,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        pass
    CLAMD["started"] = True
    for _ in range(90):
        if FLAGS["cancel"]:
            return False
        if clamd_ping(CLAMD["conf"]):
            return True
        time.sleep(1)
    log.write("clamd did not come up: using clamscan.\n")
    return False

def clamd_release():
    if CLAMD["started"]:
        CLAMD["started"] = False
        try:
            subprocess.run(["systemctl", "stop", CLAMD["unit"]], timeout=60,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            pass

def build_full_list(targets, excludes, log):
    """Write every regular file under `targets` (minus excludes) to a list. -> (path, count)."""
    prune = []
    for x in excludes:
        p = re.sub(r"\\(.)", r"\1", x.lstrip("^").rstrip("/"))
        if p:
            prune += ["-path", p, "-o"]
    cmd = ["nice", "-n", "10", "find"] + list(targets)
    if prune:
        cmd += ["("] + prune[:-1] + [")", "-prune", "-o"]
    cmd += ["-type", "f", "-print0"]
    out = CHANGED_LIST + ".full"
    n = 0
    p = None
    try:
        with open(out, "wb") as f:
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            FLAGS["proc"] = p
            buf = b""
            for chunk in iter(lambda: p.stdout.read(1 << 20), b""):
                *parts, buf = (buf + chunk).split(b"\0")
                for x in parts:
                    if x and b"\n" not in x:
                        f.write(x + b"\n")
                        n += 1
            p.wait()
            FLAGS["proc"] = None
    except OSError as ex:
        log.write(f"find failed: {ex}\n")
        FLAGS["proc"] = None
        return None, 0
    if FLAGS["cancel"] or p.returncode < 0:
        try:
            os.unlink(out)
        except OSError:
            pass
        return None, 0
    return out, n

def start_clamd_scan(kind, targets, excludes, listfile, log, prog):
    """Multi-threaded scan through clamd. Returns a ParallelScan/NoScan, or None to fall
    back to plain clamscan."""
    prog["phase"] = "starting engine"
    if not clamd_acquire(log):
        return None
    prog["phase"] = "preparing"
    if kind == "changed":
        lst, n, own = listfile, prog.get("total", 0), False
    else:
        lst, n = build_full_list(targets, excludes, log)
        own = True
        if lst is None:
            return NoScan() if FLAGS["cancel"] else None
    if FLAGS["cancel"] or n == 0:
        if own and lst and os.path.exists(lst):
            os.unlink(lst)
        return NoScan()
    prog["total"] = n
    workers = max(1, min(thread_count(kind), n))
    base = [CLAMDSCAN, "-c", CLAMD["conf"], "--fdpass", "--stdout", "--no-summary"]
    log.write(f"Engine: clamd ({CLAMD['unit']}), {workers} scan thread(s), {n:,} files\n")
    try:
        return ParallelScan(lst, workers, base, delete_list=own)
    except OSError as ex:
        log.write(f"Could not start clamdscan: {ex}\n")
        return None

def do_scan(kind, targets, excludes, trigger, user, update=True):
    test = kind == "test"
    ensure_state()
    lockfd = open(LOCK, "a+")
    try:
        fcntl.flock(lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        say("Protect: another scan is already running.")
        return 0 if trigger == "scheduled" else 3
    try:
        with open(PIDFILE, "w") as f:
            f.write(str(os.getpid()))
        os.chmod(PIDFILE, 0o644)
        try:
            return _scan_locked(kind, targets, excludes, trigger, user, update, test)
        finally:
            clamd_release()
    finally:
        for f in (PIDFILE, PROGRESS):
            try:
                os.unlink(f)
            except OSError:
                pass
        lockfd.close()

def build_changed_list(baseline, log):
    """Write the paths of regular files whose inode changed (ctime) after `baseline`.

    ctime can't be forged from userland (unlike mtime), so renamed, copied, touched or
    modified files are all caught. Returns (listfile, count) or (None, 0) if cancelled."""
    prune = []
    for p in EXCLUDE_PATHS + [STATE.rstrip("/")] + extra_excludes():
        prune += ["-path", p, "-o"]
    cmd = ["find", SCAN_ROOT, "("] + prune[:-1] + [")", "-prune", "-o",
           "-type", "f", "-newerct", f"@{int(baseline)}", "-print0"]
    raw = CHANGED_LIST + ".raw"
    try:
        with open(raw, "wb") as out:
            p = subprocess.Popen(cmd, stdout=out, stderr=subprocess.DEVNULL)
            FLAGS["proc"] = p
            p.wait()
            FLAGS["proc"] = None
    except OSError as ex:
        log.write(f"find failed: {ex}\n")
        return None, 0
    if FLAGS["cancel"]:
        return None, 0
    with open(raw, "rb") as f:
        paths = [x for x in f.read().split(b"\0") if x and b"\n" not in x]
    os.unlink(raw)
    with open(CHANGED_LIST, "wb") as f:
        f.write(b"\n".join(paths) + (b"\n" if paths else b""))
    os.chmod(CHANGED_LIST, 0o600)
    return CHANGED_LIST, len(paths)

def _scan_locked(kind, targets, excludes, trigger, user, update, test):
    started = time.time()
    start_iso = now_iso()
    tty = sys.stderr.isatty()
    FLAGS["cancel"] = False
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGHUP, on_signal)

    with open(LOG, "w", encoding="utf-8", errors="surrogateescape", buffering=1) as log:
        os.chmod(LOG, 0o644)
        label = "changed-files" if kind == "changed" else kind
        log.write(f"=== Started: {start_iso} ({label} scan, {trigger}) ===\n")
        say(f"Protect: {label} scan started. (Ctrl+C to cancel)")

        prog = {"kind": label, "phase": "updating" if update else "preparing", "scanned": 0,
                "total": 0, "current": "", "found": 0, "started": started}
        stop = threading.Event()
        reporter = threading.Thread(target=report_loop, args=(prog, stop, tty), daemon=True)
        reporter.start()
        threading.Thread(target=thermal_governor, args=(prog, stop, log), daemon=True).start()

        if update:
            update_signatures(log)
        prog["phase"] = "preparing"

        listfile, n_list = None, 0
        if kind == "changed":
            base = baseline_time()
            listfile, n_list = build_changed_list(base, log)
            log.write(f"Files changed since {datetime.fromtimestamp(base).isoformat(timespec='seconds')}: {n_list}\n")
            say(f"Protect: {n_list:,} files are new or changed since the last scan.")
            prog["total"] = n_list
        skip_clam = kind == "changed" and (listfile is None or n_list == 0)

        entries = load(INDEX, [])
        allow = allowed_hashes()
        found, scanned, err_lines, err_total = [], 0, 0, None
        rc = 0

        if not skip_clam:
            proc = start_clamd_scan(kind, targets, excludes, listfile, log, prog)
            if proc is None and FLAGS["cancel"]:
                proc = NoScan()
            if proc is not None:
                FLAGS["proc"] = proc
                prog["phase"] = "scanning"
                prog["scan_started"] = time.time()
            else:
                cmd = ["nice", "-n", "10"] + (["stdbuf", "-oL"] if shutil.which("stdbuf") else []) + \
                      [CLAMSCAN, "-r", "--detect-pua=" + ("yes" if pua_enabled() else "no"),
                       "--max-filesize=500M", "--max-scansize=1000M"]
                if kind == "changed":
                    cmd += ["-f", listfile]
                else:
                    cmd += [f"--exclude-dir={x}" for x in excludes] + list(targets)
                log.write("Command: " + " ".join(cmd) + "\n")

                try:
                    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                except OSError as ex:
                    stop.set()
                    log.write(f"Could not start clamscan: {ex}\n")
                    say("Protect: clamscan not found. Install ClamAV (sudo dnf install clamav clamav-update).")
                    return 2
                FLAGS["proc"] = proc
                prog["phase"] = "scanning"
                prog["scan_started"] = time.time()
                if kind != "changed":
                    threading.Thread(target=count_worker, args=(prog, targets, excludes), daemon=True).start()

            for raw in proc.stdout:
                line = raw.decode("utf-8", "surrogateescape").rstrip("\n")
                if line.endswith((": OK", ": Empty file")):
                    prog["scanned"] += 1
                    prog["current"] = line.rsplit(": ", 1)[0]
                    continue
                log.write(line + "\n")
                m = FOUND_RE.match(line)
                if m:
                    prog["scanned"] += 1
                    prog["current"] = m.group(1)
                    e = handle_detection(m.group(1), m.group(2), entries, allow, test)
                    if e is not None:
                        save(INDEX, entries)
                        found.append(e)
                        prog["found"] = len(found)
                        log.write(f"  -> {e['status']}: {e['path']}\n")
                        if tty:
                            sys.stderr.write("\r\033[K")
                        say(f"  [{e['status']}] {e['threat']}  {e['path']}")
                    continue
                m = SCANNED_RE.match(line)
                if m:
                    scanned = int(m.group(1))
                    continue
                m = ERRTOTAL_RE.match(line)
                if m:
                    err_total = int(m.group(1))
                    continue
                if line.endswith(" ERROR"):
                    err_lines += 1
            rc = proc.wait()
            FLAGS["proc"] = None
            cp = FLAGS["count_proc"]
            if cp is not None and cp.poll() is None:
                cp.terminate()
            scanned = max(scanned, prog["scanned"])

        stop.set()
        reporter.join(2)
        if tty:
            sys.stderr.write("\r\033[K")

        if listfile and os.path.exists(listfile):
            os.unlink(listfile)

        errors = err_total if err_total is not None else err_lines
        quarantined = sum(1 for e in found if e["status"] == "quarantined")
        review = sum(1 for e in found if e["status"] == "needs_review")
        failed = sum(1 for e in found if e["status"] == "failed")
        threats = quarantined + failed

        if FLAGS["cancel"]:
            result = "cancelled"
        elif kind == "changed" and listfile is None:
            result = "failed"
        elif not skip_clam and rc not in (0, 1) and scanned == 0:
            result = "failed"
        elif threats:
            result = "threats"
        elif review:
            result = "suspicious"
        else:
            result = "clean"

        end = time.time()
        log.write(f"=== Done: {now_iso()} (exit {rc}, result {result}) ===\n")

    hist = load(HISTORY, [])
    hist.append({"id": uuid.uuid4().hex[:8], "type": kind, "trigger": trigger,
                 "start": start_iso, "end": now_iso(), "duration": int(end - started),
                 "scanned": scanned, "threats": threats, "suspicious": review,
                 "errors": errors, "result": result})
    save(HISTORY, hist[-300:])
    if kind in ("full", "changed") and result in ("clean", "threats", "suspicious"):
        touch_at(BASELINE, started)
        if kind == "full":
            touch_at(STAMP, started)

    if result == "cancelled":
        title, body, urg, icon = "Scan cancelled", "The scan was stopped before it finished.", "normal", "dialog-information"
    elif result == "failed":
        title, body, urg, icon = "Scan failed", "ClamAV could not run. Check: protect_scan log", "normal", "dialog-error"
    elif threats or review:
        bits = []
        if quarantined:
            bits.append(f"{plural(quarantined, 'threat')} quarantined")
        if failed:
            bits.append(f"{plural(failed, 'threat')} could not be quarantined")
        if review:
            bits.append(f"{plural(review, 'suspicious file')} to review")
        title, body, urg, icon = "Scan done: threats found", ", ".join(bits) + ". Open Protect to review.", "critical", "dialog-warning"
    else:
        body = f"No harmful files found. {scanned:,} files checked."
        if errors:
            body += f" ({plural(errors, 'file')} could not be read.)"
        title, urg, icon = "Scan done: all clear", "normal", "security-high"
    quiet = kind == "changed" and trigger == "scheduled" and result == "clean"
    if not quiet:
        notify(user, title, body, urg, icon)

    say(f"Protect: {title.lower()}. {body} Took {fmt_dur(int(end - started))}.")
    if result == "failed":
        return 2
    if (threats or review) and trigger != "scheduled":
        return 1
    return 0

def cmd_scan(args):
    require_root(); ensure_state()
    user = target_user(args.user)
    if args.type == "full":
        return do_scan("full", [SCAN_ROOT], default_excludes(), "manual", user, not args.no_update)
    if args.type == "changed":
        if baseline_time() is None:
            die("no finished full scan yet, so there is nothing to compare against. Run: protect_scan full")
        return do_scan("changed", [], [], "manual", user, not args.no_update)
    if args.type == "quick":
        return do_scan("quick", quick_targets(user),
                       ["^" + re.escape(p) + "/" for p in [STATE.rstrip("/")] + extra_excludes()],
                       "manual", user, not args.no_update)
    paths = [os.path.abspath(p) for p in (args.path or [])]
    if not paths:
        die("custom scan needs --path")
    for p in paths:
        if not os.path.exists(p):
            die(f"{p} does not exist")
    return do_scan("custom", paths, ["^" + STATE.rstrip("/") + "/"], "manual", user, not args.no_update)

def cmd_scheduled(args):
    """Login scan: only new/changed/installed files (CHANGED_THREADS cores). A full scan starts
    by itself only when none has finished yet or the last one is older than FULL_SCAN_DAYS
    (FULL_SCAN_DAYS=0 turns automatic full scans off)."""
    require_root(); ensure_state()
    user = target_user(None)
    last_full, base = last_full_time(), baseline_time()
    days = full_scan_days()
    if last_full is None or base is None:
        if not days:
            say("Protect: no full scan yet. Run: protect_scan full")
            return 0
        return do_scan("full", [SCAN_ROOT], default_excludes(), "scheduled", user, True)
    if days and time.time() - last_full > days * 86400:
        return do_scan("full", [SCAN_ROOT], default_excludes(), "scheduled", user, True)
    if time.time() - base < MIN_GAP:
        say("Protect: scanned less than an hour ago, skipping.")
        return 0
    return do_scan("changed", [], [], "scheduled", user, True)

def cmd_test(args):
    require_root(); ensure_state()
    path = f"/tmp/protect-eicar-test-{uuid.uuid4().hex[:6]}.txt"
    with open(path, "w") as f:
        f.write(EICAR)
    say("Created the harmless EICAR test file (every antivirus treats it as a virus).")
    rc = do_scan("test", [path], [], "manual", target_user(args.user), update=False)
    if os.path.exists(path):
        os.unlink(path)
        say("WARNING: the test file was NOT detected. Is the ClamAV signature database installed?")
        return 2
    say("Test passed: detected and quarantined. See it with: protect_scan list")
    return 0 if rc in (0, 1) else rc

def cmd_cancel(args):
    require_root()
    try:
        pid = int(open(PIDFILE).read().strip())
        os.kill(pid, signal.SIGTERM)
        say("Cancelling the running scan...")
        return 0
    except (OSError, ValueError):
        say("No scan is running.")
        return 0

def main():
    ap = argparse.ArgumentParser(prog="protect-engine")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scan")
    p.add_argument("--type", choices=("full", "changed", "quick", "custom"), default="full")
    p.add_argument("--path", nargs="+")
    p.add_argument("--user")
    p.add_argument("--no-update", action="store_true")
    p.set_defaults(fn=cmd_scan)

    p = sub.add_parser("scheduled"); p.set_defaults(fn=cmd_scheduled)
    p = sub.add_parser("test"); p.add_argument("--user"); p.set_defaults(fn=cmd_test)
    p = sub.add_parser("update"); p.set_defaults(fn=cmd_update)
    p = sub.add_parser("cancel"); p.set_defaults(fn=cmd_cancel)
    p = sub.add_parser("clear-pua"); p.set_defaults(fn=cmd_clear_pua)
    p = sub.add_parser("status"); p.set_defaults(fn=cmd_status)

    p = sub.add_parser("history"); p.add_argument("-n", type=int, default=15); p.set_defaults(fn=cmd_history)
    p = sub.add_parser("list")
    p.add_argument("--all", action="store_true"); p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_list)

    for name, fn in (("restore", cmd_restore), ("delete", cmd_delete),
                     ("quarantine", cmd_quarantine), ("ignore", cmd_ignore)):
        p = sub.add_parser(name); p.add_argument("ids", nargs="+"); p.set_defaults(fn=fn)

    args = ap.parse_args()
    sys.exit(args.fn(args) or 0)

if __name__ == "__main__":
    main()
PROTECT_ENGINE_EOF
chmod 755 /usr/local/bin/protect-engine
cat > /usr/local/bin/protect-gui <<'PROTECT_GUI_EOF'
#!/usr/bin/python3
"""Protect: a small Defender-style app for ClamAV (GTK 4).

Shows protection status, lets you run scans, review the quarantine and see scan history.
Anything that needs root (scanning, restore, delete) goes through pkexec.
"""
import fcntl
import json
import os
import subprocess
import sys
import threading
import time
from datetime import datetime

import gi
gi.require_version("Gtk", "4.0")
from gi.repository import GLib, Gtk, Pango

STATE = os.environ.get("PROTECT_STATE", "/var/lib/protect")
ENGINE = os.environ.get("PROTECT_ENGINE", "/usr/local/bin/protect-engine")
INDEX = f"{STATE}/quarantine.json"
HISTORY = f"{STATE}/history.json"
LOCK = f"{STATE}/scan.lock"
PROGRESS = f"{STATE}/progress.json"

STATUS_LABEL = {"quarantined": "Quarantined", "needs_review": "Needs review",
                "failed": "Could not quarantine", "restored": "Restored",
                "deleted": "Deleted", "dismissed": "Marked safe"}
ACTIVE = ("quarantined", "needs_review", "failed")
TYPE_LABEL = {"changed": "Changed files", "full": "Full", "quick": "Quick", "custom": "Custom", "test": "Test"}
RESULT_LABEL = {"clean": "Clean", "threats": "Threats found", "suspicious": "Suspicious files",
                "cancelled": "Cancelled", "failed": "Failed"}

def load(path, default):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default

def mtime(path):
    try:
        return os.path.getmtime(path)
    except OSError:
        return 0

def scan_running():
    try:
        with open(LOCK, "r") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            fcntl.flock(f, fcntl.LOCK_UN)
    except OSError:
        pass
    return False

def signature_time():
    best = 0
    for ext in ("cvd", "cld"):
        best = max(best, mtime(f"/var/lib/clamav/daily.{ext}"))
    return best or None

def fmt_when(iso):
    try:
        return datetime.fromisoformat(iso).strftime("%d %b %Y %H:%M")
    except (TypeError, ValueError):
        return iso or ""

def fmt_dur(sec):
    sec = int(sec)
    if sec >= 3600:
        return f"{sec // 3600}h {(sec % 3600) // 60}m"
    if sec >= 60:
        return f"{sec // 60}m {sec % 60}s"
    return f"{sec}s"

def plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"

class ProtectWindow(Gtk.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="Protect")
        self.set_default_size(960, 620)
        self.working = False
        self._sig = None

        nb = Gtk.Notebook()
        self.set_child(nb)
        nb.append_page(self._build_home(), Gtk.Label(label="Protection"))
        nb.append_page(self._build_quarantine(), Gtk.Label(label="Quarantine"))
        nb.append_page(self._build_history(), Gtk.Label(label="History"))

        self.refresh(force=True)
        self._update_progress()
        GLib.timeout_add_seconds(1, self._tick)

    def _build_home(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.set_halign(Gtk.Align.CENTER)
        box.set_valign(Gtk.Align.CENTER)

        self.icon = Gtk.Image.new_from_icon_name("security-high-symbolic")
        self.icon.set_pixel_size(112)
        self.title = Gtk.Label()
        self.sub = Gtk.Label()
        self.sub.set_wrap(True)
        self.sub.set_justify(Gtk.Justification.CENTER)
        self.sig_lbl = Gtk.Label()
        self.sig_lbl.add_css_class("dim-label")
        self.msg = Gtk.Label()
        self.msg.add_css_class("dim-label")
        self.spinner = Gtk.Spinner()

        self.pbar = Gtk.ProgressBar()
        self.pbar.set_size_request(460, -1)
        self.pbar.set_margin_top(8)
        self.pbar.set_pulse_step(0.2)
        self.prog_lbl = Gtk.Label()
        self.cur_lbl = Gtk.Label()
        self.cur_lbl.add_css_class("dim-label")
        self.cur_lbl.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
        self.cur_lbl.set_width_chars(60)
        self.cur_lbl.set_max_width_chars(60)
        self.eta_lbl = Gtk.Label()
        self.eta_lbl.add_css_class("dim-label")
        self.prog_widgets = (self.pbar, self.prog_lbl, self.cur_lbl, self.eta_lbl)
        for w in self.prog_widgets:
            w.set_visible(False)

        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        row.set_halign(Gtk.Align.CENTER)
        row.set_margin_top(14)
        self.btn_quick = Gtk.Button(label="Quick scan")
        self.btn_full = Gtk.Button(label="Full scan")
        self.btn_changed = Gtk.Button(label="Scan changes")
        self.btn_update = Gtk.Button(label="Update signatures")
        self.btn_cancel = Gtk.Button(label="Cancel scan")
        self.btn_quick.add_css_class("suggested-action")
        self.btn_quick.connect("clicked", lambda *_: self._run_root(["scan", "--type", "quick"],
                                                                    "Waiting for authentication..."))
        self.btn_full.connect("clicked", lambda *_: self._run_root(["scan", "--type", "full"],
                                                                   "Waiting for authentication..."))
        self.btn_changed.connect("clicked", lambda *_: self._run_root(["scan", "--type", "changed"],
                                                                      "Waiting for authentication..."))
        self.btn_update.connect("clicked", lambda *_: self._run_root(["update"], "Updating signatures..."))
        self.btn_cancel.connect("clicked", lambda *_: self._run_root(["cancel"], "Cancelling..."))
        for b in (self.btn_quick, self.btn_changed, self.btn_full, self.btn_update, self.btn_cancel):
            row.append(b)

        for w in (self.icon, self.title, self.sub, self.sig_lbl, self.pbar, self.prog_lbl,
                  self.cur_lbl, self.eta_lbl, row, self.spinner, self.msg):
            box.append(w)
        return box

    def _update_progress(self):
        """Live counters while a scan runs (called every second)."""
        running = scan_running()
        for w in self.prog_widgets:
            w.set_visible(running)
        if not running:
            return
        p = load(PROGRESS, {})
        phase = p.get("phase", "")
        n, total = int(p.get("scanned") or 0), int(p.get("total") or 0)
        found = int(p.get("found") or 0)
        started = p.get("started") or time.time()
        elapsed = max(0, time.time() - started)
        eta = ""
        if phase == "updating":
            self.prog_lbl.set_text("Updating virus signatures...")
            self.pbar.set_show_text(False)
            self.pbar.pulse()
            self.cur_lbl.set_text("")
        elif phase == "scanning":
            if total:
                frac = min(n / total, 0.99)
                self.pbar.set_fraction(frac)
                self.pbar.set_show_text(True)
                self.pbar.set_text(f"{int(frac * 100)}%")
                self.prog_lbl.set_markup(f"Files scanned: <b>{n:,}</b> of about {total:,}")
                rate_el = max(0, time.time() - (p.get("scan_started") or started))
                if n >= 20 and rate_el > 5 and n < total:
                    eta = f"  ·  about {fmt_dur(rate_el * (total - n) / n)} left"
            else:
                self.pbar.set_show_text(False)
                self.pbar.pulse()
                self.prog_lbl.set_markup(f"Files scanned: <b>{n:,}</b>  (counting the rest...)")
            self.cur_lbl.set_text(p.get("current", ""))
        else:
            self.prog_lbl.set_text("Getting ready...")
            self.pbar.set_show_text(False)
            self.pbar.pulse()
            self.cur_lbl.set_text("")
        heat = ""
        if p.get("temp"):
            heat = f"  ·  CPU {p['temp']}°C"
            if p.get("duty", 1) < 0.99:
                heat += f" (cooling: {int(p['duty'] * 100)}% speed)"
        self.eta_lbl.set_text(f"Time elapsed: {fmt_dur(elapsed)}{eta}{heat}"
                              + (f"  ·  Threats found: {found}" if found else ""))

    def _set_title(self, text, css):
        self.title.set_markup(f'<span size="xx-large" weight="bold">{GLib.markup_escape_text(text)}</span>')
        for w in (self.icon, self.title):
            for c in ("success", "warning", "error", "accent"):
                w.remove_css_class(c)
            if css:
                w.add_css_class(css)

    def _update_home(self, entries, hist, running):
        pending = [e for e in entries if e["status"] in ("needs_review", "failed")]
        quar = [e for e in entries if e["status"] == "quarantined"]
        last = hist[-1] if hist else None

        if running:
            self.icon.set_from_icon_name("emblem-synchronizing-symbolic")
            self._set_title("Scan in progress...", "accent")
            self.sub.set_text("You can keep using your PC. You'll get a notification when it's done.")
        elif pending:
            self.icon.set_from_icon_name("dialog-warning-symbolic")
            self._set_title("Action needed", "warning")
            self.sub.set_text(f"{plural(len(pending), 'file')} flagged and waiting for your decision. "
                              "Open the Quarantine tab.")
        elif last is None:
            self.icon.set_from_icon_name("security-medium-symbolic")
            self._set_title("No scan yet", "warning")
            self.sub.set_text("Run a quick or full scan to check your system.")
        else:
            age_days = (time.time() - datetime.fromisoformat(last["start"]).timestamp()) / 86400
            if age_days > 3:
                self.icon.set_from_icon_name("security-medium-symbolic")
                self._set_title("Scan recommended", "warning")
            else:
                self.icon.set_from_icon_name("security-high-symbolic")
                self._set_title("You're protected", "success")
            self.sub.set_text(
                f"Last scan: {fmt_when(last['start'])}, {last['scanned']:,} files, "
                f"{RESULT_LABEL.get(last['result'], last['result']).lower()}.\n"
                f"{plural(len(quar), 'item')} in quarantine.")

        sig = signature_time()
        self.sig_lbl.set_text("Virus signatures: " +
                              (datetime.fromtimestamp(sig).strftime("%d %b %Y %H:%M") if sig else "unknown"))

        busy = running or self.working
        for b in (self.btn_quick, self.btn_changed, self.btn_full, self.btn_update):
            b.set_sensitive(not busy)
        self.btn_cancel.set_visible(running)
        self.btn_cancel.set_sensitive(not self.working)
        if running or self.working:
            self.spinner.start()
        else:
            self.spinner.stop()

    def _build_quarantine(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for side in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{side}")(12)

        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        self.b_restore = Gtk.Button(label="Restore")
        self.b_delete = Gtk.Button(label="Delete permanently")
        self.b_delete.add_css_class("destructive-action")
        self.b_isolate = Gtk.Button(label="Quarantine")
        self.b_safe = Gtk.Button(label="Mark as safe")
        self.b_selall = Gtk.Button(label="Select all")
        self.b_pua = Gtk.Button(label="Clear PUA warnings")
        self.show_all = Gtk.CheckButton(label="Show resolved")
        self.show_all.set_hexpand(True)
        self.show_all.set_halign(Gtk.Align.END)
        self.show_all.connect("toggled", lambda *_: self.refresh(force=True))
        self.b_restore.connect("clicked", self._on_restore)
        self.b_delete.connect("clicked", self._on_delete)
        self.b_isolate.connect("clicked", self._on_isolate)
        self.b_safe.connect("clicked", self._on_safe)
        self.b_selall.connect("clicked", lambda *_: self.q_sel.select_all())
        self.b_pua.connect("clicked", self._on_clear_pua)
        for b in (self.b_restore, self.b_delete, self.b_isolate, self.b_safe, self.b_selall,
                  self.b_pua, self.show_all):
            bar.append(b)
        box.append(bar)

        self.q_store = Gtk.ListStore(str, str, str, str, str, str, str, bool)
        tv = Gtk.TreeView(model=self.q_store)
        for i, name in enumerate(("Status", "Type", "Threat", "File", "Detected"), start=1):
            r = Gtk.CellRendererText()
            if name == "File":
                r.set_property("ellipsize", Pango.EllipsizeMode.MIDDLE)
            col = Gtk.TreeViewColumn(name, r, text=i)
            col.set_resizable(True)
            col.set_expand(name == "File")
            tv.append_column(col)
        self.q_sel = tv.get_selection()
        self.q_sel.set_mode(Gtk.SelectionMode.MULTIPLE)
        sw = Gtk.ScrolledWindow()
        sw.set_vexpand(True)
        sw.set_child(tv)
        box.append(sw)

        hint = Gtk.Label(xalign=0)
        hint.set_wrap(True)
        hint.add_css_class("dim-label")
        hint.set_text("Quarantined files are locked away (no one can run them). "
                      "Files flagged as 'Needs review' were NOT moved: either they are only suspicious, "
                      "or they are system files where a false alarm could break your OS.")
        box.append(hint)
        return box

    def _fill_quarantine(self, entries):
        keep = {r[0] for r in self.q_store if self.q_sel.iter_is_selected(r.iter)}
        self.q_store.clear()
        show_all = self.show_all.get_active()
        rows = [e for e in entries if show_all or e["status"] in ACTIVE]
        for e in sorted(rows, key=lambda x: x["detected"], reverse=True):
            it = self.q_store.append([e["id"], STATUS_LABEL.get(e["status"], e["status"]),
                                      "Malware" if e["severity"] == "malware" else "Suspicious",
                                      e["threat"], e["path"], fmt_when(e["detected"]),
                                      e["status"], bool(e.get("protected"))])
            if e["id"] in keep:
                self.q_sel.select_iter(it)

    def _selected(self, *statuses):
        model, paths = self.q_sel.get_selected_rows()
        rows = [model[p] for p in paths]
        return [r for r in rows if r[6] in statuses]

    def _on_restore(self, *_):
        rows = self._selected("quarantined")
        if not rows:
            return self._info("Nothing to restore", "Select one or more quarantined items first.")
        ids = [r[0] for r in rows]
        self._ask(f"Restore {plural(len(ids), 'file')}?",
                  "They were detected as threats. Only restore a file if you are sure it is safe. "
                  "Restored files are trusted and won't be flagged again.",
                  "Restore", lambda: self._run_root(["restore"] + ids, "Restoring..."))

    def _on_delete(self, *_):
        rows = self._selected("quarantined")
        if not rows:
            return self._info("Nothing to delete", "Select one or more quarantined items first.")
        ids = [r[0] for r in rows]
        self._ask(f"Permanently delete {plural(len(ids), 'file')}?", "This cannot be undone.",
                  "Delete", lambda: self._run_root(["delete"] + ids, "Deleting..."), destructive=True)

    def _on_isolate(self, *_):
        rows = self._selected("needs_review", "failed")
        if not rows:
            return self._info("Nothing to quarantine", "Select flagged items (status 'Needs review').")
        ids = [r[0] for r in rows]
        sysfiles = any(r[7] for r in rows)
        detail = "The files will be locked in quarantine and removed from their current location."
        if sysfiles:
            detail += ("\n\nAt least one is a SYSTEM file. This is probably a false alarm and removing it "
                       "could break your system. Consider `sudo dnf reinstall` of its package instead.")
        self._ask(f"Quarantine {plural(len(ids), 'file')}?", detail, "Quarantine",
                  lambda: self._run_root(["quarantine"] + ids, "Quarantining..."), destructive=sysfiles)

    def _on_safe(self, *_):
        rows = self._selected("needs_review", "failed")
        if not rows:
            return self._info("Nothing to mark", "Select flagged items (status 'Needs review').")
        ids = [r[0] for r in rows]
        self._ask(f"Mark {plural(len(ids), 'file')} as safe?",
                  "These exact files will not be flagged again.", "Mark as safe",
                  lambda: self._run_root(["ignore"] + ids, "Saving..."))

    def _on_clear_pua(self, *_):
        self._ask("Clear all PUA warnings?",
                  "PUA means 'potentially unwanted application'. These are usually false alarms "
                  "(for example Wine/Proton DLLs or browser cache files). Nothing is moved or deleted; "
                  "the warnings are just removed from this list. Other flagged items stay.",
                  "Clear warnings", lambda: self._run_root(["clear-pua"], "Clearing..."))

    def _build_history(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for side in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{side}")(12)
        self.h_store = Gtk.ListStore(str, str, str, str, str, str, str, str)
        tv = Gtk.TreeView(model=self.h_store)
        for i, name in enumerate(("Date", "Type", "Started by", "Duration", "Files scanned",
                                  "Threats", "Suspicious", "Result")):
            col = Gtk.TreeViewColumn(name, Gtk.CellRendererText(), text=i)
            col.set_resizable(True)
            tv.append_column(col)
        sw = Gtk.ScrolledWindow()
        sw.set_vexpand(True)
        sw.set_child(tv)
        box.append(sw)
        return box

    def _fill_history(self, hist):
        self.h_store.clear()
        for h in reversed(hist):
            self.h_store.append([fmt_when(h["start"]), TYPE_LABEL.get(h["type"], h["type"]),
                                 "Schedule" if h.get("trigger") == "scheduled" else "You",
                                 fmt_dur(h["duration"]), f"{h['scanned']:,}", str(h["threats"]),
                                 str(h["suspicious"]), RESULT_LABEL.get(h["result"], h["result"])])

    def refresh(self, force=False):
        running = scan_running()
        sig = (mtime(INDEX), mtime(HISTORY), running, self.working)
        if sig == self._sig and not force:
            return
        self._sig = sig
        entries = load(INDEX, [])
        hist = load(HISTORY, [])
        self._fill_quarantine(entries)
        self._fill_history(hist)
        self._update_home(entries, hist, running)

    def _tick(self):
        self.refresh()
        self._update_progress()
        return True

    def _run_root(self, args, message):
        if self.working:
            return
        if not os.path.exists(ENGINE):
            return self._info("Protect is not installed correctly", f"{ENGINE} is missing.")
        self.working = True
        self.msg.set_text(message)
        self.refresh(force=True)

        def work():
            try:
                p = subprocess.run(["pkexec", ENGINE] + args, capture_output=True,
                                   text=True, errors="replace")
                res = (p.returncode, p.stdout, p.stderr)
            except OSError as ex:
                res = (1, "", str(ex))
            GLib.idle_add(self._after, args[0], *res)

        threading.Thread(target=work, daemon=True).start()

    def _after(self, action, rc, out, err):
        self.working = False
        if rc in (126, 127):
            self.msg.set_text("Cancelled.")
        elif rc != 0 and not (action == "scan" and rc == 1):
            tail = (err.strip() or out.strip()).splitlines()[-4:]
            self.msg.set_text("")
            self._info("That didn't work", "\n".join(tail) or f"Exit code {rc}")
        else:
            self.msg.set_text("Done.")
        self.refresh(force=True)
        return False

    def _ask(self, title, detail, ok_label, on_ok, destructive=False):
        d = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.WARNING,
                              buttons=Gtk.ButtonsType.NONE, text=title, secondary_text=detail)
        d.add_button("Cancel", Gtk.ResponseType.CANCEL)
        b = d.add_button(ok_label, Gtk.ResponseType.OK)
        b.add_css_class("destructive-action" if destructive else "suggested-action")

        def resp(dlg, r):
            dlg.destroy()
            if r == Gtk.ResponseType.OK:
                on_ok()
        d.connect("response", resp)
        d.present()

    def _info(self, title, detail):
        d = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.INFO,
                              buttons=Gtk.ButtonsType.OK, text=title, secondary_text=detail)
        d.connect("response", lambda dlg, r: dlg.destroy())
        d.present()

class ProtectApp(Gtk.Application):
    def __init__(self):
        super().__init__(application_id="local.protect.Antivirus")

    def do_activate(self):
        win = self.props.active_window or ProtectWindow(self)
        win.present()

if __name__ == "__main__":
    sys.exit(ProtectApp().run(sys.argv))
PROTECT_GUI_EOF
chmod 755 /usr/local/bin/protect-gui
cat > /usr/local/bin/protect_scan <<'PROTECT_SCAN_EOF'
#!/bin/bash
ENGINE=/usr/local/bin/protect-engine
LOGFILE=/var/log/protect-fullscan.log

root() {
  if [ "$(id -u)" -eq 0 ]; then exec "$ENGINE" "$@"; else exec sudo "$ENGINE" "$@"; fi
}

usage() {
  cat <<'EOT'
protect_scan: antivirus for Linux (ClamAV)

  protect_scan                open the Protect app
  protect_scan full           scan the WHOLE system (every file, uses up to 7 cores)
  protect_scan now            scan only files that are new or changed since the last scan
                              (installs and updates included; fast, uses up to 3 cores)

  While a scan runs you see: files scanned, total files, percent and estimated time left.

  Other scans
    protect_scan quick          Downloads, Desktop, Documents, /tmp, autostart...
    protect_scan scan PATH...   scan specific files or folders
    protect_scan cancel         stop a running scan
    protect_scan test           safe self-test with the harmless EICAR test file
    protect_scan update         update virus signatures

  Results
    protect_scan status         protection summary (also live progress during a scan)
    protect_scan history        past scans
    protect_scan list           quarantine (what needs your attention)
    protect_scan list --all     include restored / deleted items
    protect_scan log [-f]       raw log of the last scan (-f to follow live)

  Quarantine actions (IDs come from `protect_scan list`)
    protect_scan restore ID...  put a quarantined file back (and trust it)
    protect_scan delete ID...   permanently delete a quarantined file
    protect_scan isolate ID...  quarantine a file that was only flagged
    protect_scan safe ID...     mark a flagged file as safe
    protect_scan clear-pua      dismiss old "PUA" warnings (usually false alarms)

Automatic scans: 2 minutes after every login and every 6 hours, only new/changed/installed
files are checked (3 cores). A full scan also starts by itself every FULL_SCAN_DAYS days
(default 7; set 0 to turn that off and run `protect_scan full` yourself).
Temperature: scans slow down near 90 C (TEMP_LIMIT) and speed up again once the CPU is cool.
They never stop. The status line shows the CPU temperature while scanning.
Settings (excluded folders, cores, PUA, temperature): /etc/protect.conf
EOT
}

cmd="${1:-gui}"
[ $# -gt 0 ] && shift

case "$cmd" in
  full)                 root scan --type full "$@" ;;
  now|changed|new)      root scan --type changed "$@" ;;
  quick)                root scan --type quick "$@" ;;
  scan)
    [ $# -gt 0 ] || { echo "usage: protect_scan scan PATH [PATH...]"; exit 2; }
    root scan --type custom --path "$@" ;;
  test)                 root test ;;
  update)               root update ;;
  cancel)               root cancel ;;
  clear-pua)            root clear-pua ;;
  status)               exec "$ENGINE" status ;;
  history|h)            exec "$ENGINE" history "$@" ;;
  list|q|quarantine)    exec "$ENGINE" list "$@" ;;
  restore|delete)
    [ $# -gt 0 ] || { echo "usage: protect_scan $cmd ID [ID...]   (see: protect_scan list)"; exit 2; }
    root "$cmd" "$@" ;;
  isolate)
    [ $# -gt 0 ] || { echo "usage: protect_scan isolate ID [ID...]"; exit 2; }
    root quarantine "$@" ;;
  safe)
    [ $# -gt 0 ] || { echo "usage: protect_scan safe ID [ID...]"; exit 2; }
    root ignore "$@" ;;
  log)
    [ -f "$LOGFILE" ] || { echo "No scan log yet. Run: protect_scan full"; exit 0; }
    if [ "${1:-}" = "-f" ]; then exec tail -f "$LOGFILE"; else exec "${PAGER:-less}" "$LOGFILE"; fi ;;
  gui|app)
    if [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
      echo "No desktop session found. Use the terminal commands instead: protect_scan help"; exit 1
    fi
    setsid /usr/local/bin/protect-gui >/dev/null 2>&1 < /dev/null &
    ;;
  help|-h|--help)       usage ;;
  *) echo "protect_scan: unknown command '$cmd'"; echo; usage; exit 2 ;;
esac
PROTECT_SCAN_EOF
chmod 755 /usr/local/bin/protect_scan
cat > /usr/local/bin/protect-login-scan <<'PROTECT_LOGIN_EOF'
#!/bin/bash
sleep 120
exec sudo -n /usr/local/bin/protect-engine scheduled
PROTECT_LOGIN_EOF
chmod 755 /usr/local/bin/protect-login-scan
cat > /usr/share/applications/local.protect.Antivirus.desktop <<'DESKTOP_EOF'
[Desktop Entry]
Type=Application
Name=Protect
Comment=Antivirus scanner, quarantine and scan history
Exec=/usr/local/bin/protect-gui
Icon=security-high
Terminal=false
StartupWMClass=local.protect.Antivirus
Categories=System;Security;
Keywords=antivirus;virus;malware;scan;clamav;quarantine;
DESKTOP_EOF
chmod 644 /usr/share/applications/local.protect.Antivirus.desktop
cat > /etc/xdg/autostart/protect-login-scan.desktop <<'AUTOSTART_EOF'
[Desktop Entry]
Type=Application
Name=Protect login scan
Comment=Checks new and changed files after you log in
Exec=/usr/local/bin/protect-login-scan
Terminal=false
NoDisplay=true
X-GNOME-Autostart-enabled=true
AUTOSTART_EOF
chmod 644 /etc/xdg/autostart/protect-login-scan.desktop
cat > /etc/systemd/system/protect-fullscan.service <<'SERVICE_EOF'
[Unit]
Description=Protect: background scan (new/changed files; full scan when due)

[Service]
Type=oneshot
ExecStart=/usr/local/bin/protect-engine scheduled
Nice=19
IOSchedulingClass=idle
TimeoutStartSec=infinity
SERVICE_EOF
chmod 644 /etc/systemd/system/protect-fullscan.service
cat > /etc/systemd/system/protect-fullscan.timer <<'TIMER_EOF'
[Unit]
Description=Protect: check every 6 hours whether a scan is due

[Timer]
OnBootSec=10min
OnUnitActiveSec=6h

[Install]
WantedBy=timers.target
TIMER_EOF
chmod 644 /etc/systemd/system/protect-fullscan.timer

if [ -f /etc/protect.conf ]; then
  sed -i "s/^USER_NAME=.*/USER_NAME=$USER_NAME/" /etc/protect.conf
else
  cat > /etc/protect.conf <<CONF
USER_NAME=$USER_NAME
CONF
fi

conf_default() {
  grep -q "^$1=" /etc/protect.conf || printf '# %s\n%s=%s\n' "$3" "$1" "$2" >> /etc/protect.conf
}
conf_default FULL_SCAN_DAYS 7 "How often the background scan starts a full rescan (days). 0 = never, run protect_scan full yourself"
conf_default DETECT_PUA no "yes = also warn about potentially unwanted applications (noisy: Wine/Proton DLLs, browser caches)"
conf_default EXCLUDE_EXTRA "" "Folders to never scan, comma separated absolute paths, e.g. /home/you/.cache/mozilla,/home/you/.var"
conf_default FULL_THREADS 7 "clamd scan threads (CPU cores) for the full scan"
conf_default CHANGED_THREADS 3 "clamd scan threads (CPU cores) for the new/changed-files scans"
conf_default TEMP_LIMIT 90 "CPU temperature (C). Near this the scan slows down (it never stops) and speeds up again once the CPU has cooled"
conf_default THERMAL_CONTROL yes "yes/no: turn the temperature control on or off"
chmod 644 /etc/protect.conf

CLAMD_UNIT=""
CLAMD_CONF=""
if command -v clamdscan >/dev/null 2>&1; then
  if [ -f /etc/clamd.d/scan.conf ]; then
    CLAMD_UNIT="clamd@scan"
    CLAMD_CONF=/etc/clamd.d/scan.conf
  elif [ -f /etc/clamav/clamd.conf ]; then
    CLAMD_UNIT="clamav-daemon"
    CLAMD_CONF=/etc/clamav/clamd.conf
  fi
fi

if [ -n "$CLAMD_UNIT" ]; then
  echo "Configuring clamd ($CLAMD_UNIT) for multi-threaded scans..."
  [ -f "$CLAMD_CONF.protect-backup" ] || cp -a "$CLAMD_CONF" "$CLAMD_CONF.protect-backup"
  sed -i 's/^Example/#Example/' "$CLAMD_CONF"
  if ! grep -qE '^(LocalSocket|TCPSocket)[[:space:]]' "$CLAMD_CONF"; then
    sed -i -E '0,/^#LocalSocket[[:space:]]/s//LocalSocket /' "$CLAMD_CONF"
  fi

  set_clamd() {
    sed -i -E "/^$1[[:space:]]/d" "$CLAMD_CONF"
    printf '%s %s\n' "$1" "$2" >> "$CLAMD_CONF"
  }
  set_clamd MaxThreads 8
  set_clamd MaxFileSize 500M
  set_clamd MaxScanSize 1000M

  command -v setsebool >/dev/null 2>&1 && setsebool -P antivirus_can_scan_system 1 2>/dev/null || true

  install -d -m 755 "/etc/systemd/system/${CLAMD_UNIT}.service.d"
cat > "/etc/systemd/system/${CLAMD_UNIT}.service.d/protect.conf" <<'CLAMD_EOF'
[Service]
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=6
CLAMD_EOF
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl disable --now "$CLAMD_UNIT" >/dev/null 2>&1 || true
  fi
else
  echo "NOTE: clamd not found, scans will use single-threaded clamscan (slower)."
  echo "      Fedora: sudo dnf install clamd    Debian/Ubuntu: sudo apt install clamav-daemon"
fi

if command -v visudo >/dev/null 2>&1; then
  SUDO_TMP=$(mktemp)
  printf '%s ALL=(root) NOPASSWD: /usr/local/bin/protect-engine scheduled\n' "$USER_NAME" > "$SUDO_TMP"
  if visudo -cf "$SUDO_TMP" >/dev/null 2>&1; then
    install -m 440 -o root -g root "$SUDO_TMP" /etc/sudoers.d/protect-login
  else
    echo "WARNING: could not create the sudoers rule, so login scans are disabled (scan with: protect_scan now)."
  fi
  rm -f "$SUDO_TMP"
else
  echo "WARNING: visudo not found, so login scans are disabled (scan with: protect_scan now)."
fi

if command -v restorecon >/dev/null 2>&1; then
  restorecon -R /usr/local/bin /usr/share/applications/local.protect.Antivirus.desktop \
    /etc/xdg/autostart/protect-login-scan.desktop /etc/sudoers.d/protect-login \
    /etc/systemd/system/protect-fullscan.service /etc/systemd/system/protect-fullscan.timer \
    /etc/protect.conf /var/lib/protect 2>/dev/null || true
fi

if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable --now protect-fullscan.timer
  systemctl is-active --quiet clamav-freshclam || \
    echo "TIP: keep signatures fresh automatically:  sudo systemctl enable --now clamav-freshclam"
fi
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database /usr/share/applications 2>/dev/null || true

cat <<'MSG'

Protect is installed.

  protect_scan test      safe self-test (the EICAR test file gets quarantined)
  protect_scan           open the app (also in your app menu as "Protect")
  protect_scan full      scan the whole system
  protect_scan now       scan only files that are new or changed since the last scan
  protect_scan help      everything else

The first full scan starts on its own (the timer's first run). Watch it with:  protect_scan status
Prefer to start it yourself?  protect_scan cancel   then   protect_scan full

Settings live in /etc/protect.conf (FULL_SCAN_DAYS, FULL_THREADS, CHANGED_THREADS, TEMP_LIMIT, ...).
MSG
