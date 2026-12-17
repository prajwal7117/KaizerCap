"""Download and install Npcap, the one system dependency KaizerCap needs.

KaizerCap still starts without Npcap (limited / read-only mode).  This module
is the opt-in convenience layer behind::

    KaizerCap.cmd --install-npcap
    python run.py --install-npcap
    Advanced -> Diagnostics -> Install Npcap

It downloads the latest official installer from https://npcap.com/dist/ into
``tools/downloads/`` and runs it silently (``/S``).  The default Npcap install
mode (``System32\\Npcap\\wpcap.dll``) is what both KaizerCap's native loader
and scapy look for, so no WinPcap compatibility mode is needed.
"""

from __future__ import annotations

import os
import re
import subprocess
import time
import urllib.request
from typing import Callable

from . import util

USER_AGENT = "KaizerCap/1.0 (+https://github.com/prajwal7117/KaizerCap)"
NPCAP_DIST_URL = "https://npcap.com/dist/"
NPCAP_HOMEPAGE = "https://npcap.com/#download"
FALLBACK_VERSION = "1.90"

LogFn = Callable[[str], None] | None
ProgressFn = Callable[[str, int, int], None] | None


def downloads_dir() -> str:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(root, "tools", "downloads")


def npcap_installed() -> bool:
    ok, _why = util.npcap_available()
    return bool(ok)


def latest_npcap() -> tuple[str, str]:
    """Return ``(filename, url)`` for the newest npcap-*.exe on npcap.com."""
    try:
        req = urllib.request.Request(NPCAP_DIST_URL, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=30) as resp:
            html = resp.read().decode("utf-8", "replace")
        found = set(re.findall(r"npcap-(\d+(?:\.\d+)*)\.exe", html))
        if found:
            version = max(found, key=lambda v: tuple(int(p) for p in v.split(".")))
            name = f"npcap-{version}.exe"
            return name, NPCAP_DIST_URL + name
    except Exception:
        pass
    name = f"npcap-{FALLBACK_VERSION}.exe"
    return name, NPCAP_DIST_URL + name


def _download(url: str, dest: str, log: Callable[[str], None],
              progress: ProgressFn) -> str:
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".part"
    log(f"Npcap: downloading {url}")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=90) as resp, open(tmp, "wb") as out:
            total = int(resp.headers.get("Content-Length") or 0)
            done = 0
            last = 0.0
            while True:
                chunk = resp.read(128 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                done += len(chunk)
                now = time.time()
                if progress is not None and (
                        now - last >= 0.25 or (total and done >= total)):
                    last = now
                    progress("npcap", done, total)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, dest)
    size = os.path.getsize(dest)
    if progress is not None:
        progress("npcap", size, size)
    return dest


def install_npcap(log: LogFn = None, progress: ProgressFn = None) -> bool:
    """Download and silently install Npcap; returns True when it is ready."""
    emit: Callable[[str], None] = log or (lambda _msg: None)
    if npcap_installed():
        emit("Npcap is already installed")
        return True
    if os.name != "nt":
        emit("Npcap is Windows-only; install libpcap with your package manager")
        return False

    name, url = latest_npcap()
    dest = os.path.join(downloads_dir(), name)
    if not (os.path.isfile(dest) and os.path.getsize(dest) > 100_000):
        try:
            _download(url, dest, emit, progress)
        except Exception as exc:
            emit(f"Npcap download failed: {exc}")
            emit(f"Download it manually from {NPCAP_HOMEPAGE}")
            return False
        emit(f"Npcap: saved {name}")
    else:
        emit(f"Npcap: using cached installer {name}")

    if util.is_admin():
        emit("Npcap: running silent installer ...")
        try:
            proc = subprocess.run([dest, "/S"], timeout=900)
            code = int(proc.returncode or 0)
        except Exception as exc:
            emit(f"Npcap installer failed to start: {exc}")
            return False
    else:
        emit("Npcap: requesting Administrator rights (accept the UAC prompt) ...")
        exe = dest.replace("'", "''")
        script = (
            "$ErrorActionPreference = 'Stop'; "
            f"$p = Start-Process -FilePath '{exe}' -ArgumentList '/S' "
            "-Verb RunAs -Wait -PassThru; exit $p.ExitCode"
        )
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                 "-Command", script],
                timeout=900,
            )
            code = int(proc.returncode or 0)
        except Exception as exc:
            emit(f"Npcap installer failed to start: {exc}")
            return False

    if code not in (0, 3010):
        emit(f"Npcap installer exited with code {code} (cancelled or failed)")
        emit(f"Install it manually from {NPCAP_HOMEPAGE}")
        return False
    if npcap_installed():
        emit("Npcap installed - capture and interception are ready")
    else:
        emit("Npcap installer finished; wpcap.dll was not detected yet - "
             "reopen KaizerCap.cmd (or reboot) to use it")
    return True
