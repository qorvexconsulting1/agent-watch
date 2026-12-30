"""Tells the user when a newer Agent Watch is out, and installs it on one press.

Everything the app needs is inside the app, so a new version brings new parts
with it. Once a day, on opening, it asks GitHub for the newest version number.
Nothing about the user or the computer is in that question. The user can turn
it off. A download is checked against the published checksum before it runs,
and nothing is ever installed without a press of the button.
"""

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HOME = "https://github.com/qorvexconsulting1/agent-watch/releases"
LATEST = "https://api.github.com/repos/qorvexconsulting1/agent-watch/releases/latest"
INSTALLER = "AgentWatch-Setup-Windows.exe"
DAY = 24 * 3600


def current():
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    try:
        return (base / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return "0"


def order(version):
    found = re.fullmatch(r"v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})", str(version).strip())
    return tuple(int(part) for part in found.groups()) if found else None


class Updates:
    def __init__(self, folder, opener=urllib.request.urlopen, version=None):
        self.path = folder / "updates.json"
        self.opener = opener
        self.version = version or current()

    def load(self):
        try:
            saved = json.loads(self.path.read_text(encoding="utf-8"))
            return saved if isinstance(saved, dict) else {}
        except (OSError, ValueError):
            return {}

    def save(self, **changes):
        try:
            self.path.write_text(json.dumps({**self.load(), **changes}), encoding="utf-8")
        except OSError:
            pass

    def read(self, address, limit):
        request = urllib.request.Request(address, headers={"User-Agent": "AgentWatch", "Accept": "*/*"})
        with self.opener(request, timeout=30) as reply:
            data = reply.read(limit + 1)
        if len(data) > limit:
            raise ValueError("The answer is larger than expected.")
        return data

    def check(self, now=False):
        saved = self.load()
        if not now and (saved.get("off") or time.time() - float(saved.get("asked") or 0) < DAY):
            return self.state()
        self.save(asked=time.time())
        try:
            newest = str(json.loads(self.read(LATEST, 2_000_000)).get("tag_name") or "")
        except (OSError, ValueError, AttributeError):
            return {**self.state(), "message": "Could not ask for the newest version. Check your internet connection."}
        if order(newest):
            self.save(newest=newest.lstrip("v"))
        return self.state()

    def state(self):
        saved = self.load()
        newest, mine = order(saved.get("newest", "")), order(self.version)
        ready = bool(newest and mine and newest > mine)
        return {"version": self.version, "newest": saved.get("newest", "") if ready else "", "ready": ready, "off": bool(saved.get("off")), "page": HOME,
                "installs": sys.platform.startswith("win") and getattr(sys, "frozen", False)}

    def fetch(self):
        """Download the installer and check it. Returns its path."""
        state = self.state()
        if not state["ready"]:
            raise ValueError("You already have the newest version.")
        base = HOME + "/download/v" + state["newest"] + "/"
        sums = self.read(base + "SHA256SUMS.txt", 100_000).decode("utf-8", "replace")
        wanted = next((line.split()[0].lower() for line in sums.splitlines() if len(line.split()) == 2 and line.split()[1].lstrip("*") == INSTALLER), "")
        if not re.fullmatch(r"[0-9a-f]{64}", wanted):
            raise ValueError("The new version has no checksum, so it was not installed.")
        data = self.read(base + INSTALLER, 400_000_000)
        if hashlib.sha256(data).hexdigest() != wanted:
            raise ValueError("The download did not match its checksum, so it was not installed.")
        for old in Path(tempfile.gettempdir()).glob("aw-update-*"):
            shutil.rmtree(old, ignore_errors=True)
        path = Path(tempfile.mkdtemp(prefix="aw-update-")) / INSTALLER
        path.write_bytes(data)
        return path

    def install(self):
        subprocess.Popen([str(self.fetch())], creationflags=0x00000008 if sys.platform.startswith("win") else 0)
