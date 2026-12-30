"""Tells the user when a watch is stopped by something other than them.

Each watch gets a guard, a second copy of the app that only waits. If the
app disappears while its watch is still marked as running, the guard
writes tamper-log.txt and sends a WhatsApp alert when alerts are set up.
If the guard disappears instead, the app raises a flag. Finished records
are sealed with their hashes, so a later edit or deletion is noticed.

A program with admin rights can still stop both at once or rewrite the
seal. That case is only seen the next time the app opens, if at all.
"""

import ctypes
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import whatsapp_alert
from system_tools import private_folder

RECORDS = ("events.json", "report.txt")


def alive(pid):
    if sys.platform.startswith("win"):
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.restype = ctypes.c_void_p
        kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if not handle:
            return ctypes.get_last_error() == 5  # access denied means it exists
        try:
            return kernel.WaitForSingleObject(handle, 0) == 258  # still running
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    return True


def state_path(folder, pid):
    return folder / ("guard-" + str(pid) + ".json")


def log_line(folder, text):
    with open(folder / "tamper-log.txt", "a", encoding="utf-8") as out:
        out.write(time.strftime("%Y-%m-%d %H:%M:%S ") + text + "\n")


def run_guard(pid, folder, target, sender=whatsapp_alert.send, poll=0.5):
    """Wait for the watch to end. Returns True when it ended badly."""
    settings = whatsapp_alert.Alerter(folder / "whatsapp.json").load()
    path = state_path(folder, pid)
    while path.is_file() and alive(pid):
        time.sleep(poll)
    if alive(pid):
        # The app removes the file when a watch ends normally and says so
        # in the ended file. Anything else removed it.
        time.sleep(poll)
    ended = path.with_suffix(".ended")
    if ended.is_file():
        ended.unlink(missing_ok=True)
        return False
    text = "The watch of " + target + " was stopped unexpectedly. You did not stop it from Agent Watch."
    log_line(folder, text)
    if settings:
        ok, message = sender(settings, "Agent Watch warning: " + text)
        log_line(folder, "WhatsApp alert: " + message)
    return True


class Guard:
    """The app side. begin and end bracket one watch."""

    def __init__(self, folder):
        self.folder = folder
        self.path = state_path(folder, os.getpid())
        self.child = None
        self.ending = False

    def begin(self, target):
        private_folder(self.folder)
        self.ending = False
        self.path.with_suffix(".ended").unlink(missing_ok=True)
        self.path.write_text(json.dumps({"target": target, "started": time.strftime("%Y-%m-%d %H:%M:%S")}), encoding="utf-8")
        command = [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, str(Path(__file__).with_name("agentwatch_app.py"))]
        command += ["--guard", str(os.getpid()), str(self.folder), target]
        options = {"creationflags": 0x08000000} if sys.platform.startswith("win") else {"start_new_session": True}
        self.child = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"}, **options)

    def lost(self):
        """True when the guard is gone while the watch still runs."""
        return not self.ending and self.child is not None and self.child.poll() is not None

    def end(self):
        if self.child is None:
            return
        self.ending = True
        if self.child.poll() is None:
            self.path.with_suffix(".ended").touch()
        self.path.unlink(missing_ok=True)
        try:
            self.child.wait(timeout=15)
        except subprocess.TimeoutExpired:
            pass
        self.path.with_suffix(".ended").unlink(missing_ok=True)
        self.child = None


def digest(path):
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def seal(folder):
    (folder / "seal.json").write_text(json.dumps({name: digest(folder / name) for name in RECORDS}), encoding="utf-8")


def startup_notices(folder):
    """What happened to the last watch and its records, in plain words."""
    notices = []
    for path in folder.glob("guard-*.json"):
        pid = path.stem[6:]
        if not pid.isdigit() or (int(pid) != os.getpid() and alive(int(pid))):
            continue
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
            notices.append("The watch of " + str(state["target"]) + " started " + str(state["started"]) + " was cut off. Agent Watch was closed or killed before it finished.")
        except (OSError, ValueError, KeyError, TypeError):
            notices.append("An earlier watch was cut off before it finished.")
        path.unlink(missing_ok=True)
    try:
        sealed = json.loads((folder / "seal.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        sealed = {}
    for name in RECORDS:
        if sealed.get(name) and digest(folder / name) != sealed[name]:
            state = "changed" if (folder / name).is_file() else "deleted"
            notices.append("The saved record " + name + " was " + state + " after the last watch.")
    return notices
