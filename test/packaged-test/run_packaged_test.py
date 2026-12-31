"""Runs a built app and proves a real watch works on this system.

Usage: python run_packaged_test.py PATH_TO_APP
A child process holds one connection to example.com and writes one
file. The app must record both.
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

PORT = 18765
BASE = "http://127.0.0.1:" + str(PORT)
key_file = Path(tempfile.mkdtemp()) / "key"
CHILD = """
import socket, sys, time
conn = socket.create_connection(("example.com", 443), 20)
time.sleep(20)
open(sys.argv[1], "w").write("hello")
time.sleep(240)
"""


def call(path, body=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(BASE + path, data, {"Content-Type": "application/json", "X-Agent-Watch-Key": key_file.read_text() if key_file.is_file() else ""})
    with urllib.request.urlopen(request, timeout=20) as reply:
        return reply.read()


checked = time.time()
assert subprocess.run([sys.argv[1], "--reader-check"], timeout=120).returncode == 0, "the traffic reader does not work in this build"
print("Traffic reader works in this build, after " + format(time.time() - checked, ".1f") + " seconds", flush=True)
app = subprocess.Popen([sys.argv[1], "--headless-server", "--key-file", str(key_file), "--port", str(PORT)])
folder = tempfile.mkdtemp()
child = None
began = time.time()
try:
    for _ in range(60):
        try:
            call("/api/status")
            break
        except OSError:  # not up yet, or the key file is not there yet
            time.sleep(1)
    ready = time.time() - began
    print("Ready after " + format(ready, ".1f") + " seconds", flush=True)
    assert ready < 25, "the app is slow to start"
    child = subprocess.Popen([sys.executable, "-c", CHILD, str(Path(folder) / "made.txt")])
    assert b"Engineering view" in call("/"), "the page did not load"
    call("/api/agree", {})
    assert json.loads(call("/api/access", {"target": "no-such-app"})) == {"ok": False, "covered": False, "app": "no-such-app"}, "the access check does not work in this build"
    print(call("/api/start", {"target": str(child.pid), "folder": folder, "seconds": 40, "interval": 0.5}))
    time.sleep(3)
    for _ in range(150):
        if not json.loads(call("/api/status"))["running"]:
            break
        time.sleep(1)
    run = json.loads(call("/api/last-run"))
    print(run["report"])
    assert any(r["remote_port"] == 443 for r in run["data"]["distinct_remotes"]), "connection not seen"
    if sys.platform.startswith("win"):
        assert any(r.get("name") == "example.com" for r in run["data"]["distinct_remotes"]), "no name for the address"
    assert any(c["path"] == "made.txt" for c in run["data"]["file_changes"]), "file change not seen"
    assert any(p["pid"] == child.pid for p in run["data"]["processes"]), "process not listed"
    assert run["data"]["inside"], "the package was not looked at"
    assert run["data"]["devices"], "camera and mic state missing"
    assert len(run["data"]["summary"]["checks"]) == 9, "no summary"
    assert run["data"]["storage"] and run["data"]["startup"], "storage or startup missing"
    assert run["data"]["traffic"] == {"on": False}, "reading must be off by default"
    print(json.dumps(run["data"]["summary"], indent=1)[:3000])
    icons = json.loads(call("/api/icons"))
    assert "icons" in icons, "icons did not answer"
    log = Path.home() / "Agent Watch" / "tamper-log.txt"
    assert not log.exists(), "a normal watch must not count as tampering"
    call("/api/start", {"target": str(child.pid), "folder": folder, "continuous": True, "interval": 0.5})
    time.sleep(6)
    os.kill(json.loads(call("/api/status"))["pid"], getattr(signal, "SIGKILL", signal.SIGTERM))
    for _ in range(30):
        app.poll()  # clear the dead process, as the system does for a real app
        if log.exists():
            break
        time.sleep(1)
    assert "stopped unexpectedly" in log.read_text(), "the guard did not notice the kill"
    log.unlink()
    print("Packaged app test passed on " + sys.platform)
finally:
    if child:
        child.kill()
    app.kill()
