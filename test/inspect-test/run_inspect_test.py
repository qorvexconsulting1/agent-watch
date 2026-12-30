"""Checks the static inspector, including files inside an asar archive.

Every fixture is built in a temporary folder and removed at the end.
"""

import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

LAB = Path(__file__).resolve().parents[2]
failures = []


def check(name, passed, detail=""):
    print(("PASS" if passed else "FAIL") + " | " + name + (" | " + str(detail) if not passed else ""))
    if not passed:
        failures.append(name)


def write_asar(path, tree, body):
    text = json.dumps(tree).encode("utf-8")
    padded = text + b"\0" * (-len(text) % 4)
    path.write_bytes(struct.pack("<4I", 4, len(padded) + 8, len(padded) + 4, len(text)) + padded + body)


with tempfile.TemporaryDirectory() as temp:
    app = Path(temp) / "app"
    resources = app / "resources"
    resources.mkdir(parents=True)
    script = b"console.log('hello');\n" * 200
    module = os.urandom(65536)
    (app / "loose.bin").write_bytes(os.urandom(8192))
    (app / "zeros.wasm").write_bytes(b"\0" * 8192)
    write_asar(resources / "app.asar", {"files": {
        "main.js": {"size": len(script), "offset": "0"},
        "resources": {"files": {"module.bin": {"size": len(module), "offset": str(len(script))}}},
        "native.node": {"size": 10, "unpacked": True},
        "bad.bin": {"size": 999999999, "offset": "0"},
    }}, script + module)
    (resources / "broken.asar").write_bytes(b"this is not an archive at all")

    out = Path(temp) / "out"
    code = subprocess.call([sys.executable, str(LAB / "inspect_app.py"), str(app), str(out)])
    data = json.loads((out / "inventory.json").read_text(encoding="utf-8"))
    flagged = {item["path"] for item in data["files"] if item["flagged"]}
    paths = {item["path"] for item in data["files"]}
    missed = {item["path"] for item in data["not_read"]}
    check("exit code is 0", code == 0, code)
    check("module inside app.asar is flagged", "resources/app.asar!/resources/module.bin" in flagged, flagged)
    check("loose random file is flagged", "loose.bin" in flagged, flagged)
    check("only those two files are flagged", len(flagged) == 2, flagged)
    check("script inside the archive is listed", "resources/app.asar!/main.js" in paths, paths)
    check("bad archive entry is reported", "resources/app.asar!/bad.bin" in missed, missed)
    check("broken archive is reported", "resources/broken.asar" in missed, missed)

print("All checks passed." if not failures else "Failures: " + ", ".join(failures))
sys.exit(1 if failures else 0)
