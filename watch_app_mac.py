"""Watcher for a running desktop app, macOS version.

The same watch as watch_app.py. Only the parts that read the system
differ. Processes come from ps and connections from lsof, both of
which ship with macOS. The usage and arguments match watch_app.py.

Desktop apps built on Electron or Chromium do their network calls in
helper processes, such as "Claude Helper", so a target name also
matches its helpers. Names are case sensitive here, which keeps the
Claude desktop app apart from the claude command line tool.

A normal account sees its own processes. Folders macOS protects are
named in the report as not covered unless the terminal has Full Disk
Access.
"""

from system_tools import tool
import os
import subprocess
import sys
import time

import watch_app as base
from watch_app import (  # noqa: F401  shared engine, used by the app through this module
    EARLY_WINDOW_SECONDS, build_report, default_scope_roots, is_remote, now_stamp,
    scope_label, scope_snapshot,
)


def run_text(args):
    try:
        done = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=15,
                              env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout or ""


def parse_ps(text):
    """Parse ps pid and comm lines. comm is a full path on macOS."""
    result = []
    for line in text.splitlines():
        pid, _, path = line.strip().partition(" ")
        if pid.isdigit() and path.strip():
            result.append({"pid": int(pid), "name": path.strip().rsplit("/", 1)[-1]})
    return result


def read_process_list():
    return parse_ps(run_text([tool("ps"), "-axo", "pid=,comm="]))


def name_matches(name, target):
    return name == target or name.startswith(target + " Helper")


def resolve_target(target):
    if target.isdigit():
        return [int(target)]
    matches = [item for item in read_process_list() if name_matches(item["name"], target)]
    matches.sort(key=lambda item: item["name"] != target)
    return [item["pid"] for item in matches] or base.script_matches(run_text([tool("ps"), "-axo", "pid=,command="]), target)


def parse_start(text):
    try:
        return time.mktime(time.strptime(" ".join(text.split()), "%a %b %d %H:%M:%S %Y"))
    except ValueError:
        return None


def read_process_start(pid):
    return parse_start(run_text([tool("ps"), "-o", "lstart=", "-p", str(pid)]))


def split_address(text):
    host, _, port = text.rpartition(":")
    host = host.strip("[]")
    return ("0.0.0.0" if host == "*" else host), (int(port) if port.isdigit() else 0)


def parse_lsof(text):
    """Parse lsof -F output, one block per open socket."""
    rows = []
    row = None
    for line in text.splitlines():
        key, value = line[:1], line[1:]
        if key == "f":
            row = {"v6": False, "proto": "", "name": "", "state": ""}
            rows.append(row)
        elif row is None:
            continue
        elif key == "t":
            row["v6"] = value == "IPv6"
        elif key == "P":
            row["proto"] = value.lower()
        elif key == "n":
            row["name"] = value
        elif key == "T" and value.startswith("ST="):
            row["state"] = value[3:]
    result = []
    for row in rows:
        if row["proto"] not in ("tcp", "udp") or not row["name"]:
            continue
        local, _, remote = row["name"].partition("->")
        local_ip, local_port = split_address(local)
        remote_ip, remote_port = split_address(remote) if remote else ("0.0.0.0", 0)
        result.append({
            "protocol": row["proto"] + ("6" if row["v6"] else ""),
            "local_address": local_ip, "local_port": local_port,
            "remote_address": remote_ip, "remote_port": remote_port,
            "state": row["state"] or "UDP",
        })
    return result


def read_connections_for_pid(pid):
    return parse_lsof(run_text([tool("lsof"), "-nP", "-a", "-p", str(pid), "-i", "-FftPnT"]))


def main(argv):
    base.read_process_list = read_process_list
    base.resolve_target = resolve_target
    base.read_process_start = read_process_start
    base.read_connections_for_pid = read_connections_for_pid
    return base.main(argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
