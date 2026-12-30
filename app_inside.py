"""What a watched app is made of: its running programs and its package.

process_table lists every process with its parent, so programs the app
starts, such as a shell or a tool server, are found and watched too.
Command lines can hold secrets, so they are only used to work out the
role of a helper and are never recorded.

take_apart opens the app's own folder with inspect_app and groups the
files into plain pieces. It only reads.
"""

import csv
import io
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import inspect_app
from system_tools import tool

MAX_FILES = 30000
SHOWN_FLAGGED = 40
ROLES = {
    "renderer": "Window", "gpu-process": "Graphics", "crashpad-handler": "Crash reporter",
    "zygote": "Launcher", "network.mojom.NetworkService": "Network", "node.mojom.NodeService": "Background worker",
    "audio.mojom.AudioService": "Audio", "video_capture.mojom.VideoCaptureService": "Video capture",
    "storage.mojom.StorageService": "Storage",
}
GROUPS = [
    ("Programs", {".exe", ".com"}),
    ("Program libraries", {".dll", ".so", ".dylib", ".node", ".sys"}),
    ("App code", {".js", ".mjs", ".cjs", ".jsx", ".ts", ".map", ".py", ".wasm", ".jar", ".asar"}),
    ("Screens and styles", {".html", ".css", ".scss"}),
    ("Pictures and fonts", {".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".icns", ".webp", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".wav", ".mp4", ".webm"}),
    ("Languages", {".pak", ".lproj", ".strings"}),
    ("Settings and data", {".json", ".yml", ".yaml", ".xml", ".toml", ".ini", ".plist", ".dat", ".bin", ".db"}),
    ("Text and licences", {".txt", ".md", ".pdf"}),
]


def role_of(command, main):
    if main:
        return "Main program"
    match = re.search(r"--utility-sub-type=(\S+)", command) or re.search(r"--type=(\S+)", command)
    if not match:
        return "Program it started"
    return ROLES.get(match.group(1), "Helper")


def run_text(args):
    options = {"creationflags": 0x08000000} if sys.platform.startswith("win") else {}
    try:
        done = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=30,
                              env={**os.environ, "LC_ALL": "C"}, stdin=subprocess.DEVNULL, **options)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout or ""


def parse_windows_table(text):
    table = {}
    for row in csv.DictReader(io.StringIO(text)):
        pid = row.get("ProcessId") or ""
        if pid.isdigit():
            table[int(pid)] = {"parent": int(row.get("ParentProcessId") or 0), "name": row.get("Name") or "",
                               "path": row.get("ExecutablePath") or "", "command": row.get("CommandLine") or "",
                               "memory": int(row.get("WorkingSetSize") or 0)}
    return table


def process_table():
    """Every process: pid to parent, name, path, command and memory in bytes."""
    if sys.platform.startswith("win"):
        return parse_windows_table(run_text([tool("powershell"), "-NoProfile", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,WorkingSetSize | ConvertTo-Csv -NoTypeInformation"]))
    table = {}
    if sys.platform == "darwin":
        for line in run_text([tool("ps"), "-axo", "pid=,ppid=,rss=,comm="]).splitlines():
            parts = line.split(None, 3)
            if len(parts) == 4:
                table[int(parts[0])] = {"parent": int(parts[1]), "memory": int(parts[2]) * 1024, "path": parts[3],
                                        "name": parts[3].rsplit("/", 1)[-1], "command": ""}
        for line in run_text([tool("ps"), "-axo", "pid=,command="]).splitlines():
            pid, _, command = line.strip().partition(" ")
            if pid.isdigit() and int(pid) in table:
                table[int(pid)]["command"] = command
        return table
    page = os.sysconf("SC_PAGE_SIZE")
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        folder = "/proc/" + name + "/"
        try:
            stat = Path(folder + "stat").read_text(errors="replace")
            command = Path(folder + "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
            memory = int(Path(folder + "statm").read_text().split()[1]) * page
        except (OSError, ValueError, IndexError):
            continue
        try:
            path = os.readlink(folder + "exe")
        except OSError:
            path = ""
        table[int(name)] = {"parent": int(stat[stat.rfind(")") + 2:].split()[1]), "command": command, "path": path,
                            "name": stat[stat.find("(") + 1:stat.rfind(")")], "memory": memory}
    return table


def family(table, roots, own=()):
    """The watched processes and everything they started, oldest first."""
    children = {}
    for pid, item in table.items():
        children.setdefault(item["parent"], []).append(pid)
    found = []
    queue = [pid for pid in roots if pid in table]
    seen = set(own)
    while queue:
        pid = queue.pop(0)
        if pid in seen:
            continue
        seen.add(pid)
        found.append(pid)
        queue.extend(sorted(children.get(pid, [])))
    return found


def describe(table, roots, own=()):
    members = set(family(table, roots, own))
    result = []
    for pid in family(table, roots, own):
        item = table[pid]
        main = pid in roots and item["parent"] not in members and "--type=" not in item["command"]
        role = role_of(item["command"], main)
        if role == "Program it started" and pid in roots:
            role = "Helper"
        result.append({"pid": pid, "name": item["name"], "role": role, "memory": item["memory"]})
    return result


def app_folder(path):
    """The app's own folder, or None when the program sits in a shared one."""
    if not path:
        return None
    program = Path(path)
    for parent in program.parents:
        if parent.suffix == ".app":
            return parent
    folder = program.parent
    shared = {"bin", "sbin", "system32", "windows", "local", "usr", "shims", "npm"}
    if folder.name.lower() in shared or folder == Path.home() or len(folder.parts) < 3:
        return None
    return folder


def group_of(path):
    suffix = os.path.splitext(path)[1].lower()
    for name, suffixes in GROUPS:
        if suffix in suffixes:
            return name
    return "Other files"


def take_apart(path, progress, stopped):
    """Open the package. Returns a summary, or one with a reason it could not."""
    folder = app_folder(path)
    program = Path(path) if path else None
    if folder is None and (program is None or not program.is_file()):
        return {"ok": False, "reason": "The app's own files could not be found."}
    root = folder or program.parent
    if folder is not None and not folder.is_dir():
        return {"ok": False, "reason": "The app's folder could not be read."}
    records, not_read, on_disk, inside, archives = [], [], 0, 0, 0
    todo = [program] if folder is None else (Path(base) / name for base, _dirs, names in os.walk(folder) for name in names)
    told = time.time()
    cut = False
    for item in todo:
        if stopped():
            return {"ok": False, "reason": "Stopped before the app was fully opened."}
        if on_disk >= MAX_FILES:
            cut = True
            break
        try:
            if item.is_symlink() or not item.is_file():
                continue
            records.append(inspect_app.inspect_file(item, root, quick=True))
            on_disk += 1
            if item.suffix.lower() == ".asar":
                found = inspect_app.inspect_asar(item, item.relative_to(root).as_posix(), not_read, quick=True, stopped=stopped)
                records.extend(found)
                inside += len(found)
                archives += 1
        except (OSError, ValueError, RecursionError) as error:
            not_read.append({"path": str(item), "reason": str(error)})
        if time.time() - told > 0.5:
            told = time.time()
            progress(len(records))
    groups = {}
    for record in records:
        group = groups.setdefault(group_of(record["path"]), {"files": 0, "size": 0, "flagged": 0, "largest": []})
        group["files"] += 1
        group["size"] += record["size"]
        group["flagged"] += bool(record["flagged"])
        group["largest"].append((record["size"], record["path"]))
    pieces = []
    for name, group in sorted(groups.items(), key=lambda pair: -pair[1]["size"]):
        largest = [{"path": where, "size": size} for size, where in sorted(group.pop("largest"), reverse=True)[:6]]
        pieces.append({"name": name, **group, "largest": largest})
    flagged = [{"path": r["path"], "size": r["size"], "reason": r["flag_reason"]} for r in records if r["flagged"]]
    return {"ok": True, "folder": str(root), "files": on_disk, "inside": inside, "archives": archives,
            "size": sum(r["size"] for r in records if "!/" not in r["path"]), "pieces": pieces,
            "flagged_count": len(flagged), "flagged": sorted(flagged, key=lambda r: -r["size"])[:SHOWN_FLAGGED],
            "not_read": len(not_read), "cut": cut}
