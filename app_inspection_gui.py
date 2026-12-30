"""Desktop App Inspection Lab, desktop watcher window.

This file is the window for the lab watcher. It opens as a desktop
app. The person using it picks a target app, sets the watch length
and presses Start. The file watch covers the whole PC unless a
folder is typed in to narrow it. The real watch then runs, using
the same engine code as the command line watcher, and the window
shows what the watch records while it happens. The window also
offers a keep watching mode. With that mode on, the watch has no
fixed end and runs until the person presses Stop.

User view. The clean first view. A target picker for the
four target forms, Desktop app, CLI tool, Browser extension and
Web app, the named app profiles, a clear Start Watch control,
live counters while a watch runs, a live feed with a flags panel,
and the finished report shown in the window.

Engineering view. A graph drawn on a canvas. The watched app
sits at the centre. Remote addresses and changed files appear as
nodes as the watch records them. Flagged nodes are lit. The
counts under the graph are tallied from the graph itself.

Integrations view. Connector style cards. The WhatsApp connector
for alerts, shown as coming next because the WhatsApp build is a
later step, and the desktop apps this app can watch, Claude
Desktop, ChatGPT Desktop, Grok and Microsoft Copilot, shown as
the watch targets they already are.

The watch logic and the flag rules are not rewritten here. This file
imports the watcher module for the platform it runs on,
watch_app_windows on Windows and watch_app on Linux, and reuses its
process readers, connection readers, file snapshot and entropy code
and report builder. The watch loop in this file follows the watcher
main loop step for step, with the additions the window needs. The
network reading runs in its own thread from the first moment, as
in the watcher, and the loop reports each new record to the window
as it happens, and checks a stop request between samples.

Everything the window shows comes from the real watch on this
machine. There is no sample data and no simulated feed in this
file. The watcher records which addresses an app calls and when,
and which files change across the file watch scope. It does not
read the content of traffic. A flag is a question, not a verdict.

The four counter cards update while a watch runs, not only when
it ends. Every event the watch records moves the counters at the
moment it is recorded. A connection event moves the connection
records counter, a first contact moves the distinct remotes
counter, a file change moves the file changes counter and a flag
moves the flags counter, and the flags panel and the Engineering
graph update from those same events. The watch engine also sends
its full totals after every network reading, after every file
change and on every tick of the file loop, so the cards settle on
the engine totals even when the file snapshot is slow, as a whole
PC snapshot is. Before this fix the cards only moved on the file
loop tick, so during a slow snapshot the feed showed events while
the cards sat at zero for the whole watch.

When the window opens, it looks in the watch-output folder beside
the app for the last recorded run. When a run is there, the
window opens on it. The counters, the feed, the flags panel, the
report and the Engineering graph are all filled from that run, so
the last watch is on screen before any new watch starts. When no
run is there yet, the panels carry one plain line saying so. The
Engineering graph draws from the same loaded run on open, the
watched app at the centre, every distinct remote of the run as a
node and the file changes of the run as nodes, with the counts
under the graph tallied from what is drawn. During a live watch
the graph keeps updating as before.

The window uses the AgentWatch icon, the file agentwatch.ico,
when that file sits beside the app. The icon is drawn by
make_icon.py in this pack.

Python 3 standard library only. The window uses tkinter, which
ships with the standard Python installer on Windows.
"""

import json
import math
import os
import queue
import sys
import threading
import time
from pathlib import Path

try:
    import tkinter as tk
    from tkinter import filedialog, ttk
    TK_AVAILABLE = True
except ImportError:
    tk = None
    ttk = None
    filedialog = None
    TK_AVAILABLE = False

try:
    import watch_app_windows as windows_watcher
except Exception:
    windows_watcher = None

try:
    import watch_app as linux_watcher
except Exception:
    linux_watcher = None

try:
    import watch_app_mac as mac_watcher
except Exception:
    mac_watcher = None

import app_footprint
import app_inside
import app_state
import known_flaws
import message_facts
from system_tools import runs_as_admin
import device_watch
import report_card


def load_engine_module():
    """Return the watcher module for this platform, or None."""
    if sys.platform.startswith("win"):
        return app_state.sharpen(windows_watcher)
    if sys.platform == "darwin":
        return mac_watcher
    return linux_watcher


def base_dir():
    """Folder the app runs from. Used for the watch-output folder."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def find_last_run(output_dir):
    """Return the newest run recorded in output_dir, or None.

    A run is the events.json and report.txt pair the watcher
    writes at the end of a watch. The folder holds the latest run,
    so the pair found there is the last recorded run. The result
    is the pair data and report text. A folder with no readable
    events.json gives None, and the window then opens empty with
    one plain line saying no run is recorded yet.
    """
    events_path = output_dir / "events.json"
    if not events_path.is_file():
        return None
    try:
        with open(events_path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    report_text = ""
    report_path = output_dir / "report.txt"
    if report_path.is_file():
        try:
            report_text = report_path.read_text(encoding="utf-8")
        except OSError:
            report_text = ""
    return data, report_text


def local_app_data():
    return os.environ.get("LOCALAPPDATA", "")


def home_dir():
    return str(Path.home())


# Process names are starting points and can differ between versions. On
# Windows, Claude Desktop and Claude Code share a name, and Gemini CLI
# runs as node.exe, so those picks can match more than one tool. Use a
# process id there to watch exactly one.
PROFILES = [
    {"name": "Claude Desktop", "maker": "Anthropic", "about": "Chat app that can work with files and tools", "windows_process": "Claude.exe", "linux_process": "claude-desktop", "mac_process": "Claude"},
    {"name": "Claude Code", "maker": "Anthropic", "about": "Coding agent that runs commands in a terminal", "windows_process": "claude.exe", "linux_process": "claude", "mac_process": "claude"},
    {"name": "ChatGPT Desktop", "maker": "OpenAI", "about": "Chat app for the desktop", "windows_process": "ChatGPT.exe", "linux_process": "chatgpt", "mac_process": "ChatGPT"},
    {"name": "Codex", "maker": "OpenAI", "about": "Coding agent that runs commands", "windows_process": "codex.exe", "linux_process": "codex", "mac_process": "codex"},
    {"name": "Cursor", "maker": "Anysphere", "about": "Code editor with a built-in agent", "windows_process": "Cursor.exe", "linux_process": "cursor", "mac_process": "Cursor"},
    {"name": "Windsurf", "maker": "Windsurf", "about": "Code editor with a built-in agent", "windows_process": "Windsurf.exe", "linux_process": "windsurf", "mac_process": "Windsurf"},
    {"name": "Copilot in VS Code", "maker": "GitHub and Microsoft", "about": "Coding agent inside VS Code", "windows_process": "Code.exe", "linux_process": "code", "mac_process": "Code"},
    {"name": "Gemini CLI", "maker": "Google", "about": "Agent that runs in a terminal", "windows_process": "node.exe", "linux_process": "gemini", "mac_process": "gemini"},
    {"name": "Comet", "maker": "Perplexity", "about": "Browser that can click and type for you", "windows_process": "comet.exe", "linux_process": "comet", "mac_process": "Comet"},
    {"name": "ChatGPT Atlas", "maker": "OpenAI", "about": "Browser with ChatGPT built in", "windows_process": "ChatGPT Atlas.exe", "linux_process": "chatgpt-atlas", "mac_process": "ChatGPT Atlas"},
    {"name": "Grok", "maker": "xAI", "about": "Chat app", "windows_process": "Grok.exe", "linux_process": "grok", "mac_process": "Grok"},
    {"name": "Microsoft Copilot", "maker": "Microsoft", "about": "Chat app for Windows", "windows_process": "Copilot.exe", "linux_process": "copilot", "mac_process": "Copilot"},
]

CUSTOM_PROFILE = "Custom process"


def profile_process(profile):
    if sys.platform.startswith("win"):
        return profile["windows_process"]
    if sys.platform == "darwin":
        return profile["mac_process"]
    return profile["linux_process"]


class WalkStopped(Exception):
    """Raised inside a file walk when the user presses Stop."""


def app_name(target):
    for profile in PROFILES:
        if profile_process(profile) == target:
            return profile["name"]
    return target


def run_watch(mod, target, duration, roots, scope_text, folder_text, hash_baseline, interval, output_dir, emit, stop_event, continuous=False, traffic=None):
    """Run one real watch and report each record through emit.

    This follows the watcher main loop step for step. The records,
    the event shapes and the flag rules are the watcher rules. The
    network reading runs in its own thread from the first moment,
    as in the watcher. The emit calls and the stop check are the
    only additions. On finish
    it writes events.json and report.txt into output_dir, in the
    same shape the command line watcher writes, and returns the
    data dict. It returns None when no running process matches.
    With continuous on, there is no deadline and the watch runs
    until the stop event is set. The duration value is then unused
    and the recorded duration is the actual time watched, with the
    stopped marker set, exactly as an early stop records it.
    """
    pids = mod.resolve_target(target)
    if not pids:
        emit("error", {"message": app_name(target) + " is not open right now. Open it, then press Start Watch again."})
        return None
    emit("preparing", {"processes": len(pids)})
    own = {os.getpid()}
    pid = pids[0]
    process_start = mod.read_process_start(pid)
    reference_start = process_start

    events = []
    flags = []
    flagged_remotes = set()
    flagged_files = set()
    file_changes = []
    coverage = []
    coverage_notes = [
        "Files are hashed only when they are new or changed. Unchanged files are never hashed again.",
        "Links are not followed. A linked folder is covered at its real location, not through the link.",
    ]
    net_lock = threading.Lock()
    net_state = {
        "total_records": 0,
        "readings": 0,
        "reading_epochs": [],
        "seen": {},
        "remote_first": {},
    }
    net_stop = threading.Event()
    devices = device_watch.DeviceTracker(time.time())

    def emit_counters():
        """Send the full counter totals to the window right now.

        The window cards move on every event as it is recorded,
        and this message settles them on the engine totals. The
        network reader calls it at the end of every reading, so
        the cards keep moving even while a slow file snapshot is
        still walking, which is when the cards used to sit at
        zero for the whole watch.
        """
        with net_lock:
            total = net_state["total_records"]
            remotes = len(net_state["remote_first"])
        emit("counters", {
            "total_records": total,
            "distinct_remotes": remotes,
            "file_changes": len(file_changes),
            "flags": len(flags),
            "open_now": net_state.get("open_now", 0),
        })

    family = {"pids": [], "list": [], "known": set(), "first": True, "admin": {}, "as_admin": False}
    footprint = {"before": None, "now": None, "startup": None, "doors": {}, "told_doors": None}
    title = app_name(target)
    inside = {}

    def look_at_processes():
        """List the app's programs, and note any it starts from now on."""
        table = app_inside.process_table()
        listed = app_inside.describe(table, mod.resolve_target(target), own)
        if not listed:
            return None
        stamp = mod.now_stamp()
        for item in listed:
            if item["pid"] not in family["known"]:
                family["known"].add(item["pid"])
                if not family["first"]:
                    command = message_facts.Secrets()
                    words = command.text(table[item["pid"]]["command"][:4000], "text") if item["role"] == "Program it started" else ""
                    event = {"type": "process_started", "time": stamp, "epoch": time.time(), "pid": item["pid"], "name": item["name"], "role": item["role"]}
                    events.append(event)
                    # The command is shown live with keys cut out. It is not recorded.
                    emit("process_started", {**event, "command": message_facts.pieces(words[:600], command.found)})
        family["first"] = False
        for item in listed:
            if item["pid"] not in family["admin"]:
                family["admin"][item["pid"]] = runs_as_admin(item["pid"])
                if family["admin"][item["pid"]] and not runs_as_admin(os.getpid()):
                    family["as_admin"] = True
                    emit("admin", {"name": item["name"]})
        family["pids"] = [item["pid"] for item in listed]
        family["list"] = listed
        emit("processes", {"list": listed})
        family["devices"] = device_watch.current_state({item["name"] for item in listed}, family["pids"])
        emit("devices", family["devices"])
        main = next((item["pid"] for item in listed if item["role"] == "Main program"), listed[0]["pid"])
        return table[main]["path"]

    def process_reader():
        """Follow the app's programs, and take its package apart once."""
        path = look_at_processes()
        folder = app_inside.app_folder(path)

        def open_package():
            result = app_inside.take_apart(path, lambda n: emit("inside_progress", {"files": n}), lambda: net_stop.is_set() or stop_event.is_set())
            result["block"] = known_flaws.block_of(path, folder)
            inside.update(result)
            emit("inside", dict(result))

        footprint["opener"] = threading.Thread(target=open_package, daemon=True)
        footprint["opener"].start()

        def follow_storage():
            """Size of the app's own data now, and again every 15 seconds."""
            shown = family["list"][0]["name"] if target.isdigit() and family["list"] else title
            footprint["startup"] = app_footprint.startup(target, shown, str(folder) if folder else "")
            emit("startup", footprint["startup"])
            while not net_stop.is_set() and not stop_event.is_set():
                read_storage(shown)
                net_stop.wait(15)

        threading.Thread(target=follow_storage, daemon=True).start()
        while not net_stop.is_set() and not stop_event.is_set():
            net_stop.wait(3)
            look_at_processes()

    def read_storage(shown, last=False):
        now = app_footprint.storage(target, shown, lambda: net_stop.is_set() and not last)
        if net_stop.is_set() and not last:
            return
        if footprint["before"] is None:
            footprint["before"] = now
        # A size cut short by the time limit cannot be compared.
        now["grew"] = now["size"] - footprint["before"]["size"] if now["complete"] and footprint["before"]["complete"] else None
        footprint["now"] = now
        emit("storage", now)

    def note_reader_flag(kind, payload):
        """What the traffic reader sees joins the record of this watch."""
        if kind == "reader_flag":
            flags.append(dict(payload))
            emit("flag", {"flag": dict(payload), "remote": None, "file": None})
            emit_counters()
        else:
            emit(kind, payload)

    def network_pass():
        """One network reading, run by the reader thread.

        The reader thread runs from the first moment of the
        watch, separate from the file walk, so a slow opening
        file snapshot can never delay the first network reading.
        The reading times are recorded with the reading, so the
        report can state how many readings were taken and what
        the longest gap between two readings was. The watch calls
        this once more at its end, as a closing reading, so the
        last moment of the watch is covered the way the first
        one is.
        """
        stamp = mod.now_stamp()
        epoch = time.time()
        with net_lock:
            net_state["readings"] += 1
            net_state["reading_epochs"].append(epoch)
        current_pids = list(dict.fromkeys(mod.resolve_target(target) + family["pids"]))
        open_now = set()
        for event, flag in devices.poll(mod.read_process_list, current_pids, stamp, epoch):
            events.append(event)
            flags.append(flag)
            emit("device_use", dict(event))
            emit("flag", {"flag": dict(flag), "remote": None, "file": None})
        readings = [(current_pid, mod.read_connections_for_pid(current_pid)) for current_pid in current_pids]
        doors = app_footprint.open_doors([conn for _pid, found in readings for conn in found])
        for door in doors:
            footprint["doors"][door["port"]] = door
        if footprint["told_doors"] != doors:
            footprint["told_doors"] = doors
            emit("doors", {"list": doors})
        if traffic is not None:
            # With reading on, the app calls the reader and the reader calls
            # the outside. Show the outside places, not the step between.
            for current_pid, found in readings:
                found[:] = [conn for conn in found if conn["remote_port"] != traffic.port or not conn["remote_address"].startswith("127.")]
                for conn in found:
                    if mod.is_remote(conn) and not conn["remote_address"].startswith("127.") and conn["remote_address"] != "::1" and conn["protocol"].startswith("tcp"):
                        traffic.refused(conn["remote_address"], "The app called this address in a way that goes around the reader, so only the address is known.")
            passed = []
            for address, port, host in traffic.take_connections():
                passed.append({"protocol": "tcp6" if ":" in address else "tcp", "local_address": "through the reader", "local_port": len(net_state["seen"]) + len(passed), "remote_address": address, "remote_port": port, "state": "ESTABLISHED"})
                if host != address:
                    net_state.setdefault("names", {})[address] = host
            if passed:
                readings.append((current_pids[0] if current_pids else pid, passed))
        for current_pid, connections in readings:
            with net_lock:
                for conn in connections:
                    net_state["total_records"] += 1
                    key = (conn["protocol"], conn["local_address"], conn["local_port"], conn["remote_address"], conn["remote_port"], conn["state"])
                    if key not in net_state["seen"]:
                        net_state["seen"][key] = True
                        event = {"type": "connection", "time": stamp, "epoch": epoch, "pid": current_pid, **conn}
                        events.append(event)
                        emit("connection", dict(event))
                    if mod.is_remote(conn):
                        if conn["state"] == "ESTABLISHED":
                            open_now.add(key)
                        remote_key = (conn["remote_address"], conn["remote_port"])
                        if remote_key not in net_state["remote_first"]:
                            offset = round(epoch - reference_start, 3)
                            entry = {
                                "remote_address": conn["remote_address"],
                                "remote_port": conn["remote_port"],
                                "first_seen": stamp,
                                "first_seen_epoch": epoch,
                                "seconds_after_process_start": offset,
                            }
                            if conn["remote_address"] in net_state.get("names", {}):
                                entry["name"] = net_state["names"][conn["remote_address"]]
                            net_state["remote_first"][remote_key] = entry
                            emit("remote_first", {"entry": dict(entry)})
                            if offset <= mod.EARLY_WINDOW_SECONDS and remote_key not in flagged_remotes:
                                flagged_remotes.add(remote_key)
                                flag = {
                                    "kind": "early_remote_contact",
                                    "detail": conn["remote_address"] + " port " + str(conn["remote_port"]) + " first contacted " + str(offset) + " seconds after process start, inside the early window of " + str(int(mod.EARLY_WINDOW_SECONDS)) + " seconds",
                                    "time": stamp,
                                }
                                flags.append(flag)
                                emit("flag", {"flag": dict(flag), "remote": remote_key, "file": None})
        net_state["open_now"] = len(open_now)
        emit_counters()

    def name_reader():
        """Put names to addresses, from names this computer already knows."""
        named = set()
        while not net_stop.is_set() and not stop_event.is_set():
            with net_lock:
                waiting = {key for key, entry in net_state["remote_first"].items() if key not in named and not entry.get("name")}
            if waiting:
                names = mod.read_host_names()
                for key in waiting & {key for key in waiting if key[0] in names}:
                    named.add(key)
                    with net_lock:
                        net_state["remote_first"][key]["name"] = names[key[0]]
                    emit("remote_name", {"remote_address": key[0], "remote_port": key[1], "name": names[key[0]]})
            net_stop.wait(3)

    def network_reader():
        while not net_stop.is_set() and not stop_event.is_set():
            network_pass()
            net_stop.wait(interval)

    watch_start_epoch = time.time()
    watch_start_stamp = mod.now_stamp()
    if reference_start is None:
        reference_start = watch_start_epoch
    emit("started", {
        "target": target,
        "pids": list(pids),
        "watch_started": watch_start_stamp,
    })
    if traffic is not None:
        traffic.attach(note_reader_flag)
    reader = threading.Thread(target=network_reader, daemon=True)
    reader.start()
    threading.Thread(target=process_reader, daemon=True).start()
    if hasattr(mod, "read_host_names"):
        threading.Thread(target=name_reader, daemon=True).start()
    walk = {"files": 0, "phase": "first", "told": 0.0}

    def on_file():
        """Show that a long file check is moving, and let Stop end it."""
        walk["files"] += 1
        if walk["files"] % 500:
            return
        if stop_event.is_set():
            raise WalkStopped()
        if time.time() - walk["told"] >= 0.5:
            walk["told"] = time.time()
            emit("progress", {"phase": walk["phase"], "files": walk["files"], "elapsed": round(time.time() - watch_start_epoch)})

    def on_change():
        if stop_event.is_set():
            raise WalkStopped()

    # Open the app before the long look at the disk, so the two do not slow
    # each other down. The network and the programs are already being watched.
    for _ in range(150):
        opener = footprint.get("opener")
        if stop_event.is_set() or (opener is not None and not opener.is_alive()):
            break
        stop_event.wait(0.1)
    stopped = False
    try:
        previous = mod.scope_snapshot(roots, hash_baseline=hash_baseline, coverage=coverage, on_file=on_file, on_change=on_change)
    except WalkStopped:
        previous = {}
        coverage_notes.append("The watch was stopped before the first file check finished, so file changes were not covered.")
    ready_epoch = time.time()
    emit("ready", {"files": len(previous)})

    def note_file_change(kind, rel, info, stamp, epoch, note=""):
        change = {
            "kind": kind,
            "path": rel,
            "time": stamp,
            "epoch": epoch,
            "size": info["size"],
            "sha256": info["sha256"],
            "entropy": info["entropy"],
        }
        if note:
            change["note"] = note
        events.append({"type": "file_change", **change})
        file_changes.append(change)
        emit("file_change", dict(change))
        if kind == "new" and info["blob_like"] and rel not in flagged_files:
            flagged_files.add(rel)
            flag = {
                "kind": "new_high_entropy_file",
                "detail": rel + " appeared during the watch with entropy " + str(info["entropy"]) + " and size " + str(info["size"]),
                "time": stamp,
            }
            flags.append(flag)
            emit("flag", {"flag": dict(flag), "remote": None, "file": rel})
        emit_counters()
        return change

    # The time asked for starts once the first file check is done, so a
    # large disk does not use up the whole watch.
    deadline = None if continuous else ready_epoch + duration
    while True:
        if stop_event.is_set():
            stopped = True
            break
        stamp = mod.now_stamp()
        epoch = time.time()
        walk["files"] = 0
        walk["phase"] = "last" if deadline is not None and epoch >= deadline else "again"
        try:
            current = mod.scope_snapshot(roots, previous, coverage=coverage, on_file=on_file, on_change=on_change)
        except WalkStopped:
            stopped = True
            coverage_notes.append("The watch was stopped during a file check, so the latest file changes may be missing.")
            break
        for rel, info in current.items():
            if rel not in previous:
                if info["unreadable_change"]:
                    note_file_change("new", rel, info, stamp, epoch, note="could not be read")
                else:
                    note_file_change("new", rel, info, stamp, epoch)
                continue
            old = previous[rel]
            if info["size"] == old["size"] and info["mtime"] == old["mtime"]:
                continue
            if info["unreadable_change"]:
                note_file_change("changed", rel, info, stamp, epoch, note="could not be read")
            elif info["hash_known"] and old["hash_known"]:
                if info["sha256"] != old["sha256"]:
                    note_file_change("changed", rel, info, stamp, epoch)
            elif info["size"] != old["size"]:
                note_file_change("changed", rel, info, stamp, epoch)
            else:
                note_file_change("touched", rel, info, stamp, epoch, note="modified time changed, earlier content unknown")
        for rel in previous:
            if rel not in current:
                events.append({"type": "file_change", "kind": "removed", "path": rel, "time": stamp, "epoch": epoch, "size": 0, "sha256": ""})
                removed = {"kind": "removed", "path": rel, "time": stamp, "epoch": epoch, "size": 0, "sha256": ""}
                file_changes.append(removed)
                emit("file_change", dict(removed))
                emit_counters()
        previous = current
        with net_lock:
            tick_records = net_state["total_records"]
            tick_remotes = len(net_state["remote_first"])
        emit("tick", {
            "total_records": tick_records,
            "distinct_remotes": tick_remotes,
            "file_changes": len(file_changes),
            "flags": len(flags),
            "elapsed": round(time.time() - watch_start_epoch, 1),
        })
        if deadline is not None and time.time() >= deadline:
            break
        stop_event.wait(interval)

    net_stop.set()
    reader.join(timeout=10)
    if not reader.is_alive():
        network_pass()
    if footprint.get("opener"):
        footprint["opener"].join(timeout=3)  # it says why, when it was cut short
    if footprint["before"] is not None and not stop_event.is_set():
        read_storage(family["list"][0]["name"] if target.isdigit() and family["list"] else title, last=True)
    total_records = net_state["total_records"]
    reading_epochs = net_state["reading_epochs"]
    gaps = [round(later - earlier, 3) for earlier, later in zip(reading_epochs, reading_epochs[1:])]
    longest_gap = max(gaps) if gaps else 0.0

    distinct_remotes = sorted(net_state["remote_first"].values(), key=lambda item: item["first_seen_epoch"])
    for item in distinct_remotes:
        item.pop("first_seen_epoch", None)
    if stopped or continuous:
        recorded_duration = round(time.time() - watch_start_epoch, 3)
    else:
        recorded_duration = duration
    data = {
        "target": target,
        "pids": pids,
        "watch_started": watch_start_stamp,
        "watch_start_epoch": watch_start_epoch,
        "process_start_epoch": process_start,
        "duration": recorded_duration,
        "interval": interval,
        "folder": folder_text,
        "scope": scope_text,
        "roots": [str(root) for root in roots],
        "files_in_scope": len(previous),
        "not_covered": coverage,
        "coverage_notes": coverage_notes,
        "early_window_seconds": mod.EARLY_WINDOW_SECONDS,
        "total_connection_records": total_records,
        "network_readings": net_state["readings"],
        "device_uses": devices.uses,
        "app": family["list"][0]["name"] if target.isdigit() and family["list"] else app_name(target),
        "processes": family["list"],
        "devices": family.get("devices"),
        "inside": inside,
        "storage": footprint["now"],
        "as_admin": family["as_admin"],
        "startup": footprint["startup"],
        "doors": sorted(footprint["doors"].values(), key=lambda item: item["port"]),
        "traffic": traffic.record() if traffic is not None else {"on": False},
        "device_coverage": device_watch.COVERAGE,
        "longest_network_gap_seconds": longest_gap,
        "distinct_remotes": distinct_remotes,
        "file_changes": file_changes,
        "flags": flags,
        "events": events,
    }
    if stopped or continuous:
        data["stopped_early"] = True
    output_dir.mkdir(parents=True, exist_ok=True)
    maker = next((item["maker"] for item in PROFILES if item["name"] == data["app"]), "")
    report_card.add_summary(data, maker, output_dir / "history.json")
    with open(output_dir / "events.json", "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
    with open(output_dir / "report.txt", "w", encoding="utf-8") as handle:
        handle.write(report_card.as_text(data["summary"]) + mod.build_report(data))
    emit("finished", {"data": data, "output_dir": str(output_dir)})
    return data


class WatcherWindow:
    """The desktop window. User first, Engineering second, Integrations third."""

    NAVY = "#0a213d"
    GOLD = "#c9a227"
    PAGE = "#eef2f7"
    CARD = "#ffffff"
    INK = "#1c2b3a"
    MUTED = "#5a6b7c"
    BORDER = "#d5dde6"
    RED = "#b3261e"
    GREEN = "#1e7a34"

    FORMS = ["Desktop app", "CLI tool", "Browser extension", "Web app"]

    FORM_HINTS = {
        "Desktop app": "Pick one of the named apps below, or type the process name or id of the app.",
        "CLI tool": "Type the process name or id of the tool in the process field below.",
        "Browser extension": "Type the process name or id of the browser that runs the extension.",
        "Web app": "A web app has no package on this PC, so it is observed, not unpacked. Type the process name or id of the browser that runs it.",
    }

    def __init__(self, root, mod):
        self.root = root
        self.mod = mod
        self.events_queue = queue.Queue()
        self.stop_event = threading.Event()
        self.worker = None
        self.running = False
        self.continuous_running = False
        self.graph_nodes = {}
        self.counters = {"total_records": 0, "distinct_remotes": 0, "file_changes": 0, "flags": 0}
        self.profile_cards = {}

        root.title("AgentWatch")
        icon_path = base_dir() / "agentwatch.ico"
        if icon_path.is_file():
            try:
                root.iconbitmap(str(icon_path))
            except Exception:
                pass
        root.geometry("1160x840")
        root.minsize(980, 680)
        root.configure(background=self.PAGE)

        self.status_var = tk.StringVar(value="Ready. Pick a target and press Start Watch.")
        self.profile_var = tk.StringVar()
        self.process_var = tk.StringVar()
        self.folder_var = tk.StringVar()
        self.duration_var = tk.StringVar(value="120")
        self.interval_var = tk.StringVar(value="0.5")
        self.continuous_var = tk.BooleanVar(value=False)
        self.form_var = tk.StringVar(value="Desktop app")
        self.form_hint_var = tk.StringVar(value=self.FORM_HINTS["Desktop app"])
        self.counter_vars = {
            "total_records": tk.StringVar(value="0"),
            "distinct_remotes": tk.StringVar(value="0"),
            "file_changes": tk.StringVar(value="0"),
            "flags": tk.StringVar(value="0"),
        }
        self.graph_counts_var = tk.StringVar(value="Graph counts. Nodes 0. Remote addresses 0. Files 0. Flagged 0.")

        self.build_header()
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(side=tk.TOP, fill=tk.BOTH, expand=True, padx=10, pady=(8, 10))
        self.customer_tab = tk.Frame(self.notebook, background=self.PAGE)
        self.engineering_tab = tk.Frame(self.notebook, background=self.PAGE)
        self.integrations_tab = tk.Frame(self.notebook, background=self.PAGE)
        self.notebook.add(self.customer_tab, text="User")
        self.notebook.add(self.engineering_tab, text="Engineering")
        self.notebook.add(self.integrations_tab, text="Integrations")
        self.build_customer()
        self.build_engineering()
        self.build_integrations()
        self.apply_profile()
        self.load_last_run()
        self.root.after(100, self.poll_queue)

    def build_header(self):
        header = tk.Frame(self.root, background=self.NAVY)
        header.pack(side=tk.TOP, fill=tk.X)
        left = tk.Frame(header, background=self.NAVY)
        left.pack(side=tk.LEFT, padx=16, pady=10)
        tk.Label(left, text="AgentWatch", background=self.NAVY, foreground=self.GOLD,
                 font=("TkDefaultFont", 20, "bold")).pack(side=tk.TOP, anchor=tk.W)
        tk.Label(left, text="See what an app does on this PC. Every call out, every call back, and the files it touches.",
                 background=self.NAVY, foreground="white", font=("TkDefaultFont", 10)).pack(side=tk.TOP, anchor=tk.W)
        right = tk.Frame(header, background=self.NAVY)
        right.pack(side=tk.RIGHT, padx=16, pady=10)
        tk.Label(right, text="Qorvex Consulting", background=self.NAVY, foreground=self.GOLD,
                 font=("TkDefaultFont", 11, "bold")).pack(side=tk.TOP, anchor=tk.E)
        tk.Label(right, text="Free and open source", background=self.NAVY, foreground="white",
                 font=("TkDefaultFont", 9)).pack(side=tk.TOP, anchor=tk.E)
        gold_line = tk.Frame(self.root, background=self.GOLD, height=3)
        gold_line.pack(side=tk.TOP, fill=tk.X)

    def card_frame(self, parent):
        return tk.Frame(parent, background=self.CARD, highlightthickness=1,
                        highlightbackground=self.BORDER, padx=12, pady=10)

    def build_customer(self):
        tab = self.customer_tab
        controls = self.card_frame(tab)
        controls.pack(side=tk.TOP, fill=tk.X, padx=4, pady=(4, 6))

        tk.Label(controls, text="1. Pick the target under watch", background=self.CARD,
                 foreground=self.NAVY, font=("TkDefaultFont", 12, "bold")).grid(row=0, column=0, columnspan=6, sticky=tk.W)
        tk.Label(controls, text="Four forms, one watch. Desktop app, CLI tool, browser extension, web app.",
                 background=self.CARD, foreground=self.MUTED).grid(row=1, column=0, columnspan=6, sticky=tk.W, pady=(0, 4))

        forms = tk.Frame(controls, background=self.CARD)
        forms.grid(row=2, column=0, columnspan=6, sticky=tk.W)
        for form in self.FORMS:
            tk.Radiobutton(forms, text=form, variable=self.form_var, value=form, command=self.on_form_change,
                           background=self.CARD, activebackground=self.CARD, foreground=self.INK).pack(side=tk.LEFT, padx=(0, 14))
        tk.Label(controls, textvariable=self.form_hint_var, background=self.CARD,
                 foreground=self.MUTED, wraplength=1060).grid(row=3, column=0, columnspan=6, sticky=tk.W, pady=(2, 6))

        cards = tk.Frame(controls, background=self.CARD)
        cards.grid(row=4, column=0, columnspan=6, sticky=tk.W, pady=(0, 8))
        for profile in PROFILES:
            name = profile["name"]
            button = tk.Button(cards, text=name + "\n" + profile_process(profile), width=24, height=2,
                               background="#f7f9fc", foreground=self.INK, relief=tk.GROOVE,
                               command=lambda item=name: self.select_profile(item))
            button.pack(side=tk.LEFT, padx=(0, 8))
            self.profile_cards[name] = button

        tk.Label(controls, text="App", background=self.CARD, foreground=self.INK).grid(row=5, column=0, sticky=tk.W, padx=(0, 6), pady=3)
        names = [profile["name"] for profile in PROFILES] + [CUSTOM_PROFILE]
        self.profile_box = ttk.Combobox(controls, textvariable=self.profile_var, values=names, state="readonly", width=24)
        self.profile_box.grid(row=5, column=1, sticky=tk.W, pady=3)
        self.profile_box.current(0)
        self.profile_box.bind("<<ComboboxSelected>>", self.on_profile_change)
        tk.Label(controls, text="Process name or id", background=self.CARD, foreground=self.INK).grid(row=5, column=2, sticky=tk.W, padx=(14, 6), pady=3)
        tk.Entry(controls, textvariable=self.process_var, width=24).grid(row=5, column=3, sticky=tk.W, pady=3)

        tk.Label(controls, text="Folder to watch, optional", background=self.CARD, foreground=self.INK).grid(row=6, column=0, sticky=tk.W, padx=(0, 6), pady=3)
        tk.Entry(controls, textvariable=self.folder_var, width=64).grid(row=6, column=1, columnspan=3, sticky=tk.W, pady=3)
        tk.Button(controls, text="Browse", command=self.browse_folder, background="#f7f9fc").grid(row=6, column=4, sticky=tk.W, padx=(6, 0), pady=3)
        tk.Label(controls, text="Leave the folder empty to watch the whole PC, every local drive.",
                 background=self.CARD, foreground=self.MUTED).grid(row=7, column=0, columnspan=6, sticky=tk.W)

        tk.Label(controls, text="Watch seconds", background=self.CARD, foreground=self.INK).grid(row=8, column=0, sticky=tk.W, padx=(0, 6), pady=3)
        tk.Entry(controls, textvariable=self.duration_var, width=10).grid(row=8, column=1, sticky=tk.W, pady=3)
        tk.Label(controls, text="Sample interval seconds", background=self.CARD, foreground=self.INK).grid(row=8, column=2, sticky=tk.W, padx=(14, 6), pady=3)
        tk.Entry(controls, textvariable=self.interval_var, width=10).grid(row=8, column=3, sticky=tk.W, pady=3)

        tk.Checkbutton(controls, text="Keep watching until I press Stop", variable=self.continuous_var,
                       background=self.CARD, activebackground=self.CARD, foreground=self.INK).grid(row=9, column=0, columnspan=4, sticky=tk.W, pady=(6, 0))

        buttons = tk.Frame(controls, background=self.CARD)
        buttons.grid(row=10, column=0, columnspan=6, sticky=tk.W, pady=(8, 2))
        self.start_button = tk.Button(buttons, text="Start Watch", command=self.start_watch, width=16,
                                      background=self.GOLD, foreground=self.NAVY, font=("TkDefaultFont", 12, "bold"))
        self.start_button.pack(side=tk.LEFT)
        self.stop_button = tk.Button(buttons, text="Stop", command=self.stop_watch, width=10,
                                     background="#f7f9fc", foreground=self.INK, state=tk.DISABLED)
        self.stop_button.pack(side=tk.LEFT, padx=(10, 0))

        tk.Label(controls, textvariable=self.status_var, background=self.CARD,
                 foreground=self.NAVY, font=("TkDefaultFont", 10, "bold")).grid(row=11, column=0, columnspan=6, sticky=tk.W, pady=(6, 0))
        note = ("Read only. The watcher records which addresses the app calls and when, "
                "and which files change across the file watch scope. The file watch covers "
                "the whole PC, every local drive, unless a folder is typed in above to "
                "narrow it. It does not read traffic content. "
                "A flag is a question, not a verdict.")
        tk.Label(controls, text=note, background=self.CARD, foreground=self.MUTED,
                 wraplength=1060, justify=tk.LEFT).grid(row=12, column=0, columnspan=6, sticky=tk.W, pady=(2, 0))

        counters = tk.Frame(tab, background=self.PAGE)
        counters.pack(side=tk.TOP, fill=tk.X, padx=4, pady=(0, 6))
        labels = [
            ("total_records", "Connection records", "seen in the watch"),
            ("distinct_remotes", "Distinct remote addresses", "the app called"),
            ("file_changes", "File changes", "across the watch scope"),
            ("flags", "Flags", "no feature explains it yet"),
        ]
        for key, text, caption in labels:
            box = tk.Frame(counters, background=self.NAVY, padx=12, pady=8)
            box.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
            tk.Label(box, text=text, background=self.NAVY, foreground="#cdd8e4",
                     font=("TkDefaultFont", 9, "bold")).pack(side=tk.TOP, anchor=tk.W)
            tk.Label(box, textvariable=self.counter_vars[key], background=self.NAVY, foreground="white",
                     font=("TkDefaultFont", 18, "bold")).pack(side=tk.TOP, anchor=tk.W)
            tk.Label(box, text=caption, background=self.NAVY, foreground="#cdd8e4",
                     font=("TkDefaultFont", 8)).pack(side=tk.TOP, anchor=tk.W)

        middle = tk.PanedWindow(tab, orient=tk.HORIZONTAL, background=self.PAGE, sashwidth=5)
        middle.pack(side=tk.TOP, fill=tk.BOTH, expand=True, padx=4, pady=(0, 6))
        feed_frame = tk.Frame(middle, background=self.CARD, highlightthickness=1, highlightbackground=self.BORDER)
        tk.Label(feed_frame, text="2. Movement, recorded live", background=self.CARD, foreground=self.NAVY,
                 font=("TkDefaultFont", 11, "bold")).pack(side=tk.TOP, anchor=tk.W, padx=8, pady=(6, 2))
        self.feed = tk.Text(feed_frame, height=14, wrap=tk.NONE, state=tk.DISABLED)
        feed_scroll = ttk.Scrollbar(feed_frame, orient=tk.VERTICAL, command=self.feed.yview)
        self.feed.configure(yscrollcommand=feed_scroll.set)
        feed_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.feed.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(8, 0), pady=(0, 8))
        middle.add(feed_frame, minsize=420)
        flags_frame = tk.Frame(middle, background=self.CARD, highlightthickness=1, highlightbackground=self.BORDER)
        tk.Label(flags_frame, text="Flags", background=self.CARD, foreground=self.NAVY,
                 font=("TkDefaultFont", 11, "bold")).pack(side=tk.TOP, anchor=tk.W, padx=8, pady=(6, 2))
        tk.Label(flags_frame, text="A flag is a question, not a verdict.", background=self.CARD,
                 foreground=self.MUTED).pack(side=tk.TOP, anchor=tk.W, padx=8)
        self.flags_box = tk.Listbox(flags_frame, height=14, width=52)
        flags_scroll = ttk.Scrollbar(flags_frame, orient=tk.VERTICAL, command=self.flags_box.yview)
        self.flags_box.configure(yscrollcommand=flags_scroll.set)
        flags_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.flags_box.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(8, 0), pady=(0, 8))
        middle.add(flags_frame, minsize=320)

        report_frame = self.card_frame(tab)
        report_frame.pack(side=tk.BOTTOM, fill=tk.X, padx=4, pady=(0, 4))
        tk.Label(report_frame, text="3. Report", background=self.CARD, foreground=self.NAVY,
                 font=("TkDefaultFont", 11, "bold")).pack(side=tk.TOP, anchor=tk.W)
        self.report = tk.Text(report_frame, height=7, wrap=tk.WORD, state=tk.DISABLED)
        report_scroll = ttk.Scrollbar(report_frame, orient=tk.VERTICAL, command=self.report.yview)
        self.report.configure(yscrollcommand=report_scroll.set)
        report_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.report.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

    def build_engineering(self):
        tab = self.engineering_tab
        head = self.card_frame(tab)
        head.pack(side=tk.TOP, fill=tk.X, padx=4, pady=(4, 6))
        tk.Label(head, text="Back end, the engineering side", background=self.CARD, foreground=self.NAVY,
                 font=("TkDefaultFont", 12, "bold")).pack(side=tk.TOP, anchor=tk.W)
        tk.Label(head, text="The living graph. The watched app sits at the centre. Remote addresses and changed files appear as nodes as the watch records them. Flagged nodes are lit. The counts under the graph are tallied from the graph itself.",
                 background=self.CARD, foreground=self.MUTED, wraplength=1060, justify=tk.LEFT).pack(side=tk.TOP, anchor=tk.W, pady=(2, 0))
        graph_frame = tk.Frame(tab, background=self.CARD, highlightthickness=1, highlightbackground=self.BORDER)
        graph_frame.pack(side=tk.TOP, fill=tk.BOTH, expand=True, padx=4, pady=(0, 6))
        self.canvas = tk.Canvas(graph_frame, background="white", highlightthickness=0)
        self.canvas.pack(side=tk.TOP, fill=tk.BOTH, expand=True, padx=4, pady=4)
        self.canvas.bind("<Configure>", self.on_canvas_resize)
        tk.Label(tab, textvariable=self.graph_counts_var, background=self.PAGE,
                 foreground=self.INK).pack(side=tk.TOP, anchor=tk.W, padx=6, pady=(0, 6))

    def build_integrations(self):
        tab = self.integrations_tab
        head = self.card_frame(tab)
        head.pack(side=tk.TOP, fill=tk.X, padx=4, pady=(4, 6))
        tk.Label(head, text="Integrations", background=self.CARD, foreground=self.NAVY,
                 font=("TkDefaultFont", 12, "bold")).pack(side=tk.TOP, anchor=tk.W)
        tk.Label(head, text="The connectors for this app. Nothing here needs an account or a sign in.",
                 background=self.CARD, foreground=self.MUTED).pack(side=tk.TOP, anchor=tk.W, pady=(2, 0))

        whatsapp = self.card_frame(tab)
        whatsapp.pack(side=tk.TOP, fill=tk.X, padx=4, pady=(0, 6))
        top = tk.Frame(whatsapp, background=self.CARD)
        top.pack(side=tk.TOP, fill=tk.X)
        tk.Label(top, text="WhatsApp", background=self.CARD, foreground=self.INK,
                 font=("TkDefaultFont", 12, "bold")).pack(side=tk.LEFT)
        tk.Label(top, text="Coming next", background=self.GOLD, foreground=self.NAVY,
                 font=("TkDefaultFont", 9, "bold"), padx=8, pady=2).pack(side=tk.LEFT, padx=(10, 0))
        tk.Label(whatsapp, text="Alerts to your phone when a watch raises a flag.",
                 background=self.CARD, foreground=self.INK).pack(side=tk.TOP, anchor=tk.W, pady=(4, 0))
        tk.Label(whatsapp, text="WhatsApp alerts are set up in the main app, agentwatch_app.py.",
                 background=self.CARD, foreground=self.MUTED, wraplength=1060, justify=tk.LEFT).pack(side=tk.TOP, anchor=tk.W)

        targets_head = self.card_frame(tab)
        targets_head.pack(side=tk.TOP, fill=tk.X, padx=4, pady=(0, 6))
        tk.Label(targets_head, text="Watch targets", background=self.CARD, foreground=self.NAVY,
                 font=("TkDefaultFont", 12, "bold")).pack(side=tk.TOP, anchor=tk.W)
        tk.Label(targets_head, text="These desktop apps are ready to watch now. Pick one and the watch is set up on the User view.",
                 background=self.CARD, foreground=self.MUTED).pack(side=tk.TOP, anchor=tk.W, pady=(2, 0))
        for profile in PROFILES:
            row = tk.Frame(tab, background=self.CARD, highlightthickness=1, highlightbackground=self.BORDER, padx=12, pady=8)
            row.pack(side=tk.TOP, fill=tk.X, padx=4, pady=(0, 6))
            tk.Label(row, text=profile["name"], background=self.CARD, foreground=self.INK,
                     font=("TkDefaultFont", 11, "bold")).pack(side=tk.LEFT)
            tk.Label(row, text=profile_process(profile), background=self.CARD,
                     foreground=self.MUTED).pack(side=tk.LEFT, padx=(10, 0))
            tk.Button(row, text="Watch this", background="#f7f9fc", foreground=self.INK,
                      command=lambda item=profile["name"]: self.watch_target(item)).pack(side=tk.RIGHT)
            tk.Label(row, text="Ready to watch", background=self.CARD, foreground=self.GREEN,
                     font=("TkDefaultFont", 9, "bold")).pack(side=tk.RIGHT, padx=(0, 10))
        tk.Label(tab, text="More connectors come later in this release line.",
                 background=self.PAGE, foreground=self.MUTED).pack(side=tk.TOP, anchor=tk.W, padx=6, pady=(2, 0))

    def on_form_change(self):
        self.form_hint_var.set(self.FORM_HINTS.get(self.form_var.get(), ""))

    def highlight_cards(self):
        current = self.profile_var.get()
        for name, button in self.profile_cards.items():
            if name == current:
                button.configure(background="#f3e5b8")
            else:
                button.configure(background="#f7f9fc")

    def select_profile(self, name):
        self.profile_var.set(name)
        self.apply_profile()
        self.highlight_cards()

    def watch_target(self, name):
        self.form_var.set("Desktop app")
        self.on_form_change()
        self.select_profile(name)
        self.notebook.select(self.customer_tab)
        self.status_var.set("Target set to " + name + ". Press Start Watch when ready.")

    def browse_folder(self):
        chosen = filedialog.askdirectory(initialdir=self.folder_var.get() or home_dir())
        if chosen:
            self.folder_var.set(chosen)

    def apply_profile(self):
        name = self.profile_var.get()
        for profile in PROFILES:
            if profile["name"] == name:
                self.process_var.set(profile_process(profile))
                self.folder_var.set("")
                return

    def on_profile_change(self, event=None):
        if self.profile_var.get() == CUSTOM_PROFILE:
            self.status_var.set("Custom target. Type the process name or id of the app to watch.")
            self.highlight_cards()
            return
        self.apply_profile()
        self.highlight_cards()

    def feed_line(self, text):
        self.feed.configure(state=tk.NORMAL)
        self.feed.insert(tk.END, text + "\n")
        self.feed.see(tk.END)
        self.feed.configure(state=tk.DISABLED)

    def set_counter(self, key, value):
        """Move one counter card to a value, right now."""
        self.counters[key] = int(value)
        self.counter_vars[key].set(str(self.counters[key]))

    def bump_counter(self, key):
        """Move one counter card up by one, right now.

        Every event the watch records calls this for its own
        counter at the moment the event is handled, so the cards
        move during the watch and never wait for the file loop
        tick or the end of the watch.
        """
        self.set_counter(key, self.counters.get(key, 0) + 1)

    def apply_counter_totals(self, payload):
        """Settle all four cards on totals sent by the engine."""
        for key in ("total_records", "distinct_remotes", "file_changes", "flags"):
            if key in payload:
                self.set_counter(key, payload[key])

    def set_report(self, text):
        self.report.configure(state=tk.NORMAL)
        self.report.delete("1.0", tk.END)
        self.report.insert(tk.END, text)
        self.report.configure(state=tk.DISABLED)

    def load_last_run(self):
        """Open on the last recorded run, when one is on disk.

        The watcher writes each run into the watch-output folder
        beside the app. The run found there is loaded here so the
        window opens showing it, counters, feed, flags, report and
        graph, instead of opening empty. When no run is there, the
        panels carry one plain line saying so.
        """
        found = find_last_run(base_dir() / "watch-output")
        if found is None:
            line = "No run recorded yet, press Start Watch."
            self.feed_line(line)
            self.flags_box.insert(tk.END, line)
            self.set_report(line)
            return
        data, report_text = found
        self.show_recorded_run(data, report_text)

    def show_recorded_run(self, data, report_text):
        """Fill every panel and the graph from one recorded run.

        The feed lines are written in the same words the live
        watch writes, from the events the run recorded. The graph
        takes the watched app at the centre, one node for every
        distinct remote of the run and one node for every file
        change of the run, with the flags of the run lighting the
        nodes they name. The report area shows the report text the
        run wrote, or the report rebuilt from the run data when
        the text is missing.
        """
        target = str(data.get("target", ""))
        remotes = data.get("distinct_remotes", [])
        changes = data.get("file_changes", [])
        flags = data.get("flags", [])
        self.counters = {
            "total_records": int(data.get("total_connection_records", 0)),
            "distinct_remotes": len(remotes),
            "file_changes": len(changes),
            "flags": len(flags),
        }
        for key, var in self.counter_vars.items():
            var.set(str(self.counters[key]))
        self.status_var.set("Last recorded run, started " + str(data.get("watch_started", "")) + ". Target " + target + ".")
        pids = ", ".join(str(item) for item in data.get("pids", []))
        self.feed_line(str(data.get("watch_started", "")) + " watch started. Target " + target + ". Process ids " + pids + ".")
        first_by_remote = {}
        for entry in remotes:
            first_by_remote[(entry.get("remote_address"), entry.get("remote_port"))] = entry
        announced = set()
        for event in data.get("events", []):
            if event.get("type") == "connection":
                line = (str(event.get("time", "")) + " connection " + str(event.get("protocol", ""))
                        + " " + str(event.get("local_address", "")) + ":" + str(event.get("local_port", ""))
                        + " to " + str(event.get("remote_address", "")) + ":" + str(event.get("remote_port", ""))
                        + " " + str(event.get("state", "")))
                self.feed_line(line)
                remote_key = (event.get("remote_address"), event.get("remote_port"))
                if remote_key in first_by_remote and remote_key not in announced:
                    announced.add(remote_key)
                    entry = first_by_remote[remote_key]
                    self.feed_line(str(entry.get("first_seen", "")) + " first contact " + str(entry.get("remote_address", ""))
                                   + " port " + str(entry.get("remote_port", "")) + ", "
                                   + str(entry.get("seconds_after_process_start", "")) + " seconds after process start.")
            elif event.get("type") == "file_change":
                if event.get("kind") == "removed":
                    line = str(event.get("time", "")) + " file removed " + str(event.get("path", ""))
                else:
                    line = (str(event.get("time", "")) + " file " + str(event.get("kind", "")) + " " + str(event.get("path", ""))
                            + " size " + str(event.get("size", "")) + " sha256 " + str(event.get("sha256", "")))
                if event.get("note"):
                    line += " | " + str(event["note"])
                self.feed_line(line)
        for flag in flags:
            self.flags_box.insert(tk.END, str(flag.get("kind", "")) + " | " + str(flag.get("detail", "")))
        self.graph_nodes = {}
        self.add_graph_node("app", "app", target, False)
        for entry in remotes:
            key = "remote " + str(entry.get("remote_address", "")) + " " + str(entry.get("remote_port", ""))
            label = str(entry.get("remote_address", "")) + ":" + str(entry.get("remote_port", ""))
            self.add_graph_node(key, "remote", label, False)
        for change in changes:
            key = "file " + str(change.get("path", ""))
            if key not in self.graph_nodes:
                label = Path(str(change.get("path", ""))).name or str(change.get("path", ""))
                self.add_graph_node(key, "file", label, False)
        for flag in flags:
            detail = str(flag.get("detail", ""))
            for entry in remotes:
                marker = str(entry.get("remote_address", "")) + " port " + str(entry.get("remote_port", ""))
                if detail.startswith(marker):
                    key = "remote " + str(entry.get("remote_address", "")) + " " + str(entry.get("remote_port", ""))
                    if key in self.graph_nodes:
                        self.graph_nodes[key]["flagged"] = True
            for change in changes:
                marker = str(change.get("path", "")) + " appeared"
                if detail.startswith(marker):
                    key = "file " + str(change.get("path", ""))
                    if key in self.graph_nodes:
                        self.graph_nodes[key]["flagged"] = True
        self.draw_graph()
        if report_text:
            self.set_report(report_text)
        elif self.mod is not None:
            self.set_report(self.mod.build_report(data))

    def start_watch(self):
        if self.running:
            return
        if self.mod is None:
            self.status_var.set("The watcher module for this platform was not found next to this app.")
            return
        target = self.process_var.get().strip()
        if not target:
            self.status_var.set("Type a process name or id first, or pick a target.")
            return
        continuous = bool(self.continuous_var.get())
        try:
            interval = float(self.interval_var.get())
            duration = 0.0 if continuous else float(self.duration_var.get())
        except ValueError:
            if continuous:
                self.status_var.set("Sample interval must be a number.")
            else:
                self.status_var.set("Watch seconds and sample interval must be numbers.")
            return
        if interval <= 0 or (not continuous and duration <= 0):
            if continuous:
                self.status_var.set("Sample interval must be above zero.")
            else:
                self.status_var.set("Watch seconds and sample interval must be above zero.")
            return
        folder_text = self.folder_var.get().strip()
        if folder_text:
            folder = Path(folder_text).expanduser().resolve()
            roots = [folder]
            scope_text = str(folder)
            folder_field = str(folder)
            hash_baseline = True
        else:
            roots = self.mod.default_scope_roots()
            scope_text = self.mod.scope_label(roots)
            folder_field = ""
            hash_baseline = False
        output_dir = base_dir() / "watch-output"

        self.feed.configure(state=tk.NORMAL)
        self.feed.delete("1.0", tk.END)
        self.feed.configure(state=tk.DISABLED)
        self.flags_box.delete(0, tk.END)
        self.set_report("")
        for key in self.counter_vars:
            self.counter_vars[key].set("0")
        self.counters = {"total_records": 0, "distinct_remotes": 0, "file_changes": 0, "flags": 0}
        self.graph_nodes = {}
        self.add_graph_node("app", "app", target, False)
        self.draw_graph()

        self.stop_event.clear()
        self.running = True
        self.continuous_running = continuous
        self.start_button.configure(state=tk.DISABLED)
        self.stop_button.configure(state=tk.NORMAL)
        if continuous:
            self.status_var.set("Watch running. Target " + target + ". Keeping watch until Stop is pressed.")
        else:
            self.status_var.set("Watch running. Target " + target + ".")

        def emit(kind, payload):
            self.events_queue.put((kind, payload))

        def work():
            try:
                run_watch(self.mod, target, duration, roots, scope_text, folder_field, hash_baseline, interval, output_dir, emit, self.stop_event, continuous=continuous)
            except Exception as error:
                emit("error", {"message": "The watch stopped on an error. " + str(error)})

        self.worker = threading.Thread(target=work, daemon=True)
        self.worker.start()

    def stop_watch(self):
        if self.running:
            self.status_var.set("Stopping. The watch finishes its current sample and writes its files.")
            self.stop_event.set()

    def poll_queue(self):
        try:
            while True:
                kind, payload = self.events_queue.get_nowait()
                self.handle_event(kind, payload)
        except queue.Empty:
            pass
        self.root.after(100, self.poll_queue)

    def handle_event(self, kind, payload):
        if kind == "started":
            pids = ", ".join(str(item) for item in payload["pids"])
            self.feed_line(payload["watch_started"] + " watch started. Target " + payload["target"] + ". Process ids " + pids + ".")
            if self.continuous_running:
                self.status_var.set("Watch running. Target " + payload["target"] + ". Keeping watch until Stop is pressed.")
            else:
                self.status_var.set("Watch running. Target " + payload["target"] + ".")
        elif kind == "connection":
            line = (payload["time"] + " connection " + payload["protocol"] + " "
                    + payload["local_address"] + ":" + str(payload["local_port"]) + " to "
                    + payload["remote_address"] + ":" + str(payload["remote_port"]) + " " + payload["state"])
            self.feed_line(line)
            self.bump_counter("total_records")
        elif kind == "remote_first":
            entry = payload["entry"]
            line = (entry["first_seen"] + " first contact " + entry["remote_address"] + " port "
                    + str(entry["remote_port"]) + ", " + str(entry["seconds_after_process_start"])
                    + " seconds after process start.")
            self.feed_line(line)
            key = "remote " + entry["remote_address"] + " " + str(entry["remote_port"])
            label = entry["remote_address"] + ":" + str(entry["remote_port"])
            self.add_graph_node(key, "remote", label, False)
            remote_nodes = sum(1 for node in self.graph_nodes.values() if node["kind"] == "remote")
            self.set_counter("distinct_remotes", remote_nodes)
            self.draw_graph()
        elif kind == "file_change":
            if payload["kind"] == "removed":
                line = payload["time"] + " file removed " + payload["path"]
            else:
                line = (payload["time"] + " file " + payload["kind"] + " " + payload["path"]
                        + " size " + str(payload["size"]) + " sha256 " + payload["sha256"])
            if payload.get("note"):
                line += " | " + payload["note"]
            self.feed_line(line)
            self.bump_counter("file_changes")
            key = "file " + payload["path"]
            label = Path(payload["path"]).name or payload["path"]
            if key not in self.graph_nodes:
                self.add_graph_node(key, "file", label, False)
                self.draw_graph()
        elif kind == "flag":
            flag = payload["flag"]
            self.bump_counter("flags")
            self.flags_box.insert(tk.END, flag["kind"] + " | " + flag["detail"])
            self.flags_box.see(tk.END)
            if payload.get("remote") is not None:
                address, port = payload["remote"]
                key = "remote " + address + " " + str(port)
                if key in self.graph_nodes:
                    self.graph_nodes[key]["flagged"] = True
            if payload.get("file"):
                key = "file " + payload["file"]
                if key in self.graph_nodes:
                    self.graph_nodes[key]["flagged"] = True
            self.draw_graph()
        elif kind == "counters":
            self.apply_counter_totals(payload)
        elif kind == "tick":
            self.apply_counter_totals(payload)
            if self.running:
                if self.continuous_running:
                    self.status_var.set("Watch running. Elapsed " + str(payload["elapsed"]) + " seconds. Keeping watch until Stop is pressed.")
                else:
                    self.status_var.set("Watch running. Elapsed " + str(payload["elapsed"]) + " seconds.")
        elif kind == "error":
            self.feed_line(payload["message"])
            self.status_var.set(payload["message"])
            self.running = False
            self.continuous_running = False
            self.start_button.configure(state=tk.NORMAL)
            self.stop_button.configure(state=tk.DISABLED)
        elif kind == "finished":
            data = payload["data"]
            self.apply_counter_totals({
                "total_records": data.get("total_connection_records", 0),
                "distinct_remotes": len(data.get("distinct_remotes", [])),
                "file_changes": len(data.get("file_changes", [])),
                "flags": len(data.get("flags", [])),
            })
            self.set_report(self.mod.build_report(data))
            self.status_var.set("Watch finished. Files written to " + payload["output_dir"] + ".")
            self.running = False
            self.continuous_running = False
            self.start_button.configure(state=tk.NORMAL)
            self.stop_button.configure(state=tk.DISABLED)

    def add_graph_node(self, key, kind, label, flagged):
        self.graph_nodes[key] = {"kind": kind, "label": label, "flagged": flagged}
        self.update_graph_counts()

    def update_graph_counts(self):
        nodes = len(self.graph_nodes)
        remotes = 0
        files = 0
        flagged = 0
        for node in self.graph_nodes.values():
            if node["kind"] == "remote":
                remotes += 1
            if node["kind"] == "file":
                files += 1
            if node["flagged"]:
                flagged += 1
        self.graph_counts_var.set(
            "Graph counts, tallied from the graph. Nodes " + str(nodes)
            + ". Remote addresses " + str(remotes)
            + ". Files " + str(files)
            + ". Flagged " + str(flagged) + "."
        )

    def on_canvas_resize(self, event=None):
        self.draw_graph()

    def draw_graph(self):
        if not hasattr(self, "canvas"):
            return
        canvas = self.canvas
        canvas.delete("all")
        width = canvas.winfo_width()
        height = canvas.winfo_height()
        if width < 60 or height < 60:
            width = 760
            height = 460
        centre_x = width / 2
        centre_y = height / 2
        others = [(key, node) for key, node in self.graph_nodes.items() if node["kind"] != "app"]
        radius = max(100.0, min(width, height) / 2 - 80)
        positions = {"app": (centre_x, centre_y)}
        count = len(others)
        for index, pair in enumerate(others):
            key = pair[0]
            angle = -math.pi / 2 + (2 * math.pi * index / max(count, 1))
            positions[key] = (centre_x + radius * math.cos(angle), centre_y + radius * math.sin(angle))
        for key, node in others:
            x, y = positions[key]
            edge_color = "firebrick" if node["flagged"] else "gray"
            canvas.create_line(centre_x, centre_y, x, y, fill=edge_color, width=2 if node["flagged"] else 1)
        for key, node in others:
            x, y = positions[key]
            label = node["label"]
            half_w = 16 + 4 * len(label)
            half_h = 15
            fill = "firebrick" if node["flagged"] else ("steelblue" if node["kind"] == "remote" else "darkgreen")
            if node["kind"] == "remote":
                canvas.create_oval(x - half_w, y - half_h, x + half_w, y + half_h, fill=fill, outline="black")
            else:
                canvas.create_rectangle(x - half_w, y - half_h, x + half_w, y + half_h, fill=fill, outline="black")
            canvas.create_text(x, y, text=label, fill="white", font=("TkDefaultFont", 8))
        app_node = self.graph_nodes.get("app")
        if app_node is not None:
            label = app_node["label"]
            half_w = 30 + 5 * len(label)
            half_h = 26
            canvas.create_oval(centre_x - half_w, centre_y - half_h, centre_x + half_w, centre_y + half_h,
                               fill=self.NAVY, outline=self.GOLD, width=3)
            canvas.create_text(centre_x, centre_y, text=label, fill="white", font=("TkDefaultFont", 10, "bold"))
        self.update_graph_counts()


def main():
    if not TK_AVAILABLE:
        print("tkinter is not available in this Python install. The window cannot open.")
        print("On Windows, tkinter ships with the standard Python installer from python.org.")
        return 1
    mod = load_engine_module()
    root = tk.Tk()
    WatcherWindow(root, mod)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
