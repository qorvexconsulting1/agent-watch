"""Watcher for a running desktop app.

Watches one process while it runs and records two things with times.
The first is the network connections of that process, read from the
system connection table. The second is file changes across the file
watch scope, meaning new files and changed files with their new size
and hash. The scope by default is the whole PC, every local
drive, anything anywhere on the machine. A folder can be named
to narrow the scope to that folder only. Any area the walk
cannot read, and any area skipped for a technical reason, is
named in the report as not covered, with the reason.
The network reading runs in its own thread from the first moment
of the watch, separate from the file walk, so a slow opening file
snapshot can never delay the first network reading. Every report
prints the number of network readings taken and the longest gap
between two readings, so a reader can see how well the network
side was covered. At the end it writes a JSON event log and a
plain text report with a flags section.

The flags mark two patterns. One is a remote address first contacted
shortly after the process started, the pattern that exposed the
hidden device check, a call about 30 seconds after sign in. The other
is a new file with high entropy appearing inside the watch scope
during the watch, which can point to a packed or encrypted module
arriving or being written while the app runs.

Platform note. The parts that read the system live in small functions
with plain names, read_process_list, read_connections_for_pid,
read_process_start and scope_snapshot. On this machine they read the
Linux proc filesystem. A Windows version can fill the same functions
with data from Windows tools and keep the rest of this file as it is.

Usage: python3 watch_app.py TARGET DURATION [FOLDER] [INTERVAL] [OUTPUT_DIR]
TARGET is a process id made of digits, or a process name matched
against running processes. DURATION and INTERVAL are in seconds.
FOLDER is optional. Without a folder the file watch covers the
whole PC. Give a folder to narrow the file watch to that folder
only, or the word ALL to name the whole PC on purpose. Outputs
default to a folder named watch-output next to this script.
"""

import hashlib
import json
import math
import os
import socket
import sys
import threading
import time
from collections import Counter
from pathlib import Path

import device_watch

ENTROPY_THRESHOLD = 7.2
BLOB_SUFFIXES = {".bin", ".dat", ".wasm"}
EARLY_WINDOW_SECONDS = 60.0
CHUNK_SIZE = 65536


def now_stamp():
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()) + format(time.time() % 1, ".3f")[1:]


def file_entropy_and_hash(path):
    """Read one file and return entropy, hash, size read and a read flag.

    The read flag is False when the file could not be opened or
    read, for example a file locked by a running app. Callers
    record that miss instead of dropping the file in silence.
    """
    counts = Counter()
    hasher = hashlib.sha256()
    size = 0
    try:
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(CHUNK_SIZE)
                if not chunk:
                    break
                size += len(chunk)
                hasher.update(chunk)
                counts.update(chunk)
    except OSError:
        return 0.0, "", 0, False
    if size == 0:
        return 0.0, hasher.hexdigest(), 0, True
    entropy = 0.0
    for count in counts.values():
        share = count / size
        entropy -= share * math.log2(share)
    return entropy, hasher.hexdigest(), size, True


def looks_like_blob(path, entropy):
    suffix = os.path.splitext(str(path))[1].lower()
    return entropy >= ENTROPY_THRESHOLD and (suffix in BLOB_SUFFIXES or suffix == "")


PSEUDO_DIRS = {"/proc", "/sys", "/dev"}


def note_not_covered(coverage, path, reason):
    """Record one area the walk could not cover, once, when a list is given."""
    if coverage is None:
        return
    for item in coverage:
        if item["path"] == path:
            return
    coverage.append({"path": path, "reason": reason})


def walk_files(root, coverage=None):
    """Yield (full path, relative path, stat) for every file under a root.

    The walk uses os.scandir level by level and stays in plain
    strings, which keeps a whole PC walk as fast as the standard
    library allows. Links are never followed, so a link cannot
    pull the walk outside the root or around in a loop, and
    linked areas are named in the coverage notes as a class. A
    folder reached a second time through a mount that points
    back into the tree is skipped and recorded, so the walk
    cannot loop even where links cannot be blamed. The pseudo
    filesystem folders in PSEUDO_DIRS are not walked, because
    they do not hold real files, and each one met is recorded
    as not covered. A folder that cannot be read is recorded as
    not covered with its reason, never skipped in silence. A
    single file or folder whose details cannot be read is
    recorded the same way, with its path and the reason.
    """
    seen_dirs = set()
    stack = [(str(root), "")]
    while stack:
        current, rel_base = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            note_not_covered(coverage, current, "folder could not be read")
            continue
        for entry in entries:
            name = entry.name
            rel = name if not rel_base else rel_base + "/" + name
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.path in PSEUDO_DIRS:
                        note_not_covered(coverage, entry.path, "pseudo filesystem, does not hold real files")
                        continue
                    dir_stat = entry.stat(follow_symlinks=False)
                    identity = (dir_stat.st_dev, dir_stat.st_ino)
                    if dir_stat.st_ino and identity in seen_dirs:
                        note_not_covered(coverage, entry.path, "folder already reached through another path, skipped so the walk cannot loop")
                        continue
                    if dir_stat.st_ino:
                        seen_dirs.add(identity)
                    stack.append((entry.path, rel))
                elif entry.is_file(follow_symlinks=False):
                    yield entry.path, rel, entry.stat(follow_symlinks=False)
            except OSError:
                note_not_covered(coverage, entry.path, "file or folder details could not be read")
                continue


LARGE_FILE = 64 * 1024 * 1024


def merge_snapshot(found, previous, baseline_stat_only, on_change=None):
    """Build one snapshot from walked file stats and the prior snapshot.

    found maps a snapshot key to (path, size, mtime). A file whose
    size and modification time match the previous snapshot keeps
    the hash and entropy recorded before, so a steady sample costs
    one stat per file and no file reads. A hash and entropy are
    computed only for a file that is new or whose size or
    modification time changed since the last sample. On a first
    look with baseline_stat_only set, entries carry stats only and
    hashes arrive as files change, which keeps the opening sample
    of a whole user area fast enough to poll.

    Every entry carries two flags. hash_known says whether the
    entry holds a real hash of the file content, which a stat
    only baseline entry does not. readable says whether the last
    read of the file worked. A file whose stats changed but which
    could not be read, a locked file is the common case, keeps
    the hash recorded before and is marked with
    unreadable_change, so the change is reported with the words
    could not be read instead of being dropped in silence.
    """
    snapshot = {}
    for key, item in found.items():
        path, size, mtime = item
        old = previous.get(key) if previous else None
        if old is not None and old["size"] == size and old["mtime"] == mtime:
            snapshot[key] = {
                "size": size,
                "mtime": mtime,
                "sha256": old["sha256"],
                "entropy": old["entropy"],
                "blob_like": old["blob_like"],
                "hash_known": old["hash_known"],
                "readable": old["readable"],
                "unreadable_change": False,
            }
            continue
        if old is None and previous is None and baseline_stat_only:
            snapshot[key] = {
                "size": size,
                "mtime": mtime,
                "sha256": "",
                "entropy": 0.0,
                "blob_like": False,
                "hash_known": False,
                "readable": True,
                "unreadable_change": False,
            }
            continue
        if on_change is not None:
            on_change()
        if size > LARGE_FILE:
            # Reading a disk image or a database whole would hold up the watch.
            # Its change still shows, from its size and time.
            snapshot[key] = {"size": size, "mtime": mtime, "sha256": "", "entropy": 0.0, "blob_like": False, "hash_known": False, "readable": True, "unreadable_change": False}
            continue
        entropy, digest, _read_size, read_ok = file_entropy_and_hash(path)
        if not read_ok:
            if old is not None:
                snapshot[key] = {
                    "size": size,
                    "mtime": mtime,
                    "sha256": old["sha256"],
                    "entropy": old["entropy"],
                    "blob_like": old["blob_like"],
                    "hash_known": old["hash_known"],
                    "readable": False,
                    "unreadable_change": True,
                }
            else:
                snapshot[key] = {
                    "size": size,
                    "mtime": mtime,
                    "sha256": "",
                    "entropy": 0.0,
                    "blob_like": False,
                    "hash_known": False,
                    "readable": False,
                    "unreadable_change": True,
                }
            continue
        snapshot[key] = {
            "size": size,
            "mtime": mtime,
            "sha256": digest,
            "entropy": round(entropy, 4),
            "blob_like": looks_like_blob(path, entropy),
            "hash_known": True,
            "readable": True,
            "unreadable_change": False,
        }
    return snapshot


def scope_snapshot(roots, previous=None, hash_baseline=False, coverage=None, on_file=None, on_change=None):
    """Snapshot every file under the given roots.

    With one root the keys are paths relative to that root, as the
    watcher has always recorded them for a single folder. With
    several roots the keys are the full paths, so a file from one
    root can never collide with a file from another. When
    hash_baseline is set, a first snapshot hashes every file in
    scope, which suits a single narrowed folder. The whole PC
    scope leaves it unset, so its first snapshot records stats
    only and hashes arrive as files change. Areas the walk cannot
    cover are appended to coverage when a list is given.
    on_file is called once per file, so a caller can show progress
    or raise an exception to stop a long walk.
    """
    found = {}
    single = len(roots) == 1
    for root in roots:
        if not root.is_dir():
            note_not_covered(coverage, str(root), "root folder could not be read")
            continue
        for full, rel, stat in walk_files(root, coverage):
            if on_file is not None:
                on_file()
            key = rel if single else full
            found[key] = (full, stat.st_size, stat.st_mtime)
    baseline_stat_only = previous is None and not hash_baseline
    return merge_snapshot(found, previous, baseline_stat_only, on_change)


def file_snapshot(folder, previous=None):
    """Snapshot one folder. Kept for callers that watch a single folder."""
    return scope_snapshot([folder], previous, hash_baseline=True)


def default_scope_roots():
    """The whole PC, as a list of roots.

    On Linux the one root is the filesystem root, so every local
    drive and every folder on the machine sits inside the watch.
    """
    return [Path("/")]


def scope_label(roots):
    """A plain line naming the scope a watch used, for reports."""
    return "Whole PC (" + ", ".join(str(root) for root in roots) + ")"


def read_process_list():
    """Linux reader. Returns a list of dicts with pid and name."""
    result = []
    proc = Path("/proc")
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            name = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        result.append({"pid": int(entry.name), "name": name})
    return result


def resolve_target(target):
    if target.isdigit():
        return [int(target)]
    matches = [item["pid"] for item in read_process_list() if item["name"] == target]
    return matches or script_matches(read_command_lines(), target)


def read_command_lines():
    """Linux reader. One line per process, the pid then its command line."""
    lines = []
    for item in read_process_list():
        try:
            raw = Path("/proc/" + str(item["pid"]) + "/cmdline").read_bytes()
        except OSError:
            continue
        lines.append(str(item["pid"]) + " " + raw.replace(b"\0", b" ").decode("utf-8", "replace"))
    return "\n".join(lines)


def script_matches(text, target):
    """Find a tool that runs as a script, such as gemini under node.

    Used only when no process carries the target name. The script is
    the second word of the command line, compared by its file name.
    """
    matches = []
    for line in text.splitlines():
        words = line.split()
        if len(words) < 3 or not words[0].isdigit():
            continue
        runner = words[1].rsplit("/", 1)[-1]
        script = next((word for word in words[2:] if not word.startswith("-")), "")
        if runner.startswith(("node", "bun", "python")) and os.path.splitext(script.rsplit("/", 1)[-1])[0] == target:
            matches.append(int(words[0]))
    return matches


def read_process_start(pid):
    """Linux reader. Returns the process start time as epoch seconds, or None."""
    try:
        stat_text = Path("/proc/" + str(pid) + "/stat").read_text(encoding="utf-8", errors="replace")
        boot = None
        for line in Path("/proc/stat").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("btime "):
                boot = int(line.split()[1])
                break
        if boot is None:
            return None
        rparen = stat_text.rfind(")")
        fields = stat_text[rparen + 2:].split()
        start_ticks = int(fields[19])
        ticks_per_second = os.sysconf("SC_CLK_TCK")
        return boot + (start_ticks / ticks_per_second)
    except (OSError, ValueError, IndexError):
        return None


def decode_address(raw, is_v6):
    """Decode one address from the proc connection tables.

    The tables print addresses as hex in host order. For IPv4 the
    four bytes are reversed. For IPv6 the address is four 32 bit
    words, and the bytes inside each word are reversed. The
    decoded bytes are handed to socket.inet_ntop, so the printed
    form is the real address, for example 2001:db8::1.
    """
    hex_ip, hex_port = raw.rsplit(":", 1)
    port = int(hex_port, 16)
    raw_bytes = bytes.fromhex(hex_ip)
    if is_v6:
        packed = b"".join(raw_bytes[i:i + 4][::-1] for i in range(0, 16, 4))
        return socket.inet_ntop(socket.AF_INET6, packed), port
    return socket.inet_ntop(socket.AF_INET, raw_bytes[::-1]), port


TCP_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
    "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
    "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}


def socket_inodes_for_pid(pid):
    inodes = set()
    fd_dir = Path("/proc/" + str(pid) + "/fd")
    try:
        for fd in fd_dir.iterdir():
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                inodes.add(target[8:-1])
    except OSError:
        pass
    return inodes


def read_connections_for_pid(pid):
    """Linux reader. Returns connection dicts owned by one process."""
    inodes = socket_inodes_for_pid(pid)
    if not inodes:
        return []
    connections = []
    tables = [
        ("/proc/net/tcp", False, "tcp"),
        ("/proc/net/tcp6", True, "tcp6"),
        ("/proc/net/udp", False, "udp"),
        ("/proc/net/udp6", True, "udp6"),
    ]
    for table_path, is_v6, proto in tables:
        try:
            lines = Path(table_path).read_text(encoding="utf-8", errors="replace").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 10:
                continue
            inode = fields[9]
            if inode not in inodes:
                continue
            local_ip, local_port = decode_address(fields[1], is_v6)
            remote_ip, remote_port = decode_address(fields[2], is_v6)
            state = TCP_STATES.get(fields[3], fields[3]) if proto.startswith("tcp") else "UDP"
            connections.append({
                "protocol": proto,
                "local_address": local_ip,
                "local_port": local_port,
                "remote_address": remote_ip,
                "remote_port": remote_port,
                "state": state,
            })
    return connections


def is_remote(connection):
    addr = connection["remote_address"]
    if connection["remote_port"] == 0:
        return False
    if addr in ("0.0.0.0", "0:0:0:0:0:0:0:0", "::"):
        return False
    return True


def build_report(data):
    lines = []
    lines.append("Desktop App Watch Report")
    lines.append("Target: " + data["target"])
    lines.append("Process ids watched: " + ", ".join(str(p) for p in data["pids"]))
    lines.append("Watch started: " + data["watch_started"])
    lines.append("Watch seconds: " + str(data["duration"]))
    lines.append("File watch scope: " + (data.get("scope") or data["folder"]))
    if "files_in_scope" in data:
        lines.append(
            "Coverage: " + str(data["files_in_scope"]) + " files in scope at the last sample. Roots: "
            + ", ".join(data.get("roots", [])) + "."
        )
        for note in data.get("coverage_notes", []):
            lines.append("Coverage note: " + note)
        not_covered = data.get("not_covered", [])
        shown = sorted(not_covered, key=lambda item: item["path"])[:50]
        for item in shown:
            lines.append("Not covered: " + item["path"] + " (" + item["reason"] + ")")
        if len(not_covered) > len(shown):
            lines.append(
                "Not covered: and " + str(len(not_covered) - len(shown))
                + " more areas, listed in full in events.json."
            )
        if not not_covered:
            lines.append("Not covered: nothing recorded. Every area the walk reached was read.")
    lines.append("")
    lines.append("Total connection records seen: " + str(data["total_connection_records"]))
    lines.append("Network readings: " + str(data.get("network_readings", 0)))
    lines.append("Longest gap between network readings: " + str(data.get("longest_network_gap_seconds", 0)) + " seconds")
    lines.append("Distinct remote addresses: " + str(len(data["distinct_remotes"])))
    for item in data["distinct_remotes"]:
        lines.append(
            (item["name"] + " | " if item.get("name") else "") + item["remote_address"] + " port " + str(item["remote_port"])
            + " | first seen " + item["first_seen"]
            + " | seconds after process start " + str(item["seconds_after_process_start"])
        )
    lines.append("")
    lines.extend(device_watch.report_lines(data))
    lines.append("File changes are for the whole machine. They are not proof that the watched app made them.")
    lines.append("File changes: " + str(len(data["file_changes"])))
    for change in data["file_changes"]:
        line = (
            change["kind"] + " | " + change["path"]
            + " | at " + change["time"]
            + " | size " + str(change["size"])
            + " | sha256 " + change["sha256"]
        )
        if change.get("note"):
            line += " | " + change["note"]
        lines.append(line)
    lines.append("")
    lines.append("Flags: " + str(len(data["flags"])))
    for flag in data["flags"]:
        lines.append(flag["kind"] + " | " + flag["detail"])
    lines.append("")
    return "\n".join(lines)


def main(argv):
    if len(argv) < 3 or len(argv) > 6:
        print("Usage: python3 watch_app.py TARGET DURATION [FOLDER] [INTERVAL] [OUTPUT_DIR]", file=sys.stderr)
        print("FOLDER is optional. Without it the file watch covers the whole PC. Give a folder to narrow the watch, or the word ALL for the whole PC.", file=sys.stderr)
        return 2
    target = argv[1]
    duration = float(argv[2])
    folder_arg = argv[3] if len(argv) >= 4 else ""
    interval = float(argv[4]) if len(argv) >= 5 else 0.5
    if interval <= 0:
        interval = 0.5
    script_dir = Path(__file__).resolve().parent
    output_dir = Path(argv[5]).resolve() if len(argv) >= 6 else script_dir / "watch-output"
    output_dir.mkdir(parents=True, exist_ok=True)
    if folder_arg and folder_arg.upper() != "ALL":
        folder = Path(folder_arg).resolve()
        roots = [folder]
        scope_text = str(folder)
        folder_text = str(folder)
        hash_baseline = True
    else:
        roots = default_scope_roots()
        scope_text = scope_label(roots)
        folder_text = ""
        hash_baseline = False
    coverage = []
    coverage_notes = [
        "Files are hashed only when they are new or changed. Unchanged files are never hashed again.",
        "Links are not followed. A linked folder is covered at its real location, not through the link.",
    ]

    pids = resolve_target(target)
    if not pids:
        print("No running process matched: " + target, file=sys.stderr)
        return 2
    pid = pids[0]
    process_start = read_process_start(pid)
    reference_start = process_start

    events = []
    flags = []
    flagged_remotes = set()
    flagged_files = set()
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

    def network_pass():
        """One network reading, run by the reader thread.

        The reading times are recorded with the reading, so the
        report can state how many readings were taken and what
        the longest gap between two readings was. Main calls this
        once more at the end of the watch, as a closing reading,
        so the last moment of the watch is covered the way the
        first one is.
        """
        stamp = now_stamp()
        epoch = time.time()
        with net_lock:
            net_state["readings"] += 1
            net_state["reading_epochs"].append(epoch)
        current_pids = resolve_target(target)
        for event, flag in devices.poll(read_process_list, current_pids, stamp, epoch):
            events.append(event)
            flags.append(flag)
        for current_pid in current_pids:
            connections = read_connections_for_pid(current_pid)
            with net_lock:
                for conn in connections:
                    net_state["total_records"] += 1
                    key = (conn["protocol"], conn["local_address"], conn["local_port"], conn["remote_address"], conn["remote_port"], conn["state"])
                    if key not in net_state["seen"]:
                        net_state["seen"][key] = True
                        events.append({"type": "connection", "time": stamp, "epoch": epoch, "pid": current_pid, **conn})
                    if is_remote(conn):
                        remote_key = (conn["remote_address"], conn["remote_port"])
                        if remote_key not in net_state["remote_first"]:
                            offset = round(epoch - reference_start, 3)
                            net_state["remote_first"][remote_key] = {
                                "remote_address": conn["remote_address"],
                                "remote_port": conn["remote_port"],
                                "first_seen": stamp,
                                "first_seen_epoch": epoch,
                                "seconds_after_process_start": offset,
                            }
                            if offset <= EARLY_WINDOW_SECONDS and remote_key not in flagged_remotes:
                                flagged_remotes.add(remote_key)
                                flags.append({
                                    "kind": "early_remote_contact",
                                    "detail": conn["remote_address"] + " port " + str(conn["remote_port"]) + " first contacted " + str(offset) + " seconds after process start, inside the early window of " + str(int(EARLY_WINDOW_SECONDS)) + " seconds",
                                    "time": stamp,
                                })

    def network_reader():
        while not net_stop.is_set():
            network_pass()
            net_stop.wait(interval)

    watch_start_epoch = time.time()
    watch_start_stamp = now_stamp()
    if reference_start is None:
        reference_start = watch_start_epoch
    reader = threading.Thread(target=network_reader, daemon=True)
    reader.start()
    previous = scope_snapshot(roots, hash_baseline=hash_baseline, coverage=coverage)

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
        if kind == "new" and info["blob_like"] and rel not in flagged_files:
            flagged_files.add(rel)
            flags.append({
                "kind": "new_high_entropy_file",
                "detail": rel + " appeared during the watch with entropy " + str(info["entropy"]) + " and size " + str(info["size"]),
                "time": stamp,
            })
        return change

    file_changes = []
    deadline = watch_start_epoch + duration
    while True:
        stamp = now_stamp()
        epoch = time.time()
        current = scope_snapshot(roots, previous, coverage=coverage)
        for rel, info in current.items():
            if rel not in previous:
                if info["unreadable_change"]:
                    file_changes.append(note_file_change("new", rel, info, stamp, epoch, note="could not be read"))
                else:
                    file_changes.append(note_file_change("new", rel, info, stamp, epoch))
                continue
            old = previous[rel]
            if info["size"] == old["size"] and info["mtime"] == old["mtime"]:
                continue
            if info["unreadable_change"]:
                file_changes.append(note_file_change("changed", rel, info, stamp, epoch, note="could not be read"))
            elif info["hash_known"] and old["hash_known"]:
                if info["sha256"] != old["sha256"]:
                    file_changes.append(note_file_change("changed", rel, info, stamp, epoch))
            elif info["size"] != old["size"]:
                file_changes.append(note_file_change("changed", rel, info, stamp, epoch))
            else:
                file_changes.append(note_file_change("touched", rel, info, stamp, epoch, note="modified time changed, earlier content unknown"))
        for rel in previous:
            if rel not in current:
                events.append({"type": "file_change", "kind": "removed", "path": rel, "time": stamp, "epoch": epoch, "size": 0, "sha256": ""})
                file_changes.append({"kind": "removed", "path": rel, "time": stamp, "epoch": epoch, "size": 0, "sha256": ""})
        previous = current
        if time.time() >= deadline:
            break
        time.sleep(interval)

    net_stop.set()
    reader.join(timeout=10)
    network_pass()
    total_records = net_state["total_records"]
    reading_epochs = net_state["reading_epochs"]
    gaps = [round(later - earlier, 3) for earlier, later in zip(reading_epochs, reading_epochs[1:])]
    longest_gap = max(gaps) if gaps else 0.0

    distinct_remotes = sorted(net_state["remote_first"].values(), key=lambda item: item["first_seen_epoch"])
    for item in distinct_remotes:
        item.pop("first_seen_epoch", None)
    data = {
        "target": target,
        "pids": pids,
        "watch_started": watch_start_stamp,
        "watch_start_epoch": watch_start_epoch,
        "process_start_epoch": process_start,
        "duration": duration,
        "interval": interval,
        "folder": folder_text,
        "scope": scope_text,
        "roots": [str(root) for root in roots],
        "files_in_scope": len(previous),
        "not_covered": coverage,
        "coverage_notes": coverage_notes,
        "early_window_seconds": EARLY_WINDOW_SECONDS,
        "total_connection_records": total_records,
        "network_readings": net_state["readings"],
        "device_uses": devices.uses,
        "device_coverage": device_watch.COVERAGE,
        "longest_network_gap_seconds": longest_gap,
        "distinct_remotes": distinct_remotes,
        "file_changes": file_changes,
        "flags": flags,
        "events": events,
    }
    with open(output_dir / "events.json", "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
    with open(output_dir / "report.txt", "w", encoding="utf-8") as handle:
        handle.write(build_report(data))
    print("Connection records seen: " + str(total_records))
    print("Distinct remote addresses: " + str(len(distinct_remotes)))
    print("File changes: " + str(len(file_changes)))
    print("Flags: " + str(len(flags)))
    print("Outputs written to: " + str(output_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
