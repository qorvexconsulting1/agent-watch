"""Fix pass test for the Desktop App Inspection Lab watchers.

Covers the six must fix findings of the Principal review dated
Dec 29, 2026, one by one.

Finding 1, the network reading runs in its own thread. The
watcher runs against the watch test dummy with the opening file
snapshot slowed down on purpose. The network readings must
still land at the watch interval, and the early contact flag
must fire.

Finding 2, IPv6 decoding, has its own test in the address-test
folder and is not repeated here.

Finding 3, Windows junctions, is tested by emulation, the same
way the review tested it. A fake folder entry that is not a
symbolic link but carries the reparse point attribute must be
treated as a link or junction, and a fake entry whose is_junction
method answers true must be treated the same way. A real walk
over a folder holding a symbolic link back to its parent must
also finish and must not yield files through the link.

Finding 4, nothing is skipped silently. A folder the walk cannot
read is named in the coverage list. A file that changes but
cannot be read is reported as changed with the words could not
be read.

Finding 5, a touched file. A file whose modified time changes
while its content stays the same, in a stat only baseline scope,
is reported as touched with the words modified time changed,
earlier content unknown, and not as a content change. The stat
only baseline is the whole PC baseline. A named folder watch
hashes its baseline instead, so a touch is invisible there. The
run below forces the stat only baseline on its folder, which
stands in for the whole PC baseline, because a real whole PC
run takes minutes on this machine.

Finding 6, the report carries the line that file changes are
for the whole machine and are not proof the watched app made
them.

Findings 4, 5 and 6 are exercised in one real run of the watcher
main function against the scope test sleeper, with the file
reading patched to fail for one named file, which stands in for
a locked file.

Writes results.json and results.txt next to this script.
"""

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parent.parent
AREA = HERE / "area"
OUT1 = HERE / "output-network"
OUT2 = HERE / "output-changes"

sys.path.insert(0, str(LAB))
spec = importlib.util.spec_from_file_location("watch_app", LAB / "watch_app.py")
watcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watcher)

spec_win = importlib.util.spec_from_file_location("watch_app_windows", LAB / "watch_app_windows.py")
watcher_win = importlib.util.module_from_spec(spec_win)
spec_win.loader.exec_module(watcher_win)

checks = []
failures = []


def check(name, condition, detail):
    checks.append({"name": name, "passed": bool(condition), "detail": detail})
    if not condition:
        failures.append(name)


def listener_thread(listener, stop_flag):
    listener.settimeout(0.5)
    held = []
    while not stop_flag["stop"]:
        try:
            conn, _addr = listener.accept()
            held.append(conn)
        except socket.timeout:
            continue
        except OSError:
            break
    for conn in held:
        try:
            conn.close()
        except OSError:
            pass


def test_network_thread():
    watched = LAB / "test" / "watch-test" / "watched"
    watched.mkdir(parents=True, exist_ok=True)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]
    stop_flag = {"stop": False}
    thread = threading.Thread(target=listener_thread, args=(listener, stop_flag), daemon=True)
    thread.start()
    real_snapshot = watcher.scope_snapshot
    calls = {"count": 0}

    def slow_first_snapshot(roots, previous=None, hash_baseline=False, coverage=None):
        calls["count"] += 1
        if calls["count"] == 1:
            time.sleep(3.0)
        return real_snapshot(roots, previous, hash_baseline=hash_baseline, coverage=coverage)

    dummy = subprocess.Popen([sys.executable, str(LAB / "test" / "watch-test" / "dummy.py"), str(port), str(watched)])
    try:
        time.sleep(0.5)
        watcher.scope_snapshot = slow_first_snapshot
        try:
            code = watcher.main(["watch_app.py", str(dummy.pid), "6", str(watched), "0.5", str(OUT1)])
        finally:
            watcher.scope_snapshot = real_snapshot
    finally:
        stop_flag["stop"] = True
        try:
            dummy.wait(timeout=15)
        except subprocess.TimeoutExpired:
            dummy.terminate()
        listener.close()
    check("network thread run returned cleanly", code == 0, "main returned " + str(code))
    data = json.loads((OUT1 / "events.json").read_text(encoding="utf-8"))
    readings = data.get("network_readings", 0)
    check("network readings kept the interval during a slow snapshot", readings >= 8, "readings " + str(readings) + " in a 6 second watch at a 0.5 second interval")
    gap = data.get("longest_network_gap_seconds", 99)
    check("longest network gap stayed small", gap <= 2.0, "longest gap " + str(gap) + " seconds")
    records = data.get("total_connection_records", 0)
    check("connection records landed during the slow snapshot", records >= 8, "connection records " + str(records))
    flag_kinds = [flag["kind"] for flag in data.get("flags", [])]
    check("early contact flag fired", "early_remote_contact" in flag_kinds, "flags are " + ", ".join(flag_kinds))
    report = (OUT1 / "report.txt").read_text(encoding="utf-8")
    check("report prints readings and longest gap", "Network readings: " in report and "Longest gap between network readings: " in report, "report carries both lines")


class FakeStat:
    def __init__(self, attrs):
        self.st_dev = 0
        self.st_ino = 0
        self.st_file_attributes = attrs


class FakeEntry:
    """A folder entry with no is_junction method, as on older Python."""

    def __init__(self, path, attrs):
        self.path = path
        self._attrs = attrs

    def is_symlink(self):
        return False

    def stat(self, follow_symlinks=True):
        return FakeStat(self._attrs)


class FakeEntryWithMethod(FakeEntry):
    """A folder entry whose is_junction method answers, as on newer Python."""

    def __init__(self, path, attrs, junction_answer):
        super().__init__(path, attrs)
        self._junction_answer = junction_answer

    def is_junction(self):
        return self._junction_answer


def test_junction_detection():
    reparse = watcher_win.FILE_ATTRIBUTE_REPARSE_POINT
    plain = FakeEntry("C:/plain", 0)
    check("plain folder is not a link or junction", watcher_win.entry_is_link_or_junction(plain) is False, "plain entry answer was not False")
    junction = FakeEntry("C:/junction", reparse)
    check("reparse point entry is a link or junction", watcher_win.entry_is_link_or_junction(junction) is True, "reparse entry answer was not True")
    method = FakeEntryWithMethod("C:/method", 0, True)
    check("is_junction answer is honoured", watcher_win.entry_is_link_or_junction(method) is True, "is_junction true answer was not honoured")
    loop_root = HERE / "loop-area"
    if loop_root.exists():
        shutil.rmtree(loop_root)
    (loop_root / "inner").mkdir(parents=True)
    (loop_root / "inner" / "real.txt").write_text("real file\n", encoding="utf-8")
    try:
        os.symlink(str(loop_root), str(loop_root / "inner" / "back"), target_is_directory=True)
    except OSError:
        check("symlink loop walk", False, "could not create the symbolic link for the walk test")
        return
    found = [full for full, _rel, _stat in watcher_win.walk_files(loop_root)]
    check("walk does not follow a link back to the parent", len(found) == 1 and found[0].endswith("real.txt"), "walk yielded " + ", ".join(found))
    shutil.rmtree(loop_root)


def test_walk_unreadable_folder():
    base = HERE / "walk-area"
    if base.exists():
        shutil.rmtree(base)
    (base / "blocked").mkdir(parents=True)
    (base / "open.txt").write_text("open file\n", encoding="utf-8")
    real_scandir = os.scandir
    blocked = str(base / "blocked")

    def guarded_scandir(path="."):
        if str(path) == blocked:
            raise PermissionError("blocked for the test")
        return real_scandir(path)

    coverage = []
    os.scandir = guarded_scandir
    try:
        snapshot = watcher.scope_snapshot([base], hash_baseline=True, coverage=coverage)
    finally:
        os.scandir = real_scandir
    named = [item for item in coverage if item["path"] == blocked]
    check("unreadable folder is named in coverage", len(named) == 1 and "could not be read" in named[0]["reason"], "coverage is " + json.dumps(coverage))
    check("readable file still snapshot", "open.txt" in snapshot, "snapshot keys are " + ", ".join(sorted(snapshot.keys())))
    shutil.rmtree(base)


def test_change_kinds():
    if AREA.exists():
        shutil.rmtree(AREA)
    AREA.mkdir(parents=True)
    (AREA / "probe.txt").write_text("probe content stays the same\n", encoding="utf-8")
    (AREA / "locked.txt").write_text("123456789", encoding="utf-8")
    (AREA / "changed.txt").write_text("first version\n", encoding="utf-8")
    real_hash = watcher.file_entropy_and_hash

    def failing_hash(path):
        if str(path).endswith("locked.txt"):
            return 0.0, "", 0, False
        return real_hash(path)

    def helper():
        time.sleep(1.2)
        probe = AREA / "probe.txt"
        moment = time.time() + 5.0
        os.utime(probe, (moment, moment))
        with open(AREA / "locked.txt", "a", encoding="utf-8") as handle:
            handle.write(" and more bytes that cannot be read back")
        with open(AREA / "changed.txt", "a", encoding="utf-8") as handle:
            handle.write("second version\n")

    real_snapshot = watcher.scope_snapshot

    def stat_only_baseline(roots, previous=None, hash_baseline=False, coverage=None):
        if previous is None:
            hash_baseline = False
        return real_snapshot(roots, previous, hash_baseline=hash_baseline, coverage=coverage)

    sleeper = subprocess.Popen([sys.executable, str(LAB / "test" / "scope-test" / "sleeper.py"), "30"])
    try:
        time.sleep(0.5)
        thread = threading.Thread(target=helper, daemon=True)
        thread.start()
        watcher.file_entropy_and_hash = failing_hash
        watcher.scope_snapshot = stat_only_baseline
        try:
            code = watcher.main(["watch_app.py", str(sleeper.pid), "4", str(AREA), "0.5", str(OUT2)])
        finally:
            watcher.file_entropy_and_hash = real_hash
            watcher.scope_snapshot = real_snapshot
        thread.join(timeout=10)
    finally:
        try:
            sleeper.terminate()
        except OSError:
            pass
    check("change kinds run returned cleanly", code == 0, "main returned " + str(code))
    data = json.loads((OUT2 / "events.json").read_text(encoding="utf-8"))
    by_name = {}
    for change in data.get("file_changes", []):
        by_name.setdefault(str(change["path"]), []).append(change)
    probe_changes = by_name.get("probe.txt", [])
    check(
        "touched file is reported as touched, not changed",
        len(probe_changes) == 1 and probe_changes[0]["kind"] == "touched" and probe_changes[0].get("note") == "modified time changed, earlier content unknown",
        "probe changes are " + json.dumps(probe_changes),
    )
    locked_changes = by_name.get("locked.txt", [])
    check(
        "unreadable change is reported with could not be read",
        len(locked_changes) == 1 and locked_changes[0]["kind"] == "changed" and locked_changes[0].get("note") == "could not be read",
        "locked changes are " + json.dumps(locked_changes),
    )
    changed_changes = by_name.get("changed.txt", [])
    check(
        "real content change is still reported as changed",
        len(changed_changes) == 1 and changed_changes[0]["kind"] == "changed" and len(changed_changes[0]["sha256"]) == 64,
        "changed changes are " + json.dumps(changed_changes),
    )
    report = (OUT2 / "report.txt").read_text(encoding="utf-8")
    check(
        "report carries the whole machine line",
        "File changes are for the whole machine. They are not proof that the watched app made them." in report,
        "the whole machine line is in the report",
    )
    shutil.rmtree(AREA)


def main():
    test_network_thread()
    test_junction_detection()
    test_walk_unreadable_folder()
    test_change_kinds()
    results = {
        "test": "fix pass test",
        "ran_on": sys.platform,
        "checks_total": len(checks),
        "checks_passed": len(checks) - len(failures),
        "failures": failures,
        "checks": checks,
        "note": "Run on this Linux machine. The junction checks are emulation with fake entries plus a real symbolic link walk, not a Windows run. The locked file is stood in for by patched file reading.",
    }
    with open(HERE / "results.json", "w", encoding="utf-8") as handle:
        json.dump(results, handle, indent=2)
    lines = []
    lines.append("Fix Pass Test Results")
    lines.append("Ran on platform: " + sys.platform)
    lines.append("Checks passed: " + str(results["checks_passed"]) + " of " + str(results["checks_total"]))
    for item in checks:
        lines.append(("PASS" if item["passed"] else "FAIL") + " | " + item["name"] + " | " + item["detail"])
    lines.append("")
    lines.append("Note: " + results["note"])
    lines.append("")
    with open(HERE / "results.txt", "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
    print("Checks passed: " + str(results["checks_passed"]) + " of " + str(results["checks_total"]))
    if failures:
        print("Failures: " + ", ".join(failures))
        return 1
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
