"""Scope test for watch_app.py, whole PC default scope.

Proves the sharpened scope on this machine. It measures the real
default scope first, the roots, the file count and how long the
opening snapshot takes. Then it runs the watcher
with no folder argument against a dummy sleeper process while a
helper creates, changes and deletes a file in a plain folder
inside the home folder, outside any single app folder. The three
changes must all be recorded by the whole PC watch. It also
checks that the report carries the coverage line and names the
pseudo filesystems as not covered.

The helper actions are spaced by the measured snapshot times,
with margin, so each action lands in its own sample. On a big
machine this test takes minutes. That timing is part of the
evidence and is written into the results.

Writes results.json and results.txt next to this script.
"""

import importlib.util
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parent.parent
OUTPUT = HERE / "output"
AREA = Path.home() / "scope-test-area"
PLAIN = AREA / "plain-folder"
PROBE = PLAIN / "probe.txt"
PROBE_KEY_TAIL = "scope-test-area/plain-folder/probe.txt"

sys.path.insert(0, str(LAB))
spec = importlib.util.spec_from_file_location("watch_app", LAB / "watch_app.py")
watcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watcher)

checks = []
failures = []


def check(name, condition, detail):
    checks.append({"name": name, "passed": bool(condition), "detail": detail})
    if not condition:
        failures.append(name)


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    PLAIN.mkdir(parents=True, exist_ok=True)

    roots = watcher.default_scope_roots()
    check("default scope roots", [str(r) for r in roots] == ["/"], "roots are " + ", ".join(str(r) for r in roots))
    check("scope label", watcher.scope_label(roots).startswith("Whole PC ("), "label is " + watcher.scope_label(roots))

    coverage = []
    start = time.time()
    baseline = watcher.scope_snapshot(roots, coverage=coverage)
    baseline_seconds = time.time() - start
    file_count = len(baseline)
    check("scope file count", file_count > 100000, "files in scope " + str(file_count))
    pseudo = [item for item in coverage if item["path"] in ("/proc", "/sys", "/dev")]
    check(
        "pseudo filesystems named not covered",
        len(pseudo) == 3 and all("pseudo filesystem" in item["reason"] for item in pseudo),
        "pseudo entries are " + json.dumps(pseudo),
    )
    check(
        "whole PC baseline hashes nothing",
        all(not item["sha256"] for item in baseline.values()),
        "baseline entries carrying a hash " + str(sum(1 for item in baseline.values() if item["sha256"])),
    )
    print("Files in scope: " + str(file_count))
    print("Baseline snapshot seconds: " + str(round(baseline_seconds, 2)))

    small_a = HERE / "small-a"
    small_b = HERE / "small-b"
    small_a.mkdir(parents=True, exist_ok=True)
    small_b.mkdir(parents=True, exist_ok=True)
    (small_a / "one.txt").write_text("one\n", encoding="utf-8")
    (small_b / "two.txt").write_text("two\n", encoding="utf-8")
    multi = watcher.scope_snapshot([small_a, small_b])
    changed_path = str(small_b / "two.txt")
    check(
        "multi root baseline is stat only",
        all(not item["sha256"] for item in multi.values()),
        "multi root baseline hashes " + str(sum(1 for item in multi.values() if item["sha256"])),
    )
    with open(small_b / "two.txt", "a", encoding="utf-8") as handle:
        handle.write("changed\n")
    multi_next = watcher.scope_snapshot([small_a, small_b], multi)
    check(
        "only the changed file is hashed on the next sample",
        len(multi_next[changed_path]["sha256"]) == 64 and all(
            not item["sha256"] for key, item in multi_next.items() if key != changed_path
        ),
        "changed file hash length " + str(len(multi_next[changed_path]["sha256"])),
    )

    gap = baseline_seconds + 30.0
    lead = baseline_seconds + 30.0
    duration = lead + 3 * gap + 120.0
    actions = []

    def helper():
        time.sleep(lead)
        PROBE.write_text("first version of the probe file\n", encoding="utf-8")
        actions.append("created")
        time.sleep(gap)
        with open(PROBE, "a", encoding="utf-8") as handle:
            handle.write("second line, the file has changed\n")
        actions.append("changed")
        time.sleep(gap)
        PROBE.unlink()
        actions.append("deleted")

    sleeper = subprocess.Popen([sys.executable, str(HERE / "sleeper.py"), str(duration + 60.0)])
    try:
        time.sleep(0.5)
        thread = threading.Thread(target=helper, daemon=True)
        thread.start()
        result = subprocess.run(
            [sys.executable, str(LAB / "watch_app.py"), str(sleeper.pid), str(duration), "ALL", "0.5", str(OUTPUT)],
            capture_output=True, text=True, timeout=duration + 300.0,
        )
        print(result.stdout)
        if result.stderr:
            print("Watcher stderr: " + result.stderr)
        thread.join(timeout=30.0)
    finally:
        try:
            sleeper.wait(timeout=70.0)
        except subprocess.TimeoutExpired:
            sleeper.terminate()

    check("helper actions ran", actions == ["created", "changed", "deleted"], "actions are " + ", ".join(actions))

    events_path = OUTPUT / "events.json"
    if not events_path.is_file():
        check("watcher wrote events.json", False, "events.json is missing, the watcher run failed")
        data = {"events": [], "not_covered": []}
    else:
        data = json.loads(events_path.read_text(encoding="utf-8"))
    check("data scope is whole PC", str(data.get("scope", "")).startswith("Whole PC ("), "scope is " + str(data.get("scope")))
    check("data folder field empty for whole PC", data.get("folder") == "", "folder is " + repr(data.get("folder")))
    check("data files in scope", data.get("files_in_scope", 0) > 100000, "files_in_scope is " + str(data.get("files_in_scope")))
    probe_events = [
        event for event in data["events"]
        if event.get("type") == "file_change" and str(event.get("path", "")).endswith(PROBE_KEY_TAIL)
    ]
    kinds = [event["kind"] for event in probe_events]
    check(
        "probe new changed removed all recorded",
        kinds == ["new", "changed", "removed"],
        "probe event kinds are " + ", ".join(kinds),
    )
    hashed_probe = [event for event in probe_events if event["kind"] in ("new", "changed")]
    check(
        "probe change events carry hashes",
        len(hashed_probe) == 2 and all(len(event["sha256"]) == 64 for event in hashed_probe),
        "hashed probe events " + str(len(hashed_probe)),
    )
    not_covered_paths = [item["path"] for item in data.get("not_covered", [])]
    check(
        "events name pseudo filesystems not covered",
        all(path in not_covered_paths for path in ("/proc", "/sys", "/dev")),
        "not covered count " + str(len(not_covered_paths)),
    )

    for leftover in (small_a / "one.txt", small_b / "two.txt"):
        if leftover.is_file():
            leftover.unlink()
    for folder in (small_a, small_b, PLAIN, AREA):
        if folder.is_dir():
            folder.rmdir()

    report_path = OUTPUT / "report.txt"
    report = report_path.read_text(encoding="utf-8") if report_path.is_file() else ""
    check("report states scope", "File watch scope: Whole PC (" in report, "report carries the scope line")
    check("report carries coverage line", "Coverage: " in report and "files in scope at the last sample" in report, "report carries the coverage line")
    check(
        "report names not covered areas",
        "Not covered: /proc (pseudo filesystem, does not hold real files)" in report,
        "report names /proc as not covered with its reason",
    )

    results = {
        "test": "whole PC scope test",
        "ran_on": sys.platform,
        "roots": [str(r) for r in roots],
        "files_in_scope_measured": file_count,
        "baseline_snapshot_seconds": round(baseline_seconds, 2),
        "not_covered_measured": coverage,
        "checks_total": len(checks),
        "checks_passed": len(checks) - len(failures),
        "failures": failures,
        "checks": checks,
        "note": "Run on this Linux machine only. The Windows watcher was not run on Windows in this test.",
    }
    with open(HERE / "results.json", "w", encoding="utf-8") as handle:
        json.dump(results, handle, indent=2)
    lines = []
    lines.append("Whole PC Scope Test Results")
    lines.append("Ran on platform: " + sys.platform)
    lines.append("Roots: " + ", ".join(str(r) for r in roots))
    lines.append("Files in scope: " + str(file_count))
    lines.append("Baseline snapshot seconds: " + str(round(baseline_seconds, 2)))
    lines.append("Checks passed: " + str(results["checks_passed"]) + " of " + str(results["checks_total"]))
    for item in checks:
        lines.append(("PASS" if item["passed"] else "FAIL") + " | " + item["name"] + " | " + item["detail"])
    lines.append("")
    lines.append("Note: run on this Linux machine only. The Windows watcher was not run on Windows in this test.")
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
