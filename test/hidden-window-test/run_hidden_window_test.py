"""Hidden window test for watch_app_windows.py.

Checks that the Windows watcher runs its helper commands with
the CREATE_NO_WINDOW flag, so a windowed build does not flash a
black command window on every sample. The test runs on any
machine. It fakes the platform as Windows inside this process
only, and it fakes the subprocess run call, so no real Windows
tool is called and nothing is changed outside this test.

Writes results.json and results.txt next to this script.
"""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parent.parent

sys.path.insert(0, str(LAB))
spec = importlib.util.spec_from_file_location("watch_app_windows", LAB / "watch_app_windows.py")
watcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watcher)

checks = []
failures = []


def check(name, condition, detail):
    checks.append({"name": name, "passed": bool(condition), "detail": detail})
    if not condition:
        failures.append(name)


source_text = (LAB / "watch_app_windows.py").read_text(encoding="utf-8")
check(
    "source carries the hidden window flag",
    "CREATE_NO_WINDOW" in source_text and "creationflags" in source_text,
    "the watcher source names CREATE_NO_WINDOW and passes creationflags",
)
check(
    "source has one subprocess run call site",
    source_text.count("subprocess.run(") == 1,
    "subprocess run appears " + str(source_text.count("subprocess.run(")) + " times, expected 1 central call",
)

real_platform = sys.platform
try:
    sys.platform = "win32"
    kwargs = watcher.hidden_window_kwargs()
finally:
    sys.platform = real_platform
expected_flag = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
check(
    "windows kwargs carry the flag",
    kwargs.get("creationflags") == expected_flag,
    "on a faked Windows platform the kwargs are " + json.dumps({key: str(value) for key, value in kwargs.items()}),
)

if not real_platform.startswith("win"):
    check(
        "non windows kwargs are empty",
        watcher.hidden_window_kwargs() == {},
        "on this platform the kwargs are empty, so Linux runs are unchanged",
    )

captured = {}


class FakeCompleted:
    stdout = "sample output"


def fake_run(args, **kwargs):
    captured["args"] = args
    captured["kwargs"] = kwargs
    return FakeCompleted()


real_run = subprocess.run
real_watcher_platform = watcher.sys.platform
try:
    watcher.sys.platform = "win32"
    watcher.subprocess.run = fake_run
    output = watcher.run_command_text(["tasklist", "/FO", "CSV", "/NH"])
finally:
    watcher.sys.platform = real_watcher_platform
    watcher.subprocess.run = real_run

check(
    "run command text passes the flag",
    captured.get("kwargs", {}).get("creationflags") == expected_flag,
    "the captured call kwargs are " + json.dumps({key: str(value) for key, value in captured.get("kwargs", {}).items()}),
)
check(
    "run command text keeps its output",
    output == "sample output" and captured.get("args") == ["tasklist", "/FO", "CSV", "/NH"],
    "the output and arguments are unchanged",
)
check(
    "run command text keeps capture settings",
    captured.get("kwargs", {}).get("capture_output") is True and captured.get("kwargs", {}).get("text") is True and captured.get("kwargs", {}).get("timeout") == 15,
    "capture output, text mode and the timeout are unchanged",
)

results = {
    "test": "hidden window test",
    "ran_on": real_platform,
    "checks_total": len(checks),
    "checks_passed": len(checks) - len(failures),
    "failures": failures,
    "checks": checks,
    "note": "The platform and the subprocess run call were faked inside this test process only. No Windows tool ran.",
}
with open(HERE / "results.json", "w", encoding="utf-8") as handle:
    json.dump(results, handle, indent=2)
lines = []
lines.append("Hidden Window Test Results")
lines.append("Ran on platform: " + real_platform)
lines.append("Checks passed: " + str(results["checks_passed"]) + " of " + str(results["checks_total"]))
for item in checks:
    lines.append(("PASS" if item["passed"] else "FAIL") + " | " + item["name"] + " | " + item["detail"])
lines.append("")
lines.append("Note: the platform and the subprocess run call were faked inside this test process only. No Windows tool ran.")
lines.append("")
with open(HERE / "results.txt", "w", encoding="utf-8") as handle:
    handle.write("\n".join(lines))
print("Checks passed: " + str(results["checks_passed"]) + " of " + str(results["checks_total"]))
if failures:
    print("Failures: " + ", ".join(failures))
    sys.exit(1)
print("All checks passed.")
