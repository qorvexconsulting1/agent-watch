"""Parser test for watch_app_windows.py.

Feeds recorded sample output from the Windows tools tasklist and
netstat to the parsing functions of the Windows watcher and checks
that the process records and connection records come out right.
Also checks the two process start time parsers, the remote address
rule and the report shape. This test runs on any machine because it
never calls the Windows tools themselves. It proves the parsing
logic only. It does not prove a run on Windows.

Writes results.json and results.txt next to this script.
"""

import importlib.util
import json
import sys
import time
from datetime import datetime, timedelta, timezone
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


tasklist_text = (HERE / "tasklist-sample.txt").read_text(encoding="utf-8")
processes = watcher.parse_tasklist_csv(tasklist_text)
check("tasklist record count", len(processes) == 3, "parsed " + str(len(processes)) + " process records, expected 3")
check(
    "tasklist first record",
    processes and processes[0] == {"pid": 4321, "name": "claude.exe"},
    "first record is " + json.dumps(processes[0] if processes else None),
)
check(
    "tasklist names kept",
    [item["name"] for item in processes] == ["claude.exe", "ChatGPT.exe", "svchost.exe"],
    "names are " + ", ".join(item["name"] for item in processes),
)

netstat_text = (HERE / "netstat-sample.txt").read_text(encoding="utf-8")
connections = watcher.parse_netstat_output(netstat_text, 4321)
check("netstat record count for pid 4321", len(connections) == 4, "parsed " + str(len(connections)) + " connection records, expected 4")
by_remote = {(item["remote_address"], item["remote_port"]): item for item in connections}
check(
    "netstat tcp established row",
    by_remote.get(("203.0.113.46", 443)) == {
        "protocol": "tcp",
        "local_address": "192.168.1.20",
        "local_port": 51543,
        "remote_address": "203.0.113.46",
        "remote_port": 443,
        "state": "ESTABLISHED",
    },
    "row is " + json.dumps(by_remote.get(("203.0.113.46", 443))),
)
listening = [item for item in connections if item["state"] == "LISTENING"]
check(
    "netstat listening row",
    len(listening) == 1 and listening[0]["local_port"] == 8740 and listening[0]["remote_port"] == 0,
    "listening rows are " + json.dumps(listening),
)
v6_rows = [item for item in connections if item["protocol"] == "tcp6"]
check(
    "netstat ipv6 row",
    len(v6_rows) == 1 and v6_rows[0]["local_address"] == "::1" and v6_rows[0]["remote_address"] == "2001:4860:4864:1::1" and v6_rows[0]["remote_port"] == 443,
    "ipv6 rows are " + json.dumps(v6_rows),
)
udp_rows = [item for item in connections if item["protocol"] == "udp"]
check(
    "netstat udp row",
    len(udp_rows) == 1 and udp_rows[0]["local_port"] == 5353 and udp_rows[0]["remote_address"] == "*" and udp_rows[0]["remote_port"] == 0 and udp_rows[0]["state"] == "UDP",
    "udp rows are " + json.dumps(udp_rows),
)
other_pid_rows = watcher.parse_netstat_output(netstat_text, 9999)
check("netstat other pid count", len(other_pid_rows) == 2, "pid 9999 has " + str(len(other_pid_rows)) + " records, expected 2")
check(
    "netstat unknown pid empty",
    watcher.parse_netstat_output(netstat_text, 123456) == [],
    "an unknown pid returns no records",
)

remote_flags = sorted(
    (item["remote_address"], watcher.is_remote(item)) for item in connections
)
check(
    "remote rule",
    ("203.0.113.46", True) in remote_flags and ("0.0.0.0", False) in remote_flags and ("*", False) in remote_flags,
    "remote flags are " + json.dumps(remote_flags),
)

start_from_text = watcher.parse_process_start_text("2026-12-29T10:15:30")
expected_local = time.mktime(time.strptime("2026-12-29T10:15:30", "%Y-%m-%dT%H:%M:%S"))
check(
    "powershell start time parser",
    start_from_text == expected_local,
    "parsed epoch " + str(start_from_text) + ", expected " + str(expected_local),
)

wmic_text = "CreationDate=20261229101530.500000-300"
start_from_wmic = watcher.parse_wmic_creation_date(wmic_text)
expected_wmic = datetime(2026, 12, 29, 10, 15, 30, 500000, tzinfo=timezone(timedelta(hours=-5))).timestamp()
check(
    "wmic creation date parser",
    start_from_wmic == expected_wmic,
    "parsed epoch " + str(start_from_wmic) + ", expected " + str(expected_wmic),
)
check(
    "wmic empty input",
    watcher.parse_wmic_creation_date("") is None and watcher.parse_process_start_text("") is None,
    "empty input returns None from both start parsers",
)

sample_data = {
    "target": "claude.exe",
    "pids": [4321],
    "watch_started": "2026-12-29T10:15:35.000",
    "duration": 60.0,
    "folder": "C:/Users/test/AppData/Local/Claude",
    "total_connection_records": 4,
    "distinct_remotes": [
        {
            "remote_address": "203.0.113.46",
            "remote_port": 443,
            "first_seen": "2026-12-29T10:15:35.000",
            "seconds_after_process_start": 5.0,
        }
    ],
    "file_changes": [],
    "flags": [
        {"kind": "early_remote_contact", "detail": "sample flag line", "time": "2026-12-29T10:15:35.000"}
    ],
}
report = watcher.build_report(sample_data)
check(
    "report shape",
    report.splitlines()[0] == "Desktop App Watch Report" and "Flags: 1" in report and "early_remote_contact | sample flag line" in report,
    "report opens with the shared title and carries the flags section",
)

sample_folder = LAB / "test" / "sample"
if sample_folder.is_dir():
    snapshot = watcher.file_snapshot(sample_folder)
    blob = snapshot.get("hidden-module.bin")
    check(
        "file snapshot agrees with the linux version sample",
        blob is not None and blob["blob_like"] is True and blob["size"] == 8192,
        "snapshot keys are " + ", ".join(sorted(snapshot.keys())),
    )

results = {
    "test": "windows parser test",
    "ran_on": sys.platform,
    "checks_total": len(checks),
    "checks_passed": len(checks) - len(failures),
    "failures": failures,
    "checks": checks,
    "processes_parsed": processes,
    "connections_parsed_for_pid_4321": connections,
    "note": "Parsing logic tested with recorded sample text on this machine. The Windows watcher has not run on Windows yet.",
}
with open(HERE / "results.json", "w", encoding="utf-8") as handle:
    json.dump(results, handle, indent=2)
lines = []
lines.append("Windows Parser Test Results")
lines.append("Ran on platform: " + sys.platform)
lines.append("Checks passed: " + str(results["checks_passed"]) + " of " + str(results["checks_total"]))
for item in checks:
    lines.append(("PASS" if item["passed"] else "FAIL") + " | " + item["name"] + " | " + item["detail"])
lines.append("")
lines.append("Note: parsing logic tested with recorded sample text on this machine. The Windows watcher has not run on Windows yet.")
lines.append("")
with open(HERE / "results.txt", "w", encoding="utf-8") as handle:
    handle.write("\n".join(lines))
print("Checks passed: " + str(results["checks_passed"]) + " of " + str(results["checks_total"]))
if failures:
    print("Failures: " + ", ".join(failures))
    return_code = 1
else:
    print("All checks passed.")
    return_code = 0
sys.exit(return_code)
