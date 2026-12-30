"""Address decoding test for watch_app.py.

Checks decode_address against the hex forms the Linux proc
connection tables print. The IPv6 cases are the point of the
test. The old decoder swapped the halves of the address and
added empty parts, so 2001:db8::1 came out as an address that
does not exist. The decoder now hands the decoded bytes to
socket.inet_ntop, and this test holds it to the real addresses.

Writes results.json and results.txt next to this script.
"""

import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parent.parent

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


cases = [
    (
        "ipv6 documentation address",
        "B80D0120000000000000000001000000:01BB",
        True,
        ("2001:db8::1", 443),
    ),
    (
        "ipv6 loopback",
        "00000000000000000000000001000000:1F90",
        True,
        ("::1", 8080),
    ),
    (
        "ipv6 link local",
        "000080FE000000000000000001000000:0050",
        True,
        ("fe80::1", 80),
    ),
    (
        "ipv6 all zero",
        "00000000000000000000000000000000:0000",
        True,
        ("::", 0),
    ),
    (
        "ipv4 loopback",
        "0100007F:0050",
        False,
        ("127.0.0.1", 80),
    ),
    (
        "ipv4 private address",
        "1401A8C0:C957",
        False,
        ("192.168.1.20", 51543),
    ),
]

for name, raw, is_v6, expected in cases:
    got = watcher.decode_address(raw, is_v6)
    check(name, got == expected, "decoded " + repr(got) + ", expected " + repr(expected))

results = {
    "test": "address decoding test",
    "ran_on": sys.platform,
    "checks_total": len(checks),
    "checks_passed": len(checks) - len(failures),
    "failures": failures,
    "checks": checks,
    "note": "Run on this Linux machine. The IPv6 forms are the hex the proc tables print for the named addresses.",
}
with open(HERE / "results.json", "w", encoding="utf-8") as handle:
    json.dump(results, handle, indent=2)
lines = []
lines.append("Address Decoding Test Results")
lines.append("Ran on platform: " + sys.platform)
lines.append("Checks passed: " + str(results["checks_passed"]) + " of " + str(results["checks_total"]))
for item in checks:
    lines.append(("PASS" if item["passed"] else "FAIL") + " | " + item["name"] + " | " + item["detail"])
lines.append("")
with open(HERE / "results.txt", "w", encoding="utf-8") as handle:
    handle.write("\n".join(lines))
print("Checks passed: " + str(results["checks_passed"]) + " of " + str(results["checks_total"]))
if failures:
    print("Failures: " + ", ".join(failures))
    sys.exit(1)
print("All checks passed.")
