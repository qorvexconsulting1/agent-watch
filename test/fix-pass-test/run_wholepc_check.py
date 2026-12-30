"""Whole PC watch check for finding 1 of the Principal review.

This is the review reproduction, run the other way. The review
ran a 6 second watch in whole PC scope on a large file count
and the watcher took one network reading and stopped, because
the opening file snapshot ran before any network reading. This
check runs the same shape of watch, whole PC scope, 6 second
setting, against a connector process that makes one local
connection two seconds after it starts and holds it. With the
network reading in its own thread, the watch must record many
readings, the connection must be recorded many times, and the
early contact flag must fire, even though the opening snapshot
of the whole PC takes minutes on this machine.

Writes a summary into output-wholepc next to this script when
the watch finishes. On a big machine this check takes minutes,
because the opening snapshot takes minutes. That timing is part
of the evidence.
"""

import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parent.parent
OUTPUT = HERE / "output-wholepc"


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


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]
    stop_flag = {"stop": False}
    thread = threading.Thread(target=listener_thread, args=(listener, stop_flag), daemon=True)
    thread.start()
    connector = subprocess.Popen([sys.executable, str(HERE / "connector.py"), str(port), "1500"])
    started = time.time()
    try:
        time.sleep(0.5)
        result = subprocess.run(
            [sys.executable, str(LAB / "watch_app.py"), str(connector.pid), "6", "ALL", "0.5", str(OUTPUT)],
            capture_output=True, text=True, timeout=2400,
        )
        print(result.stdout)
        if result.stderr:
            print("Watcher stderr: " + result.stderr)
    finally:
        stop_flag["stop"] = True
        try:
            connector.terminate()
        except OSError:
            pass
        listener.close()
    elapsed = round(time.time() - started, 1)
    data = json.loads((OUTPUT / "events.json").read_text(encoding="utf-8"))
    summary = {
        "elapsed_seconds": elapsed,
        "network_readings": data.get("network_readings"),
        "longest_network_gap_seconds": data.get("longest_network_gap_seconds"),
        "total_connection_records": data.get("total_connection_records"),
        "distinct_remotes": len(data.get("distinct_remotes", [])),
        "flag_kinds": [flag["kind"] for flag in data.get("flags", [])],
        "files_in_scope": data.get("files_in_scope"),
    }
    with open(OUTPUT / "summary.json", "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
