"""Test driver for watch_app.py.

Starts a local listener on localhost only, starts the dummy process,
runs the watcher on the dummy for a short window, and prints the
watcher report. All traffic stays on this machine.
"""

import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parent.parent
WATCHED = HERE / "watched"
OUTPUT = HERE / "output"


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
    WATCHED.mkdir(parents=True, exist_ok=True)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for old in WATCHED.iterdir():
        if old.is_file():
            old.unlink()
    (WATCHED / "initial.txt").write_text("plain starting file for the watcher test\n", encoding="utf-8")

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]
    stop_flag = {"stop": False}
    thread = threading.Thread(target=listener_thread, args=(listener, stop_flag), daemon=True)
    thread.start()

    dummy = subprocess.Popen([sys.executable, str(HERE / "dummy.py"), str(port), str(WATCHED)])
    try:
        time.sleep(0.5)
        result = subprocess.run(
            [sys.executable, str(LAB / "watch_app.py"), str(dummy.pid), "8", str(WATCHED), "0.5", str(OUTPUT)],
            capture_output=True, text=True, timeout=60,
        )
        print(result.stdout)
        if result.stderr:
            print("Watcher stderr: " + result.stderr)
    finally:
        stop_flag["stop"] = True
        try:
            dummy.wait(timeout=15)
        except subprocess.TimeoutExpired:
            dummy.terminate()
        listener.close()
    report = OUTPUT / "report.txt"
    if report.is_file():
        print(report.read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
