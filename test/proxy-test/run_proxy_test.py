"""Test driver for watch_proxy.py.

Starts a target listener on localhost only, starts the watch point,
then sends two requests through it. The first asks for the local
listener and should be allowed, with one line of data delivered. The
second asks for a target beyond this machine and should be refused.
All traffic stays on this machine. The watch point log, its report,
and the line the listener received are kept in this folder as
evidence.
"""

import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parent.parent
OUTPUT = HERE / "output"
MESSAGE = b"hello through the watch point\n"


def free_port():
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def target_listener(listener, received):
    listener.settimeout(15)
    try:
        conn, _addr = listener.accept()
    except OSError:
        return
    with conn:
        reader = conn.makefile("rb")
        line = reader.readline(8192)
        received["line"] = line
        (HERE / "received.txt").write_bytes(line)
        conn.sendall(b"reply from the target listener\n")


def read_until(sock, marker):
    data = b""
    while marker not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def read_line(sock):
    data = b""
    while not data.endswith(b"\n"):
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    target_port = listener.getsockname()[1]
    received = {}
    thread = threading.Thread(target=target_listener, args=(listener, received), daemon=True)
    thread.start()

    proxy_port = free_port()
    proxy = subprocess.Popen(
        [sys.executable, str(LAB / "watch_proxy.py"), str(proxy_port), "8", str(OUTPUT)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        time.sleep(1.0)

        client = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
        request = "CONNECT 127.0.0.1:" + str(target_port) + " HTTP/1.1\r\n\r\n"
        client.sendall(request.encode("utf-8"))
        response = read_until(client, b"\r\n\r\n")
        print("Allowed request response: " + response.decode("utf-8", errors="replace").strip())
        client.sendall(MESSAGE)
        reply = read_line(client)
        print("Reply through the watch point: " + reply.decode("utf-8", errors="replace").strip())
        (HERE / "reply.txt").write_bytes(reply)
        client.close()

        refused_client = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
        refused_client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
        refused_response = read_until(refused_client, b"\r\n\r\n")
        print("Refused request response: " + refused_response.decode("utf-8", errors="replace").strip())
        refused_client.close()

        out, _none = proxy.communicate(timeout=30)
        print(out)
    finally:
        if proxy.poll() is None:
            proxy.terminate()
        listener.close()

    print("Line the target listener received: " + received.get("line", b"").decode("utf-8", errors="replace").strip())
    events = OUTPUT / "events.json"
    if events.is_file():
        print(events.read_text(encoding="utf-8"))
    report = OUTPUT / "report.txt"
    if report.is_file():
        print(report.read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
