"""Logging watch point prototype for app traffic.

Listens on a localhost port. A client that wants a connection first
sends a CONNECT line naming the target host and port, the same shape
a phone watch point would see when an app opens a connection through
it. The watch point records the target and the time of every request
into a JSON log and a plain text report.

In this prototype the watch point relays only to targets on this same
machine. Any target beyond localhost is refused, and the refusal is
recorded too. This proves the recording half of a traffic watch.
What address was asked for, at what time, and whether the request was
allowed or refused. The watch point does not read or store the
content of the traffic it relays. It only counts the bytes that pass.

Usage: python3 watch_proxy.py [LISTEN_PORT] [DURATION] [OUTPUT_DIR]
LISTEN_PORT defaults to 8899. DURATION is in seconds and defaults to
30, after which the watch point stops and prints a summary. Outputs
default to a folder named proxy-output next to this script.
"""

import json
import socket
import sys
import threading
import time
from pathlib import Path

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
CHUNK_SIZE = 65536


def now_stamp():
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()) + format(time.time() % 1, ".3f")[1:]


def is_local_target(host):
    if host in LOCAL_HOSTS:
        return True
    return host.startswith("127.")


class Recorder:
    """Writes each event to the JSON log and the plain report at once."""

    def __init__(self, output_dir, listen_port):
        self.output_dir = output_dir
        self.listen_port = listen_port
        self.started = now_stamp()
        self.events = []
        self.lock = threading.Lock()
        self.json_path = output_dir / "events.json"
        self.report_path = output_dir / "report.txt"
        with open(self.report_path, "w", encoding="utf-8") as handle:
            handle.write("Watch Point Report\n")
            handle.write("Listening on 127.0.0.1 port " + str(listen_port) + "\n")
            handle.write("Started: " + self.started + "\n")
            handle.write("\n")
        self.write_json()

    def write_json(self):
        data = {
            "listen_address": "127.0.0.1",
            "listen_port": self.listen_port,
            "started": self.started,
            "events": self.events,
        }
        with open(self.json_path, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)

    def record(self, event):
        with self.lock:
            self.events.append(event)
            self.write_json()
            line = (
                event["time"] + " | " + event["decision"]
                + " | " + event.get("target_host", "")
                + " port " + str(event.get("target_port", ""))
                + " | " + event.get("detail", "")
            )
            with open(self.report_path, "a", encoding="utf-8") as handle:
                handle.write(line.rstrip() + "\n")
        return event


def pump(source, target, counts, key, lock):
    try:
        while True:
            data = source.recv(CHUNK_SIZE)
            if not data:
                break
            with lock:
                counts[key] += len(data)
            target.sendall(data)
    except OSError:
        pass
    try:
        target.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def handle_client(client, recorder):
    try:
        reader = client.makefile("rb")
        first_line = reader.readline(8192)
        if not first_line:
            return
        text = first_line.decode("utf-8", errors="replace").strip()
        parts = text.split()
        if len(parts) < 2 or parts[0].upper() != "CONNECT":
            recorder.record({
                "time": now_stamp(),
                "decision": "unparsed",
                "target_host": "",
                "target_port": "",
                "detail": "first line was not a CONNECT request: " + text,
            })
            client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            return
        target = parts[1]
        host, _sep, port_text = target.rpartition(":")
        host = host.strip("[]")
        try:
            port = int(port_text)
        except ValueError:
            recorder.record({
                "time": now_stamp(),
                "decision": "unparsed",
                "target_host": host,
                "target_port": port_text,
                "detail": "target port was not a number: " + target,
            })
            client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            return
        if not is_local_target(host):
            recorder.record({
                "time": now_stamp(),
                "decision": "refused",
                "target_host": host,
                "target_port": port,
                "detail": "target is not on this machine and this prototype relays only to localhost targets",
            })
            client.sendall(b"HTTP/1.1 403 Refused by the watch point\r\n\r\n")
            return
        try:
            upstream = socket.create_connection((host, port), timeout=5)
        except OSError as error:
            recorder.record({
                "time": now_stamp(),
                "decision": "failed",
                "target_host": host,
                "target_port": port,
                "detail": "could not open the target connection: " + str(error),
            })
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            return
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        opened = recorder.record({
            "time": now_stamp(),
            "decision": "allowed",
            "target_host": host,
            "target_port": port,
            "detail": "connection opened and relay started",
        })
        counts = {"client_to_target": 0, "target_to_client": 0}
        count_lock = threading.Lock()
        up_thread = threading.Thread(target=pump, args=(client, upstream, counts, "client_to_target", count_lock), daemon=True)
        down_thread = threading.Thread(target=pump, args=(upstream, client, counts, "target_to_client", count_lock), daemon=True)
        up_thread.start()
        down_thread.start()
        up_thread.join(timeout=30)
        down_thread.join(timeout=5)
        try:
            upstream.close()
        except OSError:
            pass
        recorder.record({
            "time": now_stamp(),
            "decision": "closed",
            "target_host": host,
            "target_port": port,
            "detail": "connection closed, bytes client to target " + str(counts["client_to_target"]) + ", bytes target to client " + str(counts["target_to_client"]) + ", opened at " + opened["time"],
        })
    except OSError:
        pass
    finally:
        try:
            client.close()
        except OSError:
            pass


def main(argv):
    listen_port = int(argv[1]) if len(argv) >= 2 else 8899
    duration = float(argv[2]) if len(argv) >= 3 else 30.0
    script_dir = Path(__file__).resolve().parent
    output_dir = Path(argv[3]).resolve() if len(argv) >= 4 else script_dir / "proxy-output"
    output_dir.mkdir(parents=True, exist_ok=True)
    recorder = Recorder(output_dir, listen_port)

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", listen_port))
    listener.listen(50)
    listener.settimeout(0.5)
    print("Watch point listening on 127.0.0.1 port " + str(listen_port) + " for " + str(duration) + " seconds")
    deadline = time.time() + duration
    threads = []
    while time.time() < deadline:
        try:
            client, _addr = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        thread = threading.Thread(target=handle_client, args=(client, recorder), daemon=True)
        thread.start()
        threads.append(thread)
    listener.close()
    for thread in threads:
        thread.join(timeout=5)
    decisions = {}
    for event in recorder.events:
        decisions[event["decision"]] = decisions.get(event["decision"], 0) + 1
    print("Requests recorded: " + str(len(recorder.events)))
    for name in sorted(decisions):
        print("  " + name + ": " + str(decisions[name]))
    print("Outputs written to: " + str(output_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
