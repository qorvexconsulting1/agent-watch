"""Agent Watch, the app.

A small local server from the standard library serves one page,
console-design/app.html, on 127.0.0.1 only. The page has three views.
User view shows what the watched app is doing now, Engineering view
shows it taken apart on one graph, and Real run shows the last record.
Everything on the page comes from a real watch. Nothing is simulated.

The watch itself is run_watch in app_inspection_gui.py. The page opens in
its own window through pywebview when that works, or in the browser.
"""

import hmac
import json
import os
import queue
import re
import secrets
import socketserver
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import alarm
import app_access
import app_icons
import app_state
import app_inspection_gui as gui
import known_flaws
import traffic_reader
import updates
import watch_guard
import whatsapp_alert
from system_tools import private_folder, tool, windows_folder


def app_dir():
    """Folder the app runs from. The watch-output folder sits here."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def output_dir_path():
    """Folder the run records go to.

    An installed app keeps them in the user's home folder, because the
    program folder can be read only and is replaced by an update.
    """
    if getattr(sys, "frozen", False):
        return Path.home() / "Agent Watch"
    return app_dir() / "watch-output"


def design_dir():
    """Folder holding the console design page this app serves.

    The search order is the packaged resource folder first, for a
    PyInstaller build that carries console-design as data, then the
    folder beside the app, then the working folder. The first one
    that holds index.html wins.
    """
    candidates = []
    bundle = getattr(sys, "_MEIPASS", None)
    if bundle:
        candidates.append(Path(bundle) / "console-design")
    candidates.append(app_dir() / "console-design")
    candidates.append(Path.cwd() / "console-design")
    for candidate in candidates:
        if (candidate / "app.html").is_file():
            return candidate
    return candidates[0]


def build_page():
    """The app page, with the lighthouse scene drawn into it."""
    page = (design_dir() / "app.html").read_text(encoding="utf-8")
    scene = (design_dir() / "scene.svg").read_text(encoding="utf-8")
    return page.replace("{{SCENE}}", scene).encode("utf-8")


# Made fresh each time the app opens. The page must show it, so another
# program or person on this computer cannot read a watch or start one.
KEY = secrets.token_urlsafe(32)
BODY_LIMIT = 100_000


class WatchManager:
    """Owns one running watch and the live event stream."""

    def __init__(self):
        self.lock = threading.Lock()
        self.running = False
        self.stop_event = threading.Event()
        self.thread = None
        self.seq = 0
        self.events = []
        self.messages = []
        self.clients = []
        self.counters = {"total_records": 0, "distinct_remotes": 0, "file_changes": 0, "flags": 0}
        self.status_text = "Ready."
        self.last_data = None
        self.report_text = ""
        self.target = ""
        self.alerts = whatsapp_alert.Alerter(output_dir_path() / "whatsapp.json")
        self.guard = watch_guard.Guard(output_dir_path())
        self.notices = []
        self.alarms = None
        self.mod = None
        self.block = None
        self.icons = {}

    def subscribe(self):
        client = queue.Queue()
        with self.lock:
            self.clients.append(client)
            backlog = list(self.events)
        return client, backlog

    def unsubscribe(self, client):
        with self.lock:
            if client in self.clients:
                self.clients.remove(client)

    def emit(self, kind, payload):
        with self.lock:
            self.seq += 1
            event = {"seq": self.seq, "kind": kind, "payload": payload}
            self.events.append(event)
            if kind == "message":
                # Contents of older messages are let go, in memory only.
                self.messages.append(event)
                if len(self.messages) > 400:
                    old = self.messages.pop(0)
                    old["payload"] = {**old["payload"], "content": [{"t": "Too long ago. The content was let go."}], "answer": [], "typed": []}
            if len(self.events) > 5000:
                self.events = self.events[-5000:]
            if kind in ("counters", "tick"):
                for key in self.counters:
                    if key in payload:
                        self.counters[key] = int(payload[key])
            clients = list(self.clients)
        for client in clients:
            client.put(event)
        if kind == "flag" and payload["flag"]["kind"] == "guard_stopped":
            self.alerts.flag(self.target, "guard_stopped")
        if kind == "inside":
            self.block = payload.get("block")
        if kind == "processes":
            self.show_icons(payload["list"])
        if self.alarms is not None and kind != "alarm":
            found = self.alarms.look(kind, payload)
            if found:
                self.emit("alarm", {**found, "time": time.strftime("%Y-%m-%dT%H:%M:%S")})
                self.alerts.flag(self.target, found["key"].split(":")[0].replace("device", found["key"].split(":")[-1]) + "_alarm")

    def show_icons(self, listed):
        """The real icon of each running program, read from the program itself."""
        names = {item["name"].lower() for item in listed} - set(self.icons)
        if not names:
            return
        for name in names:
            self.icons[name] = ""

        def work():
            table = app_icons.app_inside.process_table()
            found = app_icons.read_icons(sorted(names), table)
            found = {name: app_icons.base64.b64encode(data).decode("ascii") for name, data in found.items() if data.startswith(b"\x89PNG") and len(data) < 400_000}
            self.icons.update(found)
            if found:
                self.emit("icons", {"icons": found})

        threading.Thread(target=work, daemon=True).start()

    def close_app(self):
        """The Close button on an alarm. Closes the watched app and nothing else."""
        if not self.running or self.mod is None:
            return False, "No watch is running."
        pids = self.mod.resolve_target(self.target)
        if not pids:
            return False, "The app is already closed."
        try:
            pids = [int(self.target)] if self.target.isdigit() else traffic_reader.same_program(app_icons.app_inside.process_table(), pids)
        except traffic_reader.CannotRead as error:
            return False, str(error)
        said = traffic_reader.stop_app(pids, 4)
        self.stop()
        return not said, "The app did not close. Close it yourself, or end it in Task Manager." if said else "Closed. The watch is ending."

    def start(self, target, folder_text, seconds, interval, continuous, read=False):
        with self.lock:
            if self.running:
                return False, "A watch is already running."
            mod = gui.load_engine_module()
            if mod is None:
                return False, "The watcher module for this platform was not found next to this app."
            if not target:
                return False, "Type a process name or id first, or pick a target."
            if interval <= 0 or (not continuous and seconds <= 0):
                return False, "Watch seconds and sample interval must be above zero."
            app = gui.app_name(target)
            if not re.fullmatch(r"[^\x00-\x1f]{1,200}", target):
                return False, "That is not a program name."
            if read and traffic_reader.not_offered(target, app):
                return False, traffic_reader.not_offered(target, app)
            if folder_text:
                folder = Path(folder_text).expanduser().resolve()
                roots = [folder]
                scope_text = str(folder)
                folder_field = str(folder)
                hash_baseline = True
            else:
                roots = mod.default_scope_roots()
                scope_text = mod.scope_label(roots)
                folder_field = ""
                hash_baseline = False
            self.target = target
            self.mod = mod
            self.block = None
            self.icons = {}
            self.alarms = alarm.Alarms(private_folder(output_dir_path()), target, app)
            self.events = []
            self.messages = []
            self.seq = 0
            self.counters = {"total_records": 0, "distinct_remotes": 0, "file_changes": 0, "flags": 0}
            self.stop_event = threading.Event()
            self.running = True
            output_dir = output_dir_path()
            stop_event = self.stop_event

            def watch_the_guard():
                while self.running and not stop_event.wait(1):
                    if self.running and self.guard.lost():
                        text = "The guard process that protects this watch was stopped."
                        self.notices.append(text)
                        self.emit("flag", {"flag": {"kind": "guard_stopped", "detail": text}, "remote": None, "file": None})
                        return

            def work():
                reader = None
                try:
                    self.guard.begin(target)
                    if read:
                        reader = self.open_with_reader(mod, target, app, stop_event)
                    threading.Thread(target=watch_the_guard, daemon=True).start()
                    data = gui.run_watch(mod, target, float(seconds), roots, scope_text, folder_field, hash_baseline, float(interval), output_dir, self.emit, stop_event, continuous=bool(continuous), traffic=reader)
                    if data is not None:
                        watch_guard.seal(output_dir)
                        with self.lock:
                            self.last_data = data
                            report_path = output_dir / "report.txt"
                            if report_path.is_file():
                                self.report_text = report_path.read_text(encoding="utf-8")
                except Exception as error:
                    self.emit("error", {"message": "The watch stopped on an error. " + str(error)})
                finally:
                    if reader is not None:
                        self.close_reader(mod, target, reader)
                    # The guard goes first. A new watch may start as soon as
                    # running is false, and it shares the guard files.
                    self.guard.end()
                    with self.lock:
                        self.running = False

            self.thread = threading.Thread(target=work, daemon=True)
            self.thread.start()
            return True, "Watch running."

    def open_with_reader(self, mod, target, app, stop_event):
        """Close the app and open it again with reading on.

        Returns None, and says why, when this app cannot be read. The
        watch then goes on without it.
        """
        reader = closed = None
        try:
            if target.isdigit():
                raise traffic_reader.CannotRead("Pick the app by its name to read it. A process id changes when the app opens again.")
            tool = traffic_reader.TERMINAL_TOOLS.get(app.lower())
            pids = mod.resolve_target(target)
            if not pids and not tool:
                return None
            self.emit("reading", {"state": "starting", "text": "Opening a new terminal window with reading on." if tool else "Closing the app and opening it again with reading on."})
            reader = traffic_reader.Reader(self.emit, app)
            reader.hold()
            reader.start()
            if tool:
                before = set(pids)
                traffic_reader.start_terminal(tool, reader.environment(True), reader.folder)
            else:
                table = traffic_reader.app_inside.process_table()
                pids = traffic_reader.same_program(table, pids)
                roots = traffic_reader.main_programs(table, pids)
                path = table.get(roots[0], {}).get("path") or ""
                if not path or not Path(path).is_file():
                    raise traffic_reader.CannotRead("The app's program file could not be found, so it was left alone.")
                def left():
                    """Every program of this app that still runs, and no other."""
                    now = mod.resolve_target(target)
                    return [pid for pid in now if pid not in others]

                others = set(mod.resolve_target(target)) - set(pids)
                closed = path
                said = traffic_reader.stop_app(roots + [pid for pid in pids if pid not in roots], look=left)
                if said:
                    raise traffic_reader.CannotRead("The app did not close, so Decrypt is off for this watch. Close it yourself, also next to the clock, open it again and try once more. Windows said: " + said[:200])
                before = set(mod.resolve_target(target))
                traffic_reader.start_app(path, reader.arguments(), reader.environment())
            for _ in range(60):
                if stop_event.is_set() or set(mod.resolve_target(target)) - before:
                    break
                time.sleep(0.5)
            else:
                raise traffic_reader.CannotRead("The app did not open again within 30 seconds. Open it yourself as usual.")
            self.emit("reading", {"state": "on", "text": "Reading is on for this watch."})
            return reader
        except Exception as error:
            if reader is not None:
                reader.stop()
            text = str(error) if isinstance(error, traffic_reader.CannotRead) else "Reading could not be turned on. " + type(error).__name__ + ": " + str(error)
            self.emit("reading", {"state": "off", "text": text})
            if closed and not mod.resolve_target(target):
                try:  # never leave the user without the app
                    traffic_reader.start_app(closed, [], {})
                    time.sleep(3)
                except Exception:
                    self.emit("reading", {"state": "off", "text": text + " Please open the app again yourself."})
            return None

    def close_reader(self, mod, target, reader):
        """Reading ends with the watch. The app stays online through a tunnel that cannot read."""
        pids = mod.resolve_target(target)
        reader.stop(keep=bool(pids))
        if pids:
            traffic_reader.leave_tunnel(reader.port, pids, reader.folder)
        self.emit("reading", {"state": "ended", "text": "Reading is off. Close and open the app once to put it back to normal."})

    def stop(self):
        self.stop_event.set()

    def status(self):
        with self.lock:
            return {"running": self.running, "counters": dict(self.counters), "events": len(self.events), "notices": self.notices, "pid": os.getpid(), "target": self.target, "seq": self.seq}


MANAGER = WatchManager()


class Access:
    """The Access page. Keeps the last look, so only files it found can be shown."""

    def __init__(self):
        self.lock = threading.Lock()
        self.last = None

    def look(self, target, logs):
        with self.lock:
            result = app_access.check(gui.app_name(target), logs)
            if result["ok"]:
                app_access.Known(private_folder(output_dir_path())).compare(result)
                self.last = result
            return result

    def known(self):
        """The user has seen the new items. From now on they are not new."""
        with self.lock:
            if not self.last:
                return False
            app_access.Known(private_folder(output_dir_path())).save(self.last["app"], self.last["items"])
            return True

    def show(self, number):
        """Open the folder a key was found in. The page sends a number, never a path."""
        keys = (self.last or {}).get("keys") or []
        if type(number) is not int or not 0 <= number < len(keys) or not os.path.isfile(keys[number]["file"]):
            return False
        path = os.path.abspath(keys[number]["file"])
        try:
            if sys.platform.startswith("win"):
                subprocess.Popen('"' + str(windows_folder() / "explorer.exe") + '" /select,"' + path + '"')
            else:
                subprocess.Popen([tool("open"), "-R", path] if sys.platform == "darwin" else [tool("xdg-open"), os.path.dirname(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            return False
        return True


ACCESS = Access()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def send_json(self, obj, code=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.safe_headers()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def safe_headers(self, nonce=None):
        """Nothing from elsewhere may load, run, frame this page or keep a copy."""
        script = "'nonce-" + nonce + "'" if nonce else "'none'"
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src " + script + "; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def has_key(self):
        """Every request but the empty page itself must carry the key."""
        given = self.headers.get("X-Agent-Watch-Key") or ""
        if not given and self.path.startswith("/api/events?key="):
            given = self.path.split("=", 1)[1]
        return hmac.compare_digest(given.encode("utf-8", "replace"), KEY.encode())

    def is_local_request(self):
        """Refuse requests that another website sends to this server.

        A site can point its own name at 127.0.0.1 or post to this
        port from the browser. The Host and Origin headers give both
        away, and the watch records must stay on this machine.
        """
        port = str(self.server.server_address[1])
        hosts = ("127.0.0.1:" + port, "localhost:" + port)
        origin = self.headers.get("Origin")
        return self.headers.get("Host") in hosts and (origin is None or origin in tuple("http://" + host for host in hosts))

    def do_GET(self):
        if not self.is_local_request():
            self.close_connection = True
            self.send_json({"error": "Refused."}, code=403)
            return
        path = self.path.split("?")[0]
        if path != "/" and not self.has_key():
            self.close_connection = True
            self.send_json({"error": "Refused. Open this page from Agent Watch."}, code=403)
            return
        if path == "/":
            nonce = secrets.token_urlsafe(16)
            body = build_page().replace(b"<script>", b'<script nonce="' + nonce.encode() + b'">')
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.safe_headers(nonce)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/profiles":
            mod = gui.load_engine_module()
            profiles = [{"name": item["name"], "maker": item["maker"], "about": item["about"], "process": gui.profile_process(item)} for item in gui.PROFILES]
            for item in profiles:
                item["read"] = "no" if traffic_reader.not_offered(item["process"], item["name"]) else "terminal" if item["name"].lower() in traffic_reader.TERMINAL_TOOLS else "restart"
            now = app_states(mod, tuple(item["process"] for item in profiles))
            for item in profiles:
                item.update(now.get(item["process"], {}))
                item["open"] = bool(item.get("running"))
            profiles.append({"name": gui.CUSTOM_PROFILE, "process": ""})
            self.send_json({"profiles": profiles})
        elif path == "/api/icons":
            store = app_icons.IconStore(output_dir_path() / "icons.json")
            # A script runner such as node has its own icon, not the tool's.
            names = [gui.profile_process(item) for item in gui.PROFILES if item["name"] != "Gemini CLI"]
            names.append("WhatsApp.exe" if sys.platform.startswith("win") else "WhatsApp")
            self.send_json({"icons": store.refresh(names)})
        elif path == "/api/last-run":
            found = gui.find_last_run(output_dir_path())
            if found is None:
                self.send_json({"found": False})
            else:
                data, report_text = found
                self.send_json({"found": True, "data": data, "report": report_text})
        elif path == "/api/status":
            self.send_json({**MANAGER.status(), "agreed": agreed()})
        elif path == "/api/update":
            self.send_json(updates.Updates(output_dir_path()).check() if agreed() else updates.Updates(output_dir_path()).state())
        elif path == "/api/whatsapp":
            self.send_json(MANAGER.alerts.status())
        elif path == "/api/report":
            self.send_json({"report": MANAGER.report_text})
        elif path == "/api/events":
            client, backlog = MANAGER.subscribe()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.safe_headers()
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            try:
                for event in backlog:
                    self.wfile.write(("data: " + json.dumps(event) + "\n\n").encode("utf-8"))
                self.wfile.flush()
                while True:
                    try:
                        event = client.get(timeout=15)
                        self.wfile.write(("data: " + json.dumps(event) + "\n\n").encode("utf-8"))
                    except queue.Empty:
                        self.wfile.write(b": heartbeat\n\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                MANAGER.unsubscribe(client)
        else:
            self.send_json({"error": "Not found."}, code=404)

    def do_POST(self):
        if not self.is_local_request():
            self.close_connection = True
            self.send_json({"error": "Refused."}, code=403)
            return
        path = self.path.split("?")[0]
        if not self.has_key():
            self.close_connection = True
            self.send_json({"error": "Refused. Open this page from Agent Watch."}, code=403)
            return
        text = self.headers.get("Content-Length") or "0"
        length = int(text) if text.isdigit() and len(text) < 9 else -1
        if not 0 <= length <= BODY_LIMIT:
            self.close_connection = True
            self.send_json({"error": "Too large."}, code=413)
            return
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except (ValueError, RecursionError):
            body = {}
        if not isinstance(body, dict):
            body = {}
        if path == "/api/agree":
            agree()
            self.send_json({"ok": True})
        elif not agreed():
            self.send_json({"ok": False, "error": "Read and accept the short notice first."})
        elif path == "/api/start":
            try:
                seconds = float(body.get("seconds") or 120)
                interval = float(body.get("interval") or 0.5)
            except (TypeError, ValueError):
                self.send_json({"ok": False, "error": "Watch seconds and sample interval must be numbers."})
                return
            ok, message = MANAGER.start(str(body.get("target") or "").strip(), str(body.get("folder") or "").strip(), seconds, interval, bool(body.get("continuous")), body.get("read") is True)
            self.send_json({"ok": ok, "message" if ok else "error": message})
        elif path == "/api/whatsapp/save":
            ok, message = MANAGER.alerts.save(body)
            self.send_json({"ok": ok, "message": message})
        elif path == "/api/whatsapp/test":
            ok, message = MANAGER.alerts.test()
            self.send_json({"ok": ok, "message": message})
        elif path == "/api/whatsapp/remove":
            MANAGER.alerts.remove()
            self.send_json({"ok": True, "message": "Removed. Alerts are off."})
        elif path == "/api/allow":
            alarms = MANAGER.alarms
            self.send_json({"ok": bool(alarms and alarms.allow(str(body.get("key") or "")))})
        elif path == "/api/close-app":
            ok, message = MANAGER.close_app()
            self.send_json({"ok": ok, "message": message})
        elif path == "/api/access":
            self.send_json(ACCESS.look(str(body.get("target") or "").strip()[:200], body.get("logs") is True))
        elif path == "/api/access/known":
            self.send_json({"ok": ACCESS.known()})
        elif path == "/api/access/show":
            self.send_json({"ok": ACCESS.show(body.get("key"))})
        elif path == "/api/flaws":
            block = MANAGER.block or ((MANAGER.last_data or (gui.find_last_run(output_dir_path()) or [{}])[0]).get("inside") or {}).get("block")
            self.send_json(known_flaws.check(block) if block else {"ok": False, "message": "This app does not say what it is built on, so there is nothing to look up."})
        elif path == "/api/update/check":
            self.send_json(updates.Updates(private_folder(output_dir_path())).check(now=True))
        elif path == "/api/update/setting":
            updates.Updates(private_folder(output_dir_path())).save(off=body.get("off") is True)
            self.send_json({"ok": True})
        elif path == "/api/update/install":
            if MANAGER.running:
                self.send_json({"ok": False, "message": "Stop the watch first."})
                return
            try:
                updates.Updates(output_dir_path()).install()
            except (OSError, ValueError) as error:
                self.send_json({"ok": False, "message": str(error)})
                return
            self.send_json({"ok": True, "message": "The installer is open. Agent Watch closes now."})
            threading.Timer(1.5, lambda: os._exit(0)).start()
        elif path == "/api/stop":
            MANAGER.stop()
            self.send_json({"ok": True})
        else:
            self.send_json({"error": "Not found."}, code=404)


_states = {"time": 0.0, "found": {}}
_states_lock = threading.Lock()


def app_states(mod, targets):
    """One look serves every question asked within two seconds."""
    if mod is None:
        return {}
    with _states_lock:
        if time.monotonic() - _states["time"] > 2:
            _states["found"] = app_state.states(mod, targets)
            _states["time"] = time.monotonic()
        return _states["found"]


def agreed():
    return (output_dir_path() / "notice-accepted.txt").is_file()


def agree():
    """Remember that this user read the notice, and when."""
    private_folder(output_dir_path())
    (output_dir_path() / "notice-accepted.txt").write_text("Notice 1 accepted " + time.strftime("%Y-%m-%d %H:%M:%S") + "\n", encoding="utf-8")


class LocalServer(ThreadingHTTPServer):
    def server_bind(self):
        # The usual version first looks up this computer's network name,
        # which can hang for half a minute on some Macs. It is not needed.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def serve(port):
    server = LocalServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    return server


def reader_check():
    """Read one public page through the reader. Used to test a built app."""
    import ssl
    import urllib.request
    seen = []
    reader = traffic_reader.Reader(lambda kind, payload: seen.append((kind, payload)), "check")
    try:
        reader.start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"https": "http://127.0.0.1:" + str(reader.port)}),
                                             urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(reader.certificate))))
        opener.open("https://example.com/", timeout=30).read()
        time.sleep(1)
    finally:
        reader.stop()
    return 0 if any(kind == "message" and "Example Domain" in json.dumps(payload) for kind, payload in seen) and not reader.folder.exists() and reader.prices else 3


def main(argv):
    if len(argv) == 5 and argv[1] == "--guard":
        watch_guard.run_guard(int(argv[2]), Path(argv[3]), argv[4])
        return 0
    if len(argv) == 5 and argv[1] == "--tunnel":
        return traffic_reader.tunnel(int(argv[2]), [int(pid) for pid in argv[3].split(",") if pid], Path(argv[4]))
    if argv[1:] == ["--reader-check"]:
        return reader_check()
    port = 0
    mode = "window"
    args = list(argv[1:])
    while args:
        item = args.pop(0)
        if item == "--key-file" and args:
            # For tests of a built app. The file is made for this user only.
            handle = os.open(args.pop(0), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(handle, KEY.encode())
            os.close(handle)
        elif item == "--port" and args:
            port = int(args.pop(0))
        elif item == "--browser":
            mode = "browser"
        elif item == "--headless-server":
            mode = "server"
    MANAGER.notices = watch_guard.startup_notices(output_dir_path())
    server = serve(port)
    chosen = server.server_address[1]
    url = "http://127.0.0.1:" + str(chosen) + "/"
    page = url + "#" + KEY  # the part after # never leaves the page
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    print("AgentWatch serving at " + url, flush=True)
    try:
        if mode == "server":
            print("AgentWatch window mode: server only, no window opened in this mode.", flush=True)
            while True:
                time.sleep(3600)
        elif mode == "browser":
            webbrowser.open(page)
            print("AgentWatch window mode: default browser, chosen on the command line.", flush=True)
            while True:
                time.sleep(3600)
        else:
            opened = False
            try:
                import webview
            except Exception:
                webview = None
            if webview is not None:
                try:
                    webview.create_window("Agent Watch", url=page, width=1240, height=900)
                    webview.start()
                    opened = True
                except Exception as error:
                    print("AgentWatch window mode: pywebview could not open a window on this machine, " + str(error), flush=True)
            if not opened:
                webbrowser.open(page)
                print("AgentWatch window mode: default browser. pywebview was not workable here, so the page opened in the browser on the same local address.", flush=True)
                while True:
                    time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        if MANAGER.running:
            MANAGER.stop()
            MANAGER.thread.join(timeout=40)
        MANAGER.guard.end()
        server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
