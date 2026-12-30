"""Reads what one app sends, when the user turns that on.

The app is closed and opened again with its traffic going through a reader
on this computer, 127.0.0.1 only. Trust is given to that one start of the
app. No certificate is added to the computer. The certificate and its key
are made fresh for each watch, in a private folder, and deleted after it.

Contents stay in memory. They are never written to a file and never put in
an alert. Secrets are cut out by message_facts before anything is passed on.

After the watch the reader is gone. The app was started with the reader's
address, so a small tunnel that cannot read anything takes over that address
until the app is closed.
"""

import asyncio
import base64
import hashlib
import io
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zlib
from pathlib import Path

import app_inside
import message_facts as facts
import report_card
import watch_guard
from system_tools import tool

BROWSERS = {"chrome", "google chrome", "msedge", "microsoft edge", "firefox", "brave", "brave browser", "opera", "safari", "vivaldi", "arc", "chromium", "comet", "chatgpt atlas", "chatgpt-atlas", "dia"}
TERMINAL_TOOLS = {"claude code": "claude", "codex": "codex", "gemini cli": "gemini"}
KEPT = 2_000_000
WINDOWS = sys.platform.startswith("win")


def public_authorities():
    try:
        import certifi
        return Path(certifi.where()).read_bytes()
    except (ImportError, OSError):
        return b""


class CannotRead(Exception):
    """Reading could not be turned on. The text is shown to the user."""


def stem(name):
    name = name.lower()
    return name[:-4] if name.endswith(".exe") else name


def not_offered(target, app):
    if stem(target) in BROWSERS or stem(app) in BROWSERS:
        return "Reading is not offered for web browsers, because it would open all your browsing."
    return None


def unpack(raw, encoding, most=8_000_000):
    """Unpack a body, but never past a limit. A small body can unpack to gigabytes."""
    encoding = encoding.lower().strip()
    out = b""
    try:
        if encoding in ("gzip", "x-gzip", "deflate"):
            for bits in ((47,) if encoding != "deflate" else (15, -15)):
                try:
                    return zlib.decompressobj(bits).decompress(raw, most)
                except zlib.error:
                    continue
            return raw
        if encoding == "zstd":
            try:
                from compression import zstd
            except ImportError:
                from backports import zstd
            with zstd.open(io.BytesIO(raw), "rb") as reader:
                while len(out) < most:
                    chunk = reader.read(65536)
                    if not chunk:
                        break
                    out += chunk
            return out
        if encoding == "br":
            import brotli
            opener, parts, size = brotli.Decompressor(), [], 0
            for start in range(0, len(raw), 64):
                part = opener.process(raw[start:start + 64])
                parts.append(part)
                size += len(part)
                if size > most:
                    break
            return b"".join(parts)[:most]
    except Exception:
        return out or raw
    return raw


class Collector:
    """Keeps a copy of a body while it passes through untouched."""

    def __init__(self):
        self.data = bytearray()
        self.size = 0

    def __call__(self, chunk):
        self.size += len(chunk)
        if len(self.data) < KEPT:
            self.data += chunk[:KEPT - len(self.data)]
        return chunk


class Watcher:
    """The mitmproxy addon. Turns traffic into plain messages."""

    def __init__(self, reader):
        self.reader = reader

    def requestheaders(self, flow):
        flow.metadata["sent"] = flow.request.stream = Collector()

    def responseheaders(self, flow):
        flow.metadata["got"] = flow.response.stream = Collector()

    def body(self, message, collector):
        return unpack(bytes(collector.data) if collector else b"", message.headers.get("content-encoding", ""))

    def response(self, flow):
        sent, got = flow.metadata.get("sent"), flow.metadata.get("got")
        headers = {}
        for name, value in flow.request.headers.items():
            headers[name.lower()] = value
        self.reader.exchange(flow.request.method, flow.request.pretty_url, headers, self.body(flow.request, sent), sent.size if sent else 0,
                             dict(flow.response.headers), self.body(flow.response, got), got.size if got else 0)

    def error(self, flow):
        if flow.request and flow.metadata.get("sent") and not flow.response:
            headers = {name.lower(): value for name, value in flow.request.headers.items()}
            self.reader.exchange(flow.request.method, flow.request.pretty_url, headers, self.body(flow.request, flow.metadata["sent"]), flow.metadata["sent"].size, {}, b"", 0)

    def websocket_message(self, flow):
        message = flow.websocket.messages[-1]
        self.reader.live(flow.request.pretty_host, flow.request.path, message.from_client, message.content)
        del flow.websocket.messages[:-1]

    def server_connected(self, data):
        address = data.server.peername
        if address:
            self.reader.connected(address, data.server.address[0])

    def tls_failed_client(self, data):
        name = data.context.client.sni or (data.context.server.address or ("",))[0]
        self.reader.refused(name, "The app refused the reader here, so only the address is known.")


class Reader:
    def __init__(self, emit, app, trusted=None):
        self.out = emit
        self.early = []
        self.out_lock = threading.Lock()
        self.app = app
        self.trusted = trusted  # an extra authority for the other side, used by the tests
        self.folder = Path(tempfile.mkdtemp(prefix="agent-watch-"))
        self.lock = threading.Lock()
        self.port = 0
        self.loop = self.master = self.thread = None
        self.failure = None
        self.number = 0
        self.rows = []
        self.connections = []
        self.not_read = {}
        self.first_place = {}
        self.secret_rows = []
        self.last_ask = 0.0
        self.prices = facts.prices()
        self.totals = {"messages": 0, "tokens_in": 0, "tokens_out": 0, "estimated": False, "models": [], "tools": [], "files": [], "tracking": [], "usage_reports": 0,
                       "background": 0, "usage_companies": [], "cost": 0.0, "cost_known": False, "parts": None}

    def emit(self, kind, payload):
        with self.out_lock:
            out = self.out
            if out is None:
                self.early.append((kind, payload))
                return
        out(kind, payload)

    def hold(self):
        """Keep what is seen until the watch is ready for it. The app is
        already running then, and its first messages must not be lost."""
        with self.out_lock:
            self.out = None

    def attach(self, out):
        """Give the watch what was kept, in order, and everything after it."""
        with self.out_lock:
            for kind, payload in self.early:
                out(kind, payload)
            self.early = []
            self.out = out

    # the reader itself

    def start(self):
        outside = urllib.request.getproxies().get("https", "")
        if outside and "127.0.0.1" not in outside and "localhost" not in outside:
            raise CannotRead("This computer already sends its traffic through a proxy, such as a company one. Reading does not work with that yet.")
        ready = threading.Event()

        async def run():
            from mitmproxy import options
            from mitmproxy.tools.dump import DumpMaster
            settings = {"listen_host": "127.0.0.1", "listen_port": 0, "confdir": str(self.folder)}
            if self.trusted:
                settings["ssl_verify_upstream_trusted_ca"] = self.trusted
            self.master = DumpMaster(options.Options(**settings), with_termlog=False, with_dumper=False)
            self.master.addons.add(Watcher(self))

            async def tell():
                server = self.master.addons.get("proxyserver")
                while not server.listen_addrs():
                    await asyncio.sleep(0.05)
                self.port = server.listen_addrs()[0][1]
                ready.set()

            asyncio.create_task(tell())
            await self.master.run()

        def work():
            self.loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self.loop)
            try:
                self.loop.run_until_complete(run())
            except BaseException as error:  # the reader must never take the app down
                self.failure = str(error)
                ready.set()

        self.thread = threading.Thread(target=work, daemon=True)
        self.thread.start()
        if not ready.wait(30) or not self.port:
            self.stop()
            raise CannotRead("The reader did not start. " + (self.failure or ""))
        return self.port

    @property
    def certificate(self):
        return self.folder / "mitmproxy-ca-cert.pem"

    def fingerprint(self):
        """What the app is told to trust, for this one start only."""
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        key = x509.load_pem_x509_certificate(self.certificate.read_bytes()).public_key()
        der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return base64.b64encode(hashlib.sha256(der).digest()).decode()

    def arguments(self):
        return ["--proxy-server=http://127.0.0.1:" + str(self.port), "--ignore-certificate-errors-spki-list=" + self.fingerprint()]

    def environment(self, terminal=False):
        address = "http://127.0.0.1:" + str(self.port)
        result = {name: address for name in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy")}
        result.update({"NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1", "NODE_EXTRA_CA_CERTS": str(self.certificate),
                       "NODE_USE_ENV_PROXY": "1"})
        if terminal:
            # Terminal tools not built on Node replace their list instead of adding to it.
            bundle = self.folder / "trusted.pem"
            bundle.write_bytes(public_authorities() + b"\n" + self.certificate.read_bytes())
            result.update({"SSL_CERT_FILE": str(bundle), "REQUESTS_CA_BUNDLE": str(bundle), "CODEX_CA_CERTIFICATE": str(bundle)})
        return result

    def stop(self, keep=False):
        """Ends reading for good and deletes the certificate and its key.

        With keep, the files the open app was pointed at stay, but hold only
        the ordinary public authorities. The tunnel deletes them at its end.
        """
        if self.master and self.loop and self.loop.is_running():
            async def end():
                server = self.master.addons.get("proxyserver")
                self.master.options.update(server=False)  # gives the port back for the tunnel
                for _ in range(100):
                    for handler in list(getattr(server, "connections", {}).values()):
                        for side in list(getattr(handler, "transports", {}).values()):
                            if side.handler:
                                side.handler.cancel()
                    await asyncio.sleep(0.05)
                    if not server.listen_addrs():
                        break
                self.master.shutdown()
            asyncio.run_coroutine_threadsafe(end(), self.loop)
        if self.thread:
            self.thread.join(timeout=15)
        names = [self.certificate, self.folder / "trusted.pem"] if keep else []
        kept = [path for path in names if path.is_file()]
        for path in self.folder.iterdir() if self.folder.is_dir() else []:
            if path not in kept:
                path.unlink(missing_ok=True)
        for path in kept:
            path.write_bytes(public_authorities())
        if not keep:
            shutil.rmtree(self.folder, ignore_errors=True)

    # what it saw

    def connected(self, peer, name):
        with self.lock:
            self.connections.append((str(peer[0]), int(peer[1]), name))

    def take_connections(self):
        with self.lock:
            taken, self.connections = self.connections, []
        return taken

    def refused(self, name, why):
        with self.lock:
            if not name or name in self.not_read:
                return
            self.not_read[name] = why
        self.add({"kind": "unread", "label": "Could not be read", "host": name, "path": "", "sent": 0, "received": 0, "note": why, "content": [], "secrets": []})

    def add(self, row):
        with self.lock:
            self.number += 1
            row = {"id": self.number, "time": time.strftime("%Y-%m-%dT%H:%M:%S"), **row}
            self.rows.append({key: value for key, value in row.items() if key != "content"})
            if len(self.rows) > 5000:
                self.rows = self.rows[-5000:]
        self.emit("message", row)
        return row

    def note_secrets(self, row, found):
        """Say what kind of secret went where, and whether that is odd."""
        host, home = row["host"], facts.site(row["host"])
        seen = set()
        for item in found:
            mark = (item["print"], item["where"])
            if mark in seen:
                continue
            seen.add(mark)
            with self.lock:
                first = self.first_place.setdefault(item["print"], home)
            why, odd = "Used to sign in there. Apps need this.", False
            if item["where"] == "text":
                why, odd = "Found inside the text that was sent, not in the sign-in part. Check that you meant to share it.", True
            elif first != home and not self.same_owner(first, home):
                why, odd = "The same one was used for " + first + " before. This place should not need it.", True
            row["odd"] = row.get("odd") or odd
            entry = {"kind": item["kind"], "length": item["length"], "host": host, "why": why, "odd": odd, "row": row["id"], "time": row["time"]}
            key = (entry["kind"], host, odd, item["where"])
            with self.lock:
                again = next((old for old in self.secret_rows if old["key"] == list(key)), None)
                if again:
                    again["times"] += 1
                    again["row"] = row["id"]
                    entry = dict(again)
                else:
                    entry.update({"times": 1, "key": list(key)})
                    self.secret_rows.append(dict(entry))
            self.emit("secret", entry)
            if odd and not again:
                self.emit("reader_flag", {"kind": "secret_sent", "detail": "A " + item["kind"] + " went to " + host + ". " + why, "time": row["time"]})

    @staticmethod
    def same_owner(one, two):
        owner = report_card.owner_of("x." + one)
        return owner is not None and owner == report_card.owner_of("x." + two)

    def exchange(self, method, url, headers, body, sent_size, answer_headers, answer, got_size):
        try:
            ask = facts.read_request(method, url, headers, body)
            reply = facts.read_answer(answer_headers, answer)
        except Exception as error:  # one odd message must not stop the reader
            self.refused(url.split("/")[2] if url.count("/") > 1 else url, "This message could not be understood. " + type(error).__name__)
            return
        now = time.time()
        quiet = now - self.last_ask > 20
        parts = ask.pop("parts")
        found = ask.pop("secrets")
        kinds = [{"kind": item["kind"], "length": item["length"]} for item in found]
        row = {**ask, "sent": sent_size, "received": got_size, "secrets": kinds, "company": report_card.owner_of(ask["host"]) or "", "model": reply["model"] if ask["kind"] == "ai" and reply["model"] else ask["model"]}
        if ask["kind"] == "ai":
            self.last_ask = now
            reported = reply["tokens_in"] is not None
            total = sum(parts.values())
            row["tokens_in"] = reply["tokens_in"] if reported else round(total / 4)
            row["tokens_out"] = reply["tokens_out"] if reply["tokens_out"] is not None else round(reply["words"] / 4)
            row["estimated"] = not reported
            row["parts"] = {name: round(row["tokens_in"] * value / total) if total else 0 for name, value in parts.items()}
        elif ask["kind"] == "asset":
            row["content"] = []
        elif not ask["kind"] == "usage" and got_size:
            row["answer"] = reply["content"]
        row = self.add(row)
        self.note_secrets(row, found)
        if ask["kind"] == "ai" and reply["content"]:
            self.add({"kind": "answer", "label": "The AI's answer", "host": ask["host"], "path": "", "sent": 0, "received": got_size, "content": reply["content"], "secrets": [], "company": row["company"]})
        self.count(row, quiet)

    def count(self, row, quiet):
        with self.lock:
            t = self.totals

            def put(name, values, most=60):
                t[name] += [value for value in values if value and value not in t[name]][:max(0, most - len(t[name]))]

            put("tracking", row.get("tracking") or [])
            put("files", row.get("files") or [])
            if row["kind"] == "ai":
                t["messages"] += 1
                t["tokens_in"] += row["tokens_in"]
                t["tokens_out"] += row["tokens_out"]
                t["estimated"] = t["estimated"] or row["estimated"]
                put("models", [row["model"]])
                put("tools", row["tools"])
                t["parts"] = {"total": row["tokens_in"], **row["parts"]}
                price = facts.cost(self.prices, row["model"], row["tokens_in"], row["tokens_out"])
                if price is not None:
                    t["cost"] = round(t["cost"] + price, 6)
                    t["cost_known"] = True
            if row["kind"] == "usage":
                t["usage_reports"] += 1
                t["background"] += quiet
                put("usage_companies", [row["company"] or facts.site(row["host"])])
            current = {**t, "models": list(t["models"]), "tools": list(t["tools"])}
        self.emit("traffic_totals", current)

    def live(self, host, path, from_app, content):
        text = content.decode("utf-8", "replace") if isinstance(content, bytes) else content
        ask = facts.read_request("LIVE", "https://" + host + path, {}, text if isinstance(text, bytes) else text.encode())
        found = ask.pop("secrets")
        ask.pop("parts")
        row = {**ask, "kind": ask["kind"] if from_app and ask["kind"] in ("ai", "usage") else "live", "label": "Live message " + ("sent" if from_app else "received"),
               "sent": len(content) if from_app else 0, "received": 0 if from_app else len(content), "secrets": [{"kind": i["kind"], "length": i["length"]} for i in found] if from_app else [], "company": report_card.owner_of(host) or ""}
        if row["kind"] == "ai":
            row["kind"] = "live"
        row = self.add(row)
        if from_app:
            self.note_secrets(row, found)
        self.count(row, False)

    def record(self):
        """What the saved report keeps. No contents, only counts and kinds."""
        with self.lock:
            totals = {key: value for key, value in self.totals.items()}
            secrets = [{key: value for key, value in item.items() if key not in ("key", "row")} for item in self.secret_rows]
            kinds = {}
            for row in self.rows:
                kinds[row["kind"]] = kinds.get(row["kind"], 0) + 1
            return {"on": True, "kinds": kinds, "totals": totals, "secrets": secrets, "not_read": [{"host": host, "why": why} for host, why in self.not_read.items()]}


# closing the app and opening it again

def same_program(table, pids):
    """The pids of one program only.

    Two different programs can share a name, such as Claude Desktop and
    Claude Code on Windows. Only the desktop app may be closed, and it is the
    one that runs helper processes.
    """
    groups = {}
    for pid in pids:
        if pid in table:
            path = os.path.realpath(table[pid]["path"]).lower().replace("\\", "/") if table[pid]["path"] else ""
            # On a Mac the helpers sit in small apps inside the app itself.
            groups.setdefault(path.split(".app/", 1)[0] if ".app/" in path else path, []).append(pid)
    if len(groups) < 2:
        return pids
    desktop = [group for path, group in groups.items() if any("--type=" in table[pid]["command"] for pid in group)]
    if len(desktop) != 1:
        raise CannotRead("More than one program with this name is open, so nothing was closed. Close the ones you don't want to watch and try again.")
    return desktop[0]


def main_programs(table, pids):
    """The app itself first, never one of its helpers."""
    pids = [pid for pid in pids if pid in table]
    whole = [pid for pid in pids if table[pid]["path"].count(".app/") < 2] or pids
    return [pid for pid in whole if table[pid]["parent"] not in pids and "--type=" not in table[pid]["command"]] or whole[:1]


def ask_to_close(pid, force=False):
    """Returns what the system said when it refused, or an empty text."""
    if WINDOWS:
        done = subprocess.run([tool("taskkill")] + (["/F", "/T"] if force else []) + ["/PID", str(pid)], capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, creationflags=0x08000000)
        return (done.stderr or "").strip() if done.returncode else ""
    try:
        os.kill(pid, signal.SIGKILL if force else signal.SIGTERM)
    except OSError as error:
        return str(error)
    return ""


def stop_app(pids, grace=8, look=None, patience=20):
    """Ask the app to close, then close it, and wait until it is gone.

    look returns the pids the app has now. An app can start a part of itself
    again while it closes, and a large one can take many seconds to go.
    Returns an empty text when it is gone, or why it is not.
    """
    look = look or (lambda: [pid for pid in pids if watch_guard.alive(pid)])
    if WINDOWS:
        pids = [pid for pid in pids if pid in app_windows()] or pids  # only a window can be asked politely
    for pid in pids:
        ask_to_close(pid)
    end = time.time() + grace
    while time.time() < end and look():
        time.sleep(0.3)
    end, said = time.time() + patience, ""
    while time.time() < end:
        left = look()
        if not left:
            time.sleep(1)
            if not look():
                return ""
            continue
        for pid in left:
            said = ask_to_close(pid, force=True) or said
        time.sleep(0.7)
    return said or "It is still running."


def app_windows():
    import app_state
    try:
        return app_state.window_pids()
    except OSError:
        return set()


def clean_environment(extra):
    """The user's own environment, without what the packaged app added."""
    result = dict(os.environ)
    for name in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"):
        original = result.pop(name + "_ORIG", None)
        if getattr(sys, "frozen", False):
            result.pop(name, None)
            if original:
                result[name] = original
    for name in [name for name in result if name.startswith("_PYI") or name in ("PYINSTALLER_RESET_ENVIRONMENT", "TCL_LIBRARY", "TK_LIBRARY")]:
        result.pop(name)
    result.update(extra)
    return result


STORE_START = """
$ErrorActionPreference='Stop'
$exe=$env:AW_EXE
$package=Get-AppxPackage | Where-Object { $_.InstallLocation -and $exe.StartsWith($_.InstallLocation,[StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
$ids=@((Get-AppxPackageManifest $package).Package.Applications.Application)
$id=($ids | Where-Object { $_.Executable -and $exe.EndsWith(($_.Executable -replace '/','\\'),[StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1).Id
if(-not $id){ $id=$ids[0].Id }
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
[ComImport, Guid("2e941141-7f97-4756-ba1d-9decde894a3d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IActivate { int ActivateApplication([MarshalAs(UnmanagedType.LPWStr)] string id, [MarshalAs(UnmanagedType.LPWStr)] string arguments, int options, out uint pid); }
[ComImport, Guid("45BA127D-10A8-46EA-8AB7-56EA9078943C")] class Activator {}
public static class Store { public static uint Start(string id, string arguments) { uint pid; int r=((IActivate)new Activator()).ActivateApplication(id, arguments, 0, out pid); if(r<0) Marshal.ThrowExceptionForHR(r); return pid; } }
'@
[Store]::Start($package.PackageFamilyName+'!'+$id,$env:AW_ARGS)
"""


def start_app(path, arguments, extra):
    """Open a desktop app again with the reader's settings."""
    if WINDOWS and "\\windowsapps\\" in path.lower():
        done = subprocess.run([tool("powershell"), "-NoProfile", "-Command", STORE_START], capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL,
                              env={**os.environ, "AW_EXE": path, "AW_ARGS": subprocess.list2cmdline(arguments)}, creationflags=0x08000000, timeout=60)
        if done.returncode:
            raise CannotRead("Windows did not let Agent Watch open this Store app with reading on. Open it yourself as usual.")
        return None
    options = {"creationflags": 0x00000008 | 0x00000200} if WINDOWS else {"start_new_session": True}
    child = subprocess.Popen([path] + arguments, env=clean_environment(extra), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=str(Path.home()), **options)
    threading.Thread(target=child.wait, daemon=True).start()  # or it would look alive after it ends
    return child


def start_terminal(command, extra, folder):
    """Open a new terminal window with the tool in it. Open ones are left alone."""
    if WINDOWS:
        return subprocess.Popen([tool("cmd"), "/k", command], env=clean_environment(extra), cwd=str(Path.home()), creationflags=0x00000010)
    script = folder / ("Agent Watch " + command + ".command")
    script.write_text("#!/bin/sh\n" + "".join("export " + name + "=" + shlex.quote(value) + "\n" for name, value in extra.items()) + "cd \"$HOME\"\nexec \"${SHELL:-/bin/sh}\" -lic " + shlex.quote(command) + "\n", encoding="utf-8")
    script.chmod(0o700)
    if sys.platform == "darwin":
        return subprocess.Popen([tool("open"), str(script)])
    terminal = shutil.which("x-terminal-emulator") or shutil.which("gnome-terminal") or shutil.which("konsole")
    if not terminal:
        raise CannotRead("No terminal program was found to open " + command + " in.")
    return subprocess.Popen([terminal, "--" if "gnome" in terminal else "-e", str(script)], env=clean_environment({}))


# the tunnel that takes over when the watch ends

def tunnel(port, pids, folder=None):
    """Pass traffic on unread until the app is closed. It holds no key."""
    server = None
    for _ in range(40):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if not WINDOWS:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            server.bind(("127.0.0.1", port))
            break
        except OSError:
            server.close()
            server = None
            time.sleep(0.25)
    if server is None:
        if folder is not None and folder.name.startswith("agent-watch-"):
            shutil.rmtree(folder, ignore_errors=True)
        return 1
    server.listen(64)
    server.settimeout(2)

    def pump(source, target):
        try:
            while True:
                chunk = source.recv(65536)
                if not chunk:
                    break
                target.sendall(chunk)
        except OSError:
            pass
        try:
            target.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def serve(client):
        other = None
        try:
            client.settimeout(30)
            head = b""
            while b"\r\n\r\n" not in head and len(head) < 65536:
                chunk = client.recv(65536)
                if not chunk:
                    return
                head += chunk
            top, _, rest = head.partition(b"\r\n\r\n")
            method, address = top.split(b"\r\n", 1)[0].decode("latin-1").split()[:2]
            if method.upper() == "CONNECT":
                host, _, number = address.rpartition(":")
                other = socket.create_connection((host.strip("[]"), int(number)), 20)
                client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            else:
                from urllib.parse import urlsplit
                parts = urlsplit(address)
                other = socket.create_connection((parts.hostname, parts.port or 80), 20)
                local = (parts.path or "/") + ("?" + parts.query if parts.query else "")
                lines = [line for line in top.split(b"\r\n")[1:] if not line.lower().startswith((b"proxy-connection", b"connection"))]
                rest = b"\r\n".join([(method + " " + local + " HTTP/1.1").encode("latin-1")] + lines + [b"Connection: close"]) + b"\r\n\r\n" + rest
            if rest:
                other.sendall(rest)
            client.settimeout(None)
            other.settimeout(None)
            back = threading.Thread(target=pump, args=(other, client), daemon=True)
            back.start()
            pump(client, other)
            back.join()
        except (OSError, ValueError, TypeError):
            pass
        finally:
            client.close()
            if other:
                other.close()

    while any(watch_guard.alive(pid) for pid in pids):
        try:
            client, _ = server.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=serve, args=(client,), daemon=True).start()
    server.close()
    if folder is not None and folder.name.startswith("agent-watch-"):
        shutil.rmtree(folder, ignore_errors=True)
    return 0


def leave_tunnel(port, pids, folder):
    """Start the tunnel as its own process, so the app stays online after Agent Watch closes."""
    command = [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, str(Path(__file__).with_name("agentwatch_app.py"))]
    options = {"creationflags": 0x08000000} if WINDOWS else {"start_new_session": True}
    return subprocess.Popen(command + ["--tunnel", str(port), ",".join(str(pid) for pid in pids), str(folder)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            env={**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"}, **options)
