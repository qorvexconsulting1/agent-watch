"""Proves reading works on a real Electron app, and ends when the watch ends.

Usage: python run_reader_test.py PATH_TO_ELECTRON_DIST
The app sends made-up AI messages to a server on this computer. The test
checks what Agent Watch reads, that no secret value gets out anywhere, and
that the app is back on the server's own certificate after the watch.
"""
import datetime
import http.server
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import agentwatch_app
import app_inspection_gui as gui
import message_facts as facts
import traffic_reader as tr

failed = 0
for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
    os.environ.pop(name, None)
KEY = "sk-made-up-0123456789abcdefghij"
PASTED = "ghp_" + "a1b2c3d4e5" * 4


def check(name, ok):
    global failed
    failed += not ok
    print(("PASS | " if ok else "FAIL | ") + name, flush=True)


# The parser on its own

ask = facts.read_request("POST", "https://api.anthropic.com/v1/messages", {"authorization": "Bearer " + KEY}, json.dumps({"model": "claude-opus-5-6", "max_tokens": 9, "messages": [{"role": "user", "content": "use " + PASTED}]}).encode())
shown = json.dumps(ask["content"])
check("secrets are cut out of what is shown", KEY not in shown and PASTED not in shown and "GitHub key, 44 characters" in shown)
check("a token counter is not a secret", '"max_tokens\\": 9' in shown.replace("\\\\", "\\") or "max_tokens" in shown and len(ask["secrets"]) == 2)
check("a pasted key is told apart from a sign-in", [item["where"] for item in ask["secrets"]] == ["header", "text"])
form = facts.read_request("POST", "https://x.example/login?token=abcdefgh1234", {"content-type": "application/x-www-form-urlencoded"}, b"user=me&password=hunter2x")
check("passwords and address keys are cut out", "hunter2x" not in json.dumps(form["content"]) and "abcdefgh1234" not in json.dumps(form["content"]) and {i["kind"] for i in form["secrets"]} == {"password", "sign-in key"})
broken = facts.read_request("POST", "https://x.example/a", {}, ('{"password": "hunter2x", "cut": ' ).encode())
check("a secret in a broken message is cut out too", "hunter2x" not in json.dumps(broken["content"]))
check("OpenAI and Gemini counts", facts.usage_of([{"usage": {"prompt_tokens": 7, "completion_tokens": 3}}]) == (7, 3) and facts.usage_of([{"usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 2}}]) == (5, 2))
check("browsers are not offered", bool(tr.not_offered("chrome.exe", "chrome.exe")) and bool(tr.not_offered("Comet", "Comet")) and tr.not_offered("Claude.exe", "Claude Desktop") is None)
ok, message = agentwatch_app.WatchManager().start("chrome", "", 5, 1, False, True)
check("a browser is refused by the server too", not ok and "browsers" in message)

two = {1: {"path": "/apps/Claude.exe", "command": "Claude.exe"}, 2: {"path": "/apps/claude.exe", "command": "x --type=renderer"}, 3: {"path": "/bin2/claude.exe", "command": "claude"}}
check("a terminal tool with the same name is never closed", tr.same_program(two, [1, 2, 3]) == [1, 2])

mac = {1: {"path": "/Applications/Claude.app/Contents/MacOS/Claude", "command": "Claude"}, 2: {"path": "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper", "command": "x --type=gpu"}}
check("a Mac app and its helpers are one program", tr.same_program(mac, [1, 2]) == [1, 2])
mac = {5: {**mac[2], "command": "helper", "parent": 1}, 9: {**mac[1], "parent": 1}}
check("the app is opened again, not its helper", tr.main_programs(mac, [5, 9]) == [9])

got = []
early = tr.Reader(lambda kind, payload: got.append(("direct", kind)), "x")
early.hold()
early.note_secrets({"host": "api.example.com", "id": 1, "time": "t"}, [{"kind": "GitHub key", "length": 40, "where": "text", "print": "p"}])
check("what is seen early is kept", not got)
early.attach(lambda kind, payload: got.append(("watch", kind)))
check("an early alarm still reaches the watch", got == [("watch", "secret"), ("watch", "reader_flag")])
shutil.rmtree(early.folder)

# A real app

folder = Path(tempfile.mkdtemp())
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
secret = rsa.generate_private_key(public_exponent=65537, key_size=2048)
who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(secret.public_key()).serial_number(1).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=5))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False).add_extension(x509.BasicConstraints(True, None), True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(secret.public_key()), False).sign(secret, hashes.SHA256()))
(folder / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
(folder / "k.pem").write_bytes(secret.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
PAGE = """<script>fetch('/v1/messages',{method:'POST',headers:{'content-type':'application/json','x-api-key':'%s'},body:JSON.stringify({model:'claude-opus-5-6',stream:true,system:'Be kind and brief.',tools:[{name:'read_file'},{name:'run_command'}],messages:[{role:'user',content:'hello'},{role:'assistant',content:'hi'},{role:'user',content:'Summarise my trip plan. %s'}]})})</script>""" % (KEY, PASTED)
ANSWER = ['{"type":"message_start","message":{"model":"claude-opus-5-6","usage":{"input_tokens":200,"output_tokens":1}}}', '{"type":"content_block_delta","delta":{"type":"text_delta","text":"Five days in Lisbon."}}', '{"type":"message_delta","usage":{"output_tokens":42}}']


class Server(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def give(self, kind, body):
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.give("text/html", PAGE.encode())

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/v1/messages":
            self.give("text/event-stream", "".join("data: " + item + "\n\n" for item in ANSWER).encode())
        else:
            self.give("application/json", b"{}")


class Quiet(http.server.ThreadingHTTPServer):
    def handle_error(self, *args):
        pass


server = Quiet(("127.0.0.1", 0), Server)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(folder / "c.pem", folder / "k.pem")
server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
threading.Thread(target=server.serve_forever, daemon=True).start()

STORE = sys.argv[2] if len(sys.argv) > 2 else ""  # the id of an installed Store app, on Windows
home = folder / "app"
if not STORE:
    shutil.copytree(sys.argv[1], home, symlinks=True)
if STORE:
    program = place = None
    target = "awreader.exe"
elif sys.platform == "darwin":
    program, place, target = home / "Electron.app/Contents/MacOS/Electron", home / "Electron.app/Contents/Resources/app", "Electron"
elif sys.platform.startswith("win"):
    program, place, target = home / "awreader.exe", home / "resources/app", "awreader.exe"
    (home / "electron.exe").rename(program)
else:
    program, place, target = home / "awreader", home / "resources/app", "awreader"
    (home / "electron").rename(program)
if not STORE:
    shutil.copytree(Path(__file__).with_name("electron-app"), place)
log = folder / "app.log"
log.touch()
os.environ.update({"AW_TEST_PORT": str(server.server_address[1]), "AW_TEST_LOG": str(log), "ELECTRON_DISABLE_SANDBOX": "1"})
agentwatch_app.output_dir_path = lambda: folder / "out"
real = tr.Reader
tr.Reader = lambda emit, app: real(emit, app, trusted=str(folder / "c.pem"))
settings = Path.home() / "awreader-test.json"
if STORE:
    settings.write_text(json.dumps({"base": "https://localhost:" + str(server.server_address[1]), "log": str(log)}))
first = subprocess.Popen(["explorer.exe", "shell:AppsFolder\\" + STORE] if STORE else [str(program)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(15 if STORE else 6)
mod = gui.load_engine_module()
manager = agentwatch_app.WatchManager()
manager.guard.begin = lambda target: None  # the guard has its own test
seen = []
emit = manager.emit
manager.emit = lambda kind, payload: (seen.append((kind, json.loads(json.dumps(payload, default=str)))), emit(kind, payload))
try:
    check("the stand-in app runs", bool(mod.resolve_target(target)))
    (folder / "w").mkdir()
    print(manager.start(target, str(folder / "w"), 14, 0.5, False, True), flush=True)
    for _ in range(90):
        if first.poll() is None:
            pass
        if not manager.running:
            break
        time.sleep(1)
    check("the watch ended", not manager.running)
    states = [p for k, p in seen if k == "reading"]
    print(states)
    check("reading went on and off", [s["state"] for s in states] == ["starting", "on", "ended"])
    rows = [p for k, p in seen if k == "message"]
    if not any(r["kind"] == "ai" for r in rows):  # say why
        print("app log:\n" + log.read_text())
        print("seen:", [(r["kind"], r["host"], r.get("note")) for r in rows][:10], [p["entry"] for k, p in seen if k == "remote_first"][:5])
    asks = [r for r in rows if r["kind"] == "ai"]
    check("the message to the AI was read", bool(asks) and "Summarise my trip plan" in json.dumps(asks[0]["content"]))
    check("the streamed answer was read", any(r["kind"] == "answer" and "Five days in Lisbon." in json.dumps(r["content"]) for r in rows))
    check("tokens as reported", bool(asks) and (asks[0]["tokens_in"], asks[0]["tokens_out"], asks[0]["estimated"]) == (200, 42, False))
    check("tools and model", bool(asks) and asks[0]["tools"] == ["read_file", "run_command"] and asks[0]["model"] == "claude-opus-5-6")
    check("usage report with a device id", any(r["kind"] == "usage" and r["tracking"] == ["device_id"] for r in rows))
    secrets = [p for k, p in seen if k == "secret"]
    check("the sign-in key is pointed out as normal", any(s["kind"] == "sign-in key" and not s["odd"] for s in secrets))
    check("the pasted key is pointed out as odd", any(s["kind"] == "GitHub key" and s["odd"] for s in secrets))
    check("and it raised one flag", sum(1 for k, p in seen if k == "flag" and p["flag"]["kind"] == "secret_sent") == 1)
    everything = json.dumps(seen)
    check("no secret value reached the page", KEY not in everything and PASTED not in everything)
    saved = "".join(path.read_text(encoding="utf-8", errors="replace") for path in (folder / "out").rglob("*") if path.is_file())
    check("the record has the counts", manager.last_data["traffic"]["totals"]["tokens_in"] >= 200)
    check("no secret and no content was saved", KEY not in saved and PASTED not in saved and "Summarise my trip plan" not in saved and "Lisbon" not in saved)
    data = manager.last_data
    check("storage, startup and doors recorded", data["storage"] is not None and data["startup"] is not None and isinstance(data["doors"], list))
    check("the place was seen through the reader", any(r["remote_port"] == server.server_address[1] for r in data["distinct_remotes"]))
    pids = mod.resolve_target(target)
    check("the app is still open", bool(pids))
   
    mark = len(log.read_text())
    time.sleep(8)
    after = log.read_text()[mark:]
    print(after)
    # The server's own certificate is not trusted by the app. Seeing it refused
    # means the traffic reaches the server unread, with no reader in between.
    check("after the watch the app sees the real certificate again", "ERR_CERT" in after and "window ok" not in after)
    left = [path for path in Path(tempfile.gettempdir()).glob("agent-watch-*") for path in path.iterdir()]
    check("the reader's key is gone", not any("PRIVATE" in path.read_text(errors="replace") for path in left))
finally:
    tr.stop_app([pid for pid in mod.resolve_target(target)], 3)
    if first.poll() is None:
        first.kill()
time.sleep(5)
check("the tunnel cleaned up", not list(Path(tempfile.gettempdir()).glob("agent-watch-*")))
settings.unlink(missing_ok=True)
print("Failed: " + str(failed))
sys.exit(1 if failed else 0)
