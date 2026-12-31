"""Attacks Agent Watch the way a hostile website, program, app or file would."""
import gzip
import http.client
import io
import json
import os
import random
import struct
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import agentwatch_app as aw
import alarm
import inspect_app
import known_flaws
import message_facts as facts
import system_tools
import traffic_reader as tr

failed = 0


def check(name, ok):
    global failed
    failed += not ok
    print(("PASS | " if ok else "FAIL | ") + name, flush=True)


folder = Path(tempfile.mkdtemp())
aw.output_dir_path = lambda: folder / "out"

# 1. The local server, attacked by a website or another program

server = aw.serve(0)
threading.Thread(target=server.serve_forever, daemon=True).start()
port = server.server_address[1]
own = {"X-Agent-Watch-Key": aw.KEY}


def ask(method, path, headers=None, body=None, raw_length=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.putrequest(method, path, skip_host="Host" in (headers or {}))
    for name, value in (headers or {}).items():
        conn.putheader(name, value)
    if method == "POST":
        conn.putheader("Content-Length", raw_length if raw_length is not None else str(len(body or b"")))
    conn.endheaders()
    if body:
        try:
            conn.send(body)
        except OSError:
            pass
    reply = conn.getresponse()
    data = b"" if path.startswith("/api/events") and reply.status == 200 else reply.read()
    return reply.status, dict(reply.getheaders()), data


reads = ["/api/profiles", "/api/icons", "/api/last-run", "/api/status", "/api/whatsapp", "/api/report", "/api/update", "/api/events", "/api/events?key=wrong"]
writes = ["/api/start", "/api/stop", "/api/agree", "/api/allow", "/api/close-app", "/api/flaws", "/api/access", "/api/access/known", "/api/access/show", "/api/whatsapp/save", "/api/whatsapp/test", "/api/whatsapp/remove", "/api/update/check", "/api/update/setting", "/api/update/install"]
check("nothing can be read without the key", all(ask("GET", path)[0] == 403 for path in reads))
check("nothing can be done without the key", all(ask("POST", path)[0] == 403 for path in writes))
check("a wrong key is refused", ask("GET", "/api/status", {"X-Agent-Watch-Key": "x" * 43})[0] == 403 and ask("GET", "/api/status", {"X-Agent-Watch-Key": "\u00e9"})[0] == 403)
check("the right key works", ask("GET", "/api/status", own)[0] == 200 and ask("GET", "/api/events?key=" + aw.KEY)[0] == 200)
check("another website is refused even with the key", ask("POST", "/api/stop", {**own, "Origin": "https://evil.example"})[0] == 403)
check("a renamed host is refused even with the key", ask("GET", "/api/status", {**own, "Host": "evil.example:" + str(port)})[0] == 403)
status, headers, page = ask("GET", "/")
policy = headers.get("Content-Security-Policy", "")
check("the page itself does not hold the key", status == 200 and aw.KEY.encode() not in page)
check("only the page's own script may run, and no site may frame it", "script-src 'nonce-" in policy and "unsafe-inline'; img" in policy and "frame-ancestors 'none'" in policy and "default-src 'none'" in policy and headers.get("Cache-Control") == "no-store")
check("each page load has its own script code", ask("GET", "/")[1]["Content-Security-Policy"] != policy)
check("nothing starts before the notice is accepted", b"notice" in ask("POST", "/api/start", own, b'{"target":"x","read":true}')[2] and not aw.MANAGER.running)
check("accepting is remembered", ask("POST", "/api/agree", own, b"{}")[0] == 200 and json.loads(ask("GET", "/api/status", own)[2])["agreed"])
check("a huge or odd length is refused", all(ask("POST", "/api/stop", own, raw_length=size)[0] in (400, 413) for size in ("999999999999", "200001", "-5", "abc")))
check("odd bodies do no harm", all(ask("POST", "/api/start", own, body)[0] == 200 for body in (b"[]", b"null", b"\xff\xfe", b"[" * 50000, b'{"target":{"a":1},"seconds":"x"}')) and not aw.MANAGER.running)
check("a program name with hidden characters is refused", b"not a program name" in ask("POST", "/api/start", own, json.dumps({"target": "a\nb"}).encode())[2])
check("the server listens on this computer only", server.server_address[0] == "127.0.0.1")
server.shutdown()

# 2. Hostile traffic, when reading is on

bomb = zlib.compressobj(9, zlib.DEFLATED, 31)
packed = b"".join(bomb.compress(b"\0" * 10_000_000) for _ in range(30)) + bomb.flush()
start = time.time()
check("a gzip bomb of 300 MB is cut at 8 MB", len(tr.unpack(packed, "gzip")) <= 8_000_000 and time.time() - start < 5)
try:
    try:
        from compression import zstd
    except ImportError:
        from backports import zstd
    check("zstd text is read", tr.unpack(zstd.compress(b"hello"), "zstd") == b"hello")
    packed = zstd.compress(b"\0" * 200_000_000)
    check("a zstd bomb is cut too", len(tr.unpack(packed, "zstd")) <= 8_100_000)
    import brotli
    check("brotli text is read", tr.unpack(brotli.compress(b"hello"), "br") == b"hello")
    packed = brotli.compress(b"\0" * 200_000_000, quality=5)
    start = time.time()
    check("a brotli bomb is cut too", len(tr.unpack(packed, "br")) <= 8_000_000 and time.time() - start < 10)
except ImportError:
    check("zstd and brotli are installed", False)
check("normal and broken bodies pass", tr.unpack(gzip.compress(b"hello"), "gzip") == b"hello" and tr.unpack(b"hello", "gzip") == b"hello" and tr.unpack(b"hello", "") == b"hello" and tr.unpack(b"x", "br") in (b"", b"x"))
slow = {
    "quotes": b'"password' * 150_000, "keys": b"sk-" * 500_000, "private key starts": b"-----BEGIN PRIVATE KEY-----" * 50_000, "dots": b"eyJ" + b"a." * 700_000,
    "deep": b'{"a":' * 100_000, "deep list": b"[" * 500_000, "spaces": b'"secret"' + b" " * 1_500_000, "names": b'"' + b"a" * 1_500_000 + b"password", "tokens": b"eyJaaaaaaaaaaaaaa" * 90_000, "marks": "\ue000".encode() * 400_000,
}
for name, body in slow.items():
    start = time.time()
    facts.read_request("POST", "https://x.example/v1/messages", {"content-type": "application/json"}, body)
    facts.read_answer({}, body)
    took = time.time() - start
    check("hostile text (" + name + ") is read in time, " + format(took, ".1f") + " s", took < 6)
odd = facts.read_request("POST", "https://x.example/v1/messages", {}, b'{"model":5,"messages":[null,{"content":[1,{"text":7}]}],"tools":[{"name":{}},3]}')
check("odd shapes do no harm", odd["model"] is None and odd["kind"] == "ai")
made = facts.read_request("POST", "https://x.example/a", {}, ("\ue0000\ue000 text \ue00099999\ue000").encode())
check("a sender cannot fake a hidden-key label", all("s" not in piece for piece in made["content"]))

# 3. Hostile files inside a watched app

random.seed(7)
target = folder / "x.asar"
good = json.dumps({"files": {"a.js": {"size": 3, "offset": "0"}}}).encode()


def archive(header, tail=b"abc", sizes=None):
    a = sizes or (4, len(header) + 8, len(header) + 4, len(header))
    return struct.pack("<4I", *a) + header + tail


samples = [archive(good), archive(b"[" * 90000), archive(good, sizes=(4, 2 ** 32 - 1, 2 ** 32 - 1, 2 ** 32 - 1)), b"", b"\x04\0\0\0", archive(json.dumps({"files": {"../../etc/x": {"size": -5, "offset": "1"}, "b": {"size": 10 ** 18, "offset": "0"}, "c": {"size": 1, "offset": "9" * 5000}, "d": 5}}).encode()), archive(b'{"files":[]}'), archive(b'{"files":{"a":{"files":7}}}')]
for _ in range(300):
    data = bytearray(archive(good, b"abc" * 20))
    for _ in range(random.randint(1, 6)):
        data[random.randrange(len(data))] = random.randrange(256)
    samples.append(bytes(data))
bad = []
start = time.time()
for data in samples:
    target.write_bytes(data)
    try:
        inspect_app.inspect_asar(target, "x.asar", [])
    except (OSError, ValueError, RecursionError):  # what take_apart catches
        pass
    except Exception as error:
        bad.append(type(error).__name__ + ": " + str(error))
check("308 broken app archives are survived" + (", but not " + bad[0] if bad else ""), not bad and time.time() - start < 20)

# 4. The alarm

(folder / "out").mkdir(exist_ok=True)
bell = alarm.Alarms(folder / "out", "x.exe", "X")
use = {"device": "camera"}
check("the camera rings once, not twice", bool(bell.look("device_use", use)) and bell.look("device_use", use) is None)
check("only something that rang can be allowed", not bell.allow("device:microphone") and bell.allow("device:camera"))
check("what was allowed never rings again for that app, but does for another", alarm.Alarms(folder / "out", "x.exe", "X").look("device_use", use) is None and alarm.Alarms(folder / "out", "y.exe", "Y").look("device_use", use) is not None)
new = {"entry": {"name": "odd.example"}}
check("a new address is quiet while learning", bell.look("remote_first", new) is None)
(folder / "out" / "history.json").write_text(json.dumps([{"target": "x.exe", "names": ["old.example"]}] * 3))
bell = alarm.Alarms(folder / "out", "x.exe", "X")
check("after learning a new one rings, a known one does not", bell.look("remote_first", {"entry": {"name": "old.example"}}) is None and bool(bell.look("remote_first", new)) and bell.look("remote_name", {"name": "api.openai.com"}) is None)
(folder / "out" / "allowed.json").write_text("[broken")
(folder / "out" / "history.json").write_text('{"a":1}')
check("damaged files are survived", bool(alarm.Alarms(folder / "out", "x.exe", "X").look("device_use", use)))

# 5. This computer

for name in ("powershell", "netstat", "tasklist", "taskkill", "cmd") if system_tools.WINDOWS else ("ps",):
    check("the system's own " + name + " is used", os.path.isabs(system_tools.tool(name)) and os.path.isfile(system_tools.tool(name)))
if not system_tools.WINDOWS:
    check("records are private to this user", (folder / "out").stat().st_mode & 0o077 == 0 or system_tools.private_folder(folder / "out").stat().st_mode & 0o077 == 0)
check("admin rights can be told for an own process", system_tools.runs_as_admin(os.getpid()) in (True, False))

# 6. Known flaws

app = folder / "app"
app.write_bytes(b"\0" * 5000 + b"Chrome/124.0.1 Electron/30.0.0 Safari" + b"\0" * 5000)
block = known_flaws.block_of(app)
check("the building block is found", block == {"name": "electron", "version": "30.0.0"})
answer = {"vulns": [{"id": "GHSA-1", "summary": "<b>x</b>", "database_specific": {"severity": "HIGH"}, "affected": [{"package": {"name": "electron"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "29.4.7"}]}, {"events": [{"fixed": "30.5.1"}]}]}]}, {"id": "x", "withdrawn": "2020"}, {"id": 5, "database_specific": None, "affected": None}]}
found = known_flaws.check(block, lambda request, timeout: io.BytesIO(json.dumps(answer).encode()))
check("flaws are listed with their fix", [f["level"] for f in found["flaws"]] == ["high", "not rated"] and found["flaws"][0]["fixed"] == "30.5.1")
check("no answer is said plainly", not known_flaws.check(block, lambda request, timeout: io.BytesIO(b"<html>"))["ok"])
if "--live" in sys.argv:
    found = known_flaws.check(block)
    print(json.dumps(found)[:600])
    check("the public list answers for an old Electron", found["ok"] and len(found["flaws"]) > 3)
# 7. Updates

import hashlib
import updates

setup, box = b"new installer", {"tag": "v9.9.9", "sum": None}


def github(request, timeout):
    address = request.full_url
    if not address.startswith("https://"):
        raise OSError("not safe")
    if address == updates.LATEST:
        return io.BytesIO(json.dumps({"tag_name": box["tag"]}).encode())
    if address.endswith("SHA256SUMS.txt"):
        return io.BytesIO(((box["sum"] or hashlib.sha256(setup).hexdigest()) + "  " + updates.INSTALLER + "\n").encode())
    return io.BytesIO(setup)


news = folder / "news"
news.mkdir()
up = updates.Updates(news, github, "0.5.0")
check("a newer version is announced", up.check()["ready"] and up.state()["newest"] == "9.9.9")
check("a good download passes", up.fetch().read_bytes() == setup)
box["sum"] = "0" * 64
try:
    up.fetch()
    check("a changed download is refused", False)
except ValueError as error:
    check("a changed download is refused", "checksum" in str(error))
box["tag"] = "v0.4.0"
check("an older version is never offered", not up.check(now=True)["ready"])
box["tag"] = "v9.9.9/../../evil"
up.check(now=True)
check("an odd version name is ignored", not up.state()["ready"])
off = updates.Updates(news, lambda *a, **k: 1 / 0, "0.5.0")
off.save(off=True, asked=0)
check("turned off, it asks nobody", off.check()["off"])
print("Failed: " + str(failed))
sys.exit(bool(failed))
