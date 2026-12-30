"""Checks for the macOS parsers, device use, script targets and the local server guard."""
import http.client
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
import device_watch as dev
import watch_app
import watch_app_mac as mac

failed = 0


def check(name, ok):
    global failed
    failed += not ok
    print(("PASS | " if ok else "FAIL | ") + name)


ps = mac.parse_ps("  501 /Applications/Claude.app/Contents/MacOS/Claude\n  777 /x/Claude Helper (Renderer)\n 9 claude\n")
check("mac process names keep spaces", [p["name"] for p in ps] == ["Claude", "Claude Helper (Renderer)", "claude"])
check("mac target takes helpers, not the cli", [p["pid"] for p in ps if mac.name_matches(p["name"], "Claude")] == [501, 777])
check("mac start time", mac.parse_start("Tue Dec 29 10:15:30 2026\n") == time.mktime((2026, 12, 29, 10, 15, 30, 0, 0, -1)))
rows = mac.parse_lsof("p501\nf20\ntIPv4\nPTCP\nn192.168.1.20:51543->203.0.113.46:443\nTST=ESTABLISHED\nTQR=0\nf21\ntIPv6\nPTCP\nn[::1]:80->[2001:db8::1]:443\nTST=SYN_SENT\nf22\ntIPv4\nPUDP\nn*:5353\n")
check("mac connections", [(r["protocol"], r["remote_address"], r["remote_port"], r["state"]) for r in rows]
      == [("tcp", "203.0.113.46", 443, "ESTABLISHED"), ("tcp6", "2001:db8::1", 443, "SYN_SENT"), ("udp", "0.0.0.0", 0, "UDP")])
check("mac listening socket is not remote", not mac.is_remote(rows[2]))
check("windows classic app key", dev.registry_key_matches("C:#Users#a#AppData#Local#Claude#claude.exe", "Claude.exe"))
check("windows store app key", dev.registry_key_matches("Claude_pzs8sxrjxfjjc", "Claude.exe"))
check("windows other app key", not dev.registry_key_matches("C:#x#zoom.exe", "Claude.exe"))
import watch_app_windows as win
check("windows names from the local cache", win.parse_dns_cache('"Entry","Data"\n"api.example.com","203.0.113.9"\n"x.example.com","api.example.com"\n') == {"203.0.113.9": "api.example.com"})
check("filetime", dev.filetime_to_epoch(116444736000000000) == 0 and dev.filetime_to_epoch(0) == 0)
check("old device use ignored, live one kept", not dev.used_since(5, 6, 10) and dev.used_since(5, 0, 10) and dev.used_since(11, 12, 10))
state = dev.summarise([("camera", "x", 100, 0), ("microphone", "x", 50, 60), ("microphone", "x", 70, 80)])
check("camera and mic state", state["camera"]["in_use"] and not state["microphone"]["in_use"] and state["microphone"]["last_used"] == 70)
check("linux devices", dev.linux_device("/dev/video0") == "camera" and dev.linux_device("/dev/snd/pcmC0D0c") == "microphone" and dev.linux_device("/dev/snd/pcmC0D0p") is None)

if sys.platform.startswith("linux"):
    with tempfile.TemporaryDirectory() as folder:
        script = Path(folder) / "awsleeper.py"
        script.write_text("import time; time.sleep(30)")
        child = subprocess.Popen([sys.executable, str(script)])
        time.sleep(0.5)
        check("script target found by its name", watch_app.resolve_target("awsleeper") == [child.pid])
        real = dev.read_linux
        dev.read_linux = lambda pids: [("microphone", "/dev/snd/pcmC0D0c", 0)]
        seen = []
        try:
            data = gui.run_watch(watch_app, str(child.pid), 1, [Path(folder)], folder, folder, True, 0.2,
                                 Path(folder) / "out", lambda k, p: seen.append(k), threading.Event())
        finally:
            dev.read_linux = real
            child.kill()
            child.wait()
        check("device use recorded and flagged once", len(data["device_uses"]) == 1 and [f["kind"] for f in data["flags"]].count("microphone_use") == 1 and seen.count("device_use") == 1)
        check("device use in the report", "microphone | /dev/snd/pcmC0D0c" in (Path(folder) / "out" / "report.txt").read_text())

import app_state
desk, tool, store = "C:\\Users\\a\\AppData\\Local\\AnthropicClaude\\app-1\\claude.exe", "C:\\Users\\a\\.local\\bin\\claude.exe", "C:\\Program Files\\WindowsApps\\Claude_1_x64__abc\\app\\Claude.exe"
check("Claude Desktop and Claude Code are told apart", [app_state.keep(t, 1, p) for t in ("Claude.exe", "claude.exe") for p in (desk, tool, store)] == [True, False, True, False, True, False])
if sys.platform.startswith("win"):
    engine = gui.load_engine_module()
    check("a node program that is not Gemini does not count as Gemini", engine.resolve_target("node.exe") == [])
    check("own path is read", app_state.program_path(__import__("os").getpid()).lower().endswith("python.exe"))
    pad = subprocess.Popen(["notepad.exe"])
    for _ in range(40):
        time.sleep(0.5)
        seen_state = app_state.states(engine, ["notepad.exe"])["notepad.exe"]
        if seen_state["window"]:
            break
    print(seen_state)
    check("a program with a window is open", seen_state["running"] and seen_state["window"] is True)
    subprocess.run(["taskkill", "/F", "/IM", "notepad.exe"], capture_output=True)
    time.sleep(2)
    check("once closed it is not running", app_state.states(engine, ["notepad.exe"])["notepad.exe"] == {"running": False, "window": False, "live": 0})
    hidden = app_state.states(engine, ["python.exe"])["python.exe"]
    check("a program without a window is in the background", hidden["running"] and hidden["window"] is False)

import whatsapp_alert as wa

with tempfile.TemporaryDirectory() as folder:
    sent = []
    alerts = wa.Alerter(Path(folder) / "wa.json", sender=lambda s, text: (sent.append(text), (True, "ok"))[1], gap=0)
    alerts.flag("x", "early_remote_contact")
    check("no whatsapp message before setup", alerts.timer is None)
    check("bad number refused", not alerts.save({"provider": "callmebot", "phone": "123", "key": "k"})[0])
    check("settings saved, key not in status", alerts.save({"provider": "meta", "phone": "+1 416 555 0100", "key": "SECRET", "sender": "42"})[0] and "SECRET" not in str(alerts.status()))
    alerts.gap = 0.3
    alerts.last_sent = time.time()
    for _ in range(5):
        alerts.flag("Claude.exe", "early_remote_contact")
    time.sleep(1.6)
    check("flags grouped in one message", len(sent) == 1 and "Claude.exe raised 5 flags" in sent[0])
    request = wa.build_request(alerts.load(), "hi & bye")
    check("meta request", request.full_url.endswith("/42/messages") and b'"to": "14165550100"' in request.data)
    request = wa.build_request({"provider": "callmebot", "phone": "14165550100", "key": "k"}, "hi & bye")
    check("callmebot request", request.full_url.endswith("phone=%2B14165550100&text=hi+%26+bye&apikey=k"))

import watch_guard as wg

with tempfile.TemporaryDirectory() as name:
    folder = Path(name)
    gone = subprocess.Popen([sys.executable, "-c", ""])
    gone.wait()
    check("alive and dead processes told apart", wg.alive(__import__("os").getpid()) and not wg.alive(gone.pid))
    wa.Alerter(folder / "whatsapp.json").save({"provider": "callmebot", "phone": "14165550100", "key": "k"})
    state = wg.state_path(folder, gone.pid)
    state.write_text('{"target": "Claude.exe", "started": "now"}')
    sent = []
    fake = lambda s, text: (sent.append(text), (True, "ok"))[1]
    check("killed watch sends an alert", wg.run_guard(gone.pid, folder, "Claude.exe", fake, 0.05) and "Claude.exe was stopped unexpectedly" in sent[0])
    check("cut off watch reported on next open", "was cut off" in wg.startup_notices(folder)[0] and wg.startup_notices(folder) == [])
    guard = wg.Guard(folder)
    guard.begin("x")
    time.sleep(2)
    check("guard stays up during a watch", not guard.lost())
    guard.child.kill()
    guard.child.wait()
    check("killed guard noticed", guard.lost())
    guard.end()
    before = (folder / "tamper-log.txt").read_text()
    guard.begin("x")
    time.sleep(2)
    guard.end()
    check("normal end is quiet", (folder / "tamper-log.txt").read_text() == before and not list(folder.glob("guard-*")))
    for record in wg.RECORDS:
        (folder / record).write_text("a")
    wg.seal(folder)
    check("untouched records pass", wg.startup_notices(folder) == [])
    (folder / "events.json").write_text("b")
    (folder / "report.txt").unlink()
    check("edited and deleted records reported", [("changed" in n, "deleted" in n) for n in wg.startup_notices(folder)] == [(True, False), (False, True)])

with tempfile.TemporaryDirectory() as name:
    folder = Path(name)
    agentwatch_app.output_dir_path = lambda: folder
    manager = agentwatch_app.WatchManager()
    (folder / "area").mkdir()
    for _ in range(4):
        ok, _message = manager.start(str(__import__("os").getpid()), str(folder / "area"), 1.5, 0.2, False)
        while manager.running:
            time.sleep(0.01)
    time.sleep(1.5)
    check("back to back watches raise no false alarm", ok and not (folder / "tamper-log.txt").exists() and not manager.notices)

with tempfile.TemporaryDirectory() as name:
    base = Path(name) / "many"
    base.mkdir()
    for number in range(1200):
        (base / str(number)).touch()
    stop = threading.Event()
    seen = []

    def stop_on_progress(kind, payload):
        seen.append(kind)
        if kind == "progress":
            stop.set()

    began = time.time()
    data = gui.run_watch(gui.load_engine_module(), str(__import__("os").getpid()), 60, [base], "x", "x", False, 0.2, Path(name) / "out", stop_on_progress, stop)
    check("stop works during the first file check", "progress" in seen and time.time() - began < 40 and data["stopped_early"] and data["file_changes"] == [])
    said = []
    gui.run_watch(gui.load_engine_module(), "no-such-app", 1, [base], "x", "x", False, 0.2, Path(name) / "out", lambda k, p: said.append(p), threading.Event())
    check("closed app explained", "is not open right now" in said[0]["message"])

import app_icons
with tempfile.TemporaryDirectory() as name:
    store = app_icons.IconStore(Path(name) / "icons.json")
    app_icons.read_icons = lambda names, table: {"a.exe": b"\x89PNGdata", "b.exe": b"not a picture"}
    store.refresh(["a.exe", "b.exe"])
    app_icons.read_icons = lambda names, table: {}
    check("icons remembered, bad data dropped", list(store.refresh(["a.exe"])) == ["a.exe"])

import report_card as rc
base = {"target": "Claude.exe", "app": "Claude Desktop", "folder": "", "events": [], "processes": [], "file_changes": [], "distinct_remotes": [],
        "devices": {"camera": {"covered": True}, "microphone": {"covered": False, "how": "locked"}}, "inside": {"ok": True, "files": 3, "inside": 0, "size": 9, "flagged_count": 0, "flagged": []}}
part = lambda summary, name: next(c for c in summary["checks"] if c["id"] == name)
tones = lambda summary: {c["id"]: c["tone"] for c in summary["checks"]}
summary, now = rc.build(base, "Anthropic", [])
check("quiet watch reads as quiet, unknown stays unknown", summary["headline"] == "Nothing stood out" and tones(summary)["microphone"] == "unknown" and summary["new"]["first"])
busy = {**base, "device_uses": [{"device": "camera", "time": "2026-12-29T10:15:00"}],
        "distinct_remotes": [{"remote_address": "1.2.3.4", "name": "api.anthropic.com"}, {"remote_address": "5.6.7.8", "name": "notanthropic.com"}, {"remote_address": "127.0.0.1"}],
        "events": [{"type": "process_started", "name": "powershell.exe", "role": "Program it started"}],
        "file_changes": [{"kind": "removed", "path": "C:\\Users\\a\\Documents\\x.txt"}, {"kind": "new", "path": "C:\\Users\\a\\AppData\\Local\\Documents\\y"}]}
summary, _ = rc.build(busy, "Anthropic", [{"target": "Claude.exe", "when": "2026-12-01", **now}])
check("busy watch flags what matters", [k for k, v in tones(summary).items() if v == "check"] == ["network", "files", "camera", "programs"] and summary["look"] == 4)
check("look-alike name is not trusted", [i["name"] for i in part(summary, "network")["items"]] == ["Anthropic, its maker", "notanthropic.com"])
check("only my own files counted", part(summary, "files")["answer"] == "Yes, 1 file, 1 deleted")
import app_footprint as fp
full = {**base, "storage": {"folders": [{"path": "/d", "size": 2_000_000_000, "files": 9}], "size": 2_000_000_000, "files": 9, "complete": True, "grew": 600_000_000, "free": 1, "disk": 2},
        "startup": {"on": True, "entries": ["Claude"], "how": ""}, "doors": [{"port": 8080, "outside": True}, {"port": 9, "outside": False}],
        "device_uses": [{"device": "screen", "time": "2026-12-29T10:15:00"}],
        "traffic": {"on": True, "kinds": {"ai": 2, "answer": 2, "usage": 1}, "secrets": [{"kind": "API key", "host": "x.example", "why": "w", "odd": True}], "not_read": [],
                    "totals": {"messages": 2, "tokens_in": 300, "tokens_out": 40, "estimated": False, "usage_reports": 1, "background": 1, "usage_companies": ["Sentry"], "files": []}}}
wide, _ = rc.build(full, "Anthropic", [])
check("storage growth, screen, open door and a stray key are flagged", {k for k, v in tones(wide).items() if v == "check"} == {"traffic", "storage", "screen", "background"} and len(wide["next"]) == 4)
check("storage adds up", part(wide, "storage")["answer"] == "2.0 GB")
check("no traffic answer unless reading was on", "traffic" not in tones(rc.build(base, "", [])[0]))
rows = [{"protocol": "tcp", "local_address": "127.0.0.1", "local_port": 5, "state": "LISTEN"}, {"protocol": "tcp", "local_address": "0.0.0.0", "local_port": 6, "state": "LISTENING"}, {"protocol": "tcp", "local_address": "0.0.0.0", "local_port": 7, "state": "ESTABLISHED"}]
check("open doors", fp.open_doors(rows) == [{"port": 5, "outside": False}, {"port": 6, "outside": True}])
check("startup entry matched by folder or name, not by part of a word", fp.names_app('"C:\\Apps\\AnthropicClaude\\claude.exe" --hidden', "", {"claude"}) and not fp.names_app("C:\\x\\claudette.exe", "", {"claude"}))
check("new things listed", [i["name"] for i in summary["new"]["items"]] == ["api.anthropic.com", "notanthropic.com", "powershell.exe"])

server = agentwatch_app.serve(0)
threading.Thread(target=server.serve_forever, daemon=True).start()
port = server.server_address[1]


def status(method, path, headers):
    conn = http.client.HTTPConnection("127.0.0.1", port)
    conn.request(method, path, body="{}" if method == "POST" else None, headers={"X-Agent-Watch-Key": agentwatch_app.KEY, **headers})
    return conn.getresponse().status


local = "127.0.0.1:" + str(port)
agentwatch_app.agreed = lambda: True
check("own page allowed", status("GET", "/", {}) == 200 and status("POST", "/api/stop", {"Origin": "http://" + local}) == 200)
check("renamed host refused", status("GET", "/api/last-run", {"Host": "evil.example"}) == 403)
check("other website refused", status("POST", "/api/start", {"Origin": "https://evil.example"}) == 403)
server.shutdown()
print("Failed: " + str(failed))
sys.exit(bool(failed))
