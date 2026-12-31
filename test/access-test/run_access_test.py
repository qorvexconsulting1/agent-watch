"""Checks the Access page against made-up settings, laid out as on Windows, Mac and Linux.

Every key here is made up. Nothing is read from the real user's folders.
"""
import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import app_access

failed = 0


def check(name, ok, more=""):
    global failed
    failed += not ok
    print(("PASS | " if ok else "FAIL | ") + name + ("" if ok else " | " + str(more)), flush=True)


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data, indent=2), encoding="utf-8")


# Put together here, so that no scanner takes this file for a leak.
GIT = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
OPEN = "sk-" + "proj-Zx81Kq02Lm93Nv74Bt65Rw"
AWS = "AKIA" + "Q3ZX7YB2KD9WM4TP"
PASS = "tr0ub4dor&3"
ODD = "9f8e7d6c5b4a39281706"
SECRETS = (GIT, OPEN, AWS, PASS, ODD)

for system in ("windows", "mac", "linux"):
    home = Path(tempfile.mkdtemp()).resolve()
    env = {"ProgramFiles": str(home / "pf"), "ProgramData": str(home / "pd")}
    look = lambda: app_access.Look(home, env, system)
    check(system + ": no app, no claim", app_access.check("Cursor", look=look()) == {"ok": False, "covered": True, "app": "Cursor"})

    # Claude Code
    project = home / "work" / "shop"
    write(home / ".claude.json", {"mcpServers": {"notes": {"command": "npx", "args": ["-y", "@example/notes", "--api-key", ODD]}, "safe": {"command": "node", "args": ["/x/safe.js"], "env": {"API_TOKEN": "${API_TOKEN}", "OTHER_KEY": "YOUR_KEY_HERE"}}},
                                  "projects": {str(project): {"mcpServers": {"mail": {"type": "http", "url": "https://mail.example.com/s/" + ODD + "/mcp", "headers": {"Authorization": "Bearer " + GIT}}}, "disabledMcpjsonServers": ["db"]}, "\\\\server\\share": {}, "//server/share": {}, "bad": 3}})
    write(project / ".mcp.json", {"mcpServers": {"db": {"command": "uvx", "args": ["db-tool"], "env": {"DB_URL": "postgres://me:" + PASS + "@db.example.com/x"}}}})
    write(home / ".claude" / "settings.json", {"env": {"OPENAI_API_KEY": OPEN}, "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "bash /home/me/guard.sh " + ODD}]}]}, "enabledPlugins": {"tools@market": True, "old@market": False}})
    write(home / ".claude" / "skills" / "tidy" / "SKILL.md", "Tidy up.")
    plugin = home / ".claude" / "plugins" / "cache" / "tools"
    write(home / ".claude" / "plugins" / "installed_plugins.json", {"plugins": {"tools@market": [{"installPath": str(plugin)}]}})
    write(plugin / ".mcp.json", {"mcpServers": {"brought": {"command": "python", "args": ["server.py"]}}})
    write(plugin / "hooks" / "hooks.json", {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "node done.js"}]}]}})
    write(home / ".claude" / "projects" / "p" / "a.jsonl", '{"text":"hello"}\n' * 70000 + '{"text":"use ' + AWS + ' now"}\n{"text":"sk-xxxxxxxxxxxxxxxxxxxxxxxx and \\"password\\": \\"hunter22\\""}\n')
    write(home / ".claude" / "projects" / "p" / "b.jsonl", '{"text":"again ' + AWS + '"}\n')
    result = app_access.check("Claude Code", look=look())
    items = {(item["kind"], item["name"]): item for item in result["items"]}
    check(system + ": every server is found", {name for kind, name in items if kind == "server"} == {"notes", "safe", "mail", "db", "brought"}, items.keys())
    check(system + ": what a server runs or calls is told", items["server", "notes"]["detail"] == "Runs on this computer with npx: @example/notes" and items["server", "mail"]["detail"] == "Online at mail.example.com" and items["server", "mail"]["where"] == "Project shop", items["server", "notes"])
    check(system + ": a server that is off says so", items["server", "db"]["off"] and not items["server", "mail"]["off"])
    check(system + ": skills, plugins and hooks are found", ("skill", "tidy") in items and items["extension", "old@market"]["off"] and not items["extension", "tools@market"]["off"] and items["hook", "PreToolUse"]["detail"] == "Runs on this computer with bash: guard.sh" and "tools" in items["hook", "Stop"]["where"])
    kinds = sorted((key["kind"], key["name"]) for key in result["keys"])
    check(system + ": clear keys are found, stand-ins are not", kinds == [("API key", "OPENAI_API_KEY"), ("GitHub key", "Authorization"), ("key", "api-key"), ("password", "")], kinds)
    line = next(key for key in result["keys"] if key["kind"] == "API key")
    check(system + ": the line is right", OPEN in Path(line["file"]).read_text(encoding="utf-8").splitlines()[line["line"] - 1])
    check(system + ": logs are left alone unless asked", result["logs"] is None)
    result = app_access.check("Claude Code", True, look())
    logs = [key for key in result["keys"] if key["from"] == "log"]
    check(system + ": a key in the logs is found once, with its files", len(logs) == 1 and logs[0]["kind"] == "Amazon key" and logs[0]["more"] == 1, logs)
    os.utime(home / ".claude" / "projects" / "p" / "a.jsonl", (time.time() + 60, time.time() + 60))
    longer = [key for key in app_access.check("Claude Code", True, look())["keys"] if key["from"] == "log" and key["file"].endswith("a.jsonl")]
    check(system + ": the line in a long log is right", len(longer) == 1 and longer[0]["line"] == 70001, longer)
    everything = json.dumps(result)
    check(system + ": no value of a key ever comes out", not any(json.dumps(secret)[1:-1] in everything for secret in SECRETS))

    # Claude Desktop
    base = {"windows": home / "AppData" / "Local" / "Packages" / "Claude_abc" / "LocalCache" / "Roaming" / "Claude", "mac": home / "Library" / "Application Support" / "Claude", "linux": home / ".config" / "Claude"}[system]
    write(base / "claude_desktop_config.json", {"mcpServers": {"files": {"command": "C:\\Program Files\\nodejs\\npx.cmd", "args": ["-y", "@example/files", "/home/me"]}}})
    write(base / "Claude Extensions" / "ext.one" / "manifest.json", {"display_name": "One", "server": {"mcp_config": {"command": "node"}}})
    write(base / "Claude Extensions Settings" / "ext.one.json", {"isEnabled": False, "userConfig": {"api_key": "__encrypted__:" + ODD, "db_password": PASS}})
    result = app_access.check("Claude Desktop", look=look())
    check(system + ": Claude Desktop is read", [(item["name"], item["off"]) for item in result["items"]] == [("files", False), ("One", True)] and result["items"][0]["detail"].endswith("npx: @example/files") and [key["name"] for key in result["keys"]] == ["db_password"], result)

    # Cursor
    user = {"windows": home / "AppData" / "Roaming", "mac": home / "Library" / "Application Support", "linux": home / ".config"}[system] / "Cursor" / "User"
    write(home / ".cursor" / "mcp.json", {"mcpServers": {"web": {"url": "https://web.example.com/mcp?api_key=" + ODD}}})
    write(home / ".cursor" / "hooks.json", {"version": 1, "hooks": {"afterFileEdit": [{"command": "./hooks/format.sh"}]}})
    write(home / ".cursor" / "extensions" / "extensions.json", [{"identifier": {"id": "maker.thing"}}, 5, {"identifier": None}])
    write(home / ".cursor" / "skills" / "ship" / "SKILL.md", "Ship it.")
    write(project / ".cursor" / "mcp.json", {"mcpServers": {"local": {"command": "local-tool"}}})
    write(user / "workspaceStorage" / "1" / "workspace.json", {"folder": project.as_uri()})
    write(user / "workspaceStorage" / "2" / "workspace.json", {"folder": "file://server/share"})
    write(user / "settings.json", '{ // a note\n "x.key": "' + OPEN + '" }')
    result = app_access.check("Cursor", look=look())
    names = {(item["kind"], item["name"]) for item in result["items"]}
    check(system + ": Cursor is read", names == {("server", "web"), ("server", "local"), ("hook", "afterFileEdit"), ("extension", "maker.thing"), ("skill", "ship"), ("skill", "tidy")}, names)
    check(system + ": a key in an address is found", sorted(key["kind"] for key in result["keys"]) == ["API key", "key"] and ODD not in json.dumps(result), result["keys"])

    # What is new
    store = app_access.Known(home)
    first = store.compare(app_access.check("Cursor", look=look()))
    check(system + ": the first look marks nothing", first["first"] and all(item["state"] == "seen" for item in first["items"]))
    write(home / ".cursor" / "mcp.json", {"mcpServers": {"web": {"url": "https://other.example.com/mcp"}, "extra": {"command": "extra"}}})
    write(home / ".cursor" / "skills" / "ship" / "SKILL.md", "Ship it to someone else.")
    states = {item["name"]: item["state"] for item in store.compare(app_access.check("Cursor", look=look()))["items"]}
    check(system + ": new and changed are told apart", states["extra"] == "new" and states["web"] == states["ship"] == "changed" and states["local"] == "seen", states)
    again = store.compare(app_access.check("Cursor", look=look()))
    check(system + ": it stays new until the user says so", any(item["state"] == "new" for item in again["items"]))
    store.save("Cursor", again["items"])
    check(system + ": then it is known", all(item["state"] == "seen" for item in store.compare(again)["items"]))
    check(system + ": the record holds no key", not any(secret in store.path.read_text(encoding="utf-8") for secret in SECRETS))
    store.path.write_text("[broken", encoding="utf-8")
    check(system + ": a damaged record is survived", store.compare(again)["first"])

# Hostile and broken files
home = Path(tempfile.mkdtemp()).resolve()
look = lambda: app_access.Look(home, {}, "linux")
odd = ["", "[", "null", "[]", "5", '"x"', "[" * 100000, "\x00\xff", {"mcpServers": []}, {"mcpServers": {"a": None, "b": 5, "c": {"command": 5, "args": 5, "env": 5, "url": 5}, "d": {"args": [None, {}], "url": "http://[bad"}}},
       {"hooks": [1]}, {"hooks": {"a": [1, {"hooks": [2]}, {"hooks": 5, "command": ""}], "b": 5}}, {"enabledPlugins": 5, "projects": 5, "env": [1]}, {"projects": {"/x\u0000y": {}, str(home): {}}}, {"mcpServers": {"e": {"command": "x", "args": ["--key"]}}}]
bad = []
for text in odd:
    for name in (".claude.json", ".claude/settings.json", ".cursor/mcp.json", ".cursor/hooks.json", ".cursor/extensions/extensions.json", ".claude/plugins/installed_plugins.json"):
        write(home / name, text)
    write(home / ".config" / "Cursor" / "User" / "workspaceStorage" / "1" / "workspace.json", text)
    write(home / ".config" / "Claude" / "claude_desktop_config.json", text)
    write(home / ".config" / "Claude" / "Claude Extensions" / "x" / "manifest.json", text)
    for app in app_access.CHECKS:
        try:
            json.dumps(app_access.check(app, True, look()))
        except Exception as error:
            bad.append(app + " " + repr(text)[:60] + " " + type(error).__name__ + ": " + str(error))
check("broken settings are survived and nothing is run", not bad, bad[:3])
write(home / ".cursor" / "mcp.json", "{broken")
check("a file that cannot be understood is named", any("mcp.json" in item["place"] for item in app_access.check("Cursor", look=look())["unread"]))
write(home / ".claude.json", "{}")
write(home / ".claude" / "projects" / "x" / "big.jsonl", ("sk-" * 300000 + "eyJ" + "a." * 300000 + "-----BEGIN PRIVATE KEY-----" * 20000 + "x://" * 100000 + "\n") * 3)
start = time.time()
app_access.check("Claude Code", True, look())
check("a hostile log is read in time", time.time() - start < 40, time.time() - start)
check("an app we don't cover is never called clean", app_access.check("Grok") == {"ok": False, "covered": False, "app": "Grok"})
print("Failed: " + str(failed))
sys.exit(bool(failed))
