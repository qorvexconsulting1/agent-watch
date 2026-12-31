"""What an AI app has been given access to, read from its own settings.

MCP servers, skills, extensions and hooks, and keys left in plain text. This
only reads files. It starts no server, opens no address and changes nothing.
A key's value never leaves this file: only its kind, its place and its line do.
Chat logs are read only when the user asks for it.

Where each app keeps its settings comes from the makers' own documents. An app
that is not in CHECKS is said to be not covered, never to be clean.
"""

import hashlib
import json
import math
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import unquote, urlsplit

import message_facts

FILE_LIMIT = 20_000_000
PROJECT_LIMIT = 200
ITEM_LIMIT = 500
LOG_SECONDS = 30
CHUNK, OVERLAP = 1_000_000, 8_000
RUNNERS = {"npx", "uvx", "bunx", "pnpx", "node", "python", "python3", "py", "bun", "deno", "uv", "sh", "bash", "zsh", "pwsh", "powershell", "cmd"}
# Not a key: a reference to one, an encrypted value, or a stand-in from a guide.
STAND_IN = re.compile(r"^\s*$|\$\{|^\$[A-Za-z_]\w*$|^%[A-Za-z_]+%$|\{\{|^__encrypted__|<[^>]*>|your[_\- ]|example|placeholder|changeme|replace[_\- ]?me|x{6,}|\*{3,}|\.\.\.", re.I)
IN_ADDRESS = re.compile(r"\b[a-z][a-z0-9+.\-]{1,20}://[^\s/:@\"']{0,100}:([^\s/@\"']{4,200})@", re.I)
# In a log only shapes that are clearly keys count. Words such as password are common in talk about code.
LOG_KINDS = [(kind, pattern) for kind, pattern in message_facts.KNOWN if kind not in ("private key", "password")]
LOG_KINDS.append(("private key", re.compile(r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----(?:\\+[nr]|\s){1,8}[A-Za-z0-9+/=]{40,}")))


class Look:
    """One look at one app. Everything found is collected here."""

    def __init__(self, home=None, env=None, system=None):
        self.home = Path(home) if home else Path.home()
        self.env = os.environ if env is None else env
        self.system = system or ("windows" if sys.platform.startswith("win") else "mac" if sys.platform == "darwin" else "linux")
        self.items, self.keys, self.unread, self.notes = [], [], [], []
        self.read, self.values, self.logs = [], {}, []

    def place(self, path):
        """A path as people write it, with ~ for the home folder."""
        try:
            return str(Path("~") / Path(path).relative_to(self.home))
        except ValueError:
            return str(path)

    def data(self, kind):
        """The folder where apps keep their data on this system."""
        if self.system == "windows":
            return Path(self.env.get(kind) or self.home / "AppData" / ("Roaming" if kind == "APPDATA" else "Local"))
        return self.home / "Library" / "Application Support" if self.system == "mac" else Path(self.env.get("XDG_CONFIG_HOME") or self.home / ".config")

    def text(self, path):
        """The text of one settings file, or None. Says so when it is there but cannot be read."""
        try:
            path = Path(path)
            if not path.is_file():
                return None
            real = os.path.normcase(os.path.realpath(path))
            if real in self.read:
                return None
            self.read.append(real)
            if path.stat().st_size > FILE_LIMIT:
                self.unread.append({"place": self.place(path), "why": "It is too large to check."})
                return None
            return path.read_bytes().decode("utf-8-sig", "replace")
        except (OSError, ValueError):
            self.unread.append({"place": self.place(path), "why": "This user may not open it."})
            return None

    def settings(self, path):
        """A settings file as a dict, after looking for clear keys anywhere in it."""
        text = self.text(path)
        if text is None:
            return {}
        self.clear_keys(text, path)
        try:
            found = json.loads(text) if text.strip() else {}
        except (ValueError, RecursionError):
            self.unread.append({"place": self.place(path), "why": "It is not written the way we expect, so only clear keys were looked for."})
            return {}
        return found if isinstance(found, dict) else {}

    def key(self, kind, value, path, text="", name=""):
        value = str(value)
        mark = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()
        known = self.values.get((mark, str(path)))
        if known is not None:
            known["name"] = known["name"] or name
            return
        if len(self.keys) >= ITEM_LIMIT:
            return
        at = text.find(json.dumps(value, ensure_ascii=False)[1:-1])
        at = text.find(value) if at < 0 else at
        entry = {"kind": kind, "name": name[:80], "file": str(path), "place": self.place(path), "line": text.count("\n", 0, at) + 1 if at >= 0 else 0, "from": "settings"}
        self.values[(mark, str(path))] = entry
        self.keys.append(entry)

    def clear_keys(self, text, path):
        for kind, pattern in LOG_KINDS:
            for match in pattern.finditer(text):
                if real_key(match.group(0)):
                    self.key(kind, match.group(0), path, text)
        for match in IN_ADDRESS.finditer(text):
            if not STAND_IN.search(match.group(1)):
                self.key("password", match.group(1), path, text)

    def named_keys(self, values, path, text):
        """Keys known by the name they were given, such as DB_PASSWORD."""
        for name, value in values.items() if isinstance(values, dict) else []:
            if not isinstance(value, str):
                continue
            bare = re.sub(r"^(Bearer|Basic|Token)\s+", "", value, flags=re.I)
            if STAND_IN.search(bare):
                continue
            plain = re.sub(r"([a-z])([A-Z])", r"\1_\2", str(name))
            if len(bare) >= 6 and (message_facts.SECRET_NAME.search(plain) or re.search(r"(^|[_\-])(pat|key)$", plain, re.I)) and not re.match(r"[~/.]|[A-Za-z]:[\\/]", bare):
                self.key("password" if re.search(r"pass|pwd", plain, re.I) else "key", bare, path, text, str(name))

    def add(self, kind, name, detail, where, print_of="", off=False):
        if len(self.items) >= ITEM_LIMIT or not isinstance(name, str) or not name:
            return
        item = {"kind": kind, "name": hide(name)[:120], "detail": detail[:200], "where": where[:200], "off": bool(off)}
        if any(all(item[k] == old[k] for k in ("kind", "name", "detail")) for old in self.items if kind == "server"):
            return
        item["id"] = hashlib.sha256("\0".join((kind, name, where)).encode("utf-8", "replace")).hexdigest()[:24]
        item["print"] = hashlib.sha256((detail + "\0" + print_of).encode("utf-8", "replace")).hexdigest()[:24]
        if all(item["id"] != old["id"] for old in self.items):
            self.items.append(item)

    def servers(self, found, path, where, off=()):
        """The mcpServers part of a settings file."""
        text = raw(path)
        for name, server in found.items() if isinstance(found, dict) else []:
            if not isinstance(server, dict):
                continue
            for part in ("env", "headers"):
                self.named_keys(server.get(part), path, text)
            args = [part for part in server.get("args") or [] if isinstance(part, str)] if isinstance(server.get("args"), list) else []
            pairs = {}
            for index, part in enumerate(args):
                if part.startswith("-"):
                    left, sign, right = part.lstrip("-").partition("=")
                    pairs[left] = right if sign else args[index + 1] if index + 1 < len(args) and not args[index + 1].startswith("-") else ""
            address = server.get("url") or server.get("serverUrl")
            if isinstance(address, str):
                for bit in split(address)[1].split("&"):
                    left, _, right = bit.partition("=")
                    pairs[left] = unquote(right)
            self.named_keys(pairs, path, text)
            host = split(address)[0] if isinstance(address, str) else ""
            detail = ("Online at " + host if host not in ("localhost", "127.0.0.1", "::1") else "Runs on this computer, port address") if host else runs(server.get("command"), args)
            self.add("server", name, detail, where, off=server.get("disabled") is True or name in off)

    def hooks(self, found, where):
        for event, entries in found.items() if isinstance(found, dict) else []:
            for entry in entries if isinstance(entries, list) else []:
                if not isinstance(entry, dict):
                    continue
                for hook in entry["hooks"] if isinstance(entry.get("hooks"), list) else [entry]:
                    if not isinstance(hook, dict):
                        continue
                    command = hook.get("command")
                    if isinstance(command, str):
                        words = command.split()
                        detail = runs(words[0] if words else "", words[1:])
                    elif isinstance(hook.get("url"), str):
                        detail = "Sends to " + (split(hook["url"])[0] or "an address")
                    else:
                        detail = "Asks the AI"
                    self.add("hook", str(event), detail, where + (", for " + str(entry["matcher"])[:60] if isinstance(entry.get("matcher"), str) and entry["matcher"] else ""), hide(str(command or "")))

    def skills(self, folder, where, follow=True):
        try:
            entries = sorted(os.scandir(folder), key=lambda entry: entry.name)[:ITEM_LIMIT]
        except (OSError, ValueError):
            return
        for entry in entries:
            page = Path(entry.path) / "SKILL.md"
            try:
                if page.is_file():
                    with open(page, "rb") as handle:
                        words = handle.read(FILE_LIMIT) if follow else b""
                    self.add("skill", entry.name, where, where, hashlib.sha256(words).hexdigest())
            except OSError:
                continue

    def log_folder(self, folder, endings):
        self.logs.append((Path(folder), endings))

    def read_logs(self, seconds=LOG_SECONDS):
        """Look for clear keys in chat logs and app logs, newest first."""
        files = []
        for folder, endings in self.logs:
            for base, _folders, names in os.walk(folder) if folder.is_dir() else [(str(folder.parent), [], [folder.name])]:
                for name in names:
                    path = Path(base) / name
                    try:
                        if name.lower().endswith(endings) and path.is_file() and not path.is_symlink():
                            files.append((path.stat().st_mtime, path))
                    except OSError:
                        continue
        files.sort(key=lambda item: -item[0])
        began, done, seen = time.monotonic(), 0, {}
        complete = True
        for changed, path in files:
            if time.monotonic() - began > seconds:
                complete = False
                break
            try:
                with open(path, "rb") as handle:
                    tail, line = b"", 1
                    while True:
                        part = handle.read(CHUNK)
                        if not part:
                            break
                        text = (tail + part).decode("utf-8", "replace")
                        for kind, pattern in LOG_KINDS:
                            for match in pattern.finditer(text):
                                if not real_key(match.group(0)):
                                    continue
                                mark = hashlib.sha256(match.group(0).encode("utf-8", "replace")).hexdigest()
                                entry = seen.get(mark)
                                if entry is None:
                                    if len(seen) >= ITEM_LIMIT:
                                        continue
                                    seen[mark] = {"kind": kind, "name": "", "file": str(path), "place": self.place(path), "line": line + text.count("\n", 0, match.start()), "from": "log", "changed": changed, "files": {str(path)}}
                                else:
                                    entry["files"].add(str(path))
                        joined = tail + part
                        tail = joined[-OVERLAP:]
                        line += joined.count(b"\n") - tail.count(b"\n")
                        if time.monotonic() - began > seconds:
                            complete = False
                            break
                done += 1
            except OSError:
                self.unread.append({"place": self.place(path), "why": "This user may not open it."})
        for entry in seen.values():
            entry["more"] = len(entry.pop("files")) - 1
            self.keys.append(entry)
        return {"files": done, "found": len(files), "complete": complete}


def raw(path):
    try:
        return Path(path).read_bytes()[:FILE_LIMIT].decode("utf-8-sig", "replace")
    except (OSError, ValueError):
        return ""


def split(address):
    """Host and question part of an address. Paths can hold a key, so they are never shown."""
    try:
        parts = urlsplit(address)
        return (parts.hostname or "")[:120], parts.query
    except ValueError:
        return "", ""


def real_key(value):
    """Leaves out stand-ins and repeated letters from guides."""
    if value.startswith("-----BEGIN"):
        return True
    if STAND_IN.search(value) or not re.search(r"\d", value) or not re.search(r"[A-Za-z]", value):
        return False
    return -sum(value.count(c) / len(value) * math.log2(value.count(c) / len(value)) for c in set(value)) > 3


def hide(text):
    """Text with anything that looks like a key cut out."""
    cutter = message_facts.Secrets()
    return re.sub(message_facts.MARK + r"\d+" + message_facts.MARK, "[hidden]", cutter.text(text.replace(message_facts.MARK, ""), "text"))


def runs(command, args):
    """The program and the package or script it runs. Other arguments can hold a key and are left out."""
    if not isinstance(command, str) or not command.strip():
        return "Not said how it runs"
    if "=" in command or message_facts.Secrets().text(command, "text") != command:
        return "Runs a command on this computer"
    program = re.split(r"[\\/]", command.strip("\"' "))[-1][:60]
    bare = re.sub(r"\.(exe|cmd|bat)$", "", program, flags=re.I)
    what = ""
    if bare.lower() in RUNNERS:
        for part in args:
            if part in ("-y", "--yes", "run", "/c", "cmd", "-File", "-u"):
                continue
            part = part.strip("\"'")
            if re.fullmatch(r"[@\w.\-/\\:~ ${}()]{2,200}", part) and not part.startswith("-") and hide(part) == part and not real_key(part):
                what = part if part.startswith("@") else re.split(r"[\\/]", part)[-1]
            break
    return "Runs on this computer with " + bare + (": " + what[:80] if what else "")


def dicts(value):
    return value if isinstance(value, dict) else {}


def near(path):
    """A project folder on this computer. A network address is never opened, since that would send a sign-in."""
    text = str(path)
    return "\0" not in text and not text.startswith(("\\\\", "//")) and Path(text).is_absolute()


def claude_code(look):
    given = look.env.get("CLAUDE_CONFIG_DIR")
    base = Path(given) if given and near(given) else look.home / ".claude"
    main = (base if given and near(given) else look.home) / ".claude.json"
    system = {"windows": Path(look.env.get("ProgramFiles") or "C:\\Program Files") / "ClaudeCode", "mac": Path("/Library/Application Support/ClaudeCode")}.get(look.system, Path("/etc/claude-code"))
    settings = look.settings(main)
    look.named_keys({"primaryApiKey": settings.get("primaryApiKey")}, main, raw(main))
    look.servers(settings.get("mcpServers"), main, "All projects")
    plugins = {}

    def one(path, where):
        found = look.settings(path)
        look.named_keys(found.get("env"), path, raw(path))
        if found.get("disableAllHooks") is not True:
            look.hooks(found.get("hooks"), where)
        for name, on in dicts(found.get("enabledPlugins")).items():
            plugins[name] = plugins.get(name) or bool(on)

    one(base / "settings.json", "All projects")
    one(system / "managed-settings.json", "Set by your organisation")
    look.servers(look.settings(system / "managed-mcp.json").get("mcpServers"), system / "managed-mcp.json", "Set by your organisation")
    look.skills(base / "skills", "All projects")
    projects = [(path, dicts(value)) for path, value in dicts(settings.get("projects")).items() if near(path)]
    if len(projects) > PROJECT_LIMIT:
        look.notes.append("Only the first " + str(PROJECT_LIMIT) + " projects were checked.")
    for path, project in projects[:PROJECT_LIMIT]:
        folder = Path(path)
        where = "Project " + (folder.name or path)
        off = [name for key in ("disabledMcpServers", "disabledMcpjsonServers") for name in (project.get(key) if isinstance(project.get(key), list) else [])]
        look.servers(project.get("mcpServers"), main, where, off)
        look.servers(look.settings(folder / ".mcp.json").get("mcpServers"), folder / ".mcp.json", where, off)
        if folder == look.home:
            continue
        one(folder / ".claude" / "settings.json", where)
        one(folder / ".claude" / "settings.local.json", where)
        look.skills(folder / ".claude" / "skills", where)
    installed = dicts(look.settings(base / "plugins" / "installed_plugins.json").get("plugins"))
    for name, on in plugins.items():
        look.add("extension", name, "Plugin", "Claude Code", off=not on)
        for copy in installed.get(name) if on and isinstance(installed.get(name), list) else []:
            folder = Path(str(dicts(copy).get("installPath") or ""))
            if not near(folder):
                continue
            where = "From the plugin " + name.split("@")[0]
            found = look.settings(folder / ".mcp.json")
            look.servers(found.get("mcpServers", found), folder / ".mcp.json", where)
            look.servers(look.settings(folder / ".claude-plugin" / "plugin.json").get("mcpServers"), folder / ".claude-plugin" / "plugin.json", where)
            look.hooks(look.settings(folder / "hooks" / "hooks.json").get("hooks"), where)
            look.skills(folder / "skills", where, follow=False)
    look.log_folder(base / "projects", (".jsonl",))
    look.log_folder(base / "history.jsonl", (".jsonl",))
    look.notes.append("Connectors added to your account online are not in these files, so they are not listed.")
    return base.is_dir() or main.is_file()


def claude_desktop(look):
    places = []
    if look.system == "windows":
        try:  # the Store kind of install keeps its own copy, and reads that one
            places = [path / "LocalCache" / "Roaming" / "Claude" for path in sorted((look.data("LOCALAPPDATA") / "Packages").glob("Claude_*"))]
        except OSError:
            places = []
    places.append(look.data("APPDATA") / "Claude")
    for base in places:
        path = base / "claude_desktop_config.json"
        look.servers(look.settings(path).get("mcpServers"), path, "Settings file")
        try:
            folders = sorted((base / "Claude Extensions").iterdir())[:ITEM_LIMIT]
        except OSError:
            folders = []
        for folder in folders:
            about = look.settings(folder / "manifest.json")
            if not about:
                continue
            choice = base / "Claude Extensions Settings" / (folder.name + ".json")
            chosen = look.settings(choice)
            look.named_keys(chosen.get("userConfig"), choice, raw(choice))
            start = dicts(dicts(about.get("server")).get("mcp_config"))
            name = about.get("display_name") or about.get("name") or folder.name
            look.add("extension", str(name), runs(start.get("command"), []), "Claude Desktop", off=chosen.get("isEnabled") is False)
        look.log_folder(base / "logs", (".log",))
    if look.system == "mac":
        look.log_folder(look.home / "Library" / "Logs" / "Claude", (".log",))
    look.notes.append("Connectors and skills added to your account online are not in these files, so they are not listed. Your chats are kept online too, so only the app's own logs can be checked.")
    return any(base.is_dir() for base in places)


def cursor(look):
    base = look.home / ".cursor"
    user = look.data("APPDATA") / "Cursor" / "User"
    look.servers(look.settings(base / "mcp.json").get("mcpServers"), base / "mcp.json", "All projects")
    look.hooks(look.settings(base / "hooks.json").get("hooks"), "All projects")
    system = {"windows": Path(look.env.get("ProgramData") or "C:\\ProgramData") / "Cursor", "mac": Path("/Library/Application Support/Cursor")}.get(look.system, Path("/etc/cursor"))
    look.hooks(look.settings(system / "hooks.json").get("hooks"), "Set by your organisation")
    for name in (".cursor", ".agents", ".claude", ".codex"):
        look.skills(look.home / name / "skills", "All projects" if name == ".cursor" else "All projects, from " + name)
    text = look.text(user / "settings.json")
    if text:
        look.clear_keys(text, user / "settings.json")
    try:
        listed = json.loads(look.text(base / "extensions" / "extensions.json") or "[]")
    except (ValueError, RecursionError):
        listed = []
        look.unread.append({"place": look.place(base / "extensions" / "extensions.json"), "why": "It is not written the way we expect."})
    for item in listed if isinstance(listed, list) else []:
        name = dicts(dicts(item).get("identifier")).get("id")
        look.add("extension", name, "Editor extension", "Cursor")
    projects = []
    try:
        spaces = sorted((user / "workspaceStorage").iterdir())
    except OSError:
        spaces = []
    for space in spaces:
        try:
            address = json.loads(raw(space / "workspace.json") or "{}").get("folder")
        except (ValueError, AttributeError, RecursionError):
            continue
        if isinstance(address, str) and address.startswith("file:///"):
            path = unquote(address[7:])
            path = path[1:] if re.match(r"/[A-Za-z]:", path) else path
            if near(path) and Path(path) not in projects:
                projects.append(Path(path))
    if len(projects) > PROJECT_LIMIT:
        look.notes.append("Only the first " + str(PROJECT_LIMIT) + " projects were checked.")
    for folder in projects[:PROJECT_LIMIT]:
        if folder == look.home:
            continue
        where = "Project " + folder.name
        look.servers(look.settings(folder / ".cursor" / "mcp.json").get("mcpServers"), folder / ".cursor" / "mcp.json", where)
        look.hooks(look.settings(folder / ".cursor" / "hooks.json").get("hooks"), where)
        for name in (".cursor", ".agents"):
            look.skills(folder / name / "skills", where)
    for folder in (base / "projects").glob("*/agent-transcripts") if (base / "projects").is_dir() else []:
        look.log_folder(folder, (".jsonl", ".txt"))
    look.notes.append("Cursor also keeps chats in a database that is not checked. Plugins and team hooks from your Cursor account are not listed.")
    return base.is_dir() or user.is_dir()


CHECKS = {"Claude Desktop": claude_desktop, "Claude Code": claude_code, "Cursor": cursor}


def check(app, logs=False, look=None):
    """What the app is connected to, or a plain word on why that cannot be told."""
    if app not in CHECKS:
        return {"ok": False, "covered": False, "app": app}
    look = look or Look()
    found = CHECKS[app](look)
    if not found:
        return {"ok": False, "covered": True, "app": app}
    read = look.read_logs() if logs else None
    return {"ok": True, "app": app, "items": look.items, "keys": look.keys, "unread": look.unread[:50], "notes": look.notes, "logs": read, "files": len(look.read)}


class Known:
    """Remembers which items were there before. Holds names and fingerprints, never a key."""

    def __init__(self, folder):
        self.path = Path(folder) / "access.json"

    def load(self):
        try:
            found = json.loads(self.path.read_text(encoding="utf-8"))
            return found if isinstance(found, dict) else {}
        except (OSError, ValueError, RecursionError):
            return {}

    def save(self, app, items):
        saved = self.load()
        saved[app] = {"time": time.strftime("%Y-%m-%d"), "items": {item["id"]: item["print"] for item in items}}
        part = self.path.with_suffix(".part")
        part.write_text(json.dumps(saved), encoding="utf-8")
        os.replace(part, self.path)

    def compare(self, result):
        """Marks each item new, changed or seen. The first look sets the starting point."""
        before = self.load().get(result["app"])
        items = dicts(dicts(before).get("items"))
        first = not isinstance(before, dict) or not isinstance(before.get("items"), dict)
        for item in result["items"]:
            item["state"] = "seen" if first or items.get(item["id"]) == item["print"] else "changed" if item["id"] in items else "new"
        result["first"], result["since"] = first, "" if first else str(before.get("time") or "")
        if first:
            self.save(result["app"], result["items"])
        return result
