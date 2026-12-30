"""What an app keeps on this computer and how it stays around.

Storage: the folders where the app keeps its data, their size and how much
they grew. Startup: whether it is set to start with the computer. Only
names, places and sizes are read, never what is in the files.
"""

import os
import re
import shutil
import sys
import time
from pathlib import Path

WINDOWS = sys.platform.startswith("win")
# Folders whose name differs from the program's own name.
EXTRA = {"claude code": [".claude"], "codex": [".codex"], "gemini cli": [".gemini"], "copilot in vs code": [".vscode"], "cursor": [".cursor"], "windsurf": [".codeium", ".windsurf"], "chatgpt desktop": ["com.openai.chat", "OpenAI.ChatGPT-Desktop"], "claude desktop": ["Claude", "com.anthropic.claudefordesktop"]}
WALK_SECONDS = 8


def plain(text):
    return re.sub(r"[^a-z0-9]", "", text.lower())


def words_for(target, app):
    stem = target[:-4] if target.lower().endswith(".exe") else target
    names = {plain(stem), plain(app)} if not target.isdigit() else {plain(app)}
    names |= {plain(name) for name in EXTRA.get(app.lower(), [])}
    return {name for name in names if len(name) > 2 and name not in ("node", "python", "python3")}


def data_folders(target, app):
    """Folders in the user's own area that carry the app's name."""
    home = Path.home()
    if WINDOWS:
        places = [os.environ.get("APPDATA"), os.environ.get("LOCALAPPDATA")]
        local = os.environ.get("LOCALAPPDATA")
        places += [str(Path(local) / "Packages"), str(Path(local) / "Programs")] if local else []
    elif sys.platform == "darwin":
        library = home / "Library"
        places = [library / "Application Support", library / "Caches", library / "Logs", library / "Containers", library / "HTTPStorages"]
    else:
        places = [home / ".config", home / ".cache", home / ".local" / "share"]
    wanted = words_for(target, app)
    found = []
    for place in places:
        if not place:
            continue
        try:
            entries = list(os.scandir(place))
        except OSError:
            continue
        for entry in entries:
            name = entry.name.split("_", 1)[0] if Path(place).name == "Packages" else entry.name
            if plain(name) in wanted or (Path(place).name == "Packages" and any(plain(name).endswith(word) for word in wanted)):
                if Path(place).name != "Programs":  # that one holds the program itself
                    found.append(Path(entry.path))
    for name in EXTRA.get(app.lower(), []):
        if name.startswith(".") and (home / name).is_dir():
            found.append(home / name)
    return list(dict.fromkeys(found))


def folder_size(folder, until, stopped=lambda: False):
    """Bytes and files below a folder. The last value is false when time ran out."""
    size = files = 0
    todo = [str(folder)]
    while todo:
        if time.time() > until or stopped():
            return size, files, False
        try:
            entries = list(os.scandir(todo.pop()))
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    todo.append(entry.path)
                else:
                    size += entry.stat(follow_symlinks=False).st_size
                    files += 1
            except OSError:
                continue
    return size, files, True


def storage(target, app, stopped=lambda: False):
    until = time.time() + WALK_SECONDS
    folders, complete = [], True
    for folder in data_folders(target, app):
        size, files, whole = folder_size(folder, until, stopped)
        complete = complete and whole
        folders.append({"path": str(folder), "size": size, "files": files})
    try:
        disk = shutil.disk_usage(Path.home())
        free, total = disk.free, disk.total
    except OSError:
        free = total = None
    return {"folders": sorted(folders, key=lambda item: -item["size"]), "size": sum(item["size"] for item in folders),
            "files": sum(item["files"] for item in folders), "complete": complete, "free": free, "disk": total}


def names_app(text, folder, wanted):
    """True when a startup entry points at this app."""
    low = text.lower().replace("/", "\\")
    if folder and len(folder) > 8 and folder.lower().replace("/", "\\") in low:
        return True
    return any(plain(part) in wanted for part in re.split(r"[\\\"\s=<>]+", re.sub(r"\.(exe|desktop|plist|lnk|app)\b", "", low)) if part)


def startup(target, app, folder=""):
    """Whether something starts this app when the computer starts."""
    wanted = words_for(target, app)
    found = []
    if WINDOWS:
        import winreg
        run = r"Software\Microsoft\Windows\CurrentVersion\Run"
        for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            off = set()
            try:
                with winreg.OpenKey(hive, r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run") as key:
                    for i in range(winreg.QueryInfoKey(key)[1]):
                        name, value, _kind = winreg.EnumValue(key, i)
                        if isinstance(value, bytes) and value and value[0] & 1:
                            off.add(name)
            except OSError:
                pass
            try:
                with winreg.OpenKey(hive, run) as key:
                    for i in range(winreg.QueryInfoKey(key)[1]):
                        name, value, _kind = winreg.EnumValue(key, i)
                        if name not in off and (plain(name) in wanted or names_app(str(value), folder, wanted)):
                            found.append(name)
            except OSError:
                pass
        places = [Path(os.environ.get("APPDATA", "")) / "Microsoft/Windows/Start Menu/Programs/Startup"]
        how = "Read from the Windows startup list. Apps from the Microsoft Store can also start in a way that is not listed there."
    elif sys.platform == "darwin":
        places = [Path.home() / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")]
        how = "Read from the launch folders. Login items set in System Settings are not visible to other apps."
    else:
        places = [Path.home() / ".config/autostart", Path.home() / ".config/systemd/user"]
        how = "Read from your autostart folder."
    for place in places:
        try:
            entries = sorted(place.iterdir())
        except OSError:
            continue
        for entry in entries:
            try:
                text = entry.read_bytes()[:20000].decode("utf-8", "ignore") if entry.suffix in (".plist", ".desktop", ".service") else ""
            except OSError:
                text = ""
            if plain(entry.stem) in wanted or names_app(text, folder, wanted) or any(plain(part) in wanted for part in entry.stem.split(".")):
                found.append(entry.name)
    return {"on": bool(found), "entries": found, "how": how}


def open_doors(connections):
    """Listening ports from connection records, and who can reach them."""
    doors = {}
    for conn in connections:
        if conn["state"] in ("LISTEN", "LISTENING") and conn["protocol"].startswith("tcp"):
            local = conn["local_address"] in ("::1", "[::1]") or conn["local_address"].startswith("127.")
            port = conn["local_port"]
            doors[port] = {"port": port, "outside": doors.get(port, {}).get("outside", False) or not local}
    return sorted(doors.values(), key=lambda item: item["port"])
