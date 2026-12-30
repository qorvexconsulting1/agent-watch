"""Decides when the cop steps in.

Learning: during the first three watches of an app, addresses only teach
Agent Watch what is normal. Serious things ring from the start: a key sent
somewhere odd, the camera, mic, screen or location in use, a program that
can run commands, admin rights, and a port open to the network.

Nothing rings twice in one watch, and anything the user allowed never rings
again for that app. The cop warns. It never stops an app by itself.
"""

import json
import os

import report_card

LEARNING_WATCHES = 3
WORDS = {"camera": "is using your camera", "microphone": "is using your microphone", "screen": "is recording your screen", "location": "asked for your location"}


class Alarms:
    def __init__(self, folder, target, app):
        self.folder, self.target, self.app = folder, target, app
        self.rung = set()
        self.path = folder / "allowed.json"
        history = [item for item in self.read(folder / "history.json", []) if isinstance(item, dict) and item.get("target") == target]
        self.watches = len(history)
        self.known = {name for item in history for name in item.get("names", []) if isinstance(name, str)}

    @staticmethod
    def read(path, empty):
        try:
            found = json.loads(path.read_text(encoding="utf-8"))
            return found if isinstance(found, type(empty)) else empty
        except (OSError, ValueError):
            return empty

    def allowed(self):
        found = self.read(self.path, {}).get(self.target)
        return set(found) if isinstance(found, list) else set()

    def allow(self, key):
        """Only something that did ring can be allowed."""
        if key not in self.rung:
            return False
        saved = self.read(self.path, {})
        saved[self.target] = sorted(self.allowed() | {key})
        self.path.write_text(json.dumps(saved), encoding="utf-8")
        return True

    def forget(self):
        saved = self.read(self.path, {})
        saved.pop(self.target, None)
        self.path.write_text(json.dumps(saved), encoding="utf-8")

    def ring(self, key, zone, title, detail):
        if key in self.rung or key in self.allowed():
            return None
        self.rung.add(key)
        return {"key": key, "zone": zone, "title": title, "detail": detail}

    def look(self, kind, payload):
        """An alarm for this event, or None."""
        app = self.app
        if kind == "device_use":
            device = payload["device"]
            return self.ring("device:" + device, "cam", app + " " + WORDS.get(device, "used " + device), "If you did not start a call, a recording or a share, stop it.")
        if kind == "secret" and payload.get("odd"):
            return self.ring("secret:" + payload["kind"] + "@" + payload["host"], "net", "A " + payload["kind"] + " went to " + payload["host"], payload["why"])
        if kind == "admin":
            return self.ring("admin", "cam", app + " runs with admin rights", "It can change anything on this computer. Close it and open it the normal way.")
        if kind == "process_started" and payload.get("role") == "Program it started":
            name = payload["name"].lower()
            tool = report_card.COMMAND_TOOLS.get(name[:-4] if name.endswith(".exe") else name)
            if tool:
                return self.ring("program:" + name, "files", app + " started " + tool, "That can run commands on your computer. It is normal if you asked for a task that needs it.")
        if kind == "doors":
            for door in payload["list"]:
                if door["outside"]:
                    return self.ring("door:" + str(door["port"]), "net", app + " opened a door to your network", "Other devices on your network can reach port " + str(door["port"]) + ".")
        name = payload.get("name") if kind == "remote_name" else (payload.get("entry") or {}).get("name") if kind == "remote_first" else None
        if name and self.watches >= LEARNING_WATCHES and name not in self.known and not report_card.owner_of(name):
            return self.ring("address:" + name, "net", app + " called a new address", name + " was not called in your last " + str(self.watches) + " watches, and we don't know who runs it.")
        return None
