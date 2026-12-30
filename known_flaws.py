"""Known flaws in the main building block of a watched app.

Many AI desktop apps are built on Electron, and the terminal ones ship as
npm packages. The version is read from the app's own files. Only when the
user presses Check, the block's name and version go to osv.dev, the public
list of known flaws run by Google. Nothing about the user is sent.
"""

import json
import mmap
import re
import urllib.request
from pathlib import Path

URL = "https://api.osv.dev/v1/query"
PACKAGES = {"@anthropic-ai/claude-code", "@openai/codex", "@google/gemini-cli"}
VERSION = re.compile(rb"Electron/(\d{1,3}\.\d{1,3}\.\d{1,3})")


def block_of(program, folder=None):
    """The name and version of what the app is built on, or None."""
    path = Path(program) if program else None
    if not path or not path.is_file():
        return None
    for parent in list(path.resolve().parents)[:5]:
        try:
            info = json.loads((parent / "package.json").read_text(encoding="utf-8")[:200000])
        except (OSError, ValueError):
            continue
        if isinstance(info, dict) and info.get("name") in PACKAGES and re.fullmatch(r"\d+\.\d+\.\d+[\w.+-]*", str(info.get("version"))):
            return {"name": info["name"], "version": info["version"]}
    places = [path]
    if folder and str(folder).endswith(".app"):
        places.append(Path(folder) / "Contents/Frameworks/Electron Framework.framework/Electron Framework")
    for place in places:
        try:
            if place.stat().st_size < 1000:
                continue
            with open(place, "rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
                found = VERSION.search(data)
                if found:
                    return {"name": "electron", "version": found.group(1).decode()}
        except (OSError, ValueError):
            continue
    return None


def level(flaw):
    word = str((flaw.get("database_specific") or {}).get("severity") or "").lower()
    return {"moderate": "medium"}.get(word, word) if word in ("low", "moderate", "medium", "high", "critical") else "not rated"


def fixed_in(flaw, block):
    versions = [event["fixed"] for part in flaw.get("affected") or [] if (part.get("package") or {}).get("name") == block["name"]
                for span in part.get("ranges") or [] for event in span.get("events") or [] if "fixed" in event and "-" not in str(event["fixed"])]
    major = block["version"].split(".")[0] + "."
    return next((version for version in versions if version.startswith(major)), versions[-1] if versions else "")


def check(block, opener=urllib.request.urlopen):
    """Ask the public list. Returns a plain result for the page."""
    body = json.dumps({"version": block["version"], "package": {"name": block["name"], "ecosystem": "npm"}}).encode()
    try:
        with opener(urllib.request.Request(URL, body, {"Content-Type": "application/json"}), timeout=20) as reply:
            answer = json.loads(reply.read(5_000_000))
        flaws = [{"id": str(item.get("id"))[:60], "title": str(item.get("summary") or "No short description")[:200], "level": level(item), "fixed": str(fixed_in(item, block))[:30]}
                 for item in answer.get("vulns") or [] if not item.get("withdrawn")]
    except (OSError, ValueError, AttributeError, TypeError, KeyError):
        return {"ok": False, "block": block, "message": "The public list could not be reached. Check your internet connection and try again."}
    order = ["critical", "high", "medium", "low", "not rated"]
    flaws.sort(key=lambda item: order.index(item["level"]))
    return {"ok": True, "block": block, "flaws": flaws}
