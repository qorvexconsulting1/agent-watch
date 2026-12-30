"""Turns one recorded watch into answers a person can use.

Each check asks a plain question and answers it only from the record. A
check says "check" when something deserves a look, "clear" when the record
shows nothing, "info" for plain facts, and "unknown" when this computer
cannot tell. It never says an app is safe, because a watch covers only the
minutes it ran.
"""

import json
import re
import time

# Whose service a name belongs to, by the end of the name.
OWNERS = {
    "anthropic.com": "Anthropic", "claude.ai": "Anthropic", "claude.com": "Anthropic", "claudeusercontent.com": "Anthropic",
    "openai.com": "OpenAI", "chatgpt.com": "OpenAI", "oaistatic.com": "OpenAI", "oaiusercontent.com": "OpenAI",
    "cursor.sh": "Cursor", "cursor.com": "Cursor", "windsurf.com": "Windsurf", "codeium.com": "Windsurf",
    "perplexity.ai": "Perplexity", "x.ai": "xAI", "grok.com": "xAI",
    "google.com": "Google", "googleapis.com": "Google", "gstatic.com": "Google", "1e100.net": "Google", "googleusercontent.com": "Google",
    "microsoft.com": "Microsoft", "windows.com": "Microsoft", "office.com": "Microsoft", "live.com": "Microsoft", "azureedge.net": "Microsoft",
    "visualstudio.com": "Microsoft", "vscode-cdn.net": "Microsoft", "msftconnecttest.com": "Microsoft",
    "github.com": "GitHub", "githubusercontent.com": "GitHub", "githubcopilot.com": "GitHub", "npmjs.org": "npm",
    "cloudflare.com": "Cloudflare", "amazonaws.com": "Amazon Web Services", "cloudfront.net": "Amazon Web Services",
    "sentry.io": "Sentry (crash reports)", "sentry-cdn.com": "Sentry (crash reports)", "datadoghq.com": "Datadog (usage reports)", "segment.io": "Segment (usage reports)",
    "statsig.com": "Statsig (usage reports)", "intercom.io": "Intercom (support chat)", "apple.com": "Apple",
}
COMMAND_TOOLS = {
    "powershell": "PowerShell", "pwsh": "PowerShell", "cmd": "Command Prompt", "bash": "a command shell", "sh": "a command shell",
    "zsh": "a command shell", "wscript": "Windows Script Host", "cscript": "Windows Script Host", "python": "Python", "python3": "Python", "node": "Node.js",
}
PERSONAL = {"documents": "Documents", "desktop": "Desktop", "downloads": "Downloads", "pictures": "Pictures", "videos": "Videos", "movies": "Movies", "onedrive": "OneDrive"}


def owner_of(name):
    parts = (name or "").lower().split(".")
    for i in range(len(parts) - 1):
        if ".".join(parts[i:]) in OWNERS:
            return OWNERS[".".join(parts[i:])]
    return None


def is_local(address):
    return address == "::1" or address.startswith("127.")


def join(words):
    words = list(words)
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


def count(n, one, many=None):
    return str(n) + " " + (one if n == 1 else many or one + "s")


def personal_folder(path):
    parts = [part.lower() for part in re.split(r"[\\/]", path) if part]
    if "appdata" in parts or "library" in parts:
        return None
    return next((PERSONAL[part] for part in parts[:-1] if part in PERSONAL), None)


def device_check(data, device, app):
    state = (data.get("devices") or {}).get(device)
    used = [use for use in data.get("device_uses", []) if use["device"] == device]
    row = {"id": device, "question": "Did it use my " + device + "?"}
    if used:
        return {**row, "tone": "check", "answer": "Yes", "detail": "First seen at " + used[0]["time"][11:16] + ". If you did not start a call or a recording, find out why."}
    if not state or not state.get("covered"):
        return {**row, "tone": "unknown", "answer": "Can't tell", "detail": (state or {}).get("how") or "This was not checked."}
    return {**row, "tone": "clear", "answer": "No", "detail": app + " did not use it during this watch."}


def network_check(data, maker, app):
    remotes = [r for r in data.get("distinct_remotes", []) if not is_local(r["remote_address"])]
    row = {"id": "network", "question": "Who did it talk to?"}
    if not remotes:
        return {**row, "tone": "clear", "answer": "Nobody outside this computer", "detail": "No outside connection was seen."}, []
    groups, unnamed, strange = {}, [], []
    for remote in remotes:
        name = remote.get("name")
        owner = owner_of(name)
        if owner:
            groups.setdefault(owner, set()).add(name)
        elif name:
            strange.append(name)
        else:
            unnamed.append(remote["remote_address"])
    items = [{"name": owner + (", its maker" if owner == maker else ""), "detail": ", ".join(sorted(names)), "tone": "info"}
             for owner, names in sorted(groups.items(), key=lambda pair: pair[0] != maker)]
    items += [{"name": name, "detail": "We don't know who runs this one", "tone": "check"} for name in sorted(set(strange))]
    items += [{"name": address, "detail": "An address with no name on this computer", "tone": "check"} for address in sorted(set(unnamed))]
    odd = len(set(strange)) + len(set(unnamed))
    known = count(len(groups), "company", "companies") if groups else ""
    if odd:
        answer = (known + " we know, " if known else "") + str(odd) + " we don't"
        detail = "We can't say who runs " + ("one address." if odd == 1 else str(odd) + " addresses.") + " That can be ordinary, but it is worth a look."
    else:
        answer, detail = known + " we know", join(sorted(groups, key=lambda owner: owner != maker)) + "."
    return {**row, "tone": "check" if odd else "clear", "answer": answer, "detail": detail + ("" if (data.get("traffic") or {}).get("on") else " What was sent was not read."), "items": items}, sorted(set(strange))


def size(n):
    n, unit = float(n or 0), 0
    while n >= 1000 and unit < 4:
        n, unit = n / 1000, unit + 1
    return (format(n, ".1f") if unit and n < 10 else str(round(n))) + " " + ("bytes", "KB", "MB", "GB", "TB")[unit]


def storage_check(data, app):
    state = data.get("storage")
    program = (data.get("inside") or {}).get("size") if (data.get("inside") or {}).get("ok") else None
    row = {"id": "storage", "question": "How much storage does it use?"}
    if not state or (program is None and not state.get("folders")):
        return {**row, "tone": "unknown", "answer": "Can't tell", "detail": "The app's own folders were not found."}
    total = (program or 0) + state["size"]
    detail = ("The app itself is " + size(program) + ". " if program else "") + ("The data it keeps about you and your work is " + size(state["size"]) + ("" if state["complete"] else " or more") + "." if state["folders"] else "No data folder with its name was found.")
    grew = state.get("grew")
    if grew:
        detail += " It " + ("grew" if grew > 0 else "shrank") + " by " + size(abs(grew)) + " during this watch."
    items = [{"name": item["path"], "detail": size(item["size"]) + ", " + count(item["files"], "file"), "tone": "info"} for item in state["folders"]]
    big = bool(grew and grew > 500e6)
    return {**row, "tone": "check" if big else "info", "answer": size(total) + ("" if state["complete"] else " or more"), "detail": detail, "items": items}


def screen_check(data, app):
    names = {"screen": "your screen", "location": "your location"}
    used = sorted({names[use["device"]] for use in data.get("device_uses", []) if use["device"] in names})
    state = (data.get("devices") or {}).get("screen")
    row = {"id": "screen", "question": "Did it record my screen or location?"}
    if used:
        return {**row, "tone": "check", "answer": "Yes, " + join(used), "detail": "Seen during this watch. If you did not ask for it, find out why."}
    if not state or not state.get("covered"):
        return {**row, "tone": "unknown", "answer": "Can't tell", "detail": (state or {}).get("how") or "This was not checked."}
    return {**row, "tone": "clear", "answer": "None recorded", "detail": "Windows has no record of it during this watch. Older ways of taking a screenshot leave no record."}


def background_check(data, app):
    start, doors = data.get("startup"), data.get("doors") or []
    row = {"id": "background", "question": "Does it stay around?"}
    if data.get("as_admin"):
        return {**row, "tone": "check", "answer": "It runs with admin rights", "detail": "It can change anything on this computer. Close it and open it the normal way, not as administrator."}
    if start is None:
        return {**row, "tone": "unknown", "answer": "Can't tell", "detail": "This was not checked."}
    outside = [door for door in doors if door["outside"]]
    parts = [app + " starts with your computer." if start["on"] else "It is not in the startup list."]
    if doors:
        parts.append("It waits for other programs to connect on " + count(len(doors), "port") + (". " + ("One" if len(outside) == 1 else str(len(outside))) + " can be reached from your network." if outside else ", from this computer only."))
    items = [{"name": name, "detail": "Starts with your computer", "tone": "info"} for name in start["entries"]]
    items += [{"name": "Port " + str(door["port"]), "detail": "Open to your network" if door["outside"] else "This computer only", "tone": "check" if door["outside"] else "info"} for door in doors]
    answer = "Starts by itself" if start["on"] else "Only when you open it"
    return {**row, "tone": "check" if outside else "info" if start["on"] or doors else "clear", "answer": answer + (", with an open door" if outside else ""), "detail": " ".join(parts), "items": items}


def traffic_check(data, app):
    """Only when the user turned reading on."""
    traffic = data.get("traffic") or {}
    if not traffic.get("on"):
        return None
    t, row = traffic["totals"], {"id": "traffic", "question": "What did it send?"}
    odd = [item for item in traffic["secrets"] if item["odd"]]
    total = sum(n for kind, n in traffic["kinds"].items() if kind not in ("answer", "unread"))
    items = [{"name": item["kind"][0].upper() + item["kind"][1:] + " sent to " + item["host"], "detail": item["why"], "tone": "check" if item["odd"] else "info"} for item in sorted(traffic["secrets"], key=lambda i: not i["odd"])]
    items += [{"name": item["host"], "detail": item["why"], "tone": "info"} for item in traffic["not_read"]]
    if not total:
        return {**row, "tone": "unknown", "answer": "It could not be read", "detail": app + " did not let its traffic be read, or it sent nothing.", "items": items}
    detail = []
    if t["messages"]:
        detail.append(count(t["messages"], "message") + " to the AI, " + ("about " if t["estimated"] else "") + format(t["tokens_in"], ",") + " tokens sent and " + format(t["tokens_out"], ",") + " received.")
    if t["usage_reports"]:
        detail.append(count(t["usage_reports"], "usage report") + " sent" + (" to " + join(t["usage_companies"]) if t["usage_companies"] else "") + ("" if not t["background"] else ", " + str(t["background"]) + " while you were not chatting") + ".")
    if t["files"]:
        detail.append(count(len(t["files"]), "file") + " uploaded.")
    if traffic["not_read"]:
        detail.append(count(len(traffic["not_read"]), "place") + " could not be read.")
    if odd:
        answer = "A key went somewhere unexpected" if len(odd) == 1 else str(len(odd)) + " keys went somewhere unexpected"
    else:
        answer = count(total, "message") + " read"
    return {**row, "tone": "check" if odd else "info", "answer": answer, "detail": " ".join(detail) or "Nothing was sent to an AI.", "items": items[:40]}


def program_check(data, app):
    started = [e["name"] for e in data.get("events", []) if e.get("type") == "process_started" and e.get("role") == "Program it started"]
    started += [p["name"] for p in data.get("processes", []) if p.get("role") == "Program it started"]
    names = sorted(set(started))
    tools = sorted({COMMAND_TOOLS[n.lower().removesuffix(".exe")] for n in names if n.lower().removesuffix(".exe") in COMMAND_TOOLS})
    row = {"id": "programs", "question": "Did it run anything else?"}
    if not names:
        return {**row, "tone": "clear", "answer": "No", "detail": "It only ran its own programs."}, names
    items = [{"name": name, "detail": "Can run commands on your computer" if name.lower().removesuffix(".exe") in COMMAND_TOOLS else "Started by " + app,
              "tone": "check" if name.lower().removesuffix(".exe") in COMMAND_TOOLS else "info"} for name in names]
    if tools:
        return {**row, "tone": "check", "answer": "Yes, " + join(tools), "detail": "That can run commands on your computer. It is normal if you asked for a task that needs it.", "items": items}, names
    return {**row, "tone": "info", "answer": "Yes, " + count(len(names), "program"), "detail": join(names[:4]) + ".", "items": items}, names


def file_check(data):
    folder = data.get("folder") or ""
    places, removed, all_paths = {}, set(), set()
    for change in data.get("file_changes", []):
        path = folder + "/" + change["path"] if folder else change["path"]
        all_paths.add(path)
        place = personal_folder(path)
        if place:
            places.setdefault(place, {})[path] = change["kind"]
            if change["kind"] == "removed":
                removed.add(path)
    row = {"id": "files", "question": "Did my own files change?"}
    note = " Any program could have done it, so check that you recognise them."
    if not places:
        detail = "Nothing changed in Documents, Desktop, Downloads or Pictures."
        if all_paths:
            detail += " " + count(len(all_paths), "file") + " changed elsewhere, mostly normal background work."
        return {**row, "tone": "clear", "answer": "No", "detail": detail}
    total = sum(len(paths) for paths in places.values())
    words = {"new": "New", "changed": "Changed", "touched": "Opened or touched", "removed": "Deleted"}
    items = [{"name": re.split(r"[\\/]", path)[-1], "detail": words.get(kind, kind) + " in " + place, "tone": "check" if kind == "removed" else "info"}
             for place, paths in places.items() for path, kind in paths.items()]
    items.sort(key=lambda item: item["tone"] != "check")
    answer = "Yes, " + count(total, "file") + (", " + str(len(removed)) + " deleted" if removed else "")
    return {**row, "tone": "check" if removed else "info", "answer": answer, "detail": "In " + join(sorted(places)) + "." + note, "items": items[:40]}


def inside_check(data):
    inside = data.get("inside") or {}
    row = {"id": "inside", "question": "Is anything hidden inside it?"}
    if not inside.get("ok"):
        return {**row, "tone": "unknown", "answer": "Can't tell", "detail": inside.get("reason") or "The app was not opened."}
    known = [item for item in inside.get("flagged", []) if "name matches" in (item.get("reason") or "")]
    items = [{"name": item["path"], "detail": item["reason"], "tone": "check"} for item in inside.get("flagged", [])]
    if known:
        return {**row, "tone": "check", "answer": "Yes, a known module", "detail": "It contains a file with the name of a module already reported in public.", "items": items}
    if inside.get("flagged_count"):
        n = inside["flagged_count"]
        return {**row, "tone": "info", "answer": count(n, "sealed file"), "detail": "Out of " + format(inside["files"] + inside["inside"], ",") + ". Their contents are scrambled and the name does not say why. Many apps ship a few.", "items": items}
    return {**row, "tone": "clear", "answer": "Nothing stood out", "detail": format(inside["files"] + inside["inside"], ",") + " files opened. None looked sealed without a clear name."}


def compare(data, strange, programs, history):
    """What is new against earlier watches of the same app."""
    earlier = [item for item in history if item.get("target") == data["target"]]
    now = {"names": sorted({r["name"] for r in data.get("distinct_remotes", []) if r.get("name")}), "programs": programs,
           "inside": [(data.get("inside") or {}).get("files"), (data.get("inside") or {}).get("size")]}
    if not earlier:
        return {"first": True, "items": []}, now
    seen_names = {name for item in earlier for name in item.get("names", [])}
    seen_programs = {name for item in earlier for name in item.get("programs", [])}
    items = [{"name": name, "detail": "New address" + (", run by " + owner_of(name) if owner_of(name) else ", owner not known"), "tone": "info" if owner_of(name) else "check"}
             for name in now["names"] if name not in seen_names]
    items += [{"name": name, "detail": "New program it started", "tone": "check"} for name in programs if name not in seen_programs]
    before = earlier[-1].get("inside") or [None, None]
    if now["inside"][0] and before[0] and list(now["inside"]) != list(before):
        items.append({"name": "The app itself changed", "detail": "Its files are different from last time, usually an update", "tone": "info"})
    return {"first": False, "since": earlier[-1].get("when"), "watches": len(earlier), "items": items}, now


def advice(checks, app):
    by_id = {check["id"]: check for check in checks}
    steps = []
    if by_id.get("traffic", {}).get("tone") == "check":
        steps.append("Look under \"What did it send?\". If a key of yours went out in text, replace that key with a new one where you got it.")
    if by_id["screen"]["tone"] == "check":
        steps.append("If you did not ask " + app + " to look at your screen or location, turn that off in your system's privacy settings.")
    if by_id["storage"]["tone"] == "check":
        steps.append("The app's data grew fast. Look at its folders under \"How much storage does it use?\".")
    if by_id["background"]["tone"] == "check":
        steps.append("Other computers on your network can reach a port " + app + " opened. Look in its settings for a server or sharing option you don't need.")
    if by_id["camera"]["tone"] == "check" or by_id["microphone"]["tone"] == "check":
        steps.append("If you did not start a call, turn off camera and microphone access for " + app + " in your system's privacy settings.")
    if by_id["network"]["tone"] == "check":
        steps.append("Look up the unknown addresses under \"Who did it talk to?\" and ask the maker about any you can't place.")
    if by_id["programs"]["tone"] == "check":
        steps.append("Think back to what you asked " + app + " to do. If nothing needed a command, check its permissions.")
    if by_id["files"]["tone"] == "check":
        steps.append("Check your recycle bin for the deleted files and restore any you need.")
    if by_id["inside"]["tone"] == "check":
        steps.append("Update " + app + " to the newest version, then watch it again.")
    if not steps:
        steps.append("Nothing to do now. Watch it again after its next update, and the report will show what changed.")
    return steps


def build(data, maker="", history=()):
    app = data.get("app") or data["target"]
    network, strange = network_check(data, maker, app)
    programs, names = program_check(data, app)
    checks = [item for item in (traffic_check(data, app), network, storage_check(data, app), file_check(data), device_check(data, "camera", app), device_check(data, "microphone", app), screen_check(data, app), programs, background_check(data, app), inside_check(data)) if item]
    new, now = compare(data, strange, names, history)
    look = [check for check in checks if check["tone"] == "check"]
    return {"app": app, "look": len(look),
            "headline": "Nothing stood out" if not look else count(len(look), "thing") + " worth checking",
            "checks": checks, "new": new, "next": advice(checks, app)}, now


def add_summary(data, maker, path):
    """Put the summary into a finished record and remember this watch."""
    try:
        history = json.loads(path.read_text(encoding="utf-8"))
        history = history if isinstance(history, list) else []
    except (OSError, ValueError):
        history = []
    summary, now = build(data, maker, history)
    data["summary"] = summary
    history.append({"target": data["target"], "when": time.strftime("%Y-%m-%d"), **now})
    path.write_text(json.dumps(history[-200:]), encoding="utf-8")


def as_text(summary):
    lines = [summary["app"] + ": " + summary["headline"].lower(), ""]
    lines += [check["question"] + " " + check["answer"] + ". " + check["detail"] for check in summary["checks"]]
    return "\n".join(lines + ["", "What you can do:"] + ["- " + step for step in summary["next"]] + ["", "Technical record", ""])
