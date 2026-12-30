"""Camera and microphone use by a watched app. Part of the OS layer.

Windows: reads the per app camera and microphone usage times Windows
keeps in the current user's registry (CapabilityAccessManager).
Linux: looks for camera and sound capture devices the process holds
open. An app that goes through PipeWire or PulseAudio is not seen,
because the sound server holds the device, not the app.
macOS: not covered. The system keeps that record locked.

Windows also keeps screen recording and location use in the same record.
Older ways of taking a screenshot leave no record there.

Keyboard capture and clipboard reads are not covered on any platform. COVERAGE is printed in every report so that is plain.
"""

import os
import re
import sys

DEVICES = ("camera", "microphone", "screen", "location")
STORE = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
FILETIME_EPOCH_OFFSET = 11644473600

if sys.platform.startswith("win"):
    COVERAGE = "Camera, microphone, screen recording and location use read from the Windows usage record. Older ways of taking a screenshot leave no record."
elif sys.platform == "darwin":
    COVERAGE = "Camera and microphone use is not covered on macOS."
else:
    COVERAGE = "Camera and microphone use read from devices the app holds open. Use through PipeWire or PulseAudio is not seen."
COVERAGE += " Keyboard capture and clipboard reads are not covered."


def filetime_to_epoch(value):
    """Windows FILETIME to epoch seconds. Zero stays zero."""
    return value / 10_000_000 - FILETIME_EPOCH_OFFSET if value else 0


def registry_key_matches(key_name, process_name):
    """Match a usage record key to a process name.

    Classic apps are keyed by path with # for each backslash. Store
    apps are keyed by package, such as Claude_abc123, and the package
    name is compared with the process name without its .exe ending.
    """
    wanted = process_name.lower()
    stem = wanted[:-4] if wanted.endswith(".exe") else wanted
    key = key_name.lower()
    if "#" in key:
        return key.rsplit("#", 1)[1] in (wanted, stem + ".exe")
    package = key.split("_", 1)[0]
    return package == stem or package.endswith("." + stem)


def used_since(start, stop, since):
    """True when a use began after since, or is still going on."""
    return bool(start) and (start >= since or stop == 0)


def windows_records(process_names):
    """Every camera and mic record Windows holds for these programs."""
    import winreg
    found = []

    def subkeys(path):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
                return [winreg.EnumKey(key, i) for i in range(winreg.QueryInfoKey(key)[0])]
        except OSError:
            return []

    for capability, device in (("webcam", "camera"), ("microphone", "microphone"), ("graphicsCaptureProgrammatic", "screen"), ("graphicsCaptureWithoutBorder", "screen"), ("location", "location")):
        base = STORE + "\\" + capability
        paths = [(name, base + "\\" + name) for name in subkeys(base) if name != "NonPackaged"]
        paths += [(name, base + "\\NonPackaged\\" + name) for name in subkeys(base + "\\NonPackaged")]
        for name, path in paths:
            if not any(registry_key_matches(name, process) for process in process_names):
                continue
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
                    start = filetime_to_epoch(winreg.QueryValueEx(key, "LastUsedTimeStart")[0])
                    stop = filetime_to_epoch(winreg.QueryValueEx(key, "LastUsedTimeStop")[0])
            except OSError:
                continue
            found.append((device, name.replace("#", "\\"), start, stop))
    return found


def read_windows(process_names, since):
    return [(device, name, start) for device, name, start, stop in windows_records(process_names) if used_since(start, stop, since)]


def summarise(records):
    """Turn usage records into one plain state for each device."""
    result = {}
    for device in DEVICES:
        mine = [(start, stop) for kind, _name, start, stop in records if kind == device and start]
        result[device] = {
            "covered": True,
            "in_use": any(stop == 0 for _start, stop in mine),
            "last_used": max([start for start, _stop in mine], default=None),
        }
    return result


def current_state(process_names, pids):
    """What the camera and mic are doing for this app right now."""
    if sys.platform.startswith("win"):
        state = summarise(windows_records(process_names))
        how = "Read from the record Windows keeps of which app uses it."
    elif sys.platform == "darwin":
        state = {name: {"covered": False, "in_use": False, "last_used": None} for name in DEVICES}
        how = "Mac keeps this record locked, so it cannot be shown."
    else:
        open_now = {device for device, _path, _start in read_linux(pids)}
        state = {name: {"covered": True, "in_use": name in open_now, "last_used": None} for name in ("camera", "microphone")}
        state.update({name: {"covered": False, "in_use": False, "last_used": None} for name in ("screen", "location")})
        how = "Checked by looking for the device among what the app holds open. Use through a sound server is not seen."
    for item in state.values():
        item["how"] = how if item["covered"] or sys.platform == "darwin" else "This system keeps no record of it."
    return state


def linux_device(path):
    if re.fullmatch(r"/dev/video\d+", path):
        return "camera"
    if re.fullmatch(r"/dev/snd/pcmC\d+D\d+c", path):
        return "microphone"
    return None


def read_linux(pids):
    found = []
    for pid in pids:
        folder = "/proc/" + str(pid) + "/fd"
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for name in names:
            try:
                path = os.readlink(folder + "/" + name)
            except OSError:
                continue
            device = linux_device(path)
            if device:
                found.append((device, path, 0))
    return found


class DeviceTracker:
    """Reports each device use once. One tracker per watch."""

    def __init__(self, since):
        self.since = since
        self.seen = set()
        self.uses = []

    def poll(self, read_process_list, pids, stamp, epoch):
        """Return a list of (event, flag) pairs for uses not seen before."""
        if sys.platform.startswith("win"):
            wanted = set(pids)
            names = {item["name"] for item in read_process_list() if item["pid"] in wanted}
            found = read_windows(names, self.since)
        elif sys.platform == "darwin":
            found = []
        else:
            found = read_linux(pids)
        new = []
        for use in found:
            if use in self.seen:
                continue
            self.seen.add(use)
            device, source, _start = use
            event = {"type": "device_use", "time": stamp, "epoch": epoch, "device": device, "source": source}
            self.uses.append(event)
            flag = {"kind": device + "_use", "detail": "The watched app used " + {"screen": "screen recording", "location": "your location"}.get(device, "the " + device) + ", seen through " + source, "time": stamp}
            new.append((event, flag))
        return new


def report_lines(data):
    if "device_coverage" not in data:
        return []
    uses = data.get("device_uses", [])
    lines = ["Camera and microphone uses: " + str(len(uses)), "Coverage note: " + data["device_coverage"]]
    lines += [use["device"] + " | " + use["source"] + " | first seen " + use["time"] for use in uses]
    return lines + [""]
