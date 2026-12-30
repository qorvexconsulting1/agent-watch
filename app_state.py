"""Whether an app is really open, only running unseen, or not running.

A program can keep running after its window is closed, and two programs can
share a name. So this looks for a window on the screen, tells the programs
apart by where they sit, and counts the live connections of each.
"""

import ctypes
import re
import sys
import threading
import time

WINDOWS = sys.platform.startswith("win")
# Places where command line tools live. Desktop apps are not installed there.
TOOL_PLACE = re.compile(r"\\\.local\\bin\\|\\npm\\|\\node_modules\\|\\claude-code\\|\\winget\\|\\scoop\\|\\chocolatey\\|\\\.claude\\", re.I)
_commands = {}
_lock = threading.Lock()


def _kernel():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
    return kernel


def program_path(pid):
    """Full path of a running program on Windows, or empty when it is not told."""
    kernel = _kernel()
    handle = kernel.OpenProcess(0x1000, False, pid)
    if not handle:
        return ""
    try:
        text, size = ctypes.create_unicode_buffer(32768), ctypes.c_uint32(32768)
        return text.value if kernel.QueryFullProcessImageNameW(handle, 0, text, ctypes.byref(size)) else ""
    finally:
        kernel.CloseHandle(handle)


def window_pids():
    """Programs with a visible, titled window. A minimised window counts, a hidden one does not."""
    user = ctypes.WinDLL("user32", use_last_error=True)
    found = set()
    kind = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
    user.IsWindowVisible.argtypes = user.GetWindowTextLengthW.argtypes = [ctypes.c_void_p]
    user.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    user.EnumWindows.argtypes = [kind, ctypes.c_void_p]
    try:
        cloaked = ctypes.WinDLL("dwmapi").DwmGetWindowAttribute
        cloaked.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32]
    except OSError:
        cloaked = None

    def look(window, _):
        if user.IsWindowVisible(window) and user.GetWindowTextLengthW(window):
            hidden = ctypes.c_uint32()
            if cloaked:  # Store apps keep a closed window around, marked as cloaked
                cloaked(window, 14, ctypes.byref(hidden), 4)
            if not hidden.value:
                pid = ctypes.c_uint32()
                user.GetWindowThreadProcessId(window, ctypes.byref(pid))
                found.add(pid.value)
        return 1

    user.EnumWindows(kind(look), None)
    return found


def runs_gemini(pid):
    """Gemini CLI is one of many tools that run inside node.exe. Only its command tells."""
    with _lock:
        known = _commands.get(pid)
    if known and time.monotonic() - known[0] < 60:
        return known[1]
    import app_inside
    table = app_inside.process_table()
    now = time.monotonic()
    with _lock:
        _commands.clear()
        for number, item in table.items():
            if item["name"].lower() == "node.exe":
                _commands[number] = (now, bool(re.search(r"gemini(-cli)?([\\/\s\"']|\.js|$)", item["command"], re.I)))
        return _commands.setdefault(pid, (now, False))[1]


def keep(target, pid, path=None):
    """True when this process really is the app the target stands for."""
    if target == "node.exe":
        return runs_gemini(pid)
    if target in ("Claude.exe", "claude.exe"):
        place = program_path(pid) if path is None else path
        tool = bool(TOOL_PLACE.search(place))
        return tool if target == "claude.exe" else not tool
    return True


def sharpen(mod):
    """Make the Windows watcher tell programs with the same name apart."""
    if WINDOWS and not hasattr(mod, "resolve_by_name"):
        mod.resolve_by_name = mod.resolve_target
        mod.resolve_target = lambda target: [pid for pid in mod.resolve_by_name(target) if target.isdigit() or keep(target, pid)]
    return mod


def live_connections(mod, pids):
    if sys.platform == "darwin" and pids:
        pids = [",".join(str(pid) for pid in pids)]  # one question for all of them
    count = 0
    for pid in pids:
        for conn in mod.read_connections_for_pid(pid):
            if conn["state"] == "ESTABLISHED" and mod.is_remote(conn) and not conn["remote_address"].startswith("127.") and conn["remote_address"] != "::1":
                count += 1
    return count


def states(mod, targets):
    """For each target: running, window (true, false or None when not known) and live connections."""
    windows = window_pids() if WINDOWS else None
    result = {}
    for target in targets:
        pids = mod.resolve_target(target)
        result[target] = {"running": bool(pids), "window": None if windows is None else bool(set(pids) & windows), "live": live_connections(mod, pids)}
    return result
