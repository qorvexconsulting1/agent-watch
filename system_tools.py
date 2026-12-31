"""Full paths for the system's own commands, and private folders.

Windows looks in the current folder before its own when a command is given
by name only, so a planted powershell.exe could be run in its place. Here
each command is named by its full path in the system folder.
"""

import ctypes
import os
import sys
from pathlib import Path

WINDOWS = sys.platform.startswith("win")


def system_folder():
    text = ctypes.create_unicode_buffer(260)
    ctypes.windll.kernel32.GetSystemDirectoryW(text, 260)
    return Path(text.value)


def windows_folder():
    """Where explorer.exe sits, one step above the system folder."""
    return system_folder().parent


def tool(name):
    if WINDOWS:
        base = system_folder()
        return str(base / "WindowsPowerShell" / "v1.0" / "powershell.exe") if name == "powershell" else str(base / (name + ".exe"))
    for folder in ("/bin", "/usr/bin", "/usr/sbin", "/sbin"):
        if os.path.isfile(folder + "/" + name):
            return folder + "/" + name
    return name


def private_folder(path):
    """Make a folder only this user can open. Windows already does so in the home folder."""
    path.mkdir(parents=True, exist_ok=True)
    if not WINDOWS:
        os.chmod(path, 0o700)
    return path


def runs_as_admin(pid):
    """True or false, or None when the system does not say."""
    if not WINDOWS:
        try:
            if sys.platform == "darwin":
                import subprocess
                text = subprocess.run([tool("ps"), "-o", "uid=", "-p", str(pid)], capture_output=True, text=True, timeout=5).stdout.strip()
                return int(text) == 0 if text.isdigit() else None
            return os.stat("/proc/" + str(pid)).st_uid == 0
        except (OSError, ValueError):
            return None
    kernel, security = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("advapi32", use_last_error=True)
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    security.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
    security.GetTokenInformation.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
    process = kernel.OpenProcess(0x1000, False, pid)  # limited query
    if not process:
        return None
    token = ctypes.c_void_p()
    try:
        if not security.OpenProcessToken(process, 0x0008, ctypes.byref(token)):
            # An ordinary program may not look into an elevated one.
            return True if ctypes.get_last_error() == 5 else None
        raised, size = ctypes.c_uint32(), ctypes.c_uint32()
        ok = security.GetTokenInformation(token, 20, ctypes.byref(raised), 4, ctypes.byref(size))
        return bool(raised.value) if ok else None
    finally:
        if token:
            kernel.CloseHandle(token)
        kernel.CloseHandle(process)
