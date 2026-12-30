"""The real icon of each app, read from the copy installed on this computer.

Agent Watch ships no other company's logo. It asks the system for the icon
inside the app's own program, the way a taskbar does, and remembers it so
the icon still shows when the app is closed. An app that is not installed
gets a plain letter.
"""

import base64
import json
import plistlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import app_inside
from system_tools import tool

# Reads the 64 pixel icon of each program, falling back to the small one.
# Paths arrive on standard input as JSON, so no path is ever run as code.
WINDOWS_ICONS = r"""
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$want = [Console]::In.ReadToEnd() | ConvertFrom-Json
Add-Type -AssemblyName System.Drawing
Add-Type -Namespace Aw -Name Ic -MemberDefinition '[DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern uint PrivateExtractIcons(string f,int i,int w,int h,IntPtr[] p,uint[] d,uint n,uint l); [DllImport("user32.dll")] public static extern bool DestroyIcon(IntPtr h);'
$paths = @{}
foreach ($p in $want.paths) { $paths[[IO.Path]::GetFileName($p).ToLower()] = $p }
$shell = New-Object -ComObject WScript.Shell
foreach ($dir in "$env:APPDATA\Microsoft\Windows\Start Menu","$env:ProgramData\Microsoft\Windows\Start Menu") {
  Get-ChildItem $dir -Recurse -Filter *.lnk -ErrorAction SilentlyContinue | ForEach-Object {
    $t = $shell.CreateShortcut($_.FullName).TargetPath
    if ($t) { $n = [IO.Path]::GetFileName($t).ToLower(); if (($want.names -contains $n) -and -not $paths.ContainsKey($n)) { $paths[$n] = $t } }
  }
}
# Store apps are not in the Start menu folder. Their picture sits in their package.
$store = @{}
$left = @($want.names | Where-Object { -not $paths.ContainsKey($_) })
if ($left.Count) {
  foreach ($pkg in Get-AppxPackage) {
    try {
      $m = Get-AppxPackageManifest $pkg
      foreach ($app in @($m.Package.Applications.Application)) {
        if (-not $app.Executable) { continue }
        $n = [IO.Path]::GetFileName($app.Executable).ToLower()
        if ($left -notcontains $n -or $store.ContainsKey($n)) { continue }
        $logo = [string]$app.VisualElements.Square44x44Logo
        if (-not $logo) { continue }
        $base = Join-Path $pkg.InstallLocation $logo
        $stem = [IO.Path]::GetFileNameWithoutExtension($base)
        $best = Get-ChildItem ([IO.Path]::GetDirectoryName($base)) -Filter ($stem + '*.png') -ErrorAction Stop | Where-Object { $_.Name -notmatch 'contrast' -and $_.Length -lt 300000 } | Sort-Object Length -Descending | Select-Object -First 1
        if ($best) { $store[$n] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($best.FullName)) }
      }
    } catch {}
  }
}
$out = @{}
foreach ($n in $store.Keys) { $out[$n] = $store[$n] }
foreach ($n in $paths.Keys) {
  try {
    $h = New-Object IntPtr[] 1; $d = New-Object uint32[] 1
    if ([Aw.Ic]::PrivateExtractIcons($paths[$n],0,64,64,$h,$d,1,0) -ge 1 -and $h[0] -ne [IntPtr]::Zero) { $icon = [Drawing.Icon]::FromHandle($h[0]) }
    else { $icon = [Drawing.Icon]::ExtractAssociatedIcon($paths[$n]) }
    $m = New-Object IO.MemoryStream; $icon.ToBitmap().Save($m,[Drawing.Imaging.ImageFormat]::Png)
    $out[$n] = [Convert]::ToBase64String($m.ToArray())
    if ($h[0] -ne [IntPtr]::Zero) { [void][Aw.Ic]::DestroyIcon($h[0]) }
  } catch {}
}
$out | ConvertTo-Json -Compress
"""


def windows_icons(paths, names):
    try:
        done = subprocess.run([tool("powershell"), "-NoProfile", "-Command", WINDOWS_ICONS], input=json.dumps({"paths": paths, "names": names}),
                              capture_output=True, text=True, encoding="utf-8", timeout=60, creationflags=0x08000000)
        found = json.loads(done.stdout or "{}")
    except (OSError, subprocess.SubprocessError, ValueError):
        return {}
    return {name: base64.b64decode(data) for name, data in found.items()}


def mac_icon(bundle):
    try:
        info = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())
        name = str(info.get("CFBundleIconFile") or "")
        source = bundle / "Contents/Resources" / (name if name.endswith(".icns") else name + ".icns")
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "icon.png"
            subprocess.run([tool("sips"), "-s", "format", "png", "-Z", "64", str(source), "--out", str(target)], capture_output=True, timeout=20, check=True)
            return target.read_bytes()
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def linux_icon(program):
    try:
        for item in sorted(Path(program).parent.iterdir()):
            if re.fullmatch(r"(product_logo|icon|logo)[\w-]*\.png", item.name) and item.stat().st_size < 300000:
                return item.read_bytes()
    except OSError:
        pass
    return None


def read_icons(processes, table):
    """Icons as PNG bytes, keyed by process name in lower case."""
    wanted = {name.lower(): name for name in processes if name}
    running = {item["name"].lower(): item["path"] for item in table.values() if item["path"] and item["name"].lower() in wanted}
    if sys.platform.startswith("win"):
        return windows_icons(list(running.values()), list(wanted))
    found = {}
    for key, name in wanted.items():
        if sys.platform == "darwin":
            bundle = app_inside.app_folder(running.get(key, ""))
            for candidate in (bundle, Path("/Applications") / (name + ".app"), Path.home() / "Applications" / (name + ".app")):
                if candidate is not None and candidate.suffix == ".app" and candidate.is_dir():
                    found[key] = mac_icon(candidate)
                    break
        elif key in running:
            found[key] = linux_icon(running[key])
    return {key: data for key, data in found.items() if data}


class IconStore:
    """Remembers icons in the Agent Watch folder."""

    def __init__(self, path):
        self.path = path

    def load(self):
        try:
            saved = json.loads(self.path.read_text(encoding="utf-8"))
            return {str(k): str(v) for k, v in saved.items()}
        except (OSError, ValueError, AttributeError):
            return {}

    def refresh(self, processes):
        saved = self.load()
        for name, data in read_icons(processes, app_inside.process_table()).items():
            if data.startswith(b"\x89PNG"):
                saved[name] = base64.b64encode(data).decode("ascii")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(saved), encoding="utf-8")
        except OSError:
            pass
        return saved
