"""Writes the licence text of every installed Python part into one file, for the packaged app."""
import re
import sys
from importlib import metadata
from pathlib import Path

BUILD_ONLY = {"pip", "setuptools", "wheel", "pyinstaller", "pyinstaller-hooks-contrib", "pillow", "pip-audit", "altgraph", "macholib", "pefile"}
parts, bare = {}, []
for item in metadata.distributions():
    name = item.metadata["Name"]
    if not name or name.lower() in BUILD_ONLY:
        continue
    texts = []
    for path in item.files or []:
        if re.search(r"(licen[cs]e|copying|notice)", path.name, re.I) and path.suffix.lower() in ("", ".txt", ".md", ".rst", ".mit", ".apache", ".bsd", ".lesser"):
            try:
                texts.append(Path(item.locate_file(path)).read_text(encoding="utf-8", errors="replace").strip())
            except OSError:
                continue
    kind = item.metadata.get("License-Expression") or "; ".join(c.split(" :: ")[-1] for c in item.metadata.get_all("Classifier") or [] if c.startswith("License")) or (item.metadata.get("License") or "").strip().split("\n")[0][:100]
    links = item.metadata.get_all("Project-URL") or []
    if not texts:
        bare.append(name)
    parts[name.lower()] = name + " " + item.version + "\nLicence: " + (kind or "see its project page") + "\n" + (item.metadata.get("Home-page") or (links[0].split(",")[-1].strip() if links else "https://pypi.org/project/" + name)) + "\n\n" + "\n\n".join(dict.fromkeys(texts))
python = Path(sys.base_prefix) / ("LICENSE.txt" if sys.platform.startswith("win") else "lib/python" + ".".join(map(str, sys.version_info[:2])) + "/LICENSE.txt")
if python.is_file():
    parts["python"] = "Python " + sys.version.split()[0] + "\nhttps://www.python.org\n\n" + python.read_text(encoding="utf-8", errors="replace")
Path("THIRD-PARTY-LICENCES.txt").write_text("Agent Watch includes these parts, unchanged.\n\n" + ("\n\n" + "=" * 70 + "\n\n").join(parts[name] for name in sorted(parts)), encoding="utf-8")
print(len(parts), "parts. No licence file inside:", ", ".join(sorted(bare)) or "none")
