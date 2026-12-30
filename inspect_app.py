"""Static inspection tool for an installed desktop app folder.

Walks a folder, records every file with its relative path, size and
SHA-256 hash, estimates file entropy from the spread of byte values,
and flags files that look like encrypted or packed blobs.

Electron apps keep most of their files inside one archive, app.asar.
Every .asar archive found is opened in memory and each file inside it
is recorded and flagged by the same rules, under a path such as
resources/app.asar!/resources/module.bin. Nothing is unpacked to disk
and nothing is run.

Usage: python3 inspect_app.py FOLDER [OUTPUT_DIR]
Outputs default to an output folder next to this script.
"""

import hashlib
import json
import math
import struct
import sys
from collections import Counter
from pathlib import Path

BLOB_SUFFIXES = {".bin", ".dat", ".wasm"}
ENTROPY_THRESHOLD = 7.2
CHUNK_SIZE = 65536
# Names of modules already reported in public, with what was reported.
KNOWN_MODULES = {
    "umber-finch": "the device check module reported in Claude Desktop in December 2026",
}
MAX_ASAR_HEADER = 256 * 1024 * 1024


def stream_entropy_and_hash(handle, limit=None):
    """Read a stream, up to limit bytes, and return entropy, hash and size."""
    counts = Counter()
    hasher = hashlib.sha256()
    size = 0
    while limit is None or size < limit:
        want = CHUNK_SIZE if limit is None else min(CHUNK_SIZE, limit - size)
        chunk = handle.read(want)
        if not chunk:
            break
        size += len(chunk)
        hasher.update(chunk)
        counts.update(chunk)
    if size == 0:
        return 0.0, hasher.hexdigest(), 0
    entropy = 0.0
    for count in counts.values():
        share = count / size
        entropy -= share * math.log2(share)
    return entropy, hasher.hexdigest(), size


SAMPLE = 1024 * 1024


def sampled_entropy(handle, start, size):
    """Entropy from the start, middle and end of a large file. No hash."""
    counts, seen = Counter(), 0
    for offset in (0, (size - SAMPLE) // 2, size - SAMPLE):
        handle.seek(start + offset)
        chunk = handle.read(SAMPLE)
        counts.update(chunk)
        seen += len(chunk)
    return -sum(n / seen * math.log2(n / seen) for n in counts.values()) if seen else 0.0


def file_entropy_and_hash(path):
    with open(path, "rb") as handle:
        return stream_entropy_and_hash(handle)


def make_record(shown_path, suffix, entropy, digest, size):
    flagged = False
    reason = None
    if entropy >= ENTROPY_THRESHOLD and (suffix in BLOB_SUFFIXES or suffix == ""):
        flagged = True
        shown_suffix = suffix if suffix else "none"
        reason = (
            "high entropy "
            + format(entropy, ".2f")
            + " with opaque extension "
            + shown_suffix
        )
    for name, report in KNOWN_MODULES.items():
        if name in shown_path.lower():
            flagged = True
            reason = "name matches " + report + (", " + reason if reason else "")
    return {
        "path": shown_path,
        "size": size,
        "sha256": digest,
        "entropy": round(entropy, 4),
        "flagged": flagged,
        "flag_reason": reason,
    }


def inspect_file(path, root, quick=False):
    size = path.stat().st_size
    if quick and size > 4 * SAMPLE:
        with open(path, "rb") as handle:
            entropy, digest = sampled_entropy(handle, 0, size), ""
    else:
        entropy, digest, size = file_entropy_and_hash(path)
    return make_record(
        path.relative_to(root).as_posix(), path.suffix.lower(), entropy, digest, size
    )


def read_asar_header(handle):
    """Return the file tree and the data offset of an open asar archive.

    An asar file opens with four little endian 32 bit numbers, then a
    JSON file tree, then the file contents joined end to end.
    """
    prefix = handle.read(16)
    if len(prefix) != 16:
        raise ValueError("archive is too short")
    marker, header_size, _payload_size, json_size = struct.unpack("<4I", prefix)
    if marker != 4 or json_size > header_size or header_size > MAX_ASAR_HEADER:
        raise ValueError("not an asar header")
    raw = handle.read(json_size)
    if len(raw) != json_size:
        raise ValueError("archive header is cut short")
    tree = json.loads(raw.decode("utf-8"))
    if not isinstance(tree, dict) or not isinstance(tree.get("files"), dict):
        raise ValueError("archive header holds no file tree")
    return tree, 8 + header_size


def inspect_asar(path, shown_archive, not_read, quick=False, stopped=lambda: False):
    """Inspect every file inside one asar archive, without unpacking it.

    A file marked unpacked sits beside the archive on disk, so the
    folder walk already covers it. Links hold no content. An entry that
    cannot be read is added to not_read with the reason.
    """
    records = []
    archive_size = path.stat().st_size
    with open(path, "rb") as handle:
        tree, base = read_asar_header(handle)
        stack = [("", tree["files"])]
        while stack:
            parent, files = stack.pop()
            for name, node in files.items():
                inner = parent + name
                shown = shown_archive + "!/" + inner
                if not isinstance(node, dict):
                    not_read.append({"path": shown, "reason": "archive entry is malformed"})
                    continue
                if isinstance(node.get("files"), dict):
                    stack.append((inner + "/", node["files"]))
                    continue
                if node.get("unpacked") or "link" in node:
                    continue
                try:
                    offset = base + int(node["offset"])
                    size = int(node["size"])
                except (KeyError, TypeError, ValueError):
                    not_read.append({"path": shown, "reason": "archive entry is malformed"})
                    continue
                if size < 0 or offset < base or offset + size > archive_size:
                    not_read.append({"path": shown, "reason": "archive entry points outside the archive"})
                    continue
                if stopped():
                    return records
                if quick and size > 4 * SAMPLE:
                    entropy, digest, read_size = sampled_entropy(handle, offset, size), "", size
                else:
                    handle.seek(offset)
                    entropy, digest, read_size = stream_entropy_and_hash(handle, size)
                suffix = Path(name).suffix.lower()
                records.append(make_record(shown, suffix, entropy, digest, read_size))
    records.sort(key=lambda record: record["path"])
    return records


def inspect_folder(root):
    """Return (files on disk, files inside archives, items not read)."""
    on_disk = []
    in_archives = []
    not_read = []
    for path in sorted(root.rglob("*")):
        shown = path.relative_to(root).as_posix()
        try:
            if not path.is_file():
                continue
            on_disk.append(inspect_file(path, root))
        except OSError:
            not_read.append({"path": shown, "reason": "file could not be read"})
            continue
        if path.suffix.lower() == ".asar":
            try:
                in_archives.extend(inspect_asar(path, shown, not_read))
            except (OSError, ValueError, RecursionError) as error:
                not_read.append({"path": shown, "reason": "archive could not be opened: " + str(error)})
    return on_disk, in_archives, not_read


def write_outputs(root, on_disk, in_archives, not_read, output_dir):
    """Write inventory.json and report.txt into output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    inventory = {
        "target": str(root),
        "file_count": len(on_disk),
        "archive_file_count": len(in_archives),
        "total_size": sum(record["size"] for record in on_disk),
        "not_read": not_read,
        "files": on_disk + in_archives,
    }
    with open(output_dir / "inventory.json", "w", encoding="utf-8") as handle:
        json.dump(inventory, handle, indent=2)
    with open(output_dir / "report.txt", "w", encoding="utf-8") as handle:
        handle.write(build_report(root, on_disk, in_archives, not_read))


def build_report(target, on_disk, in_archives, not_read):
    total_size = sum(record["size"] for record in on_disk)
    records = on_disk + in_archives
    flagged = [record for record in records if record["flagged"]]
    largest = sorted(records, key=lambda record: record["size"], reverse=True)[:20]
    lines = []
    lines.append("Desktop App Inspection Report")
    lines.append("Target folder: " + str(target))
    lines.append("Total files: " + str(len(on_disk)))
    lines.append("Files inside asar archives: " + str(len(in_archives)))
    lines.append("Total size in bytes: " + str(total_size))
    lines.append("")
    lines.append("Flagged files: " + str(len(flagged)))
    for record in flagged:
        lines.append(
            record["path"]
            + " | size "
            + str(record["size"])
            + " | "
            + str(record["flag_reason"])
        )
    lines.append("")
    lines.append("Not read: " + str(len(not_read)))
    for item in not_read:
        lines.append(item["path"] + " | " + item["reason"])
    lines.append("")
    lines.append("Largest files, up to 20:")
    for record in largest:
        lines.append(record["path"] + " | size " + str(record["size"]))
    lines.append("")
    return "\n".join(lines)


def main(argv):
    if len(argv) == 2 and argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    if len(argv) not in (2, 3):
        print("Usage: python3 inspect_app.py FOLDER [OUTPUT_DIR]", file=sys.stderr)
        return 2
    root = Path(argv[1]).resolve()
    if not root.is_dir():
        print("Not a folder: " + str(root), file=sys.stderr)
        return 2
    on_disk, in_archives, not_read = inspect_folder(root)
    records = on_disk + in_archives
    if len(argv) == 3:
        output_dir = Path(argv[2]).resolve()
    else:
        output_dir = Path(__file__).resolve().parent / "output"
    write_outputs(root, on_disk, in_archives, not_read, output_dir)
    flagged = [record for record in records if record["flagged"]]
    print("Files recorded: " + str(len(on_disk)))
    print("Files inside asar archives: " + str(len(in_archives)))
    print("Flagged files: " + str(len(flagged)))
    for record in flagged:
        print("  " + record["path"] + " | " + str(record["size"]) + " bytes | " + record["flag_reason"])
    if not_read:
        print("Not read: " + str(len(not_read)) + ", listed in the report")
    print("Outputs written to: " + str(output_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
