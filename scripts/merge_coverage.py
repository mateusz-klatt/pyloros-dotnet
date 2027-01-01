"""Combine Coverlet OpenCover reports from Linux, macOS and Windows for one CI revision.

The workflow must select all artifacts from the same commit. OpenCover's
module hash is a per-run GUID, so compare the instrumented code instead.
"""

import argparse
from collections import Counter
from pathlib import Path
import re
import xml.etree.ElementTree as ET


def one(node, path):
    (child,) = node.findall(path)
    return child


def number(node, key):
    value = node.attrib[key]
    if not re.fullmatch(r"0|[1-9][0-9]{0,9}", value) or int(value) > 2**31 - 1:
        raise ValueError(f"invalid {node.tag} {key}")
    return int(value)


def map_files(module, repo, windows):
    files = {}
    prefixes = set()
    for entry in one(module, "Files"):
        uid = number(entry, "uid")
        path = entry.attrib["fullPath"].replace("\\", "/")
        root = re.match(r"[A-Za-z]:/" if windows else "/", path)
        if not root or entry.tag != "File" or not uid or uid in files:
            raise ValueError("invalid or duplicate source entry")
        parts = path[root.end():].split("/")
        if any(p in {"", ".", ".."} or ":" in p for p in parts) or path.count("/src/Pyloros/") != 1:
            raise ValueError("unexpected source path")
        prefix, relative = path.split("/src/Pyloros/")
        prefixes.add(prefix)
        local = repo / "src/Pyloros" / relative
        # Roslyn's generated interop source is recorded in the PDB only.
        generated = relative.startswith("obj/") and relative.endswith(".g.cs")
        if (local.resolve() != local or local.suffix != ".cs" or
                not (local.is_file() or generated) or local in files.values()):
            raise ValueError(f"unsafe or missing source: {relative}")
        files[uid] = local
        entry.set("fullPath", str(local))
    if len(prefixes) != 1:
        raise ValueError("expected one checkout per report")
    return files


def summarize(node, validate):
    summary = one(node, "Summary")
    for kind in ("SequencePoint", "BranchPoint", "Method", "Class"):
        items = list(node.iter(kind))
        if kind.endswith("Point"):
            visited = sum(number(p, "vc") > 0 for p in items)
        else:
            visited = sum(any(number(p, "vc") for p in item.iter("SequencePoint")) for item in items)
        plural = "Classes" if kind == "Class" else kind + "s"
        for key, count in (("num" + plural, len(items)), ("visited" + plural, visited)):
            if validate and number(summary, key) != count:
                raise ValueError(f"inconsistent {node.tag} {key} counter")
            summary.set(key, str(count))
        if kind.endswith("Point"):
            key = "sequenceCoverage" if kind == "SequencePoint" else "branchCoverage"
            percent = str((10000 * visited // len(items)) / 100) if items else "100"
            summary.set(key, percent)
            if node.tag == "Method":
                node.set(key, percent)


def summaries(root, validate=False):
    for method in root.iter("Method"):
        branches = list(method.iter("BranchPoint"))
        exits = Counter(p.get("sl") for p in branches)
        taken = Counter(p.get("sl") for p in branches if number(p, "vc"))
        for seq in method.iter("SequencePoint"):
            seq.set("bec", str(exits[seq.get("sl")]))
            seq.set("bev", str(taken[seq.get("sl")]))
        summarize(method, validate)
    for cls in root.iter("Class"):
        summarize(cls, validate)
    module = one(root, "Modules/Module")
    if module.find("Summary") is not None:
        summarize(module, validate)
    summarize(root, validate)


def method_points(method, files, name):
    signature = one(method, "Name").text
    uid = number(one(method, "FileRef"), "uid")
    seq = one(method, "SequencePoints")
    if not name or not signature or not len(seq):
        raise ValueError("missing method identity or sequence points")
    groups = (("MethodPoint", [one(method, "MethodPoint")]),
              ("SequencePoint", seq), ("BranchPoint", one(method, "BranchPoints")))
    for tag, group in groups:
        for point in group:
            if point.tag != tag or number(point, "fileid") != uid or number(point, "sl") == 0:
                raise ValueError(f"invalid {tag}")
            # File IDs, XML order and visit counts are local to each run.
            fields = ("sl", "offset", "offsetend", "path") if tag == "BranchPoint" else ("sl", "sc", "el", "ec")
            number(point, "vc")
            yield (files[uid], name, signature, tag, *(number(point, k) for k in fields)), point


def read(path, repo, windows):
    with path.open("rb") as stream:
        raw = stream.read(16 * 1024 * 1024 + 1)
    if len(raw) > 16 * 1024 * 1024 or b"<!" in raw or b"\0" in raw:
        raise ValueError("unexpected XML encoding, declarations or size")
    root = ET.fromstring(raw)
    module = one(one(root, "Modules"), "Module")
    if root.tag != "CoverageSession" or one(module, "ModuleName").text != "Pyloros.Managed":
        raise ValueError("expected a single Pyloros.Managed module")
    files = map_files(module, repo, windows)
    points = {}
    for cls in one(module, "Classes"):
        name = one(cls, "FullName").text
        for method in one(cls, "Methods"):
            for key, point in method_points(method, files, name):
                if key in points:
                    raise ValueError(f"duplicate {point.tag}")
                points[key] = point
    if sum(1 for p in root.iter() if p.tag in {"SequencePoint", "BranchPoint", "MethodPoint"}) != len(points):
        raise ValueError("unexpected point outside a method")
    if not points or {key[0] for key in points} != set(files.values()):
        raise ValueError("empty or incomplete report")
    summaries(root, validate=True)
    return root, points


def merge(linux, macos, windows, output, repo):
    root, points = read(linux, repo.resolve(), False)
    others = [read(macos, repo.resolve(), False)[1], read(windows, repo.resolve(), True)[1]]
    if any(other.keys() != points.keys() for other in others):
        raise ValueError("different instrumented points across platforms")
    for key, point in points.items():
        total = number(point, "vc") + sum(number(other[key], "vc") for other in others)
        if total > 2**31 - 1:
            raise ValueError("visit count overflow")
        point.set("vc", str(total))
    summaries(root)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as stream:
        ET.ElementTree(root).write(stream, encoding="utf-8", xml_declaration=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("linux", "macos", "windows", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    try:
        merge(args.linux, args.macos, args.windows, args.output, Path.cwd())
    except (OSError, KeyError, ValueError, ET.ParseError) as error:
        raise SystemExit(f"Coverage merge failed: {error}") from error
