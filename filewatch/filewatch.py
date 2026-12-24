#!/usr/bin/env python3
"""FileWatch: detect added, changed and deleted files using SHA-256 hashes."""
import argparse
import hashlib
import json
import os
import sys

SKIP_DIRS = {".git", "__pycache__"}


def hash_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot(folder, exclude=None):
    result = {}
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            path = os.path.join(root, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            if os.path.abspath(path) == exclude:
                continue
            key = os.path.relpath(path, folder).replace(os.sep, "/")
            try:
                result[key] = hash_file(path)
            except OSError:
                result[key] = "unreadable"
    return result


def compare(old, new):
    return {"added": sorted(new.keys() - old.keys()),
            "deleted": sorted(old.keys() - new.keys()),
            "changed": sorted(k for k in old.keys() & new.keys() if old[k] != new[k])}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=["init", "check"])
    p.add_argument("folder")
    p.add_argument("--baseline", default="baseline.json")
    args = p.parse_args(argv)
    if not os.path.isdir(args.folder):
        print(f"error: not a folder: {args.folder}", file=sys.stderr)
        return 2
    baseline = os.path.abspath(args.baseline)

    try:
        if args.command == "init":
            data = snapshot(args.folder, baseline)
            with open(baseline, "x", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            print(f"Saved {len(data)} file hashes to {args.baseline}")
            return 0
        with open(baseline, encoding="utf-8") as f:
            old = json.load(f)
    except FileExistsError:
        print("error: baseline already exists; delete it to start again", file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    diff = compare(old, snapshot(args.folder, baseline))
    for kind, names in diff.items():
        for name in names:
            print(f"{kind.upper()}: {name!r}")
    total = sum(map(len, diff.values()))
    print(f"{total} difference(s)")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
