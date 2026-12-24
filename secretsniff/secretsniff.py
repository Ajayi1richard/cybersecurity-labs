#!/usr/bin/env python3
"""SecretSniff: find passwords and API keys accidentally left in code."""
import argparse
import json
import os
import re
import sys

RULES = {
    "AWS access key ID": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "GitHub token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{60,})",
    "Google API key": r"\bAIza[0-9A-Za-z_\-]{35}",
    "Slack token": r"\bxox[abprs]-[0-9A-Za-z\-]{10,}",
    "Stripe live key": r"\b[sr]k_live_[0-9A-Za-z]{16,}",
    "Private key": r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----",
    "Hardcoded password or secret":
        r"(?i)(?:password|passwd|secret|api_?key|token)\w*[\"']?\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']",
}
PATTERNS = {name: re.compile(rx) for name, rx in RULES.items()}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}
PLACEHOLDERS = ("example", "changeme", "your_", "your-", "xxxx", "<", "${", "{{")
MAX_BYTES = 1_000_000


def redact(value):
    return value[:4] + "*" * 8


def scan_text(text, path="-"):
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        if "secretsniff:ignore" in line:
            continue
        for name, rx in PATTERNS.items():
            for match in rx.finditer(line):
                value = match.group(match.lastindex or 0)
                if match.lastindex and any(p in value.lower() for p in PLACEHOLDERS):
                    continue
                found.append({"file": path, "line": number, "type": name,
                              "match": redact(value)})
    return found


def iter_files(root):
    if os.path.isfile(root):
        yield root
        return
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            path = os.path.join(folder, name)
            if not os.path.islink(path):
                yield path


def scan_path(root):
    """Return (findings, skipped_files)."""
    found, skipped = [], []
    for path in iter_files(root):
        try:
            if os.path.getsize(path) > MAX_BYTES:
                skipped.append(path)
                continue
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            skipped.append(path)
            continue
        if b"\0" not in data:  # ignore binary files
            found += scan_text(data.decode("utf-8", "replace"), path)
    return found, skipped


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("path", nargs="?", default=".", help="file or folder")
    p.add_argument("--json", action="store_true", help="JSON output")
    args = p.parse_args(argv)
    if not os.path.exists(args.path):
        print(f"error: no such path: {args.path}", file=sys.stderr)
        return 2
    found, skipped = scan_path(args.path)
    if args.json:
        print(json.dumps({"findings": found, "skipped": skipped}, indent=2))
    else:
        for f in found:
            print(f"{f['file']!r}:{f['line']}  {f['type']}  {f['match']}")
        print(f"{len(found)} possible secret(s), {len(skipped)} file(s) skipped")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
