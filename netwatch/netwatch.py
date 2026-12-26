#!/usr/bin/env python3
"""NetWatch: show which programs on this computer are listening or connected."""
import argparse
import csv
import io
import json
import re
import subprocess
import sys

RISKY = {21, 23, 445, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 27017}
SUSPECT = {1337, 4444, 5555, 31337}


def split_address(text):
    host, _, port = text.rpartition(":")
    return host.strip("[]"), int(port) if port.isdigit() else 0


def row(state, local, remote, pid, name):
    return {"state": state, "local": local, "remote": remote, "pid": pid, "process": name}


def parse_netstat(text, names):
    rows = []
    for line in text.splitlines():
        p = line.split()
        if len(p) == 5 and p[0] == "TCP" and p[3] in ("LISTENING", "ESTABLISHED"):
            state = "LISTEN" if p[3] == "LISTENING" else "ESTAB"
            rows.append(row(state, p[1], p[2], p[4], names.get(p[4], "?")))
    return rows


def parse_ss(text):
    rows = []
    for line in text.splitlines():
        p = line.split()
        if len(p) >= 5 and p[0] in ("LISTEN", "ESTAB"):
            owner = re.search(r'\("([^"]+)",pid=(\d+)', line)
            name, pid = owner.groups() if owner else ("?", "?")
            rows.append(row(p[0], p[3], p[4], pid, name))
    return rows


def run(command):
    return subprocess.run(command, capture_output=True, text=True, errors="replace",
                          timeout=60, check=True).stdout


def collect():
    if sys.platform == "win32":
        tasks = csv.reader(io.StringIO(run(["tasklist", "/FO", "CSV", "/NH"])))
        names = {t[1]: t[0] for t in tasks if len(t) > 1}
        return parse_netstat(run(["netstat", "-ano"]), names)
    return parse_ss(run(["ss", "-tanpH"]))


def assess(rows):
    alerts = set()
    for r in rows:
        host, port = split_address(r["local"])
        who = f"{r['process']} (PID {r['pid']})"
        if r["state"] == "LISTEN" and host in ("0.0.0.0", "::", "*"):
            level = "HIGH" if port in RISKY else "LOW"
            alerts.add((level, f"{who} listens on all interfaces, port {port}"))
        elif r["state"] == "ESTAB" and split_address(r["remote"])[1] in SUSPECT:
            alerts.add(("MEDIUM", f"{who} is connected to {r['remote']}: unusual port, check it"))
    order = ["HIGH", "MEDIUM", "LOW"]
    return sorted(alerts, key=lambda a: (order.index(a[0]), a[1]))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    try:
        rows = collect()
    except (OSError, subprocess.SubprocessError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    alerts = assess(rows)
    if args.json:
        print(json.dumps({"connections": rows, "alerts": alerts}, indent=2))
        return 0
    for level, text in alerts:
        print(f"[{level}] {text}")
    print(f"\n{'STATE':7} {'LOCAL':28} {'REMOTE':28} PROCESS")
    for r in rows:
        print(f"{r['state']:7} {r['local']:28} {r['remote']:28} {r['process']} ({r['pid']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
