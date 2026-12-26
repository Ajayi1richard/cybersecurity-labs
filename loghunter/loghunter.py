#!/usr/bin/env python3
"""LogHunter: detect attacks in Linux SSH auth logs and web access logs."""
import argparse
import html
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote_plus

SSH = re.compile(
    r"^(?P<time>\w{3} +\d+ \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) .*sshd(?:-session)?\[\d+\]: "
    r"(?P<result>Failed|Accepted) \S+ for (?:invalid user )?(?P<user>.*) "
    r"from (?P<ip>[0-9a-fA-F.:]+) port \d+")
WEB = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3})')
PROBES = {
    "SQL injection": re.compile(r"union\s+(all\s+)?select|'\s*or\s+'?1'?\s*=\s*'?1|sleep\(\d+\)", re.I),
    "Path traversal": re.compile(r"\.\./|/etc/passwd", re.I),
    "Cross-site scripting": re.compile(r"<script|javascript:|onerror\s*=", re.I),
    "Sensitive file probe": re.compile(r"/\.env\b|/\.git/|/wp-config", re.I),
}
ORDER = {"critical": 0, "high": 1, "medium": 2}


def parse_time(text):
    if "[" not in text and "/" in text:
        when = datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z")
    elif text[0].isdigit():
        when = datetime.fromisoformat(text.replace("Z", "+00:00"))
    else:  # classic syslog has no year; a leap year keeps Feb 29 valid
        when = datetime.strptime("2000 " + " ".join(text.split()), "%Y %b %d %H:%M:%S")
    if when.tzinfo:
        when = when.astimezone(timezone.utc).replace(tzinfo=None)
    return when


def alert(severity, rule, mitre, ip, detail, advice):
    return {"severity": severity, "rule": rule, "mitre": mitre, "ip": ip,
            "detail": detail, "advice": advice}


def burst(times, window):
    """Largest number of events that fall inside any one time window."""
    times = sorted(times)
    start = best = 0
    for end, when in enumerate(times):
        while when - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def analyze(lines, threshold=5, window_minutes=5):
    window = timedelta(minutes=window_minutes)
    failed, accepted = defaultdict(list), []
    probes, missing = defaultdict(int), defaultdict(list)
    parsed = total = 0
    for line in lines:
        total += 1
        match = SSH.match(line) or WEB.match(line)
        if not match:
            continue
        try:
            when = parse_time(match["time"])
        except ValueError:
            continue
        parsed += 1
        ip = match["ip"]
        if "result" in match.groupdict():
            if match["result"] == "Failed":
                failed[ip].append((when, match["user"]))
            else:
                accepted.append((when, ip, match["user"]))
        else:
            path = unquote_plus(match["path"])
            for name, rx in PROBES.items():
                if rx.search(path):
                    probes[ip, name, match["status"].startswith("2")] += 1
            if match["status"] == "404":
                missing[ip].append(when)

    alerts = []
    for ip, events in failed.items():
        users = {user for _, user in events}
        if burst([t for t, _ in events], window) >= threshold:
            alerts.append(alert("high", "SSH brute force", "T1110.001", ip,
                                f"{len(events)} failed logins",
                                "Block the IP; use SSH keys and rate limiting"))
        recent = [u for t, u in events]
        if len(users) >= 5:
            alerts.append(alert("high", "Password spraying", "T1110.003", ip,
                                f"{len(users)} usernames in {len(recent)} failures",
                                "Block the IP; review the targeted accounts"))
    for when, ip, user in accepted:
        before = [t for t, _ in failed.get(ip, []) if timedelta(0) <= when - t <= window]
        if len(before) >= threshold:
            alerts.append(alert("critical", "Login succeeded after repeated failures", "T1078", ip,
                                f"user '{user}' after {len(before)} failures",
                                "Treat as compromised: investigate and reset credentials"))
    for (ip, name, ok), count in probes.items():
        alerts.append(alert("high" if ok else "medium", f"{name} attempt", "T1190", ip,
                            f"{count} request(s)" + (", server answered 2xx" if ok else ""),
                            "Check the application and what was returned"))
    for ip, times in missing.items():
        if burst(times, window) >= threshold * 4:
            alerts.append(alert("medium", "Web content scanning", "T1595", ip,
                                f"{len(times)} not-found requests", "Rate limit or block the IP"))
    alerts.sort(key=lambda a: (ORDER[a["severity"]], a["ip"]))
    return {"lines": total, "parsed": parsed, "alerts": alerts}


def to_html(report):
    cols = ("severity", "rule", "mitre", "ip", "detail", "advice")
    rows = "".join("<tr>" + "".join(f"<td>{html.escape(a[c])}</td>" for c in cols) + "</tr>"
                   for a in report["alerts"])
    head = "".join(f"<th>{c.upper()}</th>" for c in cols)
    return ("<!doctype html><meta charset='utf-8'><title>LogHunter report</title>"
            "<style>body{font-family:sans-serif;margin:2em}table{border-collapse:collapse}"
            "td,th{border:1px solid #ccc;padding:8px;text-align:left}</style>"
            f"<h1>LogHunter report</h1><p>{report['parsed']} of {report['lines']} lines analyzed, "
            f"{len(report['alerts'])} alert(s)</p><table><tr>{head}</tr>{rows}</table>")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("logfile")
    p.add_argument("--threshold", type=int, default=5, help="failures that count as an attack")
    p.add_argument("--window", type=int, default=5, help="time window in minutes")
    p.add_argument("--json", action="store_true")
    p.add_argument("--html", metavar="FILE", help="also save an HTML report")
    args = p.parse_args(argv)
    if args.threshold < 1 or args.window < 1:
        p.error("threshold and window must be at least 1")
    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as f:
            report = analyze(f, args.threshold, args.window)
        if args.html:
            with open(args.html, "w", encoding="utf-8") as f:
                f.write(to_html(report))
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if not report["parsed"]:
        print("error: no supported log lines found", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Analyzed {report['parsed']} of {report['lines']} lines")
        for a in report["alerts"]:
            print(f"[{a['severity'].upper()}] {a['rule']} ({a['mitre']}) from {a['ip']}\n"
                  f"      {''.join(c for c in a['detail'] if c.isprintable())}\n      do: {a['advice']}")
        print(f"{len(report['alerts'])} alert(s)")
    return 1 if report["alerts"] else 0


if __name__ == "__main__":
    sys.exit(main())
