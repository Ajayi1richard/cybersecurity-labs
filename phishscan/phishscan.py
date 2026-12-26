#!/usr/bin/env python3
"""PhishScan: check a saved .eml email for signs of phishing. Nothing is opened or run."""
import argparse
import hashlib
import html
import ipaddress
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

RISKY_EXT = (".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".msi", ".iso", ".img",
             ".lnk", ".hta", ".html", ".htm", ".docm", ".xlsm", ".zip", ".rar", ".7z", ".jar")
PRESSURE = r"urgent|immediately|suspended|verify your (account|identity)|password (will )?expire|act now"


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.href, self.text = [], None, ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.href, self.text = dict(attrs).get("href"), ""

    def handle_data(self, data):
        if self.href:
            self.text += data

    def handle_endtag(self, tag):
        if tag == "a" and self.href:
            self.links.append((self.href.strip(), self.text.strip()))
            self.href = None


def hostname(url):
    try:
        return (urlsplit(url if "://" in url else "http://" + url).hostname or "").lower()
    except ValueError:
        return ""


def same_site(a, b):
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def analyze(raw):
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if not msg["From"]:
        raise ValueError("this does not look like an .eml email (no From header)")
    findings = []

    def add(points, severity, text):
        findings.append({"points": points, "severity": severity, "text": text})

    sender = parseaddr(str(msg["From"]))[1].lower()
    domain = sender.rpartition("@")[2]
    for header in ("Reply-To", "Return-Path"):
        other = parseaddr(str(msg[header] or ""))[1].lower().rpartition("@")[2]
        if other and not same_site(domain, other):
            add(20 if header == "Reply-To" else 10, "medium",
                f"{header} domain ({other}) differs from sender ({domain})")

    # Only the first such header is read: the receiving server adds it at the top.
    auth = str(msg.get_all("Authentication-Results", [""])[0]).lower()
    for check in ("spf", "dkim", "dmarc"):
        found = re.search(rf"\b{check}=(\w+)", auth)
        if found and found[1] in ("fail", "softfail"):
            add(25 if check == "dmarc" else 15, "high", f"{check.upper()} {found[1]}")
    if not auth:
        add(5, "low", "No authentication results recorded")

    links, body, attachments = [], str(msg["Subject"] or ""), []
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        if name or part.get_content_disposition() == "attachment":
            data = part.get_payload(decode=True) or b""
            name = name or "unnamed"
            attachments.append({"name": name, "sha256": hashlib.sha256(data).hexdigest()})
            if name.lower().rstrip(". ").endswith(RISKY_EXT):
                add(30, "high", f"Risky attachment type: {name}")
        elif part.get_content_maintype() == "text":
            try:
                text = part.get_content()
            except LookupError:
                text = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
            body += " " + text
            if part.get_content_subtype() == "html":
                parser = Links()
                parser.feed(text)
                links += parser.links
            else:
                links += [(u, "") for u in re.findall(r"https?://[^\s<>\"')]+", text)]

    for url, label in dict.fromkeys(links):
        if not url.lower().startswith(("http://", "https://")):
            continue
        host = hostname(url)
        shown = re.fullmatch(r"(?:https?://)?((?:[\w-]+\.)+[a-zA-Z]{2,})(?:/\S*)?", label)
        if shown and not same_site(hostname(shown[1]), host):
            add(30, "high", f"Link shows {shown[1]} but goes to {host}")
        try:
            ipaddress.ip_address(host)
            add(20, "high", f"Link uses a raw IP address: {host}")
        except ValueError:
            pass
        if "xn--" in host or not host.isascii():
            add(20, "high", f"Possible look-alike domain: {host}")
        if "@" in url.split("//", 1)[1].split("/")[0]:
            add(20, "high", f"Link hides its destination with '@': {host}")

    if re.search(PRESSURE, body, re.I):
        add(10, "low", "Uses urgent or account-threatening language")
    findings = list({f["text"]: f for f in findings}.values())
    score = min(100, sum(f["points"] for f in findings))
    verdict = "HIGH RISK" if score >= 60 else "SUSPICIOUS" if score >= 25 else "FEW WARNING SIGNS"
    return {"from": sender, "subject": str(msg["Subject"] or ""), "score": score,
            "verdict": verdict, "findings": findings, "attachments": attachments,
            "links": sorted({defang(u) for u, _ in links})}


def defang(url):
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def clean(value):
    return "".join(c for c in str(value) if c.isprintable())


def to_text(r):
    lines = [f"{r['verdict']} ({r['score']}/100)", f"From: {r['from']}", f"Subject: {r['subject']}"]
    lines += [f"[{f['severity'].upper()}] {f['text']}" for f in r["findings"]]
    lines += [f"Attachment: {a['name']}  sha256={a['sha256']}" for a in r["attachments"]]
    lines += [f"Link: {u}" for u in r["links"]]
    return "\n".join(clean(line) for line in lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("email", help=".eml file")
    p.add_argument("--json", action="store_true")
    p.add_argument("--html", metavar="FILE", help="also save an HTML report")
    args = p.parse_args(argv)
    try:
        with open(args.email, "rb") as f:
            report = analyze(f.read())
        if args.html:
            with open(args.html, "w", encoding="utf-8") as f:
                f.write("<!doctype html><meta charset='utf-8'><title>PhishScan report</title>"
                        f"<h1>PhishScan report</h1><pre>{html.escape(to_text(report))}</pre>")
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if args.json else to_text(report))
    return 1 if report["score"] >= 25 else 0


if __name__ == "__main__":
    sys.exit(main())
