#!/usr/bin/env python3
"""ReconKit: recon report for a host you own or are authorized to test."""
import argparse
import html
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "headerguard"))
import headerguard  # noqa: E402

PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
         143: "IMAP", 443: "HTTPS", 445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP",
         5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt",
         9200: "Elasticsearch", 27017: "MongoDB"}
RISKY = {21, 23, 445, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 27017}


def clean_target(text):
    """Accept a hostname, IP or URL. Reject anything that could be read as an option."""
    text = text.strip()
    if "://" in text:
        text = urllib.parse.urlsplit(text).hostname or ""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    text = text.lower().rstrip(".")
    if not re.fullmatch(r"(?!-)[a-z0-9_\-]{1,63}(\.[a-z0-9_\-]{1,63})*", text) or len(text) > 253:
        raise ValueError("enter a single hostname or IP address")
    return text


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def get_json(url):
    request = urllib.request.Request(url, headers={"User-Agent": "ReconKit/1.0",
                                                   "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)


def addresses(host):
    return sorted({item[4][0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})


def dns_records(host):
    out = {}
    for kind in ("MX", "NS", "TXT"):
        query = urllib.parse.urlencode({"name": host, "type": kind})
        answers = get_json(f"https://dns.google/resolve?{query}").get("Answer", [])
        out[kind] = [a["data"] for a in answers] or ["none found"]
    return out


def registration(host):
    data = get_json(f"https://rdap.org/domain/{urllib.parse.quote(host)}")
    result = {e["eventAction"]: e["eventDate"] for e in data.get("events", [])}
    result["status"] = data.get("status", [])
    result["nameservers"] = [n.get("ldhName") for n in data.get("nameservers", [])]
    return result


def subdomains(host):
    """Passive: names that appear in public certificate transparency logs."""
    query = urllib.parse.urlencode({"q": f"%.{host}", "output": "json"})
    names = set()
    for row in get_json(f"https://crt.sh/?{query}"):
        names.update(n for n in row["name_value"].lower().split("\n")
                     if n.endswith("." + host) and "*" not in n)
    return sorted(names)[:200]


def check_port(address, port, timeout=1.5):
    try:
        with socket.create_connection((address, port), timeout) as sock:
            try:
                sock.settimeout(1)
                banner = sock.recv(100).decode("utf-8", "replace").strip()
            except OSError:
                banner = ""
        return {"port": port, "service": PORTS.get(port, "?"), "banner": banner}
    except OSError:
        return None


def ports(host):
    address = addresses(host)[0]
    with ThreadPoolExecutor(20) as pool:
        found = list(pool.map(lambda p: check_port(address, p), PORTS))
    return {"address": address, "open": [f for f in found if f]}


def tls_info(host):
    context = ssl.create_default_context()
    with socket.create_connection((host, 443), 8) as raw:
        with context.wrap_socket(raw, server_hostname=host) as sock:
            cert = sock.getpeercert()
            return {"version": sock.version(), "cipher": sock.cipher()[0],
                    "issuer": dict(x[0] for x in cert["issuer"]).get("organizationName", "?"),
                    "expires": cert["notAfter"],
                    "names": [v for _, v in cert.get("subjectAltName", [])][:50]}


def web(host):
    result = headerguard.scan(f"[{host}]" if ":" in host else host)
    return {"url": result["final_url"], "grade": result["grade"],
            "issues": [f"{f['severity']}: {f['title']}" for f in result["findings"]]}


def nmap(host):
    if not shutil.which("nmap"):
        raise OSError("nmap is not installed or not on PATH")
    command = ["nmap", "-sV", "--top-ports", "100"] + (["-6"] if ":" in host else []) + [host]
    done = subprocess.run(command, capture_output=True, text=True, timeout=600)
    if done.returncode:
        raise OSError(done.stderr.strip() or "nmap failed")
    return done.stdout.splitlines()


def recon(host, use_nmap=False):
    steps = [("IP addresses", addresses), ("Open ports", ports), ("TLS certificate", tls_info),
             ("Web security", web)]
    if not is_ip(host):
        steps += [("DNS records", dns_records), ("Domain registration", registration),
                  ("Subdomains", subdomains)]
    if use_nmap:
        steps.append(("Nmap", nmap))
    sections = {}
    for title, step in steps:
        try:
            sections[title] = step(host)
        except Exception as e:  # one failed source must not lose the rest of the report
            sections[title] = {"error": str(e)}
    found = sections.get("Open ports", {}).get("open", [])
    notes = [f"Port {p['port']} ({p['service']}) is reachable: confirm it needs to be exposed"
             for p in found if p["port"] in RISKY]
    return {"target": host, "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "attention": notes, "sections": sections}


def render(value):
    esc = lambda v: html.escape(str(v))
    if isinstance(value, dict):
        return "<table>" + "".join(f"<tr><th>{esc(k)}</th><td>{render(v)}</td></tr>"
                                   for k, v in value.items()) + "</table>"
    if isinstance(value, list):
        return "<ul>" + "".join(f"<li>{render(v)}</li>" for v in value) + "</ul>" if value else "none"
    return esc(value)


def to_html(report):
    body = "".join(f"<h2>{html.escape(t)}</h2>{render(v)}" for t, v in report["sections"].items())
    return ("<!doctype html><meta charset='utf-8'><title>Recon report</title>"
            "<style>body{font-family:sans-serif;max-width:900px;margin:2em auto;padding:0 1em}"
            "table{border-collapse:collapse}th,td{border:1px solid #ccc;padding:6px;"
            "text-align:left;vertical-align:top;word-break:break-word}</style>"
            f"<h1>Recon report: {html.escape(report['target'])}</h1><p>{report['time']}</p>"
            f"<h2>Needs attention</h2>{render(report['attention'])}{body}")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("target")
    p.add_argument("--authorized", action="store_true",
                   help="confirm you own the target or have written permission")
    p.add_argument("--nmap", action="store_true", help="also run an Nmap service scan")
    p.add_argument("--out", default="reports", help="report folder")
    args = p.parse_args(argv)
    if not args.authorized:
        print("error: add --authorized to confirm you have permission to scan", file=sys.stderr)
        return 2
    try:
        host = clean_target(args.target)
        report = recon(host, args.nmap)
        os.makedirs(args.out, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        base = os.path.join(args.out, f"{host.replace(':', '_')}-{stamp}")
        with open(base + ".html", "w", encoding="utf-8") as f:
            f.write(to_html(report))
        with open(base + ".json", "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    for note in report["attention"]:
        print(f"[MEDIUM] {note}")
    for title, data in report["sections"].items():
        print(f"\n== {title} ==")
        text = json.dumps(data, indent=1)
        print(text if len(text) < 3000 else text[:3000] + "\n... (full list in the report)")
    print(f"\nSaved: {os.path.abspath(base)}.html and .json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
