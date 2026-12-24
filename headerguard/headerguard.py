#!/usr/bin/env python3
"""HeaderGuard: check a website's security headers, cookies and TLS setup."""
import argparse
import http.client
import json
import socket
import ssl
import sys
import time
from urllib.parse import urljoin, urlsplit

__version__ = "1.0.0"
PENALTY = {"high": 20, "medium": 10, "low": 5}


def finding(severity, title, fix):
    return {"severity": severity, "title": title, "fix": fix}


def check_headers(headers, https=True):
    """headers: list of (name, value) pairs."""
    h = {}
    for name, value in headers:
        key = name.lower()
        h[key] = f"{h[key]}, {value}" if key in h else value
    out = []

    if https:
        hsts = h.get("strict-transport-security", "").lower()
        if not hsts:
            out.append(finding("high", "Missing Strict-Transport-Security",
                               "Add: Strict-Transport-Security: max-age=31536000"))
        else:
            age = 0
            for part in hsts.split(";"):
                key, _, val = part.strip().partition("=")
                val = val.strip('" ')
                if key.strip() == "max-age" and val.isdigit():
                    age = int(val)
            if age < 15552000:
                out.append(finding("medium", "HSTS max-age is under 180 days",
                                   "Raise max-age to 31536000"))

    csp = h.get("content-security-policy", "").lower()
    if not csp:
        out.append(finding("high", "Missing Content-Security-Policy",
                           "Start with: default-src 'self'; frame-ancestors 'none'"))
    else:
        for weak in ("'unsafe-inline'", "'unsafe-eval'"):
            if weak in csp:
                out.append(finding("medium", f"CSP allows {weak}",
                                   "Review it; prefer nonces or hashes"))

    if "frame-ancestors" not in csp and "x-frame-options" not in h:
        out.append(finding("medium", "No clickjacking protection",
                           "Add CSP frame-ancestors or X-Frame-Options: DENY"))
    if h.get("x-content-type-options", "").strip().lower() != "nosniff":
        out.append(finding("low", "Missing X-Content-Type-Options",
                           "Add: X-Content-Type-Options: nosniff"))
    if "referrer-policy" not in h:
        out.append(finding("low", "Missing Referrer-Policy",
                           "Add: Referrer-Policy: strict-origin-when-cross-origin"))
    if any(c.isdigit() for c in h.get("server", "")):
        out.append(finding("low", "Server header reveals a version",
                           "Hide version numbers in server config"))

    for name, value in headers:
        if name.lower() != "set-cookie":
            continue
        parts = value.split(";")
        cookie = parts[0].split("=")[0].strip()
        flags = {p.split("=")[0].strip().lower() for p in parts[1:]}
        missing = [f for f in ("Secure", "HttpOnly", "SameSite")
                   if f.lower() not in flags]
        if missing:
            out.append(finding("low", f"Cookie '{cookie}' lacks {', '.join(missing)}",
                               "Set these flags where the cookie's use allows"))
    return out


def fetch(url, timeout):
    parts = urlsplit(url)
    findings, tls = [], None
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")

    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=timeout,
                                           context=ssl.create_default_context())
        try:
            conn.connect()
        except ssl.SSLCertVerificationError as e:
            conn.close()
            findings.append(finding("high", f"Certificate not trusted: {e.verify_message}",
                                    "Install a valid certificate with its full chain"))
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(parts.hostname, parts.port,
                                               timeout=timeout, context=ctx)
            conn.connect()
        tls = {"version": conn.sock.version()}
        if tls["version"] in ("TLSv1", "TLSv1.1"):
            findings.append(finding("high", f"Outdated {tls['version']}",
                                    "Require TLS 1.2 or newer"))
        cert = conn.sock.getpeercert()
        if cert:
            days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
            tls["cert_days_left"] = days
            if days < 14:
                findings.append(finding("medium", f"Certificate expires in {days} days",
                                        "Renew it and automate renewal"))
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout)

    try:
        conn.request("GET", path, headers={"User-Agent": f"HeaderGuard/{__version__}"})
        res = conn.getresponse()
        return res.status, res.getheaders(), tls, findings
    finally:
        conn.close()


def scan(target, timeout=10, max_redirects=5):
    url = target if "://" in target else f"https://{target}"
    if urlsplit(url).scheme not in ("http", "https") or not urlsplit(url).hostname:
        raise ValueError("use a hostname or an http(s) URL")
    for _ in range(max_redirects + 1):
        status, headers, tls, findings = fetch(url, timeout)
        location = {k.lower(): v for k, v in headers}.get("location")
        if status in (301, 302, 303, 307, 308) and location:
            url = urljoin(url, location)
            if urlsplit(url).scheme not in ("http", "https"):
                raise ValueError("redirect to unsupported scheme")
            continue
        break
    else:
        raise ValueError("too many redirects")

    https = url.startswith("https://")
    if not https:
        findings.append(finding("high", "Site is served over plain HTTP",
                                "Serve over HTTPS and redirect HTTP to it"))
    findings += check_headers(headers, https)
    score = max(0, 100 - sum(PENALTY[f["severity"]] for f in findings))
    grade = next(g for limit, g in ((90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F"))
                 if score >= limit)
    return {"target": target, "final_url": url, "status": status, "tls": tls,
            "score": score, "grade": grade, "findings": findings}


def clean(text):
    """Strip control characters so a hostile server can't mess with your terminal."""
    return "".join(c for c in str(text) if c.isprintable())


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("targets", nargs="+", help="hostname or URL")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--timeout", type=float, default=10)
    p.add_argument("--fail-under", type=int, metavar="SCORE",
                   help="exit 1 if any score is below SCORE (for CI)")
    args = p.parse_args(argv)

    results, code = [], 0
    for target in args.targets:
        try:
            r = scan(target, args.timeout)
        except (OSError, ValueError, http.client.HTTPException, socket.timeout) as e:
            results.append({"target": target, "error": str(e)})
            code = 2
            continue
        results.append(r)
        if args.fail_under is not None and r["score"] < args.fail_under:
            code = code or 1

    if args.json:
        print(json.dumps(results, indent=2))
        return code
    for r in results:
        if "error" in r:
            print(f"\n{clean(r['target'])}: ERROR {clean(r['error'])}")
            continue
        print(f"\n{clean(r['final_url'])}  [HTTP {r['status']}]")
        print(f"Grade {r['grade']} ({r['score']}/100)")
        if r["tls"]:
            print("TLS: " + ", ".join(f"{k}={v}" for k, v in r["tls"].items()))
        for f in r["findings"]:
            print(f"  [{f['severity'].upper()}] {clean(f['title'])}\n      fix: {f['fix']}")
        if not r["findings"]:
            print("  No issues found by these checks.")
    return code


if __name__ == "__main__":
    sys.exit(main())
