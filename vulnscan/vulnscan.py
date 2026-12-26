#!/usr/bin/env python3
"""VulnScan: find known vulnerabilities in project dependencies using OSV.dev."""
import argparse
import http.client
import json
import os
import re
import sys
import urllib.request

API = "https://api.osv.dev/v1/query"
PINNED = re.compile(r"^([A-Za-z0-9._\-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.!+\-]+)$")


def parse_requirements(text):
    """Return (packages, skipped_lines). Only exact == pins can be checked."""
    packages, skipped = [], []
    for raw in text.splitlines():
        line = re.split(r"\s#|;| --", raw.strip())[0].rstrip(" \\")
        if not line or line.startswith(("#", "--hash")):
            continue
        match = PINNED.match(line)
        if match:
            packages.append(("PyPI", match[1], match[2]))
        else:
            skipped.append(line)
    return packages, skipped


def parse_package_lock(text):
    data = json.loads(text)
    if "packages" not in data:
        raise ValueError("unsupported lockfile; needs package-lock.json version 2 or 3")
    found, skipped = set(), []
    for path, info in data["packages"].items():
        if not path or info.get("link"):
            continue
        name = info.get("name") or path.rsplit("node_modules/", 1)[-1]
        if info.get("version"):
            found.add(("npm", name, info["version"]))
        else:
            skipped.append(path)
    return sorted(found), skipped


def query_osv(ecosystem, name, version):
    body = {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
    vulns = []
    while True:
        request = urllib.request.Request(API, json.dumps(body).encode(),
                                         {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=20) as response:
            data = json.load(response)
        vulns += data.get("vulns", [])
        if not data.get("next_page_token"):
            return vulns
        body["page_token"] = data["next_page_token"]


def summarize(vuln, ecosystem, name):
    fixed = set()
    for item in vuln.get("affected", []):
        package = item.get("package", {})
        if package.get("ecosystem") != ecosystem or package.get("name", "").lower() != name.lower():
            continue
        for span in item.get("ranges", []):
            if span.get("type") != "GIT":
                fixed.update(e["fixed"] for e in span.get("events", []) if "fixed" in e)
    cves = [a for a in vuln.get("aliases", []) if a.startswith("CVE-")]
    return {"id": vuln["id"], "cve": ", ".join(cves),
            "severity": str(vuln.get("database_specific", {}).get("severity", "UNKNOWN")).upper(),
            "summary": vuln.get("summary", "No summary; see the advisory"),
            "fixed_in": sorted(fixed)}


def scan(path, query=query_osv):
    with open(path, encoding="utf-8-sig") as f:
        text = f.read()
    parser = parse_package_lock if os.path.basename(path).endswith(".json") else parse_requirements
    packages, skipped = parser(text)
    findings = []
    for ecosystem, name, version in packages:
        for vuln in query(ecosystem, name, version):
            if not vuln.get("withdrawn"):
                findings.append({"package": name, "version": version,
                                 **summarize(vuln, ecosystem, name)})
    return {"checked": len(packages), "skipped": skipped, "findings": findings}


def clean(value):
    return "".join(c for c in str(value) if c.isprintable())


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("file", help="requirements.txt or package-lock.json")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    try:
        report = scan(args.file)
    except (OSError, ValueError, http.client.HTTPException) as e:
        print(f"error: scan incomplete: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for f in report["findings"]:
            fix = ", ".join(f["fixed_in"]) or "none listed"
            print(f"[{clean(f['severity'])}] {clean(f['package'])} {clean(f['version'])}  "
                  f"{clean(f['id'])} {clean(f['cve'])}\n      {clean(f['summary'])}\n"
                  f"      fixed in: {clean(fix)}")
        for line in report["skipped"]:
            print(f"SKIPPED (no exact version): {clean(line)}")
        print(f"Checked {report['checked']} package(s): {len(report['findings'])} finding(s), "
              f"{len(report['skipped'])} skipped")
    if report["findings"]:
        return 1
    return 0 if report["checked"] and not report["skipped"] else 2


if __name__ == "__main__":
    sys.exit(main())
