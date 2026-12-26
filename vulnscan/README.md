# VulnScan

Find known vulnerabilities in Python and Node.js dependencies using [OSV.dev](https://osv.dev).

    python vulnscan.py samples/requirements.txt
    python vulnscan.py path/to/package-lock.json --json

The sample pins old versions on purpose. Do not install it.

Exit codes: `0` nothing found, `1` findings, `2` error or incomplete scan.

Package names and versions are sent to OSV.dev. Only exact `==` pins are checked in
requirements files (indirect dependencies only if listed). One advisory may appear under
more than one ID. No findings does not prove a project is safe.

## Tests

    python -m unittest discover -s tests -t . -v
