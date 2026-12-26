# LogHunter

Detect attacks in Linux SSH auth logs and web access logs (common/combined format).
One file, no dependencies, Python 3.8+.

    python loghunter.py samples/sample.log
    python loghunter.py /var/log/auth.log --html report.html

Detects SSH brute force, password spraying, success after repeated failures, common web
attack probes and content scanning, with MITRE ATT&CK IDs.

Exit codes: `0` no alerts, `1` alerts, `2` error.

## Limits

Rules are simple heuristics, so expect misses and false positives. Spraying is counted
across the whole file. Classic syslog has no year, so logs spanning New Year may be
misordered. The sample log is made up and uses documentation IP addresses.

## Tests

    python -m unittest discover -s tests -t . -v
