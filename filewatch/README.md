# FileWatch

Detect added, changed and deleted files. One file, no dependencies, Python 3.8+.

    python filewatch.py init path/to/folder
    python filewatch.py check path/to/folder

Exit codes: `0` no differences, `1` differences found, `2` error.

## Limits

Keep `baseline.json` somewhere an attacker cannot edit it. Symlinks, `.git` and
`__pycache__` are not checked, and permission changes are not detected.

## Tests

    python -m unittest discover -s tests -t . -v
