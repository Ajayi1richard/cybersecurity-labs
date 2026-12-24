# SecretSniff

Find passwords and API keys accidentally left in code. One file, no dependencies, Python 3.8+.

    python secretsniff.py path/to/project
    python secretsniff.py . --json

Exit codes: `0` nothing found, `1` possible secrets found, `2` bad input.

Add `secretsniff:ignore` to a line to skip it.

## Limits

Pattern matching can miss secrets and raise false alarms. It does not read git history,
and skips binary files, files over 1 MB and folders such as `.git` and `node_modules`.

**If you find a real key, revoke it first.** Deleting the line does not remove it from git history.

## Tests

    python -m unittest discover -s tests -t . -v
