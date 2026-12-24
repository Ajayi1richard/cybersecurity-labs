# HeaderGuard

Check a website's security headers, cookie flags and TLS certificate from the terminal.
One file, no dependencies, Python 3.8+.

## Usage

    python headerguard.py example.com
    python headerguard.py example.com github.com --json
    python headerguard.py https://mysite.com --fail-under 80   # for CI

Exit codes: `0` ok, `1` score below `--fail-under`, `2` a scan failed or bad arguments.

## Checks

HTTPS, certificate trust and expiry, negotiated TLS version, HSTS, CSP, clickjacking
protection, `X-Content-Type-Options`, `Referrer-Policy`, server version leaks, cookie flags.

## Limits

The score is a simple heuristic (high -20, medium -10, low -5), not an audit. It checks
one page, does not probe every TLS version a server accepts, and ignores proxy settings.

## Responsible use

Scan sites you own or have permission to test.

## Tests

    python -m unittest discover -s tests -t . -v

## License

MIT
