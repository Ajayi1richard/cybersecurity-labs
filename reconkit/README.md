# ReconKit

Recon report (HTML and JSON) for a host: IPs, DNS, registration, subdomains, common ports,
TLS certificate, web security headers and optional Nmap.

    python reconkit.py yourdomain.com --authorized
    python reconkit.py 127.0.0.1 --authorized --nmap

**Only scan systems you own or have written permission to test.**

Needs the `headerguard` folder beside this one. Nmap is optional (https://nmap.org).
The domain name is sent to dns.google, rdap.org and crt.sh. Use the registered domain for
registration details. Only 20 common ports are checked without Nmap, on one IP address.
Keep reports private; `reports/` is ignored by git here.

## Tests

    python -m unittest discover -s tests -t . -v
