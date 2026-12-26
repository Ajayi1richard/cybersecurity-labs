# cybersecurity-labs

My hands-on cybersecurity practice, including **CyberKit**: eight defensive security tools written in Python, with a desktop console that brings them together.

## Tools

| Tool | What it does |
|---|---|
| [HeaderGuard](headerguard/) | Checks website security headers, cookies and TLS |
| [ReconKit](reconkit/) | Builds a recon report for systems you are allowed to test |
| [NetWatch](netwatch/) | Shows which programs are listening or connected |
| [SecretSniff](secretsniff/) | Finds passwords and API keys left in code |
| [VulnScan](vulnscan/) | Finds known vulnerabilities in dependencies |
| [FileWatch](filewatch/) | Detects added, changed and deleted files |
| [LogHunter](loghunter/) | Detects attacks in SSH and web logs |
| [PhishScan](phishscan/) | Checks saved emails for phishing signs |

## Quick start

You need Git and Python 3. No extra Python packages are required.

```bash
git clone https://github.com/Ajayi1richard/cybersecurity-labs.git
cd cybersecurity-labs
python toolkit_gui.py
```

On Linux you may need to install Tkinter first (`sudo apt install python3-tk`).

The console has a dashboard, severity counts, a findings table, report export and dark and light themes. Each tool also runs from the command line; see its folder for instructions.

## Responsible use

Only scan systems, files and logs that you own or have written permission to test. These are learning tools with simple rules: they can miss problems and raise false alarms. Do not commit real logs, emails or scan reports.

## Learning journey

**Areas of focus:** networking fundamentals, Linux and Bash, ethical hacking basics, security tools, labs and simulations.

**Tools and technologies:** Kali Linux, Nmap, Wireshark, Metasploit, Git and GitHub.

**Goal:** build strong practical cybersecurity skills and document my growth publicly.

## Author
<img width="1187" height="765" alt="image" src="https://github.com/user-attachments/assets/9b56414b-17dc-4baf-8af0-f2e633ced291" />

![tests](https://github.com/Ajayi1richard/cybersecurity-labs/actions/workflows/tests.yml/badge.svg)

Ajayi Richard O. ([@Ajayi1richard](https://github.com/Ajayi1richard))
