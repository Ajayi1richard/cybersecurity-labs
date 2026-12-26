# PhishScan

Check a saved `.eml` email for phishing signs, offline. No links are opened or files run.

    python phishscan.py samples/phish.eml
    python phishscan.py mail.eml --html report.html

It checks sender mismatches, recorded SPF/DKIM/DMARC results, deceptive links, risky
attachments and pressure wording. Links are shown defanged.

A low score does **not** mean an email is safe. Authentication headers can be forged if your
mail provider does not add its own. Never upload real emails to a public repo.

## Tests

    python -m unittest discover -s tests -t . -v
