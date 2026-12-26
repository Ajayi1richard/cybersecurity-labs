# NetWatch

List listening ports and active TCP connections with the program behind each (Windows, Linux).

    python netwatch.py

Alerts are simple port-based hints, not proof of compromise. UDP is not shown. Windows
output must be in English. Some process names need administrator rights.

## Tests

    python -m unittest discover -s tests -t . -v
