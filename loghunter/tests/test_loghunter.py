import pathlib
import unittest

import loghunter as lh

SAMPLE = pathlib.Path(__file__).parent.parent / "samples" / "sample.log"


class Tests(unittest.TestCase):
    def test_sample(self):
        report = lh.analyze(SAMPLE.read_text().splitlines())
        rules = {a["rule"] for a in report["alerts"]}
        for rule in ("SSH brute force", "Password spraying", "SQL injection attempt",
                     "Login succeeded after repeated failures"):
            self.assertIn(rule, rules)
        self.assertEqual(report["alerts"][0]["severity"], "critical")

    def test_slow_failures_are_not_a_burst(self):
        lines = [f"Dec 25 {h:02d}:00:00 h sshd[1]: Failed password for bob from 192.0.2.1 port 1 ssh2"
                 for h in range(8)]
        self.assertEqual(lh.analyze(lines)["alerts"], [])

    def test_html_is_escaped(self):
        report = {"lines": 1, "parsed": 1,
                  "alerts": [lh.alert("high", "r", "m", "ip", "<script>", "a")]}
        self.assertNotIn("<script>", lh.to_html(report))


if __name__ == "__main__":
    unittest.main()
