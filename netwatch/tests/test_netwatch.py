import unittest

import netwatch as nw


class Tests(unittest.TestCase):
    def test_windows(self):
        rows = nw.parse_netstat("  TCP    0.0.0.0:3389   0.0.0.0:0   LISTENING   42", {"42": "svc.exe"})
        self.assertEqual(nw.assess(rows)[0][0], "HIGH")

    def test_linux(self):
        rows = nw.parse_ss('ESTAB 0 0 10.0.0.2:5000 203.0.113.9:4444 users:(("x",pid=7,fd=3))')
        self.assertEqual(nw.assess(rows)[0][0], "MEDIUM")


if __name__ == "__main__":
    unittest.main()
