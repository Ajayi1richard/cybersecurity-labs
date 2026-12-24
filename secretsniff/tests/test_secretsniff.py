import unittest

import secretsniff as ss

# Fake values are assembled at runtime so no scanner flags this file.
FAKE_AWS = "AKIA" + "A" * 16


class Tests(unittest.TestCase):
    def test_finds_and_redacts(self):
        found = ss.scan_text(f"key = {FAKE_AWS}")
        self.assertEqual(found[0]["type"], "AWS access key ID")
        self.assertNotIn(FAKE_AWS, found[0]["match"])

    def test_password(self):
        line = "password" + ' = "' + "hunter2hunter2" + '"'
        self.assertEqual(len(ss.scan_text(line)), 1)

    def test_placeholder_and_ignore(self):
        self.assertEqual(ss.scan_text("password" + ' = "changeme123"'), [])
        self.assertEqual(ss.scan_text(FAKE_AWS + " # secretsniff:ignore"), [])


if __name__ == "__main__":
    unittest.main()
