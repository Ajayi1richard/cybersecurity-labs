import pathlib
import unittest

import phishscan as ps

SAMPLE = pathlib.Path(__file__).parent.parent / "samples" / "phish.eml"


class Tests(unittest.TestCase):
    def test_phish(self):
        report = ps.analyze(SAMPLE.read_bytes())
        self.assertEqual(report["verdict"], "HIGH RISK")
        self.assertTrue(any("goes to 192.0.2.10" in f["text"] for f in report["findings"]))

    def test_normal_mail(self):
        mail = b"From: a@example.com\nAuthentication-Results: x; spf=pass; dmarc=pass\n\nLunch?"
        self.assertEqual(ps.analyze(mail)["score"], 0)

    def test_not_an_email(self):
        with self.assertRaises(ValueError):
            ps.analyze(b"hello")


if __name__ == "__main__":
    unittest.main()
