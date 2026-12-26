import json
import pathlib
import unittest

import vulnscan as vs

SAMPLE = pathlib.Path(__file__).parent.parent / "samples" / "requirements.txt"


def fake_query(ecosystem, name, version):
    if name != "flask":
        return []
    return [{"id": "TEST-1", "aliases": ["CVE-0000-0000"],
             "affected": [{"package": {"ecosystem": "PyPI", "name": "Flask"},
                           "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "9.9"}]}]}]}]


class Tests(unittest.TestCase):
    def test_scan(self):
        report = vs.scan(str(SAMPLE), fake_query)
        self.assertEqual(report["checked"], 2)
        self.assertEqual(report["findings"][0]["fixed_in"], ["9.9"])

    def test_unpinned_is_reported(self):
        self.assertEqual(vs.parse_requirements("django>=4  # note"), ([], ["django>=4"]))

    def test_package_lock(self):
        lock = {"packages": {"": {}, "node_modules/a/node_modules/@x/y": {"version": "1.0.0"}}}
        self.assertEqual(vs.parse_package_lock(json.dumps(lock))[0], [("npm", "@x/y", "1.0.0")])


if __name__ == "__main__":
    unittest.main()
