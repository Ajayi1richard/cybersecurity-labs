import pathlib
import tempfile
import unittest

import filewatch as fw


class Tests(unittest.TestCase):
    def test_detects_changes(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "a").write_text("1")
            (root / "b").write_text("2")
            old = fw.snapshot(d)
            (root / "a").write_text("changed")
            (root / "b").unlink()
            (root / "c").write_text("3")
            self.assertEqual(fw.compare(old, fw.snapshot(d)),
                             {"added": ["c"], "deleted": ["b"], "changed": ["a"]})


if __name__ == "__main__":
    unittest.main()
