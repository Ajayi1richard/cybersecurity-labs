import socket
import unittest

import reconkit as rk


class Tests(unittest.TestCase):
    def test_target_validation(self):
        self.assertEqual(rk.clean_target("https://Example.com/x"), "example.com")
        for bad in ("-oN file", "a b", "10.0.0.0/24", "x;ls"):
            with self.assertRaises(ValueError):
                rk.clean_target(bad)

    def test_needs_permission(self):
        self.assertEqual(rk.main(["127.0.0.1"]), 2)

    def test_open_port(self):
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            self.assertIsNotNone(rk.check_port("127.0.0.1", server.getsockname()[1]))

    def test_html_escaped(self):
        self.assertNotIn("<script>", rk.render({"banner": "<script>"}))


if __name__ == "__main__":
    unittest.main()
