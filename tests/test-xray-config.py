import importlib.util
from pathlib import Path
import unittest
from urllib.parse import urlsplit, parse_qs

spec = importlib.util.spec_from_file_location("xray", Path(__file__).resolve().parents[1] / "xray-config.py")
x = importlib.util.module_from_spec(spec)
spec.loader.exec_module(x)

class TestConfig(unittest.TestCase):
    def test_keys(self):
        private, public = "A" * 43, "B" * 43
        for label in ("Password (PublicKey)", "Public key", "Password"):
            self.assertEqual(x.parse_keys(f"PrivateKey: {private}\n{label}: {public}\nHash32: abc"), (private, public))
        with self.assertRaises(ValueError):
            x.parse_keys("bad output")

    def test_link(self):
        item = x.client("customer-1")
        cfg = x.build_config(443, "example.org", "A"*43, "0123456789abcdef", item)
        uri = urlsplit(x.link(cfg, {"endpoint": "203.0.113.10", "public_key": "B"*43}, item))
        self.assertEqual(uri.username, item["id"])
        self.assertEqual(uri.port, 443)
        self.assertEqual(parse_qs(uri.query)["pbk"], ["B"*43])
        self.assertNotIn("A"*43, uri.geturl())
        self.assertEqual(cfg["routing"]["rules"][0]["outboundTag"], "blocked")

    def test_validation(self):
        x.validate("203.0.113.10", "example.org", "Customer-1")
        for name in ("../secrets", "a b", "", "a/b"):
            with self.assertRaises(ValueError):
                x.validate("203.0.113.10", "example.org", name)
        for target in ("localhost", "127.0.0.1", "foo:443"):
            with self.assertRaises(ValueError):
                x.validate("203.0.113.10", target, "client")

    def test_unique_credentials(self):
        self.assertNotEqual(x.client("one")["id"], x.client("two")["id"])

if __name__ == "__main__":
    unittest.main()
