import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
import tempfile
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
        uri = urlsplit(x.link(cfg, {"endpoint": "203.0.113.10", "public_key": "B"*43, "server_name": "Kansas-1"}, item))
        self.assertEqual(uri.username, item["id"])
        self.assertEqual(uri.port, 443)
        self.assertEqual(uri.fragment, "customer-1-Kansas-1")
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

    def test_server_name_precedence_and_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "manager.conf"
            self.assertEqual(x.resolve_server_name({"server_name": "Tokyo-2"}, p), "Tokyo-2")
            p.write_text("VPS_NAME=Kansas-1\nUSERNAMES=miracle\n")
            self.assertEqual(x.resolve_server_name({"server_name": "Tokyo-2"}, p), "Kansas-1")
            p.write_text("VPS_NAME=bad name\n")
            with self.assertRaises(ValueError):
                x.resolve_server_name({}, p)
            p.write_text("VPS_NAME=one\nVPS_NAME=two\n")
            with self.assertRaises(ValueError):
                x.resolve_server_name({}, p)

    def test_legacy_metadata_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "absent.conf"
            with patch("builtins.input", return_value="HongKong-1"):
                self.assertEqual(x.resolve_server_name({}, p), "HongKong-1")

    def test_refresh_all_preserves_credentials(self):
        first = x.client("miracle")
        second = x.client("test")
        cfg = x.build_config(443, "example.org", "A"*43, "0123456789abcdef", first)
        cfg["inbounds"][0]["settings"]["clients"].append(second)
        meta = {"endpoint": "203.0.113.10", "public_key": "B"*43}
        with patch.object(x, "load", return_value=(cfg, meta)), \
             patch.object(x.os, "geteuid", return_value=0), \
             patch.object(x, "resolve_server_name", return_value="Tokyo-2"), \
             patch.object(x, "atomic_write") as save, \
             patch.object(x, "export") as export, \
             patch.object(x, "live_update") as update:
            x.main(["export-all"])
            update.assert_not_called()
            self.assertEqual(meta["server_name"], "Tokyo-2")
            save.assert_called_once()
            self.assertEqual(export.call_count, 2)
            self.assertTrue(x.link(cfg, meta, first).endswith("#miracle-Tokyo-2"))
            self.assertEqual(cfg["inbounds"][0]["settings"]["clients"], [first, second])

    def test_export_filename_and_legacy_migration(self):
        item = x.client("miracle")
        cfg = x.build_config(443, "example.org", "A"*43, "0123456789abcdef", item)
        meta = {"endpoint": "203.0.113.10", "public_key": "B"*43, "server_name": "Tokyo-2"}
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(x, "PROFILES", Path(tmp)), \
             patch.object(x.os, "fchown"):
            legacy = Path(tmp) / "miracle.txt"
            prior = Path(tmp) / "miracle-Kansas-1.txt"
            legacy.write_text(x.link(cfg, meta, item) + "\n")
            prior.write_text(x.link(cfg, dict(meta, server_name="Kansas-1"), item) + "\n")
            x.export(cfg, meta, item)
            new = Path(tmp) / "miracle-Tokyo-2.txt"
            self.assertEqual(new.read_text(), x.link(cfg, meta, item) + "\n")
            self.assertEqual(new.stat().st_mode & 0o777, 0o600)
            self.assertFalse(legacy.exists())
            self.assertFalse(prior.exists())
            x.export(cfg, meta, item)
            self.assertEqual(list(Path(tmp).glob("*.txt")), [new])

    def test_export_collision_does_not_overwrite_or_remove_legacy(self):
        item = x.client("miracle")
        cfg = x.build_config(443, "example.org", "A"*43, "0123456789abcdef", item)
        meta = {"endpoint": "203.0.113.10", "public_key": "B"*43, "server_name": "Tokyo-2"}
        with tempfile.TemporaryDirectory() as tmp, patch.object(x, "PROFILES", Path(tmp)):
            legacy = Path(tmp) / "miracle.txt"
            legacy.write_text(x.link(cfg, meta, item))
            dest = Path(tmp) / "miracle-Tokyo-2.txt"
            dest.write_text("unrelated")
            with self.assertRaises(ValueError):
                x.export(cfg, meta, item)
            self.assertEqual(dest.read_text(), "unrelated")
            self.assertTrue(legacy.exists())

    def test_revoke_removes_both_names_but_preserves_other_clients(self):
        item = x.client("miracle")
        other = x.client("other")
        cfg = x.build_config(443, "example.org", "A"*43, "0123456789abcdef", item)
        cfg["inbounds"][0]["settings"]["clients"].append(other)
        meta = {"endpoint": "203.0.113.10", "public_key": "B"*43, "server_name": "Tokyo-2"}
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(x, "PROFILES", Path(tmp)), \
             patch.object(x, "load", return_value=(cfg, meta)), \
             patch.object(x.os, "geteuid", return_value=0), \
             patch.object(x, "live_update") as update:
            for name in ("miracle.txt", "miracle-Tokyo-2.txt"):
                (Path(tmp) / name).write_text(x.link(cfg, meta, item))
            unrelated = Path(tmp) / "other.txt"
            unrelated.write_text(x.link(cfg, meta, other))
            x.main(["revoke", "miracle"])
            update.assert_called_once()
            self.assertEqual(list(Path(tmp).glob("*.txt")), [unrelated])
            self.assertEqual(cfg["inbounds"][0]["settings"]["clients"], [other])

    def test_refresh_migrates_colliding_legacy_names(self):
        first = x.client("miracle")
        second = x.client("miracle-Tokyo-2")
        cfg = x.build_config(443, "example.org", "A"*43, "0123456789abcdef", first)
        cfg["inbounds"][0]["settings"]["clients"].append(second)
        meta = {"endpoint": "203.0.113.10", "public_key": "B"*43, "server_name": "Tokyo-2"}
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(x, "PROFILES", Path(tmp)), \
             patch.object(x.os, "fchown"), \
             patch.object(x.os, "geteuid", return_value=0), \
             patch.object(x, "load", return_value=(cfg, meta)), \
             patch.object(x, "ensure_server_name"), \
             patch.object(x, "live_update") as update:
            for item in (first, second):
                (Path(tmp) / (item["email"] + ".txt")).write_text(x.link(cfg, meta, item))
            x.main(["export-all"])
            update.assert_not_called()
            for item in (first, second):
                self.assertEqual((Path(tmp) / (item["email"] + "-Tokyo-2.txt")).read_text().strip(), x.link(cfg, meta, item))
            self.assertFalse((Path(tmp) / "miracle.txt").exists())

    def test_unique_credentials(self):
        self.assertNotEqual(x.client("one")["id"], x.client("two")["id"])

if __name__ == "__main__":
    unittest.main()
