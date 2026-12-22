import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("wgport", Path(__file__).resolve().parents[1] / "wireguard-port.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
KEY = "A" * 43 + "="
OTHER = "B" * 43 + "="
SERVER = """[Interface]
PrivateKey = secret
ListenPort = 51820
PostUp = /etc/wireguard/wg-firewall.sh up wg0 eth0 51820 10.0.0.0/24
PostDown = /etc/wireguard/wg-firewall.sh down wg0 eth0 51820 10.0.0.0/24

[Peer]
PublicKey = client-key
AllowedIPs = 10.0.0.2/32
"""
CLIENT = f"""[Interface]
PrivateKey = secret
[Peer]
PublicKey = {KEY}
Endpoint = example.org:51820
AllowedIPs = 0.0.0.0/0
[Peer]
PublicKey = {OTHER}
Endpoint = other.example.org:51820
"""

class Tests(unittest.TestCase):
    def test_server(self):
        new = p.server_config(SERVER, "wg0", "eth0", 51820, 53123)
        self.assertEqual(new, SERVER.replace("51820", "53123"))
        with self.assertRaises(ValueError):
            p.server_config(SERVER.replace("PostDown", "PreDown"), "wg0", "eth0", 51820, 53123)
        with self.assertRaises(ValueError):
            p.server_config(SERVER.replace("ListenPort", "SaveConfig = true\nListenPort"), "wg0", "eth0", 51820, 53123)

    def test_client(self):
        text, changed = p.client_config(CLIENT, KEY, 53123)
        self.assertTrue(changed)
        self.assertEqual(text, CLIENT.replace("Endpoint = example.org:51820", "Endpoint = example.org:53123"))
        self.assertEqual(p.client_config(CLIENT, "missing", 53123), (CLIENT, False))
        ipv6 = CLIENT.replace("example.org:51820", "[2001:db8::1]:51820", 1)
        self.assertIn("[2001:db8::1]:53123", p.client_config(ipv6, KEY, 53123)[0])
        stale = CLIENT.replace("example.org:51820", "example.org:12345", 1)
        self.assertIn("example.org:53123", p.client_config(stale, KEY, 53123)[0])

    def test_params_and_preservation(self):
        lines = ["SERVER_PORT=51820\n", "OTHER=51820\n"]
        p.replace_value(lines, "SERVER_PORT", 51820, 53123)
        self.assertEqual(lines, ["SERVER_PORT=53123\n", "OTHER=51820\n"])
        body = CLIENT.replace("Endpoint = example.org:51820", "Endpoint = example.org:51820  # comment")
        self.assertIn("example.org:53123  # comment", p.client_config(body, KEY, 53123)[0])

    def test_suggest(self):
        history = [{"old": 20000, "new": 20001}]
        with patch.object(p.secrets, "randbelow", side_effect=[0, 1, 2, 3, 4]), patch.object(p, "free_port", side_effect=[False, True]):
            self.assertEqual(p.suggest_port(20002, history), 20004)

    def run_transaction(self, fail):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            wg = base / "wireguard"
            wg.mkdir()
            conf = wg / "wg0.conf"
            conf.write_text(SERVER)
            params = wg / "params"
            original_params = f"SERVER_WG_NIC=wg0\nSERVER_PUB_NIC=eth0\nSERVER_PORT=51820\nSERVER_PUB_KEY={KEY}\n"
            params.write_text(original_params)
            manager = base / "manager"
            manager.mkdir()
            export = base / "export"
            export.mkdir()
            (manager / "miracle.conf").write_text(CLIENT)
            (export / "test.conf").write_text(CLIENT)
            (manager / "openvpn.ovpn").write_text("leave me")
            events = []
            fail_once = [fail]
            def cmd(*args):
                events.append(args)
                if args[:2] == ("systemctl", "start") and fail_once[0]:
                    fail_once[0] = False
                    raise RuntimeError("mock start failure")
                if args == ("wg", "show", "wg0", "listen-port"):
                    return "53123" if "ListenPort = 53123" in conf.read_text() else "51820"
                if args == ("wg", "show", "wg0", "public-key"):
                    return KEY
                return ""
            def atomic(path, text, mode=0o600):
                path.write_text(text)
            with patch.object(p, "WG", wg), patch.object(p, "HISTORY", wg/"port-history"), \
                 patch.object(p, "read_file", side_effect=lambda path: path.read_text() if path != p.HELPER else "/run/wireguard-firewall-"), \
                 patch.object(p, "secure_dir", side_effect=lambda path, create=False: (path.mkdir(exist_ok=True) if create else None) or path), \
                 patch.object(p, "command", side_effect=cmd), patch.object(p, "atomic", side_effect=atomic), \
                 patch.object(p, "suggest_port", return_value=53123), patch("builtins.input", side_effect=["", "y"]):
                if fail:
                    with self.assertRaisesRegex(RuntimeError, "Original port restored"):
                        p.change("wg0", manager, export)
                    self.assertEqual(conf.read_text(), SERVER)
                    self.assertEqual(params.read_text(), original_params)
                    self.assertEqual((manager/"miracle.conf").read_text(), CLIENT)
                    self.assertFalse((wg/"port-history"/"wg0.json").exists())
                else:
                    p.change("wg0", manager, export)
                    self.assertIn("ListenPort = 53123", conf.read_text())
                    self.assertIn("SERVER_PORT=53123", params.read_text())
                    self.assertIn("example.org:53123", (manager/"miracle.conf").read_text())
                    self.assertIn("example.org:53123", (export/"test.conf").read_text())
                    self.assertIn('"new": 53123', (wg/"port-history"/"wg0.json").read_text())
                self.assertEqual((manager/"openvpn.ovpn").read_text(), "leave me")
                self.assertTrue(all("openvpn" not in str(e) and "xray" not in str(e) for e in events))
                self.assertTrue(list((wg/"port-backups").glob("*/manifest.json")))

    def test_success(self):
        self.run_transaction(False)

    def test_rollback(self):
        self.run_transaction(True)

if __name__ == "__main__":
    unittest.main()
