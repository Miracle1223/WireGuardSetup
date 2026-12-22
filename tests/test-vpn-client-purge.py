import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

root=Path(__file__).resolve().parents[1]
def load(name, file):
    spec=importlib.util.spec_from_file_location(name, root/file)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
p=load("purge","vpn-client-purge.py")
x=load("xray","xray-config.py")
KEY="A"*43+"="
OTHER="B"*43+"="
SERVER=f"[Interface]\nPrivateKey = secret\nListenPort = 51820\n# WG-CLIENT alice\n[Peer]\nPublicKey = {OTHER}\nAllowedIPs = 10.0.0.2/32\n"
CLIENT=f"[Interface]\nPrivateKey = clientsecret\n[Peer]\nPublicKey = {KEY}\nEndpoint = host:51820\n"

class Tests(unittest.TestCase):
    def test_wg_strip(self):
        stripped,count=p.wg_server_without_peers(SERVER)
        self.assertEqual(count,1)
        self.assertEqual(stripped,"[Interface]\nPrivateKey = secret\nListenPort = 51820\n")
        self.assertTrue(p.wg_profile_matches(CLIENT,KEY))
        self.assertFalse(p.wg_profile_matches(CLIENT,OTHER))
        with self.assertRaises(ValueError):
            p.wg_profile_matches(CLIENT+"[Peer]\nPublicKey = "+OTHER+"\n",KEY)

    def test_wg_revoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp); wg=base/"wg"; wg.mkdir()
            conf=wg/"wg0.conf"; conf.write_text(SERVER)
            manager=base/"manager"; manager.mkdir()
            export=base/"installer"; export.mkdir()
            a=manager/"alice.conf"; a.write_text(CLIENT)
            b=export/"bob.conf"; b.write_text(CLIENT)
            unrelated=manager/"other.conf"; unrelated.write_text(CLIENT.replace(KEY, OTHER))
            events=[]
            def cmd(*args,**kw):
                events.append(args)
                if args==("wg","show","wg0","public-key") or args==("wg","pubkey"): return KEY
                if args==("wg","show","wg0","peers"): return OTHER if "[Peer]" in conf.read_text() else ""
                if args==("wg-quick","strip","wg0"): return conf.read_text()
                return ""
            with patch.object(p,"WG",wg),patch.object(p.wgport,"read_file",side_effect=lambda f:f.read_text()), \
                 patch.object(p.wgport,"secure_dir"),patch.object(p.wgport,"atomic",side_effect=lambda path,data:path.write_text(data)), \
                 patch.object(p,"run",side_effect=cmd),patch.object(p,"confirm",return_value=True):
                p.purge_wg("wg0",manager,export,"test")
            self.assertNotIn("[Peer]",conf.read_text())
            self.assertFalse(a.exists()); self.assertFalse(b.exists()); self.assertTrue(unrelated.exists())
            self.assertIn(("wg","syncconf","wg0","/dev/stdin"),events)

    def test_index(self):
        # Client may occur before the server certificate.
        index="V\t301010000000Z\t\t02\tunknown\t/CN=miracle\nV\t301010000000Z\t\t01\tunknown\t/CN=server_abc\nR\t301010000000Z\t261222000000Z\t03\tunknown\t/CN=old\n"
        self.assertEqual(p.parse_index(index,"server_abc"),[("V","miracle","02"),("R","old","03")])
        with self.assertRaises(ValueError):
            p.parse_index(index.replace("/CN=old","/CN=server_other"),"server_abc")

    def test_openvpn_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp); ovpn=base/"server"; ovpn.mkdir()
            easy=ovpn/"easy-rsa"; easy.mkdir(); pki=easy/"pki"; pki.mkdir()
            (easy/"AUTH_MODE_GENERATED").write_text("pki")
            (easy/"SERVER_NAME_GENERATED").write_text("server_abc")
            (ovpn/"server.conf").write_text("cert server_abc.crt\nca ca.crt\ncrl-verify crl.pem\n")
            index=pki/"index.txt"; index.write_text("V\t301010000000Z\t\t01\tunknown\t/CN=server_abc\nV\t301010000000Z\t\t02\tunknown\t/CN=miracle\n")
            (pki/"crl.pem").write_text("new CRL")
            (ovpn/"ipp.txt").write_text("miracle,10.8.0.2\n")
            private=pki/"private"; private.mkdir(); (private/"miracle.key").write_text("key")
            manager=base/"manager"; manager.mkdir(); profile=manager/"miracle.ovpn";profile.write_text("profile")
            calls=[]
            def cmd(*args,**kwargs):
                calls.append(args)
                if "revoke-issued" in args:
                    index.write_text(index.read_text().replace("V\t301010000000Z\t\t02", "R\t301010000000Z\t261222000000Z\t02"))
                return ""
            with patch.object(p,"OVPN",ovpn),patch.object(p.wgport,"read_file",side_effect=lambda f:f.read_text()), \
                 patch.object(p.wgport,"secure_dir"),patch.object(p.wgport,"atomic",side_effect=lambda path,data,**kw:path.write_text(data)), \
                 patch.object(p,"run",side_effect=cmd),patch.object(p,"confirm",return_value=True), \
                 patch.object(p,"ovpn_matches",side_effect=lambda path,*args:path==profile):
                p.purge_openvpn(manager,"test")
            self.assertIn("/CN=server_abc",index.read_text())
            self.assertIn("R\t",index.read_text())
            self.assertEqual((ovpn/"crl.pem").read_text(),"new CRL")
            self.assertFalse(profile.exists());self.assertFalse((private/"miracle.key").exists())
            self.assertEqual((ovpn/"ipp.txt").read_text(),"")
            self.assertIn(("systemctl","start","openvpn-server@server.service"),calls)

    def test_xray_confirm_and_revoke(self):
        cfg=x.build_config(443,"example.org","A"*43,"0123456789abcdef",x.client("alice"))
        meta={"public_key":"B"*43,"endpoint":"203.0.113.10","server_name":"test"}
        with tempfile.TemporaryDirectory() as tmp:
            profiles=Path(tmp); link=profiles/"alice.txt"; link.write_text(x.link(cfg,meta,cfg["inbounds"][0]["settings"]["clients"][0]))
            other=profiles/"unrelated.txt"; other.write_text("unrelated")
            with patch.object(x,"load",return_value=(cfg,meta)),patch.object(x,"PROFILES",profiles),patch.object(x.os,"geteuid",return_value=0),patch.object(x,"live_update") as update,patch("builtins.input",return_value="no"):
                x.main(["purge-all"]); update.assert_not_called(); self.assertTrue(link.exists())
            with patch.object(x,"load",return_value=(cfg,meta)),patch.object(x,"PROFILES",profiles),patch.object(x.os,"geteuid",return_value=0),patch.object(x,"live_update") as update,patch("builtins.input",return_value="REMOVE ALL XRAY"):
                x.main(["purge-all"]); update.assert_called_once(); self.assertFalse(link.exists()); self.assertTrue(other.exists())
                self.assertEqual(cfg["inbounds"][0]["settings"]["clients"],[])

if __name__=="__main__":
    unittest.main()
