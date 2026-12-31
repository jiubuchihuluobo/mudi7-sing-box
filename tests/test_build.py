import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import tarfile
import hashlib

import build
import config
import fetch_assets
import node_ssh


class Builder(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((build.ROOT / "settings.example.json").read_bytes())
        self.cn = ["1.2.3.0/24", "2400:1234::/32"]

    def test_refuse_demo(self):
        with self.assertRaises(ValueError):
            config.configuration(self.data, "local")

    def test_reject_invalid_download(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            source, target = folder / "source", folder / "target"
            source.write_bytes(b"wrong")
            target.write_bytes(b"existing")
            entry = {"url": source.as_uri(), "sha256": hashlib.sha256(b"expected").hexdigest()}
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                fetch_assets.fetch(target, entry)
            self.assertEqual(target.read_bytes(), b"existing")

    def test_ssh_alias(self):
        with patch("node_ssh.subprocess.run") as run:
            for host in ("", "-Fconfig", "host extra"):
                with self.assertRaises(ValueError):
                    node_ssh.settings([], host)
            run.assert_not_called()

    def test_optional_lan_api(self):
        self.assertNotIn("services", config.configuration(self.data, "local", demo=True))
        self.data["lan_api"] = {"listen": "192.168.33.1", "allow_unauthenticated": True}
        build.render(self.data, self.cn, demo=True)
        cfg = config.configuration(self.data, "local", demo=True)
        service, = cfg["services"]
        self.assertEqual((service["listen"], service["listen_port"], service["bind_interface"]),
                         ("192.168.33.1", 19091, "br-lan"))
        self.assertNotIn("secret", service)
        self.assertEqual(cfg["experimental"]["clash_api"]["external_controller"], "127.0.0.1:19090")
        self.data["lan_api"] = {"listen": "10.0.0.1", "secret": "example-local-test"}
        cfg = config.configuration(self.data, "local", demo=True)
        self.assertEqual(cfg["services"][0]["secret"], "example-local-test")

    def test_lan_api_requires_explicit_access(self):
        for opts in ({"listen": "0.0.0.0", "allow_unauthenticated": True},
                     {"listen": "1.1.1.1", "allow_unauthenticated": True},
                     {"listen": "10.0.0.1"}, {"listen": "10.0.0.1", "secret": ""},
                     {"listen": "10.0.0.1", "secret": " trailing "},
                     {"listen": "10.0.0.1", "allow_unauthenticated": "true"},
                     {"listen": "10.0.0.1", "allow_unauthenticated": True, "secret": "test"}):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                config.configuration(dict(self.data, lan_api=opts), "local", demo=True)

    def test_missing_nodes(self):
        self.data["nodes"] = []
        with self.assertRaises(ValueError):
            config.configuration(self.data, "local")

    def test_pin(self):
        self.data["nodes"][0]["spki_base64"] = "ab" * 32
        with self.assertRaises(ValueError):
            config.configuration(self.data, "local", demo=True)

    def test_scope(self):
        self.data["clients"] = []
        with self.assertRaises(ValueError):
            build.render(self.data, self.cn)
        policy, _ = build.render(self.data, self.cn, all_lan=True)
        self.assertNotIn("ether saddr != @proxy_clients", policy)
        for chain in ("classify", "before_ct", "dns", "guard", "protect"):
            body = policy.split("chain "+chain+" {")[1].split("\n    }")[0]
            self.assertIn("ether saddr @bypass_clients return", body)
        self.data["clients"] = ["02:00:00:00:00:ab"]
        with self.assertRaises(ValueError):
            build.render(self.data, self.cn, all_lan=True)
        self.data["bypass_clients"] = self.data["clients"]
        with self.assertRaises(ValueError):
            build.render(self.data, self.cn)

    def test_bad_inputs(self):
        for field, bad in [("clients", "00:11:22:33:44:55; drop"),
                           ("force_direct", "0.0.0.0/0"), ("force_proxy", "192.168.8.0/24"),
                           ("force_proxy", "::/0"), ("force_direct", "1.1.1.1; flush ruleset")]:
            with self.subTest(field=field, bad=bad), self.assertRaises(ValueError):
                build.render({**self.data, field: [bad]}, self.cn, demo=True)
        with self.assertRaises(ValueError):
            build.render(self.data, self.cn[:1], demo=True)

    def test_pack(self):
        # No real nodes or network requests. Use synthetic credentials only in the temp dir.
        hy2 = self.data["nodes"][0]
        hy2.update(server="2606:4700:4700::1111", sni="demo.example.org", password="test-fixture",
                   spki_base64="AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        self.data.update(nodes=[hy2], clients=["02:00:00:00:00:ab"])
        with tempfile.TemporaryDirectory() as tmp, patch.object(build, "DIST", Path(tmp)):
            settings = Path(tmp, "fixture.json")
            settings.write_text(json.dumps(self.data))
            with patch.object(sys, "argv", ["build.py", "pack", "--settings", str(settings)]):
                build.main()
            with tarfile.open(next(Path(tmp).glob("*.tar.gz"))) as archive:
                entries = {m.name: m for m in archive}
                self.assertEqual(entries["mudi-sb/config.json"].mode, 0o600)
                self.assertEqual(entries["mudi-sb/sing-box"].mode, 0o700)
                manifest = archive.extractfile("mudi-sb/SHA256SUMS").read().decode()
                self.assertEqual(len(manifest.splitlines()), len(entries)-1)
                for row in manifest.splitlines():
                    h, name = row.split()
                    payload = archive.extractfile("mudi-sb/"+name).read()
                    self.assertEqual(hashlib.sha256(payload).hexdigest(), h)
                    if name != "config.json":
                        self.assertNotIn(b"test-fixture", payload)


if __name__ == "__main__":
    unittest.main()
