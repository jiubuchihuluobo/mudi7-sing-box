import json
import unittest
from pathlib import Path
import config
import build


class Audit(unittest.TestCase):
    def setUp(self):
        self.settings = json.loads(Path("settings.example.json").read_bytes())
        self.node = dict(self.settings["nodes"][0], server="1.1.1.1", password="test-only",
                         sni="local-hy2", spki_base64="AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")

    def test_single_label(self):
        tls = config.endpoint(self.node, False)["tls"]
        self.assertEqual(tls["server_name"], "local-hy2")
        self.assertEqual(tls["certificate_public_key_sha256"], [self.node["spki_base64"]])
        self.assertFalse(tls.get("insecure"))
        for s in ("-a", "a-", "127.0.0.1", "a..cn", "x.invalid", "ab cd", "test.", "a"*64, "A-.cn"):
            with self.subTest(s=s), self.assertRaises(ValueError):
                config.endpoint({**self.node, "sni":s}, False)

    def test_private_queries(self):
        import re
        rules = config.configuration(self.settings, "test", True)["dns"]["rules"]
        def classify(name):
            for r in rules:
                if (any(re.search(p, name) for p in r.get("domain_regex", []))
                        or name in r.get("domain", [])
                        or any(name == s or name.endswith("." + s) for s in r.get("domain_suffix", []))):
                    return r.get("server", r["action"])
            return "public"
        for name in ("printer", "test.home.arpa", "foo.local", "1.0.64.100.in-addr.arpa",
                     "1.0.254.169.in-addr.arpa", "1.8.e.f.ip6.arpa", "1.b.e.f.ip6.arpa"):
            self.assertEqual(classify(name), "predefined", name)
        for name in ("router.lan", "console.gl-inet.com", "1.8.168.192.in-addr.arpa"):
            self.assertEqual(classify(name), "local", name)
        for name in ("baidu.com", "router.gl-inet.com", "1.0.63.100.in-addr.arpa", "1.0.128.100.in-addr.arpa"):
            self.assertEqual(classify(name), "public", name)

    def test_no_unused_sniff(self):
        cfg = config.configuration(self.settings, "test", True)
        self.assertNotIn("sniff", [r["action"] for r in cfg["route"]["rules"]])
        self.assertFalse(cfg["dns"].get("reverse_mapping",False))
        self.assertEqual(cfg["route"]["final"],"LA02")

    def test_guard(self):
        for entire in [False, True]:
            if entire:
                self.settings["clients"] = []
            text,_ = build.render(self.settings, ["1.1.1.0/24","2401::/32"], entire, True)
            self.assertIn("table inet mudi_lock {", text[:500])
            self.assertIn("chain guard", text.partition("table inet mudi_sb {")[0])
            self.assertNotIn("udp sport 68 udp dport 67 return",text)
