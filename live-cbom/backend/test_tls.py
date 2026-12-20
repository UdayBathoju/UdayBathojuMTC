import unittest
from unittest.mock import patch, Mock
from fastapi import HTTPException
from fastapi.testclient import TestClient
import main

class PublicTLSDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.last = patch.object(main, "last", -100.0)
        self.recent = patch.object(main, "recent_ips", {})
        self.enabled = patch.object(main, "public_discovery", True)
        for p in (self.last, self.recent, self.enabled):
            p.start()
            self.addCleanup(p.stop)

    def test_hostname(self):
        self.assertEqual(main.hostname("https://WWW.Example.com/path"), "www.example.com")
        for h in ("http://example.com", "example.com:80", "127.0.0.1", "https://[::1]",
                  "https://u@example.com", "https://example.com?q=1", "-x.example.com",
                  "https://example.com#fragment", "https://localhost"):
            with self.subTest(h=h), self.assertRaises(HTTPException):
                main.hostname(h)

    def test_public_only(self):
        for ip in ["127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.0.1",
                   "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
                   "::1", "::ffff:8.8.8.8", "64:ff9b::808:808", "fc00::1", "fe80::1",
                   "2002:0808:0808::1", "2001:0000::1"]:
            with self.subTest(ip=ip):
                self.assertFalse(main.is_public(ip))
        self.assertTrue(main.is_public("8.8.8.8"))
        self.assertTrue(main.is_public("2606:4700:4700::1111"))

    def test_mixed_private_dns_rejected(self):
        rows = [(0,0,0,"",("8.8.8.8",443)),(0,0,0,"",("10.0.0.1",443))]
        with patch("main.socket.getaddrinfo", return_value=rows) as dns, patch("main.probe") as probe:
            with self.assertRaises(HTTPException):
                main.scan(main.Target(target="example.com"))
            dns.assert_called_once()
            self.assertEqual(dns.call_args.args[0], "example.com.")
            probe.assert_not_called()

    def test_public_discovery_needs_only_target_and_pins_ips(self):
        ips = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222", "8.8.4.4"]
        with patch("main.resolve_public", return_value=ips) as dns, patch("main.probe", side_effect=lambda h,ip: {"ip":ip}) as probe:
            result = main.scan(main.Target(target="example.com"))
            dns.assert_called_once_with("example.com")
            self.assertEqual(result["discoveryMode"], "Public TLS handshake")
            self.assertEqual(result["endpoints"], [{"ip":ip} for ip in ips[:4]])
            self.assertCountEqual([c.args for c in probe.call_args_list], [("example.com",ip) for ip in ips[:4]])

    def test_api_uses_target_only(self):
        with patch("main.resolve_public", return_value=["8.8.8.8"]),patch("main.probe", return_value={"ip":"8.8.8.8"}):
            client=TestClient(main.app)
            health=client.get("/api/status")
            self.assertTrue(health.json()["publicHandshake"])
            self.assertEqual(health.headers["Cache-Control"],"no-store")
            result=client.post("/api/scan",json={"target":"example.com"})
            self.assertEqual(result.status_code,200)
            self.assertEqual(result.json()["discoveryMode"],"Public TLS handshake")
            self.assertEqual(client.post("/api/authorize",json={"target":"example.com"}).status_code,404)

    def test_endpoint_cooldown_applies_to_dns_aliases(self):
        with patch("main.resolve_public",return_value=["8.8.8.8"]),patch("main.probe",return_value={"ip":"8.8.8.8"}) as probe:
            main.scan(main.Target(target="example.com"))
            main.last=-100
            with self.assertRaises(HTTPException) as error:
                main.scan(main.Target(target="alias.example.com"))
            self.assertEqual(error.exception.status_code,429)
            probe.assert_called_once()

    def test_kill_switch(self):
        with patch.object(main,"public_discovery",False),patch("main.resolve_public") as dns:
            with self.assertRaises(HTTPException) as error:
                main.scan(main.Target(target="example.com"))
            self.assertEqual(error.exception.status_code,503)
            dns.assert_not_called()

    def test_hybrid_evidence_requires_verified_transcript(self):
        out=b"Protocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\nNegotiated TLS1.3 group: X25519MLKEM768\nSignature type: RSA-PSS\nVerification: OK\n"
        with patch("main.subprocess.run",return_value=Mock(returncode=0,stdout=out,stderr=b"")):
            result=main.openssl_probe("example.com","8.8.8.8",hybrid=True)
            self.assertTrue(result["verified"])
            self.assertEqual(result["group"],"X25519MLKEM768")
        with patch("main.subprocess.run",return_value=Mock(returncode=1,stdout=out,stderr=b"")):
            self.assertFalse(main.openssl_probe("example.com","8.8.8.8",hybrid=True)["verified"])

if __name__=="__main__":
    unittest.main()
