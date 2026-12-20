import unittest
import time
from unittest.mock import patch, Mock
from fastapi import HTTPException
import main

class TLSAuthorizationTests(unittest.TestCase):
    def test_hostname(self):
        self.assertEqual(main.hostname("https://WWW.Example.com/path"), "www.example.com")
        for h in ("http://example.com", "example.com:80", "127.0.0.1", "https://[::1]",
                  "https://u@example.com", "https://example.com?q=1", "-x.example.com",
                  "https://example.com#fragment"):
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

    def test_challenge_bound_to_host_and_token(self):
        with patch.object(main, "dns_authorization", True):
            a=main.authorize(main.Target(target="https://example.com"))
        name, value=main.challenge_record("example.com",a["challenge"])
        self.assertEqual(name, a["recordName"])
        self.assertEqual(value, a["recordValue"])
        self.assertNotEqual(main.challenge_record("other.example",a["challenge"])[1],value)
        self.assertNotIn(a["challenge"],value)
        with self.assertRaises(HTTPException):
            main.challenge_record("example.com",f"{int(time.time())-main.TTL-1}."+("a"*64))

    def test_dns_proof_exact_match(self):
        token=f"{int(time.time())}."+("b"*64)
        _,value=main.challenge_record("example.com",token)
        with patch("main.subprocess.run",return_value=Mock(returncode=0,stdout='"'+value+'"\n')):
            main.prove_control("example.com",token)
        with patch("main.subprocess.run",return_value=Mock(returncode=0,stdout='"wrong"\n')):
            with self.assertRaises(HTTPException): main.prove_control("example.com",token)

    def test_mixed_private_dns_rejected(self):
        rows=[(0,0,0,"",("8.8.8.8",443)),(0,0,0,"",("10.0.0.1",443))]
        with patch("main.socket.getaddrinfo",return_value=rows):
            with self.assertRaises(HTTPException): main.resolve_public("example.com")

    def test_no_consent_or_dns_proof_no_tls(self):
        with patch.object(main,"allowed",set()), patch.object(main,"dns_authorization",True), patch("main.probe") as probe:
            with self.assertRaises(HTTPException):
                main.scan(main.Request(target="example.com",authorized=False))
            with self.assertRaises(HTTPException):
                main.scan(main.Request(target="example.com",authorized=True))
            probe.assert_not_called()

    def test_proof_before_probe_pinned_addresses(self):
        token=f"{int(time.time())}."+("a"*64)
        with patch.object(main,"allowed",set()),patch.object(main,"dns_authorization",True),patch.object(main,"last",-100),patch("main.resolve_public",return_value=["8.8.8.8"]),patch("main.prove_control",side_effect=HTTPException(403,"No proof")),patch("main.probe") as probe:
            with self.assertRaises(HTTPException): main.scan(main.Request(target="example.com",authorized=True,challenge=token))
            probe.assert_not_called()
        with patch.object(main,"allowed",set()),patch.object(main,"dns_authorization",True),patch.object(main,"last",-100),patch("main.resolve_public",return_value=["8.8.8.8"]),patch("main.prove_control") as proof,patch("main.probe",return_value={"ip":"8.8.8.8"}) as probe:
            result=main.scan(main.Request(target="example.com",authorized=True,challenge=token))
            proof.assert_called_once_with("example.com",token)
            probe.assert_called_once_with("example.com","8.8.8.8")
            self.assertEqual(result["authorization"],"DNS TXT control verified")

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
