"""Bounded HTTPS discovery for operator-approved or DNS-authorized public hosts."""
import concurrent.futures
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import socket
import ssl
import subprocess
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi import FastAPI, HTTPException, Request as HttpRequest
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(CORSMiddleware, allow_origins=["https://udaybathoju.github.io"],
                   allow_methods=["GET", "POST"], allow_headers=["Content-Type"])
allowed = {x.strip().lower() for x in os.getenv("CBOM_ALLOWED_HOSTS", "").split(",") if x.strip()}
dns_authorization = os.getenv("CBOM_DNS_AUTHORIZATION", "true").lower() == "true"
slots = threading.BoundedSemaphore(2)
lock = threading.Lock()
last = -100.0
dns_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
TTL = 86400
TLS_PORT = 443  # Fixed in production; overridden only by local integration tests.
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
TOKEN_PATTERN = re.compile(r"([0-9]{10})\.([0-9a-f]{64})\Z")

@app.middleware("http")
async def prevent_cache(request: HttpRequest, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response

class Target(BaseModel):
    target: str = Field(max_length=512)

class Request(Target):
    authorized: bool = False
    challenge: str | None = Field(default=None, max_length=100)

@app.get("/api/status")
def status():
    return {"ready": bool(allowed) or dns_authorization, "publicRestricted": True,
            "dnsAuthorization": dns_authorization, "authorizationVersion": 1,
            "approvedHosts": sorted(allowed), "openssl": ssl.OPENSSL_VERSION}

def hostname(target):
    try:
        p = urlsplit(target.strip() if "://" in target else "https://" + target.strip())
        h = (p.hostname or "").rstrip(".").lower().encode("idna").decode("ascii")
        labels = h.split(".")
        if (p.scheme != "https" or p.port not in (None, 443) or p.username is not None
                or p.password is not None or p.query or p.fragment or len(h) > 230
                or len(labels) < 2 or not all(DOMAIN_LABEL.fullmatch(x) for x in labels)
                or not any(c.isalpha() for c in labels[-1])):
            raise ValueError()
        return h
    except (ValueError, UnicodeError):
        raise HTTPException(400, "Enter an HTTPS hostname on port 443; no credentials, IP literals, query or fragment")

def is_public(ip):
    a = ipaddress.ip_address(ip)
    return (a.is_global and not a.is_multicast and not a.is_reserved
            and not a.is_loopback and not a.is_link_local and not a.is_unspecified
            and not (a.version == 6 and (a.ipv4_mapped or a.sixtofour or a.teredo
                 or a in ipaddress.ip_network("64:ff9b::/96")
                 or a in ipaddress.ip_network("64:ff9b:1::/48"))))

def resolve_public(h):
    try:
        rows = dns_pool.submit(socket.getaddrinfo, h, 443, socket.AF_UNSPEC,
                               socket.SOCK_STREAM).result(timeout=5)
        ips = list(dict.fromkeys(x[4][0] for x in rows))
        if not ips or not all(is_public(ip) for ip in ips):
            raise ValueError()
        return ips
    except Exception:
        raise HTTPException(400, "DNS failed or resolved to a non-public address; scan blocked")

def challenge_record(h, token, now=None):
    m = TOKEN_PATTERN.fullmatch(token or "")
    now = time.time() if now is None else now
    if not m or not 0 <= now - int(m.group(1)) <= TTL:
        raise HTTPException(403, "Authorization challenge missing or expired; request a new one")
    # The public DNS value commits to a private random token, host and issuance time.
    # Reading another owner's TXT record therefore does not reveal their scan token.
    value = "mtc-tls-v1=" + hashlib.sha256((h + "\x00" + token).encode()).hexdigest()
    return "_mtc-tls-authorization." + h, value

@app.post("/api/authorize")
def authorize(r: Target):
    if not dns_authorization:
        raise HTTPException(403, "Self-service DNS authorization is disabled")
    h = hostname(r.target)
    token = f"{int(time.time())}.{secrets.token_hex(32)}"
    name, value = challenge_record(h, token)
    # Pure challenge generation: no network activity, no stored credentials.
    return {"target": h, "challenge": token, "recordName": name, "recordValue": value,
            "expiresAt": int(time.time()) + TTL}

def prove_control(h, token):
    name, expected = challenge_record(h, token)
    try:
        p = subprocess.run(["dig", "+short", "+time=2", "+tries=1", "TXT", name + "."],
                           capture_output=True, text=True, timeout=5)
        if p.returncode == 0 and any(hmac.compare_digest(line.strip(), '"' + expected + '"')
                                    for line in p.stdout.splitlines()):
            return
    except (OSError, subprocess.TimeoutExpired):
        raise HTTPException(503, "DNS TXT resolver unavailable")
    raise HTTPException(403, "TXT authorization not verified. Publish the exact record and wait for DNS propagation.")

def cert_details(der):
    c = x509.load_der_x509_certificate(der)
    k = c.public_key()
    key = ("RSA-" + str(k.key_size) if isinstance(k, rsa.RSAPublicKey) else
           "EC-" + k.curve.name if isinstance(k, ec.EllipticCurvePublicKey) else type(k).__name__)
    def ext(cls):
        try:
            return c.extensions.get_extension_for_class(cls).value
        except x509.ExtensionNotFound:
            return None
    san = ext(x509.SubjectAlternativeName)
    aia = ext(x509.AuthorityInformationAccess)
    crl = ext(x509.CRLDistributionPoints)
    eku = ext(x509.ExtendedKeyUsage)
    signature = c.signature_algorithm_oid
    return {"subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string(),
            "serial": format(c.serial_number, "x"), "publicKey": key,
            "signature": signature.dotted_string, "signatureName": signature._name,
            "validFrom": c.not_valid_before_utc.isoformat(), "validUntil": c.not_valid_after_utc.isoformat(),
            "daysRemaining": (c.not_valid_after_utc - datetime.now(timezone.utc)).days,
            "sha256": c.fingerprint(hashes.SHA256()).hex(),
            "certificateBytes": len(der), "signatureBytes": len(c.signature),
            "publicKeySpkiBytes": len(k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)),
            "dnsNames": san.get_values_for_type(x509.DNSName)[:100] if san else [],
            "extendedKeyUsage": [oid.dotted_string for oid in eku] if eku else [],
            "aiaPresent": aia is not None, "crlDistributionPointsPresent": crl is not None,
            "revocationStatus": "Not checked"}

def openssl_probe(h, ip, hybrid=False):
    args = ["openssl", "s_client", "-connect", ("[" + ip + "]" if ":" in ip else ip) + f":{TLS_PORT}",
            "-servername", h, "-verify_hostname", h, "-verify_return_error", "-tls1_3", "-brief"]
    if hybrid:
        args += ["-groups", "X25519MLKEM768"]
    try:
        p = subprocess.run(args, input=b"", capture_output=True, timeout=7)
        o = (p.stdout + p.stderr).decode(errors="replace")
        group = re.search(r"(?:Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key):\s*([^\r\n]+)", o)
        sig = re.search(r"(?:Signature type|Peer signature type):\s*([^\r\n]+)", o)
        cipher = re.search(r"Ciphersuite:\s*([^\r\n]+)", o)
        if p.returncode == 0 and re.search(r"Verification:\s*OK", o):
            return {"verified": True, "group": group.group(1).strip() if group else None,
                    "peerSignature": sig.group(1).strip() if sig else None,
                    "cipher": cipher.group(1).strip() if cipher else None}
    except (OSError, subprocess.TimeoutExpired):
        return {"verified": False, "status": "Not tested or timed out"}
    return {"verified": False, "status": "Verified handshake not established"}

def probe(h, ip):
    result = {"ip": ip, "attempts": []}
    for v in (ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2):
        a = {"protocol": v.name, "verified": False}
        try:
            ctx = ssl.create_default_context()
            ctx.minimum_version = ctx.maximum_version = v
            with socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(4)
                s.connect((ip, TLS_PORT))
                with ctx.wrap_socket(s, server_hostname=h) as t:
                    der = t.getpeercert(binary_form=True)
                    a.update(protocol=t.version(), cipher=t.cipher()[0], verified=True)
                    try:
                        a.update(cert_details(der))
                        get_chain = getattr(t, "get_unverified_chain", None)
                        chain = get_chain() if get_chain else [der]
                        a["presentedChain"] = [cert_details(c) for c in chain[:12]]
                        a["presentedChainLimited"] = not get_chain or len(chain) > 12
                        get_verified = getattr(t, "get_verified_chain", None)
                        if get_verified:
                            verified_chain = get_verified()
                            a["verifiedChain"] = [cert_details(c) for c in verified_chain[:12]]
                            a["verifiedChainLimited"] = len(verified_chain) > 12
                    except Exception:
                        a["certificateDetailsError"] = "Some certificate details could not be decoded"
        except ssl.SSLCertVerificationError:
            a["error"] = "Certificate trust, validity or hostname verification failed"
        except Exception:
            a["error"] = "Verified handshake not established"
        result["attempts"].append(a)
    result["tls13Details"] = openssl_probe(h, ip)
    result["hybridDetails"] = openssl_probe(h, ip, hybrid=True)
    hy = result["hybridDetails"]
    result["hybrid"] = ("X25519MLKEM768 verified" if hy.get("verified") and
                         re.search(r"\bX25519MLKEM768\b", hy.get("group") or "") else
                         "Not tested" if hy.get("status") == "Not tested or timed out" else "Not established")
    return result

@app.post("/api/scan")
def scan(r: Request):
    global last
    if not r.authorized:
        raise HTTPException(400, "Confirm that you are authorized to test this hostname")
    h = hostname(r.target)
    if h not in allowed and not dns_authorization:
        raise HTTPException(403, "Hostname not approved by scanner operator")
    if h not in allowed:
        challenge_record(h, r.challenge)
    if not slots.acquire(False):
        raise HTTPException(429, "Scanner busy; retry shortly")
    try:
        with lock:
            if time.monotonic() - last < 5:
                raise HTTPException(429, "Rate limit; retry after five seconds")
            last = time.monotonic()
        ips = resolve_public(h)
        if h not in allowed:
            prove_control(h, r.challenge)
        # Use only the exact validated IPs, never re-resolve or follow redirects.
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            endpoints = list(pool.map(lambda ip: probe(h, ip), ips[:4]))
        return {"target": h, "scannedAt": datetime.now(timezone.utc).isoformat(),
                "authorization": "Operator allowlist" if h in allowed else "DNS TXT control verified",
                "dns": ips, "endpoints": endpoints,
                "limitations": ["Up to four resolved public endpoints; TLS 1.2/1.3 only; no application crawling.",
                                "Failed probes do not establish lack of support; no exhaustive cipher enumeration.",
                                "Hybrid key establishment and certificate authentication are separate.",
                                "Certificate revocation, TLS 1.0/1.1 and internal network paths are not tested."]}
    finally:
        slots.release()
