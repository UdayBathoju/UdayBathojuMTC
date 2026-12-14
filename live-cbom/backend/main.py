"""Authorized public TLS discovery; exact hostname allowlist, no HTTP crawling."""
import os, ssl, socket, ipaddress, concurrent.futures, subprocess, re, threading, time
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from urllib.parse import urlsplit
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
app.add_middleware(CORSMiddleware,allow_origins=["https://udaybathoju.github.io"],allow_methods=["GET","POST"],allow_headers=["Content-Type"])
allowed=set(x.strip().lower() for x in os.getenv("CBOM_ALLOWED_HOSTS","").split(",") if x.strip())
slots=threading.BoundedSemaphore(2)
lock=threading.Lock()
last=0
dns_pool=concurrent.futures.ThreadPoolExecutor(max_workers=2)
class Request(BaseModel):
    target:str
    authorized:bool
@app.get("/api/status")
def status(): return {"ready":bool(allowed),"publicRestricted":True}
def probe(h,ip):
    result={"ip":ip,"attempts":[]}
    for v in (ssl.TLSVersion.TLSv1_3,ssl.TLSVersion.TLSv1_2):
        a={"protocol":v.name,"verified":False}
        try:
            ctx=ssl.create_default_context();ctx.minimum_version=ctx.maximum_version=v
            with socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET,socket.SOCK_STREAM) as s:
                s.settimeout(4);s.connect((ip,443))
                with ctx.wrap_socket(s,server_hostname=h) as t:
                    c=x509.load_der_x509_certificate(t.getpeercert(binary_form=True))
                    k=c.public_key()
                    a.update(protocol=t.version(),cipher=t.cipher()[0],verified=True,subject=c.subject.rfc4514_string(),issuer=c.issuer.rfc4514_string(),signature=c.signature_algorithm_oid.dotted_string,publicKey=("RSA-"+str(k.key_size) if isinstance(k,rsa.RSAPublicKey) else "EC-"+k.curve.name if isinstance(k,ec.EllipticCurvePublicKey) else type(k).__name__))
        except Exception: a["error"]="Verified handshake not established"
        result["attempts"].append(a)
    result["hybrid"]="Not established"
    try:
        p=subprocess.run(["openssl","s_client","-connect",("["+ip+"]" if ":" in ip else ip)+":443","-servername",h,"-verify_hostname",h,"-verify_return_error","-tls1_3","-groups","X25519MLKEM768","-brief"],input=b"",capture_output=True,timeout=7)
        o=(p.stdout+p.stderr).decode(errors="replace")
        if p.returncode==0 and re.search(r"Verification:\s*OK",o) and re.search(r"(?:Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key):[^\r\n]*X25519MLKEM768",o): result["hybrid"]="X25519MLKEM768 verified"
    except (OSError,subprocess.TimeoutExpired): result["hybrid"]="Not tested"
    return result
@app.post("/api/scan")
def scan(r:Request):
    global last
    if not r.authorized or len(r.target)>512: raise HTTPException(400,"Authorization and valid target required")
    try:
        p=urlsplit(r.target if "://" in r.target else "https://"+r.target);h=(p.hostname or "").rstrip(".").lower()
        if p.scheme!="https" or p.port not in (None,443) or p.username or p.password or p.query or p.fragment or h not in allowed: raise ValueError()
    except ValueError: raise HTTPException(400,"Only approved HTTPS hostnames on port 443")
    if not slots.acquire(False): raise HTTPException(429,"Busy")
    try:
        with lock:
            if time.monotonic()-last<5: raise HTTPException(429,"Rate limit")
            last=time.monotonic()
        try: rows=dns_pool.submit(socket.getaddrinfo,h,443,socket.AF_UNSPEC,socket.SOCK_STREAM).result(timeout=5)
        except Exception: raise HTTPException(400,"DNS failed")
        ips=list(dict.fromkeys(x[4][0] for x in rows))
        for ip in ips:
            a=ipaddress.ip_address(ip)
            if not a.is_global or a.is_multicast or a.is_reserved or (a.version==6 and (a.ipv4_mapped or a.sixtofour or a.teredo or a in ipaddress.ip_network("64:ff9b::/96") or a in ipaddress.ip_network("64:ff9b:1::/48"))): raise HTTPException(400,"Non-public DNS address blocked")
        if not ips: raise HTTPException(400,"No addresses")
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool: endpoints=list(pool.map(lambda ip:probe(h,ip),ips[:4]))
        return {"target":h,"dns":ips,"endpoints":endpoints,"limitations":["Up to four resolved endpoints; no internal network paths or application crawling.","Failed probes do not establish lack of support.","Hybrid key establishment and certificate authentication are separate."]}
    finally: slots.release()
