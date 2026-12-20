# Live public TLS and PQC discovery

Independent FastAPI/Docker service used by the MTC Lab's **TLS Analyzer** and **Live Crypto Discovery → URL scan**. It does not depend on the MTC CA, private keys, database, ACME or CLM.

Enter a public HTTPS hostname or URL in the lab and run discovery. No ownership challenge, operator allowlist, or per-target consent checkbox is required. The service performs ordinary, bounded TLS handshakes only; it sends no HTTP requests or application data, does not follow redirects, and does not crawl or attempt exploitation.

## Deploy

Deploy this directory as a Docker web service (Render blueprint at repository root). The image installs OpenSSL and CA certificates. Python 3.13 exposes both presented and verified certificate chains. Verify the installed OpenSSL version supports X25519MLKEM768; absence of a verified hybrid probe is not evidence that a server lacks support.

- `CBOM_PUBLIC_DISCOVERY`: defaults to `true`; set to `false` to disable discovery immediately on restart. Supersedes the old allowlist and DNS challenge settings.
- Health: `GET /api/status` returns `publicHandshake: true` and readiness.
- API: `POST /api/scan` with `{"target":"https://example.com"}`.
- CORS: existing hosted lab origin, not an API authentication control.
- Use HTTPS, egress firewall policies denying private/reserved/metadata destinations, request size limits and additional edge rate limiting. The service blocks targets with any non-public DNS result, pins the validated public IPs on fixed port 443, tests at most four resolved IPs, limits concurrency to two scans, applies a global five-second rate limit and enforces a 30-second per-IP cooldown across aliases. No IP literals, private networks, arbitrary ports or credentials are accepted.

## Report

Observed TLS 1.2/1.3 handshakes and ciphers, leaf and chain identity/validity/SAN/signature/key sizes, fingerprint, default TLS 1.3 group and handshake signature, and a separate verified forced X25519MLKEM768 probe. The report separates PQC key establishment from authentication; it does not claim compliance, exhaustive support, revocation validation, or internal network coverage. TLS 1.0 and 1.1 are not tested. Export a CycloneDX-style CBOM or inspect raw JSON evidence. No scan results are persisted by the application; hosting access logs may exist.

## Tests

```sh
python -m pip install -r requirements-dev.txt
python -m unittest -v test_tls
```

Tests cover hostname validation, public-only address filtering, bounded pinned endpoints, cooldown, the public discovery kill switch and verified handshake evidence. Use a controlled TLS test server for deployment smoke tests.
