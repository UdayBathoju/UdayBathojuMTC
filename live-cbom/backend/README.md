# Live TLS and PQC discovery

Independent FastAPI/Docker service used by the MTC Lab's **TLS Analyzer** and **Live Crypto Discovery → URL scan**. It does not depend on the MTC CA, private keys, database, ACME or CLM.

## Deploy

Deploy this directory as a Docker web service (Render blueprint at repository root). The image installs OpenSSL, CA certificates and a DNS TXT resolver (`dig`). Python 3.13 exposes both presented and verified certificate chains. Verify the installed OpenSSL version supports X25519MLKEM768; absence of a verified hybrid probe is not evidence that a server lacks support.

- `CBOM_ALLOWED_HOSTS`: comma-separated exact operator-authorized hostnames. The existing lab hostname is pre-approved.
- `CBOM_DNS_AUTHORIZATION`: defaults to `true`; set to `false` to permit only operator-approved hosts.
- Health: `GET /api/status`.
- CORS: existing hosted lab origin, not an API authentication control.
- Before enabling Internet exposure, use HTTPS, egress firewall policies denying private/reserved/metadata destinations, request size limits and additional edge rate limiting. The service already blocks non-public DNS answers, connects only to validated IPs on port 443 (no redirects), and limits concurrent/rate of scans.

## Authorize a hostname

1. Enter the exact HTTPS hostname, affirm permission, and generate a DNS authorization challenge if it is not pre-approved.
2. Publish the returned TXT name/value with the domain's DNS provider. A private random token remains in the browser; the TXT record is a SHA-256 commitment bound to the hostname and token.
3. Wait for DNS propagation and start analysis. The backend rechecks the TXT record before each non-allowlisted scan. Challenges expire after 24 hours; remove the record afterwards (resolver caches may persist until TTL expires).

DNS control is evidence of control of the requested DNS name, not contractual authorization to test a third party or a shared hosting infrastructure. Only test targets you have permission to assess. No IP literals, internal hosts, arbitrary ports, HTTP crawling, redirects, or credentialed scans.

## Report

Observed TLS 1.2/1.3 handshakes and ciphers, leaf and chain identity/validity/SAN/signature/key sizes, fingerprint, default TLS 1.3 group and handshake signature, and a separate verified forced X25519MLKEM768 probe. The report separates PQC key establishment from authentication; it does not claim compliance, exhaustive support, revocation validation, or internal network coverage. Up to four public IPs are tested. TLS 1.0 and 1.1 are not tested. Export a CycloneDX-style CBOM or inspect raw JSON evidence. No scan results or challenge tokens are persisted by the application; hosting access logs may exist.

## Tests

```sh
python -m unittest -v test_tls
```

Tests cover hostname validation, DNS authorization, public-only address filtering, pinned endpoints and verified handshake evidence. Use an owned TLS test server for deployment smoke tests.
