# MTC · Merkle certificate lab

[Open the hosted lab](https://udaybathoju.github.io/UdayBathojuMTC/). Pick one of eight sample leaves to trace a proof. Sign in with GitHub or, when enabled, Google. Registration requires a username, city and country. The database records the verified account email. Sign-in can create an authentication record before registration finishes. Sign out or reload to clear the lab session.

## Explore the tree

Choose Create a tree, enter a CA name and test endpoint, and choose 4–64 leaves. Select an endpoint, follow the sibling hashes, verify the path, then change one bit with Test altered leaf. Learn MTC shows how proof sizes change with tree depth. Feedback opens a draft for review on GitHub. Published issues are public.

The portal provides no download controls. The repository and browser code are public. Registration governs the hosted interface. Database policies restrict registration records to their owners and administrators.

## Run locally on Windows or Linux

Use Node.js 26 and run **node serve.mjs**, then open http://127.0.0.1:8716/. Local generation runs independently of hosted registration.

## Offline CLI
Use Node 26 with ML-DSA support. No npm install. In a private folder outside the web root run the following.

    node udayx509.mjs generate lab 16
    node udayx509.mjs verify lab/udaymtc.test.com.cer lab/udayroot.cer udaymtc.test.com lab/udayissuer.cer

The CLI saves unencrypted test private keys. Never publish that directory. CLI generation uses fixed sample names. Browser generation supports custom names and never exports private keys.

## Architecture and limits
The ML-DSA-44 root signs an issuer. That issuer signs a subtree of SHA-256 log entries. Each path contains log2(n) sibling digests, 32 bytes apiece. The standalone files repeat the shared signature. A cached authenticated checkpoint is needed to omit the signature during transfer. No TLS traffic measurements are inferred. Leaf lifetime is 24 hours.

The browser uses Web Crypto or loads @noble/post-quantum 0.5.4 from esm.sh, which requires internet access and trusts the CDN. Use the Node CLI for a fully local experiment. No domain checks, revocation, browser trust, production security review or standards compliance claim. Do not install generated roots in a system trust store.



## Live TLS & PQC Analyzer

Open **TLS Analyzer → Start live analysis** in the hosted lab, or **Live Crypto Discovery → URL scan**. Pre-approved hosts can be tested after permission confirmation. For another public hostname, generate a DNS TXT authorization record, publish it in the domain's DNS, and run the scan after propagation. The independent scanner checks TLS 1.2/1.3, ciphers, certificate metadata and trust path, handshake signature and hybrid X25519MLKEM768 key establishment. It distinguishes observed evidence from unknown or untested properties; see [scanner deployment and limitations](live-cbom/backend/README.md). The Render backend needs the matching revision deployed before DNS authorization is available.
