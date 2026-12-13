# UdayBathojuMTC
An experimental Merkle certificate lab by Uday Bathoju. MIT licensed.

## Hosted access and privacy
Choose Continue with GitHub on the hosted site. Supabase authenticates your GitHub account and email. First-time visitors enter an international phone number, city and country and accept the registration notice. Phone and location are self-reported. Registration does not grant publicly trusted certificates.

Uday Bathoju uses the information for access and the registration directory. Completed registrations in Supabase (Tokyo) expire after 10 years in the daily cleanup. To delete yours earlier, choose Delete my registration within 10 minutes of signing in. An incomplete sign-in can leave an authentication record. Do not put personal details in public GitHub issues. Sign out or reload to clear the current lab session.

The registration screen covers the hosted interface. The MIT-licensed source, CLI and local lab remain public. Private registration data is protected at the database layer. Local runs do not register users.

## Start on Windows or Linux
Visit [the online generator](https://udaybathoju.github.io/UdayBathojuMTC/) or use Node.js 26 and run **node serve.mjs** then visit http://127.0.0.1:8716/.
Choose a CA name, a test DNS name and 4–64 leaves. Generate a batch, select a leaf, verify its proof and try an altered leaf. Download the three .cer files together before reloading. Names are lab labels only. Each run creates a different trust anchor. The HTML never uses your existing CA keys.

## Verify independently
From a directory with the CLI and all three downloaded files, run the following for the default first endpoint. Replace the endpoint and filename together if you changed the DNS name. Authenticate the root separately before relying on results.

    node udayx509.mjs verify udaymtc.test.com.cer udayroot.cer udaymtc.test.com udayissuer.cer

## Offline CLI
Use Node 26 with ML-DSA support. No npm install. In a private folder outside the web root run the following.

    node udayx509.mjs generate lab 16
    node udayx509.mjs verify lab/udaymtc.test.com.cer lab/udayroot.cer udaymtc.test.com lab/udayissuer.cer

The CLI saves unencrypted test private keys. Never publish that directory. CLI generation uses fixed sample names. Browser generation supports custom names and never exports private keys.

## Architecture and limits
The ML-DSA-44 root signs an issuer. That issuer signs a subtree of SHA-256 log entries. Each path contains log2(n) sibling digests, 32 bytes apiece. The standalone files repeat the shared signature. A cached authenticated checkpoint is needed to omit the signature during transfer. No TLS traffic measurements are inferred. Leaf lifetime is 24 hours.

The browser uses Web Crypto or loads @noble/post-quantum 0.5.4 from esm.sh, which requires internet access and trusts the CDN. Use the Node CLI for a fully local experiment. No domain checks, revocation, browser trust, production security review or standards compliance claim. Do not install generated roots in a system trust store.

## Test and deploy
Run **node test.mjs**. For your own hosted copy, configure a separate GitHub OAuth app and Supabase project with private registration policies, expiry and self-deletion. Replace the site, host and publishable key in register.mjs. Keep OAuth secrets out of source. Publish index.html, register.mjs, app.mjs and engine.mjs together over HTTPS. Serve .mjs as JavaScript. For GitHub Pages publish the clean repository root. Keep generated lab files outside it. The download link uses the main branch archive.

