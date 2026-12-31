# TLSView

Firefox extension for checking post-quantum (PQC) readiness of TLS connections: it rates each site's key exchange as traditional, hybrid post-quantum or pure ML-KEM, and shows the cipher suite, signature scheme, certificate chain, ECH and HSTS.

<p align="center">
  <img src="docs/screenshot.png" width="800" alt="TLSView popup on www.firefox.com: TLS 1.3 · hybrid post-quantum key exchange, X25519MLKEM768, with the certificate chain">
</p>

Post-quantum key exchange is designed to protect the confidentiality of recorded traffic against a future quantum computer ("harvest now, decrypt later"). It does not protect authentication, which depends on the handshake signature and the certificate, so the popup assesses the two separately, as **Confidentiality** and **Authentication**.

Terms follow RFC 9794: *traditional* (not post-quantum), *post-quantum* (PQ) and *PQ/T hybrid* (a post-quantum and a traditional algorithm combined). TLSView calls a PQ/T hybrid key exchange *hybrid post-quantum*; both names mean the same.

How each value is rated and what it means, with sources: [DETAILS.md](DETAILS.md).

## Install

Install from Firefox Add-ons: **[TLSView on addons.mozilla.org](https://addons.mozilla.org/firefox/addon/tlsview/)**. Requires Firefox 142 or later, on desktop. TLSView is not offered for Firefox for Android, because it has not been tested there.

1. Optional: pin the icon (puzzle-piece button → TLSView → **Pin to Toolbar**).
2. Click the icon. TLSView needs access to all sites to read the TLS details of each site. Firefox grants it at install; if access is missing, for example after it was turned off in `about:addons`, click **Allow access to all sites**: the popup closes and Firefox asks you to confirm.

## Levels

The toolbar icon shows the level of the connection that delivered the page itself (the main document). A level is set by the TLS version and the key exchange only.

| Icon | Level | Meaning |
|:-:|---|---|
| <img src="icons/step-pqt.svg" width="24" alt="PQ, green"> | TLS 1.3 · hybrid post-quantum | ML-KEM combined with ECDH (a PQ/T hybrid, RFC 10024). Designed to remain secure if either component remains secure. |
| <img src="icons/step-pq.svg" width="24" alt="PQ, lavender"> | TLS 1.3 · pure post-quantum | ML-KEM alone, without a traditional component (draft-ietf-tls-mlkem). |
| <img src="icons/step-tls13.svg" width="24" alt="1.3"> | TLS 1.3 · traditional | ECDH or finite field DH only. Not post-quantum. |
| <img src="icons/step-tls12.svg" width="24" alt="1.2"> | TLS 1.2 | Not post-quantum: the ML-KEM groups are specified for TLS 1.3 only. |
| <img src="icons/step-tls11.svg" width="24" alt="1.1"> | TLS 1.1 | Deprecated (RFC 8996). |
| <img src="icons/step-tls10.svg" width="24" alt="1.0"> | TLS 1.0 | Deprecated (RFC 8996). |
| <img src="icons/step-insecure.svg" width="24" alt="✕"> | No HTTPS | Loaded over plain HTTP, without TLS. |
| <img src="icons/step-unknown.svg" width="24" alt="?"> | Not determined | TLS version or key exchange group not reported or not recognised; or an https response that Firefox reported without TLS details. |

A corner mark on the icon (<img src="icons/step-pqt-warn.svg" width="20" alt="PQ with warning">) means something in the tab needs attention:

- **Certificate error overridden:** an exception was added for a certificate that failed verification, so the server's identity is not verified, whatever the key exchange. For the page itself or other responses in the tab.
- **Lower level:** at least one response in the tab is on a lower level than the page, e.g. `TLS 1.2, TLS 1.3 · traditional`.
- **Could not be checked:** at least one response is *Not determined*.

The icon's tooltip shows the popup's headline, the key exchange and the cipher suite, then any warnings.

## Popup

### Confidentiality and Authentication

Only these two lines rate the connection. The **i** after a line opens its reason, with its source.

| Mark | Meaning | Confidentiality (protocol, key exchange, record encryption) | Authentication (signature and certificate) |
|---|---|---|---|
| ✓ green | Post-quantum | ML-KEM hybrid or pure ML-KEM | ML-DSA handshake signature, and every key in the certificate chain is ML-DSA |
| no mark, grey | No known risk today, or not determined | Not determined | Traditional signature (ECDSA P-384 or P-521, RSA-PSS, RSA PKCS #1); ML-DSA signature with traditional keys in the chain; RSA key transport |
| ! amber | A risk today, including what NIST *deprecates* | Any traditional key exchange, TLS 1.2 or 1.3; CBC with MAC-then-encrypt in TLS 1.2 (RFC 9325) | ECDSA signature with a P-256 key; an ECDSA P-256 CA key (intermediate or root) in the chain |
| ✕ red | Broken, or not to be used under a published standard: an IETF MUST NOT, or NIST *disallowed* | No HTTPS; TLS 1.0 or 1.1 (RFC 8996); RSA key transport, which has no forward secrecy | No HTTPS; certificate error overridden; SHA-1 signature (RFC 9155); MD5 and SHA-1 signature of TLS 1.0 and 1.1 (RFC 8996); an RSA key under 2048 bits anywhere in the chain (NIST: disallowed for signing) |

A traditional key exchange is amber because traffic recorded today can be decrypted once a quantum computer exists. A traditional signature is grey because it can only be forged during a connection. ECDSA P-256 is amber because NIST deprecates elliptic curves smaller than 384 bits, including P-256, and recommends migrating off them now; BSI recommends, as an interim precaution, replacing elliptic curves with a 256-bit key length by curves of at least 384 bits. See [Ratings](DETAILS.md#ratings).

### Details

The details describe the connection, without ratings. The **i** after a value opens its explanation, grouped under headings such as Security, NIST transition status and Sizes; where a value is a reason for the rating above, its explanation starts with that reason. All values: [Details, row by row](DETAILS.md#details-row-by-row).

| Section | Row | Shows |
|---|---|---|
| Connection | Protocol | TLS version |
| | HTTP | HTTP version: `HTTP/3 (QUIC)`, `HTTP/2` or `HTTP/1.1` |
| | Cipher suite | As reported by Firefox, e.g. `TLS_AES_128_GCM_SHA256` |
| | Encryption | Record encryption, e.g. `AES-128-GCM` or `AES-128-CBC + HMAC-SHA1` |
| | AEAD | `Yes` for GCM, CCM and ChaCha20-Poly1305; `No` for CBC |
| Key exchange | Group | IANA group name, e.g. `X25519MLKEM768` |
| | Components or Algorithm | The parts, e.g. `X25519 + ML-KEM-768`; its explanation gives each part's security, NIST transition status, specification and key share sizes |
| | Forward secrecy | `Yes` for an ephemeral key exchange, `No` for RSA key transport |
| Authentication | Signature scheme | IANA name of the handshake signature scheme, e.g. `ecdsa_secp384r1_sha384`; not the certificate's |
| | Algorithm | Algorithm, key and hash of the handshake signature, e.g. `ECDSA, P-384, SHA-384` |
| | Certificate | Firefox's verification result (TLSView does not verify certificates), with the root's name when it was added to this computer |
| | Root, Intermediate, Server | The chain Firefox verified: each certificate's key and signature algorithm; its explanation gives the key's strength, its NIST transition status, the names and the validity period |
| | CT | Certificate Transparency status of the server certificate, as Firefox reports it |
| Extensions and headers | ECH | Whether Encrypted Client Hello was used |
| | HSTS | Whether HSTS applies, from the header or what Firefox already knew |

Names follow the IANA TLS registries; where Firefox uses another name, the explanation and the report give it too.

### TLS setups in this tab

Groups every response in the tab by TLS version, key exchange group and cipher suite, with its origins (scheme, host and port) and number of responses, e.g. `2 origins · 38 responses (12 from cache)`. Counts are HTTP responses, not TLS connections: many responses can share one connection, and a response from cache involves no handshake.

### Root added to this computer

A chain ending in a root added locally (by you, by enterprise policy or by security software) means either a private PKI, such as an intranet, or TLS interception, such as an inspection proxy or antivirus HTTPS scanning. TLSView cannot tell which, so it shows a neutral note with the root's common name, without changing the icon. With interception, everything shown describes the connection to the proxy, not to the site: a proxy without ML-KEM shows a traditional key exchange even when the site offers a hybrid one. A public site whose root is not built into Firefox is being intercepted.

### Copy report

Puts a plain-text report of what the popup shows on the clipboard, with the time (UTC) and the Firefox and TLSView versions. Use it to record a check, for example in a ticket or next to a cryptographic inventory. The report is only copied; TLSView sends it nowhere.

## Privacy

TLSView collects and transmits no data. Each tab's record is kept in `storage.session`, which Firefox holds in memory and never writes to disk. Only origins are stored, with a response count: no paths, query strings or fragments, which can contain personal data or secrets such as session tokens. Of the page's certificate chain, only the key type, signature algorithm, subject and issuer common names and validity period of each certificate are kept, and the root's common name when the root was added to this computer. In a private PKI these names can identify your organisation or security software. The chain's names are shown only in the popup's explanations and are left out of the copied report; the local root's name appears in the popup and the report, so check it before sharing a screenshot or report. The certificates themselves are not stored. A record is deleted when its tab closes, and all records when Firefox closes.

## Known limitations

- TLSView shows the connection from Firefox to the server that terminates TLS. That can be a CDN, load balancer or reverse proxy; connections behind it are not visible to the browser.
- Firefox only. The extension uses `webRequest.getSecurityInfo()`, which other browsers do not provide.
- Firefox hides all requests on some Mozilla sites, such as addons.mozilla.org, from extensions. These sites cannot be inspected.
- A page restored from the back/forward cache sends no requests. If an earlier page in the tab had the same origin, that page's details are shown.
- Late responses from an earlier page of the same origin are counted for the current page.
- A link that starts a download instead of opening a page replaces the tab's record with the download's response, until the page is reloaded.
- A response served from Firefox's cache shows the TLS details of the connection that originally fetched it.
- The chain rows describe the chain Firefox built, for the page itself only. Another browser can build a different chain for the same certificate, for example through a cross-signed CA.
- TLS 1.3 session resumption and 0-RTT early data reuse a secret from an earlier handshake, and 0-RTT data has no forward secrecy. Firefox does not tell extensions whether either was used.

## Development

Needs [Node.js](https://nodejs.org/) 22 or later. The tools ([web-ext](https://github.com/mozilla/web-ext)) are for development only and are not part of the extension.

```sh
npm install
npm start        # runs Firefox with the extension in a clean profile
npm test         # unit tests
npm run lint     # Mozilla's addons-linter
npm run build    # packages the extension into web-ext-artifacts/
```

To load the code from this repository in your own Firefox, open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on…** and select `manifest.json`. A temporary add-on is removed when Firefox closes. It uses the same add-on ID as the one from addons.mozilla.org, so disable that one first, to be sure which one you are testing.

Manual checks: [TESTING.md](TESTING.md). Releases: [RELEASING.md](RELEASING.md).

## License

BSD 3-Clause. See [LICENSE](LICENSE).
