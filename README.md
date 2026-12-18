# TLSView

Firefox extension for checking post-quantum (PQC) readiness of TLS connections: it rates each site's key exchange as traditional, hybrid post-quantum or pure ML-KEM, and shows the cipher suite, signature scheme, ECH and HSTS.

<p align="center">
  <img src="docs/screenshot.png" width="800" alt="TLSView popup on www.firefox.com: TLS 1.3 · hybrid post-quantum key exchange, X25519MLKEM768">
</p>

The level and the toolbar icon rate the key exchange. Post-quantum key exchange is designed to protect the confidentiality of recorded traffic against a future quantum computer ("harvest now, decrypt later"). It does not protect authentication, which depends on the handshake signature and the certificate, so the popup assesses the two separately, as **Confidentiality** and **Authentication**.

Terms follow RFC 9794: *traditional* (not post-quantum), *post-quantum* (PQ) and *PQ/T hybrid* (a post-quantum and a traditional algorithm combined). TLSView calls a PQ/T hybrid key exchange *hybrid post-quantum*; both names mean the same.

## Install

Install from Firefox Add-ons: **[TLSView on addons.mozilla.org](https://addons.mozilla.org/firefox/addon/tlsview/)**. Requires Firefox 142 or later, on desktop. TLSView is not offered for Firefox for Android, because it has not been tested there.

1. Optional: pin the icon (puzzle-piece button → TLSView → **Pin to Toolbar**).
2. Click the icon. TLSView needs access to all sites to read the TLS details of each site. Firefox grants it at install; if access is missing, for example after it was turned off in `about:addons`, click **Allow access to all sites**: the popup closes and Firefox asks you to confirm.

### From source

To run the code from this repository instead, for example to test a change:

1. Download this repository (**Code → Download ZIP**) and unzip it, or clone it with git.
2. In Firefox, open `about:debugging#/runtime/this-firefox`.
3. Click **Load Temporary Add-on…** and select `manifest.json` in the unzipped folder.

A temporary add-on is removed when Firefox closes; load it again after a restart. Both copies use the same add-on ID, so remove or disable the one from addons.mozilla.org first, to be sure which one you are testing.

## Levels

The toolbar icon shows the level of the connection that delivered the page itself (the main document). Both post-quantum levels show `PQ`: green for hybrid post-quantum, lavender for pure post-quantum.

A level is set by the TLS version and the key exchange only. The cipher suite, forward secrecy, signature scheme, ECH and HSTS are shown in the popup but do not change the level.

| Icon | Level | Meaning | Specification |
|:-:|---|---|---|
| <img src="icons/step-pqt.svg" width="24" alt="PQ, green"> | TLS 1.3 · hybrid post-quantum | ML-KEM combined with ECDH (a PQ/T hybrid). Designed to remain secure if either component remains secure. | [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024) |
| <img src="icons/step-pq.svg" width="24" alt="PQ, lavender"> | TLS 1.3 · pure post-quantum | ML-KEM alone, without a traditional component. | [draft-ietf-tls-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/) (Internet-Draft) |
| <img src="icons/step-tls13.svg" width="24" alt="1.3"> | TLS 1.3 · traditional | ECDH or finite field DH only. Not post-quantum. | [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846) |
| <img src="icons/step-tls12.svg" width="24" alt="1.2"> | TLS 1.2 | Not post-quantum: the ML-KEM groups are specified for TLS 1.3 only. RSA key transport (`TLS_RSA_WITH_*` cipher suites) has no forward secrecy; TLS 1.3 removed it. | [RFC 5246](https://www.rfc-editor.org/rfc/rfc5246) |
| <img src="icons/step-tls11.svg" width="24" alt="1.1"> | TLS 1.1 | Deprecated. | [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996) (deprecation) |
| <img src="icons/step-tls10.svg" width="24" alt="1.0"> | TLS 1.0 | Deprecated. | [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996) (deprecation) |
| <img src="icons/step-insecure.svg" width="24" alt="✕"> | No HTTPS | Loaded over plain HTTP, without TLS. | – |
| <img src="icons/step-unknown.svg" width="24" alt="?"> | Not determined | TLS version or key exchange group not reported or not recognised; or an https response that Firefox reported without TLS details. Not ranked. | – |

A corner mark on the icon (<img src="icons/step-pqt-warn.svg" width="20" alt="PQ with warning">) means something in the tab needs attention:

- **Certificate error overridden:** Firefox made a connection although its certificate failed verification, because an exception was added for the site. The server's identity is then not verified, whatever the key exchange. Reported for the page itself or for other responses in the tab.
- **Lower level:** at least one response in the tab is on a lower level than the page. The warning names those levels, e.g. `TLS 1.2, TLS 1.3 · traditional`.
- **Could not be checked:** at least one response is *Not determined*. Not shown when the page itself is *Not determined* or has no HTTPS.

For the warning, levels are compared in the order of the table above: a response on a level further down the table than the page counts as lower. TLS 1.1 and TLS 1.0 count as one level; *Not determined* is not compared.

The tooltip shows the popup's headline, then the key exchange and the cipher suite, then any warnings:

```
TLS 1.3 · hybrid post-quantum key exchange
Key exchange: X25519MLKEM768
Cipher suite: TLS_AES_128_GCM_SHA256
```

## Key exchange groups

Groups are identified by their [IANA TLS Supported Groups](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8) name. The table lists every group TLSView recognises: the groups Firefox can negotiate, by default or with a setting, and SecP256r1MLKEM768 and SecP384r1MLKEM1024. Firefox does not offer these two, but NSS, Firefox's TLS library, supports them (NSS 3.118) and Firefox already has names for them, so a Firefox build or version that offers them is shown correctly. Firefox also names the obsolete X25519Kyber768Draft00, which NSS has removed: it cannot occur and is not recognised.

| IANA name | Firefox name | Type | Offered by Firefox |
|---|---|---|---|
| X25519MLKEM768 | `mlkem768x25519` | PQ/T hybrid, ML-KEM-768 (category 3) + X25519 | yes |
| SecP256r1MLKEM768 | `secp256r1mlkem768` | PQ/T hybrid, ML-KEM-768 (category 3) + P-256 | no |
| SecP384r1MLKEM1024 | `secp384r1mlkem1024` | PQ/T hybrid, ML-KEM-1024 (category 5) + P-384 | no |
| MLKEM1024 | `mlkem1024` | pure PQ, ML-KEM-1024 (category 5) | only with `security.tls.enable_mlkem1024` |
| x25519 | `x25519` | traditional | yes |
| secp256r1, secp384r1, secp521r1 | `P256`, `P384`, `P521` | traditional | yes |
| ffdhe2048, ffdhe3072 | `FF 2048`, `FF 3072` | traditional | only if DHE cipher suites are enabled |

Firefox also reports `custom` (TLS 1.2 DHE with a prime not from RFC 7919). For RSA key transport it reports no group; TLSView recognises it from the cipher suite name. NIST security categories are from FIPS 203. The hybrid groups are specified in [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024); MLKEM1024 in [draft-ietf-tls-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/).

## Names and IANA registries

TLSView names algorithms as the IANA TLS registries do, since those are the identifiers the TLS specifications use. Where Firefox reports a different name, the hover text ends with it, e.g. `Firefox name: mlkem768x25519`, and Copy report shows it in brackets: `X25519MLKEM768 (Firefox name: mlkem768x25519)`.

| Item | IANA registry | IANA name | Firefox name |
|---|---|---|---|
| Key exchange group | [TLS Supported Groups](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8) | `X25519MLKEM768` | `mlkem768x25519` |
| Signature scheme | [TLS SignatureScheme](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme) | `ecdsa_secp256r1_sha256` | `ECDSA-P256-SHA256` |
| Cipher suite | [TLS Cipher Suites](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4) | `TLS_AES_128_GCM_SHA256` | same |

Two values Firefox can report have no IANA name and are shown as reported: the group `custom` (TLS 1.2 DHE with a prime not from RFC 7919) and the signature `RSA-PKCS1-SHA1MD5` (the TLS 1.0/1.1 signature, which predates the SignatureScheme registry). A value TLSView does not recognise is also shown as reported.

## Optional Firefox settings

Two `about:config` preferences let Firefox negotiate levels it does not use by default. Both are off by default and apply to the whole browser, so use them for testing and reset them afterwards.

| Preference | Default | When `true` |
|---|---|---|
| `security.tls.enable_mlkem1024` | `false` | Firefox also offers pure ML-KEM-1024 (MLKEM1024) in TLS 1.3. It sends no key share for it, so a server that selects it asks for one with a HelloRetryRequest. |
| `security.tls.version.enable-deprecated` | `false` | Firefox allows TLS 1.0 and 1.1. |

A change applies to new connections only. Restart Firefox, then reload the page without the cache (Ctrl+F5).

TLS 1.0 is the lowest version Firefox can use. SSL 2.0 and SSL 3.0 cannot be enabled: Firefox ignores any minimum version setting below TLS 1.0.

## Popup

**This page** shows the page's own connection: the level, a summary of **Confidentiality** and **Authentication**, and the details in four sections. Only the summary rates the connection, with a mark and a colour; the details describe it, without ratings. Where a value in the details is a reason for the summary's rating but does not say so itself, its hover text starts with the reason: the handshake signature's **Algorithm** (an ECDSA P-256 key, SHA-1, or MD5 and SHA-1), **Certificate** after an overridden error, and a **Root** or **Intermediate** with an ECDSA P-256 key.

### Confidentiality and Authentication

| Mark | Meaning | Confidentiality (protocol, key exchange, record encryption) | Authentication (signature and certificate) |
|---|---|---|---|
| ✓ green | Post-quantum | ML-KEM hybrid or pure ML-KEM | ML-DSA handshake signature, and every key in the certificate chain is ML-DSA |
| no mark, grey | No known risk today, or not determined | Not determined | Traditional signature (ECDSA P-384 or P-521, RSA-PSS, RSA PKCS #1); ML-DSA signature with traditional keys in the chain; RSA key transport |
| ! amber | A risk today | Any traditional key exchange, TLS 1.2 or 1.3; CBC with MAC-then-encrypt in TLS 1.2 (RFC 9325) | ECDSA signature with a P-256 key; an ECDSA P-256 CA key (intermediate or root) in the chain, whether the root is built into Firefox or added to this computer |
| ✕ red | Broken or deprecated by a published standard | No HTTPS; TLS 1.0 or 1.1 (RFC 8996); RSA key transport, which has no forward secrecy | No HTTPS; certificate error overridden; SHA-1 signature (RFC 9155); MD5 and SHA-1 signature of TLS 1.0 and 1.1 (RFC 8996); an RSA key under 2048 bits anywhere in the chain (NIST SP 800-131A Rev. 2) |

Hovering a line shows its reason in one or two sentences, with its source. When the colour comes from something other than the line's value, such as a P-256 CA key under a P-384 signature, the reason for the colour comes first. Hovering a value in the details explains it, one part per line: what it means and Firefox's own name for it when that differs from the IANA name.

Why a traditional key exchange is amber but a traditional signature is grey: traffic recorded today can be decrypted once a quantum computer exists, so a traditional key exchange is a risk already. A signature can only be forged during a connection, so a quantum computer cannot impersonate a server in a connection that is over. ECDSA P-256 is amber because NSA's advisory *Immediate Actions to Push Toward Post-Quantum* (2 December 2026) asks to flag "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA" in cryptographic inventories. This is a policy flag, not a known weakness: P-256 has 128-bit classical security (NIST SP 800-57). CNSA 1.0 alone would not single it out, as it also excludes RSA under 3072 bits (RFC 9151), which stays grey. A P-256 CA key is amber for the same reason, and because whoever derives a CA's private key from its public key can issue certificates that chain to it. That risk does not depend on who runs the CA, so a P-256 CA key under a root added to this computer, such as an enterprise PKI, is amber too. Some root programs have begun deprecating P-256 CA keys: Apple Root Program Policy 2.1 (10 December 2026) sets "deprecation dates for ECDSA P-256 keys in CA Certificates", and Chrome (3 December 2026), Edge (4 December 2026) and Apple announced that they stop trusting P-256 CA keys by 15 March 2027, Chrome and Apple for CAs in their root programs; by 15 December 2026 Mozilla had announced no such date for Firefox. The hover texts leave out dates and vendor names, so they do not go out of date. Red is used only where a published standard deprecates something; P-256 is not called broken.

Record encryption is rated only in TLS 1.2: TLS 1.0 and 1.1 have only CBC suites and are red as a whole, and TLS 1.3 allows only AEAD. CBC is amber: RFC 9325 (BCP 195) says a CBC suite SHOULD NOT be used unless encrypt-then-MAC (RFC 7366) is negotiated, and NSS does not implement it. A correct constant-time implementation has no known practical attack, but the risk depends on the server's implementation, which TLSView cannot see. Every TLS 1.2 connection is already amber or red for its key exchange, so CBC adds a line to the Confidentiality hover text, not a colour. Firefox offers 3DES only with RSA key transport and only when deprecated TLS versions are enabled, so a 3DES connection is already red for its key exchange or its protocol and has no rule of its own.

### Details

| Section | Row | Content |
|---|---|---|
| Connection | Protocol | TLS version |
| | Cipher suite | As reported by Firefox, e.g. `TLS_AES_128_GCM_SHA256`. The hover text names its parts: in TLS 1.3 the AEAD and the HKDF hash only; in TLS 1.2 and earlier also the key exchange, the authentication and the key derivation (the PRF, built from HMAC). |
| | Encryption | Record encryption from the cipher suite: `AES-128-GCM`, `ChaCha20-Poly1305`, or for CBC suites the cipher and HMAC, e.g. `AES-128-CBC + HMAC-SHA1` |
| | AEAD | `Yes` for GCM, CCM and ChaCha20-Poly1305; `No` for CBC. NSS, Firefox's TLS library, does not implement encrypt-then-MAC (RFC 7366), so CBC suites always use MAC-then-encrypt. In TLS 1.2, the only version with a choice, the hover text adds RFC 9325's recommendation against it. |
| Key exchange | Group | IANA group name, with Firefox's name in the hover text and the report if different; `None: RSA key transport uses no group` for `TLS_RSA_WITH_*` cipher suites |
| | Components or Algorithm | **Components** for a PQ/T hybrid, e.g. `X25519 + ML-KEM-768`; **Algorithm** otherwise, e.g. `ECDHE, X25519` or `ML-KEM-1024`. The hover text gives the mechanism of each part (key agreement or key encapsulation), its security (the NIST security category for ML-KEM; the security strength against classical computers for ECDHE and DHE, from NIST SP 800-57 Part 1 or RFC 7748 for X25519), the specification (for ECDHE, RFC 9846 in TLS 1.3, which obsoletes RFC 8422, the specification for TLS 1.2 and earlier; IANA still lists RFC 8422), and the sizes of the key shares and the shared secret, with the parts in the order they are sent and combined (RFC 10024). |
| | Forward secrecy | `Yes` for an ephemeral key exchange: ECDHE or DHE cipher suites in TLS 1.2 and earlier, and every TLS 1.3 connection Firefox makes. TLS 1.3 also allows PSK-only resumption (`psk_ke`) without forward secrecy, but Firefox resumes sessions only with `psk_dhe_ke`. `No` for RSA key transport. Before TLS 1.3, the hover text adds that a session ticket (RFC 5077, on by default in Firefox) holds the session's secret encrypted under a server key and is sent unencrypted, so if that key leaks, the session can be decrypted; RFC 9325, section 3.4, asks servers to rotate it. TLSView cannot see whether a ticket was issued. |
| Authentication | Signature scheme | Signature scheme the server used in the handshake (CertificateVerify in TLS 1.3, ServerKeyExchange in TLS 1.2): IANA name, with Firefox's name in the hover text and the report. Not the certificate's key or its CA signature. `None` for RSA key transport, which has no handshake signature. A resumed session has no new signature; Firefox reports the scheme of the original handshake. In TLS 1.3 an ECDSA scheme also fixes the curve (`ecdsa_secp256r1_sha256` means P-256). In TLS 1.2 it names only the hash: the same EC key can sign with SHA-256, SHA-384 or SHA-512, so `ecdsa_secp256r1_sha256` can come from a P-384 key. TLSView then takes the curve from the server key, and says `Traditional: ECDSA` when that is not known. With a delegated credential (RFC 9345, TLS 1.3 only, on by default in Firefox), the hover text says the handshake was signed with the credential's short-lived key, which the certificate's key signed, so the scheme describes that key, not the **Server** key. Firefox accepts no RSA delegated credential. |
| | Algorithm | Algorithm, key and hash of the handshake signature, e.g. `ECDSA, P-384, SHA-384`, `RSASSA-PSS, RSA 2048, SHA-256` or `ML-DSA-65`. The key comes from the scheme for ECDSA in TLS 1.3, otherwise from the server's certificate when Firefox reports it. The hover text gives the standard (FIPS 186-5, RFC 8017, FIPS 204), the RSA-PSS parameters (MGF1 and a salt as long as the hash, RFC 9846), and the security: the strength against classical computers for ECDSA and RSA (NIST SP 800-57 Part 1, NIST SP 800-56B Rev. 2), the NIST security category and sizes for ML-DSA. Firefox offers no `rsa_pss_pss` scheme, so its RSA-PSS signatures always use a plain RSA key (`rsae`). |
| | Certificate | Firefox's verification result, not TLSView's: `Verified by Firefox`, or the error that was overridden with an exception (not trusted, not valid for this host name, expired or not yet valid). When the chain ends in a root added to this computer rather than one built into Firefox, the root's common name is added, e.g. `Verified by Firefox, through a root added to this computer: Contoso Root CA`. |
| | Root, Intermediate, Server | The chain Firefox verified, indented under Certificate, root first, as certificate viewers show a hierarchy. Each certificate shows its public key type, `EC P-256`, `EC P-384`, `EC P-521`, `RSA 2048` (with its size), `Ed25519`, `Ed448` or `ML-DSA-44/65/87`, and on a second line the algorithm it was signed with, e.g. `signed with ecdsa-with-SHA384`, `signed with sha256WithRSAEncryption`, `signed with RSASSA-PSS with SHA-256` or `signed with ML-DSA-65`. Both are read from the certificate (SubjectPublicKeyInfo and signatureAlgorithm, RFC 5280; for RSASSA-PSS the hash comes from its parameters, SHA-1 when absent, RFC 4055). The root also says whether it is built into Firefox. Each hover text follows the row. First the key's classical security strength, e.g. `RSA 2048: estimated 112-bit classical security (NIST SP 800-56B)` or `P-384: 192-bit classical security (NIST SP 800-57)`, or its NIST security category for ML-DSA (FIPS 204); RSA-2048 stays grey, as no published standard deprecates it today. An RSA key under 2048 bits is red, and its hover text starts with the reason: NIST SP 800-131A Rev. 2 disallows it for signature generation and allows it only as legacy use for signature verification. Firefox accepts such keys (1024 bits and up) only in a chain to a root added to this computer; chains to roots built into Firefox need 2048 bits. Then whether Firefox checked the certificate's signature: the root's is shown too, but its hover text says Firefox does not check it: a root is a trust anchor, trusted as stored (RFC 5280, section 6.1), so a root signed with SHA-1 is not a weakness. Then the subject and issuer common names (`Subject CN: R11`, `Issuer CN: ISRG Root X1`; a root whose issuer is its own subject is marked `self-issued`, RFC 5280, section 3.2) and the validity period (notBefore to notAfter, RFC 5280, section 4.1.2.5) in UTC, as Firefox reports it, with the time left in whole days when the popup opens, e.g. `Valid: 2026-11-02 10:15:43 to 2027-01-31 10:15:42 UTC (expires in 44 days)`; the copied report gives it after each certificate. A P-256 CA key's hover text starts with the reason it makes **Authentication** amber. `Chain: Not determined` after an overridden certificate error, when Firefox reports no verified chain. |
| | CT | Certificate Transparency (RFC 6962) for the server certificate, as Firefox reports it, after the chain and not indented, so it stays visible when there is no chain. `Compliant`: the certificate came with signed timestamps (SCTs) from enough distinct logs and at least two log operators. `Not compliant: too few SCTs` or `Not compliant: too few logs or log operators`: seen only when the connection was made anyway, after an exception for that error or with CT not enforced by a setting. `Not checked: root added to this computer`: Firefox checks CT only for chains to a root built into Firefox. `Not checked`: after an exception, without a verified chain, or when CT is turned off or Firefox's built-in list of logs has expired. Firefox checks no SCTs for intermediates or roots. Not shown when Firefox reports no status. |
| Extensions and headers | ECH | Encrypted Client Hello (RFC 9849): `Used` if the server accepted it, otherwise `Not used`. The hover text says what each means: with ECH the visible ClientHello carries the public name from the ECH configuration instead of the server name; without it, the server name is sent unencrypted, because Firefox found no ECH configuration in the site's DNS HTTPS record (RFC 9460), ECH is off in Firefox, or the server did not accept it. Firefox reads that record through DNS over HTTPS or, since Firefox 129, the system resolver. |
| | HSTS | Whether HSTS applies, from the `Strict-Transport-Security` header checked with Firefox's parsing rules, or from what Firefox already knew (its preload list or an earlier header, possibly a parent domain's; Firefox does not say which): `Yes, 365 days, includes subdomains`, `Yes, known to Firefox`, `No: turned off by the site (max-age=0)`, `No: the header is invalid`, or `No`. Firefox ignores the header after an overridden certificate error and for a host that is an IP address (RFC 6797, sections 8.1 and 8.1.1), and the row says so. `max-age=0` removes the host's HSTS state even when it is preloaded, though a parent domain's `includeSubDomains` can still cover it. The hover text gives the header as sent and what it does: for its duration, Firefox loads the host only over HTTPS and allows no certificate exceptions (RFC 6797, section 8.4). `preload` only asks to join browsers' preload lists. |

**TLS setups in this tab** groups every response in the tab by TLS version, key exchange group and cipher suite. Each setup shows its origins and responses, e.g. `2 origins · 38 responses (12 from cache)`, and, when expanded, each origin (scheme, host and port, e.g. `https://example.com`) with its number of responses. Individual responses are not listed, only origins: TLS is negotiated per origin, and full URLs can contain personal data or secrets, such as session tokens, so they are never stored. Counts are HTTP responses, not TLS connections: many responses can share one connection, and a response served from cache involves no handshake.

**Root added to this computer.** A chain ending in a root added locally (by you, by enterprise policy or by security software) means either a private PKI, such as an intranet, or TLS interception, such as an inspection proxy or antivirus HTTPS scanning. TLSView cannot tell which, so it shows a neutral note with the root's common name, without changing the icon. With interception, everything shown describes the connection to the proxy, not to the site: a proxy without ML-KEM shows a traditional key exchange even when the site offers a hybrid one. A public site whose root is not built into Firefox is being intercepted.

**Copy report** puts a plain-text report of what the popup shows on the clipboard: Confidentiality and Authentication with their reasons, the page's details, any warnings, and every TLS setup with its origins and counts, plus the time (UTC) and the Firefox and TLSView versions. Use it to record a check, for example in a ticket or next to a cryptographic inventory. The report is only copied; TLSView sends it nowhere.

## Development

Needs [Node.js](https://nodejs.org/) 22 or later. The tools ([web-ext](https://github.com/mozilla/web-ext)) are for development only and are not part of the extension.

```sh
npm install
npm start        # runs Firefox with the extension in a clean profile
npm test         # unit tests
npm run lint     # Mozilla's addons-linter
npm run build    # packages the extension into web-ext-artifacts/
```

## Known limitations

- TLSView shows the connection from Firefox to the server that terminates TLS. That can be a CDN, load balancer or reverse proxy, with a publicly trusted certificate for the site; connections behind it, such as from a CDN to the site's own server, are not visible to the browser.
- Firefox only. The extension uses `webRequest.getSecurityInfo()`, which other browsers do not provide.
- Firefox hides all requests on some Mozilla sites, such as addons.mozilla.org, from extensions. These sites cannot be inspected.
- A page restored from the back/forward cache sends no requests. If an earlier page in the tab had the same origin, that page's details are shown.
- Late responses from an earlier page of the same origin are counted for the current page.
- A link that starts a download instead of opening a page replaces the tab's record with the download's response. The popup then shows the download's connection (same origin) or `The page itself was not seen` (another origin) until the page is reloaded.
- A response served from Firefox's cache shows the TLS details of the connection that originally fetched it.
- The chain rows describe the chain Firefox built. Another browser can build a different chain to a different root for the same certificate, for example through a cross-signed CA.
- The chain is read for the page itself, not for the other responses in the tab.
- TLS 1.3 session resumption and 0-RTT early data reuse a secret from an earlier handshake, and 0-RTT data has no forward secrecy. Firefox does not tell extensions whether either was used.

## Privacy

TLSView collects and transmits no data. Each tab's record is kept in `storage.session`, which Firefox holds in memory and never writes to disk. Only origins are stored, with a response count: no paths, query strings or fragments, so the popup and the copied report stay safe to share. Of the page's certificate chain, only the key type, signature algorithm, subject and issuer common names and validity period of each certificate are kept, and the root's common name when the root was added to this computer. In a private PKI these names can identify your organisation or security software. The chain's names are shown only on hover and are left out of the copied report; the local root's name appears in the popup and the report, so check it before sharing a screenshot or report. The certificates themselves are not stored. A record is deleted when its tab closes, and all records when Firefox closes.

## References

| Topic | Source |
|---|---|
| TLS 1.3 | [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846) |
| TLS 1.0 and 1.1 deprecation | [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996) |
| PQ/T hybrid terminology | [RFC 9794](https://www.rfc-editor.org/rfc/rfc9794) |
| ML-KEM | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) |
| ML-DSA | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) |
| ECDSA | [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) |
| RSA signatures (RSASSA-PSS, RSASSA-PKCS1-v1_5) | [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017) |
| ML-DSA in X.509 certificates | [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) |
| X.509 certificates | [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) |
| EC and EdDSA keys in X.509 | [RFC 5480](https://www.rfc-editor.org/rfc/rfc5480), [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410) |
| CNSA 1.0 algorithms in TLS | [RFC 9151](https://www.rfc-editor.org/rfc/rfc9151) |
| P-256 CA key announcements | Chrome: [Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/), 3 December 2026; Edge: [Post-quantum certificate changes coming to Microsoft Edge](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/), 4 December 2026; Apple: [Apple Root Program Policy](https://github.com/apple/apple-root-program/blob/main/policy.md) 2.1, section 1.7.1, 10 December 2026 |
| PQ/T hybrid groups for TLS 1.3 | [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024) |
| Hybrid key exchange design in TLS 1.3 | [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954) |
| Delegated credentials | [RFC 9345](https://www.rfc-editor.org/rfc/rfc9345) |
| Certificate Transparency | [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962) |
| Transition of key lengths (RSA under 2048 bits) | [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) |
| MD5 and SHA-1 signature deprecation in TLS 1.2 | [RFC 9155](https://www.rfc-editor.org/rfc/rfc9155) |
| Session tickets in TLS 1.2 | [RFC 5077](https://www.rfc-editor.org/rfc/rfc5077) |
| Recommendations for TLS (BCP 195) | [RFC 9325](https://www.rfc-editor.org/rfc/rfc9325) |
| Encrypt-then-MAC | [RFC 7366](https://www.rfc-editor.org/rfc/rfc7366) |
| CNSA 2.0 | [NSA announcement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/3148990/) |
| NSA advisory of 2 December 2026 | *Immediate Actions to Push Toward Post-Quantum* (PP-26-4956), NSA |
| Pure ML-KEM groups for TLS 1.3 | [draft-ietf-tls-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/) |
| TLS Supported Groups registry | [IANA](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8) |
| X25519 | [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) |
| Security strengths of traditional algorithms | [NIST SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final), Table 2; for RSA, [NIST SP 800-56B Rev. 2](https://csrc.nist.gov/pubs/sp/800/56/b/r2/final), Table 4 |
| FFDHE groups | [RFC 7919](https://www.rfc-editor.org/rfc/rfc7919) |
| HSTS | [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797) |
| ECH | [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849) |
| DNS HTTPS records | [RFC 9460](https://www.rfc-editor.org/rfc/rfc9460) |
| Extension API | [webRequest.getSecurityInfo()](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/webRequest/getSecurityInfo) |

## License

BSD 3-Clause. See [LICENSE](LICENSE).
