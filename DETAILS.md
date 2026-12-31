# TLSView details

How TLSView rates a connection and what each row of the popup shows, with sources. For an overview, see [README.md](README.md).

- [Ratings](#ratings)
- [Details, row by row](#details-row-by-row)
- [NIST transition status](#nist-transition-status)
- [Key exchange groups and names](#key-exchange-groups-and-names)
- [Optional Firefox settings](#optional-firefox-settings)
- [References](#references)

## Ratings

### Levels

A level is set by the TLS version and the key exchange only. For the corner mark's *lower level* warning, levels are compared in the order of the levels table in the README: a response on a level further down the table than the page counts as lower. TLS 1.1 and TLS 1.0 count as one level; *Not determined* is not compared. The *could not be checked* warning is not shown when the page itself is *Not determined* or has no HTTPS.

### Only the summary rates

Only **Confidentiality** and **Authentication** rate the connection, with a mark and a colour; the details describe it, without ratings. Each summary line's explanation (its **i** button) gives its reason in one or two sentences, with its source, then what the line rates. When the colour comes from something other than the line's value, such as a P-256 CA key under a P-384 signature, the reason for the colour comes first.

Where a value in the details is a reason for the summary's rating but does not say so itself, its explanation starts with the reason: the handshake signature's **Algorithm** (an ECDSA P-256 key, SHA-1, or MD5 and SHA-1), **Certificate** after an overridden error, a **Root** or **Intermediate** with an ECDSA P-256 key, and any certificate with an RSA key under 2048 bits.

### Key exchange amber, signature grey

Traffic recorded today can be decrypted once a quantum computer exists, so a traditional key exchange is a risk already. A signature can only be forged during a connection, so a quantum computer cannot impersonate a server in a connection that is over: a traditional signature is grey.

### ECDSA P-256

ECDSA P-256 is amber because NIST deprecates it. Its Crypto Transitions page (last updated December 30, 2026) says: "elliptic-curve cryptography on curves smaller than 384 bits, including P-256 and Ed25519, is deprecated. NIST recommends migrating off these curves now." After December 31, 2027 those curves are disallowed, except legacy use: verifying signatures and recomputing keys for information that is already protected. NIST gives as its reasons continued progress toward a cryptanalytically relevant quantum computer and recently disclosed cryptanalytic advances that affect traditional public-key algorithms. The US government's follow-up statement of December 30, 2026 (ODNI, ONCD, NSA, CISA and NIST) names P-256 among the algorithms to move to post-quantum cryptography on an accelerated timeline, and NSA's advisory *Immediate Actions to Push Toward Post-Quantum* (2 December 2026) asks to flag "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA" in cryptographic inventories. BSI recommends, as an interim precaution, that "elliptische Kurven mit einer Schlüssellänge von 256 Bit" be replaced by curves with a key length of at least 384 bits (update of 18 December 2026 to its notice on AI models and cryptography). Its recommendation names no specific curve; P-256 appears in the notice only in its items on Google Trust Services' intermediates and on Windows. BSI adds that the cryptanalysis results behind it are not yet scientifically validated, that it sees no acute threat, and that longer keys cannot replace the move to post-quantum cryptography. NIST defines *deprecated* as "May still be used in the specified manner but may present some level of security risk. Relying parties must carefully assess this risk.", so P-256 is amber, not red; a release moves it to red when NIST disallows it. P-256 has 128-bit classical security (NIST SP 800-57). CNSA 1.0 alone would not single it out, as it also excludes RSA under 3072 bits (RFC 9151), which stays grey.

A P-256 CA key (intermediate or root) is amber for the same reason, and because whoever derives a CA's private key from its public key can issue certificates that chain to it. That risk does not depend on who runs the CA, so a P-256 CA key under a root added to this computer, such as an enterprise PKI, is amber too. Chrome, Edge, Firefox and Apple have announced that from 15 March 2027 they stop trusting P-256 CA keys in publicly trusted chains: Chrome for chains to a root in the Chrome Root Store, not in locally trusted private PKIs; Apple for CA certificates in the Apple Root Program; Firefox for publicly trusted chains; Edge's announcement does not mention locally added roots. A P-256 key in the server certificate is not affected (see [References](#references)). The explanations name no root program and no date for this, so they do not go out of date.

### Red

Red is used only for what is broken, or not to be used under a published standard: an IETF MUST NOT, or what NIST *disallows* ("No longer allowed for the stated purpose."). That is TLS 1.0 and 1.1 (RFC 8996), RSA key transport (no forward secrecy; NIST also disallows new key establishment with RSA schemes not conforming to SP 800-56B, such as PKCS #1 v1.5 key transport), SHA-1 signatures (RFC 9155), the MD5 and SHA-1 signature of TLS 1.0 and 1.1 (RFC 8996), and RSA keys under 2048 bits (NIST: disallowed for signing), besides plain HTTP and an overridden certificate error. What NIST *deprecates*, such as P-256, is amber. P-256 is not called broken.

An RSA key under 2048 bits anywhere in the chain is red, shown as `Disallowed key`: NIST disallows it for signing and allows verifying only as legacy use, "Only when 1024 ≤ len(n) and len(n) is a multiple of 256." Firefox accepts such keys (1024 bits and up) only in a chain to a root added to this computer; chains to roots built into Firefox need 2048 bits. RSA 2048 stays grey: NIST lists RSA with a modulus of 2048 bits or more as acceptable through December 31, 2028, deprecated from January 1, 2029 through December 31, 2032, and disallowed for signing from January 1, 2033.

### Record encryption

Record encryption is rated only in TLS 1.2: TLS 1.0 and 1.1 have only CBC suites and are red as a whole, and TLS 1.3 allows only AEAD. RFC 9325 (BCP 195) says a CBC suite SHOULD NOT be used unless encrypt-then-MAC (RFC 7366) is negotiated, and NSS, Firefox's TLS library, does not implement it. A correct constant-time implementation has no known practical attack, but the risk depends on the server's implementation, which TLSView cannot see. Every TLS 1.2 connection is already amber or red for its key exchange, so CBC adds a line to the Confidentiality explanation, not a colour.

Firefox offers 3DES only with RSA key transport and only when deprecated TLS versions are enabled, so a 3DES connection is already red for its key exchange or its protocol and has no rule of its own.

## Details, row by row

The **i** after a value opens its explanation. It starts with what the value means and, where the value is a reason for the summary's rating, that reason. Then, under headings and only where they apply: **Security** (strength against classical computers, or the NIST security category), **NIST transition status**, **Sizes**, **Certificate** (whether Firefox checked the signature, the names and the validity period) and **Firefox name**, when it differs from the IANA name.

A click, Enter or Space opens it until a second click, Escape or a click elsewhere; resting the pointer on the **i** opens it until the pointer leaves the **i** and the explanation. One explanation is open at a time.

### Connection

**Protocol.** The TLS version.

**HTTP.** The HTTP version of the page's response, from the status line Firefox gives extensions (`HTTP/3.0 200 OK`): `HTTP/3 (QUIC)`, `HTTP/2`, `HTTP/1.1` or `HTTP/1.0`. Not rated, and not shown when Firefox reports no version.
- HTTP/3 runs over QUIC (RFC 9114), a transport on UDP (RFC 9000). QUIC carries the TLS 1.3 handshake in its own frames and protects its packets with keys derived from it, instead of the TLS record layer (RFC 9001). Firefox reports the same security info for a QUIC connection as for TCP, so the other rows apply unchanged.
- A site can offer HTTP/3 in an Alt-Svc header (RFC 7838) or a DNS HTTPS record (RFC 9460), so Firefox may use HTTP/2 on a first visit and HTTP/3 on later connections; the explanation of HTTP/2 and HTTP/1.1 says so.
- A response from cache shows the version of the connection that originally fetched it.

**Cipher suite.** As reported by Firefox, e.g. `TLS_AES_128_GCM_SHA256`. The explanation names its parts: in TLS 1.3 the AEAD and the HKDF hash only; in TLS 1.2 and earlier also the key exchange, the authentication and the key derivation (the PRF, built from HMAC).

**Encryption.** Record encryption from the cipher suite: `AES-128-GCM`, `ChaCha20-Poly1305`, or for CBC suites the cipher and HMAC, e.g. `AES-128-CBC + HMAC-SHA1`.

**AEAD.** `Yes` for GCM, CCM and ChaCha20-Poly1305; `No` for CBC. NSS does not implement encrypt-then-MAC (RFC 7366), so CBC suites always use MAC-then-encrypt. In TLS 1.2, the only version with a choice, the explanation adds RFC 9325's recommendation against it.

### Key exchange

**Group.** IANA group name, with Firefox's name in the explanation and the report if different; `None: RSA key transport uses no group` for `TLS_RSA_WITH_*` cipher suites, its explanation with NIST's status for that key exchange (see [NIST transition status](#nist-transition-status)).

**Components or Algorithm.** **Components** for a PQ/T hybrid, e.g. `X25519 + ML-KEM-768`; **Algorithm** otherwise, e.g. `ECDHE, X25519` or `ML-KEM-1024`. The explanation gives:
- the mechanism of each part: key agreement or key encapsulation;
- its security: the NIST security category for ML-KEM (FIPS 203); the security strength against classical computers for ECDHE and DHE, from NIST SP 800-57 Part 1, or RFC 7748 for X25519;
- the specification: for ECDHE, RFC 9846 in TLS 1.3, which obsoletes RFC 8422, the specification for TLS 1.2 and earlier (IANA still lists RFC 8422);
- the [NIST transition status](#nist-transition-status) of each part NIST's tables cover;
- the sizes of the key shares and the shared secret, with the parts in the order they are sent and combined (RFC 10024).

**Forward secrecy.**
- `Yes` for an ephemeral key exchange: ECDHE or DHE cipher suites in TLS 1.2 and earlier, and every TLS 1.3 connection Firefox makes. TLS 1.3 also allows PSK-only resumption (`psk_ke`) without forward secrecy, but Firefox resumes sessions only with `psk_dhe_ke`.
- `No` for RSA key transport.
- Before TLS 1.3, the explanation adds that a session ticket (RFC 5077, on by default in Firefox) holds the session's secret encrypted under a server key and is sent unencrypted, so if that key leaks, the session can be decrypted; RFC 9325, section 3.4, asks servers to rotate it. TLSView cannot see whether a ticket was issued.

### Authentication

**Signature scheme.** The scheme the server used for the handshake signature (CertificateVerify in TLS 1.3, ServerKeyExchange in TLS 1.2): IANA name, with Firefox's name in the explanation and the report. Not the certificate's key or its CA signature.
- `None` for RSA key transport, which has no handshake signature.
- A resumed session has no new signature; Firefox reports the scheme of the original handshake.
- In TLS 1.3 an ECDSA scheme also fixes the curve (`ecdsa_secp256r1_sha256` means P-256). In TLS 1.2 it names only the hash: the same EC key can sign with SHA-256, SHA-384 or SHA-512, so `ecdsa_secp256r1_sha256` can come from a P-384 key. TLSView then takes the curve from the server key, and says `Traditional: ECDSA` when that is not known.
- With a delegated credential (RFC 9345, TLS 1.3 only, on by default in Firefox), the explanation says the handshake was signed with the credential's short-lived key, which the certificate's key signed, so the scheme describes that key, not the **Server** key. Firefox accepts no RSA delegated credential.

**Algorithm.** Algorithm, key and hash of the handshake signature, e.g. `ECDSA, P-384, SHA-384`, `RSASSA-PSS, RSA 2048, SHA-256` or `ML-DSA-65`. The key comes from the scheme for ECDSA in TLS 1.3, otherwise from the server's certificate when Firefox reports it. The explanation gives the standard (FIPS 186-5, RFC 8017, FIPS 204), the RSA-PSS parameters (MGF1 and a salt as long as the hash, RFC 9846), and the security: the strength against classical computers for ECDSA and RSA (NIST SP 800-57 Part 1, NIST SP 800-56B Rev. 2), the NIST security category and sizes for ML-DSA. Then the key's [NIST transition status](#nist-transition-status), and for a SHA-1 signature also SHA-1's: **SHA-1 signing** `disallowed.` and **SHA-1 verifying** `legacy use.` Firefox offers no `rsa_pss_pss` scheme, so its RSA-PSS signatures always use a plain RSA key (`rsae`).

**Certificate.** Firefox's verification result, not TLSView's: `Verified by Firefox`, or the error that was overridden with an exception (not trusted, not valid for this host name, expired or not yet valid). When the chain ends in a root added to this computer rather than one built into Firefox, the root's common name is added, e.g. `Verified by Firefox, through a root added to this computer: Contoso Root CA`.

**Root, Intermediate, Server.** The chain Firefox verified, indented under Certificate, root first, as certificate viewers show a hierarchy. `Chain: Not determined` after an overridden certificate error, when Firefox reports no verified chain.
- Each row shows the certificate's public key, `EC P-256`, `EC P-384`, `EC P-521`, `RSA 2048` (with its size), `Ed25519`, `Ed448` or `ML-DSA-44/65/87`, and on a second line the algorithm it was signed with, e.g. `signed with ecdsa-with-SHA384`, `signed with RSASSA-PSS with SHA-256` or `signed with ML-DSA-65`. Both are read from the certificate (SubjectPublicKeyInfo and signatureAlgorithm, RFC 5280; for RSASSA-PSS the hash comes from its parameters, SHA-1 when absent, RFC 4055). The root also says whether it is built into Firefox.
- The explanation, in this order:
  1. for a P-256 CA key or an RSA key under 2048 bits, the reason it changes **Authentication**;
  2. the key's classical security strength, e.g. `RSA 2048: estimated 112-bit classical security (NIST SP 800-56B)` or `P-384: 192-bit classical security (NIST SP 800-57)`, or its NIST security category for ML-DSA (FIPS 204);
  3. its [NIST transition status](#nist-transition-status), e.g. **Signing** `deprecated through December 31, 2027; disallowed from January 1, 2028.`;
  4. whether Firefox checked the certificate's signature. The root's is shown too, but Firefox does not check it: a root is a trust anchor, trusted as stored (RFC 5280, section 6.1), so a root signed with SHA-1 is not a weakness;
  5. the subject and issuer common names, e.g. **Subject CN** `R11`, **Issuer CN** `ISRG Root X1`; a root whose issuer is its own subject is marked `self-issued` (RFC 5280, section 3.2);
  6. the validity period (notBefore to notAfter, RFC 5280, section 4.1.2.5) in UTC, as Firefox reports it, with the time left in whole days when the popup opens, e.g. **Valid** `2026-11-02 10:15:43 to 2027-01-31 10:15:42 UTC (expires in 44 days)`. The copied report gives it after each certificate.

**CT.** Certificate Transparency (RFC 6962) for the server certificate, as Firefox reports it. Shown after the chain and not indented, so it stays visible when there is no chain; not shown when Firefox reports no status. Firefox checks no SCTs for intermediates or roots.
- `Compliant`: the certificate came with signed timestamps (SCTs) from enough distinct logs and at least two log operators.
- `Not compliant: too few SCTs` or `Not compliant: too few logs or log operators`: seen only when the connection was made anyway, after an exception for that error or with CT not enforced by a setting.
- `Not checked: root added to this computer`: Firefox checks CT only for chains to a root built into Firefox.
- `Not checked`: after an exception, without a verified chain, or when CT is turned off or Firefox's built-in list of logs has expired.

### Extensions and headers

**ECH.** Encrypted Client Hello (RFC 9849): `Used` if the server accepted it, otherwise `Not used`. With ECH the visible ClientHello carries the public name from the ECH configuration instead of the server name. Without it the server name is sent unencrypted, because Firefox found no ECH configuration in the site's DNS HTTPS record (RFC 9460), ECH is off in Firefox, or the server did not accept it. Firefox reads that record through DNS over HTTPS or, since Firefox 129, the system resolver.

**HSTS.** Whether HSTS applies, from the `Strict-Transport-Security` header checked with Firefox's parsing rules, or from what Firefox already knew (its preload list or an earlier header, possibly a parent domain's; Firefox does not say which).
- Values: `Yes, 365 days, includes subdomains`, `Yes, known to Firefox`, `No: turned off by the site (max-age=0)`, `No: the header is invalid`, or `No`.
- Firefox ignores the header after an overridden certificate error and for a host that is an IP address (RFC 6797, sections 8.1 and 8.1.1), and the row says so.
- `max-age=0` removes the host's HSTS state even when it is preloaded, though a parent domain's `includeSubDomains` can still cover it.
- The explanation gives the header as sent and what it does: for its duration, Firefox loads the host only over HTTPS and allows no certificate exceptions (RFC 6797, section 8.4). `preload` only asks to join browsers' preload lists.

## NIST transition status

Signature keys show NIST's status for their use, worded and dated as on NIST's [Crypto Transitions](https://csrc.nist.gov/projects/crypto-transitions/timelines) page (last updated December 30, 2026), which supersedes SP 800-131A and NIST IR 8547. *Signing* is what the key's owner does; *verifying* is what Firefox does with a signature. NIST's statuses: *acceptable* ("approved for use in the stated manner"), *deprecated* ("May still be used in the specified manner but may present some level of security risk"), *disallowed* ("No longer allowed for the stated purpose") and *legacy use* (allowed only for "processing information that is already protected, such as decrypting data, verifying signatures or recomputing keys").

| Key | Signing | Verifying |
|---|---|---|
| EC P-256 | deprecated through December 31, 2027; disallowed from January 1, 2028 | deprecated through December 31, 2027; legacy use from January 1, 2028 |
| EC P-384, EC P-521, RSA 2048 bits or more | acceptable through December 31, 2028; deprecated from January 1, 2029 through December 31, 2032; disallowed from January 1, 2033 | acceptable through December 31, 2028; deprecated from January 1, 2029 through December 31, 2032; legacy use from January 1, 2033 |
| RSA under 2048 bits | disallowed | legacy use, "Only when 1024 ≤ len(n) and len(n) is a multiple of 256." |
| ML-DSA | acceptable for all uses | acceptable for all uses |
| SHA-1 in signatures | disallowed | legacy use |

Key exchange shows NIST's status for *new key establishment*, the only use that applies to TLS: its keys are ephemeral and never recomputed.

| Key exchange | New key establishment |
|---|---|
| ECDHE on P-256 | deprecated through December 31, 2027; disallowed from January 1, 2028 |
| ECDHE on P-384 or P-521, DHE with ffdhe2048 or ffdhe3072 | acceptable through December 31, 2028; deprecated from January 1, 2029 through December 31, 2032; disallowed from January 1, 2033 |
| ML-KEM, alone or in a hybrid | acceptable for all uses |
| RSA key transport (`TLS_RSA_WITH_*`) | disallowed, as RSA key establishment not conforming to SP 800-56B: NIST names PKCS #1 v1.5 key transport, which TLS uses, as the common case |

For a component whose new key establishment is disallowed, NIST adds that "the scheme can still be one input to an approved composite (hybrid) key-establishment technique, such as one that combines it with ML-KEM, as long as another input comes from an approved key-establishment scheme"; the SecP256r1MLKEM768 explanation says so. X25519 and a DHE group with a custom prime get no line: NIST's tables do not name X25519, and a custom prime may or may not be a safe-prime group.

NIST notes that after signature generation with a quantum-vulnerable algorithm is disallowed, "the algorithm can still be one component of a dual signature, as long as at least one other component algorithm is approved for signature generation." NIST's statuses are US federal guidance. The lines are fixed text, not computed from the date: a release updates them when NIST changes its timeline.

## Key exchange groups and names

TLSView names algorithms as the IANA TLS registries do, since those are the identifiers the TLS specifications use. Where Firefox reports a different name, the explanation ends with it under **Firefox name**, e.g. `mlkem768x25519`, and Copy report shows it in brackets: `X25519MLKEM768 (Firefox name: mlkem768x25519)`.

| Item | IANA registry | IANA name | Firefox name |
|---|---|---|---|
| Key exchange group | [TLS Supported Groups](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8) | `X25519MLKEM768` | `mlkem768x25519` |
| Signature scheme | [TLS SignatureScheme](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme) | `ecdsa_secp256r1_sha256` | `ECDSA-P256-SHA256` |
| Cipher suite | [TLS Cipher Suites](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4) | `TLS_AES_128_GCM_SHA256` | same |

Every key exchange group TLSView recognises:

| IANA name | Firefox name | Type | Offered by Firefox |
|---|---|---|---|
| X25519MLKEM768 | `mlkem768x25519` | PQ/T hybrid, ML-KEM-768 (category 3) + X25519 | yes |
| SecP256r1MLKEM768 | `secp256r1mlkem768` | PQ/T hybrid, ML-KEM-768 (category 3) + P-256 | no |
| SecP384r1MLKEM1024 | `secp384r1mlkem1024` | PQ/T hybrid, ML-KEM-1024 (category 5) + P-384 | no |
| MLKEM1024 | `mlkem1024` | pure PQ, ML-KEM-1024 (category 5) | only with `security.tls.enable_mlkem1024` |
| x25519 | `x25519` | traditional | yes |
| secp256r1, secp384r1, secp521r1 | `P256`, `P384`, `P521` | traditional | yes |
| ffdhe2048, ffdhe3072 | `FF 2048`, `FF 3072` | traditional | only if DHE cipher suites are enabled |

These are the groups Firefox can negotiate, by default or with a setting, and SecP256r1MLKEM768 and SecP384r1MLKEM1024. Firefox does not offer these two, but NSS supports them (NSS 3.118) and Firefox already has names for them, so a Firefox build or version that offers them is shown correctly. Firefox also names the obsolete X25519Kyber768Draft00, which NSS has removed: it cannot occur and is not recognised. NIST security categories are from FIPS 203. The hybrid groups are specified in RFC 10024; MLKEM1024 in draft-ietf-tls-mlkem.

Two values Firefox can report have no IANA name and are shown as reported: the group `custom` (TLS 1.2 DHE with a prime not from RFC 7919) and the signature `RSA-PKCS1-SHA1MD5` (the TLS 1.0/1.1 signature, which predates the SignatureScheme registry). For RSA key transport Firefox reports no group; TLSView recognises it from the cipher suite name. A value TLSView does not recognise is shown as reported.

## Optional Firefox settings

Two `about:config` preferences let Firefox negotiate levels it does not use by default. Both are off by default and apply to the whole browser, so use them for testing and reset them afterwards.

| Preference | Default | When `true` |
|---|---|---|
| `security.tls.enable_mlkem1024` | `false` | Firefox also offers pure ML-KEM-1024 (MLKEM1024) in TLS 1.3. It sends no key share for it, so a server that selects it asks for one with a HelloRetryRequest. |
| `security.tls.version.enable-deprecated` | `false` | Firefox allows TLS 1.0 and 1.1. |

A change applies to new connections only. Restart Firefox, then reload the page without the cache (Ctrl+F5).

TLS 1.0 is the lowest version Firefox can use. SSL 2.0 and SSL 3.0 cannot be enabled: Firefox ignores any minimum version setting below TLS 1.0.

## References

| Topic | Source |
|---|---|
| TLS 1.3 | [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846) |
| TLS 1.2 | [RFC 5246](https://www.rfc-editor.org/rfc/rfc5246) |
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
| P-256 CA key announcements | Chrome: [Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/), 3 December 2026; Edge: [Post-quantum certificate changes coming to Microsoft Edge](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/), 4 December 2026; Firefox: [Mozilla's PQ Transition and Intent to Distrust P-256 CA Certificates for TLS in Firefox on March 15, 2027](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c), 10 December 2026; Apple: [Apple Root Program Policy](https://github.com/apple/apple-root-program/blob/main/policy.md) 2.1, section 1.7.1, 10 December 2026 |
| BSI on 256-bit elliptic curves | [Update: Auswirkungen fortschrittlicher KI-Modelle auf Kryptografie](https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html), BSI, 18 December 2026 |
| PQ/T hybrid groups for TLS 1.3 | [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024) |
| Hybrid key exchange design in TLS 1.3 | [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954) |
| Pure ML-KEM groups for TLS 1.3 | [draft-ietf-tls-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/) |
| Delegated credentials | [RFC 9345](https://www.rfc-editor.org/rfc/rfc9345) |
| Certificate Transparency | [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962) |
| NIST transition statuses (deprecated, disallowed, legacy use), superseding SP 800-131A and NIST IR 8547 | [Cryptographic Algorithm Transitions: Transition Timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines), NIST, last updated December 30, 2026 |
| US government follow-up statement on PQC | [NIST news release](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography), December 30, 2026 (ODNI, ONCD, NSA, CISA, NIST) |
| MD5 and SHA-1 signature deprecation in TLS 1.2 | [RFC 9155](https://www.rfc-editor.org/rfc/rfc9155) |
| Session tickets in TLS 1.2 | [RFC 5077](https://www.rfc-editor.org/rfc/rfc5077) |
| Recommendations for TLS (BCP 195) | [RFC 9325](https://www.rfc-editor.org/rfc/rfc9325) |
| Encrypt-then-MAC | [RFC 7366](https://www.rfc-editor.org/rfc/rfc7366) |
| CNSA 2.0 | [NSA announcement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/3148990/) |
| NSA advisory of 2 December 2026 | *Immediate Actions to Push Toward Post-Quantum* (PP-26-4956), NSA |
| TLS Supported Groups registry | [IANA](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8) |
| X25519 | [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) |
| Security strengths of traditional algorithms | [NIST SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final), Table 2; for RSA, [NIST SP 800-56B Rev. 2](https://csrc.nist.gov/pubs/sp/800/56/b/r2/final), Table 4 |
| FFDHE groups | [RFC 7919](https://www.rfc-editor.org/rfc/rfc7919) |
| HSTS | [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797) |
| ECH | [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849) |
| HTTP/3 and QUIC | [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114), [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000), [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001) |
| HTTP/2, HTTP/1.1 | [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113), [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112) |
| Alternative services (Alt-Svc) | [RFC 7838](https://www.rfc-editor.org/rfc/rfc7838) |
| DNS HTTPS records | [RFC 9460](https://www.rfc-editor.org/rfc/rfc9460) |
| Extension API | [webRequest.getSecurityInfo()](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/webRequest/getSecurityInfo) |
