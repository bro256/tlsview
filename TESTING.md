# Manual tests

Checks in Firefox that unit tests cannot cover. For each row, open the URL, then check the toolbar icon, its tooltip and the popup. A value's explanation is what its **i** button opens; a term in bold before quoted text, such as **Signing** `disallowed.`, is a term and its text there.

Third-party test servers can change their configuration at any time. A different result there is not necessarily a bug: compare with what the popup reports.

## Firefox settings used below (`about:config`)

| Preference | Default | Set to | Needed for |
|---|---|---|---|
| `security.tls.enable_kyber` | `true` | keep `true` | hybrid post-quantum (X25519MLKEM768); despite the name, this is the ML-KEM hybrid |
| `security.tls.enable_mlkem1024` | `false` | `true` | pure ML-KEM-1024 |
| `security.tls.version.enable-deprecated` | `false` | `true` | TLS 1.0 and 1.1 |

A changed setting applies to new connections only. After changing one, restart Firefox, then load the test page with **Ctrl+F5** so it is not served from the cache. Reset all settings to their defaults after testing.

## Levels

| Expected icon | URL | Requires | Tooltip (first line; Key exchange on the second) |
|---|---|---|---|
| <img src="icons/step-insecure.svg" width="20" alt="No HTTPS"> | http://http.badssl.com/ | – | No HTTPS: loaded over plain HTTP, without TLS |
| <img src="icons/step-tls10.svg" width="20" alt="1.0"> | https://tls-v1-0.badssl.com:1010/ | `enable-deprecated` | TLS 1.0 · deprecated protocol |
| <img src="icons/step-tls11.svg" width="20" alt="1.1"> | https://tls-v1-1.badssl.com:1011/ | `enable-deprecated` | TLS 1.1 · deprecated protocol |
| <img src="icons/step-tls12.svg" width="20" alt="1.2"> | https://tls-v1-2.badssl.com:1012/ | – | TLS 1.2 · traditional key exchange (not post-quantum) |
| <img src="icons/step-tls12.svg" width="20" alt="1.2"> | https://static-rsa.badssl.com/ | – | TLS 1.2 · traditional key exchange (not post-quantum); second line: Key exchange: RSA key transport (no forward secrecy); popup: Forward secrecy: No |
| <img src="icons/step-tls13.svg" width="20" alt="1.3"> | https://github.com/ | – | TLS 1.3 · traditional key exchange (not post-quantum) |
| <img src="icons/step-pqt.svg" width="20" alt="PQ, green"> | https://pq.cloudflareresearch.com/ | – | TLS 1.3 · hybrid post-quantum key exchange; X25519MLKEM768 |
| <img src="icons/step-pqt.svg" width="20" alt="PQ, green"> | https://test.openquantumsafe.org:6006/ | certificate exception | TLS 1.3 · hybrid post-quantum key exchange; X25519MLKEM768 (same server as the pure post-quantum test: if this works and 6024 does not, the cause is ML-KEM-1024) |
| <img src="icons/step-pq.svg" width="20" alt="PQ, lavender"> | https://test.openquantumsafe.org:6024/ | certificate exception, `enable_mlkem1024` | TLS 1.3 · pure post-quantum key exchange; MLKEM1024 |
| <img src="icons/step-tls13.svg" width="20" alt="1.3"> or <img src="icons/step-pqt.svg" width="20" alt="PQ, green"> | https://test.openquantumsafe.org:6002/ | certificate exception | depends on the server's group order |

test.openquantumsafe.org is the Open Quantum Safe project's test server. Each port offers one key exchange group; the current list is at https://test.openquantumsafe.org/assignments.json (open it outside the test profile, see below). Its certificates are signed by the project's own test CA, so Firefox shows a security warning: choose **Advanced → Accept the Risk and Continue** for that port. Do not import the test CA into your everyday Firefox profile.

Do not open any page of the server on port 443 (https://test.openquantumsafe.org/…) in the test profile. It sends `Strict-Transport-Security`, and HSTS applies to every port of a host (RFC 6797), so Firefox then removes the option to accept the test certificate on all test ports. If that happened: Library (**Ctrl+Shift+H**) → right-click the site → **Forget About This Site**.

## Groups Firefox does not offer

These connections are expected to **fail** in Firefox, because Firefox does not offer the group. If SecP384r1MLKEM1024 connects, Firefox now offers it, and TLSView should show `TLS 1.3 · hybrid post-quantum key exchange`, with **Components** `P-384 + ML-KEM-1024`. If MLKEM768 connects, TLSView must add it: until then it shows *Not determined*.

| URL | Group |
|---|---|
| https://test.openquantumsafe.org:6005/ | SecP384r1MLKEM1024 |
| https://test.openquantumsafe.org:6026/ | MLKEM768 |

## HSTS and ECH

Shown for the page itself, not rated.

| Check | Expected |
|---|---|
| Open https://hsts.badssl.com/ (a test page that sends `Strict-Transport-Security`) | **HSTS:** `Yes`, with the duration from `max-age` in days and `includes subdomains` if the header has `includeSubDomains`. The explanation starts with the header as sent; compare it with the response headers in the Network panel (F12). |
| Open https://preloaded-hsts.badssl.com/ (on Firefox's built-in HSTS preload list) | **HSTS:** `Yes, known to Firefox`, or the duration from the header if the page also sends one |
| Open an https page whose response headers (F12 → Network) have no `Strict-Transport-Security` | **HSTS:** `No`, or `Yes, known to Firefox` if Firefox already knows the site |
| Open https://crypto.cloudflare.com/cdn-cgi/trace | **ECH** agrees with the page: `Used` when it shows `sni=encrypted`, `Not used` when it shows `sni=plaintext`. The explanation explains each. |

Firefox gets a site's ECH key from its DNS HTTPS record. Without DNS over HTTPS, whether that record can be read depends on the operating system and DNS server; on Windows 10, Firefox does not query it from the system DNS. If ECH is never used, turn on DNS over HTTPS (Settings → Privacy & Security), restart Firefox and retry.

## Confidentiality and Authentication

The two summary lines under the headline. Open each line's **i** for its reason, then **What it rates**.

| URL | Requires | Expected |
|---|---|---|
| https://pq.cloudflareresearch.com/ | – | **Confidentiality:** `✓ Post-quantum: ML-KEM hybrid`. **Components** explanation: under **NIST transition status**, `ML-KEM is acceptable for all uses.`, and no line for X25519. **Authentication** follows the signature scheme: `! Traditional: ECDSA P-256` for `ecdsa_secp256r1_sha256`, and then the signature's **Algorithm** explanation starts with the same reason; grey `Traditional: …` otherwise. |
| https://test.openquantumsafe.org:6024/ | certificate exception, `enable_mlkem1024` | **Confidentiality:** `✓ Post-quantum: ML-KEM`. **Authentication:** `✕ Certificate error overridden: not trusted`. |
| https://tls-v1-2.badssl.com:1012/ | – | **Confidentiality:** `! Not post-quantum: …` with the group |
| https://static-rsa.badssl.com/ | – | **Confidentiality:** `✕ No forward secrecy: RSA key transport`; **Group:** `None: RSA key transport uses no group`, its explanation under **NIST transition status**: **New key establishment** `disallowed for RSA key establishment not conforming to SP 800-56B, such as PKCS #1 v1.5 key transport.`; **Forward secrecy:** `No`. **Authentication:** grey `Traditional: RSA … key transport`. |
| https://tls-v1-0.badssl.com:1010/ | `enable-deprecated` | **Confidentiality:** `✕ Deprecated protocol: TLS 1.0`. **Authentication:** `✕ Deprecated signature: MD5 and SHA-1`, unless the server uses RSA key transport. |
| http://http.badssl.com/ | – | Both lines `✕ None: plain HTTP` |
| https://expired.badssl.com/ | certificate exception | **Authentication:** `✕ Certificate error overridden: expired or not yet valid`; the **Certificate** explanation gives the reason |

### Chain

| Check | Expected |
|---|---|
| Any public https site | **Root**, **Intermediate**(s) and **Server**, in that order and indented under **Certificate**, each with its key type and, on a second line, `signed with …`; the root ends in `, built into Firefox`. Compare with the certificate viewer (padlock → Connection secure → More information → View Certificate), which shows each certificate's public key algorithm and size or curve, and its signature algorithm. Open each **i**: **Security** gives the key's strength, e.g. `RSA 4096: estimated 152-bit classical security (NIST SP 800-56B); not quantum-safe.`; under **Certificate**, the root says its signature is not checked, the others that Firefox checked it; then **Subject CN** and **Issuer CN**, matching the viewer's names (the root's issuer is marked `self-issued`). **Copy report** has no certificate names. |
| Any public https site, open the **i** of **Server**, **Intermediate** and **Root** | After the names: **Valid** `… to … UTC (expires in N days)`, matching Not Before and Not After in the certificate viewer (which may show local time). N is whole days left when the popup opens. **Copy report** ends each certificate's line with `; valid …`. |
| A site whose chain has an ECDSA P-256 intermediate | The intermediate's explanation starts with the P-256 reason. **Authentication:** amber `! Traditional: …` naming the signature; its explanation starts with `Marked amber for the P-256 CA key in the chain (Intermediate).` |
| A site with a certificate from your own CA (test profile with its root imported) whose server or intermediate key is RSA 1024 | **Authentication:** `✕ Disallowed key: RSA 1024 (Server)` (or the role of the weak key); the row's explanation starts with `RSA keys under 2048 bits have less than 112-bit security, and NIST disallows them for signing.`, then, under **Security**, `RSA 1024: 80-bit classical security (NIST SP 800-57); not quantum-safe.` For a weak server key, the signature's **Algorithm** explanation starts with the same reason. A key under 1024 bits: Firefox refuses the connection. |
| A site with a certificate from your own CA (test profile with its root imported, see "Root added to this computer") and a P-256 CA key | The same explanation and amber **Authentication**, as for a public chain. Root ends in `, added to this computer`. |
| A site that uses delegated credentials (RFC 9345) | **Signature scheme** explanation: `Signed with a delegated credential (RFC 9345): a short-lived key signed by the certificate's key.` The scheme can differ from the **Server** key type, e.g. an ECDSA scheme with an RSA server key. Other sites: no such line. |
| https://ecc256.badssl.com/ | **Server:** `EC P-256`; its explanation has, under **NIST transition status**, **Signing** `deprecated through December 31, 2027; disallowed from January 1, 2028.` and the matching **Verifying** line. **Authentication:** `! Traditional: ECDSA P-256`, its explanation starting with `NIST deprecates elliptic curves smaller than 384 bits, including P-256` |
| https://ecc384.badssl.com/ | **Server:** `EC P-384`. **Authentication:** grey `Traditional: ECDSA P-384`, also when the connection is TLS 1.2 and the signature scheme is `ecdsa_secp256r1_sha256`. **Algorithm:** `ECDSA, P-384` and the scheme's hash. |
| https://expired.badssl.com/ (certificate exception) | `Chain: Not determined: no verified chain` |

**Copy report** starts with both lines, each with its mark and followed by its reason; the details follow without ratings. The chain is indented under **Certificate**.

## Certificate errors

Firefox shows a warning page for these sites. Choose **Advanced → Accept the Risk and Continue**, check, then remove the exception (Settings → Privacy & Security → View Certificates → Servers).

| Check | Expected |
|---|---|
| Open https://expired.badssl.com/ | Icon with the corner mark. **Certificate:** `Error overridden: expired or not yet valid`; its explanation says the server is not verified. **CT:** `Not checked`. The same reason in the warning and the tooltip. |
| Open https://wrong.host.badssl.com/ | As above, with `not valid for this host name` |
| Open https://self-signed.badssl.com/ | As above, with `not trusted` |
| Open any https site without an exception | **Certificate:** `Verified by Firefox`; no certificate warning. **CT:** `Compliant`, after the chain; the same line in **Copy report** |
| Open https://no-sct.badssl.com/ | If the warning page shows `MOZILLA_PKIX_ERROR_INSUFFICIENT_CERTIFICATE_TRANSPARENCY`: **Certificate:** `Error overridden: not trusted`; **CT:** `Not compliant: too few SCTs` |
| Open https://static-rsa.badssl.com/ | **Signature scheme:** `None: RSA key transport has no handshake signature` |

The test.openquantumsafe.org pages also need an exception, so they show the corner mark and `not trusted` as well.

## Root added to this computer

Use a separate Firefox profile (`about:profiles` → **Create a New Profile**), so the test root never reaches your everyday profile.

| Check | Expected |
|---|---|
| Any public https site, e.g. https://github.com/ | **Certificate:** `Verified by Firefox`; no blue note |
| An https site whose certificate comes from your own CA, with the CA's root imported in the test profile (Settings → Privacy & Security → View Certificates → Authorities → Import, tick "Trust this CA to identify websites") | **Certificate:** `Verified by Firefox, through a root added to this computer: <root's common name>`. A blue note says the root was added to this computer. The icon has no corner mark. The tooltip ends with `Note: certificate root added to this computer (<name>)`. Copy report has a **Notes** section. **CT:** `Not checked: root added to this computer` |
| A public site through an intercepting proxy, e.g. `mitmproxy` with its CA imported in the test profile | As above, with the proxy's root name (`mitmproxy`) |
| A site with an overridden certificate error, e.g. https://self-signed.badssl.com/ | No blue note: the certificate error warning only |

Remove the imported root and delete the test profile afterwards.

## Encryption

| Check | Expected |
|---|---|
| Open https://cbc.badssl.com/ (offers only CBC cipher suites, TLS 1.1 and 1.2) | **Encryption:** a CBC cipher with HMAC, e.g. `AES-256-CBC + HMAC-SHA1`; **AEAD:** `No`, its explanation ending with RFC 9325's recommendation. **Confidentiality:** amber; its explanation ends with `The records also use CBC with MAC-then-encrypt, which RFC 9325 says SHOULD NOT be used.` |
| Open https://static-rsa.badssl.com/ and check its cipher suite | With a `TLS_RSA_WITH_AES_*_CBC_SHA` suite: **AEAD:** `No`, and the same last line in the **Confidentiality** explanation. With a GCM suite: **AEAD:** `Yes`. |
| Open any TLS 1.3 site | **Encryption:** `AES-128-GCM`, `AES-256-GCM` or `ChaCha20-Poly1305`; **AEAD:** `Yes` |
| https://tls-v1-2.badssl.com:1012/ | **Forward secrecy:** `Yes`; its explanation ends with the session ticket line (`Before TLS 1.3, a session ticket holds the session secret …`). On a TLS 1.3 site the line is absent. |
| https://tls-v1-0.badssl.com:1010/ with `enable-deprecated` | **AEAD:** `No`; its explanation has no RFC 9325 line, as TLS 1.0 has only CBC suites |

## Connections Firefox reuses or reports differently

The Network panel (F12 → Network) shows the protocol of each response in the **Protocol** column (add it by right-clicking a column header).

| Check | How | Expected |
|---|---|---|
| HTTP/3 | Open https://cloudflare.com/, then reload: Firefox may use HTTP/2 first and switch to HTTP/3 once the server advertises it. Check that the page's Protocol is `HTTP/3`. | The page's level and group as over HTTP/2, e.g. green `PQ` with X25519MLKEM768. Not `?`. **HTTP:** `HTTP/3 (QUIC)`, the same as the Network panel; before the switch `HTTP/2`, its explanation ending with the Alt-Svc line. |
| TLS 1.3 resumption | Open a TLS 1.3 site, close the tab, wait more than 115 seconds (`network.http.keep-alive.timeout`) so the connection closes, then open the site again in a new tab. Firefox resumes the session with a stored ticket. | Same level and group as the first visit. Firefox resumes TLS 1.3 only with a new key exchange (`psk_dhe_ke`), so a group is reported. |
| TLS 1.2 resumption | As above, with https://tls-v1-2.badssl.com:1012/ | `1.2` icon. **Group** may show `not reported` on the resumed connection; **Forward secrecy** stays `Yes` (from the cipher suite). |
| Responses from cache | Open a site, then open it again in a new tab without Ctrl+F5. | Setups show `from cache` counts with the same levels as on the first visit. |
| HTTPS without TLS details | Not reproducible on demand; Firefox reports it for example when a request is aborted before validation. If a setup titled `Not determined · HTTPS without TLS details` appears, note the URL, the response status and whether it came from cache, and report it. | Never shown as `✕` (No HTTPS). |

Report the result of each check, including when a group is `not reported`, so README limitations can say what was observed.

## Pages TLSView cannot inspect

| Page | Expected popup message |
|---|---|
| `about:addons` | This page cannot be inspected. |
| https://addons.mozilla.org/ | Firefox does not let extensions inspect this site. |
| Any page opened before TLSView was loaded | The page itself was not seen. |

## Behaviour

- **Explanations:** on https://www.firefox.com/, open the **i** of each value in the details. **Protocol**, **Cipher suite**, **AEAD** and **Forward secrecy** explain themselves. **Group** and **Signature scheme** show only the IANA name, and their explanation ends with **Firefox name** (`mlkem768x25519`, `ECDSA-P256-SHA256`). A value that is a reason for the summary's rating says so first: open the signature's **Algorithm** on a P-256 site. On https://tls-v1-2.badssl.com:1012/, the **Cipher suite** explanation shows **Key exchange**, **Authentication**, **Record protection** and **Key derivation**, each with its text. **Copy report** still shows Firefox's names in brackets. The row after **Group** is **Components** (`X25519 + ML-KEM-768`); its explanation names both parts, and under **Sizes** ML-KEM-768 comes first in the key shares (client 1216 bytes, server 1120) and in the 64-byte shared secret. On a traditional site it is **Algorithm** (`ECDHE, X25519`). Under **Authentication**, **Algorithm** shows the signature's algorithm, key and hash, such as `ECDSA, P-256, SHA-256` or `RSASSA-PSS, RSA 2048, SHA-256`; its explanation gives the standard, the classical security strength under **Security**, and for RSA-PSS the salt length.

- **Info buttons:** no value or summary line shows a native tooltip or a help cursor. Each **i** is centred in its ring and sits level with the text, at 100% and at higher display scaling. A click on an **i** opens its explanation just under or above its row, which stays whole, inside the popup; a second click, **Escape** or a click elsewhere closes it, and **Escape** puts the focus back on the **i**. With the keyboard, **Tab** reaches each **i**, and **Enter** or **Space** opens it. Resting the pointer on an **i** opens it after a moment; moving onto the explanation keeps it open, and leaving both closes it. After a click it stays open when the pointer leaves. Opening another **i** closes the first. A long explanation, such as a chain row's near the bottom, scrolls inside, and scrolling the popup moves it with its **i**. While the page keeps loading, an open explanation stays open. Check in light and dark mode.

- **Access to all sites:** in `about:addons`, click TLSView, open the **Permissions and data** tab (**Permissions** in some versions) and turn off **Access your data for all websites**. Click the TLSView icon: the popup asks for access. Click **Allow access to all sites**: the popup closes, and Firefox's prompt is visible and works (it may ignore clicks for about a second). Click **Allow**, reload the page and open the popup: it shows the TLS details. Repeat and click **Deny** instead: the popup asks again.

- **Warning:** on a page whose resources come from servers with different setups, the icon shows the corner mark when any setup is on a lower level, and the popup and tooltip name the lower levels.
- **Live update:** open the popup while a large page is loading; setups and counts update. An expanded setup stays expanded, and others with the same title (same group, another cipher suite) stay closed.
- **Navigation:** open a large page and immediately click a link to another site; the new page's popup does not list the first site's servers.
- **Origins only:** expand a setup; it lists origins (scheme, host, and the port if not the default), each with a response count, most first. No paths appear. The counts add up to the setup's responses.
- **Counts line:** the setups header and each setup show `N origins · N responses`, plus `(N from cache)` when any came from cache. The header's numbers are the totals for the tab; an origin used by two setups counts once.
- **Copy report:** click **Copy report**, then paste into a text editor. The text matches the popup: page details, warnings, setups with origins and counts, and a line with the time and versions. It contains no paths or query strings. On a page that cannot be inspected, the button is not shown.
- **Tab closed:** the tab's record is deleted (check `storage.session` in `about:debugging` → Inspect → Storage).
