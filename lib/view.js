import { summarize, setupTitle, warningLines, noteLines, CERT_ERROR_LABEL } from "./ladder.js";
import { originOf, setupKey } from "./tabstate.js";
import { stepIconPath } from "./icon.js";
import { isRestrictedUrl } from "./restricted.js";
import { describeHsts } from "./hsts.js";
import {
  isRsaKeyTransport, forwardSecrecy, recordProtection, cipherSuiteParts, signatureKind, signatureIanaName,
} from "./classify.js";
import { TRADITIONAL, ML_KEM, ML_DSA, keyStrengthLine, nistKeyLines, NIST_SHA1_LINES, nistKeyEstablishmentLine, NIST_ML_KEM_LINE, NIST_HYBRID_INPUT_LINE, NIST_RSA_TRANSPORT_LINE } from "./components.js";
import {
  confidentialityOf, authenticationOf, signatureFinding, certificateFinding, chainKeyRows,
  CONFIDENTIALITY_HINT, AUTHENTICATION_HINT,
} from "./assess.js";

// Everything the popup shows for one tab, as plain data. The popup only
// renders it, so all wording and decisions are here and unit-tested.
//
// buildView(state, tabUrl, now) returns one of:
//   { status: "not-inspectable", message, hint }
//   { status: "restricted", origin, message, hint }
//   { status: "not-seen", origin, message, hint }
//   { status: "ok", origin, page, warnings, notes, setups, responses, fromCache, origins, originsMore }
// page: { level, icon, headline, summary, sections: [{ title, rows }] }
//   level:   the page's step id (lib/ladder.js), used for the headline colour.
//   summary: [{ title, titleHint, level, value, hint }] for Confidentiality
//            and Authentication, in that order (lib/assess.js). Only the
//            summary rates; the sections describe.
//   rows:    [{ term, value, hint, firefox, detail, validity, sub }]; only
//            term and value are always present. hint explains the value,
//            behind its "i" button. firefox is Firefox's own name for the
//            value, when it differs. detail is a second, smaller line under
//            the value.
//            validity is a certificate's validity period, for the report.
//            sub marks a row that belongs to the row above it (the chain
//            under Certificate).
//
// Icon paths are relative to the extension root.

const PROTOCOL = {
  "TLSv1": "TLS 1.0",
  "TLSv1.1": "TLS 1.1",
  "TLSv1.2": "TLS 1.2",
  "TLSv1.3": "TLS 1.3",
};

export function protocolLabel(version) {
  if (!version) return "not reported";
  return PROTOCOL[version] ?? version;
}

// IANA reference as shown to users: brackets removed, and an approved
// Internet-Draft waiting for its RFC number ("RFC-ietf-tls-mlkem-10") shown
// as the draft it is, so it is not mistaken for a published RFC.
//   "[RFC 9846]; [RFC 8422]"   -> "RFC 9846; RFC 8422"
//   "[RFC-ietf-tls-mlkem-10]"  -> "draft-ietf-tls-mlkem (approved, not yet an RFC)"
export function referenceLabel(reference) {
  return reference
    .split(";")
    .map((part) => part.trim().replace(/^\[|\]$/g, ""))
    .map((ref) => {
      const pending = ref.match(/^RFC-(.+)-\d+$/);
      return pending ? `draft-${pending[1]} (approved, not yet an RFC)` : ref;
    })
    .join("; ");
}

// The key exchange group as { value, firefox }: the IANA name, with
// Firefox's name when it differs, or the reported name alone when the
// registry does not know it.
function keyExchangeName(main) {
  if (isRsaKeyTransport(main)) return { value: "None: RSA key transport uses no group", hint: NIST_RSA_TRANSPORT_LINE };
  if (!main.keaGroupName) return { value: "not reported" };
  const iana = main.group.name;
  if (!iana || iana === main.keaGroupName) return { value: iana ?? main.keaGroupName };
  return { value: iana, firefox: main.keaGroupName };
}

// The Key exchange section's second row, { term, value, hint }, or null
// when nothing is known about the group. "Components" for a hybrid,
// "Algorithm" otherwise. Wording follows RFC 9794 (traditional,
// post-quantum, PQ/T hybrid); facts are in lib/components.js.
export function keyExchangeComponents(group, protocolVersion) {
  // "(RFC 10024)", "(draft-ietf-tls-mlkem, approved, not yet an RFC)".
  const ref = group.reference ? ` (${referenceLabel(group.reference).replace(/ \(([^()]*)\)$/, ", $1")})` : "";
  switch (group.mode) {
    case "hybrid": {
      return { term: "Components", value: `${group.classical} + ${group.pq.alg}`, hint: [
        `PQ/T hybrid: ${group.classical} key agreement + ${group.pq.alg} key encapsulation${ref}.`,
        mlKemLine(group.pq),
        traditionalLine(group.classical),
        NIST_ML_KEM_LINE,
        nistKeyEstablishmentLine(group.classical),
        // Only P-256 has a disallowed date; NIST's condition then applies.
        group.classical === "P-256" ? NIST_HYBRID_INPUT_LINE : null,
        ...hybridSizeLines(group),
      ].filter(Boolean).join("\n") };
    }
    case "pq": {
      const kem = ML_KEM[group.pq.alg];
      return { term: "Algorithm", value: group.pq.alg, hint: [
        `Post-quantum only: ${group.pq.alg} key encapsulation${ref}.`,
        mlKemLine(group.pq),
        NIST_ML_KEM_LINE,
        kem && `Client share: ${kem.encapsulationKey}-byte ${group.pq.alg} encapsulation key.`,
        kem && `Server share: ${kem.ciphertext}-byte ${group.pq.alg} ciphertext.`,
        kem && `Shared secret: ${kem.secret}-byte ${group.pq.alg} secret.`,
      ].filter(Boolean).join("\n") };
    }
    case "classical": {
      // Firefox's "custom": TLS 1.2 DHE with a prime that is no RFC 7919 group.
      if (!group.classical) {
        return { term: "Algorithm", value: "DHE, custom prime", hint:
          "Traditional: DHE key agreement with a server-chosen prime, not an RFC 7919 group. Not quantum-safe." };
      }
      const facts = TRADITIONAL[group.classical];
      if (!facts) return { term: "Algorithm", value: group.classical };
      const uncompressed = facts.mechanism === "ECDHE" && group.classical !== "X25519" ? " (uncompressed)" : "";
      // ECDHE: RFC 9846 for TLS 1.3, which obsoletes RFC 8422, the ECC
      // specification for TLS 1.2 and earlier. IANA still lists RFC 8422.
      const ecdheRef = protocolVersion === "TLSv1.3" ? " (RFC 9846)" : " (RFC 8422)";
      return { term: "Algorithm", value: `${facts.mechanism}, ${group.classical}`, hint: [
        `Traditional: ${facts.mechanism} key agreement${facts.mechanism === "ECDHE" ? ecdheRef : ref}.`,
        traditionalLine(group.classical),
        nistKeyEstablishmentLine(group.classical),
        facts.publicKey && `Public keys: ${facts.publicKey} bytes each side${uncompressed}.`,
      ].filter(Boolean).join("\n") };
    }
    default:
      return null;
  }
}

// "ML-KEM-768: NIST security category 3 (FIPS 203).", from lib/groups.js.
function mlKemLine(pq) {
  return `${pq.alg}: NIST security category ${pq.nistCategory} (FIPS 203).`;
}

// Classical security strength of a traditional component.
function traditionalLine(name) {
  const facts = TRADITIONAL[name];
  if (!facts) return null;
  return `${name}: ${facts.approximate ? "about " : ""}${facts.bits}-bit classical security (${facts.source}); not quantum-safe.`;
}

// Key shares and shared secret of an ML-KEM hybrid, parts in the order
// they are sent and concatenated (RFC 10024).
function hybridSizeLines(group) {
  const kem = ML_KEM[group.pq.alg];
  const ec = TRADITIONAL[group.classical];
  if (!kem || !ec?.publicKey || typeof group.pqFirst !== "boolean") return [];
  // "Client share: 1184-byte ML-KEM-768 encapsulation key + 32-byte X25519
  // public key = 1216 bytes."
  const line = (label, pqPart, ecPart) => {
    const parts = group.pqFirst ? [pqPart, ecPart] : [ecPart, pqPart];
    const total = parts.reduce((sum, [bytes]) => sum + bytes, 0);
    return `${label}: ${parts.map(([bytes, what]) => `${bytes}-byte ${what}`).join(" + ")} = ${total} bytes.`;
  };
  const kemName = group.pq.alg;
  const ecName = group.classical;
  return [
    line("Client share", [kem.encapsulationKey, `${kemName} encapsulation key`], [ec.publicKey, `${ecName} public key`]),
    line("Server share", [kem.ciphertext, `${kemName} ciphertext`], [ec.publicKey, `${ecName} public key`]),
    line("Shared secret", [kem.secret, `${kemName} secret`], [ec.secret, `${ecName} secret`]),
  ];
}

// Headline of the page section, one per step.
export function headline(main) {
  switch (main.step) {
    case "insecure":
      return "No HTTPS: loaded over plain HTTP, without TLS";
    case "tls-legacy":
      return `${protocolLabel(main.protocolVersion)} · deprecated protocol`;
    case "tls12":
      return "TLS 1.2 · traditional key exchange (not post-quantum)";
    case "tls13-classical":
      return "TLS 1.3 · traditional key exchange (not post-quantum)";
    case "tls13-pq":
      return "TLS 1.3 · pure post-quantum key exchange";
    case "tls13-hybrid":
      return "TLS 1.3 · hybrid post-quantum key exchange";
    default:
      return "Key exchange not determined";
  }
}

// true -> "Used", false -> "Not used", missing -> "not reported".
// For ECH, true means the server accepted it (Firefox: isAcceptedEch).
function usedLabel(value) {
  if (value === true) return "Used";
  if (value === false) return "Not used";
  return "not reported";
}

// Handshake signature scheme as { value, firefox }: the IANA name with
// Firefox's name ("ecdsa_secp256r1_sha256", "ECDSA-P256-SHA256"), or the
// reported name alone when it has no IANA name.
function signatureName(name) {
  if (!name) return { value: "not reported" };
  const iana = signatureIanaName(name);
  return iana ? { value: iana, firefox: name } : { value: name };
}

// Kind of the handshake signature, or null when not recognised.
// The Authentication section's Algorithm row, { value, hint }, or null when
// Firefox reported no scheme TLSView knows. The value is "algorithm, key,
// hash", e.g. "ECDSA, P-384, SHA-384" or "RSASSA-PSS, RSA 2048, SHA-256";
// the key comes from the scheme in TLS 1.3 ECDSA, else from the server's
// certificate when Firefox reported it. Sources: FIPS 186-5 (ECDSA),
// RFC 8017 (RSA), RFC 9846, Section 4.2.3 (TLS 1.3), RFC 4346 (TLS 1.1),
// FIPS 204 (ML-DSA); Firefox offers no rsa_pss_pss scheme
// (EnabledSignatureSchemes.h).
export function signatureAlgorithm(main) {
  const name = main.signatureSchemeName;
  if (!signatureKind(name)) return null;
  const key = main.chainKeys?.[0]?.key ?? null;
  const rsa = key?.type === "rsa" ? key : null;
  const parts = (...xs) => xs.filter(Boolean).join(", ");
  const hint = (...lines) => lines.flat().filter(Boolean).join("\n");
  // NIST's status for the hash, when it is SHA-1 (Crypto Transitions).
  const sha1 = (hash) => (hash === "SHA-1" ? NIST_SHA1_LINES : []);

  const mldsa = ML_DSA[name];
  if (mldsa) {
    return { value: name, hint: hint(
      `${name}: NIST security category ${mldsa.category} (FIPS 204).`,
      `${mldsa.publicKey}-byte public key, ${mldsa.signature}-byte signature.`,
      nistKeyLines({ type: name }),
    ) };
  }
  let m = name.match(/^ECDSA-(?:P(256|384|521)-)?SHA(\d+)$/);
  if (m) {
    const hash = `SHA-${m[2]}`;
    const fixed = m[1] && main.protocolVersion === "TLSv1.3";
    const curve = fixed ? `P-${m[1]}` : (key?.type === "ec" ? key.curve : null);
    return { value: parts("ECDSA", curve, hash), hint: hint(
      fixed
        ? `ECDSA (FIPS 186-5) with ${hash}; in TLS 1.3 this scheme also requires a ${curve} key.`
        : `ECDSA (FIPS 186-5) with ${hash}; before TLS 1.3 the scheme names only the hash, and the curve is the server key's.`,
      curve && traditionalLine(curve),
      curve && nistKeyLines({ type: "ec", curve }),
      sha1(hash),
    ) };
  }
  const rsaLabel = rsa && `RSA ${rsa.bits}`;
  m = name.match(/^RSA-PSS-SHA(\d+)$/);
  if (m) {
    const hash = `SHA-${m[1]}`;
    return { value: parts("RSASSA-PSS", rsaLabel, hash), hint: hint(
      `RSASSA-PSS (RFC 8017) with ${hash}, MGF1 with ${hash}, and a ${Number(m[1]) / 8}-byte salt.`,
      'In "rsae", the server key is a plain RSA key (rsaEncryption); "pss" schemes, which Firefox does not offer, need an RSASSA-PSS key.',
      rsaLine(rsa),
      rsa && nistKeyLines(rsa),
    ) };
  }
  m = name.match(/^RSA-PKCS1-SHA(\d+)$/);
  if (m) {
    const hash = `SHA-${m[1]}`;
    return { value: parts("RSASSA-PKCS1-v1_5", rsaLabel, hash), hint: hint(
      `RSASSA-PKCS1-v1_5 (RFC 8017) with ${hash}. TLS 1.3 allows it only in certificates, not in the handshake.`,
      rsaLine(rsa),
      rsa && nistKeyLines(rsa),
      sha1(hash),
    ) };
  }
  if (name === "RSA-PKCS1-SHA1MD5") {
    return { value: parts("RSA PKCS #1 v1.5", rsaLabel, "MD5 + SHA-1"), hint: hint(
      "The RSA signature of TLS 1.0 and 1.1: PKCS #1 v1.5 over the concatenated MD5 and SHA-1 hashes, without a DigestInfo (RFC 4346).",
      rsaLine(rsa),
    ) };
  }
  return null;
}

// Classical security strength of an RSA key, or null if not in the table.
function rsaLine(key) {
  return key ? keyStrengthLine({ type: "rsa", ...key }) : null;
}

// Firefox's certificate verification result for the page's connection.
// TLSView does not validate certificates itself.
function certificateLabel(certError, localRoot) {
  if (certError) {
    return `Error overridden: ${CERT_ERROR_LABEL[certError]}`;
  }
  if (localRoot) {
    return localRoot.commonName
      ? `Verified by Firefox, through a root added to this computer: ${localRoot.commonName}`
      : "Verified by Firefox, through a root added to this computer";
  }
  return "Verified by Firefox";
}

// Certificate Transparency (RFC 6962) as Firefox reports it
// (SecurityInfo.sys.mjs). Firefox checks the server certificate's SCTs only
// for chains to a built-in root, and requires them from enough distinct
// logs and at least two log operators (CTPolicyEnforcer.cpp). A
// non-compliant status is seen only when the connection was made anyway: an
// exception for the error, or CT not enforced by a
// security.pki.certificate_transparency setting.
const CT = "Certificate Transparency (RFC 6962): ";
const TRANSPARENCY = {
  policy_compliant: ["Compliant",
    `${CT}the server certificate came with signed timestamps (SCTs) from enough distinct public logs and log operators, as Firefox requires.`],
  policy_not_enough_scts: ["Not compliant: too few SCTs",
    `${CT}too few signed timestamps (SCTs) for the server certificate from logs Firefox accepts.`],
  policy_not_diverse_scts: ["Not compliant: too few logs or log operators",
    `${CT}the server certificate's signed timestamps (SCTs) come from too few distinct logs or log operators.`],
};

// The CT row, or null when Firefox reported no known status.
function transparencyRow(main) {
  const status = main.certificateTransparency;
  if (status in TRANSPARENCY) {
    const [value, hint] = TRANSPARENCY[status];
    return row("CT", value, { hint });
  }
  if (status !== "not_applicable") return null;
  if (main.localRoot) {
    return row("CT", "Not checked: root added to this computer",
      { hint: `${CT}Firefox checks it only for chains to a root built into Firefox.` });
  }
  return row("CT", "Not checked", { hint: main.certError
    ? `${CT}Firefox checks it only for a verified chain.`
    : `${CT}Firefox skips it when CT is turned off or its built-in list of logs has expired.` });
}

// A details row; hint and firefox are left out when empty.
function row(term, value, { hint = null, firefox = null } = {}) {
  const r = { term, value };
  if (hint) r.hint = hint;
  if (firefox) r.firefox = firefox;
  return r;
}

// Explanations of the Connection and Key exchange rows.
const DEPRECATED = "deprecated by RFC 8996 (2021).";
// HTTP version of the page's response, from Firefox's status line. Over
// QUIC, Firefox fills in the same security info as over TCP
// (Http3Session.cpp), so the other rows apply unchanged.
const ALT_SVC = "A site can offer HTTP/3 in an Alt-Svc header (RFC 7838) or a DNS HTTPS record (RFC 9460); Firefox may then use it for later connections.";
const HTTP = {
  "3.0": ["HTTP/3 (QUIC)", "HTTP/3 over QUIC (RFC 9114), a transport on UDP (RFC 9000).\n"
    + "QUIC carries the TLS 1.3 handshake itself and protects its packets with keys derived from it (RFC 9001)."],
  "2.0": ["HTTP/2", `HTTP/2 over TLS on TCP (RFC 9113).\n${ALT_SVC}`],
  "1.1": ["HTTP/1.1", `HTTP/1.1 over TLS on TCP (RFC 9112).\n${ALT_SVC}`],
  "1.0": ["HTTP/1.0", `HTTP/1.0 over TLS on TCP (RFC 1945).\n${ALT_SVC}`],
};

const PROTOCOL_HINT = {
  "TLSv1.3": "TLS 1.3 (RFC 9846), the current version and the only one with ML-KEM groups.",
  "TLSv1.2": "TLS 1.2 (RFC 5246). No post-quantum key exchange: ML-KEM groups are defined only for TLS 1.3.",
  "TLSv1.1": `TLS 1.1 (RFC 4346), ${DEPRECATED}`,
  "TLSv1": `TLS 1.0 (RFC 2246), ${DEPRECATED}`,
};
const AEAD_HINT = {
  true: "Authenticated encryption: one algorithm gives confidentiality and integrity. TLS 1.3 allows only AEAD.",
  false: "CBC with HMAC, MAC-then-encrypt: led to attacks such as Lucky Thirteen. Not in TLS 1.3.",
};
// TLS 1.2 is the only version with a choice: TLS 1.0 and 1.1 have only CBC
// suites. NSS has no encrypt-then-MAC extension (sslt.h).
const CBC_TLS12_HINT = "RFC 9325 (BCP 195): CBC SHOULD NOT be used without encrypt-then-MAC (RFC 7366), which NSS, Firefox's TLS library, does not implement.";
// TLS 1.0 and 1.1: RFC 8996 cites the lack of AEAD; TLS 1.0 also has no
// per-record IV for CBC (RFC 8996, section 6).
const CBC_LEGACY_HINT = "AEAD ciphers exist only from TLS 1.2, a reason RFC 8996 deprecates TLS 1.0 and 1.1.";
const CBC_TLS10_HINT = "TLS 1.0 also lacks a per-record IV for CBC (RFC 8996).";
const FORWARD_SECRECY_HINT = {
  true: "Ephemeral key exchange: a later leak of the server's private key does not expose recorded traffic. Breaking the key exchange still would.",
  false: "Anyone who later gets the server's RSA private key can decrypt recorded traffic.",
};
// Before TLS 1.3, a session ticket (RFC 5077, on by default in Firefox)
// carries the session's secret encrypted under a server key, and is sent
// unencrypted; RFC 9325, section 3.4, asks servers to rotate that key. TLS
// 1.3 tickets do not weaken this: Firefox resumes with a new key exchange.
const TICKET_HINT = "Before TLS 1.3, a session ticket holds the session secret under a server key: if that key leaks, the session can be decrypted (RFC 9325).";

// Key derivation of TLS 1.2 and earlier (RFC 5246, section 5; RFC 2246 and
// RFC 4346, section 5). In TLS 1.2 the PRF uses SHA-256, or SHA-384 for
// suites ending in _SHA384 (RFC 5289); a CBC suite's "SHA" is only its HMAC.
function keyDerivationLine(protocolVersion, hash) {
  if (protocolVersion === "TLSv1.2") return `Key derivation: PRF with ${hash === "SHA-384" ? "SHA-384" : "SHA-256"}.`;
  if (protocolVersion === "TLSv1.1" || protocolVersion === "TLSv1") return "Key derivation: PRF with MD5 and SHA-1.";
  return null;
}

// The parts of a cipher suite, one per line, or null if not recognised.
function cipherSuiteHint(cipherSuite, protocolVersion) {
  const parts = cipherSuiteParts(cipherSuite);
  if (!parts) return null;
  const { cipher } = recordProtection(cipherSuite);
  if (!parts.keyExchange) {
    return `${cipher} with ${parts.hash} for HKDF. Key exchange and signature are negotiated separately (TLS 1.3).`;
  }
  return [
    `Key exchange: ${parts.keyExchange}.`,
    parts.keyExchange === "RSA key transport" ? "Authentication: RSA decryption." : `Authentication: ${parts.authentication} signature.`,
    `Record protection: ${cipher}.`,
    keyDerivationLine(protocolVersion, parts.hash),
  ].filter(Boolean).join("\n");
}

// Arguments of row() for the Key exchange row.
function keyExchangeArgs(main) {
  const { value, firefox, hint } = keyExchangeName(main);
  return [value, { firefox, hint }];
}

// Whether an origin's host is an IP address: Firefox ignores HSTS for
// those. The URL parser writes IPv4 in dotted decimal and IPv6 in brackets.
function isIpHost(origin) {
  try {
    const host = new URL(origin).hostname;
    return host.startsWith("[") || /^\d+\.\d+\.\d+\.\d+$/.test(host);
  } catch {
    return false;
  }
}

// With a delegated credential (RFC 9345, on by default in Firefox), the
// handshake is signed with the credential's key, not the certificate's.
// Firefox accepts no RSA credential (EnabledSignatureSchemes.h).
const DELEGATED_CREDENTIAL_HINT = "Signed with a delegated credential (RFC 9345): a short-lived key signed by the certificate's key.";

// Explanations of the ECH row (RFC 9849). Firefox finds a site's ECH
// configuration in its DNS HTTPS record (RFC 9460), through DNS over HTTPS
// or, since Firefox 129, the system resolver.
const ECH_HINT = {
  true: "The server name was sent encrypted (RFC 9849); the visible ClientHello carries the public name from the ECH configuration instead.",
  false: "The server name was sent unencrypted.\nFirefox found no ECH configuration for the site (DNS HTTPS record, RFC 9460), ECH is off in Firefox, or the server did not accept it.",
};

// true -> "Yes", false -> "No", null -> "not determined".
function yesNo(value) {
  if (value === true) return "Yes";
  if (value === false) return "No";
  return "not determined";
}

// The page's details in sections: the connection, the key exchange (what
// TLSView rates), authentication (the handshake signature), and extensions
// and headers (ECH, a TLS extension; HSTS, an HTTP header).
function pageView(main, origin, now) {
  const view = {
    level: main.step,
    icon: stepIconPath(main.step, main.protocolVersion),
    headline: headline(main),
    summary: [
      { title: "Confidentiality", titleHint: CONFIDENTIALITY_HINT, ...confidentialityOf(main) },
      { title: "Authentication", titleHint: AUTHENTICATION_HINT, ...authenticationOf(main) },
    ],
    sections: [],
  };
  if (main.step === "insecure") return view;

  const protection = recordProtection(main.cipherSuite);
  const aead = protection ? protection.aead : null;
  const aeadHint = aead === false ? [AEAD_HINT[aead], ...{
    "TLSv1.2": [CBC_TLS12_HINT],
    "TLSv1.1": [CBC_LEGACY_HINT],
    "TLSv1": [CBC_LEGACY_HINT, CBC_TLS10_HINT],
  }[main.protocolVersion] ?? []].join("\n") : AEAD_HINT[aead];
  view.sections.push({ title: "Connection", rows: [
    row("Protocol", protocolLabel(main.protocolVersion), { hint: PROTOCOL_HINT[main.protocolVersion] }),
    ...(main.httpVersion in HTTP ? [row("HTTP", HTTP[main.httpVersion][0], { hint: HTTP[main.httpVersion][1] })] : []),
    row("Cipher suite", main.cipherSuite ?? "not reported", { hint: cipherSuiteHint(main.cipherSuite, main.protocolVersion) }),
    row("Encryption", protection?.cipher ?? "not determined"),
    row("AEAD", yesNo(aead), { hint: aeadHint }),
  ] });

  const keyExchange = [row("Group", ...keyExchangeArgs(main))];
  if (!isRsaKeyTransport(main)) {
    const components = keyExchangeComponents(main.group, main.protocolVersion);
    if (components) keyExchange.push(row(components.term, components.value, { hint: components.hint }));
  }
  const fs = forwardSecrecy(main);
  const fsHint = fs === true && main.protocolVersion !== "TLSv1.3"
    ? `${FORWARD_SECRECY_HINT[fs]}\n${TICKET_HINT}`
    : FORWARD_SECRECY_HINT[fs];
  keyExchange.push(row("Forward secrecy", yesNo(fs), { hint: fsHint }));
  view.sections.push({ title: "Key exchange", rows: keyExchange });

  // RSA key transport has no handshake signature: the server proves it holds
  // the certificate's key by decrypting the premaster secret.
  const authentication = [];
  if (isRsaKeyTransport(main)) {
    authentication.push(row("Signature scheme", "None: RSA key transport has no handshake signature"));
  } else {
    const { value, firefox } = signatureName(main.signatureSchemeName);
    authentication.push(row("Signature scheme", value, {
      hint: main.usedDelegatedCredentials === true ? DELEGATED_CREDENTIAL_HINT : null,
      firefox,
    }));
  }
  if (!isRsaKeyTransport(main)) {
    const algorithm = signatureAlgorithm(main);
    // A signature that is a risk today says why first.
    const finding = signatureFinding(main);
    if (algorithm) {
      authentication.push(row("Algorithm", algorithm.value, { hint: [finding, algorithm.hint].filter(Boolean).join("\n") }));
    }
  }
  // Firefox's verdict, known only when it reported the connection's details.
  if (main.protocolVersion) {
    authentication.push(row("Certificate", certificateLabel(main.certError, main.localRoot), { hint: certificateFinding(main) }));
    authentication.push(...chainKeyRows(main, now));
    const transparency = transparencyRow(main);
    if (transparency) authentication.push(transparency);
  }
  view.sections.push({ title: "Authentication", rows: authentication });

  const hsts = describeHsts(main.hsts ?? null, main.hstsHeader ?? null,
    { certError: Boolean(main.certError), ipHost: isIpHost(origin) });
  view.sections.push({ title: "Extensions and headers", rows: [
    row("ECH", usedLabel(main.usedEch), { hint: ECH_HINT[main.usedEch] }),
    row("HSTS", hsts.value, { hint: hsts.hint }),
  ] });
  return view;
}

function setupView(s) {
  const origins = Object.entries(s.origins)
    .sort(([a, m], [b, n]) => n - m || a.localeCompare(b))
    .map(([origin, count]) => ({ name: origin, count }));
  return {
    key: setupKey(s),  // unique per setup; titles are not (cipher suites differ)
    icon: stepIconPath(s.step, s.protocolVersion),
    title: setupTitle(s),
    cipherSuite: s.cipherSuite,
    count: s.count,
    fromCache: s.fromCache,
    certErrors: s.certErrors ?? 0,
    origins,       // [{ name, count }], most responses first
    unlisted: s.unlisted,
  };
}

// now: the time the view is for, in milliseconds; it sets the certificates'
// time left.
export function buildView(state, tabUrl, now = Date.now()) {
  const tabOrigin = tabUrl ? originOf(tabUrl) : null;
  if (!tabOrigin) {
    return {
      status: "not-inspectable",
      message: "This page cannot be inspected.",
      hint: "TLSView checks http and https pages only.",
    };
  }
  if (isRestrictedUrl(tabUrl)) {
    return {
      status: "restricted",
      origin: tabOrigin,
      message: "Firefox does not let extensions inspect this site.",
      hint: "Firefox protects some Mozilla sites, such as addons.mozilla.org, from all extensions.",
    };
  }
  // No record, or a record of an earlier page (see the origin check in
  // background.js): nothing to show for this page.
  if (!state || !state.mainFrame || state.pageOrigin !== tabOrigin) {
    return {
      status: "not-seen",
      origin: tabOrigin,
      message: "The page itself was not seen.",
      hint: "Reload the page to check it.",
    };
  }

  const summary = summarize(state);
  return {
    status: "ok",
    origin: state.pageOrigin,
    page: pageView(summary.main, state.pageOrigin, now),
    warnings: warningLines(summary).map((line) => line.replace(/^Warning: /, "")),
    notes: noteLines(summary),
    setups: summary.setups.map(setupView),
    responses: summary.responses,
    fromCache: summary.setups.reduce((n, s) => n + s.fromCache, 0),
    // Distinct origins across all setups; "+" when some were not listed.
    origins: new Set(summary.setups.flatMap((s) => Object.keys(s.origins))).size,
    originsMore: summary.setups.some((s) => s.unlisted > 0),
  };
}

// "7 origins · 56 responses (28 from cache)"; "+" after the origins when
// some were not listed.
export function countsLine(origins, more, responses, fromCache) {
  let line = `${plural(origins, "origin")}${more ? "+" : ""} · ${plural(responses, "response")}`;
  if (fromCache) line += ` (${fromCache} from cache)`;
  return line;
}

// "1 response", "3 responses"
export function plural(n, word) {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}
