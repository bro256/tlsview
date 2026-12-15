import { summarize, setupTitle, warningLines, noteLines, CERT_ERROR_LABEL } from "./ladder.js";
import { originOf, setupKey } from "./tabstate.js";
import { stepIconPath } from "./icon.js";
import { isRestrictedUrl } from "./restricted.js";
import { describeHsts } from "./hsts.js";
import {
  isRsaKeyTransport, forwardSecrecy, recordProtection, cipherSuiteParts, signatureKind, signatureIanaName,
} from "./classify.js";
import { TRADITIONAL, ML_KEM } from "./components.js";
import {
  confidentialityOf, authenticationOf, keyExchangeTag, signatureTag, chainKeyRows, tls12EcdsaHash,
  CONFIDENTIALITY_HINT, AUTHENTICATION_HINT,
} from "./assess.js";

// Everything the popup shows for one tab, as plain data. The popup only
// renders it, so all wording and decisions are here and unit-tested.
//
// buildView(state, tabUrl) returns one of:
//   { status: "not-inspectable", message, hint }
//   { status: "restricted", origin, message, hint }
//   { status: "not-seen", origin, message, hint }
//   { status: "ok", origin, page, warnings, notes, setups, responses, fromCache, origins, originsMore }
// page: { level, icon, headline, summary, sections: [{ title, rows }] }
//   level:   the page's step id (lib/ladder.js), used for the headline colour.
//   summary: [{ title, titleHint, level, value, hint }] for Confidentiality
//            and Authentication, in that order (lib/assess.js).
//   rows:    [{ term, value, tag, hint, firefox }]; only term and value are
//            always present. tag is { level, text, hint }, a short label
//            shown after the value. hint explains the value on hover.
//            firefox is Firefox's own name for the value, when it differs.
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

// Key exchange as { value, firefox }: the IANA name, with Firefox's name
// when it differs, or the reported name alone when the registry does not
// know it.
function keyExchangeName(main) {
  if (isRsaKeyTransport(main)) return { value: "RSA key transport" };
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
  const ref = group.reference ? `, ${referenceLabel(group.reference)}` : "";
  switch (group.mode) {
    case "hybrid": {
      if (group.status === "obsolete") {
        const alg = group.pq.alg.replace(" (round 3)", " round 3");
        return { term: "Components", value: `${group.classical} + ${alg} (obsolete)`, hint:
          `Obsolete pre-standard hybrid: ${group.classical} + round-3 Kyber768, not FIPS 203 ML-KEM. Not supported by current Firefox.` };
      }
      return { term: "Components", value: `${group.classical} + ${group.pq.alg}`, hint: [
        `PQ/T hybrid: ${group.classical} key agreement + ${group.pq.alg} key encapsulation${ref}.`,
        mlKemLine(group.pq),
        traditionalLine(group.classical),
        ...hybridSizeLines(group),
      ].filter(Boolean).join("\n") };
    }
    case "pq": {
      const kem = ML_KEM[group.pq.alg];
      return { term: "Algorithm", value: group.pq.alg, hint: [
        `Post-quantum only: ${group.pq.alg} key encapsulation${ref}.`,
        mlKemLine(group.pq),
        kem && `Client share: ${kem.encapsulationKey}-byte ${group.pq.alg} encapsulation key.`,
        kem && `Server share: ${kem.ciphertext}-byte ${group.pq.alg} ciphertext.`,
        kem && `Shared secret: ${kem.secret}-byte ${group.pq.alg} secret.`,
      ].filter(Boolean).join("\n") };
    }
    case "classical": {
      // Firefox's "custom": TLS 1.2 DHE with a prime that is no RFC 7919 group.
      if (!group.classical) {
        return { term: "Algorithm", value: "DHE, custom prime", hint:
          "Traditional DHE key agreement with a server-chosen prime, not an RFC 7919 group. Not quantum-safe." };
      }
      const facts = TRADITIONAL[group.classical];
      if (!facts) return { term: "Algorithm", value: group.classical };
      const uncompressed = facts.mechanism === "ECDHE" && group.classical !== "X25519" ? " (uncompressed)" : "";
      return { term: "Algorithm", value: `${facts.mechanism}, ${group.classical}`, hint: [
        `Traditional key agreement${ref}.`,
        traditionalLine(group.classical),
        facts.publicKey && `Public keys: ${facts.publicKey} bytes each side${uncompressed}.`,
      ].filter(Boolean).join("\n") };
    }
    case "none":
      // RSA key transport exists only before TLS 1.3.
      return { term: "Algorithm", value: protocolVersion === "TLSv1.3"
        ? "No key exchange group reported"
        : "No key exchange group reported (for example, RSA key transport)" };
    default:
      return null;
  }
}

// "ML-KEM-768: NIST category 3 (FIPS 203).", from lib/groups.js.
function mlKemLine(pq) {
  return pq.categorySource === "FIPS 203" ? `${pq.alg}: NIST category ${pq.nistCategory} (FIPS 203).` : null;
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
function signatureType(name) {
  switch (signatureKind(name)) {
    case "traditional": return "Traditional";
    case "post-quantum": return "Post-quantum: ML-DSA, FIPS 204";
    default: return null;
  }
}

// Firefox's certificate verification result for the page's connection.
// TLSView does not validate certificates itself.
function certificateLabel(certError, localRoot) {
  if (certError) {
    return `Error overridden: ${CERT_ERROR_LABEL[certError]}. The server's identity is not verified.`;
  }
  if (localRoot) {
    return localRoot.commonName
      ? `Verified by Firefox, through a root added to this computer: ${localRoot.commonName}`
      : "Verified by Firefox, through a root added to this computer";
  }
  return "Verified by Firefox";
}

// A details row; tag, hint and firefox are left out when empty.
function row(term, value, { tag = null, hint = null, firefox = null } = {}) {
  const r = { term, value };
  if (tag) r.tag = tag;
  if (hint) r.hint = hint;
  if (firefox) r.firefox = firefox;
  return r;
}

// Hover texts of the Connection and Key exchange rows.
const DEPRECATED = "deprecated by RFC 8996 (2021).";
const PROTOCOL_HINT = {
  "TLSv1.3": "Current TLS version (RFC 9846), the only one with ML-KEM groups.",
  "TLSv1.2": "RFC 5246. No ML-KEM groups: they exist only in TLS 1.3.",
  "TLSv1.1": `TLS 1.1, ${DEPRECATED}`,
  "TLSv1": `TLS 1.0, ${DEPRECATED}`,
};
const AEAD_HINT = {
  true: "Encryption and integrity in one algorithm. TLS 1.3 allows only AEAD.",
  false: "CBC with HMAC, MAC-then-encrypt: led to attacks such as Lucky Thirteen. Not in TLS 1.3.",
};
const FORWARD_SECRECY_HINT = {
  true: "Ephemeral key exchange: a later leak of the server's private key does not expose recorded traffic. Breaking the key exchange still would.",
  false: "Anyone who later gets the server's RSA private key can decrypt recorded traffic.",
};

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
  const { value, firefox } = keyExchangeName(main);
  return [value, { tag: keyExchangeTag(main), firefox }];
}

// true -> "Yes", false -> "No", null -> "not determined".
function yesNo(value) {
  if (value === true) return "Yes";
  if (value === false) return "No";
  return "not determined";
}

// The page's details in sections: the connection, the key exchange (what
// TLSView rates), authentication (the handshake signature), and extensions
// and headers (ECH, a TLS extension; HSTS, an HTTP header).
function pageView(main) {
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
  view.sections.push({ title: "Connection", rows: [
    row("Protocol", protocolLabel(main.protocolVersion), { hint: PROTOCOL_HINT[main.protocolVersion] }),
    row("Cipher suite", main.cipherSuite ?? "not reported", { hint: cipherSuiteHint(main.cipherSuite, main.protocolVersion) }),
    row("Encryption", protection?.cipher ?? "not determined"),
    row("AEAD", yesNo(aead), { hint: AEAD_HINT[aead] }),
  ] });

  const keyExchange = [row("Key exchange", ...keyExchangeArgs(main))];
  if (!isRsaKeyTransport(main)) {
    const components = keyExchangeComponents(main.group, main.protocolVersion);
    if (components) keyExchange.push(row(components.term, components.value, { hint: components.hint }));
  }
  const fs = forwardSecrecy(main);
  keyExchange.push(row("Forward secrecy", yesNo(fs), { hint: FORWARD_SECRECY_HINT[fs] }));
  view.sections.push({ title: "Key exchange", rows: keyExchange });

  // RSA key transport has no handshake signature: the server proves it holds
  // the certificate's key by decrypting the premaster secret.
  const authentication = [];
  if (isRsaKeyTransport(main)) {
    authentication.push(row("Signature scheme", "None: RSA key transport has no handshake signature"));
  } else {
    const { value, firefox } = signatureName(main.signatureSchemeName);
    authentication.push(row("Signature scheme", value, { tag: signatureTag(main), firefox }));
  }
  let signature = signatureType(main.signatureSchemeName);
  // In TLS 1.2 an ECDSA scheme names only the hash; the curve is the
  // server key's (see lib/assess.js).
  const hash = tls12EcdsaHash(main);
  if (signature && hash) signature += ` (TLS 1.2: ECDSA with ${hash} on the server key's curve)`;
  if (signature && !isRsaKeyTransport(main)) authentication.push(row("Type", signature));
  // Firefox's verdict, known only when it reported the connection's details.
  if (main.protocolVersion) {
    authentication.push(row("Certificate", certificateLabel(main.certError, main.localRoot)));
    authentication.push(...chainKeyRows(main));
  }
  view.sections.push({ title: "Authentication", rows: authentication });

  view.sections.push({ title: "Extensions and headers", rows: [
    row("ECH", usedLabel(main.usedEch)),
    row("HSTS", describeHsts(main.hsts ?? null, main.hstsHeader ?? null)),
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

export function buildView(state, tabUrl) {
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
    page: pageView(summary.main),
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
