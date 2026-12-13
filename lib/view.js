import { summarize, setupTitle, warningLines, noteLines, CERT_ERROR_LABEL } from "./ladder.js";
import { originOf, setupKey } from "./tabstate.js";
import { stepIconPath } from "./icon.js";
import { isRestrictedUrl } from "./restricted.js";
import { describeHsts } from "./hsts.js";
import {
  isRsaKeyTransport, forwardSecrecy, recordProtection, cipherSuiteParts, signatureKind, signatureIanaName,
} from "./classify.js";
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

// One line describing the key exchange, or null when there is nothing known
// to describe. Wording follows RFC 9794.
export function keyExchangeType(group, protocolVersion) {
  const ref = group.reference ? ", " + referenceLabel(group.reference) : "";
  switch (group.mode) {
    case "hybrid":
      if (group.status === "obsolete") {
        const alg = group.pq.alg.replace(" (round 3)", " round 3");
        return `Obsolete pre-standard hybrid (${group.classical} + ${alg}); not supported by current Firefox`;
      }
      return `PQ/T hybrid: ${group.classical} (traditional) + ${group.pq.alg} (post-quantum)${ref}`;
    case "pq":
      return `Post-quantum: ${group.pq.alg}${ref}`;
    case "classical":
      // Firefox's "custom" (TLS 1.2 DHE with a custom prime) has only a description.
      return group.classical
        ? `Traditional: ${group.classical}${ref}`
        : `Traditional: ${group.description[0].toLowerCase()}${group.description.slice(1)}`;
    case "none":
      // RSA key transport exists only before TLS 1.3.
      return protocolVersion === "TLSv1.3"
        ? "No key exchange group reported"
        : "No key exchange group reported (for example, RSA key transport)";
    default:
      return null;
  }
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
const DEPRECATED = "deprecated by RFC 8996 (March 2021).";
const PROTOCOL_HINT = {
  "TLSv1.3": "The current version of TLS (RFC 9846). The ML-KEM key exchange groups are defined for TLS 1.3 only.",
  "TLSv1.2": "TLS 1.2 (RFC 5246). It cannot use the ML-KEM key exchange groups, which are defined for TLS 1.3 only.",
  "TLSv1.1": `TLS 1.1, ${DEPRECATED}`,
  "TLSv1": `TLS 1.0, ${DEPRECATED}`,
};
const AEAD_HINT = {
  true: "Authenticated encryption with associated data: one algorithm encrypts and authenticates each record. TLS 1.3 allows only AEAD.",
  false: "CBC encryption with a separate HMAC, applied MAC-then-encrypt. TLS 1.3 does not allow it; it has led to padding-oracle and timing attacks such as Lucky Thirteen (2013).",
};
const FORWARD_SECRECY_HINT = {
  true: "The key exchange is ephemeral, so a later leak of the server's long-term private key does not expose recorded traffic. It does not protect recorded traffic if the key exchange itself is broken, for example a traditional one by a quantum computer.",
  false: "The client encrypts the premaster secret to the server's RSA key, so anyone who later obtains that key can decrypt recorded traffic.",
};
const KEY_EXCHANGE_NAME = {
  ECDHE: "ECDHE (ephemeral elliptic-curve Diffie-Hellman)",
  DHE: "DHE (ephemeral finite-field Diffie-Hellman)",
  "RSA key transport": "RSA key transport",
};

// Key derivation of TLS 1.2 and earlier (RFC 5246, section 5; RFC 2246 and
// RFC 4346, section 5). In TLS 1.2 the PRF uses SHA-256, or SHA-384 for
// suites ending in _SHA384 (RFC 5289); a CBC suite's "SHA" is only its HMAC.
function keyDerivationLine(protocolVersion, hash) {
  if (protocolVersion === "TLSv1.2") return `Key derivation: TLS 1.2 PRF with ${hash === "SHA-384" ? "SHA-384" : "SHA-256"}.`;
  if (protocolVersion === "TLSv1.1") return "Key derivation: TLS 1.1 PRF, with MD5 and SHA-1 combined.";
  if (protocolVersion === "TLSv1") return "Key derivation: TLS 1.0 PRF, with MD5 and SHA-1 combined.";
  return null;
}

// The parts of a cipher suite, one per line, or null if not recognised.
function cipherSuiteHint(cipherSuite, protocolVersion) {
  const parts = cipherSuiteParts(cipherSuite);
  if (!parts) return null;
  const { cipher } = recordProtection(cipherSuite);
  if (!parts.keyExchange) {
    return `A TLS 1.3 cipher suite names only the record protection, ${cipher}, and the hash used with HKDF, ${parts.hash}. The key exchange and the signature are negotiated separately.`;
  }
  return [
    `Key exchange: ${KEY_EXCHANGE_NAME[parts.keyExchange]}.`,
    parts.keyExchange === "RSA key transport"
      ? "Authentication: RSA, by decrypting the premaster secret."
      : `Authentication: ${parts.authentication} signature.`,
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
    const type = keyExchangeType(main.group, main.protocolVersion);
    if (type) keyExchange.push(row("Type", type));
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
