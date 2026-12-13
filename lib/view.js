import { summarize, setupTitle, warningLines, noteLines, CERT_ERROR_LABEL } from "./ladder.js";
import { originOf, setupKey } from "./tabstate.js";
import { stepIconPath } from "./icon.js";
import { isRestrictedUrl } from "./restricted.js";
import { describeHsts } from "./hsts.js";
import { isRsaKeyTransport, forwardSecrecy, recordProtection, signatureKind, signatureIanaName } from "./classify.js";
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
//   rows:    [[term, value]] or [[term, value, tag]], where tag is
//            { level, text, hint }, a short label shown after the value.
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

// Key exchange as the IANA name, with Firefox's name when it differs, or
// the reported name alone when the registry does not know it.
function keyExchangeLabel(main) {
  if (isRsaKeyTransport(main)) return "RSA key transport";
  if (!main.keaGroupName) return "not reported";
  const iana = main.group.name;
  if (!iana) return main.keaGroupName;
  return iana === main.keaGroupName ? iana : `${iana} (Firefox: ${main.keaGroupName})`;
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

// Handshake signature scheme as the IANA name, with Firefox's name, e.g.
// "ecdsa_secp256r1_sha256 (Firefox: ECDSA-P256-SHA256)", or the reported
// name alone when it has no IANA name.
function signatureLabel(name) {
  if (!name) return "not reported";
  const iana = signatureIanaName(name);
  return iana ? `${iana} (Firefox: ${name})` : name;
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

// A details row with a label after the value, when there is one.
function withTag(row, tag) {
  return tag ? [...row, tag] : row;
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
  view.sections.push({ title: "Connection", rows: [
    ["Protocol", protocolLabel(main.protocolVersion)],
    ["Cipher suite", main.cipherSuite ?? "not reported"],
    ["Encryption", protection?.cipher ?? "not determined"],
    ["AEAD", yesNo(protection ? protection.aead : null)],
  ] });

  const keyExchange = [withTag(["Key exchange", keyExchangeLabel(main)], keyExchangeTag(main))];
  if (!isRsaKeyTransport(main)) {
    const type = keyExchangeType(main.group, main.protocolVersion);
    if (type) keyExchange.push(["Type", type]);
  }
  keyExchange.push(["Forward secrecy", yesNo(forwardSecrecy(main))]);
  view.sections.push({ title: "Key exchange", rows: keyExchange });

  // RSA key transport has no handshake signature: the server proves it holds
  // the certificate's key by decrypting the premaster secret.
  const authentication = isRsaKeyTransport(main)
    ? [["Signature scheme", "None: RSA key transport has no handshake signature"]]
    : [withTag(["Signature scheme", signatureLabel(main.signatureSchemeName)], signatureTag(main))];
  let signature = signatureType(main.signatureSchemeName);
  // In TLS 1.2 an ECDSA scheme names only the hash; the curve is the
  // server key's (see lib/assess.js).
  const hash = tls12EcdsaHash(main);
  if (signature && hash) signature += ` (TLS 1.2: ECDSA with ${hash} on the server key's curve)`;
  if (signature && !isRsaKeyTransport(main)) authentication.push(["Type", signature]);
  // Firefox's verdict, known only when it reported the connection's details.
  if (main.protocolVersion) {
    authentication.push(["Certificate", certificateLabel(main.certError, main.localRoot)]);
    authentication.push(...chainKeyRows(main));
  }
  view.sections.push({ title: "Authentication", rows: authentication });

  view.sections.push({ title: "Extensions and headers", rows: [
    ["ECH", usedLabel(main.usedEch)],
    ["HSTS", describeHsts(main.hsts ?? null, main.hstsHeader ?? null)],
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
