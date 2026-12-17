import { isRsaKeyTransport, signatureKind, recordProtection } from "./classify.js";
import { CERT_ERROR_LABEL } from "./ladder.js";
import { keyLabel, isPostQuantumKey } from "./certkeys.js";

// The page's confidentiality and authentication, each as one assessment:
//   { level, value, hint }
//   level: "good"  post-quantum
//          "info"  shown, no known risk today, or not determined
//          "warn"  a risk today: migrate
//          "bad"   broken or deprecated, by a published standard
//   value: short text shown next to the property, e.g. "Post-quantum: ML-KEM hybrid".
//   hint:  one or two sentences shown on hover, each fact with its source.
//
// Confidentiality: can traffic recorded today be decrypted later? It depends
// on the key exchange. A traditional key exchange is a risk today, because
// traffic recorded now could be decrypted by a future quantum computer.
//
// Authentication: did the server prove it holds the key for its
// certificate? It depends on Firefox's certificate verification and the
// handshake signature. A traditional signature has no known weakness today:
// a quantum computer could only forge one during a connection, not for
// connections already made. 256-bit elliptic curves are the exception:
// they are not in NSA's CNSA suites (CNSA 1.0, released in 2016, allows
// only P-384 for ECDSA), and NSA's advisory "Immediate Actions to Push Toward
// Post-Quantum" (2 December 2026) asks to flag them in inventories.
//
// main: the page's setup from summarize() in lib/ladder.js, with step and
// group.

// Hover texts for the two properties themselves.
export const CONFIDENTIALITY_HINT = "Can the traffic be decrypted, now or later? Rated by the TLS version, the key exchange and the record encryption.";
export const AUTHENTICATION_HINT = "Is the server who it claims to be? Rated by Firefox's certificate verification, the handshake signature and the chain's keys.";

const HINT = {
  hybrid: "Traditional + ML-KEM (FIPS 203). Secure as long as either part is unbroken (RFC 9954).",
  pq: "ML-KEM only (FIPS 203), with no traditional part.",
  traditionalKex: "Traffic recorded today could be decrypted by a future cryptographically relevant quantum computer (harvest now, decrypt later).",
  rsaKeyTransport: "Anyone who gets the server's RSA private key can decrypt recorded traffic, no quantum computer needed. Removed in TLS 1.3.",
  legacy: "TLS 1.0 and 1.1 are deprecated by RFC 8996 (2021).",
  cbc: "RFC 9325 (BCP 195): CBC SHOULD NOT be used without encrypt-then-MAC (RFC 7366), which NSS, Firefox's TLS library, does not implement.",
  cbcAlso: "The records also use CBC with MAC-then-encrypt, which RFC 9325 says SHOULD NOT be used.",
  plainHttpConfidentiality: "Loaded without TLS: not encrypted.",
  plainHttpAuthentication: "Loaded without TLS: the server is not verified.",
  missingTls: "Firefox reported no TLS details for this response.",
  obsoleteGroup: "Obsolete pre-standard group, not supported by current Firefox: not rated.",
  groupNotReported: "Firefox reported no key exchange group that TLSView knows.",
  certError: "Firefox could not verify the certificate and an exception was added: the server is not verified.",
  rsaKeyTransportAuth: "No handshake signature: the server proves it holds its RSA key by decrypting the premaster secret.",
  ecc256: "256-bit curves are not in NSA's CNSA suites; CNSA 1.0 requires P-384.",
  sha1: "SHA-1 handshake signatures are deprecated by RFC 9155 (2021).",
  sha1md5: "The MD5 and SHA-1 signature of TLS 1.0 and 1.1, protocols deprecated by RFC 8996 (2021).",
  traditionalSig: "No known weakness today. A cryptographically relevant quantum computer could forge it in a live connection, not in past ones.",
  mldsa: "ML-DSA (FIPS 204). Firefox did not report the chain's keys.",
  mldsaTraditionalChain: "ML-DSA (FIPS 204), but the certificate chain has traditional keys.",
  mldsaChain: "ML-DSA (FIPS 204) for the handshake signature and every key in the chain.",
  caP256: "P-256 is not in NSA's CNSA suites (CNSA 1.0 requires P-384), and root programs have begun deprecating it for CA keys.",
  rootSignature: "A root is trusted as stored: Firefox does not check the signature on it (RFC 5280, section 6.1).",
  issuerSignature: "Signed by the certificate above it; Firefox verified this signature.",
  signatureNotReported: "Firefox reported no signature scheme.",
  signatureUnknown: "Signature scheme not known to TLSView.",
  ecdsaCurveUnknown: "Before TLS 1.3 the scheme names only the hash, and Firefox did not report the server's key: curve unknown.",
};

const PROTOCOL = { "TLSv1": "TLS 1.0", "TLSv1.1": "TLS 1.1" };

// Record encryption is rated only in TLS 1.2: TLS 1.0 and 1.1 have only CBC
// suites and are deprecated as a whole, and TLS 1.3 allows only AEAD. In
// TLS 1.2 every CBC suite is MAC-then-encrypt, as NSS has no
// encrypt-then-MAC. Firefox offers 3DES only with RSA key transport and
// deprecated TLS versions enabled, so it is already red: no rule of its own.
function isCbc(main) {
  return main.step === "tls12" && recordProtection(main.cipherSuite)?.aead === false;
}

export function confidentialityOf(main) {
  const c = keyExchangeAssessment(main);
  return isCbc(main) ? { ...c, hint: `${c.hint}\n${HINT.cbcAlso}` } : c;
}

// Confidentiality from the TLS version and the key exchange alone.
function keyExchangeAssessment(main) {
  switch (main.step) {
    case "insecure":
      return { level: "bad", value: "None: plain HTTP", hint: HINT.plainHttpConfidentiality };
    case "tls-legacy":
      return {
        level: "bad",
        value: `Deprecated protocol: ${PROTOCOL[main.protocolVersion] ?? main.protocolVersion}`,
        hint: HINT.legacy,
      };
    case "tls13-hybrid":
      return { level: "good", value: "Post-quantum: ML-KEM hybrid", hint: HINT.hybrid };
    case "tls13-pq":
      return { level: "good", value: "Post-quantum: ML-KEM", hint: HINT.pq };
    case "tls12":
      if (isRsaKeyTransport(main)) {
        return { level: "bad", value: "No forward secrecy: RSA key transport", hint: HINT.rsaKeyTransport };
      }
      // TLS 1.2 has no post-quantum key exchange, so this holds even when
      // Firefox did not report the group (e.g. on a resumed connection).
      return {
        level: "warn",
        value: `Not post-quantum: ${main.group.name ?? main.keaGroupName ?? "TLS 1.2"}`,
        hint: HINT.traditionalKex,
      };
    case "tls13-classical":
      return {
        level: "warn",
        value: `Not post-quantum: ${main.group.name ?? main.keaGroupName}`,
        hint: HINT.traditionalKex,
      };
    default: {
      let hint = HINT.groupNotReported;
      if (main.missingTls) hint = HINT.missingTls;
      else if (main.group?.status === "obsolete") hint = HINT.obsoleteGroup;
      return { level: "info", value: "Not determined", hint };
    }
  }
}

// ECDSA signature schemes by Firefox's name, with the curve the scheme
// names. In TLS 1.3 the scheme binds the curve (RFC 8446, section 4.2.3).
// In TLS 1.2 it names only the hash: the same EC key can sign with any of
// them (NSS, ssl_SignatureSchemeFromSpki()), so the curve comes from the
// server's key.
const ECDSA = {
  "ECDSA-P256-SHA256": { curve: "P-256" },
  "ECDSA-P384-SHA384": { curve: "P-384" },
  "ECDSA-P521-SHA512": { curve: "P-521" },
};

// Curve of an ECDSA handshake signature, or null if not known.
function ecdsaCurve(main) {
  const scheme = ECDSA[main.signatureSchemeName];
  if (!scheme) return null;
  if (main.protocolVersion === "TLSv1.3") return scheme.curve;
  const key = main.chainKeys?.[0].key;
  return key?.type === "ec" ? key.curve : null;
}

// Signature schemes as shown in the summary, by Firefox's name.
const SIGNATURE_SHORT = {
  "RSA-PSS-SHA256": "RSA-PSS",
  "RSA-PSS-SHA384": "RSA-PSS",
  "RSA-PSS-SHA512": "RSA-PSS",
  "RSA-PKCS1-SHA256": "RSA PKCS#1",
  "RSA-PKCS1-SHA384": "RSA PKCS#1",
  "RSA-PKCS1-SHA512": "RSA PKCS#1",
};

// Assessment of the page's handshake signature, or null for none.
export function signatureAssessment(main) {
  const name = main.signatureSchemeName;
  if (!name) return null;
  if (name === "ECDSA-SHA1" || name === "RSA-PKCS1-SHA1") {
    return { level: "bad", value: "Deprecated signature: SHA-1", label: "SHA-1", hint: HINT.sha1 };
  }
  if (name === "RSA-PKCS1-SHA1MD5") {
    return { level: "bad", value: "Deprecated signature: MD5 and SHA-1", label: "MD5 and SHA-1", hint: HINT.sha1md5 };
  }
  if (ECDSA[name]) {
    const curve = ecdsaCurve(main);
    if (curve === "P-256") {
      return { level: "warn", value: "Traditional: ECDSA P-256", label: "P-256", hint: HINT.ecc256 };
    }
    if (curve) return { level: "info", value: `Traditional: ECDSA ${curve}`, hint: HINT.traditionalSig };
    return { level: "info", value: "Traditional: ECDSA", hint: HINT.ecdsaCurveUnknown };
  }
  switch (signatureKind(name)) {
    case "post-quantum":
      // Green only with an all ML-DSA chain: see authenticationOf().
      return { level: "info", value: `Post-quantum signature: ${name}`, hint: HINT.mldsa };
    case "traditional":
      return { level: "info", value: `Traditional: ${SIGNATURE_SHORT[name] ?? name}`, hint: HINT.traditionalSig };
    default:
      return { level: "info", value: name, hint: HINT.signatureUnknown };
  }
}

// Whether the chain has a CA certificate (intermediate or root) with an
// ECDSA P-256 key. The server's own key is covered by its signature.
// Whether a certificate of the chain is a CA (intermediate or root) with a
// P-256 key.
function isP256CaKey(c) {
  return c.role !== "server" && c.key.type === "ec" && c.key.curve === "P-256";
}

function hasP256CaKey(chain) {
  return chain.some(isP256CaKey);
}

export function authenticationOf(main) {
  if (main.step === "insecure") {
    return { level: "bad", value: "None: plain HTTP", hint: HINT.plainHttpAuthentication };
  }
  if (main.missingTls) {
    return { level: "info", value: "Not determined", hint: HINT.missingTls };
  }
  if (main.certError) {
    return { level: "bad", value: `Certificate error overridden: ${CERT_ERROR_LABEL[main.certError]}`, hint: HINT.certError };
  }

  const chain = main.chainKeys ?? null;
  const serverKey = chain?.[0].key;
  const rsaBits = serverKey?.type === "rsa" ? ` ${serverKey.bits}` : "";
  let result;
  if (isRsaKeyTransport(main)) {
    result = { level: "info", value: `Traditional: RSA${rsaBits} key transport`, hint: HINT.rsaKeyTransportAuth };
  } else {
    const signature = signatureAssessment(main);
    if (!signature) {
      result = { level: "info", value: "Not reported", hint: HINT.signatureNotReported };
    } else if (signatureKind(main.signatureSchemeName) === "post-quantum") {
      if (!chain) result = signature;
      else if (chain.every((c) => isPostQuantumKey(c.key))) {
        result = { level: "good", value: `Post-quantum: ${main.signatureSchemeName}`, hint: HINT.mldsaChain };
      } else {
        result = { ...signature, hint: HINT.mldsaTraditionalChain };
      }
    } else if (rsaBits && main.signatureSchemeName?.startsWith("RSA-") && signature.level === "info") {
      // "Traditional: RSA-PSS" becomes "Traditional: RSA 2048 (RSA-PSS)".
      result = { ...signature, value: `Traditional: RSA${rsaBits} (${signature.value.slice("Traditional: ".length)})` };
    } else {
      result = signature;
    }
  }
  const { label, ...assessment } = result;

  // A P-256 CA key anywhere in the chain, public or added to this computer.
  // The verdict names only the signature, so the hover text says first why
  // the line is amber; the chain row has the label.
  if (chain && hasP256CaKey(chain) && assessment.level !== "bad") {
    const where = chain.filter(isP256CaKey).map((c) => ROLE[c.role]).join(", ");
    const hint = label === "P-256"
      ? `${assessment.hint}\nThe chain also has a P-256 CA key (${where}).`
      : `Marked amber for the P-256 CA key in the chain (${where}).\n${assessment.hint}`;
    return { level: "warn", value: assessment.value, hint };
  }
  return assessment;
}

const ROLE = { server: "Server", intermediate: "Intermediate", root: "Root" };

// "signed with ecdsa-with-SHA384", from signatureOf() in lib/certkeys.js.
function signedWith(signature) {
  if (!signature) return "signature algorithm could not be read";
  if (signature.startsWith("unknown (")) return `signed with an unknown algorithm ${signature.slice("unknown ".length)}`;
  return `signed with ${signature}`;
}

// The hover lines naming a certificate: its subject's and issuer's common
// names. Only on hover, not in the report: in a private PKI they can
// identify the organisation.
function certificateNames(c) {
  if (c.subjectName === undefined) return [];
  const issuer = c.issuerName ?? "none";
  return [
    `Subject CN: ${c.subjectName ?? "none"}`,
    `Issuer CN: ${c.selfIssued ? `${issuer} (self-issued)` : issuer}`,
  ];
}

const DAY = 24 * 60 * 60 * 1000;

// "2026-11-02 10:15:43", in UTC.
function utc(ms) {
  const iso = new Date(ms).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)}`;
}

// A certificate's validity period and the time left until notAfter, in
// whole days at the given time, e.g. "2026-11-02 10:15:43 to 2027-01-31
// 10:15:42 UTC (expires in 45 days)".
export function validityText({ start, end }, now) {
  const days = Math.floor(Math.abs(end - now) / DAY);
  const span = days === 0 ? "less than a day" : `${days} ${days === 1 ? "day" : "days"}`;
  const left = end >= now ? `expires in ${span}` : `expired ${span} ago`;
  return `${utc(start)} to ${utc(end)} UTC (${left})`;
}

// Rows for the page's certificate chain, root first, as certificate viewers
// show a hierarchy: [{ term, value, detail, hint, tag }], as in
// lib/view.js. value is the key; detail the algorithm it was signed with;
// validity the validity period at time now, for the report.
// mozilla::pkix stops at the trust anchor without checking its signature
// (pkixbuild.cpp); every other signature is checked with the issuer's key.
// One row explaining why when the chain is not known.
export function chainKeyRows(main, now = Date.now()) {
  const chain = main.chainKeys ?? null;
  if (!chain) {
    return [{ term: "Chain", value: main.certError ? "Not determined: no verified chain" : "not reported", sub: true }];
  }
  return [...chain].reverse().map((c) => {
    let value = keyLabel(c.key);
    if (c.role === "root") value += c.builtInRoot ? ", built into Firefox" : ", added to this computer";
    const validity = c.validity ? validityText(c.validity, now) : null;
    const row = {
      term: ROLE[c.role],
      value,
      detail: signedWith(c.signature),
      hint: [
        ...certificateNames(c),
        ...(validity ? [`Valid: ${validity}`] : []),
        c.role === "root" ? HINT.rootSignature : HINT.issuerSignature,
      ].join("\n"),
      sub: true,
    };
    if (validity) row.validity = validity;
    if (isP256CaKey(c)) row.tag = { level: "warn", text: "P-256 CA key", hint: HINT.caP256 };
    return row;
  });
}

// Labels in the details mark only amber and red findings, where they come
// from: a whole section (the key exchange) gets its heading, a single item
// its row. Green and grey are shown only in the summary. A label marks a
// cause the summary's hover text names, not every weakness: in TLS 1.0 the
// protocol is the cause, not the key exchange or the CBC records.

// Label for the Key exchange section heading, or null.
export function keyExchangeTag(main) {
  if (main.step === "tls-legacy" || main.step === "insecure") return null;
  const c = keyExchangeAssessment(main);
  if (c.level === "warn") return { level: "warn", text: "Not post-quantum", hint: c.hint };
  if (c.level === "bad" && isRsaKeyTransport(main)) return { level: "bad", text: "No forward secrecy", hint: c.hint };
  return null;
}

// Label for the AEAD row, or null: CBC in TLS 1.2.
export function aeadTag(main) {
  return isCbc(main) ? { level: "warn", text: "MAC-then-encrypt", hint: HINT.cbc } : null;
}

// Label for the Protocol row, or null: TLS 1.0 and 1.1.
export function protocolTag(main) {
  return main.step === "tls-legacy" ? { level: "bad", text: "Deprecated", hint: HINT.legacy } : null;
}

// Label for the Certificate row, or null: an overridden certificate error.
export function certificateTag(main) {
  return main.certError ? { level: "bad", text: "Not verified", hint: HINT.certError } : null;
}

// Label for the Signature scheme row in the details, or null. Only for a
// signature that is a risk today; the summary covers the rest.
export function signatureTag(main) {
  if (isRsaKeyTransport(main)) return null;
  const signature = signatureAssessment(main);
  return signature?.label ? { level: signature.level, text: signature.label, hint: signature.hint } : null;
}
