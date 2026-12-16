import { isRsaKeyTransport, signatureKind } from "./classify.js";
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
export const CONFIDENTIALITY_HINT = "Can recorded traffic be decrypted later? Set by the key exchange.";
export const AUTHENTICATION_HINT = "Did the server prove it holds its certificate's key? Set by the handshake signature and Firefox's certificate verification.";

const HINT = {
  hybrid: "Traditional + ML-KEM (FIPS 203). Secure as long as either part is unbroken (RFC 9954).",
  pq: "ML-KEM only (FIPS 203), no traditional part.",
  traditionalKex: "Traffic recorded today could be decrypted by a future quantum computer (harvest now, decrypt later).",
  rsaKeyTransport: "Anyone who gets the server's RSA private key can decrypt recorded traffic, no quantum computer needed. Removed in TLS 1.3.",
  legacy: "TLS 1.0 and 1.1 are deprecated by RFC 8996 (2021).",
  plainHttpConfidentiality: "Loaded without TLS: not encrypted.",
  plainHttpAuthentication: "Loaded without TLS: the server is not verified.",
  missingTls: "Firefox reported no TLS details for this response.",
  obsoleteGroup: "Obsolete pre-standard group, not supported by current Firefox: not rated.",
  groupNotReported: "Firefox reported no key exchange group that TLSView knows.",
  certError: "Firefox could not verify the certificate and an exception was added: the server is not verified.",
  rsaKeyTransportAuth: "No handshake signature: the server proves it holds its RSA key by decrypting the premaster secret.",
  ecc256: "256-bit curves are not in NSA's CNSA suites; CNSA 1.0 requires P-384.",
  sha1: "SHA-1 handshake signatures are deprecated by RFC 9155 (2021).",
  sha1md5: "The MD5 and SHA-1 signature of TLS 1.0 and 1.1, deprecated by RFC 8996 (2021).",
  traditionalSig: "No known weakness today. A future quantum computer could forge it in a live connection, not in past ones.",
  mldsa: "ML-DSA (FIPS 204). Firefox did not report the chain's keys.",
  mldsaTraditionalChain: "ML-DSA (FIPS 204), but the certificate chain has traditional keys.",
  mldsaChain: "ML-DSA (FIPS 204) for the handshake signature and every key in the chain.",
  caP256: "P-256 is not in NSA's CNSA suites (CNSA 1.0 requires P-384), and root programs have begun deprecating it for CA keys.",
  rootSignature: "A root is trusted as stored: Firefox does not check the signature on it (RFC 5280, section 6.1).",
  issuerSignature: "Signed by the certificate above it; Firefox checked this signature.",
  signatureNotReported: "Firefox reported no signature scheme.",
  signatureUnknown: "Signature scheme not known to TLSView.",
  ecdsaCurveUnknown: "In TLS 1.2 the scheme names only the hash, and Firefox did not report the server's key: curve unknown.",
};

const PROTOCOL = { "TLSv1": "TLS 1.0", "TLSv1.1": "TLS 1.1" };

export function confidentialityOf(main) {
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
    return { level: "bad", value: "SHA-1 signature", label: "SHA-1", hint: HINT.sha1 };
  }
  if (name === "RSA-PKCS1-SHA1MD5") {
    return { level: "bad", value: "MD5 and SHA-1 signature", label: "MD5 and SHA-1", hint: HINT.sha1md5 };
  }
  if (ECDSA[name]) {
    const curve = ecdsaCurve(main);
    if (curve === "P-256") {
      return { level: "warn", value: "Traditional: 256-bit ECC (ECDSA P-256)", label: "256-bit ECC", hint: HINT.ecc256 };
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
function hasP256CaKey(chain) {
  return chain.slice(1).some((c) => c.key.type === "ec" && c.key.curve === "P-256");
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

  // A P-256 CA key anywhere in the chain, public or added to this computer:
  // breaking it would let an attacker issue certificates that chain to it.
  if (chain && hasP256CaKey(chain) && assessment.level !== "bad") {
    const base = label === "256-bit ECC" ? "Traditional: 256-bit ECC" : assessment.value;
    return { level: "warn", value: `${base} · P-256 CA key in chain`, hint: HINT.caP256 };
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

// Rows for the page's certificate chain, root first, as certificate viewers
// show a hierarchy: [{ term, value, detail, hint, tag }], as in
// lib/view.js. value is the key; detail the algorithm it was signed with.
// mozilla::pkix stops at the trust anchor without checking its signature
// (pkixbuild.cpp); every other signature is checked with the issuer's key.
// One row explaining why when the chain is not known.
export function chainKeyRows(main) {
  const chain = main.chainKeys ?? null;
  if (!chain) {
    return [{ term: "Chain", value: main.certError ? "Not determined: no verified chain" : "not reported" }];
  }
  return [...chain].reverse().map((c) => {
    let value = keyLabel(c.key);
    if (c.role === "root") value += c.builtInRoot ? ", built into Firefox" : ", added to this computer";
    const row = {
      term: ROLE[c.role],
      value,
      detail: signedWith(c.signature),
      hint: [...certificateNames(c), c.role === "root" ? HINT.rootSignature : HINT.issuerSignature].join("\n"),
    };
    if (c.role !== "server" && c.key.type === "ec" && c.key.curve === "P-256") {
      row.tag = { level: "warn", text: "P-256 CA key", hint: HINT.caP256 };
    }
    return row;
  });
}

// Label for the Key exchange row in the details, or null.
export function keyExchangeTag(main) {
  const c = confidentialityOf(main);
  if (c.level === "good") return { level: "good", text: "Post-quantum", hint: c.hint };
  if (c.level === "warn") return { level: "warn", text: "Not post-quantum", hint: c.hint };
  return null;
}

// Label for the Signature scheme row in the details, or null. Only for a
// signature that is a risk today; the summary covers the rest.
export function signatureTag(main) {
  if (isRsaKeyTransport(main)) return null;
  const signature = signatureAssessment(main);
  return signature?.label ? { level: signature.level, text: signature.label, hint: signature.hint } : null;
}
