import { isRsaKeyTransport, signatureKind } from "./classify.js";
import { CERT_ERROR_LABEL } from "./ladder.js";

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
export const CONFIDENTIALITY_HINT = "Whether traffic recorded today can be decrypted later. Depends on the key exchange.";
export const AUTHENTICATION_HINT = "Whether the server proved it holds the key for its certificate. Depends on the handshake signature and on Firefox's certificate verification.";

const HINT = {
  hybrid: "Combines a traditional key exchange with ML-KEM (FIPS 203). Designed to stay secure as long as either part is unbroken (RFC 9954).",
  pq: "ML-KEM alone (FIPS 203), without a traditional part.",
  traditionalKex: "Traditional key exchange. Traffic recorded today could be decrypted by a future quantum computer (\"harvest now, decrypt later\").",
  rsaKeyTransport: "Anyone who obtains the server's RSA private key can decrypt recorded traffic, without a quantum computer. Not allowed in TLS 1.3.",
  legacy: "TLS 1.0 and 1.1 are deprecated by RFC 8996 (March 2021).",
  plainHttpConfidentiality: "The page was loaded without TLS: no encryption.",
  plainHttpAuthentication: "The page was loaded without TLS: the server's identity is not verified.",
  missingTls: "Firefox reported no TLS details for this https response.",
  obsoleteGroup: "Obsolete pre-standard group, not supported by current Firefox: not rated.",
  groupNotReported: "Firefox did not report a key exchange group that TLSView knows.",
  certError: "Firefox could not verify the certificate, and an exception was added. The server's identity is not verified.",
  rsaKeyTransportAuth: "No handshake signature: the server proves it holds the certificate's RSA key by decrypting the premaster secret.",
  ecc256: "256-bit elliptic curve, not approved in NSA's CNSA suites, which NSA's advisory of 2 December 2026 asks to flag in cryptographic inventories.",
  sha1: "Handshake signatures with SHA-1 are deprecated by RFC 9155 (December 2021).",
  sha1md5: "TLS 1.0 and 1.1 sign with MD5 and SHA-1 combined; both protocols are deprecated by RFC 8996 (March 2021).",
  traditionalSig: "Traditional signature with no known weakness today. A future quantum computer could forge it during a connection, but not for connections already made.",
  mldsa: "Post-quantum handshake signature, ML-DSA (FIPS 204). The keys of the certificate chain are not checked by TLSView.",
  signatureNotReported: "Firefox did not report a signature scheme for this connection.",
  signatureUnknown: "Signature scheme not known to TLSView.",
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

// Signature schemes as shown in the summary, by Firefox's name.
const SIGNATURE_SHORT = {
  "ECDSA-P384-SHA384": "ECDSA P-384",
  "ECDSA-P521-SHA512": "ECDSA P-521",
  "RSA-PSS-SHA256": "RSA-PSS",
  "RSA-PSS-SHA384": "RSA-PSS",
  "RSA-PSS-SHA512": "RSA-PSS",
  "RSA-PKCS1-SHA256": "RSA PKCS#1",
  "RSA-PKCS1-SHA384": "RSA PKCS#1",
  "RSA-PKCS1-SHA512": "RSA PKCS#1",
};

// Assessment of a handshake signature by Firefox's name, or null for none.
export function signatureAssessment(name) {
  if (!name) return null;
  if (name === "ECDSA-P256-SHA256") {
    return { level: "warn", value: "Traditional: 256-bit ECC (ECDSA P-256)", label: "256-bit ECC", hint: HINT.ecc256 };
  }
  if (name === "ECDSA-SHA1" || name === "RSA-PKCS1-SHA1") {
    return { level: "bad", value: "SHA-1 signature", label: "SHA-1", hint: HINT.sha1 };
  }
  if (name === "RSA-PKCS1-SHA1MD5") {
    return { level: "bad", value: "MD5 and SHA-1 signature", label: "MD5 and SHA-1", hint: HINT.sha1md5 };
  }
  switch (signatureKind(name)) {
    case "post-quantum":
      // Not green: the certificate chain's keys are not checked, and a
      // traditional CA key could still be forged.
      return { level: "info", value: `Post-quantum signature: ${name}`, hint: HINT.mldsa };
    case "traditional":
      return { level: "info", value: `Traditional: ${SIGNATURE_SHORT[name] ?? name}`, hint: HINT.traditionalSig };
    default:
      return { level: "info", value: name, hint: HINT.signatureUnknown };
  }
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
  if (isRsaKeyTransport(main)) {
    return { level: "info", value: "Traditional: RSA key transport", hint: HINT.rsaKeyTransportAuth };
  }
  const signature = signatureAssessment(main.signatureSchemeName);
  if (!signature) return { level: "info", value: "Not reported", hint: HINT.signatureNotReported };
  const { label, ...assessment } = signature;
  return assessment;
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
  const signature = signatureAssessment(main.signatureSchemeName);
  return signature?.label ? { level: signature.level, text: signature.label, hint: signature.hint } : null;
}
