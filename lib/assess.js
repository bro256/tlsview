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
  mldsa: "Post-quantum handshake signature, ML-DSA (FIPS 204). Firefox did not report the keys of the certificate chain.",
  mldsaTraditionalChain: "Post-quantum handshake signature, ML-DSA (FIPS 204). The certificate chain also has traditional keys, which a future quantum computer could forge.",
  mldsaChain: "Post-quantum handshake signature and certificate chain: every key is ML-DSA (FIPS 204).",
  caP256: "In the chain Firefox built, a CA certificate has an ECDSA P-256 key. Chrome plans to stop trusting chains to its root store with such keys from 15 March 2027; Chrome may build a different chain.",
  caP256Local: "Chrome's plan to stop trusting P-256 CA keys from 15 March 2027 covers chains to roots in the Chrome Root Store; this chain ends in a root added to this computer.",
  signatureNotReported: "Firefox did not report a signature scheme for this connection.",
  signatureUnknown: "Signature scheme not known to TLSView.",
  ecdsaCurveUnknown: "ECDSA signature. In TLS 1.2 the signature scheme names only the hash, not the curve, and Firefox did not report the server's key.",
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
  "ECDSA-P256-SHA256": { curve: "P-256", hash: "SHA-256" },
  "ECDSA-P384-SHA384": { curve: "P-384", hash: "SHA-384" },
  "ECDSA-P521-SHA512": { curve: "P-521", hash: "SHA-512" },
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

// "SHA-256" for a TLS 1.2 ECDSA signature scheme, whose name only says the
// hash; null otherwise.
export function tls12EcdsaHash(main) {
  if (main.protocolVersion === "TLSv1.3") return null;
  return ECDSA[main.signatureSchemeName]?.hash ?? null;
}

// Whether the chain has a CA certificate (intermediate or root) with an
// ECDSA P-256 key. The server's own key is covered by its signature.
function hasP256CaKey(chain) {
  return chain.slice(1).some((c) => c.key.type === "ec" && c.key.curve === "P-256");
}

// Whether the chain ends in a root built into Firefox.
function isPublicChain(chain) {
  return chain.at(-1).builtInRoot;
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

  // A P-256 CA key in a publicly trusted chain: Chrome's deadline.
  if (chain && hasP256CaKey(chain) && isPublicChain(chain) && assessment.level !== "bad") {
    const base = label === "256-bit ECC" ? "Traditional: 256-bit ECC" : assessment.value;
    return { level: "warn", value: `${base} · P-256 CA key in chain`, hint: HINT.caP256 };
  }
  return assessment;
}

const ROLE = { server: "Server key", intermediate: "Intermediate key", root: "Root key" };

// Rows for the keys of the page's certificate chain, server first:
// [{ term, value }] or [{ term, value, tag }], as in lib/view.js. One row
// explaining why when the chain is not known.
export function chainKeyRows(main) {
  const chain = main.chainKeys ?? null;
  if (!chain) {
    return [{ term: "Chain keys", value: main.certError ? "Not determined: no verified chain" : "not reported" }];
  }
  const publicChain = isPublicChain(chain);
  return chain.map((c) => {
    let value = keyLabel(c.key);
    if (c.role === "root") value += c.builtInRoot ? ", built into Firefox" : ", added to this computer";
    const row = { term: ROLE[c.role], value };
    if (c.role !== "server" && c.key.type === "ec" && c.key.curve === "P-256") {
      row.tag = publicChain
        ? { level: "warn", text: "P-256 CA key", hint: HINT.caP256 }
        : { level: "info", text: "P-256 CA key", hint: HINT.caP256Local };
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
