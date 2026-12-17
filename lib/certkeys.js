// Public key types and signature algorithms of the page's certificate chain.
//
// Firefox gives extensions each certificate of the chain it verified, with
// its raw DER encoding when asked (getSecurityInfo() with certificateChain
// and rawDER), but not its key type or signature algorithm. They are read
// here from the certificate's SubjectPublicKeyInfo and signatureAlgorithm
// (RFC 5280, section 4.1):
//
//   Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }
//   TBSCertificate ::= SEQUENCE {
//     version [0] EXPLICIT (optional), serialNumber, signature, issuer,
//     validity, subject, subjectPublicKeyInfo, ... }
//   SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier,
//                                       subjectPublicKey BIT STRING }
//
// Only those paths are parsed, strictly: definite lengths within bounds, the
// expected tags in order. Anything else gives { type: "unknown" } or a null
// signature, never an error. Only the key and algorithm descriptions and
// the common names are kept, never the certificates.

import { commonNameOf, displayName } from "./certroot.js";

// Key algorithm and curve object identifiers.
const OID = {
  "1.2.840.113549.1.1.1": "rsa",       // rsaEncryption (RFC 8017)
  "1.2.840.113549.1.1.10": "rsa",      // id-RSASSA-PSS (RFC 4055)
  "1.2.840.10045.2.1": "ec",           // id-ecPublicKey (RFC 5480)
  "1.3.101.112": "Ed25519",            // id-Ed25519 (RFC 8410)
  "1.3.101.113": "Ed448",              // id-Ed448 (RFC 8410)
  "2.16.840.1.101.3.4.3.17": "ML-DSA-44", // id-ml-dsa-44 (RFC 9881)
  "2.16.840.1.101.3.4.3.18": "ML-DSA-65", // id-ml-dsa-65 (RFC 9881)
  "2.16.840.1.101.3.4.3.19": "ML-DSA-87", // id-ml-dsa-87 (RFC 9881)
};
const CURVE = {
  "1.2.840.10045.3.1.7": "P-256", // secp256r1 / prime256v1 (RFC 5480)
  "1.3.132.0.34": "P-384",        // secp384r1 (RFC 5480)
  "1.3.132.0.35": "P-521",        // secp521r1 (RFC 5480)
};

// Signature algorithm object identifiers, with the names their RFCs give
// them: RFC 3279 (md5WithRSAEncryption, sha1WithRSAEncryption,
// ecdsa-with-SHA1), RFC 4055 (sha224 to sha512WithRSAEncryption),
// RFC 5758 (ecdsa-with-SHA224 to SHA512), RFC 8410 (Ed25519, Ed448),
// RFC 9881 (ML-DSA). id-RSASSA-PSS is handled apart: its hash is in its
// parameters.
const SIGNATURE = {
  "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
  "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
  "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
  "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
  "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
  "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
  "1.2.840.10045.4.1": "ecdsa-with-SHA1",
  "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
  "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
  "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
  "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",
  "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
  "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
  "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
};
const RSASSA_PSS = "1.2.840.113549.1.1.10";
// Hash algorithms of RSASSA-PSS-params (RFC 4055, section 2.1).
const HASH = {
  "1.3.14.3.2.26": "SHA-1",
  "2.16.840.1.101.3.4.2.4": "SHA-224",
  "2.16.840.1.101.3.4.2.1": "SHA-256",
  "2.16.840.1.101.3.4.2.2": "SHA-384",
  "2.16.840.1.101.3.4.2.3": "SHA-512",
};

const SEQUENCE = 0x30;
const INTEGER = 0x02;
const BIT_STRING = 0x03;
const OBJECT_IDENTIFIER = 0x06;
const VERSION = 0xa0; // [0] EXPLICIT

// Reads one DER element at offset: { tag, start, end, next }, where
// start..end is the content. Throws on anything that is not strict DER
// within bounds.
function element(der, offset, limit) {
  if (offset + 2 > limit) throw new Error("truncated");
  const tag = der[offset];
  let length = der[offset + 1];
  let start = offset + 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count < 1 || count > 4 || start + count > limit) throw new Error("bad length");
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + der[start + i];
    if (length < 0x80 || (count > 1 && der[start] === 0)) throw new Error("non-minimal length");
    start += count;
  }
  const end = start + length;
  if (end > limit) throw new Error("truncated");
  return { tag, start, end, next: end };
}

function expect(der, offset, limit, tag) {
  const e = element(der, offset, limit);
  if (e.tag !== tag) throw new Error("unexpected tag");
  return e;
}

// Dotted object identifier from its DER content.
function oidString(der, start, end) {
  if (start >= end) throw new Error("empty OID");
  const parts = [];
  let value = 0;
  for (let i = start; i < end; i++) {
    value = value * 128 + (der[i] & 0x7f);
    if (value > Number.MAX_SAFE_INTEGER / 128) throw new Error("OID too long");
    if (!(der[i] & 0x80)) {
      if (parts.length === 0) {
        const first = value < 80 ? Math.floor(value / 40) : 2;
        parts.push(first, value - first * 40);
      } else {
        parts.push(value);
      }
      value = 0;
    } else if (i === end - 1) {
      throw new Error("truncated OID");
    }
  }
  return parts.join(".");
}

// Bit length of a non-negative DER INTEGER's content.
function integerBits(der, start, end) {
  while (start < end - 1 && der[start] === 0) start++;
  if (start >= end) return 0;
  return (end - start - 1) * 8 + (32 - Math.clz32(der[start]));
}

// Key of one DER-encoded certificate:
//   { type: "rsa", bits } | { type: "ec", curve } (curve null if not named
//   P-256, P-384 or P-521) | { type: "Ed25519" | "Ed448" } |
//   { type: "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" } |
//   { type: "unknown", oid } (oid null if the certificate could not be read)
export function keyOf(rawDER) {
  try {
    const der = Uint8Array.from(rawDER);
    const cert = expect(der, 0, der.length, SEQUENCE);
    const tbs = expect(der, cert.start, cert.end, SEQUENCE);
    let at = tbs.start;
    if (der[at] === VERSION) at = element(der, at, tbs.end).next;
    at = expect(der, at, tbs.end, INTEGER).next;  // serialNumber
    at = expect(der, at, tbs.end, SEQUENCE).next; // signature
    at = expect(der, at, tbs.end, SEQUENCE).next; // issuer
    at = expect(der, at, tbs.end, SEQUENCE).next; // validity
    at = expect(der, at, tbs.end, SEQUENCE).next; // subject
    const spki = expect(der, at, tbs.end, SEQUENCE);
    const algorithm = expect(der, spki.start, spki.end, SEQUENCE);
    const oidElement = expect(der, algorithm.start, algorithm.end, OBJECT_IDENTIFIER);
    const oid = oidString(der, oidElement.start, oidElement.end);
    const type = OID[oid];
    if (!type) return { type: "unknown", oid };

    if (type === "ec") {
      const params = element(der, oidElement.next, algorithm.end);
      const curve = params.tag === OBJECT_IDENTIFIER ? CURVE[oidString(der, params.start, params.end)] : null;
      return { type: "ec", curve: curve ?? null };
    }
    if (type === "rsa") {
      // subjectPublicKey: BIT STRING with no unused bits, holding
      // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }.
      const key = expect(der, algorithm.next, spki.end, BIT_STRING);
      if (der[key.start] !== 0) throw new Error("unused bits");
      const rsa = expect(der, key.start + 1, key.end, SEQUENCE);
      const modulus = expect(der, rsa.start, rsa.end, INTEGER);
      return { type: "rsa", bits: integerBits(der, modulus.start, modulus.end) };
    }
    return { type };
  } catch {
    return { type: "unknown", oid: null };
  }
}

// Signature algorithm of one DER-encoded certificate: the name of its
// signatureAlgorithm, e.g. "sha256WithRSAEncryption", "ecdsa-with-SHA384",
// "ML-DSA-65" or "RSASSA-PSS with SHA-256"; "unknown (<OID>)" for another
// algorithm; null if the certificate could not be read.
//   RSASSA-PSS-params ::= SEQUENCE { hashAlgorithm [0] DEFAULT sha1, ... }
// (RFC 4055, section 3.1): without [0], the hash is SHA-1.
export function signatureOf(rawDER) {
  try {
    const der = Uint8Array.from(rawDER);
    const cert = expect(der, 0, der.length, SEQUENCE);
    const tbs = expect(der, cert.start, cert.end, SEQUENCE);
    const algorithm = expect(der, tbs.next, cert.end, SEQUENCE);
    const oidElement = expect(der, algorithm.start, algorithm.end, OBJECT_IDENTIFIER);
    const oid = oidString(der, oidElement.start, oidElement.end);
    if (oid !== RSASSA_PSS) return SIGNATURE[oid] ?? `unknown (${oid})`;
    const params = expect(der, oidElement.next, algorithm.end, SEQUENCE);
    if (params.start === params.end || der[params.start] !== 0xa0) return "RSASSA-PSS with SHA-1";
    const hashField = element(der, params.start, params.end);
    const hashAlgorithm = expect(der, hashField.start, hashField.end, SEQUENCE);
    const hashOid = expect(der, hashAlgorithm.start, hashAlgorithm.end, OBJECT_IDENTIFIER);
    const hash = HASH[oidString(der, hashOid.start, hashOid.end)];
    return hash ? `RSASSA-PSS with ${hash}` : "RSASSA-PSS with an unknown hash";
  } catch {
    return null;
  }
}

// The page's chain, server certificate first and root last:
//   [{ role: "server" | "intermediate" | "root", key, signature, subjectName,
//      issuerName, selfIssued, builtInRoot }]
// signature is signatureOf() the certificate. subjectName and issuerName are
// the common names (CN) of its subject and issuer as Firefox reports them,
// cleaned and cut by displayName() in lib/certroot.js, or null without a
// CN. selfIssued: the subject and issuer names are the same (RFC 5280,
// section 3.2).
// builtInRoot is true for a root built into Firefox, false otherwise.
// Returns null, not a guess, when Firefox did not report a verified chain:
//   - an overridden certificate error: Firefox reports only the server
//     certificate, without a verified chain;
//   - a list of one certificate: Firefox's fallback when it has no chain;
//   - a certificate without its DER encoding.
//   info: SecurityInfo from getSecurityInfo() with certificateChain and rawDER.
// Validity period as Firefox reports it (CertificateInfo.validity, from
// notBefore and notAfter): { start, end } in milliseconds since the epoch,
// or null when missing (Firefox reports 0).
function validityOf(validity) {
  const { start, end } = validity ?? {};
  return Number.isFinite(start) && Number.isFinite(end) && start > 0 && end > 0 ? { start, end } : null;
}

export function chainKeysOf(info) {
  if (info.isUntrusted || info.isDomainMismatch || info.isNotValidAtThisTime) return null;
  const chain = info.certificates;
  if (!Array.isArray(chain) || chain.length < 2) return null;
  if (!chain.every((cert) => Array.isArray(cert?.rawDER) || ArrayBuffer.isView(cert?.rawDER))) return null;
  return chain.map((cert, i) => ({
    role: i === 0 ? "server" : i === chain.length - 1 ? "root" : "intermediate",
    key: keyOf(cert.rawDER),
    signature: signatureOf(cert.rawDER),
    subjectName: displayName(commonNameOf(cert.subject)),
    issuerName: displayName(commonNameOf(cert.issuer)),
    selfIssued: typeof cert.subject === "string" && cert.subject === cert.issuer,
    builtInRoot: i === chain.length - 1 && cert.isBuiltInRoot === true,
    validity: validityOf(cert.validity),
  }));
}

// A key as shown to users, e.g. "EC P-256", "RSA 2048", "ML-DSA-65".
export function keyLabel(key) {
  switch (key.type) {
    case "rsa": return `RSA ${key.bits}`;
    case "ec": return key.curve ? `EC ${key.curve}` : "EC, other curve";
    case "unknown": return key.oid ? `Unknown key type (${key.oid})` : "Could not be read";
    default: return key.type;
  }
}

export function isPostQuantumKey(key) {
  return key.type.startsWith("ML-DSA-");
}
