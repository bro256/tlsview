// Facts about the components of key exchange groups, for the explanation of
// the Components or Algorithm row (lib/view.js).

// Traditional components, by the names in lib/groups.js.
//   mechanism: "ECDHE" or "DHE" (ephemeral elliptic-curve or finite-field
//              Diffie-Hellman key agreement).
//   publicKey: bytes each side sends: an X25519 public key (RFC 7748,
//              Section 5), or an uncompressed point, 1 + 2 x the field size
//              (RFC 9846, Section 4.2.8.2; RFC 8422 for TLS 1.2). Not given
//              for finite-field groups: TLS 1.3 pads the public value to the
//              prime's size, TLS 1.2 does not.
//   secret:    bytes of the shared secret, as RFC 10024 counts them.
//   bits:      security strength against classical computers.
//   source:    where bits comes from: NIST SP 800-57 Part 1 Rev. 5, Table 2
//              (ECC f = 256-383: 128, 384-511: 192, 512+: 256; FFC
//              L = 2048: 112, L = 3072: 128), or RFC 7748 for X25519, which
//              it puts "slightly under the standard 128-bit level".
const SP800_57 = "NIST SP 800-57";
export const TRADITIONAL = {
  "X25519": { mechanism: "ECDHE", publicKey: 32, secret: 32, bits: 128, approximate: true, source: "RFC 7748" },
  "P-256": { mechanism: "ECDHE", publicKey: 65, secret: 32, bits: 128, source: SP800_57 },
  "P-384": { mechanism: "ECDHE", publicKey: 97, secret: 48, bits: 192, source: SP800_57 },
  "P-521": { mechanism: "ECDHE", publicKey: 133, secret: 66, bits: 256, source: SP800_57 },
  "FFDHE-2048": { mechanism: "DHE", bits: 112, source: SP800_57 },
  "FFDHE-3072": { mechanism: "DHE", bits: 128, source: SP800_57 },
};

// ML-KEM parameter sets: sizes in bytes (FIPS 203, Table 3).
export const ML_KEM = {
  "ML-KEM-512": { encapsulationKey: 800, ciphertext: 768, secret: 32 },
  "ML-KEM-768": { encapsulationKey: 1184, ciphertext: 1088, secret: 32 },
  "ML-KEM-1024": { encapsulationKey: 1568, ciphertext: 1568, secret: 32 },
};

// Security strength of RSA keys against classical computers, in bits, by
// modulus length (NIST SP 800-56B Rev. 2, Table 4).
export const RSA_STRENGTH = { 2048: 112, 3072: 128, 4096: 152, 6144: 176, 8192: 200 };

// Classical security strength of a certificate key, as one explanation
// line, or null: "RSA 2048: estimated 112-bit classical security (NIST SP
// 800-56B); not quantum-safe.", "P-256: 128-bit …", "ML-DSA-65: NIST
// security category 3 (FIPS 204)." The RSA values are estimates in NIST's
// own table; SP 800-57 has none for 4096 and up.
export function keyStrengthLine(key) {
  if (key?.type === "rsa" && RSA_STRENGTH[key.bits]) {
    return `RSA ${key.bits}: estimated ${RSA_STRENGTH[key.bits]}-bit classical security (NIST SP 800-56B); not quantum-safe.`;
  }
  // Under 2048 bits, accepted by Firefox only under a root added to the
  // computer. SP 800-57 rates 1024 bits; other sizes only fall below 112.
  if (key?.type === "rsa" && key.bits === 1024) return "RSA 1024: 80-bit classical security (NIST SP 800-57); not quantum-safe.";
  if (key?.type === "rsa" && key.bits < 2048) return `RSA ${key.bits}: under 112-bit classical security; not quantum-safe.`;
  const ec = key?.type === "ec" && TRADITIONAL[key.curve];
  if (ec) return `${key.curve}: ${ec.bits}-bit classical security (${ec.source}); not quantum-safe.`;
  const dsa = ML_DSA[key?.type];
  return dsa ? `${key.type}: NIST security category ${dsa.category} (FIPS 204).` : null;
}

// NIST transition status of a signature key, one line per use, worded and
// dated as on NIST's Crypto Transitions page (last updated December 30,
// 2026), which supersedes SP 800-131A and NIST IR 8547:
// https://csrc.nist.gov/projects/crypto-transitions/timelines
// Curves smaller than 384 bits: deprecated, then disallowed (legacy use for
// verifying). RSA with a modulus of 2048 bits or more and curves of 384 bits
// or more: acceptable, deprecated, then disallowed (legacy use for
// verifying). ML-DSA: acceptable for all uses in every period.
const NIST_UNDER_384 = {
  signing: "deprecated through December 31, 2027; disallowed from January 1, 2028.",
  verifying: "deprecated through December 31, 2027; legacy use from January 1, 2028.",
};
const NIST_OTHER = {
  signing: "acceptable through December 31, 2028; deprecated from January 1, 2029 through December 31, 2032; disallowed from January 1, 2033.",
  verifying: "acceptable through December 31, 2028; deprecated from January 1, 2029 through December 31, 2032; legacy use from January 1, 2033.",
};
const NIST_RSA_UNDER_2048 = {
  signing: "disallowed.",
  verifying: "legacy use, only when the modulus is at least 1024 bits and a multiple of 256.",
};
const NIST_LINES = (status) => [`NIST signing: ${status.signing}`, `NIST verifying: ${status.verifying}`];

// Lines for a key as { type, bits } or { type, curve }; empty when NIST's
// tables do not cover it.
export function nistKeyLines(key) {
  if (key?.type === "rsa" && key.bits >= 2048) return NIST_LINES(NIST_OTHER);
  if (key?.type === "rsa" && key.bits > 0) return NIST_LINES(NIST_RSA_UNDER_2048);
  if (key?.type === "ec" && key.curve === "P-256") return NIST_LINES(NIST_UNDER_384);
  if (key?.type === "ec" && (key.curve === "P-384" || key.curve === "P-521")) return NIST_LINES(NIST_OTHER);
  if (ML_DSA[key?.type]) return ["NIST: acceptable for all uses."];
  return [];
}

// NIST status for new key establishment with a traditional component of a
// key exchange group, as on the Crypto Transitions page. ECDH on P-256 and
// finite-field DH with safe-prime groups of 2048 bits or more follow the
// curve and RSA paths above. X25519 is not in NIST's tables: no line.
const NIST_KEY_ESTABLISHMENT = {
  "P-256": NIST_UNDER_384.signing,
  "P-384": NIST_OTHER.signing,
  "P-521": NIST_OTHER.signing,
  "FFDHE-2048": NIST_OTHER.signing,
  "FFDHE-3072": NIST_OTHER.signing,
};
export function nistKeyEstablishmentLine(name) {
  const status = NIST_KEY_ESTABLISHMENT[name];
  return status ? `NIST new key establishment: ${status}` : null;
}
export const NIST_ML_KEM_LINE = "NIST: ML-KEM is acceptable for all uses.";
// A component whose new key establishment NIST disallows may still be one
// input to an approved hybrid with ML-KEM.
export const NIST_HYBRID_INPUT_LINE = "NIST: once disallowed, ECDH on P-256 can still be one input to an approved hybrid with ML-KEM, if another input comes from an approved scheme.";
// RSA key transport in TLS uses PKCS #1 v1.5 encryption (RFC 5246), which
// SP 800-56B does not specify.
export const NIST_RSA_TRANSPORT_LINE = "NIST new key establishment: disallowed for RSA key establishment not conforming to SP 800-56B, such as PKCS #1 v1.5 key transport.";

// SHA-1 in signatures: disallowed for signing, legacy use for verifying.
export const NIST_SHA1_LINES = ["NIST SHA-1 signing: disallowed.", "NIST SHA-1 verifying: legacy use."];

// ML-DSA parameter sets: NIST security category (FIPS 204, Table 1) and
// sizes in bytes (FIPS 204, Table 2).
export const ML_DSA = {
  "ML-DSA-44": { category: 2, publicKey: 1312, signature: 2420 },
  "ML-DSA-65": { category: 3, publicKey: 1952, signature: 3309 },
  "ML-DSA-87": { category: 5, publicKey: 2592, signature: 4627 },
};
