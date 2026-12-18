// TLS key exchange groups.
//
// Scope: the groups Firefox can negotiate, by default or with a preference:
// the groups it offers in security/manager/ssl/nsNSSIOLayer.cpp and, for
// HTTP/3, in netwerk/socket/neqo_glue/src/lib.rs. Also SecP256r1MLKEM768 and
// SecP384r1MLKEM1024: Firefox does not offer them, but NSS supports them
// (NSS 3.118) and getKeaGroupName() names them, so a Firefox build or
// version that offers them can report them. Firefox reports a group by the
// name getKeaGroupName() returns (security/manager/ssl/nsNSSCallbacks.cpp).
// Any other name is classified as unknown.
// The special value "custom" is documented separately below.
//
// From the IANA "TLS Supported Groups" registry's CSV export (last updated
// 2026-10-21), as written there:
//   name:        Description column.
//   codepoint:   Value column.
//   recommended: Recommended column. Values defined in RFC 9847, Section 3:
//     "Y": the IETF has consensus that the item is RECOMMENDED.
//     "N": the item has not been evaluated by the IETF; the IETF has made
//          no statement about its suitability. This does not necessarily
//          mean the mechanism is flawed, only that no consensus exists.
//     "D": the item is discouraged.
//   reference:   Reference column.
// https://www.iana.org/assignments/tls-parameters/
//
// Added by TLSView:
//   mode:      "classical" (no post-quantum component), "hybrid" (classical
//              + post-quantum) or "pq" (post-quantum only).
//   classical: classical component.
//   pq:        post-quantum component:
//     alg:            algorithm.
//     nistCategory:   security category (1 to 5) stated by NIST in FIPS 203
//                     (ML-KEM-512 = 1, ML-KEM-768 = 3, ML-KEM-1024 = 5).
//   pqFirst:   ML-KEM hybrids only: true if the ML-KEM part comes first in
//              both key shares and in the shared secret, false if the ECDHE
//              part does (RFC 10024).
//   firefox:   the name getKeaGroupName() returns for this group.

export const GROUPS = [
  // Classical: elliptic curves
  {
    name: "secp256r1", codepoint: 23, recommended: "Y", reference: "[RFC 8422]",
    mode: "classical", classical: "P-256", pq: null, firefox: "P256",
  },
  {
    name: "secp384r1", codepoint: 24, recommended: "Y", reference: "[RFC 8422]",
    mode: "classical", classical: "P-384", pq: null, firefox: "P384",
  },
  {
    name: "secp521r1", codepoint: 25, recommended: "N", reference: "[RFC 8422]",
    mode: "classical", classical: "P-521", pq: null, firefox: "P521",
  },
  {
    name: "x25519", codepoint: 29, recommended: "Y", reference: "[RFC 9846]; [RFC 8422]",
    mode: "classical", classical: "X25519", pq: null, firefox: "x25519",
  },

  // Classical: finite field Diffie-Hellman
  {
    name: "ffdhe2048", codepoint: 256, recommended: "N", reference: "[RFC 7919]",
    mode: "classical", classical: "FFDHE-2048", pq: null, firefox: "FF 2048",
  },
  {
    name: "ffdhe3072", codepoint: 257, recommended: "N", reference: "[RFC 7919]",
    mode: "classical", classical: "FFDHE-3072", pq: null, firefox: "FF 3072",
  },

  // Post-quantum only: ML-KEM (FIPS 203)
  {
    name: "MLKEM1024", codepoint: 514, recommended: "N", reference: "[RFC-ietf-tls-mlkem-10]",
    mode: "pq", classical: null,
    pq: { alg: "ML-KEM-1024", nistCategory: 5 },
    firefox: "mlkem1024",
  },

  // Hybrid: ECDHE + ML-KEM
  {
    name: "SecP256r1MLKEM768", codepoint: 4587, recommended: "N", reference: "[RFC 10024]",
    mode: "hybrid", classical: "P-256",
    pq: { alg: "ML-KEM-768", nistCategory: 3 },
    pqFirst: false, firefox: "secp256r1mlkem768",
  },
  {
    name: "X25519MLKEM768", codepoint: 4588, recommended: "Y", reference: "[RFC 10024]",
    mode: "hybrid", classical: "X25519",
    pq: { alg: "ML-KEM-768", nistCategory: 3 },
    pqFirst: true, firefox: "mlkem768x25519",
  },
  {
    name: "SecP384r1MLKEM1024", codepoint: 4589, recommended: "N", reference: "[RFC 10024]",
    mode: "hybrid", classical: "P-384",
    pq: { alg: "ML-KEM-1024", nistCategory: 5 },
    pqFirst: false, firefox: "secp384r1mlkem1024",
  },
];

// Name getKeaGroupName() returns for an NSS special value, not an IANA
// group (security/nss/lib/ssl/ssl3con.c): TLS 1.2 DHE where the server's
// prime and generator match no RFC 7919 group. NSS's other special value,
// "none", is never passed on: webRequest.getSecurityInfo() leaves
// keaGroupName out instead (SecurityInfo.sys.mjs).
export const FIREFOX_SPECIAL = {
  custom: { mode: "classical", description: "DHE, custom prime" },
};
