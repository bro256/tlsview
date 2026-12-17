import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { newTabState, recordResponse } from "../lib/tabstate.js";
import { summarize } from "../lib/ladder.js";
import {
  confidentialityOf, authenticationOf, keyExchangeTag, signatureTag, chainKeyRows, CONFIDENTIALITY_HINT, AUTHENTICATION_HINT, protocolTag, certificateTag,
  aeadTag, validityText,
} from "../lib/assess.js";

const TLS13 = { state: "secure", protocolVersion: "TLSv1.3", cipherSuite: "TLS_AES_128_GCM_SHA256" };
const TLS12 = { state: "secure", protocolVersion: "TLSv1.2", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" };

// The page's summarized setup for one main-frame response.
function main(info, url = "https://a.example/") {
  const s = newTabState();
  recordResponse(s, { type: "main_frame", url, fromCache: false, responseHeaders: [] }, info);
  return summarize(s).main;
}
const conf = (info, url) => {
  const { level, value } = confidentialityOf(main(info, url));
  return [level, value];
};
const auth = (info, url) => {
  const { level, value } = authenticationOf(main(info, url));
  return [level, value];
};

test("confidentiality: post-quantum key exchange is good", () => {
  assert.deepEqual(conf({ ...TLS13, keaGroupName: "mlkem768x25519" }), ["good", "Post-quantum: ML-KEM hybrid"]);
  assert.deepEqual(conf({ ...TLS13, keaGroupName: "secp256r1mlkem768" }), ["good", "Post-quantum: ML-KEM hybrid"]);
  assert.deepEqual(conf({ ...TLS13, keaGroupName: "mlkem1024" }), ["good", "Post-quantum: ML-KEM"]);
});

test("confidentiality: any traditional key exchange is a risk today", () => {
  assert.deepEqual(conf({ ...TLS13, keaGroupName: "x25519" }), ["warn", "Not post-quantum: x25519"]);
  assert.deepEqual(conf({ ...TLS13, keaGroupName: "P384" }), ["warn", "Not post-quantum: secp384r1"]);
  assert.deepEqual(conf({ ...TLS12, keaGroupName: "P256" }), ["warn", "Not post-quantum: secp256r1"]);
  // TLS 1.2 has no post-quantum key exchange, reported group or not.
  assert.deepEqual(conf({ ...TLS12, keaGroupName: null }), ["warn", "Not post-quantum: TLS 1.2"]);
});

test("confidentiality: broken or deprecated is bad", () => {
  assert.deepEqual(conf({ ...TLS12, cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256" }),
    ["bad", "No forward secrecy: RSA key transport"]);
  assert.deepEqual(conf({ ...TLS12, protocolVersion: "TLSv1", keaGroupName: "P256" }),
    ["bad", "Deprecated protocol: TLS 1.0"]);
  assert.deepEqual(conf({ ...TLS12, protocolVersion: "TLSv1.1", cipherSuite: "TLS_RSA_WITH_AES_128_CBC_SHA" }),
    ["bad", "Deprecated protocol: TLS 1.1"]);
  assert.deepEqual(conf({ state: "insecure" }, "http://a.example/"), ["bad", "None: plain HTTP"]);
});

test("confidentiality: not determined, with the reason on hover", () => {
  const notDetermined = (info, url) => confidentialityOf(main(info, url));
  const missing = notDetermined({ state: "insecure" }, "https://a.example/");
  assert.deepEqual([missing.level, missing.value], ["info", "Not determined"]);
  assert.match(missing.hint, /no TLS details/);
  assert.match(notDetermined({ ...TLS13, keaGroupName: "xyber768d00" }).hint, /^Obsolete pre-standard group/);
  assert.match(notDetermined({ ...TLS13, keaGroupName: null }).hint, /reported no key exchange group/);
  assert.match(notDetermined({ ...TLS13, keaGroupName: "unknown group" }).hint, /reported no key exchange group/);
});

test("authentication by handshake signature", () => {
  const sig = (name) => auth({ ...TLS13, keaGroupName: "x25519", signatureSchemeName: name });
  assert.deepEqual(sig("ECDSA-P256-SHA256"), ["warn", "Traditional: ECDSA P-256"]);
  assert.deepEqual(sig("ECDSA-P384-SHA384"), ["info", "Traditional: ECDSA P-384"]);
  assert.deepEqual(sig("ECDSA-P521-SHA512"), ["info", "Traditional: ECDSA P-521"]);
  assert.deepEqual(sig("RSA-PSS-SHA256"), ["info", "Traditional: RSA-PSS"]);
  assert.deepEqual(sig("RSA-PKCS1-SHA384"), ["info", "Traditional: RSA PKCS#1"]);
  assert.deepEqual(sig("ECDSA-SHA1"), ["bad", "Deprecated signature: SHA-1"]);
  assert.deepEqual(sig("RSA-PKCS1-SHA1"), ["bad", "Deprecated signature: SHA-1"]);
  assert.deepEqual(sig("RSA-PKCS1-SHA1MD5"), ["bad", "Deprecated signature: MD5 and SHA-1"]);
  // Not green: the certificate chain's keys are not checked.
  assert.deepEqual(sig("ML-DSA-65"), ["info", "Post-quantum signature: ML-DSA-65"]);
  assert.deepEqual(sig(undefined), ["info", "Not reported"]);
  assert.deepEqual(sig("unknown signature"), ["info", "unknown signature"]);
});

test("authentication: certificate errors, RSA key transport, no TLS", () => {
  assert.deepEqual(auth({ ...TLS13, keaGroupName: "x25519", signatureSchemeName: "ECDSA-P256-SHA256", isNotValidAtThisTime: true }),
    ["bad", "Certificate error overridden: expired or not yet valid"]);
  assert.deepEqual(auth({ ...TLS13, keaGroupName: "x25519", signatureSchemeName: "RSA-PSS-SHA256", isUntrusted: true }),
    ["bad", "Certificate error overridden: not trusted"]);
  assert.deepEqual(auth({ ...TLS12, cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256" }),
    ["info", "Traditional: RSA key transport"]);
  assert.deepEqual(auth({ state: "insecure" }, "http://a.example/"), ["bad", "None: plain HTTP"]);
  assert.deepEqual(auth({ state: "insecure" }, "https://a.example/"), ["info", "Not determined"]);
});

test("labels in the details", () => {
  const m = (info) => main({ ...TLS13, ...info });
  const rsaTransport = main({ ...TLS12, cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256" });
  // Only amber and red findings get a label; green and grey stay in the summary.
  assert.equal(keyExchangeTag(m({ keaGroupName: "mlkem768x25519" })), null);
  assert.equal(keyExchangeTag(m({ keaGroupName: "mlkem1024" })), null);
  assert.deepEqual(keyExchangeTag(m({ keaGroupName: "x25519" })),
    { level: "warn", text: "Not post-quantum", hint: confidentialityOf(m({ keaGroupName: "x25519" })).hint });
  assert.equal(keyExchangeTag(main({ ...TLS12, keaGroupName: "P256" })).text, "Not post-quantum");
  assert.deepEqual(keyExchangeTag(rsaTransport), { level: "bad", text: "No forward secrecy", hint: confidentialityOf(rsaTransport).hint });
  assert.equal(keyExchangeTag(m({ keaGroupName: null })), null);
  // In TLS 1.0 and 1.1 the protocol, not the key exchange, is the cause.
  const legacy = main({ state: "secure", protocolVersion: "TLSv1", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", keaGroupName: "P256" });
  assert.equal(keyExchangeTag(legacy), null);
  assert.deepEqual(protocolTag(legacy), { level: "bad", text: "Deprecated", hint: confidentialityOf(legacy).hint });
  assert.equal(protocolTag(m({ keaGroupName: "x25519" })), null);
  assert.equal(protocolTag(rsaTransport), null);

  assert.deepEqual(signatureTag(m({ signatureSchemeName: "ECDSA-P256-SHA256" })),
    { level: "warn", text: "P-256", hint: authenticationOf(m({ signatureSchemeName: "ECDSA-P256-SHA256" })).hint });
  assert.equal(signatureTag(m({ signatureSchemeName: "ECDSA-SHA1" })).level, "bad");
  assert.equal(signatureTag(m({ signatureSchemeName: "ECDSA-P384-SHA384" })), null);
  assert.equal(signatureTag(m({ signatureSchemeName: "ML-DSA-65" })), null);
  assert.equal(signatureTag(rsaTransport), null);

  const exception = m({ keaGroupName: "x25519", signatureSchemeName: "ECDSA-P384-SHA384", isUntrusted: true });
  assert.deepEqual(certificateTag(exception), { level: "bad", text: "Not verified", hint: authenticationOf(exception).hint });
  assert.equal(certificateTag(m({ keaGroupName: "x25519" })), null);
});


test("every hover text is one or two full sentences", () => {
  const infos = [
    { ...TLS13, keaGroupName: "mlkem768x25519", signatureSchemeName: "ECDSA-P256-SHA256" },
    { ...TLS13, keaGroupName: "mlkem1024", signatureSchemeName: "ML-DSA-65" },
    { ...TLS13, keaGroupName: "x25519", signatureSchemeName: "ECDSA-P384-SHA384" },
    { ...TLS13, keaGroupName: "xyber768d00", signatureSchemeName: "ECDSA-SHA1" },
    { ...TLS12, cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256" },
    { ...TLS12, protocolVersion: "TLSv1", signatureSchemeName: "RSA-PKCS1-SHA1MD5" },
    { ...TLS13, keaGroupName: "x25519", isDomainMismatch: true },
  ];
  const hints = [CONFIDENTIALITY_HINT, AUTHENTICATION_HINT];
  for (const info of infos) hints.push(confidentialityOf(main(info)).hint, authenticationOf(main(info)).hint);
  hints.push(confidentialityOf(main({ state: "insecure" }, "http://a.example/")).hint);
  for (const hint of hints) {
    assert.match(hint, /^[A-Z0-9].*\.$/, hint);
    assert.ok(!hint.includes("\u2014"), hint);
    const sentences = hint.split(/\.\s(?=[A-Z])/).length;
    assert.ok(sentences <= 2, hint);
  }
});

// Certificate chains, with real certificates per key type
// (test/fixtures/make-certs.py).
const CERTS = JSON.parse(readFileSync(new URL("./fixtures/certs.json", import.meta.url)));
const cert = (name, isBuiltInRoot = false) =>
  ({ subject: "CN=x", rawDER: [...Buffer.from(CERTS[name], "base64")], isBuiltInRoot });
const chained = (signatureSchemeName, names, builtIn = true, extra = {}) => main({
  ...TLS13, keaGroupName: "mlkem768x25519", signatureSchemeName, ...extra,
  certificates: names.map((n, i) => cert(n, builtIn && i === names.length - 1)),
});

test("authentication with the chain's keys: P-256 CA keys", () => {
  // The verdict names the signature; the hover text says first why the
  // line is amber, and where the P-256 CA key is.
  const p384 = authenticationOf(chained("ECDSA-P384-SHA384", ["ec-p384", "ec-p256", "rsa-4096"]));
  assert.deepEqual([p384.level, p384.value], ["warn", "Traditional: ECDSA P-384"]);
  assert.equal(p384.hint, "Marked amber for the P-256 CA key in the chain (Intermediate).\n"
    + "No known weakness today. A cryptographically relevant quantum computer could forge it in a live connection, not in past ones.");

  // A P-256 signature too: its reason first, then the chain's.
  const allP256 = authenticationOf(chained("ECDSA-P256-SHA256", ["ec-p256", "ec-p256", "ec-p256"]));
  assert.deepEqual([allP256.level, allP256.value], ["warn", "Traditional: ECDSA P-256"]);
  assert.equal(allP256.hint, "256-bit curves are not in NSA's CNSA suites; CNSA 1.0 requires P-384.\n"
    + "The chain also has a P-256 CA key (Intermediate, Root).");

  // A root added to this computer, such as an enterprise PKI: the same risk.
  const local = authenticationOf(chained("ECDSA-P384-SHA384", ["ec-p384", "ec-p256", "rsa-4096"], false));
  assert.deepEqual([local.level, local.value, local.hint], ["warn", "Traditional: ECDSA P-384", p384.hint]);

  // A broken signature stays red.
  const sha1 = authenticationOf(chained("RSA-PKCS1-SHA1", ["rsa-2048", "ec-p256", "rsa-4096"]));
  assert.deepEqual([sha1.level, sha1.value], ["bad", "Deprecated signature: SHA-1"]);
});


test("authentication with the chain's keys: RSA key sizes", () => {
  const pss = authenticationOf(chained("RSA-PSS-SHA256", ["rsa-2048", "rsa-2048", "rsa-4096"]));
  assert.deepEqual([pss.level, pss.value], ["info", "Traditional: RSA 2048 (RSA-PSS)"]);
  const kt = authenticationOf(main({
    state: "secure", protocolVersion: "TLSv1.2", cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    certificates: [cert("rsa-3072"), cert("rsa-4096", true)],
  }));
  assert.deepEqual([kt.level, kt.value], ["info", "Traditional: RSA 3072 key transport"]);
});

test("authentication with the chain's keys: green only for an all ML-DSA chain", () => {
  const pq = authenticationOf(chained("ML-DSA-65", ["ml-dsa-65", "ml-dsa-87", "ml-dsa-87"]));
  assert.deepEqual([pq.level, pq.value], ["good", "Post-quantum: ML-DSA-65"]);
  const mixed = authenticationOf(chained("ML-DSA-65", ["ml-dsa-65", "ml-dsa-87", "rsa-4096"]));
  assert.deepEqual([mixed.level, mixed.value], ["info", "Post-quantum signature: ML-DSA-65"]);
  assert.match(mixed.hint, /the certificate chain has traditional keys/);
  const unknown = authenticationOf(main({ ...TLS13, keaGroupName: "x25519", signatureSchemeName: "ML-DSA-65" }));
  assert.match(unknown.hint, /Firefox did not report the chain's keys/);
});

test("chain key rows", () => {
  // Root first, as certificate viewers show a hierarchy; each row with the
  // algorithm its certificate was signed with (all fixtures: Ed25519).
  assert.deepEqual(chainKeyRows(chained("ECDSA-P384-SHA384", ["ec-p384", "ec-p256", "rsa-4096"])).map((r) => [r.term, r.value, r.detail]), [
    ["Root", "RSA 4096, built into Firefox", "signed with Ed25519"],
    ["Intermediate", "EC P-256", "signed with Ed25519"],
    ["Server", "EC P-384", "signed with Ed25519"],
  ]);
  const tagged = chainKeyRows(chained("ECDSA-P384-SHA384", ["ec-p384", "ec-p256", "rsa-4096"]));
  assert.deepEqual([tagged[1].tag.level, tagged[1].tag.text], ["warn", "P-256 CA key"]);
  assert.equal(tagged[2].tag, undefined);
  // The root's signature is not checked; the others are.
  // Each hover text names the certificate (all fixtures: subject "CN=x"),
  // then says whether Firefox checked its signature.
  assert.equal(tagged[0].hint, "Subject CN: x\nIssuer CN: none\nA root is trusted as stored: Firefox does not check the signature on it (RFC 5280, section 6.1).");
  assert.equal(tagged[1].hint, "Subject CN: x\nIssuer CN: none\nSigned by the certificate above it; Firefox verified this signature.");
  assert.equal(tagged[2].hint, tagged[1].hint);
  const selfIssued = chainKeyRows({ chainKeys: [
    { role: "server", key: { type: "ec", curve: "P-384" }, signature: "ecdsa-with-SHA256", subjectName: null, issuerName: "R11", selfIssued: false, builtInRoot: false },
    { role: "root", key: { type: "rsa", bits: 4096 }, signature: "sha256WithRSAEncryption", subjectName: "ISRG Root X1", issuerName: "ISRG Root X1", selfIssued: true, builtInRoot: true },
  ] });
  assert.deepEqual(selfIssued.map((r) => r.hint.split("\n").slice(0, 2)), [
    ["Subject CN: ISRG Root X1", "Issuer CN: ISRG Root X1 (self-issued)"],
    ["Subject CN: none", "Issuer CN: R11"],
  ]);
  const local = chainKeyRows(chained("ECDSA-P384-SHA384", ["ec-p384", "ec-p256", "ec-p256"], false));
  assert.equal(local[0].value, "EC P-256, added to this computer");
  assert.deepEqual([local[0].tag.level, local[1].tag.level], ["warn", "warn"]);
  assert.equal(local[1].tag.hint, tagged[1].tag.hint);

  // A server key on P-256 is covered by its signature, not labelled here.
  assert.equal(chainKeyRows(chained("ECDSA-P256-SHA256", ["ec-p256", "rsa-4096"])).at(-1).tag, undefined);

  // Signature algorithms that are unknown or could not be read.
  const odd = chainKeyRows({ chainKeys: [
    { role: "server", key: { type: "ec", curve: "P-384" }, signature: "unknown (1.2.3.4)", builtInRoot: false },
    { role: "root", key: { type: "rsa", bits: 4096 }, signature: null, builtInRoot: true },
  ] });
  assert.deepEqual(odd.map((r) => r.detail), ["signature algorithm could not be read", "signed with an unknown algorithm (1.2.3.4)"]);

  // Every chain row is indented under Certificate.
  assert.ok(chainKeyRows(chained("ECDSA-P384-SHA384", ["ec-p384", "ec-p256", "rsa-4096"])).every((r) => r.sub === true));
  assert.deepEqual(chainKeyRows(main({ ...TLS13, keaGroupName: "x25519" })), [{ term: "Chain", value: "not reported", sub: true }]);
  assert.deepEqual(chainKeyRows(chained("ECDSA-P256-SHA256", ["ec-p256", "rsa-4096"], true, { isUntrusted: true })),
    [{ term: "Chain", value: "Not determined: no verified chain", sub: true }]);
});

test("chain hover texts are one or two full sentences", () => {
  const hints = [
    authenticationOf(chained("ECDSA-P384-SHA384", ["ec-p384", "ec-p256", "rsa-4096"])).hint,
    authenticationOf(chained("ML-DSA-65", ["ml-dsa-65", "ml-dsa-87"])).hint,
    authenticationOf(chained("ML-DSA-65", ["ml-dsa-65", "rsa-4096"])).hint,
    chainKeyRows(chained("ECDSA-P384-SHA384", ["ec-p384", "ec-p256", "rsa-4096"], false))[1].tag.hint,
    ...chainKeyRows(chained("ECDSA-P384-SHA384", ["ec-p384", "ec-p256", "rsa-4096"])).map((r) => r.hint),
  ];
  for (const hint of hints) {
    // The certificate's names are labels, not sentences.
    const sentences = hint.split("\n").filter((line) => !/^(Subject|Issuer) CN: /.test(line)).join(" ");
    assert.match(sentences, /^[A-Z0-9].*\.$/, hint);
    assert.ok(sentences.split(/[.;]\s(?=[A-Z])/).length <= 3, hint);
  }
});

// In TLS 1.3 an ECDSA scheme binds the curve; in TLS 1.2 it names only the
// hash, so the curve comes from the server's key.
test("ECDSA curve: from the scheme in TLS 1.3, from the server key in TLS 1.2", () => {
  const tls12 = (signatureSchemeName, names) => main({
    ...TLS12, keaGroupName: "P256", cipherSuite: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", signatureSchemeName,
    ...(names ? { certificates: names.map((n, i) => cert(n, i === names.length - 1)) } : {}),
  });
  const a = (m) => { const r = authenticationOf(m); return [r.level, r.value]; };

  assert.deepEqual(a(main({ ...TLS13, keaGroupName: "x25519", signatureSchemeName: "ECDSA-P256-SHA256" })),
    ["warn", "Traditional: ECDSA P-256"]);
  assert.deepEqual(a(tls12("ECDSA-P256-SHA256")), ["info", "Traditional: ECDSA"]);
  assert.match(authenticationOf(tls12("ECDSA-P256-SHA256")).hint, /names only the hash, and Firefox did not report the server's key: curve unknown/);
  assert.equal(signatureTag(tls12("ECDSA-P256-SHA256")), null);
  // A P-384 key signing with SHA-256: Firefox reports ECDSA-P256-SHA256.
  assert.deepEqual(a(tls12("ECDSA-P256-SHA256", ["ec-p384", "rsa-4096"])), ["info", "Traditional: ECDSA P-384"]);
  assert.equal(signatureTag(tls12("ECDSA-P256-SHA256", ["ec-p384", "rsa-4096"])), null);
  // A P-256 key signing with SHA-384.
  assert.deepEqual(a(tls12("ECDSA-P384-SHA384", ["ec-p256", "rsa-4096"])), ["warn", "Traditional: ECDSA P-256"]);
  assert.equal(signatureTag(tls12("ECDSA-P384-SHA384", ["ec-p256", "rsa-4096"])).text, "P-256");
});

// Record encryption is rated only in TLS 1.2. CBC is MAC-then-encrypt in
// Firefox (NSS has no encrypt-then-MAC): amber, named in the summary's hover
// text.
const KEX = "Traffic recorded today could be decrypted by a future cryptographically relevant quantum computer (harvest now, decrypt later).";
const RSA_KT = "Anyone who gets the server's RSA private key can decrypt recorded traffic, no quantum computer needed. Removed in TLS 1.3.";
const CBC_ALSO = "The records also use CBC with MAC-then-encrypt, which RFC 9325 says SHOULD NOT be used.";
const CBC = "RFC 9325 (BCP 195): CBC SHOULD NOT be used without encrypt-then-MAC (RFC 7366), which NSS, Firefox's TLS library, does not implement.";

test("record encryption: CBC in TLS 1.2", () => {
  const cbc = main({ ...TLS12, cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", keaGroupName: "x25519" });
  assert.deepEqual(confidentialityOf(cbc), { level: "warn", value: "Not post-quantum: x25519", hint: `${KEX}\n${CBC_ALSO}` });
  assert.deepEqual(aeadTag(cbc), { level: "warn", text: "MAC-then-encrypt", hint: CBC });
  // The key exchange label keeps its own reason.
  assert.equal(keyExchangeTag(cbc).hint, KEX);

  const rsa = main({ ...TLS12, cipherSuite: "TLS_RSA_WITH_AES_256_CBC_SHA" });
  assert.deepEqual(confidentialityOf(rsa), { level: "bad", value: "No forward secrecy: RSA key transport", hint: `${RSA_KT}\n${CBC_ALSO}` });
  assert.equal(aeadTag(rsa).text, "MAC-then-encrypt");
  assert.equal(keyExchangeTag(rsa).hint, RSA_KT);

  // 3DES, offered by Firefox only with RSA key transport: red already, and
  // CBC like any other.
  const des = main({ ...TLS12, cipherSuite: "TLS_RSA_WITH_3DES_EDE_CBC_SHA" });
  assert.deepEqual(confidentialityOf(des), { level: "bad", value: "No forward secrecy: RSA key transport", hint: `${RSA_KT}\n${CBC_ALSO}` });
  assert.equal(aeadTag(des).text, "MAC-then-encrypt");

  for (const cipherSuite of ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_RSA_WITH_AES_128_GCM_SHA256"]) {
    const gcm = main({ ...TLS12, cipherSuite, keaGroupName: "x25519" });
    assert.equal(aeadTag(gcm), null, cipherSuite);
    assert.equal(confidentialityOf(gcm).hint.includes("CBC"), false, cipherSuite);
  }
  // An unknown suite is not rated.
  assert.equal(aeadTag(main({ ...TLS12, cipherSuite: "TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256", keaGroupName: "x25519" })), null);
});

test("record encryption: not rated outside TLS 1.2", () => {
  // TLS 1.0 and 1.1 have only CBC suites: the protocol is the cause.
  for (const cipherSuite of ["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"]) {
    const legacy = main({ state: "secure", protocolVersion: "TLSv1", cipherSuite, keaGroupName: "P256" });
    assert.equal(confidentialityOf(legacy).hint, "TLS 1.0 and 1.1 are deprecated by RFC 8996 (2021).", cipherSuite);
    assert.equal(aeadTag(legacy), null, cipherSuite);
  }
  assert.equal(aeadTag(main({ ...TLS13, keaGroupName: "x25519" })), null);
  assert.equal(CONFIDENTIALITY_HINT, "Can the traffic be decrypted, now or later? Rated by the TLS version, the key exchange and the record encryption.");
});

// Each chain row's hover text gives the validity period in UTC and the time
// left, in whole days, at the time the view is built.
test("validity period on hover and in the report row", () => {
  const start = Date.UTC(2026, 10, 2, 10, 15, 43), end = Date.UTC(2027, 0, 31, 10, 15, 42);
  const at = (iso) => validityText({ start, end }, Date.parse(iso));
  assert.equal(at("2026-12-17T12:00:00Z"), "2026-11-02 10:15:43 to 2027-01-31 10:15:42 UTC (expires in 44 days)");
  assert.equal(at("2027-01-30T10:15:42Z"), "2026-11-02 10:15:43 to 2027-01-31 10:15:42 UTC (expires in 1 day)");
  assert.equal(at("2027-01-31T00:00:00Z"), "2026-11-02 10:15:43 to 2027-01-31 10:15:42 UTC (expires in less than a day)");
  assert.equal(at("2027-01-31T10:15:43Z"), "2026-11-02 10:15:43 to 2027-01-31 10:15:42 UTC (expired less than a day ago)");
  assert.equal(at("2027-02-03T12:00:00Z"), "2026-11-02 10:15:43 to 2027-01-31 10:15:42 UTC (expired 3 days ago)");

  const record = main({ ...TLS13, keaGroupName: "x25519", signatureSchemeName: "ECDSA-P384-SHA384" });
  record.chainKeys = [
    { role: "server", key: { type: "ec", curve: "P-384" }, signature: "ecdsa-with-SHA384", subjectName: "a.example", issuerName: "CA", selfIssued: false, builtInRoot: false, validity: { start, end } },
    { role: "root", key: { type: "rsa", bits: 4096 }, signature: "sha384WithRSAEncryption", subjectName: "Root", issuerName: "Root", selfIssued: true, builtInRoot: true, validity: null },
  ];
  const [root, server] = chainKeyRows(record, Date.parse("2026-12-17T12:00:00Z"));
  assert.equal(server.hint, "Subject CN: a.example\nIssuer CN: CA\n"
    + "Valid: 2026-11-02 10:15:43 to 2027-01-31 10:15:42 UTC (expires in 44 days)\n"
    + "Signed by the certificate above it; Firefox verified this signature.");
  assert.equal(server.validity, "2026-11-02 10:15:43 to 2027-01-31 10:15:42 UTC (expires in 44 days)");
  // Without a reported validity, no line.
  assert.equal(root.validity, undefined);
  assert.ok(!root.hint.includes("Valid:"));
});
