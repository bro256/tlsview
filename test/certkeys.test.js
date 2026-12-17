import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { keyOf, chainKeysOf, keyLabel, isPostQuantumKey, signatureOf } from "../lib/certkeys.js";

// One certificate per key type, made by test/fixtures/make-certs.py and
// checked with "openssl x509 -text". Firefox gives rawDER as an array of
// numbers; keyOf() accepts that or a typed array.
const CERTS = JSON.parse(readFileSync(new URL("./fixtures/certs.json", import.meta.url)));
const der = (name) => [...Buffer.from(CERTS[name], "base64")];

test("reads the key type of each certificate", () => {
  const expected = {
    "ec-p256": { type: "ec", curve: "P-256" },
    "ec-p384": { type: "ec", curve: "P-384" },
    "ec-p521": { type: "ec", curve: "P-521" },
    "ec-secp256k1": { type: "ec", curve: null },
    "rsa-2048": { type: "rsa", bits: 2048 },
    "rsa-3072": { type: "rsa", bits: 3072 },
    "rsa-4096": { type: "rsa", bits: 4096 },
    "rsa-pss-2048": { type: "rsa", bits: 2048 },
    "ed25519": { type: "Ed25519" },
    "ed448": { type: "Ed448" },
    "x25519": { type: "unknown", oid: "1.3.101.110" },
    "ml-dsa-44": { type: "ML-DSA-44" },
    "ml-dsa-65": { type: "ML-DSA-65" },
    "ml-dsa-87": { type: "ML-DSA-87" },
  };
  for (const [name, key] of Object.entries(expected)) assert.deepEqual(keyOf(der(name)), key, name);
  assert.deepEqual(keyOf(Uint8Array.from(der("ec-p384"))), { type: "ec", curve: "P-384" });
});

test("anything that is not a well-formed certificate gives unknown, never an error", () => {
  const unreadable = { type: "unknown", oid: null };
  const good = der("rsa-2048");
  assert.deepEqual(keyOf([]), unreadable);
  assert.deepEqual(keyOf([0x30]), unreadable);
  assert.deepEqual(keyOf([0x04, 0x00]), unreadable);
  assert.deepEqual(keyOf(good.slice(0, good.length - 300)), unreadable); // truncated
  assert.deepEqual(keyOf(good.slice(0, 200)), unreadable);
  assert.deepEqual(keyOf([0x30, 0x84, 0xff, 0xff, 0xff, 0xff]), unreadable); // length past the end
  assert.deepEqual(keyOf([0x30, 0x81, 0x05, 1, 2, 3, 4, 5]), unreadable);   // non-minimal length
  assert.deepEqual(keyOf(undefined), unreadable);
  assert.deepEqual(keyOf("not bytes"), unreadable);
  // Every truncation of a real certificate is handled.
  const p256 = der("ec-p256");
  for (let n = 0; n < p256.length; n++) assert.equal(keyOf(p256.slice(0, n)).type, "unknown", String(n));
});

test("labels", () => {
  assert.equal(keyLabel({ type: "ec", curve: "P-256" }), "EC P-256");
  assert.equal(keyLabel({ type: "ec", curve: null }), "EC, other curve");
  assert.equal(keyLabel({ type: "rsa", bits: 4096 }), "RSA 4096");
  assert.equal(keyLabel({ type: "ML-DSA-65" }), "ML-DSA-65");
  assert.equal(keyLabel({ type: "Ed25519" }), "Ed25519");
  assert.equal(keyLabel({ type: "unknown", oid: "1.3.101.110" }), "Unknown key type (1.3.101.110)");
  assert.equal(keyLabel({ type: "unknown", oid: null }), "Could not be read");
  assert.equal(isPostQuantumKey({ type: "ML-DSA-87" }), true);
  assert.equal(isPostQuantumKey({ type: "ec", curve: "P-384" }), false);
});

const cert = (name, isBuiltInRoot = false) => ({ subject: "CN=x", rawDER: der(name), isBuiltInRoot });

test("chain roles, from server to root", () => {
  const chain = chainKeysOf({ certificates: [cert("ec-p384"), cert("ec-p256"), cert("rsa-4096", true)] });
  assert.deepEqual(chain, [
    { role: "server", key: { type: "ec", curve: "P-384" }, signature: "Ed25519", subjectName: "x", issuerName: null, selfIssued: false, builtInRoot: false, validity: null },
    { role: "intermediate", key: { type: "ec", curve: "P-256" }, signature: "Ed25519", subjectName: "x", issuerName: null, selfIssued: false, builtInRoot: false, validity: null },
    { role: "root", key: { type: "rsa", bits: 4096 }, signature: "Ed25519", subjectName: "x", issuerName: null, selfIssued: false, builtInRoot: true, validity: null },
  ]);
  assert.deepEqual(chainKeysOf({ certificates: [cert("ec-p256"), cert("ec-p384")] }).map((c) => c.role),
    ["server", "root"]);
  // Only the keys and signature algorithms are kept, never the certificates.
  assert.ok(!JSON.stringify(chain).includes("rawDER"));
});

// Firefox reports notBefore and notAfter in milliseconds, 0 when missing.
test("validity period of each certificate", () => {
  const validity = { start: Date.UTC(2026, 10, 2, 10, 15, 43), end: Date.UTC(2027, 0, 31, 10, 15, 42) };
  const [server] = chainKeysOf({ certificates: [{ ...cert("ec-p256"), validity }, cert("rsa-4096", true)] });
  assert.deepEqual(server.validity, validity);
  for (const bad of [{ start: 0, end: 0 }, { start: 1 }, {}, null]) {
    assert.equal(chainKeysOf({ certificates: [{ ...cert("ec-p256"), validity: bad }, cert("rsa-4096", true)] })[0].validity, null);
  }
});

test("no verified chain: no chain keys", () => {
  const two = [cert("ec-p256"), cert("rsa-4096", true)];
  assert.equal(chainKeysOf({ certificates: [cert("ec-p256")] }), null);
  assert.equal(chainKeysOf({}), null);
  assert.equal(chainKeysOf({ certificates: [{ subject: "CN=x" }, cert("rsa-4096", true)] }), null);
  for (const flag of ["isUntrusted", "isDomainMismatch", "isNotValidAtThisTime"]) {
    assert.equal(chainKeysOf({ certificates: two, [flag]: true }), null, flag);
  }
});

// The algorithm each certificate was signed with, from its outer
// signatureAlgorithm: names as in RFC 3279, RFC 4055, RFC 5758, RFC 8410 and
// RFC 9881; the fixtures were checked with "openssl x509 -text".
test("signature algorithm of a certificate", () => {
  const sig = (name) => signatureOf(cert(name).rawDER);
  assert.equal(sig("ec-p256"), "Ed25519");
  assert.equal(sig("sig-sha256-rsa"), "sha256WithRSAEncryption");
  assert.equal(sig("sig-sha384-rsa"), "sha384WithRSAEncryption");
  assert.equal(sig("sig-sha1-rsa"), "sha1WithRSAEncryption");
  assert.equal(sig("sig-ecdsa-sha256"), "ecdsa-with-SHA256");
  assert.equal(sig("sig-ecdsa-sha384"), "ecdsa-with-SHA384");
  assert.equal(sig("sig-ed448"), "Ed448");
  assert.equal(sig("sig-ml-dsa-65"), "ML-DSA-65");
  // RSASSA-PSS: the hash is in the parameters, SHA-1 when absent (RFC 4055).
  assert.equal(sig("sig-pss-sha256"), "RSASSA-PSS with SHA-256");
  assert.equal(sig("sig-pss-defaults"), "RSASSA-PSS with SHA-1");
  assert.equal(sig("sig-unknown"), "unknown (1.2.3.4)");
  // Never an error: null when the certificate cannot be read.
  for (const bad of [[], [0x30], [0x30, 0x03, 0x02, 0x01, 0x00], Array.from(cert("sig-ml-dsa-65").rawDER).slice(0, 40)]) {
    assert.equal(signatureOf(bad), null);
  }
});

// The subject's and issuer's common names, as Firefox reports the names.
test("chain names: common names and self-issued roots", () => {
  const named = (name, subject, issuer, isBuiltInRoot = false) => ({ ...cert(name, isBuiltInRoot), subject, issuer });
  const chain = chainKeysOf({ certificates: [
    named("ec-p384", "CN=shop.example.com", "CN=R11,O=Let's Encrypt,C=US"),
    named("ec-p256", "CN=R11,O=Let's Encrypt,C=US", "CN=ISRG Root X1,O=Internet Security Research Group,C=US"),
    named("rsa-4096", "CN=ISRG Root X1,O=Internet Security Research Group,C=US", "CN=ISRG Root X1,O=Internet Security Research Group,C=US", true),
  ] });
  assert.deepEqual(chain.map((c) => [c.subjectName, c.issuerName, c.selfIssued]), [
    ["shop.example.com", "R11", false],
    ["R11", "ISRG Root X1", false],
    ["ISRG Root X1", "ISRG Root X1", true],
  ]);
  // No CN, a quoted CN, and a CN with a control character.
  const odd = chainKeysOf({ certificates: [
    named("ec-p384", "", 'CN="Contoso, Issuing CA",O=Contoso'),
    named("ec-p256", 'CN="Contoso, Issuing CA",O=Contoso', "CN=Contoso\u0007Root"),
  ] });
  assert.deepEqual(odd.map((c) => [c.subjectName, c.issuerName]), [[null, "Contoso, Issuing CA"], ["Contoso, Issuing CA", "Contoso Root"]]);
  // Same common name but different names: not self-issued.
  assert.equal(chainKeysOf({ certificates: [named("ec-p384", "CN=A", "CN=B"), named("rsa-4096", "CN=B,O=One", "CN=B,O=Two", true)] })[1].selfIssued, false);
});
