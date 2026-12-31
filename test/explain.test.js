import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { explanationBlocks } from "../lib/explain.js";
import { newTabState, recordResponse } from "../lib/tabstate.js";
import { buildView } from "../lib/view.js";

const CERTS = JSON.parse(readFileSync(new URL("./fixtures/certs.json", import.meta.url)));
const der = (name) => [...Buffer.from(CERTS[name], "base64")];

test("explanation: reason first, then the headed blocks in order", () => {
  const text = [
    "Firefox name: ECDSA-P256-SHA256",
    "NIST deprecates elliptic curves smaller than 384 bits, including P-256, and recommends migrating off them now.",
    "ECDSA (FIPS 186-5) with SHA-256; in TLS 1.3 this scheme also requires a P-256 key.",
    "P-256: 128-bit classical security (NIST SP 800-57); not quantum-safe.",
    "NIST signing: deprecated through December 31, 2027; disallowed from January 1, 2028.",
    "NIST verifying: deprecated through December 31, 2027; legacy use from January 1, 2028.",
  ].join("\n");
  assert.deepEqual(explanationBlocks(text), [
    { title: null, items: [
      { text: "NIST deprecates elliptic curves smaller than 384 bits, including P-256, and recommends migrating off them now." },
      { text: "ECDSA (FIPS 186-5) with SHA-256; in TLS 1.3 this scheme also requires a P-256 key." },
    ] },
    { title: "Security", items: [{ text: "P-256: 128-bit classical security (NIST SP 800-57); not quantum-safe." }] },
    { title: "NIST transition status", items: [
      { label: "Signing", text: "deprecated through December 31, 2027; disallowed from January 1, 2028." },
      { label: "Verifying", text: "deprecated through December 31, 2027; legacy use from January 1, 2028." },
    ] },
    { title: "Firefox name", items: [{ text: "ECDSA-P256-SHA256" }] },
  ]);
});

test("explanation: NIST lines, sizes, certificate and cipher suite parts", () => {
  const blocks = (lines) => explanationBlocks(lines.join("\n"));
  assert.deepEqual(blocks(["NIST: ML-KEM is acceptable for all uses.", "NIST SHA-1 signing: disallowed.", "NIST new key establishment: disallowed."]), [
    { title: "NIST transition status", items: [
      { text: "ML-KEM is acceptable for all uses." },
      { label: "SHA-1 signing", text: "disallowed." },
      { label: "New key establishment", text: "disallowed." },
    ] },
  ]);
  assert.deepEqual(blocks(["Shared secret: 32-byte ML-KEM-1024 secret.", "1952-byte public key, 3309-byte signature."]), [
    { title: "Sizes", items: [{ label: "Shared secret", text: "32-byte ML-KEM-1024 secret." }, { text: "1952-byte public key, 3309-byte signature." }] },
  ]);
  assert.deepEqual(blocks(["Signed by the certificate above it; Firefox verified this signature.", "Subject CN: a.example", "Valid: 2026-01-01 00:00:00 to 2027-01-01 00:00:00 UTC (expires in 1 day)"]), [
    { title: "Certificate", items: [
      { text: "Signed by the certificate above it; Firefox verified this signature." },
      { label: "Subject CN", text: "a.example" },
      { label: "Valid", text: "2026-01-01 00:00:00 to 2027-01-01 00:00:00 UTC (expires in 1 day)" },
    ] },
  ]);
  assert.deepEqual(blocks(["Key exchange: ECDHE.", "Authentication: RSA signature.", "Record protection: AES-128-CBC + HMAC-SHA1.", "Key derivation: PRF with SHA-256."]), [
    { title: null, items: [
      { label: "Key exchange", text: "ECDHE." },
      { label: "Authentication", text: "RSA signature." },
      { label: "Record protection", text: "AES-128-CBC + HMAC-SHA1." },
      { label: "Key derivation", text: "PRF with SHA-256." },
    ] },
  ]);
  assert.deepEqual(explanationBlocks(""), []);
  assert.deepEqual(explanationBlocks(undefined), []);
});

// Every line of every explanation the view gives is shown once, its text
// unchanged after the label.
test("explanation: no line is lost", () => {
  const TLS13 = { state: "secure", protocolVersion: "TLSv1.3", cipherSuite: "TLS_AES_128_GCM_SHA256", hsts: true, usedEch: false };
  const chain = [
    { subject: "CN=a.example", issuer: "CN=CA", rawDER: der("ec-p256"), isBuiltInRoot: false, validity: { start: 0, end: 2e12 } },
    { subject: "CN=CA", issuer: "CN=Root", rawDER: der("rsa-2048"), isBuiltInRoot: false, validity: { start: 0, end: 2e12 } },
    { subject: "CN=Root", issuer: "CN=Root", rawDER: der("ml-dsa-65"), isBuiltInRoot: true, validity: { start: 0, end: 2e12 } },
  ];
  const infos = [
    { ...TLS13, keaGroupName: "mlkem768x25519", signatureSchemeName: "ECDSA-P256-SHA256", certificates: chain, certificateTransparencyStatus: "policy_compliant" },
    { ...TLS13, keaGroupName: "mlkem1024", signatureSchemeName: "ML-DSA-65" },
    { ...TLS13, keaGroupName: "P256", signatureSchemeName: "RSA-PKCS1-SHA1" },
    { ...TLS13, keaGroupName: "secp256r1mlkem768", signatureSchemeName: "ED25519", usedDelegatedCredentials: true },
    { state: "secure", protocolVersion: "TLSv1.2", keaGroupName: null, cipherSuite: "TLS_RSA_WITH_AES_128_CBC_SHA" },
    { state: "secure", protocolVersion: "TLSv1.2", keaGroupName: "ffdhe2048", cipherSuite: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", signatureSchemeName: "RSA-PSS-SHA256" },
  ];
  let checked = 0;
  for (const info of infos) {
    const s = newTabState();
    recordResponse(s, { type: "main_frame", url: "https://a.example/", fromCache: false, responseHeaders: [], statusLine: "HTTP/2.0 200 OK" }, info);
    const { page } = buildView(s, "https://a.example/", 1e12);
    const texts = [
      ...page.summary.map((item) => item.hint),
      ...page.sections.flatMap((section) => section.rows.map((row) => [row.hint, row.firefox && `Firefox name: ${row.firefox}`].filter(Boolean).join("\n"))),
    ];
    for (const text of texts) {
      const lines = text.split("\n").filter(Boolean);
      const items = explanationBlocks(text).flatMap((block) => block.items);
      assert.equal(items.length, lines.length, text);
      const rest = [...lines];
      for (const item of items) {
        const i = rest.findIndex((line) => line.toLowerCase().endsWith(item.text.toLowerCase())
          && (!item.label || line.toLowerCase().includes(item.label.toLowerCase())));
        assert.notEqual(i, -1, `${item.label ?? ""} ${item.text}`);
        rest.splice(i, 1);
        checked++;
      }
    }
  }
  assert.ok(checked > 100, String(checked));
});
