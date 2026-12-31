import { test } from "node:test";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { newTabState, recordResponse } from "../lib/tabstate.js";
import { buildView } from "../lib/view.js";
import { reportText } from "../lib/report.js";

const TLS13 = { state: "secure", protocolVersion: "TLSv1.3", cipherSuite: "TLS_AES_128_GCM_SHA256" };
const PQT = {
  ...TLS13, keaGroupName: "mlkem768x25519", signatureSchemeName: "ECDSA-P256-SHA256",
  hsts: false, usedEch: false,
};
const TLS12 = {
  state: "secure", protocolVersion: "TLSv1.2", keaGroupName: "P256",
  cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
};
const META = { version: "1.2.3", firefox: "145.0", time: new Date("2026-11-16T09:30:15.123Z") };

function view(rows) {
  const s = newTabState();
  for (const [type, url, info, fromCache = false] of rows) {
    recordResponse(s, { type, url, fromCache, responseHeaders: [] }, info);
  }
  return buildView(s, "https://a.example/", META.time.getTime());
}

test("report of a page with a lower-level response", () => {
  const text = reportText(view([
    ["main_frame", "https://a.example/secret/path?token=abc", PQT],
    ["image", "https://a.example/i.png", PQT, true],
    ["script", "https://b.example/t.js", TLS12],
  ]), META);
  assert.equal(text, [
    "TLSView report",
    "Page: https://a.example",
    "Time: 2026-11-16T09:30:15Z",
    "Checked with: Firefox 145.0, TLSView 1.2.3",
    "",
    "This page: TLS 1.3 · hybrid post-quantum key exchange",
    "  Confidentiality: \u2713 Post-quantum: ML-KEM hybrid",
    "    Traditional + ML-KEM (FIPS 203). Secure as long as either part is unbroken (RFC 9954).",
    "  Authentication: ! Traditional: ECDSA P-256",
    "    NIST deprecates elliptic curves smaller than 384 bits, including P-256, and recommends migrating off them now.",
    "    As an interim precaution, BSI recommends replacing elliptic curves with a 256-bit key length by curves of at least 384 bits.",
    "  Connection",
    "    Protocol: TLS 1.3",
    "    Cipher suite: TLS_AES_128_GCM_SHA256",
    "    Encryption: AES-128-GCM",
    "    AEAD: Yes",
    "  Key exchange",
    "    Group: X25519MLKEM768 (Firefox name: mlkem768x25519)",
    "    Components: X25519 + ML-KEM-768",
    "    Forward secrecy: Yes",
    "  Authentication",
    "    Signature scheme: ecdsa_secp256r1_sha256 (Firefox name: ECDSA-P256-SHA256)",
    "    Algorithm: ECDSA, P-256, SHA-256",
    "    Certificate: Verified by Firefox",
    "      Chain: not reported",
    "  Extensions and headers",
    "    ECH: Not used",
    "    HSTS: No",
    "",
    "Warnings:",
    "  - some responses in this tab used a lower level than the page: TLS 1.2",
    "",
    "TLS setups in this tab: 2 origins · 3 responses (1 from cache)",
    "",
    "  TLS 1.2 · secp256r1",
    "    Cipher suite: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "    1 origin · 1 response",
    "      https://b.example  1",
    "",
    "  TLS 1.3 · X25519MLKEM768 · hybrid post-quantum",
    "    Cipher suite: TLS_AES_128_GCM_SHA256",
    "    1 origin · 2 responses (1 from cache)",
    "      https://a.example  2",
    "",
    "The level rates the key exchange. Certificates are verified by Firefox, not by TLSView.",
    "A response from cache shows the connection that originally fetched it.",
  ].join("\n"));
});

test("report contains origins only, never paths or queries", () => {
  const text = reportText(view([["main_frame", "https://a.example/secret/path?token=abc", PQT]]), META);
  for (const secret of ["secret", "token", "abc", "?"]) assert.ok(!text.includes(secret), secret);
  assert.ok(!text.includes("Warnings:"));
});

test("report without a Firefox version, with certificate overrides", () => {
  const text = reportText(
    view([["main_frame", "https://a.example/", { ...PQT, isUntrusted: true }]]),
    { ...META, firefox: null },
  );
  assert.match(text, /^Checked with: TLSView 1\.2\.3$/m);
  assert.match(text, /^ {4}Certificate: Error overridden: not trusted$/m);
  assert.match(text, /^ {4}1 with an overridden certificate error$/m);
});

test("report lists notes", () => {
  const text = reportText(view([["main_frame", "https://a.example/", {
    ...PQT,
    certificates: [{ subject: "CN=a.example", isBuiltInRoot: false }, { subject: "CN=Contoso Root CA", isBuiltInRoot: false }],
  }]]), META);
  assert.match(text, /^ {4}Certificate: Verified by Firefox, through a root added to this computer: Contoso Root CA$/m);
  assert.match(text, /^Notes:\n {2}- The certificate chains to a root added to this computer/m);
});

// Certificate names are shown in the popup's explanations only: in a
// private PKI they can identify the organisation, so the report leaves them
// out.
test("report: chain without certificate names", () => {
  const certs = JSON.parse(readFileSync(new URL("./fixtures/certs.json", import.meta.url), "utf8"));
  const der = (name) => [...Buffer.from(certs[name], "base64")];
  const certificates = [
    { subject: "CN=intranet.contoso.example", issuer: "CN=Contoso Issuing CA", rawDER: der("ec-p384"), isBuiltInRoot: false },
    { subject: "CN=Contoso Issuing CA", issuer: "CN=Contoso Root CA", rawDER: der("ec-p256"), isBuiltInRoot: false },
    { subject: "CN=Contoso Root CA", issuer: "CN=Contoso Root CA", rawDER: der("rsa-4096"), isBuiltInRoot: true },
  ];
  const text = reportText(view([["main_frame", "https://a.example/", { ...PQT, certificates }]]), META);
  assert.match(text, /\n {6}Root: RSA 4096, built into Firefox; signed with Ed25519\n {6}Intermediate: EC P-256; signed with Ed25519\n {6}Server: EC P-384; signed with Ed25519\n/);
  assert.doesNotMatch(text, /Contoso|Subject CN|Issuer CN/);
});

// Only the summary rates: section titles and rows are plain.
test("report: details without ratings", () => {
  const text = reportText(view([["main_frame", "https://a.example/", { ...TLS13, keaGroupName: "x25519", signatureSchemeName: "RSA-PSS-SHA256" }]]), META);
  assert.match(text, /\n {2}Key exchange\n {4}Group: x25519\n/);
  assert.doesNotMatch(text, /\[[!\u2715\u2713]/);
});


// CBC is named in the Confidentiality reason, not marked on its rows.
test("report: CBC", () => {
  const text = reportText(view([["main_frame", "https://a.example/", { ...TLS12, cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" }]]), META);
  assert.match(text, /\n {4}Encryption: AES-128-CBC \+ HMAC-SHA1\n {4}AEAD: No\n/);
  assert.match(text, /\n {4}The records also use CBC with MAC-then-encrypt, which RFC 9325 says SHOULD NOT be used\.\n/);
});


// The validity period and time left follow each certificate, as in the explanation.
test("report: validity of the chain's certificates", () => {
  const certs = JSON.parse(readFileSync(new URL("./fixtures/certs.json", import.meta.url), "utf8"));
  const der = (name) => [...Buffer.from(certs[name], "base64")];
  const validity = { start: Date.UTC(2026, 10, 2, 10, 15, 43), end: Date.UTC(2027, 0, 31, 10, 15, 42) };
  const certificates = [
    { subject: "CN=a.example", issuer: "CN=CA", rawDER: der("ec-p384"), isBuiltInRoot: false, validity },
    { subject: "CN=Root", issuer: "CN=Root", rawDER: der("rsa-4096"), isBuiltInRoot: true, validity: { start: 0, end: 0 } },
  ];
  const text = reportText(view([["main_frame", "https://a.example/", { ...PQT, certificates }]]), META);
  // META.time is 2026-11-16T09:30:15Z: 76 whole days before notAfter.
  assert.match(text, /\n {6}Root: RSA 4096, built into Firefox; signed with Ed25519\n {6}Server: EC P-384; signed with Ed25519; valid 2026-11-02 10:15:43 to 2027-01-31 10:15:42 UTC \(expires in 76 days\)\n/);
});

test("report: certificate transparency", () => {
  const text = reportText(view([["main_frame", "https://a.example/", { ...PQT, certificateTransparencyStatus: "policy_compliant" }]]), META);
  assert.match(text, /\n {4}Certificate: Verified by Firefox\n {6}Chain: not reported\n {4}CT: Compliant\n/);
});
