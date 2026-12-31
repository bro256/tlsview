import { test } from "node:test";
import assert from "node:assert/strict";
import { newTabState, recordResponse } from "../lib/tabstate.js";
import { buildView, protocolLabel, referenceLabel, plural, keyExchangeComponents, signatureAlgorithm } from "../lib/view.js";
import { classifyGroup } from "../lib/classify.js";
import { GROUPS } from "../lib/groups.js";
import * as assess from "../lib/assess.js";

const TLS13 = { state: "secure", protocolVersion: "TLSv1.3", cipherSuite: "TLS_AES_128_GCM_SHA256" };
const PQT = {
  ...TLS13, keaGroupName: "mlkem768x25519", signatureSchemeName: "ECDSA-P256-SHA256",
  hsts: true, usedEch: false,
};
const PURE = { ...TLS13, keaGroupName: "mlkem1024" };
const TRAD13 = { ...TLS13, keaGroupName: "x25519", signatureSchemeName: "RSA-PSS-SHA256" };
const NO_GROUP = { ...TLS13, keaGroupName: null };
const TLS12 = {
  state: "secure", protocolVersion: "TLSv1.2", keaGroupName: "P256",
  cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
};
const INSECURE = { state: "insecure" };

// All rows of the page section, in order, across its sub-sections, as
// [term, value].
const rows = (v) => v.page.sections.flatMap((section) => section.rows.map(({ term, value }) => [term, value]));
const rowOf = (v, term) => v.page.sections.flatMap((s) => s.rows).find((r) => r.term === term);
const termsAndValues = (sections) => sections.map((s) => ({ ...s, rows: s.rows.map(({ term, value }) => [term, value]) }));

function tab(rows) {
  const s = newTabState();
  for (const [type, url, info, fromCache = false, responseHeaders = [], statusLine] of rows) {
    recordResponse(s, { type, url, fromCache, responseHeaders, statusLine }, info);
  }
  return s;
}

test("pages that cannot be inspected", () => {
  for (const url of [undefined, "about:addons", "file:///C:/x.html", "moz-extension://abc/popup.html"]) {
    assert.equal(buildView(null, url).status, "not-inspectable", String(url));
  }
});

test("restricted Mozilla sites", () => {
  const v = buildView(tab([["main_frame", "https://a.example/", PQT]]), "https://addons.mozilla.org/en-US/firefox/");
  assert.equal(v.status, "restricted");
  assert.equal(v.origin, "https://addons.mozilla.org");
  assert.equal(v.message, "Firefox does not let extensions inspect this site.");
});

test("page not seen: no record, no main frame, or a record of another origin", () => {
  assert.equal(buildView(null, "https://a.example/").status, "not-seen");
  assert.equal(buildView(tab([["image", "https://a.example/i.png", PQT]]), "https://a.example/").status, "not-seen");
  const other = tab([["main_frame", "https://a.example/", PQT]]);
  const v = buildView(other, "https://b.example/page");
  assert.equal(v.status, "not-seen");
  assert.equal(v.origin, "https://b.example");
  assert.equal(v.hint, "Reload the page to check it.");
});

test("page section for a hybrid post-quantum page", () => {
  const v = buildView(tab([["main_frame", "https://a.example/", PQT]]), "https://a.example/page?x=1");
  assert.equal(v.status, "ok");
  assert.equal(v.origin, "https://a.example");
  assert.equal(v.page.icon, "icons/step-pqt.svg");
  assert.equal(v.page.level, "tls13-hybrid");
  assert.equal(v.page.headline, "TLS 1.3 · hybrid post-quantum key exchange");
  assert.deepEqual(v.page.summary.map((s) => [s.title, s.level, s.value]), [
    ["Confidentiality", "good", "Post-quantum: ML-KEM hybrid"],
    ["Authentication", "warn", "Traditional: ECDSA P-256"],
  ]);
  assert.equal(v.page.summary[0].titleHint, assess.CONFIDENTIALITY_HINT);
  // Only the summary rates; a P-256 signature's reason starts the
  // Algorithm row's explanation.
  assert.ok(v.page.sections.every((x) => Object.keys(x).join() === "title,rows"));
  const signatureAlgorithmRow = v.page.sections.find((x) => x.title === "Authentication").rows.find((r) => r.term === "Algorithm");
  assert.ok(signatureAlgorithmRow.hint.startsWith(`${v.page.summary[1].hint}\n`));
  assert.deepEqual(termsAndValues(v.page.sections), [
    { title: "Connection", rows: [
      ["Protocol", "TLS 1.3"],
      ["Cipher suite", "TLS_AES_128_GCM_SHA256"],
      ["Encryption", "AES-128-GCM"],
      ["AEAD", "Yes"],
    ] },
    { title: "Key exchange", rows: [
      ["Group", "X25519MLKEM768"],
      ["Components", "X25519 + ML-KEM-768"],
      ["Forward secrecy", "Yes"],
    ] },
    { title: "Authentication", rows: [
      ["Signature scheme", "ecdsa_secp256r1_sha256"],
      ["Algorithm", "ECDSA, P-256, SHA-256"],
      ["Certificate", "Verified by Firefox"],
      ["Chain", "not reported"],
    ] },
    { title: "Extensions and headers", rows: [
      ["ECH", "Not used"],
      ["HSTS", "Yes, known to Firefox"],
    ] },
  ]);
  assert.deepEqual(v.warnings, []);
});

// Headline and key exchange type for every kind of page.
test("headline and key exchange type per step", () => {
  const cases = [
    [PURE, "TLS 1.3 · pure post-quantum key exchange", ["Algorithm", "ML-KEM-1024"]],
    [TRAD13, "TLS 1.3 · traditional key exchange (not post-quantum)", ["Algorithm", "ECDHE, X25519"]],
    [TLS12, "TLS 1.2 · traditional key exchange (not post-quantum)", ["Algorithm", "ECDHE, P-256"]],
    [{ ...TLS12, keaGroupName: "custom" }, "TLS 1.2 · traditional key exchange (not post-quantum)",
      ["Algorithm", "DHE, custom prime"]],
    [{ ...TLS12, keaGroupName: "FF 2048" }, "TLS 1.2 · traditional key exchange (not post-quantum)",
      ["Algorithm", "DHE, FFDHE-2048"]],
    [{ state: "secure", protocolVersion: "TLSv1", keaGroupName: "P256" }, "TLS 1.0 · deprecated protocol",
      ["Algorithm", "ECDHE, P-256"]],
    [{ ...TLS12, keaGroupName: null, cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256" },
      "TLS 1.2 · traditional key exchange (not post-quantum)", undefined],
    [NO_GROUP, "Key exchange not determined", undefined],
  ];
  for (const [info, expectedHeadline, expectedRow] of cases) {
    const v = buildView(tab([["main_frame", "https://a.example/", info]]), "https://a.example/");
    assert.equal(v.page.headline, expectedHeadline, JSON.stringify(info));
    // The row after "Key exchange", unless that is already "Forward secrecy".
    const second = v.page.sections.find((x) => x.title === "Key exchange").rows[1];
    const got = second.term === "Forward secrecy" ? undefined : [second.term, second.value];
    assert.deepEqual(got, expectedRow, JSON.stringify(info));
  }
});

test("key exchange shows one name when IANA and Firefox names are equal", () => {
  const v = buildView(tab([["main_frame", "https://a.example/", TRAD13]]), "https://a.example/");
  assert.deepEqual(rows(v)[4], ["Group", "x25519"]);
});

test("key exchange shows the reported name when the registry does not know it", () => {
  const v = buildView(tab([["main_frame", "https://a.example/", { ...TLS13, keaGroupName: "unknown group" }]]),
    "https://a.example/");
  assert.deepEqual(rows(v)[4], ["Group", "unknown group"]);
});

test("page section for plain HTTP and for an unknown key exchange", () => {
  const http = buildView(tab([["main_frame", "http://a.example/", INSECURE]]), "http://a.example/");
  assert.equal(http.page.headline, "No HTTPS: loaded over plain HTTP, without TLS");
  assert.deepEqual(http.page.sections, []);

  const unknown = buildView(tab([["main_frame", "https://a.example/", NO_GROUP]]), "https://a.example/");
  assert.equal(unknown.page.icon, "icons/step-unknown.svg");
  assert.deepEqual(rows(unknown).map((r) => r[0]), ["Protocol", "Cipher suite", "Encryption", "AEAD", "Group", "Forward secrecy", "Signature scheme", "Certificate", "Chain", "ECH", "HSTS"]);
  assert.deepEqual(rows(unknown)[4], ["Group", "not reported"]);
  assert.deepEqual(rows(unknown)[5], ["Forward secrecy", "not determined"]);
});

test("setups are listed lowest first with counts and origins", () => {
  const v = buildView(tab([
    ["main_frame", "https://a.example/", PQT],
    ["image", "https://a.example/i.png?v=2", PQT, true],
    ["script", "https://tracker.example/t.js", TLS12],
  ]), "https://a.example/");
  assert.equal(v.responses, 3);
  assert.equal(v.fromCache, 1);
  assert.deepEqual(v.setups.map((s) => s.title), ["TLS 1.2 · secp256r1", "TLS 1.3 · X25519MLKEM768 · hybrid post-quantum"]);
  const pqt = v.setups[1];
  assert.equal(pqt.icon, "icons/step-pqt.svg");
  assert.equal(pqt.cipherSuite, "TLS_AES_128_GCM_SHA256");
  assert.equal(pqt.count, 2);
  assert.equal(pqt.fromCache, 1);
  assert.deepEqual(pqt.origins, [{ name: "https://a.example", count: 2 }]);
  assert.equal(pqt.unlisted, 0);
  assert.equal(v.origins, 2);
  assert.equal(v.originsMore, false);
});

test("warnings without the 'Warning:' prefix", () => {
  const v = buildView(tab([
    ["main_frame", "https://a.example/", PQT],
    ["script", "https://b.example/x.js", TLS12],
    ["image", "https://c.example/i.png", NO_GROUP],
  ]), "https://a.example/");
  assert.deepEqual(v.warnings, [
    "some responses in this tab used a lower level than the page: TLS 1.2",
    "some responses in this tab could not be checked",
  ]);
});

test("labels", () => {
  assert.equal(protocolLabel("TLSv1"), "TLS 1.0");
  assert.equal(protocolLabel("TLSv1.3"), "TLS 1.3");
  assert.equal(protocolLabel("unknown"), "unknown");
  assert.equal(protocolLabel(null), "not reported");
  assert.equal(referenceLabel("[RFC 9846]; [RFC 8422]"), "RFC 9846; RFC 8422");
  assert.equal(referenceLabel("[RFC-ietf-tls-mlkem-10]"), "draft-ietf-tls-mlkem (approved, not yet an RFC)");
  assert.equal(referenceLabel("[draft-yang-tls-hybrid-sm2-mlkem-03]"), "draft-yang-tls-hybrid-sm2-mlkem-03");
  assert.equal(plural(1, "response"), "1 response");
  assert.equal(plural(2, "origin"), "2 origins");
});

test("HSTS row", () => {
  const sts = [{ name: "strict-transport-security", value: "max-age=31536000; includeSubDomains; preload" }];
  const sent = buildView(tab([["main_frame", "https://a.example/", { ...TRAD13, hsts: false }, false, sts]]), "https://a.example/");
  const row = (v, term) => rows(v).find(([t]) => t === term)[1];
  assert.equal(row(sent, "HSTS"), "Yes, 365 days, includes subdomains");
  const none = buildView(tab([["main_frame", "https://a.example/", { ...TRAD13, hsts: false }]]), "https://a.example/");
  assert.equal(row(none, "HSTS"), "No");
  // Firefox ignores HSTS headers from IP addresses.
  for (const origin of ["https://192.0.2.1/", "https://[2001:db8::1]/"]) {
    const ip = buildView(tab([["main_frame", origin, { ...TRAD13, hsts: false }, false, sts]]), origin);
    assert.equal(row(ip, "HSTS"), "No: ignored for an IP address", origin);
  }
});

test("ECH row: explanation", () => {
  const hintOf = (usedEch) => buildView(tab([["main_frame", "https://a.example/", { ...TRAD13, usedEch }]]), "https://a.example/")
    .page.sections.flatMap((x) => x.rows).find((r) => r.term === "ECH").hint;
  assert.match(hintOf(true), /^The server name was sent encrypted \(RFC 9849\)/);
  assert.equal(hintOf(false), "The server name was sent unencrypted.\n"
    + "Firefox found no ECH configuration for the site (DNS HTTPS record, RFC 9460), ECH is off in Firefox, or the server did not accept it.");
  assert.equal(hintOf(null), undefined);
});

test("ECH row", () => {
  const row = (info) => buildView(tab([["main_frame", "https://a.example/", info]]), "https://a.example/")
    .page.sections.flatMap((x) => x.rows).find((r) => r.term === "ECH").value;
  assert.equal(row({ ...TRAD13, usedEch: true }), "Used");
  assert.equal(row({ ...TRAD13, usedEch: false }), "Not used");
  assert.equal(row(TRAD13), "not reported");
});

test("RSA key transport: key exchange row", () => {
  const info = { state: "secure", protocolVersion: "TLSv1.2", cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256" };
  const v = buildView(tab([["main_frame", "https://a.example/", info]]), "https://a.example/");
  assert.deepEqual(rows(v).slice(0, 6), [
    ["Protocol", "TLS 1.2"],
    ["Cipher suite", "TLS_RSA_WITH_AES_128_GCM_SHA256"],
    ["Encryption", "AES-128-GCM"],
    ["AEAD", "Yes"],
    ["Group", "None: RSA key transport uses no group"],
    ["Forward secrecy", "No"],
  ]);
});

// The details describe; reasons that are not in a value come first in its
// explanation.
test("findings in the details: explanations", () => {
  const view = (info) => buildView(tab([["main_frame", "https://a.example/", info]]), "https://a.example/").page;
  const legacy = view({ state: "secure", protocolVersion: "TLSv1", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", keaGroupName: "P256", signatureSchemeName: "RSA-PKCS1-SHA1MD5" });
  const signatureAlgorithmRow = legacy.sections.find((x) => x.title === "Authentication").rows.find((r) => r.term === "Algorithm");
  assert.equal(signatureAlgorithmRow.hint,
    "The MD5 and SHA-1 signature of TLS 1.0 and 1.1, protocols deprecated by RFC 8996 (2021).\n"
    + "The RSA signature of TLS 1.0 and 1.1: PKCS #1 v1.5 over the concatenated MD5 and SHA-1 hashes, without a DigestInfo (RFC 4346).");
  const exception = view({ ...TRAD13, isUntrusted: true });
  assert.equal(rowOf({ page: exception }, "Certificate").hint,
    "Firefox could not verify the certificate and an exception was added: the server is not verified.");
  assert.equal(rowOf({ page: view(TRAD13) }, "Certificate").hint, undefined);
  // The chain is indented under Certificate.
  assert.equal(rowOf({ page: exception }, "Chain").sub, true);
});


const CERT_OK = ["Certificate", "Verified by Firefox"];
const CHAIN_NOT_REPORTED = ["Chain", "not reported"];

test("signature scheme: IANA name, Firefox name and type", () => {
  const auth = (info) => buildView(tab([["main_frame", "https://a.example/", info]]), "https://a.example/")
    .page.sections.find((x) => x.title === "Authentication").rows
    .map(({ term, value }) => [term, value]);
  assert.deepEqual(auth({ ...TRAD13, signatureSchemeName: "ML-DSA-65" }), [
    ["Signature scheme", "mldsa65"],
    ["Algorithm", "ML-DSA-65"],
    CERT_OK,
    CHAIN_NOT_REPORTED,
  ]);
  assert.deepEqual(auth({ ...TRAD13, signatureSchemeName: "RSA-PKCS1-SHA1MD5" }), [
    ["Signature scheme", "RSA-PKCS1-SHA1MD5"],
    ["Algorithm", "RSA PKCS #1 v1.5, MD5 + SHA-1"],
    CERT_OK,
    CHAIN_NOT_REPORTED,
  ]);
  assert.deepEqual(auth({ ...TRAD13, signatureSchemeName: "unknown signature" }), [
    ["Signature scheme", "unknown signature"],
    CERT_OK,
    CHAIN_NOT_REPORTED,
  ]);
  assert.deepEqual(auth({ ...TRAD13, signatureSchemeName: undefined }), [
    ["Signature scheme", "not reported"],
    CERT_OK,
    CHAIN_NOT_REPORTED,
  ]);
});

// Firefox reports no signature scheme for RSA key transport ("none" is left
// out of SecurityInfo): there is no handshake signature.
test("RSA key transport has no handshake signature", () => {
  const rsa = {
    state: "secure", protocolVersion: "TLSv1.2",
    cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256",
  };
  const v = buildView(tab([["main_frame", "https://a.example/", rsa]]), "https://a.example/");
  assert.deepEqual(v.page.sections.find((x) => x.title === "Authentication").rows.map(({ term, value }) => [term, value]), [
    ["Signature scheme", "None: RSA key transport has no handshake signature"],
    CERT_OK,
    CHAIN_NOT_REPORTED,
  ]);
});

test("an overridden certificate error is shown and warned about", () => {
  const cert = (v) => rows(v).find((r) => r[0] === "Certificate")[1];
  const page = (flag) => buildView(
    tab([["main_frame", "https://a.example/", { ...PQT, [flag]: true }]]), "https://a.example/");

  const untrusted = page("isUntrusted");
  assert.equal(cert(untrusted), "Error overridden: not trusted");
  assert.deepEqual(untrusted.warnings, ["the page's certificate has an error that was overridden: not trusted"]);
  assert.equal(untrusted.setups[0].certErrors, 1);

  assert.match(cert(page("isDomainMismatch")), /not valid for this host name/);
  assert.match(cert(page("isNotValidAtThisTime")), /expired or not yet valid/);

  // Only another response in the tab.
  const other = buildView(tab([
    ["main_frame", "https://a.example/", PQT],
    ["script", "https://b.example/x.js", { ...PQT, isUntrusted: true }],
  ]), "https://a.example/");
  assert.equal(cert(other), "Verified by Firefox");
  assert.deepEqual(other.warnings, ["a certificate error was overridden for some responses in this tab"]);
  assert.equal(other.setups[0].certErrors, 1);
});

test("a root added to this computer: certificate row and a neutral note", () => {
  const withRoot = (subject) => ({
    ...PQT,
    certificates: [{ subject: "CN=a.example", isBuiltInRoot: false }, { subject, isBuiltInRoot: false }],
  });
  const v = buildView(tab([["main_frame", "https://a.example/", withRoot("CN=Contoso Root CA,O=Contoso")]]), "https://a.example/");
  assert.equal(rows(v).find((r) => r[0] === "Certificate")[1],
    "Verified by Firefox, through a root added to this computer: Contoso Root CA");
  assert.equal(v.notes.length, 1);
  assert.match(v.notes[0], /^The certificate chains to a root added to this computer/);
  assert.match(v.notes[0], /describe the connection to that proxy, not to the site\.$/);
  assert.deepEqual(v.warnings, []);
  assert.equal(v.page.icon, "icons/step-pqt.svg");

  const noName = buildView(tab([["main_frame", "https://a.example/", withRoot("O=Contoso")]]), "https://a.example/");
  assert.equal(rows(noName).find((r) => r[0] === "Certificate")[1],
    "Verified by Firefox, through a root added to this computer");

  const pub = buildView(tab([["main_frame", "https://a.example/", PQT]]), "https://a.example/");
  assert.deepEqual(pub.notes, []);
});

test("setups with the same title have different keys", () => {
  const v = buildView(tab([
    ["main_frame", "https://a.example/", PQT],
    ["script", "https://b.example/x.js", { ...PQT, cipherSuite: "TLS_AES_256_GCM_SHA384" }],
  ]), "https://a.example/");
  assert.equal(v.setups.length, 2);
  assert.equal(v.setups[0].title, v.setups[1].title);
  assert.notEqual(v.setups[0].key, v.setups[1].key);
});

test("origins are listed most responses first", () => {
  const v = buildView(tab([
    ["main_frame", "https://a.example/", PQT],
    ["script", "https://b.example/1.js", PQT],
    ["script", "https://b.example/2.js", PQT],
  ]), "https://a.example/");
  assert.deepEqual(v.setups[0].origins, [{ name: "https://b.example", count: 2 }, { name: "https://a.example", count: 1 }]);
});

// The Algorithm row of the Authentication section: algorithm, key, hash,
// with the explanation. Checked against FIPS 186-5, RFC 8017, RFC 9846
// (Section 4.2.3), FIPS 204 (Tables 1 and 2) and NIST SP 800-56B Rev. 2
// (Table 4).
test("signature algorithm: value and explanation", () => {
  const server = (key) => ({ chainKeys: [{ role: "server", key }] });
  const alg = (info) => signatureAlgorithm({ ...info });

  // TLS 1.3: the scheme fixes the curve.
  assert.deepEqual(alg({ ...TRAD13, signatureSchemeName: "ECDSA-P384-SHA384" }), {
    value: "ECDSA, P-384, SHA-384",
    hint: "ECDSA (FIPS 186-5) with SHA-384; in TLS 1.3 this scheme also requires a P-384 key.\n"
      + "P-384: 192-bit classical security (NIST SP 800-57); not quantum-safe.\n"      + "NIST signing: acceptable through December 31, 2028; deprecated from January 1, 2029 through December 31, 2032; disallowed from January 1, 2033.\n"
      + "NIST verifying: acceptable through December 31, 2028; deprecated from January 1, 2029 through December 31, 2032; legacy use from January 1, 2033.",
  });
  // TLS 1.2: the scheme names only the hash; the curve is the server key's.
  const tls12 = alg({ ...TLS12, signatureSchemeName: "ECDSA-P256-SHA256", ...server({ type: "ec", curve: "P-384" }) });
  assert.equal(tls12.value, "ECDSA, P-384, SHA-256");
  assert.match(tls12.hint, /^ECDSA \(FIPS 186-5\) with SHA-256; before TLS 1\.3 the scheme names only the hash, and the curve is the server key's\.\nP-384: 192-bit/);
  assert.deepEqual(alg({ ...TLS12, signatureSchemeName: "ECDSA-P256-SHA256" }).value, "ECDSA, SHA-256");
  assert.equal(alg({ ...TLS12, signatureSchemeName: "ECDSA-SHA1", ...server({ type: "ec", curve: "P-256" }) }).value, "ECDSA, P-256, SHA-1");
  // NIST's statuses for the key, then for SHA-1 (Crypto Transitions).
  assert.match(alg({ ...TLS12, signatureSchemeName: "ECDSA-SHA1", ...server({ type: "ec", curve: "P-256" }) }).hint,
    /\nNIST signing: deprecated through December 31, 2027; disallowed from January 1, 2028\.\nNIST verifying: deprecated through December 31, 2027; legacy use from January 1, 2028\.\nNIST SHA-1 signing: disallowed\.\nNIST SHA-1 verifying: legacy use\.$/);
  assert.match(alg({ ...TLS12, signatureSchemeName: "RSA-PKCS1-SHA1", ...server({ type: "rsa", bits: 1024 }) }).hint,
    /\nNIST signing: disallowed\.\nNIST verifying: legacy use, only when the modulus is at least 1024 bits and a multiple of 256\.\nNIST SHA-1 signing: disallowed\.\nNIST SHA-1 verifying: legacy use\.$/);

  assert.deepEqual(alg({ ...TRAD13, signatureSchemeName: "RSA-PSS-SHA256", ...server({ type: "rsa", bits: 2048 }) }), {
    value: "RSASSA-PSS, RSA 2048, SHA-256",
    hint: "RSASSA-PSS (RFC 8017) with SHA-256, MGF1 with SHA-256, and a 32-byte salt.\n"
      + 'In "rsae", the server key is a plain RSA key (rsaEncryption); "pss" schemes, which Firefox does not offer, need an RSASSA-PSS key.\n'
      + "RSA 2048: estimated 112-bit classical security (NIST SP 800-56B); not quantum-safe.\n"      + "NIST signing: acceptable through December 31, 2028; deprecated from January 1, 2029 through December 31, 2032; disallowed from January 1, 2033.\n"
      + "NIST verifying: acceptable through December 31, 2028; deprecated from January 1, 2029 through December 31, 2032; legacy use from January 1, 2033.",
  });
  assert.match(alg({ ...TRAD13, signatureSchemeName: "RSA-PSS-SHA512", ...server({ type: "rsa", bits: 4096 }) }).hint,
    /and a 64-byte salt\.\n.*\nRSA 4096: estimated 152-bit classical security/);
  // An RSA size outside the table: no strength line.
  assert.doesNotMatch(alg({ ...TRAD13, signatureSchemeName: "RSA-PSS-SHA384", ...server({ type: "rsa", bits: 2304 }) }).hint, /classical security/);
  assert.equal(alg({ ...TRAD13, signatureSchemeName: "RSA-PSS-SHA384" }).value, "RSASSA-PSS, SHA-384");

  assert.deepEqual(alg({ ...TLS12, signatureSchemeName: "RSA-PKCS1-SHA256", ...server({ type: "rsa", bits: 3072 }) }), {
    value: "RSASSA-PKCS1-v1_5, RSA 3072, SHA-256",
    hint: "RSASSA-PKCS1-v1_5 (RFC 8017) with SHA-256. TLS 1.3 allows it only in certificates, not in the handshake.\n"
      + "RSA 3072: estimated 128-bit classical security (NIST SP 800-56B); not quantum-safe.\n"      + "NIST signing: acceptable through December 31, 2028; deprecated from January 1, 2029 through December 31, 2032; disallowed from January 1, 2033.\n"
      + "NIST verifying: acceptable through December 31, 2028; deprecated from January 1, 2029 through December 31, 2032; legacy use from January 1, 2033.",
  });
  assert.equal(alg({ ...TLS12, signatureSchemeName: "RSA-PKCS1-SHA1" }).value, "RSASSA-PKCS1-v1_5, SHA-1");
  assert.match(alg({ ...TLS12, protocolVersion: "TLSv1", signatureSchemeName: "RSA-PKCS1-SHA1MD5" }).hint,
    /^The RSA signature of TLS 1\.0 and 1\.1: PKCS #1 v1\.5 over the concatenated MD5 and SHA-1 hashes, without a DigestInfo \(RFC 4346\)\.$/);

  assert.deepEqual(alg({ ...TRAD13, signatureSchemeName: "ML-DSA-65" }),
    { value: "ML-DSA-65", hint: "ML-DSA-65: NIST security category 3 (FIPS 204).\n1952-byte public key, 3309-byte signature.\nNIST: acceptable for all uses." });
  assert.match(alg({ ...TRAD13, signatureSchemeName: "ML-DSA-44" }).hint, /category 2 \(FIPS 204\)\.\n1312-byte public key, 2420-byte signature\.\nNIST: acceptable for all uses\.$/);
  assert.match(alg({ ...TRAD13, signatureSchemeName: "ML-DSA-87" }).hint, /category 5 \(FIPS 204\)\.\n2592-byte public key, 4627-byte signature\.\nNIST: acceptable for all uses\.$/);

  assert.equal(alg({ ...TRAD13, signatureSchemeName: "unknown signature" }), null);
  assert.equal(alg({ ...TRAD13, signatureSchemeName: null }), null);
});

// Explanations and Firefox's names of the details rows.
test("rows: explanations and Firefox's names", () => {
  const rowsOf = (info) => buildView(tab([["main_frame", "https://a.example/", info]]), "https://a.example/")
    .page.sections.flatMap((x) => x.rows);
  const get = (info, term) => rowsOf(info).find((r) => r.term === term);

  // Firefox's name moves out of the value; it is kept only when it differs.
  assert.equal(get(PQT, "Group").firefox, "mlkem768x25519");
  assert.equal(get(TRAD13, "Group").firefox, undefined);
  assert.deepEqual([get(PQT, "Signature scheme").value, get(PQT, "Signature scheme").firefox],
    ["ecdsa_secp256r1_sha256", "ECDSA-P256-SHA256"]);
  assert.equal(get({ ...TRAD13, signatureSchemeName: "RSA-PKCS1-SHA1MD5" }, "Signature scheme").firefox, undefined);

  assert.equal(get(PQT, "Protocol").hint, "TLS 1.3 (RFC 9846), the current version and the only one with ML-KEM groups.");
  assert.equal(get(TLS12, "Protocol").hint, "TLS 1.2 (RFC 5246). No post-quantum key exchange: ML-KEM groups are defined only for TLS 1.3.");
  assert.equal(get({ ...TLS12, protocolVersion: "TLSv1.1" }, "Protocol").hint, "TLS 1.1 (RFC 4346), deprecated by RFC 8996 (2021).");

  assert.equal(get(PQT, "Cipher suite").hint,
    "AES-128-GCM with SHA-256 for HKDF. Key exchange and signature are negotiated separately (TLS 1.3).");
  assert.equal(get(TLS12, "Cipher suite").hint, [
    "Key exchange: ECDHE.",
    "Authentication: RSA signature.",
    "Record protection: AES-128-GCM.",
    "Key derivation: PRF with SHA-256.",
  ].join("\n"));
  assert.match(get({ ...TLS12, cipherSuite: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" }, "Cipher suite").hint,
    /\nKey derivation: PRF with SHA-384\.$/);
  // TLS 1.0 and 1.1 derive keys with MD5 and SHA-1; "SHA" names the HMAC only.
  assert.match(get({ ...TLS12, protocolVersion: "TLSv1", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" }, "Cipher suite").hint,
    /\nRecord protection: AES-128-CBC \+ HMAC-SHA1\.\nKey derivation: PRF with MD5 and SHA-1\.$/);
  const rsa = { state: "secure", protocolVersion: "TLSv1.2", cipherSuite: "TLS_RSA_WITH_AES_128_CBC_SHA" };
  assert.equal(get(rsa, "Cipher suite").hint, [
    "Key exchange: RSA key transport.",
    "Authentication: RSA decryption.",
    "Record protection: AES-128-CBC + HMAC-SHA1.",
    "Key derivation: PRF with SHA-256.",
  ].join("\n"));
  assert.equal(get({ ...TLS13, cipherSuite: "TLS_SM4_GCM_SM3" }, "Cipher suite").hint, undefined);

  assert.equal(get(PQT, "AEAD").hint, "Authenticated encryption: one algorithm gives confidentiality and integrity. TLS 1.3 allows only AEAD.");
  assert.equal(get(rsa, "AEAD").hint, "CBC with HMAC, MAC-then-encrypt: led to attacks such as Lucky Thirteen. Not in TLS 1.3.\n"
    + "RFC 9325 (BCP 195): CBC SHOULD NOT be used without encrypt-then-MAC (RFC 7366), which NSS, Firefox's TLS library, does not implement.");
  assert.match(get(PQT, "Forward secrecy").hint, /^Ephemeral key exchange: a later leak of the server's private key/);
  assert.equal(get(rsa, "Forward secrecy").hint, "Anyone who later gets the server's RSA private key can decrypt recorded traffic.");
  assert.equal(get(NO_GROUP, "Forward secrecy").hint, undefined);

  // Every explanation is made of full sentences.
  for (const info of [PQT, TLS12, rsa]) {
    for (const r of rowsOf(info).filter((x) => x.hint)) {
      for (const line of r.hint.split("\n")) assert.match(line, /^[A-Z0-9].*\.$/, line);
    }
  }
});

// The Components or Algorithm row's explanation, with the numbers checked
// against their sources: RFC 10024 (hybrid key shares and shared secrets),
// draft-ietf-tls-mlkem and FIPS 203, Table 3 (ML-KEM sizes), NIST SP 800-57
// Part 1, Table 2, and RFC 7748 (classical security strengths).
test("key exchange components: explanation", () => {
  const hint = (keaGroupName, protocolVersion = "TLSv1.3") => buildView(
    tab([["main_frame", "https://a.example/", { ...TLS13, protocolVersion, keaGroupName }]]), "https://a.example/",
  ).page.sections.find((x) => x.title === "Key exchange").rows[1].hint;

  assert.equal(hint("mlkem768x25519"), [
    "PQ/T hybrid: X25519 key agreement + ML-KEM-768 key encapsulation (RFC 10024).",
    "ML-KEM-768: NIST security category 3 (FIPS 203).",
    "X25519: about 128-bit classical security (RFC 7748); not quantum-safe.",
    "NIST: ML-KEM is acceptable for all uses.",
    "Client share: 1184-byte ML-KEM-768 encapsulation key + 32-byte X25519 public key = 1216 bytes.",
    "Server share: 1088-byte ML-KEM-768 ciphertext + 32-byte X25519 public key = 1120 bytes.",
    "Shared secret: 32-byte ML-KEM-768 secret + 32-byte X25519 secret = 64 bytes.",
  ].join("\n"));
  // RFC 10024: the ECDHE part comes first in the NIST-curve hybrids.
  const lines = (name) => hint(name).split("\n");
  assert.deepEqual(lines("secp256r1mlkem768").slice(-3), [
    "Client share: 65-byte P-256 public key + 1184-byte ML-KEM-768 encapsulation key = 1249 bytes.",
    "Server share: 65-byte P-256 public key + 1088-byte ML-KEM-768 ciphertext = 1153 bytes.",
    "Shared secret: 32-byte P-256 secret + 32-byte ML-KEM-768 secret = 64 bytes.",
  ]);
  assert.deepEqual(lines("secp384r1mlkem1024").slice(-3), [
    "Client share: 97-byte P-384 public key + 1568-byte ML-KEM-1024 encapsulation key = 1665 bytes.",
    "Server share: 97-byte P-384 public key + 1568-byte ML-KEM-1024 ciphertext = 1665 bytes.",
    "Shared secret: 48-byte P-384 secret + 32-byte ML-KEM-1024 secret = 80 bytes.",
  ]);
  assert.match(hint("secp384r1mlkem1024"), /\nML-KEM-1024: NIST security category 5 \(FIPS 203\)\.\nP-384: 192-bit classical security \(NIST SP 800-57\); not quantum-safe\.\n/);
  // NIST: ML-KEM acceptable; the traditional part's status; for P-256, NIST's
  // condition for hybrids once ECDH on P-256 is disallowed. X25519 is not in
  // NIST's tables.
  assert.deepEqual(lines("secp256r1mlkem768").filter((l) => l.startsWith("NIST")), [
    "NIST: ML-KEM is acceptable for all uses.",
    "NIST new key establishment: deprecated through December 31, 2027; disallowed from January 1, 2028.",
    "NIST: once disallowed, ECDH on P-256 can still be one input to an approved hybrid with ML-KEM, if another input comes from an approved scheme.",
  ]);
  assert.deepEqual(lines("secp384r1mlkem1024").filter((l) => l.startsWith("NIST")), [
    "NIST: ML-KEM is acceptable for all uses.",
    "NIST new key establishment: acceptable through December 31, 2028; deprecated from January 1, 2029 through December 31, 2032; disallowed from January 1, 2033.",
  ]);
  assert.deepEqual(lines("mlkem768x25519").filter((l) => l.startsWith("NIST")), ["NIST: ML-KEM is acceptable for all uses."]);

  assert.equal(hint("mlkem1024"), [
    "Post-quantum only: ML-KEM-1024 key encapsulation (draft-ietf-tls-mlkem, approved, not yet an RFC).",
    "ML-KEM-1024: NIST security category 5 (FIPS 203).",
    "NIST: ML-KEM is acceptable for all uses.",
    "Client share: 1568-byte ML-KEM-1024 encapsulation key.",
    "Server share: 1568-byte ML-KEM-1024 ciphertext.",
    "Shared secret: 32-byte ML-KEM-1024 secret.",
  ].join("\n"));

  assert.equal(hint("x25519"), [
    "Traditional: ECDHE key agreement (RFC 9846).",
    "X25519: about 128-bit classical security (RFC 7748); not quantum-safe.",
    "Public keys: 32 bytes each side.",
  ].join("\n"));
  assert.match(hint("P256", "TLSv1.2"), /\nP-256: 128-bit classical security \(NIST SP 800-57\); not quantum-safe\.\nNIST new key establishment: deprecated through December 31, 2027; disallowed from January 1, 2028\.\nPublic keys: 65 bytes each side \(uncompressed\)\.$/);
  assert.match(hint("P521", "TLSv1.2"), /\nP-521: 256-bit classical security .*\nNIST new key establishment: acceptable through December 31, 2028; .*\nPublic keys: 133 bytes each side \(uncompressed\)\.$/);
  // Finite-field public values are padded in TLS 1.3 only: no size given.
  assert.equal(hint("FF 3072", "TLSv1.2"), [
    "Traditional: DHE key agreement (RFC 7919).",
    "FFDHE-3072: 128-bit classical security (NIST SP 800-57); not quantum-safe.",
    "NIST new key establishment: acceptable through December 31, 2028; deprecated from January 1, 2029 through December 31, 2032; disallowed from January 1, 2033.",
  ].join("\n"));
  assert.match(hint("FF 2048", "TLSv1.2"), /\nFFDHE-2048: 112-bit classical security/);
  assert.equal(hint("custom", "TLSv1.2"),
    "Traditional: DHE key agreement with a server-chosen prime, not an RFC 7919 group. Not quantum-safe.");

  // Every line is a sentence.
  for (const name of ["mlkem768x25519", "secp256r1mlkem768", "secp384r1mlkem1024", "mlkem1024", "x25519", "P256", "P384", "P521", "FF 2048", "FF 3072", "custom"]) {
    for (const line of hint(name).split("\n")) assert.match(line, /^[A-Z].*\.$/, `${name}: ${line}`);
  }
});

// Explanations stay short: at most 140 characters per line, each a sentence.
// NIST's status lines keep NIST's own wording and dates: at most 160.
test("explanations: short sentences", () => {
  const lines = [];
  const add = (text) => { if (text) lines.push(...text.split("\n")); };
  const infos = [PQT, PURE, TRAD13, TLS12, NO_GROUP,
    { ...TLS12, protocolVersion: "TLSv1", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", signatureSchemeName: "RSA-PKCS1-SHA1MD5" },
    { state: "secure", protocolVersion: "TLSv1.2", cipherSuite: "TLS_RSA_WITH_AES_128_CBC_SHA" },
    { ...TLS12, signatureSchemeName: "ECDSA-SHA1" },
    { ...TRAD13, signatureSchemeName: "ML-DSA-65" }];
  for (const info of infos) {
    const v = buildView(tab([["main_frame", "https://a.example/", info]]), "https://a.example/");
    for (const item of v.page.summary) { add(item.titleHint); add(item.hint); }
    for (const r of v.page.sections.flatMap((x) => x.rows)) add(r.hint);
  }
  for (const g of GROUPS) add(keyExchangeComponents(classifyGroup(g.firefox), "TLSv1.3")?.hint);
  assert.ok(lines.length > 40);
  for (const line of lines) {
    assert.ok(line.length <= (line.startsWith("NIST") ? 160 : 140), `${line.length}: ${line}`);
    assert.match(line, /^[A-Z0-9].*\.$/, line);
  }
});

// The RFC 9325 line is only for TLS 1.2, the one version with a choice;
// TLS 1.0 and 1.1 have only CBC, a reason RFC 8996 gives.
test("AEAD explanation: CBC in TLS 1.2 and earlier", () => {
  const aead = (info) => rowOf(buildView(tab([["main_frame", "https://a.example/", { ...TLS12, ...info }]]), "https://a.example/"), "AEAD").hint;
  assert.match(aead({ cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" }), /\nRFC 9325 \(BCP 195\)/);
  const LEGACY = "CBC with HMAC, MAC-then-encrypt: led to attacks such as Lucky Thirteen. Not in TLS 1.3.\n"
    + "AEAD ciphers exist only from TLS 1.2, a reason RFC 8996 deprecates TLS 1.0 and 1.1.";
  assert.equal(aead({ protocolVersion: "TLSv1.1", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" }), LEGACY);
  // TLS 1.0 also has no per-record IV for CBC; TLS 1.1 added it.
  assert.equal(aead({ protocolVersion: "TLSv1", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" }),
    `${LEGACY}\nTLS 1.0 also lacks a per-record IV for CBC (RFC 8996).`);
  assert.doesNotMatch(aead({}), /RFC 9325/);
});


// ECDHE cites RFC 9846 in TLS 1.3, which obsoletes RFC 8422, the ECC
// specification for TLS 1.2 and earlier; FFDHE keeps RFC 7919.
test("key exchange reference by TLS version", () => {
  const first = (keaGroupName, protocolVersion) => keyExchangeComponents(classifyGroup(keaGroupName), protocolVersion).hint.split("\n")[0];
  assert.equal(first("x25519", "TLSv1.3"), "Traditional: ECDHE key agreement (RFC 9846).");
  assert.equal(first("x25519", "TLSv1.2"), "Traditional: ECDHE key agreement (RFC 8422).");
  assert.equal(first("P256", "TLSv1.3"), "Traditional: ECDHE key agreement (RFC 9846).");
  assert.equal(first("P384", "TLSv1"), "Traditional: ECDHE key agreement (RFC 8422).");
  assert.equal(first("FF 2048", "TLSv1.3"), "Traditional: DHE key agreement (RFC 7919).");
});

test("ECH explanation", () => {
  const ech = (usedEch) => buildView(tab([["main_frame", "https://a.example/", { ...TRAD13, usedEch }]]), "https://a.example/")
    .page.sections.flatMap((x) => x.rows).find((r) => r.term === "ECH").hint;
  assert.equal(ech(true), "The server name was sent encrypted (RFC 9849); the visible ClientHello carries the public name from the ECH configuration instead.");
});

// A delegated credential (RFC 9345) signs the handshake instead of the
// certificate's key: said on the Signature scheme row.
test("delegated credential", () => {
  const auth = (info) => buildView(tab([["main_frame", "https://a.example/", { ...TRAD13, signatureSchemeName: "ECDSA-P256-SHA256", ...info }]]), "https://a.example/")
    .page.sections.find((x) => x.title === "Authentication").rows[0];
  assert.equal(auth({ usedDelegatedCredentials: true }).hint,
    "Signed with a delegated credential (RFC 9345): a short-lived key signed by the certificate's key.");
  assert.equal(auth({ usedDelegatedCredentials: false }).hint, undefined);
  assert.equal(auth({}).hint, undefined);
});

// Before TLS 1.3, a session ticket can undo forward secrecy if the server's
// ticket key leaks (RFC 9325, section 3.4).
test("forward secrecy: session tickets before TLS 1.3", () => {
  const fs = (info) => buildView(tab([["main_frame", "https://a.example/", info]]), "https://a.example/")
    .page.sections.flatMap((x) => x.rows).find((r) => r.term === "Forward secrecy").hint;
  const TICKET = "Before TLS 1.3, a session ticket holds the session secret under a server key: if that key leaks, the session can be decrypted (RFC 9325).";
  assert.ok(fs(TLS12).endsWith(`\n${TICKET}`));
  assert.ok(!fs(TRAD13).includes("session ticket"));
  assert.ok(!fs({ state: "secure", protocolVersion: "TLSv1.2", cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256" }).includes("session ticket"));
});

// Certificate Transparency, as Firefox reports it, in its own row after the
// chain; unknown and missing values are not shown.
test("certificate transparency", () => {
  const auth = (info) => buildView(tab([["main_frame", "https://a.example/", { ...TRAD13, ...info }]]), "https://a.example/")
    .page.sections.find((x) => x.title === "Authentication").rows;
  const ct = (info) => {
    const r = auth(info).find((x) => x.term === "CT");
    return r && [r.value, r.hint];
  };
  const CT = "Certificate Transparency (RFC 6962): ";
  assert.deepEqual(ct({ certificateTransparencyStatus: "policy_compliant" }), ["Compliant",
    `${CT}the server certificate came with signed timestamps (SCTs) from enough distinct public logs and log operators, as Firefox requires.`]);
  assert.deepEqual(ct({ certificateTransparencyStatus: "policy_not_enough_scts", isUntrusted: true }), ["Not compliant: too few SCTs",
    `${CT}too few signed timestamps (SCTs) for the server certificate from logs Firefox accepts.`]);
  assert.deepEqual(ct({ certificateTransparencyStatus: "policy_not_diverse_scts" }), ["Not compliant: too few logs or log operators",
    `${CT}the server certificate's signed timestamps (SCTs) come from too few distinct logs or log operators.`]);
  const local = { certificateTransparencyStatus: "not_applicable",
    certificates: [{ subject: "CN=a.example" }, { subject: "CN=Contoso Root CA", isBuiltInRoot: false }] };
  assert.deepEqual(ct(local), ["Not checked: root added to this computer",
    `${CT}Firefox checks it only for chains to a root built into Firefox.`]);
  assert.deepEqual(ct({ certificateTransparencyStatus: "not_applicable", isNotValidAtThisTime: true }), ["Not checked",
    `${CT}Firefox checks it only for a verified chain.`]);
  assert.deepEqual(ct({ certificateTransparencyStatus: "not_applicable" }), ["Not checked",
    `${CT}Firefox skips it when CT is turned off or its built-in list of logs has expired.`]);
  // After the chain, not indented; the Certificate explanation is unchanged.
  const rows = auth(local);
  assert.deepEqual(rows.slice(-2).map((r) => [r.term, r.sub ?? false]), [["Chain", true], ["CT", false]]);
  assert.equal(rows.find((r) => r.term === "Certificate").hint, undefined);
  assert.equal(ct({ certificateTransparencyStatus: "unknown" }), undefined);
  assert.equal(ct({}), undefined);
});

// The HTTP version, from Firefox's status line, after Protocol; not shown
// when Firefox reports none or another form.
test("HTTP version", () => {
  const conn = (statusLine) => buildView(tab([["main_frame", "https://a.example/", TRAD13, false, [], statusLine]]), "https://a.example/")
    .page.sections.find((x) => x.title === "Connection").rows;
  const http = (statusLine) => {
    const r = conn(statusLine).find((x) => x.term === "HTTP");
    return r && [r.value, r.hint];
  };
  const ALT_SVC = "A site can offer HTTP/3 in an Alt-Svc header (RFC 7838) or a DNS HTTPS record (RFC 9460); Firefox may then use it for later connections.";
  assert.deepEqual(http("HTTP/3.0 200 OK"), ["HTTP/3 (QUIC)",
    "HTTP/3 over QUIC (RFC 9114), a transport on UDP (RFC 9000).\n"
    + "QUIC carries the TLS 1.3 handshake itself and protects its packets with keys derived from it (RFC 9001)."]);
  assert.deepEqual(http("HTTP/2.0 200 OK"), ["HTTP/2", `HTTP/2 over TLS on TCP (RFC 9113).\n${ALT_SVC}`]);
  assert.deepEqual(http("HTTP/1.1 200 OK"), ["HTTP/1.1", `HTTP/1.1 over TLS on TCP (RFC 9112).\n${ALT_SVC}`]);
  assert.deepEqual(conn("HTTP/3.0 200 OK").slice(0, 2).map((r) => r.term), ["Protocol", "HTTP"]);
  for (const missing of [undefined, "", "HTTP/0.9 200 OK", "garbage"]) assert.equal(http(missing), undefined, String(missing));
});

// RSA key transport: NIST disallows new key establishment with RSA schemes
// not conforming to SP 800-56B, such as PKCS #1 v1.5 key transport.
test("RSA key transport: NIST line on the Group row", () => {
  const v = buildView(tab([["main_frame", "https://a.example/", { state: "secure", protocolVersion: "TLSv1.2", cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256" }]]), "https://a.example/");
  const group = v.page.sections.find((x) => x.title === "Key exchange").rows.find((r) => r.term === "Group");
  assert.deepEqual([group.value, group.hint], ["None: RSA key transport uses no group",
    "NIST new key establishment: disallowed for RSA key establishment not conforming to SP 800-56B, such as PKCS #1 v1.5 key transport."]);
});
