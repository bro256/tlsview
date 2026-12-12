import { test } from "node:test";
import assert from "node:assert/strict";
import { newTabState, recordResponse } from "../lib/tabstate.js";
import { summarize } from "../lib/ladder.js";
import {
  confidentialityOf, authenticationOf, keyExchangeTag, signatureTag,
  CONFIDENTIALITY_HINT, AUTHENTICATION_HINT,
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
  assert.match(notDetermined({ ...TLS13, keaGroupName: null }).hint, /did not report a key exchange group/);
  assert.match(notDetermined({ ...TLS13, keaGroupName: "unknown group" }).hint, /did not report a key exchange group/);
});

test("authentication by handshake signature", () => {
  const sig = (name) => auth({ ...TLS13, keaGroupName: "x25519", signatureSchemeName: name });
  assert.deepEqual(sig("ECDSA-P256-SHA256"), ["warn", "Traditional: 256-bit ECC (ECDSA P-256)"]);
  assert.deepEqual(sig("ECDSA-P384-SHA384"), ["info", "Traditional: ECDSA P-384"]);
  assert.deepEqual(sig("ECDSA-P521-SHA512"), ["info", "Traditional: ECDSA P-521"]);
  assert.deepEqual(sig("RSA-PSS-SHA256"), ["info", "Traditional: RSA-PSS"]);
  assert.deepEqual(sig("RSA-PKCS1-SHA384"), ["info", "Traditional: RSA PKCS#1"]);
  assert.deepEqual(sig("ECDSA-SHA1"), ["bad", "SHA-1 signature"]);
  assert.deepEqual(sig("RSA-PKCS1-SHA1"), ["bad", "SHA-1 signature"]);
  assert.deepEqual(sig("RSA-PKCS1-SHA1MD5"), ["bad", "MD5 and SHA-1 signature"]);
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
  assert.equal(keyExchangeTag(m({ keaGroupName: "mlkem768x25519" })).text, "Post-quantum");
  assert.equal(keyExchangeTag(m({ keaGroupName: "x25519" })).text, "Not post-quantum");
  assert.equal(keyExchangeTag(m({ keaGroupName: null })), null);
  assert.equal(keyExchangeTag(main({ ...TLS12, cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256" })), null);

  assert.deepEqual(signatureTag(m({ signatureSchemeName: "ECDSA-P256-SHA256" })),
    { level: "warn", text: "256-bit ECC", hint: authenticationOf(m({ signatureSchemeName: "ECDSA-P256-SHA256" })).hint });
  assert.equal(signatureTag(m({ signatureSchemeName: "ECDSA-SHA1" })).level, "bad");
  assert.equal(signatureTag(m({ signatureSchemeName: "ECDSA-P384-SHA384" })), null);
  assert.equal(signatureTag(m({ signatureSchemeName: "ML-DSA-65" })), null);
  assert.equal(signatureTag(main({ ...TLS12, cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256" })), null);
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
