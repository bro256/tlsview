import { test } from "node:test";
import assert from "node:assert/strict";
import { hstsHeaderOf, parseHsts, describeHsts } from "../lib/hsts.js";

test("finds the header by case-insensitive name", () => {
  assert.equal(hstsHeaderOf([{ name: "Content-Type", value: "text/html" }, { name: "Strict-Transport-Security", value: "max-age=1" }]), "max-age=1");
  assert.equal(hstsHeaderOf([{ name: "content-type", value: "text/html" }]), null);
  assert.equal(hstsHeaderOf(undefined), null);
});

test("parses valid headers", () => {
  assert.deepEqual(parseHsts("max-age=31536000"), { maxAge: 31536000, includeSubDomains: false, preload: false });
  assert.deepEqual(parseHsts("Max-Age=10 ; IncludeSubDomains;preload"), { maxAge: 10, includeSubDomains: true, preload: true });
  assert.deepEqual(parseHsts('max-age="300"'), { maxAge: 300, includeSubDomains: false, preload: false });
  assert.deepEqual(parseHsts("max-age=1;"), { maxAge: 1, includeSubDomains: false, preload: false });
  assert.deepEqual(parseHsts("max-age=1; unknown=x"), { maxAge: 1, includeSubDomains: false, preload: false });
});

test("rejects headers Firefox ignores", () => {
  for (const h of [
    "", "includeSubDomains", "max-age", "max-age=", "max-age=-1", "max-age=1.5", "max-age=1x",
    "max-age=1; max-age=2", "max-age=1; includeSubDomains; includeSubDomains",
    "max-age=1; includeSubDomains=yes", 'max-age="1', "max-age=1, max-age=2",
    "max-age=18446744073709551616",
  ]) {
    assert.equal(parseHsts(h), null, h);
  }
});

test("describes the HSTS state", () => {
  const value = (...args) => describeHsts(...args).value;
  const hint = (...args) => describeHsts(...args).hint;

  // A valid header: its duration, from max-age, and the directives.
  assert.equal(value(false, "max-age=31536000; includeSubDomains; preload"), "Yes, 365 days, includes subdomains");
  assert.equal(hint(false, "max-age=31536000; includeSubDomains; preload"), [
    'Header sent: "max-age=31536000; includeSubDomains; preload".',
    "For 365 days from this response, Firefox loads this host only over HTTPS and allows no certificate exceptions.",
    "With includeSubDomains, the same applies to every subdomain.",
    "The preload directive asks to join browsers' preload lists; it does not mean the host is on one.",
  ].join("\n"));
  assert.equal(value(true, "max-age=86400"), "Yes, 1 day");
  assert.equal(value(false, "max-age=2592001"), "Yes, about 30 days");
  assert.equal(value(false, "max-age=43200"), "Yes, 12 hours");
  assert.equal(value(false, "max-age=300"), "Yes, 5 minutes");
  assert.equal(value(false, "max-age=1"), "Yes, 1 second");
  assert.equal(value(false, "max-age=90"), "Yes, 90 seconds");

  // max-age=0 turns HSTS off, even for a preloaded host.
  assert.equal(value(true, "max-age=0"), "No: turned off by the site (max-age=0)");
  assert.match(hint(true, "max-age=0"), /even if it is on the preload list\.\nA parent domain's includeSubDomains can still cover it\.$/);

  // Headers Firefox ignores: invalid, after a certificate error, or from an IP address.
  assert.equal(value(false, "max-age=x"), "No: the header is invalid");
  assert.equal(value(true, "max-age=x"), "Yes, known to Firefox; the header is invalid");
  assert.match(hint(true, "max-age=x"), /^Header sent: "max-age=x"\.\nFirefox ignores it: it does not follow RFC 6797, for example a missing or invalid max-age\.\nFirefox already treated/);
  assert.equal(value(false, "max-age=31536000", { certError: true }), "No: header ignored after a certificate error");
  assert.equal(value(false, "max-age=31536000", { ipHost: true }), "No: ignored for an IP address");

  // No header: what Firefox already knew.
  assert.equal(value(true, null), "Yes, known to Firefox");
  assert.match(hint(true, null), /^Firefox already treated this host as HSTS, from its preload list or an earlier header/);
  assert.equal(value(false, null), "No");
  assert.deepEqual(describeHsts(null, null), { value: "not reported", hint: null });
});
