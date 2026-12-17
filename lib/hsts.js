// HTTP Strict Transport Security (HSTS, RFC 6797).
//
// Two sources, both for the page itself:
//   SecurityInfo hsts: whether Firefox already treated the host as HSTS
//     before the request was sent (from its preload list or an earlier
//     header). On a first visit it is false even if the site sends the
//     header, because the header has not been seen yet.
//   Strict-Transport-Security response header: the policy the site sends.
//     Firefox keeps only the first such header (RFC 6797, section 8.1).

const MAX_UINT64 = 2n ** 64n - 1n;

// Value of the Strict-Transport-Security header, or null.
// headers: onHeadersReceived details.responseHeaders ([{ name, value }]).
export function hstsHeaderOf(headers) {
  const header = (headers ?? []).find((h) => h.name.toLowerCase() === "strict-transport-security");
  return header?.value ?? null;
}

// Splits a header value into directives [{ name, value }], value null when
// absent. Returns null if the syntax is invalid. Same grammar as Firefox's
// nsSecurityHeaderParser: token [ "=" ( token / quoted-string ) ], separated
// by ";", with optional spaces and tabs.
function directivesOf(text) {
  const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]*/;
  const SPACE = /^[ \t]*/;
  const QUOTED = /^"((?:[\t\n\r\x20\x21\x23-\x5b\x5d-\x7e]|\\[\x00-\x7f])*)"/;
  const directives = [];
  let rest = text;
  const skip = (re) => {
    const m = rest.match(re);
    rest = rest.slice(m[0].length);
    return m;
  };
  for (;;) {
    skip(SPACE);
    const name = skip(TOKEN)[0];
    skip(SPACE);
    let value = null;
    if (rest.startsWith("=")) {
      rest = rest.slice(1);
      skip(SPACE);
      const quoted = rest.match(QUOTED);
      if (quoted) {
        value = quoted[1];
        rest = rest.slice(quoted[0].length);
      } else if (rest.startsWith('"')) {
        return null;
      } else {
        value = skip(TOKEN)[0];
      }
      skip(SPACE);
    }
    directives.push({ name: name.toLowerCase(), value });
    if (!rest.startsWith(";")) break;
    rest = rest.slice(1);
  }
  return rest === "" ? directives : null;
}

// Parses a Strict-Transport-Security header value with Firefox's rules
// (nsSiteSecurityService.cpp): directive names are case-insensitive;
// max-age is required and must be a whole number of seconds; a repeated
// max-age or includeSubDomains, or includeSubDomains with a value, makes the
// header invalid; other directives are ignored.
// Returns { maxAge, includeSubDomains, preload }, or null if Firefox would
// ignore the header. "preload" is not part of RFC 6797 and Firefox ignores
// it; sites send it to ask for inclusion in browsers' HSTS preload lists.
export function parseHsts(value) {
  const directives = directivesOf(value);
  if (!directives) return null;
  let maxAge = null;
  let includeSubDomains = false;
  let preload = false;
  for (const { name, value: v } of directives) {
    if (name === "max-age") {
      if (maxAge !== null || v === null || !/^\d+$/.test(v) || BigInt(v) > MAX_UINT64) return null;
      maxAge = Number(v);
    } else if (name === "includesubdomains") {
      if (includeSubDomains || v !== null) return null;
      includeSubDomains = true;
    } else if (name === "preload") {
      preload = true;
    }
  }
  return maxAge === null ? null : { maxAge, includeSubDomains, preload };
}

// "365 days", "1 day", "about 31 days", "12 hours", "5 minutes", "1 second":
// days when max-age is at least one day, exact when it is whole days.
function durationLabel(seconds) {
  const unit = (n, name) => `${n} ${name}${n === 1 ? "" : "s"}`;
  if (seconds >= 86400) {
    const days = seconds / 86400;
    return Number.isInteger(days) ? unit(days, "day") : `about ${unit(Math.round(days), "day")}`;
  }
  if (seconds % 3600 === 0) return unit(seconds / 3600, "hour");
  if (seconds % 60 === 0) return unit(seconds / 60, "minute");
  return unit(seconds, "second");
}

const KNOWN_HINT = "Firefox already treated this host as HSTS, from its preload list or an earlier header (maybe a parent domain's); it does not say which.";

// The popup's HSTS row as { value, hint }, hint null when there is none.
//   known:  SecurityInfo hsts (true, false, or null if not reported).
//   header: Strict-Transport-Security value, or null.
//   certError: the connection had an overridden certificate error.
//   ipHost: the page's host is an IP address.
// Firefox processes the header only for a host name and a connection
// without certificate errors (nsHttpChannel::ProcessSecurityHeaders and
// ProcessHSTSHeader; RFC 6797, sections 8.1 and 8.1.1). max-age=0 removes
// the host's HSTS state, even a preloaded one (nsSiteSecurityService.cpp);
// a parent domain's includeSubDomains can still cover it.
export function describeHsts(known, header, { certError = false, ipHost = false } = {}) {
  const hint = (...lines) => lines.filter(Boolean).join("\n") || null;
  const knownValue = (rest) => (known === true ? `Yes, known to Firefox; ${rest}` : `No: ${rest}`);
  if (header !== null) {
    const sent = `Header sent: "${header}".`;
    if (ipHost) {
      return { value: knownValue("ignored for an IP address"), hint: hint(sent,
        "HSTS applies only to host names, so Firefox ignores the header from an IP address (RFC 6797, section 8.1.1).") };
    }
    if (certError) {
      return { value: knownValue("header ignored after a certificate error"), hint: hint(sent,
        "Firefox ignores HSTS headers on a connection with an overridden certificate error (RFC 6797, section 8.1).") };
    }
    const policy = parseHsts(header);
    if (!policy) {
      return { value: knownValue("the header is invalid"), hint: hint(sent,
        "Firefox ignores it: it does not follow RFC 6797, for example a missing or invalid max-age.",
        known === true && KNOWN_HINT) };
    }
    if (policy.maxAge === 0) {
      return { value: "No: turned off by the site (max-age=0)", hint: hint(sent,
        "Firefox stops treating this host as HSTS, even if it is on the preload list.",
        "A parent domain's includeSubDomains can still cover it.") };
    }
    const duration = durationLabel(policy.maxAge);
    return {
      value: `Yes, ${duration}${policy.includeSubDomains ? ", includes subdomains" : ""}`,
      hint: hint(sent,
        `For ${duration} from this response, Firefox loads this host only over HTTPS and allows no certificate exceptions.`,
        policy.includeSubDomains && "With includeSubDomains, the same applies to every subdomain.",
        policy.preload && "The preload directive asks to join browsers' preload lists; it does not mean the host is on one."),
    };
  }
  if (known === true) return { value: "Yes, known to Firefox", hint: KNOWN_HINT };
  if (known === false) {
    return { value: "No", hint: "No Strict-Transport-Security header, and Firefox did not already treat this host as HSTS." };
  }
  return { value: "not reported", hint: null };
}
