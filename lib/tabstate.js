// Per-tab record of the TLS setups a page used.
//
// A setup is one combination of TLS version, key exchange group and cipher
// suite. Responses are grouped by setup, with the origins that used it.
//
// Stores raw values reported by Firefox, not classifications, so the record
// stays correct if the classification logic changes.
//
// Privacy: only origins are stored (scheme, host and port), never paths,
// query strings or fragments; TLS is negotiated per origin, so the origin is
// what a setup applies to. Of the page's certificate chain, only the key
// type, signature algorithm, subject and issuer common names and validity
// period of each certificate (lib/certkeys.js) and, when the root was added
// to this computer, the root's common name (lib/certroot.js) are stored,
// never the certificates. The chain's names are shown in the popup's
// explanations only, not in the report. The record is kept in
// storage.session (memory only, never written to disk) and deleted when the
// tab closes.
//
// Shape (plain objects only, so it can be saved with storage.session):
// {
//   format: FORMAT,                    // records in another format are dropped
//   pageOrigin: "https://example.com" or null if not seen,
//   mainFrame: {                       // the page itself, or null
//     state, protocolVersion, keaGroupName, cipherSuite, missingTls,
//     signatureSchemeName,
//     hsts, usedEch,                   // SecurityInfo, null if missing
//     usedDelegatedCredentials,        // SecurityInfo, null if missing
//     certificateTransparency,         // SecurityInfo's
//                                      // certificateTransparencyStatus,
//                                      // null if missing
//     hstsHeader,                      // Strict-Transport-Security value or null
//     httpVersion,                     // "1.1", "2.0", "3.0" or null, see
//                                      // httpVersionOf()
//     certError,                       // see certErrorOf()
//     localRoot,                       // { commonName } or null, see
//                                      // localRootOf() in lib/certroot.js
//     chainKeys,                       // [{ role, key, signature,
//                                      //   subjectName, issuerName,
//                                      //   selfIssued, builtInRoot,
//                                      //   validity }] or
//                                      // null, see chainKeysOf() in
//                                      // lib/certkeys.js
//   },
//   setups: {
//     "<setup key>": {
//       state, protocolVersion, keaGroupName, cipherSuite,
//                                      // as reported; missing values are null
//       missingTls,                    // see setupOf()
//       count,                         // responses with this setup
//       fromCache,                     // of which served from the disk cache
//       certErrors,                    // of which with an overridden
//                                      // certificate error, see certErrorOf()
//       signatures: { "<signatureSchemeName>": count },
//       origins: { "<origin>": count },  // responses per origin, at most
//                                        // MAX_ITEMS origins
//       unlisted,                      // responses from origins beyond MAX_ITEMS
//     },
//   },
// }

import { hstsHeaderOf } from "./hsts.js";
import { localRootOf } from "./certroot.js";
import { chainKeysOf } from "./certkeys.js";

export const MAX_ITEMS = 100;
export const FORMAT = 6;

function parse(url) {
  try {
    const u = new URL(url);
    // URL.origin is the string "null" for schemes without an origin.
    return u.origin === "null" ? null : u;
  } catch {
    return null;
  }
}

// Origin of a URL (scheme://host:port), or null.
export function originOf(url) {
  return parse(url)?.origin ?? null;
}

export function newTabState() {
  return { format: FORMAT, pageOrigin: null, mainFrame: null, setups: {} };
}

// The values that define a setup. For "insecure" (no TLS), Firefox reports
// only the state, so the other values are null.
//
// Firefox also reports "insecure" for some https responses, e.g. a request
// aborted before the connection was validated. missingTls marks those: an
// https or wss URL with state "insecure". They are not plain HTTP.
export function setupOf(info, url) {
  const state = info.state ?? null;
  return {
    state,
    protocolVersion: info.protocolVersion ?? null,
    keaGroupName: info.keaGroupName ?? null,
    cipherSuite: info.cipherSuite ?? null,
    missingTls: state === "insecure" && /^(https|wss):/i.test(url ?? ""),
  };
}

// Certificate error that was overridden for this connection, or null.
// Firefox normally refuses a connection whose certificate fails
// verification. If the user added an exception, the connection is made and
// SecurityInfo flags the error that was overridden (SecurityInfo.sys.mjs):
//   isUntrusted:          the certificate is not trusted, e.g. unknown
//                         issuer or self-signed.
//   isDomainMismatch:     the certificate is not valid for the host name.
//   isNotValidAtThisTime: the certificate is expired or not yet valid.
// Firefox reports one category per connection. With an overridden error the
// server's identity is not verified, whatever the key exchange.
export function certErrorOf(info) {
  if (info.isUntrusted) return "untrusted";
  if (info.isDomainMismatch) return "domain-mismatch";
  if (info.isNotValidAtThisTime) return "not-valid-at-this-time";
  return null;
}

export function setupKey(setup) {
  return [setup.state, setup.protocolVersion, setup.keaGroupName, setup.cipherSuite,
    setup.missingTls ? "missing-tls" : ""].join("|");
}

// Origin of the top-level document a request was made for, or null if not
// known. Uses onHeadersReceived details:
//   frameAncestors: frames from the immediate parent up to the top-level
//                   document; empty for requests made by the top-level one.
//   documentUrl:    the document the request was made from.
export function topDocumentOrigin(details) {
  const ancestors = details.frameAncestors;
  const url = ancestors && ancestors.length
    ? ancestors[ancestors.length - 1].url
    : details.documentUrl;
  return url ? originOf(url) : null;
}

// False for a response made for a different top-level page than the one
// recorded: for example, a slow response from the previous page arriving
// after the new page started. A main_frame response always starts a page.
// Responses from the same origin cannot be told apart this way and count.
export function isFromCurrentPage(state, details) {
  if (details.type === "main_frame" || !state.pageOrigin) return true;
  const top = topDocumentOrigin(details);
  return top === null || top === state.pageOrigin;
}

// The HTTP version from the status line Firefox builds for webRequest,
// "HTTP/<major>.<minor> <status> <text>" (ChannelWrapper.cpp): "3.0" for
// HTTP/3 (QUIC), "2.0", "1.1" or "1.0"; null if missing or another form.
export function httpVersionOf(statusLine) {
  return /^HTTP\/(\d\.\d) /.exec(statusLine ?? "")?.[1] ?? null;
}

// Records one response in the tab state, in place. Returns the state.
//   response: { type, url, fromCache, responseHeaders, statusLine } from onHeadersReceived details.
//   info:     SecurityInfo from getSecurityInfo().
export function recordResponse(state, response, info) {
  const origin = originOf(response.url);
  if (!origin) return state;

  const setup = setupOf(info, response.url);
  const entry = (state.setups[setupKey(setup)] ??= {
    ...setup,
    count: 0,
    fromCache: 0,
    certErrors: 0,
    signatures: {},
    origins: {},
    unlisted: 0,
  });

  entry.count += 1;
  if (response.fromCache) entry.fromCache += 1;
  const certError = certErrorOf(info);
  if (certError) entry.certErrors += 1;
  if (info.signatureSchemeName) {
    entry.signatures[info.signatureSchemeName] = (entry.signatures[info.signatureSchemeName] ?? 0) + 1;
  }
  if (origin in entry.origins || Object.keys(entry.origins).length < MAX_ITEMS) {
    entry.origins[origin] = (entry.origins[origin] ?? 0) + 1;
  } else {
    entry.unlisted += 1;
  }

  if (response.type === "main_frame") {
    state.pageOrigin = origin;
    state.mainFrame = {
      ...setup,
      signatureSchemeName: info.signatureSchemeName ?? null,
      hsts: info.hsts ?? null,
      usedEch: info.usedEch ?? null,
      usedDelegatedCredentials: info.usedDelegatedCredentials ?? null,
      certificateTransparency: info.certificateTransparencyStatus ?? null,
      hstsHeader: hstsHeaderOf(response.responseHeaders),
      httpVersion: httpVersionOf(response.statusLine),
      certError,
      localRoot: localRootOf(info),
      chainKeys: chainKeysOf(info),
    };
  }
  return state;
}
