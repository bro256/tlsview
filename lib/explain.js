// A row's explanation, the text behind its "i" button, grouped into blocks
// for the popup. The text is lib/'s, one fact per line; each line goes into
// exactly one block, in its original order there.
//   [{ title, items: [{ label, text }] }], in BLOCKS order, empty blocks
//   left out; title null for the first block (the reason and what the
//   value means), label only for items shown as a term and its value.

const BLOCKS = [null, "Security", "NIST transition status", "Sizes", "Certificate", "Firefox name"];

const upper = (text) => text[0].toUpperCase() + text.slice(1);

// [block, pattern, item from the match], first match wins; other lines go
// into the first block as text.
const RULES = [
  // "NIST signing: deprecated through …", from lib/components.js.
  ["NIST transition status", /^NIST (signing|verifying|new key establishment|SHA-1 signing|SHA-1 verifying): (.+)$/,
    (m) => ({ label: upper(m[1]), text: m[2] })],
  // "NIST: ML-KEM is acceptable for all uses."
  ["NIST transition status", /^NIST: (.+)$/, (m) => ({ text: upper(m[1]) })],
  // "P-256: 128-bit classical security …", "RSA 2048: estimated 112-bit …",
  // "ML-KEM-768: NIST security category 3 (FIPS 203)."
  ["Security", /^[\w -]+: ((about|estimated|under) )?\d+-bit classical security\b.*$/, (m) => ({ text: m[0] })],
  ["Security", /^[\w-]+: NIST security category \d\b.*$/, (m) => ({ text: m[0] })],
  // Parts of a cipher suite before TLS 1.3 (lib/view.js).
  [null, /^(Key exchange|Authentication|Record protection|Key derivation): (.+)$/, (m) => ({ label: m[1], text: m[2] })],
  ["Sizes", /^(Client share|Server share|Shared secret|Public keys): (.+)$/, (m) => ({ label: m[1], text: m[2] })],
  // ML-DSA: "1952-byte public key, 3309-byte signature."
  ["Sizes", /^\d+-byte public key, \d+-byte signature\.$/, (m) => ({ text: m[0] })],
  // Whether Firefox checked the certificate's signature (lib/assess.js).
  ["Certificate", /^(Signed by the certificate above it|A root is trusted as stored)\b.*$/, (m) => ({ text: m[0] })],
  ["Certificate", /^(Subject CN|Issuer CN|Valid): (.+)$/, (m) => ({ label: m[1], text: m[2] })],
  ["Firefox name", /^Firefox name: (.+)$/, (m) => ({ text: m[1] })],
];

export function explanationBlocks(text) {
  const items = new Map(BLOCKS.map((title) => [title, []]));
  for (const line of (text ?? "").split("\n")) {
    if (!line) continue;
    let placed = false;
    for (const [title, pattern, item] of RULES) {
      const m = pattern.exec(line);
      if (m) {
        items.get(title).push(item(m));
        placed = true;
        break;
      }
    }
    if (!placed) items.get(null).push({ text: line });
  }
  return BLOCKS.filter((title) => items.get(title).length)
    .map((title) => ({ title, items: items.get(title) }));
}
