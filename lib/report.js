import { countsLine } from "./view.js";

// Level symbols in plain text, with a space; none for "info".
const SYMBOL = { good: "\u2713 ", warn: "! ", bad: "\u2715 ", info: "" };

// Plain-text report of a tab, for pasting into a ticket, a mail or notes.
// Built from the same view the popup shows (lib/view.js), so it contains
// exactly what is on screen: origins only, never paths or queries.
//
//   view: buildView() result with status "ok".
//   meta: { version, firefox, time } - TLSView version, Firefox version
//         (or null) and the time of the report as a Date.
// Returns the text, lines separated by "\n".
export function reportText(view, meta) {
  const lines = [
    "TLSView report",
    `Page: ${view.origin}`,
    // Seconds are enough; the time is in UTC ("Z").
    `Time: ${meta.time.toISOString().replace(/\.\d+Z$/, "Z")}`,
    `Checked with: ${meta.firefox ? `Firefox ${meta.firefox}, ` : ""}TLSView ${meta.version}`,
    "",
    `This page: ${view.page.headline}`,
  ];
  for (const item of view.page.summary) {
    lines.push(`  ${item.title}: ${SYMBOL[item.level]}${item.value}`, ...item.hint.split("\n").map((line) => `    ${line}`));
  }
  for (const section of view.page.sections) {
    const label = (tag) => (tag ? ` [${SYMBOL[tag.level]}${tag.text}]` : "");
    lines.push(`  ${section.title}${label(section.tag)}`);
    // Firefox's own name is kept, as in the popup's hover texts; the chain
    // is indented under Certificate, as in the popup.
    for (const { term, value, tag, firefox, detail, validity, sub } of section.rows) {
      const name = firefox ? ` (Firefox name: ${firefox})` : "";
      const valid = validity ? `; valid ${validity}` : "";
      lines.push(`${sub ? "      " : "    "}${term}: ${value}${name}${label(tag)}${detail ? `; ${detail}` : ""}${valid}`);
    }
  }
  if (view.notes.length) {
    lines.push("", "Notes:");
    for (const note of view.notes) lines.push(`  - ${note}`);
  }
  if (view.warnings.length) {
    lines.push("", "Warnings:");
    for (const warning of view.warnings) lines.push(`  - ${warning}`);
  }
  lines.push(
    "",
    `TLS setups in this tab: ${countsLine(view.origins, view.originsMore, view.responses, view.fromCache)}`,
  );
  for (const setup of view.setups) {
    lines.push(
      "",
      `  ${setup.title}`,
      `    Cipher suite: ${setup.cipherSuite ?? "not reported"}`,
      `    ${countsLine(setup.origins.length, setup.unlisted > 0, setup.count, setup.fromCache)}`,
    );
    if (setup.certErrors > 0) {
      lines.push(`    ${setup.certErrors} with an overridden certificate error`);
    }
    for (const origin of setup.origins) lines.push(`      ${origin.name}  ${origin.count}`);
    if (setup.unlisted) lines.push(`      further origins, not listed  ${setup.unlisted}`);
  }
  lines.push(
    "",
    "The level rates the key exchange. Certificates are verified by Firefox, not by TLSView.",
    "A response from cache shows the connection that originally fetched it.",
  );
  return lines.join("\n");
}
