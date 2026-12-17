import { buildView, plural, countsLine } from "../lib/view.js";
import { reportText } from "../lib/report.js";

// The popup shows the active tab's record, read from storage.session, where
// background.js keeps it. It updates live while the page is still loading.
//
// All text from websites (URLs, names) is set with textContent, never as
// HTML, so a page cannot inject markup into the popup.

// Must match background.js and "host_permissions" in manifest.json.
const HOST_PERMISSIONS = { origins: ["*://*/*"] };
const STORAGE_PREFIX = "tab:";

const content = document.getElementById("content");
const originEl = document.getElementById("origin");
const copyBar = document.getElementById("copy");
const copyButton = document.getElementById("copy-button");
const copyStatus = document.getElementById("copy-status");

// Keys of the setups the user has expanded, kept across live updates.
const expanded = new Set();

function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "text") node.textContent = value;
    else if (key === "className") node.className = value;
    else node.setAttribute(key, value);
  }
  for (const child of children) if (child) node.append(child);
  return node;
}

// Icon paths in the view are relative to the extension root.
const iconSrc = (path) => "../" + path;

function renderMessage(message, hint, extra) {
  content.replaceChildren(el("div", { className: "message" }, [
    el("p", { text: message }),
    hint && el("p", { className: "hint", text: hint }),
    extra,
  ]));
}

// Text with names kept on one line: hyphenated words (ML-KEM-768) and RFC
// numbers (RFC 10024). The characters are unchanged, so copied text still
// has normal hyphens and spaces.
function keepNamesTogether(text) {
  return (text.match(/RFC \d+[;,)]?|\S+|\s+/g) ?? []).map((part) =>
    part.includes("-") || part.startsWith("RFC ")
      ? el("span", { className: "nowrap", text: part })
      : document.createTextNode(part));
}

// Symbols of the assessment levels (lib/assess.js). Colour is never the
// only signal: each level also has a symbol, and the text says the rest.
const SYMBOL = { good: "\u2713", warn: "!", bad: "\u2715", info: "" };

// A short label naming a finding, e.g. "! P-256", after a value or a
// section title. Its reason is in the hover text (rowHint, or the title's).
function renderTag(tag) {
  const symbol = SYMBOL[tag.level];
  return el("span", {
    className: `tag tag-${tag.level}`,
    text: symbol ? `${symbol} ${tag.text}` : tag.text,
  });
}

// Hover text of a details row, one part per line: what the value means,
// the reason for its label, and Firefox's own name. Empty if none.
function rowHint(row) {
  return [row.hint, row.tag?.hint, row.firefox && `Firefox name: ${row.firefox}`]
    .filter(Boolean).join("\n");
}

function renderDetails(section) {
  const rows = [];
  for (const row of section.rows) {
    // Cipher suite names have no spaces; keep them on one line.
    const nowrap = row.term === "Cipher suite" ? { className: "nowrap" } : {};
    const dd = el("dd", nowrap, keepNamesTogether(row.value));
    if (row.tag) dd.append(" ", renderTag(row.tag));
    if (row.detail) dd.append(el("span", { className: "detail", text: row.detail }));
    // The whole value explains itself on hover, not only the label.
    const hint = rowHint(row);
    if (hint) {
      dd.title = hint;
      dd.classList.add("has-hint");
    }
    // Rows of the certificate chain are indented under Certificate.
    rows.push(el("dt", { text: row.term, className: row.sub ? "sub" : "" }), dd);
  }
  const heading = el("h3", {}, [section.title]);
  // A finding about the whole section, e.g. "! Not post-quantum".
  if (section.tag) heading.append(" ", el("span", { title: section.tag.hint, className: "has-hint" }, [renderTag(section.tag)]));
  return [heading, el("dl", {}, rows)];
}

// Confidentiality and Authentication, each with its level, explained on
// hover.
function renderSummary(summary) {
  if (!summary.length) return null;
  return el("div", { className: "assess" }, summary.map((item) =>
    el("div", { className: `assess-row assess-${item.level}`, title: item.hint }, [
      el("span", { className: "sym", "aria-hidden": "true", text: SYMBOL[item.level] }),
      el("span", { className: "what", title: item.titleHint, text: item.title }),
      el("span", { className: "value" }, keepNamesTogether(item.value)),
    ])));
}

function renderPage(page) {
  return el("section", {}, [
    el("h2", {}, [el("span", { text: "This page" })]),
    el("div", { className: `page-head level-${page.level}` }, [
      el("img", { src: iconSrc(page.icon), alt: "" }),
      el("span", { className: "label", text: page.headline }),
    ]),
    renderSummary(page.summary),
    ...page.sections.flatMap(renderDetails),
  ]);
}

// A warning line; the level names after ": " (e.g. "TLS 1.3 · traditional")
// are each kept on one line.
function renderWarning(text) {
  const [message, levels] = text.split(": ");
  if (!levels) return el("p", { text: "Warning: " + text });
  const parts = [document.createTextNode(`Warning: ${message}: `)];
  levels.split(", ").forEach((level, i) => {
    if (i) parts.push(document.createTextNode(", "));
    parts.push(el("span", { className: "nowrap", text: level }));
  });
  return el("p", {}, parts);
}

function renderWarnings(warnings) {
  if (!warnings.length) return null;
  return el("div", { className: "warnings", role: "status" }, warnings.map(renderWarning));
}

function renderNotes(notes) {
  if (!notes.length) return null;
  return el("div", { className: "notes" }, notes.map((text) => el("p", { text })));
}

function renderSetup(setup) {
  const meta = countsLine(setup.origins.length, setup.unlisted > 0, setup.count, setup.fromCache);

  const items = setup.origins.map((o) => el("li", {}, [
    el("span", { className: "name", text: o.name }),
    el("span", { className: "n", text: String(o.count) }),
  ]));
  if (setup.unlisted) {
    items.push(el("li", { className: "note", text: `${plural(setup.unlisted, "response")} from further origins not listed.` }));
  }

  const details = el("details", {}, [
    el("summary", {}, [
      el("img", { src: iconSrc(setup.icon), alt: "" }),
      el("span", { className: "text" }, [
        el("div", { className: "title", text: setup.title }),
        setup.cipherSuite && el("div", { className: "cipher", text: setup.cipherSuite }),
        el("div", { className: "meta", text: meta }),
        setup.certErrors > 0 && el("div", {
          className: "cert",
          text: `${plural(setup.certErrors, "response")} with an overridden certificate error`,
        }),
      ]),
      el("span", { className: "chevron", "aria-hidden": "true", text: "›" }),
    ]),
    el("ul", { className: "origins" }, items),
  ]);
  if (expanded.has(setup.key)) details.open = true;
  details.addEventListener("toggle", () => {
    if (details.open) expanded.add(setup.key);
    else expanded.delete(setup.key);
  });
  return el("li", { "data-key": setup.key }, [details]);
}

// The setup row with this key, or null.
function setupRow(key) {
  return [...content.querySelectorAll("li[data-key]")].find((li) => li.dataset.key === key) ?? null;
}

let lastView = null; // JSON of the view on screen
let shownView = null; // the view on screen when there is a report to copy

// Copies the report of what the popup shows to the clipboard. Writing to
// the clipboard from a click needs no extra permission.
copyButton.addEventListener("click", async () => {
  if (!shownView) return;
  try {
    // getBrowserInfo() is a Firefox API; the report works without it.
    const firefox = await browser.runtime.getBrowserInfo().then((b) => b.version, () => null);
    await navigator.clipboard.writeText(reportText(shownView, {
      version: browser.runtime.getManifest().version,
      firefox,
      time: new Date(),
    }));
    copyStatus.textContent = "Copied.";
  } catch (e) {
    console.error("TLSView: could not copy the report", e);
    copyStatus.textContent = "Could not copy.";
  }
});

function renderView(view) {
  // Live updates often change nothing visible: leave the popup as it is, so
  // focus and scroll position stay and screen readers are not interrupted.
  const json = JSON.stringify(view);
  if (json === lastView) return;
  lastView = json;

  shownView = view.status === "ok" ? view : null;
  copyBar.hidden = !shownView;
  copyStatus.textContent = "";

  originEl.textContent = view.origin ?? "";
  if (view.status !== "ok") {
    renderMessage(view.message, view.hint);
    return;
  }
  // Keyboard focus on a setup is put back after the list is rebuilt.
  const focusedKey = document.activeElement?.closest?.("li[data-key]")?.dataset.key;
  renderOk(view);
  if (focusedKey) setupRow(focusedKey)?.querySelector("summary")?.focus();
}

function renderOk(view) {
  content.replaceChildren(
    renderPage(view.page),
    renderNotes(view.notes) ?? "",
    renderWarnings(view.warnings) ?? "",
    el("section", {}, [
      el("h2", {}, [
        el("span", { text: "TLS setups in this tab" }),
        el("span", { className: "count", text: countsLine(view.origins, view.originsMore, view.responses, view.fromCache) }),
      ]),
      el("ul", { className: "setups" }, view.setups.map(renderSetup)),
    ]),
  );
}

function renderPermissionRequest() {
  const button = el("button", { type: "button", text: "Allow access to all sites" });
  // permissions.request() needs a user action, such as this click. Firefox
  // shows its prompt on the tab, behind this popup, and ignores clicks on it
  // while the popup is open, so close the popup. The prompt stays open, and
  // Firefox grants the permission when the user allows it.
  button.addEventListener("click", () => {
    browser.permissions.request(HOST_PERMISSIONS);
    window.close();
  });
  renderMessage(
    "TLSView needs access to all sites to read their TLS details.",
    "Nothing is collected or sent anywhere.",
    button,
  );
}

async function start() {
  if (!(await browser.permissions.contains(HOST_PERMISSIONS))) {
    renderPermissionRequest();
    return;
  }
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  const key = STORAGE_PREFIX + tab.id;

  async function update() {
    const stored = await browser.storage.session.get(key);
    renderView(buildView(stored[key], tab.url));
  }

  // Live updates while the popup is open and the page keeps loading.
  browser.storage.onChanged.addListener((changes, area) => {
    if (area === "session" && key in changes) update();
  });
  await update();
}

start().catch((e) => {
  console.error("TLSView: could not show the popup", e);
  renderMessage("TLSView could not read this tab.", "Close the popup and open it again.");
});
