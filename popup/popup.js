import { buildView, plural, countsLine } from "../lib/view.js";
import { reportText } from "../lib/report.js";
import { explanationBlocks } from "../lib/explain.js";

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

// Explanation of a details row, one part per line: what the value means and
// Firefox's own name. Empty if none.
function rowHint(row) {
  return [row.hint, row.firefox && `Firefox name: ${row.firefox}`]
    .filter(Boolean).join("\n");
}

function renderDetails(section) {
  const rows = [];
  const seen = new Map(); // rows per term so far, for the "i" buttons' keys
  for (const row of section.rows) {
    const n = (seen.get(row.term) ?? 0) + 1;
    seen.set(row.term, n);
    // Cipher suite names have no spaces; keep them on one line.
    const nowrap = row.term === "Cipher suite" ? { className: "nowrap" } : {};
    const dd = el("dd", nowrap, keepNamesTogether(row.value));
    const hint = rowHint(row);
    if (hint) dd.append(...infoButton(`${section.title}/${row.term}/${n}`, row.term, explanationBlocks(hint)));
    if (row.detail) dd.append(el("span", { className: "detail", text: row.detail }));
    // Rows of the certificate chain are indented under Certificate.
    rows.push(el("dt", { text: row.term, className: row.sub ? "sub" : "" }), dd);
  }
  return [el("h3", { text: section.title }), el("dl", {}, rows)];
}

// Confidentiality and Authentication, each with its level; its "i" gives
// the reason, then what the line rates.
function renderSummary(summary) {
  if (!summary.length) return null;
  return el("div", { className: "assess" }, summary.map((item) => {
    const blocks = [...explanationBlocks(item.hint), { title: "What it rates", items: [{ text: item.titleHint }] }];
    return el("div", { className: `assess-row assess-${item.level}` }, [
      el("span", { className: "sym", "aria-hidden": "true", text: SYMBOL[item.level] }),
      el("span", { className: "what", text: item.title }),
      el("span", { className: "value" }, [...keepNamesTogether(item.value), ...infoButton(`summary/${item.title}`, item.title, blocks)]),
    ]);
  }));
}

// The "i" button after a value and its explanation, a popover. It opens on
// a click or with Enter or Space and stays open until clicked again,
// Escape, or a click elsewhere; resting the pointer on the button opens it
// too, until the pointer leaves both. One is open at a time. Manual
// popovers, so the behaviour is the same in every browser.
let popoverCount = 0;
let current = null; // { button, pop, pinned } of the open explanation
let pointerTimer = 0;
const OPEN_DELAY = 350;
const CLOSE_DELAY = 200;

function infoButton(key, label, blocks) {
  const id = `explanation-${++popoverCount}`;
  const pop = el("div", { id, popover: "manual", className: "pop" }, blocks.map((block) =>
    el("div", { className: "pop-block" }, [
      block.title && el("h4", { text: block.title }),
      ...renderItems(block.items),
    ])));
  const button = el("button", {
    type: "button", className: "ci", "data-info": key,
    "aria-label": `About ${label}`, "aria-expanded": "false", "aria-controls": id,
  });
  button.addEventListener("click", () => {
    if (current?.pop === pop && current.pinned) closeInfo();
    else openInfo(button, pop, true);
  });
  button.addEventListener("mouseenter", () => {
    clearTimeout(pointerTimer);
    if (current?.pinned) return;
    pointerTimer = setTimeout(() => openInfo(button, pop, false), OPEN_DELAY);
  });
  const leave = () => {
    clearTimeout(pointerTimer);
    if (current?.pop === pop && !current.pinned) pointerTimer = setTimeout(closeInfo, CLOSE_DELAY);
  };
  button.addEventListener("mouseleave", leave);
  pop.addEventListener("mouseenter", () => clearTimeout(pointerTimer));
  pop.addEventListener("mouseleave", leave);
  return [button, pop];
}

// Items with a label as a two-column list, the others as paragraphs, in
// their order.
function renderItems(items) {
  const out = [];
  let pairs = null;
  for (const item of items) {
    if (item.label) {
      if (!pairs) out.push(pairs = el("dl", { className: "pop-pairs" }));
      pairs.append(el("dt", { text: item.label }), el("dd", {}, keepNamesTogether(item.text)));
    } else {
      pairs = null;
      out.push(el("p", {}, keepNamesTogether(item.text)));
    }
  }
  return out;
}

function openInfo(button, pop, pinned) {
  clearTimeout(pointerTimer);
  if (current && current.pop !== pop) closeInfo();
  if (!current) {
    pop.showPopover();
    button.setAttribute("aria-expanded", "true");
    current = { button, pop, pinned };
    placeInfo();
  } else if (pinned) {
    current.pinned = true;
  }
}

function closeInfo() {
  clearTimeout(pointerTimer);
  if (!current) return;
  if (current.pop.matches(":popover-open")) current.pop.hidePopover();
  current.button.setAttribute("aria-expanded", "false");
  current = null;
}

// Under the button's row, or above it if there is more room there, across
// the 2 px gap to the next row, so the row stays whole and no part of a
// neighbouring row shows; a taller explanation scrolls inside. Kept inside
// the popup window, left of its scrollbar.
const GAP = 2;
const MARGIN = 8;
function placeInfo() {
  if (!current) return;
  const { button, pop } = current;
  const { clientWidth, clientHeight } = document.documentElement;
  const b = button.getBoundingClientRect();
  const row = button.closest("dd, .assess-row").getBoundingClientRect();
  const width = Math.min(420, clientWidth - 2 * MARGIN);
  pop.style.width = `${width}px`;
  pop.style.left = `${Math.max(MARGIN, Math.min(b.right + MARGIN - width, clientWidth - width - MARGIN))}px`;
  pop.style.maxHeight = "";
  const height = pop.offsetHeight;
  const below = clientHeight - row.bottom - GAP - MARGIN;
  const above = row.top - GAP - MARGIN;
  const under = height <= below || below >= above;
  const room = Math.max(60, under ? below : above);
  if (height > room) pop.style.maxHeight = `${room}px`;
  pop.style.top = `${under ? row.bottom + GAP : row.top - GAP - Math.min(height, room)}px`;
}

document.addEventListener("pointerdown", (e) => {
  if (current && !current.pop.contains(e.target) && !current.button.contains(e.target)) closeInfo();
});
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || !current) return;
  const { button } = current;
  closeInfo();
  button.focus();
});
// The popover is fixed; its button moves when the popup scrolls or
// resizes.
addEventListener("scroll", (e) => {
  if (current && !current.pop.contains(e.target)) placeInfo();
}, { capture: true, passive: true });
addEventListener("resize", placeInfo);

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

// The "i" button with this key, or null.
function infoButtonFor(key) {
  return [...content.querySelectorAll("button[data-info]")].find((b) => b.dataset.info === key) ?? null;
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
    closeInfo();
    renderMessage(view.message, view.hint);
    return;
  }
  // Keyboard focus on a setup or an "i" button, and an open explanation, are
  // put back after the content is rebuilt.
  const focusedKey = document.activeElement?.closest?.("li[data-key]")?.dataset.key;
  const focusedInfo = document.activeElement?.dataset?.info;
  const reopen = current && { key: current.button.dataset.info, pinned: current.pinned };
  closeInfo();
  renderOk(view);
  if (focusedKey) setupRow(focusedKey)?.querySelector("summary")?.focus();
  if (focusedInfo) infoButtonFor(focusedInfo)?.focus();
  const again = reopen && infoButtonFor(reopen.key);
  if (again) openInfo(again, document.getElementById(again.getAttribute("aria-controls")), reopen.pinned);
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
