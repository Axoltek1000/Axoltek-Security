// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
// Screenshot capture for the guided tour and the user guide (design F 4c), driven by
// tools/axoltek/tutorial/SHOTLIST.json.
//
// It starts the real GUI through the TEST-ONLY launcher tools/tests/e2e/gui_sim_launcher.py (owner decision 8:
// simulated hosts by test-only injection; production code has no simulation switch) in a throwaway sandbox per
// language, drives it in headless Chrome/Edge over the DevTools protocol (Node built-ins only: fetch, WebSocket,
// child_process) and writes one clipped PNG per SHOTLIST entry and language:
//   tools/axoltek/tutorial/img/<lang>/<id>.png        (English tour pictures: tools/axoltek/tutorial/img/<id>.png,
//                                                      where the GUI serves English from)
//
// Privacy: only synthetic data is typed (10.99.0.0/24 hosts, the fixture's dummy strings). BEFORE every capture the
// page text (visible text, title, form values) and the text drawn inside the clipped region without being page text
// (placeholders of empty inputs, SVG text, CSS generated content) are checked: they must not contain the real account
// name (os.userInfo().username) or machine name (os.hostname()), nor any IPv4 address outside the documentation /
// simulation ranges in SHOTLIST.allowed_ipv4_prefixes (plus the two pinned product addresses). On a hit the whole run
// is aborted (exit 3) and nothing of the current language is written. Every page request must stay on loopback (or
// be the sandbox's own report file); any other is blocked and aborts the run as well. `--self-test` checks the
// matchers on fixed strings without a browser.
// Staging: each language is captured into a temporary folder and copied into place only when every shot of it
// succeeded (one retry of the whole language in a fresh sandbox), so a failed run never mixes pictures of two runs.
// Size: a picture over limits.max_bytes is first cut shorter at full size (down to limits.min_crop of its height),
// and only then scaled (0.9, 0.8 at most).
// Determinism: deviceScaleFactor 1, a fixed viewport, animations / transitions / caret frozen by injected CSS, the
// run timer hidden, and the launcher's simulated clock (fixed epoch) for every server-side date.
//
// Usage (from the repository root; Windows recommended, it has the CJK fonts):
//   node tools/tests/capture-gui-screenshots.mjs                      # all languages, all shots
//   node tools/tests/capture-gui-screenshots.mjs --langs en,ja        # a subset of languages
//   node tools/tests/capture-gui-screenshots.mjs --only step1,scope-card   # a subset of shots (setup still runs)
//   node tools/tests/capture-gui-screenshots.mjs --out <dir>          # write <dir>/<lang>/<id>.png instead (review)
//   node tools/tests/capture-gui-screenshots.mjs --work <dir>         # sandbox base (must be below the system temp)
// Env: CHROME_PATH (browser binary), PYTHON (interpreter tried first; see tools/tests/lib/cdp.mjs).
// Exit codes: 0 = all shots written, 1 = some shot failed (see the list), 2 = harness error, 3 = privacy abort.
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { TOOLS, createHarness, findBrowser, freePort, identityLeaks, identityNeedles, isLocalUrl, killTree, pythonCandidates, sleep } from "./lib/cdp.mjs";

// ------------------------------------------------------------------------------------------------ options
const argv = process.argv.slice(2);
const opt = name => { const i = argv.indexOf(name); return i >= 0 && i + 1 < argv.length ? argv[i + 1] : null; };
const SHOTLIST_PATH = join(TOOLS, "axoltek", "tutorial", "SHOTLIST.json");
const SHOTLIST = JSON.parse(readFileSync(SHOTLIST_PATH, "utf-8"));
const IMG_DIR = join(TOOLS, "axoltek", "tutorial", "img");
const OUT_DIR = opt("--out") ? resolve(opt("--out")) : null;
const WORK = opt("--work") ? resolve(opt("--work")) : tmpdir();
const langArg = (opt("--langs") || "all").trim();
const LANGS = langArg === "all" ? SHOTLIST.langs : langArg.split(",").map(s => s.trim()).filter(Boolean);
const ONLY = opt("--only") ? new Set(opt("--only").split(",").map(s => s.trim()).filter(Boolean)) : null;
const VERBOSE = argv.includes("--verbose");
const KEEP = argv.includes("--keep-sandbox");      // debugging: leave the sandbox folders in place
for (const l of LANGS) if (!SHOTLIST.langs.includes(l)) { console.error(`FAIL  unknown language '${l}'`); process.exit(2); }
if (ONLY) for (const id of ONLY) if (!SHOTLIST.shots.some(s => s.id === id)) { console.error(`FAIL  unknown shot '${id}'`); process.exit(2); }
const LIMITS = SHOTLIST.limits;
const VIEW = SHOTLIST.viewport;
const ALLOWED_IP = SHOTLIST.allowed_ipv4_prefixes;
// Each allowed prefix is whole octets ending in "." ("192.0.2."), so "192.0.2" cannot also let 192.0.20.x through.
for (const p of ALLOWED_IP) if (!/^(\d{1,3}\.){1,3}$/.test(p)) { console.error(`FAIL  SHOTLIST allowed_ipv4_prefixes '${p}' must be whole octets ending in '.'`); process.exit(2); }
// Fixed addresses that are part of the GUI page itself (loopback default, the handheld's own hotspot). The set is
// pinned here (and in tools/axoltek/tests/test_gui_tutorial_shots.py), so adding a home-router address such as
// 192.168.1.1 to SHOTLIST.json cannot excuse it; each must also appear in tools/gui_server.py as a whole address.
const PRODUCT_IP_PINNED = new Set(["127.0.0.1", "192.168.4.1"]);
const GUI_SOURCE = readFileSync(join(TOOLS, "gui_server.py"), "utf-8");
const PRODUCT_IP = new Set(Object.keys(SHOTLIST.product_ipv4 || {}).filter(k => !k.startsWith("_")));
const wholeIp = ip => new RegExp(`(?<!\\d|\\d\\.)${ip.replace(/\./g, "\\.")}(?!\\d|\\.\\d)`);
for (const ip of PRODUCT_IP) {
  if (!PRODUCT_IP_PINNED.has(ip)) { console.error(`FAIL  SHOTLIST product_ipv4 ${ip} is not one of the pinned product addresses`); process.exit(2); }
  if (!wholeIp(ip).test(GUI_SOURCE)) { console.error(`FAIL  SHOTLIST product_ipv4 ${ip} does not appear in tools/gui_server.py`); process.exit(2); }
}
// The GUI's own placeholder texts: every placeholder="..." literal of tools/gui_server.py and the translation of every
// data-i18n-ph key it uses (tools/axoltek/locales/<lang>.json). Only an exact match is product text.
const PRODUCT_PLACEHOLDERS = (() => {
  const unesc = v => v.replace(/&#10;/g, "\n").replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
  const out = new Set([...GUI_SOURCE.matchAll(/\splaceholder="([^"]*)"/g)].map(m => unesc(m[1])));
  const keys = new Set([...GUI_SOURCE.matchAll(/data-i18n-ph="([^"]+)"/g)].map(m => m[1]));
  const locDir = join(TOOLS, "axoltek", "locales");
  for (const f of existsSync(locDir) ? readdirSync(locDir).filter(f => f.endsWith(".json")) : []) {
    try { const cat = JSON.parse(readFileSync(join(locDir, f), "utf-8")); for (const k of keys) if (typeof cat[k] === "string") out.add(cat[k]); } catch {}
  }
  return out;
})();
// The only address a product placeholder may show: the network address of the CIDR example (not a host).
const PLACEHOLDER_EXAMPLE_CIDR = /(?<!\d|\d\.)10\.0\.0\.0\/\d{1,2}(?!\d)/g;
/** The part of a placeholder the address check sees: an exact product placeholder minus its CIDR example. */
const placeholderChecked = p => (PRODUCT_PLACEHOLDERS.has(p) ? p.replace(PLACEHOLDER_EXAMPLE_CIDR, "") : p);
const WELL_KNOWN_IP = new Set(Object.keys(SHOTLIST.well_known_ipv4 || {}).filter(k => !k.startsWith("_")));
for (const ip of WELL_KNOWN_IP) if (!/^(169\.254\.169\.254|0\.0\.0\.0)$/.test(ip)) { console.error(`FAIL  SHOTLIST well_known_ipv4 ${ip} is not a protocol-defined constant`); process.exit(2); }
const LAUNCHER = join(TOOLS, "tests", "e2e", "gui_sim_launcher.py");
const FIXTURE_HOSTS = JSON.parse(readFileSync(join(TOOLS, "tests", "e2e", "fixtures", "hosts.json"), "utf-8"));
const DUMMY_PASSWORD = FIXTURE_HOSTS.dummy_password;   // synthetic; the simulated WinRM replayer accepts only this one
const SIM_PERSON = "A. Example (SIMULATED)";
const VOCAB = new Set(["viewport-top", "open-card", "open-details", "open-help", "open-wizard", "focus", "switch-tab",
  "fill-demo-scope", "set-tier", "cw-tab", "fill-demo-authorization", "fill-demo-host", "show-demo-scan-key",
  "show-fingerprint-dialog", "fixture-feed-status", "load-frameworks", "open-frameworks", "build-pack", "open-results",
  "simulated-run", "sample-engagement", "open-report", "demo-swarm", "demo-approvals", "demo-watch", "demo-respond", "demo-defence",
  "open-warroom", "phone-view"]);
for (const s of SHOTLIST.shots) for (const st of s.setup) {
  if (!VOCAB.has(st.split(":")[0])) { console.error(`FAIL  SHOTLIST ${s.id}: setup step '${st}' is not in the vocabulary`); process.exit(2); }
}

/** Where a shot of a language is written. */
function shotPath(lang, shot, base = IMG_DIR) {
  if (!OUT_DIR && shot.kind === "tour" && lang === "en") return join(base, `${shot.id}.png`);
  return join(OUT_DIR || base, lang, `${shot.id}.png`);
}

// ------------------------------------------------------------------------------------------------ privacy
class PrivacyAbort extends Error {}
const NEEDLES = identityNeedles();
// Only a digit, or a dot that continues with a digit, makes the match part of a longer number: an address at the
// end of a sentence ("Cannot reach 192.168.1.20.") or before one ("192.168.1.1. Next") is still found.
const IPV4 = /(?<!\d|\d\.)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\d|\.\d)/g;
/** IPv4 addresses in text that are not synthetic (documentation ranges / the simulation's 10.99.0.0/16). */
function foreignIps(text) {
  const out = new Set();
  for (const m of String(text || "").matchAll(IPV4)) {
    if (m.slice(1, 5).some(o => Number(o) > 255)) continue;   // not an address (a version number or similar)
    if (!ALLOWED_IP.some(p => m[0].startsWith(p)) && !PRODUCT_IP.has(m[0]) && !WELL_KNOWN_IP.has(m[0])) out.add(m[0]);
  }
  return [...out];
}
/** Whole-word, any-case identity needle search (as identityLeaks in lib/cdp.mjs does for the page text). */
const identityHits = (text, needles) => needles.filter(n =>
  new RegExp(`(?<![A-Za-z0-9])${n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![A-Za-z0-9])`, "i").test(String(text || ""))).length;

// --self-test: the privacy matchers on fixed strings (no browser, no GUI); run by test_gui_tutorial_shots.py.
if (argv.includes("--self-test")) {
  const cases = [
    ["Cannot reach 192.168.1.20.", ["192.168.1.20"]],
    ["192.168.1.1. Next", ["192.168.1.1"]],
    ["gateway 192.168.1.1, ok", ["192.168.1.1"]],
    ["(172.16.5.4)", ["172.16.5.4"]],
    ["host 10.99.0.20 and 192.0.2.7.", []],
    ["198.51.100.9 203.0.113.250", []],
    ["192.0.20.5 and 192.0.200.1", ["192.0.20.5", "192.0.200.1"]],
    ["10.990.1.2 is not an address; 10.99.1.2.3 is a version", []],
    ["v1.2.3.4.5 build", []],
    ["version 300.1.1.1", []],
    ["pairing http://192.168.4.1 and http://127.0.0.1:11434", []],
    ["metadata 169.254.169.254.", []],
  ];
  let bad = 0;
  for (const [text, want] of cases) {
    const got = foreignIps(text);
    if (got.join() !== want.join()) { bad++; console.log(`FAIL  foreignIps(${JSON.stringify(text)}) = ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`); }
  }
  for (const [text, n] of [["user SimUser here", 1], ["SimUsers", 0], ["simuser.", 1], ["xSimUser", 0]]) {
    if (identityHits(text, ["SimUser"]) !== n) { bad++; console.log(`FAIL  identityHits(${JSON.stringify(text)}) != ${n}`); }
  }
  for (const [p, want] of [["e.g. 10.0.0.0/24", []], ["192.168.1.1", ["192.168.1.1"]], ["http://192.168.1.50:11434", ["192.168.1.50"]],
                           ["my net 10.0.0.0/24", ["10.0.0.0"]], ["1.1.1.1", ["1.1.1.1"]]]) {
    const got = foreignIps(placeholderChecked(p));
    if (got.join() !== want.join()) { bad++; console.log(`FAIL  placeholder ${JSON.stringify(p)} -> ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`); }
  }
  for (const ip of ["192.168.1.1", "10.0.0.1"]) if (PRODUCT_IP_PINNED.has(ip)) { bad++; console.log(`FAIL  ${ip} is pinned as a product address`); }
  if (!wholeIp("10.0.0.1").test("x 10.0.0.1 y") || wholeIp("10.0.0.1").test("x 10.0.0.10 y")) { bad++; console.log("FAIL  wholeIp matches inside a longer address"); }
  console.log(bad ? `self-test: ${bad} failure(s)` : "self-test: ok");
  process.exit(bad ? 1 : 0);
}
const PAGE_TEXT = `(() => {
  const parts = [document.title];
  const grab = doc => { try {
    parts.push(doc.body ? doc.body.innerText : "");
    for (const el of doc.querySelectorAll("input, textarea, select")) parts.push(String(el.value || ""));
    for (const f of doc.querySelectorAll("iframe, frame")) { try { if (f.contentDocument) grab(f.contentDocument); } catch {} }
  } catch {} };
  grab(document);
  return parts.join("\\n");
})()`;
// The repository's real location below the profile (for example "<profile>\Documents\Projects\axoltek") is the
// operator's own folder layout: the run console echoes it. It is shown as "Axoltek" in the pictures (maskPaths) and
// a capture is refused if it is still on the page.
const REPO_TAIL = (() => {
  const home = homedir(), repo = resolve(TOOLS, "..");
  const rel = relative(home, repo);
  const tail = rel && !rel.startsWith("..") && !isAbsolute(rel) ? rel : repo.replace(/^[A-Za-z]:[\\/]/, "").replace(/^\//, "");
  return [...new Set([tail, tail.replace(/\\/g, "/"), tail.replace(/\//g, "\\")])].filter(t => t.length >= 4);
})();
// The sandbox folder's random name is shown as a fixed one, so the pictures do not change from run to run.
let sandboxMask = [];
async function maskPaths(page) {
  return call(pairs => {
    let n = 0;
    const fix = s => { let o = s; for (const [t, r] of pairs) o = o.split(t).join(r); if (o !== s) n++; return o; };
    const walk = root => {
      const tw = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
      for (let node = tw.nextNode(); node; node = tw.nextNode()) { const v = fix(node.nodeValue); if (v !== node.nodeValue) node.nodeValue = v; }
    };
    if (document.body) walk(document.body);
    for (const el of document.querySelectorAll("input, textarea")) { const v = fix(el.value || ""); if (v !== el.value) el.value = v; }
    return n;
  }, [...REPO_TAIL.map(t => [t, "Axoltek"]), ...sandboxMask]);
}
/** Text that is drawn but is not in innerText or a form value, inside the clipped region (document coordinates):
 *  the placeholder of an empty visible input / textarea, SVG text, and CSS generated content (::before / ::after).
 *  Canvas pixels cannot be read back as text; the GUI draws no text on a canvas in the captured regions. */
const drawnText = rect => call(rect => {
  const parts = [], ph = [];
  const hit = el => {
    for (const b of el.getClientRects()) {
      if (b.width > 0 && b.height > 0 && b.right + scrollX > rect.x && b.left + scrollX < rect.x + rect.width &&
          b.bottom + scrollY > rect.y && b.top + scrollY < rect.y + rect.height) return true;
    }
    return false;
  };
  const shown = el => { const cs = getComputedStyle(el); return cs.visibility !== "hidden" && cs.display !== "none" && Number(cs.opacity) > 0; };
  for (const el of document.querySelectorAll("input[placeholder], textarea[placeholder]")) {
    if (!el.value && el.placeholder && hit(el) && shown(el)) ph.push(el.placeholder);
  }
  for (const el of document.querySelectorAll("svg text, svg title, svg desc")) if (hit(el) || (el.parentElement && hit(el.parentElement))) parts.push(el.textContent || "");
  for (const el of document.querySelectorAll("body *")) {
    if (!hit(el)) continue;
    for (const ps of ["::before", "::after", "::marker"]) {
      const c = getComputedStyle(el, ps).content;
      if (c && c !== "none" && c !== "normal" && /["']/.test(c)) parts.push(c);
    }
  }
  return { placeholders: ph, other: parts.join("\n") };
}, rect);

async function assertPrivate(page, id, rect) {
  const hits = await identityLeaks(page, NEEDLES);
  if (hits.length) throw new PrivacyAbort(`${id}: the page shows the real account or machine name (${hits.length} match(es)); aborted, nothing captured`);
  const drawn = rect ? await drawnText(rect) : { placeholders: [], other: "" };
  if (identityHits(drawn.placeholders.join("\n") + "\n" + drawn.other, NEEDLES)) throw new PrivacyAbort(`${id}: a placeholder, SVG text or generated content in the picture shows the real account or machine name; aborted, nothing captured`);
  // Placeholders get the same address check, with one pinned exception: the network address 10.0.0.0 of the GUI's
  // own CIDR example ("e.g. 10.0.0.0/24", placeholderExempt). Host addresses in placeholders (192.168.1.1, ...) abort.
  const text = (await page.evaluate(PAGE_TEXT)) + "\n" + drawn.other + "\n" + drawn.placeholders.map(placeholderChecked).join("\n");
  if (REPO_TAIL.some(t => text.includes(t))) throw new PrivacyAbort(`${id}: the page shows the repository's real folder path; aborted, nothing captured`);
  const ips = foreignIps(text);
  if (ips.length) throw new PrivacyAbort(`${id}: the page shows ${ips.length} IPv4 address(es) outside the synthetic ranges (${ips.map(ip => ip.replace(/\.\d+$/, ".x")).join(", ")}); aborted, nothing captured`);
}

// ------------------------------------------------------------------------------------------------ harness
if (typeof WebSocket !== "function") { console.error(`FAIL  Node.js ${process.versions.node} has no built-in WebSocket; Node 22 or newer is needed.`); process.exit(2); }
const h = createHarness();
const browser = findBrowser();
if (!browser) await h.fail(2, "FAIL  no Chrome/Edge found (set CHROME_PATH).");
mkdirSync(WORK, { recursive: true });
const DEAD_PROXY_PORT = await freePort();
let page = null;
for (let i = 0; i < 3 && !page; i++) {
  try {
    page = await h.openBrowser(browser, { width: VIEW.width, height: VIEW.height, extraArgs: [
      `--proxy-server=http://127.0.0.1:${DEAD_PROXY_PORT}`, "--disable-background-networking", "--disable-component-update",
      "--disable-sync", "--no-pings", "--disable-domain-reliability", "--disable-client-side-phishing-detection",
      "--disable-default-apps", "--disable-extensions", "--metrics-recording-only", "--safebrowsing-disable-auto-update",
      "--hide-scrollbars", "--font-render-hinting=none", "--lang=en-US", "--allow-file-access-from-files"] });
  } catch (e) { console.log(`INFO  browser attach attempt ${i + 1} failed: ${e.message}`); await sleep(1000); }
}
if (!page) await h.fail(2, "FAIL  could not attach to the headless browser.");
const { send } = page;

async function call(fn, ...args) {
  let src = fn.toString();
  // Object-method shorthand ("name(a) {...}", "async name(a) {...}", "\"quoted-name\"(a) {...}") is not an
  // expression on its own: turn it into a function expression.
  const q = /^(async\s+)?"[^"]*"\s*\(/.exec(src);
  if (q) src = (q[1] || "") + "function " + src.slice(q[0].length - 1);
  const m = /^(async\s+)?([A-Za-z_$][\w$]*)\s*\(/.exec(src);
  if (!q && m && m[2] !== "function" && m[2] !== "async") src = (m[1] || "") + "function " + src.slice((m[1] || "").length);
  return page.evaluate(`(${src})(...${JSON.stringify(args)})`);
}

await send("Page.enable");
await send("Runtime.enable");
await send("Network.enable");
await send("Page.setBypassCSP", { enabled: true });   // the freeze CSS below is injected from outside the page
await send("Emulation.setDeviceMetricsOverride", { width: VIEW.width, height: VIEW.height, deviceScaleFactor: VIEW.deviceScaleFactor, mobile: false });
await send("Emulation.setTimezoneOverride", { timezoneId: "UTC" }).catch(() => {});
await send("Emulation.setLocaleOverride", { locale: "en-US" }).catch(() => {});
await send("Browser.setDownloadBehavior", { behavior: "deny" }).catch(() => {});
// Dialogs: confirm / alert / prompt are answered from a queue (an unexpected confirm is CANCELLED, an unexpected
// prompt returns null), so a stray dialog can never approve anything.
await send("Page.addScriptToEvaluateOnNewDocument", { source: `(() => {
  const D = window.__shotDlg = { log: [], answers: [] };
  const next = (kind, msg, dflt) => { D.log.push([kind, String(msg == null ? "" : msg).slice(0, 200)]); if (D.log.length > 200) D.log.shift();
    return D.answers.length ? D.answers.shift() : dflt; };
  window.confirm = m => next("confirm", m, false);
  window.alert = m => { next("alert", m, undefined); };
  window.prompt = m => next("prompt", m, null);
  // A GET that fails before any HTTP response (a transient Windows loopback hiccup) is retried twice; requests that
  // change something (POST) are never repeated.
  const raw = window.fetch.bind(window);
  window.fetch = async (input, opts) => {
    const method = String((opts && opts.method) || (input && input.method) || "GET").toUpperCase();
    for (let i = 0; ; i++) {
      try { return await raw(input, opts); }
      catch (e) {
        if (method !== "GET" || i >= 2 || !(e instanceof TypeError) || (opts && opts.signal && opts.signal.aborted)) throw e;
        await new Promise(r => setTimeout(r, 250));
      }
    }
  };
})();` });
const FREEZE_CSS = `*, *::before, *::after { animation: none !important; transition: none !important; caret-color: transparent !important; scroll-behavior: auto !important; }
#run-timer { visibility: hidden !important; }
header { position: static !important; }
::-webkit-scrollbar { display: none !important; }`;

// Every page request must stay on loopback; the only other URL allowed is the sandbox's own report file.
// Within loopback only the GUI's own origin is served: another local service (for example an AI model server on its
// default port) is refused quietly, so it cannot shape a picture.
let allowedFilePrefix = null;
let guiOrigin = null;
const offLoopback = [];
const isAllowed = url => isLocalUrl(url) || (allowedFilePrefix && url.startsWith(allowedFilePrefix));
const isServed = url => { if (!/^https?:|^wss?:/i.test(url)) return true; try { return !guiOrigin || new URL(url).host === guiOrigin; } catch { return false; } };
page.on("Fetch.requestPaused", p => {
  const url = (p.request && p.request.url) || "";
  if (isAllowed(url) && isServed(url)) { send("Fetch.continueRequest", { requestId: p.requestId }).catch(() => {}); return; }
  if (!isAllowed(url)) offLoopback.push(url.slice(0, 120));
  send("Fetch.failRequest", { requestId: p.requestId, errorReason: isAllowed(url) ? "ConnectionRefused" : "BlockedByClient" }).catch(() => {});
});
page.on("Network.requestWillBeSent", p => { const u = (p.request && p.request.url) || ""; if (!isAllowed(u)) offLoopback.push(u.slice(0, 120)); });
await send("Fetch.enable", { patterns: [{ urlPattern: "*", requestStage: "Request" }] });

// ------------------------------------------------------------------------------------------------ page-side helpers
const PAGE_READY = `document.readyState === "complete" && typeof cwInit === "function" && document.querySelectorAll("[data-help-btn]").length > 20`;
const G = {
  freeze(css) {
    let s = document.getElementById("__shot_freeze");
    if (!s) { s = document.createElement("style"); s.id = "__shot_freeze"; (document.head || document.documentElement).appendChild(s); }
    s.textContent = css; return true;
  },
  dlg(answers) { window.__shotDlg.log = []; window.__shotDlg.answers = answers || []; return true; },
  async switchLang(lang) {
    const sel = document.getElementById("lang-select");
    sel.value = lang; sel.dispatchEvent(new Event("change"));
    await new Promise(r => setTimeout(r, 500));
    return document.documentElement.lang;
  },
  async firstRun() {
    if (typeof tutVisible === "function" && tutVisible()) closeTutorial();
    const w = ms => new Promise(r => setTimeout(r, ms));
    for (let attempt = 0; attempt < 4; attempt++) {
      if (attempt > 0 && typeof openSetupWizard === "function") { try { await openSetupWizard(); } catch (e) {} }
      for (let i = 0; i < 30 && document.getElementById("setupWizardModal").style.display !== "flex"; i++) await w(200);
      const chk = document.getElementById("wizard-aup-check"); if (chk) chk.checked = true;
      if (typeof acceptAup === "function") { try { await acceptAup(); } catch (e) {} }
      await w(400);
      if (typeof closeSetupWizard === "function") closeSetupWizard();
      if (typeof aupAccepted !== "function" || aupAccepted()) break;
      await w(800);
    }
    return typeof aupAccepted === "function" ? aupAccepted() : null;
  },
  reset(theme) {
    if (typeof tutVisible === "function" && tutVisible()) closeTutorial();
    const wz = document.getElementById("setupWizardModal"); if (wz && wz.style.display === "flex") closeSetupWizard();
    const lg = document.getElementById("legalModal"); if (lg && lg.style.display === "flex" && typeof closeLegalPanel === "function") closeLegalPanel();
    document.querySelectorAll("[data-help-btn]").forEach(b => { const p = document.getElementById(b.getAttribute("aria-controls")); if (p && !p.hidden) helpToggle(b, p, false); });
    document.querySelectorAll("[data-shot-phone]").forEach(e => { e.style.maxWidth = ""; e.removeAttribute("data-shot-phone"); });
    document.querySelectorAll("select[data-shot-expanded]").forEach(s => { s.removeAttribute("size"); s.removeAttribute("data-shot-expanded"); s.style.height = s.getAttribute("data-shot-h") || ""; });
    if (typeof switchMainTab === "function" && document.getElementById("tab-btn-orchestrator").getAttribute("aria-selected") !== "true") switchMainTab("orchestrator");
    if (document.documentElement.getAttribute("data-theme") !== theme) {
      document.documentElement.setAttribute("data-theme", theme);
      try { localStorage.setItem("axoltek_theme", theme); } catch (e) {}
      if (typeof updateThemeUI === "function") updateThemeUI(theme);
    }
    if (document.activeElement && document.activeElement !== document.body) document.activeElement.blur();
    window.scrollTo(0, 0);
    return true;
  },
};

/** Page-side setup actions (one per vocabulary word). Each returns a short status string. */
const A = {
  "viewport-top"() { window.scrollTo(0, 0); return "ok"; },
  "open-card"(sel) { const e = document.querySelector(sel); if (!e) return "missing " + sel; if (e.tagName === "DETAILS") e.open = true; e.scrollIntoView({ block: "start" }); return "ok"; },
  "open-details"(sel) { const e = document.querySelector(sel); if (!e) return "missing " + sel; e.open = true; return "ok"; },
  "open-help"(id) {
    const b = document.querySelector(`[data-help-btn="${id}"]`); if (!b) return "no help slot " + id;
    const p = document.getElementById(b.getAttribute("aria-controls")); helpToggle(b, p, true); return "ok";
  },
  async "open-wizard"() {
    await openSetupWizard();
    for (let i = 0; i < 25 && document.getElementById("setupWizardModal").style.display !== "flex"; i++) await new Promise(r => setTimeout(r, 200));
    await new Promise(r => setTimeout(r, 600));
    return document.getElementById("setupWizardModal").style.display === "flex" ? "ok" : "wizard did not open";
  },
  focus(sel) {
    const e = document.querySelector(sel); if (!e) return "missing " + sel;
    if (e.tagName === "SELECT") {                       // a native drop-down cannot be captured: show it as a list
      e.setAttribute("data-shot-expanded", "1"); e.setAttribute("data-shot-h", e.style.height || "");
      e.size = Math.min(e.options.length, 10); e.style.height = "auto";
    }
    e.focus({ preventScroll: true }); return "ok";
  },
  "switch-tab"(tab) { switchMainTab(tab); return "ok"; },
  // Milestone 3: the live war room of the defence demo (demo-defence posts one warning-check finding for the seal's
  // incident). The example approver name is typed, the first open incident is opened and the page waits until the
  // real war-room script has drawn its first card.
  async "open-warroom"() {
    const w = ms => new Promise(r => setTimeout(r, ms));
    switchMainTab("defence");
    const by = document.getElementById("wr-by"); if (by) by.value = "Approver A";
    for (let i = 0; i < 25 && !document.querySelector("#wr-inc-list li[data-incident]"); i++) { await wrIncLoad(); await w(400); }
    const li = document.querySelector("#wr-inc-list li[data-incident]"); if (!li) return "no war-room incident";
    if (!document.querySelector("#wr-room .wr-card-pinned")) wrOpen(li.getAttribute("data-incident"));
    for (let i = 0; i < 50 && !document.querySelector("#wr-room .wr-card-pinned .wr-countdown-text"); i++) await w(200);
    if (!document.querySelector("#wr-room .wr-card-pinned")) return "the war-room card was not drawn";
    await w(600);
    return "ok";
  },
  // The war room at phone width: the war-room layout follows the width of its own box (container queries), so a
  // 390 px box gives the one-column phone layout. G.reset puts the width back for the next entry.
  async "phone-view"() {
    const root = document.getElementById("wr-room"); if (!root) return "missing #wr-room";
    root.style.maxWidth = "390px"; root.setAttribute("data-shot-phone", "1");
    await new Promise(r => setTimeout(r, 500));
    return "ok";
  },
  "fill-demo-scope"() {
    const set = (id, v) => { const e = document.getElementById(id); if (e) { e.value = v; e.dispatchEvent(new Event("input")); } };
    set("company-name", "SIMULATED - Example Ltd");
    set("approver-name", "A. Example (SIMULATED), IT Manager");
    const att = document.getElementById("auth-attest"); if (att) att.checked = true;
    return "ok";
  },
  async "set-tier"(n) { selectTier(Number(n)); await new Promise(r => setTimeout(r, 500)); return "ok"; },
  async "cw-tab"(n) { await cwGo(Number(n), true); await new Promise(r => setTimeout(r, 400)); return "ok"; },
  async "fill-demo-authorization"(_arg, ctx) {
    const set = (id, v) => { const e = document.getElementById(id); if (e) e.value = v; };
    for (const id of ["env-domain-authorize", "env-linux-authorize"]) {
      const el = document.getElementById(id); if (el && !el.checked) { el.checked = true; el.dispatchEvent(new Event("change")); await new Promise(r => setTimeout(r, 300)); }
    }
    set("cw-auth-name", ctx.person); set("cw-auth-role", "IT Manager"); set("cw-auth-org", "Example Ltd (SIMULATED)");
    set("cw-auth-docref", "RoE-SIM-DOC-001"); set("cw-auth-docdate", "2026-12-01"); set("cw-auth-docsha", "ab".repeat(32));
    set("cw-auth-from", "2026-11-20T09:00"); set("cw-auth-to", "2026-12-30T09:00");
    set("cw-auth-win-hosts", ctx.win.join("\n")); set("cw-auth-win-account", "svc-sim-read"); set("cw-auth-win-method", "winrm-https");
    set("cw-auth-lin-hosts", ctx.lin.join("\n")); set("cw-auth-lin-account", "sim-scan"); set("cw-auth-lin-method", "ssh-key");
    set("cw-auth-by", "sim-operator");
    window.__shotDlg.answers = [true];                    // replace the record the sandbox seeded
    await cwSaveAuth(); await new Promise(r => setTimeout(r, 600));
    return /ok/.test(document.getElementById("cw-auth-status").className) ? "ok" : "record not saved: " + document.getElementById("cw-auth-status").textContent.slice(0, 120);
  },
  async "fill-demo-host"(kind) {
    if (kind === "windows") {
      document.getElementById("env-domain-name").value = "SIMCORP";
      document.getElementById("env-cred-user").value = "svc-sim-read";
      document.getElementById("env-cred-pass").value = "";
      const th = document.getElementById("cw-win-test-host"); if (th) th.value = "10.99.0.10";
      return "ok";
    }
    await cwLoadKeys();
    const u = document.getElementById("cw-ssh-user"); u.value = "simscan"; u.dispatchEvent(new Event("change"));
    const r = document.getElementById("cw-ssh-m-agent"); r.checked = true; r.dispatchEvent(new Event("change"));
    const th = document.getElementById("cw-lin-test-host"); if (th) th.value = "10.99.0.20";
    await new Promise(r => setTimeout(r, 300));
    return "ok";
  },
  async "show-demo-scan-key"() {
    await cwLoadKeys();
    const u = document.getElementById("cw-ssh-user"); u.value = "simscan"; u.dispatchEvent(new Event("change"));
    const r = document.getElementById("cw-ssh-m-create"); r.checked = true; r.dispatchEvent(new Event("change"));
    document.getElementById("cw-scanner-ip").value = "10.99.0.5";
    if (document.getElementById("cw-create-out").hidden) { window.__shotDlg.answers = [true]; await cwCreateKey(); await new Promise(r => setTimeout(r, 400)); }
    return document.getElementById("cw-create-out").hidden ? "key not created" : "ok";
  },
  async "show-fingerprint-dialog"(variant, ctx) {
    if (!window.__shotPinned) {
      document.getElementById("cw-ks-hosts").value = "";   // hosts come from the permission record
      await cwKeyscan();
      document.querySelectorAll("#cw-hk-body tr").forEach(tr => {
        const cb = tr.querySelector("input.cw-trust"); if (cb) cb.checked = ctx.approve.includes(tr.querySelector("th").textContent);
      });
      await cwSavePins();
      window.__shotPinned = true;
    }
    await new Promise(r => setTimeout(r, 300));
    if (variant === "changed") {
      const row = Array.from(document.querySelectorAll("#cw-hk-body tr")).find(tr => tr.querySelector("button"));
      if (!row) return "no CHANGED row";
      row.scrollIntoView({ block: "center" });
    }
    return document.getElementById("cw-hk-table").hidden ? "identity table hidden" : "ok";
  },
  "fixture-feed-status"() {
    // Synthetic status: one fresh, one out-of-date and one never-downloaded source (as the S6 E2E check does).
    cwVulnState = { ok: true, sources: {
      msrc: { present: true, status: "fresh", age_hours: 5 },
      osv: { present: true, status: "not_current", age_hours: 24 * 9, ecosystems: {} },
      eol: { present: false, status: "missing" } } };
    cwRenderVuln();
    return "ok";
  },
  async "load-frameworks"() {
    await fwLoad();
    const want = ["ISO-27001-2022", "SOC2-TSC"];
    document.querySelectorAll("#fw-list input.fw-cb").forEach(cb => cb.checked = want.includes(cb.value));
    await fwSave(); await fwLoad();
    document.getElementById("fw-section").scrollIntoView({ block: "start" });
    return /ok/.test(document.getElementById("fw-status").className) || document.getElementById("fw-status").textContent === "" ? "ok" : "framework choice not saved";
  },
  async "build-pack"() {
    const pl = document.getElementById("pack-lang");
    const lang = document.documentElement.lang;
    if (pl && Array.from(pl.options).some(o => o.value === lang)) pl.value = lang;
    if (!cwPackFile) { await packBuild(); await new Promise(r => setTimeout(r, 400)); }
    document.getElementById("pack-build").scrollIntoView({ block: "center" });
    return /ok/.test(document.getElementById("pack-status").className) ? "ok" : "pack not built: " + document.getElementById("pack-status").textContent.slice(0, 160);
  },
  async "open-results"() {
    for (let i = 0; i < 5; i++) { await cwLoadResults(); await new Promise(r => setTimeout(r, 300)); if (cwResState && cwResState.ok) break; await new Promise(r => setTimeout(r, 700)); }
    if (!document.getElementById("cw-res-table").hidden) { document.getElementById("cw-results").scrollIntoView({ block: "start" }); return "ok"; }
    const d = await (await fetch("/api/logs?offset=0", { cache: "no-store" })).json();
    const lines = (d.lines || []).map(l => typeof l === "string" ? l : (l.text || JSON.stringify(l)));
    const why = lines.filter(l => /cred|refus|window|error|fail/i.test(l)).slice(-6).join(" | ").slice(0, 600);
    return "no results table; results reply: " + JSON.stringify(cwResState).slice(0, 300) + "; run log: " + why;
  },
};
A["open-frameworks"] = A["load-frameworks"];

/** Page-side: prepare and start the simulated Tier-2 credentialed run (as the S5 E2E scenario does). */
async function pageStartRun(pass, approver) {
  const w = ms => new Promise(r => setTimeout(r, ms));
  selectTier(2); await w(400);
  // A CHANGED server identity is replaced (two confirmations) so every simulated Linux host can be read.
  if (typeof cwScan !== "undefined" && cwScan && Array.isArray(cwScan.results)) {
    const idx = cwScan.results.findIndex(r => r.status === "changed");
    if (idx >= 0) { window.__shotDlg.answers = [true, true]; await cwReplacePin(idx); await w(300); }
  }
  await cwGo(5, true);
  document.getElementById("env-cred-pass").value = pass;
  const before = (await (await fetch("/api/status", { cache: "no-store" })).json()).runState || {};
  const ai = document.getElementById("ai-provider"); if (ai) { ai.value = "none"; try { onProviderChange(); } catch (e) {} }
  document.getElementById("approver-name").value = approver;
  Array.from(document.querySelectorAll("#t2-task-list input[type=checkbox]")).forEach(c => c.checked = (c.value === "T2-CRED-AUDIT-01"));
  window.__shotDlg.log = []; window.__shotDlg.answers = ["AUTHORIZED"];
  await startAssessment();
  // When the run is refused, say why (dialog text and the Ready-to-run items that block).
  let blocking = [];
  try { const r = await (await fetch("/api/readiness", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(readyPayload()) })).json();
        blocking = (r.items || []).filter(i => !i.ok && i.severity === "block").map(i => i.id); } catch (e) {}
  return { prevStart: before.startTime || null, dialogs: window.__shotDlg.log.map(x => x[0]), blocking,
           messages: window.__shotDlg.log.filter(x => x[0] === "alert").map(x => String(x[1] || "").slice(0, 160)),
           passLeft: document.getElementById("env-cred-pass").value.length };
}
const runState = () => call(async () => (await (await fetch("/api/status", { cache: "no-store" })).json()).runState || {});

// ------------------------------------------------------------------------------------------------ capture
async function rectOf(spec, from, until) {
  return call((spec, from, until) => {
    const sels = Array.isArray(spec) ? spec : [spec];
    if (sels.length === 1 && sels[0] === "viewport") return { x: 0, y: 0, width: innerWidth, height: innerHeight, viewport: true };
    let r = null;
    for (const s of sels) {
      const e = document.querySelector(s); if (!e) return { missing: s };
      const b = e.getBoundingClientRect(); if (b.width < 2 || b.height < 2) return { missing: s + " (not visible)" };
      r = r ? { l: Math.min(r.l, b.left), t: Math.min(r.t, b.top), r: Math.max(r.r, b.right), b: Math.max(r.b, b.bottom) }
            : { l: b.left, t: b.top, r: b.right, b: b.bottom };
    }
    if (from) { const f = document.querySelector(from); if (f) r.t = Math.max(r.t, f.getBoundingClientRect().top - 12); }
    if (until) { const u = document.querySelector(until); if (u) r.b = Math.min(r.b, u.getBoundingClientRect().top - 4); }
    return { x: r.l + scrollX, y: r.t + scrollY, width: r.r - r.l, height: r.b - r.t, vy: r.t };
  }, spec, from || null, until || null);
}

/** Bring the clip target into view: a hidden report tab is activated; the element is scrolled to the top. */
async function reveal(spec, from) {
  return call((spec, from) => {
    const sel = from || (Array.isArray(spec) ? spec[0] : spec);
    if (sel === "viewport") return true;
    const e = document.querySelector(sel); if (!e) return false;
    const tab = e.closest("[role=tabpanel][hidden], .tabview[hidden]");
    if (tab) { const b = document.querySelector(`[data-tab="${tab.id}"], [aria-controls="${tab.id}"]`); if (b) b.click(); }
    const fixed = getComputedStyle(e).position === "fixed" || !!e.closest("#setupWizardModal, #tutorialModal");
    if (!fixed) { e.scrollIntoView({ block: "start" }); window.scrollBy(0, -12); }
    return true;
  }, spec, from || null);
}

async function capture(shot, lang) {
  if (shot.isolate) {
    // Show the first element of each clip selector side by side: the other siblings of the same kind (for example
    // the finding cards between a confirmed and a potential one) are hidden for this picture only.
    const res = await call((iso, sels) => {
      const keep = sels.map(s => document.querySelector(s));
      if (keep.some(k => !k)) return "missing";
      for (const e of document.querySelectorAll(iso)) if (!keep.includes(e) && keep.some(k => k.parentElement === e.parentElement)) e.style.display = "none";
      return "ok";
    }, shot.isolate, [].concat(shot.clip));
    if (res !== "ok") throw new Error("isolate: a clip element is missing");
  }
  await reveal(shot.clip, shot.clip_from);
  await sleep(250);
  const r = await rectOf(shot.clip, shot.clip_from, shot.clip_until);
  if (!r || r.missing) throw new Error(`clip target not found: ${r && r.missing}`);
  const pad = r.viewport ? 0 : 6;
  const maxH = Math.min(shot.max_height || LIMITS.max_height, LIMITS.max_height);
  let clip = { x: Math.max(0, Math.floor(r.x - pad)), y: Math.max(0, Math.floor(r.y - pad)),
               width: Math.min(Math.ceil(r.width + 2 * pad), LIMITS.max_width), height: Math.min(Math.ceil(r.height + 2 * pad), maxH) };
  if (r.viewport) { const sy = await page.evaluate("scrollY"); clip.y = sy; }
  const beyond = !r.viewport && (r.vy < 0 || r.vy + clip.height > VIEW.height);
  await maskPaths(page);
  await assertPrivate(page, `${lang}/${shot.id}`, clip);
  if (offLoopback.length) throw new PrivacyAbort(`a request left loopback: ${offLoopback.slice(0, 3).join(", ")}`);
  // Over the size cap: first cut the picture shorter at full size (text stays as sharp as on screen), down to
  // min_crop of its height; only then scale it (0.9, 0.8 at most). A shot that needs more gets a tighter clip or a
  // lower max_height in SHOTLIST.json instead.
  const minH = Math.min(clip.height, Math.max(LIMITS.min_height,Math.ceil(clip.height * (shot.min_crop || LIMITS.min_crop || 0.55))));
  const tries = [];
  for (let hh = clip.height; hh >= minH; hh = Math.floor(hh * 0.92)) tries.push([1, hh]);
  if (!tries.length || tries[tries.length - 1][1] !== minH) tries.push([1, minH]);
  tries.push([0.9, minH], [0.8, minH]);
  let buf = null, scale = 1, height = clip.height;
  for (const [s, hh] of tries) {
    scale = s; height = hh;
    const res = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: beyond, clip: { ...clip, height: hh, scale: s } });
    if (!res.result || !res.result.data) throw new Error("screenshot failed: " + JSON.stringify(res.error || res).slice(0, 200));
    buf = Buffer.from(res.result.data, "base64");
    if (buf.length <= LIMITS.max_bytes) break;
  }
  if (buf.length > LIMITS.max_bytes) throw new Error(`PNG is ${buf.length} bytes even at scale ${scale}, height ${height}`);
  const w = buf.readUInt32BE(16), hgt = buf.readUInt32BE(20);
  return { buf, w, h: hgt, scale, cropped: height < clip.height ? `${height}/${clip.height}` : "" };
}

// ------------------------------------------------------------------------------------------------ sandbox
/**
 * One simulation timeline for every process of a sandbox. The launcher starts its clock at SIM_EPOCH in EACH
 * process (the GUI and every collector child it re-launches), so a child sees an earlier "now" than the GUI: the
 * testing window the GUI writes at run start ("now") has then "not started yet" for the credentialed collectors.
 * This throwaway wrapper (written into the sandbox, never into the repository) imports the test-only launcher,
 * anchors every process's simulated clock at the first process's start (SIM_EPOCH + real time since that anchor)
 * and routes the re-launched children through itself so they share the anchor. Nothing else is changed.
 */
function writeClockWrapper(sandbox) {
  const p = join(sandbox, "shots_sim_launcher.py");
  const e2eDir = join(TOOLS, "tests", "e2e");
  writeFileSync(p, `# Generated by tools/tests/capture-gui-screenshots.mjs (TEST ONLY; lives in the throwaway sandbox).
import datetime as _dt
import os
import sys
from pathlib import Path

sys.path.insert(0, ${JSON.stringify(e2eDir)})
import gui_sim_launcher as L  # noqa: E402

_orig_clock = L.install_sim_clock
_self = str(Path(__file__).resolve())


def _anchor():
    p = Path(os.environ[L.SANDBOX_ENV]) / "shots-clock-anchor.txt"
    try:
        return _dt.datetime.fromisoformat(p.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        now = _dt.datetime.now(_dt.timezone.utc)
        try:
            p.write_text(now.isoformat(), encoding="ascii")
        except OSError:
            pass
        return now


def install_sim_clock(epoch=L.SIM_EPOCH, start=None):
    # The launcher passes start= (its own shared sim-clock.json instant); every process of this sandbox runs on
    # the shots anchor instead, so the clock the pictures show starts once per sandbox, whoever calls first.
    import datetime as m
    if getattr(m, "_axoltek_e2e_clock", False):
        return None
    return _orig_clock(epoch, start=_anchor())


L.install_sim_clock = install_sim_clock
L._launcher_cmd = lambda *a: [sys.executable, _self, *a]

# Loopback is allowed by the launcher; for the pictures only the GUI's own port is: a local service of the
# operator's computer (for example an AI model server on its default port) must not shape a screenshot.
if len(sys.argv) > 1 and sys.argv[1].isdigit():
    os.environ["AXOLTEK_SHOTS_GUI_PORT"] = sys.argv[1]
_gui_port = os.environ.get("AXOLTEK_SHOTS_GUI_PORT", "")
import errno as _errno  # noqa: E402
import socket as _socket  # noqa: E402
_orig_connect, _orig_connect_ex = _socket.socket.connect, _socket.socket.connect_ex


def _loopback_port_ok(address):
    if not (isinstance(address, tuple) and len(address) >= 2):
        return True
    return not L.is_loopback_host(address[0]) or str(address[1]) == _gui_port


def _connect(self, address):
    if not _loopback_port_ok(address):
        raise OSError(_errno.ECONNREFUSED, "screenshot sandbox: only the GUI's own loopback port is reachable")
    return _orig_connect(self, address)


def _connect_ex(self, address):
    if not _loopback_port_ok(address):
        return _errno.ECONNREFUSED
    return _orig_connect_ex(self, address)


_socket.socket.connect, _socket.socket.connect_ex = _connect, _connect_ex
sys.exit(L.main())
`, "utf-8");
  return p;
}

/** Run a process without blocking the event loop (the DevTools connection stays served); resolves
 *  { status, stdout, stderr }; the process tree is stopped after timeoutMs. */
function runProcess(cmd, args, opts, timeoutMs) {
  return new Promise(res => {
    let stdout = "", stderr = "", done = false;
    const p = h.track(spawn(cmd, args, { ...opts, stdio: ["ignore", "pipe", "pipe"] }));
    const timer = setTimeout(() => killTree(p), timeoutMs);
    const finish = status => { if (done) return; done = true; clearTimeout(timer); res({ status, stdout, stderr }); };
    p.stdout.on("data", d => { stdout += d; });
    p.stderr.on("data", d => { stderr += d; });
    p.on("error", e => { stderr += String(e); finish(null); });
    p.on("close", code => finish(code));
  });
}

/** Run the launcher's --prepare-only step (builds the sandbox engagement and the seeded caches). */
async function prepareSandbox(env, script) {
  let last = "";
  for (const [py, ...pre] of pythonCandidates()) {
    const r = await runProcess(py, [...pre, "-u", script, "--prepare-only"], { cwd: TOOLS, env, windowsHide: true }, 300000);
    last = `${r.stdout || ""}${r.stderr || ""}`;
    if (r.status === 0) return true;
  }
  throw new Error("the simulated sandbox could not be prepared: " + last.slice(-1200));
}
/** 10.50.S.H -> 10.99.(100+S).H in the sandbox engagement's text files (the sample engagement's example network). */
const SAMPLE_NET = /(?<!\d|\d\.)10\.50\.(\d{1,3})\.(\d{1,3})(?!\d|\.\d)/g;
function remapSampleAddresses(dir) {
  let files = 0;
  const walk = d => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) { walk(p); continue; }
      if (!/\.(json|jsonl|md|html|txt|csv|xml|ya?ml|log|nessus|gnmap|nmap)$/i.test(e.name) || statSync(p).size > 16 * 1024 * 1024) continue;
      const text = readFileSync(p, "utf-8");
      const next = text.replace(SAMPLE_NET, (_m, a, b) => (Number(a) <= 155 ? `10.99.${100 + Number(a)}.${b}` : `10.99.${a}.${b}`));
      if (next !== text) { writeFileSync(p, next, "utf-8"); files++; }
    }
  };
  walk(dir);
  return files;
}

/**
 * The simulation has no network scan, so the report would show only confirmed (credentialed) results. Four
 * SIMULATED version-banner ("potential") findings are added to the SANDBOX copy so the report pictures show every
 * outcome of the credentialed check (design 6.1): merged into a confirmed result (10.99.0.20), ruled out by an
 * authoritative "patched" (10.99.0.11 and 10.99.0.22) and left potential on a computer that was not checked
 * (10.99.0.13). The CVE ids are the fixtures' invented CVE-2099-* ids.
 */
const POTENTIAL_SEEDS = [
  ["10.99.0.20", "CVE-2099-99001", "OpenSSH", "High"],
  ["10.99.0.11", "CVE-2099-91201", "Windows SMB", "High"],
  ["10.99.0.22", "CVE-2099-99002", "OpenSSH", "Medium"],
  ["10.99.0.13", "CVE-2099-91202", "Windows RDP", "Medium"],
];
function seedPotentialFindings(dir) {
  POTENTIAL_SEEDS.forEach(([ip, cve, svc, sev], i) => {
    const id = `F-SIM-POT-${String(i + 1).padStart(2, "0")}`;
    const text = [
      `id:              ${id}`,
      `title:           ${svc} version banner on ${ip} matches ${cve} (SIMULATED)`,
      `severity:        ${sev}`,
      "cvss:            n/a",
      `cve:             ${cve}`,
      "workstream:      patch",
      `assets:          ${ip}`,
      "status:          candidate",
      "check_id:        cve-on-host",
      `asset_key:       ${ip}:${cve}`,
      "confidence:      potential (version banner)",
      "match_source:    nvd-cpe",
      `description:     SIMULATED network-scan result: the ${svc} version reported by ${ip} is in the range affected by ${cve}. A version banner alone cannot show whether a fix was back-ported.`,
      "evidence:        SIMULATED version banner (synthetic test data)",
      `remediation:     Confirm with a credentialed check of ${ip}; install the vendor update if it is missing.`,
      `verification_steps: Re-run the credentialed check of ${ip}.`,
      "owner:           IT / Patch management",
      "effort:          Low",
      "",
    ].join("\n");
    writeFileSync(join(dir, "findings", `${id}-${ip.replace(/\./g, "_")}-${cve}.md`), text, "utf-8");
  });
}

/** The launcher dates the sandbox's testing window and permission record from the real "now", while the GUI runs
 *  on the simulation clock (fixed epoch): widen both (sandbox copy only) so they cover the simulated date. */
function pinScopeWindow(dir) {
  const p = join(dir, "scope.json");
  const scope = JSON.parse(readFileSync(p, "utf-8").replace(/^﻿/, ""));
  // At most 31 days (the Ready-to-run list and the runner refuse a longer window), with an explicit offset,
  // around the simulation clock (2026-12-01T09:00Z, tools/tests/e2e/gui_sim_launcher.py SIM_EPOCH).
  scope.window = { start: "2026-11-20T00:00:00+00:00", end: "2026-12-20T00:00:00+00:00" };
  if (scope.authorization) {
    Object.assign(scope.authorization, { valid_from: "2026-11-01T00:00:00+00:00", valid_to: "2027-01-31T00:00:00+00:00",
                                         recorded_at: "2026-11-01T00:00:00+00:00" });
    if (scope.authorization.signed_document) scope.authorization.signed_document.date = "2026-11-01";
  }
  writeFileSync(p, JSON.stringify(scope, null, 2) + "\n", "utf-8");
}

// ------------------------------------------------------------------------------------------------ per language
const report = { written: [], failed: [], warnings: [] };
const ctxBase = { person: SIM_PERSON, win: FIXTURE_HOSTS.windows.map(x => x.ip), lin: FIXTURE_HOSTS.linux.map(x => x.ip),
                  approve: ["10.99.0.20", "10.99.0.21"] };

/** Runs every shot of one language. Pictures go to the staging folder res.stage; the caller moves them into place
 *  only when the whole language succeeded, so a failed attempt never leaves a mix of runs in the repository. */
/** Wave 1 demo runs are written by a short-lived helper process, so the swarm view would call them "interrupted"
 *  (no live process). For the pictures / checks of a run in progress, the SANDBOX status file is pointed at the
 *  simulated GUI's own process with a fresh heartbeat. Sandbox file only; nothing else is touched. */
function markDemoSwarmLive(engPath, pid) {
  const f = join(engPath, "swarm", "status.json");
  try {
    const st = JSON.parse(readFileSync(f, "utf-8"));
    st.pid = pid; st.heartbeat_at = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    writeFileSync(f, JSON.stringify(st, null, 2) + "\n", "utf-8");
    return true;
  } catch { return false; }
}
/** Environment for the Python seeding helpers: the same sandbox home as the GUI (gui_sim_launcher), so nothing they
 *  write (audit anchors, keys, acknowledgements) ever lands in the real user profile of this computer. */
function seedEnv(sandbox) {
  const home = join(sandbox, "home");
  return { ...process.env, PYTHONPATH: TOOLS, PYTHONIOENCODING: "utf-8", AXOLTEK_E2E_SANDBOX: sandbox,
           HOME: home, USERPROFILE: home, LOCALAPPDATA: join(home, "Local"), APPDATA: join(home, "Roaming"),
           XDG_DATA_HOME: join(home, ".local", "share"), XDG_CONFIG_HOME: join(home, ".config"),
           XDG_CACHE_HOME: join(home, ".cache") };
}
async function runLanguage(lang, res) {
  console.log(`----- ${lang} -----`);
  const sandbox = mkdtempSync(join(WORK, `axoltek-shots-${lang.toLowerCase()}-`));
  sandboxMask = [[basename(sandbox), "axoltek-sandbox"]];
  if (!KEEP) h.dirs.push(sandbox); else console.log(`  sandbox kept: ${sandbox}`);
  const env = { ...process.env, AXOLTEK_E2E_SANDBOX: sandbox };
  for (const k of ["AXOLTEK_CRED_USER", "AXOLTEK_CRED_PASS", "AXOLTEK_CRED_DOMAIN", "SSH_AUTH_SOCK", "HTTP_PROXY", "HTTPS_PROXY",
                   "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]) delete env[k];
  // Build the sandbox first, then move the sample engagement's own example addresses (10.50.x.y) into the
  // simulation range (10.99.1xx.y) inside the SANDBOX copy only, so every picture shows synthetic addresses.
  const engDir = (() => {
    const home = join(sandbox, "home");
    if (process.platform === "win32") return join(home, "Local", "Axoltek", "engagements", "sim-engagement");
    if (process.platform === "darwin") return join(home, "Library", "Application Support", "Axoltek", "engagements", "sim-engagement");
    return join(home, ".local", "share", "axoltek", "engagements", "sim-engagement");
  })();
  const script = writeClockWrapper(sandbox);
  await prepareSandbox(env, script);
  if (!existsSync(engDir)) throw new Error("the sandbox engagement was not created");
  const remapped = remapSampleAddresses(engDir);
  pinScopeWindow(engDir);
  seedPotentialFindings(engDir);
  if (VERBOSE) console.log(`  sandbox: ${remapped} file(s) moved to the 10.99.1xx.0 simulation range`);
  const gui = await h.startGui({ script, env, log: false });
  if (!gui) throw new Error("the simulated GUI did not start: " + String(h.startGui.lastOutput || "").slice(-1500));
  const state = { ran: false, prevStart: null, runStarted: false, onReport: false };
  try {
    allowedFilePrefix = null;
    guiOrigin = new URL(gui.authUrl).host;
    await send("Network.clearBrowserCookies").catch(() => {});
    await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] }).catch(() => {});
    let ready = false;
    for (let i = 0; i < 3 && !ready; i++) {
      await page.navigate(i === 0 ? gui.authUrl : new URL("/", gui.authUrl).href);
      ready = await page.waitFor(PAGE_READY, { tries: 120 });
    }
    if (!ready) throw new Error("the GUI page did not load");
    await page.waitForStableDom({ stableFor: 6, tries: 80 });
    const htmlLang = await call(G.switchLang, lang);
    if (htmlLang !== lang) throw new Error(`language switch failed: <html lang=${htmlLang}>`);
    const aup = await call(G.firstRun);
    if (aup === false) throw new Error("the acceptable-use policy could not be accepted");
    await page.waitForStableDom({ stableFor: 4, tries: 40 });

    const ensureRun = async live => {
      if (state.runFailed) throw new Error(state.runFailed);
      if (!state.runStarted) {
        const g = await call(pageStartRun, DUMMY_PASSWORD, SIM_PERSON + ", IT Manager");
        if (g.passLeft) throw new Error("the password stayed in the page after the run was dispatched");
        state.prevStart = g.prevStart; state.runStarted = true;
        state.startInfo = { blocking: g.blocking, messages: g.messages };
        if (g.dialogs.join() !== "prompt") report.warnings.push(`${lang}: run dialogs ${g.dialogs.join(",")}`);
        await sleep(300);
      }
      if (live) {
        for (let i = 0; i < 100; i++) {
          const st = await runState();
          if (st.startTime && st.startTime !== state.prevStart && st.status === "RUNNING") { await sleep(700); return "live"; }
          if (st.startTime && st.startTime !== state.prevStart && ["COMPLETED", "FAILED", "STOPPED"].includes(st.status)) break;
          await sleep(100);
        }
        report.warnings.push(`${lang}: the run had already finished when a live shot was taken`);
        return "finished";
      }
      if (!state.ran) {
        const t0 = Date.now(); let st = null;
        while (Date.now() - t0 < 300000) {
          st = await runState();
          if (st.startTime && st.startTime !== state.prevStart && ["COMPLETED", "FAILED", "STOPPED"].includes(st.status)) break;
          await sleep(1000);
        }
        if (!st || st.status !== "COMPLETED") { state.runFailed = `the simulated run did not complete: ${st && st.status} ${st && st.lastError || ""} ${JSON.stringify(state.startInfo || {})}`; throw new Error(state.runFailed); }
        state.ran = true;
        // Let the GUI pick up the new report (deliverables pill, results panel) and any background job finish.
        await call(async () => { try { await refreshStatus(); } catch (e) {} return true; });
        for (let i = 0; i < 60; i++) {
          const d = await call(async () => { const r = await fetch("/api/logs?offset=999999999", { cache: "no-store" }); return r.json(); }).catch(() => null);
          if (d && !d.maintenance && !["RUNNING", "STOPPING"].includes(d.status || "")) break;
          await sleep(1000);
        }
      }
      return "done";
    };

    for (const shot of SHOTLIST.shots) {
      const label = `${lang}/${shot.id}`;
      const wanted = !ONLY || ONLY.has(shot.id);
      const runSteps = shot.setup.filter(s => /^(simulated-run|sample-engagement)/.test(s));
      if (!wanted && !runSteps.length) continue;
      if (state.onReport && shot.source === "gui") { res.failed.push(`${label}: gui shot listed after a report shot`); continue; }
      try {
        if (shot.source === "gui") await call(G.reset, shot.theme || "light");
        await call(G.freeze, FREEZE_CSS);
        for (const step of shot.setup) {
          const [name, ...rest] = step.split(":"); const arg = rest.join(":");
          if (name === "simulated-run" || name === "sample-engagement") {
            const how = await ensureRun(arg === "live");
            if (VERBOSE) console.log(`  ${label} ${step}: ${how}`);
            continue;
          }
          if (name === "demo-swarm") {
            // Wave 1: a synthetic adaptive defence run (axoltek.swarm.fixtures, demo data, no network) written into
            // the SANDBOX engagement only, so the Defence console has a feed to show.
            if (!wanted) continue;
            let done = false, why = "";
            for (const [py, ...pre] of pythonCandidates()) {
              const r = spawnSync(py, [...pre, "-c", "import sys; from axoltek.swarm.fixtures import make_demo_run; "
                + "sys.exit(0 if make_demo_run(sys.argv[1], 'working').get('ok') else 1)", engDir],
                { cwd: TOOLS, env: seedEnv(sandbox), encoding: "utf-8", timeout: 60000, windowsHide: true });
              if (!r.error && r.status === 0) { done = true; break; }
              why = String(r.error || r.stderr || "").slice(-1200);
            }
            if (!done) throw new Error(`demo-swarm: ${why}`);
            markDemoSwarmLive(engDir, gui.proc.pid);
            await call(async () => { try { await dfcRefresh(true); } catch (e) {} return true; });
            continue;
          }
          if (name === "demo-approvals") {
            // Wave 3: lane A's synthetic "Needs your OK" queue (RFC 5737 devices, example names), two example
            // approvers and a signed Tier-2 policy made with a throwaway in-memory key, written into the SANDBOX
            // engagement only, on the sandbox's simulated clock (the GUI runs on it). Nothing is sent or contacted.
            if (!wanted) continue;
            const py = [
              "import json, sys, importlib.util",
              "from pathlib import Path",
              "eng, sandbox = sys.argv[1], sys.argv[2]",
              "spec = importlib.util.spec_from_file_location('gui_sim_launcher_clock', str(Path('tests') / 'e2e' / 'gui_sim_launcher.py'))",
              "L = importlib.util.module_from_spec(spec); spec.loader.exec_module(L)",
              "L.install_sim_clock(start=L.sim_clock_start(Path(sandbox)))",
              "from axoltek.swarm import fixtures",
              "e = Path(eng)",
              "r = fixtures.make_demo_run(eng, 'approvals') if not (e / 'hitl-queue.jsonl').exists() else {'ok': True}",
              "fixtures.make_demo_alerting(eng)",
              "scope = json.loads((e / 'scope.json').read_text(encoding='utf-8'))",
              "from axoltek.trust import t2policy",
              "cidrs = [x['value'] for x in (t2policy.wizard_choices(eng).get('targets') or []) if isinstance(x, dict)][-1:]",
              "p = {'ok': True} if (e / 't2-policy.json').exists() else fixtures.make_demo_policy(eng, targets=cidrs or None, classes={'PROBE-HTTP-GET': {'mode': 'ask', 'limit': 5}})",
              "ok = bool(r.get('ok')) and bool(p.get('ok'))",
              "if not ok: print(json.dumps({'run': r.get('ok'), 'policy': p.get('error') or p.get('ok'), 'cidrs': cidrs}), file=sys.stderr)",
              "sys.exit(0 if ok else 1)",
            ].join("\n");
            let done = false, why = "";
            for (const [exe, ...pre] of pythonCandidates()) {
              const r = spawnSync(exe, [...pre, "-c", py, engDir, sandbox],
                { cwd: TOOLS, env: seedEnv(sandbox), encoding: "utf-8", timeout: 60000, windowsHide: true });
              if (!r.error && r.status === 0) { done = true; break; }
              why = String(r.error || r.stderr || "").slice(-1200);
            }
            if (!done) throw new Error(`demo-approvals: ${why}`);
            await call(async () => { try { switchMainTab("defence"); await aprLoad(); await t2wLoad(true); } catch (e) {} return true; });
            continue;
          }
          if (name === "demo-watch") {
            // Wave 4: lane A's synthetic watch-mode demo (predicted routes, coverage grid, a fresh watch heartbeat,
            // watcher findings with a tarpit suggestion, two imported logs; RFC 5737 / RFC 1918 data) and two example
            // approvers with a loopback public address, written into the SANDBOX engagement only, on the sandbox's
            // simulated clock. Written once per language; nothing is started, sent or contacted.
            if (!wanted) continue;
            const py = [
              "import sys, importlib.util",
              "from pathlib import Path",
              "eng, sandbox = sys.argv[1], sys.argv[2]",
              "spec = importlib.util.spec_from_file_location('gui_sim_launcher_clock', str(Path('tests') / 'e2e' / 'gui_sim_launcher.py'))",
              "L = importlib.util.module_from_spec(spec); spec.loader.exec_module(L)",
              "L.install_sim_clock(start=L.sim_clock_start(Path(sandbox)))",
              "from axoltek.swarm import fixtures, fixtures_watch, views, alert_setup",
              "have = views.get_routes(eng, 3)",
              "r = {'ok': True} if (have.get('ok') and have.get('routes')) else fixtures.make_demo_run(eng, 'watch')",
              "fixtures_watch.make_demo_watch(eng)",
              "cur = alert_setup.get_setup(eng)",
              "names = {a.get('slot'): a.get('name') for a in (cur.get('approvers') or []) if isinstance(a, dict)}",
              "a = {'ok': True} if names.get('first') and names.get('second') else fixtures_watch.make_demo_alert_setup(eng)",
              "if not cur.get('public_base_url'): alert_setup.set_public_url(eng, 'http://127.0.0.1:8711')",
              "ok = bool(r.get('ok')) and bool(a.get('ok'))",
              "if not ok: print(repr((r, a)), file=sys.stderr)",
              "sys.exit(0 if ok else 1)",
            ].join("\n");
            let done = false, why = "";
            for (const [exe, ...pre] of pythonCandidates()) {
              const r = spawnSync(exe, [...pre, "-c", py, engDir, sandbox],
                { cwd: TOOLS, env: seedEnv(sandbox), encoding: "utf-8", timeout: 60000, windowsHide: true });
              if (!r.error && r.status === 0) { done = true; break; }
              why = String(r.error || r.stderr || "").slice(-1200);
            }
            if (!done) throw new Error(`demo-watch: ${why}`);
            await call(async () => { try { switchMainTab("defence"); await w4Load(true); const m = document.getElementById("wch-mode"); if (m && m.value !== "on") { m.value = "on"; await wchSaveSettings(); } await w4Load(true); } catch (e) {} return true; });   // watch mode chosen, as a person would
            continue;
          }
          if (name === "demo-respond") {
            // Wave 5: lane A's synthetic "respond" demo (fixes that ran with their steps, response drafts, decoys and
            // the replay of sample attacks; RFC 5737 addresses, example names) written into the SANDBOX engagement only.
            // The owner's fix catalogue key is NOT made here: the ceremony card shows "waiting for your key ceremony".
            // The safety box card shows its unchecked state. Nothing is started, sent or contacted.
            if (!wanted) continue;
            const py = [
              "import sys, importlib.util",
              "from pathlib import Path",
              "eng, sandbox = sys.argv[1], sys.argv[2]",
              "spec = importlib.util.spec_from_file_location('gui_sim_launcher_clock', str(Path('tests') / 'e2e' / 'gui_sim_launcher.py'))",
              "L = importlib.util.module_from_spec(spec); spec.loader.exec_module(L)",
              "L.install_sim_clock(start=L.sim_clock_start(Path(sandbox)))",
              "import json",
              "from axoltek.swarm import fixtures, views",
              // The demo's devices use the RFC 5737 example range. Containment drafts for a device outside the signed scope
              // are refused (by design), so the SANDBOX copy of the scope also lists that example range.
              "sp = Path(eng) / 'scope.json'",
              "doc = json.loads(sp.read_text(encoding='utf-8'))",
              "cidrs = list(doc.get('inScopeCidrs') or [])",
              "if '192.0.2.0/24' not in cidrs: doc['inScopeCidrs'] = cidrs + ['192.0.2.0/24']; sp.write_text(json.dumps(doc, indent=2), encoding='utf-8')",
              "have = views.get_exec(eng)",
              "r = {'ok': True} if (have.get('ok') and have.get('items')) else fixtures.make_demo_run(eng, 'respond')",
              "if not r.get('ok'): print(repr(r)[:300], file=sys.stderr)",
              "sys.exit(0 if r.get('ok') else 1)",
            ].join("\n");
            let done = false, why = "";
            for (const [exe, ...pre] of pythonCandidates()) {
              const r = spawnSync(exe, [...pre, "-c", py, engDir, sandbox],
                { cwd: TOOLS, env: seedEnv(sandbox), encoding: "utf-8", timeout: 90000, windowsHide: true });
              if (!r.error && r.status === 0) { done = true; break; }
              why += `[${exe}: ${r.status}] ` + String(r.error || r.stderr || "").slice(-300) + " ";
            }
            if (!done) throw new Error(`demo-respond: ${why}`);
            await call(async () => { try { switchMainTab("defence"); await dfcRefresh(true); await w5Load(); } catch (e) {} return true; });
            continue;
          }
          if (name === "demo-defence") {
            // Wave C: a synthetic active defence engagement (TEST vault key, example approvers with simulated phones,
            // an active war room, a run against the offline FAKE estate, an undo plan waiting for two people and a
            // second plan waiting for approval; example.com / RFC 5737 data, no outside address) written into a
            // SANDBOX engagement next to the simulated one, which the page then opens. Nothing is sent or contacted.
            if (!wanted) continue;
            const defEng = join(dirname(engDir), "defence-demo");
            if (!existsSync(join(defEng, "scope.json"))) {
              mkdirSync(defEng, { recursive: true });
              let done = false, why = "";
              for (const [exe, ...pre] of pythonCandidates()) {
                const r = spawnSync(exe, [...pre, join("tests", "e2e", "defence_sim.py"), "demo", defEng, sandbox],
                  { cwd: TOOLS, env: seedEnv(sandbox), encoding: "utf-8", timeout: 180000, windowsHide: true });
                let out = null; try { out = JSON.parse(String(r.stdout || "").trim().split(/\r?\n/).pop()); } catch (e) {}
                if (!r.error && r.status === 0 && out && out.ok) { done = true; break; }
                why += `[${exe}: ${r.status}] ` + String(r.error || r.stderr || r.stdout || "").slice(-300) + " ";
              }
              if (!done) throw new Error(`demo-defence: ${why}`);
            }
            await call(async () => {
              const sel = document.getElementById("eng-dir"); const eng = "local:defence-demo";
              if (sel.value !== eng) {
                if (!Array.from(sel.options).some(o => o.value === eng)) { const o = document.createElement("option"); o.value = eng; o.textContent = eng; sel.append(o); }
                sel.value = eng; sel.dispatchEvent(new Event("change"));
                await new Promise(r => setTimeout(r, 1200));
              }
              try { switchMainTab("defence"); await adfLoad(); } catch (e) {}
              return true;
            });
            continue;
          }
          if (name === "open-report") {
            const file = join(engDir, "report", arg === "remediation" ? "remediation-report.html" : "posture-report.html");
            if (!existsSync(file)) throw new Error(`report not found: ${arg}`);
            const url = pathToFileURL(file).href;
            allowedFilePrefix = pathToFileURL(join(engDir, "report")).href + "/";
            state.onReport = true;
            await page.navigate(url);
            await page.waitFor(`document.readyState === "complete"`, { tries: 60 });
            await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: shot.theme || "light" }, { name: "prefers-reduced-motion", value: "reduce" }] }).catch(() => {});
            await call(theme => { document.documentElement.setAttribute("data-theme", theme); return true; }, shot.theme || "light");
            await call(G.freeze, FREEZE_CSS);
            await sleep(400);
            continue;
          }
          if (state.onReport) throw new Error(`setup step ${step} cannot run on a report page`);
          if (!wanted) continue;   // only the run steps are needed for an unselected shot
          const res = await call(A[name], arg, ctxBase);
          if (res !== "ok") throw new Error(`setup ${step}: ${res}`);
        }
        if (!wanted) continue;
        await sleep(300);
        const cap = await capture(shot, lang);
        const out = shotPath(lang, shot);
        const staged = join(res.stage, `${shot.id}.png`);
        writeFileSync(staged, cap.buf);
        res.files.push([staged, out]);
        res.written.push({ id: label, bytes: cap.buf.length, w: cap.w, h: cap.h, scale: cap.scale, cropped: cap.cropped });
        console.log(`  ok   ${label.padEnd(30)} ${String(cap.w).padStart(4)}x${String(cap.h).padEnd(4)} ${(cap.buf.length / 1024).toFixed(0).padStart(4)} KB${cap.scale < 1 ? `  (scale ${cap.scale})` : ""}${cap.cropped ? `  (cut to ${cap.cropped} px)` : ""}`);
      } catch (e) {
        if (e instanceof PrivacyAbort) throw e;
        res.failed.push(`${label}: ${String(e && e.message || e).slice(0, 300)}`);
        console.log(`  FAIL ${label}: ${String(e && e.message || e).slice(0, 300)}`);
      }
    }
  } finally {
    try { await page.navigate("about:blank"); await sleep(300); } catch {}
    allowedFilePrefix = null;
    killTree(gui.proc);
    await sleep(500);
  }
}

// ------------------------------------------------------------------------------------------------ main
let code = 0;
/** Move a finished language's staged pictures into place (img/<lang>/, English tour pictures to img/). */
function publish(res) {
  for (const [staged, out] of res.files) { mkdirSync(join(out, ".."), { recursive: true }); copyFileSync(staged, out); }
}
try {
  for (const lang of LANGS) {
    // The shots of a language build on each other's state, so a start-up failure or a failed shot (a transient
    // loopback error, for example) reruns the whole language once, in a fresh sandbox and a fresh staging folder.
    for (let attempt = 1; attempt <= 2; attempt++) {
      const res = { written: [], failed: [], files: [], stage: mkdtempSync(join(WORK, `axoltek-shots-stage-${lang.toLowerCase()}-`)) };
      try {
        try { await runLanguage(lang, res); }
        catch (e) {
          if (e instanceof PrivacyAbort) throw e;
          res.failed.push(`${lang}: ${String(e && e.message || e).slice(0, 300)}`);
        }
        if (!res.failed.length) { publish(res); report.written.push(...res.written); break; }
        if (attempt === 1) {
          console.log(`WARN  ${lang}: ${res.failed.length} failure(s); retrying the language once (nothing of this attempt is kept)`);
          report.warnings.push(`${lang}: retried after: ${res.failed[0].slice(0, 160)}`);
        } else {
          report.failed.push(...res.failed);
          report.warnings.push(`${lang}: failed twice; no picture of this language was written`);
        }
      } finally {
        try { rmSync(res.stage, { recursive: true, force: true }); } catch {}
      }
    }
  }
} catch (e) {
  if (e instanceof PrivacyAbort) { console.error("ABORT " + e.message); code = 3; }
  else { console.error("FAIL  harness error: " + (e && e.stack || e)); code = 2; }
}
page.close();
await h.cleanup();
const total = report.written.reduce((a, x) => a + x.bytes, 0);
console.log(`\n${report.written.length} picture(s) written, ${(total / 1048576).toFixed(1)} MB; ${report.failed.length} failed`);
for (const w of report.warnings) console.log("WARN  " + w);
for (const f of report.failed) console.log("FAIL  " + f);
if (!code && report.failed.length) code = 1;
process.exit(code);
