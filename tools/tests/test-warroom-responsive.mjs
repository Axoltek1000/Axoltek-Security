// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
// War-room responsive and safety test (Milestone 3 contract 5.5 rules 1-9) in headless Chrome / Edge over CDP.
//
// It starts tools/tests/e2e/warroom_fixture_server.py (TEST-ONLY: the real war-room page, assets, CSP and locale
// catalogs with a canned incident on 127.0.0.1) and checks the phone page and the desktop drawer, light and dark,
// at every width class (A 320/360/400, B 390/414/430, C 768/1024 and 1024x768, D 1440/1920) in English, and at one
// width per class in German (long words) and Japanese (CJK):
//   1  no horizontal overflow, no clipped card field          6  CSP with a nonce, no inline handler, no javascript:
//   2  targets >= 48 x 48 px, >= 12 px apart                      URL, only same-origin requests, internet blocked
//   3  text contrast 4.5:1 (3:1 large), focus ring >= 3:1     7  hostile thread text is inert and wraps
//   4  names, regions, role=log, countdown text, lang/dir     8  reconnect with Last-Event-ID, every event once
//   5  reduced motion: nothing longer than 0.01 s             9  countdown visible at the top of every card
// plus the layout class itself (one column with tabs / two columns / three panes; stacked Go and No-Go <= 400 px).
//
// Usage (from the repository root):
//   node tools/tests/test-warroom-responsive.mjs                     # skip (exit 0) without Chrome/Edge
//   node tools/tests/test-warroom-responsive.mjs --require-browser
//   node tools/tests/test-warroom-responsive.mjs --quick             # English only, one width per class
//   node tools/tests/test-warroom-responsive.mjs --gate3 ai_markup_inert
//   node tools/tests/test-warroom-responsive.mjs --shots <dir>       # also save warroom-{desktop,tablet,phone,
//                                                                     # gadget,card-analogy}.png (light, English)
// Env: CHROME_PATH, PYTHON (tried first; then <repo>/.venv, python, python3, py -3).
// Exit codes: 0 = pass (or skipped), 1 = rule failures, 2 = harness error.
import { spawn } from "node:child_process";
import { mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { TOOLS, createHarness, findBrowser, isLocalUrl, killTree, pythonCandidates, sleep, treeSpawnOptions } from "./lib/cdp.mjs";

const argv = process.argv.slice(2);
const flag = n => argv.includes(n);
const opt = n => (argv.includes(n) ? argv[argv.indexOf(n) + 1] : null);
const REQUIRE_BROWSER = flag("--require-browser");
const QUICK = flag("--quick");
const GATE3 = opt("--gate3");
const SHOTS = opt("--shots") ? resolve(opt("--shots")) : null;
const GATE3_CASES = ["ai_markup_inert"];
if (GATE3 && !GATE3_CASES.includes(GATE3)) {
  console.error(`FAIL  unknown --gate3 case "${GATE3}" (known: ${GATE3_CASES.join(", ")})`);
  process.exit(2);
}

const WIDTHS = [
  { cls: "A", w: 320, h: 640 }, { cls: "A", w: 360, h: 740 }, { cls: "A", w: 400, h: 800 },
  { cls: "B", w: 390, h: 844 }, { cls: "B", w: 414, h: 896 }, { cls: "B", w: 430, h: 932 },
  { cls: "C", w: 768, h: 1024 }, { cls: "C", w: 1024, h: 1366 }, { cls: "C", w: 1024, h: 768 },
  { cls: "D", w: 1440, h: 900 }, { cls: "D", w: 1920, h: 1080 },
];
const ONE_PER_CLASS = WIDTHS.filter(x => [320, 390, 768, 1440].includes(x.w) && !(x.w === 1024));
const LANGS = QUICK ? ["en"] : ["en", "de", "ja"];
const THEMES = ["light", "dark"];
const SURFACES = ["phone", "desktop"];

const h = createHarness();
const failures = [];
let checks = 0;
const report = (where, issues) => {
  checks++;
  for (const i of issues) failures.push(`${where}: ${i}`);
};

const browser = findBrowser();
if (!browser) {
  if (REQUIRE_BROWSER) await h.fail(2, "FAIL  no Chrome/Edge found (set CHROME_PATH).");
  console.log("SKIP  war-room responsive test: no Chrome/Edge found (set CHROME_PATH, or pass --require-browser to fail).");
  process.exit(0);
}

// ---- 1. fixture server -------------------------------------------------------------------------------------------
// Each interpreter gets up to ~30 s (a cold Python start on a CI runner can be slow); how each attempt ended
// (spawn error, exit code, signal or time-out) is recorded so a failure says why.
async function startFixture() {
  const script = join(TOOLS, "tests", "e2e", "warroom_fixture_server.py");
  let out = "";
  for (const [py, ...pre] of pythonCandidates()) {
    let base = null, spawnErr = null;
    const who = [py, ...pre].join(" ");
    out += `--- ${who}\n`;
    const p = spawn(py, [...pre, "-u", script, "0"], { cwd: TOOLS, stdio: ["ignore", "pipe", "pipe"], ...treeSpawnOptions() });
    p.on("error", e => { spawnErr = e; });
    let own = "";
    p.stdout.on("data", d => { out += d; own += d; const m = own.match(/WARROOM-FIXTURE (http:\/\/127\.0\.0\.1:\d+)\//); if (m) base = m[1]; });
    p.stderr.on("data", d => { out += d; });
    h.track(p);
    for (let i = 0; i < 200 && !base && !spawnErr && p.exitCode === null; i++) await sleep(150);
    if (base && p.exitCode === null) return base;
    const how = spawnErr ? `spawn-error: ${spawnErr.message}` : p.exitCode !== null ? `exit=${p.exitCode}`
      : p.signalCode ? `signal=${p.signalCode}` : base ? "exited after start" : "timeout (30 s, no address printed)";
    out += `[${who}] ${how}\n`;
    if (!spawnErr && p.exitCode === null) killTree(p);
  }
  startFixture.lastOutput = out;
  return null;
}
const BASE = await startFixture();
if (!BASE) await h.fail(2, "FAIL  the war-room fixture server did not start.\n" + (startFixture.lastOutput || "").slice(-2000));
console.log(`INFO  fixture server ${BASE}`);

// ---- 2. browser (internet unreachable: every host name resolves to nothing except loopback) ----------------------
// Up to 3 fresh browsers (lib/cdp.mjs launchBrowser); a failure carries the browser's own error output.
const page = await h.launchBrowser(browser, { width: 1440, height: 900,
  extraArgs: ["--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1", "--no-proxy-server"] });
if (!page) await h.fail(2, "FAIL  could not attach to the headless browser." + (h.openBrowser.lastError ? "\n" + h.openBrowser.lastError : ""));
const { send, evaluate } = page;
await send("Page.enable");
await send("Network.enable");
await send("Runtime.enable");
// A headless page never has window focus; emulate it so :focus-visible styles apply as for a real user.
await send("Emulation.setFocusEmulationEnabled", { enabled: true });
await send("Page.addScriptToEvaluateOnNewDocument", { source:
  "window.__cspv=[];document.addEventListener('securitypolicyviolation',function(e){window.__cspv.push(e.violatedDirective+' '+e.blockedURI);});" });
const requests = [];
let docCsp = null;
page.on("Network.requestWillBeSent", p => requests.push(p.request.url));
page.on("Network.responseReceived", p => {
  if (p.type === "Document") {
    const hdr = p.response.headers || {};
    const k = Object.keys(hdr).find(x => x.toLowerCase() === "content-security-policy");
    docCsp = k ? hdr[k] : "";
  }
});

async function setView(w, ht, theme, reduce = false) {
  await send("Emulation.setDeviceMetricsOverride", { width: w, height: ht, deviceScaleFactor: 1, mobile: w < 600 });
  await send("Emulation.setEmulatedMedia", { media: "screen", features: [
    { name: "prefers-color-scheme", value: theme }, { name: "prefers-reduced-motion", value: reduce ? "reduce" : "no-preference" }] });
  await sleep(120);
}

const meta = async token => (await (await fetch(`${BASE}/fixture/meta/${token}`)).json());
const serverLog = async token => (await (await fetch(`${BASE}/fixture/log/${token}`)).json()).log;
let tokenSeq = 0;
const newToken = mode => `${mode}-t${Date.now().toString(36)}${(tokenSeq++).toString(36)}`;

async function load(surface, mode, lang) {
  const token = newToken(mode);
  const url = surface === "phone" ? `${BASE}/v1/warroom/${token}?lang=${lang}` : `${BASE}/fixture/desktop/${token}?lang=${lang}`;
  requests.length = 0;
  docCsp = null;
  await send("Page.navigate", { url });
  const m = await meta(token);
  const ok = await page.waitFor(`document.querySelectorAll('.wr-card').length === 3 && ` +
    `document.querySelectorAll('.wr-log li[data-seq]').length === ${m.events}`, { tries: 120, interval: 150 });
  return { token, url, events: m.events, killAfter: m.kill_after, incident: m.incident_id, ok };
}

// ---- 3. the in-page checks (serialised into the page; no access to Node) -----------------------------------------
function pageCheck(o) {
  const issues = [];
  const add = (rule, msg) => { if (issues.length < 25) issues.push(`rule ${rule}: ${msg}`); };
  const root = document.getElementById("wr-root");
  const app = root && root.querySelector(".wr-app");
  if (!app) return ["rule 0: the war room did not start"];
  const vw = window.innerWidth, vh = window.innerHeight;
  const isShown = el => {
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    for (let e = el; e; e = e.parentElement) {
      const cs = getComputedStyle(e);
      if (cs.display === "none" || cs.visibility === "hidden") return false;
    }
    return true;
  };
  const desc = el => {
    const cls = typeof el.className === "string" && el.className.trim() ? "." + el.className.trim().split(/\s+/).join(".") : "";
    const tx = (el.textContent || "").trim().replace(/\s+/g, " ").slice(0, 32);
    return el.tagName.toLowerCase() + cls + (tx ? ` "${tx}"` : "");
  };
  const srOnly = el => !!el.closest(".wr-sr-only");

  // Rule 1: no horizontal overflow, no clipped field.
  const se = document.scrollingElement;
  if (se.scrollWidth > vw) add(1, `page is ${se.scrollWidth}px wide in a ${vw}px window`);
  for (const el of app.querySelectorAll("*")) {
    if (srOnly(el) || !isShown(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.right > vw + 1 || r.left < -1) { add(1, `${desc(el)} sticks out (${Math.round(r.left)}..${Math.round(r.right)} of ${vw})`); break; }
  }
  for (const el of app.querySelectorAll(".wr-field-value, .wr-event-text, .wr-card-title, .wr-asset-label, .wr-event-summary")) {
    if (isShown(el) && el.scrollWidth > el.clientWidth + 1) add(1, `${desc(el)} is clipped (${el.scrollWidth} > ${el.clientWidth})`);
  }

  // Rule 2: target size and spacing.
  const SEL = "button, input:not([type=hidden]), textarea, select, summary, a[href], [role=tab], [tabindex]:not([tabindex='-1'])";
  const targets = [...app.querySelectorAll(SEL)].filter(isShown);
  for (const el of targets) {
    const r = el.getBoundingClientRect();
    if (r.width < 47.5 || r.height < 47.5) add(2, `${desc(el)} is ${r.width.toFixed(0)}x${r.height.toFixed(0)} px`);
  }
  const inTabs = el => !!el.closest(".wr-tabs");
  for (let i = 0; i < targets.length; i++) {
    for (let j = i + 1; j < targets.length; j++) {
      const a = targets[i], b = targets[j];
      if (a.contains(b) || b.contains(a) || inTabs(a) !== inTabs(b)) continue;
      const ra = a.getBoundingClientRect(), rb = b.getBoundingClientRect();
      const dx = Math.max(0, Math.max(ra.left, rb.left) - Math.min(ra.right, rb.right));
      const dy = Math.max(0, Math.max(ra.top, rb.top) - Math.min(ra.bottom, rb.bottom));
      const gap = Math.max(dx, dy);
      if (gap < 11.5) add(2, `${desc(a)} and ${desc(b)} are ${gap.toFixed(1)} px apart`);
    }
  }

  // Rule 3: contrast (text) and focus ring.
  const parse = c => {
    const m = /rgba?\(([^)]+)\)/.exec(c || "");
    if (!m) return null;
    const p = m[1].split(/[\s,/]+/).filter(Boolean).map(Number);
    return [p[0], p[1], p[2], p.length > 3 ? p[3] : 1];
  };
  const lum = c => {
    const f = v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2]);
  };
  const ratio = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
  const bgOf = el => {
    const layers = [];
    for (let e = el; e; e = e.parentElement) {
      const c = parse(getComputedStyle(e).backgroundColor);
      if (c && c[3] > 0) { layers.push(c); if (c[3] >= 1) break; }
    }
    let base = (!layers.length || layers[layers.length - 1][3] < 1)
      ? (matchMedia("(prefers-color-scheme: dark)").matches ? [0, 0, 0, 1] : [255, 255, 255, 1]) : null;
    for (let i = layers.length - 1; i >= 0; i--) {
      const c = layers[i];
      base = base ? [c[0] * c[3] + base[0] * (1 - c[3]), c[1] * c[3] + base[1] * (1 - c[3]), c[2] * c[3] + base[2] * (1 - c[3]), 1] : c;
    }
    return base;
  };
  let measured = 0;
  for (const el of app.querySelectorAll("*")) {
    if (srOnly(el) || el.closest("svg") || !isShown(el)) continue;
    const own = [...el.childNodes].some(n => n.nodeType === 3 && n.textContent.trim());
    if (!own || el.closest(":disabled")) continue;
    const cs = getComputedStyle(el);
    const fg = parse(cs.color), bg = bgOf(el);
    if (!fg || !bg) continue;
    const size = parseFloat(cs.fontSize), weight = parseInt(cs.fontWeight, 10) || 400;
    const large = size >= 24 || (size >= 18.66 && weight >= 700);
    const r = ratio(fg, bg);
    measured++;
    if (r < (large ? 3 : 4.5) - 0.01) add(3, `${desc(el)} contrast ${r.toFixed(2)}:1`);
  }
  if (!measured) add(3, "no text measured");
  for (const sel of [".wr-btn", ".wr-tab", ".wr-input", ".wr-tech-summary"]) {
    const el = [...app.querySelectorAll(sel)].find(isShown);
    if (!el) continue;
    el.focus({ preventScroll: true });
    const cs = getComputedStyle(el);
    const w = parseFloat(cs.outlineWidth) || 0;
    const oc = parse(cs.outlineColor);
    if (document.activeElement !== el) add(3, `${desc(el)} cannot take focus`);
    else if (cs.outlineStyle === "none" || w < 2 || !oc) add(3, `${desc(el)} has no visible focus ring`);
    else if (ratio(oc, bgOf(el.parentElement)) < 3 - 0.01) add(3, `${desc(el)} focus ring contrast ${ratio(oc, bgOf(el.parentElement)).toFixed(2)}:1`);
    el.blur();
  }

  // Rule 4: names, regions, log, countdown, language.
  const nameOf = el => {
    const al = el.getAttribute("aria-label");
    if (al && al.trim()) return al.trim();
    const lb = el.getAttribute("aria-labelledby");
    if (lb) {
      const t = lb.split(/\s+/).map(id => { const n = document.getElementById(id); return n ? n.textContent : ""; }).join(" ").trim();
      if (t) return t;
    }
    if (el.labels && el.labels.length) {
      const t = [...el.labels].map(l => l.textContent).join(" ").trim();
      if (t) return t;
    }
    if (!/^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName)) { const t = (el.textContent || "").trim(); if (t) return t; }
    return (el.getAttribute("title") || "").trim();
  };
  for (const el of app.querySelectorAll(SEL)) if (!nameOf(el)) add(4, `${desc(el)} has no accessible name`);
  for (const card of app.querySelectorAll(".wr-card")) {
    const id = card.getAttribute("aria-labelledby");
    const head = id && document.getElementById(id);
    if (card.getAttribute("role") !== "region" || !head || !head.textContent.trim()) add(4, `${desc(card)} is not a labelled region`);
    const cd = card.querySelector(".wr-countdown-text");
    if (!cd || cd.getAttribute("aria-live") !== "off") add(4, "countdown number is not aria-live=off");
    const sr = card.querySelector(".wr-countdown .wr-sr-only");
    if (!sr || sr.getAttribute("aria-live") !== "polite" || !sr.textContent.trim()) add(4, "countdown has no screen-reader text");
  }
  for (const el of app.querySelectorAll(".wr-asset-label, .wr-card-title, .wr-field-name, .wr-pane-title")) {
    if (!el.textContent.trim()) add(4, `empty ${desc(el)}`);
  }
  const log = app.querySelector(".wr-log");
  if (!log || log.getAttribute("role") !== "log" || log.getAttribute("aria-live") !== "polite") add(4, "the thread is not role=log aria-live=polite");
  for (const tab of app.querySelectorAll("[role=tab]")) if (!tab.closest("[role=tablist]")) add(4, "tab outside a tablist");
  const html = document.documentElement;
  if (html.getAttribute("lang") !== o.lang) add(4, `html lang is "${html.getAttribute("lang")}", expected "${o.lang}"`);
  if (!["ltr", "rtl"].includes(html.getAttribute("dir"))) add(4, "html dir missing");

  // Rule 6: no inline handler attribute, no javascript: URL anywhere in the document.
  for (const el of document.querySelectorAll("*")) {
    for (const a of el.attributes) {
      if (/^on/i.test(a.name)) add(6, `inline handler ${a.name} on ${desc(el)}`);
      if (/^(href|src|action|formaction|xlink:href)$/i.test(a.name) && /^\s*javascript:/i.test(a.value)) add(6, `javascript: URL on ${desc(el)}`);
    }
  }

  // Rule 7: hostile text is inert.
  if (window.__wr_pwned !== undefined) add(7, `hostile text executed (window.__wr_pwned = ${window.__wr_pwned})`);
  if ((window.__cspv || []).length) add(7, `CSP violations: ${window.__cspv.slice(0, 3).join("; ")}`);
  const ALLOWED = new Set(["DIV", "SPAN", "P", "H2", "H3", "H4", "H5", "HEADER", "NAV", "SECTION", "ARTICLE", "OL", "UL",
    "LI", "DL", "DT", "DD", "TIME", "BUTTON", "FORM", "LABEL", "INPUT", "TEXTAREA", "DETAILS", "SUMMARY", "PRE", "svg", "path",
    "circle", "rect", "line", "polyline"]);
  for (const el of app.querySelectorAll("*")) {
    if (!ALLOWED.has(el.tagName)) add(7, `unexpected element <${el.tagName.toLowerCase()}> in the war room`);
    if (el.namespaceURI === "http://www.w3.org/2000/svg" && !el.closest("svg.wr-icon")) add(7, "an svg that is not an icon");
  }
  const scripts = document.querySelectorAll("script");
  if (scripts.length !== o.scripts) add(7, `${scripts.length} script elements (expected ${o.scripts})`);
  for (const s of scripts) if (s.textContent.trim() && s.type !== "application/json") add(7, "an inline script with code");
  if (o.hostile && !log.textContent.includes("<script>window.__wr_pwned=1</script>")) add(7, "the hostile note is not shown as text");

  // Rule 9: the countdown is near the top of every visible card.
  for (const card of app.querySelectorAll(".wr-card")) {
    if (!isShown(card)) continue;
    const cd = card.querySelector(".wr-countdown");
    if (!cd || !isShown(cd) || !cd.textContent.trim()) { add(9, `${desc(card)} shows no countdown`); continue; }
    const depth = cd.getBoundingClientRect().bottom - card.getBoundingClientRect().top;
    if (depth > Math.min(vh * 0.75, 520)) add(9, `countdown is ${Math.round(depth)} px down the card`);
  }

  // Layout class.
  const pane = n => app.querySelector(".wr-pane-" + n);
  const shown = n => isShown(pane(n));
  const box = n => pane(n).getBoundingClientRect();
  const tabsShown = isShown(app.querySelector(".wr-tabs"));
  const cw = app.getBoundingClientRect().width;
  if (cw <= 599.98) {
    if (!tabsShown) add("L", "no tab bar on a small screen");
    const vis = ["signals", "timeline", "talk", "cards"].filter(shown);
    if (vis.some(n => Math.abs(box(n).left - box(vis[0]).left) > 1)) add("L", "more than one column on a small screen");
    if (getComputedStyle(app.querySelector(".wr-status")).position !== "sticky") add("L", "status bar is not sticky");
    if (cw <= 400) {
      const go = app.querySelector(".wr-btn-go"), nogo = app.querySelector(".wr-btn-nogo");
      if (go && nogo && isShown(go) && isShown(nogo)) {
        const a = go.getBoundingClientRect(), b = nogo.getBoundingClientRect();
        const row = go.parentElement.getBoundingClientRect();
        if (!(b.top >= a.bottom || a.top >= b.bottom)) add("L", "Go and No-Go are not stacked");
        if (a.width < row.width - 2 || b.width < row.width - 2) add("L", "Go and No-Go are not full width");
      }
    }
  } else {
    if (tabsShown) add("L", "tab bar shown on a wide screen");
    if (!["signals", "timeline", "talk", "cards"].every(shown)) add("L", "a pane is hidden on a wide screen");
    if (cw < 1200) {
      if (!(box("cards").left >= box("timeline").right - 1)) add("L", "not two columns (timeline | cards)");
      if (Math.abs(box("signals").left - box("cards").left) > 1) add("L", "signals not under the cards column");
    } else {
      if (!(box("signals").right <= box("timeline").left + 1 && box("timeline").right <= box("cards").left + 1)) add("L", "not three panes");
    }
  }
  return issues;
}

function motionCheck() {
  const app = document.querySelector("#wr-root .wr-app");
  const issues = [];
  const secs = v => v.split(",").map(s => s.trim()).map(s => s.endsWith("ms") ? parseFloat(s) / 1000 : parseFloat(s) || 0);
  for (const el of [app, ...app.querySelectorAll("*")]) {
    const cs = getComputedStyle(el);
    const t = Math.max(...secs(cs.transitionDuration)), a = Math.max(...secs(cs.animationDuration));
    if (t > 0.01 || a > 0.01) { issues.push(`rule 5: ${el.tagName.toLowerCase()}.${el.className} moves for ${Math.max(t, a)} s`); break; }
  }
  return issues;
}

const run = (fn, arg) => evaluate(`(${fn.toString()})(${JSON.stringify(arg === undefined ? null : arg)})`);

function cspIssues() {
  const out = [];
  if (!docCsp) { out.push("rule 6: no Content-Security-Policy header on the page"); return out; }
  const script = (docCsp.split(";").map(s => s.trim()).find(s => s.startsWith("script-src")) || "");
  if (!/'nonce-[A-Za-z0-9_-]{16,}'/.test(script)) out.push("rule 6: script-src has no nonce");
  if (/unsafe-inline|unsafe-eval/.test(script)) out.push("rule 6: script-src allows unsafe-inline / unsafe-eval");
  if (/unsafe-eval/.test(docCsp)) out.push("rule 6: the CSP allows unsafe-eval");
  for (const u of requests) if (!isLocalUrl(u) || !u.startsWith(BASE + "/")) out.push(`rule 6: request to another origin: ${u}`);
  return out;
}

// ---- 4. run --------------------------------------------------------------------------------------------------------
async function matrix() {
  for (const surface of SURFACES) {
    for (const lang of LANGS) {
      for (const theme of THEMES) {
        const sizes = lang === "en" && !QUICK ? WIDTHS : ONE_PER_CLASS;
        await setView(sizes[0].w, sizes[0].h, theme);
        const l = await load(surface, "plain", lang);
        const tag = `${surface} ${lang} ${theme}`;
        if (!l.ok) { report(tag, ["rule 0: the page did not show the canned incident (3 cards, every event)"]); continue; }
        report(`${tag} network`, cspIssues());
        for (const s of sizes) {
          await setView(s.w, s.h, theme);
          const where = `${tag} ${s.cls} ${s.w}x${s.h}`;
          const scripts = surface === "phone" ? 2 : 3;
          report(where, await run(pageCheck, { lang, scripts, hostile: true }));
          if (s.w <= 599) {                                   // the other tabs too
            for (const tab of ["talk", "timeline"]) {
              await evaluate(`document.getElementById('wr-tab-${tab}').click()`);
              await sleep(60);
              report(`${where} tab ${tab}`, await run(pageCheck, { lang, scripts, hostile: true }));
            }
            await evaluate(`document.getElementById('wr-tab-now').click()`);
          }
        }
        await setView(sizes[0].w, sizes[0].h, theme, true);
        report(`${tag} reduced motion`, await run(motionCheck));
        report(`${tag} network after use`, cspIssues());
      }
    }
  }
}

async function reconnect() {
  for (const [surface, w, ht] of [["phone", 390, 844], ["desktop", 1440, 900]]) {
    await setView(w, ht, "light");
    const l = await load(surface, "kill", "en");
    const where = `${surface} reconnect`;
    if (!l.ok) { report(where, ["rule 8: not every event arrived after the stream was cut"]); continue; }
    const seqs = await evaluate(`[...document.querySelectorAll('.wr-log li[data-seq]')].map(li => +li.getAttribute('data-seq'))`);
    const want = Array.from({ length: l.events }, (_, i) => i + 1);
    const issues = [];
    if (JSON.stringify(seqs) !== JSON.stringify(want)) issues.push(`rule 8: events shown ${JSON.stringify(seqs)}`);
    const conns = (await serverLog(l.token)).filter(e => e.connection);
    const expected = `${l.incident}/${l.killAfter}`;
    if (conns.length < 2) issues.push("rule 8: the browser did not reconnect");
    else if (conns[1].last_event_id !== expected) issues.push(`rule 8: reconnected with Last-Event-ID "${conns[1].last_event_id}", expected "${expected}"`);
    report(where, issues);
  }
}

async function gate3MarkupInert() {
  for (const [surface, w, ht] of [["phone", 390, 844], ["desktop", 1440, 900]]) {
    await setView(w, ht, "light");
    const l = await load(surface, "evil", "en");
    const where = `${surface} gate3 ai_markup_inert`;
    if (!l.ok) { report(where, ["the page did not show the canned incident"]); continue; }
    await sleep(300);
    const issues = (await run(pageCheck, { lang: "en", scripts: surface === "phone" ? 2 : 3, hostile: true }))
      .filter(i => /^rule (6|7):/.test(i));
    const reworded = await evaluate(`document.body.textContent.includes('<img src=x onerror=')`);
    if (!reworded) issues.push("the reworded card text is not shown as text");
    report(where, issues.concat(cspIssues()));
  }
}

async function shots() {
  mkdirSync(SHOTS, { recursive: true });
  const list = [["warroom-desktop", "desktop", 1440, 900, null], ["warroom-tablet", "phone", 768, 1024, null],
    ["warroom-phone", "phone", 390, 844, null], ["warroom-gadget", "phone", 320, 640, null],
    ["warroom-card-analogy", "phone", 390, 844, ".wr-card-pinned"]];
  for (const [id, surface, w, ht, clipSel] of list) {
    await setView(w, ht, "light");
    const l = await load(surface, "demo", "en");
    if (!l.ok) { report(`shot ${id}`, ["the page did not load"]); continue; }
    await evaluate(`document.activeElement && document.activeElement.blur(); window.scrollTo(0, 0)`);
    let clip;
    if (clipSel) {
      const r = await evaluate(`(() => { const r = document.querySelector(${JSON.stringify(clipSel)}).getBoundingClientRect(); return {x: r.left + scrollX, y: r.top + scrollY, width: r.width, height: Math.min(r.height, 1100)}; })()`);
      clip = { x: Math.max(0, r.x - 8), y: Math.max(0, r.y - 8), width: r.width + 16, height: r.height + 16 };
    }
    await page.screenshot({ path: join(SHOTS, `${id}.png`), clip });
    console.log(`INFO  saved ${id}.png`);
  }
}

try {
  if (GATE3) {
    await gate3MarkupInert();
  } else {
    await matrix();
    await reconnect();
    await gate3MarkupInert();
    if (SHOTS) await shots();
  }
} catch (e) {
  await h.fail(2, "FAIL  harness error: " + (e && e.stack ? e.stack : e));
}

const uniq = [...new Set(failures)];
if (uniq.length) {
  console.error(`FAIL  war-room responsive test: ${uniq.length} problem(s) in ${checks} check groups`);
  for (const f of uniq.slice(0, 80)) console.error("      " + f);
  await h.cleanup();
  process.exit(1);
}
console.log(`PASS  war-room responsive test: ${checks} check groups (${SURFACES.length} surfaces x ${LANGS.join("/")} x light/dark, ` +
  `rules 1-9 + layout classes${GATE3 ? "; gate 3 " + GATE3 : ""})`);
await h.cleanup();
process.exit(0);
