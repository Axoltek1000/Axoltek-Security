// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
// GUI text-contrast regression test (WCAG AA, 4.5:1) for tools/gui_server.py, in light AND dark themes.
//
// Why: a later ".btn { background: ... }" rule once silently stripped the blue fill from every
// .btn-primary while it kept color:#fff, so in light mode 22 primary buttons rendered white-on-white.
// This test renders the real page in headless Chrome/Edge and measures every button and text node.
//
// Usage (from the repository root):
//   node tools/tests/test-gui-contrast.mjs                 # skip (exit 0) if no Chrome/Edge is found
//   node tools/tests/test-gui-contrast.mjs --require-browser
//   node tools/tests/test-gui-contrast.mjs --min 4.5
//   node tools/tests/test-gui-contrast.mjs --gui tools/some-copy.py
// Env: CHROME_PATH (browser binary), PYTHON (tried first; then <repo>/.venv, "python", "python3", "py -3").
//
// It starts its own GUI instance on a free loopback port (--new-instance --no-browser), never touches
// a GUI you already have open, uses a throwaway browser profile, and stops both processes at the end.
// Exit codes: 0 = pass (or skipped), 1 = contrast failures, 2 = harness error.
import { join, resolve } from "node:path";
import { TOOLS, createHarness, findBrowser, sleep } from "./lib/cdp.mjs";

const argv = process.argv.slice(2);
const MIN = parseFloat(argv.includes("--min") ? argv[argv.indexOf("--min") + 1] : "4.5");
const REQUIRE_BROWSER = argv.includes("--require-browser");
// --gui <file> tests another copy of the server (must sit in tools/ so it resolves the repo the same way).
const GUI = argv.includes("--gui") ? resolve(argv[argv.indexOf("--gui") + 1]) : join(TOOLS, "gui_server.py");

// Browser discovery, the sandbox HOME, the GUI spawn ($PYTHON first, then <repo>/.venv, python, python3,
// py -3), sign-in link capture, the DevTools client and cleanup live in lib/cdp.mjs (shared with the E2E and
// screenshot runners).
const h = createHarness();
const fail = h.fail;

const browser = findBrowser();
if (!browser) {
  if (REQUIRE_BROWSER) await fail(2, "FAIL  no Chrome/Edge found (set CHROME_PATH).");
  console.log("SKIP  GUI contrast test: no Chrome/Edge found (set CHROME_PATH, or pass --require-browser to fail).");
  process.exit(0);
}

// 1. Start a private GUI instance and capture its one-time sign-in link. The GUI under test gets a throwaway
//    HOME / USERPROFILE / LOCALAPPDATA / APPDATA, so it never writes instance files, keys or acknowledgements
//    into the operator's real profile.
const sandbox = h.sandboxHome("axoltek-contrast-home-");
const gui = await h.startGui({ script: GUI, env: sandbox.env });
if (!gui) await fail(2, "FAIL  GUI server did not print a sign-in link.\n" + (h.startGui.lastOutput || "").slice(-2000));
const authUrl = gui.authUrl;

// 2. Headless browser + DevTools protocol (Node's built-in fetch/WebSocket, no npm deps).
const page = await h.openBrowser(browser);
if (!page) await fail(2, "FAIL  could not attach to the headless browser.");
const { send, evaluate } = page;

await send("Page.enable");
await send("Page.navigate", { url: authUrl });
let ready = false;
for (let i = 0; i < 60 && !ready; i++) {
  await sleep(250);
  try { ready = await evaluate(`document.readyState === "complete" && document.querySelectorAll(".btn").length > 50`); } catch {}
}
if (!ready) await fail(2, "FAIL  GUI page did not load (sign-in or render failed).");
// Let the page's own async renders (tools list, status, wizard) settle: wait until the element count
// has been stable for ~2 s (max ~15 s), so lazily-built lists are measured too.
{
  let last = -1, stable = 0;
  for (let i = 0; i < 60 && stable < 8; i++) {
    await sleep(250);
    const n = await evaluate(`document.querySelectorAll("body *").length`);
    stable = n === last ? stable + 1 : 0; last = n;
  }
}

// 3. Measure. Hidden panels are measured too (computed colours resolve under display:none), so tabs and
//    modals the user has not opened are still covered. The device LCD mirror and log console are fixed
//    dark screens in both themes and are skipped.
const measure = theme => `(() => {
  const st = document.createElement("style");
  st.textContent = "*,*::before,*::after{transition:none !important;animation:none !important}";
  document.head.appendChild(st);
  document.documentElement.setAttribute("data-theme", ${JSON.stringify(theme)});
  // Render the "Where do I start?" path too (chosen goal card + numbered steps, incl. the Wireless-tab note).
  try { if (typeof guideSelect === "function") guideSelect("g6"); } catch (e) {}
  void document.body.offsetHeight;
  const parse = c => { const m = c && c.match(/rgba?\\(([^)]+)\\)/); if (!m) return null;
    const p = m[1].split(/[ ,\\/]+/).filter(Boolean).map(Number); return [p[0], p[1], p[2], p.length > 3 ? p[3] : 1]; };
  const hex = h => { h = h.replace("#", ""); if (h.length === 3) h = h.split("").map(x => x + x).join("");
    return [parseInt(h.slice(0,2),16), parseInt(h.slice(2,4),16), parseInt(h.slice(4,6),16), 1]; };
  const lum = ([r,g,b]) => { const f = v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b); };
  const blend = (t, b) => { const a = t[3]; return [t[0]*a + b[0]*(1-a), t[1]*a + b[1]*(1-a), t[2]*a + b[2]*(1-a), 1]; };
  const base = ${JSON.stringify(theme)} === "light" ? [240,244,250,1] : [11,19,34,1];
  const bgOf = el => {
    const layers = [];
    for (let e = el; e && e.nodeType === 1 && e !== document.body && e !== document.documentElement; e = e.parentElement) {
      const cs = getComputedStyle(e);
      if (cs.backgroundImage && cs.backgroundImage.includes("gradient")) {
        const cols = (cs.backgroundImage.match(/rgba?\\([^)]+\\)|#[0-9a-fA-F]{3,6}\\b/g) || [])
          .map(c => c[0] === "#" ? hex(c) : parse(c)).filter(Boolean);
        if (cols.length) {   // judge a gradient by its LIGHTEST stop against white text, darkest otherwise
          layers.push(cols.reduce((a, c) => (lum(c) > lum(a) ? c : a)));
          if (cols.every(c => c[3] >= 1)) break;
        }
      }
      const c = parse(cs.backgroundColor);
      if (c && c[3] > 0) { layers.push(c); if (c[3] >= 1) break; }
    }
    let acc = base; for (let i = layers.length - 1; i >= 0; i--) acc = blend(layers[i], acc); return acc;
  };
  const bad = []; let checked = 0;
  for (const el of document.querySelectorAll("body *")) {
    if (["SCRIPT","STYLE","OPTION","TEMPLATE","NOSCRIPT"].includes(el.tagName) || el instanceof SVGElement) continue;
    if (el.closest("#axoltek-lcd-mirror, .console")) continue;
    const ctl = el.matches("button, .btn, [role=button]");
    const txt = (ctl ? (el.textContent || "") : Array.from(el.childNodes).filter(n => n.nodeType === 3).map(n => n.textContent).join("")).trim();
    if (!txt || !/[A-Za-z0-9]/.test(txt)) continue;
    const cs = getComputedStyle(el);
    let fg = parse(cs.color); if (!fg) continue;
    const bg = bgOf(el); if (fg[3] < 1) fg = blend(fg, bg);
    const L1 = lum(fg), L2 = lum(bg);
    const ratio = (Math.max(L1, L2) + 0.05) / (Math.min(L1, L2) + 0.05);
    checked++;
    if (ratio < ${MIN}) {
      const owner = el.closest("[id]");
      bad.push({ ratio: Math.round(ratio * 100) / 100, el: el.tagName.toLowerCase() + (el.id ? "#" + el.id : "")
        + (typeof el.className === "string" && el.className ? "." + el.className.trim().split(/\\s+/).join(".") : ""),
        in: owner ? owner.id : "", text: txt.replace(/\\s+/g, " ").slice(0, 60), fg: cs.color,
        bg: "rgb(" + bg.slice(0,3).map(Math.round).join(", ") + ")" });
    }
  }
  // Targeted guard for the original bug: primary buttons must keep a dark-blue fill under white text.
  const prim = document.querySelector(".btn.btn-primary");
  const primFill = prim ? getComputedStyle(prim).backgroundImage : "";
  st.remove();
  return { checked, buttons: document.querySelectorAll(".btn").length, bad, primaryHasFill: /gradient/.test(primFill) };
})()`;

// 2b. Wave 3 dynamic content (gap review): the "Needs your OK" cards and the Tier-2 policy wizard rows exist only
//     once rendered, so a synthetic state is rendered in the page (no files, no server call): one card per state,
//     more cards than fit (the "more waiting" line), the "list is full" note, a recommendation-only card and a
//     batch; wizard rows for a usable and a not-yet-available step and two example devices (RFC 5737).
const seed = await evaluate(`(() => {
  if (typeof aprRender !== "function" || typeof t2wRender !== "function") return { ok: false };
  const card = (id, state, extra) => Object.assign({ card_id: id, state, tier: 2, approval_path: "person", executable: true,
    expires_in_s: 3600, items: [{ item_id: "Q-" + id, asset: "192.0.2.20", status: state }], decided_by: ["Alex Example"],
    first_approver: "Alex Example", card: { what: "Check the web service on 192.0.2.20 (example)", why: "An open service was found",
    if_no: "Nothing is checked", undo: "Nothing to undo", who: "A named person" } }, extra || {});
  const states = ["pending", "waiting_second", "approved", "approved_later", "interrupted", "refused", "done", "failed"];
  const cards = states.map((s, i) => card("C-c0n7" + i + "00", s));
  cards.push(card("C-c0n7a000", "pending", { approval_path: "recommendation", executable: false, not_executable_key: "swarm.refuse.ceremony_pending" }));
  cards.push(card("C-c0n7b000", "approved", { needs_reapproval: true }));
  cards.push(card("C-c0n7c000", "pending", { items: [1, 2, 3].map(n => ({ item_id: "Q-b" + n, asset: "192.0.2.1" + n, status: "pending" })) }));
  cards.push(card("C-c0n7d000", "waiting_second", { tier: 3, approval_path: "two_people", cosign: { state: "sent" } }));
  cards.push(card("C-c0n7e000", "pending"));
  aprState = { ok: true, available: true, ticketKey: true, cap: 10, open_cards: 10, chain: { ok: true }, cards };
  aprRender();
  // Cards past the 10 shown (here: done / approved_later) are built by the page's own card renderer too.
  const list = document.getElementById("apr-list"), shownIds = new Set(Array.from(list.children).map(e => e.getAttribute("data-card-id")));
  for (const c of cards) if (!shownIds.has(c.card_id)) list.append(aprCardEl(c));
  const seenStates = new Set(Array.from(list.children).map(e => e.getAttribute("data-state")));
  t2wState = { ok: true, available: true, summary: { state: "valid", operator: "Alex Example", expires_at: "2099-01-01T00:00:00Z",
    classes: { "PROBE-HTTP-GET": { mode: "ask", limit: 3 } }, targets: ["192.0.2.0/28"] },
    choices: { signed_engagement: true, max_limit: 50,
      classes: [{ id: "PROBE-HTTP-GET", label_key: "swarm.class.probe_http_get", executable: true },
                { id: "CRED-AUDIT", label_key: "swarm.class.cred_audit", executable: false, reason_key: "swarm.refuse.later_wave" }],
      targets: [{ value: "192.0.2.0/28", label: "192.0.2.0/28 (example)" }, { value: "198.51.100.7", label: "198.51.100.7 (example)" }] } };
  t2wRender(true);
  const kb = document.getElementById("t2w-keybox"); if (kb) kb.hidden = false;   // measured while shown as well
  return { ok: true, allStates: states.every(s => seenStates.has(s)), cards: document.querySelectorAll("#apr-list .apr-item").length, rows: document.querySelectorAll("#t2w-rows tr[data-class]").length,
           more: !document.getElementById("apr-more").hidden, full: !document.getElementById("apr-full").hidden };
})()`);
if (!seed.ok || !seed.allStates || seed.cards < 13 || seed.rows < 2 || !seed.more || !seed.full)
  await fail(2, `FAIL  could not render the Wave 3 approvals cards / policy wizard rows for measuring: ${JSON.stringify(seed)}`);
console.log(`INFO  measuring ${seed.cards} synthetic approvals cards (every state, "more waiting", "list is full") and ${seed.rows} policy wizard rows`);

// 2c. Wave 4 dynamic content: the predicted routes (every state), the coverage grid (covered / partial / gap), the watch
//     card while watching with a Windows task, what the watcher noticed (with a tarpit download link), both approvers
//     with a problem line and the alert service running, and imported logs in every result. Synthetic data rendered
//     by the page's own renderers (RFC 5737 addresses, example names; no files, no server call).
const seedW4 = await evaluate(`(() => {
  if (typeof rteRender !== "function" || typeof covRender !== "function" || typeof wchRender !== "function" ||
      typeof wtrRender !== "function" || typeof alrRender !== "function" || typeof impRender !== "function") return { ok: false };
  const step = (phase, key, a) => ({ phase, asset: a, what: { key: "swarm.route.step." + phase + "." + key, params: { asset: a, port: "23", service: "23/telnet" } }, fact_ids: [], is_hypothesis: true });
  const route = (id, state, score) => ({ route_id: id, template_id: "CHAIN-CLEARTEXT-CREDS", title: { key: "swarm.route.title.cleartext_creds", params: { asset: "192.0.2.10" } },
    steps: [step("recon", "open_service", "192.0.2.10"), step("foothold", "cleartext_login", "192.0.2.10"), step("objectives", "crown_data", "192.0.2.20")],
    target: { asset: "192.0.2.20", crown_jewel: state === "open" }, score, state, counter: { key: "swarm.route.counter.cleartext_creds", params: {} }, card_ids: [], evidence_ids: [] });
  rteState = { ok: true, available: true, routes: [route("RT-c0n70001", "open", 85), route("RT-c0n70002", "being_closed", 70), route("RT-c0n70003", "closed", 65)],
    choke_points: [{ asset: "192.0.2.10", port: 23, service: "telnet", routes: 2, score: 90 }], totals: { open: 1, being_closed: 1, closed: 1 }, previous: { open: 3 } };
  rteRender();
  covState = { ok: true, available: true, gaps: 1, phases: [{ phase: "recon", state: "covered", detections: 2, hardening: 1, deception: 1 },
    { phase: "foothold", state: "partial", detections: 1, hardening: 0, deception: 0 }, { phase: "lateral_movement", state: "gap", detections: 0, hardening: 0, deception: 0 }] };
  covRender();
  const iso = s => new Date(Date.now() + s * 1000).toISOString().replace(/\\.\\d+Z$/, "Z");
  wchState = { ok: true, available: true, state: "watching", stale: false, gui_child: true, settings: { enabled: true, speed: "gentle", schedule: { on: true, cadence: "daily", time: "02:00" } },
    heartbeat_at: iso(-5), started_at: iso(-1200), heartbeat_age_s: 5, kill_after_s: 1200, next: { light_at: iso(900), sweep_at: iso(80000), full_at: iso(500000) },
    counts: { cycles: 3, triggers: 8, skipped_busy: 0 }, last_trigger: { kind: "log_import", at: iso(-300), msg: { key: "swarm.trigger.log_import", params: { count: "1" } } },
    speed: "gentle", stop_reason: null, watchdog_killed: false };
  wchSchedState = { ok: true, available: true, registered: true, cadence: "daily", time: "02:00", registered_by: "Alex Example", registered_at: iso(-86400) };
  wtrState = { ok: true, available: true, tarpit_files: ["192.0.2.10-nginx.conf"], imports_used: ["IMP-c0n70001"], agentic_alerts: 1, scanner_clients: 2, agent_like_identities: 1, beacons: 1 };
  wchRender(); wtrRender();
  alrState = { ok: true, available: true, exists: true, approvers: [
      { id: "approver-first", slot: "first", name: "Alex Example", channel_kind: "ntfy", server_url: "https://ntfy.example.org" },
      { id: "approver-second", slot: "second", name: "Sam Example", channel_kind: "ntfy", server_url: "https://ntfy.example.org" }],
    public_base_url: "http://127.0.0.1:8711", public_base_url_ok: true, bind: "127.0.0.1", port: 8711,
    problems: ["swarm.alertsetup.problem.other"], can_start: true, running: true, gui_child: true };
  alrRender();
  const imp = (id, name, kind, status, n) => ({ import_id: id, filename: name, kind, family: "flows", bytes: 1880, records: n, imported_at: iso(-600), status, by: "Alex Example" });
  impState = { ok: true, available: true, max_bytes: 67108864, kinds: ["zeek-conn", "access-log"], items: [imp("IMP-c0n70001", "conn.log", "zeek-conn", "ok", 10),
    imp("IMP-c0n70002", "notes.txt", "", "unrecognised", 0), imp("IMP-c0n70003", "broken.json", "cloudtrail", "parse_error", 0), imp("IMP-c0n70004", "empty.log", "access-log", "empty", 0)] };
  impRender();
  const q = sel => document.querySelectorAll(sel).length;
  return { ok: true, routes: q("#rte-list .rte-state"), cov: q("#cov-card .pill, [id^=cov] .pill"), imports: q("#imp-rows tr"), watch: (document.getElementById("wch-pill") || {}).textContent || "" };
})()`);
if (!seedW4.ok || seedW4.routes < 3 || seedW4.imports < 4)
  await fail(2, `FAIL  could not render the Wave 4 cards for measuring: ${JSON.stringify(seedW4)}`);
console.log(`INFO  measuring the Wave 4 cards: ${seedW4.routes} predicted routes (every state), coverage grid, watch card, alert setup and ${seedW4.imports} imported logs (every result)`);

// 2d. Wave 5 dynamic content: the fix catalogue key (key made), fixes that ran (every outcome, both re-check results,
//     the results-log pill), the audit log heads (every state), response drafts and decoys (every state), the sample
//     attacks (every result) and the script safety box (verified, every check result, with a firewall rule). Synthetic
//     data rendered by the page's own renderers (RFC 5737 addresses, example names; no files, no server call).
const seedW5 = await evaluate(`(() => {
  if (typeof cerRender !== "function" || typeof exeRender !== "function" || typeof rspRender !== "function" || typeof dcyRender !== "function" ||
      typeof rplRender !== "function" || typeof sbxRender !== "function" || typeof w5RenderHeads !== "function") return { ok: false };
  const iso = s => new Date(Date.now() + s * 1000).toISOString().replace(/\\.\\d+Z$/, "Z");
  cerState = { ok: true, available: true, state: "active", owner_name: "Alex Example", performed_at: iso(-3600), key_fingerprint: "SHA256:c0n7r457c0n7r457" };
  cerRender();
  const steps = rcs => rcs.map(([step, rc]) => ({ step, rc }));
  const ex = (id, outcome, verified, extra) => Object.assign({ result_id: id, entry_id: "example-hardening-enforce", asset: "192.0.2.20", outcome, verified,
    who: { kind: "people", names: ["Alex Example"] }, steps: steps([["precheck", 0], ["command", 0], ["postcheck", 0]]) }, extra || {});
  exeState = { ok: true, available: true, chain: "intact", totals: { succeeded: 1, rolled_back: 1, manual_rollback: 1, refused: 1, verified_fixed: 1 }, items: [
    ex("X-c0n70001", "succeeded", "VERIFIED_FIXED", { rollback_available: true, ring: "pilot" }),
    ex("X-c0n70002", "failed_rolled_back", "STILL_OPEN", { steps: steps([["precheck", 0], ["command", 0], ["postcheck", 1], ["rollback", 0]]) }),
    ex("X-c0n70003", "failed_manual_rollback", null, { who: { kind: "policy" } }),
    ex("X-c0n70004", "precheck_failed", null), ex("X-c0n70005", "refused", null, { refuse_key: "swarm.exec.refuse.not_local", steps: [] }), ex("X-c0n70006", "stopped", null)] };
  exeRender();
  const done = document.getElementById("dfc-card-done"); if (done) done.hidden = false;
  const box = document.getElementById("exe-box"); if (box) box.hidden = false;
  w5RenderHeads({ ok: true, heads: { "hitl-queue.jsonl": "intact", "hitl-decisions.jsonl": "changed", "exec-results.jsonl": "none" } });
  const rsp = (id, state) => ({ response_id: id, state, assets: ["192.0.2.20"], independent_signals: 2, created_at: iso(-900), trip_to_draft_s: 4,
    signals: [{ source: "canary" }, { source: "log_import" }], files: ["containment.md", "dfir-pack.json", "breach-timers.json"] });
  rspState = { ok: true, available: true, items: ["draft", "waiting_two_people", "released", "refused", "expired"].map((s, i) => rsp("RSP-c0n7000" + i, s)) };
  rspRender();
  dcyState = { ok: true, available: true, sweep: { active: 1, expiring_soon: 1, expired: 1 },
    proposals: ["proposed", "waiting_two_people", "released", "placed", "expired", "retired"].map((s, i) => ({ proposal_id: "DP-c0n7000" + i, state: s, token_type: "file", near: { asset: "192.0.2.10" }, expires: "2027-01-31" })) };
  dcyRender();
  rplState = { ok: true, available: true, totals: { fired: 1, partial: 1, missed: 1 }, items: [
    { scenario_id: "RPL-directory_copy", phase: "credential_access", state: "fired", techniques: ["T1003"], title: "Directory copy" },
    { scenario_id: "RPL-share_sweep", phase: "discovery", state: "partial", techniques: ["T1135"], title: "Share sweep" },
    { scenario_id: "RPL-remote_task", phase: "lateral_movement", state: "missed", techniques: ["T1053"], title: "Remote task" }] };
  rplRender();
  sbxState = { ok: true, available: true, state: "verified", checked_at: iso(-600), valid_until: iso(86400), unattended: false,
    checks: { network_blocked: "pass", write_outside_blocked: "pass", child_limit: "fail", memory_limit: "unavailable" },
    firewall: { argv: ["netsh", "advfirewall", "firewall", "add", "rule", "name=Axoltek-sandbox-example"] } };
  sbxRender();
  const adv = document.querySelector("#sbx-card details"); if (adv) adv.open = true;
  const q = sel => document.querySelectorAll(sel).length;
  return { ok: true, exec: q("#exe-list .exe-item"), heads: q("#dfc-heads .dfc-head"), responses: q("#rsp-list .rsp-item"), decoys: q("#dcy-list .dcy-item"), replay: q("#rpl-list li"), checks: q("#sbx-checks li") };
})()`);
if (!seedW5.ok || seedW5.exec < 6 || seedW5.responses < 5 || seedW5.decoys < 6 || seedW5.replay < 3 || seedW5.checks < 4)
  await fail(2, `FAIL  could not render the Wave 5 cards for measuring: ${JSON.stringify(seedW5)}`);
console.log(`INFO  measuring the Wave 5 cards: fix catalogue key, ${seedW5.exec} fixes that ran (every outcome), ${seedW5.heads} log heads, ${seedW5.responses} response drafts and ${seedW5.decoys} decoys (every state), ${seedW5.replay} sample attacks and the script safety box`);

let failures = 0;
for (const theme of ["light", "dark"]) {
  let r;
  try { r = await evaluate(measure(theme)); } catch (e) { await fail(2, `FAIL  measuring ${theme} theme: ${e.message}`); }
  if (r.checked < 200 || r.buttons < 50) { failures++; console.log(`FAIL  ${theme}: page looks incomplete (${r.checked} text nodes, ${r.buttons} buttons)`); continue; }
  if (!r.primaryHasFill) { failures++; console.log(`FAIL  ${theme}: .btn-primary lost its blue fill (white text would sit on the page background)`); }
  if (r.bad.length) {
    failures += r.bad.length;
    console.log(`FAIL  ${theme}: ${r.bad.length} element(s) below ${MIN}:1 (of ${r.checked} checked, ${r.buttons} buttons)`);
    for (const b of r.bad.sort((a, c) => a.ratio - c.ratio))
      console.log(`      ${String(b.ratio).padEnd(5)} ${b.el}  in #${b.in}  "${b.text}"  fg ${b.fg} on ${b.bg}`);
  } else {
    console.log(`PASS  ${theme}: all ${r.checked} text elements (${r.buttons} buttons) >= ${MIN}:1; primary buttons keep their fill`);
  }
}
page.close();
await h.cleanup();
process.exit(failures ? 1 : 0);
