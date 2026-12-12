// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
// Shared headless-browser harness for the GUI tests (contrast, E2E, screenshot capture).
//
// Node built-ins only (child_process, fetch, WebSocket); no npm dependencies. Everything it starts runs on
// 127.0.0.1 with throwaway directories, and createHarness().cleanup() stops the process TREES and removes them
// (also on Ctrl-C, SIGTERM and an uncaught exception / unhandled rejection). screenshot() refuses to capture a
// page that shows the real account or machine name.
//
//   import { createHarness, findBrowser } from "./lib/cdp.mjs";
//   const h = createHarness();
//   const sandbox = h.sandboxHome("axoltek-contrast-home-");          // { dir, env }
//   const gui = await h.startGui({ env: sandbox.env });               // { authUrl, proc, interpreter }
//   const page = await h.openBrowser(findBrowser());                  // { send, evaluate, screenshot, ... }
//   await page.navigate(gui.authUrl);
//   ...
//   await h.cleanup();
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { hostname, tmpdir, userInfo } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const TOOLS = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
export const REPO = resolve(TOOLS, "..");
export const GUI_SERVER = join(TOOLS, "gui_server.py");
export const sleep = ms => new Promise(r => setTimeout(r, ms));
// The GUI prints its one-time sign-in link in this exact form (tools/gui_server.py main()).
export const SIGN_IN_RE = /http:\/\/127\.0\.0\.1:\d+\/\?auth=[^\s]+/;

/** Chrome or Edge binary: $CHROME_PATH first, then the usual install locations; undefined when none. */
export function findBrowser() {
  const c = [process.env.CHROME_PATH,
    "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
    "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
    "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
    "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium", "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"];
  return c.find(p => p && existsSync(p));
}

/** One OS-chosen free TCP port on 127.0.0.1 (bound and released). */
const anyFreePort = () => new Promise((res, rej) => {
  const s = createServer(); s.unref(); s.on("error", rej);
  s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => res(p)); });
});

/** A free TCP port on 127.0.0.1 (bound and released; the caller binds it next). The GUI server accepts only
 *  ports 1024-65515 (gui_server.py main), so an OS pick outside that range is retried. */
export const freePort = async () => {
  for (let i = 0; i < 50; i++) {
    const p = await anyFreePort();
    if (p >= 1024 && p <= 65515) return p;
  }
  throw new Error("no free loopback port in 1024-65515");
};

/** Interpreter order: $PYTHON, the repository's own virtual environment (the one INSTALL.md sets up, which has
 *  the report packages), then the PATH "python" / "python3" and the Windows "py -3" launcher.
 *  Each entry is [executable, ...prefix-args]. */
export function pythonCandidates(repo = REPO) {
  return [
    process.env.PYTHON && [process.env.PYTHON],
    ...[join(repo, ".venv", "Scripts", "python.exe"), join(repo, ".venv", "bin", "python")].filter(existsSync).map(p => [p]),
    ["python"], ["python3"], process.platform === "win32" && ["py", "-3"],
  ].filter(Boolean);
}

/** A loopback address where nothing listens: test GUIs use it instead of the default local AI port 11434. */
export const CLOSED_OLLAMA_HOST = "http://127.0.0.1:1";

/** The Linux / BSD per-user folders (XDG base directories) inside the sandbox home `home`, created owner-only
 *  (0700, as a real $XDG_RUNTIME_DIR is): runtime, state, data, config and cache. Without them a GUI under test
 *  on Linux would use this computer's real per-user runtime or state folder (it inherits $XDG_RUNTIME_DIR /
 *  $XDG_STATE_HOME from the test's environment), and seeded test data would land where the GUI never looks. */
export function sandboxXdgEnv(home) {
  const env = {
    XDG_RUNTIME_DIR: join(home, ".run"),
    XDG_STATE_HOME: join(home, ".local", "state"),
    XDG_DATA_HOME: join(home, ".local", "share"),
    XDG_CONFIG_HOME: join(home, ".config"),
    XDG_CACHE_HOME: join(home, ".cache"),
  };
  for (const d of Object.values(env)) {
    mkdirSync(d, { recursive: true, mode: 0o700 });
    if (process.platform !== "win32") { try { chmodSync(d, 0o700); } catch {} }
  }
  return env;
}

/** Environment for a GUI under test: a throwaway HOME / USERPROFILE / LOCALAPPDATA / APPDATA and XDG folders
 *  (sandboxXdgEnv) so it never writes instance files, keys, state or acknowledgements into the operator's real
 *  profile. */
export function sandboxEnv(dir, base = process.env) {
  return { ...base, HOME: dir, USERPROFILE: dir, LOCALAPPDATA: join(dir, "Local"), APPDATA: join(dir, "Roaming"),
           ...sandboxXdgEnv(dir) };
}

/**
 * One test run's processes and temporary directories. Every process and directory created through the
 * harness is stopped / removed by cleanup(), which waits for exits first so Chrome releases its profile.
 */
const running = p => !!(p && p.pid && p.exitCode === null && p.signalCode === null);

/** Stop a process AND everything it started (the GUI's runner and collector children, Chrome's helpers):
 *  `taskkill /T /F` on Windows, the process group (spawned detached) elsewhere; p.kill() as the fallback. */
export function killTree(p) {
  if (!running(p)) return;
  if (process.platform === "win32") {
    const r = spawnSync("taskkill", ["/PID", String(p.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true });
    if (r.status === 0) return;
  } else {
    try { process.kill(-p.pid, "SIGKILL"); return; } catch {}
  }
  try { p.kill("SIGKILL"); } catch {}
}

/** Spawn options so killTree() reaches the whole tree (its own process group off Windows). */
export const treeSpawnOptions = () => (process.platform === "win32" ? { windowsHide: true } : { detached: true });

/** The real account and machine names of the user running the tests (kept in memory, never written): screenshot()
 *  refuses to capture a page whose text contains one of them (see identityLeaks). */
export function identityNeedles() {
  const out = [];
  try { out.push(userInfo().username); } catch {}
  try { const h = hostname(); out.push(h, h.split(".")[0]); } catch {}
  return [...new Set(out.filter(n => n && n.length >= 3))];
}

const escapeRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const wordRe = n => new RegExp(`(?<![A-Za-z0-9])${escapeRe(n)}(?![A-Za-z0-9])`, "i");

/** Indexes of the needles that appear (whole word, any case) in the page's visible text, title, form values and
 *  same-origin frames; [] when none. Indexes only, so a caller can report a leak without echoing the value. */
export async function identityLeaks(page, needles = identityNeedles()) {
  const text = await page.evaluate(`(() => {
    const parts = [document.title];
    const grab = doc => { try {
      parts.push(doc.body ? doc.body.innerText : "");
      for (const el of doc.querySelectorAll("input, textarea, select")) parts.push(String(el.value || ""));
      for (const f of doc.querySelectorAll("iframe, frame")) { try { if (f.contentDocument) grab(f.contentDocument); } catch {} }
    } catch {} };
    grab(document);
    return parts.join("\\n");
  })()`);
  return needles.map((n, i) => (wordRe(n).test(String(text || "")) ? i : -1)).filter(i => i >= 0);
}

export function createHarness() {
  const procs = [];
  const dirs = [];
  let cleaned = false;
  let cleaning = null;

  function track(p) { procs.push(p); return p; }
  // The directory is returned in its canonical (real) form. The temporary folder can be reached through an alias:
  // an 8.3 short name on Windows (GitHub's Windows runners have TEMP=C:\Users\RUNNER~1\...), a junction or symlink,
  // or /var -> /private/var on macOS. The app resolves the paths it is given, so a test that compares a path it
  // built from the alias with one the app reports (e.g. S18's watch child argv) would differ by spelling only.
  function tempDir(prefix) {
    const made = mkdtempSync(join(tmpdir(), prefix));
    let d = made;
    try { d = realpathSync.native(made); } catch { d = made; }
    dirs.push(d);
    return d;
  }

  /** Stop every tracked process tree, wait for the exits, remove the temporary directories. Resolves the
   *  directories that could NOT be removed (also printed as a warning); [] when all are gone. */
  function cleanup() {
    if (cleaning) return cleaning;
    cleaned = true;
    cleaning = (async () => {
      for (const p of procs) killTree(p);
      // Wait for the processes to exit so Chrome / the GUI release their files before they are removed.
      for (const p of procs) { for (let i = 0; i < 50 && running(p); i++) await sleep(100); }
      const left = [];
      for (const dir of dirs) {
        if (!dir) continue;
        try { rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); } catch {}
        if (existsSync(dir)) left.push(dir);
      }
      if (left.length) console.error(`WARN  ${left.length} temporary folder(s) could not be removed:\n` + left.map(d => "      " + d).join("\n"));
      return left;
    })();
    return cleaning;
  }

  // Ctrl-C, a kill, or an exception thrown outside a try must still stop the GUI and Chrome trees and remove
  // the sandbox. Registered once per harness; each handler cleans up, then exits.
  const onSignal = (sig, code) => () => { console.error(`INFO  ${sig}: cleaning up`); cleanup().finally(() => process.exit(code)); };
  const onCrash = kind => err => {
    console.error(`FAIL  ${kind}: ${err && err.stack ? err.stack : err}`);
    cleanup().finally(() => process.exit(2));
  };
  process.once("SIGINT", onSignal("SIGINT", 130));
  process.once("SIGTERM", onSignal("SIGTERM", 143));
  process.once("uncaughtException", onCrash("uncaught exception"));
  process.once("unhandledRejection", onCrash("unhandled rejection"));
  // A plain process.exit() without cleanup(): at least stop the process trees (exit handlers cannot await).
  process.once("exit", () => { if (!cleaned) for (const p of procs) killTree(p); });

  /** Print msg to stderr, clean up and exit with code (0 pass/skip, 1 test failure, 2 harness error). */
  async function fail(code, msg) { console.error(msg); await cleanup(); process.exit(code); }

  /** A sandbox home directory (removed on cleanup) and the environment that points the GUI at it. */
  function sandboxHome(prefix = "axoltek-gui-home-", base = process.env) {
    const dir = tempDir(prefix);
    return { dir, env: sandboxEnv(dir, base) };
  }

  /**
   * Start a private GUI instance on a free loopback port and capture its one-time sign-in link.
   *   script      the Python entry point (default tools/gui_server.py; the E2E runs use the test-only
   *               tools/tests/e2e/gui_sim_launcher.py, which takes the same arguments)
   *   env         process environment (normally sandboxHome().env)
   *   args        extra arguments after "<port> --new-instance --no-browser"
   *   candidates  interpreter list (default pythonCandidates())
   * Resolves { authUrl, proc, interpreter, port, output() }, or null when no interpreter produced a
   * running server (output() still has the combined console text for the error message).
   */
  async function startGui({ script = GUI_SERVER, env = process.env, args = [], cwd = TOOLS,
                            candidates = pythonCandidates(), log = true } = {}) {
    const port = await freePort();
    // Never let a test GUI find a real local AI service of this computer on 127.0.0.1:11434: unless the caller
    // points OLLAMA_HOST at a test double, it points at a closed loopback port (nothing answers there). A value
    // simply inherited from this computer's own environment is replaced too.
    env = { ...env };
    if (!env.OLLAMA_HOST || env.OLLAMA_HOST === process.env.OLLAMA_HOST) env.OLLAMA_HOST = CLOSED_OLLAMA_HOST;
    let guiOut = "";
    for (const [py, ...pre] of candidates) {
      let url = null, own = "";
      const g = spawn(py, [...pre, "-u", script, String(port), "--new-instance", "--no-browser", ...args],
        { cwd, env, stdio: ["ignore", "pipe", "pipe"], ...treeSpawnOptions() });
      let spawnErr = false; g.on("error", () => { spawnErr = true; });
      guiOut += `--- ${[py, ...pre].join(" ")}\n`;
      g.stdout.on("data", d => { guiOut += d; own += d; const m = own.match(SIGN_IN_RE); if (m) url = m[0]; });
      g.stderr.on("data", d => { guiOut += d; });
      track(g);
      // Up to 60 s: a cold start (no cached bytecode for the large gui_server.py) on a slow CI machine, such as
      // GitHub's macOS runners, can take well over 15 s before the link is printed.
      for (let i = 0; i < 400 && !url && !spawnErr && g.exitCode === null; i++) await sleep(150);
      // The sign-in link is printed before start-up finishes; an interpreter whose server then dies (for
      // example a crash on a missing package) must not be picked, so make sure it is still running.
      if (url) { for (let i = 0; i < 10 && g.exitCode === null; i++) await sleep(150); }
      if (url && g.exitCode === null && !spawnErr) {
        const interpreter = [py, ...pre].join(" ");
        if (log) console.log(`INFO  GUI started with: ${interpreter}`);
        return { authUrl: url, proc: g, interpreter, port: Number(new URL(url).port), output: () => guiOut };
      }
      // Not picked: stop it before the next interpreter tries the same port.
      if (g.exitCode === null) killTree(g);
    }
    startGui.lastOutput = guiOut;
    return null;
  }

  /**
   * Headless browser with the DevTools protocol on a free port and a throwaway profile; attaches to its
   * first page target. Resolves a page client (see connectPage; its browserProc is the browser process) or
   * null when the browser did not come up. A browser that came up but could not be attached to is stopped.
   */
  async function openBrowser(browser, { width = 1400, height = 1000, extraArgs = [], timeout = 60000 } = {}) {
    const cdpPort = await freePort();
    const profile = tempDir("axoltek-contrast-");
    // Chrome's own error output is kept (last 2 KB only) so a browser that never comes up can say why
    // (openBrowser.lastError); stdout is not needed.
    let errTail = "", spawnErr = null;
    const proc = track(spawn(browser, ["--headless=new", `--remote-debugging-port=${cdpPort}`, `--user-data-dir=${profile}`,
      "--no-first-run", "--no-default-browser-check", "--disable-gpu", `--window-size=${width},${height}`,
      ...extraArgs, "about:blank"], { stdio: ["ignore", "ignore", "pipe"], ...treeSpawnOptions() }));
    proc.on("error", e => { spawnErr = e; });
    if (proc.stderr) proc.stderr.on("data", d => { errTail = (errTail + d).slice(-2048); });
    const why = reason => {
      const exit = proc.exitCode !== null ? `exit code ${proc.exitCode}` : proc.signalCode ? `signal ${proc.signalCode}` : "still running";
      openBrowser.lastError = `${reason} (browser ${exit}${spawnErr ? `, spawn error: ${spawnErr.message}` : ""})` +
        (errTail.trim() ? `\n--- browser stderr (last 2 KB) ---\n${errTail.trim()}` : "");
    };
    let targets = null;
    // Stop waiting early when the browser could not start (spawn error, or it exited with an error code); a clean
    // exit is not taken as failure, since some launchers hand over to another process.
    for (let i = 0; i < 75 && !targets && !spawnErr && !(proc.exitCode !== null && proc.exitCode !== 0); i++) {
      try { targets = await (await fetch(`http://127.0.0.1:${cdpPort}/json`)).json(); } catch { await sleep(200); }
    }
    const page = targets && targets.find(t => t.type === "page");
    if (!page) { why(targets ? "no page target" : "the DevTools endpoint never answered"); killTree(proc); return null; }
    let client;
    try { client = await connectPage(page.webSocketDebuggerUrl, { timeout }); }
    catch (e) { why(e.message); killTree(proc); throw e; }
    openBrowser.lastError = "";
    client.browserProc = proc;
    return client;
  }

  /** openBrowser() with up to `attempts` fresh browsers: the DevTools endpoint or WebSocket handshake can fail
   *  while a browser is still starting (slow CI runners, a loaded machine). Resolves the page client or null;
   *  each failed attempt is logged with the browser's own error output (openBrowser.lastError). */
  async function launchBrowser(browser, opts = {}, { attempts = 3 } = {}) {
    for (let i = 0; i < attempts; i++) {
      try { const c = await openBrowser(browser, opts); if (c) return c; }
      catch (e) { openBrowser.lastError ||= e.message; }
      console.log(`INFO  browser attach attempt ${i + 1} of ${attempts} failed: ${openBrowser.lastError || "unknown reason"}`);
      await sleep(1000);
    }
    return null;
  }

  return { procs, dirs, track, tempDir, cleanup, fail, sandboxHome, startGui, openBrowser, launchBrowser,
           get cleaned() { return cleaned; } };
}

/**
 * DevTools client for one page target.
 *   send(method, params)      raw CDP call; resolves the whole reply ({id, result} or {id, error}); rejects
 *                             after `timeout` ms (connectPage option, default 60 s) or when the connection closes
 *   evaluate(expr)            Runtime.evaluate (returnByValue, awaitPromise); throws on a page exception
 *   navigate(url)             Page.navigate
 *   waitFor(expr, opts)       poll evaluate(expr) until truthy; resolves true / false
 *   waitForStableDom(opts)    wait until the element count is unchanged for `stableFor` polls
 *   screenshot(opts)          Page.captureScreenshot -> Buffer (PNG); opts.clip {x,y,width,height}. Refuses
 *                             (throws, captures nothing) when the page text shows the real account or machine
 *                             name (identityLeaks); opts.allowIdentity = true skips that check
 *   on(method, fn)            subscribe to a CDP event (e.g. "Network.requestWillBeSent")
 *   isClosed()                true once the DevTools connection has closed or failed (the client is then dead)
 *   close()
 */
export async function connectPage(wsUrl, { timeout = 60000 } = {}) {
  const ws = new WebSocket(wsUrl);
  await new Promise((r, j) => {
    const t = setTimeout(() => j(new Error("DevTools connection timed out")), timeout);
    ws.onopen = () => { clearTimeout(t); r(); };
    ws.onerror = e => { clearTimeout(t); j(new Error("DevTools connection failed: " + ((e && e.message) || "error"))); };
  });
  let seq = 0; let closed = false; const pending = new Map(); const listeners = new Map();
  ws.onmessage = m => {
    const d = JSON.parse(m.data);
    if (d.id && pending.has(d.id)) { const p = pending.get(d.id); pending.delete(d.id); clearTimeout(p.timer); p.resolve(d); return; }
    if (d.method && listeners.has(d.method)) for (const fn of listeners.get(d.method)) { try { fn(d.params || {}); } catch {} }
  };
  const failAll = why => {
    closed = true;
    for (const [id, p] of pending) { clearTimeout(p.timer); pending.delete(id); p.reject(new Error(why)); }
  };
  ws.onclose = () => failAll("browser DevTools connection closed");
  ws.onerror = () => failAll("browser DevTools connection error");
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    if (closed) { reject(new Error(`${method}: the browser DevTools connection is closed`)); return; }
    const id = ++seq;
    const timer = setTimeout(() => { pending.delete(id); reject(new Error(`${method}: no reply from the browser in ${timeout} ms`)); }, timeout);
    pending.set(id, { resolve, reject, timer });
    try { ws.send(JSON.stringify({ id, method, params })); } catch (e) { clearTimeout(timer); pending.delete(id); reject(e); }
  });
  const evaluate = async expr => {
    const r = await send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true });
    if (r.result && r.result.exceptionDetails) throw new Error(JSON.stringify(r.result.exceptionDetails));
    return r.result.result.value;
  };
  const navigate = url => send("Page.navigate", { url });
  async function waitFor(expr, { tries = 60, interval = 250 } = {}) {
    for (let i = 0; i < tries; i++) {
      await sleep(interval);
      try { if (await evaluate(expr)) return true; } catch {}
    }
    return false;
  }
  async function waitForStableDom({ stableFor = 8, tries = 60, interval = 250 } = {}) {
    let last = -1, stable = 0;
    for (let i = 0; i < tries && stable < stableFor; i++) {
      await sleep(interval);
      const n = await evaluate(`document.querySelectorAll("body *").length`);
      stable = n === last ? stable + 1 : 0; last = n;
    }
    return stable >= stableFor;
  }
  async function screenshot({ clip, path, format = "png", allowIdentity = false, needles } = {}) {
    if (!allowIdentity) {
      const hits = await identityLeaks(page, needles);
      if (hits.length) throw new Error(`screenshot refused: the page shows the real account or machine name (${hits.length} match(es)); nothing was captured`);
    }
    const params = { format, captureBeyondViewport: !!clip };
    if (clip) params.clip = { scale: 1, ...clip };
    const r = await send("Page.captureScreenshot", params);
    if (!r.result || !r.result.data) throw new Error("screenshot failed: " + JSON.stringify(r.error || r));
    const buf = Buffer.from(r.result.data, "base64");
    if (path) writeFileSync(path, buf);
    return buf;
  }
  const on = (method, fn) => { if (!listeners.has(method)) listeners.set(method, []); listeners.get(method).push(fn); };
  const close = () => { closed = true; try { ws.close(); } catch {} };
  const isClosed = () => closed;
  const page = { ws, send, evaluate, navigate, waitFor, waitForStableDom, screenshot, on, close, isClosed };
  return page;
}

/** True for a loopback URL (http(s)/ws(s) on 127.0.0.0/8, ::1 or localhost) and for data:/blob:/about: URLs. */
export function isLocalUrl(raw) {
  try {
    const u = new URL(raw);
    if (["data:", "blob:", "about:"].includes(u.protocol)) return true;
    const h = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
    return h === "localhost" || h === "::1" || /^127\.\d+\.\d+\.\d+$/.test(h);
  } catch { return false; }
}
