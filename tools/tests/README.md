# Offline regression harnesses

This folder holds the test pipeline (`Invoke-TestPipeline.ps1`, below) and the harnesses it runs besides the Python suite in `tools/axoltek/tests/`.

## Invoke-TestPipeline.ps1 (everything CI runs)

`Invoke-TestPipeline.ps1` runs the same checks as CI (`.github/workflows/ci.yml` calls it: phases 1 to 12 in the test job, Phase 13 in the GUI E2E jobs; see "CI" under `test-gui-e2e.mjs` below), locally and without network access. It needs PowerShell 7.

```powershell
pwsh -NoProfile -File tools/tests/Invoke-TestPipeline.ps1               # all 13 phases
pwsh -NoProfile -File tools/tests/Invoke-TestPipeline.ps1 -Phases 1,2    # only some phases
pwsh -NoProfile -File tools/tests/Invoke-TestPipeline.ps1 -Phases 13 -E2ELangs en,de,ja -RequireBrowser
```

| Phase | What it runs |
| --- | --- |
| 1 | Syntax: Python `py_compile`, the PowerShell parser, a UTF-8 no-BOM check and a Windows PowerShell 5.1 compatibility check (no non-ASCII characters outside comments). |
| 2 | The full Python suite (`python -m pytest tools/axoltek/tests`). |
| 3 | `Test-GuardArgs.ps1`, and its bash twin `test-guard-args.sh` when a working bash and `jq` are present. On Windows the pipeline uses Git Bash (found through `git --exec-path` or the usual install folders); the WSL launcher `System32\bash.exe` is tried last and only if `bash -c true` really works. |
| 4 | `Test-ReportHarness.ps1`. |
| 5 to 10 | Named slices of the Python suite (report model, router and broker, script gate, compromise and intel, attack graph and drift, compliance and release). |
| 11 | `test-gui-contrast.mjs` and `test-warroom-responsive.mjs` (both skip without Node or Chrome/Edge; `-RequireBrowser` fails instead). |
| 12 | Two more Python slices (the AI-adversary defence lanes, the alert service and device module suites), then `python -m axoltek.remediation validate` and `python -m axoltek.profiles validate`. |
| 13 | `test-gui-e2e.mjs`: the GUI end-to-end scenarios S1 to S11 against simulated hosts, for every GUI language (skips with a note without Node 22+ or Chrome/Edge; `-RequireBrowser` fails instead). `-E2ELangs`, `-E2EScenarios`, `-E2ETextOnly` and `-E2EResults <file>` are passed through. |

Phases 5 to 10 and the two pytest slices of Phase 12 are subsets of Phase 2, so they are skipped when Phase 2 runs in the same call; run them on their own with `-Phases`. Every pytest call uses `python -m pytest` so application-control policies that block `pytest.exe` do not break the pipeline. `-PytestDeselect <node id>` deselects a test that fails only because of the local environment, and `-StopOnFail` (on by default) stops at the first failed phase.

A step whose prerequisite is missing (bash or `jq`, Node, Chrome/Edge) is reported as `SKIP` with the reason, never as `PASS`, and the final line says how many steps were skipped: `ALL RUN PHASES PASSED (N skipped)`. `-Strict` makes any skip fail the run; `-RequireBrowser` does the same for the Node and browser steps (phases 11 and 13). Phase 1 (`py_compile`) and the Phase 12 validators run on the same hash-locked interpreter as the pytest phases (`uv run --with-requirements tools/axoltek/requirements.txt`, or the interpreter CI installed with `--require-hashes`); only without `uv` do they fall back to `python` on the PATH, and the pipeline prints a note when it does.

The Python suite uses synthetic fixtures only and never contacts a real host: credentialed collectors are tested with injected executors, and `test_configuration_doc.py` checks that `docs/CONFIGURATION.md` lists every `AXOLTEK_*` variable the code uses.

## The harnesses

These scripts check the report builder, the scope guard and (in `test-gui-contrast.mjs`, described below) GUI text contrast. They run without network access, scanners, Pester or any other dependency, and they work on both Windows PowerShell 5.1 and PowerShell 7+. Each one exits `0` when every check passes and `1` when any check fails, so you can call them from CI or a pre-commit hook.

Neither harness writes into the repository. Each works in a fresh folder under the system temp directory and deletes it at the end. Pass `-KeepTemp` to keep that folder so you can inspect it.

## Running them

From the repository root:

```powershell
# PowerShell 7+
pwsh -NoProfile -File tools/tests/Test-ReportHarness.ps1
pwsh -NoProfile -File tools/tests/Test-GuardArgs.ps1

# Windows PowerShell 5.1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\tests\Test-ReportHarness.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\tests\Test-GuardArgs.ps1
```

Both scripts accept these options:

| Option | Effect |
| --- | --- |
| `-KeepTemp` | Keep the temp folder and print its path. |
| `-TempParent <dir>` | Create the temp folder under `<dir>` instead of the system temp directory. The harness refuses any folder inside the repository. |

Each harness launches its child processes with the same PowerShell edition you started it with. To cover both runtimes, run it once under `pwsh` and once under `powershell.exe`.

## Test-ReportHarness.ps1

This harness tests `tools/build-report.ps1` against a temp copy of `examples/sample-engagement`.

1. It copies the sample engagement to temp and fingerprints the repository copy (SHA-256 of every file). At the end it checks that the repository copy is unchanged.
2. It adds three hostile records to the temp copy:
   - **F-9999**: a finding whose title contains `</script><img src=x onerror=alert(1)>` and a raw `<h1>`. Its description names a sample account (`jdoe_contractor`) and SSID (`OfficeWiFi`), which the report must mask.
   - **A Tier-2 validation record**: its title contains a newline, a `---` front-matter line, `id:` and `severity:` lines, a `# heading` and another `</script><img ...>` payload.
   - **F-9998**: a finding marked `synthetic: true`.
3. It runs `build-report.ps1` twice in a child process: once normally, and once with `-DemoMode` writing to `report/demo-report.md`/`.html`.
4. It checks that:
   - the HTML contains exactly one `<script>` and one `</script>`, which belong to the report's own script;
   - no raw `<img src=x onerror` or injected `<h1>` appears in the HTML, and the payload is present only in encoded form;
   - the Markdown contains no injected heading or front-matter line and no raw `<img>`, `</script>` or `<h1>`;
   - a `Content-Security-Policy` meta tag is present with `default-src 'none'`, a `script-src 'sha256-...'` hash and no remote origins;
   - the HTML has no Google Fonts URLs, no `@import`, no remote `@font-face`, no remote `<link href>` and no `<script src>`;
   - under the sample scope's `credentialDisclosure`, sample account names, the SSID and the hostname never appear in clear text, `ACCT-nn`/`SSID-nn` tokens do appear, and `report-mask-map.json` is not written into `report/`;
   - without `-DemoMode`, the synthetic finding is dropped and the report notes the exclusion with no DEMO banner;
   - with `-DemoMode`, the synthetic finding is kept, the HTML title starts with `[DEMO DATA]`, and both outputs carry the `DEMO DATA - NOT AN ASSESSMENT` banner.

The harness does not run `ConvertTo-Findings.ps1`. The sample engagement already contains its findings, inventory and positives, and `build-report.ps1` reads them directly.

## Test-GuardArgs.ps1

This harness tests the argument and target policy in `tools/runner/Invoke-SafeScan.ps1`.

The guard runs its checks inline at script level and stops with `exit`, so its functions cannot be dot-sourced and tested one at a time. Instead, every case calls the real guard with `-CheckOnly` in a child process. `-CheckOnly` runs every policy check (STOP flag, testing window, rate cap, prohibited patterns, allowlist and derived tier, target-injection walk, approvals, scope containment). It then exits before the guard looks up or starts the tool, so **no scanner is ever executed**.

The temp engagement contains:

- `scope.json`: an authorizing owner, a testing window that is open now, `maxRatePps` 100, `inScopeCidrs` `192.0.2.0/24` (RFC 5737 TEST-NET-1) and `outOfScope` `192.0.2.200`. Every target in the main cases is an IPv4 literal, so those cases make no DNS lookups.
- `scope-name-deny.json`, `scope-name-allow.json`, `scope-name-oos.json`, `scope-name-domain.json`: variants for the DNS pinning / rebinding cases. Their only name is `localhost`, which resolves locally and deterministically to `127.0.0.1` (no network traffic).
- `scope-bad-rate.json`: the same scope with `maxRatePps: "fast"`.
- `approvals.json`: one Tier-2 approval for `nuclei -dast` against `http://192.0.2.10`.
- No `STOP` file, except during the one case that creates it and removes it again.

The cases cover:

| Area | Cases |
| --- | --- |
| Valid baseline (must be allowed) | `nmap -sV -p 80,443`, `nmap --max-rate 50`, `nuclei -tags cve`, `httpx -title`, `nuclei -dast` at Tier 2 with a matching approval |
| Flags or arguments that add targets | `-iL`, attached `-iLfile`, `-iR`, `-sI`, `--proxies`, `-b`, extra positional target, `--`, `--script-args newtargets`, `-D <address>`, `nuclei -u` / `-l`, `httpx -l` |
| Rate cap | `--max-rate 1e3`, `--max-rate=abc`, `-rl 0x10`, rate above the scope cap, non-numeric `scope.maxRatePps`, `-T5` |
| Derived tier | `nuclei -tags=fuzz` / `-tags fuzz` / `-dast` / `--dast` / `-headless` and `nmap --script vuln` at Tier 1 are denied with "requires Tier 2". At Tier 2, `-tags=fuzz` with no approval is denied by the approval gate, and an approval for one tool does not cover another. |
| Address forms | octal `0300.0000.0002.0012`, leading-zero `192.0.2.010`, octal URL host, integer `3221225994`, hex `0xC0.0.2.10`, IPv6 |
| Scope | address outside every range, explicit out-of-scope host, CIDR overlapping an out-of-scope host |
| DNS pinning / rebinding (`localhost` only) | `inScopeHosts: ["localhost"]` with `inScopeCidrs: ["192.0.2.0/24"]` is denied for nmap, nuclei and httpx (a listed name may not resolve to loopback/link-local/RFC1918/CGNAT/multicast/reserved space outside scope); the same name is allowed once `127.0.0.1/32` is in `inScopeCidrs`; a listed name resolving to an `outOfScope` IP, an `inScopeDomains` name resolving outside the ranges and an unlisted name are denied; the `127.0.0.1` literal is denied without any DNS lookup |
| Allowlist and STOP | tool not on the allowlist, tool given as a path, STOP flag present, STOP flag removed |

`test-guard-args.sh` runs the same kind of cases against the bash guard (`tools/runner/invoke-safescan.sh --check-only`). It needs bash and `jq`; the pipeline reports it as `SKIP` when either is missing (a failure under `-Strict`).

An allowed case must exit `0`. A denied case must exit `2`, the guard's policy-denial code, and its output must match the expected reason. After the cases run, the harness checks that the temp `evidence/` folder is empty, that the activity log has `CHECKONLY-APPROVED` decisions but no `RUN`, `DONE`, `DRYRUN` or `ERROR` lines, that every `RESOLVE` (DNS) line belongs to a `localhost` name case and records `resolvedName`/`pinnedIps`, that no `PIN` or pre-execution re-resolution line appears (`-CheckOnly` never reaches them), and that the temp folder was removed. The pin-to-IP and pre-execution re-resolution steps run only on a real execution, so this harness does not cover them.

## test-gui-contrast.mjs

This test catches unreadable text in the GUI (`tools/gui_server.py`) in both the light and dark themes. It was added after a style rule removed the blue fill from every primary button but left their white text. In light mode, 22 buttons showed white text on a white background, including Apply Authorization, Verify & Pair and Run Security Assessment.

It needs Node.js 22+ and Chrome or Edge. It does not need npm packages, network access or a GUI you already have open.

```powershell
node tools/tests/test-gui-contrast.mjs                    # skips (exit 0) when no Chrome/Edge is found
node tools/tests/test-gui-contrast.mjs --require-browser  # fail instead of skipping
```

1. It starts its own GUI instance on a free loopback port (`--new-instance --no-browser`) and signs in with that instance's one-time link.
2. It loads the page in headless Chrome/Edge with a throwaway profile, and waits until the page stops changing.
3. For each theme, it turns off CSS transitions and measures every button and every element with text against its real background, including semi-transparent layers and gradients. It also measures panels and dialogs that are not open, such as the Wireless tab and the Setup Wizard. The device LCD mirror and the log console are skipped because they are dark screens in both themes.
4. It fails when any element is below 4.5:1 (WCAG AA), or when `.btn-primary` has lost its fill. It prints each failing element with its ratio, colours and parent section.
5. At the end it stops the GUI and the browser and deletes the profile.

Exit codes: `0` means pass or skipped, `1` means contrast failures, and `2` means a harness error (the GUI or browser did not start). Options: `--min <ratio>` sets a different threshold, and `--gui <file>` tests another copy of the server, which must be in `tools/`. You can set `CHROME_PATH` and `PYTHON` to choose the browser and the Python interpreter. `Invoke-TestPipeline.ps1` runs this test as Phase 11.

## test-warroom-responsive.mjs

The war-room test (Milestone 3 contract section 5.5). The war room has to work on a 320 px gadget, a phone, a tablet and a desktop, in light and dark, and it shows text that attackers can influence (log lines, notes, AI answers). This test checks both at once.

It needs Node.js 22+ and Chrome or Edge, and no npm packages. It starts `tools/tests/e2e/warroom_fixture_server.py`, a TEST-ONLY host on 127.0.0.1 that serves the real war-room page, the real assets, the real phone Content-Security-Policy and the real translations, with a made-up incident (addresses in `192.0.2.0/24`, `user@example.com`, "Approver A"). No engagement, device, seal or file is involved, and the browser is started with every host name except loopback made unreachable.

```powershell
node tools/tests/test-warroom-responsive.mjs                     # skips (exit 0) when no Chrome/Edge is found
node tools/tests/test-warroom-responsive.mjs --require-browser   # fail instead of skipping
node tools/tests/test-warroom-responsive.mjs --quick             # English only, one width per class
node tools/tests/test-warroom-responsive.mjs --gate3 ai_markup_inert
node tools/tests/test-warroom-responsive.mjs --shots <folder>    # also save the five warroom-*.png pictures
```

It loads the phone page and the desktop drawer in English at 320, 360, 400, 390, 414, 430, 768, 1024, 1024x768, 1440 and 1920 px, and in German (long words) and Japanese at one width per class, each in light and dark, and on small screens on all three tabs. At every size it checks the nine rules: no sideways scrolling and no clipped field (1); every control at least 48 x 48 px and 12 px from its neighbour (2); text contrast 4.5:1 (3:1 for large text) and a visible focus ring of at least 3:1 (3); a name on every control, labelled card regions, the thread as `role="log"`, a countdown with screen-reader text, `lang` and `dir` (4); nothing moves for longer than 0.01 s with reduced motion (5); a nonce CSP without `unsafe-inline` or `unsafe-eval` for scripts, no inline handler, no `javascript:` URL, only same-origin requests (6); hostile thread text (`<script>`, `<img onerror>`, `</script>`, U+2028, bidi overrides, a 5 000 character word) shown as text, nothing run, no extra element, no CSP violation (7); the countdown near the top of every card (9). It also checks the layout class itself: one column with tabs and a sticky status bar up to 599 px (Go and No-Go stacked at full width up to 400 px), two columns up to 1199 px, three panes from 1200 px. Rule 8 is checked once per surface: the fixture cuts the stream after six events, and the browser must come back with `Last-Event-ID` and show every event exactly once.

Exit codes: `0` means pass or skipped, `1` means rule failures (each printed with the surface, language, theme and width), and `2` means a harness error. `Invoke-TestPipeline.ps1` runs it in Phase 11 after the contrast test; the CORE gate-3 file calls `--gate3 ai_markup_inert` when browser gates are on.

## test-gui-e2e.mjs

The GUI end-to-end test (design F section 4b). It drives the real dashboard in headless Chrome/Edge through the DevTools protocol, once per GUI language, against **simulated** hosts. Like the contrast test it needs Node.js 22+ and Chrome or Edge, and no npm packages.

```powershell
node tools/tests/test-gui-e2e.mjs                                  # all 10 languages, all scenarios
node tools/tests/test-gui-e2e.mjs --langs en,de,ja                 # some languages ("all" is the default)
node tools/tests/test-gui-e2e.mjs --scenarios S1,S2,S5             # some scenarios (S1 always runs: it loads the page)
node tools/tests/test-gui-e2e.mjs --scenarios S8                   # S6, S7 and S8 pull in S5 (they need its simulated run)
node tools/tests/test-gui-e2e.mjs --require-browser                # fail (exit 2) instead of skipping without a browser
node tools/tests/test-gui-e2e.mjs --json <file>                    # per-language, per-scenario results as JSON
node tools/tests/test-gui-e2e.mjs --text-only                      # skip the checks that need CJK fonts (machines without them)
node tools/tests/test-gui-e2e.mjs --verbose                        # print every passing check too
```

**Isolation.** The GUI is started by the test-only launcher `tools/tests/e2e/gui_sim_launcher.py` (owner decision 8: simulated hosts by test-only injection, never a production flag or environment variable). Each language gets its own throwaway sandbox below the system temp folder: a fresh copy of the sample engagement named "SIMULATED", a fresh HOME (the scanning key the wizard creates lands there, and the test checks that the real `~/.ssh` is untouched), fixture replays for WinRM, SSH, ssh-keyscan and the vulnerability feeds, and a fresh browser origin. **One request that leaves loopback fails the run and stops it**, and it is blocked when it is made, not only reported: every page request is paused through the DevTools `Fetch` domain and a non-loopback one is failed at once, WebSocket connections are checked as they open, and the browser itself is started with a proxy on a closed loopback port (Chrome never proxies loopback hosts), so its own background requests cannot leave the machine either. The browser runs with background networking, component updates and sync turned off, in the `UTC` time zone and the `en-US` locale. Only synthetic data is typed (addresses in `10.99.0.0/24`, the fixture's dummy password). No screenshot is taken. The JSON results are scrubbed of the account name, machine name and profile path; keep the file outside the repository.

**Dialogs.** `confirm`, `alert` and `prompt` are replaced before the page loads. Each scenario queues the answers it wants; an unexpected `confirm` is cancelled and an unexpected `prompt` returns nothing, so a stray dialog can never approve an action.

| Scenario | Pass condition |
| --- | --- |
| S1 Load | No console error, no failed request and no HTTP error outside the deliberate error paths; no request leaves loopback; `<html lang>` follows the language switch. A deliberate error path is declared per request (method, path and status, or the network error), for example the `409` from `POST /api/cred/authorization` when the wizard replaces the existing record; any other failure in the same step still fails S1. The first page load is retried up to twice on a loopback transport failure (a warning note). |
| S2 Text | No raw catalog key on screen (any key-shaped text whose first segment is a catalog namespace such as `wiz.` or `js.`, whether or not the key exists, since the GUI shows the raw key exactly when it is missing from every catalog; a self-test injects such a key once per language and expects it to be reported); in a non-English GUI no visible text, `aria-label`, `title` or `placeholder` equal to its English catalog value unless `tools/axoltek/locales/_meta/_identical_ok.json` allows it. Checked on the dashboard, on each wizard step, on the Wireless tab and at the end. |
| S3 Help | Every (i) help slot opens with its 5 parts (title, what, when, safe, skip) and closes again; Enter opens and Escape closes from the keyboard. |
| S4 Tour | Every step renders its title and body; the picture is requested from `/tutorial/img/<lang>/` and loads. While `pending_shots` in `docs/user/_i18n_ramp.json` is not empty (P5), a step whose capture does not exist yet only has to hide its picture; once the file exists, or P5 is done, it must load. |
| S5 Credentialed wizard | Tier 2 shows the wizard; permission ticks saved; an incomplete permission record refused; the existing record replaced only after a confirmation; Windows test sign-in ok / wrong password / unreachable, each with a fix hint; the password field is labelled, accepts paste and password managers (3.3.8) and is emptied after each use; a scanning key is created in the sandbox HOME; the keyscan table lists every Linux host of the record with SHA256 fingerprints, nothing pre-ticked; approve and reject; a CHANGED identity has no tick box and blocks sign-in; Replace needs two confirmations; sudo toggle confirmed and saved, snippet built from the step 2 user; review; run with the typed AUTHORIZED word; results panel rows; Rematch. Finally the dummy password must not appear in the DOM, the console log, the GUI output or any sandbox file. |
| S6 Vulnerability data | Download (fixture replay) confirmed, started and finished; fresh, stale, out-of-date and missing data named in plain words; offline (the browser loses the local server) explained; confirmed credentialed results shown in the report. |
| S7 Frameworks | ISO 27001, SOC 2, PCI DSS and privacy frameworks saved and read back; auditor evidence pack built with them; the download returns the zip. |
| S8 Reports | Board, regulator, insurer and IT-admin versions built from the GUI; each HTML file has a CSP, the SIMULATED watermark and no dummy password. The `<html lang>` of each report is noted, not asserted (design F asks only that each version is generated). |
| S9 Regression | Apply Authorization blocked without approver or attestation (nothing sent; the server also refuses); a run without an approver refused; STOP placed, blocks a run, cleared; Tier 2 with no task or a wrong confirmation word runs nothing; Tier 3 shows the dual-approval fields and refuses missing approvals, the same person twice and no task; tools, device and home panels render; a language switch re-renders the `LANG_RERENDER` panels. |
| S10 Accessibility | WCAG 2.2 AA subset: accessible name on every control (accessibility tree), labels, `alt`; tour, Setup Wizard and Legal dialogs trap Tab and Shift+Tab, make the page inert and close on Escape with focus returned; no keyboard trap and a visible focus indicator on every Tab stop (2.4.7), not obscured (2.4.11); targets at least 24x24 or spaced (2.5.8); reflow at 320 CSS px (1.4.10); no clipping under the text-spacing override (1.4.12); redundant entry (3.3.7) covered in S5. Contrast is Phase 11. |
| S11 Overflow | No button, label, legend, header, pill or table header whose text is wider than its box, on the dashboard, wizard steps, the Wireless tab and at the end. |

**Loopback transport warnings.** On Windows a small share of loopback requests fail before any HTTP response (`net::ERR_CONNECTION_TIMED_OUT` / `RESET`, `net::ERR_NO_BUFFER_SPACE`), against the plain `gui_server.py` too (about 1 in 100 page-load requests in local measurements). The test retries a GET `fetch` up to twice (a POST only when DevTools reports that its connection was never established, so the server cannot have seen it), reloads a tour picture, and lists such failures as a `WARNING loopback transport` note under S1 (and `transportWarnings` in the JSON). A console line is excused only when it can be tied to such a failure: a "Failed to load resource" line by its URL, a page-side "Failed to fetch" only when a transport failure happened in the 6 seconds before it and no other failure did. Any other failure (a POST reset after it was sent, an HTTP error, another console error) fails S1.

**CI.** Every push to `main` / `release/**` and every pull request (forks included; `pull_request` only, read-only token, no secrets) runs the full local cycle in `.github/workflows/ci.yml`. Every job is **blocking** (no `continue-on-error`), and every job uploads its evidence as an artifact named `evidence-<job>` (kept 14 days) when it fails: the pipeline or test log, the GUI E2E JSON results (`--json`, scrubbed of account, machine and profile names), the war-room screenshots (`--shots`) and, for the sample report, the rebuilt files. The GUI E2E test itself takes no screenshots.

| Check name (status check) | What it runs |
| --- | --- |
| `Test Suite (<os>, Python <ver>)` | `Invoke-TestPipeline.ps1 -Phases 1..12` on `ubuntu-latest`, `windows-latest`, `macos-latest` x Python 3.11 / 3.12 / 3.13 (9 checks), after the hash-locked install and `pip-audit`. |
| `GUI E2E (Linux, 10 languages)` | Aggregate of the four `GUI E2E (Linux, <languages>)` groups (`en de es`, `fr it pt`, `ja ko`, `zh-Hans zh-Hant`): Phase 13 with `-RequireBrowser`, all scenarios, **with** the pixel-geometry checks (no `--text-only`). The runner gets `fonts-noto-core`, `fonts-noto-cjk` and `fonts-noto-color-emoji` from the Ubuntu archive first. Off Windows, S18/S20/S22 check the "Windows only" answers and S21 is not run. |
| `GUI E2E (Windows)` | Phase 13 on `windows-latest`, English, S1-S22 including the Windows-only flows. They stay inside the simulation: S18's Windows task goes to a recording fake `schtasks`, S20/S22 live mode uses a fixed test vault key (never DPAPI) and the offline fake estate, S21 runs on S20's sandbox engagement, S19's "Do approved steps now" goes to a recording fake (`--exec-outbox`, refused outside the temp folder); the launcher refuses every other child process and every non-loopback socket. |
| `War room (responsive)` | `test-warroom-responsive.mjs --require-browser` (all widths, light and dark, en / de / ja, with the CJK fonts) and the gate-3 browser case (`--gate3 ai_markup_inert` plus its pytest twin with `AXOLTEK_BROWSER_TESTS=1`). |
| `Sample report (privacy scan)` | `tools/Build-SampleReport.ps1 -SkipDocs` in the throwaway checkout: rebuilds the fictional sample report and fails on any privacy-scan finding. A difference from the committed files is only reported in the step summary: the rebuild is not yet reproducible from a fresh checkout, because each finding's `observed_at` comes from its file's modification time (`axoltek/report/model.py`), which a checkout sets to the checkout time, so SLA ages, overdue counts and finding order differ. On GitHub runners the fixed runner account names (`runner`, `runneradmin`) are not treated as identity values ("runner" is an ordinary word in the report); the home folder still is. The PDF / WebP previews (ffmpeg, PyMuPDF through `uv`) stay a maintainer step. |
| `Release hygiene (leak gate)` | `tools/Export-PublicRelease.ps1 -AuditOnly` (generic rules; the maintainer's private deny-list is git-ignored). |

Each job runs on the runner's newest cached Node.js 22+ (no setup action) and fails if only an older Node is there. To reproduce a CI job locally, run the same command, for example `pwsh -File tools/tests/Invoke-TestPipeline.ps1 -Phases 13 -RequireBrowser -E2ELangs ja,ko`.

`-E2ELangs` and `-E2EScenarios` accept `en,de,ja` from `pwsh -File`, the same list typed inside a PowerShell session (bound as an array), and `"en de ja"`.

**Known failures:** none. The earlier ones (S5/S6 simulated clock in the child processes, S2 English grounding pill and IRDB notice, S10 reflow at 320 CSS px, reports from a non-English GUI written in English) are fixed; the full local run on 2026-12-04 passed S1-S11 in all 10 languages, with the pixel-geometry checks. Loopback transport warnings (above) can still appear and are retried.

Exit codes: `0` pass or skipped, `1` a scenario failed, `2` harness error. `--launcher <file>` starts another test-only launcher with the same contract (diagnostics only).

## capture-gui-screenshots.mjs

Takes the guided-tour pictures (`TUT_STEPS` in `tools/gui_server.py`) and the user-guide shots (`docs/user/SHOTS.json`) from the real GUI, as listed in `tools/axoltek/tutorial/SHOTLIST.json`, for every GUI language. It is not part of the pipeline: **rerun it after any change to a screen that a picture shows** (layout, text, a translation), and for all languages, so every picture comes from the same version of the tool and the GUI. Run it on Windows: the Japanese, Korean and Chinese pictures need the CJK fonts that Windows has.

```
node tools/tests/capture-gui-screenshots.mjs                        # all languages -> tools/axoltek/tutorial/img/
node tools/tests/capture-gui-screenshots.mjs --langs en,ja          # some languages
node tools/tests/capture-gui-screenshots.mjs --only step1,scope-card   # some shots (their setup still runs)
node tools/tests/capture-gui-screenshots.mjs --out <dir>            # review mode: write <dir>/<lang>/<id>.png, repository untouched
node tools/tests/capture-gui-screenshots.mjs --self-test            # the privacy matchers only, no browser
```

It uses the test-only launcher and a throwaway sandbox per language, like `test-gui-e2e.mjs` (simulated hosts, synthetic engagement, nothing leaves loopback), with `deviceScaleFactor` 1, a fixed viewport and animations frozen. Each language is captured into a staging folder and copied into `img/` only when every shot of it succeeded; a failure reruns the language once, and a second failure leaves that language's existing pictures untouched.

**Privacy.** Before every capture the page text, form values and, inside the clipped region, placeholders, SVG text and CSS generated content are checked for the real account name, the machine name, the repository's folder path and any IPv4 address outside `allowed_ipv4_prefixes` (documentation ranges and the simulation's `10.99.0.0/16`), the two pinned product addresses (`127.0.0.1`, `192.168.4.1`) and `well_known_ipv4`. One hit aborts the whole run (exit 3) and nothing of that language is written.

**Size.** Each PNG is at most `limits.max_bytes` (200 KB): a larger picture is first cut shorter at full size (down to `min_crop` of its height), then scaled to 0.9 or 0.8 at most. The console lists every cut or scaled picture. Pictures that show a time stamp, a fingerprint or a live run (`auditor-pack`, `cred-overview`, `cred-step1-record`, `stepper-live`, `step4`) differ from run to run; compare a `--out` run with the committed set to review the others. `tools/axoltek/tests/test_gui_tutorial_shots.py` checks the list and the pictures without a browser.

Exit codes: `0` all pictures written, `1` some shots failed (listed), `2` harness error, `3` privacy abort.

## Adding cases

- **Guard:** add a hashtable to `$cases` in `Test-GuardArgs.ps1` with `Name`, `Expect` (`allow` or `deny`), `Tool`, `Target`, `Args`, and optionally `Tier`, `TaskId`, `Scope` and `Reason` (a regex matched against the guard's output). Use RFC 5737 addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and IPv4 literals, so nothing leaves the machine. The only name allowed in a case is `localhost` (it resolves locally); any other name would trigger a real DNS lookup and fails the RESOLVE assertion.
- **Report:** add the hostile record to the temp copy in the injection block of `Test-ReportHarness.ps1`, then add an `Assert-True` after the run that should catch it. Never point the harness at the repository's `examples/` folder.
