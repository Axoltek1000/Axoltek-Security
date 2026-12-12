# ClickFix and "paste this command" lures: endpoint controls checklist

| | |
|---|---|
| Organisation | [[ORG_NAME]] |
| Owner | [[ENDPOINT_OWNER]] |
| Pilot group / date | [[PILOT_GROUP]] / [[PILOT_DATE]] |
| Next review | [[REVIEW_DATE]] |

> "ClickFix" lures show a fake error, CAPTCHA or "verify you are human" page that tells
> the user to press Win + R (or open a terminal) and paste a command the page has
> silently copied to the clipboard. The command downloads malware. AI makes these
> pages cheap to produce in any language. This checklist lists defensive controls;
> test changes on a pilot group first and keep a rollback.
>
> Alignment, not certification: supports Essential Eight application control and user
> application hardening, NIST CSF 2.0 PR.PS-01 and PR.AT-01, CIS v8 controls 2, 9 and 10.

## People

- [ ] Awareness message: "No legitimate website, CAPTCHA or support person will ever
      ask you to paste something into Run, PowerShell, Terminal or a command prompt."
- [ ] Include ClickFix examples in phishing awareness training.
- [ ] Easy reporting button / channel for suspicious pages.

## Windows controls

- [ ] **Application control** (WDAC / App Control for Business or AppLocker) in audit mode,
      then enforce: block script hosts for standard users where not needed
      (`mshta.exe`, `wscript.exe`, `cscript.exe`), and unsigned scripts from user-writable paths.
- [ ] **PowerShell**: Constrained Language Mode for standard users via application
      control; Script Block Logging (event 4104) and Module Logging enabled; transcription
      to a protected location.
- [ ] **Run dialog**: consider removing it for standard users where the business allows
      (Group Policy "Remove Run menu from Start Menu"), after testing support workflows.
- [ ] **Attack Surface Reduction rules** (Microsoft Defender) in audit, then block:
      "Block execution of potentially obfuscated scripts", "Block JavaScript or VBScript
      from launching downloaded executable content", "Block process creations originating
      from PSExec and WMI commands" (check compatibility first).
- [ ] **LOLBins**: alert on `mshta`, `certutil -urlcache`, `bitsadmin /transfer`,
      `curl`/`iwr` piped into `iex`, and `powershell -enc` launched by `explorer.exe`.
- [ ] **No local admin** for standard users (Essential Eight restrict admin privileges).

## macOS and Linux controls

- [ ] Alert when Terminal launches `curl`/`wget` piped to a shell or `osascript`.
- [ ] Gatekeeper and notarisation enforced; users are not admins.
- [ ] Endpoint security tool rules for `base64 -d | sh` and similar patterns.

## Browser and network controls

- [ ] Web filtering blocks newly registered domains and known lure categories.
- [ ] DNS filtering for known malware infrastructure.
- [ ] Browser management: block clipboard write from untrusted sites if your browser
      supports a policy for it; keep browsers auto-updating.

## Detection checks (verify the telemetry exists)

- [ ] Process creation with command line is logged (Windows 4688 with command line,
      or Sysmon event 1) and sent to the SIEM.
- [ ] PowerShell 4104 events are collected.
- [ ] A detection fires on `explorer.exe` -> `powershell.exe` / `cmd.exe` / `mshta.exe`
      with network download arguments. (Axoltek's telemetry prerequisite checks
      report whether these logs exist; Sigma rules ship in the detection pack.)

## Response

- [ ] Runbook: isolate the device (two-person approval), reset the user's credentials
      and sessions, check the browser for malicious extensions, hunt for the same
      command line across the estate.
