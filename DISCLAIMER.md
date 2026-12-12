<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Project status and disclaimer

Please read this page before you use Axoltek on anything that matters to you.

## Where the project stands

- **Pre-release community edition.** The whole platform, including the assessment tools, the live
  detections, the war room and live containment, is a pre-release community edition.
- **Not yet used in production or commercially.** Axoltek has not been run in a production
  environment or used commercially. It has been tested by its maintainers in test and lab set-ups
  only.
- **No independent security audit.** Axoltek has not had an independent security audit or
  penetration test. The project's own reviews and automated tests are not a substitute for one.

## No warranty

Axoltek is provided **"AS IS"**, without warranties or conditions of any kind, under sections 7
(Disclaimer of Warranty) and 8 (Limitation of Liability) of the
[Apache License 2.0](LICENSE). Liability is limited as set out in section 8 of the licence; the
[`LICENSE`](LICENSE) text prevails over this summary.

## How to use it safely

- **Start in a lab or a non-critical environment.** Learn how Axoltek behaves on systems where a
  mistake does no harm before you point it at anything important.
- **Keep your existing security controls.** Axoltek is an extra layer. Do not switch off or
  replace your firewall, endpoint protection, backups, monitoring or incident process because of it.
- **Live actions are your decision.** Live containment is off (dry run) by default. If you turn it
  on and approve a step, deciding to do that, and what happens as a result, is the responsibility
  of the operator and the approvers.
- **Decoy auto-response acts on its own.** It is off by default. If you turn it on, it acts
  automatically within its caps, without a separate approval for each action: it places short,
  self-expiring address blocks and disables the decoy that was touched. Turning it on is the
  operator's decision and responsibility.
- **Get permission first.** Only scan, test or act on systems you own or are authorised in writing
  to assess. See the Acceptable Use Policy in [`docs/LEGAL.md`](docs/LEGAL.md).

## What Axoltek is not

- **Not professional, legal or compliance advice.** Reports and help text describe what the tool
  saw. They do not tell you what is lawful for you or what your obligations are.
- **Not a certification.** Compliance mapping shows alignment with a framework and collects
  readiness evidence. It never certifies anything and is never an audit opinion. See
  [`docs/COMPLIANCE-AND-CERTIFICATIONS.md`](docs/COMPLIANCE-AND-CERTIFICATIONS.md).
- **Translations are machine-assisted.** The app, the reports and most translated documents were
  translated with machine help and have not all been reviewed by native speakers. The English text
  is the reference version; if a translation differs, the English version prevails.

## Known limitations

These are the gaps we know about today. They are written down so you can plan around them.

- **Phone approvals are not yet tied to your local network.** The second approval is meant to come
  from a phone on your own network, but this is not enforced yet. The alert service listens only on
  this computer (loopback) by default. To reach it from a phone, use a private network path you set
  up yourself, such as a VPN; do not publish it on the open internet. The default ntfy server for
  phone alerts is the public `ntfy.sh` service. Alerts and the one-time phone enrolment links are
  sent through that channel, so use a hard-to-guess topic with access control, or your own ntfy
  server.
- **Live containment needs Windows.** The vault that keeps connector secrets uses Windows DPAPI, so
  live containment works on Windows only.
- **Known defect D-19.** In a live run started from the app, the sandboxed step runner cannot seal
  the undo snapshot that some D1 steps need. Those steps are refused and the run stops safely part
  way (`held_partial`), and nothing is deleted. The steps before the hold (for example turning off
  the account and signing it out everywhere) have already taken effect. Details:
  [`docs/qa/UAT-2026-12.md`](docs/qa/UAT-2026-12.md).
- **Not every action can be undone.** Signing an account out everywhere (session revocation) and
  ending VPN sessions cannot be reversed; the person simply signs in or connects again. Removing an
  account's sign-in (MFA) methods is only partly reversible: phone and email methods can be
  restored, but authenticator apps, passkeys and security keys must be registered again by the
  person.
- **Expiring blocks need the alert service.** Temporary address blocks are removed when they expire
  only while the alert service is running on this computer.
- **Tamper evidence, not tamper prevention.** The hash-chained records show when something was
  changed. Someone with the same operating-system user rights as Axoltek can still change or delete
  files; that is detected where possible, not prevented.
- **The Llama 4 EU condition is shown, not enforced everywhere.** The licence condition for people
  and companies in the EU is shown next to the model, but only the EU-regulated AI policy refuses
  the model. The other policies do not check where you or your organisation are based.
- **Detection coverage is limited.** The live warning checks cover nine scenarios (D1 to D9) and see
  only the logs you import and the alerts and heartbeats sent to Axoltek. Axoltek is meant to work
  alongside dedicated detection tools (SIEM, EDR and network security monitoring), not to replace
  them.

## Help us close the gaps

If you can help with any of these limitations, with testing in more environments, or with a review
of the code, you are very welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md). Please report security
problems privately as described in [`SECURITY.md`](SECURITY.md).
