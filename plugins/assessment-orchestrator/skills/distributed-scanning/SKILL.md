---
name: distributed-scanning
description: >-
  Use when one authorized engagement covers several sites, VLANs or network segments
  that a single scanning computer cannot reach. Splits a human-approved master scope
  into narrower per-collector slices, runs the normal guarded engagement on each
  collector, packages each result as a signed evidence bundle, then verifies every
  signature and evidence chain centrally and merges them into one combined report.
  The aggregator never scans. Requires scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Distributed Scanning (several sites, one report)

Some networks cannot be seen from one place: a head office, a data centre VLAN and
a branch site, each behind its own firewall. Distributed scanning puts a small
**collector** computer inside each segment and keeps one **aggregator** in the
middle. Each collector runs the ordinary, guarded engagement for its own slice of
the scope. The aggregator only reads what the collectors send back, checks that
nothing was changed on the way, and builds one report.

**Preconditions:** `scope-and-authorization` has passed for the **whole** estate and
the master scope is signed by a human. Every collector obeys `safety-ruleset`
exactly as a local run does.

## The safety idea in one line

Distribution **splits** the authorized scope; it never **widens** it. A slice that
names any address outside the master scope refuses the whole split, with no partial
output. Each collector's guard then enforces its slice like any local scope.

What carries over unchanged to every collector: the out-of-scope list, rate cap,
testing window and blackouts, retention, Tier-3 governance, the `STOP` flag (per
collector), the credentialed-collection gate (`credentialedScope`, the
`authorization` record and the framework choice), and the append-only, hash-chained
evidence record.

What never travels in a slice or a bundle: passwords, keys or passphrases. Each
collector's operator enters sign-in details for their own run, in the GUI or their
own terminal. Never ask for them in the chat.

## How it works

1. **Plan the split.** Write `scope.master.json` (schema
   `axoltek.distributed-scope/1`): the full authorized estate plus a `collectors` list
   that gives each collector an `id`, a `site` label and its `inScopeCidrs` /
   `inScopeHosts`. A human reviews it.
2. **Approve server identities once, centrally (Linux credentialed checks only).**
   SSH host keys are approved on the master engagement. The split hands each
   collector only its own hosts' approved keys and binds that file to the signed
   slice, so a key file swapped in transit stops the SSH collector. A collector whose
   slice came with keys cannot approve new keys locally: approve on the master and
   split again.
3. **Split and sign.** `New-CollectorScope.ps1` writes one `<id>/scope.json` per
   collector and, with `-SignWith`, signs each one with the operator key so the
   collector's guard checks the signature before running. Always sign: an unsigned
   slice folder could be tampered with in transit.
4. **Run each collector.** Copy the slice to the collector and run the normal
   engagement there (GUI or `run-engagement.ps1`). Tier rules apply per collector:
   Tier-2 tasks need that collector's own human approval.
5. **Export a signed bundle.** `Export-CollectorBundle.ps1` packages the finished
   engagement (scope slice, evidence chain and files, assets, findings, activity log)
   into one `.tgz` and signs its manifest with the collector's key. It refuses to
   write into a cloud-synced folder.
6. **Move bundles offline.** Copy the `.tgz` files to the aggregator by removable
   media or another approved file transfer. A network transport between collectors
   and the aggregator is not built yet.
7. **Aggregate.** `Invoke-Aggregator.ps1` checks each bundle's signature against the
   pinned public key for that collector, re-checks the content hash, walks the
   evidence hash chain and re-hashes every file. A bundle that fails any check is
   **quarantined** and left out of the report, and the exit code is non-zero. Good
   bundles are merged by collector (`evidence/collectors/<id>/`, `assets/<id>/`,
   and `findings/<id>__<name>` files), each collector's chain is kept byte-for-byte, and the
   aggregator writes its own pointer chain on top. It then runs the offline
   vulnerability matching over the merged data (no target contact) and builds one
   report with a coverage-by-collector section.

## Honest reporting

- Say which collectors were accepted and which were quarantined, and why. A
  quarantined site is **not assessed** in this report, not "clean".
- The combined "assessed ranges" is the union of what the collectors actually ran,
  never the master scope by default.
- Hosts a collector found outside its slice stay **proposals** on that collector.
  To cover them, a human widens the master and splits again.
- A signature shows a bundle came from the holder of that collector's key and was not
  changed afterwards. It does not prove the collector computer itself was trustworthy.

## Run it with Axoltek

**GUI path.** There is no distributed-scanning card in the GUI yet. Each collector
uses the normal GUI for its own run (**01 · Scope & Engagement**, `gui.card_scope`,
help id `scope`; **Run Security Assessment**, `gui.btn_run`, help id `run.controls`),
with its slice copied in as the engagement's `scope.json`. Splitting, exporting and
aggregating are command-line steps today.

**CLI.** Run from the repository root (the `python -m` commands from `tools/`):

| Step | Command |
|---|---|
| Split the master scope (fail-closed) and sign each slice | `./tools/runner/New-CollectorScope.ps1 -MasterPath <master>/scope.master.json -OutDir <slices folder> -SignWith <operator key PEM> -PromptPassphrase` |
| Same split without signing (lab only) | `python -m axoltek.distributed.scope_split <master>/scope.master.json <slices folder>` |
| Run on each collector: plan, then execute | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json`, then add `-Execute` |
| Export the signed bundle on each collector | `./tools/runner/Export-CollectorBundle.ps1 -EngagementDir <folder> -CollectorId <id> -OutDir <bundle folder> -Site <site label> -KeyPath <collector key PEM> -PromptPassphrase` |
| Check one bundle before sending it | `python -m axoltek.distributed.bundle verify --bundle <file>.tgz --collector-id <id> --pubkey <collector public key PEM>` |
| Aggregate and build one report | `./tools/aggregator/Invoke-Aggregator.ps1 -TrustFile <collectors.trust.json> -MergedDir <merged folder> -RenderHtml <bundle1>.tgz <bundle2>.tgz` |
| Verify any evidence chain | `python -m axoltek.distributed.chain_verify <folder>/evidence/evidence-manifest.jsonl` |
| Practice run with made-up data (no scanning, not a deliverable) | `python -m axoltek.distributed.demo <empty practice folder>` |

The trust file lists each collector's public key:
`{"schema": "axoltek.collector-trust/1", "collectors": [{"id": "<id>", "pubkey": "<path to .pem>"}]}`.
There is no key-generation command yet: create the collector and operator Ed25519
keys with your organisation's usual key tooling and keep private keys out of shared
or synced folders. Never use `-AllowUnsigned` or `-DemoMode` on a real engagement.

**Where things land.** Slices: `<slices folder>/<id>/scope.json` (plus `scope.json.sig`
and, when keys were approved on the master, the filtered
`credentialed/ssh-host-keys.json`). Bundles: `<bundle folder>/collector-<id>-<engagement>-<time>.tgz`.
Merged engagement: `<merged folder>/evidence/collectors/<id>/evidence-manifest.jsonl`
(each original chain), `<merged folder>/evidence/evidence-manifest.jsonl` (the
aggregator's pointer chain) and the report in `<merged folder>/report/`.

**Tier.** Splitting, exporting, verifying and aggregating touch no target and need no
tier. Each collector run is Tier 1, 2 or 3 under its own slice and approvals.

**How to verify.** `New-CollectorScope.ps1` refuses, with no output, when any slice
goes beyond the master. `Invoke-Aggregator.ps1` exits non-zero when any bundle was
quarantined; read its JSON output (`accepted` and `quarantined`; each quarantined entry lists its `errors`).
The report's evidence-integrity section shows each accepted collector's chain as
intact. `chain_verify` and `bundle verify` exit `0` only when everything checks out.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
