<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Distributed Scanning Design (Multi-VLAN / Multi-Site)

**Status:** Phase 1 design and Phase 2 implementation (offline verify, merge and report), plus SSH
host-key pin distribution and central vulnerability matching for credentialed scans (§3.3, §6.4).
**Date:** 2026-11-08 (updated 2026-11-28)
**Author:** Axoltek (axoltek.net).

**Implemented (Phase 2):**
- `tools/axoltek/distributed/chain_verify.py` — offline chain-link + seq + per-file-hash verifier
  (seq is treated as optional; verified byte-faithful against the repo's real guard manifest).
- `tools/axoltek/distributed/scope_split.py` — fail-closed master→slice derivation (slice ⊆ master),
  including the credentialed `authorization` record, `reporting` selection and filtered SSH host-key
  pins (§3.3).
- `tools/axoltek/distributed/bundle.py` — signed `collector-bundle/1` export + full verify
  (pinned Ed25519 sig, content digest, chain, head/scope pins; tar-slip hardened).
- `tools/axoltek/distributed/aggregate.py` — verify→preserve-verbatim→namespace→aggregate pointer
  chain→central offline matching (§6.4)→one `build_report_model` run (+ coverage-by-collector,
  quarantine of failed bundles).
- `tools/axoltek/distributed/demo.py` — two-collector demo (`python -m axoltek.distributed.demo`).
- PowerShell wrappers: `tools/runner/New-CollectorScope.ps1`, `tools/runner/Export-CollectorBundle.ps1`,
  `tools/aggregator/Invoke-Aggregator.ps1` (thin shells over the Python core, DOM-15 guarded).
- Tests: `tools/axoltek/tests/test_distributed.py`.
- Demo result: 2 collectors → 2 signed bundles → both chains verified & merged → ONE report
  (coverage = union of both sites, 6-entry aggregate chain intact); a tampered bundle is quarantined.

> NOTE (collector step in the demo): the online mTLS transport and the live-guard collector run are
> not exercised by the automated demo (no listening service to harden yet; no live scanning here).
> The demo builds each collector's chain in the guard's exact on-disk format (proven byte-identical
> to real guard output) so the verify/merge/report machinery runs end-to-end offline. In production
> the collector step is literally `run-engagement.ps1` on the collector host.

---

## 1. Problem & Goal

A single-host vantage cannot reach every VLAN/site in a large estate: routed/firewalled
segments, NAT boundaries, and air-gapped sites mean one scanner either can't see the hosts
or would take forever routing across the WAN. Today's speed work (two-stage scan, profiles,
nuclei gating, delta) cut *per-vantage* wall-clock; it does not add *reach*.

**Goal:** a central **aggregator** with lightweight remote **collectors**. Each collector runs
the *existing guarded engagement* (`run-engagement.ps1` → `Invoke-SafeScan.ps1`) **locally inside
its own VLAN/site**, against *its own slice of the authorized scope*, and ships its engagement
artifacts back. The aggregator verifies each collector's evidence chain, merges all artifacts into
one engagement, and runs **one** `build_report_model` to produce a single combined, chain-verified
report.

**Non-negotiable:** a collector run must be **exactly as safe as a local run**. Every guard
invariant (§5) holds unchanged on every collector. Reports contain **only real extracted data**
(the existing provenance/synthetic filters apply unchanged).

**Design stance:** the collector is *not* a new scanner and the aggregator is *not* a new report
engine. The collector is a thin wrapper around the unchanged runner; the aggregator is a thin
merge-in front of the unchanged `build_report_model`. All trust decisions stay in the guard and in
the deterministic model. This keeps the attack/safety surface tiny and the invariants intact.

---

## 2. Architecture Overview

```
  SITE A / VLAN 10            SITE B / VLAN 20            CENTRAL
  ┌───────────────────┐       ┌───────────────────┐      ┌──────────────────────────┐
  │ collector-a        │       │ collector-b        │      │ aggregator                │
  │  scope slice A     │       │  scope slice B     │      │  (no scanning)            │
  │  run-engagement    │       │  run-engagement    │      │                          │
  │  (guarded, local)  │       │  (guarded, local)  │      │ 1. ingest bundles         │
  │        │           │       │        │           │      │ 2. verify each chain      │
  │        ▼           │       │        ▼           │      │ 3. merge → one engagement │
  │  export bundle A ──┼──────▶│                    │──────┼▶4. build_report_model (1x)│
  │  (.tgz + manifest  │ transport (offline file,  │      │ 5. one combined report    │
  │   + detached sig)  │  or pull/push over mTLS)  │      │    + provenance per site  │
  └───────────────────┘       └───────────────────┘      └──────────────────────────┘
```

A collector is just a normal engagement directory on a machine that sits *inside* the target
segment. The aggregator never scans; it only reads bundles that collectors produced. This means
**the aggregator needs no network authorization at all** — it is a pure data-merge role, which keeps
scope/authorization reasoning entirely on the collector side where the guard already lives.

---

## 3. Scope Distribution

The master scope is authored and human-reviewed exactly as today. Distribution **splits** it; it
never **widens** it. Two supported shapes, both derived from one signed master `scope.json`:

### 3.1 Master + per-collector slices
`scope.master.json` (the full authorized estate) plus a `collectors[]` map assigning
`inScopeCidrs`/`inScopeHosts` subsets to named collectors:

```jsonc
{
  "schema": "axoltek.distributed-scope/1",
  "engagementId": "ENG-2026-ACME",
  "companyName": "ACME",
  "authorizedBy": "Jane Admin (IT Director)",
  "window": { "start": "...", "end": "..." },   // one window governs all collectors
  "collectors": [
    { "id": "collector-a", "site": "HQ-VLAN10",
      "inScopeCidrs": ["10.10.0.0/24"], "inScopeHosts": [] },
    { "id": "collector-b", "site": "DC-VLAN20",
      "inScopeCidrs": ["10.20.0.0/24"], "inScopeHosts": ["10.20.5.9"] }
  ]
}
```

**Derivation rule (fail-closed, enforced by `New-CollectorScope`):** every slice CIDR/host MUST be
contained in the master's `inScopeCidrs`/`inScopeHosts` (reusing the guard's canonical IPv4/CIDR
range math). A slice entry not contained in the master is **refused** — a collector can only ever be
*narrower* than the authorized master, never broader. The generated per-collector `scope.json` is a
standard scope file: it carries the **same** `outOfScope`, `maxRatePps`, `window`, `ownedInfra`,
`allowPublicTargets`, `tier3Governance`, retention, etc. Each collector therefore passes the
identical guard checks a local run would.

### 3.2 Authorization is per-collector and explicit
Each generated slice must still clear the runner's **scope review gate**: a slice that is empty or a
shipped placeholder stops with exit 4 and a scope proposal, exactly as today. Operator signing
(`operator.pub` + `.sig`) is **per collector**: the master is signed once centrally, and
`New-CollectorScope` emits each slice with its own detached signature so the collector's guard
verifies it before running. No collector runs on an unsigned/placeholder slice.

Discovered-but-out-of-slice hosts remain **proposals** on that collector (never scanned, never
auto-widened), identical to today. The aggregator surfaces all collectors' `scope-proposals.json`
so a human can later widen the *master* and re-slice — scope only ever grows by human decision.

Credentialed collection is authorized the same way: every slice inherits the master's
`credentialedScope` (including `linux.sudoAllowed`), the `authorization` record and the `reporting`
framework selection unchanged, so each collector's `CredentialGate` makes exactly the checks a local
run makes. Credentials themselves are never part of a slice: each collector's operator supplies them
for one run on that collector.

### 3.3 SSH host-key pins (filtered distribution)
The Linux SSH collector only talks to hosts whose key an operator approved (pins in
`credentialed/ssh-host-keys.json`, hash-anchored in the evidence chain). For distributed runs the
operator approves the keys **once, on the master engagement**, and the split hands each collector
only its own hosts' pins (`scope_split.write_slices`; contract
`docs/CREDENTIALED-DEPTH-DESIGN.md` section 10, item 1, confirmed as the default):

1. `load_master_pins` reads the master pin file (default: the folder that holds the master scope, or
   `pins_source=`) and runs the full pin integrity check. A failed check refuses the **whole** split
   (no partial output).
2. `filter_pins_for_slice` keeps only pins for hosts inside that slice's `inScopeCidrs` /
   `inScopeHosts` and not in its `outOfScope`.
3. `write_slice_pins` writes the slice's pin file plus an anchored snapshot and a provenance record
   (`evidence/credentialed/pins/distributed-from.json`, kind `ssh_hostkey_pins_distributed`, with the
   SHA-256 of the master pin file).
4. The slice pin file's SHA-256 is written into the slice scope as
   `distributedCollector.sshPinsSha256` **before** `New-CollectorScope.ps1` signs the slice. The
   collector's gate (`ssh_hostkeys.pins_integrity_issue`) refuses a pin file that is missing or differs
   from that value, so a pin file swapped in transit stops the SSH collector.
5. A pin-bound collector cannot approve keys locally (`cred.hostkey.pins_distributed`): approve on the
   master and split again. A re-split that leaves a slice without pins but finds an older pin file there
   writes an anchored, bound **empty** set, which revokes the old pins.

A slice that never received pins stays unbound, and its collector's operator approves keys on that
collector (`approve_pins`; GUI card pending) as in a local run. Residual risks: the binding protects only a **signed** slice
(always use `New-CollectorScope.ps1 -SignWith`), and an unbound, unsigned slice folder could be given
a planted pin file in transit, as for any unsigned engagement folder (see `docs/THREAT-MODEL.md`).

---

## 4. Transport & Authentication

Two transports, same bundle format. **Offline file transfer is the default and the Phase-2 demo
path** because it needs no listening service and matches air-gapped sites.

### 4.1 Bundle format (`axoltek.collector-bundle/1`)
A collector exports a single artifact set:

```
collector-<id>-<engagementId>-<UTCstamp>.tgz
  manifest.json            # bundle metadata (schema, collectorId, site, engagementId,
                           #   createdAt, scopeSha256, chainHeadSha256, fileCount, bundleSha256)
  scope.json               # the slice this collector ran (for provenance + merge)
  evidence/evidence-manifest.jsonl   # the authoritative hash chain (verbatim, unmodified)
  evidence/<artifacts...>  # every file referenced by the chain, incl. evidence/credentialed/<run_id>/
                           #   (commands.jsonl, raw outputs, authorization record) and check results
  assets/*.json            # inventory, host-posture, call-home-telemetry, expanded discovery,
                           #   software-inventory, host-config, remote-patch-results (credentialed)
  findings/*.md            # (collectors may run correlation locally; see §6)
  activity-log.md          # append-only audit trail for this collector
manifest.json.sig          # detached Ed25519 signature over manifest.json (collector key)
```

- `bundleSha256` in `manifest.json` is the SHA-256 of the **tar stream with manifest.json/sig
  excluded**, so the manifest can embed its own bundle's hash.
- The detached `.sig` signs `manifest.json`; `manifest.json` in turn pins `chainHeadSha256`
  (SHA-256 of the last evidence-manifest line) and `scopeSha256`. **Signing the head of a
  hash chain transitively authenticates the whole chain** — a single signature covers all evidence.

### 4.2 Authentication
Reuses the **existing Ed25519 trust layer** (`axoltek/trust/keys.py`, already used by the runner's
operator-signature gate):
- Each collector has a keypair; the aggregator holds the collectors' **public** keys in
  `aggregator/collectors.trust.json` (`{collectorId: pubkeyPath, fingerprint}`).
- On ingest, the aggregator verifies `manifest.json.sig` against the pinned public key for that
  `collectorId`. An unknown collector, a bad signature, or a `collectorId` whose key isn't pinned ⇒
  bundle **rejected**, logged, not merged. (Trust is pinned, not TOFU.)

### 4.3 Online transport (optional, not required for the demo)
When a site has connectivity, the same bundle moves over **mutual-TLS** instead of a USB stick:
- *Pull* (preferred): aggregator connects to a collector's minimal HTTPS endpoint
  (`GET /bundle/latest`) with client-cert auth; or
- *Push*: collector `POST`s its bundle to the aggregator with client-cert auth.
- mTLS authenticates the *channel*; the Ed25519 bundle signature authenticates the *content*
  end-to-end (so a compromised relay/proxy still can't forge evidence). The content signature is
  the real trust anchor; mTLS is only convenience + confidentiality in transit.
- The bundle is evidence of a client assessment, so the online path inherits DOM-15: it is written
  to local non-synced storage on both ends, never a cloud-sync folder.

The online transport is deliberately out of scope for the Phase-2 demo (no new listening service to
harden yet); the file bundle exercises every merge/verify path identically.

---

## 5. Safety Invariants (must hold on every collector)

A collector run is a **normal `run-engagement.ps1` run** on the collector host, so these hold
*by construction* — the collector wrapper adds **no scan path that bypasses the guard**:

| Invariant | How it's preserved |
|---|---|
| Scope containment | Slice ⊆ master (§3.1), then the guard enforces the slice exactly as any scope |
| Target-injection defense | Unchanged guard: all tool args screened; no positional/target-injecting flags |
| IPv6 refusal | Unchanged guard (fail closed) |
| Tier/approval gates | Unchanged: approvals.json per collector; Tier-2/3 need per-collector recorded approval |
| Rate caps | `maxRatePps` copied into each slice; guard caps every rate |
| Testing window | One master window copied into every slice; guard enforces incl. blackouts |
| STOP flag | Per-collector `STOP` honored by that collector; aggregator also supports a global STOP that halts ingest |
| Append-only hash-chained manifest | Collector's chain is produced by the *unchanged guard* (incl. the new named-Mutex); the aggregator **never rewrites** a collector's chain — it preserves each verbatim (§6) |
| Cloud-sync refusal (DOM-15) | Applies on collector (engagement dir) and aggregator (bundle store) |
| Operator signature gate | Per-collector signed slice; bundle itself Ed25519-signed |
| Real-data-only report | Unchanged provenance/synthetic filters in `build_report_model` (§6) |
| Credentialed collection gate | The same `CredentialGate` (tier, STOP, scope, `authorization` record, window, retention, exclusions, pins) on every collector; credentials are supplied per collector and per run, never shipped in a slice or a bundle |
| SSH host-key trust | Pins approved once on the master, filtered per slice and bound to the signed slice (§3.3) |

**The aggregator performs no active scanning and needs no scope authorization** — it only ever reads
files. This is the key simplification that keeps all target-facing safety on the collector side.

---

## 6. Merge & Unified Report

The crux: fold N collectors' results into **one** `build_report_model` run **without breaking any
collector's chain integrity**. `build_report_model(engagement_dir)` already reads from a single dir
(`findings/*.md`, `scope.json`, `evidence/evidence-manifest.jsonl`, `assets/*.json`). So the
aggregator builds one **merged engagement directory** and runs the *unchanged* model over it.

### 6.1 Chain integrity: verify-then-namespace, never re-chain
Each collector's `evidence-manifest.jsonl` is an independent hash chain (`prevEntrySha256` =
SHA-256 of the previous *line's exact text*, `seq` monotonic from 1). Merging must **not**
re-hash or re-order lines — that would destroy the property that an edited/deleted entry breaks the
chain. Therefore:

1. **Verify each chain independently and offline** (new `axoltek/distributed/chain_verify.py`):
   walk the JSONL, recompute `prevEntrySha256` over each prior line's bytes, check `seq`
   monotonicity, honor `chainRestart`/`legacyImport` markers exactly as the guard writes them, and
   re-check each referenced file's `sha256` (building on `auditor_pack.reverify_evidence_manifest`,
   which today checks files but **not** the chain links — this adds the link walk). Also verify the
   chain **head** matches the signed `chainHeadSha256` in `manifest.json`. A broken chain ⇒ that
   collector is quarantined, reported as `INTACT=false`, and **excluded** from the merged model
   (never silently included).
2. **Preserve each chain verbatim per collector.** The merged engagement keeps per-collector
   sub-manifests under `evidence/collectors/<id>/evidence-manifest.jsonl` (byte-identical copies),
   so the original signed chains remain independently verifiable forever.
3. **Build a derived aggregate index, not a re-chain.** The merged
   `evidence/evidence-manifest.jsonl` the model reads is a **new chain the aggregator writes through
   the same append primitive**, where each line is an *aggregate pointer* entry
   (`schema: axoltek.evidence-aggregate/1`) referencing a source collector line by
   `{collectorId, seq, sourceLineSha256}`. This aggregate chain is the aggregator's own tamper-
   evident record of *what it ingested*; it does not claim to be any collector's chain and never
   mutates one. The model's `evidence_integrity.chain_head_hash` then describes the aggregate.

   > Rationale: the model only needs a readable manifest + files. Re-emitting source lines into a
   > single re-numbered chain would silently rewrite signed evidence. Namespacing (keep originals)
   > + an aggregate pointer chain gives one readable manifest *and* keeps every signature valid.

### 6.2 Artifact namespacing (no collisions, keep provenance)
Collectors can discover overlapping assets (e.g., a shared server visible from two VLANs) and will
reuse filenames (`services_10_20_5_9.gnmap`, `host-posture.json`). The aggregator namespaces by
collector:
- `evidence/<id>/…`, `assets/<id>/…`, `findings/<id>/…`, plus the preserved sub-manifest.
- Every evidence file keeps its original relative path *under* the collector namespace, so
  `reverify_evidence_manifest` still resolves files when run against the preserved sub-manifest.
- `findings/*.md` get a `source_collector:` / `site:` front-matter line injected (one flattened
  line, consistent with the model's existing injection-hardening) so the merged report attributes
  every finding to its site. De-duplication of identical cross-site findings is a **report-layer**
  concern (group by `check_id`+`asset_key`), never an evidence edit.

### 6.3 One model run, real data only
After verify+namespace+merge, the aggregator runs `build_report_model(merged_dir)` **once**,
unchanged. The report gains a **coverage-by-collector** section (which site contributed which
CIDRs/hosts/findings, and which collectors were quarantined for a broken chain). Synthetic/demo
provenance filtering is unchanged: a bundle whose telemetry is `synthetic=true` is excluded from a
production report exactly as a local file would be. Each collector's `scope.json` slice feeds the
coverage statement so the combined report's "assessed CIDRs" is the union of what actually ran.

---

### 6.4 Central vulnerability matching
Collectors need not hold the large vulnerability caches (MSRC, OSV, end-of-life data, NVD). After the
merge and before the report, the aggregator runs the offline matching steps **once, centrally**, over
the merged engagement (`aggregate.run_central_matching`): `host_vuln_match` → `eol` →
`hardening_rules`, in contract order. These steps read `assets/**/<file>.json`, so every collector's
namespaced inventory and host configuration is seen in one pass. When two collectors report the same
host, a successful collection beats a failed one, then the newest `collected_at` wins.

- **Isolation.** Each step runs in its own `try`; a failure is recorded and the next step and the
  report still run. A step whose own module is not in the build reports `ok: null` (skipped).
- **Collector copies.** Collectors may have run the same steps locally. After a central step that
  really evaluated (its "done" note), the collector copies of that step's findings that it re-assessed
  are renamed to `*.md.superseded` (`supersede_collector_copies`), so the report shows the central
  result once. A skipped or no-data central step keeps every collector copy.
- **Cache location.** `--cache-dir` on `python -m axoltek.distributed.aggregate` (default
  `data/intel-cache/` on the aggregator host). Download the feeds there first with
  `tools/Update-Utilities.ps1 -UpdateVulnContent`.
- **Opting out.** `--no-central-match` (`Invoke-Aggregator.ps1 -NoCentralMatch`) skips the pass; the
  collectors' own results are then used as shipped.

Central matching reads only files already in the verified bundles. It contacts no target and reads
no credentials, so it needs no scope authorization, like the rest of the aggregator.

---

## 7. Components (Phase 2 build order)

1. `axoltek/distributed/chain_verify.py` — offline chain-link + seq + file-hash verifier
   (+ head-vs-signature check). Unit-testable against a known-good and a tampered chain.
2. `tools/runner/Export-CollectorBundle.ps1` — package a finished engagement dir into a signed
   `collector-bundle/1` tgz (collector side). Refuses to run inside a cloud-sync folder (DOM-15).
3. `tools/runner/New-CollectorScope.ps1` — derive & sign per-collector slice scopes from a signed
   `scope.master.json`; fail-closed containment check (slice ⊆ master).
4. Aggregator import (implemented in `tools/aggregator/Invoke-Aggregator.ps1`) — verify bundle sig, verify
   chain, namespace, merge into the aggregate engagement, append aggregate pointer chain.
5. Unified report (also `tools/aggregator/Invoke-Aggregator.ps1`) — run `build_report_model` once over the merged dir
   and render via the existing report pipeline; add coverage-by-collector.
6. Tests + a two-collector demo harness (synthetic but *real-shaped* local evidence, no live scan)
   producing one merged, chain-verified report.
7. Credentialed additions: filtered pin distribution and slice binding (`scope_split`, §3.3) and
   central matching with collector-copy supersede (`aggregate.run_central_matching`, §6.4). Tests:
   `tools/axoltek/tests/test_distributed.py`.

---

## 8. Demo (definition of done)

Two collectors each run a real guarded engagement against a tiny local/loopback-safe slice (or a
pre-seeded engagement with genuine guard-produced chains), export signed bundles; the aggregator
verifies both signatures + both chains, merges, and emits **one** report whose evidence-integrity
section shows both chains INTACT and whose coverage shows both sites. A deliberately tampered bundle
must be rejected (signature or chain failure) and excluded from the report — proving the safety path.
