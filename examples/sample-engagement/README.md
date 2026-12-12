# Sample engagement (worked example)

This is a **fake, illustrative** engagement folder — the "display room" for the
playbook. It shows what a real `engagement/` looks like once a team is mid-flight,
so you are not starting from a blank page. **Everything here is invented** (the
`example.internal` domain, RFC1918 ranges, the findings, the passwords). Copy the
*shape*, not the data.

> A real engagement folder lives at `engagement/` in the repo root and is
> **git-ignored** so its data never gets committed. This sample lives under
> `examples/` precisely so it *can* be shipped as a learning aid.

## What's here

```
scope.md                    human source of truth (filled-in example)
scope.json                  machine-readable scope the runner enforces
state.md                    phase, coverage matrix, what's next
activity-log.md             append-only log (what ran, when, result)
findings/                   one file per finding, in the risk-scoring schema
  F-0001-...                domain admin reuse (Critical)
  F-0002-...                weak passwords — demonstrates 'values' disclosure
  F-0003-...                end-of-life server (High)
report/
  sample-posture-report.md  the consolidated report, built from the template
```

## How to use it as a template for a real engagement

```
mkdir engagement
copy examples\sample-engagement\scope.json engagement\scope.json   # then edit with REAL scope
copy examples\sample-engagement\scope.md   engagement\scope.md
# work the engagement; findings/evidence/report land under engagement/ (git-ignored)
```

This sample's `scope.json` sets `credentialDisclosure: "values"` so you can see how
weak passwords are surfaced for awareness **without** being linked to usernames
(see `findings/F-0002...`). Real engagements default to `masked`.

## Rebuilding the public sample report

The sample report linked from the project README (`docs/samples/`) is built from this folder only,
never from a real `engagement/` folder. The extra inputs that make every report section appear
(`assets/call-home-telemetry.json`, `assets/external-exposure.json`, the credentialed-check files
`assets/software-inventory.json`, `remote-patch-results.json`, `host-config.json` and
`host-vuln-status.json`, `lifecycle/metrics-history.json`, `report/ai-sections.json` and
`findings/F-0022-...`) are invented too: addresses come from `10.50.0.0/16` and the RFC 5737
documentation ranges, names from `example.com` / `example.internal`.

(Advanced: maintainers rebuild it with `./tools/Build-SampleReport.ps1` from the repository root. It
renders a temporary copy with a frozen clock (`-Now`, default 2026-12-11) and fixed example machine and
account names, so two runs give identical files; writes `report/` here plus
`docs/samples/axoltek-sample-posture-report.html`; prints the A4 PDF and the light and dark WebP
previews with a local Chrome or Edge, Node.js 22+ and ffmpeg; removes the PDF metadata with PyMuPDF via
`uv`; and finishes with a privacy scan that fails on any address outside the sample ranges or this
computer's own names. `-SkipDocs` rebuilds only the report files and needs just Python.)
