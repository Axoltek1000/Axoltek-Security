<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Credentialed depth, authoritative vulnerability matching and framework evidence: design and interface contract

Status: **binding contract** for the credentialed-depth phase (version stays 1.0.0). Every module, schema,
check id, finding key and file path below is the interface other units code against. If an implementer must
deviate, they update the relevant section of this document in the same change and say so in their report.

Implementation status (2026-12-04):

| Phase | State |
|---|---|
| P1 backend (lanes A, B, C) and P2 completeness fixes | Done (commits up to `1bce750`). |
| P3 GUI wizard, English docs and legal, skills 1.0.0, string freeze | Done (`4d52db8`). |
| P4 translation into the 9 other languages | Done (`6ab656c`): catalogue complete (the known-gaps list is removed), user guide, skills, control-title and rule-text side files. Machine translation; `locales/_meta/REVIEW-STATUS.json` lists every locale as `machine` with flagged keys for native review. |
| P5 GUI end-to-end (pipeline Phase 13), screenshot capture, shared `tools/tests/lib/cdp.mjs` | Done in the working tree, not yet committed. Simulated hosts come only from the test-only launcher `tools/tests/e2e/gui_sim_launcher.py` (no product flag or environment switch). The CI smoke job (en, de, ja) is non-blocking and has not run on GitHub yet. |
| P6 acceptance test (simulated) and its fixes | Done in the working tree, not yet committed. Several defects remain open (listed in the CHANGELOG *Known issues*); the screenshots predate the fixes and need recapturing. |
| Live credentialed run on real computers | **Not done.** Only simulated hosts and synthetic data have been used. The owner runs it; nothing in this document has been verified against a real WinRM or SSH host. |

Precedence: the owner decisions of 2026-11-28 override everything else. They are restated where they apply
and marked **[OD-n]** (n = decision number). Summary of the decisions this document applies:

| OD | Decision (short) |
|---|---|
| 1 | Map findings to framework controls + auditor evidence pack v2. Never claim certification or compliance. ISO 27001:2022 all 93 Annex A (+ clauses 4-10 as pointers, `assessable: "no"`), SOC 2 TSC all 61, PCI DSS v4.0.1 (12 + 63 + scan-relevant leaves), NZ Privacy Act 2020 (IPP1-13 + IPP3A, `ref_status: "verify"`), GDPR expanded, Mexico LFPDPPP (DOF 2025-03-20, refs `verify`). IDs + own-words titles of 90 characters or less. No ISO / AICPA / PCI SSC / CIS text. |
| 2 | Hardening checks use our own logic and wording. CIS / Microsoft Security Baseline cross-references by ID only, `verified: false`. |
| 3 | Linux: system OpenSSH client only (no paramiko), key or agent auth only (no passwords). Optional sudo: off by default, needs `credentialedScope.linux.sudoAllowed === true` AND `AXOLTEK_SSH_SUDO=1`, fixed read-only allow-list via `sudo -n /abs/path`. Host keys: keyscan, operator approves fingerprints, pins per engagement, hash-anchored, strict afterwards, CHANGED key blocks the host. Wizard may create `~/.ssh/axoltek_scan_ed25519` (never overwrite) with a restricted `authorized_keys` line. |
| 4 | Everything usable from the GUI by a non-technical user. CLI is secondary. |
| 5 | Feeds (MSRC CVRF v3, OSV.dev ecosystem dumps, endoflife.date) downloaded at runtime only into `data/intel-cache/<feed>/` (gitignored, excluded from export and installers). Bulk download + local matching by default. Repo ships only tiny synthetic fixtures under `tools/axoltek/tests/fixtures/`. |
| 6 | Confirmed (credentialed) supersedes potential: merge with a badge. Authoritative "patched" removes the potential finding, lists it in "Ruled out by credentialed check", and lifecycle closes it as `false_positive` with system reason `credentialed-check`. |
| 7 | Unfixed Linux CVEs (no vendor fix yet) ALWAYS create findings, grouped one finding per host + source package. |
| 8 | Simulated hosts only by test-time executor injection. No production flag or env switch enables simulation. |
| 9 | Every user-facing string goes to `CATALOG` in English; new keys recorded as `missing` for all 9 locales in `_known_gaps.json`. |
| 10 | `tools/gui_server.py` is NOT edited in this phase. Backend exposes clean Python functions the GUI calls later (P3). |
| 11 | Version stays 1.0.0. No git add/commit/push by unit agents. No personal data anywhere. |
| 12 | `scope.json.authorization` record; credentialed collectors refuse if missing / expired / contains `REPLACE` / delegated without ref / target not covered. Record SHA-256 written to the evidence manifest at run start. Existing remote_patch test fixtures gain a valid record; the gate is not weakened. |
| 13 | WinRM: never modify TrustedHosts; no CredSSP / Basic / unencrypted; never `Win32_Product`. |

All paths are relative to the repository root unless they start with `<eng>/` (the engagement folder).
Python modules are under `tools/axoltek/` and imported as `axoltek.<pkg>.<module>`.

---

## 1. Overview and data flow

The phase adds three capabilities that build on each other:

1. **Credentialed depth (Feature A).** Windows (WinRM, existing `remote_patch`) gains read-only software
   inventory and configuration probes. Linux gains a new SSH collector using the system OpenSSH client.
   Both pass one shared gate (`safety/cred_gate.py`) and one authorization record check
   (`safety/authorization.py`) and record every remote command in a hash-anchored evidence log.
2. **Authoritative matching (Feature B).** Runtime-downloaded vendor data (MSRC, OSV distro advisories,
   endoflife.date) is matched locally against the credentialed inventory. The result is per-host,
   per-CVE status (`vulnerable | patched | not_installed | no_data | unknown`) and grouped findings.
   In the report model, confirmed results merge with or rule out the earlier unauthenticated
   "potential" banner matches.
3. **Framework evidence (Feature C).** Findings and recorded check results map to framework controls
   (check-control-map v2). A per-framework gap view states, honestly, what was observed. Auditor pack v2
   bundles the evidence with verification and chain of custody.

```mermaid
flowchart LR
  subgraph Collect["Collect (Phase 5, target contact, gated)"]
    G[safety/cred_gate.CredentialGate<br/>+ safety/authorization] --> W[patch/remote_patch<br/>WinRM probes: patch, inventory, config]
    G --> L[patch/linux_ssh<br/>OpenSSH allow-listed commands]
    W --> R[patch/collector_evidence.CommandRecorder<br/>evidence/credentialed/&lt;run&gt;/]
    L --> R
  end
  subgraph Assets["Assets (engagement files)"]
    SI[assets/software-inventory.json]
    HC[assets/host-config.json]
    RP[assets/remote-patch-results.json]
  end
  W --> SI & HC & RP
  L --> SI & HC
  subgraph Feeds["Runtime feeds (no target contact)"]
    VS[intel/vuln_content_sync] --> FF[intel/feed_fetch]
    FF --> MS[data/intel-cache/msrc/index.json]
    FF --> OS[data/intel-cache/osv/*.index.json]
    FF --> EO[data/intel-cache/eol/index.json]
  end
  subgraph Match["Match (offline)"]
    VC[intel/vuln_correlate<br/>potential, banner] --> FV[F-VULN-NN]
    HM[intel/host_vuln_match] --> HV[assets/host-vuln-status.json]
    HM --> FC[F-VULN-CRED-NN]
    EL[intel/eol] --> FE[F-EOL-NN]
    HR[patch/hardening_rules] --> FH[F-HARDEN-NN]
  end
  SI --> HM & EL
  HC --> HM & HR
  MS & OS --> HM
  EO --> EL
  HM & EL & HR & W & L --> CR[guard/check_results<br/>evidence/check-results.jsonl]
  subgraph Model["Report model (report/model.build_report_model)"]
    P[parse findings] --> S[report/supersede.apply_supersede<br/>merge / rule out / unresolved]
    S --> K[KEV / EPSS enrichment, sort]
    K --> LC[lifecycle/store.update_engagement<br/>aliases + system closures]
    K --> GV[governance/gap_view.build_gap_views]
  end
  FV & FC & FE & FH --> P
  HV --> S
  CR --> GV
  GV --> REP[report templates<br/>badges, per-host table, ruled-out appendix, gap partials]
  GV --> AP[report/auditor_pack v2<br/>axoltek.auditor-pack/2]
```

Stage contract (each stage reads only the outputs named here):

| Stage | Reads | Writes | Network |
|---|---|---|---|
| collect | `scope.json`, `assets/inventory.json`, `credentialed/ssh-host-keys.json`, env credentials | `assets/software-inventory.json`, `assets/host-config.json`, `assets/remote-patch-results.json`, `findings/f-patch-remote-*.md`, `evidence/credentialed/<run_id>/**`, manifest entries, check results | targets only, gated |
| feeds | `--auto-from` engagement's `software-inventory.json` (ecosystem names only) | `data/intel-cache/{msrc,osv,eol}/**`, `data/intel-cache/manifest.json` | allow-listed feed hosts only |
| match | assets above (recursive glob), feed indexes, NVD index | `assets/host-vuln-status.json`, `findings/f-vuln-cred-*.md`, `findings/f-eol-*.md`, `findings/f-harden-*.md`, check results | none |
| supersede | parsed findings, `host-vuln-status.json` | in-memory model only (`disproved_findings`, `credentialed_summary`, lifecycle aliases/closures) | none |
| model | everything above, `lifecycle/triage.json` | `lifecycle/triage.json` (when `persist_lifecycle`) | none |
| gap view | model findings, `check_results`, catalogues, check map, evidence verification | `model["gap_views"]` | none |
| report / pack | model | `report/**`, auditor pack zip or folder | none |

---

## 2. Module map

Signatures are the public contract. Private helpers are free. "New" = new file; "changed" = existing file.
Every collector entry point returns a dict with at least `{"findings": [...], "written_findings": [...], "note": str}`
(existing remote_patch convention) and never raises on gate refusal.

### 2.1 `safety/cred_gate.py` (new; code moved out of `patch/remote_patch.py`)

```python
KINDS = ("domain", "linux")
PLATFORM_FOR_KIND = {"domain": "windows", "linux": "linux"}   # kind -> authorization.credentialed key
KIND_LABEL = {"domain": "Windows", "linux": "Linux"}           # kind -> word in user-facing reasons

def load_scope(engagement_dir: Path) -> Dict[str, Any]          # utf-8-sig; {} if unreadable / not a dict
def window_issue(scope: Dict[str, Any], now: Optional[datetime] = None) -> Optional[str]   # plain-language reason from CATALOG cred.gate.window_*
def stop_issue(engagement_dir: Path, scope: Dict[str, Any]) -> Optional[str]
def retention_issue(engagement_dir: Path, today: Optional[date] = None) -> Optional[str]
def default_resolver(name: str) -> List[str]
def excluded_addresses(scope: Dict[str, Any],
                       resolver: Optional[Callable[[str], List[str]]] = None) -> Tuple[Set[str], List[str]]
def ip_in_scope(ip: str, scope: Dict[str, Any], excluded: Optional[Set[str]] = None) -> bool
def sudo_enabled(scope: Dict[str, Any], environ: Optional[Mapping[str, str]] = None) -> bool

class CredentialGate:
    def __init__(self, engagement_dir: Union[str, Path], kind: str, tier: int, *,
                 resolver: Optional[Callable[[str], List[str]]] = None,
                 now_fn: Optional[Callable[[], datetime]] = None,
                 environ: Optional[Mapping[str, str]] = None,
                 today_fn: Optional[Callable[[], date]] = None) -> None      # today_fn: retention check (tests)
    scope: Dict[str, Any]                  # loaded once in __init__
    record: Optional[Dict[str, Any]]       # scope["authorization"] if a dict
    platform: Optional[str]                # PLATFORM_FOR_KIND[kind]
    excluded: Set[str]                     # resolved outOfScope addresses (filled by preflight)
    refusal_code: Optional[str]            # failed step: tier|kind|stop|scope|not_authorized|authorization|
                                           #   window|retention|exclusions|pins (None when preflight passed)
    record_sha256: Optional[str]           # set by anchor()
    def now(self) -> datetime              # the injected clock
    def preflight(self) -> Optional[str]   # None = may proceed; else plain-English reason (no secrets)
    def check(self) -> Optional[str]       # re-check before EACH host and EACH command (refuses before preflight)
    def host_refusal(self, ip: str, *, require_pin: bool = True) -> Optional[str]
        # require_pin=False only for the keyscan step (ssh_hostkeys.keyscan_hosts); refuses before preflight
    def host_allowed(self, ip: str) -> bool            # == host_refusal(ip) is None
    def anchor(self, run_id: str) -> str               # writes authorization snapshot + manifest entry +
                                                       # activity-log line; returns sha256; RuntimeError before preflight
    @property
    def sudo(self) -> bool                             # linux only; sudo_enabled(scope, environ)
```

Linux pin integrity in preflight calls `patch/ssh_hostkeys.pins_integrity_issue` when that module is importable,
else an equivalent built-in check (live pin file sha256 == latest `ssh_hostkey_pins` manifest entry). Refusal texts
come from CATALOG keys `cred.gate.*` / `cred.auth.*` (English rendered; `authorization.validate_record_keys`
returns `(key, params)` pairs for translation).

`patch/remote_patch.py` keeps re-exports with the old names (`window_issue`, `stop_issue`, `retention_issue`,
`excluded_addresses`, `_ip_in_scope = ip_in_scope`, `_default_resolver = default_resolver`) so existing imports
and tests keep working. Gate order: section 5.1.

### 2.2 `safety/authorization.py` (new)

```python
RECORD_FIELDS_REQUIRED = (...)          # see 3.1.2
AUTHORITY_BASES = ("owner", "delegated")
WINDOWS_METHODS = ("winrm-https", "winrm-kerberos", "winrm-negotiate")
LINUX_METHODS = ("ssh-key", "ssh-agent")
PLACEHOLDER_TOKEN = "REPLACE"

def canonical_record_bytes(record: Dict[str, Any]) -> bytes
    # json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
def record_sha256(record: Dict[str, Any]) -> str
def validate_record(record: Any, now: Optional[datetime] = None) -> List[str]
    # [] = valid; else list of plain-English problems (field names only, never values)
def record_issue(scope: Dict[str, Any], platform: str, now: Optional[datetime] = None) -> Optional[str]
    # validate_record + platform section present and non-empty
def target_covered(record: Dict[str, Any], platform: str, ip: str) -> bool
def third_party_refusal(record: Dict[str, Any], ip: str) -> Optional[str]
def anchor_record(engagement_dir: Union[str, Path], record: Dict[str, Any], run_id: str) -> str
    # writes evidence/credentialed/<run_id>/authorization-record.json (canonical bytes),
    # append_evidence_manifest(..., kind="authorization_record"), returns sha256
def record_summary(record: Dict[str, Any], *, mask: bool = True) -> Dict[str, Any]
    # GUI/report-safe view: authorizer role + organisation, basis, validity, host/CIDR counts, sha256
    # (no contact details; name only when masking is off)
def validate_record_keys(record: Any, now: Optional[datetime] = None) -> List[Tuple[str, Dict[str, Any]]]
    # same rules as validate_record, as (CATALOG key, params) pairs for the GUI to translate
def parse_instant(v: Any) -> Optional[datetime]     # zone-qualified instant (shared with cred_gate's window check)
```

### 2.3 `guard/evidence.py` (new; code moved out of `guard/broker.py`)

```python
MANIFEST_REL = "evidence/evidence-manifest.jsonl"
def append_evidence_manifest(engagement_dir: Union[str, Path], rel_path: str, sha256: str,
                             kind: str = "ai_script") -> Path            # unchanged behaviour and schema
def sha256_file(path: Union[str, Path]) -> str
def sha256_bytes(data: bytes) -> str
def latest_entry(engagement_dir: Union[str, Path], kind: str) -> Optional[Dict[str, Any]]
    # last manifest line with this kind (used by the pin integrity check)
def write_anchored(engagement_dir: Union[str, Path], rel_path: str, data: bytes, kind: str) -> str
    # atomic write (tmp + os.replace) inside <eng>, refuses paths escaping <eng>, then manifest append; returns sha256
```

`guard/broker.py` re-exports `append_evidence_manifest` from here. No change to the manifest line schema
(`axoltek.evidence/v1`: `rel_path, sha256, kind, timestamp, prevEntrySha256`).

New manifest `kind` values: `authorization_record`, `credentialed_collect`, `credentialed_commands`,
`credentialed_probe_script`, `ssh_hostkey_scan`, `ssh_hostkey_pins`, `ssh_hostkey_pins_distributed` (A3, scope_split
pin provenance), `check_results`.

### 2.4 `guard/check_results.py` (new)

```python
SCHEMA = "axoltek.check-result/1"
RESULTS = ("pass", "fail", "error", "skipped", "n/a")
LIVE_REL = "evidence/check-results.jsonl"
SNAPSHOT_DIR_REL = "evidence/check-results"

def new_run_id(now: Optional[datetime] = None) -> str     # "%Y%m%dT%H%M%SZ-" + 6 hex; regex ^\d{8}T\d{6}Z-[0-9a-f]{6}$
def make_record(check_id: str, run_id: str, collector: str, *, result: str, targets_total: int,
                targets_ok: int, passed_asset_keys: Iterable[str] = (), failed_asset_keys: Iterable[str] = (),
                evidence_rel_paths: Iterable[str] = (), note: str = "", collector_version: str = "1.0.0",
                ts: Optional[datetime] = None) -> Dict[str, Any]
def append_check_results(engagement_dir: Union[str, Path], records: Iterable[Dict[str, Any]]) -> int
    # validates, appends to the live file under FileLock; returns count written (all-or-nothing)
def append_check_result(engagement_dir, check_id, run_id, targets_total, targets_ok, result,
                        evidence_rel_paths=(), collector="", version="1.0.0", *, passed_asset_keys=(),
                        failed_asset_keys=(), note="", ts=None) -> Dict[str, Any]
    # convenience: make_record + append_check_results for one record; seal_run still anchors the run
def seal_run(engagement_dir: Union[str, Path], run_id: str, collector: str) -> Optional[str]
    # writes evidence/check-results/<run_id>__<collector>.jsonl with that run's lines, anchors it
    # (kind "check_results"), returns sha256 (None if no lines)
def load_check_results(engagement_dir: Union[str, Path]) -> List[Dict[str, Any]]
    # live file + evidence/check-results/**/*.jsonl (distributed layouts), de-duplicated, invalid lines dropped
def latest_by_check(records: Iterable[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]
    # check_id -> most recent record per (check_id, collector), merged: worst result wins (fail > error > pass > skipped > n/a)
def passed_fingerprints(engagement_dir: Union[str, Path]) -> Set[str]
    # lifecycle.store.fingerprint(check_id, k) for every k in passed_asset_keys of the latest records
def verify_check_results(engagement_dir: Union[str, Path]) -> Dict[str, Any]
    # {"lines": n, "anchored": n, "unanchored": n}: live lines not present in any anchored snapshot
```

### 2.5 `patch/collector_evidence.py` (new)

```python
OUTPUT_CAP_PACKAGES = 8 * 1024 * 1024
OUTPUT_CAP_DEFAULT = 512 * 1024
STDERR_EXCERPT_MAX = 200

def host_dir_name(ip: str) -> str                      # "10.0.0.5" -> "10_0_0_5"

class CommandRecorder:
    def __init__(self, engagement_dir: Union[str, Path], collector: str, run_id: str, *,
                 secrets: Iterable[str] = ()) -> None    # secrets held in memory only, used for the leak check
    run_dir_rel: str                                     # "evidence/credentialed/<run_id>"
    def record(self, host: str, command_id: str, command_text: str, *, sudo: bool,
               result: Dict[str, Any], duration_ms: int) -> Dict[str, Any]
        # writes <run_dir>/<host_dir>/<command_id>.txt (bounded), appends one commands.jsonl line,
        # append_evidence_manifest(kind="credentialed_collect"); returns the jsonl record
    def record_probe_script(self, probe_id: str, script_text: str) -> str
        # <run_dir>/probes/<probe_id>.ps1 once per run, kind "credentialed_probe_script"; returns sha256
    def close(self) -> Optional[str]
        # anchors <run_dir>/commands.jsonl (kind "credentialed_commands"); idempotent; returns sha256

def write_host_asset(engagement_dir: Union[str, Path], name: str, schema: str, collector: str,
                     hosts: List[Dict[str, Any]], now: Optional[datetime] = None) -> Path
    # name in {"software-inventory.json", "host-config.json", "remote-patch-results.json"}.
    # Read-modify-write under FileLock(<file>.lock): replaces host entries with the same (ip, collector),
    # keeps all others, atomic replace. Two collectors never overwrite each other.
def load_host_assets(engagement_dir: Union[str, Path], name: str) -> List[Dict[str, Any]]
    # glob assets/**/<name> (distributed layout assets/<collector-id>/...), merge by ip:
    # same ip + same collector -> latest collected_at wins; different collectors -> both kept.
def sanitize_value(value: str, max_len: int) -> Optional[str]
    # package/version whitelist ^[A-Za-z0-9.+~:_\-^ ()]+$ ; None when rejected
```

### 2.6 `patch/win_inventory.py` (new)

```python
PROBES: Dict[str, str]              # {"patch": <existing _REMOTE_READONLY_PS>, "inventory": ..., "config": ...}
PROBE_IDS = ("patch", "inventory", "config")
FORBIDDEN_TOKENS = ("Win32_Product", "Set-", "New-Item", "Remove-", "Invoke-WebRequest", "Invoke-RestMethod",
                    "Start-Process", "Install-", "Enable-", "Disable-", "TrustedHosts", "CredSSP",
                    "Set-Item", "-Authentication Basic", "AllowUnencrypted")
INVENTORY_CAP = 3000
HOTFIX_CAP = 500
LOCAL_ADMIN_CAP = 100

def probe_script(probe_id: str) -> str                         # KeyError on unknown id
def probe_sha256(probe_id: str) -> str
def parse_inventory(raw: Dict[str, Any]) -> Dict[str, Any]
    # -> software-inventory host entry fragment {"os": {...}, "packages": [...], "hotfixes": [...], "rejected": n, "truncated": bool}
def parse_config(raw: Dict[str, Any], inventory_os: Optional[Dict[str, Any]] = None) -> Dict[str, Any]
    # -> {"facts": {...}, "not_collected": [...]} using ONLY the Windows fact keys in 3.4.2
def windows_product_family(current_build: int, product_name: str, installation_type: str) -> str
    # build >= 22000 -> "Windows 11" even when ProductName says "Windows 10"
```

### 2.7 `patch/remote_patch.py` (changed)

```python
def _powershell_executor(host: str, creds: Dict[str, str], timeout: float = 60.0,
                         probe_id: str = "patch", method: str = "winrm-negotiate") -> Dict[str, Any]
def collect_remote_patch(hosts: List[str], creds: Dict[str, str],
                         executor: Optional[Callable] = None) -> List[Dict[str, Any]]      # unchanged
def remote_findings(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]                  # unchanged
def write_remote_patch_findings(engagement_dir: str, tier: int = 1,
                                executor: Optional[Callable] = None,
                                creds: Optional[Dict[str, str]] = None,
                                resolver: Optional[Callable[[str], List[str]]] = None,
                                now_fn: Optional[Callable[[], datetime]] = None,
                                probes: Sequence[str] = ("patch", "inventory", "config"),
                                run_id: Optional[str] = None) -> Dict[str, Any]
```

- Executor contract becomes `executor(host, creds, probe_id) -> dict`. For backward compatibility the
  writer inspects the injected callable: a 2-parameter executor is called only for `probe_id == "patch"`
  (old tests keep working; inventory/config are then simply not collected).
- Uses `CredentialGate(eng, "domain", tier, ...)`; host selection = existing `_windows_hosts_in_scope`
  filtered by `gate.host_allowed`.
- Writes `assets/remote-patch-results.json`, `assets/software-inventory.json` (`collector: "winrm"`),
  `assets/host-config.json`, existing `F-PATCH-REMOTE-NN` findings, and check results for
  `credentialed-os-patch-age`, `credentialed-pending-updates`, `credentialed-inventory`.
- Return dict adds `"run_id"`, `"hosts": [{"ip", "reach_status"}]`.
- (A2 implementation) Executor detection: an executor with a `probe_id` parameter is called with `probe_id=`; one
  with 3+ positional parameters (or `*args`) positionally; otherwise it is legacy (patch only). The gate is
  re-checked before each probe of each host. The return dict also carries `"probes"` (the probes run) and
  `hosts[i]["probes"]` (`{probe_id: ok|error|not_contacted}`). Executor error classes (asset `error` field,
  `commands.jsonl` `error_class`, CATALOG `cred.winrm.<class>`): `winrm_trust_required`, `auth_failed`,
  `unreachable`, `timeout`, `no_powershell`, `remote_error`, `unparseable_output`, `method_not_allowed`,
  `unknown_probe`, `not_contacted`, `executor_failed`. F-PATCH-REMOTE findings now carry
  `match_source: winrm-patch` and the hashed `winrm.patch.txt` evidence reference.
- One-host sign-in test (backend for the GUI "Test on one computer" / `/api/cred/test`, P2 completeness fix):

```python
def test_windows_login(engagement_dir: str, ip: str, *, tier: int, executor: Optional[Callable] = None,
                       creds: Optional[Dict[str, str]] = None, resolver=None, now_fn=None) -> Dict[str, Any]
    # -> {"ok", "reach_status", "error_class", "message_key", "message", "ip", ["run_id"], ["refusal_code"]}
```

  Order: `CredentialGate("domain").preflight()` -> `gate.host_refusal(ip)` -> credentials present ->
  `gate.check()` -> `gate.anchor(run_id)` -> exactly ONE `patch` probe, recorded through `CommandRecorder`
  (`evidence/credentialed/<run_id>/`, `commands.jsonl` anchored). Writes no assets, findings or check results (no
  `seal_run`). `refusal_code`: the gate's code, `host`, `credentials` or `gate`; `message_key` is `cred.test.refused`,
  `cred.test.host_refused`, `cred.test.no_credentials`, `cred.winrm.<error_class>` or `cred.test.ok`. Executor
  binding is shared with the full run (`_bind_executor`).

### 2.8 `patch/ssh_exec.py` (new)

```python
MIN_OPENSSH = (8, 0)
COMMAND_TIMEOUT_S = 45
HOST_BUDGET_S = 240
DEFAULT_SCAN_KEY = Path.home() / ".ssh" / "axoltek_scan_ed25519"
ERROR_CLASSES = ("auth_failed", "hostkey_mismatch", "hostkey_unpinned", "timeout", "unreachable",
                 "no_client", "sudo_password_required", "sudo_not_allowed", "cap_exceeded", "remote_error")

def find_ssh_client(which: Callable[[str], Optional[str]] = shutil.which) -> Optional[str]
def client_version(ssh_path: str, runner: Optional[Callable] = None) -> Optional[Tuple[int, int]]
def validate_user(user: str) -> bool                 # ^[a-z_][a-z0-9_.-]{0,31}$ (case-insensitive), no leading '-'
def validate_ipv4(ip: str) -> bool
def validate_key_path(path: Union[str, Path]) -> Optional[str]   # None = ok; else reason
def build_argv(ssh_path: str, *, user: str, ip: str, known_hosts: Path, host_key_type: str,
               command_id: str, key_path: Optional[Path] = None) -> List[str]
def child_env(environ: Optional[Mapping[str, str]] = None) -> Dict[str, str]   # minimal; all AXOLTEK_* removed
def classify_error(exit_code: Optional[int], stderr: str) -> Optional[str]
def run_command(argv: List[str], *, cap: int, timeout: float = COMMAND_TIMEOUT_S,
                popen: Callable = subprocess.Popen) -> Dict[str, Any]
    # {"exit", "stdout", "truncated", "error", "stderr_excerpt", "duration_ms"}
def make_executor(*, user: str, key_path: Optional[Path], use_agent: bool, known_hosts: Path,
                  pins: Dict[str, Dict[str, Any]], agent_public_key: Optional[Path] = None,
                  popen: Callable = subprocess.Popen,
                  ssh_path: Optional[str] = None) -> Callable[[str, str], Dict[str, Any]]
    # use_agent=True requires agent_public_key (validated by validate_agent_public_key: validate_key_path +
    # parse_public_key); build_argv(..., key_path=None, agent_public_key=None) takes exactly one of the two
    # executor(host, command_id) -> {"exit", "stdout", "truncated", "error"}

# Client key helpers for the GUI (no target contact):
def agent_status(runner: Optional[Callable] = None) -> Dict[str, Any]        # {"running": bool, "keys": int}
def list_client_keys(ssh_dir: Optional[Path] = None) -> List[Dict[str, str]]
    # [{"name", "public_key_path", "fingerprint"}]; private key bytes are never read
def generate_scan_key(path: Path = DEFAULT_SCAN_KEY, runner: Optional[Callable] = None) -> Dict[str, Any]
    # ssh-keygen -t ed25519 -f <path> -C axoltek-scan -N "" ; never overwrites;
    # {"created": bool, "path", "public_key", "fingerprint", "warning_key": "cred.key_unencrypted_warning"}
def authorized_keys_line(public_key: str, scanner_ip: str) -> str
    # from="<scanner_ip>",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding <type> <blob> axoltek-scan
```

### 2.9 `patch/ssh_hostkeys.py` (new)

```python
PINS_REL = "credentialed/ssh-host-keys.json"
PINS_SCHEMA = "axoltek.ssh-pins/1"
KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")
SCAN_TTL_S = 900

def fingerprint(blob_b64: str) -> str                # "SHA256:" + b64(sha256(b64decode(blob))).rstrip("=")
def parse_keyscan(output: str, ip: str) -> List[Dict[str, str]]     # [{"keyType", "key", "sha256"}]
def preferred(keys: List[Dict[str, str]]) -> Optional[Dict[str, str]]   # ed25519 > ecdsa > rsa
def load_pins(engagement_dir: Union[str, Path]) -> Dict[str, Any]
def pins_integrity_issue(engagement_dir: Union[str, Path]) -> Optional[str]   # reads, then the _bytes check
def pins_integrity_issue_bytes(engagement_dir, raw: Optional[bytes], *, scope=None) -> Optional[str]
    # same check on caller-read bytes (raw None = file absent); the gate uses this so checked == parsed bytes
    # file sha256 must equal latest manifest entry of kind "ssh_hostkey_pins"; every pin's sha256 must
    # equal fingerprint(key); missing file = no pins (not an error)
def keyscan_hosts(engagement_dir: Union[str, Path], hosts: List[str], *, tier: int,
                  runner: Optional[Callable] = None, resolver=None, now_fn=None) -> Dict[str, Any]
    # gated by CredentialGate(kind="linux").preflight() + per-host host_refusal (pin not required here);
    # {"scan_token", "expires_at", "results": [{"host", "keyType", "sha256", "status": "new|trusted|changed|no_key"}]}
    # persists evidence/credentialed/keyscan/<scan_token>.json (kind "ssh_hostkey_scan")
def approve_pins(engagement_dir: Union[str, Path], scan_token: str, approvals: List[Dict[str, str]], *,
                 approved_via: str = "gui", allow_replace: bool = False,
                 now_fn: Optional[Callable[[], datetime]] = None) -> Dict[str, Any]
    # accepts only (host, keyType, sha256) triples present in the persisted scan for that token and within TTL;
    # status "changed" requires allow_replace=True and records "replaces"; writes PINS_REL, snapshot
    # evidence/credentialed/pins/ssh-host-keys-<n>.json anchored as kind "ssh_hostkey_pins";
    # returns {"approved": [...], "refused": [{"host", "reason"}]}
def write_known_hosts(pins: Dict[str, Any], hosts: Iterable[str], path: Path) -> Path
    # "<ip> <keyType> <key>" lines for pinned hosts only

# A3 additions (implemented; the GUI's server-side scan cache (P3) uses these pure functions):
keyscan = keyscan_hosts                       # short alias; the return dict also carries "refused", "ok", "note",
                                              # "refusal_code" and "scanned" (the full axoltek.ssh-keyscan/1 doc)
def diff_against_pins(pins: Dict[str, Any], scanned: List[Dict[str, Any]]) -> List[Dict[str, Any]]
    # per host {"host", "keyType", "sha256", "status": new|trusted|changed|no_key, "pinned"}
def save_pins(engagement_dir, approvals, scanned: Dict[str, Any], *, approved_via="gui", allow_replace=False,
              now_fn=None) -> Dict[str, Any]
    # approve_pins without the token lookup: accepts an approval only when (host, keyType, sha256) is in
    # `scanned` AND in the anchored persisted scan with the same token and expiry, within the TTL; the key
    # blob always comes from the scan. approve_pins(token) = load_scan(token) + save_pins.
def load_scan(engagement_dir, scan_token: str) -> Optional[Dict[str, Any]]   # only if anchored unchanged
def write_pins(engagement_dir, pins) -> str          # live file + anchored snapshot; refuses invalid pins
def pinned_count(engagement_dir) -> int               # 0 when the pin file fails the integrity check
```

Integrity also checks that every pin's blob encodes its declared `keyType` and that hosts are unique literal IPv4.

### 2.10 `patch/linux_commands.py` (new)

```python
@dataclass(frozen=True)
class Command:
    id: str
    cmd: str                 # compile-time constant; nothing is ever interpolated
    needs: str               # "any" | "dpkg" | "rpm" | "apk" | "systemd" | "ubuntu-debian"
    sudo: bool
    cap: int
    purpose_key: str         # CATALOG key "cred.cmd.<id_underscored>"
    parser: Callable[[str], Dict[str, Any]]

ALLOWLIST: Dict[str, Command]      # non-sudo commands, section 5.6
SUDO_ALLOWLIST: Dict[str, Command] # sudo subset, section 5.6
DENYLIST_BINARIES = ("shadow", "find", "journalctl", "less", "more", "vi", "vim", "nano", "ed", "systemctl edit",
                     "su ", "bash -i", "curl", "wget", "nc ", "python", "perl", "tee", "dd ", "rm ", "chmod", "chown")

def get(command_id: str, *, sudo_enabled: bool) -> Command     # KeyError for unknown / sudo id without sudo
def plan(pkg_formats: Set[str], *, sudo_enabled: bool) -> List[str]   # ordered command ids for one host
def sudoers_snippet(user: str) -> str
    # "<user> ALL=(root) NOPASSWD: /usr/sbin/sshd -T, /usr/sbin/nft list ruleset, ..." exact args
def parse_os_release(text: str) -> Dict[str, Any]
def parse_dpkg(text: str) -> Tuple[List[Dict[str, Any]], int]   # (packages, rejected)
def parse_rpm(text: str) -> Tuple[List[Dict[str, Any]], int]
def parse_apk(text: str) -> Tuple[List[Dict[str, Any]], int]
def osv_ecosystem(os_release: Dict[str, Any]) -> Optional[str]  # table below
def command_problems(c: Command) -> List[str]        # static safety analysis used by the tests ([] = ok)
```

`osv_ecosystem` table (checked against the OSV schema ecosystem list, 2026-11-28): `debian` -> `Debian:<major>`;
`ubuntu` -> `Ubuntu:<YY.MM>` plus `:LTS` for even-year `.04` releases; `alpine` -> `Alpine:v<major.minor>`;
`almalinux` -> `AlmaLinux:<major>`; `rocky` -> `Rocky Linux:<major>`; `mageia` -> `Mageia:<n>`;
`azurelinux` -> `Azure Linux:<major>`; `sles`/`sled`/`sles_sap` -> `SUSE:<PRETTY_NAME>`; `opensuse-leap` ->
`openSUSE:<PRETTY_NAME>`; `wolfi` -> `Wolfi`; `chainguard` -> `Chainguard`; `rhel` -> `None` (OSV needs a Red Hat CPE
suffix that os-release does not provide; reported as no data). Ubuntu Pro/ESM (`Ubuntu:Pro:...`) is not inferred.

`sudoers_snippet` writes `""` after a command that takes no arguments (`/usr/sbin/iptables-save ""`), because in
sudoers a bare command path allows any arguments.

### 2.11 `patch/linux_ssh.py` (new)

```python
def linux_targets(engagement_dir: Path, gate: CredentialGate, pins: Dict[str, Any]) -> Tuple[List[str], List[Dict[str, str]]]
    # (targets, skipped[{"ip", "reason"}]): inventory host with 22/tcp open, class not printer/router/iot-camera,
    # literal IPv4, gate.host_allowed(ip), and a pin present
def collect_linux_host(ip: str, executor: Callable[[str, str], Dict[str, Any]], gate: CredentialGate,
                       recorder: CommandRecorder, *, sudo_enabled: bool) -> Dict[str, Any]
    # -> {"ip", "reach_status", "inventory": {...}, "config": {"facts": {...}, "not_collected": [...]}}
def write_linux_findings(engagement_dir: str, tier: int = 1, *,
                         executor: Optional[Callable[[str, str], Dict[str, Any]]] = None,
                         user: Optional[str] = None, key_path: Optional[str] = None, use_agent: Optional[bool] = None,
                         resolver=None, now_fn=None, environ: Optional[Mapping[str, str]] = None,
                         run_id: Optional[str] = None) -> Dict[str, Any]
def main(argv: Optional[List[str]] = None) -> int    # python -m axoltek.patch.linux_ssh <eng> --tier N
```

- Credentials: `AXOLTEK_SSH_USER`, plus `AXOLTEK_SSH_KEY` (path) or `AXOLTEK_SSH_AGENT=1` with
  `AXOLTEK_SSH_AGENT_PUB` (the `.pub` of the ONE agent key to offer; agent mode is refused without it). No password
  path exists. The mode must equal the authorization record's `credentialed.linux.method` (`ssh-key` for a key
  file, `ssh-agent` for the agent); otherwise refused with `refusal_code="credentials"` and
  `cred.linux.method_mismatch` before any target is chosen, anchored or contacted (parity with WinRM
  `method_not_allowed`).
- Writes `assets/software-inventory.json` and `assets/host-config.json` (`collector: "ssh"` or `"ssh+sudo"`), check
  results for `credentialed-inventory`, and no findings of its own (findings come from matchers).
- On `hostkey_mismatch` for a host: no further commands to that host; reach status recorded.
  `auth_failed`, `unreachable`, `hostkey_unpinned`, `no_client` (and `timeout` on a bootstrap command) also stop
  that host. `reach_status` is `ok`, an error class, or `stopped` (window / STOP / approval ended mid-host).
- One package database per host (the distribution's native one: a Debian host with `rpm` installed stays dpkg).
- A non-zero exit is parsed only for commands where it is a normal answer (`upd.reboot`, `upd.dnf_auto`,
  `cfg.fw_units`, `cfg.auditd`, `cfg.sshd_dropins`, `cfg.perms`, `cfg.groups`, `cfg.selinux`, `cfg.apparmor`);
  any other failure, and every failed sudo command, leaves the related facts in `not_collected`.
- The `credentialed-inventory` check result uses collector name `linux_ssh` (the run is sealed under it).
- A3 implementation additions: `write_linux_findings(..., popen=None, ssh_path=None)` (test/GUI injection of the
  Popen used by the real executor; no simulation switch), and the return dict carries `run_id`, `hosts`,
  `skipped`, `sudo`, `collector`, `refusal_code` (on refusal). `ssh_exec.build_argv` / `make_executor` take
  `sudo_enabled: bool = False` so a sudo command id cannot reach argv without the double opt-in, and
  `HostKeyAlgorithms` for a pinned `ssh-rsa` key is `rsa-sha2-512,rsa-sha2-256` (SHA-1 signatures are disabled
  in OpenSSH >= 8.8; the pinned key is unchanged). `ssh_exec.client_status()` returns the GUI-ready
  `{"ok", "path", "version", "message_key"}`.
- One-host sign-in test (backend for the GUI "Test on one computer" / `/api/cred/test`, P2 completeness fix):

```python
def test_linux_login(engagement_dir: str, ip: str, *, tier: int, executor=None, user=None, key_path=None,
                     use_agent=None, popen=None, resolver=None, now_fn=None, environ=None, ssh_path=None,
                     agent_public_key=None) -> Dict[str, Any]
    # -> {"ok", "reach_status", "error_class", "message_key", "message", "ip", ["run_id"], ["refusal_code"]}
```

  Order: `CredentialGate("linux").preflight()` -> `gate.host_refusal(ip)` (an approved pin is required) -> sign-in
  mode / credential checks (same `_resolve_credentials` as the full run, so `method_mismatch` applies) ->
  `gate.check()` -> `gate.anchor(run_id)` -> exactly ONE command, `os.release`, never sudo, recorded through
  `CommandRecorder` (per-run `known_hosts` holds only that host's pin). Writes no assets, findings or check results.
  `message_key`: `cred.test.ok`, `cred.test.refused`, `cred.test.host_refused`, `cred.ssh_no_client`,
  `cred.linux.no_credentials` or `cred.test.ssh_<auth_failed|hostkey_mismatch|hostkey_unpinned|timeout|unreachable|
  remote_error>`.
- `discovery/environment_profile.classify(..., pinned_count=0)` adds
  `linux: {detected, hostCount, pinnedCount, signals, signalKeys}` and the panel `"linux"` (22/tcp hosts whose
  class is not `pc`, `dc`, `printer`, `router`, `iot-camera`; `credentialedScope.linux.authorized is True` forces
  it on). It does not change `environment`.

### 2.12 `patch/hardening_rules.py` (new)

```python
RULES_DIR = <repo>/data/hardening            # windows.json, linux.json
OPS = ("eq", "ne", "in", "not_in", "gt", "gte", "lt", "lte", "is_true", "is_false", "exists", "missing", "count_gt")

def load_rules(rules_dir: Optional[Path] = None) -> List[Dict[str, Any]]      # validates; raises on bad rule
def validate_rules(doc: Dict[str, Any]) -> List[str]
def evaluate(rule: Dict[str, Any], facts: Dict[str, Any]) -> str   # "fail" | "pass" | "not_evaluated" | "not_applicable"
def evaluate_hosts(rules: List[Dict[str, Any]], hosts: List[Dict[str, Any]]) -> Dict[str, Dict[str, List[str]]]
    # rule_id -> {"fail": [ip...], "pass": [...], "not_evaluated": [...], "not_applicable": [...]}
def write_hardening_findings(engagement_dir: str, *, rules_dir: Optional[Path] = None,
                             run_id: Optional[str] = None) -> Dict[str, Any]
def main(argv: Optional[List[str]] = None) -> int    # python -m axoltek.patch.hardening_rules <eng>
```

### 2.13 `intel/evr.py` (new)

```python
def dpkg_cmp(a: str, b: str) -> int
def rpm_vercmp(a: str, b: str) -> int
def rpm_evr_cmp(a: str, b: str) -> int          # "[epoch:]version[-release]"; epoch "(none)" == 0
def apk_cmp(a: str, b: str) -> int
def winbuild_cmp(a: str, b: str) -> int         # dotted numeric, "10.0.22631.4460"
def comparator_for(ecosystem: str) -> Optional[Callable[[str, str], int]]
def compare(ecosystem: str, a: str, b: str) -> Optional[int]   # None = unparseable / unknown ecosystem
```
All return -1 / 0 / 1. Never raise on bad input from `compare` (returns None). The per-format comparators raise
`evr.EvrParseError` (a `ValueError` subclass) on unparseable input; callers (`osv.py`, `host_vuln_match.py`) either
catch `EvrParseError` or call `compare()`. `rpm_evr_cmp` sorts a missing release before any present release (total
order); "a version-only bound matches any release" is the caller's job, not the comparator's.

### 2.14 `intel/feed_fetch.py` (new)

```python
USER_AGENT = "Axoltek-Intel-Sync/1.0"
ALLOWED_HOSTS = {"msrc": {"api.msrc.microsoft.com"},
                 "osv": {"osv-vulnerabilities.storage.googleapis.com"},
                 "eol": {"endoflife.date"},
                 "nvd": {"nvd.nist.gov"},
                 "epss": {"epss.cyentia.com", "epss.empiricalsecurity.com"}}
class FeedError(Exception): ...

def fetch(url: str, dest: Path, *, allowed_hosts: Set[str], max_bytes: int,
          validator: Optional[Callable[[Path], None]] = None, opener: Optional[Callable] = None,
          headers: Optional[Dict[str, str]] = None, rate_limit_s: float = 1.0,
          timeout: float = 60.0) -> Dict[str, Any]
    # {"sha256", "bytes", "url", "final_url"}; raises FeedError; existing dest untouched on any failure.
    # opener(request, timeout=...) -> response with read(n)/geturl()/getcode()/close(). Caller headers
    # cannot override User-Agent or send Authorization/Cookie.
MAX_BYTES = {"msrc": 64 MiB, "osv": 2 GiB, "eol": 32 MiB, "nvd": 512 MiB, "epss": 64 MiB}   # validators enforce these
MEMBER_NAME_RE = r"^[A-Za-z0-9._:-]+\.json$"   # ':' allowed: real OSV ids contain it (e.g. ALSA-2024:1234)
def iter_zip_json(path: Path, *, max_members: int = 500_000, max_member_bytes: int = 5 * 2**20,
                  max_total_bytes: int = 4 * 2**30, max_ratio: int = 100,
                  stats: Optional[Dict[str, int]] = None) -> Iterator[Tuple[str, Any]]
    # any bad name / encrypted / over-cap / ratio member rejects the WHOLE archive (FeedError);
    # a member that is not UTF-8 JSON is skipped and counted in stats["invalid_json"]
def validate_msrc(path: Path) -> None
def validate_osv_zip(path: Path) -> None
def validate_eol(path: Path) -> None            # legacy list {cycle,eol}, v1 {result:{releases:[{name,isEol|eolFrom}]}}, v1 full dump
def validate_nvd(path: Path, *, max_decompressed: int = 2 * 2**30) -> None   # gzip magic 1f 8b and "vulnerabilities" list
def validate_epss(path: Path) -> None           # gzip magic and a "cve,epss,..." CSV header in the first lines
def main(argv: Optional[List[str]] = None, *, opener: Optional[Callable] = None) -> int
    # --validate {msrc,osv,eol,nvd,epss} <file> -> one JSON line, exit 0 ok / 1 invalid / 2 unknown feed
    # --fetch {msrc,osv,eol,nvd,epss} <url> <dest>
    #                                            -> fetch(url, dest, ALLOWED_HOSTS[feed], MAX_BYTES[feed],
    #                                               VALIDATORS[feed]); one JSON line, exit 0 ok / 1 failed
    #                                               (dest kept) / 2 unknown feed. Update-Utilities -UpdateCveFeed
    #                                               downloads NVD and EPSS only through this (no WebClient).
    # --record-fetch <feed> <file-rel-to-cache> [--cache-dir D] [--sha256 H] [--source-url U] [--records N]
    #                                            -> freshness.record_fetch(..., allow_new=False); exit 2 when
    #                                               <feed> is not already a manifest `sources` key (never
    #                                               creates an entry without licence labels, design 3.10)
```

Deviation note (unit B2): `final_url`, `timeout`, `stats`, `max_decompressed`, `--record-fetch`, `--fetch`,
the `epss` feed and `main(opener=)` are additive; the member-name regex adds `:` because OSV AlmaLinux/Rocky
ids contain it (names are never written to disk, so `:` carries no traversal risk). `data/intel-cache/manifest.json`
carries a metadata-only `nvd` source (runtime-only, seed none) so the NVD freshness stamp never adds an
unlabelled source.

### 2.15 `intel/msrc.py` (new)

```python
BASE = "https://api.msrc.microsoft.com/cvrf/v3.0"
INDEX_REL = "msrc/index.json"
def sync(cache_dir: Path, *, months: int = 24, opener=None, now_fn=None) -> Dict[str, Any]
def build_index(cvrf_docs: Iterable[Dict[str, Any]], months: List[str]) -> Dict[str, Any]
def load_index(cache_dir: Path) -> Optional[Dict[str, Any]]
def map_host_products(os_info: Dict[str, Any], index: Dict[str, Any],
                      product_map: Optional[Dict[str, Any]] = None) -> List[str]   # product ids; [] = ambiguous
def host_status(os_info: Dict[str, Any], hotfixes: List[str], index: Dict[str, Any]) -> Dict[str, Dict[str, Any]]
    # CVE -> host-vuln-status entry (3.6)
def evaluate_host(host: Dict[str, Any], index: Optional[Dict[str, Any]],
                  product_map: Optional[Dict[str, Any]] = None) -> Dict[str, Any]
    # {"source": "msrc", "evaluated": bool, "note_key": str|None, "products": [names], "product_ids": [ids],
    #  "installed": "10.0.b.u"|None, "cves": {CVE: entry}, "truncated_cves": n}; note_key in
    #  vulndata.msrc_missing | vulndata.msrc_not_windows | vulndata.msrc_unmapped when evaluated is False
def group_host(ip: str, statuses: Dict[str, Dict[str, Any]], *, hostname=None, kev=None, epss=None,
               taken=None) -> Optional[Dict[str, Any]]
    # one finding payload (4.3) for the newest missing cumulative update, or None when nothing is vulnerable
```

Deviation note (unit B3): additive only. `sync(..., rate_limit_s=1.0)` returns `{"ok", "note_key", "note_params", "records",
"months", "fetched_at", "sha256", "error", "manifest_recorded"}` and calls `freshness.record_fetch(..., allow_new=False)`
(no manifest entry is created when `msrc` is not yet registered); `note_params` is
`{"months": <count>, "records": <count>}` on success (for `CATALOG[note_key].format(**note_params)`; `months` in the
result stays the list of release ids) and `{}` on failure. `build_index(..., built=None)`. `host_status`
also takes `product_map=`. Helpers `expected_product_names`, `select_months`, `priority_key`, `normalise_kb`,
`month_ordinal`, `host_build(os_info, product_map=None)`, `validate_updates`, `load_product_map` are public. Host-vuln-status entries from
MSRC carry extra keys `month`, `severity` (MSRC wording), `cvss`, `exploited`. Matching: a `fixedBuild` is compared
only when its first three parts equal the host's `<prefix>.<build>` (prefix `10.0`, or the product-map row's
`version_prefix`: `6.2` for build 9200, `6.3` for 9600, as MSRC writes FixedBuild for Server 2012/2012 R2; `installed`
uses the same prefix); running build >= every listed fixed build ->
`patched` (`msrc-build`), below every one -> `vulnerable` (`msrc-build`) unless another fix
for the same CVE/product with no comparable build (hotpatch / security-only KB) is installed or superseded, which gives
`patched` (`msrc-hotfix`); between them (hotpatch track) or no
usable build -> installed KB or a transitively superseding KB -> `patched` (`msrc-hotfix`), else `unknown`
(non-authoritative). A missing KB never produces `vulnerable`. Non-dict CVE entries/fixes and non-string
`fixedBuild` values in the local index are ignored. Unknown architectures (including 32-bit `arm`) map to no product
(`no_data`). Group severity = highest member MSRC severity
mapped Critical->Critical, Important->High, Moderate->Medium, Low->Low. When every vulnerable CVE is already
primary for another group, `asset_key` = `<ip>:<primaryCVE>:windows-os`.

### 2.16 `intel/osv.py` (new)

```python
BASE = "https://osv-vulnerabilities.storage.googleapis.com"
SUPPORTED_ECOSYSTEMS: Tuple[str, ...]      # verified against ecosystems.txt at implementation
def ecosystem_slug(ecosystem: str) -> str  # "Ubuntu:22.04:LTS" -> "ubuntu-22.04-lts" ([a-z0-9.-] only)
def sync(cache_dir: Path, ecosystems: List[str], *, opener=None, now_fn=None) -> Dict[str, Any]
def build_index(records: Iterable[Dict[str, Any]], ecosystem: str) -> Dict[str, Any]
def load_index(cache_dir: Path, ecosystem: str) -> Optional[Dict[str, Any]]
def affected(installed: str, entry: Dict[str, Any], ecosystem: str) -> Optional[bool]   # None = unknown
def host_status(host: Dict[str, Any], index: Dict[str, Any]) -> Dict[str, Dict[str, Any]]
# additive (unit B4):
def ecosystem_from_os_release(os_release: Dict[str, Any]) -> Optional[str]   # the os-release -> ecosystem table
def is_supported(ecosystem: str) -> bool
def evaluate_host(host: Dict[str, Any], index: Optional[Dict[str, Any]]) -> Dict[str, Any]
    # {"ecosystem", "source": "osv:<eco>", "status": "ok|no_data|unknown", "note_keys": [vulndata.osv_*],
    #  "results": [per (source package, vuln id)], "cves": <host_status map>, "groups": group_results(...),
    #  "reboot_pending", "packages_evaluated", "packages_unknown", "truncated_cves"}
def group_results(results: List[Dict[str, Any]], ecosystem: str) -> List[Dict[str, Any]]
    # one group per host + source package and kind "fix_available" | "no_fix" [OD-7: no_fix ALWAYS returned]
class IndexBuilder  # streaming add(record) / result(); build_index() wraps it
```

Deviation note (unit B4): `sync` also takes `rate_limit_s` and `timeout` (passed to `feed_fetch.fetch`) and returns
`{"ok", "fetched_at", "ecosystems": {eco: {"ok", "note_key", "records", "file", "error"}}}`; one `all.zip` download per
base ecosystem serves every requested release. Verified ecosystem names (ecosystems.txt, 2026-11-28): `Debian:<major>`,
`Ubuntu:<YY.MM>[:LTS]` (Pro/ESM records `Ubuntu:Pro:<YY.MM>[:LTS]` are folded into the release index with `"pro": true`
and only decide for hosts with `+esm` versions, or when no non-Pro record exists), `AlmaLinux:<major>`,
`Rocky Linux:<major>`, `Alpine:v<maj.min>`, `SUSE:<PRETTY_NAME product>`, `openSUSE:Leap <ver>`; Red Hat publishes
per-CPE-stream ecosystems, so Axoltek uses the family key `Red Hat:enterprise_linux:<major>` and indexes every
`Red Hat:enterprise_linux:<major>::<stream>` record. Unscoped records (no release suffix) are dropped. Index entries keep
`last_affected` per interval inside `ranges` (entry-level `last_affected` stays null); the index also carries
`binaries` (binary name -> source names, from `ecosystem_specific.binaries`) and `records`. Kernel images are judged by
`os.kernel_running`; every other kernel-family package (other images, modules, headers: dpkg source `linux` /
`linux-signed*` or the running image's source key, rpm source `kernel[-uek|-rt|-64k]`, apk origin `linux-<flavour>`) only
sets `reboot_pending`; when the running kernel cannot be identified the newest installed image is checked,
`vulndata.osv_kernel_unknown` is noted, and kernel rows are non-authoritative (a `patched` verdict becomes `unknown`).
Signed kernel sources map to their OSV source: Debian `linux-signed-{amd64,arm64,i386}` -> `linux`; Ubuntu
`linux-signed[-<flavour>]` -> `linux[-<flavour>]`. A dpkg binary matched through its source name is compared using
`source_version` when the inventory has one (OSV Debian/Ubuntu ranges use source versions). Events within a range are
sorted with the ecosystem comparator before pairing; an entry whose events cannot be compared is marked `unordered` and
evaluates to unknown. The host ecosystem comes from os-release fields first; a stored `os.osv_ecosystem` is a fallback,
normalised by `normalize_ecosystem` (`SUSE:SUSE ...` -> `SUSE:...`, `openSUSE:openSUSE ...` -> `openSUSE:...`). An index
with 0 records evaluates to `no_data` (`vulndata.osv_missing`), and `sync` reports a release that yields 0 records as
`ok: false` / `vulndata.osv_sync_unsupported` without writing an index. `vulndata.osv_*` note strings take no parameters.
`patch/linux_commands.osv_ecosystem` should delegate to `ecosystem_from_os_release`.

### 2.17 `intel/eol.py` (new)

```python
BASE = "https://endoflife.date/api/v1"
INDEX_REL = "eol/index.json"
def sync(cache_dir: Path, *, opener=None, now_fn=None) -> Dict[str, Any]
def load_index(cache_dir: Path) -> Optional[Dict[str, Any]]
def cycle_for(host: Dict[str, Any], slug: str, eol_map: Dict[str, Any]) -> Optional[str]
def eol_status(slug: str, cycle: str, index: Dict[str, Any], today: date) -> Dict[str, Any]
    # {"state": "supported|eol|eol_soon|unknown", "eol_date": str|None, "days_left": int|None}
def write_eol_findings(engagement_dir: str, *, cache_dir: Optional[Path] = None,
                       today: Optional[date] = None, run_id: Optional[str] = None) -> Dict[str, Any]
def main(argv: Optional[List[str]] = None) -> int     # python -m axoltek.intel.eol <eng> (offline)
```

Deviation note (unit B5): all additive. `sync(..., eol_map=None, rate_limit_s=1.0)` returns
`{"ok", "note_key", "note_args", "records", "fetched_at", "slugs_ok", "slugs_failed", "errors"}`; it tries
`/api/v1/products/<slug>/` first (verified current on 2026-11-28) and falls back to the legacy `/api/<slug>.json`
per slug; a slug that fails both keeps its previous index entry; the manifest `endoflife` source is stamped only
when at least one slug was refreshed. Index entries also carry `releaseDate`. `cycle_for(..., *, index=None)`:
with an index it returns the first candidate cycle present there (Windows 10 22H2 has no `-e`/`-w` split; LTSC
editions only ever map to `-e-lts` / `-iot-lts`). `eol_status(..., *, soon_days=90)` also returns
`extended_support` and `latest`. `write_eol_findings(..., eol_map=None)` returns `hosts` (per-host
`os_slug/os_cycle/os_state/eol_date` rows for the GUI), `note_key`/`note_args` (CATALOG `vulndata.eol_*`).
Helpers `load_eol_map`, `normalise_releases`, `os_cycle_candidates`, `app_cycles`, `severity_for`,
`credentialed_hosts` and the pure `evaluate_engagement` (no writes) are public. CLI adds `--cache-dir`,
`--today` and an explicit `--sync` (network, endoflife.date only). Policy: upstream application end-of-life
dates are not applied to dpkg/rpm/apk packages by default (`eol-map.json` `apps_on_distro_packages: false`),
because distributions backport fixes for their own lifetime; application cycles are derived from Windows
uninstall entries (SQL Server and Exchange by servicing line, using the index `latest` builds). Ambiguous
cycles (CentOS 8 vs Stream 8) are not guessed. Check result collector id: `eol`.

### 2.18 `intel/host_vuln_match.py` (new)

```python
def match_engagement(engagement_dir: Union[str, Path], *, cache_dir: Optional[Path] = None,
                     nvd_index: Optional[NvdIndex] = None, now_fn=None) -> Dict[str, Any]
    # pure computation: {"status": <host-vuln-status doc>, "groups": [...]} (no writes)
def write_host_vuln_findings(engagement_dir: str, *, cache_dir: Optional[Path] = None,
                             nvd_index=None, now_fn=None, run_id: Optional[str] = None) -> Dict[str, Any]
    # writes assets/host-vuln-status.json, findings/f-vuln-cred-*.md, check results (cve-on-host)
def rematch_engagement(engagement_dir: Union[str, Path], *, cache_dir: Optional[Path] = None) -> Dict[str, Any]
    # GUI "Re-check with latest vulnerability data": vuln_correlate + host_vuln_match + eol + hardening, no report,
    # no target contact; returns per-step notes
def main(argv: Optional[List[str]] = None) -> int    # python -m axoltek.intel.host_vuln_match <eng>
```

Deviation note (unit B6): additive only. `match_engagement` also takes test-injection keywords `msrc_index`,
`osv_loader(eco)`, `product_map`, `windows_cpe_map`, `cpe_distro_map`, `kev`, `epss` (forwarded by
`write_host_vuln_findings(**inject)`) and returns `hosts_total`, `hosts_evaluated`, `passed_asset_keys`. CLI adds
`--cache-dir` and `--rematch`. Each `host-vuln-status` host also carries `run_id`, `collected_at` (used by supersede's
recency merge), `reach_status`, `os_family`, `osv_ecosystem` (Linux), `notes` (informational CATALOG keys such as
`vulndata.osv_reboot_pending`; `source_notes[src]` stays `null` for every evaluated source) and `truncated_cves`.
Windows programs: per CVE, any installed copy in an NVD range -> `vulnerable`; all rules bounded and no copy affected
-> `patched` (authoritative only for `exact` + HKLM); HKCU copies or unbounded (product-wide) rules -> `unknown`.
Banner-based potential CVEs on an OSV-evaluated Linux host that OSV does not list get a non-authoritative
`not_installed` (no mapped package from `cpe-to-distro-packages.json` installed) or `no_data` entry, so supersede can
explain them. `windows-software-cpe.json` adds a `from_name` normaliser (version from DisplayName; Python writes an
internal build number in DisplayVersion); `cpe-to-distro-packages.json` is keyed `{"products": {"vendor:product":
{"dpkg"|"rpm"|"apk": [source names]}}}`. Without credentialed inventory nothing is written except a `skipped` check
result; when no source could evaluate any host the status file is written but earlier findings are kept.

Review fixes (unit B6, additive):
- A CVE listed under several mapped products (e.g. Mozilla CVEs on firefox, firefox_esr and thunderbird) is judged
  per product (`evaluate_windows_apps(...)["by_product"][vendor:product][CVE]`); findings are built per product. The
  per-host `cves[CVE]` entry (and `_merge_cves` between sources) combines by status rank (vulnerable > unknown >
  no_data/not_installed > patched). On a tie, `vulnerable` is authoritative if any contributor is; every other status
  is authoritative only if every contributor is, so `patched` is authoritative only when every product/source says
  authoritative patched. Among several installed copies of one product, one authoritative vulnerable copy is enough.
- `passed_asset_keys` lists only `cve-on-host` keys the lifecycle already knows (earlier `f-vuln-*` /
  `f-vuln-cred-*` findings and `lifecycle/triage.json` entries) whose CVE is authoritative patched on that host, so
  the record stays far below `KEYS_CAP`; if it would still exceed it, it is capped and the record note is
  `vulndata.match_passed_truncated`.
- Earlier F-VULN-CRED findings for a host + source family (`msrc`, `nvd-credentialed`, `osv`) that was not evaluated
  this run (data missing, host unreached or absent) are carried forward (renumbered, not re-listed as failed);
  `write_host_vuln_findings` returns `carried_forward`.
- NVD platform context: an index rule may carry `platforms: [str]` (target_sw values and the non-vulnerable
  AND-sibling "running on" CPEs as `vendor:product`). `[]` = no restriction. A rule whose platforms are listed but
  include no Windows entry is skipped for Windows programs. A vulnerable result is authoritative (`confirmed
  (credentialed)`) only when a hit rule is known to apply on Windows; rules without `platforms` cap it at `likely
  (credentialed version)`. `nvd_build.add_cve` emits `platforms` on every rule (non-vulnerable AND-sibling CPEs
  from an AND configuration or an AND node, plus the vulnerable CPE's own target_sw); an index built before this
  change has no `platforms` and keeps the `likely` cap until it is rebuilt.
- The NVD index is looked up under both the plain `vendor:product` key and its CPE 2.3 escaped form (e.g.
  `notepad\+\+`), since `nvd_build` keeps the escaped text.
- `rematch_engagement`: a missing `axoltek.patch.hardening_rules` module gives a step `{"ok": None, "skipped": True,
  "note_key": "vulndata.rematch_hardening_unavailable"}`; the overall `note_key` is `vulndata.rematch_done` only when
  every step is ok (`ok` is False only when a step failed). Any other ImportError fails the step.

### 2.19 `intel/vuln_content_sync.py` (new)

```python
def sync(cache_dir: Path, *, sources: Sequence[str] = ("msrc", "osv", "eol"),
         ecosystems: Optional[List[str]] = None, auto_from: Optional[Path] = None,
         msrc_months: int = 24, opener=None, now_fn=None) -> Dict[str, Any]
    # {"results": {source: {"ok": bool, "note_key": str, "records": int, "fetched_at": str}}}
def ecosystems_from_engagement(engagement_dir: Path) -> List[str]    # software-inventory os.osv_ecosystem values
def status(cache_dir: Optional[Path] = None) -> Dict[str, Any]        # per source/ecosystem freshness, for GUI
def main(argv: Optional[List[str]] = None) -> int
    # python -m axoltek.intel.vuln_content_sync [--msrc] [--osv] [--ecosystems "Debian:12,..."] [--eol]
    #        [--auto-from <eng>] [--msrc-months 24] [--cache-dir <dir>]
```

Deviation note (unit B6): additive only. `sync` also returns `ok`, `note_key` (`vulndata.sync_done`) and
`note_args {"ok", "total"}`; per-source results carry `error`, `note_params`/`note_args` from the module, and for OSV
`requested` + `ecosystems` (per-release results). No source flag = all three. `--months` is an alias of
`--msrc-months` (clamped 1..120); `--status` prints `status()` (no network); `main(argv, *, opener=None)`;
`status(cache_dir, *, now_fn=None)` returns `{"checked_at", "cache_dir", "sources": {msrc|osv|eol|nvd:
freshness.feed_freshness record}}` with `sources.osv.ecosystems[eco] = {fetched_at, records, status, age_hours}`.
`ecosystems_from_engagement` derives each Linux host's ecosystem from os-release fields first (`osv.ecosystem_from_os_release`),
`os.osv_ecosystem` as fallback, and returns only supported names. After a successful OSV sync the manifest `osv`
source is stamped with `freshness.record_fetch(..., allow_new=False)` (never created without licence labels).
`sync(..., osv_optional: Optional[bool] = None)`: when OSV is only implied (default `sources`, or CLI without
`--osv`) and there are no ecosystems, the OSV result is `{"ok": True, "skipped": True, "note_key":
"vulndata.sync_no_ecosystems"}` and skipped results are left out of `note_args` ok/total; an explicit `--osv` /
`sources=["osv"]` without ecosystems is still a failure.

### 2.20 `report/supersede.py` (new)

```python
TIER_CONFIRMED = "confirmed_cred"; TIER_LIKELY = "likely_cred"; TIER_POTENTIAL = "potential"; TIER_UNSPECIFIED = "unspecified"
RULE_OUT_ORIGINS = frozenset({"dpkg", "rpm", "apk", "hklm64", "hklm32", "msrc-build", "msrc-hotfix"})
SYSTEM_REASON = "credentialed-check"

def confidence_tier(value: Any) -> str
def finding_ip_cve(finding: Dict[str, Any]) -> Optional[Tuple[str, str]]
def load_host_vuln_status(engagement_dir: Union[str, Path]) -> Dict[str, Any]   # merged over assets/**
def apply_supersede(findings: List[Dict[str, Any]], engagement_dir: Union[str, Path], *,
                    host_vuln_status: Optional[Dict[str, Any]] = None) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]
    # (findings_out, result); result = {"disproved_findings": [...], "merged": n, "unresolved": n,
    #   "lifecycle_aliases": {old_fp: new_fp}, "system_closures": [{"fingerprint", "finding", "reason", "note"}],
    #   "credentialed_summary": {...}, "content_as_of": {source: as_of}}
def build_credentialed_summary(engagement_dir, findings, result, hvs=None) -> Dict[str, Any]
    # {assessed, hosts_total, hosts_checked, hosts_failed: {reach_status: n}, hosts_vulnerable,
    #  merged, disproved, unresolved, sources}   (assessed/hosts_total/hosts_vulnerable added for the executive sentence)
def build_host_patch_status(engagement_dir, findings, disproved=None, host_vuln_status=None) -> List[Dict[str, Any]]
    # rows of section 6.1; called by model.py AFTER KEV/EPSS enrichment so severity/KEV counts match the report
```

Model fields set by `apply_supersede` on findings (in memory only): `confidence_tier`, `confidence_badge`,
`confidence_badge_key` (CATALOG key), `merged_from`, `credentialed_note` (English) + `credentialed_note_key`
(CATALOG key, templates translate it). A finding still carrying the retired `nvd-cpe-correlation` check id is
canonicalised to `cve-on-host` in the model. Unresolved statuses: `not_installed`, `no_data`, `unknown` (also used when
an evaluated host has no entry for the CVE) and `patched_unverified` (patched without authority / untrusted origin).

### 2.21 `governance/gap_view.py` (new)

```python
SCHEMA = "axoltek.gap-view/1"
STATUSES = ("not_assessable", "out_of_cde_scope", "gap_observed", "partial_evidence",
            "no_gap_observed", "coverage_unknown", "not_assessed")
def build_gap_view(model: Dict[str, Any], framework: str, *,
                   catalogues: Optional[Dict[str, Any]] = None, check_map: Optional[Dict[str, Any]] = None,
                   check_results: Optional[List[Dict[str, Any]]] = None,
                   evidence_index: Optional[Dict[str, Dict[str, Any]]] = None,
                   cde: Optional[Dict[str, Any]] = None) -> Dict[str, Any]
def build_gap_views(model: Dict[str, Any], frameworks: Iterable[str], **kw) -> List[Dict[str, Any]]
def selected_frameworks(scope: Dict[str, Any], cli: Optional[Iterable[str]] = None,
                        available: Optional[Iterable[str]] = None) -> List[str]
    # CLI list > scope.reporting.frameworks > []; unknown keys dropped (never used as paths)
def list_frameworks(controls_dir: Optional[Path] = None) -> List[Dict[str, Any]]
    # GUI /api/frameworks backend: [{"key", "title", "version", "counts": {"total", "scan", "partial", "no"}}]
```

Clarifications (unit C4, as implemented):
- Extra helpers: `resolve_frameworks(scope, *, cli=None, org_profile_id=None, available=None) -> (keys, source)`
  with order CLI > `scope.reporting.frameworks` (an explicit `[]` means none) > the engagement's org-profile
  default (`org-profile.json` -> `org-profiles.json` `complianceFrameworks`, limited to the 7.4 gap-view list)
  > none; `source` is `cli | scope | org_profile | none`. `selected_frameworks` itself stays CLI > scope > [].
  Also `profile_frameworks`, `read_org_profile_id`, `resolve_cde(scope)` (3.1.3; also tolerates an
  `inScopeHosts` object with `tags: ["cde"]`), `evidence_index_from_manifest(engagement_dir)` (7.3).
- `report/model.attach_gap_views(model, eng, scope, frameworks=None, demo_mode=False)` sets `check_results`
  (raw valid records), `selected_frameworks` (alias `frameworks_selected`), `frameworks_selected_source` and
  `gap_views`; `build_report_model(..., frameworks=None)` passes a CLI list through.
- Rule 6 reads as "no direct check of this control has any record"; once any direct record exists and rules
  3-5 do not match, the row is `not_assessed`. For `cde_conditional` rows the merged record is re-read from its
  CDE-filtered asset keys: `fail` if a failed key names an in-scope CDE IP, else `pass` if a passed key does,
  else `n/a` (`error` stays `error`); rows' `check_results[]` then carry that value as `cde_result`. Findings
  count only when the finding's `asset_key`/`assets` name an in-scope CDE IP. On `assessable: "no"` rows,
  matching findings move to `related_finding_ids` (`finding_ids` empty, `max_severity` null).
  `build_gap_view(..., check_results_readable=False)` (records could not be read) uses caveat
  `gap.caveat_check_results_unreadable` instead of `gap.caveat_no_check_results`. Findings in lifecycle state
  `retest_passed`/`false_positive`, not-evaluated and evidence-only findings are not gaps. Deprecated controls
  are hidden. Views also carry `available`, `check_results_present`, `cde_present`, `unmapped_finding_ids`,
  and rows `ref_note_key` (`gap.ref_to_verify`) and `related[].label_key` (`gap.related_via_hub`).

### 2.22 `governance/suggest_mappings.py` (new; maintainer tool)

```python
def suggest(check_map: Dict[str, Any], catalogues: Dict[str, Any], framework: str) -> List[Dict[str, str]]
    # candidates via CSF hub overlap: {"check_id", "framework", "control_id", "control_title", "via_hub",
    #   "already_mapped": "direct"|"supporting"|"no"}; assessable "no" and deprecated controls are never suggested
def main(argv: Optional[List[str]] = None) -> int
    # python -m axoltek.governance.suggest_mappings --framework PCI-DSS-4.0.1 --out review.csv [--only-new]
    # never writes the map (refuses an --out that is the map; --out must be .csv, UTF-8 with BOM, formula-safe)
```

### 2.23 `report/auditor_pack.py` (changed, v2)

```python
PACK_SCHEMA = "axoltek.auditor-pack/2"
def build_auditor_pack(engagement_dir: Union[str, Path], report_model: Optional[Dict[str, Any]] = None, *,
                       out: Optional[Union[str, Path]] = None, out_dir: Optional[Union[str, Path]] = None,
                       frameworks: Optional[List[str]] = None, lang: str = "en",
                       include_evidence: bool = False, include_authorization_doc: bool = False,
                       sign: bool = False, now_fn=None) -> Dict[str, Any]
    # {"zip": path|None, "dir": path|None, "pack_sha256": str, "files": n}
def build_auditor_pack_zip(engagement_dir, report_model=None, out_zip_path=None) -> Path   # kept; wraps build_auditor_pack
def csv_safe(cell: Any) -> str      # prefix ' when cell starts with = + - @ \t \r
```
As implemented (unit C6, additive keyword-only arguments): `signing_key` (Ed25519 private key object, PEM bytes or
PEM path; required when `sign=True`, else `ValueError`), `signing_key_passphrase` (default
`AXOLTEK_KEY_PASSPHRASE`), `title_translate_fn(text, lang)` (fills the `title_<lang>` matrix column; without it the
column repeats the English reference title). The result dict also carries `signed`, `frameworks`, `masked`,
`language`. Unknown `frameworks` keys or an unsupported `lang` raise `ValueError` (CLI exit 2). Frameworks default to
scope `reporting.frameworks` > org profile > model `selected_frameworks` > ISO 27001 + SOC 2 + PCI DSS + NIST CSF.
Helpers: `validate_pack_frameworks(keys)`, `verify_pack(zip_or_dir, public_key=None) -> {"ok", "mismatched",
"missing", "unlisted", "pack_sha256_ok", "signature": "absent|missing|valid|valid-embedded-key-unverified|invalid",
"key_trusted", "error"?, ...}` (GUI backend; only `valid` with `key_trusted: true` identifies the signer; see 3.14).
CLI `auditor-pack` options: `--out --dir --frameworks --lang --include-evidence --include-authorization-doc --sign
--signing-key PEM --passphrase-stdin` (shared by `python -m axoltek.report.auditor_pack`).
`report/cli.py` `auditor-pack` subcommand calls `build_auditor_pack(eng, out=args.out, out_dir=args.dir,
frameworks=..., lang=args.lang, include_evidence=args.include_evidence, sign=args.sign)`.

### 2.24 Other changed modules (small, named so owners know)

| Module | Change |
|---|---|
| `report/model.py` | `build_report_model` calls `apply_supersede` right after parsing and synthetic filtering, **before** KEV/EPSS enrichment and sorting; adds model keys `disproved_findings`, `credentialed_summary`, `host_patch_status`, `check_results`, `gap_views`, `selected_frameworks`, `data_sources_used`; passes `aliases` / `system_closures` to `update_engagement`. Parser whitelist already contains the new keys (section 4.4). |
| `lifecycle/store.py` | `update_engagement(..., aliases=None, system_closures=None)`, `CHECK_ID_MIGRATIONS = {"nvd-cpe-correlation": "cve-on-host"}`, `migrate_check_ids(store)`, `SYSTEM_CLOSURE_REASONS = {"credentialed-check"}`; `read_passed_checks` also unions `guard.check_results.passed_fingerprints`. Section 6. |
| `intel/vuln_correlate.py` | `check_id: cve-on-host`, add `match_source: nvd-banner`; keep `confidence: potential`; clean only `findings/f-vuln-[0-9]*.md` before writing. |
| `intel/freshness.py` | `DEFAULT_FEED_FILES` += `"msrc": "msrc/index.json"`, `"osv": "osv/manifest.json"`, `"endoflife": "eol/index.json"`. |
| `governance/crosswalk.py` | `load_catalogues` accepts `axoltek.control-catalog/1` and `/2`; `load_check_map()`; `validate_check_map()`; `resolve_control_id(framework, id)` follows `aliases`. |
| `discovery/environment_profile.py` | `linux: {detected, hostCount, pinnedCount}` + panel `"linux"`. |
| `distributed/scope_split.py` | `_INHERITED_FIELDS` += `"authorization"`, `"reporting"`. |
| `legal.py` | `DATA_ATTRIBUTIONS` dict (msrc, osv, endoflife and existing sources). |

### 2.25 GUI server endpoints (P3 unit G1, `tools/gui_server.py`, functions `g1_*`)

All routes use the existing `_guard()` (Host / Origin / `X-Axoltek-Token` + session cookie) and `resolve_eng_dir()`
(CQ-08). Replies carry `message_key` (CATALOG `gui.api.*` / `cred.*`) plus the English `message` / `error`.
"Busy" = an assessment run is RUNNING / STOPPING or a maintenance job holds `MAINT` (HTTP 409).
Every route below that contacts a target (`/api/ssh/keyscan`, `/api/cred/test`) or writes engagement state
(`/api/ssh/pin`, `/api/cred/authorization`, `/api/cred/permission`, `/api/frameworks/select`,
`/api/auditor-pack/build`) CLAIMS the same slot under `RUN_LOCK` (`g1_claim_slot` sets `MAINT["name"]`, released in
`finally`), so `/api/run-assessment` answers 409 while it works and a run can never start between a busy check and
the target contact / scope.json read-modify-write.
AUP-gated (428 until the current acceptable-use policy is accepted): every POST below and
`GET /api/ssh/keys` (`AUP_GATED_GET_PATHS`).

| Route | Body / query | Behaviour |
|---|---|---|
| `GET /api/ssh/keys` | - | `{keys:[{name, fingerprint, keyType}], agent:{running, keys, client}, client:{ok, version, message_key}, scanKey:{exists, name, fingerprint}}` from `ssh_exec.list_client_keys(~/.ssh)` / `agent_status()` / `client_status()`. Never a path or private-key byte. |
| `POST /api/ssh/keyscan` | `engagementDir, tier, hosts?[]` (<= 256 IPv4; default: inventory hosts with 22/tcp) | Refused when busy. `ssh_hostkeys.keyscan_hosts(..., environ={})` (gate preflight + per-host refusal). Before the scan, an UNSIGNED scope whose testing window is missing, empty or ended gets the same 7-day window `hydrate_scope_file` writes on every run (`g1_ensure_window`: now -> now+7d, zone-qualified, blackouts kept, scope.json backed up, logged); a signed scope or a not-yet-started window is never changed. Gate refusal: 403 `{refusal_code, error, message_key: gui.api.keyscan_refused}` (`gui.api.window_needed` for a signed scope whose window is not open). Success caches the scan document server-side (`G1_SSH_SCAN_CACHE`, token -> engagement + doc, 15 min TTL, max 32) and returns `{scanToken, expiresAt, results:[{host, keyType, sha256, status, pinned, keys:[{keyType, sha256}]}], refused}` (no key blobs). |
| `POST /api/ssh/pin` | `engagementDir, scanToken, approvals:[{host, keyType, sha256}], replace?` | Refused when busy. Token must be cached, fresh and bound to the same engagement (else 410 `cred.hostkey.scan_expired`). `ssh_hostkeys.save_pins(eng, approvals, cached_doc, approved_via="gui", allow_replace=replace is True)` (also checks the anchored persisted scan). Returns `{approved, refused, pinnedCount}`. |
| `POST /api/ssh/generate-key` | `confirm: true, scannerIp?, engagementDir?` | `ssh_exec.generate_scan_key(~/.ssh/axoltek_scan_ed25519)` (never overwrites; an existing key is returned with `created: false`). Returns the public key, fingerprint, `warning_key` and `authorizedKeysLine` (`authorized_keys_line(pub, scannerIp)`; the IP is detected with a UDP-connect route lookup when not given; `null` if unknown). |
| `POST /api/cred/test` | `engagementDir, platform: windows|linux, host, tier` + `credUser/credPass/credDomain` or `sshUser, sshKeyName|sshKeyPath, sshUseAgent, sshAgentPub` | Refused when busy. Windows: `remote_patch.test_windows_login(eng, ip, tier, creds)` (creds `{}` when incomplete, never the environment). Linux: `linux_ssh.test_linux_login(..., environ={})` with the key chosen by name from `~/.ssh` (see below). Returns only `{ok, reach_status, error_class, message_key, message, ip, run_id, refusal_code, probe}`. The window is opened first exactly as for `/api/ssh/keyscan` (`g1_ensure_window`); a signed scope whose window is not open answers `message_key: gui.api.window_needed`. A Linux `host` refusal caused by a missing host-key pin is reported as `refusal_code: host_unpinned` so the GUI can point to step 3. |
| `POST /api/cred/authorization` | `engagementDir, record, replaceExisting?` | Top-level fields whitelisted to 3.1.2; `schema` and `recorded_at` set by the server; `aup_text_version` defaults to the current AUP version. Any `validate_record_keys` problem other than `cred.auth.not_yet_valid` refuses (400, `problems:[{key, params, text}]`), so `REPLACE`, expired, delegated-without-ref etc. are never stored. Refused when busy, for a signed scope (`operator.pub`), or when a record exists and `replaceExisting` is not true. Writes `scope.json.authorization` atomically (backup kept); a legacy GUI attestation found there moves to `operatorAttestation`. Returns the masked `record_summary`. |
| `GET /api/cred/authorization` | `eng` | `{present, summary (masked), problems, valid, platforms:{windows|linux:{ready}}, signedScope}`. |
| `POST /api/cred/permission` | `engagementDir, credentialedScope` | Wizard step 1. Keys present in the request (`domain`, `linux`, `cloudTenants`) replace the saved ones after `sanitize_credentialed_scope`; others kept. Refused when busy or for a signed scope. |
| `POST /api/vuln-content/update` | `confirm: true, sources?[msrc|osv|eol], ecosystems?[], autoFromEngagement?, engagementDir?` | `/api/intel/update` pattern: one maintenance job (`MAINT`), never during a run, console log lines. Runs `python -m axoltek.intel.vuln_content_sync [--msrc] [--osv] [--eol] [--ecosystems a,b] [--auto-from <eng>]` with `cwd=tools/` (`run_maintenance_job(..., cwd=)`, new optional argument). |
| `POST /api/rematch` | `engagementDir, lang?` | Needs `scope.json`, no STOP flag, not busy. Maintenance job `pwsh -File tools/runner/run-engagement.ps1 -EngagementDir <eng> -RematchOnly -Lang <lang>` (offline steps 5-9, section 8). `lang` is checked against `axoltek.i18n.LANGUAGES` (unknown: `en`), so the rebuilt report keeps the GUI language (P6 fix; `run-engagement.ps1` gained `-Lang`, which `easy-run.ps1` also passes). |
| `GET /api/frameworks` | `eng?` | `{frameworks:[{key, title, version, counts:{total, scan, partial, no}, assessableMix:{scan, partial, no} (percent)}], selected, source}` from `gap_view.list_frameworks()` and `resolve_frameworks(scope, org profile)`. |
| `POST /api/frameworks/select` | `engagementDir, frameworks[]` | Every key must be a loaded catalogue key (else 400, a key is never a path); writes `scope.reporting.frameworks`. Refused when busy or for a signed scope. |
| `POST /api/auditor-pack/build` | `engagementDir, frameworks?, lang, sign?, passphrase?, includeEvidence?` | Validates frameworks and language; refused with 409 `gui.api.pack_no_results` when the engagement has neither `report/report-model.json` nor any stored check result (no empty pack); claims `MAINT`, `build_auditor_pack(eng, out=<eng>/report/auditor-pack-<UTC>.zip, ...)`. Signing uses the operator key from the per-user keys folder whose fingerprint matches `<eng>/operator.pub` (checked again after loading); when `operator.pub` exists and that key is missing, unreadable or does not match, the build is refused (`gui.api.pack_sign_key_missing`). Only an engagement WITHOUT `operator.pub` falls back to the only key there. No client-supplied key path. A build failure returns only the exception type (`params.reason`), never its text (local paths). |
| `GET /api/auditor-pack/download` | `eng, file` | `file` must match `auditor-pack-YYYYMMDDTHHMMSSZ.zip` and resolve directly inside `<eng>/report/` (no symlink); sent as an attachment. |
| `GET /api/vuln-content/status` | - | (P3 unit G2, `g2_*`) Wizard step 5 freshness line: `{checkedAt, sources:{msrc|osv|eol|nvd:{present, status, as_of, age_hours}, osv.ecosystems:{eco:{status, fetched_at, age_hours, records}}}}` from `vuln_content_sync.status()`. No network; the local cache path is never returned. |
| `GET /api/cred/results` | `eng` | (P3 unit G2) After-run "Credentialed results" panel: `{hosts:[{ip, platform: windows|linux, collector: winrm|ssh|ssh+sudo, reachStatus, errorClass, collectedAt}], count}` read from `assets/remote-patch-results.json` + `assets/software-inventory.json` (software-inventory wins per ip + platform; `not_contacted` reads as `not_attempted`; classes must match `^[a-z][a-z0-9_]{0,39}$`, else `error` / null; at most 512 rows). Never user names, host names, packages or command output. P6 addition: once a credentialed run has happened, inventory computers the run would consider but did not contact are listed too, with `reachStatus` `not_in_record` (the authorization record does not cover it) or `skipped_untrusted` (Linux: no trusted host-key pin); read-only, nothing is contacted. |

GUI wizard (P3 unit G2, the dashboard page in `tools/gui_server.py`): `#env-card` is the five-step "Look inside your
computers" stepper (Permission + authorization record form, sign-in details, server identity, optional sudo, review),
followed by the after-run results panel; the framework selector and the auditor-pack builder are in the deliverables
card. The authorization form computes `signed_document.sha256` in the browser (`crypto.subtle`, the file is never
uploaded) and links the template through the fixed `/legal/authorization-credentialed-access.md` entry of
`LEGAL_DOCS`. The sudo allow-list shown in step 4 is embedded at page render (`__CW_SUDO_JSON__`, from
`linux_commands.SUDO_ALLOWLIST` / `sudoers_snippet`). The Windows password and the signing passphrase are emptied from
the page as soon as a request is sent; the Linux path sends only a key name or the agent key name.

Run start (`/api/run-assessment` + `execute_runner_thread`): `sshUser`, `sshKeyName` / `sshKeyPath`, `sshUseAgent`,
`sshAgentPub`, `sshSudo` are validated in the handler (400 with `gui.api.ssh_*`) and popped by the worker. A key is
accepted only BY NAME from the keys `list_client_keys(~/.ssh)` lists (a full path only when it is that key); agent
mode passes the chosen key's `.pub` as `AXOLTEK_SSH_AGENT_PUB` (owner question from P2: answered yes). Inherited
`AXOLTEK_SSH_*` values are always removed from the child environment. `AXOLTEK_SSH_USER` + `AXOLTEK_SSH_KEY` (or
`AXOLTEK_SSH_AGENT=1` + `AXOLTEK_SSH_AGENT_PUB`) are set only for a Tier 2+ execute run whose hydrated scope has
`credentialedScope.linux.authorized === true`; `AXOLTEK_SSH_SUDO=1` only when sudo was ticked AND `sudoAllowed === true`.
All five are scrubbed in `finally`. `hydrate_scope_file` rebuilds `credentialedScope` with
`sanitize_credentialed_scope` (domain / linux `authorized` strict `=== true`; linux `sudoAllowed` strict) and copies
`authorization` and `reporting` from the saved scope unchanged (section 10 item 12); a signed scope is never
rewritten (existing rule). `GET /api/environment-profile` adds `credentialedScope` (sanitized) and `linuxCandidates`.

---

## 3. Schemas

All JSON files are UTF-8, written atomically (temp file + `os.replace`). Every top-level document carries
`schema`. Readers ignore unknown keys and treat missing optional keys as absent, never as a failure value.

### 3.1 `scope.json` additions

#### 3.1.1 `credentialedScope.linux`

```json
"credentialedScope": {
  "domain": {"name": "corp.example.internal", "authorized": true},
  "linux":  {"authorized": true, "sudoAllowed": false},
  "cloudTenants": [{"provider": "aws"}]
}
```

- `linux.authorized` and `linux.sudoAllowed` are strict booleans (`is True`); any other value means false.
- No secrets, user names, key paths or pins ever go into `scope.json`. (Exception by design: a distributed
  collector slice carries `distributedCollector.sshPinsSha256`, the sha256 of its distributed pin file, so the
  signature over the slice also covers its pins; see section 10 item 1.)

#### 3.1.2 `authorization` record [OD-12]

```json
"authorization": {
  "schema": "axoltek.authorization/1",
  "authorizer": {"name": "A. Example", "role": "IT Manager", "organisation": "Example Ltd", "contact": "it@example.invalid"},
  "authority_basis": "owner",
  "delegation_ref": null,
  "signed_document": {"ref": "RoE-2026-014", "sha256": "<64 lowercase hex>", "date": "2026-11-20"},
  "valid_from": "2026-11-21T09:00:00+13:00",
  "valid_to": "2026-12-05T17:00:00+13:00",
  "credentialed": {
    "windows": {"hosts": ["10.0.10.5"], "cidrs": ["10.0.20.0/24"], "account_label": "svc-axoltek-read", "method": "winrm-https"},
    "linux":   {"hosts": [], "cidrs": ["10.0.30.0/24"], "account_label": "axoltek-scan", "method": "ssh-agent"}
  },
  "third_party_systems": [
    {"system": "Hosted ERP", "owner": "Vendor Example", "hosts": ["10.0.30.9"], "cidrs": [], "consent_ref": "VEND-CONSENT-7"}
  ],
  "aup_text_version": "2026-11",
  "recorded_by": "operator-1",
  "recorded_at": "2026-11-20T15:02:11+13:00"
}
```

Validation (`authorization.validate_record`), all must hold:

| Rule | Detail |
|---|---|
| present | `scope.authorization` is a dict |
| no placeholder | no string anywhere in the record contains the case-sensitive token `REPLACE` |
| authorizer | `name`, `role`, `organisation` non-empty strings (`contact` optional) |
| basis | `authority_basis` in `owner`, `delegated`; `delegated` requires non-empty `delegation_ref` |
| document | `signed_document.ref` non-empty; `sha256` matches `^[0-9a-f]{64}$`; `date` is `YYYY-MM-DD` |
| validity | `valid_from`, `valid_to` zone-qualified instants (same `_INSTANT_RE` as the window), `valid_from < valid_to`, `valid_from <= now < valid_to` |
| platform | `credentialed.<platform>` dict with at least one entry in `hosts` (IPv4 literals) or `cidrs`; `method` in the platform's method list (linux: `ssh-key`, `ssh-agent` only) |
| third parties | each item has `system`, `owner`; a host covered by an item with empty `consent_ref` is refused |
| AUP | `aup_text_version`, `recorded_by`, `recorded_at` non-empty |

`target_covered(record, platform, ip)`: ip equals an entry of `hosts` or lies inside a `cidrs` entry. This is
in addition to (never instead of) `ip_in_scope`. The record's `authorizer` fields are personal data: shown
masked in reports and the pack (role + organisation only by default).

Fill-in template for the signed document that `signed_document` points to:
`docs/templates/authorization-credentialed-access.md` (authorizer, authority basis + delegation reference, validity,
Windows / Linux hosts, ranges and methods, third-party systems and consent, AUP version, sudo opt-in, and how to
compute the SHA-256 for `signed_document.sha256`).

#### 3.1.3 `reporting.frameworks` and CDE tagging

```json
"reporting": {
  "frameworks": ["ISO-27001-2022", "PCI-DSS-4.0.1", "NZ-Privacy-Act-2020"],
  "cde": {"hosts": ["10.0.40.10"], "cidrs": ["10.0.40.0/27"]}
}
```

- `frameworks`: keys from the list in 7.4. Unknown keys are dropped with a warning.
- **CDE tags (deviation from design-C):** design-C proposed `inScopeHosts[].tags: ["cde"]`. `inScopeHosts` is read as a
  list of strings by 19 existing readers (Invoke-SafeScan, Test-Scope, the broker, `_ip_in_scope`, ...), so objects
  there would break scope enforcement. CDE tagging therefore lives in `reporting.cde` (`hosts` IPv4 literals,
  `cidrs`). A CDE host must also be in scope to count. `inScopeHosts` stays a list of strings.
- **Regulator variant selection (unit C5, addition):** `scope.organizationProfile` is free text in every preset, so
  the regulator variant reads optional `reporting.jurisdictions` (list; `reporting.jurisdiction` string also read;
  codes `NZ`, `EU`, `MX`, `AU`, `US`, a few full-name aliases) and `reporting.sectors` (`health`, `payment-cards`).
  NZ -> `NZ-Privacy-Act-2020`, `NZISM-NZPA`, `NZ-PSR`; EU -> `GDPR`; MX -> `MX-LFPDPPP-2025`; AU ->
  `ASD-Essential-Eight`; US + health -> `HIPAA-Security`; payment cards (sector or a non-empty `reporting.cde`) ->
  `PCI-DSS-4.0.1`; then the report's own `selected_frameworks`. Unknown values are ignored; keys are matched against
  the loaded gap-view catalogues only (`report/renderer.regulator_frameworks`). `render --frameworks` keys are
  validated the same way (`report/renderer.validate_frameworks`; an unknown key is an error, exit 2). Variants now
  include `auditor` (`report/variant-auditor.html`, the HTML front page for the pack; `renderer.parse_report_variants`).

### 3.2 `assets/software-inventory.json`

```json
{"schema": "axoltek.software-inventory/1", "generated_at": "2026-11-28T03:00:00Z", "hosts": [
  {"ip": "10.0.30.5", "hostname": "web01", "collector": "ssh", "run_id": "20261128T030000Z-a1b2c3",
   "collected_at": "2026-11-28T03:01:12Z", "reach_status": "ok",
   "os": {"family": "linux", "id": "debian", "version_id": "12", "codename": "bookworm",
          "osv_ecosystem": "Debian:12", "pkg_format": "dpkg", "kernel_running": "6.1.0-18-amd64",
          "win": null},
   "packages": [{"name": "openssl", "source_name": "openssl", "version": "3.0.11-1~deb12u2", "source_version": "3.0.11-1~deb12u2",
                 "arch": "amd64", "epoch": null, "release": null, "origin": "dpkg", "publisher": null}],
   "hotfixes": [],
   "rejected": 0, "truncated": false, "error": null},
  {"ip": "10.0.10.5", "hostname": "ws05", "collector": "winrm", "run_id": "20261128T025000Z-d4e5f6",
   "collected_at": "2026-11-28T02:51:40Z", "reach_status": "ok",
   "os": {"family": "windows", "id": "windows", "version_id": "10.0.22631", "codename": null, "osv_ecosystem": null,
          "pkg_format": "msi", "kernel_running": null,
          "win": {"product_name": "Windows 10 Enterprise", "product_family": "Windows 11", "display_version": "23H2",
                  "current_build": 22631, "ubr": 4460, "edition_id": "Enterprise", "installation_type": "Client",
                  "arch": "x64", "is_dc": false}},
   "packages": [{"name": "7-Zip 23.01 (x64)", "source_name": null, "version": "23.01", "source_version": null,
                 "arch": null, "epoch": null, "release": null, "origin": "hklm64", "publisher": "Igor Pavlov"}],
   "hotfixes": ["KB5044285"], "rejected": 0, "truncated": false, "error": null}]}
```

- `collector`: `winrm` | `ssh` | `ssh+sudo`. `origin` is required: `dpkg | rpm | apk | hklm64 | hklm32 | hkcu`.
- Caps: 5,000 packages per host (Windows 3,000); `name` <= 128 chars, `version` <= 64; values must pass
  `sanitize_value` or the package is dropped and counted in `rejected`; hotfixes `^KB\d{6,8}$`, cap 500.
- A host that could not be reached still gets an entry with `reach_status` != `ok`, empty `packages`, `error` = error class.

### 3.3 `assets/remote-patch-results.json`

```json
{"schema": "axoltek.remote-patch-results/1", "generated_at": "...", "hosts": [
  {"ip": "10.0.10.5", "collector": "winrm", "run_id": "...", "collected_at": "...", "reach_status": "ok",
   "osCaption": "Microsoft Windows 11 Enterprise", "osVersion": "10.0.22631", "osBuild": "22631",
   "hotfixCount": 41, "lastHotfix": "KB5044285", "lastInstalledOn": "2026-11-14", "pendingUpdates": 2,
   "error": null}]}
```
Bounded: string fields <= 200 chars after `_one_line`; integers clamped to 0..100000.

### 3.4 `assets/host-config.json`

```json
{"schema": "axoltek.host-config/1", "generated_at": "...", "hosts": [
  {"ip": "10.0.10.5", "collector": "winrm", "run_id": "...", "collected_at": "...", "sudo_used": false,
   "facts": {"os.family": "windows", "defender.realtime": true, "smb1.serverEnabled": false},
   "not_collected": ["bitlocker.osVolumeProtected"]}]}
```

`facts` is a flat dict keyed by the exact names below. A missing key means "not evaluated", never "fail".
(A2 implementation) WinRM host entries also carry `reach_status` and `error` (error class or null); an
unreachable host has `facts: {}`. Windows "value absent" rules: `llmnr.disabled`, `ps.*` logging, `ps.v2Present`
absent = false; `laps.mode` absent = `none`; `lsa.lmCompatibilityLevel` absent = 3; `updates.autoEnabled` absent
= true; `wdigest.useLogonCredential` absent = false on build >= 9600; `lsa.runAsPPL` absent = false only below
build 22621 (newer builds can enable LSA protection without the value: missing); `smb1.serverEnabled`,
`smb.serverSigningRequired`, `uac.enabled`, `rdp.*` absent = missing. Config output without the probe's two
always-present booleans is treated as not evaluated (only `os.family`).
`not_collected` lists keys the collector tried and could not read. Collectors MUST NOT emit keys outside these
tables; `hardening_rules.validate_rules` rejects rules referencing unknown keys. Adding a key = update this section.

#### 3.4.1 Common keys (both platforms)

| Key | Type | Source |
|---|---|---|
| `os.family` | `"windows"` \| `"linux"` | inventory |
| `updates.rebootRequired` | bool | Windows: `...\WindowsUpdate\Auto Update\RebootRequired` key exists; Linux: `/var/run/reboot-required` or `/run/reboot-required` exists (Debian/Ubuntu only, else missing) |
| `updates.autoEnabled` | bool | Windows: not `NoAutoUpdate=1` policy; Linux: `APT::Periodic::Unattended-Upgrade "1"` or `dnf-automatic.timer` enabled |

#### 3.4.2 Windows keys (collector `winrm`, probes `inventory` + `config`)

| Key | Type | Source / meaning |
|---|---|---|
| `os.installation_type` | `"Client"` \| `"Server"` \| `"Server Core"` | CurrentVersion InstallationType |
| `os.is_dc` | bool | `Win32_ComputerSystem.DomainRole >= 4` |
| `os.build` | int | CurrentBuild |
| `os.ubr` | int | UBR |
| `defender.realtime` | bool | Get-MpComputerStatus RealTimeProtectionEnabled |
| `defender.sigAgeDays` | int | AntivirusSignatureAge |
| `defender.tamperProtected` | bool | IsTamperProtected |
| `defender.serviceEnabled` | bool | AMServiceEnabled |
| `defender.asrBlockRuleCount` | int | count of AttackSurfaceReductionRules_Actions == 1 |
| `bitlocker.osVolumeProtected` | bool | Win32_EncryptableVolume ProtectionStatus of the OS drive == 1 |
| `smb1.serverEnabled` | bool | LanmanServer\Parameters SMB1 != 0 (absent = enabled on old builds: report missing) |
| `smb1.clientEnabled` | bool | `Services\mrxsmb10` Start != 4 |
| `smb.serverSigningRequired` | bool | LanmanServer\Parameters RequireSecuritySignature == 1 |
| `llmnr.disabled` | bool | Policies DNSClient EnableMulticast == 0 |
| `firewall.domain.enabled` | bool | Get-NetFirewallProfile Domain Enabled |
| `firewall.private.enabled` | bool | Private Enabled |
| `firewall.public.enabled` | bool | Public Enabled |
| `firewall.domain.inboundBlock` | bool | DefaultInboundAction == Block (NotConfigured counts as Block, OS default) |
| `firewall.private.inboundBlock` | bool | same |
| `firewall.public.inboundBlock` | bool | same |
| `laps.mode` | `"windows"` \| `"legacy"` \| `"none"` | Windows LAPS BackupDirectory set / AdmPwdEnabled == 1 / neither |
| `rdp.enabled` | bool | fDenyTSConnections == 0 |
| `rdp.nla` | bool | RDP-Tcp UserAuthentication == 1 |
| `ps.scriptBlockLogging` | bool | ScriptBlockLogging EnableScriptBlockLogging == 1 |
| `ps.moduleLogging` | bool | ModuleLogging EnableModuleLogging == 1 |
| `ps.transcription` | bool | Transcription EnableTranscripting == 1 |
| `ps.v2Present` | bool | PowerShell\1\PowerShellEngine PowerShellVersion starts with "2" |
| `localAdmins.count` | int | members of S-1-5-32-544 (skipped on DCs: key missing) |
| `localAdmins.nonDefaultCount` | int | members excluding RID-500 and Domain Admins |
| `localAdmins.nonDefault` | list[str] | names, cap 100. **Personal data**: masked in reports and the pack |
| `lsa.runAsPPL` | bool | Control\Lsa RunAsPPL in (1, 2) |
| `lsa.lmCompatibilityLevel` | int | Control\Lsa LmCompatibilityLevel (absent = 3) |
| `wdigest.useLogonCredential` | bool | WDigest UseLogonCredential == 1 |
| `uac.enabled` | bool | Policies\System EnableLUA == 1 |
| `spooler.running` | bool | Get-Service Spooler Status == Running |
| `time.serviceRunning` | bool | Get-Service W32Time Status == Running |
| `eventlog.securityMaxSizeKB` | int | Services\EventLog\Security MaxSize / 1024 |

#### 3.4.3 Linux keys (collector `ssh` / `ssh+sudo`)

| Key | Type | Source / meaning |
|---|---|---|
| `os.id` | str | os-release ID |
| `os.version_id` | str | os-release VERSION_ID |
| `kernel.running` | str | `uname -r` part of `os.kernel` |
| `kernel.rebootPending` | bool | newest installed kernel package version > running kernel's package version |
| `kernel.aslr` | int | `/proc/sys/kernel/randomize_va_space` |
| `net.ipForward` | bool | `/proc/sys/net/ipv4/ip_forward` == 1 |
| `net.listenerCount` | int | `ss -tulnH` lines |
| `net.legacyServicesListening` | list[str] | of `telnet(23/tcp)`, `ftp(21/tcp)`, `rexec(512/tcp)`, `rlogin(513/tcp)`, `rsh(514/tcp)`, `tftp(69/udp)` seen listening |
| `ssh.effectiveSource` | `"sshd-T"` \| `"config-files"` | `sshd -T` (sudo) or parsed files |
| `ssh.permitRootLogin` | str | `yes` \| `no` \| `prohibit-password` \| `forced-commands-only` (`without-password` normalised to `prohibit-password`) |
| `ssh.passwordAuthentication` | bool | |
| `ssh.permitEmptyPasswords` | bool | |
| `ssh.x11Forwarding` | bool | |
| `ssh.maxAuthTries` | int | |
| `fw.active` | `"nftables"` \| `"iptables"` \| `"ufw"` \| `"firewalld"` \| `"none"` \| `"unknown"` | non-sudo: `systemctl is-active` of ufw/firewalld/nftables; sudo: ruleset non-empty |
| `fw.ruleCount` | int | sudo only (`nft list ruleset` / `iptables-save` rule lines) |
| `accounts.uid0Count` | int | `getent passwd` entries with uid 0 |
| `accounts.uid0NonRoot` | list[str] | names other than `root` with uid 0 (personal data: masked) |
| `accounts.adminGroupCount` | int | members of `sudo` + `wheel` + `admin` |
| `perms.shadowMode` | str | octal mode of `/etc/shadow`, e.g. `"640"` |
| `perms.shadowWorldReadable` | bool | other-read bit set on `/etc/shadow` |
| `perms.passwdWorldWritable` | bool | other-write bit on `/etc/passwd` |
| `perms.sshdConfigWorldWritable` | bool | other-write bit on `/etc/ssh/sshd_config` |
| `mac.mode` | `"selinux-enforcing"` \| `"selinux-permissive"` \| `"selinux-disabled"` \| `"apparmor"` \| `"none"` \| `"unknown"` | |
| `mac.enabled` | bool | `selinux-enforcing` or `apparmor` |
| `audit.auditdActive` | bool | `systemctl is-active auditd` |
| `audit.ruleCount` | int | sudo only, `auditctl -l` lines (excluding "No rules") |
| `time.synchronized` | bool | `timedatectl show -p NTPSynchronized --value` == yes |

### 3.5 `credentialed/ssh-host-keys.json` (engagement folder)

```json
{"schema": "axoltek.ssh-pins/1", "pins": [
  {"host": "10.0.30.5", "keyType": "ssh-ed25519", "key": "AAAAC3NzaC1lZDI1NTE5AAAA...", "sha256": "SHA256:...",
   "approvedAt": "2026-11-28T02:40:00Z", "approvedVia": "gui", "scanToken": "<token>", "replaces": null}]}
```

- One pin per host. `replaces` holds the previous `{"keyType", "sha256"}` when a CHANGED key was explicitly replaced.
- Every save: `approve_pins` writes the live file, writes an immutable snapshot
  `evidence/credentialed/pins/ssh-host-keys-<seq:04d>.json` with identical bytes, and anchors the snapshot
  (kind `ssh_hostkey_pins`). Integrity check: sha256(live file) == sha256 of the latest `ssh_hostkey_pins` entry.
- Keyscan result file `evidence/credentialed/keyscan/<scan_token>.json`:
  `{"schema": "axoltek.ssh-keyscan/1", "scan_token", "created_at", "expires_at", "results": [{"host", "keys": [{"keyType", "key", "sha256"}], "status"}]}`.
  `scan_token` = `secrets.token_urlsafe(16)` restricted to `[A-Za-z0-9_-]`.

### 3.6 `assets/host-vuln-status.json`

```json
{"schema": "axoltek.host-vuln-status/1", "generated_at": "...",
 "content_as_of": {"msrc": "2026-11-27T22:00:00Z", "osv:Debian:12": "2026-11-27T21:10:00Z", "nvd": "..."},
 "hosts": [{"ip": "10.0.30.5", "collector": "ssh", "evaluated_sources": ["osv:Debian:12"],
   "source_notes": {"osv:Debian:12": null},
   "cves": {"CVE-2024-6387": {"status": "patched", "authoritative": true, "source": "osv:Debian:12",
       "package": "openssh", "installed": "1:9.2p1-2+deb12u3", "fixed": "1:9.2p1-2+deb12u3",
       "advisory": "DSA-5724-1", "origin": "dpkg", "kb": null}}}]}
```

- `status`: `vulnerable` | `patched` | `not_installed` | `no_data` | `unknown`.
- `source`: `msrc` | `osv:<Ecosystem>` | `nvd-credentialed`.
- `origin`: `dpkg | rpm | apk | hklm64 | hklm32 | hkcu | msrc-build | msrc-hotfix`.
- `authoritative` is `true` only for: OSV range decisions on `dpkg|rpm|apk` origins; MSRC `fixedBuild` comparison
  (`msrc-build`) or KB/superseding-KB present in hotfixes (`msrc-hotfix`); NVD on Windows apps when the
  `windows-software-cpe.json` mapping is `exact` and origin is `hklm64|hklm32`. Everything else `false`.
- `source_notes[source]` carries a CATALOG key when a source could not be evaluated (e.g. `vulndata.osv_missing`).
- Cap: 20,000 CVE entries per host (excess dropped, counted in `"truncated_cves": n`).

### 3.7 `evidence/credentialed/<run_id>/commands.jsonl`

One line per remote command or WinRM probe:

```json
{"schema": "axoltek.credentialed-command/1", "ts": "2026-11-28T03:01:02Z", "run_id": "20261128T030000Z-a1b2c3",
 "collector": "ssh", "host": "10.0.30.5", "command_id": "pkg.dpkg", "command": "<fixed allow-list text>",
 "sudo": false, "exit": 0, "duration_ms": 812, "stdout_bytes": 183402, "stdout_sha256": "<hex>",
 "truncated": false, "error_class": null, "stderr_excerpt": null, "output_file": "10_0_30_5/pkg.dpkg.txt"}
```

- WinRM probes: `command_id` = `winrm.<probe_id>`, `command` = `"probe:<probe_id> sha256:<probe_sha256>"`; the
  script text is stored once per run at `probes/<probe_id>.ps1`.
- Layout: `evidence/credentialed/<run_id>/{commands.jsonl, authorization-record.json, known_hosts (linux), probes/, <host_dir>/<command_id>.txt}`.
- Never logged: passwords, key paths, agent socket paths, environment contents, raw stderr beyond 200 chars.
- Evidence output cap (`collector_evidence.output_cap`): 8 MiB (`OUTPUT_CAP_PACKAGES`) for `pkg.*` and for
  `winrm.inventory` (a large Uninstall-key inventory is ~1 MB for ~3000 apps and must stay parseable JSON; the WinRM
  stdout cap is already 8 MiB); 512 KiB (`OUTPUT_CAP_DEFAULT`) for every other command or probe.

### 3.8 `evidence/check-results.jsonl`

```json
{"schema": "axoltek.check-result/1", "check_id": "AXH-WIN-004", "run_id": "20261128T031500Z-0f1e2d",
 "ts": "2026-11-28T03:15:02Z", "collector": "hardening_rules", "collector_version": "1.0.0",
 "result": "fail", "targets_total": 12, "targets_ok": 12,
 "passed_asset_keys": [], "failed_asset_keys": ["rule:AXH-WIN-004"],
 "evidence_rel_paths": ["assets/host-config.json"], "note": ""}
```

Result semantics: `pass` = ran on >= 1 target and found no issue on any; `fail` = issue on >= 1 target;
`error` = could not run on any target; `skipped` = gated or no input (e.g. no credentialed data, feed missing);
`n/a` = not applicable to any target. `targets_ok` = targets where the check actually evaluated.
Caps: `passed_asset_keys` / `failed_asset_keys` <= 5,000 each; `note` <= 200 chars (a CATALOG key or plain English).
Live file is append-only and not anchored itself; each collector run is sealed into
`evidence/check-results/<run_id>__<collector>.jsonl` and anchored (kind `check_results`).

Writers and their check ids: `remote_patch` (`credentialed-os-patch-age`, `credentialed-pending-updates`,
`credentialed-inventory`), `linux_ssh` (`credentialed-inventory`), `host_vuln_match` (`cve-on-host`),
`eol` (`credentialed-eol`), `hardening_rules` (each rule id). Existing collectors may adopt it later; until a
collector writes records, controls mapped only to its checks show `coverage_unknown`.

### 3.9 Hardening rule file (`data/hardening/windows.json`, `data/hardening/linux.json`)

```json
{"schema": "axoltek.hardening-rules/1", "license": "Apache-2.0",
 "provenance": "Original Axoltek check logic and wording. External IDs are cross-references only; no benchmark text is reproduced.",
 "platform": "windows",
 "rules": [{
   "id": "AXH-WIN-004", "platform": "windows", "severity": "High",
   "title": "Legacy SMBv1 file sharing is switched on",
   "what": "...", "why": "...", "fix": "...", "verify": "...",
   "test": {"fact": "smb1.serverEnabled", "op": "is_true"},
   "applies": {"fact": "os.installation_type", "op": "in", "value": ["Client", "Server", "Server Core"]},
   "refs": {"cis": [{"benchmark": "CIS Microsoft Windows 11 Enterprise Benchmark", "version": "x.y.z", "id": "18.4.1"}],
            "msBaseline": [{"baseline": "Windows 11 Security Baseline", "setting_id": "SMB1"}],
            "verified": false},
   "controls_hint": ["ISO-27001-2022:A.8.20"]}]}
```

- `test` / `applies`: a single condition `{"fact", "op", "value"?}` or `{"all": [conditions]}` / `{"any": [conditions]}`
  (one level, no nesting). `value` omitted for `is_true`, `is_false`, `exists`, `missing`. `count_gt` applies to list facts.
- Evaluation: `applies` false -> `not_applicable`; any referenced test fact missing -> `not_evaluated` (no finding);
  test true -> `fail`; else `pass`.
- Several host-config entries for one ip (one per collector, possibly stale): the entry with the newest `collected_at`
  that evaluated the rule decides; "worst status wins" only breaks ties between equal timestamps.
- Check result: when a rule passes on every evaluated host but >= 1 platform host was `not_evaluated`, `result` is
  `pass`, `targets_ok` counts evaluated hosts only, and `rule:<id>` is omitted from `passed_asset_keys` (note
  `harden.note_partial`) so the lifecycle does not close an earlier finding.
- A platform with no host-config entry in the run: each of its rules records `skipped` (`harden.note_no_platform_hosts`)
  and its earlier `F-HARDEN` findings are carried over (renumbered), never deleted.
- Missing/invalid rule files, zero loaded rules, or a malformed `run_id`: `load_rules` / `write_hardening_findings` raise
  `ValueError` before anything is written or deleted (the GUI re-check step then shows as failed).
- Finding `evidence` (section 4.4 for this collector): every contributing `assets/**/host-config.json` with
  `sha256:<hex>`, the run id, and the full failing-host list.
- `title`, `what`, `why`, `fix`, `verify`: own words, English, <= 400 chars each (`title` <= 90). They are rule data,
  rendered like finding text (section 9.1).
- Optional `i18n` (owner Q10, P3): `{locale: {title?, what?, why?, fix?, verify?}}` for the 9 locales, same length
  and one-line rules as the English fields (`hardening_rules._i18n_problems`; unknown locale or field = invalid rule
  file). English stays canonical and is the fallback; shipped rules leave it absent until P4.
- `refs.cis[*]` keys exactly `benchmark`, `version`, `id`; `id` matches `^\d+(\.\d+){0,6}$`. `refs.msBaseline[*]` keys
  exactly `baseline`, `setting_id`. `refs.verified` is `false` for every shipped rule [OD-2]; the report marks unverified refs.
- `controls_hint` is documentation only; the authoritative mapping is `data/check-control-map.json`.

Initial rule set (ids are fixed; adding rules takes the next free number; ids are never reused):

| Id | Severity | Test (fact, op) | Applies |
|---|---|---|---|
| AXH-WIN-001 | High | `defender.realtime` is_false | all |
| AXH-WIN-002 | Medium | `defender.sigAgeDays` gt 7 | all |
| AXH-WIN-003 | Medium | `defender.tamperProtected` is_false | all |
| AXH-WIN-004 | High | `smb1.serverEnabled` is_true | all |
| AXH-WIN-005 | Medium | `bitlocker.osVolumeProtected` is_false | `os.installation_type` eq Client |
| AXH-WIN-006 | Medium | `llmnr.disabled` is_false | all |
| AXH-WIN-007 | High | any of `firewall.{domain,private,public}.enabled` is_false | all |
| AXH-WIN-008 | Medium | any of `firewall.{domain,private,public}.inboundBlock` is_false | all |
| AXH-WIN-009 | Medium | `laps.mode` eq none | `os.is_dc` is_false |
| AXH-WIN-010 | High | all: `rdp.enabled` is_true, `rdp.nla` is_false | all |
| AXH-WIN-011 | Low | `ps.scriptBlockLogging` is_false | all |
| AXH-WIN-012 | Medium | `ps.v2Present` is_true | all |
| AXH-WIN-013 | Medium | `localAdmins.nonDefaultCount` gt 2 | `os.is_dc` is_false |
| AXH-WIN-014 | High | `wdigest.useLogonCredential` is_true | all |
| AXH-WIN-015 | Medium | `lsa.runAsPPL` is_false | all |
| AXH-WIN-016 | Medium | `lsa.lmCompatibilityLevel` lt 5 | all |
| AXH-WIN-017 | Medium | `smb.serverSigningRequired` is_false | `os.installation_type` in [Server, Server Core] |
| AXH-WIN-018 | High | `spooler.running` is_true | `os.is_dc` is_true |
| AXH-WIN-019 | High | `uac.enabled` is_false | all |
| AXH-WIN-020 | Low | `updates.rebootRequired` is_true | all |
| AXH-WIN-021 | Low | `eventlog.securityMaxSizeKB` lt 196608 | all |
| AXH-LNX-001 | High | `ssh.permitRootLogin` eq yes | all |
| AXH-LNX-002 | Medium | `ssh.passwordAuthentication` is_true | all |
| AXH-LNX-003 | Critical | `ssh.permitEmptyPasswords` is_true | all |
| AXH-LNX-004 | Medium | `fw.active` eq none | all |
| AXH-LNX-005 | Low | `updates.autoEnabled` is_false | all |
| AXH-LNX-006 | Low | `updates.rebootRequired` is_true | all |
| AXH-LNX-007 | Medium | `kernel.rebootPending` is_true | all |
| AXH-LNX-008 | High | `accounts.uid0Count` gt 1 | all |
| AXH-LNX-009 | Critical | `perms.shadowWorldReadable` is_true | all |
| AXH-LNX-010 | Low | `mac.enabled` is_false | all |
| AXH-LNX-011 | Low | `audit.auditdActive` is_false | all |
| AXH-LNX-012 | Low | `net.ipForward` is_true | all |
| AXH-LNX-013 | Medium | `kernel.aslr` lt 2 | all |
| AXH-LNX-014 | High | `net.legacyServicesListening` count_gt 0 | all |
| AXH-LNX-015 | Low | `time.synchronized` is_false | all |
| AXH-LNX-016 | Critical | any: `perms.passwdWorldWritable` is_true, `perms.sshdConfigWorldWritable` is_true | all |

### 3.10 Feed caches and index formats (`data/intel-cache/`, runtime only) [OD-5]

`.gitignore`, `Export-PublicRelease.ps1`, `build-windows.ps1`, `build-deb.sh`, `build-pkg.sh` exclude
`data/intel-cache/msrc/`, `data/intel-cache/osv/`, `data/intel-cache/eol/` exactly as they exclude `nvd/`.
`data/intel-cache/manifest.json` gets metadata-only entries `msrc`, `osv`, `endoflife`
(`license`, `attribution`, `terms_url`, `redistribution: "runtime-only"`, `seed: "none"`, `fetched_at`, `snapshot_sha256`).
Every other source in `manifest.json` also carries `terms_url`, `redistribution` (`runtime-only|permitted`) and
`seed` (`synthetic|real|none`); `runtime-only` implies `seed` `synthetic|none` (`test_intel_manifest_licences.py`).

**MSRC** `msrc/index.json`:
```json
{"schema": "axoltek.msrc-index/1", "built": "...", "months": ["2026-Nov", "2026-Oct"],
 "products": {"12345": "Windows 11 Version 23H2 for x64-based Systems"},
 "cves": {"CVE-2026-1234": {"title": "...", "severity": "Critical", "cvss": 8.8, "exploited": true,
    "fixes": [{"pid": "12345", "kb": "5044285", "fixedBuild": "10.0.22631.4460", "supersedes": "5043076", "month": "2026-Nov"}]}}}
```
Raw CVRF documents are not kept after the index is built (only `msrc/raw-sha256.json`: `{id: sha256}`).

**OSV** `osv/manifest.json` and `osv/<slug>.index.json`:
```json
{"schema": "axoltek.osv-manifest/1", "ecosystems": {"Debian:12": {"file": "debian-12.index.json", "fetched_at": "...",
  "zip_sha256": "...", "records": 1234}}}
```
```json
{"schema": "axoltek.osv-index/1", "ecosystem": "Debian:12", "built": "...", "packages": {
  "openssh": [{"id": "DSA-5724-1", "cves": ["CVE-2024-6387"], "severity": "High", "cvss": 8.1,
     "ranges": [{"introduced": "0", "fixed": "1:9.2p1-2+deb12u3"}], "versions": [], "last_affected": null}]}}
```
Keyed by source package (Debian/Ubuntu), origin (Alpine), and for RPM both NAME and SRPM-derived name.
CVE ids collected from `id`, `aliases`, `upstream`, `related` matching `^CVE-\d{4}-\d{4,}$`.
Downloaded zips are deleted after indexing (only `zip_sha256` kept).

**endoflife.date** `eol/index.json`:
```json
{"schema": "axoltek.eol-index/1", "built": "...", "products": {
  "windows": [{"cycle": "11-23h2-e", "eol": "2026-11-10", "support": "...", "extendedSupport": null, "lts": false, "latest": "..."}]}}
```
`eol` is a date string or boolean. Fetch the full fixed slug list from `data/vuln-match/eol-map.json`
(never only the slugs found on hosts, which would disclose the client's stack).

**Shipped mapping data** (own work, Apache-2.0): `data/vuln-match/msrc-windows-products.json`,
`data/vuln-match/cpe-to-distro-packages.json`, `data/vuln-match/windows-software-cpe.json`
(entries `{"match": {"display_name_re", "publisher_re"}, "vendor", "product", "version_normaliser", "exact": bool}`),
`data/vuln-match/eol-map.json`. `REUSE.toml` default Apache-2.0 covers `data/**`.

### 3.11 `axoltek.control-catalog/2` (`data/controls/*.json`)

```json
{"schema": "axoltek.control-catalog/2", "framework": "PCI-DSS-4.0.1", "title": "PCI DSS", "version": "4.0.1",
 "edition_date": "2024-06", "source": "https://www.pcisecuritystandards.org/", "jurisdiction": null,
 "alignment_note": "Alignment indicator, not certification. ...",
 "attribution": "PCI DSS is a standard of PCI Security Standards Council, LLC. No endorsement.",
 "licence_note": "IDs and own-words titles only; no requirement text, testing procedures or guidance reproduced.",
 "title_policy": "own-words-paraphrase",
 "completeness": {"scope": "12 principal requirements, 63 sub-requirements, scan-relevant defined requirements", "expected_count": null},
 "allow_hub_inheritance": false,
 "verify_items": ["Not an ASV scan.", "Not a QSA assessment, ROC or SAQ."],
 "last_reviewed": "2026-11-28", "reviewed_by": "maintainer",
 "controls": [{"id": "6.3.3", "title": "Security patches installed promptly", "group": "6", "parent": "6.3",
   "level": 3, "kind": "requirement", "nature": "technical", "assessable": "scan",
   "assess_note": "...", "hub_refs": ["ID.RA-01", "PR.PS-02"], "evidence_hint": ["scan", "config"],
   "aliases": [], "confidence": "medium", "ref_status": "verify", "cde_conditional": false,
   "article_ref": null, "legacy_refs": [], "iso27002_ref": null}]}
```

- Required per control: `id`, `title` (<= 90 chars, own words, no "shall/should/must", no trailing full stop),
  `nature` (`technical | organisational | people | physical | legal-process`), `assessable` (`scan | partial | no`),
  `hub_refs` (CSF 2.0 ids, may be empty only for `assessable: "no"`), `kind`
  (`control | clause | requirement | principle | article`). Others optional with the defaults shown.
- `confidence`: `high | medium | low | unverified` (`unverified` kept for the legacy AI catalogues; gap-view
  consumers must accept it). `allow_hub_inheritance` must be a JSON boolean (the loader rejects anything else).
- Honesty: `assessable: "no"` controls can never be `gap_observed` or `no_gap_observed` (section 7).
- v1 files keep loading; missing v2 fields default to `nature: "technical"`, `assessable: "partial"`, `kind: "control"`,
  `ref_status: "verified"`, `allow_hub_inheritance: true`.
- ID conventions: ISO `A.5.1`..`A.8.34`, clauses `4.1`..`10.2`; SOC 2 `CC1.1`, `A1.1`, `C1.1`, `PI1.1`, `P1.1`;
  PCI `1`..`12`, `1.1`, `1.2.1`; NZ Privacy Act `NZPA-IPP-1`..`NZPA-IPP-13`, `NZPA-IPP-3A`, `NZPA-P6-ASSESS`,
  `NZPA-P6-NOTIFY-COMMISSIONER`, `NZPA-P6-NOTIFY-INDIVIDUALS`; GDPR `Art.32(1)(b)` style; Mexico `MX-PRINCIPLES`,
  `MX-PRIVACY-NOTICE`, `MX-SEC-MEASURES`, `MX-BREACH-NOTICE`, `MX-CONFIDENTIALITY`, `MX-PROCESSOR`, `MX-TRANSFERS`,
  `MX-ARCO`, `MX-RETENTION-BLOCKING`; CSF `PR.AA-01` style; NZISM `NZISM-<chapter>.<section>` using the real
  NZISM v3.9 section numbers (e.g. `NZISM-17.4` TLS, `NZISM-16.6` logging, `NZISM-17.1` encryption at rest).
- NZISM renumbering (unit C2d): the pre-v2 ids `NZISM-14.1/14.2/14.3/16.1/16.3/17.1/18.1/20.1` were used with
  meanings that differ from the real sections of the same number. They cannot be aliases (each is now a real
  section id), so they still resolve, but to the real section. The old meaning and its new home are recorded in
  the catalogue's top-level `id_migration` map and as `legacy_refs` on the new home; mappings that used the old
  meanings need re-pointing (e.g. TLS `16.3` -> `17.4`, disk encryption `18.1` -> `17.1`).
- Optional per-control `deprecated: true` + `superseded_by: {framework, id}` marks an entry kept only for
  backward compatibility. Gap views hide deprecated rows (`gap_view` skips them; `suggest_mappings` too), and the
  check-map validator rejects a mapping to a deprecated control. `control-catalog.schema.json` declares
  `deprecated`, `superseded_by` and the top-level `id_migration` (`{old_id: {old_meaning, now_see[]}}`), and
  `crosswalk.validate_catalogues` checks that every `superseded_by` resolves to a real, non-deprecated control (P3).
- Optional per-control `i18n` (owner Q10, P3): `{locale: {"title": "..."}}` for the 9 locales
  (`de es fr it pt ja ko zh-Hans zh-Hant`), title <= 90 chars. The English `title` stays canonical and is always the
  fallback; shipped catalogues leave `i18n` absent until the P4 translation pass fills it. IDs are never translated.

### 3.12 `axoltek.check-control-map/2` (`data/check-control-map.json`)

```json
{"schema": "axoltek.check-control-map/2", "version": "2.0.0", "$comment": "...",
 "mappings": {
  "cve-on-host": {"title": "Known vulnerability present on a host",
    "assurance": "direct", "evidence_kind": "scan",
    "controls":   {"NIST-CSF-2.0": ["ID.RA-01", "PR.PS-02"], "ISO-27001-2022": ["A.8.8"], "SOC2-TSC": ["CC7.1"],
                   "PCI-DSS-4.0.1": ["6.3.1", "6.3.3", "11.3.1"]},
    "supporting": {"NZ-Privacy-Act-2020": ["NZPA-IPP-5"], "GDPR": ["Art.32(1)(b)"]},
    "na": {}},
  "AXH-WIN-*": {"title": "...", "controls": {"NIST-CSF-2.0": ["PR.PS-01"]}, "na": {"PCI-DSS-4.0.1": "..."}}}}
```

- Keys: exact check ids or globs (`*`, `?`, `[`). Resolution: exact, then longest matching glob (`fnmatchcase`),
  as `auditor_pack.resolve_check_mapping` already does.
- `controls` = direct evidence (sets gap-view status); `supporting` = shown as supporting, never sets status.
  Missing `assurance` defaults to `direct` (v1 compatibility).
- Every mapping must have a `NIST-CSF-2.0` entry and, for each of `ISO-27001-2022`, `SOC2-TSC`, `PCI-DSS-4.0.1`,
  either controls or an `na` reason. Every id must resolve in its catalogue (including `aliases`).
- Required new mapping keys this phase: `cve-on-host`, `credentialed-eol`, `credentialed-inventory`,
  `credentialed-os-patch-age`, `credentialed-pending-updates`, and every `AXH-WIN-nnn` / `AXH-LNX-nnn` (per rule or via glob
  with per-rule overrides). No fallback mapping exists: unmapped findings are listed as unmapped.
- Clarifications (unit C3, as implemented in `governance/crosswalk.py`):
  - Ties between equally long matching globs go to the lexically smallest key (deterministic). Entries with no
    `controls` and no `supporting` ids never match.
  - `assurance: "supporting"` on an entry demotes its whole `controls` block to supporting (never sets status);
    the shipped map uses `direct` everywhere. `mapping_controls(entry)` returns `{"direct", "supporting", "na"}`
    and is the one place this rule lives: the auditor pack and the validator use it, and the gap view MUST use
    it (obligation on the gap-view unit; it does not resolve check mappings yet).
  - The validator checks the NIST-CSF-2.0 and ISO/SOC2/PCI rules against the effective direct block (after
    `mapping_controls`), so an entry with `assurance: "supporting"` has no direct evidence and is rejected.
    Supporting-only context belongs in an entry's `supporting` block next to direct controls.
  - `evidence_kind` uses the catalogue `evidence_hint` vocabulary: `scan | config | log | document | interview |
    observation`. An `na` reason must not sit next to controls for the same framework.
  - Validator rules beyond the above: no direct mapping onto an `assessable: "no"` control (put it under
    `supporting`), no catalogue-deprecated ids, no duplicate ids, no unknown frameworks. Privacy laws
    (`NZ-Privacy-Act-2020`, `GDPR`, `MX-LFPDPPP-2025`) appear under `supporting` only.
  - Helpers: `load_check_map(path=None)`, `check_map_mappings(doc_or_mappings)`,
    `resolve_check_mapping(check_id, check_map=None, direct_only=False) -> (key|None, entry)`,
    `mapping_controls(entry)`, `controls_for_check_id(check_id, ...)` (labelled, alias-resolved; GUI backend),
    `validate_check_map(...)`. `auditor_pack.resolve_check_mapping` delegates with `direct_only=True` (only
    entries with direct ids compete, so a longer supporting-only glob never shadows a shorter direct one) and
    returns the direct block only. The validator constant `CHECK_MAP_SUPPORTING_ONLY_FRAMEWORKS` holds the
    privacy laws above.
  - `nvd-cpe-correlation` stays mapped (same as `cve-on-host`) so old engagements still resolve.

### 3.13 Gap view output (`model["gap_views"][i]`)

```json
{"schema": "axoltek.gap-view/1", "framework": "ISO-27001-2022", "title": "...", "version": "2022",
 "label": "Alignment indicator, not certification", "attribution": "...", "verify_items": [], "caveat_keys": ["gap.caveat_not_audit"],
 "summary": {"gap_observed": 4, "no_gap_observed": 9, "partial_evidence": 11, "coverage_unknown": 3,
             "not_assessed": 20, "not_assessable": 46, "out_of_cde_scope": 0,
             "technical_coverage_pct": 51, "technical_coverage_label_key": "gap.coverage_label"},
 "rows": [{"control_id": "A.8.8", "title": "...", "group": "technological", "nature": "technical", "kind": "control",
   "assessable": "scan", "status": "gap_observed", "status_key": "gap.status_gap_observed",
   "direct_check_ids": ["cve-on-host"], "finding_ids": ["F-VULN-CRED-01"], "max_severity": "High",
   "check_results": [{"check_id": "cve-on-host", "result": "fail", "run_id": "..."}],
   "evidence": [{"rel_path": "assets/host-vuln-status.json", "sha256": "...", "verification": "VERIFIED"}],
   "evidence_present": 1, "supporting_check_ids": [], "related": [{"check_id": "...", "via_hub": ["ID.RA-01"]}],
   "cde_conditional": false, "ref_status": "verified", "confidence": "high", "hub_refs": ["ID.RA-01"]}]}
```

### 3.14 Auditor pack v2 layout (`axoltek.auditor-pack/2`)

```
README.html / README.md          what this is and is not; language notice; "English reference version" line
00-pack-manifest.json            {schema, generated_at (UTC), tool_version, language, masking_mode,
                                  files: [{path, sha256, bytes}], catalogues: [{framework, file, sha256, version}],
                                  check_map: {version, sha256}, intel_snapshots: {feed: fetched_at},
                                  engagement_manifest_head_sha256, pack_sha256 (excluded from its own hash input)}
00-pack-manifest.json.sig        optional Ed25519 detached signature (tools/axoltek/trust/), only with sign=True
01-scope-and-authorization/      authorization-record.json + .html (masked summary + record sha256), scope summary,
                                 window, tiers, credentialed scope; signed document only with include_authorization_doc
02-methodology.html / .md        collectors + versions, checks run (from check results), feeds with licence + snapshot date,
                                 AI use statement, translation notice
03-limitations.md                not-assessable controls, credential coverage, ASV/QSA/CPA disclaimers, feed staleness
04-control-evidence-matrix.csv / .json / .html
                                 framework, control_id, title_en, title_<lang>, nature, assessable, status, basis,
                                 check_ids, finding_ids, max_severity, evidence_rel_path, evidence_sha256,
                                 verification (VERIFIED|MISSING|TAMPERED|REJECTED), hub_refs, confidence, ref_status
05-readiness/<framework>.csv / .html
                                 banner (every language, CATALOG key pack.readiness_banner); columns id, title, nature,
                                 assessable, technical observation, evidence refs, then blank: applicable (Y/N),
                                 justification, implementation status, owner
06-findings.csv
06-unmapped-findings.csv
07-evidence-verification.json    per-file re-hash (path-confined) + chain walk + check-results anchoring
08-chain-of-custody.md / .json   generated by (operator id, masked), when, engagement manifest head, pack hash,
                                 blank transfer-log table
09-attributions-and-notices.md   framework + data-source attributions, Apache-2.0 notice line, ALIGNMENT_LABEL
report-model.json                masked
evidence/                        only with include_evidence=True: masked copies of text files; binaries excluded
                                 unless credentialDisclosure=full
```

Rules: every path resolved and confined to `<eng>` (`is_relative_to`), symlinks rejected, fixed entry names;
CSV cells through `csv_safe`, UTF-8 with BOM; Jinja autoescape; masked mode omits the raw evidence manifest and
ships `evidence-manifest.masked.jsonl` plus the chain-walk result; deterministic output (sorted entries, fixed zip
timestamp `1980-01-01T00:00:00`); wording "tamper-evident" only.

As implemented (unit C6):
- HTML pages are built with `html.escape` (no Jinja dependency in the pack) and a strict script-free CSP
  (`default-src 'none'; style-src 'unsafe-inline'`).
- `01-scope-and-authorization/` also has `scope-summary.json` (engagement id, window, in/out scope lists, Tier-3
  governance flag, `credentialedScope` with secret-like keys dropped). The signed document is included only with
  `include_authorization_doc` when `signed_document.path` is a safe path inside `<eng>` and its bytes match
  `signed_document.sha256`.
- `04-control-evidence-matrix.csv` keeps stable machine column names (same as the JSON); the HTML matrix and the
  readiness sheets use translated headers. `title_<lang>` exists only when `lang != "en"`. List cells are `;`-joined.
- `pack_sha256` = SHA-256 of the sorted lines `"<sha256>  <path>\n"` for every file except the manifest and
  `.sig`, followed by one line `"<m>  00-pack-manifest.json\n"`, where `<m>` is the SHA-256 of the manifest
  without its `pack_sha256` field as canonical JSON (sorted keys, separators `(",", ":")`, UTF-8). The manifest
  statements (masking mode, frameworks, exclusions, chain head) are therefore covered too. (Changed in the C6
  review fix; the manifest field `pack_sha256_method` states the rule.)
- Output paths (C6 review fix): `out` (zip) and `out_dir` must never be inside `<eng>/evidence`. Inside the
  engagement the zip may only be a `.zip` under `<eng>/report/`, and `out_dir` may only be a new or empty
  `<eng>/report/auditor-pack*/` folder. `out_dir` may not be the engagement folder or any folder above it, may
  not be an existing non-empty folder, and may not contain the zip. Every violation raises `ValueError`.
- Masking (C6 review fix): values are masked before JSON / HTML serialisation (never on the escaped text). The
  pack mask also matches the JSON-, HTML- and Markdown-escaped forms of each identity, for free-text evidence.
- `verify_pack` `signature` values: `absent`, `missing` (a `public_key` was given or the manifest says
  `signed: true` but there is no `.sig`; `ok` False), `valid` (checked against the caller's `public_key`;
  `key_trusted` True), `valid-embedded-key-unverified` (checked only against the key inside the `.sig`; proves
  integrity, not identity; `key_trusted` False), `invalid` (including `signed_sha256` not matching the manifest
  bytes). A malformed or hostile pack returns `ok: False` with `error` and never raises. Reading is bounded
  (10,000 members, 500 MiB per member, 2 GiB total; unsafe or duplicate member names rejected).
- `evidence/` copies are re-hashed after reading; a file that changed since verification is left out with
  reason `changed after verification`.
- `00-pack-manifest.json.sig` is JSON `{schema: "axoltek.pack-signature/1", algorithm: "Ed25519", signed_file,
  signed_sha256, key_fingerprint, public_key_pem, signature (base64 over the manifest bytes)}`; trust in the key
  comes from an out-of-band fingerprint check.
- Compatibility copies of the v1 layout stay at the root for existing tools: `control-index.json/.csv`,
  `evidence-verification.json`, `chain-verification.json` (named in the README).
- `evidence/` copies only manifest entries that re-verify (VERIFIED), are not symlinks and are at most 25 MB; in
  masked mode entry names are masked too and `authorization-record.json` snapshots are left out (summary in 01).
  Excluded files are listed in the manifest `evidence_excluded`.
- In masked mode `report-model.json` also replaces `authorized_by` with `(masked)`; chain-of-custody shows the
  operator id only with full disclosure.
- Pack masking is stricter than the report's: an identity from the mask map is also replaced inside file names and
  compound tokens (only an adjacent letter or digit blocks a match; one pass, longest first). Engagement
  `evidence/<x>` is copied to pack `evidence/<x>`; any other engagement path to `evidence/_engagement/<path>`.

---

## 4. Finding contract

Findings stay one `key: value` line per key (`tools/templates/finding.template.md`). Every new finding has
`status: candidate`, `check_id`, `asset_key`, `confidence`, `match_source`.

### 4.1 Id prefixes, file names and owners

| Prefix | Writer | File pattern (cleaned by its writer before writing) | workstream |
|---|---|---|---|
| `F-PATCH-REMOTE-NN` | `patch/remote_patch.py` (existing) | `findings/f-patch-remote-[0-9]*.md` | patch |
| `F-VULN-NN` (potential) | `intel/vuln_correlate.py` | `findings/f-vuln-[0-9]*.md` | patch |
| `F-VULN-CRED-NN` | `intel/host_vuln_match.py` | `findings/f-vuln-cred-[0-9]*.md` | patch |
| `F-EOL-NN` | `intel/eol.py` | `findings/f-eol-[0-9]*.md` | patch |
| `F-HARDEN-NN` | `patch/hardening_rules.py` | `findings/f-harden-[0-9]*.md` | endpoint |

File name: `<id lower>-<safe asset>.md`, safe = asset key with `.` and `:` replaced by `_`. Numbering is per run in
a deterministic order (severity desc, then asset key asc). A writer deletes only files matching its own pattern
(the `[0-9]` after the prefix stops `f-vuln-` from matching `f-vuln-cred-`), so re-runs and `-RematchOnly` are idempotent.

### 4.2 Check ids and asset keys

| check_id | Finding | asset_key | confidence |
|---|---|---|---|
| `cve-on-host` | F-VULN (potential), F-VULN-CRED | `<ip>:<primaryCVE>` | `potential` / `likely (credentialed version)` / `confirmed (credentialed)` |
| `credentialed-eol` | F-EOL | `<ip>:eol:<slug>:<cycle>` | `confirmed (credentialed)` |
| `AXH-WIN-nnn`, `AXH-LNX-nnn` | F-HARDEN (one per rule) | `rule:<RULE-ID>` | `confirmed (credentialed)` |
| `credentialed-os-patch-age` | F-PATCH-REMOTE | `<ip>` | `confirmed (credentialed)` |
| `credentialed-pending-updates` | F-PATCH-REMOTE | `<ip>` | `confirmed (credentialed)` |
| `credentialed-inventory` | none (check result only, positive evidence) | `<ip>` in `passed_asset_keys` | n/a |

`cve-on-host` is canonical for **every** CVE-on-host finding [design 9.2]; `nvd-cpe-correlation` is retired and migrated (section 6.4).

### 4.3 Grouping

- **MSRC (Windows OS):** one F-VULN-CRED per host for the newest missing cumulative update: title
  "<host> is missing the <month> Windows security update (KB<kb>): N vulnerabilities, M exploited in the wild".
  `kb` = that KB; `related_cves` = the rest of that host's vulnerable MSRC CVEs.
- **OSV, fix available:** one per host + source package: "<pkg> on <host> is missing security fixes
  (installed X, fixed in Y): N CVEs". `fixed_version` = highest fixed version needed.
- **OSV, no vendor fix yet [OD-7]:** ALWAYS a finding, separate from the fix-available group, one per host + source package:
  "<pkg> on <host> has N known vulnerabilities with no vendor fix yet". `fixed_version: none (no vendor fix yet)`;
  severity = max of member CVEs; remediation = mitigations / monitor vendor advisory. No KEV/CVSS threshold.
- **Windows apps (NVD on HKLM/HKCU):** one per host + (vendor, product).
- **Primary CVE** (`cve`): highest priority by KEV > MSRC exploited > EPSS > CVSS > CVE id ascending. Uniqueness per host:
  groups are processed in severity desc / package asc order; a group takes the first CVE (in priority order) not already
  primary for another group on that host; if none is free, `asset_key` = `<ip>:<primaryCVE>:<package>`.
- `related_cves`: comma-separated, primary excluded, capped at 200 ids, then `(+N more)`.
- **EOL:** one per host + product slug + cycle. Severity: past EOL and internet-facing -> Critical; past EOL -> High;
  within 90 days -> Low; supported -> no finding. Unauthenticated hosts are never assessed.
- **Hardening:** one per rule; `assets` = first 10 IPs + `(+N more)`; full host list in `evidence`.

### 4.4 Finding keys (all single-line; already whitelisted by `report/model.parse_finding_markdown`)

| Key | Values |
|---|---|
| `confidence` | exactly `potential`, `likely (credentialed version)`, `confirmed (credentialed)` (other values -> tier `unspecified`, untouched by supersede) |
| `match_source` | `nvd-banner`, `msrc`, `osv:<Ecosystem>`, `nvd-credentialed`, `endoflife.date`, `hardening-rules`, `winrm-patch` |
| `related_cves` | comma-separated CVE ids (never used for KEV lookup) |
| `installed_version` | sanitized version string or `n/a` |
| `fixed_version` | version, `KB<n>`, `none (no vendor fix yet)` or `n/a` |
| `kb` | `KB\d{6,8}` or `n/a` |
| `merged_from` | comma-separated finding ids (set by supersede in the model; never written to disk) |
| `credentialed_note` | one-sentence English note (set by supersede in the model) |

`cve` stays a single CVE id (or `n/a (no CVE)`). `evidence` for credentialed findings names the evidence file and its
hash: `evidence/credentialed/<run_id>/<host_dir>/<command_id>.txt sha256:<hex>`. Values from targets pass through
`_one_line` and are capped at 300 characters.

Badges (model field `confidence_badge`): `confirmed_cred` -> `report.badge_confirmed_cred`; `likely_cred` ->
`report.badge_likely_cred`; `potential` -> `report.badge_potential`.

---

## 5. Gating and safety contract

### 5.1 `CredentialGate.preflight()` order (first failure wins; nothing is contacted)

1. `tier >= 2` (int conversion; failure -> 1).
2. `stop_issue` (`<eng>/STOP`, `scope.stopFlagPath`).
3. `scope.json` loads as a dict.
4. `credentialedScope[kind].authorized is True`.
5. `authorization.record_issue(scope, PLATFORM_FOR_KIND[kind], now)` [OD-12].
6. `window_issue(scope, now)`, then `retention_issue(eng)`.
7. `excluded_addresses` with no problems (any unresolvable `outOfScope` name refuses the run: fail closed).
8. Linux only: ONE read of the pin file; `ssh_hostkeys.pins_integrity_issue_bytes(eng, raw, scope=gate.scope)` runs
   the full check (manifest anchor, signed `distributedCollector.sshPinsSha256` binding, per-pin fingerprints) on
   those bytes, and the same bytes are parsed into the gate's pins.

Credential presence (env) is checked by the collector after preflight and before contact.
After preflight passes and before the first contact, the collector calls `gate.anchor(run_id)`.

`check()` (before each host and each command): `stop_issue`, `window_issue`, `retention_issue`, record `valid_to`.
`host_refusal(ip)`: literal IPv4; `ip_in_scope`; not in excluded set; `target_covered`; no third-party refusal;
Linux also requires a pin. Existing remote_patch tests get a valid `authorization` record in their fixtures
(gate not weakened); a decision-table test runs the same cases for `domain` and `linux`.

### 5.2 Authorization evidence anchoring

- `anchor(run_id)` writes `evidence/credentialed/<run_id>/authorization-record.json` (canonical bytes) and appends a
  manifest entry (kind `authorization_record`). The same sha256 is written to `activity-log.md` as one line
  `credentialed run <run_id>: authorization record sha256 <hex>`.
- Collector outputs and findings reference the run id; the pack shows the record hash per run.

### 5.3 Secret handling

- Windows credentials: `AXOLTEK_CRED_USER`, `AXOLTEK_CRED_PASS`, optional `AXOLTEK_CRED_DOMAIN`. The PowerShell
  child gets the password on **stdin** as UTF-8, not in its environment. It is read once with an explicit UTF-8
  `StreamReader` over `[Console]::OpenStandardInput()` (`remote_patch._STDIN_CRED_PREFIX`), never with
  `[Console]::In`, which decodes with the OEM console code page in both editions and mangled any non-ASCII password.
  User and target host go via env; `AXOLTEK_CRED_PASS` and `PSModulePath` are removed from the child env
  (`remote_patch._ps_child_env`; a pwsh 7 parent's module path makes Windows PowerShell 5.1 fail to load
  `ConvertTo-SecureString`). That child is launched by ABSOLUTE path only (`remote_patch._find_powershell`: `pwsh`
  from PATH, then `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`, then `powershell` from PATH). PATH
  lookups use `remote_patch._safe_which`, which searches only absolute PATH folders outside the current working
  directory (Python's `shutil.which` on Windows searches the current folder first); a relative candidate or one
  in/under the current working directory is never used, and none left = `no_powershell`.
  Owner Q11 (resolved, P3): verified on Windows against powershell.exe 5.1 and pwsh 7 with a local, non-remoting
  harness (dummy ASCII, non-ASCII and space-padded strings; no network), kept as
  `tests/test_remote_patch_stdin_local.py` (skips where PowerShell is absent). A password containing a line break
  cannot be passed (ReadLine stops there) and simply fails to sign in.
- Linux: `AXOLTEK_SSH_USER`, `AXOLTEK_SSH_KEY` (path) or `AXOLTEK_SSH_AGENT=1` + `AXOLTEK_SSH_AGENT_PUB` (.pub path),
  `AXOLTEK_SSH_SUDO=1`. No password
  variable exists. The ssh child env is minimal and has every `AXOLTEK_*` removed; `SSH_AUTH_SOCK` kept on POSIX.
- Never in argv (except the key path in `-o IdentityFile=`), scope, evidence, findings, assets or logs. `CommandRecorder` scans
  every byte string it writes for each secret (password, key path) and replaces the file content with
  `[redacted: secret detected]` (flag `secret_redacted: true` on the jsonl line).
- Test `test_no_secret_leak` style: run each collector with a sentinel password/key path and grep every written file.

### 5.4 SSH (system OpenSSH client only) [OD-3]

- Client: `%SystemRoot%\System32\OpenSSH\ssh.exe` preferred on Windows, else `shutil.which("ssh")`; never the CWD.
  `ssh -V` must report OpenSSH >= 8.0, else `no_client` with the plain-language install hint (`cred.ssh_no_client`).
- argv (list, no shell), built only by `build_argv`:

```
[ssh, "-F", "none", "-T", "-n",
 "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
 "-o", "UserKnownHostsFile=\"<eng>/evidence/credentialed/<run_id>/known_hosts\"", "-o", "GlobalKnownHostsFile=none",
 "-o", "HostKeyAlgorithms=<pinned keyType>", "-o", "CheckHostIP=no", "-o", "UpdateHostKeys=no",
 "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
 "-o", "GSSAPIAuthentication=no", "-o", "PubkeyAuthentication=yes",
 "-o", "IdentitiesOnly=yes", "-o", "IdentityFile=<key path | agent key .pub path>",   # never IdentitiesOnly=no
 "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes",
 "-o", "PermitLocalCommand=no", "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
 "-o", "ControlMaster=no", "-o", "ControlPath=none",
 "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2",
 "-o", "LogLevel=ERROR", "-p", "22", "-l", <user>, "--", <ipv4>, <ALLOWLIST[command_id].cmd>]
```

- Input checks: user regex (2.8); IPv4 literal; key path is a regular file (not symlink), < 16 KiB, no leading `-`;
  `command_id` must exist in the allow-list (free text is never accepted). Validators anchor with `\Z`/fullmatch
  (a trailing newline never passes).
- `UserKnownHostsFile` value (`ssh_exec.known_hosts_option_value`): OpenSSH splits it on whitespace and expands `~`
  and `%` tokens, so it is always emitted double-quoted (paths with spaces are common on Windows); on Windows
  backslashes become `/`; a `%`, `"`, leading `~`/`-`, control character (or a backslash on POSIX) is refused. The
  `IdentityFile` key path follows the same rules (`ssh_exec.config_path_value`). `-o IdentityFile=` is used, not
  `-i`: ssh silently drops a `-i` file that is missing at start-up and then offers every default `~/.ssh/id_*` file.
  Exactly one identity is ever offered: the key file, or in agent mode the `.pub` of ONE agent key
  (`AXOLTEK_SSH_AGENT_PUB`), so OpenSSH signs through the agent with only that key. Checked with `ssh -G` (P3) against
  the in-box Win32-OpenSSH client and the Git for Windows OpenSSH 10.2 client, for an existing agent `.pub` and a
  missing key path in a folder with spaces: the resolved config shows `identitiesonly yes` and only that one
  `identityfile`, never the defaults.
- Method parity [OD-12]: `linux_ssh` refuses (`cred.linux.method_mismatch`) unless the run's sign-in mode equals the
  authorization record's `credentialed.linux.method` (`ssh-key` with `AXOLTEK_SSH_KEY`, `ssh-agent` with
  `AXOLTEK_SSH_AGENT=1`); a record without a valid method refuses. Agent mode without `AXOLTEK_SSH_AGENT_PUB` refuses
  (`cred.linux.agent_pub_required`).
- Exit classification (`classify_error`): the ssh-level classes (`hostkey_*`, `auth_failed`, `timeout`,
  `unreachable`) are mapped ONLY for exit 255 (OpenSSH's own errors). Any other non-zero exit is the remote
  command's status: only the sudo patterns apply, else `remote_error` (e.g. `cat: /etc/ssh/sshd_config: Permission
  denied` on RHEL-family hosts, where the file is 0600, is a `remote_error` -> facts `not_collected`, never fatal).
- Caps: stdout 8 MiB for `pkg.*` (and for the WinRM `winrm.inventory` evidence file, see 3.7), 512 KiB otherwise (exceed -> kill, `truncated`, `cap_exceeded`); 45 s per command;
  240 s per host; hosts sequential by default (max concurrency 4).
- Host keys: keyscan (`ssh-keyscan -T 5 -t ed25519,ecdsa,rsa -p 22 -- <ip>`, one host per call, sequential, gated)
  -> operator approves in GUI -> pins -> strict. `changed` keys cannot be approved without explicit replace, and a
  pinned host whose key changed (`hostkey_mismatch`) gets no further commands in that run.
- Error classes (2.8) map to CATALOG keys `cred.reach.<class>` (plain language). Raw stderr is never shown in reports.
- Scan key wizard: `generate_scan_key` never overwrites; returns the warning key `cred.key_unencrypted_warning` and
  `authorized_keys_line` text for the admin.

### 5.5 sudo double opt-in [OD-3]

`sudo_enabled = scope.credentialedScope.linux.sudoAllowed is True and environ.get("AXOLTEK_SSH_SUDO") == "1"`.
Only then are `SUDO_ALLOWLIST` commands planned. Each starts with `sudo -n /` + absolute path with exact args; no
pager, editor or shell; `sudo -S` never used. `sudo_password_required` / `sudo_not_allowed` -> the related facts go to
`not_collected`; the run continues. Collector label `ssh+sudo` only when at least one sudo command succeeded.

### 5.6 Linux allow-list (constants; a test parses every string)

Non-sudo: `os.release` `LC_ALL=C cat /etc/os-release`; `os.kernel` `LC_ALL=C uname -srm`;
`pkg.detect` `LC_ALL=C sh -c 'command -v dpkg-query; command -v rpm; command -v apk'`;
`pkg.dpkg` `LC_ALL=C dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n'`
(A3 deviation: the status column lets the parser drop removed / config-files-only packages, which would otherwise
look installed; the 5-field form is still parsed);
`pkg.rpm` `LC_ALL=C rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'`;
`pkg.rpm_epoch` (fallback) same with `%{EPOCH}`; `pkg.apk` `LC_ALL=C cat /lib/apk/db/installed`;
`upd.reboot` `LC_ALL=C ls /var/run/reboot-required /run/reboot-required`;
`upd.apt_auto` `LC_ALL=C cat /etc/apt/apt.conf.d/20auto-upgrades`;
`upd.dnf_auto` `LC_ALL=C systemctl is-enabled dnf-automatic.timer`;
`cfg.sshd_main` `LC_ALL=C cat /etc/ssh/sshd_config`; `cfg.sshd_dropins` `LC_ALL=C sh -c 'cat /etc/ssh/sshd_config.d/*.conf'`;
`cfg.listen` `LC_ALL=C ss -tulnH`; `cfg.passwd` `LC_ALL=C getent passwd`; `cfg.groups` `LC_ALL=C getent group sudo wheel admin`;
`cfg.selinux` `LC_ALL=C getenforce`; `cfg.apparmor` `LC_ALL=C cat /sys/module/apparmor/parameters/enabled`;
`cfg.fw_units` `LC_ALL=C systemctl is-active ufw firewalld nftables`; `cfg.auditd` `LC_ALL=C systemctl is-active auditd`;
`cfg.perms` `LC_ALL=C stat -c '%a %U %G %n' /etc/passwd /etc/shadow /etc/gshadow /etc/ssh/sshd_config`;
`cfg.sysctl` `LC_ALL=C cat /proc/sys/net/ipv4/ip_forward /proc/sys/kernel/randomize_va_space`;
`cfg.timesync` `LC_ALL=C timedatectl show -p NTPSynchronized --value`;
`pkg.kernels` is derived from the package list (no extra command).

Sudo subset: `sudo.sshd_t` `sudo -n /usr/sbin/sshd -T`; `sudo.nft` `sudo -n /usr/sbin/nft list ruleset`;
`sudo.iptables` `sudo -n /usr/sbin/iptables-save`; `sudo.ufw` `sudo -n /usr/sbin/ufw status verbose`;
`sudo.auditctl` `sudo -n /usr/sbin/auditctl -l`.

Static test: every non-sudo command starts with `LC_ALL=C `, every sudo command with `sudo -n /`; shell
metacharacters only inside single quotes; balanced quotes; no `{`-placeholders or `%s`; no denylisted binary.
`getent passwd` output is parsed locally; only uid-0 names and counts are kept (no other account names stored).

### 5.7 WinRM rules [OD-13]

- Never modify TrustedHosts, WSMan config, firewall or services on either side. No CredSSP, no Basic, no
  `AllowUnencrypted`. `Invoke-Command` gets `-Authentication Negotiate` (or `Kerberos` when the record's method is
  `winrm-kerberos`), and `-UseSSL` when the method is `winrm-https`.
- If WinRM refuses because the client would need TrustedHosts (NTLM to an IP over HTTP), the error class is
  `winrm_trust_required` with plain-language help (use HTTPS or Kerberos by name); Axoltek changes nothing.
- Probes are constant scriptblocks; `FORBIDDEN_TOKENS` asserted absent by a static test; never `Win32_Product`.
- Per-user (`hkcu`) software can only make a host look vulnerable, never rule anything out.

#### 5.7.1 Computers that are not on a domain (owner decision W5, 2026-12-04)

Home and small-office Windows computers in a workgroup are supported with **local accounts** and **Negotiate (NTLM)
over HTTPS only**. Everything in 5.7 still holds; in addition:

- **Join type in scope.** `scope.json credentialedScope.domain.joinType` is a closed set: absent or `"domain"` = domain
  (unchanged behaviour), `"workgroup"` = not on a domain. The GUI whitelist (`gui_server.sanitize_credentialed_scope`,
  also used by `hydrate_scope_file`) keeps the key only as the exact string `"workgroup"` and then stores no domain
  name; `/api/cred/permission` answers 400 for any other `joinType` value. The collectors read it with
  `remote_patch.windows_join_type()`; an invalid value refuses the run and the sign-in test before any contact
  (refusal code `join_type`, CATALOG `cred.gate.join_type_invalid`).
- **Method.** A workgroup scope accepts only the record method `winrm-https` (`remote_patch.WORKGROUP_METHODS`):
  Kerberos needs a domain and Negotiate over HTTP to an address needs TrustedHosts. Any other record method refuses
  before contact (refusal code `workgroup_method`, CATALOG `cred.gate.workgroup_needs_https`); the executor refuses it
  again (`workgroup_needs_https`). The authorization record still covers workgroup hosts per address or range,
  exactly like domain hosts (`authorization.target_covered`, platform `windows`).
- **Executor.** `_powershell_executor(..., method, join_type)`: `join_type` is validated against `JOIN_TYPES` and only
  selects constants or refuses; nothing is interpolated. The host stays a validated literal IPv4 address. The account
  is built by `remote_patch.windows_account()`: `COMPUTERNAME\user` is kept; `.\user` and a bare `user` are sent
  without a domain part (each target checks its own local accounts, so one account name and password can serve
  several computers); `user@domain` and Microsoft-account forms are refused as `account_format` before any contact.
  `AXOLTEK_CRED_DOMAIN` is ignored in workgroup mode, and the GUI sends an empty domain. The password path is
  unchanged (stdin only, never argv, logs or disk).
- **Certificates.** No `-SessionOption`, never `SkipCACheck`, `SkipCNCheck` or `SkipRevocationCheck` (a unit test
  asserts these tokens are absent from the built command). The listener certificate must chain to a root the
  scanning user trusts and must name the address used (an IP needs an IP-address SAN). Failures are classified
  from the PowerShell error text: `cert_untrusted` (unknown authority / untrusted chain), `cert_name_mismatch`
  (CN/SAN does not match), `cert_invalid` (expired, revoked); each has plain-language text (`cred.winrm.*`) and a
  next step (`wiz.cw_fix_win_*`). The classification applies to domain HTTPS listeners too.
- **Access denied.** In workgroup mode `Access is denied` maps to `access_denied` (domain mode keeps `auth_failed`):
  WinRM gives the same text for a wrong password, an account outside *Remote Management Users* and a local
  administrator whose remote token is filtered by remote UAC. The fix text recommends a standard account in *Remote
  Management Users*; with it, settings that need administrator rights are reported as "not evaluated" (absent from
  `facts`, listed in `not_collected`; for example BitLocker status). Axoltek never changes
  `LocalAccountTokenFilterPolicy`; switching remote UAC off is documented as an owner decision with its risk.
- **Certificate trust is the owner's step.** The GUI and the user guide explain how the owner exports the listener
  certificate (public part), compares its thumbprint and imports it into the scanning user's
  `Cert:\CurrentUser\Root` store (Windows chain building for HTTPS uses the root store; Trusted People is not
  enough). There is no in-GUI certificate fetch or import: Axoltek never imports, trusts or pins a certificate on
  its own. The guide's setup commands restore `LocalAccountTokenFilterPolicy` to its previous state after
  `Enable-PSRemoting`, which can change it on a computer outside a domain.
- **Certificate limits and reversible setup (W5 review).** The guide's `New-SelfSignedCertificate` adds Basic
  Constraints `2.5.29.19={critical}{text}ca=false` and EKU `2.5.29.37` = server authentication only, next to the
  IP/DNS SAN, with `-KeyExportPolicy NonExportable` and 30 days (extension output checked once with a throw-away
  certificate in the developer's `Cert:\CurrentUser\My`, removed afterwards: "Subject Type=End Entity", critical;
  EKU "Server Authentication"). Without these limits a root in `Cert:\CurrentUser\Root` could act as a CA for
  any name (CryptoAPI is lenient with a root that has no Basic Constraints). The setup records the earlier WinRM
  state (service start type and status, listener keys, enabled `WINRM-HTTP-In-TCP*` rules) and the thumbprint in
  `%ProgramData%\axoltek-winrm-before.xml`, and switches off the built-in HTTP rules that were not on before. The
  clean-up removes only the listener whose `CertificateThumbprint` matches and the certificates at that
  thumbprint (`Cert:\LocalMachine\My\<tp>`, `Cert:\CurrentUser\Root\<tp>`), restores the HTTP listener if
  there was one, and if remoting was off before runs `Disable-PSRemoting -Force`, disables the HTTP rules, stops
  WinRM and restores its start type. `tests/test_winrm_workgroup.py::test_guide_commands_are_safe_in_every_language`
  checks these commands in all 10 languages.
- **Done from the GUI (W5 review).** Step 2 has a first step `wiz.cw_wg_cert_0` and a button
  (`wiz.cw_wg_cmds_btn`, `cwOpenWorkgroupCommands()`) that opens `/user-guide/<lang>/workgroup-setup`: a
  read-only, session-cookie-gated route (`serve_user_guide`) that renders the `step2-workgroup` section of
  `docs/user/<lang>/credentialed-collection.md` (fixed allowlist `USER_GUIDE_SECTIONS`, English fallback, CSP
  `default-src 'none'`, no script). `render_device_guide` now renders fenced code as `<pre>` boxes that one click
  selects whole (CSS `user-select:all`), all text HTML-escaped. The certificate fix texts name the button.
- **Tests.** `tools/axoltek/tests/test_winrm_workgroup.py` (account forms, argument building, error mapping, scope
  whitelist, gate refusals, GUI endpoints and markup). Simulation: workgroup hosts `10.99.0.14` (SIM-WG01: local
  standard account accepted, local administrator refused as `access_denied`) and `10.99.0.15` (SIM-WG02:
  `cert_untrusted`) in `tools/tests/e2e/fixtures/hosts.json`; the replayer runs its simulated error texts through the
  production classifier. They are in the record but not in the scan inventory, so the simulated run is unchanged.
  E2E scenario S5 exercises the workgroup path in every GUI language.

### 5.8 Feed download safety [OD-5]

- HTTPS only; host in `ALLOWED_HOSTS[feed]`; redirects only to allow-listed hosts; default TLS verification;
  `User-Agent: Axoltek-Intel-Sync/1.0`; >= 1 s between requests to one host.
- Stream to `<dest>.download-<pid>.tmp`, abort past `max_bytes`, validate, `os.replace`; temp deleted in `finally`;
  the previous cache is kept on any failure.
- Zips are never extracted to disk; member names `^[A-Za-z0-9._:-]+\.json$` (`:` for OSV ids such as `ALSA-2024:1234`); caps on members, member size, total size,
  ratio > 100 rejected. JSON only (no XML parsing in this phase).
- Caps: MSRC 64 MiB per document; OSV zip 2 GiB; endoflife.date 32 MiB.
- Bulk only by default; no per-package or per-host query mode exists in this phase. OSV ecosystem selection via
  `--auto-from` reveals only distro release names to the feed host (documented in DATA-HANDLING).
- `freshness.record_fetch(cache, feed, file, sha256=..., records=..., source_url=..., allow_new=False)` after each
  successful sync. `sha256=` is stored as the manifest field `snapshot_sha256` (passing `snapshot_sha256=` directly
  is equivalent). The manifest is written via a temp file + `os.replace`; an existing manifest that does not parse
  is never replaced (`ValueError`), and `allow_new=False` refuses to create a source entry that lacks licence labels.
- `Update-Utilities.ps1 -UpdateVulnContent [-VulnSources msrc,osv,eol] [-OsvEcosystems ...] [-EngagementDir ...] [-MsrcMonths 24]`
  only sets `PYTHONPATH` and calls `python -m axoltek.intel.vuln_content_sync`. `-UpdateCveFeed` validates via
  `python -m axoltek.intel.feed_fetch --validate nvd <file>` before replacing.

### 5.9 Simulation [OD-8]

No production code path, CLI flag or environment variable selects simulated hosts. Tests and the UAT/E2E harness
inject `executor=` / `popen=` / `opener=` / `runner=` callables. A test greps production modules for `simulat`
switches in argparse/env reads.

---

## 6. Supersede, rule-out, unresolved, lifecycle

### 6.1 `apply_supersede` steps (in `build_report_model`, after parse + synthetic filter, before KEV/EPSS + sort)

1. **Tier** each finding from `confidence`: `confirmed...` -> `confirmed_cred`; `likely...` -> `likely_cred`;
   `potential...` -> `potential`; else `unspecified` (never touched).
2. **Index** potential findings with `check_id == "cve-on-host"` by `(ip, CVE)`: ip from `asset_key` `<ip>:...`, CVE from `cve`.
3. **Merge:** for each credentialed finding C (tier confirmed or likely) with ip and CVE set `{cve} ∪ related_cves`, every
   potential P with the same `(ip, CVE)` is removed and folded into C: `merged_from += P.id`;
   `evidence = C.evidence + "; earlier version-banner match: " + P.evidence` (one line, capped); `confidence_badge`
   set. C keeps its own `cve` and `asset_key`. If `fingerprint(P) != fingerprint(C)`, record
   `lifecycle_aliases[fp(P)] = fp(C)`.
4. **Rule out [OD-6]:** for each remaining potential P, look up `host-vuln-status.hosts[ip].cves[CVE]`. If `status == "patched"`
   and `authoritative is True` and `origin in RULE_OUT_ORIGINS`: remove P; append to `disproved_findings`
   `{id, title, cve, host, installed, fixed, source, advisory, origin, evidence, content_as_of}`; add a system closure
   `{fingerprint: fp(P), finding: P, reason: "credentialed-check", note: "<source> shows the fix installed"}`.
5. **Unresolved:** host was evaluated (present in host-vuln-status with at least one evaluated source) but status is
   `not_installed`, `no_data` or `unknown`, or `patched` without authority -> keep P, set `credentialed_note`
   (English, from CATALOG `supersede.note_unresolved_<status>`).
6. Never rule out from `hkcu`, from `nvd-credentialed` on Linux packages, or when the host's source note says the
   feed is missing. `content_as_of` always recorded.
7. Idempotent: running twice on its own output changes nothing.

`credentialed_summary`: `{hosts_checked, hosts_failed: {reach_status: count}, merged, disproved, unresolved,
sources: {source: as_of}}`. `host_patch_status` rows: `ip, hostname, os, build_or_kernel, last_patch_date,
pending_updates, reboot_required, eol_state, confirmed: {critical, high, medium, low}, kev_count, ruled_out_count,
collector (WinRM|SSH|SSH+sudo), reach_status`. `reach_status` vocabulary: `ok | auth_failed | hostkey_mismatch | timeout |
error | not_attempted` (`not_contacted` from `patch/remote_patch.py` reads as `not_attempted`). `hostname` is null unless
`scope.json` `reporting.credentialDisclosure` is `full` (collector hostnames are not in the mask map). Several
`host-vuln-status.json` files merge by recency per host (newest `collected_at`/`generated_at` block wins as a unit),
never by path order.

### 6.2 Lifecycle API additions (`lifecycle/store.py`)

```python
CHECK_ID_MIGRATIONS = {"nvd-cpe-correlation": "cve-on-host"}
SYSTEM_CLOSURE_REASONS = frozenset({"credentialed-check"})
def migrate_check_ids(store: TriageStore, migrations: Optional[Dict[str, str]] = None,  # None = CHECK_ID_MIGRATIONS
                      now: Optional[datetime] = None) -> int
def apply_aliases(store: TriageStore, aliases: Dict[str, str], now: datetime,
                  findings: Optional[Iterable[Dict[str, Any]]] = None) -> int   # findings: new check_id/asset_key
def apply_system_closures(store: TriageStore, closures: List[Dict[str, Any]], now: datetime) -> int
def reopen_lapsed_system_closures(store: TriageStore, findings, now=None, skip=None) -> int   # "Lapse" rule, 6.3
def update_engagement(engagement_dir, baseline_dir=None, now=None, findings=None, write=True, demo_mode=False,
                      aliases: Optional[Dict[str, str]] = None,
                      system_closures: Optional[List[Dict[str, Any]]] = None,
                      supersede_applied: bool = False) -> Dict[str, Any]
```
Tests for this section live in `tests/test_lifecycle_cve_migration.py` (named for the unit that implemented it).

Order inside `update_engagement`: load -> `migrate_check_ids` -> seed from baseline (baseline entries migrated too)
-> `apply_aliases` -> `apply_system_closures` -> lapse check (only when `supersede_applied`) -> `reconcile(findings, passed)`
-> metrics -> save. `changes` gains
`migrated`, `aliased`, `system_closed`, `system_reopened`.

### 6.3 Rules

- **Aliases:** if `new_fp` has no entry, the `old_fp` entry is re-keyed to `new_fp` (state, `first_seen`, history kept,
  `check_id`/`asset_key` updated). If both exist, keep `new_fp`, set `first_seen = min(...)`, append a history note
  "merged into <new_fp> (credentialed confirmation)" and drop `old_fp`.
- **System closure:** `reason` must be in `SYSTEM_CLOSURE_REASONS` (else `ValueError`). Unknown fingerprint -> create the entry
  from `finding`, then transition. Allowed from any state that can reach `false_positive` except `risk_accepted`
  (an analyst decision always wins over the system, so it is left untouched and can never be lost by a later lapse);
  `by = "system:credentialed-check"`, `note` <= 500 chars. Not counted as remediated in metrics.
- **Lapse:** an entry whose last transition `by` is `system:credentialed-check` and that reappears in this run's findings
  (no longer ruled out) is transitioned `false_positive -> open` with `by = "system:credentialed-check-lapsed"`.
  The lapse check runs only when `update_engagement(..., supersede_applied=True)`, i.e. the findings passed in are the
  output of `apply_supersede` (the report build passes it on every run, including runs with zero closures). The CLI
  `python -m axoltek.lifecycle.store update` and any other caller reading raw finding files never lapse a closure,
  because the ruled-out potential file is still on disk.
- **Passed checks:** `read_passed_checks` = existing `correlation-coverage.json` fingerprints ∪
  `check_results.passed_fingerprints(eng)`. Hardening rules pass with `rule:<id>`; `host_vuln_match` passes
  `<ip>:<CVE>` for every `patched` authoritative CVE so previously confirmed findings move to `retest_passed`.
  System closures run before reconcile, so a ruled-out finding is `false_positive`, not `retest_passed`.

### 6.4 Migration `nvd-cpe-correlation` -> `cve-on-host`

Entries whose stored `check_id` is a key of `CHECK_ID_MIGRATIONS` are re-keyed to `fingerprint(new_check_id, asset_key)`
keeping state, `first_seen`, history (+ note "check id migrated"). If the target fingerprint already exists, the
same merge rule as aliases applies. Idempotent; tested for `first_seen` preservation and for baseline seeding.

---

## 7. Gap view, honesty rules, framework keys

### 7.1 Status rules (first matching rule wins, per control row)

| # | Status | Condition | CATALOG key |
|---|---|---|---|
| 1 | `not_assessable` | `assessable == "no"` | `gap.status_not_assessable` ("Outside technical scan - organisation to evidence") |
| 2 | `out_of_cde_scope` | `cde_conditional` and no in-scope host tagged CDE | `gap.status_out_of_cde_scope` |
| 3 | `gap_observed` | a model finding (post-supersede, not ruled out) whose check id maps **directly** to the control, or a latest direct check result `fail` | `gap.status_gap_observed` |
| 4 | `partial_evidence` | `assessable == "partial"` and >= 1 direct check result `pass` | `gap.status_partial_evidence` ("Technical evidence only") |
| 5 | `no_gap_observed` | `assessable == "scan"`, >= 1 direct check result `pass`, none `fail`/`error` | `gap.status_no_gap_observed` ("No gap observed in tested scope") |
| 6 | `coverage_unknown` | direct checks are mapped but have no check-result records | `gap.status_coverage_unknown` ("No finding recorded (coverage unknown)") |
| 7 | `not_assessed` | otherwise (no direct mapping, or only `error` / `skipped` / `n/a` results) | `gap.status_not_assessed` |

For CDE-conditional controls, only findings and check results on CDE hosts count.

### 7.2 Honesty rules (tested)

- Only **direct** evidence sets status. `supporting` mappings and hub-inherited `related` entries are displayed
  ("possibly related (via NIST CSF hub)") and never change status. Hub inheritance only when the catalogue has
  `allow_hub_inheritance: true` and the control is not `assessable: "no"`; PCI sets it `false`.
- No compliance percentage. `technical_coverage_pct` = rows in {gap_observed, partial_evidence, no_gap_observed} /
  rows with `assessable` in {scan, partial} excluding `out_of_cde_scope`, integer, labelled
  "share of technically assessable controls tested"; `null` when the denominator is 0.
- Output and CATALOG strings for this feature never contain "met", "compliant", "certified", "certificate",
  "attestation" (except negated disclaimers), "SOC 2 report", "ASV scan", "SoA", "tamper-proof", "forensically sound",
  "court-admissible". Every gap view carries `ALIGNMENT_LABEL` and the framework `attribution`; PCI carries the
  not-ASV / not-QSA caveats; `ref_status: "verify"` rows show "(reference to be verified)".
- The readiness sheet is "Statement-of-Applicability style", never called an SoA.

### 7.3 Inputs

`evidence_index` = `{rel_path: {"sha256", "verification"}}` from `auditor_pack.reverify_evidence_manifest`.
Check results via `guard.check_results.load_check_results` -> `latest_by_check`. Findings from the model after supersede.

### 7.4 Framework keys (exact; used by catalogues, check map, `--frameworks`, `scope.reporting.frameworks`)

Existing (unchanged): `NIST-CSF-2.0` (hub), `ISO-27001-2022`, `SOC2-TSC`, `CIS-Controls-v8`, `ASD-Essential-Eight`,
`NZISM-NZPA`, `NZ-PSR`, `GDPR`, `HIPAA-Security`, `ISO-IEC-42001-2023`, `NIST-AI-RMF-1.0`, `MITRE-ATLAS`,
`OWASP-LLM-Top10-2025`, `OWASP-Agentic-Threats`, `Google-SAIF`.

New: `PCI-DSS-4.0.1` (`data/controls/pci-dss-4.0.1.json`), `NZ-Privacy-Act-2020` (`data/controls/nz-privacy-act-2020.json`),
`MX-LFPDPPP-2025` (`data/controls/mx-lfpdppp-2025.json`).

`NZISM-NZPA` keeps its key this release; its `NZPA-IPP-*` ids move to `NZ-Privacy-Act-2020` (listed there as the same ids;
the old entries stay in `nzism.json` for one release with `deprecated: true` and `superseded_by` naming the new
framework; aliases are per-catalogue, so they cannot point across frameworks). Gap views are
offered for: `ISO-27001-2022`, `SOC2-TSC`, `PCI-DSS-4.0.1`, `NIST-CSF-2.0`, `NZ-Privacy-Act-2020`, `GDPR`,
`MX-LFPDPPP-2025`, `NZISM-NZPA`, `HIPAA-Security`, `ASD-Essential-Eight`, `CIS-Controls-v8`, `NZ-PSR`.

Completeness targets [OD-1]: ISO 93 Annex A + clauses 4.1-10.2 (`kind: "clause"`, `assessable: "no"`); SOC 2 61
(CC 33 + A 3 + C 2 + PI 5 + P 18); PCI 12 + 63 + scan-relevant level-3 leaves; NZPA IPP1-13 + IPP3A (`ref_status: "verify"`)
+ Part 6 ids; GDPR expanded article list; MX principle ids with `article_ref: null`, `ref_status: "verify"`; CSF hub 106 subcategories.
SOC 2 note (unit C2b): `CC6.4` (physical access) is `assessable: "no"`, unlike the rest of CC6.x, because site
controls need observation; this is recorded in the catalogue's `verify_items`.

---

## 8. Runner Phase 5 order and `-RematchOnly`

`tools/runner/run-engagement.ps1` Phase 5, each step in its own try/catch with a `$LASTEXITCODE` log line and
`Assert-NotStopped` before each target-contacting step:

1. `os_patch` (local) - unchanged.
2. Correlator -> `assets/inventory.json` - unchanged.
3. `device_fingerprint`, `exposure_rules`.
4. Credentialed collectors (target contact):
   a. `python -m axoltek.patch.remote_patch $EngagementDir --tier $CredentialedTier` when `$CredentialedScan` and `AXOLTEK_CRED_USER`/`AXOLTEK_CRED_PASS` are set;
   b. `python -m axoltek.patch.linux_ssh $EngagementDir --tier $CredentialedTier` when `$CredentialedScan` and `AXOLTEK_SSH_USER` and (`AXOLTEK_SSH_KEY` or `AXOLTEK_SSH_AGENT`) are set;
   c. `cloud_posture` (unchanged gate).
5. `python -m axoltek.intel.vuln_correlate $EngagementDir` (potential; moved here from before remote_patch).
6. `python -m axoltek.intel.host_vuln_match $EngagementDir` (offline; quiet no-op without software-inventory).
7. `python -m axoltek.intel.eol $EngagementDir` (offline).
8. `python -m axoltek.patch.hardening_rules $EngagementDir` (offline).
9. Phase 6 report (supersede and gap views run inside the model build).

Steps 5-8 make no network contact and run on every executed engagement. A text test asserts the order
(vuln_correlate after linux_ssh and remote_patch; host_vuln_match after both collectors).

**`-RematchOnly`** (new switch, requires an existing `-EngagementDir` with `scope.json`): skips phases 1-4 and the
step-4 collectors and runs only steps 5-9; no target contact, no credentials read. The GUI calls the Python
equivalent `axoltek.intel.host_vuln_match.rematch_engagement(eng)` and then the report build. Flow supported:
scan -> discover Debian 12 -> download Debian 12 data -> re-check.

Distributed: aggregators run steps 6-8 after aggregation (readers use `assets/**` globs); collectors may skip them.
Collectors that did run them (the runner default) need not: after a central step that really evaluated (its
"done" note key), the aggregator renames the collector copies it re-assessed (`<cid>__f-vuln-cred-NN*.md` for hosts
whose source family the central status evaluated, `<cid>__f-eol-NN*.md` for listed hosts, `<cid>__f-harden-NN*.md`
for rules with hosts of their platform) to `*.md.superseded`, recorded per step in
`aggregate-summary.json` `centralMatching[].supersededCollectorCopies`; copies for hosts it could not evaluate are
kept. Collector banner findings (`<cid>__f-vuln-*.md`) are staged unprefixed for the central host_vuln_match only.
A step whose own module is absent is a skip (`ok: null`); any other missing module is a failure (`ok: false`).

---

## 9. i18n, tests, fixtures

### 9.1 i18n rule [OD-9]

- Every user-facing UI/report chrome string, plain-language collector message, status label, banner, disclaimer,
  column header and help text goes into `CATALOG` (`tools/axoltek/i18n.py`) in English, inside a commented block
  per unit (`# ---- <unit>: credentialed depth ----`), and each new key is added as `["missing"]` for all 9 locales
  (`es fr de it pt ja ko zh-Hans zh-Hant`) in `tools/axoltek/locales/_meta/_known_gaps.json` (shape
  `{lang: {key: ["missing"]}}`). Run `tests/test_i18n_parity_strict.py` after.
- Key prefixes for this phase: `cred.` (collector and reach messages, command purposes `cred.cmd.<id>`, probe
  descriptions `cred.probe.<id>`), `vulndata.` (feed status/notes), `supersede.` (notes), `report.` (badges
  `report.badge_*`, per-host table, ruled-out appendix `report.ruled_out_*`), `gap.` (statuses, labels, caveats),
  `pack.` (auditor pack README, banners, column headers), `harden.` (section headings only), `help.cred.*`,
  `help.vulndata.*` (each with `title/what/when/safe/skip`, for P3).
- Rule data and reference data (hardening rule `title/what/why/fix/verify`, control catalogue titles) stay in their
  English JSON files and are translated like finding bodies by the report body translation path; matrix titles are
  shown in English plus the chosen language. Owner decision (Q10, P3): they stay English JSON data now; per-locale
  titles go into each data file's optional `i18n` map (catalogue controls: section 3.11; hardening rules: section
  3.9) during P4. They do not become CATALOG keys.
- Control IDs, framework names, the Apache-2.0 attribution line and data attribution strings are never translated.
- Report and pack in a non-English language show `report.translation_notice` ("English version prevails").
- Report body language, owner decision R6 (2026-12-04): the report body (finding titles, descriptions,
  remediation text, AI narrative) stays in **English** in every language by default; no language model is
  called. The chrome (headings, labels, legends, CATALOG text) and the reviewed hardening-rule sidecar wording
  (`data/hardening/i18n/`, applied by `localized_rule_fields`) stay translated. Every non-English posture
  report (HTML and Markdown), remediation plan and audience version shows `report.body_english_note` near
  the top. `build_report_variants` applies the same sidecar wording to a copy of the model, so the variants
  and the posture report carry identical finding text (resolves UAT R7). The local-LLM path in
  `report/report_translate.py` (with its degenerate-output and meaning guards) is kept behind the
  experimental opt-in `AXOLTEK_LLM_BODY_TRANSLATE=1` (es locally; other languages also need
  `AXOLTEK_CLOUD_TRANSLATE=1`); a translated report shows `legal.rpt_mt_label` instead of the English note,
  and the variants stay English because they read `report-model.json`. The statement above that rule data is
  "translated like finding bodies by the report body translation path" applies only under that opt-in.
  The AI narrative uses the same gate: `tools/Invoke-AiSynthesis.ps1` (`Test-AxoltekEnvOn`) falls back to English
  unless `AXOLTEK_LLM_BODY_TRANSLATE=1`, with es local and other languages also needing `AXOLTEK_CLOUD_TRANSLATE=1`
  (test: `test_ai_narrative_language_matches_body_translation_policy` runs the script block against
  `_body_translation_allowed`). Notices (W5 review): with English finding text a report shows only
  `report.body_english_note` (which now also says the English version prevails), at the top and in the legal
  footer; `report.translation_notice` and `legal.rpt_mt_label` appear only when `body_in_lang` is true.
  `render_variant` passes `body_in_lang=False`, so the audience versions no longer show `legal.rpt_mt_maybe`
  (that line remains only for HTML reports that do not set `body_in_lang`, such as the auditor pack).

### 9.2 Test conventions

- Location `tools/axoltek/tests/test_<module>.py`; pytest (unittest classes allowed); run
  `python -m pytest <paths> -q` from the repo root with the project's dev virtualenv interpreter
  (for example `<venv>/Scripts/python.exe`).
- Deterministic: inject `now_fn`, `resolver`, `executor`, `popen`, `opener`, `runner`; no real network, no real hosts,
  no secrets, no reliance on installed `ssh`, `pwsh` or feeds. Temporary engagement folders via `tempfile`.
- Every collector test engagement includes a valid synthetic `authorization` record. There is no shared helper
  module: each collector test file builds its own synthetic engagement (`_mk_eng` / `_auth_record` in
  `test_remote_patch.py`, `make_eng` in `test_linux_ssh.py`, `_record` / `_scope` in `test_cred_gate.py`,
  `_auth_master` in `test_distributed.py`).
- Required test files: `test_cred_gate.py`, `test_authorization_record.py`, `test_check_results.py`,
  `test_collector_evidence.py` (also covers `guard/evidence.py`, together with `test_cred_gate.py`),
  `test_win_inventory.py`, `test_ssh_exec.py`, `test_ssh_hostkeys.py`, `test_linux_commands.py`, `test_linux_ssh.py`,
  `test_hardening_rules.py`, `test_evr.py`, `test_feed_fetch.py`, `test_msrc.py`, `test_osv.py`, `test_eol.py`,
  `test_host_vuln_match.py`, `test_vuln_content_sync.py`, `test_report_supersede.py`,
  `test_lifecycle_cve_migration.py`, `test_control_catalogue_schema.py` plus `test_catalogue_iso27001.py`,
  `test_catalogue_soc2.py`, `test_catalogue_pci.py`, `test_catalogue_privacy.py`, `test_catalogue_hipaa.py`
  (catalogue completeness), `test_no_verbatim_standard_text.py`, `test_check_control_map_v2.py`, `test_gap_view.py`,
  `test_auditor_pack_v2.py`; extend `test_remote_patch.py`, `test_environment_profile.py`, `test_distributed.py`.
  `test_control_catalogue_attribution.py` is unchanged: it globs `data/controls/*.json`, so it already covers the new
  catalogues.
- Safety assertions that must exist: no `Win32_Product`/write cmdlets in probes; allow-list constancy; sudo absent
  unless both flags; argv golden; no secret in any written file; HKCU never rules out; Linux never NVD-matched;
  hostkey mismatch stops the host; not_assessable never becomes gap/no-gap; no forbidden words in gap/pack output.

### 9.3 Fixture locations (synthetic only; RFC 5737 / RFC 1918 example addresses, `example.invalid` names)

| Path | Contents |
|---|---|
| `tools/axoltek/tests/fixtures/winrm/` | WinRM probe JSON samples (`patch.json`, `inventory.json`, `inventory-dc.json`, `config.json`, `config-dc.json`) |
| `tools/axoltek/tests/fixtures/ssh/` (A3; was `credentialed/`) | ssh-keyscan outputs, dpkg/rpm/apk listings, os-release variants, sshd_config samples, `ss` / `stat` / `getent` outputs |
| `tools/axoltek/tests/fixtures/vulncontent/` | trimmed synthetic CVRF JSON (2 CVEs, 3 products), synthetic OSV records (zip built in-test from dicts), endoflife.date sample, NVD gzip sample |
| `tools/axoltek/tests/fixtures/compliance/` | small catalogue / check-map / check-results samples for gap view and pack tests |

Hardening tests (`test_hardening_rules.py`) build their synthetic host-config documents in-test; there is no
`fixtures/hardening/` folder.

JSON fixtures are covered by `REUSE.toml` (`tools/**/*.json`, Apache-2.0). No real vendor data is committed.

---

## 10. Open questions and items needing counsel

Owner / maintainer questions:

Status (P3, owner decisions): the defaults below are ACCEPTED for questions 1-5 and 12. Question 10 is decided
(English JSON data now, optional per-control / per-rule `i18n` maps filled in P4; sections 3.9, 3.11, 9.1).
Question 11 is verified and fixed (section 5.3). Questions 6-9 stay open until checked against the external sources
named in them.

1. **Distributed pins:** implemented as filtered distribution (design-AB 14 default, A3): `scope_split.write_slices`
   reads the master engagement's pins (default: the folder holding the master file, or `pins_source=`), refuses the
   whole split if they fail the integrity check, and gives each slice only the pins for hosts inside its own
   `inScopeCidrs`/`inScopeHosts` (never an `outOfScope` literal/CIDR). Each slice gets the live pin file, an anchored
   snapshot (kind `ssh_hostkey_pins`) and a provenance record `evidence/credentialed/pins/distributed-from.json`
   (kind `ssh_hostkey_pins_distributed`, master pin file sha256). Because only `scope.json` is signed
   (New-CollectorScope.ps1) and the slice manifest travels unsigned, the slice pin file's sha256 is written into the
   slice scope as `distributedCollector.sshPinsSha256` BEFORE it is written/signed; `ssh_hostkeys.pins_integrity_issue`
   (the gate) refuses a pin file that differs from it (or is missing), and `save_pins` on a pin-bound collector is
   refused (`cred.hostkey.pins_distributed`: approve on the master and re-split). A re-split that leaves a slice
   without pins but finds an earlier pin file there writes an anchored, bound EMPTY set (revocation). A slice that
   never had pins stays unbound and its collector approves its own keys (residual: an unbound slice folder can be
   given a planted pin file in transit, as for any unsigned engagement folder).
   Confirm this default, or switch back to collector-only approval.
2. **Primary-CVE churn:** `asset_key <ip>:<primaryCVE>` can change when a higher-priority CVE joins a group, which
   resets lifecycle age for that group. Alternative: `<ip>:pkg:<source>` / `<ip>:kb:<KB>` keys (would need a
   kev_fastlane parsing change).
3. **"likely (credentialed version)"** merges potential findings but never rules out. Confirm.
4. **Hardening grouping** per rule (lifecycle granularity per rule, not per host). Confirm.
5. **MSRC history depth** default 24 months; hosts behind further are reported as "more than 24 months behind / EOL".
6. **endoflife.date API:** confirm `/api/v1/products/full` (bulk) is current; fallback is per-slug over the full fixed slug list.
7. **OSV ecosystem names** (Ubuntu LTS/Pro strings, Red Hat / SUSE availability, Alpine `v3.x`, AlmaLinux/Rocky binary vs
   source names) verified against `ecosystems.txt` before coding the table.
8. **Windows OpenSSH** behaviour of `-F none` and `HostKeyAlgorithms` on shipped 8.x/9.x builds (fallback: empty temp config).
9. **NZISM id inconsistency** between `data/controls/nzism.json` and `report/compliance_map.py`; verify against the
   current NZISM before changing ids (aliases keep old ids resolving).
10. **OD-9 scope:** this contract treats control titles and hardening rule texts as data (English JSON, translated like
    finding bodies) rather than ~500 CATALOG keys. Confirm, or move them into CATALOG in P4.
11. **WinRM password over stdin** is a behaviour change from env-only; confirm on Windows PowerShell 5.1 and pwsh 7.
12. **Scope rewrite by the GUI:** `hydrate_scope_file` rebuilds `credentialedScope` from an allowlist; P3 must also
    preserve `authorization` and `reporting` (and refuse to rewrite a signed scope).

Counsel (append to the private counsel file as Q14 onwards):

13. Complete enumerated ID lists with own-words titles (ISO Annex A 93 + clause pointers, AICPA TSC 61, PCI DSS 63+):
    compilation / substantial-part risk; adequacy of the 90-character, no-sentence paraphrase rule; machine translation of paraphrases.
14. PCI SSC: mapping to requirement numbers and naming "PCI DSS" in an Apache-2.0 tool that others may use commercially; adequacy of not-ASV / not-QSA disclaimers.
15. AICPA: commercial use of TSC criterion IDs and "SOC 2" wording.
16. Whether consulting NIST's published ISO 27001 <-> CSF 2.0 informative mapping to check our mapping makes ours derivative.
17. Feed terms: MSRC API terms (commercial/hosted editions, caching in signed distributed bundles); OSV per-source
    licences in derived findings; Ubuntu (possible CC-BY-SA) and Debian terms and whether ShareAlike reaches reports or
    cached indexes; "changes" statements for Red Hat data.
18. Crimes Act s252 and equivalents (CFAA, CMA, AU Criminal Code 10.7): who may authorise credentialed access for
    MSP-managed, provider-hosted and BYOD systems; whether the authorization record plus signed letter suffices; effect on
    the s251 / CMA s3A "designed for" analysis.
19. Privacy: operator as agency acting for the client (s11) for credentialed inventory; whether ecosystem-name disclosure
    to OSV/Microsoft needs client consent; adequacy of the DPA template for GDPR Art.28; local-admin names as personal data.
20. Mexico: article numbers in the LFPDPPP (DOF 2025-03-20, as later reformed) for security measures, breach notification and
    confidentiality; status of the 2011 Reglamento; whether legal text may be quoted.
21. NZ Privacy Amendment Act 2025: IPP3A text and commencement date; Part 6 section numbers.
22. Translations: effect of "English prevails" in machine-translated reports (B2B, EU, NZ).
23. CLA: catalogue contributions by people bound by ISO / PCI / AICPA licence terms.
24. Fair Trading Act s9/s13, ACL s18, FTC Act s5: whether "no gap observed", "readiness" wording plus disclaimers avoid
    misleading representations.
25. CIS NC terms in commercial builds (numbers without names) and unverified CIS / Microsoft baseline cross-reference IDs.
26. Evidence pack wording: "tamper-evident chain of custody" and the disclaimers needed so it is not represented as forensic evidence.
