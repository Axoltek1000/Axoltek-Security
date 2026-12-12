# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Cloud/hybrid read-only posture discovery (roadmap Phase 5).

For each cloud the operator has authorized in scope.json (credentialedScope.cloudTenants), a
READ-ONLY global reading account enumerates a starter set of high-value identity/config posture
signals via the provider CLI, and rules turn those signals into F-CLOUD-* findings that flow into
the report. Mirrors the hardened Phase-4 collector (remote_patch.py):

Safety invariants:
  * READ-ONLY. Only read/list/get/show CLI verbs are ever run (see _PROVIDER_PROBE); no create/set/
    delete/put. Least-privilege roles (Entra Global Reader + Azure Reader/Security Reader; AWS
    SecurityAudit + ViewOnlyAccess; GCP Security Reviewer + Cloud Asset Viewer) suffice.
  * EPHEMERAL CREDENTIALS from provider-standard env vars the run path sets for this run only; never
    written to scope.json, findings, logs, or disk; never on a command line.
  * GATED: runs a provider only when tier>=2 AND that provider is authorized in scope.json AND its
    credentials are present. Any gate not met -> that provider is skipped (fails closed).
  * No live cloud was available to validate the default CLI executors; rules + gating are covered by
    tests with injected executors, and a missing/again-unauthenticated CLI degrades to a safe skip.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

PROVIDERS = ("entra", "azure", "aws", "gcp")
_PROVIDER_LABEL = {"entra": "Microsoft Entra / Azure", "azure": "Microsoft Azure",
                   "aws": "AWS", "gcp": "Google Cloud"}

# Provider-standard env var names that must all be present for us to attempt that cloud.
_PROVIDER_ENV = {
    "aws": ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"),
    "entra": ("AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_CLIENT_SECRET"),
    "azure": ("AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_CLIENT_SECRET"),
    "gcp": ("GOOGLE_APPLICATION_CREDENTIALS",),
}

# One read-only probe command per provider (expensive breadth lives in the dedicated skills).
_PROVIDER_PROBE = {
    "aws": ["aws", "iam", "get-account-summary", "--output", "json"],
    "entra": ["az", "ad", "signed-in-user", "show", "--output", "json"],
    "gcp": ["gcloud", "projects", "list", "--format=json"],
}


def _creds_present(provider: str) -> bool:
    return all(os.environ.get(v) for v in _PROVIDER_ENV.get(provider, ()))


def _cli_executor(provider: str, timeout: float = 60.0) -> Dict[str, Any]:
    """Default executor: run the provider's read-only probe. Graceful skip if the CLI is absent or
    the call fails (e.g. not authenticated) so an un-provisioned environment is a safe no-op."""
    cmd = _PROVIDER_PROBE.get(provider)
    if not cmd:
        return {"error": "no probe for provider"}
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except FileNotFoundError:
        return {"error": f"{cmd[0]} CLI not installed"}
    except subprocess.TimeoutExpired:
        return {"error": "timeout"}
    if proc.returncode != 0:
        return {"error": (proc.stderr or "probe failed").strip()[:200]}
    try:
        return {"raw": json.loads(proc.stdout or "null")}
    except Exception:
        return {"error": "unparseable probe output"}


# ---- Rules: signals -> findings. Each takes the raw probe dict and returns finding dicts. ----
def _aws_rules(raw: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    summ = (raw or {}).get("SummaryMap") if isinstance(raw, dict) else None
    if not isinstance(summ, dict):
        return out
    if summ.get("AccountMFAEnabled", 1) == 0:
        out.append({"check": "aws-root-mfa", "severity": "Critical",
                    "title": "AWS root account has no MFA",
                    "impact": "The AWS root user can do anything in the account; without MFA a leaked password is full compromise.",
                    "fix": "Enable a hardware or virtual MFA device on the AWS root user immediately."})
    if summ.get("AccountAccessKeysPresent", 0) == 1:
        out.append({"check": "aws-root-access-keys", "severity": "Critical",
                    "title": "AWS root account has active access keys",
                    "impact": "Root access keys are long-lived all-powerful credentials and a top breach vector.",
                    "fix": "Delete the AWS root access keys; use IAM roles/users with least privilege instead."})
    users, mfa = summ.get("Users", 0), summ.get("MFADevices", 0)
    if isinstance(users, int) and isinstance(mfa, int) and users > mfa:
        out.append({"check": "aws-users-without-mfa", "severity": "High",
                    "title": f"AWS has {users - mfa} IAM user(s) without an MFA device",
                    "impact": "IAM users without MFA are easy targets for credential theft and password spray.",
                    "fix": "Require MFA for all IAM users (an IAM policy condition) and register devices."})
    return out


def _entra_rules(raw: Any) -> List[Dict[str, Any]]:
    # Signals the caller/tests inject; the default probe only confirms access. Breadth lives in the
    # entra-m365-review skill. A minimal, safe starter rule set keyed off commonly-available fields.
    out: List[Dict[str, Any]] = []
    if not isinstance(raw, dict):
        return out
    if raw.get("securityDefaultsEnabled") is False and not raw.get("conditionalAccessEnabled"):
        out.append({"check": "entra-no-baseline-mfa", "severity": "High",
                    "title": "Entra tenant has neither Security Defaults nor Conditional Access MFA",
                    "impact": "Without baseline MFA, accounts are exposed to password spray and phishing.",
                    "fix": "Enable Security Defaults, or Conditional Access policies that require MFA."})
    ga = raw.get("globalAdminCount")
    if isinstance(ga, int) and ga > 5:
        out.append({"check": "entra-too-many-global-admins", "severity": "Medium",
                    "title": f"Entra tenant has {ga} Global Administrators",
                    "impact": "Excess global admins widen the blast radius of any single account compromise.",
                    "fix": "Reduce Global Admins to the minimum (Microsoft suggests <5) and use PIM for just-in-time roles."})
    return out


def _gcp_rules(raw: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if isinstance(raw, dict):
        if isinstance(raw.get("primitiveOwnerCount"), int) and raw["primitiveOwnerCount"] > 0:
            out.append({"check": "gcp-primitive-owner", "severity": "Medium",
                        "title": f"GCP uses the basic Owner role on {raw['primitiveOwnerCount']} binding(s)",
                        "impact": "The legacy Owner role grants broad write access; Google recommends predefined least-privilege roles.",
                        "fix": "Replace basic Owner/Editor bindings with predefined roles scoped to need."})
        if isinstance(raw.get("publicBuckets"), int) and raw["publicBuckets"] > 0:
            out.append({"check": "gcp-public-buckets", "severity": "High",
                        "title": f"GCP has {raw['publicBuckets']} publicly-accessible storage bucket(s)",
                        "impact": "Public buckets have leaked large datasets; allUsers/allAuthenticatedUsers access is high risk.",
                        "fix": "Remove allUsers/allAuthenticatedUsers IAM bindings and enable public access prevention."})
    return out


_RULES = {"aws": _aws_rules, "entra": _entra_rules, "gcp": _gcp_rules}


def _one_line(s: str) -> str:
    return " ".join(str(s).split())


def collect_cloud(providers: List[str],
                  executor: Optional[Callable[[str], Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    """Run each provider's read-only probe and apply its rules. Returns finding dicts (+ provider)."""
    ex = executor or _cli_executor
    findings: List[Dict[str, Any]] = []
    for prov in providers:
        res = ex(prov)
        if not isinstance(res, dict) or res.get("error"):
            continue
        raw = res.get("raw") if "raw" in res else res
        for f in _RULES.get(prov, lambda _r: [])(raw):
            f["provider"] = prov
            findings.append(f)
    return findings


def write_cloud_findings(engagement_dir: str, tier: int = 1,
                         executor: Optional[Callable[[str], Dict[str, Any]]] = None,
                         creds_present_fn: Optional[Callable[[str], bool]] = None) -> Dict[str, Any]:
    """Gated entry. No-op (safe) unless tier>=2. Runs only the clouds that are BOTH authorized in
    scope.json AND have credentials present. Writes F-CLOUD-*.md (workstream=cloud)."""
    eng = Path(engagement_dir)
    try:
        tier = int(tier)
    except Exception:
        tier = 1
    if tier < 2:
        return {"findings": [], "written_findings": [], "note": "cloud discovery needs Tier 2+; skipped"}
    if (eng / "STOP").exists():
        return {"findings": [], "written_findings": [], "note": "STOP flag present; cloud discovery aborted"}

    try:
        scope = json.loads((eng / "scope.json").read_text(encoding="utf-8-sig"))
    except Exception:
        scope = {}
    if not isinstance(scope, dict):
        scope = {}
    authorized = []
    for t in ((scope.get("credentialedScope") or {}).get("cloudTenants") or []):
        p = str((t or {}).get("provider") or "").strip().lower()
        if p in PROVIDERS and p not in authorized:
            authorized.append(p)
    if not authorized:
        return {"findings": [], "written_findings": [], "note": "no authorized cloud tenants in scope; skipped"}

    creds_fn = creds_present_fn or _creds_present
    runnable = [p for p in authorized if creds_fn(p)]
    skipped = [p for p in authorized if p not in runnable]
    if not runnable:
        return {"findings": [], "written_findings": [],
                "note": f"authorized cloud(s) {authorized} have no credentials in environment; skipped"}

    findings = collect_cloud(runnable, executor=executor)
    (eng / "findings").mkdir(parents=True, exist_ok=True)
    written = []
    for i, f in enumerate(findings, start=1):
        fid = f"F-CLOUD-{i:02d}"
        safe = f"{f['provider']}_{f['check']}".replace(".", "_")
        fields = {
            "id": fid, "title": _one_line(f["title"]), "severity": f["severity"],
            "severity_rationale": f"Read-only {_PROVIDER_LABEL.get(f['provider'], f['provider'])} posture check.",
            "cvss": "n/a (not scored)", "cvss_version": "n/a", "cve": "n/a (no CVE)",
            "workstream": "cloud", "assets": _one_line(_PROVIDER_LABEL.get(f["provider"], f["provider"])),
            "status": "candidate", "check_id": f["check"], "asset_key": f"{f['provider']}:{f['check']}",
            "kev": "n/a (no CVE)", "epss": "not checked", "ssvc_decision": "not assessed",
            "confidence": "confirmed (credentialed read-only)",
            "description": _one_line(f["title"] + " - from an authenticated, read-only cloud check."),
            "evidence": f"credentialed {f['provider']} read-only API/CLI query",
            "attack_path": "An attacker abuses the weak cloud configuration to access data or escalate privilege.",
            "mitre_attack": "T1078.004 Valid Accounts: Cloud Accounts; T1098 Account Manipulation",
            "business_impact": _one_line(f["impact"]),
            "remediation": _one_line(f["fix"]),
            "detection_engineering": "Monitor cloud audit logs (CloudTrail / Entra sign-in & audit / GCP Cloud Audit Logs) for this condition.",
            "verification_steps": f"Re-run the read-only {f['provider']} check after remediation and confirm it is resolved.",
            "owner": "Cloud / platform team", "effort": "Low",
            "framework_refs": "CIS Cloud Foundations Benchmarks; NIST CSF PR.AC; CSA CCM",
        }
        path = eng / "findings" / f"{fid.lower()}-{safe}.md"
        path.write_text("\n".join(f"{k}: {v}" for k, v in fields.items()) + "\n", encoding="utf-8")
        written.append(str(path))
    note = f"cloud discovery: {len(runnable)} cloud(s) scanned, {len(findings)} finding(s)"
    if skipped:
        note += f"; skipped (no creds): {skipped}"
    return {"findings": findings, "written_findings": written, "note": note}


# ---------------------------------------------------------------------------
# Deep control-plane posture (roadmap follow-up): AWS Security Hub / Inspector /
# Config / EC2+SG, Azure Defender for Cloud / Resource Graph. Normalizes native
# output into the SAME finding schema and the inventory.json asset/egress schema
# the report engine already consumes, so the branded report renders cloud results
# with no report-engine changes.
# ---------------------------------------------------------------------------

def _authorized_providers(scope: Dict[str, Any]) -> List[str]:
    authorized: List[str] = []
    for t in ((scope.get("credentialedScope") or {}).get("cloudTenants") or []):
        p = str((t or {}).get("provider") or "").strip().lower()
        if p in PROVIDERS and p not in authorized:
            authorized.append(p)
    return authorized


def _merge_cloud_assets(eng: Path, assets: List[Dict[str, Any]], demo_mode: bool) -> int:
    """Merge cloud asset entries into assets/inventory.json (the schema model.py, mask.py
    and environment_profile.py read). Existing (network-scan) hosts are preserved; cloud
    assets are de-duplicated by hostname+notes. In a production run synthetic assets are
    never written (provenance invariant)."""
    if not assets:
        return 0
    assets = [a for a in assets if demo_mode or not a.get("synthetic")]
    if not assets:
        return 0
    inv_path = eng / "assets" / "inventory.json"
    inv_path.parent.mkdir(parents=True, exist_ok=True)
    existing: List[Dict[str, Any]] = []
    if inv_path.exists():
        try:
            loaded = json.loads(inv_path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                existing = loaded
            elif isinstance(loaded, dict) and isinstance(loaded.get("hosts"), list):
                existing = loaded["hosts"]
        except Exception:
            existing = []
    seen = {(h.get("hostname", ""), h.get("notes", "")) for h in existing if isinstance(h, dict)}
    added = 0
    for a in assets:
        key = (a.get("hostname", ""), a.get("notes", ""))
        if key in seen:
            continue
        existing.append(a)
        seen.add(key)
        added += 1
    tmp = inv_path.with_name(inv_path.name + f".tmp-{os.getpid()}")
    tmp.write_text(json.dumps(existing, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, inv_path)
    return added


def _write_cpost_finding(eng: Path, fid: str, f: Dict[str, Any], demo_mode: bool) -> str:
    label = _PROVIDER_LABEL.get(f.get("provider", ""), f.get("provider", "cloud"))
    source = f.get("source", "cloud")
    cve = f.get("cve") or "n/a (no CVE)"
    fields = {
        "id": fid, "title": _one_line(f["title"]), "severity": f["severity"],
        "severity_rationale": f"Read-only {label} control-plane posture via {source}.",
        "cvss": "n/a (not scored)", "cvss_version": "n/a", "cve": cve,
        "workstream": "cloud", "assets": _one_line(f.get("resource") or label),
        "status": "candidate", "check_id": _one_line(f.get("check") or source),
        "asset_key": f"{f.get('provider','cloud')}:{_one_line(f.get('resource') or f.get('check') or source)}",
        "source": source, "synthetic": "true" if demo_mode else "false",
        "kev": "n/a" if cve.startswith("n/a") else "check on enrichment",
        "epss": "n/a" if cve.startswith("n/a") else "check on enrichment",
        "ssvc_decision": "not assessed",
        "confidence": "confirmed (credentialed read-only)",
        "description": _one_line(f.get("impact") or f["title"]) + f" (source: {label} {source})",
        "evidence": f"credentialed {f.get('provider','cloud')} read-only API query ({source}); assets/cloud-tenant-posture.json",
        "attack_path": _one_line(f.get("impact") or "An attacker abuses this cloud exposure to reach data or escalate privilege."),
        "mitre_attack": _one_line(f.get("mitre") or "T1078.004 Valid Accounts: Cloud Accounts"),
        "business_impact": _one_line(f.get("impact") or ""),
        "remediation": _one_line(f.get("fix") or "Apply the provider's recommended remediation."),
        "detection_engineering": "Monitor cloud audit logs (CloudTrail / Azure Activity Log) for this condition and re-run the posture check.",
        "verification_steps": f"Re-run the read-only {source} check after remediation and confirm it is resolved.",
        "owner": "Cloud / platform team", "effort": "Medium",
        "framework_refs": _one_line(f.get("framework") or "CIS Cloud Foundations; NIST CSF; CSA CCM"),
    }
    safe = f"{f.get('provider','cloud')}_{f.get('source','x')}_{f.get('check','x')}"
    safe = re.sub(r"[^A-Za-z0-9_-]+", "_", safe)[:60].strip("_").lower()
    path = eng / "findings" / f"{fid.lower()}-{safe}.md"
    path.write_text("\n".join(f"{k}: {v}" for k, v in fields.items()) + "\n", encoding="utf-8")
    return str(path)


def write_cloud_posture(engagement_dir: str, tier: int = 1,
                        aws_executor: Optional[Callable] = None,
                        azure_executor: Optional[Callable] = None,
                        creds_present_fn: Optional[Callable[[str], bool]] = None,
                        demo_mode: bool = False) -> Dict[str, Any]:
    """Deep read-only control-plane posture collection + normalization.

    Gated identically to write_cloud_findings (Tier 2+, authorized tenants, creds present,
    no STOP). For each runnable AWS/Azure tenant it queries Security Hub / Inspector /
    Config / EC2+SG (AWS) and Defender for Cloud / Resource Graph (Azure), normalizes to
    the report finding schema (findings/F-CPOST-*.md), merges cloud resources into
    assets/inventory.json, and writes the raw normalized artifact assets/cloud-tenant-posture.json
    (stamped with provenance so model.py's synthetic filter applies)."""
    from axoltek.cloud import collectors as cc

    eng = Path(engagement_dir)
    try:
        tier = int(tier)
    except Exception:
        tier = 1
    if tier < 2:
        return {"findings": [], "written_findings": [], "assets_added": 0,
                "note": "cloud posture needs Tier 2+; skipped"}
    if (eng / "STOP").exists():
        return {"findings": [], "written_findings": [], "assets_added": 0,
                "note": "STOP flag present; cloud posture aborted"}

    try:
        scope = json.loads((eng / "scope.json").read_text(encoding="utf-8-sig"))
    except Exception:
        scope = {}
    if not isinstance(scope, dict):
        scope = {}
    authorized = _authorized_providers(scope)
    # Only providers with a deep collector (aws/azure/entra).
    authorized = [p for p in authorized if p in cc.COLLECTORS]
    if not authorized:
        return {"findings": [], "written_findings": [], "assets_added": 0,
                "note": "no authorized AWS/Azure tenants in scope; skipped"}

    creds_fn = creds_present_fn or _creds_present
    runnable = [p for p in authorized if creds_fn(p)]
    skipped = [p for p in authorized if p not in runnable]
    if not runnable:
        return {"findings": [], "written_findings": [], "assets_added": 0,
                "note": f"authorized cloud(s) {authorized} have no credentials; skipped"}

    executors = {"aws": aws_executor, "azure": azure_executor, "entra": azure_executor}
    all_findings: List[Dict[str, Any]] = []
    all_assets: List[Dict[str, Any]] = []
    all_telemetry: List[Dict[str, Any]] = []
    posture: Dict[str, Any] = {}
    errors: Dict[str, Any] = {}
    for prov in runnable:
        collector = cc.COLLECTORS[prov]
        res = collector(executor=executors.get(prov), synthetic=demo_mode)
        all_findings.extend(res.get("findings", []))
        all_assets.extend(res.get("assets", []))
        all_telemetry.extend(res.get("telemetry", []) or [])
        posture[prov] = {
            "account": res.get("account", ""),
            "findings_count": len(res.get("findings", [])),
            "assets_count": len(res.get("assets", [])),
            "errors": res.get("errors", {}),
        }
        if res.get("errors"):
            errors[prov] = res["errors"]

    # In production, never write synthetic findings/assets (provenance invariant).
    if not demo_mode:
        all_findings = [f for f in all_findings if not f.get("synthetic")]
        all_assets = [a for a in all_assets if not a.get("synthetic")]

    # Raw normalized artifact (the Phase 3b cloud-tenant-posture.json hook), provenance-stamped.
    (eng / "assets").mkdir(parents=True, exist_ok=True)
    artifact = {
        "schema": "axoltek.cloud-posture/1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "demo_mode": bool(demo_mode),
        "synthetic": bool(demo_mode),
        "providers": posture,
    }
    (eng / "assets" / "cloud-tenant-posture.json").write_text(
        json.dumps(artifact, ensure_ascii=False, indent=2), encoding="utf-8")

    (eng / "findings").mkdir(parents=True, exist_ok=True)
    written: List[str] = []
    for i, f in enumerate(all_findings, start=1):
        written.append(_write_cpost_finding(eng, f"F-CPOST-{i:02d}", f, demo_mode))

    assets_added = _merge_cloud_assets(eng, all_assets, demo_mode)

    # D-0 telemetry prerequisites (CloudTrail data events, Azure diagnostic settings) merged into
    # the shared findings/telemetry-prereqs.json contract (other producers' checks are kept).
    if all_telemetry:
        from axoltek.cloud import telemetry as tel
        try:
            tel.merge_checks(str(eng), all_telemetry, synthetic=demo_mode)
        except OSError:
            errors.setdefault("telemetry", "could not write findings/telemetry-prereqs.json")

    note = (f"cloud posture: {len(runnable)} cloud(s) [{', '.join(runnable)}], "
            f"{len(all_findings)} finding(s), {assets_added} asset(s)")
    if skipped:
        note += f"; skipped (no creds): {skipped}"
    return {"findings": all_findings, "written_findings": written,
            "assets_added": assets_added, "errors": errors, "note": note}


def _creds_env_present() -> bool:
    return bool(os.environ.get("AWS_ACCESS_KEY_ID") or os.environ.get("AZURE_CLIENT_ID")
                or os.environ.get("GOOGLE_APPLICATION_CREDENTIALS"))


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description="Cloud/hybrid read-only posture discovery (Tier 2+)")
    ap.add_argument("engagement")
    ap.add_argument("--tier", type=int, default=1)
    ap.add_argument("--demo-mode", action="store_true",
                    help="Stamp artifacts synthetic (model.py filters these in production)")
    args = ap.parse_args()
    # IAM account-summary rules (root MFA / access keys / users without MFA).
    res = write_cloud_findings(args.engagement, tier=args.tier)
    print(f"cloud IAM posture: {len(res['findings'])} finding(s) ({res.get('note','')})")
    # Deep control-plane posture (Security Hub / Inspector / Config / Defender / Resource Graph).
    res2 = write_cloud_posture(args.engagement, tier=args.tier, demo_mode=args.demo_mode)
    print(f"cloud control-plane posture: {len(res2['findings'])} finding(s), "
          f"{res2.get('assets_added', 0)} asset(s) ({res2.get('note','')})")


if __name__ == "__main__":
    main()
