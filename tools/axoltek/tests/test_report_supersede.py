# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""report/supersede.py: confirmed (credentialed) supersedes potential (version banner).

docs/CREDENTIALED-DEPTH-DESIGN.md 6.1 / owner decision 6. Synthetic data only: RFC 5737 /
RFC 1918 example addresses, made-up finding ids, no network, no hosts.
"""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest

from axoltek.lifecycle.store import finding_fingerprint, load_triage
from axoltek.report import supersede as sup

IP_LNX = "10.0.30.5"
IP_WIN = "10.0.10.5"
IP_OTHER = "192.0.2.10"


def _potential(fid, ip, cve, **kw):
    f = {"id": fid, "title": f"openssh 9.2 on {ip} is affected by {cve}", "severity": "High",
         "severity_normalized": "High", "cve": cve, "check_id": "cve-on-host", "asset_key": f"{ip}:{cve}",
         "confidence": "potential", "match_source": "nvd-banner", "workstream": "patch",
         "evidence": "engagement/assets/inventory.json (nmap -sV service banner)"}
    f.update(kw)
    return f


def _cred(fid, ip, cve, related="", conf="confirmed (credentialed)", **kw):
    f = {"id": fid, "title": f"openssh on {ip} is missing security fixes", "severity": "Critical",
         "severity_normalized": "Critical", "cve": cve, "check_id": "cve-on-host", "asset_key": f"{ip}:{cve}",
         "confidence": conf, "match_source": "osv:Debian:12", "related_cves": related, "workstream": "patch",
         "evidence": "evidence/credentialed/20261128T030000Z-a1b2c3/10_0_30_5/pkg.dpkg.txt sha256:00ab"}
    f.update(kw)
    return f


def _cve_entry(status, authoritative=True, origin="dpkg", source="osv:Debian:12", **kw):
    e = {"status": status, "authoritative": authoritative, "source": source, "package": "openssh",
         "installed": "1:9.2p1-2+deb12u3", "fixed": "1:9.2p1-2+deb12u3", "advisory": "DSA-0000-1",
         "origin": origin, "kb": None}
    e.update(kw)
    return e


def _hvs_doc(hosts, content_as_of=None):
    return {"schema": "axoltek.host-vuln-status/1", "generated_at": "2026-11-28T03:00:00Z",
            "content_as_of": content_as_of or {"osv:Debian:12": "2026-11-27T21:10:00Z", "msrc": "2026-11-27T22:00:00Z"},
            "hosts": hosts}


def _host(ip, cves, sources=("osv:Debian:12",), notes=None, collector="ssh"):
    return {"ip": ip, "collector": collector, "evaluated_sources": list(sources),
            "source_notes": notes or {s: None for s in sources}, "cves": cves}


def _write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


# --------------------------------------------------------------------------- tiers
@pytest.mark.parametrize("value,tier", [
    ("confirmed (credentialed)", sup.TIER_CONFIRMED),
    ("Confirmed", sup.TIER_CONFIRMED),
    ("likely (credentialed version)", sup.TIER_LIKELY),
    ("potential", sup.TIER_POTENTIAL),
    ("potential (version-based)", sup.TIER_POTENTIAL),
    ("", sup.TIER_UNSPECIFIED),
    (None, sup.TIER_UNSPECIFIED),
    ("nuclei-verified", sup.TIER_UNSPECIFIED),
])
def test_confidence_tier(value, tier):
    assert sup.confidence_tier(value) == tier


def test_finding_ip_cve():
    assert sup.finding_ip_cve(_potential("F-VULN-01", IP_LNX, "CVE-2024-6387")) == (IP_LNX, "CVE-2024-6387")
    assert sup.finding_ip_cve({"asset_key": "rule:AXH-LNX-001", "cve": "CVE-2024-6387"}) is None
    assert sup.finding_ip_cve({"asset_key": f"{IP_LNX}:x", "cve": "n/a (no CVE)"}) is None


# --------------------------------------------------------------------------- merge
def test_merge_into_related_cve_records_alias_and_badge(tmp_path):
    p = _potential("F-VULN-03", IP_LNX, "CVE-2024-6387")
    c = _cred("F-VULN-CRED-01", IP_LNX, "CVE-2024-1111", related="CVE-2024-6387, CVE-2024-2222")
    before = copy.deepcopy([p, c])
    out, res = sup.apply_supersede([p, c], tmp_path, host_vuln_status={"hosts": {}})
    assert [f["id"] for f in out] == ["F-VULN-CRED-01"]
    merged = out[0]
    assert merged["merged_from"] == "F-VULN-03"
    assert merged["confidence_badge"] == sup.TIER_CONFIRMED
    assert merged["confidence_badge_key"] == "report.badge_confirmed_cred"
    assert merged["cve"] == "CVE-2024-1111" and merged["asset_key"] == f"{IP_LNX}:CVE-2024-1111"
    assert "; earlier version-banner match: engagement/assets/inventory.json" in merged["evidence"]
    assert "\n" not in merged["evidence"]
    assert res["merged"] == 1
    assert res["lifecycle_aliases"] == {finding_fingerprint(p): finding_fingerprint(c)}
    assert [p, c] == before, "input findings must not be mutated"


def test_merge_same_primary_cve_has_no_alias(tmp_path):
    p = _potential("F-VULN-01", IP_LNX, "CVE-2024-6387")
    c = _cred("F-VULN-CRED-01", IP_LNX, "CVE-2024-6387", conf="likely (credentialed version)")
    out, res = sup.apply_supersede([p, c], tmp_path, host_vuln_status={"hosts": {}})
    assert len(out) == 1 and out[0]["confidence_badge"] == sup.TIER_LIKELY
    assert res["lifecycle_aliases"] == {}


def test_merge_prefers_credentialed_finding_whose_primary_is_the_cve(tmp_path):
    p = _potential("F-VULN-01", IP_LNX, "CVE-2024-6387")
    c1 = _cred("F-VULN-CRED-01", IP_LNX, "CVE-2024-0001", related="CVE-2024-6387")
    c2 = _cred("F-VULN-CRED-02", IP_LNX, "CVE-2024-6387")
    out, _ = sup.apply_supersede([p, c1, c2], tmp_path, host_vuln_status={"hosts": {}})
    by_id = {f["id"]: f for f in out}
    assert by_id["F-VULN-CRED-02"].get("merged_from") == "F-VULN-01"
    assert "merged_from" not in by_id["F-VULN-CRED-01"]


def test_no_merge_across_hosts(tmp_path):
    p = _potential("F-VULN-01", IP_OTHER, "CVE-2024-6387")
    c = _cred("F-VULN-CRED-01", IP_LNX, "CVE-2024-6387")
    out, res = sup.apply_supersede([p, c], tmp_path, host_vuln_status={"hosts": {}})
    assert {f["id"] for f in out} == {"F-VULN-01", "F-VULN-CRED-01"}
    assert res["merged"] == 0
    assert next(f for f in out if f["id"] == "F-VULN-01")["confidence_badge"] == sup.TIER_POTENTIAL


def test_retired_check_id_is_canonicalised_and_merged(tmp_path):
    p = _potential("F-VULN-01", IP_LNX, "CVE-2024-6387", check_id="nvd-cpe-correlation")
    c = _cred("F-VULN-CRED-01", IP_LNX, "CVE-2024-6387")
    out, res = sup.apply_supersede([p, c], tmp_path, host_vuln_status={"hosts": {}})
    assert len(out) == 1 and res["merged"] == 1
    assert res["lifecycle_aliases"] == {}   # same canonical fingerprint after migration


# --------------------------------------------------------------------------- rule out
def test_authoritative_patched_rules_out_with_closure(tmp_path):
    p = _potential("F-VULN-02", IP_LNX, "CVE-2024-6387")
    hvs = sup.load_host_vuln_status(tmp_path)  # empty
    assert hvs == {"content_as_of": {}, "hosts": {}}
    _write(tmp_path / "assets" / "host-vuln-status.json",
           _hvs_doc([_host(IP_LNX, {"CVE-2024-6387": _cve_entry("patched")})]))
    out, res = sup.apply_supersede([p], tmp_path)
    assert out == []
    [d] = res["disproved_findings"]
    assert d["id"] == "F-VULN-02" and d["host"] == IP_LNX and d["cve"] == "CVE-2024-6387"
    assert d["source"] == "osv:Debian:12" and d["origin"] == "dpkg" and d["advisory"] == "DSA-0000-1"
    assert d["content_as_of"] == "2026-11-27T21:10:00Z"
    [cl] = res["system_closures"]
    assert cl["reason"] == "credentialed-check" and cl["fingerprint"] == finding_fingerprint(p)
    assert "shows the fix installed" in cl["note"]


@pytest.mark.parametrize("origin", sorted(sup.RULE_OUT_ORIGINS))
def test_every_trusted_origin_rules_out(tmp_path, origin):
    source = "msrc" if origin.startswith("msrc") else ("nvd-credentialed" if origin.startswith("hklm") else "osv:Debian:12")
    hvs = {"hosts": {IP_LNX: _host(IP_LNX, {"CVE-2024-6387": _cve_entry("patched", origin=origin, source=source)},
                                   sources=(source,))}}
    out, res = sup.apply_supersede([_potential("F-VULN-01", IP_LNX, "CVE-2024-6387")], tmp_path, host_vuln_status=hvs)
    assert out == [] and len(res["disproved_findings"]) == 1


@pytest.mark.parametrize("entry,expected_note", [
    # HKCU never rules out, even when marked authoritative.
    (_cve_entry("patched", origin="hkcu", source="nvd-credentialed"), "patched_unverified"),
    # NVD on a Linux package never rules out (backports).
    (_cve_entry("patched", origin="dpkg", source="nvd-credentialed"), "patched_unverified"),
    # Not authoritative.
    (_cve_entry("patched", authoritative=False), "patched_unverified"),
    # Authoritative must be the boolean True, not a truthy string.
    (_cve_entry("patched", authoritative="true"), "patched_unverified"),
    (_cve_entry("not_installed"), "not_installed"),
    (_cve_entry("no_data"), "no_data"),
    (_cve_entry("unknown"), "unknown"),
])
def test_untrusted_or_undecided_keeps_finding_with_note(tmp_path, entry, expected_note):
    srcs = ("osv:Debian:12", "nvd-credentialed")
    hvs = {"hosts": {IP_LNX: _host(IP_LNX, {"CVE-2024-6387": entry}, sources=srcs)}}
    out, res = sup.apply_supersede([_potential("F-VULN-01", IP_LNX, "CVE-2024-6387")], tmp_path, host_vuln_status=hvs)
    assert len(out) == 1 and res["disproved_findings"] == [] and res["system_closures"] == []
    assert out[0]["credentialed_note_key"] == f"supersede.note_unresolved_{expected_note}"
    assert out[0]["credentialed_note"]
    assert res["unresolved"] == 1


def test_missing_feed_note_blocks_rule_out(tmp_path):
    hvs = {"hosts": {IP_LNX: _host(IP_LNX, {"CVE-2024-6387": _cve_entry("patched")},
                                   notes={"osv:Debian:12": "vulndata.osv_missing"})}}
    out, res = sup.apply_supersede([_potential("F-VULN-01", IP_LNX, "CVE-2024-6387")], tmp_path, host_vuln_status=hvs)
    assert len(out) == 1 and res["disproved_findings"] == []


def test_cve_absent_on_evaluated_host_is_unknown_and_unevaluated_host_untouched(tmp_path):
    hvs = {"hosts": {IP_LNX: _host(IP_LNX, {}),
                     IP_OTHER: _host(IP_OTHER, {}, sources=())}}
    out, res = sup.apply_supersede([_potential("F-VULN-01", IP_LNX, "CVE-2024-6387"),
                                    _potential("F-VULN-02", IP_OTHER, "CVE-2024-6387")],
                                   tmp_path, host_vuln_status=hvs)
    by_id = {f["id"]: f for f in out}
    assert by_id["F-VULN-01"]["credentialed_note_key"] == "supersede.note_unresolved_unknown"
    assert "credentialed_note" not in by_id["F-VULN-02"]
    assert res["unresolved"] == 1


def test_unspecified_and_non_cve_findings_untouched(tmp_path):
    other = {"id": "F-WEB-01", "title": "Missing HSTS", "check_id": "web-hsts", "asset_key": f"{IP_LNX}:443"}
    legacy = {"id": "F-0001", "title": "Legacy", "cve": "CVE-2024-6387", "asset_key": f"{IP_LNX}:CVE-2024-6387",
              "check_id": "cve-on-host"}
    hvs = {"hosts": {IP_LNX: _host(IP_LNX, {"CVE-2024-6387": _cve_entry("patched")})}}
    out, res = sup.apply_supersede([other, legacy], tmp_path, host_vuln_status=hvs)
    assert out == [other, legacy]
    assert res["disproved_findings"] == []


def test_idempotent_on_its_own_output(tmp_path):
    findings = [
        _potential("F-VULN-01", IP_LNX, "CVE-2024-6387"),
        _potential("F-VULN-02", IP_LNX, "CVE-2024-0002"),
        _potential("F-VULN-03", IP_LNX, "CVE-2024-0003"),
        _cred("F-VULN-CRED-01", IP_LNX, "CVE-2024-1111", related="CVE-2024-6387"),
    ]
    hvs = {"hosts": {IP_LNX: _host(IP_LNX, {"CVE-2024-0002": _cve_entry("patched"),
                                            "CVE-2024-0003": _cve_entry("no_data")})}}
    out1, res1 = sup.apply_supersede(findings, tmp_path, host_vuln_status=hvs)
    out2, res2 = sup.apply_supersede(out1, tmp_path, host_vuln_status=hvs)
    assert out2 == out1
    assert res2["merged"] == 0 and res2["disproved_findings"] == [] and res2["lifecycle_aliases"] == {}
    assert res1["merged"] == 1 and len(res1["disproved_findings"]) == 1 and res1["unresolved"] == 1


# --------------------------------------------------------------------------- summary + per-host table
def _write_assets(eng: Path) -> None:
    sub = eng / "assets" / "nodes" / "node-a"      # recursive glob: distributed layout
    _write(eng / "assets" / "software-inventory.json", {"schema": "axoltek.software-inventory/1", "hosts": [
        {"ip": IP_LNX, "hostname": "web01", "collector": "ssh", "collected_at": "2026-11-28T03:01:12Z",
         "reach_status": "ok", "os": {"family": "linux", "id": "debian", "version_id": "12", "codename": "bookworm",
                                      "kernel_running": "6.1.0-18-amd64", "win": None}, "packages": []},
        {"ip": IP_OTHER, "collector": "ssh", "collected_at": "2026-11-28T03:02:00Z", "reach_status": "auth_failed",
         "os": None, "packages": [], "error": "auth_failed"}]})
    _write(sub / "software-inventory.json", {"schema": "axoltek.software-inventory/1", "hosts": [
        {"ip": IP_WIN, "hostname": "ws05", "collector": "winrm", "collected_at": "2026-11-28T02:51:40Z",
         "reach_status": "ok", "os": {"family": "windows", "win": {"product_name": "Windows 11 Enterprise",
                                                                   "display_version": "23H2", "current_build": 22631,
                                                                   "ubr": 4460}}, "packages": []}]})
    _write(sub / "remote-patch-results.json", {"schema": "axoltek.remote-patch-results/1", "hosts": [
        {"ip": IP_WIN, "collector": "winrm", "reach_status": "ok", "osCaption": "Microsoft Windows 11 Enterprise",
         "osBuild": "22631", "lastInstalledOn": "2026-11-14", "pendingUpdates": 2}]})
    _write(eng / "assets" / "host-config.json", {"schema": "axoltek.host-config/1", "hosts": [
        {"ip": IP_LNX, "collector": "ssh", "sudo_used": True, "facts": {"kernel.rebootPending": True}},
        {"ip": IP_WIN, "collector": "winrm", "sudo_used": False, "facts": {"updates.rebootRequired": False}}]})
    _write(eng / "assets" / "host-vuln-status.json",
           _hvs_doc([_host(IP_LNX, {"CVE-2024-0002": _cve_entry("patched")})]))


def test_summary_and_host_patch_status_from_assets(tmp_path):
    _write_assets(tmp_path)
    findings = [
        _cred("F-VULN-CRED-01", IP_LNX, "CVE-2024-1111", related="CVE-2024-6387"),
        _cred("F-VULN-CRED-02", IP_WIN, "CVE-2024-3333", severity_normalized="High", in_cisa_kev=True),
        _potential("F-VULN-01", IP_LNX, "CVE-2024-6387"),
        _potential("F-VULN-02", IP_LNX, "CVE-2024-0002"),
        {"id": "F-EOL-01", "title": "eol", "check_id": "credentialed-eol", "asset_key": f"{IP_WIN}:eol:windows:10",
         "severity_normalized": "High", "confidence": "confirmed (credentialed)"},
    ]
    out, res = sup.apply_supersede(findings, tmp_path)
    cs = res["credentialed_summary"]
    assert cs["assessed"] is True
    assert cs["hosts_total"] == 3 and cs["hosts_checked"] == 2
    assert cs["hosts_failed"] == {"auth_failed": 1}
    assert cs["hosts_vulnerable"] == 2 and cs["merged"] == 1 and cs["disproved"] == 1
    assert cs["sources"]["osv:Debian:12"] == "2026-11-27T21:10:00Z"

    rows = sup.build_host_patch_status(tmp_path, out, res["disproved_findings"])
    assert [r["ip"] for r in rows] == [IP_WIN, IP_LNX, IP_OTHER]   # numeric order
    win, lnx, other = rows
    assert win["os"] == "Windows 11 Enterprise 23H2" and win["build_or_kernel"] == "22631.4460"
    assert win["last_patch_date"] == "2026-11-14" and win["pending_updates"] == 2
    assert win["reboot_required"] is False and win["eol_state"] == "eol"
    assert win["confirmed"] == {"critical": 0, "high": 1, "medium": 0, "low": 0} and win["kev_count"] == 1
    assert win["collector"] == "WinRM" and win["reach_status"] == "ok"
    assert lnx["os"] == "debian 12 bookworm" and lnx["build_or_kernel"] == "6.1.0-18-amd64"
    assert lnx["reboot_required"] is True and lnx["collector"] == "SSH+sudo"
    assert lnx["confirmed"]["critical"] == 1 and lnx["ruled_out_count"] == 1
    assert other["reach_status"] == "auth_failed" and other["confirmed"] == {"critical": 0, "high": 0, "medium": 0, "low": 0}


def test_no_credentialed_data_means_not_assessed(tmp_path):
    out, res = sup.apply_supersede([_potential("F-VULN-01", IP_LNX, "CVE-2024-6387")], tmp_path)
    assert len(out) == 1 and "credentialed_note" not in out[0]
    assert res["credentialed_summary"]["assessed"] is False
    assert sup.build_host_patch_status(tmp_path, out, []) == []


# --------------------------------------------------------------------------- end to end (model + render)
def _finding_md(fields: dict) -> str:
    return "".join(f"{k}: {v}\n" for k, v in fields.items())


def _setup_engagement(eng: Path) -> None:
    (eng / "findings").mkdir(parents=True)
    _write(eng / "scope.json", {"engagementId": "ENG-TEST-SUPERSEDE", "companyName": "Example Org",
                                "inScopeCidrs": ["10.0.0.0/16"]})
    _write_assets(eng)
    p_merge = _potential("F-VULN-01", IP_LNX, "CVE-2024-6387", cvss="n/a", status="candidate")
    p_rule = _potential("F-VULN-02", IP_LNX, "CVE-2024-0002", cvss="n/a", status="candidate")
    p_keep = _potential("F-VULN-03", IP_LNX, "CVE-2024-0003", cvss="n/a", status="candidate")
    c = _cred("F-VULN-CRED-01", IP_LNX, "CVE-2024-1111", related="CVE-2024-6387", cvss="n/a", status="candidate")
    for f in (p_merge, p_rule, p_keep, c):
        f.pop("severity_normalized", None)
        (eng / "findings" / f"{f['id'].lower()}.md").write_text(_finding_md(f), encoding="utf-8")


def test_build_report_model_and_render_end_to_end_idempotent(tmp_path):
    from axoltek.report.model import build_report_model
    from axoltek.report.renderer import render_html_report, render_markdown_report, render_variant

    eng = tmp_path / "eng"
    _setup_engagement(eng)
    m1 = build_report_model(eng)
    ids1 = sorted(f["id"] for f in m1["findings"])
    assert ids1 == ["F-VULN-03", "F-VULN-CRED-01"]
    cred = next(f for f in m1["findings"] if f["id"] == "F-VULN-CRED-01")
    assert cred["merged_from"] == "F-VULN-01" and cred["confidence_badge"] == "confirmed_cred"
    keep = next(f for f in m1["findings"] if f["id"] == "F-VULN-03")
    assert keep["credentialed_note_key"] == "supersede.note_unresolved_unknown"
    assert [d["id"] for d in m1["disproved_findings"]] == ["F-VULN-02"]
    assert m1["credentialed_summary"]["assessed"] is True
    assert {r["ip"] for r in m1["host_patch_status"]} == {IP_LNX, IP_WIN, IP_OTHER}
    assert m1["findings_summary"]["total"] == 2

    # Lifecycle: the ruled-out potential is a system-attributed false_positive; the merged one is aliased.
    triage = load_triage(eng)
    fp_rule = finding_fingerprint({"check_id": "cve-on-host", "asset_key": f"{IP_LNX}:CVE-2024-0002"})
    fp_merge = finding_fingerprint({"check_id": "cve-on-host", "asset_key": f"{IP_LNX}:CVE-2024-6387"})
    assert triage[fp_rule]["state"] == "false_positive"
    assert triage[fp_rule]["history"][-1]["by"] == "system:credentialed-check"
    assert fp_merge not in triage
    assert m1["lifecycle"]["metrics"]["closed_with_retest"] == 0   # never counted as remediated

    html = render_html_report(m1)
    assert 'id="host-patch-status"' in html and 'id="ruled-out-credentialed"' in html
    assert 'id="cred-exec-summary"' in html
    assert "chip-cred-confirmed_cred" in html and "chip-cred-potential" in html
    assert "Confirmed (credentialed)" in html and "Potential (version banner)" in html
    assert "Also seen earlier by unauthenticated scan (F-VULN-01)" in html
    assert "2 of 3 computers were checked from the inside" in html
    assert html.count("<script") == 1
    m = re.search(r"script-src 'sha256-([A-Za-z0-9+/=]+)'", html)
    assert m, "CSP script hash pinned"
    md = render_markdown_report(m1)
    assert "## Per-host patch status" in md and "## Ruled out by credentialed check" in md
    assert "**Confirmed (credentialed)**" in md
    ita = render_variant(m1, "itadmin")
    assert 'id="host-patch-status"' in ita and "<script" not in ita
    ita_md = render_variant(m1, "itadmin", fmt="md")
    assert "Per-host patch status" in ita_md

    # Second build: same facts, same lifecycle states (idempotent).
    m2 = build_report_model(eng)
    assert sorted(f["id"] for f in m2["findings"]) == ids1
    assert m2["disproved_findings"] == m1["disproved_findings"]
    assert m2["host_patch_status"] == m1["host_patch_status"]
    triage2 = load_triage(eng)
    assert {k: v["state"] for k, v in triage2.items()} == {k: v["state"] for k, v in triage.items()}
    assert len(triage2[fp_rule]["history"]) == len(triage[fp_rule]["history"])


def test_ruled_out_finding_reappearing_lapses_back_to_open(tmp_path):
    from axoltek.report.model import build_report_model

    eng = tmp_path / "eng"
    _setup_engagement(eng)
    build_report_model(eng)
    fp_rule = finding_fingerprint({"check_id": "cve-on-host", "asset_key": f"{IP_LNX}:CVE-2024-0002"})
    assert load_triage(eng)[fp_rule]["state"] == "false_positive"
    # Newer data no longer shows the fix: the potential finding stays in the report.
    _write(eng / "assets" / "host-vuln-status.json",
           _hvs_doc([_host(IP_LNX, {"CVE-2024-0002": _cve_entry("vulnerable")})]))
    m = build_report_model(eng)
    assert "F-VULN-02" in {f["id"] for f in m["findings"]}
    e = load_triage(eng)[fp_rule]
    assert e["state"] == "open" and e["history"][-1]["by"] == "system:credentialed-check-lapsed"


# --------------------------------------------------------------------------- review fixes (B7)
def test_cli_update_after_report_build_keeps_system_closure(tmp_path):
    """Report build closes the ruled-out potential; the lifecycle CLI (no supersede step, the
    finding file still on disk) must not reopen it, and a second build adds no history."""
    from axoltek.lifecycle.store import update_engagement
    from axoltek.report.model import build_report_model

    eng = tmp_path / "eng"
    _setup_engagement(eng)
    build_report_model(eng)
    fp_rule = finding_fingerprint({"check_id": "cve-on-host", "asset_key": f"{IP_LNX}:CVE-2024-0002"})
    e1 = load_triage(eng)[fp_rule]
    assert e1["state"] == "false_positive"
    res = update_engagement(eng)
    assert res["changes"]["system_reopened"] == 0
    e2 = load_triage(eng)[fp_rule]
    assert e2["state"] == "false_positive" and len(e2["history"]) == len(e1["history"])
    build_report_model(eng)
    e3 = load_triage(eng)[fp_rule]
    assert e3["state"] == "false_positive" and len(e3["history"]) == len(e1["history"])


def test_hostnames_masked_by_default_and_shown_with_full_disclosure(tmp_path):
    from axoltek.report.model import build_report_model
    from axoltek.report.renderer import render_html_report, render_markdown_report, render_variant

    eng = tmp_path / "eng"
    _setup_engagement(eng)
    secret = "zz-secret-host"
    _write(eng / "assets" / "software-inventory.json", {"schema": "axoltek.software-inventory/1", "hosts": [
        {"ip": IP_LNX, "hostname": secret, "collector": "ssh", "collected_at": "2026-11-28T03:01:12Z",
         "reach_status": "ok", "os": {"family": "linux", "id": "debian", "version_id": "12"}, "packages": []}]})
    m = build_report_model(eng)
    assert all(r["hostname"] is None for r in m["host_patch_status"])
    for text in (render_html_report(m), render_markdown_report(m), render_variant(m, "itadmin"),
                 render_variant(m, "itadmin", fmt="md")):
        assert secret not in text
    scope = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
    scope["reporting"] = {"credentialDisclosure": "full"}
    _write(eng / "scope.json", scope)
    rows = sup.build_host_patch_status(eng, [], [])
    assert next(r for r in rows if r["ip"] == IP_LNX)["hostname"] == secret


def test_host_vuln_status_merges_by_recency_not_path(tmp_path):
    fresh = _hvs_doc([dict(_host(IP_LNX, {"CVE-2024-0002": _cve_entry("vulnerable", authoritative=True)}),
                           collected_at="2026-11-28T03:00:00Z")])
    stale = _hvs_doc([dict(_host(IP_LNX, {"CVE-2024-0002": _cve_entry("patched")}),
                           collected_at="2026-10-01T03:00:00Z")])
    stale["generated_at"] = "2026-10-01T03:00:00Z"
    _write(tmp_path / "assets" / "host-vuln-status.json", fresh)
    _write(tmp_path / "assets" / "run-old" / "host-vuln-status.json", stale)   # sorts later
    hvs = sup.load_host_vuln_status(tmp_path)
    assert hvs["hosts"][IP_LNX]["cves"]["CVE-2024-0002"]["status"] == "vulnerable"
    out, res = sup.apply_supersede([_potential("F-VULN-02", IP_LNX, "CVE-2024-0002")], tmp_path)
    assert res["disproved_findings"] == [] and res["system_closures"] == []
    assert [f["id"] for f in out] == ["F-VULN-02"]


def test_same_age_null_note_never_clears_missing_feed_note(tmp_path):
    src = "osv:Debian:12"
    a = _hvs_doc([_host(IP_LNX, {}, notes={src: "feed missing"})])
    b = _hvs_doc([_host(IP_LNX, {"CVE-2024-0002": _cve_entry("patched")}, notes={src: None})])
    _write(tmp_path / "assets" / "a" / "host-vuln-status.json", a)
    _write(tmp_path / "assets" / "b" / "host-vuln-status.json", b)
    hvs = sup.load_host_vuln_status(tmp_path)
    assert hvs["hosts"][IP_LNX]["source_notes"][src] == "feed missing"
    _out, res = sup.apply_supersede([_potential("F-VULN-02", IP_LNX, "CVE-2024-0002")], tmp_path)
    assert res["disproved_findings"] == []


def test_remote_patch_reach_vocabulary(tmp_path):
    from axoltek.report.renderer import render_markdown_report
    # Shape written by patch/remote_patch.py (_bounded_result): "error" and "not_contacted".
    _write(tmp_path / "assets" / "remote-patch-results.json", {"schema": "axoltek.remote-patch-results/1", "hosts": [
        {"ip": IP_WIN, "run_id": "r1", "reach_status": "error", "osCaption": "", "osVersion": "", "osBuild": "",
         "hotfixCount": None, "lastHotfix": "", "lastInstalledOn": "", "pendingUpdates": None, "error": "remote_error"},
        {"ip": IP_OTHER, "run_id": "r1", "reach_status": "not_contacted", "osCaption": "", "osBuild": "",
         "error": "not contacted: stop"}]})
    _out, res = sup.apply_supersede([], tmp_path)
    assert res["credentialed_summary"]["hosts_failed"] == {"error": 1, "not_attempted": 1}
    rows = {r["ip"]: r for r in sup.build_host_patch_status(tmp_path, [], [])}
    assert rows[IP_WIN]["reach_status"] == "error" and rows[IP_OTHER]["reach_status"] == "not_attempted"
    from axoltek.i18n import CATALOG
    assert CATALOG["report.hp_reach_error"] and CATALOG["report.hp_legend_error"]


def test_merge_order_does_not_depend_on_input_order(tmp_path):
    hvs = _hvs_doc([])
    c = _cred("F-VULN-CRED-01", IP_LNX, "CVE-2024-1111", related="CVE-2024-6387, CVE-2024-0002")
    p1 = _potential("F-VULN-01", IP_LNX, "CVE-2024-6387", evidence="banner one")
    p2 = _potential("F-VULN-02", IP_LNX, "CVE-2024-0002", evidence="banner two")
    out_a, _ = sup.apply_supersede([c, p1, p2], tmp_path, host_vuln_status=hvs)
    out_b, _ = sup.apply_supersede([p2, c, p1], tmp_path, host_vuln_status=hvs)
    assert out_a == out_b
    assert out_a[0]["merged_from"] == "F-VULN-01, F-VULN-02"


def test_os_label_uses_build_family_over_registry_product_name():
    # Windows 11 still reports ProductName "Windows 10 ..." in the registry; the per-host table must not.
    inv = {"os": {"win": {"product_name": "Windows 10 Enterprise", "product_family": "Windows 11",
                          "display_version": "23H2"}}}
    assert sup._os_label(inv, {}, {}) == "Windows 11 Enterprise 23H2"
    inv10 = {"os": {"win": {"product_name": "Windows 10 Pro", "product_family": "Windows 10",
                            "display_version": "22H2"}}}
    assert sup._os_label(inv10, {}, {}) == "Windows 10 Pro 22H2"
    srv = {"os": {"win": {"product_name": "Windows Server 2022 Standard", "product_family": "Windows Server 2022",
                          "display_version": "21H2"}}}
    assert sup._os_label(srv, {}, {}) == "Windows Server 2022 Standard 21H2"


def test_lifecycle_age_never_negative_when_finding_mtime_is_ahead(tmp_path):
    # Clock skew: a finding file written with a timestamp after the report's "now" (copied from a host whose
    # clock runs ahead) must show age 0, not "open for -2.9 days".
    import os
    import time
    from axoltek.report.model import build_report_model

    eng = tmp_path / "eng"
    _setup_engagement(eng)
    future = time.time() + 3 * 86400
    for p in (eng / "findings").glob("*.md"):
        os.utime(p, (future, future))
    m = build_report_model(eng)
    ages = [f.get("lifecycle_age_days") for f in m["findings"] if f.get("lifecycle_age_days") is not None]
    assert ages and all(a >= 0 for a in ages)


def test_remediation_report_carries_company_name_escaped():
    # The separate remediation plan must name the engagement it belongs to (e.g. a SIMULATED or DEMO
    # engagement), and the name is autoescaped.
    from axoltek.report.renderer import render_remediation_report
    out = render_remediation_report({"company_name": "SIMULATED - Example <b>Ltd</b>", "findings": []}, lang="de")
    assert "SIMULATED - Example &lt;b&gt;Ltd&lt;/b&gt;" in out
    assert "<b>Ltd</b>" not in out
    assert out.count("SIMULATED") >= 2   # <title> and the subtitle


def test_unreachable_error_class_is_its_own_reach_status(tmp_path):
    # UAT: a WinRM login that failed as "unreachable" showed as "Check failed" (reach_status "error").
    _write(tmp_path / "assets" / "remote-patch-results.json", {"schema": "axoltek.remote-patch-results/1", "hosts": [
        {"ip": IP_WIN, "run_id": "r1", "reach_status": "error", "error": "unreachable"},
        {"ip": IP_OTHER, "run_id": "r1", "reach_status": "error", "error": "auth_failed"}]})
    rows = {r["ip"]: r for r in sup.build_host_patch_status(tmp_path, [], [])}
    assert rows[IP_WIN]["reach_status"] == "unreachable"
    assert rows[IP_OTHER]["reach_status"] == "auth_failed"
    from axoltek.i18n import CATALOG
    assert CATALOG["report.hp_reach_unreachable"] and CATALOG["report.hp_legend_unreachable"]
