# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Lifecycle continuity for CVE-on-host findings (docs/CREDENTIALED-DEPTH-DESIGN.md 6.2-6.4).

- nvd-cpe-correlation -> cve-on-host re-keying keeps state, first_seen and history.
- Aliases fold a superseded potential into its credentialed replacement.
- System closures (reason credentialed-check only) close as false_positive, are not counted as
  remediated, and lapse back to open if the finding is reported again.
Synthetic data only; no network.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from axoltek.lifecycle import store as st

NOW = datetime(2026, 11, 28, 3, 0, tzinfo=timezone.utc)
EARLY = "2026-09-01T00:00:00+00:00"
AK = "10.0.30.5:CVE-2024-6387"


def _entry(check_id, asset_key, state="open", first_seen=EARLY, **kw):
    e = {"state": state, "first_seen": first_seen, "last_seen": EARLY, "owner": None, "note": None,
         "check_id": check_id, "asset_key": asset_key, "finding_id": "F-VULN-01", "title": "t",
         "severity": "High", "kev": False, "history": []}
    e.update(kw)
    return e


def _write_triage(eng: Path, entries) -> None:
    (eng / "lifecycle").mkdir(parents=True, exist_ok=True)
    (eng / "lifecycle" / "triage.json").write_text(json.dumps({"schema": st.SCHEMA, "findings": entries}),
                                                   encoding="utf-8")


OLD_FP = st.fingerprint("nvd-cpe-correlation", AK)
NEW_FP = st.fingerprint("cve-on-host", AK)


def test_constants_match_contract():
    assert st.CHECK_ID_MIGRATIONS == {"nvd-cpe-correlation": "cve-on-host"}
    assert st.SYSTEM_CLOSURE_REASONS == frozenset({"credentialed-check"})


def test_migrate_rekeys_and_keeps_state_first_seen_history():
    hist = [{"at": EARLY, "from": "open", "to": "risk_accepted", "by": "analyst", "note": "ok"}]
    s = st.TriageStore({OLD_FP: _entry("nvd-cpe-correlation", AK, state="risk_accepted", history=hist)})
    assert st.migrate_check_ids(s, now=NOW) == 1
    assert OLD_FP not in s.entries
    e = s.entries[NEW_FP]
    assert e["state"] == "risk_accepted" and e["first_seen"] == EARLY
    assert e["check_id"] == "cve-on-host" and e["asset_key"] == AK
    assert e["history"][0] == hist[0]
    assert "check id migrated" in e["history"][-1]["note"]
    # Idempotent.
    before = json.dumps(s.entries, sort_keys=True)
    assert st.migrate_check_ids(s, now=NOW) == 0
    assert json.dumps(s.entries, sort_keys=True) == before


def test_migrate_merges_into_existing_target_keeping_earliest_first_seen():
    s = st.TriageStore({
        OLD_FP: _entry("nvd-cpe-correlation", AK, first_seen="2026-08-01T00:00:00+00:00"),
        NEW_FP: _entry("cve-on-host", AK, first_seen="2026-10-01T00:00:00+00:00", state="retest_failed"),
    })
    assert st.migrate_check_ids(s, now=NOW) == 1
    assert list(s.entries) == [NEW_FP]
    e = s.entries[NEW_FP]
    assert e["state"] == "retest_failed"
    assert e["first_seen"] == "2026-08-01T00:00:00+00:00"
    assert e["history"][-1]["note"].startswith(f"merged into {NEW_FP}")


def test_update_engagement_migrates_and_reconciles_new_findings(tmp_path):
    eng = tmp_path / "eng"
    _write_triage(eng, {OLD_FP: _entry("nvd-cpe-correlation", AK)})
    f = {"id": "F-VULN-01", "title": "openssh", "check_id": "cve-on-host", "asset_key": AK,
         "severity": "High", "observed_at": NOW.isoformat()}
    res = st.update_engagement(eng, now=NOW, findings=[f])
    assert res["changes"]["migrated"] == 1 and res["changes"]["new"] == 0 and res["changes"]["updated"] == 1
    tri = st.load_triage(eng)
    assert list(tri) == [NEW_FP] and tri[NEW_FP]["first_seen"] == EARLY
    # A second run changes nothing further.
    res2 = st.update_engagement(eng, now=NOW, findings=[f])
    assert res2["changes"]["migrated"] == 0


def test_baseline_entries_are_migrated_before_seeding(tmp_path):
    base, eng = tmp_path / "base", tmp_path / "eng"
    _write_triage(base, {OLD_FP: _entry("nvd-cpe-correlation", AK, first_seen="2026-07-01T00:00:00+00:00")})
    (eng / "findings").mkdir(parents=True)
    f = {"id": "F-VULN-01", "title": "openssh", "check_id": "cve-on-host", "asset_key": AK,
         "severity": "High", "observed_at": NOW.isoformat()}
    res = st.update_engagement(eng, baseline_dir=base, now=NOW, findings=[f])
    assert res["changes"]["seeded"] == 1 and res["changes"]["new"] == 0
    tri = st.load_triage(eng)
    assert list(tri) == [NEW_FP] and tri[NEW_FP]["first_seen"] == "2026-07-01T00:00:00+00:00"
    # The baseline's own file is untouched.
    assert OLD_FP in st.load_triage(base)


def test_apply_aliases_rekeys_or_merges():
    fp_c = st.fingerprint("cve-on-host", "10.0.30.5:CVE-2024-1111")
    s = st.TriageStore({NEW_FP: _entry("cve-on-host", AK)})
    cred = {"check_id": "cve-on-host", "asset_key": "10.0.30.5:CVE-2024-1111", "title": "x"}
    assert st.apply_aliases(s, {NEW_FP: fp_c}, NOW, findings=[cred]) == 1
    assert list(s.entries) == [fp_c]
    assert s.entries[fp_c]["asset_key"] == "10.0.30.5:CVE-2024-1111" and s.entries[fp_c]["first_seen"] == EARLY
    assert st.apply_aliases(s, {NEW_FP: fp_c}, NOW) == 0   # idempotent: old key is gone


def test_system_closure_reason_is_restricted():
    s = st.TriageStore({NEW_FP: _entry("cve-on-host", AK)})
    with pytest.raises(ValueError):
        st.apply_system_closures(s, [{"fingerprint": NEW_FP, "reason": "analyst-said-so"}], NOW)
    assert s.entries[NEW_FP]["state"] == "open"


def test_system_closure_creates_unknown_entry_and_is_not_remediated():
    s = st.TriageStore()
    finding = {"id": "F-VULN-02", "title": "openssh", "check_id": "cve-on-host", "asset_key": AK, "severity": "High"}
    n = st.apply_system_closures(s, [{"fingerprint": NEW_FP, "finding": finding, "reason": "credentialed-check",
                                      "note": "osv:Debian:12 shows the fix installed"}], NOW)
    assert n == 1
    e = s.entries[NEW_FP]
    assert e["state"] == "false_positive"
    assert e["history"][-1]["by"] == "system:credentialed-check"
    assert e["note"] == "osv:Debian:12 shows the fix installed"
    m = st.compute_metrics(s.entries, NOW)
    assert m["closed_with_retest"] == 0 and m["mttr_days"] is None and m["open"] == 0
    # Again: already closed, nothing changes.
    assert st.apply_system_closures(s, [{"fingerprint": NEW_FP, "finding": finding, "reason": "credentialed-check"}], NOW) == 0


def test_system_closure_never_overrides_retest_passed():
    s = st.TriageStore({NEW_FP: _entry("cve-on-host", AK, state="retest_passed")})
    assert st.apply_system_closures(s, [{"fingerprint": NEW_FP, "reason": "credentialed-check"}], NOW) == 0
    assert s.entries[NEW_FP]["state"] == "retest_passed"


def test_lapse_reopens_only_system_closures(tmp_path):
    eng = tmp_path / "eng"
    fp_analyst = st.fingerprint("cve-on-host", "10.0.30.5:CVE-2024-0009")
    sys_hist = [{"at": EARLY, "from": "open", "to": "false_positive", "by": "system:credentialed-check", "note": "x"}]
    an_hist = [{"at": EARLY, "from": "open", "to": "false_positive", "by": "Analyst Name", "note": "x"}]
    _write_triage(eng, {
        NEW_FP: _entry("cve-on-host", AK, state="false_positive", history=sys_hist),
        fp_analyst: _entry("cve-on-host", "10.0.30.5:CVE-2024-0009", state="false_positive", history=an_hist),
    })
    findings = [{"id": "F-VULN-01", "title": "a", "check_id": "cve-on-host", "asset_key": AK,
                 "observed_at": NOW.isoformat()},
                {"id": "F-VULN-02", "title": "b", "check_id": "cve-on-host", "asset_key": "10.0.30.5:CVE-2024-0009",
                 "observed_at": NOW.isoformat()}]
    # Raw findings (the CLI path, no supersede step) never lapse a closure.
    res0 = st.update_engagement(eng, now=NOW, findings=findings)
    assert res0["changes"]["system_reopened"] == 0
    assert st.load_triage(eng)[NEW_FP]["state"] == "false_positive"
    res = st.update_engagement(eng, now=NOW, findings=findings, supersede_applied=True)
    assert res["changes"]["system_reopened"] == 1
    tri = st.load_triage(eng)
    assert tri[NEW_FP]["state"] == "open"
    assert tri[NEW_FP]["history"][-1]["by"] == "system:credentialed-check-lapsed"
    assert tri[fp_analyst]["state"] == "false_positive"   # an analyst decision is never undone


def test_update_engagement_closure_then_absent_stays_closed(tmp_path):
    eng = tmp_path / "eng"
    finding = {"id": "F-VULN-02", "title": "openssh", "check_id": "cve-on-host", "asset_key": AK}
    clos = [{"fingerprint": NEW_FP, "finding": finding, "reason": "credentialed-check", "note": "fixed"}]
    r1 = st.update_engagement(eng, now=NOW, findings=[], system_closures=clos)
    assert r1["changes"]["system_closed"] == 1
    r2 = st.update_engagement(eng, now=NOW, findings=[], system_closures=clos)
    assert r2["changes"]["system_closed"] == 0 and r2["changes"]["system_reopened"] == 0
    assert st.load_triage(eng)[NEW_FP]["state"] == "false_positive"


def test_system_closure_leaves_analyst_risk_accepted_alone(tmp_path):
    eng = tmp_path / "eng"
    hist = [{"at": EARLY, "from": "open", "to": "risk_accepted", "by": "Analyst A", "note": "accepted"}]
    _write_triage(eng, {NEW_FP: _entry("cve-on-host", AK, state="risk_accepted", history=hist)})
    finding = {"id": "F-VULN-02", "title": "openssh", "check_id": "cve-on-host", "asset_key": AK}
    clos = [{"fingerprint": NEW_FP, "finding": finding, "reason": "credentialed-check", "note": "fixed"}]
    r1 = st.update_engagement(eng, now=NOW, findings=[], system_closures=clos, supersede_applied=True)
    assert r1["changes"]["system_closed"] == 0
    # The finding comes back later (feed missing): the analyst decision is still there.
    r2 = st.update_engagement(eng, now=NOW, findings=[dict(finding, observed_at=NOW.isoformat())],
                              supersede_applied=True)
    assert r2["changes"]["system_reopened"] == 0
    e = st.load_triage(eng)[NEW_FP]
    assert e["state"] == "risk_accepted" and e["history"][-1]["by"] == "Analyst A"


def test_cli_update_after_report_closure_does_not_flip_state(tmp_path):
    eng = tmp_path / "eng"
    (eng / "findings").mkdir(parents=True)
    # The ruled-out potential finding file is still on disk.
    (eng / "findings" / "f-vuln-02.md").write_text(
        f"id: F-VULN-02\ntitle: openssh\ncheck_id: cve-on-host\nasset_key: {AK}\nseverity: High\n",
        encoding="utf-8")
    finding = {"id": "F-VULN-02", "title": "openssh", "check_id": "cve-on-host", "asset_key": AK}
    clos = [{"fingerprint": NEW_FP, "finding": finding, "reason": "credentialed-check", "note": "fixed"}]
    st.update_engagement(eng, now=NOW, findings=[], system_closures=clos, supersede_applied=True)
    hist_len = len(st.load_triage(eng)[NEW_FP]["history"])
    res = st.update_engagement(eng, now=NOW)           # what `python -m axoltek.lifecycle.store update` runs
    assert res["changes"]["system_reopened"] == 0
    e = st.load_triage(eng)[NEW_FP]
    assert e["state"] == "false_positive" and len(e["history"]) == hist_len


def test_read_passed_checks_tolerates_missing_check_results_module(tmp_path):
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "correlation-coverage.json").write_text(
        json.dumps([{"check": "cve-on-host", "assetKey": AK, "result": "pass"}]), encoding="utf-8")
    assert NEW_FP in st.read_passed_checks(tmp_path)
