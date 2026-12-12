# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""R-1 finding lifecycle store (lifecycle/triage.json): fingerprints, transitions, retest
semantics, metrics (MTTR / SLA / open age / KEV window), persistence and CLI. Offline only."""

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from axoltek.lifecycle import store as lc

NOW = datetime(2026, 11, 18, 12, 0, tzinfo=timezone.utc)


def _iso(dt):
    return dt.replace(microsecond=0).isoformat()


def _finding(fid="F-1", check="ad-kerberoasting-exposure", asset="10.0.0.5", sev="High", **kw):
    f = {"id": fid, "title": f"Title {fid}", "check_id": check, "asset_key": asset, "severity": sev}
    f.update(kw)
    return f


def _write_finding(eng: Path, name: str, lines, mtime: datetime = None, bom=False):
    fdir = eng / "findings"
    fdir.mkdir(parents=True, exist_ok=True)
    p = fdir / name
    text = "\n".join(lines) + "\n"
    p.write_bytes((b"\xef\xbb\xbf" if bom else b"") + text.encode("utf-8"))
    if mtime is not None:
        ts = mtime.timestamp()
        os.utime(p, (ts, ts))
    return p


# ---------------------------------------------------------------- fingerprint
def test_fingerprint_matches_shared_contract():
    expected = hashlib.sha256(b"ad-kerberoasting-exposure|10.0.0.5").hexdigest()[:16]
    assert lc.fingerprint("ad-kerberoasting-exposure", "10.0.0.5") == expected
    # trimmed / lower-cased like Compare-Engagement.ps1's retest key
    assert lc.fingerprint("  AD-Kerberoasting-Exposure ", "10.0.0.5 ") == expected
    assert len(expected) == 16


def test_legacy_fingerprint_matches_powershell_title_key():
    f = {"title": "Dormant accounts (14  accounts)"}
    key = "title:dormant accounts (# accounts)"
    assert lc.legacy_title_key(f["title"]) == key
    assert lc.finding_fingerprint(f) == hashlib.sha256((key + "|").encode()).hexdigest()[:16]


# ---------------------------------------------------------------- transitions
def test_valid_and_invalid_transitions():
    st = lc.TriageStore()
    st.reconcile([_finding(observed_at=_iso(NOW))], now=NOW)
    fp = lc.finding_fingerprint(_finding())
    st.transition(fp, "remediated_pending_retest", at=NOW, by="alice", note="patched")
    assert st.entries[fp]["state"] == "remediated_pending_retest"
    assert st.entries[fp]["history"][-1]["by"] == "alice"
    with pytest.raises(lc.InvalidTransition):
        st.transition(fp, "bogus")
    st.transition(fp, "retest_passed", at=NOW)
    assert st.entries[fp]["closed_at"] == _iso(NOW)
    with pytest.raises(lc.InvalidTransition):
        st.transition(fp, "risk_accepted")  # retest_passed may only reopen
    st.transition(fp, "open", at=NOW)
    assert "closed_at" not in st.entries[fp]
    with pytest.raises(KeyError):
        st.transition("0000000000000000", "open")


def test_every_state_has_transition_rules():
    assert set(lc.TRANSITIONS) == set(lc.STATES)
    for targets in lc.TRANSITIONS.values():
        assert targets <= set(lc.STATES)


# ---------------------------------------------------------------- reconcile semantics
def test_new_finding_opens_with_observed_first_seen():
    st = lc.TriageStore()
    seen = NOW - timedelta(days=3)
    changes = st.reconcile([_finding(observed_at=_iso(seen))], now=NOW)
    e = next(iter(st.entries.values()))
    assert changes["new"] == 1
    assert e["state"] == "open" and e["first_seen"] == _iso(seen) and e["last_seen"] == _iso(seen)
    assert e["severity"] == "High"


def test_absent_without_passing_check_is_not_closed():
    st = lc.TriageStore()
    st.reconcile([_finding()], now=NOW - timedelta(days=10))
    changes = st.reconcile([], passed=set(), now=NOW)
    assert changes["retest_passed"] == 0
    assert next(iter(st.entries.values()))["state"] == "open"


def test_passing_recheck_closes_and_feeds_mttr():
    st = lc.TriageStore()
    f = _finding(observed_at=_iso(NOW - timedelta(days=10)))
    st.reconcile([f], now=NOW - timedelta(days=10))
    fp = lc.finding_fingerprint(f)
    changes = st.reconcile([], passed={fp}, now=NOW)
    assert changes["retest_passed"] == 1
    m = lc.compute_metrics(st.entries, now=NOW)
    assert m["mttr_days"] == 10.0 and m["closed_with_retest"] == 1
    assert m["sla_compliance_pct"] == 100.0  # High SLA = 30 days


def test_remediated_then_reobserved_later_fails_retest():
    st = lc.TriageStore()
    f = _finding(observed_at=_iso(NOW - timedelta(days=5)))
    st.reconcile([f], now=NOW - timedelta(days=5))
    fp = lc.finding_fingerprint(f)
    st.transition(fp, "remediated_pending_retest", at=NOW - timedelta(days=2), by="ops")
    # Rebuild from the OLD finding file: must not fake a failed retest.
    st.reconcile([dict(f)], now=NOW)
    assert st.entries[fp]["state"] == "remediated_pending_retest"
    # A genuinely new observation after the remediation was recorded -> retest_failed.
    st.reconcile([dict(f, observed_at=_iso(NOW - timedelta(days=1)))], now=NOW)
    assert st.entries[fp]["state"] == "retest_failed"


def test_regression_after_retest_passed_reopens():
    st = lc.TriageStore()
    f = _finding(observed_at=_iso(NOW - timedelta(days=9)))
    st.reconcile([f], now=NOW - timedelta(days=9))
    fp = lc.finding_fingerprint(f)
    st.reconcile([], passed={fp}, now=NOW - timedelta(days=4))
    assert st.entries[fp]["state"] == "retest_passed"
    st.reconcile([dict(f, observed_at=_iso(NOW))], now=NOW)
    assert st.entries[fp]["state"] == "open"
    assert "regression" in st.entries[fp]["history"][-1]["note"]


def test_analyst_status_in_finding_file():
    st = lc.TriageStore()
    st.reconcile([_finding(status="risk-accepted")], now=NOW)
    assert next(iter(st.entries.values()))["state"] == "risk_accepted"
    st2 = lc.TriageStore()
    st2.reconcile([_finding(status="false-positive")], now=NOW)
    assert next(iter(st2.entries.values()))["state"] == "false_positive"


# ---------------------------------------------------------------- metrics
def test_metrics_sla_overdue_kev_and_buckets():
    st = lc.TriageStore()
    st.reconcile([
        _finding("F-1", check="a", sev="Critical", observed_at=_iso(NOW - timedelta(days=20))),
        _finding("F-2", check="b", sev="Low", observed_at=_iso(NOW - timedelta(days=2))),
        _finding("F-3", check="c", sev="High", kev="true", observed_at=_iso(NOW - timedelta(days=20))),
    ], now=NOW)
    kev_items = [{"cve": "CVE-2026-1", "state": "open", "kev_date_added": _iso(NOW - timedelta(hours=50))},
                 {"cve": "CVE-2026-2", "state": "verified", "kev_date_added": _iso(NOW - timedelta(days=30))}]
    m = lc.compute_metrics(st.entries, now=NOW, kev_items=kev_items)
    assert m["open"] == 3 and m["overdue_count"] == 2  # Critical > 7 d, KEV > 14 d
    assert m["sla_compliance_pct"] == pytest.approx(33.3, abs=0.1)
    assert m["open_age_buckets"]["0-30"] == 3
    assert m["kev_open"] == 1 and m["kev_open_age_max_days"] == 20.0
    assert m["kev_exposure_window_hours_max"] == 50.0
    assert m["mttr_days"] is None  # nothing verified fixed: never invent MTTR


def test_metrics_empty_is_all_none():
    m = lc.compute_metrics({}, now=NOW)
    assert m["total"] == 0 and m["mttr_days"] is None and m["sla_compliance_pct"] is None


# ---------------------------------------------------------------- persistence
def test_save_load_roundtrip_and_tolerant_load(tmp_path):
    st = lc.TriageStore()
    st.reconcile([_finding()], now=NOW)
    path = st.save(tmp_path, now=NOW)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert set(data) >= {"findings"} and data["schema"] == lc.SCHEMA
    entry = next(iter(data["findings"].values()))
    assert {"state", "first_seen", "last_seen", "owner", "note"} <= set(entry)
    assert lc.load_triage(tmp_path) == st.entries
    path.write_text("{not json", encoding="utf-8")
    assert lc.load_triage(tmp_path) == {}
    path.write_text(json.dumps({"findings": {"x": {"state": "weird"}, "y": "nope"}}), encoding="utf-8")
    assert lc.load_triage(tmp_path) == {}
    assert lc.load_triage(tmp_path / "missing") == {}


def test_update_engagement_reads_bom_findings_and_passed_checks(tmp_path):
    eng = tmp_path / "eng"
    _write_finding(eng, "F-1.md", ["id: F-1", "title: Kerberoastable SPN", "severity: High",
                                   "check_id: ad-kerberoasting-exposure", "asset_key: dc01"],
                   mtime=NOW - timedelta(days=3), bom=True)
    _write_finding(eng, "F-2.md", ["id: F-2", "title: Synthetic", "synthetic: true", "check_id: x", "asset_key: y"])
    (eng / "assets").mkdir()
    (eng / "assets" / "correlation-coverage.json").write_text(json.dumps(
        [{"check": "smb-signing", "assetKey": "10.0.0.9", "result": "pass"}]), encoding="utf-8")
    res = lc.update_engagement(eng, now=NOW)
    entries = lc.load_triage(eng)
    assert len(entries) == 1  # synthetic dropped on a real engagement
    e = next(iter(entries.values()))
    assert e["check_id"] == "ad-kerberoasting-exposure" and e["first_seen"] == _iso(NOW - timedelta(days=3))
    assert res["metrics"]["open"] == 1
    assert (eng / "lifecycle" / "metrics-history.json").exists()
    assert lc.read_passed_checks(eng) == {lc.fingerprint("smb-signing", "10.0.0.9")}


def test_update_engagement_write_false_persists_nothing(tmp_path):
    eng = tmp_path / "eng"
    _write_finding(eng, "F-1.md", ["id: F-1", "title: A", "check_id: a", "asset_key: b"])
    res = lc.update_engagement(eng, now=NOW, write=False)
    assert res["persisted"] is False and len(res["entries"]) == 1
    assert not (eng / "lifecycle").exists()


def test_baseline_seeding_carries_first_seen_and_history(tmp_path):
    base, cur = tmp_path / "base", tmp_path / "cur"
    _write_finding(base, "F-1.md", ["id: F-1", "title: A", "severity: High", "check_id: a", "asset_key: h1"],
                   mtime=NOW - timedelta(days=40))
    lc.update_engagement(base, now=NOW - timedelta(days=40))
    _write_finding(cur, "F-1.md", ["id: F-1", "title: A", "severity: High", "check_id: a", "asset_key: h1"],
                   mtime=NOW)
    res = lc.update_engagement(cur, baseline_dir=base, now=NOW)
    e = next(iter(lc.load_triage(cur).values()))
    assert e["first_seen"] == _iso(NOW - timedelta(days=40))
    assert res["changes"]["seeded"] == 1
    assert res["metrics"]["overdue_count"] == 1  # 40 days > 30-day High SLA
    assert len(res["history"]) == 2  # one snapshot per run day, merged from the baseline


def test_merge_history_one_per_day_latest_wins():
    h = lc.merge_history([{"at": "2026-11-01T01:00:00+00:00", "open": 5}],
                         [{"at": "2026-11-01T09:00:00+00:00", "open": 3}, {"at": "2026-11-02T00:00:00+00:00", "open": 2}],
                         [{"at": None}])
    assert [s["open"] for s in h] == [3, 2]


# ---------------------------------------------------------------- CLI
def test_cli_set_state_requires_name_for_risk_acceptance(tmp_path, capsys):
    eng = tmp_path / "eng"
    _write_finding(eng, "F-1.md", ["id: F-1", "title: A", "check_id: a", "asset_key: b"])
    assert lc.main(["update", str(eng), "--now", "2026-11-18T00:00:00Z"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["metrics"]["open"] == 1
    fp = lc.fingerprint("a", "b")
    assert lc.main(["set-state", str(eng), fp, "risk_accepted"]) == 2
    assert lc.main(["set-state", str(eng), fp, "risk_accepted", "--by", "CISO J. Doe", "--note", "compensating control"]) == 0
    assert lc.load_triage(eng)[fp]["state"] == "risk_accepted"
    assert lc.main(["set-state", str(eng), fp, "retest_passed"]) == 2  # not an allowed transition
    assert lc.main(["set-state", str(eng), "ffffffffffffffff", "open"]) == 2
    assert lc.main(["metrics", str(eng)]) == 0
    assert lc.main(["update", str(tmp_path / "missing")]) == 1


def test_cli_never_writes_into_demo_engagement(tmp_path, capsys):
    eng = tmp_path / "demo"
    _write_finding(eng, "F-1.md", ["id: F-1", "title: Demo", "check_id: c", "asset_key: a", "synthetic: true"])
    (eng / "scope.json").write_text(json.dumps({"demoMode": True}), encoding="utf-8")
    assert lc.main(["update", str(eng)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["persisted"] is False and out["metrics"]["total"] == 1
    assert not (eng / "lifecycle").exists()
    assert lc.main(["set-state", str(eng), lc.fingerprint("c", "a"), "risk_accepted", "--by", "Ana"]) == 2


def test_front_matter_last_occurrence_wins_like_report_model(tmp_path):
    from axoltek.report.model import parse_finding_markdown
    p = _write_finding(tmp_path, "F-9.md", ["id: F-9", "title: First title", "severity: Low", "check_id: chk", "asset_key: a1",
                                            "description: body", "title: Second title"])
    via_store = lc.read_findings_dir(tmp_path)[0]
    via_model = parse_finding_markdown(p)
    assert via_store["title"] == via_model["title"] == "Second title"
    assert lc.finding_fingerprint(via_store) == lc.finding_fingerprint(via_model)
