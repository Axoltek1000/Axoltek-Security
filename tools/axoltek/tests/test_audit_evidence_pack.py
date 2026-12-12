# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Audit evidence pack: no secrets, hashes verify, tamper is detected, works offline (lane COMPLIANCE)."""
from __future__ import annotations

import hashlib
import json
import socket
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from axoltek.governance import evidence_pack as EP

# The real clock, not a fixed date: hitl_queue.decide (used by the harness's first approval) checks card expiry
# against the wall clock, so a fixed past date made this module fail once that day had passed.
NOW = datetime.now(timezone.utc).replace(microsecond=0)
PLANTED = {
    "password": "Planted-Pa55word-zzq",
    "api_key": "planted-api-key-0123456789",
    "pem": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n-----END PRIVATE KEY-----",
    "aws": "AKIAABCDEFGHIJKLMNOP",
    "totp": "otpauth://totp/demo?secret=JBSWY3DPEHPK3PXP",
}


@pytest.fixture
def offline(monkeypatch):
    def refuse(*_a, **_k):
        raise AssertionError("the audit evidence pack must not open network connections")
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    return True


@pytest.fixture
def harness(tmp_path):
    from axoltek.swarm.fixtures_warroom import WarroomHarness
    h = WarroomHarness(tmp_path / "eng", now=NOW)
    h.first_approval()
    from axoltek.swarm import warroom as wr
    wr.sync_sources(h.eng, now=NOW)                  # mirrors the device approval into the thread, as the GUI does
    eng = Path(h.eng)
    scope = json.loads((eng / "scope.json").read_text(encoding="utf-8")) if (eng / "scope.json").is_file() else {}
    scope["connector_settings"] = {"password": PLANTED["password"], "api_key": PLANTED["api_key"],
                                   "notes": "key " + PLANTED["aws"]}
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    (eng / "planted-secret.pem").write_text(PLANTED["pem"], encoding="utf-8")
    (eng / "report").mkdir(exist_ok=True)
    (eng / "report" / "report-model.json").write_text(json.dumps({"findings": [
        {"id": "F-1", "title": "Weak TLS", "severity_normalized": "high", "check_id": "tls.weak",
         "evidence": "enrol link " + PLANTED["totp"]},
        {"id": "F-2", "title": "=cmd|' /C calc'!A0", "severity_normalized": "low"}]}), encoding="utf-8")
    return h


def _zip(path):
    with zipfile.ZipFile(path) as z:
        return {n: z.read(n) for n in z.namelist()}


def test_build_contains_every_section(harness, offline):
    r = EP.build_audit_evidence_pack(harness.eng, now=NOW)
    assert r["ok"] and EP.PACK_NAME_RE.fullmatch(r["file"])
    assert Path(r["path"]).parent == Path(harness.eng) / "report"
    files = _zip(r["path"])
    for need in (EP.MANIFEST_NAME, EP.README_NAME, "01-scope/scope.json", "01-scope/signature-verification.json",
                 "01-scope/authorization-summary.json", "02-audit-chain/verification.json",
                 "03-findings/findings.csv", "03-findings/findings.json", "04-war-room/incidents.json",
                 "04-war-room/live-runs.json", "04-war-room/breach-reminders.json", "05-self-check/selfcheck.json",
                 "06-framework-mapping/iso-27001-2022.json", "06-framework-mapping/tool-own-controls.json",
                 "06-framework-mapping/gaps.json"):
        assert need in files, need
    inc = harness.incident_id
    for part in ("timeline.csv", "timeline.json", "decisions.csv", "breach-decision-worksheet.md"):
        assert f"04-war-room/{inc}/{part}" in files
    decisions = files[f"04-war-room/{inc}/decisions.csv"].decode("utf-8-sig")
    assert "approval_recorded" in decisions
    ws = files[f"04-war-room/{inc}/breach-decision-worksheet.md"].decode("utf-8")
    assert "as soon as practicable" in ws and "Not legal advice" in ws
    chain = json.loads(files["02-audit-chain/verification.json"])
    assert chain["warroom_threads"]["threads"][inc]["state"] == "intact"
    readme = files[EP.README_NAME].decode("utf-8")
    assert "will not accept" in readme and "tamper-evident" in readme


def test_no_secrets_in_the_pack(harness, offline):
    r = EP.build_audit_evidence_pack(harness.eng, now=NOW)
    blob = b"\n".join(_zip(r["path"]).values()).decode("utf-8", "replace")
    for name, value in PLANTED.items():
        assert value not in blob, name
    assert "BEGIN PRIVATE KEY" not in blob
    assert "JBSWY3DPEHPK3PXP" not in blob
    assert "planted-secret.pem" not in blob
    names = _zip(r["path"]).keys()
    assert not any(n.endswith((".pem", ".key")) or "vault" in n.lower() for n in names)


def test_csv_cells_are_formula_safe(harness, offline):
    r = EP.build_audit_evidence_pack(harness.eng, now=NOW)
    csv_text = _zip(r["path"])["03-findings/findings.csv"].decode("utf-8-sig")
    assert "'=cmd" in csv_text


def test_manifest_hashes_verify(harness, offline):
    r = EP.build_audit_evidence_pack(harness.eng, now=NOW)
    files = _zip(r["path"])
    manifest = json.loads(files[EP.MANIFEST_NAME])
    assert manifest["schema"] == EP.PACK_SCHEMA and manifest["local_only"] is True
    assert "not certification" in manifest["alignment_note"]
    assert hashlib.sha256(files[EP.MANIFEST_NAME]).hexdigest() == r["manifest_sha256"]
    assert {e["path"] for e in manifest["files"]} == set(files) - {EP.MANIFEST_NAME}
    for e in manifest["files"]:
        assert hashlib.sha256(files[e["path"]]).hexdigest() == e["sha256"]
    v = EP.verify_audit_evidence_pack(r["path"], manifest_sha256=r["manifest_sha256"])
    assert v["ok"], v["problems"]


def test_tampering_is_detected(harness, offline, tmp_path):
    r = EP.build_audit_evidence_pack(harness.eng, now=NOW)
    files = _zip(r["path"])
    bad = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad, "w") as z:
        for n, d in files.items():
            z.writestr(n, d.replace(b"high", b"info") if n == "03-findings/findings.json" else d)
        z.writestr("extra.txt", b"added later")
    v = EP.verify_audit_evidence_pack(bad)
    assert not v["ok"]
    assert any("changed: 03-findings/findings.json" in p for p in v["problems"])
    assert any("not in manifest: extra.txt" in p for p in v["problems"])
    v2 = EP.verify_audit_evidence_pack(r["path"], manifest_sha256="0" * 64)
    assert not v2["ok"]


def test_living_logs_are_explained_but_edits_are_flagged(harness, offline):
    eng = Path(harness.eng)
    r = EP.build_audit_evidence_pack(eng, now=NOW)
    v = json.loads(_zip(r["path"])["02-audit-chain/verification.json"])
    assert v["overall"] == "intact", v
    assert "TAMPERED" not in v["evidence_manifest"]["file_counts"]
    # edit one recorded war-room thread line: the thread's own chain and the export summary both show it
    thread = next(eng.glob("swarm/incidents/*/thread.jsonl"))
    lines = thread.read_text(encoding="utf-8").splitlines(True)
    rec = json.loads(lines[0])
    rec["at"] = "2020-01-01T00:00:00Z"
    lines[0] = json.dumps(rec) + "\n"
    thread.write_text("".join(lines), encoding="utf-8")
    r2 = EP.build_audit_evidence_pack(eng, now=NOW)
    v2 = json.loads(_zip(r2["path"])["02-audit-chain/verification.json"])
    assert v2["overall"] == "problems"
    assert v2["warroom_threads"]["state"] == "problems"
    assert r2["summary"]["audit_chain"]["overall"] == "problems"


def test_build_is_deterministic(harness, offline, tmp_path):
    a = EP.build_audit_evidence_pack(harness.eng, tmp_path / "a.zip", now=NOW)
    b = EP.build_audit_evidence_pack(harness.eng, tmp_path / "b.zip", now=NOW)
    assert a["manifest_sha256"] == b["manifest_sha256"]
    assert a["pack_sha256"] == b["pack_sha256"]


def test_empty_engagement_still_builds(tmp_path, offline):
    eng = tmp_path / "empty"
    eng.mkdir()
    r = EP.build_audit_evidence_pack(eng, now=NOW)
    assert r["ok"]
    assert EP.verify_audit_evidence_pack(r["path"])["ok"]
    assert r["summary"]["audit_chain"]["overall"] == "intact"


def test_bad_arguments(tmp_path):
    with pytest.raises(ValueError):
        EP.build_audit_evidence_pack(tmp_path / "missing")
    (tmp_path / "e").mkdir()
    with pytest.raises(ValueError):
        EP.build_audit_evidence_pack(tmp_path / "e", tmp_path / "x.txt")
    assert not EP.verify_audit_evidence_pack(tmp_path / "nope.zip")["ok"]


def test_unsafe_member_names_are_rejected(tmp_path):
    p = tmp_path / "evil.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("../escape.txt", b"x")
        z.writestr(EP.MANIFEST_NAME, json.dumps({"schema": EP.PACK_SCHEMA, "files": [], "pack_digest": ""}))
    v = EP.verify_audit_evidence_pack(p)
    assert not v["ok"] and any("unsafe name" in x for x in v["problems"])


def test_scrub_keeps_hashes_and_ids():
    out = EP.scrub({"password": "x", "token_sha256": "ab", "device_id": "DEV-1", "nested": [{"secret": "y"}],
                    "authorization": {"granted_by": "Name", "api_key": "k"}})
    assert out["password"] == EP.REDACTED and out["nested"][0]["secret"] == EP.REDACTED
    assert out["token_sha256"] == "ab" and out["device_id"] == "DEV-1"
    assert out["authorization"]["granted_by"] == "Name" and out["authorization"]["api_key"] == EP.REDACTED


# ------------------------------------------------- event markers (phone enrolled / removed, approver hold) ---
def test_phone_enrol_remove_and_hold_markers_are_not_reported_as_tampering(harness, offline):
    """Regression (final hostile review): marker anchors on swarm/approver-devices.json used to read TAMPERED, and
    the '#hold:' pseudo-path MISSING, so every engagement with an enrolled phone exported 'problems'."""
    from axoltek.swarm import approver_devices as ad
    eng = Path(harness.eng)
    a2 = harness.auth("second")
    r = ad.revoke_device(eng, a2.approver_id, a2.device_id, by=harness.names["first"], confirm=True, now=NOW)
    assert r["ok"], r
    kinds = [json.loads(x).get("kind") for x in
             (eng / "evidence" / "evidence-manifest.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
    assert "swarm_device_enrolled" in kinds and "swarm_device_revoked" in kinds and "swarm_approver_hold" in kinds
    pack = EP.build_audit_evidence_pack(eng, now=NOW)
    v = json.loads(_zip(pack["path"])["02-audit-chain/verification.json"])
    em = v["evidence_manifest"]
    assert em["state"] == "intact", em
    assert "TAMPERED" not in em["file_counts"] and "MISSING" not in em["file_counts"]
    assert em["file_counts"].get("EVENT_MARKER", 0) >= 3
    assert "EVENT_MARKER" in em["status_meaning"]


def test_a_real_edit_next_to_markers_is_still_tampered(harness, offline):
    from axoltek.guard.evidence import append_evidence_manifest
    eng = Path(harness.eng)
    f = eng / "evidence" / "planted-result.json"
    f.write_text('{"ok": true}', encoding="utf-8")
    append_evidence_manifest(eng, "evidence/planted-result.json", hashlib.sha256(f.read_bytes()).hexdigest(),
                             kind="scan_result")
    f.write_text('{"ok": false}', encoding="utf-8")
    v = json.loads(_zip(EP.build_audit_evidence_pack(eng, now=NOW)["path"])["02-audit-chain/verification.json"])
    assert v["evidence_manifest"]["state"] == "problems"
    assert v["evidence_manifest"]["file_counts"].get("TAMPERED") == 1


def test_marker_kind_is_never_opened_and_colon_paths_are_rejected(tmp_path, monkeypatch):
    import os as _os
    from axoltek.guard.evidence import append_evidence_manifest
    from axoltek.report import auditor_pack as AP
    eng = tmp_path / "eng"
    (eng / "swarm").mkdir(parents=True)
    (eng / "swarm" / "approver-devices.json").write_text("{}", encoding="utf-8")
    append_evidence_manifest(eng, "swarm/approver-devices.json#hold:approver-second:2026-12-12T01:02:03Z",
                             "a" * 64, kind="swarm_approver_hold")
    append_evidence_manifest(eng, "swarm/approver-devices.json", "b" * 64, kind="swarm_device_enrolled")
    append_evidence_manifest(eng, "../outside.json#x", "c" * 64, kind="swarm_device_revoked")
    opened = []
    real_open = open

    def spy(p, *a, **k):
        opened.append(str(p))
        return real_open(p, *a, **k)
    monkeypatch.setattr("builtins.open", spy)
    ok, recs = AP.reverify_evidence_manifest(eng)
    monkeypatch.setattr("builtins.open", real_open)
    assert [r["status"] for r in recs] == ["EVENT_MARKER", "EVENT_MARKER", "REJECTED"]
    assert not ok                                     # the traversal marker is still refused
    assert not any("approver-devices.json" in p for p in opened)
    if _os.name == "nt":
        assert AP._rejected_reason(eng.resolve(), "swarm/approver-devices.json:stream") is not None
