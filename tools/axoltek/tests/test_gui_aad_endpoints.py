# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""GUI wiring for the AI-Adversary Defence Kit (integration pass): ownership, OAST, org profiles,
report variants, remediation approval records and HITL argument-hash binding."""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest


def _handler(path, body=None):
    from gui_server import OrchestratorHandler

    h = OrchestratorHandler.__new__(OrchestratorHandler)
    h.path = path
    out = {"data": None, "code": None}

    def send_json(data, code=200):
        out["data"], out["code"] = data, code

    h.send_json = send_json
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    h.headers = {"Content-Type": "application/json"}
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        h.rfile = MagicMock()
        h.rfile.read = MagicMock(return_value=raw)
        h.headers["Content-Length"] = str(len(raw))
    return h, out


def _get(path, eng):
    h, out = _handler(path)
    with patch("gui_server.resolve_eng_dir", return_value=str(eng)):
        h.do_GET()
    return out


def _post(path, body, eng):
    h, out = _handler(path, body)
    with patch("gui_server.resolve_eng_dir", return_value=str(eng)):
        h.do_POST()
    return out


def _scope(eng: Path, extra=None):
    data = {"engagement": "t", "inScopeCidrs": ["192.168.1.0/24"], "inScopeDomains": ["example.org"]}
    data.update(extra or {})
    (eng / "scope.json").write_text(json.dumps(data), encoding="utf-8")


def test_hitl_proposal_gets_args_hash_and_mismatch_is_refused(tmp_path):
    from axoltek.guard.args_hash import args_sha256
    import gui_server

    out = _post("/api/hitl/submit-proposal", {"id": "PROP-AAD-1", "tool": "nuclei", "target": "10.0.0.5",
                                              "args": ["-u", "10.0.0.5"], "engagementId": "ENG-1",
                                              "tier": 2, "risk_class": "R2"}, tmp_path)
    assert out["data"]["ok"] is True
    stored = gui_server.PENDING_HITL_PROPOSALS["PROP-AAD-1"]
    assert stored["argsSha256"] == args_sha256(["-u", "10.0.0.5"])
    assert stored["engagementId"] == "ENG-1"

    out = _get("/api/hitl/pending", tmp_path)
    p = [x for x in out["data"]["pending"] if x["id"] == "PROP-AAD-1"][0]
    assert p["binding"]["argsSha256"] == stored["argsSha256"] and p["binding"]["engagementId"] == "ENG-1"

    # Tampered args after submission: approval is refused.
    stored["args"] = ["-u", "10.0.0.6"]
    out = _post("/api/hitl/decision", {"proposalId": "PROP-AAD-1", "decision": "APPROVE", "operator": "Security Lead"}, tmp_path)
    assert out["code"] == 409

    out = _post("/api/hitl/submit-proposal", {"id": "PROP-AAD-2", "args": ["-x"], "argsSha256": "00" * 32}, tmp_path)
    assert out["code"] == 400 and "argsSha256" in out["data"]["error"]


def test_ownership_status_new_token_and_private_exemption(tmp_path):
    _scope(tmp_path)
    out = _get("/api/ownership/status", tmp_path)
    d = out["data"]
    assert d["ok"] and d["hasScope"] and not d["hasToken"]
    subjects = {s["subject"] for s in d["subjects"]}
    assert "example.org" in subjects
    assert not any("192.168" in s for s in subjects)  # private ranges never need proof

    out = _post("/api/ownership/new-token", {"engagementDir": "x"}, tmp_path)
    d = out["data"]
    assert d["ok"] and d["created"] and d["hasToken"] and d["expectedTxt"].startswith("axoltek-verify=")
    tok = json.loads((tmp_path / "scope.json").read_text(encoding="utf-8"))["ownership"]["token"]
    out = _post("/api/ownership/new-token", {"engagementDir": "x"}, tmp_path)
    assert out["data"]["created"] is False and out["data"]["token"] == tok  # never rotated here

    out = _post("/api/ownership/verify", {"engagementDir": "x"}, tmp_path)
    assert out["code"] == 400  # explicit confirmation required


def test_oast_status_never_returns_token_value(tmp_path, monkeypatch):
    _scope(tmp_path, {"oast": {"server": "https://oast.example.org", "token_env": "AXO_TEST_OAST_TOKEN"}})
    monkeypatch.setenv("AXO_TEST_OAST_TOKEN", "super-secret-value")
    d = _get("/api/oast/status", tmp_path)["data"]
    assert d["configured"] and d["tokenEnvSet"]
    assert "super-secret-value" not in json.dumps(d)

    out = _post("/api/oast/plan", {"domain": "oast.pro", "publicIp": "203.0.113.5"}, tmp_path)
    assert out["data"]["ok"] is False  # public ProjectDiscovery domain refused (by the script)
    out = _post("/api/oast/plan", {"domain": "bad domain", "publicIp": "203.0.113.5"}, tmp_path)
    assert out["code"] == 400


def test_org_profile_selection_is_not_written_to_scope(tmp_path):
    _scope(tmp_path)
    before = (tmp_path / "scope.json").read_text(encoding="utf-8")
    d = _get("/api/org-profiles", tmp_path)["data"]
    assert d["ok"] and any(p["id"] == "home" for p in d["profiles"])
    out = _post("/api/org-profiles/select", {"engagementDir": "x", "profile": "home", "selectedBy": "Pat Example"}, tmp_path)
    assert out["data"]["ok"]
    assert json.loads((tmp_path / "org-profile.json").read_text(encoding="utf-8"))["profile"] == "home"
    assert (tmp_path / "scope.json").read_text(encoding="utf-8") == before
    assert _post("/api/org-profiles/select", {"profile": "home", "selectedBy": ""}, tmp_path)["code"] == 400
    assert _post("/api/org-profiles/select", {"profile": "../x", "selectedBy": "Pat"}, tmp_path)["code"] == 400
    d = _get("/api/org-profiles/home/defaults", tmp_path)["data"]
    assert d["ok"] and d["defaults"]["profile"] == "home"
    rec = _post("/api/org-profiles/recommend", {"seats": 3, "is_home": True}, tmp_path)["data"]
    assert rec["ok"] and rec["recommendation"]["profile"]


def test_report_variants_validation(tmp_path):
    assert _post("/api/report/variants", {"variants": ["ceo"]}, tmp_path)["code"] == 400
    assert _post("/api/report/variants", {"variants": ["board"]}, tmp_path)["code"] == 404  # no model yet
    d = _get("/api/report/variants", tmp_path)["data"]
    assert d["available"] == ["board", "regulator", "insurer", "itadmin"] and d["files"] == []


def test_remediation_request_preserves_binding_fields(tmp_path):
    from axoltek.remediation.catalogue import load_catalogue

    cat = load_catalogue()
    entry = next(e for e in cat.entries.values() if e.get("rollback") and e.get("params"))
    params = {}
    for name, spec in (entry.get("params") or {}).items():
        ex = spec.get("example") if isinstance(spec, dict) else None
        params[name] = ex
    if any(v is None for v in params.values()):
        pytest.skip("catalogue entry has no example values for its params")
    (tmp_path / "approvals.json").write_text(json.dumps({"tasks": [{"taskId": "T2-X-01", "status": "PENDING"}]}),
                                             encoding="utf-8")
    out = _post("/api/remediation/approval-request", {"entryId": entry["id"], "params": params,
                                                      "target": "host1", "requestedBy": "Pat Example"}, tmp_path)
    assert out["data"]["ok"], out["data"]
    req = out["data"]["request"]
    saved = json.loads((tmp_path / "approvals.json").read_text(encoding="utf-8"))
    assert saved["tasks"] == [{"taskId": "T2-X-01", "status": "PENDING"}]  # runner tasks untouched
    rec = saved["remediationTasks"][0]
    for k in ("argvSha256", "rollbackArgs", "rollbackSha256", "catalogueSha256", "args"):
        assert rec[k] == req[k]

    out = _post("/api/remediation/approve", {"taskId": req["taskId"], "approvedBy": "Pat Example"}, tmp_path)
    assert out["code"] == 400  # attestation required
    body = {"taskId": req["taskId"], "approvedBy": "Pat Example", "attestation": True,
            "cisoApprovedBy": "Sam Other", "changeTicket": "CHG-1234"}
    out = _post("/api/remediation/approve", body, tmp_path)
    assert out["data"]["ok"], out["data"]
    rec2 = json.loads((tmp_path / "approvals.json").read_text(encoding="utf-8"))["remediationTasks"][0]
    assert rec2["status"] == "APPROVED" and rec2["approvedBy"] == "Pat Example"
    for k in ("argvSha256", "rollbackArgs", "rollbackSha256", "catalogueSha256", "args"):
        assert rec2[k] == req[k]


def test_corrupt_approvals_is_never_overwritten(tmp_path):
    import gui_server

    (tmp_path / "approvals.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        gui_server.aad_append_remediation_request(str(tmp_path), {"taskId": "REM-x", "status": "PENDING"})
    assert (tmp_path / "approvals.json").read_text(encoding="utf-8") == "{not json"


def test_deception_summary_hides_token_params(tmp_path):
    reg = {"schema": "axoltek.deception-register/1", "entries": [
        {"id": "DC-00000001", "type": "canary_file", "title": "t", "owner": "o", "status": "planned",
         "created": "2026-11-01", "expires": "2099-01-01", "expires_at": "2099-01-01T00:00:00Z",
         "params": {"secret_value": "do-not-show"}}]}
    (tmp_path / "deception").mkdir()
    (tmp_path / "deception" / "deception-register.json").write_text(json.dumps(reg), encoding="utf-8")
    d = _get("/api/deception/register", tmp_path)["data"]
    assert d["ok"] and d["entries"][0]["id"] == "DC-00000001"
    assert "do-not-show" not in json.dumps(d)


@pytest.fixture(autouse=True)
def _legacy_in_memory_hitl(monkeypatch):
    """These tests cover the older in-memory approval list (the fallback while the Wave 3 file-based queue,
    axoltek.swarm.hitl_queue, is not installed). The queue path itself is covered by test_wave3_gui_console."""
    import gui_server as _gs
    real = _gs.swarm_module
    monkeypatch.setattr(_gs, "swarm_module", lambda name: None if name == "hitl_queue" else real(name))
