# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 5 (adaptive defence: closing the loop), GUI lane.

* /api/swarm/{ceremony*,exec*,response*,decoys*,replay*,sandbox*,scripts/unattended} go through lane A (lazy import)
  only; without it every read is a calm "not available" answer and every change a 503 with <prefix>.unavailable.
* The owner's fix catalogue key: confirm, a real name, the reviewed list fingerprint and the passphrase typed twice.
  The passphrase is handed to lane A once and is never logged, answered, saved in the settings or given to a child.
* Rollback only makes a card; decoys are placed by a person; the replay runs in this process; the script safety box
  check runs only through fake backends / a fake launcher here (nothing on this computer is changed) and the
  "while you are away" switch can only be switched on while the check is "verified".
* Trust changes and anything that starts something are behind the usage agreement (428 first).

Lane A is replaced by in-memory fakes; the ceremony is never performed on a real key store. Synthetic data only.
"""
import io
import json
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import gui_server as g

LOGS = []
OWNER = "Alex Example"
OTHER = "Sam Example"
PASS = "synthetic-test-phrase-0001"     # not a real password: a fixed test string
SHA = "a" * 64
FP = "sha256:" + "b" * 32


def _handler(path, raw=b"", ctype="application/json"):
    h = g.OrchestratorHandler.__new__(g.OrchestratorHandler)
    out = {"data": None, "code": None, "headers": {}, "raw": None}

    def send_json(data, code=200):
        out["data"], out["code"] = data, code
    h.send_json = send_json
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    h.send_response = lambda code, *a: out.__setitem__("code", code)
    h.send_header = lambda k, v: out["headers"].__setitem__(k, v)
    h.end_headers = lambda: None
    h.wfile = io.BytesIO()
    h.headers = {"Content-Type": ctype, "Content-Length": str(len(raw))}
    h.rfile = MagicMock()
    h.rfile.read = MagicMock(return_value=raw)
    h.path = path
    return h, out


def _call(method, path, body=None):
    raw = json.dumps(body or {}).encode("utf-8")
    h, out = _handler(path, raw)
    (h.do_POST if method == "POST" else h.do_GET)()
    if out["data"] is None:
        out["raw"] = h.wfile.getvalue()
    return out


class FakeCeremony:
    def __init__(self):
        self.state = "not_done"
        self.calls = []

    def default_root(self):
        raise AssertionError("the real ceremony folder must never be used in tests")

    def status(self, root):
        self.calls.append(("status", str(root)))
        active = self.state == "active"
        return {"ok": True, "state": self.state, "owner_name": OWNER if self.state != "not_done" else "",
                "performed_at": "2026-12-01T10:00:00Z" if active else None,
                "key_fingerprint": FP if active else None, "catalogue_sha256": SHA if active else None,
                "current_catalogue_sha256": SHA, "catalogue_version": "1", "execution_enabled": active}

    def perform(self, root, *, owner_name, passphrase, passphrase_again, reviewed_sha256, confirm,
                previous_passphrase=None, start_over=False):
        self.calls.append(("perform", owner_name, reviewed_sha256, confirm))
        if passphrase != passphrase_again:
            return {"ok": False, "error": "passphrase_mismatch"}
        if len(passphrase) < 12:
            return {"ok": False, "error": "weak_passphrase"}
        if reviewed_sha256 != SHA:
            return {"ok": False, "error": "catalogue_changed"}
        self.state = "active"
        return {"ok": True}

    def resign(self, root, *, owner_name, passphrase, reviewed_sha256, confirm):
        self.calls.append(("resign", owner_name))
        return {"ok": False, "error": "bad_root"}

    def revoke(self, root, *, by, confirm):
        self.calls.append(("revoke", by, confirm))
        self.state = "revoked"
        return {"ok": True}

    def review_list(self):
        return {"ok": True, "catalogue_sha256": SHA, "version": "1", "errors": [],
                "entries": [{"id": "win-smb1-off", "title": "Turn off an old file sharing version", "tier": 2,
                             "stage": "harden", "os": "windows", "command": ["example-tool", "--off"],
                             "precheck": ["example-tool", "--status"], "postcheck": ["example-tool", "--status"],
                             "rollback_method": "inverse", "rollback": ["example-tool", "--on"],
                             "requires_maintenance_window": False, "domain_wide": False, "extra": "dropped"}]}


class FakeExecutor:
    def __init__(self):
        self.calls = []

    def propose_rollback(self, eng, rid, *, by, ceremony_root=None):
        self.calls.append((rid, by))
        if rid == "X-00000000":
            return {"ok": False, "error": "already_rolled_back"}
        return {"ok": True, "card_id": "C-0000000000000001"}


def _exec_row(rid="X-0000abcd", **kw):
    r = {"result_id": rid, "card_id": "C-0000000000000001", "action_id": "CATALOGUE-APPLY", "entry_id": "win-smb1-off",
         "asset": "192.0.2.10", "tier": 2, "human_action": 'APPROVED_BY:["Alex Example"]',
         "steps": [{"step": "precheck", "rc": 0}, {"step": "command", "rc": 0}, {"step": "postcheck", "rc": 0},
                   {"step": "bogus", "rc": 0}],
         "outcome": "succeeded", "verified": "VERIFIED_FIXED", "at": "2026-12-01T10:00:00Z",
         "rollback_sha256": "c" * 64, "ring": "canary"}
    r.update(kw)
    return r


class FakeViews:
    def __init__(self, eng):
        self.eng = eng

    def get_exec(self, eng, limit=100):
        return {"ok": True, "chain": "intact", "totals": {"succeeded": 1, "verified_fixed": 1},
                "items": [_exec_row(), _exec_row("X-0000abce", outcome="failed_rolled_back"),
                          _exec_row("X-0000abcf", rollback_of="X-0000abcd"), {"result_id": "bad"}]}

    def get_response(self, eng):
        return {"ok": True, "items": [{"response_id": "RSP-0000abcd", "created_at": "2026-12-01T10:00:00Z",
                                       "trigger": {"kind": "decoy_trip", "at": "2026-12-01T09:59:00Z"},
                                       "assets": ["192.0.2.10"], "independent_signals": 2,
                                       "signals": [{"source": "decoy", "evidence_id": "E-1"},
                                                   {"source": "alert", "evidence_id": "E-2"}, {"source": "evil"}],
                                       "runbook_id": "RB-1", "state": "waiting_two_people",
                                       "card_id": "C-0000000000000002",
                                       "files": ["containment.md", "dfir-pack.json", "../secret.txt"],
                                       "trip_to_draft_s": 42}]}

    def response_file(self, eng, rid, name):
        d = Path(eng) / "swarm" / "response" / rid
        d.mkdir(parents=True, exist_ok=True)
        p = d / name
        p.write_text("# Containment draft\nexample\n", encoding="utf-8")
        return {"ok": True, "path": str(p)}

    def get_decoys(self, eng):
        return {"ok": True, "proposals": [{"proposal_id": "DP-0000abcd", "token_type": "file_canary",
                                           "near": {"asset": "192.0.2.20", "route_id": "R1", "choke_score": 70},
                                           "expires": "2027-01-01", "state": "released"}],
                "sweep": {"active": 1, "expiring_soon": 0, "expired": 0, "at": "2026-12-01T10:00:00Z"}}

    def get_replay(self, eng):
        return {"ok": True, "run_at": "2026-12-01T10:00:00Z", "totals": {"fired": 1, "partial": 0, "missed": 1},
                "items": [{"scenario_id": "RPL-tool-download", "techniques": ["T1105", "bad"], "phase": "execution",
                           "title": {"key": "swarm.replay.title.tool_download", "params": {}},
                           "expected": ["a"], "fired": ["a"], "state": "fired"},
                          {"scenario_id": "RPL-webshell", "techniques": ["T1505.003"], "phase": "persistence",
                           "title": {"key": "<script>", "params": {}}, "expected": ["a"], "fired": [],
                           "state": "missed"}]}


class FakeSandboxMod:
    BROKER_PORT = 47811

    def __init__(self, state="never"):
        self.state = state
        self.runs = []

    def default_root(self):
        raise AssertionError("the real sandbox folder must never be used in tests")

    def status(self, root):
        return {"ok": True, "state": self.state,
                "checks": {"job_object": "pass", "restricted_token": "pass", "network_broker_only": "pass",
                           "no_write_outside": "pass"} if self.state == "verified" else {},
                "checked_at": "2026-12-01T10:00:00Z" if self.state != "never" else None, "valid_until": None}

    def firewall_plan(self, broker_port=0):
        return {"ok": True, "rule_name": "Axoltek script box", "argv": ["example-firewall", "add", str(broker_port)]}

    def run_check(self, *, backends, root, launcher, broker_port):
        self.runs.append((backends, launcher, broker_port))
        self.state = "verified" if backends.get("result") == "verified" else "partial"
        return {"ok": True, "state": self.state}

    def real_backends(self):
        raise AssertionError("real sandbox backends must never be used in tests")

    def real_launcher(self, *a, **k):
        raise AssertionError("a real sandbox child must never be started in tests")


class FakeDecoyKeeper:
    def __init__(self):
        self.calls = []

    def mark_placed(self, eng, pid, *, by):
        self.calls.append(("placed", pid, by))
        return {"ok": True}

    def retire(self, eng, pid, *, by):
        self.calls.append(("retire", pid, by))
        return {"ok": False, "error": "not_found"}


class FakeReplay:
    def run(self, eng):
        return {"ok": True, "scenarios": 3, "fired": 2, "partial": 0, "missed": 1}


class FakeAiConfig:
    def scripts_policy(self, **kw):
        ok = kw.get("sandbox_state") == "verified" and kw.get("owner_unattended_opt_in") is True
        return {"allowed": ok, "reason_key": None if ok else "swarm.scripts.sandbox_unverified"}


@pytest.fixture
def eng(tmp_path, monkeypatch):
    d = tmp_path / "eng-demo"
    d.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(g, "resolve_eng_dir", lambda raw, allow_examples=False: str(d))
    monkeypatch.setattr(g, "user_state_dir", lambda: str(state))
    monkeypatch.setattr(g, "hitl_engagement_dir", lambda: str(d))
    monkeypatch.setattr(g, "gui_settings_path", lambda: str(state / "gui-settings.json"))
    monkeypatch.setattr(g, "aup_status", lambda: {"accepted": True, "version": "test"})
    monkeypatch.setattr(g, "w5_busy", lambda: False)
    monkeypatch.setattr(g, "CEREMONY_ROOT", str(tmp_path / "ceremony"))
    monkeypatch.setattr(g, "SANDBOX_ROOT", str(tmp_path / "sandbox"))
    monkeypatch.setattr(g, "SANDBOX_BACKENDS", None)
    monkeypatch.setattr(g, "SANDBOX_LAUNCH", None)
    LOGS.clear()
    monkeypatch.setattr(g, "append_log", lambda line, *a, **k: LOGS.append(line))
    return d


@pytest.fixture
def lane(eng, monkeypatch):
    mods = {"axoltek.trust.ceremony": FakeCeremony(), "axoltek.remediation.executor": FakeExecutor(),
            "views": FakeViews(eng), "os_sandbox": FakeSandboxMod(), "decoy_keeper": FakeDecoyKeeper(),
            "replay": FakeReplay(), "ai_config": FakeAiConfig()}

    def w5_module(dotted):
        if dotted.startswith("axoltek.swarm."):
            return mods.get(dotted[len("axoltek.swarm."):])
        return mods.get(dotted)
    monkeypatch.setattr(g, "w5_module", w5_module)
    monkeypatch.setattr(g, "swarm_module", lambda name: mods.get(name))
    return mods


@pytest.fixture
def nolane(eng, monkeypatch):
    monkeypatch.setattr(g, "w5_module", lambda dotted: None)
    monkeypatch.setattr(g, "swarm_module", lambda name: None)


def _perform(**kw):
    body = {"confirm": True, "ownerName": OWNER, "reviewedSha256": SHA, "passphrase": PASS, "passphraseAgain": PASS}
    body.update(kw)
    return _call("POST", "/api/swarm/ceremony/perform", body)


# ---- without lane A ----
@pytest.mark.parametrize("path", ["/api/swarm/ceremony", "/api/swarm/ceremony/review", "/api/swarm/exec",
                                  "/api/swarm/response", "/api/swarm/decoys", "/api/swarm/replay",
                                  "/api/swarm/sandbox"])
def test_reads_are_calm_without_lane_a(nolane, path):
    out = _call("GET", path)
    assert out["code"] == 200 and out["data"]["ok"] is True
    assert out["data"].get("available") is False


@pytest.mark.parametrize("path,body,key", [
    ("/api/swarm/ceremony/perform", {"confirm": True, "ownerName": OWNER, "reviewedSha256": SHA, "passphrase": PASS,
                                     "passphraseAgain": PASS}, "cer.api.unavailable"),
    ("/api/swarm/ceremony/revoke", {"confirm": True, "by": OWNER}, "cer.api.unavailable"),
    ("/api/swarm/exec/rollback", {"resultId": "X-0000abcd", "by": OWNER}, "exe.api.unavailable"),
    ("/api/swarm/decoys/placed", {"confirm": True, "proposalId": "DP-0000abcd", "by": OWNER}, "dcy.api.unavailable"),
    ("/api/swarm/replay/run", {}, "rpl.api.unavailable"),
    ("/api/swarm/sandbox/check", {"confirm": True}, "sbx.api.unavailable"),
])
def test_changes_are_503_without_lane_a(nolane, path, body, key):
    out = _call("POST", path, body)
    assert out["code"] == 503 and out["data"] == {"ok": False, "error": "unavailable", "error_key": key}


def test_ceremony_waits_when_lane_a_missing(nolane):
    d = _call("GET", "/api/swarm/ceremony")["data"]
    assert d["state"] == "not_done" and d["execution_enabled"] is False


# ---- usage agreement ----
@pytest.mark.parametrize("path", sorted(g.SWARM_RESPOND_POST_ROUTES))
def test_trust_changes_need_the_usage_agreement(lane, monkeypatch, path):
    gated = path != "/api/swarm/decoys/retire"
    assert (path in g.AUP_GATED_POST_PATHS) is gated
    if not gated:
        return
    monkeypatch.setattr(g, "AUP_SERVER_ENFORCEMENT", True)
    monkeypatch.setattr(g, "aup_status", lambda: {"accepted": False, "version": "test"})
    out = _call("POST", path, {"confirm": True, "ownerName": OWNER, "by": OWNER})
    assert out["code"] == 428 and out["data"]["reason"] == "aup_required"
    assert lane["axoltek.trust.ceremony"].calls == [] or all(c[0] == "status" for c in lane["axoltek.trust.ceremony"].calls)


# ---- ceremony ----
def test_ceremony_status_not_done_then_active(lane, tmp_path):
    d = _call("GET", "/api/swarm/ceremony")["data"]
    assert d["available"] is True and d["state"] == "not_done" and d["execution_enabled"] is False
    out = _perform()
    assert out["code"] == 200 and out["data"]["ok"] is True
    assert out["data"]["state"] == "active" and out["data"]["execution_enabled"] is True
    assert out["data"]["key_fingerprint"] == FP
    d = _call("GET", "/api/swarm/ceremony")["data"]
    assert d["state"] == "active" and d["owner_name"] == OWNER and d["catalogue_sha256"] == SHA
    # the seam folder is used, never the real one (FakeCeremony.default_root raises)
    assert all(c[1] == str(tmp_path / "ceremony") for c in lane["axoltek.trust.ceremony"].calls if c[0] == "status")


def test_ceremony_review_list_is_cleaned(lane):
    d = _call("GET", "/api/swarm/ceremony/review")["data"]
    assert d["catalogue_sha256"] == SHA and len(d["entries"]) == 1
    e = d["entries"][0]
    assert "extra" not in e and e["command"] == ["example-tool", "--off"] and e["tier"] == 2


@pytest.mark.parametrize("kw,code,err", [
    ({"confirm": False}, 400, "confirm_required"),
    ({"ownerName": ""}, 400, "name_required"),
    ({"reviewedSha256": "nothex"}, 400, "bad_value"),
    ({"passphrase": ""}, 400, "bad_value"),
    ({"passphraseAgain": None}, 400, "bad_value"),
    ({"passphraseAgain": PASS + "x"}, 400, "passphrase_mismatch"),
    ({"passphrase": "short-1", "passphraseAgain": "short-1"}, 400, "weak_passphrase"),
    ({"reviewedSha256": "d" * 64}, 409, "catalogue_changed"),
])
def test_ceremony_refusals(lane, kw, code, err):
    out = _perform(**kw)
    assert out["code"] == code and out["data"]["error"] == err and out["data"]["error_key"] == "cer.api." + err
    assert lane["axoltek.trust.ceremony"].state == "not_done"


def test_ceremony_busy_waits(lane, monkeypatch):
    monkeypatch.setattr(g, "w5_busy", lambda: True)
    out = _perform()
    assert out["code"] == 409 and out["data"]["error"] == "busy"


def test_bad_root_is_shown_as_io_error(lane):
    out = _call("POST", "/api/swarm/ceremony/resign", {"confirm": True, "ownerName": OWNER, "reviewedSha256": SHA,
                                                       "passphrase": PASS})
    assert out["code"] == 500 and out["data"]["error_key"] == "cer.api.io_error"


def test_passphrase_never_logged_answered_or_saved(lane, eng, tmp_path):
    _perform(passphraseAgain=PASS + "x")
    _perform()
    _call("POST", "/api/swarm/ceremony/resign", {"confirm": True, "ownerName": OWNER, "reviewedSha256": SHA,
                                                 "passphrase": PASS})
    outs = [_call("GET", p)["data"] for p in ("/api/swarm/ceremony", "/api/swarm/ceremony/review", "/api/swarm/sandbox")]
    assert PASS not in json.dumps(outs) and all(PASS not in line for line in LOGS)
    for p in tmp_path.rglob("*"):
        if p.is_file():
            assert PASS.encode() not in p.read_bytes(), p
    assert any("Fix catalogue key" in line for line in LOGS)


def test_revoke(lane):
    _perform()
    out = _call("POST", "/api/swarm/ceremony/revoke", {"confirm": True, "by": OWNER})
    assert out["data"]["ok"] is True and out["data"]["execution_enabled"] is False and out["data"]["state"] == "revoked"
    assert _call("POST", "/api/swarm/ceremony/revoke", {"by": OWNER})["data"]["error"] == "confirm_required"


# ---- results of fixes that ran ----
def test_exec_results_cleaned_and_rollback_flag(lane):
    d = _call("GET", "/api/swarm/exec")["data"]
    assert d["chain"] == "intact" and d["ceremony"]["state"] == "not_done"
    ids = [x["result_id"] for x in d["items"]]
    assert ids == ["X-0000abcd", "X-0000abce", "X-0000abcf"]
    first = d["items"][0]
    assert [s["step"] for s in first["steps"]] == ["precheck", "command", "postcheck"]
    assert first["who"] == {"kind": "people", "names": [OWNER]} and first["verified"] == "VERIFIED_FIXED"
    assert first["ring"] == "canary"
    # already rolled back by X-0000abcf, the failed one and the rollback itself: no rollback button
    assert [x["rollback_available"] for x in d["items"]] == [False, False, False]


def test_rollback_only_makes_a_card(lane):
    out = _call("POST", "/api/swarm/exec/rollback", {"resultId": "X-0000abcd", "by": OWNER})
    assert out["data"] == {"ok": True, "resultId": "X-0000abcd", "cardId": "C-0000000000000001", "engName": "eng-demo"}
    assert lane["axoltek.remediation.executor"].calls == [("X-0000abcd", OWNER)]
    assert any("nothing ran yet" in line for line in LOGS)
    bad = _call("POST", "/api/swarm/exec/rollback", {"resultId": "X-00000000", "by": OWNER})
    assert bad["code"] == 409 and bad["data"]["error_key"] == "exe.api.already_rolled_back"
    assert _call("POST", "/api/swarm/exec/rollback", {"resultId": "../x", "by": OWNER})["data"]["error"] == "bad_value"


# ---- response drafts ----
def test_response_items_cleaned(lane):
    d = _call("GET", "/api/swarm/response")["data"]
    it = d["items"][0]
    assert it["state"] == "waiting_two_people" and it["files"] == ["containment.md", "dfir-pack.json"]
    assert [s["source"] for s in it["signals"]] == ["decoy", "alert"] and it["trip_to_draft_s"] == 42


def test_response_file_download_allow_list(lane):
    h, out = _handler("/api/swarm/response/file?id=RSP-0000abcd&name=containment.md")
    h.do_GET()
    assert out["code"] == 200 and out["headers"]["Cache-Control"] == "no-store"
    assert out["headers"]["X-Content-Type-Options"] == "nosniff"
    assert out["headers"]["Content-Disposition"] == 'attachment; filename="RSP-0000abcd-containment.md"'
    assert h.wfile.getvalue().startswith(b"# Containment draft")
    for q, err in (("id=RSP-0000abcd&name=../secret.txt", "bad_name"), ("id=../x&name=containment.md", "not_found")):
        o = _call("GET", "/api/swarm/response/file?" + q)
        assert o["data"]["error"] == err


# ---- decoys ----
def test_decoys_placed_needs_confirm_and_name(lane):
    d = _call("GET", "/api/swarm/decoys")["data"]
    assert d["proposals"][0]["proposal_id"] == "DP-0000abcd" and d["sweep"]["active"] == 1
    assert _call("POST", "/api/swarm/decoys/placed", {"proposalId": "DP-0000abcd", "by": OWNER})["data"]["error"] \
        == "confirm_required"
    assert _call("POST", "/api/swarm/decoys/placed", {"confirm": True, "proposalId": "DP-0000abcd",
                                                      "by": ""})["data"]["error"] == "name_required"
    ok = _call("POST", "/api/swarm/decoys/placed", {"confirm": True, "proposalId": "DP-0000abcd", "by": OWNER})
    assert ok["data"]["ok"] is True and lane["decoy_keeper"].calls == [("placed", "DP-0000abcd", OWNER)]
    assert any("Axoltek did not place it" in line for line in LOGS)
    r = _call("POST", "/api/swarm/decoys/retire", {"proposalId": "DP-0000abcd", "by": OWNER})
    assert r["code"] == 404 and r["data"]["error_key"] == "dcy.api.not_found"


# ---- replay ----
def test_replay_read_and_run(lane):
    d = _call("GET", "/api/swarm/replay")["data"]
    assert [i["scenario_id"] for i in d["items"]] == ["RPL-tool-download", "RPL-webshell"]
    assert d["items"][0]["techniques"] == ["T1105"] and d["items"][1]["title"] is None
    assert d["totals"] == {"fired": 1, "partial": 0, "missed": 1}
    out = _call("POST", "/api/swarm/replay/run", {})
    assert out["data"]["ok"] is True and out["data"]["fired"] == 2 and out["data"]["missed"] == 1
    assert g.W5_BUSY["replay"] is False


# ---- script safety box ----
def test_sandbox_check_uses_the_seams_only(lane, monkeypatch):
    assert _call("POST", "/api/swarm/sandbox/check", {})["data"]["error"] == "confirm_required"
    # no seams: the real launcher / backends would be used; the fakes raise, so the GUI answers calmly
    out = _call("POST", "/api/swarm/sandbox/check", {"confirm": True})
    assert out["data"]["ok"] is False and lane["os_sandbox"].runs == []
    launcher = object()
    monkeypatch.setattr(g, "SANDBOX_BACKENDS", {"result": "verified"})
    monkeypatch.setattr(g, "SANDBOX_LAUNCH", launcher)
    out = _call("POST", "/api/swarm/sandbox/check", {"confirm": True})
    assert out["data"]["ok"] is True and out["data"]["state"] == "verified"
    assert lane["os_sandbox"].runs == [({"result": "verified"}, launcher, 47811)]
    assert out["data"]["firewall"]["argv"][-1] == "47811"
    assert g.W5_BUSY["sandbox"] is False


def test_unattended_switch_needs_verified(lane, monkeypatch):
    sb = lane["os_sandbox"]
    d = _call("GET", "/api/swarm/sandbox")["data"]
    assert d["unattended"] is False and d["policy"]["allowed"] is False
    assert _call("POST", "/api/swarm/scripts/unattended", {"on": "yes"})["data"]["error"] == "bad_value"
    assert _call("POST", "/api/swarm/scripts/unattended", {"on": True})["data"]["error"] == "confirm_required"
    out = _call("POST", "/api/swarm/scripts/unattended", {"on": True, "confirm": True})
    assert out["code"] == 409 and out["data"]["error_key"] == "sbx.api.not_verified"
    sb.state = "verified"
    out = _call("POST", "/api/swarm/scripts/unattended", {"on": True, "confirm": True})
    assert out["data"]["unattended"] is True and out["data"]["policy"]["allowed"] is True
    # the saved switch is not honoured once the check is no longer verified
    sb.state = "stale"
    d = _call("GET", "/api/swarm/sandbox")["data"]
    assert d["unattended"] is False and d["unattended_saved"] is True and d["policy"]["allowed"] is False
    off = _call("POST", "/api/swarm/scripts/unattended", {"on": False})
    assert off["data"]["unattended_saved"] is False


def test_apply_extra_argv_seam_is_empty_by_default():
    assert g.APPLY_EXTRA_ARGV is None and g.CEREMONY_ROOT is None and g.SANDBOX_ROOT is None
    assert g.SANDBOX_BACKENDS is None and g.SANDBOX_LAUNCH is None


def test_unknown_lane_errors_map_to_bad_value(lane, monkeypatch):
    lane["decoy_keeper"].mark_placed = lambda eng, pid, by: {"ok": False, "error": "<b>oops</b>"}
    out = _call("POST", "/api/swarm/decoys/placed", {"confirm": True, "proposalId": "DP-0000abcd", "by": OWNER})
    assert out["code"] == 400 and out["data"]["error_key"] == "dcy.api.bad_value"


def test_real_lane_a_ceremony_status_in_a_temp_folder(tmp_path, monkeypatch):
    """With lane A present, a fresh temp folder reads "not done" (nothing is performed)."""
    cer = pytest.importorskip("axoltek.trust.ceremony")
    monkeypatch.setattr(g, "CEREMONY_ROOT", str(tmp_path / "cer"))
    v = g.cer_status_view()
    assert v["execution_enabled"] is False and v["state"] in ("not_done", "damaged")
    assert isinstance(cer, types.ModuleType)
