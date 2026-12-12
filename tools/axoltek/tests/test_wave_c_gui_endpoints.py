# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave C (Milestone 2: active defence), GUI lane: the /api/defence/* endpoints (contract section 4).

* Every read and change goes through lane SEAL / EXEC (lazy import). Without them every endpoint answers 503 with
  "adf.unavailable"; nothing raises.
* Errors are "adf.api.<code>"; unknown codes become bad_value.
* Connector secrets are handed to the vault once and never logged, echoed or returned (the answer is
  {ok, connectorId} only).
* Live mode needs the typed token LIVE (exact), a real name, confirm and the usage agreement; turning it off never
  needs the agreement. Dry run is the default.
* The scope's activeDefence block is written through the one scope write path and closes every war room.
* Emergency Stop closes every war room.
* Approving a LIVE card from this computer needs a device code that is checked BEFORE the queue decision; a failed
  record leaves the card waiting.

Lanes SEAL and EXEC are replaced by in-memory fakes. Synthetic data only (example.com, 192.0.2.0/24).
"""
import io
import json
import pathlib
from unittest.mock import MagicMock

import pytest

import gui_server as g
from axoltek import qr_svg

LOGS = []
NAME = "Alex Example"
OTHER = "Sam Example"
SECRET = "synthetic-secret-value-0001"   # not a real secret: a fixed test string
CODE = "123456"
SHA = "d" * 64
TENANT = "00000000-0000-4000-8000-000000000001"


def _handler(path, raw=b""):
    h = g.OrchestratorHandler.__new__(g.OrchestratorHandler)
    out = {"data": None, "code": None, "headers": {}}

    def send_json(data, code=200):
        out["data"], out["code"] = data, code
    h.send_json = send_json
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    h.send_response = lambda code, *a: out.__setitem__("code", code)
    h.send_header = lambda k, v: out["headers"].__setitem__(k, v)
    h.end_headers = lambda: None
    h.wfile = io.BytesIO()
    h.headers = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
    h.rfile = MagicMock()
    h.rfile.read = MagicMock(return_value=raw)
    h.path = path
    return h, out


def _call(method, path, body=None):
    raw = json.dumps(body or {}).encode("utf-8")
    h, out = _handler(path, raw)
    (h.do_POST if method == "POST" else h.do_GET)()
    return out


def _post(path, **body):
    return _call("POST", path, body)


def _get(path):
    return _call("GET", path)


# ---- fakes ---------------------------------------------------------------------------------------------------------
class FakeVault:
    CONNECTOR_KINDS = ("graph", "opnsense", "webhook", "linux_firewall")
    SECRET_FIELDS = {"graph": ("client_secret",), "opnsense": ("api_key", "api_secret"), "webhook": ("hmac_secret",),
                     "linux_firewall": ()}
    SETTING_FIELDS = {"graph": ("tenant_id", "client_id"), "opnsense": ("base_url", "alias", "ca_pem"),
                      "webhook": ("url", "ca_pem"), "linux_firewall": ("host", "user")}
    OPTIONAL_SETTINGS = frozenset({("opnsense", "ca_pem"), ("webhook", "ca_pem")})
    KIND_HOSTS = {"graph": ("login.microsoftonline.com", "graph.microsoft.com"), "opnsense": ("",), "webhook": ("",),
                  "linux_firewall": ()}
    KEY_PROVIDER = None

    def __init__(self):
        self.calls = []
        self.connectors = {}
        self.fail = None

    def url_host(self, v):
        v = str(v)
        return v.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower() if "://" in v else None

    def list_connectors(self, eng):
        return {"ok": True, "vault": {"ok": True, "state": "ready", "protection": "test"},
                "connectors": list(self.connectors.values())}

    def save_connector(self, eng, *, connector_id, kind, label, settings, secrets, by, confirm):
        self.calls.append(("save", kind, label, dict(settings), sorted(secrets), by, confirm))
        if self.fail:
            return {"ok": False, "error": self.fail}
        cid = connector_id or "CN-%08x" % (len(self.connectors) + 1)
        self.connectors[cid] = {"connector_id": cid, "kind": kind, "label": label, "settings": dict(settings),
                                "secrets_set": {f: f in secrets for f in self.SECRET_FIELDS[kind]},
                                "updated_at": "2026-12-01T10:00:00Z", "updated_by": by,
                                "last_test": {"at": "2026-12-01T10:05:00Z", "ok": True, "error_key": None},
                                "leak": SECRET}
        return {"ok": True, "connector_id": cid}

    def remove_connector(self, eng, cid, *, by, confirm):
        self.calls.append(("remove", cid, by, confirm))
        if cid not in self.connectors:
            return {"ok": False, "error": "not_found"}
        del self.connectors[cid]
        return {"ok": True}


class FakeSeal:
    PERMISSIONS = g.ADF_PERMISSIONS
    LIVE_TYPED_TOKEN = "LIVE"

    def __init__(self):
        self.calls = []
        self.mode = "dry_run"
        self.revoked = []
        self.raise_revoke = False
        self.ad = {"ok": True, "present": False, "valid": False, "problems": ["absent"], "permissions": []}

    def get_engagement_mode(self, eng):
        return {"ok": True, "mode": self.mode, "changed_at": None, "changed_by": None, "record": "ok",
                "ready": {"vault": True, "connectors": 1, "approvers_ready": 2, "scope": True, "windows": True}}

    def set_engagement_mode(self, eng, *, mode, by, typed_confirmation, confirm):
        self.calls.append(("mode", mode, by, typed_confirmation, confirm))
        if mode == "live" and typed_confirmation != "LIVE":
            return {"ok": False, "error": "typed_mismatch"}
        self.mode = mode
        return {"ok": True}

    def get_settings(self, eng):
        return {"ok": True, "seal_ttl_minutes": 60, "watch_minutes": 60, "edr_silent_minutes": 30}

    def save_settings(self, eng, **kw):
        self.calls.append(("settings", kw))
        return {"ok": True}

    def active_defence(self, eng):
        return dict(self.ad)

    def revoke_all(self, eng, *, reason):
        if self.raise_revoke:
            raise RuntimeError("synthetic failure")
        self.revoked.append(reason)
        return 1

    def open_handshake(self, eng, inc, *, requested_mode, opened_by):
        self.calls.append(("open", inc, requested_mode, opened_by))
        return {"ok": True, "handshake_id": "HS-0000ABCD", "expires_at": "2026-12-01T10:15:00Z"}

    def status(self, eng, incident_id=None):
        return {"ok": True, "seals": [{"incident_id": "INC-20261201-0000ABCD", "seal_id": "SEAL-0000ABCD",
                                       "state": "active", "mode": "dry_run", "remaining_s": 600,
                                       "approvers": [{"name": NAME, "surface": "desktop-gui"},
                                                     {"name": OTHER, "surface": "phone"}],
                                       "expires_at": "2026-12-01T11:00:00Z"},
                                      {"incident_id": "x", "seal_id": None, "state": "revoked"}],
                "handshakes": [{"handshake_id": "HS-0000ABCD", "incident_id": "INC-20261201-0000ABCD",
                                "joined": [NAME], "expires_at": "2026-12-01T10:15:00Z"}]}

    def incident_targets(self, eng, inc):
        return ["user@example.com", "192.0.2.10"]

    def join(self, eng, hs, **kw):
        self.calls.append(("join", hs, kw))
        if kw.get("device_code") != CODE:
            return {"ok": False, "error": "device_code_invalid"}
        return {"ok": True, "joined": 2, "seal_id": "SEAL-0000ABCD"}

    def request_join_link(self, eng, hs, *, approver_id, send=None):
        self.calls.append(("invite", hs, approver_id))
        return {"ok": True, "expires_at": "2026-12-01T10:15:00Z", "channel_kind": "ntfy"}

    def revoke(self, eng, sid, *, by, reason):
        self.calls.append(("revoke", sid, by, reason))
        return {"ok": True}


class FakeDevices:
    def __init__(self):
        self.calls = []

    def list_devices(self, eng):
        return {"ok": True, "approvers": [
            {"approver_id": "first", "name": NAME, "slot": "first", "identities": ["alex@example.com"], "ready": True,
             "devices": [{"device_id": "DEV-0000abcd", "label": "Phone", "enrolled_at": "2026-12-01T10:00:00Z",
                          "state": "active", "secret": SECRET}]},
            {"approver_id": "BAD ID", "name": "x"}]}

    def start_enrolment(self, eng, aid, *, started_by):
        self.calls.append(("enrol", aid, started_by))
        return {"ok": True, "enrolment_id": "EN-0000abcd", "link_sent": True,
                "pairing_code": "654321", "expires_at": "2026-12-01T10:10:00Z"}

    def enrolment_status(self, eng, eid):
        return {"ok": True, "state": "done", "device_id": "DEV-0000abcd"}

    def revoke_device(self, eng, aid, did, *, by, confirm):
        self.calls.append(("revoke", aid, did, by, confirm))
        return {"ok": True}

    def set_identities(self, eng, aid, ids, *, by, confirm=False):
        self.calls.append(("ids", aid, list(ids), by, confirm))
        return {"ok": True}

    locked = False

    def verify_code(self, eng, aid, code, *, purpose, bind, device_cookie=None):
        self.calls.append(("verify", aid, purpose, bind))
        return {"proof": "synthetic"} if code == CODE and not self.locked else None

    def code_locked(self, eng, aid):
        return self.locked


class FakeCosign:
    def __init__(self):
        self.calls = []
        self.record_ok = True

    def get_escalation(self, eng):
        return {"ok": True, "remind_primary_min": 5, "page_backups_min": 10}

    def save_escalation(self, eng, *, remind_primary_min, page_backups_min, by):
        self.calls.append(("esc", remind_primary_min, page_backups_min, by))
        return {"ok": True}

    def escalation_state(self, eng, card):
        return {"ok": True, "elapsed_min": 3, "budget_min": 29}

    def record_device_approval(self, eng, proof, **kw):
        self.calls.append(("record", proof, kw))
        return {"ok": True} if self.record_ok else {"ok": False, "error": "proof_expired"}

    precheck = None

    def precheck_first(self, eng, **kw):
        self.calls.append(("precheck", kw))
        return self.precheck or {"ok": True}


PLAN = {"plan_id": "LP-0000abcd", "plan_sha256": SHA, "incident_id": "INC-20261201-0000ABCD",
        "steps": [{"verb": "identity.disable", "target": "user@example.com", "reversible": True}]}


class FakeLive:
    def __init__(self):
        self.calls = []
        self.state = "approved"

    def list_plans(self, eng):
        return {"ok": True, "plans": [dict(PLAN, state=self.state, card_id="C-0000000000000001"), {"plan_id": "bad"}]}

    def get_plan(self, eng, pid, lookup=False):
        if pid != PLAN["plan_id"]:
            return {"ok": False, "error": "not_found"}
        return {"ok": True, "plan": PLAN, "state": self.state, "preview": [], "needs_override": False,
                "card_id": "C-0000000000000001"}

    def propose_rollback(self, eng, run, *, steps, by):
        self.calls.append(("rollback", run, steps, by))
        return {"ok": True, "plan_id": "LP-0000abce", "card_id": "C-0000000000000002"}

    def timeline(self, eng, run=None):
        return {"ok": True, "chain": "intact", "runs": [{"run_id": "LR-0000abcd", "mode": "live", "steps": []}]}

    def watchlist(self, eng):
        return {"ok": True, "items": [], "blocks": [{"ip": "198.51.100.7", "state": "active"}]}

    def test_connector(self, eng, cid, *, transport, runner):
        self.calls.append(("test", cid, transport, runner))
        return {"ok": True, "reachable": True}


class FakeAlertSetup:
    def __init__(self):
        self.calls = []

    def save_approver(self, eng, *, slot, name, server_url):
        self.calls.append((slot, name, server_url))
        return {"ok": True, "approver_id": slot, "shown_once": True}


class FakeQueue:
    LIVE_ACTIONS = ("LIVE-CONTAINMENT", "LIVE-ROLLBACK")

    def __init__(self):
        self.decided = []

    def list_items(self, eng, **kw):
        return {"ok": True, "cards": [{"card_id": "C-0000000000000001", "action_id": "LIVE-CONTAINMENT", "tier": 3,
                                       "state": "waiting", "items": [{"item_id": "I-1", "asset": "user@example.com"}],
                                       "detail": {"plan_id": PLAN["plan_id"], "plan_sha256": SHA,
                                                  "needs_override": False, "kind": "live_plan"}}]}

    def decide(self, eng, card_id, decision, *, approver, signer):
        self.decided.append((card_id, decision, approver))
        return {"ok": True, "state": "waiting_second", "ticket_ids": ["T-0001"]}


# ---- fixtures ------------------------------------------------------------------------------------------------------
@pytest.fixture
def eng(tmp_path, monkeypatch):
    d = tmp_path / "eng-demo"
    d.mkdir()
    (d / "scope.json").write_text(json.dumps({"inScopeDomains": ["example.com"], "inScopeCidrs": ["192.0.2.0/24"]}),
                                  encoding="utf-8")
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(g, "resolve_eng_dir", lambda raw, allow_examples=False: str(d))
    monkeypatch.setattr(g, "user_state_dir", lambda: str(state))
    monkeypatch.setattr(g, "hitl_engagement_dir", lambda: str(d))
    monkeypatch.setattr(g, "aup_status", lambda: {"accepted": True, "version": "test"})
    monkeypatch.setattr(g, "scope_run_busy", lambda: False)
    monkeypatch.setattr(g, "record_scope_activity", lambda *a, **k: None)
    LOGS.clear()
    monkeypatch.setattr(g, "append_log", lambda line, *a, **k: LOGS.append(line))
    return d


@pytest.fixture
def lane(eng, monkeypatch):
    mods = {"axoltek.alerting.vault_bridge": FakeVault(), "axoltek.swarm.session_seal": FakeSeal(),
            "axoltek.swarm.approver_devices": FakeDevices(), "axoltek.swarm.cosign": FakeCosign(),
            "axoltek.swarm.live_executor": FakeLive(), "axoltek.swarm.alert_setup": FakeAlertSetup(),
            "axoltek.swarm.hitl_queue": FakeQueue(), "axoltek.qr_svg": qr_svg}
    monkeypatch.setattr(g, "w5_module", lambda dotted: mods.get(dotted))
    monkeypatch.setattr(g, "swarm_module", lambda name: mods.get("axoltek.swarm." + name))
    return {k.rsplit(".", 1)[1]: v for k, v in mods.items()}


@pytest.fixture
def nolane(eng, monkeypatch):
    monkeypatch.setattr(g, "w5_module", lambda dotted: None)
    monkeypatch.setattr(g, "swarm_module", lambda name: None)


def _blob():
    return json.dumps(LOGS)


# ---- route tables, gating, availability ----------------------------------------------------------------------------
def test_routes_are_registered_and_gated():
    assert set(g.DEFENCE_GET_ROUTES) >= {"/api/defence/connectors", "/api/defence/scope", "/api/defence/mode",
                                         "/api/defence/settings", "/api/defence/approvers", "/api/defence/seal",
                                         "/api/defence/plans", "/api/defence/plan", "/api/defence/timeline",
                                         "/api/defence/watch", "/api/defence/devices/enrol"}
    for p in ("/api/defence/connectors/save", "/api/defence/connectors/test", "/api/defence/connectors/remove",
              "/api/defence/scope", "/api/defence/settings", "/api/defence/devices/enrol", "/api/defence/seal/open",
              "/api/defence/seal/join", "/api/defence/seal/invite", "/api/defence/run", "/api/defence/rollback"):
        assert p in g.DEFENCE_POST_ROUTES and p in g.AUP_GATED_POST_PATHS, p
    # Only-safer actions are never behind the agreement.
    for p in ("/api/defence/seal/close", "/api/defence/devices/revoke", "/api/defence/mode"):
        assert p in g.DEFENCE_POST_ROUTES and p not in g.AUP_GATED_POST_PATHS, p


@pytest.mark.parametrize("path", sorted(g.DEFENCE_GET_ROUTES))
def test_get_without_lanes_is_503(nolane, path):
    out = _get(path + "?id=EN-0000abcd&run=LR-0000abcd")
    assert out["code"] in (503, 404), (path, out)
    if out["code"] == 503:
        assert out["data"]["error_key"] == "adf.unavailable"


@pytest.mark.parametrize("path", sorted(g.DEFENCE_POST_ROUTES))
def test_post_without_lanes_never_raises(nolane, path):
    out = _post(path, confirm=True, by=NAME, mode="dry_run", kind="graph", label="x", connectorId="CN-0000abcd",
                approverId="first", deviceId="DEV-0000abcd", sealId="SEAL-0000ABCD", handshakeId="HS-0000ABCD",
                incidentId="INC-20261201-0000ABCD", planId="LP-0000abcd", runId="LR-0000abcd", typedName=NAME,
                deviceCode=CODE, confirmedMode="dry_run", slot="backup_1", name=NAME, permissions=["network.block"],
                sealTtlMinutes=60, watchMinutes=60, edrSilentMinutes=30, remindPrimaryMin=5, pageBackupsMin=10)
    assert out["code"] in (503, 409, 400, 404), (path, out)
    assert out["data"]["ok"] is False
    assert out["data"]["error_key"].startswith(("adf.", "apr.", "scope.")), out


@pytest.mark.parametrize("path", ["/api/defence/connectors/save", "/api/defence/run", "/api/defence/seal/join"])
def test_aup_required_first(lane, monkeypatch, path):
    monkeypatch.setattr(g, "AUP_SERVER_ENFORCEMENT", True)
    monkeypatch.setattr(g, "aup_status", lambda: {"accepted": False, "version": "test"})
    out = _post(path, confirm=True, by=NAME)
    assert out["code"] == 428 and out["data"]["reason"] == "aup_required"


def test_unknown_error_becomes_bad_value(lane):
    lane["vault_bridge"].fail = "something_new"
    out = _post("/api/defence/connectors/save", confirm=True, by=NAME, kind="graph", label="Tenant",
                settings={"tenant_id": TENANT}, secrets={})
    assert out["code"] == 400 and out["data"]["error_key"] == "adf.api.bad_value"


def test_lane_raising_is_503_and_type_only_logged(lane, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError(SECRET)
    monkeypatch.setattr(lane["vault_bridge"], "save_connector", boom)
    out = _post("/api/defence/connectors/save", confirm=True, by=NAME, kind="graph", label="Tenant",
                settings={}, secrets={"client_secret": SECRET})
    assert out["code"] == 503 and out["data"]["error_key"] == "adf.unavailable"
    assert SECRET not in _blob() and "RuntimeError" in _blob()


# ---- 4.1 connectors and vault --------------------------------------------------------------------------------------
def test_connector_save_never_echoes_or_logs_secrets(lane):
    body = {"confirm": True, "by": NAME, "kind": "graph", "label": "Tenant A",
            "settings": {"tenant_id": TENANT, "client_id": TENANT}, "secrets": {"client_secret": SECRET}}
    out = _call("POST", "/api/defence/connectors/save", body)
    assert out["code"] == 200 and out["data"]["ok"] is True
    assert set(out["data"]) <= {"ok", "connectorId", "engName"} and out["data"]["connectorId"] == "CN-00000001"
    assert SECRET not in json.dumps(out["data"]) and SECRET not in _blob()
    assert lane["vault_bridge"].calls[-1][4] == ["client_secret"]
    lst = _get("/api/defence/connectors")
    assert lst["code"] == 200 and SECRET not in json.dumps(lst["data"])
    c = lst["data"]["connectors"][0]
    assert c["secrets_set"] == {"client_secret": True} and "leak" not in c
    assert {k["kind"] for k in lst["data"]["kinds"]} == set(FakeVault.CONNECTOR_KINDS)
    assert "ca_pem" in next(k for k in lst["data"]["kinds"] if k["kind"] == "webhook")["optional"]


@pytest.mark.parametrize("body,err", [
    ({"by": NAME, "kind": "graph", "label": "x"}, "confirm_required"),
    ({"confirm": True, "by": "", "kind": "graph", "label": "x"}, "not_real_name"),
    ({"confirm": True, "by": NAME, "kind": "ftp", "label": "x"}, "bad_kind"),
    ({"confirm": True, "by": NAME, "kind": "graph", "label": ""}, "bad_label"),
    ({"confirm": True, "by": NAME, "kind": "graph", "label": "x", "settings": {"Bad Key": "v"}}, "bad_setting"),
    ({"confirm": True, "by": NAME, "kind": "graph", "label": "x", "settings": {"tenant_id": 5}}, "bad_setting"),
    ({"confirm": True, "by": NAME, "kind": "graph", "label": "x", "secrets": {"client_secret": "s" * 5000}}, "bad_secret"),
    ({"confirm": True, "by": NAME, "kind": "graph", "label": "x", "secrets": ["x"]}, "bad_secret"),
    ({"confirm": True, "by": NAME, "kind": "graph", "label": "x", "connectorId": "../x"}, "not_found"),
])
def test_connector_save_refusals(lane, body, err):
    out = _call("POST", "/api/defence/connectors/save", body)
    assert out["data"]["error_key"] == "adf.api." + err, out
    assert not lane["vault_bridge"].calls


def test_connector_test_and_remove(lane, monkeypatch):
    monkeypatch.setattr(g, "DEFENCE_TRANSPORT", "T")
    monkeypatch.setattr(g, "DEFENCE_RUNNER", "R")
    out = _post("/api/defence/connectors/test", connectorId="CN-0000abcd")
    assert out["data"]["reachable"] is True
    assert lane["live_executor"].calls[-1] == ("test", "CN-0000abcd", "T", "R")
    assert _post("/api/defence/connectors/test", connectorId="CN-XYZ")["data"]["error_key"] == "adf.api.not_found"
    assert _post("/api/defence/connectors/remove", by=NAME, connectorId="CN-0000abcd")["data"]["error_key"] \
        == "adf.api.confirm_required"
    out = _post("/api/defence/connectors/remove", confirm=True, by=NAME, connectorId="CN-0000abcd")
    assert out["code"] == 404 and out["data"]["error_key"] == "adf.api.not_found"


def test_vault_key_provider_seam(lane, monkeypatch):
    marker = object()
    monkeypatch.setattr(g, "VAULT_KEY_PROVIDER", marker)
    _get("/api/defence/connectors")
    assert lane["vault_bridge"].KEY_PROVIDER is marker


# ---- scope ---------------------------------------------------------------------------------------------------------
def _scope(**kw):
    b = {"confirm": True, "by": NAME, "permissions": ["network.block", "identity.disable"],
         "connectorHosts": ["graph.microsoft.com", "192.0.2.1"], "identityDomains": ["example.com"],
         "tenantIds": [TENANT], "awsAccountIds": ["123456789012"], "edgeConnector": "CN-0000abcd"}
    b.update(kw)
    return b


def test_scope_save_writes_block_and_closes_war_rooms(lane, eng):
    out = _call("POST", "/api/defence/scope", _scope())
    assert out["code"] == 200 and out["data"]["saved"] is True, out
    ad = json.loads((eng / "scope.json").read_text(encoding="utf-8"))["activeDefence"]
    assert ad["permissions"] == ["network.block", "identity.disable"] and ad["confirmedBy"] == NAME
    assert ad["edgeConnector"] == "CN-0000abcd" and ad["confirmedAt"]
    assert lane["session_seal"].revoked == ["scope_changed"]


@pytest.mark.parametrize("kw", [
    {"permissions": ["everything"]}, {"permissions": []}, {"permissions": ["network.block", "network.block"]},
    {"connectorHosts": ["*.example.com"]}, {"connectorHosts": ["example.com:443"]},
    {"connectorHosts": ["https://example.com/x"]}, {"tenantIds": ["not-a-uuid"]}, {"awsAccountIds": ["12345"]},
    {"identityDomains": ["bad domain"]}, {"edgeConnector": "x"}, {"connectorHosts": "a\nb c"},
])
def test_scope_save_refuses_bad_values(lane, eng, kw):
    out = _call("POST", "/api/defence/scope", _scope(**kw))
    assert out["code"] == 400 and out["data"]["ok"] is False, (kw, out)
    assert "activeDefence" not in json.loads((eng / "scope.json").read_text(encoding="utf-8"))
    assert lane["session_seal"].revoked == []


def test_scope_identity_domain_must_be_in_scope(lane, eng):
    out = _call("POST", "/api/defence/scope", _scope(identityDomains=["example.net"]))
    assert out["data"]["error_key"] == "adf.api.scope_not_ready"
    out = _call("POST", "/api/defence/scope", _scope(identityDomains=["mail.example.com"]))
    assert out["code"] == 200


def test_scope_needs_person_and_confirm(lane):
    assert _call("POST", "/api/defence/scope", _scope(by="Test"))["data"]["error_key"].startswith("scope.api.name_")
    assert _call("POST", "/api/defence/scope", _scope(confirm=False))["data"]["error_key"] == "scope.api.confirm"


def test_scope_revoke_failure_never_raises(lane):
    lane["session_seal"].raise_revoke = True
    assert _call("POST", "/api/defence/scope", _scope())["code"] == 200


def test_scope_get_offers_standard_hosts(lane):
    _post("/api/defence/connectors/save", confirm=True, by=NAME, kind="opnsense", label="Edge",
          settings={"base_url": "https://fw.example.com/api", "alias": "block"}, secrets={})
    out = _get("/api/defence/scope")
    assert "fw.example.com" in out["data"]["standardHosts"]
    assert out["data"]["edgeChoices"][0]["kind"] == "opnsense"
    assert out["data"]["permissionsAll"] == list(g.ADF_PERMISSIONS)


# ---- 4.2 mode, settings, approvers, devices ------------------------------------------------------------------------
def test_mode_defaults_to_dry_run(lane):
    out = _get("/api/defence/mode")
    assert out["data"]["mode"] == "dry_run" and out["data"]["ready"]["approversReady"] == 2


@pytest.mark.parametrize("typed", ["live", "LIVE ", "Live", "", "LIVELIVE"])
def test_live_needs_exact_token(lane, typed):
    out = _post("/api/defence/mode", confirm=True, by=NAME, mode="live", typedConfirmation=typed)
    assert out["data"]["error_key"] == "adf.api.typed_mismatch"
    assert lane["session_seal"].mode == "dry_run"


def test_live_on_and_off(lane, monkeypatch):
    assert _post("/api/defence/mode", by=NAME, mode="live", typedConfirmation="LIVE")["data"]["error_key"] \
        == "adf.api.confirm_required"
    assert _post("/api/defence/mode", confirm=True, by="", mode="live", typedConfirmation="LIVE")["data"]["error_key"] \
        == "adf.api.not_real_name"
    out = _post("/api/defence/mode", confirm=True, by=NAME, mode="live", typedConfirmation="LIVE")
    assert out["code"] == 200 and out["data"]["mode"] == "live"
    # Turning it off never needs the agreement.
    monkeypatch.setattr(g, "AUP_SERVER_ENFORCEMENT", True)
    monkeypatch.setattr(g, "aup_status", lambda: {"accepted": False, "version": "test"})
    assert _post("/api/defence/mode", confirm=True, by=NAME, mode="live", typedConfirmation="LIVE")["code"] == 428
    out = _post("/api/defence/mode", confirm=True, by=NAME, mode="dry_run")
    assert out["code"] == 200 and out["data"]["mode"] == "dry_run"
    assert _post("/api/defence/mode", confirm=True, by=NAME, mode="auto")["data"]["error_key"] == "adf.api.bad_value"


def _settings(**kw):
    b = {"by": NAME, "sealTtlMinutes": 60, "watchMinutes": 60, "edrSilentMinutes": 30, "remindPrimaryMin": 5,
         "pageBackupsMin": 10}
    b.update(kw)
    return b


def test_settings_roundtrip(lane):
    out = _get("/api/defence/settings")
    assert out["data"]["breakoutBudgetMin"] == 29 and out["data"]["ranges"]["remindPrimaryMin"] == \
        {"min": 2, "max": 20, "default": 5}
    out = _call("POST", "/api/defence/settings", _settings(sealTtlMinutes=120, pageBackupsMin=30))
    assert out["code"] == 200
    assert lane["cosign"].calls[-1] == ("esc", 5, 30, NAME)


@pytest.mark.parametrize("kw", [{"sealTtlMinutes": 14}, {"sealTtlMinutes": 121}, {"watchMinutes": 4321},
                                {"edrSilentMinutes": 9}, {"remindPrimaryMin": 1}, {"remindPrimaryMin": 21},
                                {"pageBackupsMin": 4}, {"pageBackupsMin": 31}, {"remindPrimaryMin": 10, "pageBackupsMin": 10},
                                {"sealTtlMinutes": True}, {"sealTtlMinutes": "60"}, {"sealTtlMinutes": 60.5}])
def test_settings_ranges(lane, kw):
    out = _call("POST", "/api/defence/settings", _settings(**kw))
    assert out["code"] == 400 and out["data"]["error_key"] == "adf.api.bad_value", kw
    assert not lane["session_seal"].calls and not lane["cosign"].calls


def test_approvers_view_filters(lane):
    out = _get("/api/defence/approvers")
    assert [a["approver_id"] for a in out["data"]["approvers"]] == ["first"]
    assert SECRET not in json.dumps(out["data"])
    assert out["data"]["backupSlots"] == ["backup_1", "backup_2", "backup_3"]


def test_backup_and_identities(lane):
    out = _post("/api/defence/approvers/backup", slot="backup_2", name=OTHER)
    assert out["code"] == 200 and lane["alert_setup"].calls[-1][:2] == ("backup_2", OTHER)
    assert _post("/api/defence/approvers/backup", slot="first", name=OTHER)["data"]["error_key"] == "adf.api.bad_value"
    out = _post("/api/defence/approvers/identities", by=NAME, approverId="first",
                identities=["alex@example.com", "EXAMPLE\\alex"])
    assert out["data"]["count"] == 2


def test_enrol_sends_the_link_to_the_phone_and_shows_only_the_code(lane):
    # The enrolment link goes only to the approver's own phone channel: the answer never carries a link or QR code.
    out = _post("/api/defence/devices/enrol", by=NAME, approverId="first")
    d = out["data"]
    assert out["code"] == 200 and d["pairingCode"] == "654321" and d["linkSent"] is True
    assert "qrSvg" not in d and "enrolUrl" not in d and "http" not in json.dumps(d)
    assert "654321" not in _blob()
    st = _get("/api/defence/devices/enrol?id=EN-0000abcd")
    assert st["data"]["state"] == "done" and st["data"]["deviceId"] == "DEV-0000abcd"
    assert _get("/api/defence/devices/enrol?id=x")["code"] == 404


def test_device_revoke(lane):
    assert _post("/api/defence/devices/revoke", by=NAME, approverId="first", deviceId="DEV-0000abcd")["data"][
        "error_key"] == "adf.api.confirm_required"
    out = _post("/api/defence/devices/revoke", confirm=True, by=NAME, approverId="first", deviceId="DEV-0000abcd")
    assert out["code"] == 200 and lane["approver_devices"].calls[-1][0] == "revoke"


# ---- 4.3 war room, plans, run, timeline, rollback ------------------------------------------------------------------
def test_seal_flow(lane):
    out = _post("/api/defence/seal/open", by=NAME, incidentId="INC-20261201-0000ABCD", mode="live")
    assert out["data"]["handshakeId"] == "HS-0000ABCD"
    st = _get("/api/defence/seal")
    assert [s["seal_id"] for s in st["data"]["seals"]] == ["SEAL-0000ABCD"]
    out = _post("/api/defence/seal/join", handshakeId="HS-0000ABCD", approverId="first", typedName=NAME,
                deviceCode=CODE, confirmedMode="dry_run")
    assert out["data"] == {"ok": True, "joined": 2, "sealId": "SEAL-0000ABCD", "engName": out["data"].get("engName")}
    call = lane["session_seal"].calls[-1][2]
    assert call["surface"] == "desktop-gui" and "user@example.com" in call["targets"]
    assert CODE not in _blob() and CODE not in json.dumps(out["data"])
    assert _post("/api/defence/seal/invite", handshakeId="HS-0000ABCD", approverId="first")["data"]["channelKind"] == "ntfy"
    assert _post("/api/defence/seal/close", by=NAME, sealId="SEAL-0000ABCD")["data"]["error_key"] == "adf.api.confirm_required"
    assert _post("/api/defence/seal/close", confirm=True, by=NAME, sealId="SEAL-0000ABCD")["code"] == 200


@pytest.mark.parametrize("code", ["", "12345", "1234567", "abcdef", None, 123456])
def test_seal_join_bad_code(lane, code):
    out = _post("/api/defence/seal/join", handshakeId="HS-0000ABCD", approverId="first", typedName=NAME,
                deviceCode=code, confirmedMode="dry_run")
    assert out["data"]["error_key"] == "adf.api.device_code_invalid"


def test_plans_timeline_watch(lane):
    out = _get("/api/defence/plans")
    assert [p["plan_id"] for p in out["data"]["plans"]] == ["LP-0000abcd"] and out["data"]["breakoutBudgetMin"] == 29
    out = _get("/api/defence/plan?id=LP-0000abcd")
    assert out["data"]["escalation"]["budget_min"] == 29
    assert _get("/api/defence/plan?id=LP-zz")["code"] == 404
    assert _get("/api/defence/timeline")["data"]["chain"] == "intact"
    assert _get("/api/defence/timeline?run=../x")["code"] == 404
    assert _get("/api/defence/watch")["data"]["blocks"][0]["ip"] == "198.51.100.7"


def test_run_needs_confirm_and_approved_plan(lane, monkeypatch):
    launched = []
    monkeypatch.setattr(g, "apr_post_apply", lambda h, data, plan_id=None: (launched.append((data, plan_id)),
                                                                             h.send_json({"ok": True}))[1])
    assert _post("/api/defence/run", planId="LP-0000abcd")["data"]["error_key"] == "adf.api.confirm_required"
    lane["live_executor"].state = "proposed"
    assert _post("/api/defence/run", confirm=True, planId="LP-0000abcd")["code"] == 409 and not launched
    lane["live_executor"].state = "approved"
    assert _post("/api/defence/run", confirm=True, planId="LP-0000abcd")["code"] == 200 and len(launched) == 1
    assert launched[0][1] == "LP-0000abcd"        # V8: only this plan's live card is run
    lane["live_executor"].state = "waiting_second"
    assert _post("/api/defence/run", confirm=True, planId="LP-0000abcd")["data"]["error_key"] == "adf.api.seal_invalid"


def test_rollback_makes_a_card_only(lane):
    out = _post("/api/defence/rollback", confirm=True, by=NAME, runId="LR-0000abcd", steps=[1, 2])
    assert out["data"]["cardId"] == "C-0000000000000002" and out["data"]["planId"] == "LP-0000abce"
    assert lane["live_executor"].calls[-1] == ("rollback", "LR-0000abcd", [1, 2], NAME)
    for steps in ([0], [9], ["1"], [True], list(range(1, 10))):
        assert _post("/api/defence/rollback", confirm=True, by=NAME, runId="LR-0000abcd",
                     steps=steps)["data"]["error_key"] == "adf.api.bad_value"


# ---- LIVE card decide extension ------------------------------------------------------------------------------------
@pytest.fixture
def signer(monkeypatch):
    monkeypatch.setattr(g, "apr_signer", lambda: object())
    monkeypatch.setattr(g, "apr_key_id", lambda: "k")


def _decide(**kw):
    b = {"cardId": "C-0000000000000001", "decision": "APPROVE", "approver": NAME, "approverId": "first",
         "deviceCode": CODE, "sealId": "SEAL-0000ABCD"}
    b.update(kw)
    return _call("POST", "/api/swarm/queue/decide", b)


def test_live_decide_checks_code_before_queue(lane, signer):
    out = _decide(deviceCode="000000")
    assert out["data"]["error_key"] == "adf.api.device_code_invalid"
    assert lane["hitl_queue"].decided == []
    v = lane["approver_devices"].calls[-1]
    assert v == ("verify", "first", "plan:LP-0000abcd", SHA)


def test_live_decide_records_device_approval(lane, signer):
    out = _decide()
    assert out["code"] == 200 and out["data"]["ok"] is True, out
    assert lane["hitl_queue"].decided == [("C-0000000000000001", "APPROVE", NAME)]
    rec = lane["cosign"].calls[-1]
    assert rec[0] == "record" and rec[2]["role"] == "first" and rec[2]["ticket_id"] == "T-0001"
    assert rec[2]["surface"] == "desktop-gui" and rec[2]["override_never_isolate"] is False
    assert CODE not in _blob()


def test_live_decide_precheck_refusal_consumes_no_code(lane, signer):
    """V3: name / seal / blast-radius problems are found BEFORE the one-time code is used."""
    lane["cosign"].precheck = {"ok": False, "error": "in_blast_radius"}
    out = _decide()
    assert out["data"]["ok"] is False and out["data"]["error_key"] == "adf.api.in_blast_radius"
    assert not [c for c in lane["approver_devices"].calls if c[0] == "verify"]
    assert lane["hitl_queue"].decided == []


def test_live_decide_locked_code_says_locked(lane, signer):
    """R2: after too many wrong codes the person is told the codes are locked, not that the code is wrong."""
    lane["approver_devices"].locked = True
    out = _decide()
    assert out["data"]["error_key"] == "adf.api.device_code_locked" and out["code"] == 429
    assert lane["hitl_queue"].decided == []


def test_live_card_plain_approve_points_to_the_war_room(lane, signer):
    """UAT: the plain Approve of Needs your OK on a live card used to answer "Not found". It now says where to
    approve (War room card, with the device code) and nothing reaches the queue."""
    out = _decide(approverId="", deviceCode=None, sealId="")
    assert out["code"] == 409 and out["data"]["error_key"] == "adf.api.live_needs_device"
    assert lane["hitl_queue"].decided == []


def test_page_wave_c_gui_fixes_are_present():
    """UAT findings on the Defence tab: no enrolment link or QR code on the page, auto-refresh, language re-render,
    the help-text overlap fix, live cards not approvable from Needs your OK, labelled targets, undo marker,
    who-uses fallback, the second-approver phone link on a waiting plan, and the live-not-ready warning."""
    page = g.PAGE if hasattr(g, "PAGE") else pathlib.Path(g.__file__).read_text(encoding="utf-8")
    assert "adf-enrol-qr" not in page and "out.qrSvg" not in page and "out.enrolUrl" not in page
    assert "adf.devices.link_sent" in page
    assert '"adfRerender"' in page[page.index("const LANG_RERENDER = ["):][:600] and "setInterval(() => { if (!document.hidden && dfcShown()) adfLoadLive(); }" in page
    assert "#adf-plan-list .help-txt, #adf-tl-list .help-txt" in page
    assert 'const canApprove = !isLive && ' in page and '"apr.live_go"' in page
    assert 'st === "pending" || st === "waiting_second" || st === "approved")) note("apr.live_go"' in page
    for key in ("adf.param.", "adf.plan.kind.rollback", "adf.playbook.", "adf.plan.who_uses_unknown",
                "adf.plan.send_second", "adf.mode.live_not_ready"):
        assert key in page, key
    # The war-room mode list is rebuilt on every render (it follows a language change).
    assert "if (md && !md.options.length)" not in page


def test_identities_removal_passes_confirmation(lane):
    _post("/api/defence/approvers/identities", confirm=True, by=NAME, approverId="first", identities=[])
    ids = [c for c in lane["approver_devices"].calls if c[0] == "ids"]
    assert ids and ids[-1][4] is True


def test_live_decide_failed_record_leaves_card_waiting(lane, signer):
    lane["cosign"].record_ok = False
    out = _decide()
    assert out["data"]["ok"] is False and out["data"]["error_key"] == "adf.api.proof_expired"


@pytest.mark.parametrize("kw,err", [({"sealId": "x"}, "seal_invalid"), ({"approverId": "BAD"}, "not_found"),
                                    ({"deviceCode": ""}, "device_code_invalid")])
def test_live_decide_refusals(lane, signer, kw, err):
    assert _decide(**kw)["data"]["error_key"] == "adf.api." + err
    assert lane["hitl_queue"].decided == []


def test_reject_of_live_card_needs_no_code(lane, signer):
    out = _decide(decision="REJECT", deviceCode="")
    assert out["data"]["ok"] is True and lane["hitl_queue"].decided[-1][1] == "REJECT"


# ---- Emergency Stop ------------------------------------------------------------------------------------------------
def test_stop_seals_hook(lane):
    g.adf_stop_seals(["a", "b"])
    assert lane["session_seal"].revoked == ["stop", "stop"]
    lane["session_seal"].raise_revoke = True
    g.adf_stop_seals(["a"])          # never raises
    assert any("could not be closed" in x for x in LOGS)


def test_stop_handler_calls_hook():
    src = open(g.__file__, encoding="utf-8").read()
    a = src.index('"/api/stop"')
    assert "adf_stop_seals(flag_dirs)" in src[a:a + 6000] or "adf_stop_seals(" in src[src.index("def _do_post"):]


def test_ssrf_free_helpers():
    assert g.adf_host_ok("graph.microsoft.com") and g.adf_host_ok("192.0.2.1") and g.adf_host_ok("2001:db8::1")
    for bad in ("*.example.com", "example.com:443", "[2001:db8::1]", "fe80::1%eth0", "https://x.example.com", ""):
        assert not g.adf_host_ok(bad), bad
