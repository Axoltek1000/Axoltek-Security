# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""H9: Axoltek's own safety check (contract 3.7). Every network seam is replaced: no real connect is made."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from axoltek.swarm import fixtures_detect as fx
from axoltek.swarm import fixtures_live as fl
from axoltek.swarm import selfcheck as sc

T = fx.BASE
GUI_OK = {"bind": "127.0.0.1", "token_bytes": 32}


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    probes = []
    monkeypatch.setattr(sc, "PROBE", lambda a, p, t: probes.append((a, p, t)) or False)
    monkeypatch.setattr(sc, "VERSION_PROBE", lambda: "0.12.3")
    monkeypatch.setattr(sc, "ADDRESSES", lambda: ["192.0.2.5"])
    return probes


def _by(out):
    return {c["id"]: c for c in out["checks"]}


def _eng(tmp_path, live=True):
    eng = tmp_path / "eng"
    if live:
        fl.make_demo_live(eng, now=T)
    else:
        fl.write_live_scope(eng, now=T)
    return eng


def test_every_check_is_present_with_keys(tmp_path):
    out = sc.run(_eng(tmp_path, live=False), gui=GUI_OK, now=T)
    assert out["schema"] == sc.SCHEMA and [c["id"] for c in out["checks"]] == list(sc.CHECKS)
    for c in out["checks"]:
        assert c["state"] in sc.STATES and c["key"] == f"wr.health.{c['id']}.{c['state']}"
        assert (c["fix_key"] is None) == (c["state"] in ("ok", "unknown"))
    assert out["overall"] in sc.STATES


def test_model_server_reachable_from_the_network_is_a_problem(tmp_path, monkeypatch, _no_network):
    monkeypatch.setattr(sc, "PROBE", lambda a, p, t: (a, p) == ("192.0.2.5", 11434))
    c = _by(sc.run(_eng(tmp_path, live=False), gui=GUI_OK, now=T))["llm_bind"]
    assert c["state"] == "problem" and c["fix_key"] == "wr.health.llm_bind.fix"


def test_model_server_probe_uses_short_timeout_and_own_addresses_only(tmp_path, _no_network):
    assert _by(sc.run(_eng(tmp_path, live=False), gui=GUI_OK, now=T))["llm_bind"]["state"] == "ok"
    assert _no_network and all(a == "192.0.2.5" and t <= 0.3 for a, _p, t in _no_network)


def test_no_addresses_is_unknown(tmp_path, monkeypatch):
    monkeypatch.setattr(sc, "ADDRESSES", lambda: [])
    assert _by(sc.run(_eng(tmp_path, live=False), gui=GUI_OK, now=T))["llm_bind"]["state"] == "unknown"


@pytest.mark.parametrize("have,state", [("0.11.9", "attention"), ("0.12.0", "ok"), ("1.0.0", "ok"),
                                        (None, "unknown"), ("garbage", "unknown")])
def test_model_server_version(tmp_path, monkeypatch, have, state):
    monkeypatch.setattr(sc, "VERSION_PROBE", lambda: have)
    assert _by(sc.run(_eng(tmp_path, live=False), gui=GUI_OK, now=T))["llm_version"]["state"] == state


@pytest.mark.parametrize("gui,bind,token", [
    ({"bind": "127.0.0.1", "token_bytes": 32}, "ok", "ok"),
    ({"bind": "::1", "token_bytes": 48}, "ok", "ok"),
    ({"bind": "0.0.0.0", "token_bytes": 32}, "problem", "ok"),
    ({"bind": "192.0.2.5", "token_bytes": 16}, "problem", "problem"),
    ({}, "problem", "problem"),
    ({"bind": "127.0.0.1", "token_bytes": True}, "ok", "problem"),
])
def test_control_panel_bind_and_token(tmp_path, gui, bind, token):
    by = _by(sc.run(_eng(tmp_path, live=False), gui=gui, now=T))
    assert by["gui_bind"]["state"] == bind and by["gui_token"]["state"] == token


def test_alert_service_open_to_the_network_without_limits(tmp_path):
    eng = _eng(tmp_path, live=False)
    from axoltek.alerting import config as acfg
    cfg = acfg.load(eng)
    cfg["service"]["bind"] = "0.0.0.0"
    (eng / "alerting.json").write_text(json.dumps(cfg), encoding="utf-8")
    assert _by(sc.run(eng, gui=GUI_OK, now=T))["alert_bind"]["state"] == "attention"
    cfg["protected"]["approverNetworks"] = ["192.0.2.0/24"]
    (eng / "alerting.json").write_text(json.dumps(cfg), encoding="utf-8")
    assert _by(sc.run(eng, gui=GUI_OK, now=T))["alert_bind"]["state"] == "ok"


def test_vault_and_approvers_on_a_ready_engagement(tmp_path):
    by = _by(sc.run(_eng(tmp_path), gui=GUI_OK, now=T))
    assert by["vault"]["state"] == "ok"
    assert by["approvers"]["state"] in ("ok", "attention") and by["approvers"]["params"]["count"] >= 2


def test_no_vault_and_no_approvers(tmp_path):
    by = _by(sc.run(_eng(tmp_path, live=False), gui=GUI_OK, now=T))
    assert by["vault"]["state"] in ("attention", "problem")
    assert by["approvers"]["state"] == "problem"


def test_old_secrets_and_untested_connections(tmp_path):
    eng = _eng(tmp_path)
    later = T + timedelta(days=200)
    by = _by(sc.run(eng, gui=GUI_OK, now=later))
    assert by["cred_age"]["state"] == "attention" and by["cred_age"]["params"]["count"] >= 1
    assert by["connector_tests"]["state"] == "attention" and by["connector_tests"]["params"]["count"] >= 1


def test_permissions_no_connection_can_use_are_flagged(tmp_path):
    eng = _eng(tmp_path)
    doc = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
    doc["activeDefence"]["permissions"] = list(doc["activeDefence"]["permissions"]) + ["soar.webhook"]
    (eng / "scope.json").write_text(json.dumps(doc), encoding="utf-8")
    from axoltek.alerting import vault_bridge as vb
    kinds = {c["kind"] for c in vb.list_connectors(eng)["connectors"]}
    state = _by(sc.run(eng, gui=GUI_OK, now=T))["scope_permissions"]["state"]
    assert state == ("ok" if "webhook" in kinds else "attention")


def test_result_holds_no_secret_and_is_stored(tmp_path):
    eng = _eng(tmp_path)
    out = sc.run(eng, gui=GUI_OK, now=T)
    from axoltek.swarm import fixtures_seal as fs
    text = json.dumps(out)
    for v in (getattr(fs, "DEMO_SECRET", None), "client_secret", "secret_access_key"):
        if v:
            assert v not in text
    assert sc.last(eng)["overall"] == out["overall"] and sc.last(eng)["checks"] == out["checks"]


def test_damaged_stored_result_reads_as_unknown(tmp_path):
    eng = _eng(tmp_path, live=False)
    sc.run(eng, gui=GUI_OK, now=T)
    sc.path(eng).write_text("{not json", encoding="utf-8")
    assert sc.last(eng) == {"ok": True, "checks": [], "overall": "unknown"}
    sc.path(eng).write_text(json.dumps({"schema": sc.SCHEMA, "overall": "great", "checks": []}), encoding="utf-8")
    assert sc.last(eng)["overall"] == "unknown"


def test_a_crashing_check_becomes_unknown(tmp_path, monkeypatch):
    def boom():
        raise RuntimeError("x")
    monkeypatch.setattr(sc, "ADDRESSES", boom)
    out = sc.run(_eng(tmp_path, live=False), gui=GUI_OK, now=T)
    assert _by(out)["llm_bind"]["state"] == "unknown" and len(out["checks"]) == len(sc.CHECKS)


def test_overall_is_the_worst_state(tmp_path):
    out = sc.run(_eng(tmp_path, live=False), gui={"bind": "0.0.0.0", "token_bytes": 32}, now=T)
    assert out["overall"] == "problem"


def test_the_module_only_talks_to_loopback_for_the_version():
    src = sc.__file__
    text = open(src, encoding="utf-8").read()
    assert "http://127.0.0.1:11434/api/version" in text and "https://" not in text
    assert "ProxyHandler({})" in text
