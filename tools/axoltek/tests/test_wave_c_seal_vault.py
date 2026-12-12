# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave C lane SEAL: the connector vault (axoltek.alerting.vault_bridge).

Temp engagement folders only, a fixed in-memory test key (never DPAPI), example.com / RFC 5737 data and synthetic
secrets such as ``test-secret-not-real-0001``."""

import copy
import json
import os
import pickle
import tempfile
from datetime import datetime, timezone

import pytest

from axoltek.alerting import vault_bridge as vb
from axoltek.swarm import fixtures_seal as fx

NOW = datetime(2026, 12, 10, 4, 0, 0, tzinfo=timezone.utc)
KEK = bytes(range(32))
TENANT, CLIENT = "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002"


@pytest.fixture(autouse=True)
def _seal_guards(monkeypatch):
    from axoltek.swarm import approver_devices as ad, cosign, session_seal as ss
    root = os.path.normcase(os.path.realpath(tempfile.gettempdir()))

    def check(p):
        return os.path.normcase(os.path.realpath(str(p))).startswith(root + os.sep)

    def no_dpapi():
        raise RuntimeError("DPAPI refused under pytest")

    monkeypatch.setattr(vb, "KEY_PROVIDER", vb.StaticKeyProvider(KEK))
    monkeypatch.setattr(vb, "DPAPI_GUARD", no_dpapi)
    for m in (vb, ad, ss, cosign):
        monkeypatch.setattr(m, "WRITE_ROOT_CHECK", check)


@pytest.fixture
def eng(tmp_path):
    e = tmp_path / "eng"
    fx.ensure_demo_scope(e, now=NOW)
    return e


def save_graph(e, secret="test-secret-not-real-0001", cid=None, label="Graph"):
    return vb.save_connector(e, connector_id=cid, kind="graph", label=label,
                             settings={"tenant_id": TENANT, "client_id": CLIENT}, secrets={"client_secret": secret},
                             by="Approver A", confirm=True, now=NOW)


# ------------------------------------------------------------------------------------------ basics ---
def test_save_resolve_and_list_never_shows_a_secret(eng):
    assert vb.vault_status(eng)["state"] == "absent"
    r = save_graph(eng)
    assert r["ok"] and r["connector_id"].startswith("CN-")
    assert vb.vault_status(eng) == {"ok": True, "state": "ready", "protection": "test"}
    sv = vb.resolve_secret(eng, r["connector_id"], "client_secret", purpose="test:" + r["connector_id"])
    assert sv.reveal() == "test-secret-not-real-0001"
    listing = json.dumps(vb.list_connectors(eng))
    assert "test-secret-not-real" not in listing and '"client_secret": true' in listing
    for p in (vb.registry_path(eng), vb.vault_path(eng), vb.key_path(eng)):
        assert "test-secret-not-real" not in p.read_text(encoding="utf-8")
    audit = (eng / "alerts" / "audit.jsonl").read_text(encoding="utf-8")
    assert "vault_connector_saved" in audit and "test-secret-not-real" not in audit


def test_empty_secret_keeps_the_stored_value_and_new_connector_needs_every_secret(eng):
    r = save_graph(eng)
    cid = r["connector_id"]
    assert save_graph(eng, secret="", cid=cid, label="Graph renamed")["ok"]
    assert vb.resolve_secret(eng, cid, "client_secret", purpose="test:x").reveal() == "test-secret-not-real-0001"
    assert save_graph(eng, secret="")["error"] == "bad_secret"


@pytest.mark.parametrize("kw,err", [
    ({"confirm": False}, "confirm_required"),
    ({"by": "claude"}, "not_real_name"),
    ({"kind": "ftp"}, "bad_kind"),
    ({"label": "<b>x</b>"}, "bad_label"),
    ({"settings": {"tenant_id": "not-a-uuid", "client_id": CLIENT}}, "bad_setting"),
    ({"settings": {"tenant_id": TENANT, "client_id": CLIENT, "extra": "1"}}, "bad_setting"),
    ({"secrets": {"client_secret": " padded "}}, "bad_secret"),
    ({"secrets": {"other": "x"}}, "bad_secret"),
])
def test_save_connector_validation(eng, kw, err):
    args = dict(connector_id=None, kind="graph", label="Graph", settings={"tenant_id": TENANT, "client_id": CLIENT},
                secrets={"client_secret": "test-secret-not-real-0001"}, by="Approver A", confirm=True, now=NOW)
    args.update(kw)
    assert vb.save_connector(eng, **args)["error"] == err


def test_linux_firewall_host_must_be_in_scope(eng, tmp_path):
    base = {"user": "axoadmin", "host_key_type": "ssh-ed25519", "host_key_pin": "SHA256:" + "A" * 43,
            "agent_public_key": str(tmp_path / "agent.pub")}
    ok = vb.save_connector(eng, connector_id=None, kind="linux_firewall", label="FW", settings=dict(base, host="192.0.2.10"),
                           secrets={}, by="Approver A", confirm=True, now=NOW)
    assert ok["ok"]
    bad = vb.save_connector(eng, connector_id=None, kind="linux_firewall", label="FW2",
                            settings=dict(base, host="198.51.100.7"), secrets={}, by="Approver A", confirm=True, now=NOW)
    assert bad == {"ok": False, "error": "bad_setting", "field": "host"}


def test_demo_vault_has_one_connector_of_each_kind(eng):
    ids = fx.make_demo_vault(eng, now=NOW)
    assert set(ids) == set(vb.CONNECTOR_KINDS) and vb.connector_count(eng) == len(vb.CONNECTOR_KINDS)
    assert vb.connectors_of_kind(eng, "graph") == [ids["graph"]]
    cfg = vb.connector_config(eng, ids["opnsense"])
    assert cfg.kind == "opnsense" and cfg.secret_fields == ("api_key", "api_secret")
    with pytest.raises(TypeError):
        cfg.settings["base_url"] = "https://evil.example.com"


# ----------------------------------------------------------------------------- tamper / fail closed ---
def test_ciphertext_is_bound_to_connector_and_field(eng):
    a = save_graph(eng, secret="test-secret-not-real-000A")["connector_id"]
    b = save_graph(eng, secret="test-secret-not-real-000B", label="Graph 2")["connector_id"]
    doc = json.loads(vb.vault_path(eng).read_text(encoding="utf-8"))
    doc["entries"][f"{a}|client_secret"], doc["entries"][f"{b}|client_secret"] = \
        doc["entries"][f"{b}|client_secret"], doc["entries"][f"{a}|client_secret"]
    vb.vault_path(eng).write_text(json.dumps(doc), encoding="utf-8")
    for cid in (a, b):
        with pytest.raises(vb.VaultError) as ei:
            vb.resolve_secret(eng, cid, "client_secret", purpose="test:x")
        assert ei.value.code == "damaged"


def test_wrong_key_and_damaged_key_file_fail_closed(eng, monkeypatch):
    cid = save_graph(eng)["connector_id"]
    monkeypatch.setattr(vb, "KEY_PROVIDER", vb.StaticKeyProvider(bytes(32)))
    with pytest.raises(vb.VaultError) as ei:
        vb.resolve_secret(eng, cid, "client_secret", purpose="test:x")
    assert ei.value.code == "damaged"
    assert vb.vault_status(eng)["state"] == "damaged"
    monkeypatch.setattr(vb, "KEY_PROVIDER", vb.StaticKeyProvider(KEK))
    vb.key_path(eng).write_text("{not json", encoding="utf-8")
    assert vb.vault_status(eng)["state"] == "damaged"
    with pytest.raises(vb.VaultError):
        vb.resolve_secret(eng, cid, "client_secret", purpose="test:x")
    assert "test-secret-not-real" not in vb.redact("x", eng=eng)


def test_registry_mac_tamper_reads_as_damaged(eng):
    cid = save_graph(eng)["connector_id"]
    doc = json.loads(vb.registry_path(eng).read_text(encoding="utf-8"))
    doc["connectors"][cid]["settings"]["tenant_id"] = "00000000-0000-0000-0000-0000000000ff"
    vb.registry_path(eng).write_text(json.dumps(doc), encoding="utf-8")
    assert vb.list_connectors(eng)["registry"] == "damaged"
    assert vb.connector_config(eng, cid) is None and vb.connector_count(eng) == 0
    with pytest.raises(vb.VaultError):
        vb.resolve_secret(eng, cid, "client_secret", purpose="test:x")


def test_dpapi_provider_refused_under_pytest(eng, monkeypatch):
    monkeypatch.setattr(vb, "KEY_PROVIDER", None)
    r = save_graph(eng)
    assert not r["ok"] and r["error"] in ("vault_unavailable", "io_error")
    assert not vb.key_path(eng).exists()


def test_unavailable_provider(eng, monkeypatch):
    class Off(vb.KeyProvider):
        name = "off"
    monkeypatch.setattr(vb, "KEY_PROVIDER", Off())
    assert vb.vault_status(eng) == {"ok": True, "state": "unavailable", "protection": "none"}
    assert save_graph(eng)["error"] == "vault_unavailable"


def test_write_root_check_refuses_outside_paths(eng, monkeypatch):
    monkeypatch.setattr(vb, "WRITE_ROOT_CHECK", lambda p: False)
    assert save_graph(eng)["ok"] is False


@pytest.mark.parametrize("purpose,cid,field", [
    ("bad purpose!", None, "client_secret"), ("test:x", "CN-zzzz", "client_secret"), ("test:x", None, "nope"),
    ("test:x", None, "../x")])
def test_resolve_secret_rejects_bad_arguments(eng, purpose, cid, field):
    real = save_graph(eng)["connector_id"]
    with pytest.raises(vb.VaultError):
        vb.resolve_secret(eng, cid or real, field, purpose=purpose)


def test_remove_connector_overwrites_and_drops_entries(eng):
    cid = save_graph(eng)["connector_id"]
    assert vb.remove_connector(eng, cid, by="Approver A", confirm=False)["error"] == "confirm_required"
    assert vb.remove_connector(eng, cid, by="Approver A", confirm=True)["ok"]
    assert f"{cid}|client_secret" not in vb.vault_path(eng).read_text(encoding="utf-8")
    assert vb.connector_config(eng, cid) is None
    assert vb.remove_connector(eng, cid, by="Approver A", confirm=True)["error"] == "not_found"


def test_record_test_result(eng):
    cid = save_graph(eng)["connector_id"]
    vb.record_test(eng, cid, ok=True, error_key=None, now=NOW)
    vb.record_test(eng, "CN-zzzzzzzz", ok=True, error_key=None, now=NOW)        # ignored, never raises
    last = vb.list_connectors(eng)["connectors"][0]["last_test"]
    assert last == {"at": "2026-12-10T04:00:00Z", "ok": True, "error_key": None}
    vb.record_test(eng, cid, ok="yes", error_key="bad key!<>", now=NOW)
    last = vb.list_connectors(eng)["connectors"][0]["last_test"]
    assert last["ok"] is False and last["error_key"] == "invalid"


# ----------------------------------------------------------------------------------------- blobs ---
def test_blobs_round_trip_bound_and_dropped(eng):
    t = vb.seal_blob(eng, "totp", b"\x01" * 20)
    s = vb.seal_blob(eng, "snapshot", b'{"rules": []}')
    assert t.startswith("TOTP-") and s.startswith("SNAP-")
    assert vb.open_blob(eng, "totp", t) == b"\x01" * 20
    assert vb.open_blob(eng, "snapshot", s) == b'{"rules": []}'
    snap = vb.snapshot_path(eng, s)
    assert snap.is_file() and b"rules" not in snap.read_bytes()
    with pytest.raises(vb.VaultError):
        vb.open_blob(eng, "snapshot", t)                          # purpose and id prefix must agree
    doc = json.loads(vb.vault_path(eng).read_text(encoding="utf-8"))
    t2 = vb.seal_blob(eng, "totp", b"\x02" * 20)
    doc = json.loads(vb.vault_path(eng).read_text(encoding="utf-8"))
    doc["blobs"][t2]["blob"] = doc["blobs"][t]["blob"]            # moved ciphertext does not open
    vb.vault_path(eng).write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(vb.VaultError):
        vb.open_blob(eng, "totp", t2)
    assert vb.drop_blob(eng, s) and not snap.exists()
    assert vb.drop_blob(eng, s) is False
    with pytest.raises(vb.VaultError):
        vb.seal_blob(eng, "other", b"x")


# ----------------------------------------------------------------------------------- SecretValue ---
def test_secret_value_never_prints_and_cannot_be_copied():
    sv = vb.SecretValue("test-secret-not-real-0009")
    assert str(sv) == repr(sv) == f"{sv}" == "[redacted]" and "test" not in f"{sv!r} {sv:>40}"
    with pytest.raises(TypeError):
        json.dumps({"x": sv})
    for fn in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError):
            fn(sv)
    with pytest.raises(AttributeError):
        sv._v = "other"
    assert sv == vb.SecretValue("test-secret-not-real-0009") and sv != vb.SecretValue("x")
    with pytest.raises(TypeError):
        vb.SecretValue(b"bytes")


def test_redact_stored_values_and_credential_patterns(eng):
    save_graph(eng)
    text = ("token test-secret-not-real-0001 Authorization: Bearer abc.def-ghi Basic dXNlcjpwYXNz "
            "X-Axoltek-Signature: 0123abcd client_secret=xyz&x=1 Signature=deadbeef Credential=AKIA/20261210/x")
    out = vb.redact(text, eng=eng)
    for leak in ("test-secret-not-real-0001", "abc.def-ghi", "dXNlcjpwYXNz", "0123abcd", "xyz", "deadbeef",
                 "AKIA/20261210"):
        assert leak not in out
    assert out.count("[redacted]") >= 7
    assert vb.redact(object()) != ""
