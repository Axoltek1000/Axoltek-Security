# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""patch/ssh_hostkeys: fingerprint vector, keyscan parsing, gated keyscan (injected runner), approval only
of scanned keys within the TTL, CHANGED-key handling, anchored pins and tamper refusal. Synthetic data only
(RFC 5737 addresses); no ssh-keyscan binary is run and no host is contacted."""
import base64
import datetime
import hashlib
import json
from pathlib import Path

import pytest

from axoltek.guard.evidence import latest_entry
from axoltek.patch import ssh_hostkeys as hk
from axoltek.safety.cred_gate import CredentialGate

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 11, 28, 3, 0, 0, tzinfo=UTC)
F = "%Y-%m-%dT%H:%M:%S+00:00"
FX = Path(__file__).parent / "fixtures" / "ssh"
H1, H2 = "192.0.2.10", "192.0.2.11"
ED_FP = "SHA256:FU74MFgv0tfWCTC7BUOJKS/ytWtbU0rot6P/PfQ7W+E"


def blob(kt, seed):
    t = kt.encode()
    body = hashlib.sha256(seed.encode()).digest()
    return base64.b64encode(len(t).to_bytes(4, "big") + t + len(body).to_bytes(4, "big") + body).decode()


def record(**over):
    rec = {
        "schema": "axoltek.authorization/1",
        "authorizer": {"name": "A. Example", "role": "IT Manager", "organisation": "Example Ltd"},
        "authority_basis": "owner", "delegation_ref": None,
        "signed_document": {"ref": "RoE-TEST-001", "sha256": "cd" * 32, "date": "2026-11-20"},
        "valid_from": (NOW - datetime.timedelta(days=1)).strftime(F),
        "valid_to": (NOW + datetime.timedelta(days=7)).strftime(F),
        "credentialed": {"linux": {"hosts": [], "cidrs": ["192.0.2.0/24"], "account_label": "scan",
                                   "method": "ssh-agent"}},
        "third_party_systems": [], "aup_text_version": "2026-11", "recorded_by": "operator-1",
        "recorded_at": (NOW - datetime.timedelta(days=2)).strftime(F),
    }
    rec.update(over)
    return rec


def make_eng(td, *, linux_authorized=True, sudo_allowed=False, inventory=None, window_open=True):
    eng = Path(td)
    start = NOW - datetime.timedelta(hours=1) if window_open else NOW + datetime.timedelta(hours=1)
    scope = {"authorizedBy": "A. Example (IT Manager)", "inScopeCidrs": ["192.0.2.0/24"],
             "outOfScope": ["192.0.2.200"],
             "window": {"start": start.strftime(F), "end": (NOW + datetime.timedelta(hours=8)).strftime(F)},
             "credentialedScope": {"linux": {"authorized": linux_authorized, "sudoAllowed": sudo_allowed}},
             "authorization": record()}
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    if inventory is not None:
        (eng / "assets").mkdir(parents=True, exist_ok=True)
        (eng / "assets" / "inventory.json").write_text(json.dumps({"hosts": inventory}), encoding="utf-8")
    return eng


def keyscan_runner(outputs, calls=None):
    def run(argv, timeout):
        if calls is not None:
            calls.append(argv)
        return {"exit": 0, "stdout": outputs.get(argv[-1], ""), "stderr": ""}
    return run


def scan_out(ip, seed="k"):
    return f"# {ip}:22 SSH-2.0-OpenSSH_9.2\n{ip} ssh-ed25519 {blob('ssh-ed25519', ip + seed)}\n{ip} ssh-rsa {blob('ssh-rsa', ip + seed)}\n"


def do_scan(eng, outputs, hosts=(H1, H2), now=NOW, calls=None):
    return hk.keyscan_hosts(eng, list(hosts), tier=2, runner=keyscan_runner(outputs, calls),
                            resolver=lambda n: [], now_fn=lambda: now, environ={})


def approve_all_new(eng, res, now=NOW, **kw):
    appr = [{"host": r["host"], "keyType": r["keyType"], "sha256": r["sha256"]} for r in res["results"]
            if r["status"] in ("new", "changed")]
    return hk.approve_pins(eng, res["scan_token"], appr, now_fn=lambda: now, **kw)


# ---------------------------------------------------------------- pure helpers

def test_fingerprint_known_vector_and_keyscan_parse():
    keys = hk.parse_keyscan((FX / "keyscan.txt").read_text(encoding="utf-8"), H1)
    assert [k["keyType"] for k in keys] == ["ssh-ed25519", "ssh-rsa"]      # comments, other host, bad b64, dss ignored
    assert keys[0]["sha256"] == ED_FP
    assert hk.fingerprint(keys[0]["key"]) == ED_FP
    assert hk.preferred(list(reversed(keys)))["keyType"] == "ssh-ed25519"


def test_parse_keyscan_rejects_type_mismatch_and_garbage():
    rsa_blob = blob("ssh-rsa", "x")
    assert hk.parse_keyscan(f"{H1} ssh-ed25519 {rsa_blob}\n", H1) == []
    assert hk.parse_keyscan(f"{H1} ssh-ed25519 {'A' * 5000}\n", H1) == []
    assert hk.parse_keyscan(f"{H1}  ssh-ed25519 {blob('ssh-ed25519', 'x')} extra\n", H1) == []


def test_write_known_hosts_only_valid_pins(tmp_path):
    good = blob("ssh-ed25519", "a")
    pins = {H1: {"host": H1, "keyType": "ssh-ed25519", "key": good, "sha256": hk.fingerprint(good)},
            H2: {"host": H2, "keyType": "ssh-ed25519", "key": good, "sha256": "SHA256:wrong"}}
    p = hk.write_known_hosts(pins, [H1, H2, "192.0.2.12"], tmp_path / "kh")
    assert p.read_text(encoding="ascii") == f"{H1} ssh-ed25519 {good}\n"


def test_diff_against_pins_statuses():
    k1 = {"keyType": "ssh-ed25519", "key": "x", "sha256": "SHA256:a"}
    pins = {H1: {"keyType": "ssh-ed25519", "sha256": "SHA256:a"}, H2: {"keyType": "ssh-ed25519", "sha256": "SHA256:b"}}
    rows = hk.diff_against_pins(pins, [{"host": H1, "keys": [k1]}, {"host": H2, "keys": [k1]},
                                       {"host": "192.0.2.12", "keys": [k1]}, {"host": "192.0.2.13", "keys": []}])
    assert [r["status"] for r in rows] == ["trusted", "changed", "new", "no_key"]


# ---------------------------------------------------------------- gated keyscan

def test_keyscan_refused_when_gate_fails(tmp_path):
    calls = []
    eng = make_eng(tmp_path, linux_authorized="true")     # string, not True
    res = do_scan(eng, {H1: scan_out(H1)}, calls=calls)
    assert not res["ok"] and res["refusal_code"] == "not_authorized" and calls == []
    res = hk.keyscan_hosts(eng, [H1], tier=1, runner=keyscan_runner({}, calls), now_fn=lambda: NOW, environ={})
    assert res["refusal_code"] == "tier" and calls == []


def test_keyscan_window_closed(tmp_path):
    calls = []
    eng = make_eng(tmp_path, window_open=False)
    assert do_scan(eng, {H1: scan_out(H1)}, calls=calls)["refusal_code"] == "window" and calls == []


def test_keyscan_scans_only_allowed_hosts_and_persists(tmp_path):
    calls = []
    eng = make_eng(tmp_path)
    res = do_scan(eng, {H1: scan_out(H1), H2: ""}, hosts=(H1, H2, "192.0.2.200", "198.51.100.1", "-oX"), calls=calls)
    assert res["ok"] and [c[-1] for c in calls] == [H1, H2]
    assert calls[0][1:-1] == ["-T", "5", "-t", "ed25519,ecdsa,rsa", "-p", "22", "--"]
    assert {r["host"] for r in res["refused"]} == {"192.0.2.200", "198.51.100.1", "-oX"}
    by = {r["host"]: r for r in res["results"]}
    assert by[H1]["status"] == "new" and by[H1]["keyType"] == "ssh-ed25519" and by[H2]["status"] == "no_key"
    assert (eng / "evidence/credentialed/keyscan" / f"{res['scan_token']}.json").exists()
    assert latest_entry(eng, "ssh_hostkey_scan") and latest_entry(eng, "authorization_record")


# ---------------------------------------------------------------- approval

def test_approve_only_scanned_keys(tmp_path):
    eng = make_eng(tmp_path)
    res = do_scan(eng, {H1: scan_out(H1), H2: scan_out(H2)})
    forged = {"host": H1, "keyType": "ssh-ed25519", "sha256": "SHA256:" + "A" * 43}
    out = hk.approve_pins(eng, res["scan_token"], [forged], now_fn=lambda: NOW)
    assert out["approved"] == [] and len(out["refused"]) == 1
    assert not (eng / hk.PINS_REL).exists()
    other_type = next(k for k in next(r for r in res["results"] if r["host"] == H1)["keys"] if k["keyType"] == "ssh-rsa")
    out = hk.approve_pins(eng, res["scan_token"], [{"host": H1, **other_type}], now_fn=lambda: NOW)
    assert out["approved"][0]["keyType"] == "ssh-rsa"                  # any scanned key type may be chosen
    out = approve_all_new(eng, res)
    assert {a["host"] for a in out["approved"]} == {H2}                # H1 already pinned (rsa); not "new" in scan
    pins = hk.load_pins(eng)
    assert set(pins) == {H1, H2} and pins[H2]["approvedVia"] == "gui" and pins[H2]["scanToken"] == res["scan_token"]
    assert hk.pins_integrity_issue(eng) is None
    assert latest_entry(eng, "ssh_hostkey_pins")["rel_path"].startswith("evidence/credentialed/pins/ssh-host-keys-")


def test_approve_refused_after_ttl_or_unknown_token(tmp_path):
    eng = make_eng(tmp_path)
    res = do_scan(eng, {H1: scan_out(H1)})
    late = NOW + datetime.timedelta(seconds=hk.SCAN_TTL_S + 1)
    assert approve_all_new(eng, res, now=late)["approved"] == []
    assert hk.approve_pins(eng, "A" * 22, [{"host": H1, "keyType": "ssh-ed25519", "sha256": ED_FP}],
                           now_fn=lambda: NOW)["approved"] == []
    assert hk.approve_pins(eng, "../../scope", [], now_fn=lambda: NOW) == {"approved": [], "refused": []}


def test_save_pins_requires_persisted_scan(tmp_path):
    eng = make_eng(tmp_path)
    res = do_scan(eng, {H1: scan_out(H1)})
    scanned = dict(res["scanned"])
    # a caller-built scan document that does not match the anchored evidence is refused
    fake = json.loads(json.dumps(scanned))
    fake["results"][0]["keys"][0]["key"] = blob("ssh-ed25519", "attacker")
    fake["results"][0]["keys"][0]["sha256"] = hk.fingerprint(fake["results"][0]["keys"][0]["key"])
    appr = [{"host": H1, "keyType": "ssh-ed25519", "sha256": fake["results"][0]["keys"][0]["sha256"]}]
    assert hk.save_pins(eng, appr, fake, now_fn=lambda: NOW)["approved"] == []
    good = [{"host": H1, "keyType": "ssh-ed25519", "sha256": scanned["results"][0]["keys"][0]["sha256"]}]
    assert hk.save_pins(eng, good, scanned, now_fn=lambda: NOW)["approved"][0]["status"] == "new"


def test_changed_key_needs_explicit_replace(tmp_path):
    eng = make_eng(tmp_path)
    approve_all_new(eng, do_scan(eng, {H1: scan_out(H1)}, hosts=(H1,)))
    old = hk.load_pins(eng)[H1]
    res2 = do_scan(eng, {H1: scan_out(H1, seed="rebuilt")}, hosts=(H1,))
    row = res2["results"][0]
    assert row["status"] == "changed" and row["pinned"]["sha256"] == old["sha256"]
    out = approve_all_new(eng, res2)
    assert out["approved"] == [] and hk.load_pins(eng)[H1]["sha256"] == old["sha256"]
    out = approve_all_new(eng, res2, allow_replace=True)
    new = hk.load_pins(eng)[H1]
    assert out["approved"][0]["status"] == "replaced" and new["replaces"] == {"keyType": "ssh-ed25519",
                                                                              "sha256": old["sha256"]}
    assert len(list((eng / "evidence/credentialed/pins").glob("ssh-host-keys-*.json"))) == 2
    assert do_scan(eng, {H1: scan_out(H1, seed="rebuilt")}, hosts=(H1,))["results"][0]["status"] == "trusted"


# ---------------------------------------------------------------- tamper

def test_pin_file_tamper_refuses(tmp_path):
    eng = make_eng(tmp_path)
    approve_all_new(eng, do_scan(eng, {H1: scan_out(H1)}, hosts=(H1,)))
    p = eng / hk.PINS_REL
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["pins"][0]["key"] = blob("ssh-ed25519", "attacker")
    doc["pins"][0]["sha256"] = hk.fingerprint(doc["pins"][0]["key"])
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert hk.pins_integrity_issue(eng)
    gate = CredentialGate(eng, "linux", 2, resolver=lambda n: [], now_fn=lambda: NOW, environ={})
    assert gate.preflight() and gate.refusal_code == "pins"
    assert do_scan(eng, {H1: scan_out(H1)}, hosts=(H1,))["refusal_code"] == "pins"
    assert hk.pinned_count(eng) == 0


def test_blob_fingerprint_mismatch_refused_even_if_anchored(tmp_path):
    from axoltek.guard.evidence import write_anchored
    eng = make_eng(tmp_path)
    b = blob("ssh-ed25519", "z")
    data = (json.dumps({"schema": hk.PINS_SCHEMA, "pins": [{"host": H1, "keyType": "ssh-ed25519", "key": b,
                                                            "sha256": "SHA256:" + "B" * 43}]}) + "\n").encode()
    (eng / "credentialed").mkdir()
    (eng / hk.PINS_REL).write_bytes(data)
    write_anchored(eng, "evidence/credentialed/pins/ssh-host-keys-0001.json", data, "ssh_hostkey_pins")
    assert hk.pins_integrity_issue(eng)
    with pytest.raises(ValueError):
        hk.write_pins(eng, [{"host": H1, "keyType": "ssh-ed25519", "key": b, "sha256": "SHA256:" + "B" * 43}])


def test_missing_pin_file_is_not_an_error(tmp_path):
    assert hk.pins_integrity_issue(make_eng(tmp_path)) is None


def test_pin_bound_distributed_slice_refuses_local_approval(tmp_path):
    """A collector slice whose signed scope binds its pins (distributedCollector.sshPinsSha256) keeps exactly
    those pins: a local approval is refused with a plain explanation, and the bound pins stay intact."""
    import hashlib as _h
    eng = make_eng(tmp_path)
    res = do_scan(eng, {H1: scan_out(H1), H2: scan_out(H2)})
    assert approve_all_new(eng, {**res, "results": [r for r in res["results"] if r["host"] == H1]})["approved"]
    sha = _h.sha256((eng / hk.PINS_REL).read_bytes()).hexdigest()
    scope = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
    scope["distributedCollector"] = {"id": "ca", "site": "S1", hk.DISTRIBUTED_BINDING_FIELD: sha}
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    assert hk.pins_integrity_issue(eng) is None
    res2 = do_scan(eng, {H1: scan_out(H1), H2: scan_out(H2)})
    out = approve_all_new(eng, res2)
    assert out["approved"] == [] and out["refused"]
    from axoltek.safety.authorization import message
    assert all(r["reason"] == message("cred.hostkey.pins_distributed") for r in out["refused"])
    assert set(hk.load_pins(eng)) == {H1} and hk.pins_integrity_issue(eng) is None
    # A malformed binding can never match: fail closed.
    scope["distributedCollector"][hk.DISTRIBUTED_BINDING_FIELD] = 12
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    assert hk.pins_integrity_issue(eng)
