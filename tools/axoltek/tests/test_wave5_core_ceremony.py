# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 5 lane A: the owner's catalogue key ceremony (docs/dev/SWARM-WAVE5-CONTRACT.md 3.1).

Temp folders only (the conftest guard refuses any other root); a throwaway key and a random synthetic passphrase;
the harmless ``example-tool`` fixture catalogue."""

import json
import shutil
from pathlib import Path

import pytest

from axoltek.swarm.fixtures_respond import DEMO_OWNER, FIXTURE_CATALOGUE, make_demo_ceremony
from axoltek.trust import ceremony

PW = "synthetic-pass-" + "x" * 8


@pytest.fixture
def cat(tmp_path):
    p = tmp_path / "catalogue" / "remediation-commands.json"
    p.parent.mkdir()
    shutil.copyfile(FIXTURE_CATALOGUE, p)
    return p


def _perform(root, cat, **over):
    sha = ceremony.review_list(catalogue_path=cat)["catalogue_sha256"]
    kw = dict(owner_name=DEMO_OWNER, passphrase=PW, passphrase_again=PW, reviewed_sha256=sha, confirm=True,
              catalogue_path=cat)
    kw.update(over)
    return ceremony.perform(root, **kw)


def _edit(cat):
    d = json.loads(cat.read_text(encoding="utf-8"))
    d["description"] = str(d.get("description")) + " edited"
    cat.write_text(json.dumps(d, indent=2), encoding="utf-8")


def test_review_list_shows_every_entry_with_its_exact_commands(cat):
    rv = ceremony.review_list(catalogue_path=cat)
    assert rv["ok"] and not rv["errors"] and len(rv["entries"]) == 5
    enf = next(e for e in rv["entries"] if e["id"] == "example-hardening-enforce")
    assert enf["command"] == ["example-tool", "setting", "enable", "--name", "safer-option"]
    assert enf["rollback"] == ["example-tool", "setting", "disable", "--name", "safer-option"]


def test_not_done_until_performed_and_execution_stays_off(tmp_path, cat):
    root = tmp_path / "trust"
    st = ceremony.status(root, catalogue_path=cat)
    assert st["state"] == "not_done" and st["execution_enabled"] is False
    assert ceremony.load_for_execution(root, catalogue_path=cat) == (None, "swarm.refuse.ceremony_pending")


@pytest.mark.parametrize("over,err", [
    ({"confirm": False}, "confirm_required"),
    ({"confirm": "yes"}, "confirm_required"),
    ({"owner_name": "admin"}, "not_real_name"),
    ({"owner_name": "llama3.2"}, "not_real_name"),
    ({"passphrase": "short", "passphrase_again": "short"}, "weak_passphrase"),
    ({"passphrase_again": PW + "!"}, "passphrase_mismatch"),
    ({"reviewed_sha256": "0" * 64}, "catalogue_changed"),
])
def test_perform_refusals(tmp_path, cat, over, err):
    root = tmp_path / "trust"
    assert _perform(root, cat, **over) == {"ok": False, "error": err}
    assert ceremony.status(root, catalogue_path=cat)["state"] == "not_done"


def test_invalid_catalogue_is_refused(tmp_path, cat):
    d = json.loads(cat.read_text(encoding="utf-8"))
    d["entries"][1]["command"] = "example-tool setting enable"          # a string, not an argv list
    cat.write_text(json.dumps(d), encoding="utf-8")
    assert _perform(tmp_path / "trust", cat)["error"] == "catalogue_invalid"


def test_perform_activates_and_only_the_ceremony_key_enables_execution(tmp_path, cat):
    root = tmp_path / "trust"
    res = _perform(root, cat)
    assert res["ok"] and res["state"] == "active" and res["key_fingerprint"].startswith("sha256:")
    st = ceremony.status(root, catalogue_path=cat)
    assert st["state"] == "active" and st["execution_enabled"] and st["owner_name"] == DEMO_OWNER
    loaded, why = ceremony.load_for_execution(root, catalogue_path=cat)
    assert why == "" and loaded is not None and loaded.tier2_allowed
    # the passphrase is stored nowhere in clear
    for f in root.iterdir():
        assert PW.encode() not in f.read_bytes()
    assert _perform(root, cat)["error"] == "already_done"
    assert ceremony.key_ref(root) == res["key_fingerprint"]


def test_nothing_is_written_into_the_repository(tmp_path, cat):
    repo = Path(ceremony.__file__).resolve().parents[3]
    assert _perform(repo / "tools" / "tests" / "fixtures" / "swarm" / "trust-here", cat) == \
        {"ok": False, "error": "bad_root"}
    assert not (repo / "tools" / "tests" / "fixtures" / "swarm" / "trust-here").exists()
    assert _perform(None, cat)["error"] == "bad_root"


def test_writer_refuses_roots_outside_the_isolated_home_and_temp(cat):
    # the conftest guard rejects a root outside the temp folder (never the real profile key store)
    assert _perform(Path("C:/") / "axoltek-should-not-exist", cat)["error"] == "bad_root"


def test_catalogue_edit_turns_execution_off_until_resigned(tmp_path, cat):
    root = tmp_path / "trust"
    _perform(root, cat)
    _edit(cat)
    assert ceremony.status(root, catalogue_path=cat)["state"] == "catalogue_changed"
    assert ceremony.load_for_execution(root, catalogue_path=cat) == (None, "swarm.refuse.ceremony_changed")
    sha = ceremony.review_list(catalogue_path=cat)["catalogue_sha256"]
    base = dict(reviewed_sha256=sha, confirm=True, catalogue_path=cat)
    assert ceremony.resign(root, owner_name=DEMO_OWNER, passphrase="wrong-passphrase-123", **base)["error"] \
        == "wrong_passphrase"
    assert ceremony.resign(root, owner_name="Sam Example", passphrase=PW, **base)["error"] == "not_owner"
    assert ceremony.resign(root, owner_name=DEMO_OWNER, passphrase=PW, reviewed_sha256="1" * 64, confirm=True,
                           catalogue_path=cat)["error"] == "catalogue_changed"
    res = ceremony.resign(root, owner_name=DEMO_OWNER, passphrase=PW, **base)
    assert res["ok"] and ceremony.status(root, catalogue_path=cat)["state"] == "active"
    assert ceremony.resign(root, owner_name=DEMO_OWNER, passphrase=PW, **base)["error"] == "already_done"


def test_revoke_turns_execution_off_at_once_and_perform_again_works(tmp_path, cat):
    root = tmp_path / "trust"
    assert ceremony.revoke(root, by=DEMO_OWNER, confirm=True)["error"] == "not_done"
    _perform(root, cat)
    assert ceremony.revoke(root, by=DEMO_OWNER, confirm=False)["error"] == "confirm_required"
    assert ceremony.revoke(root, by="system", confirm=True)["error"] == "not_real_name"
    assert ceremony.revoke(root, by=DEMO_OWNER, confirm=True) == {"ok": True, "state": "revoked"}
    assert not (root / ceremony.SIG_NAME).exists()
    assert ceremony.load_for_execution(root, catalogue_path=cat) == (None, "swarm.refuse.ceremony_revoked")
    sha = ceremony.review_list(catalogue_path=cat)["catalogue_sha256"]
    assert ceremony.resign(root, owner_name=DEMO_OWNER, passphrase=PW, reviewed_sha256=sha, confirm=True,
                           catalogue_path=cat)["error"] == "revoked"
    # review fix: a new key after a revoke needs the earlier passphrase (or a recorded "start over")
    assert _perform(root, cat)["error"] == "previous_key_required"
    assert _perform(root, cat, previous_passphrase=PW + "-wrong")["error"] == "wrong_passphrase"
    assert _perform(root, cat, previous_passphrase=PW)["ok"]
    hist = json.loads((root / ceremony.CEREMONY_NAME).read_text(encoding="utf-8"))["history"]
    assert [h["event"] for h in hist][-2:] == ["revoked", "performed"]


@pytest.mark.parametrize("damage", ["edit_record", "swap_pub", "delete_record", "delete_sig", "forge_sig"])
def test_tampering_reads_as_damaged_or_changed_never_active(tmp_path, cat, damage):
    root = tmp_path / "trust"
    _perform(root, cat)
    if damage == "edit_record":
        d = json.loads((root / ceremony.CEREMONY_NAME).read_text(encoding="utf-8"))
        d["owner_name"] = "Someone Else"
        (root / ceremony.CEREMONY_NAME).write_text(json.dumps(d), encoding="utf-8")
    elif damage == "swap_pub":
        from axoltek.trust.keys import export_public_key_pem, generate_keypair
        _priv, pub = generate_keypair()
        (root / ceremony.PUB_NAME).write_bytes(export_public_key_pem(pub))
    elif damage == "delete_record":
        (root / ceremony.CEREMONY_NAME).unlink()
    elif damage == "delete_sig":
        (root / ceremony.SIG_NAME).unlink()
    elif damage == "forge_sig":
        env = json.loads((root / ceremony.SIG_NAME).read_text(encoding="utf-8"))
        env["signature"] = env["signature"][:-8] + "AAAAAAA="
        (root / ceremony.SIG_NAME).write_text(json.dumps(env), encoding="utf-8")
    st = ceremony.status(root, catalogue_path=cat)["state"]
    assert st in ("damaged", "catalogue_changed")
    cat_loaded, why = ceremony.load_for_execution(root, catalogue_path=cat)
    assert cat_loaded is None and why in ("swarm.refuse.ceremony_damaged", "swarm.refuse.ceremony_changed")


def test_other_trust_sources_never_enable_execution(tmp_path, cat, monkeypatch):
    """An operator key, $AXOLTEK_CATALOGUE_PUBKEY or a .sig next to the repository catalogue are not the ceremony."""
    from axoltek.remediation.catalogue import load_catalogue
    from axoltek.trust.keys import export_public_key_pem, generate_keypair, key_fingerprint, sign_canonical
    priv, pub = generate_keypair()
    data = json.loads(cat.read_text(encoding="utf-8"))
    sig = {"signer": "maintainer", "key_fingerprint": key_fingerprint(pub), "algorithm": "Ed25519",
           "signature": sign_canonical(data, priv)}
    cat.with_name(cat.name + ".sig").write_text(json.dumps(sig), encoding="utf-8")
    pubf = tmp_path / "op.pub"
    pubf.write_bytes(export_public_key_pem(pub))
    monkeypatch.setenv("AXOLTEK_CATALOGUE_PUBKEY", str(pubf))
    assert load_catalogue(cat).tier2_allowed           # the old path does trust it ...
    root = tmp_path / "trust"
    assert ceremony.load_for_execution(root, catalogue_path=cat) == (None, "swarm.refuse.ceremony_pending")
    # ... and a ceremony root holding only someone else's key + signature is "damaged", not active
    root.mkdir()
    shutil.copyfile(pubf, root / ceremony.PUB_NAME)
    shutil.copyfile(cat.with_name(cat.name + ".sig"), root / ceremony.SIG_NAME)
    assert ceremony.status(root, catalogue_path=cat)["state"] == "damaged"
    assert ceremony.load_for_execution(root, catalogue_path=cat)[0] is None


def test_demo_ceremony_refuses_a_root_outside_temp(tmp_path):
    assert make_demo_ceremony(Path.home() / "x")["ok"] in (True, False)       # isolated home is under temp
    assert make_demo_ceremony(Path("C:/") / "axoltek-demo")["error"] == "not_temp"
    for s in ("active", "catalogue_changed", "revoked"):
        r = make_demo_ceremony(tmp_path / s, state=s)
        assert r["ok"] and r["state"] == s


def test_protected_from_agent_writes():
    from axoltek.trust.sandbox import is_protected_control_path
    assert is_protected_control_path(ceremony.default_root() / ceremony.KEY_NAME)
    from axoltek.swarm import os_sandbox
    assert is_protected_control_path(os_sandbox.default_root() / os_sandbox.NAME)
