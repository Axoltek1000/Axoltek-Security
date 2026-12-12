# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 3 lane A: signed approval tickets and the signed Tier-2 policy (contract 2.1-2.3).

Throwaway in-memory keys, synthetic engagement (RFC 5737 addresses, example names). Nothing touches the OS."""

import copy
import json
import pickle
from datetime import datetime, timedelta, timezone

import pytest

from axoltek.swarm.fixtures_approvals import FIRST_PERSON, SECOND_PERSON, make_demo_policy
from axoltek.trust import t2policy
from axoltek.trust import tickets as tk

NOW = datetime(2026, 12, 6, 9, 0, 0, tzinfo=timezone.utc)


def _item(tier=2, **over):
    args = {"port": 445, "probe_type": "SMB-NEGOTIATE"}
    it = {"id": "Q-000001-0a0b0c0d", "card_id": "C-0a0b0c0d", "run_id": "run-example", "action_id":
          "PROBE-SMB-NEGOTIATE", "asset": "192.0.2.20", "args": args, "tier": tier,
          "argsSha256": tk.args_sha256("PROBE-SMB-NEGOTIATE", "192.0.2.20", args),
          "expires_at": (NOW + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")}
    it.update(over)
    return it


def _ticket(signer, item, approvers=None, kind="decision", decision="APPROVE", now=NOW):
    approvers = approvers or [{"name": FIRST_PERSON, "via": "gui"}]
    return tk.build_ticket(signer, seq=1, kind=kind, item=item, decision=decision, approvers=approvers,
                           engagement_id="example-eng", now=now)


def _verify(t, signer, item, used=(), now=NOW, cosign_check=None):
    return tk.verify_ticket(t, trusted={signer.key_id: signer.public_key()}, item=item, used=set(used), now=now,
                            cosign_check=cosign_check)


# ------------------------------------------------------------------------------------- signer ---
def test_signer_never_exports_or_pickles_its_private_key():
    s = tk.SessionSigner.generate()
    for attempt in (lambda: pickle.dumps(s), lambda: copy.copy(s), lambda: copy.deepcopy(s)):
        with pytest.raises(Exception):
            attempt()
    with pytest.raises(Exception):
        s.key_id = "0" * 16
    assert "PRIVATE" not in repr(s) and s.public_b64 not in repr(s).replace(s.key_id, "")


def test_stdin_key_line_round_trip_and_hostile_lines():
    s = tk.SessionSigner.generate()
    k = tk.parse_stdin_key(s.stdin_line())
    assert k["key_id"] == s.key_id and k["public_b64"] == s.public_b64
    bad_b64 = s.stdin_line().strip()[:-5] + "AAAA="
    for line in ("", "AXOLTEK-TICKET-KEY v1", s.stdin_line().replace("v1", "v2"), bad_b64,
                 "AXOLTEK-TICKET-KEY v1 " + "0" * 16 + " " + s.public_b64, "x" * 500, None, 7, b"\xff\xfe"):
        assert tk.parse_stdin_key(line) is None


def test_args_hash_is_canonical_and_order_independent():
    a = tk.args_sha256("PROBE-HTTP-GET", "192.0.2.11", {"port": 80, "probe_type": "HTTP-GET"})
    b = tk.args_sha256("PROBE-HTTP-GET", "192.0.2.11", {"probe_type": "HTTP-GET", "port": 80})
    c = tk.args_sha256("PROBE-HTTP-GET", "192.0.2.11", {"probe_type": "HTTP-GET", "port": 81})
    assert a == b != c and len(a) == 64


# ----------------------------------------------------------------------------- verify matrix ---
def test_valid_tier2_ticket_verifies():
    s = tk.SessionSigner.generate()
    it = _item()
    assert _verify(_ticket(s, it), s, it) == (True, "ok")


@pytest.mark.parametrize("mutate,reason", [
    (lambda t: t.update(asset="192.0.2.21"), "bad_signature"),
    (lambda t: t.update(argsSha256="0" * 64), "bad_signature"),
    (lambda t: t.update(sig=t["sig"][:-4] + "AAA="), "bad_signature"),
    (lambda t: t.pop("approvers"), "malformed"),
    (lambda t: t.update(tier=True), "malformed"),
    (lambda t: t.update(approvers=[{"name": "admin", "via": "gui"}]), "malformed"),
    (lambda t: t.update(approvers=[{"name": FIRST_PERSON, "via": "llm"}]), "malformed"),
    (lambda t: t.update(approvers=[{"name": "gui", "via": "gui"}]), "malformed"),
    (lambda t: t.update(key_id="f" * 16), "unknown_key"),
])
def test_tampered_tickets_are_refused(mutate, reason):
    s = tk.SessionSigner.generate()
    it = _item()
    t = _ticket(s, it)
    mutate(t)
    assert _verify(t, s, it) == (False, reason)


def test_wrong_key_used_expired_run_and_args_mismatch():
    s, other = tk.SessionSigner.generate(), tk.SessionSigner.generate()
    it = _item()
    t = _ticket(s, it)
    assert tk.verify_ticket(t, trusted={other.key_id: other.public_key()}, item=it, used=set(), now=NOW) \
        == (False, "unknown_key")
    assert _verify(t, s, it, used={t["ticket_id"]}) == (False, "used")
    assert _verify(t, s, it, now=NOW + timedelta(hours=25)) == (False, "expired")
    assert _verify(t, s, it, now=NOW - timedelta(hours=1)) == (False, "expired")    # issued in the future
    assert _verify(t, s, dict(it, run_id="run-other")) == (False, "run_mismatch")
    assert _verify(t, s, dict(it, args={"port": 446, "probe_type": "SMB-NEGOTIATE"})) == (False, "args_mismatch")
    assert _verify(t, s, dict(it, asset="192.0.2.21")) == (False, "item_mismatch")
    assert _verify(t, s, dict(it, tier=3)) == (False, "tier_mismatch")
    assert _verify(_ticket(s, it, decision="REJECT"), s, it) == (False, "rejected")
    assert _verify(_ticket(s, it, kind="first_approval"), s, it) == (False, "one_approver")
    assert _verify("not a ticket", s, it) == (False, "malformed")


def test_tier3_needs_two_different_people_and_a_phone_confirmation():
    s = tk.SessionSigner.generate()
    it = _item(tier=3)
    gui = {"name": FIRST_PERSON, "via": "gui"}
    phone = {"name": SECOND_PERSON, "via": "phone-link", "cosign_id": "CS-0A0B0C0D"}
    ok_check = lambda cid, card: cid == "CS-0A0B0C0D" and card == it["card_id"]          # noqa: E731
    assert _verify(_ticket(s, it, [gui]), s, it, cosign_check=ok_check) == (False, "one_approver")
    same = dict(phone, name="alex  EXAMPLE")
    assert _verify(_ticket(s, it, [gui, same]), s, it, cosign_check=ok_check) == (False, "same_person")
    both_gui = dict(phone, via="gui")
    assert _verify(_ticket(s, it, [gui, both_gui]), s, it, cosign_check=ok_check) == (False, "no_phone_confirm")
    t = _ticket(s, it, [gui, phone])
    assert _verify(t, s, it) == (False, "no_phone_confirm")                              # no cosign check
    assert _verify(t, s, it, cosign_check=lambda c, d: False) == (False, "no_phone_confirm")
    assert _verify(t, s, it, cosign_check=ok_check) == (True, "ok")


def test_name_identity_folds_accents_and_case():
    for word in ("admin", "Administrator", "ROOT", "system", "gui", "AI", "owner", "operator", "Approver"):
        assert not tk.is_real_name(word), word
    assert tk.is_real_name(FIRST_PERSON) and tk.is_real_name("Sam")
    assert tk.name_key("José Example") == tk.name_key("jose  EXAMPLE")
    assert not tk.is_real_name("") and not tk.is_real_name("x" * 200) and not tk.is_real_name("Alex‮Example")


# ------------------------------------------------------------------------------------ policy ---
def test_policy_sign_load_and_fail_closed(tmp_path):
    e = tmp_path / "eng"
    res = make_demo_policy(e)
    assert res["ok"], res
    pol, why = t2policy.load_policy(e)
    assert pol is not None and why == "swarm.policy.state.valid"
    assert pol.mode("PROBE-HTTP-GET") == "auto" and pol.mode("PROBE-SMB-NEGOTIATE") == "ask"
    assert pol.allows_target("192.0.2.5") and not pol.allows_target("192.0.2.200")
    assert not pol.unattended("PROBE-HTTP-GET")
    # tamper: any byte change refuses the whole policy
    p = e / t2policy.POLICY_NAME
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["classes"]["PROBE-SMB-NEGOTIATE"]["mode"] = "auto"
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert t2policy.load_policy(e) == (None, "swarm.policy.refused.bad_signature")
    p.write_text("{not json", encoding="utf-8")
    assert t2policy.load_policy(e) == (None, "swarm.policy.refused.unreadable")
    p.unlink()
    assert t2policy.load_policy(e) == (None, "swarm.policy.state.none")


def test_policy_expiry_and_wrong_key(tmp_path):
    e = tmp_path / "eng"
    assert make_demo_policy(e, days=1, now=NOW)["ok"]
    assert t2policy.load_policy(e, now=NOW)[0] is not None
    assert t2policy.load_policy(e, now=NOW + timedelta(days=2)) == (None, "swarm.policy.refused.expired")
    make_demo_policy(tmp_path / "other")                                  # a different operator key
    (e / "operator.pub").write_bytes((tmp_path / "other" / "operator.pub").read_bytes())
    assert t2policy.load_policy(e, now=NOW)[1] in ("swarm.policy.refused.wrong_key",
                                                   "swarm.policy.refused.bad_signature")


@pytest.mark.parametrize("classes,error", [
    ({"PROBE-HTTP-GET": {"mode": "auto", "limit": 5, "unattended": True}}, "unattended_not_available"),
    ({"CATALOGUE-T2-COMMAND": {"mode": "auto", "limit": 1}}, "not_executable_yet"),
    ({"AUTO-PATCH": {"mode": "auto", "limit": 1}}, "not_executable_yet"),
    ({"RUN-ANYTHING": {"mode": "auto", "limit": 1}}, "unknown_class"),
    ({"PROBE-HTTP-GET": {"mode": "always", "limit": 1}}, "bad_value"),
    ({"PROBE-HTTP-GET": {"mode": "auto", "limit": -1}}, "bad_value"),
])
def test_policy_draft_refusals(tmp_path, classes, error):
    res = make_demo_policy(tmp_path / "eng", classes=classes)
    assert not res["ok"] and res["error"]["code" if isinstance(res["error"], dict) else 0] == error \
        if isinstance(res["error"], dict) else res["error"] == error


def test_policy_targets_outside_scope_and_long_expiry_refused(tmp_path):
    r1 = make_demo_policy(tmp_path / "a", targets=["198.51.100.0/24"])
    r2 = make_demo_policy(tmp_path / "b", days=365)
    assert not r1["ok"] and not r2["ok"]
