# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave C lane EXEC: every verb and its undo against the offline fake estate, in dry run and live
(docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 3.5 and 8.3)."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

import pytest

from axoltek.alerting import executor as ex_mod
from axoltek.alerting.connectors import aws_iam, linux_nft, windows_firewall
from axoltek.alerting.executor import (BLOCK_VERBS, BUNDLES, VERBS, ConnectorExecutor, ExecutorError, ParamError,
                                       rollback_params, validate_params)
from axoltek.swarm import fixtures_live as fl

NOW = datetime.now(timezone.utc).replace(microsecond=0)


@pytest.fixture()
def h(tmp_path):
    return fl.LiveHarness(tmp_path / "eng", now=NOW)


def _cfg(h, kind):
    from axoltek.alerting import vault_bridge as vb
    return vb.connector_config(h.eng, h.connectors[kind])


#: forward verb -> (connector kind, params)
FORWARD = {
    "ad.disable_account": ("ad", {"sam": fl.SAM}),
    "entra.disable_user": ("graph", {"user": fl.USER}),
    "entra.revoke_sessions": ("graph", {"user": fl.USER}),
    "entra.remove_mfa_methods": ("graph", {"user": fl.USER, "method_ids": list(fl.METHOD_IDS),
                                           "added_since": (NOW - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")}),
    "exchange.delete_inbox_rule": ("graph", {"user": fl.USER, "rule_ids": list(fl.RULE_IDS)}),
    "entra.revoke_oauth_grant": ("graph", {"grant_id": fl.GRANT_ID}),
    "entra.disable_service_principal": ("graph", {"object_id": fl.SP_ID}),
    "aws.deactivate_access_key": ("aws", {"account_id": fl.AWS_ACCOUNT, "user_name": fl.AWS_USER,
                                          "access_key_id": fl.AWS_KEY}),
    "windows_firewall.block_ip": ("windows_firewall", {"ip": fl.BLOCK_IP, "ttl_minutes": 60,
                                                       "block_id": "AXO-AB-0000000A"}),
    "linux_firewall.block_ip": ("linux_firewall", {"ip": fl.BLOCK_IP, "ttl_minutes": 60,
                                                   "block_id": "AXO-AB-0000000B"}),
    "opnsense.block_ip": ("opnsense", {"ip": fl.BLOCK_IP, "ttl_minutes": 60, "block_id": "AXO-AB-0000000C"}),
    "defender.isolate_machine": ("defender", {"machine_id": fl.MACHINE_ID, "isolation_type": "Full",
                                              "host_ip": fl.MACHINE_IP}),
    "network.isolate_host": ("opnsense", {"host_ip": fl.MACHINE_IP, "ttl_minutes": 60, "block_id": "AXO-AB-0000000D"}),
    "vpn.terminate_sessions": ("vpn", {"vpn_user": fl.VPN_USER}),
    "webhook.contain": ("webhook", {"target_kind": "ip", "target": fl.BLOCK_IP, "ttl_minutes": 60}),
}


def test_every_forward_verb_is_covered():
    forward = {v for v, s in VERBS.items() if s.reversible != "rollback"}
    assert forward == set(FORWARD)
    rollbacks = {s.rollback_verb for v, s in VERBS.items() if s.reversible != "rollback" and s.rollback_verb}
    assert forward | rollbacks == set(VERBS)                      # every undo verb is reached through a forward verb
    assert len(VERBS) == 28


@pytest.mark.parametrize("verb", sorted(FORWARD))
def test_verb_dry_run_touches_nothing(h, verb, monkeypatch):
    from axoltek.alerting import vault_bridge as vb
    kind, params = FORWARD[verb]
    tr, rn, est = fl.mock_pair(fl.FakeEstate(NOW))
    seen = []
    monkeypatch.setattr(vb, "resolve_secret", lambda *a, **k: seen.append(a) or (_ for _ in ()).throw(AssertionError))
    ex = ConnectorExecutor(h.eng, live=False, transport=tr, runner=rn, now=NOW, run_id="LR-0000aaaa")
    cfg = _cfg(h, kind)
    for res in (ex.precheck(verb, params, cfg), ex.snapshot(verb, params, cfg)[0], ex.execute(verb, params, cfg),
                ex.verify(verb, params, cfg, since=NOW)):
        assert res.ok and res.status in ("dry_run", "ok"), (verb, res)
    ev = ex.execute(verb, params, cfg).evidence
    assert ev["request"] is not None and ev["requests"]
    if VERBS[verb].rollback_verb:
        snap = "SNAP-0000abcd" if VERBS[verb].needs_snapshot else None
        assert ex.rollback(verb, params, cfg, snapshot_ref=snap).status == "dry_run"
    assert tr.calls == [] and rn.calls == [] and seen == []


@pytest.mark.parametrize("verb", sorted(FORWARD))
def test_verb_live_then_undo(h, verb):
    kind, params = FORWARD[verb]
    est = fl.FakeEstate(NOW)
    tr, rn, est = fl.mock_pair(est)
    ex = ConnectorExecutor(h.eng, live=True, transport=tr, runner=rn, now=NOW, run_id="LR-0000bbbb")
    cfg = _cfg(h, kind)
    pre = ex.precheck(verb, params, cfg)
    assert pre.ok, (verb, pre)
    snap_res, snap = ex.snapshot(verb, params, cfg)
    assert snap_res.ok
    assert (snap is not None) == VERBS[verb].needs_snapshot
    exe = ex.execute(verb, params, cfg)
    assert exe.ok and exe.changed, (verb, exe)
    ver = ex.verify(verb, params, cfg, since=NOW)
    assert ver.ok, (verb, ver)
    assert est.change_log, verb
    spec = VERBS[verb]
    if spec.rollback_verb:
        rb = ex.rollback(verb, params, cfg, snapshot_ref=snap)
        assert rb.ok and rb.detail_key == "swarm.live.step.rolled_back", (verb, rb)
    # no secret value is ever in a recorded request or the evidence
    blob = repr(tr.calls) + repr(rn.calls) + repr(exe.evidence) + repr(ver.evidence)
    for canary in ("test-secret-not-real", "testSecretNotReal", "test-token-not-real"):
        assert canary not in blob


def test_states_after_live_undo_match_before(h):
    est = fl.FakeEstate(NOW)
    tr, rn, est = fl.mock_pair(est)
    ex = ConnectorExecutor(h.eng, live=True, transport=tr, runner=rn, now=NOW, run_id="LR-0000cccc")
    for verb in ("entra.disable_user", "aws.deactivate_access_key", "opnsense.block_ip", "linux_firewall.block_ip",
                 "windows_firewall.block_ip", "ad.disable_account", "entra.disable_service_principal"):
        kind, params = FORWARD[verb]
        cfg = _cfg(h, kind)
        assert ex.precheck(verb, params, cfg).ok
        assert ex.execute(verb, params, cfg).ok
        assert ex.rollback(verb, params, cfg, snapshot_ref=None).ok
    assert est.users[fl.USER]["accountEnabled"] is True
    assert est.aws_keys[fl.AWS_KEY] == "Active"
    assert est.alias == [] and est.nft == [] and est.winfw == set()
    assert est.ad[fl.SAM] is True and est.sps[fl.SP_ID] is True


def test_snapshot_restores_rules_and_methods(h):
    est = fl.FakeEstate(NOW)
    tr, rn, est = fl.mock_pair(est)
    ex = ConnectorExecutor(h.eng, live=True, transport=tr, runner=rn, now=NOW, run_id="LR-0000dddd")
    for verb in ("exchange.delete_inbox_rule", "entra.remove_mfa_methods", "entra.revoke_oauth_grant"):
        kind, params = FORWARD[verb]
        cfg = _cfg(h, kind)
        assert ex.precheck(verb, params, cfg).ok
        _r, snap = ex.snapshot(verb, params, cfg)
        assert snap and snap.startswith("SNAP-")
        assert ex.execute(verb, params, cfg).ok
        assert ex.verify(verb, params, cfg, since=NOW).ok
        assert ex.rollback(verb, params, cfg, snapshot_ref=snap).ok
    assert any(r.get("displayName") == "move all" for r in est.rules[fl.USER].values())
    assert any(m.get("phoneNumber") == "+1 5550199" for m in est.methods[fl.USER])
    assert any(g["clientId"] == fl.GRANT_CLIENT for g in est.grants.values())


def test_mfa_method_not_added_by_attacker_is_refused(h):
    est = fl.FakeEstate(NOW)
    tr, rn, est = fl.mock_pair(est)
    ex = ConnectorExecutor(h.eng, live=True, transport=tr, runner=rn, now=NOW, run_id="LR-0000eeee")
    params = dict(FORWARD["entra.remove_mfa_methods"][1], method_ids=["m-old-1"])
    res = ex.precheck("entra.remove_mfa_methods", params, _cfg(h, "graph"))
    assert not res.ok and res.detail_key == "swarm.live.refuse.not_attacker_added"
    assert tr.change_calls() == []


def test_read_state_and_watch_kinds(h):
    est = fl.FakeEstate(NOW)
    tr, rn, est = fl.mock_pair(est)
    ex = ConnectorExecutor(h.eng, live=True, transport=tr, runner=rn, now=NOW, run_id="LR-0000ffff")
    p = FORWARD["entra.disable_user"][1]
    cfg = _cfg(h, "graph")
    r = ex.read_state("account_reenabled", fl.USER, cfg, verb_id="entra.disable_user", params=p)
    assert r.ok and r.observed["counter_move"] is True              # still enabled: nothing was done yet
    est.users[fl.USER]["accountEnabled"] = False
    r = ex.read_state("account_reenabled", fl.USER, cfg, verb_id="entra.disable_user", params=p)
    assert r.ok and r.observed["counter_move"] is False
    assert ex.read_state("not_a_kind", fl.USER, cfg, verb_id="entra.disable_user", params=p).status == "refused"
    assert ex.read_state("block_missing", fl.USER, cfg, verb_id="entra.disable_user", params=p).status == "refused"
    assert tr.change_calls() == []


def test_connector_test_is_read_only(h):
    for kind in ("graph", "defender", "aws", "opnsense", "vpn", "webhook", "windows_firewall", "linux_firewall",
                 "ad"):
        tr, rn, est = fl.mock_pair(fl.FakeEstate(NOW))
        ex = ConnectorExecutor(h.eng, live=True, transport=tr, runner=rn, now=NOW, run_id="LR-00001111")
        r = ex.test(_cfg(h, kind))
        assert r.ok, (kind, r)
        assert fl.change_count(tr, rn) == 0 and est.change_log == []


# -------------------------------------------------------------------------------------- known answers ---
def test_sigv4_known_answer_vector():
    """AWS Signature Version 4 test suite, ``get-vanilla``."""
    hdrs = {"host": "example.amazonaws.com", "x-amz-date": "20150830T123600Z"}
    s = aws_iam.sign("GET", "https://example.amazonaws.com/", hdrs, b"", access_key_id="AKIDEXAMPLE",
                     secret="wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", amz_date="20150830T123600Z",
                     region="us-east-1", service="service")
    assert s["signature"] == "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    assert s["signed_headers"] == "host;x-amz-date"


def test_sigv4_signing_key_vector():
    """The documented signing-key derivation example (IAM, 20120215, us-east-1)."""
    k = aws_iam.signing_key("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20120215", "us-east-1", "iam")
    assert k.hex() == "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"


def test_nft_argv_uses_exactly_the_ssh_exec_options(tmp_path):
    from pathlib import Path
    from axoltek.patch import ssh_exec
    settings = {"host": "192.0.2.10", "user": "axoadmin", "host_key_type": "ssh-ed25519",
                "agent_public_key": str(tmp_path / "agent.pub")}
    ssh = str(tmp_path / "ssh.exe")
    kh = str(tmp_path / "kh")
    ours = linux_nft.build_argv(ssh, settings, kh, linux_nft.list_command())
    base = ssh_exec.build_argv(ssh, user="axoadmin", ip="192.0.2.10", known_hosts=Path(kh),
                               host_key_type="ssh-ed25519", command_id="os.kernel",
                               agent_public_key=Path(settings["agent_public_key"]))
    assert "-n" not in ours
    expected = [a for a in base if a != "-n"]
    assert ours[:-1] == expected[:-1]
    assert ours[-1] == "sudo -n /usr/sbin/nft list set inet axoltek axoltek_block"
    assert linux_nft.add_command("81.2.69.160", 60) == \
        "sudo -n /usr/sbin/nft add element inet axoltek axoltek_block { 81.2.69.160 timeout 60m }"
    with pytest.raises(Exception):
        linux_nft.add_command("81.2.69.160; rm -rf /", 60)
    with pytest.raises(ExecutorError):
        linux_nft.add_command("81.2.69.160", True)


def test_windows_firewall_group_differs_from_decoy_group():
    assert windows_firewall.GROUP == "Axoltek-ActiveDefence"
    assert windows_firewall.DECOY_GROUP == "Axoltek-AutoBlock"
    assert windows_firewall.GROUP != windows_firewall.DECOY_GROUP
    script = windows_firewall.block_script("AXO-AB-0000000A", "81.2.69.160", "Inbound", "in")
    assert "Axoltek-ActiveDefence" in script and "Axoltek-AutoBlock" not in script
    # the decoy carve-out keeps its own group
    import inspect
    assert "Axoltek-AutoBlock" in inspect.getsource(ex_mod) and "Axoltek-ActiveDefence" not in \
        inspect.getsource(ex_mod._winfw_block)


def test_openai_compat_names_pinned():
    from axoltek.alerting.connectors import http_pinned
    from axoltek.llm import openai_compat
    for name in http_pinned.OPENAI_COMPAT_NAMES:
        assert hasattr(openai_compat, name), name


def test_bundle_and_verb_table():
    assert BUNDLES["identity_kill_chain"] == ("entra.disable_user", "entra.revoke_sessions",
                                              "entra.remove_mfa_methods", "exchange.delete_inbox_rule")
    assert set(BLOCK_VERBS) == {"windows_firewall.block_ip", "linux_firewall.block_ip", "opnsense.block_ip"}
    for v, s in VERBS.items():
        assert s.tier == 3
        if s.reversible in ("yes", "partial"):
            assert s.rollback_verb in VERBS
        if v in BLOCK_VERBS or v == "network.isolate_host":
            assert s.requires_ttl


@pytest.mark.parametrize("verb", sorted(v for v, s in VERBS.items() if s.rollback_verb and s.reversible != "rollback"))
def test_rollback_params_validate(verb):
    kind, params = FORWARD[verb]
    clean = validate_params(verb, params)
    snap = "SNAP-0000abcd" if VERBS[verb].needs_snapshot else None
    rp = rollback_params(verb, clean, snap)
    validate_params(VERBS[verb].rollback_verb, rp)
    if VERBS[verb].needs_snapshot:
        with pytest.raises(ParamError):
            rollback_params(verb, clean, None)


def test_hash_helper_is_stable():
    assert hashlib.sha256(b"").hexdigest().startswith("e3b0c442")
