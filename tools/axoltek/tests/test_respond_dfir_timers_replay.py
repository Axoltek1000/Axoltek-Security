# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""IR-2 DFIR triage pack, IR-3 breach timers, D-7 benign telemetry replay."""

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from axoltek.distributed.chain_verify import verify_chain
from axoltek.replay import plan as rp
from axoltek.replay.__main__ import main as replay_main
from axoltek.response import breach_timers, dfir
from axoltek.response.__main__ import main as response_main

FIX = Path(__file__).parent / "fixtures" / "respond"
NOW = datetime(2026, 11, 18, 3, 0, tzinfo=timezone.utc)


def _scope():
    return json.loads((FIX / "scope.sample.json").read_text(encoding="utf-8"))


# --- IR-2 -------------------------------------------------------------------------------

def test_artifact_plan_is_volatile_first():
    rows = dfir.artifact_plan(["windows", "linux"])
    vols = [int(r["volatility"]) for r in rows]
    assert vols == sorted(vols)
    assert rows[0]["artifact"] == "Generic.Client.Info"
    names = {r["artifact"] for r in rows}
    assert "Windows.System.Pslist" in names and "Linux.Sys.Pslist" in names
    assert not any(r["os"] == "macos" for r in rows)
    assert {r["os"] for r in dfir.artifact_plan([])} >= {"windows", "linux", "macos"}


def test_retention_checks_never_assume_pass():
    checks = {c["id"]: c for c in dfir.assess_retention({})}
    assert {c["status"] for c in checks.values()} == {"not_assessed"}
    checks = {c["id"]: c for c in dfir.assess_retention({
        "siem": {"retention_days": 400, "immutable": False, "admins_separate": True},
        "dns": {"retention_days": 30}, "endpoint_forwarding": {"forwarded": True}, "time": {"ntp": True}})}
    assert checks["IR2-RET-SIEM"]["status"] == "pass"
    assert checks["IR2-IMM-SIEM"]["status"] == "fail"
    assert checks["IR2-RET-DNS"]["status"] == "fail"
    assert checks["IR2-IMM-ADMIN-SEP"]["status"] == "pass"
    assert checks["IR2-RET-EDR"]["status"] == "not_assessed"


def test_build_triage_pack_writes_outputs(tmp_path):
    pack = dfir.build_triage_pack(tmp_path, ["windows"], now=NOW)
    assert pack["collection_order"][0]["step"] == 1
    assert (tmp_path / "response" / "dfir-triage-pack.md").read_text(encoding="utf-8").startswith("# DFIR triage pack")
    lra = json.loads((tmp_path / "response" / "log-retention-assessment.json").read_text(encoding="utf-8"))
    assert all(set(c) >= {"id", "domain", "description", "status", "evidence"} for c in lra["checks"])


def test_custody_reuses_hash_chained_manifest(tmp_path):
    eng = tmp_path / "eng"
    (eng / "evidence" / "dfir").mkdir(parents=True)
    f = eng / "evidence" / "dfir" / "host1-collection.zip"
    f.write_bytes(b"triage bytes")
    ev1 = dfir.record_custody(eng, "evidence/dfir/host1-collection.zip", collected_by="Aroha Ngata",
                              received_by="Ben Lee", purpose="analysis", storage="IR vault", now=NOW)
    assert ev1["sha256"] == hashlib.sha256(b"triage bytes").hexdigest()
    dfir.record_custody(eng, "evidence/dfir/remote.zip", collected_by="Ben Lee", received_by="Cara Smith",
                        purpose="legal hold", storage="WORM bucket", sha256="a" * 64, now=NOW)
    manifest = eng / "evidence" / "evidence-manifest.jsonl"
    lines = [json.loads(x) for x in manifest.read_text(encoding="utf-8").splitlines()]
    assert [x["kind"] for x in lines] == ["dfir_custody", "dfir_custody"]
    assert lines[1]["prevEntrySha256"] == hashlib.sha256(manifest.read_text(encoding="utf-8").splitlines()[0].encode()).hexdigest()
    assert len((eng / "response" / "custody-log.jsonl").read_text(encoding="utf-8").splitlines()) == 2
    chain = verify_chain(manifest, engagement_root=eng, check_files=False)
    assert chain.intact and chain.entry_count == 2


@pytest.mark.parametrize("kw,msg", [
    ({"rel_path": "../outside.txt", "sha256": "a" * 64}, "inside"),
    ({"rel_path": "evidence/x.zip", "collected_by": "TODO", "sha256": "a" * 64}, "real"),
    ({"rel_path": "evidence/missing.zip"}, "does not exist"),
    ({"rel_path": "evidence/x.zip", "sha256": "XYZ"}, "64"),
])
def test_custody_refusals(tmp_path, kw, msg):
    args = {"collected_by": "Aroha Ngata", "received_by": "Ben Lee", "purpose": "p", "storage": "s"}
    rel = kw.pop("rel_path")
    args.update(kw)
    with pytest.raises(ValueError, match=msg):
        dfir.record_custody(tmp_path, rel, **args)


def test_response_cli_dfir_and_timers(tmp_path, capsys):
    assert response_main(["dfir", "--engagement", str(tmp_path), "--os", "linux"]) == 0
    assert json.loads(capsys.readouterr().out)["artifacts"] > 3
    facts = tmp_path / "facts.json"
    facts.write_text(json.dumps({"aware_at": "2026-11-17T00:00:00Z"}), encoding="utf-8")
    assert response_main(["timers", "--facts", str(facts), "--regimes", "gdpr"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["label"] == "verify with legal counsel"


# --- IR-3 -------------------------------------------------------------------------------

def test_gdpr_72h_and_au_30_days():
    aware = NOW - timedelta(hours=60)
    res = breach_timers.compute_timers({"aware_at": aware.isoformat(), "suspected_at": (NOW - timedelta(days=2)).isoformat()}, now=NOW)
    items = {(i["regime"], i["obligation"][:20]): i for i in res["items"]}
    gdpr = next(i for i in res["items"] if i["regime"] == "GDPR" and "supervisory" in i["obligation"])
    assert gdpr["due_by"] == "2026-11-18T15:00:00Z" and gdpr["status"] == "at_risk"
    au = next(i for i in res["items"] if "assessment" in i["obligation"])
    assert au["due_by"] == "2026-12-16T03:00:00Z" and au["status"] == "running"
    nz = next(i for i in res["items"] if i["regime"].startswith("NZ"))
    assert nz["due_by"] is None and nz["status"] == "no_fixed_deadline" and "72 h" in nz["guidance"]
    assert all(i["label"] == "verify with legal counsel" for i in res["items"])
    assert items


def test_overdue_and_done_states():
    res = breach_timers.compute_timers({"aware_at": "2026-11-10T00:00:00Z", "notified": {"au_assessment": True}}, now=NOW)
    gdpr = next(i for i in res["items"] if i["regime"] == "GDPR" and "supervisory" in i["obligation"])
    assert gdpr["status"] == "overdue" and gdpr["obligation"] in res["overdue"]
    au = next(i for i in res["items"] if "assessment" in i["obligation"])
    assert au["status"] == "done"


def test_timer_input_errors():
    res = breach_timers.compute_timers({"aware_at": "yesterday"}, regimes=["nz", "us"], now=NOW)
    assert res["items"] == [] and len(res["errors"]) == 2


def test_templates_exist_and_carry_legal_label():
    root = Path(dfir.__file__).resolve().parents[3] / "docs" / "templates"
    for name in ("au_ndb_breach_notification.md", "gdpr_breach_notification.md"):
        text = (root / name).read_text(encoding="utf-8")
        assert "Verify with legal counsel" in text


# --- D-7 --------------------------------------------------------------------------------

def test_replay_plan_all_actions(tmp_path):
    p = rp.build_plan(tmp_path, scope=_scope(), canary_fqdn="replay.corp.example.internal",
                      endpoint_url="https://app.corp.example.internal/health", caller_identity_calls=5,
                      interval_seconds=5, now=NOW)
    ids = [a["id"] for a in p["actions"]]
    assert ids == list(rp.ACTIONS)
    acct = p["actions"][0]
    assert acct["hard_expiry"] == "2026-11-18T04:00:00Z"
    create = acct["steps"][0]["command"]
    assert "-AccountExpires" in create and "Disable-LocalUser" in create and "Add-LocalGroupMember" not in create
    assert "AXO-REPLAY" in acct["label"] and acct["post_check"]
    assert "?axo_replay=" in p["actions"][2]["steps"][0]["command"]
    assert "sleep 5" in p["actions"][3]["steps"][0]["command"]
    assert (tmp_path / "replay" / f"replay-plan-{p['run_id']}.md").exists()
    res = json.loads((tmp_path / "replay" / "replay-results.json").read_text(encoding="utf-8"))
    assert res["runs"][p["run_id"]]["actions"]["test_account"]["cleanup_verified"] is None


def test_replay_ad_variant():
    p = rp.build_plan("unused", scope=_scope(), actions=["test_account"], directory="ad", now=NOW, write=False)
    assert "New-ADUser" in p["actions"][0]["steps"][0]["command"]
    assert "-Enabled $false" in p["actions"][0]["steps"][0]["command"]


@pytest.mark.parametrize("kw,msg", [
    ({"actions": ["dns_canary"], "canary_fqdn": "webhook.site"}, "org-owned"),
    ({"actions": ["owned_endpoint"], "endpoint_url": "https://example.com/"}, "https URL"),
    ({"actions": ["owned_endpoint"], "endpoint_url": "http://app.corp.example.internal/"}, "https URL"),
    ({"actions": ["caller_identity"], "caller_identity_calls": 500}, "rate cap"),
    ({"actions": ["caller_identity"], "interval_seconds": 0}, "rate cap"),
    ({"actions": ["caller_identity"], "aws_profile": "x; rm"}, "profile"),
    ({"actions": ["test_account"], "ttl_minutes": 600}, "ttl"),
    ({"actions": ["exploit"]}, "unknown"),
    ({"actions": ["test_account"], "directory": "ldap"}, "directory"),
])
def test_replay_refusals(kw, msg):
    with pytest.raises(rp.ReplayError, match=msg):
        rp.build_plan("unused", scope=_scope(), now=NOW, write=False, **kw)


def test_replay_alert_recording_and_cleanup(tmp_path):
    p = rp.build_plan(tmp_path, scope=_scope(), actions=["test_account", "dns_canary"],
                      canary_fqdn="replay.corp.example.internal", now=NOW)
    run = p["run_id"]
    rec = rp.record_alert(tmp_path, run, "test_account", recorded_by="Cara Smith (SOC)", alert_id="SENT-4471", now=NOW)
    assert rec["alert_id"] == "SENT-4471"
    rec2 = rp.record_alert(tmp_path, run, "dns_canary", recorded_by="Cara Smith (SOC)", no_alert=True, now=NOW)
    assert rec2["no_alert"] is True
    with pytest.raises(rp.ReplayError):
        rp.record_alert(tmp_path, run, "dns_canary", recorded_by="Cara Smith", alert_id="X1", no_alert=True)
    with pytest.raises(rp.ReplayError):
        rp.record_alert(tmp_path, run, "owned_endpoint", recorded_by="Cara Smith", alert_id="X1")
    with pytest.raises(rp.ReplayError):
        rp.record_alert(tmp_path, run, "dns_canary", recorded_by="TODO", alert_id="X1")
    # overdue before cleanup verified
    assert rp.overdue(tmp_path, now=NOW + timedelta(hours=2))
    assert rp.overdue(tmp_path, now=NOW + timedelta(minutes=10)) == []
    with pytest.raises(rp.ReplayError, match="still exist"):
        rp.verify_cleanup(tmp_path, run, post_check_output="STILL EXISTS", verified_by="Cara Smith")
    assert rp.verify_cleanup(tmp_path, run, post_check_output="NOT FOUND", verified_by="Cara Smith")["cleanup_verified"] is True
    assert rp.overdue(tmp_path, now=NOW + timedelta(hours=2)) == []


def test_replay_cli(tmp_path, capsys):
    eng = tmp_path / "eng"
    (eng / "replay").mkdir(parents=True)
    (eng / "scope.json").write_text(json.dumps(_scope()), encoding="utf-8")
    (eng / "replay" / "replay-config.json").write_text(json.dumps({"canaryFqdn": "replay.corp.example.internal"}), encoding="utf-8")
    assert replay_main(["--engagement", str(eng), "plan"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["actions"] == ["test_account", "dns_canary"]
    (eng / "replay" / "replay-config.json").write_text(json.dumps({"canaryFqdn": "evil.example.org"}), encoding="utf-8")
    assert replay_main(["--engagement", str(eng), "plan"]) == 3
    assert json.loads(capsys.readouterr().out)["refused"] is True
