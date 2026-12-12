# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 1 completeness gaps: regression tests.

Synthetic engagements only (RFC 5737 / RFC 1918 addresses, example names). Probes and the SafeScan runner
are fakes, ownership is a fake; nothing touches the operating system or the network.
"""

import json

from axoltek.intel.cisa_kev import CisaKevCatalog
from axoltek.swarm.blackboard import load_records
from axoltek.swarm.executors import Executors
from axoltek.swarm.orchestrator import Conductor, RunConfig
from _scope_fixture import valid_scope  # noqa: E402

KEV = {"vulnerabilities": [{"cveID": "CVE-2099-0001", "vendorProject": "Example", "product": "Thing"}]}
OPEN_WINDOW = {"start": "2000-01-01T00:00:00Z", "end": "2099-12-31T23:59:59Z"}


def make_eng(tmp_path, hosts=None, findings=None, name="eng"):
    e = tmp_path / name
    (e / "assets").mkdir(parents=True)
    (e / "scope.json").write_text(json.dumps(valid_scope({
        "engagementId": "ENG-EXAMPLE", "inScopeCidrs": ["192.0.2.0/24"], "inScopeHosts": [],
        "window": OPEN_WINDOW, "outOfScope": []})), encoding="utf-8")
    hosts = hosts if hosts is not None else [
        {"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [443, 23, 80]},
        {"ip": "192.0.2.20", "hostname": "files01.example.org", "ports": [445, 389]},
    ]
    (e / "assets" / "inventory.json").write_text(json.dumps({"hosts": hosts}), encoding="utf-8")
    if findings:
        (e / "findings").mkdir()
        for i, (asset, cve) in enumerate(findings):
            (e / "findings" / f"F-{i}.md").write_text(f"title: Example flaw\ncve: {cve}\nasset: {asset}\n",
                                                      encoding="utf-8")
    return e


class FakeProbe:
    def __init__(self, tls="TLSv1.3", on_call=None):
        self.tls, self.on_call = tls, on_call
        self.calls = []

    def __call__(self, pinned_ip, port, probe_type, payload, hostname, timeout_s):
        self.calls.append((pinned_ip, port, probe_type))
        if self.on_call:
            self.on_call(self)
        meta = {"version": self.tls} if probe_type == "TLS-Cert" else {}
        return {"ok": True, "status": "OK", "target": pinned_ip, "pinned_ip": pinned_ip, "port": port,
                "probe_type": probe_type, "banner": "example service", "metadata": meta}


def fake_safescan(argv, stdin, timeout, should_stop):
    return 0, "Nmap done: 1 IP address", ""


def conductor(e, tmp_path, probe=None, cfg=None):
    ex = Executors(probe_fn=probe or FakeProbe(), safescan_run=fake_safescan)
    return Conductor(e, cfg or RunConfig(), executors=ex, kev_catalog=CisaKevCatalog.from_dict(KEV),
                     cache_dir=tmp_path / "cache", ownership_check=lambda ip: True)


def _forge_decisions(e):
    """A hand-edited AI decision log: the second entry no longer links to the first."""
    p = e / "ai-decisions.jsonl"
    lines = [json.dumps({"hypothesis_id": "H-1", "prev_entry_sha256": ""}),
             json.dumps({"hypothesis_id": "H-2", "prev_entry_sha256": "0" * 64})]
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------- 1. AI decision log chain ------
def test_tampered_ai_decision_log_refuses_the_run(tmp_path):
    e = make_eng(tmp_path)
    _forge_decisions(e)
    c = conductor(e, tmp_path)
    assert c.run() == 5 and c.stop_reason == "chain_broken"
    assert c.executors.calls == []
    status = json.loads((e / "swarm" / "status.json").read_text())
    summary = json.loads((e / "swarm" / "summary.json").read_text())
    assert status["state"] == "error" and status["stop_reason"] == "chain_broken"
    assert summary["exit_code"] == 5 and summary["decisions_chain"]["ok"] is False


def test_ai_decision_log_changed_during_the_run_halts_at_the_next_cycle(tmp_path):
    e = make_eng(tmp_path)
    tampered = {"done": False}

    def tamper(_probe):
        if not tampered["done"]:
            tampered["done"] = True
            p = e / "ai-decisions.jsonl"
            old = p.read_text(encoding="utf-8") if p.exists() else ""
            p.write_text(json.dumps({"hypothesis_id": "FORGED", "prev_entry_sha256": "f" * 64}) + "\n" + old,
                         encoding="utf-8")

    c = conductor(e, tmp_path, probe=FakeProbe(on_call=tamper))
    assert c.run() == 5 and c.stop_reason == "chain_broken"
    assert tampered["done"]
    recs = load_records(e)[0]
    # nothing was written after the damage was seen: no "run finished" line, no timeline
    assert not any((r.get("data") or {}).get("stop_reason") for r in recs if r.get("kind") == "run")
    assert not (e / "swarm" / "timeline.json").exists()


def test_intact_or_absent_ai_decision_log_is_fine(tmp_path):
    e = make_eng(tmp_path)
    c = conductor(e, tmp_path)
    assert c.run() == 0
    summary = json.loads((e / "swarm" / "summary.json").read_text())
    assert summary["decisions_chain"]["reason"] in ("ok", "missing")


# ---------------------------------------------------------------- 2. audit pack / 3. status strip ------
def test_audit_pack_contains_chains_redacted_transcripts_and_verification(tmp_path):
    import hashlib
    import io
    import zipfile

    from axoltek.swarm.audit_pack import build_audit_pack
    from axoltek.swarm.fixtures import make_demo_run
    e = tmp_path / "eng-pack"
    assert make_demo_run(e, "basic")["ok"]
    secret_line = json.dumps({"hypothesis_id": "H-1", "prev_entry_sha256": "",
                              "rationale": "service answered with password=Hunter2Example token: abcdefghijklmnop"})
    (e / "ai-decisions.jsonl").write_text(secret_line + "\n", encoding="utf-8")
    before = sorted(str(p.relative_to(e)) for p in e.rglob("*"))
    body, code = build_audit_pack(e)
    assert code == "ok" and body
    assert sorted(str(p.relative_to(e)) for p in e.rglob("*")) == before        # nothing written into the folder
    z = zipfile.ZipFile(io.BytesIO(body))
    names = set(z.namelist())
    assert {"README.txt", "chains/blackboard.jsonl", "chains/ai-decisions.jsonl", "transcripts/activity.txt",
            "transcripts/ai-decisions-redacted.jsonl", "evidence/evidence-manifest.jsonl", "swarm/summary.json",
            "verification.json"} <= names
    assert z.read("chains/blackboard.jsonl") == (e / "swarm" / "blackboard.jsonl").read_bytes()
    assert z.read("chains/ai-decisions.jsonl") == (e / "ai-decisions.jsonl").read_bytes()
    red = z.read("transcripts/ai-decisions-redacted.jsonl").decode("utf-8")
    assert "Hunter2Example" not in red and "abcdefghijklmnop" not in red and "[hidden]" in red
    ver = json.loads(z.read("verification.json"))
    assert ver["blackboard"]["ok"] is True and ver["ai_decisions"]["ok"] is True
    for name, sha in ver["files"].items():
        assert hashlib.sha256(z.read(name)).hexdigest() == sha, name
    assert "swarm.msg." in z.read("transcripts/activity.txt").decode("utf-8")


def test_audit_pack_reports_a_damaged_chain_and_refuses_an_empty_engagement(tmp_path):
    import io
    import zipfile

    from axoltek.swarm.audit_pack import build_audit_pack
    from axoltek.swarm.fixtures import make_demo_run
    empty = tmp_path / "eng-empty"
    empty.mkdir()
    assert build_audit_pack(empty) == (None, "nothing")
    assert build_audit_pack(tmp_path / "missing") == (None, "bad_engagement")
    e = tmp_path / "eng-broken"
    assert make_demo_run(e, "broken_chain")["ok"]
    _forge_decisions(e)
    body, code = build_audit_pack(e)
    ver = json.loads(zipfile.ZipFile(io.BytesIO(body)).read("verification.json"))
    assert code == "ok" and ver["blackboard"]["ok"] is False and ver["ai_decisions"]["ok"] is False


def test_policy_state_none_valid_and_invalid(tmp_path):
    from datetime import datetime, timedelta, timezone

    from axoltek.swarm.views import get_audit, policy_state
    from axoltek.trust.keys import export_public_key_pem, generate_keypair
    from axoltek.trust.policy import Tier2Policy, sign_tier2_policy
    e = tmp_path / "eng-pol"
    e.mkdir()
    assert policy_state(e) == {"state": "none", "expires_at": None}
    priv, pub = generate_keypair()
    (e / "operator.pub").write_bytes(export_public_key_pem(pub))
    exp = (datetime.now(timezone.utc) + timedelta(days=7)).replace(microsecond=0)
    pol = Tier2Policy(issued_at=datetime.now(timezone.utc).isoformat(), expires_at=exp.isoformat(),
                      operator="Pat Example", allowed_action_classes=["CATALOGUE-T2-COMMAND"],
                      per_class_limits={"CATALOGUE-T2-COMMAND": 1}, allowed_targets=["192.0.2.10"])
    doc = sign_tier2_policy(pol, priv).to_dict()
    (e / "t2-policy.json").write_text(json.dumps(doc), encoding="utf-8")
    st = policy_state(e)
    assert st["state"] == "valid" and st["expires_at"] == exp.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert get_audit(e)["policy"]["state"] == "valid"
    doc["allowed_targets"] = ["192.0.2.0/24"]                      # changed after signing
    (e / "t2-policy.json").write_text(json.dumps(doc), encoding="utf-8")
    assert policy_state(e)["state"] == "invalid"
    (e / "operator.pub").unlink()
    assert policy_state(e)["state"] == "invalid"


class _Resp:
    def __init__(self):
        self.status, self.headers, self.body, self.json, self.code = None, {}, b"", None, None


def _gui_get(g, path):
    import io
    from unittest.mock import MagicMock
    h = g.OrchestratorHandler.__new__(g.OrchestratorHandler)
    r = _Resp()

    def send_json(data, code=200):
        r.json, r.code = data, code
    h.send_json = send_json
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    h.send_response = lambda code: setattr(r, "status", code)
    h.send_header = lambda k, v: r.headers.__setitem__(k, v)
    h.end_headers = lambda: None
    h.wfile = io.BytesIO()
    h.headers = {}
    h.path = path
    h.do_GET()
    r.body = h.wfile.getvalue()
    return r


def test_gui_audit_pack_download_and_errors(tmp_path, monkeypatch):
    import io
    import zipfile

    import gui_server as g
    from axoltek.swarm.fixtures import make_demo_run
    d = tmp_path / "eng-gui"
    monkeypatch.setattr(g, "resolve_eng_dir", lambda raw, allow_examples=False: str(d))
    monkeypatch.setattr(g, "append_log", lambda *a, **k: None)
    d.mkdir()
    r = _gui_get(g, "/api/swarm/audit-pack?eng=./engagement")
    assert r.code == 404 and r.json["error_key"] == "dfc.export_nothing"
    assert make_demo_run(d, "basic")["ok"]
    r = _gui_get(g, "/api/swarm/audit-pack?eng=./engagement")
    assert r.status == 200 and r.headers["Content-Type"] == "application/zip"
    assert r.headers["Content-Disposition"].startswith('attachment; filename="axoltek-audit-pack-eng-gui-')
    assert "verification.json" in zipfile.ZipFile(io.BytesIO(r.body)).namelist()
    au = _gui_get(g, "/api/swarm/audit?eng=./engagement").json
    assert au["policy"]["state"] == "none" and au["blackboard"]["state"] in ("intact", "none")
    monkeypatch.setattr(g, "swarm_module", lambda name: None)
    r = _gui_get(g, "/api/swarm/audit-pack?eng=./engagement")
    assert r.code == 503 and r.json["error_key"] == "dfc.unavailable"


def test_console_markup_has_strip_pills_and_export_button():
    from pathlib import Path
    src = (Path(__file__).resolve().parents[2] / "gui_server.py").read_text(encoding="utf-8")
    for needle in ('id="dfc-pill-audit"', 'id="dfc-pill-policy"', 'id="dfc-audit-export"', 'data-help="dfc_export"',
                   "function dfcRenderStrip", "async function dfcExportPack", '"/api/swarm/audit-pack": swarm_get_audit_pack'):
        assert needle in src, needle

# ---------------------------------------------------------------- 4. Hardener uses shared code ------
def _hctx(tmp_path, hosts, never=()):
    from types import SimpleNamespace
    e = tmp_path / "heng"
    e.mkdir()
    return SimpleNamespace(eng=e, hosts={h["ip"]: h for h in hosts}, plans=[],
                           never_touch=lambda ip: ip in never)


def test_hardener_plan_ticket_and_export_come_from_the_catalogue_and_ticket_code(tmp_path):
    from axoltek.swarm import roles
    from axoltek.swarm.roles import Intent
    ctx = _hctx(tmp_path, [{"ip": "192.0.2.40", "hostname": "srv01.example.org", "os": "Windows Server 2022"}])
    smb = Intent("HARDEN-PLAN-FILE", "hardener", asset="192.0.2.40", subject="issue|x|445",
                 params={"kind": "issue", "action_id": "PROBE-SMB-NEGOTIATE", "port": 445, "detail": "smb-signing"})
    res = roles.run_plan(ctx, smb)
    assert res.result == "written" and res.data["entry_id"] == "win-smb-signing-audit"   # audit stage first
    plan = (ctx.eng / res.data["file"]).read_text(encoding="utf-8")
    assert "REVIEW-BEFORE-RUN" in plan and "Catalogue entry: win-smb-signing-audit" in plan
    assert "Command (argv, no shell):" in plan and "nothing on the device was changed" in plan
    kev = Intent("HARDEN-TICKET-FILE", "hardener", asset="192.0.2.40", subject="kev|CVE-2099-0001",
                 params={"cve": "CVE-2099-0001", "kind": "kev"})
    tres = roles.run_ticket(ctx, kev)
    t = json.loads((ctx.eng / tres.data["file"]).read_text(encoding="utf-8"))
    assert t["review_banner"] == "REVIEW-BEFORE-RUN" and t["change_type"] == "emergency" and t["kev"] is True
    assert t["catalogue_entry"] is None and t["argv_sha256"] is None     # no matching entry: guidance only
    assert {"rollback_plan", "due_by", "technical_approver", "change_approver"} <= set(t)
    roles.run_plan(ctx, Intent("HARDEN-PLAN-FILE", "hardener", asset="192.0.2.40", subject="kev|CVE-2099-0001",
                               params={"cve": "CVE-2099-0001", "kind": "kev"}))
    ex = roles.run_export(ctx, Intent("HARDEN-EXPORT-FILE", "hardener", subject="plans-2"))
    names = {f.rsplit("/", 1)[-1] for f in ex.data["files"]}
    assert {"fix-list.csv", "tickets-jira.csv", "tickets-servicenow.csv", "tickets-thehive.csv",
            "tickets-jira.json", "review-playbook.yml"} <= names
    jira = (ctx.eng / "swarm" / "exports" / "tickets-jira.csv").read_text(encoding="utf-8")
    assert "REVIEW-BEFORE-RUN" in jira and "CVE-2099-0001" in jira
    book = (ctx.eng / "swarm" / "exports" / "review-playbook.yml").read_text(encoding="utf-8")
    assert "axoltek_review_ack" in book                 # the shared exporter's refuse-until-reviewed gate


def test_hardener_never_touch_device_gets_a_tier3_ticket(tmp_path):
    from axoltek.swarm import roles
    from axoltek.swarm.roles import Intent
    ctx = _hctx(tmp_path, [{"ip": "192.0.2.30", "hostname": "dc01.example.org"}], never={"192.0.2.30"})
    res = roles.run_ticket(ctx, Intent("HARDEN-TICKET-FILE", "hardener", asset="192.0.2.30",
                                       subject="kev|CVE-2099-0001", params={"cve": "CVE-2099-0001", "kind": "kev"}))
    t = json.loads((ctx.eng / res.data["file"]).read_text(encoding="utf-8"))
    assert t["tier"] == 3 and "ciso_approver" in t


def test_tempo_detection_file_is_valid_sigma_that_fires(tmp_path):
    from datetime import datetime, timedelta, timezone
    from axoltek.detections import yamlish
    from axoltek.detections.agentic_pack import validate_rule
    from axoltek.detections.matcher import evaluate_correlation
    from axoltek.swarm import roles
    from axoltek.swarm.roles import Intent
    ctx = _hctx(tmp_path, [])
    res = roles.run_detection(ctx, Intent("DETECTION-RULE-FILE", "hardener", subject="tempo|svc",
                                          params={"identity": "svc-backup@example.org", "score": 80}))
    assert res.result == "written"
    docs = yamlish.load_all((ctx.eng / res.data["file"]).read_text(encoding="utf-8"))
    base, corr = docs
    assert base["logsource"] and base["detection"]["condition"] == "selection"
    assert corr["correlation"]["type"] == "event_count" and corr["correlation"]["rules"] == [base["name"]]
    for d in docs:
        assert validate_rule(d) == [], validate_rule(d)
    t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    fast = [{"identity": "svc-backup@example.org", "timestamp": (t0 + timedelta(seconds=i)).isoformat()}
            for i in range(35)]
    slow = [{"identity": "svc-backup@example.org", "timestamp": (t0 + timedelta(minutes=5 * i)).isoformat()}
            for i in range(35)]
    other = [dict(ev, identity="someone@example.org") for ev in fast]
    rules = {base["name"]: base}
    assert evaluate_correlation(corr, rules, fast)
    assert not evaluate_correlation(corr, rules, slow)
    assert not evaluate_correlation(corr, rules, other)
    assert roles.run_detection(ctx, Intent("DETECTION-RULE-FILE", "hardener", params={"identity": ""})).result \
        == "refused"
