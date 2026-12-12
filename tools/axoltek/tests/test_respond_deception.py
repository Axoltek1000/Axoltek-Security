# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""DC-1 honeytoken lifecycle: plans, public-location refusal, Tier-3 gate, verify, expiry, retirement."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from axoltek.deception import register as reg
from axoltek.deception import tokens
from axoltek.deception.__main__ import main as deception_main

FIX = Path(__file__).parent / "fixtures" / "respond"
NOW = datetime(2026, 11, 18, 3, 0, tzinfo=timezone.utc)
OWNER, APPROVER, ROUTE = "Aroha Ngata (Identity)", "Ben Lee (CISO)", "Sentinel rule AXO-HONEY to SOC on-call"


def _scope():
    return json.loads((FIX / "scope.sample.json").read_text(encoding="utf-8"))


def _eng(tmp_path, approvals=None):
    eng = tmp_path / "eng"
    eng.mkdir()
    (eng / "scope.json").write_text(json.dumps(_scope()), encoding="utf-8")
    if approvals is not None:
        (eng / "approvals.json").write_text(json.dumps({"tasks": approvals}), encoding="utf-8")
    return eng


def _t3(task, **kw):
    a = {"taskId": task, "tier": 3, "status": "APPROVED", "approvedBy": OWNER, "cisoSignoffBy": APPROVER,
         "approvedAt": (NOW - timedelta(hours=1)).isoformat(), "expiresAt": (NOW + timedelta(hours=2)).isoformat()}
    a.update(kw)
    return a


def _plan(eng, ttype="honey_spn", params=None, **kw):
    params = params if params is not None else {"sam": "svc_sqlrpt7", "spn": "MSSQLSvc/sqlrpt7.corp.example.internal:1433"}
    return reg.plan_token(eng, ttype, params, owner=kw.pop("owner", OWNER), approver=kw.pop("approver", APPROVER),
                          alert_route=kw.pop("alert_route", ROUTE), now=kw.pop("now", NOW), **kw)


# --- plan generators -----------------------------------------------------------------

def test_honey_spn_plan_safety_properties():
    plan = tokens.generate_plan("honey_spn", "DC-ABCD1234", {"sam": "svc_sqlrpt7", "spn": "MSSQLSvc/h.corp.example.internal:1433"}, "2027-02-16")
    deploy = "\n".join(s["command"] for s in plan["deploy"])
    assert "RandomNumberGenerator" in deploy and "byte[] 72" in deploy  # 96-char random password at run time
    assert "-AccountExpirationDate" in deploy and "2027-02-16" in deploy
    assert "-LogonWorkstations" in deploy and "Add-ADGroupMember" not in deploy
    assert "ConvertTo-SecureString" in deploy and "Write-Host $axoPw" not in deploy
    assert any("Deny log on" in s for s in plan["safety"])
    assert plan["counter_ids"] == ["C08"]
    assert any("4769" in s["command"] for s in plan["monitor"])


def test_canary_cloud_key_aws_zero_permissions():
    plan = tokens.generate_plan("canary_cloud_key", "DC-ABCD1234", {"provider": "aws"}, "2027-02-16")
    cmds = "\n".join(s["command"] for s in plan["deploy"])
    assert "AWSDenyAll" in cmds
    assert "attach-user-policy" not in cmds and "add-user-to-group" not in cmds
    assert all(s["shell"] == "aws-cli" for s in plan["verify"])
    assert plan["retire_verify"][0]["purpose"].startswith("Expect NoSuchEntity")


@pytest.mark.parametrize("provider", ["azure", "gcp"])
def test_canary_cloud_key_other_providers(provider):
    params = {"provider": provider, "project": "corp-sec-canary"} if provider == "gcp" else {"provider": provider}
    plan = tokens.generate_plan("canary_cloud_key", "DC-ABCD1234", params, "2027-02-16")
    text = json.dumps(plan)
    assert "role assignment create" not in text and "add-iam-policy-binding" not in text


@pytest.mark.parametrize("ttype,params", [
    ("honey_spn", {"sam": "svc'; Remove-ADUser x", "spn": "MSSQLSvc/h:1433"}),
    ("honey_spn", {"sam": "svc_ok", "spn": "bad spn with space"}),
    ("decoy_tier0_account", {"sam": "a"}),
    ("canary_db_row", {"table": "users; DROP TABLE x", "column": "email"}),
    ("canary_file", {"path": "C:\\share\\x'; calc"}),
    ("canary_file", {"path": "/srv/../etc/passwd"}),
    ("decoy_url", {"base_url": "ftp://x", "param": "qabc", "value": "A" * 20}),
    ("canary_cloud_key", {"provider": "oracle"}),
    ("canary_cloud_key", {"provider": "aws", "name": "Bad Name!"}),
])
def test_generators_reject_unsafe_params(ttype, params):
    with pytest.raises(tokens.PlanError):
        tokens.generate_plan(ttype, "DC-ABCD1234", params, "2027-02-16")


@pytest.mark.parametrize("loc", [
    "https://github.com/acme/decoy-repo",
    "git@github.com:acme/decoy.git",
    "https://gist.github.com/abc",
    "https://pastebin.com/raw/x",
    "https://huggingface.co/acme/model",
    "https://intranet.corp.example.internal/public/keys.txt",
])
def test_public_locations_are_refused(loc):
    assert tokens.refuse_public_location(loc)


def test_repo_path_and_public_git_worktree_refused(tmp_path):
    repo_file = Path(tokens.__file__).resolve().parents[3] / "README.md"
    assert "Axoltek repository" in tokens.refuse_public_location(str(repo_file))
    wt = tmp_path / "decoy"
    (wt / ".git").mkdir(parents=True)
    (wt / ".git" / "config").write_text('[remote "origin"]\n\turl = https://gitlab.com/acme/decoy.git\n', encoding="utf-8")
    assert "gitlab.com" in tokens.refuse_public_location(str(wt / "keys.env"))
    assert tokens.refuse_public_location(str(tmp_path / "private" / "keys.env")) is None
    assert tokens.refuse_public_location("\\\\fs01.corp.example.internal\\it$\\creds.txt") is None


def test_markdown_render_contains_all_sections(tmp_path):
    eng = _eng(tmp_path)
    e = _plan(eng)
    md = (eng / "deception" / "plans" / f"{e['id']}.md").read_text(encoding="utf-8")
    for h in ("## Deploy", "## Monitor", "## Verify (post-deploy)", "## Retire", "## Verify retirement", "Expires:"):
        assert h in md


# --- register lifecycle --------------------------------------------------------------------

def test_plan_writes_register_with_required_fields(tmp_path):
    eng = _eng(tmp_path)
    e = _plan(eng)
    data = json.loads((eng / "deception" / "deception-register.json").read_text(encoding="utf-8"))
    entry = data["entries"][0]
    for k in ("owner", "approver", "created", "expires", "alert_route", "status"):
        assert entry[k]
    assert entry["status"] == "planned" and entry["id"] == e["id"]
    assert entry["expires"] == (NOW + timedelta(days=90)).strftime("%Y-%m-%d")
    assert "_plan" not in entry
    assert "password" not in json.dumps(data).lower() or "random" in json.dumps(data).lower()


@pytest.mark.parametrize("kw,msg", [
    ({"owner": "TODO"}, "owner"),
    ({"approver": ""}, "approver"),
    ({"approver": OWNER}, "different people"),
    ({"alert_route": "TBD"}, "alert_route"),
    ({"lifetime_days": 365}, "hard cap"),
    ({"lifetime_days": 0}, "positive"),
    ({"location": "https://github.com/acme/x"}, "public"),
])
def test_plan_refusals(tmp_path, kw, msg):
    eng = _eng(tmp_path)
    with pytest.raises(reg.DeceptionError, match=msg):
        _plan(eng, **kw)
    assert not (eng / "deception" / "deception-register.json").exists()


def test_deploy_requires_tier3(tmp_path):
    eng = _eng(tmp_path, approvals=[])
    e = _plan(eng)
    with pytest.raises(reg.DeceptionError, match="Tier-3 gate"):
        reg.mark_deployed(eng, e["id"], deployed_by=OWNER, now=NOW)
    scope = _scope()
    scope["tier3Governance"]["enabled"] = False
    with pytest.raises(reg.DeceptionError, match="tier3Governance.enabled"):
        reg.mark_deployed(eng, e["id"], deployed_by=OWNER, scope=scope, approvals=[_t3("T3-IAM-CANARY-01")], now=NOW)
    with pytest.raises(reg.DeceptionError, match="different people"):
        reg.mark_deployed(eng, e["id"], deployed_by=OWNER, approvals=[_t3("T3-IAM-CANARY-01", cisoSignoffBy=OWNER)], now=NOW)
    out = reg.mark_deployed(eng, e["id"], deployed_by=OWNER, approvals=[_t3("T3-IAM-CANARY-01")], now=NOW)
    assert out["status"] == "deployed" and out["deployed_task"] == "T3-IAM-CANARY-01"


def test_verify_pass_and_fail(tmp_path):
    eng = _eng(tmp_path, approvals=[_t3("T3-IAM-CANARY-01")])
    e = _plan(eng)
    with pytest.raises(reg.DeceptionError, match="deploy it"):
        reg.verify_token(eng, e["id"], {}, verified_by=OWNER, now=NOW)
    reg.mark_deployed(eng, e["id"], deployed_by=OWNER, now=NOW)
    bad = reg.verify_token(eng, e["id"], {"memberOf": ["CN=Domain Admins,DC=corp"], "servicePrincipalNames": []},
                           verified_by=OWNER, now=NOW)
    assert bad["status"] == "verification_failed"
    assert any("group memberships" in f for f in bad["verification"]["failures"])
    good = reg.verify_token(eng, e["id"], {"memberOf": [], "servicePrincipalNames": ["MSSQLSvc/sqlrpt7.corp.example.internal:1433"],
                                           "accountExpirationDate": "2027-02-16", "logonWorkstations": "AXO-NOLOGON-X"},
                            verified_by=OWNER, now=NOW)
    assert good["status"] == "verified"


def test_cloud_key_verification_requires_zero_permissions(tmp_path):
    eng = _eng(tmp_path, approvals=[_t3("T3-CLOUD-CANARY-01")])
    e = _plan(eng, "canary_cloud_key", {"provider": "aws"})
    reg.mark_deployed(eng, e["id"], deployed_by=OWNER, now=NOW)
    out = reg.verify_token(eng, e["id"], {"attachedPolicies": ["arn:aws:iam::aws:policy/ReadOnlyAccess"], "inlinePolicies": [],
                                          "groups": [], "permissionsBoundary": "arn:aws:iam::aws:policy/AWSDenyAll"},
                           verified_by=OWNER, now=NOW)
    assert out["status"] == "verification_failed"
    ok = reg.verify_token(eng, e["id"], {"attachedPolicies": [], "inlinePolicies": [], "groups": [],
                                         "permissionsBoundary": "arn:aws:iam::aws:policy/AWSDenyAll"}, verified_by=OWNER, now=NOW)
    assert ok["status"] == "verified"


def test_expiry_is_enforced_in_code(tmp_path):
    eng = _eng(tmp_path, approvals=[_t3("T3-IAM-CANARY-01", approvedAt=(NOW + timedelta(days=99, hours=-1)).isoformat(),
                                        expiresAt=(NOW + timedelta(days=99, hours=2)).isoformat())])
    e = _plan(eng, lifetime_days=10)
    later = NOW + timedelta(days=11)
    sw = reg.sweep(eng, now=later)
    assert sw["expired"] == [e["id"]] and "RETIRE IT NOW" in sw["warnings"][0]
    data = reg.load_register(eng)
    assert data["entries"][0]["status"] == "expired"
    with pytest.raises(reg.DeceptionError, match="expired"):
        reg.mark_deployed(eng, e["id"], deployed_by=OWNER, now=later)
    with pytest.raises(reg.DeceptionError, match="EXPIRED"):
        reg.verify_token(eng, e["id"], {"memberOf": []}, verified_by=OWNER, now=later)


def test_expiring_soon_warning(tmp_path):
    eng = _eng(tmp_path)
    e = _plan(eng, lifetime_days=10)
    sw = reg.sweep(eng, now=NOW + timedelta(days=5))
    assert sw["expiring_soon"] == [e["id"]] and not sw["expired"]


def test_retire_requires_post_check_evidence(tmp_path):
    eng = _eng(tmp_path)
    e = _plan(eng)
    with pytest.raises(reg.DeceptionError, match="request retirement first"):
        reg.confirm_retired(eng, e["id"], {"exists": False}, confirmed_by=OWNER, now=NOW)
    r = reg.retire_token(eng, e["id"], requested_by=OWNER, now=NOW)
    assert r["status"] == "retire_pending"
    assert r["retirement"]["steps"] and r["retirement"]["post_check"]
    assert "Remove-ADUser" in r["retirement"]["steps"][0]["command"]
    with pytest.raises(reg.DeceptionError, match="does not prove"):
        reg.confirm_retired(eng, e["id"], {"exists": True}, confirmed_by=OWNER, now=NOW)
    with pytest.raises(reg.DeceptionError, match="does not prove"):
        reg.confirm_retired(eng, e["id"], {}, confirmed_by=OWNER, now=NOW)
    done = reg.confirm_retired(eng, e["id"], {"exists": False, "checked_with": "Get-ADUser", "output": "NOT FOUND"},
                               confirmed_by=OWNER, now=NOW)
    assert done["status"] == "retired" and done["retirement"]["confirmed"] is True
    assert reg.sweep(eng, now=NOW + timedelta(days=400))["expired"] == []  # retired entries are not flagged
    with pytest.raises(reg.DeceptionError, match="already retired"):
        reg.retire_token(eng, e["id"], requested_by=OWNER, now=NOW)


def test_engagement_canary_is_random_per_engagement_and_stable(tmp_path):
    a = tmp_path / "a"
    b = tmp_path / "b"
    ca1 = reg.engagement_canary(a)
    ca2 = reg.engagement_canary(a)
    cb = reg.engagement_canary(b)
    assert ca1 == ca2 and ca1 != cb
    assert ca1["param"] != "purple_team_canary" and len(ca1["value"]) >= 24
    assert reg.engagement_canary(tmp_path / "c", create=False) is None


def test_task_hook_plans_once_and_flags_expired(tmp_path):
    eng = _eng(tmp_path, approvals=[_t3("T3-APPSEC-CANARY-01")])
    h1 = reg.task_hook(eng, "T3-APPSEC-CANARY-01", now=NOW)
    assert h1["type"] == "decoy_url" and h1["planned_now"] and not h1["plan_error"]
    canary = reg.engagement_canary(eng, create=False)
    plan = json.loads((eng / "deception" / "plans" / f"{h1['planned_now']}.json").read_text(encoding="utf-8"))
    assert canary["value"] in plan["plan"]["params"]["url"]
    assert "purple_team_canary" not in plan["plan"]["params"]["url"]
    h2 = reg.task_hook(eng, "T3-APPSEC-CANARY-01", now=NOW)
    assert h2["planned_now"] is None and len(h2["entries"]) == 1
    h3 = reg.task_hook(eng, "T3-APPSEC-CANARY-01", now=NOW + timedelta(days=100))
    assert h3["expired"] == [h1["planned_now"]] and h3["warnings"]


def test_task_hook_without_approval_does_not_plan(tmp_path):
    eng = _eng(tmp_path, approvals=[])
    h = reg.task_hook(eng, "T3-IAM-CANARY-01", now=NOW)
    assert h["planned_now"] is None and "approval" in h["plan_error"]
    assert reg.task_hook(eng, "T2-VLAN-ISOLATION-01")["plan_error"]


def test_task_hook_honey_spn_defaults_from_scope(tmp_path):
    eng = _eng(tmp_path, approvals=[_t3("T3-IAM-CANARY-01")])
    h = reg.task_hook(eng, "T3-IAM-CANARY-01", now=NOW)
    e = reg.load_register(eng)["entries"][0]
    assert h["planned_now"] == e["id"] and e["params"]["spn"].endswith(".corp.example.internal:1433")


def test_cli_roundtrip(tmp_path, capsys):
    eng = _eng(tmp_path)
    rc = deception_main(["--engagement", str(eng), "plan", "--type", "canary_file", "--params",
                         json.dumps({"path": str(tmp_path / "share" / "passwords-old.txt")}),
                         "--owner", OWNER, "--approver", APPROVER, "--alert-route", ROUTE])
    assert rc == 0
    eid = json.loads(capsys.readouterr().out)["id"]
    assert deception_main(["--engagement", str(eng), "sweep"]) == 0
    capsys.readouterr()
    assert deception_main(["--engagement", str(eng), "deployed", "--id", eid, "--by", OWNER]) == 3
    assert "Tier-3 gate" in json.loads(capsys.readouterr().out)["reason"]
    assert deception_main(["--engagement", str(eng), "plan", "--type", "honey_spn", "--params", "[1]",
                           "--owner", OWNER, "--approver", APPROVER, "--alert-route", ROUTE]) == 3
