# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""GUI-only operation, review round 3: the preset's sample network never rides along with a real target, a
removed target stays removed after a run, typed addresses cannot change the WinRM commands, and the typed-name
rule refuses the old default, generic roles and the app's own example names.

Synthetic data only (RFC 1918 / RFC 5737 addresses, example names). No runner, ssh or PowerShell is started.
"""
import json

import pytest

import gui_server as gs
from axoltek.safety import readiness, winrm_prep
from axoltek.safety.approver import approver_issue

from test_gui_scope_editors import WHO, good_scope, make_eng, post, read_scope   # shared GUI harness


@pytest.fixture(autouse=True)
def _idle():
    keep = dict(gs.RUN_STATE)
    gs.RUN_STATE.update(status="IDLE", thread=None, process=None)
    yield
    gs.RUN_STATE.clear()
    gs.RUN_STATE.update(keep)


def _proposals(eng):
    return json.loads((eng / "scope-proposals.json").read_text(encoding="utf-8"))["proposals"]


def _add_and_accept(eng, value, who=WHO):
    out = post("/api/scope/targets/add", {"value": value}, eng)
    assert out["data"]["ok"], out["data"]
    pid = out["data"]["id"]
    out = post("/api/scope-proposals/decide", {"id": pid, "decision": "ACCEPTED", "decidedBy": who}, eng)
    assert out["data"]["ok"], out["data"]
    return pid


# ------------------------------------------------------------------ 1. the preset's sample network
def test_baseline_scope_has_no_targets():
    sc = gs.baseline_scope()
    assert sc["inScopeCidrs"] == [] and sc["inScopeHosts"] == [] and sc["inScopeDomains"] == []
    assert sc["authorizedBy"] == "" and sc["window"] == {}


@pytest.mark.parametrize("value,field", [("10.20.30.40", "inScopeHosts"), ("*.example.org", "inScopeDomains")])
def test_accepting_a_host_or_domain_on_a_fresh_engagement_never_scopes_the_sample_network(tmp_path, value, field):
    eng = make_eng(tmp_path)                                  # no scope.json yet
    _add_and_accept(eng, value)
    sc = read_scope(eng)
    assert sc[field] == [value]
    assert "192.168.1.0/24" not in sc.get("inScopeCidrs", []) and "192.168.1.1" not in sc.get("inScopeHosts", [])


def test_accepting_a_host_drops_an_unaccepted_placeholder_from_an_existing_scope(tmp_path):
    eng = make_eng(tmp_path, good_scope(inScopeCidrs=["192.168.1.0/24"], inScopeHosts=["192.168.1.1"]))
    _add_and_accept(eng, "10.20.30.40")
    sc = read_scope(eng)
    assert sc["inScopeCidrs"] == [] and sc["inScopeHosts"] == ["10.20.30.40"]
    res = readiness.check(eng, {"tier": 1}, aup_accepted=True)
    assert "targets.placeholder" not in res["blocking"]


def test_accepting_a_network_replaces_the_placeholder_and_its_gateway(tmp_path):
    eng = make_eng(tmp_path, good_scope(inScopeCidrs=["192.168.1.0/24"], inScopeHosts=["192.168.1.1"]))
    _add_and_accept(eng, "192.168.20.0/24")
    sc = read_scope(eng)
    assert sc["inScopeCidrs"] == ["192.168.20.0/24"] and sc["inScopeHosts"] == []


def test_a_deliberately_accepted_sample_network_is_kept(tmp_path):
    eng = make_eng(tmp_path)
    _add_and_accept(eng, "192.168.1.0/24")                   # a real 192.168.1.0/24 network, accepted by name
    _add_and_accept(eng, "10.20.30.40")
    sc = read_scope(eng)
    assert sc["inScopeCidrs"] == ["192.168.1.0/24"] and "10.20.30.40" in sc["inScopeHosts"]


def test_apply_authorization_on_a_fresh_engagement_adds_no_targets(tmp_path):
    eng = make_eng(tmp_path)
    out = post("/api/apply-authorization", {"approverName": WHO, "companyName": "Example Org", "attestation": True}, eng)
    assert out["data"]["ok"]
    sc = read_scope(eng)
    assert sc["inScopeCidrs"] == [] and sc["inScopeHosts"] == [] and sc["authorizedBy"] == WHO


# ------------------------------------------------------------------ 2. a removed target stays removed
def test_removed_target_is_not_added_back_after_a_run(tmp_path):
    eng = make_eng(tmp_path, good_scope(inScopeCidrs=[]))
    pid = _add_and_accept(eng, "192.168.20.0/24")
    assert read_scope(eng)["inScopeCidrs"] == ["192.168.20.0/24"]
    out = post("/api/scope/targets/remove", {"value": "192.168.20.0/24", "by": WHO, "confirmed": True}, eng)
    assert out["data"]["ok"] and out["data"]["withdrawn"] == [pid]
    p = next(x for x in _proposals(eng) if x["id"] == pid)
    assert p["status"] == "WITHDRAWN" and p["withdrawnBy"] == WHO and p["withdrawnAt"] and p["withdrawnVia"] == "gui"
    current = (eng / "scope.json").read_text(encoding="utf-8")
    gs.restore_scope_file(str(eng), current)                 # what every run does in its finally block
    assert "192.168.20.0/24" not in read_scope(eng)["inScopeCidrs"]
    assert gs.accepted_scope_cidrs(str(eng)) == set()


def test_a_withdrawn_target_can_be_proposed_again_and_needs_a_new_acceptance(tmp_path):
    eng = make_eng(tmp_path, good_scope(inScopeCidrs=[]))
    pid = _add_and_accept(eng, "10.20.30.40")
    post("/api/scope/targets/remove", {"value": "10.20.30.40", "by": WHO, "confirmed": True}, eng)
    out = post("/api/scope/targets/add", {"value": "10.20.30.40"}, eng)
    assert out["data"]["ok"] and out["data"]["id"] == pid and out["data"]["added"] is True
    p = next(x for x in _proposals(eng) if x["id"] == pid)
    assert p["status"] == "PENDING" and p["decidedBy"] == "" and p["history"][-1]["withdrawnBy"] == WHO
    assert "10.20.30.40" not in read_scope(eng)["inScopeHosts"]


def test_restoring_a_narrower_saved_scope_withdraws_the_targets_it_lacks(tmp_path):
    eng = make_eng(tmp_path, good_scope(inScopeCidrs=["192.168.10.0/24"]))
    (eng / "scope.json.20261201-090000.bak").write_text(json.dumps(good_scope(inScopeCidrs=["192.168.10.0/24"])),
                                                         encoding="utf-8")
    pid = _add_and_accept(eng, "192.168.20.0/24")
    assert "192.168.20.0/24" in read_scope(eng)["inScopeCidrs"]
    out = post("/api/scope/restore", {"backup": "scope.json.20261201-090000.bak", "by": WHO, "confirmed": True}, eng)
    assert out["data"]["ok"] and pid in out["data"]["withdrawn"]
    gs.restore_scope_file(str(eng), (eng / "scope.json").read_text(encoding="utf-8"))
    assert read_scope(eng)["inScopeCidrs"] == ["192.168.10.0/24"]


# ------------------------------------------------------------------ 3. typed addresses in the WinRM commands
@pytest.mark.parametrize("bad", ["fe80::1%$(Start-Process calc)", "fe80::1%x\"y", "fe80::1", "::ffff:192.168.1.20",
                                 "192.168.1.20%eth0", " 192.168.1.20\n$(whoami)", "１９２.168.1.20"])
def test_winrm_prep_accepts_ipv4_only_in_target_and_scanner(bad):
    with pytest.raises(winrm_prep.PrepInputError) as e:
        winrm_prep.render(bad, "192.168.1.5", "PC1")
    assert e.value.field == "target"
    with pytest.raises(winrm_prep.PrepInputError) as e:
        winrm_prep.render("192.168.1.20", bad, "PC1")
    assert e.value.field == "scanner"


def test_winrm_prep_still_accepts_plain_ipv4():
    out = winrm_prep.render("192.168.1.20", "192.168.1.5", "PC1")
    assert out["values"]["target"] == "192.168.1.20" and out["values"]["scanner"] == "192.168.1.5"


# ------------------------------------------------------------------ 7. one typed-name rule
@pytest.mark.parametrize("name", [
    "Operator", "operator", "Admin", "ADMIN.", "test", "x", "User", "root",
    "Jane Doe (Head of IT / Managing Director)", "e.g. Jane Doe (Head of IT)", "e.g. Jane Doe", "Jane Doe",
    "Full name of approving administrator", "Full name of the person confirming",
    "z. B. Erika Mustermann (IT-Leitung)", "Erika Mustermann",
])
def test_old_default_generic_roles_and_the_apps_own_examples_are_refused(name):
    assert approver_issue(name) == "placeholder"


@pytest.mark.parametrize("name", ["Pat Example", "Pat Example (IT Manager)", "Aroha Ngata (CISO)", "王五",
                                  "Mei Ling (Head of IT)"])
def test_real_looking_names_are_accepted(name):
    assert approver_issue(name) is None


def test_every_locale_example_name_is_refused():
    root = gs.REPO_DIR
    import pathlib
    keys = ("gui.ph_approver", "gui.ph_decider", "gui.ph_t3admin", "gui.ph_t3ciso", "t3a.ph_name", "scope.ph_actor")
    for f in sorted((pathlib.Path(root) / "tools" / "axoltek" / "locales").glob("*.json")):
        data = json.loads(f.read_text(encoding="utf-8"))
        for k in keys:
            if data.get(k):
                assert approver_issue(data[k]) == "placeholder", (f.name, k)


@pytest.mark.parametrize("path,body", [
    ("/api/apply-authorization", {"approverName": "Operator", "companyName": "Example Org", "attestation": True}),
    ("/api/scope/window", {"by": "Operator", "confirmed": True, "start": "2026-12-05T09:00:00Z",
                           "end": "2026-12-06T09:00:00Z"}),
])
def test_endpoints_refuse_the_old_default_name(tmp_path, path, body):
    eng = make_eng(tmp_path, good_scope())
    out = post(path, body, eng)
    assert out["code"] == 400 and not out["data"]["ok"]


def test_name_fields_never_invite_browser_autofill():
    page = gs.HTML_TEMPLATE if hasattr(gs, "HTML_TEMPLATE") else None
    src = page or pathlib_text(gs.__file__)
    assert 'autocomplete="name"' not in src
    for fid in ("approver-name", "scope-actor", "proposal-decider", "restore-name", "hitl-name", "t3-admin", "t3-ciso",
                "cloud-ai-approver", "t3a-name-enabled", "t3a-name-socNotified",
                "t3a-name-isolatedOrHardenedTargetConfirmed"):
        i = src.index(f'id="{fid}"')
        tag = src[src.rindex("<", 0, i):src.index(">", i)]
        assert 'autocomplete="off"' in tag, fid


def pathlib_text(p):
    import pathlib
    return pathlib.Path(p).read_text(encoding="utf-8")
