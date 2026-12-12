# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The "Ready to run?" checklist (axoltek/safety/readiness.py): every blocking rule, fail-closed defaults and
the catalog keys the GUI shows. Synthetic data only (RFC 1918 / RFC 5737 addresses, example names)."""
import datetime as dt
import json

import pytest

from axoltek.i18n import CATALOG
from axoltek.safety import readiness as R
from axoltek.safety.approver import approver_issue, same_approver

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
TODAY = NOW.date()


def good_scope(**over):
    s = {"authorizedBy": "Pat Example (IT Manager)", "inScopeCidrs": ["192.168.10.0/24"], "inScopeHosts": [],
         "outOfScope": ["192.168.10.1"],
         "window": {"start": "2026-12-05T08:00:00+13:00", "end": "2026-12-12T08:00:00+13:00"}}
    s.update(over)
    return s


def eng_with(tmp_path, scope=None, *, raw=None, proposals=None):
    eng = tmp_path / "eng"
    eng.mkdir(parents=True, exist_ok=True)
    if raw is not None:
        (eng / "scope.json").write_text(raw, encoding="utf-8")
    elif scope is not None:
        (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    if proposals is not None:
        (eng / "scope-proposals.json").write_text(json.dumps({"proposals": proposals}), encoding="utf-8")
    return eng


def run_check(eng, run=None, **kw):
    kw.setdefault("now", NOW)
    kw.setdefault("today", TODAY)
    return R.check(eng, run, **kw)


def ids(res):
    return set(res["blocking"])


def test_good_scope_is_ready(tmp_path):
    res = run_check(eng_with(tmp_path, good_scope()))
    assert res["ready"] is True and res["blocking"] == []
    groups = {it["group"] for it in res["items"]}
    assert {"stop", "approver", "targets", "exclusions", "window", "retention"} <= groups


def test_missing_scope_fails_closed(tmp_path):
    res = run_check(eng_with(tmp_path))
    assert {"auth.approver", "targets.none", "window.missing"} <= ids(res)


def test_unreadable_scope_blocks(tmp_path):
    res = run_check(eng_with(tmp_path, raw="{not json"))
    assert "scope.unreadable" in ids(res)


@pytest.mark.parametrize("name", ["", "   ", "REPLACE with the approver", "Company Director 1", "TODO", "<name>",
                                  "...", "Someone (Operator)"])
def test_placeholder_or_empty_approver_blocks(tmp_path, name):
    res = run_check(eng_with(tmp_path, good_scope(authorizedBy=name)))
    assert "auth.approver" in ids(res)


def test_run_form_approver_overlays_the_scope(tmp_path):
    eng = eng_with(tmp_path, good_scope(authorizedBy=""))
    assert "auth.approver" in ids(run_check(eng))
    assert "auth.approver" not in ids(run_check(eng, overlay={"authorizedBy": "Pat Example"}))
    # an empty overlay never clears a saved name
    eng2 = eng_with(tmp_path / "b", good_scope())
    assert "auth.approver" not in ids(run_check(eng2, overlay={"authorizedBy": ""}))


def test_stop_flag_blocks(tmp_path):
    eng = eng_with(tmp_path, good_scope())
    (eng / "STOP").write_text("stop", encoding="utf-8")
    assert "stop" in ids(run_check(eng))


def test_aup_only_checked_when_asked(tmp_path):
    eng = eng_with(tmp_path, good_scope())
    assert not any(it["id"] == "aup" for it in run_check(eng)["items"])
    assert "aup" in ids(run_check(eng, aup_accepted=False))
    assert "aup" not in ids(run_check(eng, aup_accepted=True))


@pytest.mark.parametrize("cidrs,rule", [
    (["192.168.10.0/33"], "targets.invalid"),
    (["192.168.010.0/24"], "targets.invalid"),
    (["10.0.0.0/8"], "targets.too_broad"),
    (["203.0.113.0/24"], "targets.public"),
])
def test_target_rules(tmp_path, cidrs, rule):
    res = run_check(eng_with(tmp_path, good_scope(inScopeCidrs=cidrs)))
    assert rule in ids(res)
    item = next(it for it in res["items"] if it["id"] == rule)
    assert item["params"]["value"] == cidrs[0] and item["fix"]["panel"] == "targets"


def test_public_allowed_only_with_explicit_flag(tmp_path):
    res = run_check(eng_with(tmp_path, good_scope(inScopeCidrs=["203.0.113.0/24"], allowPublicTargets=True)))
    assert "targets.public" not in ids(res)


def test_placeholder_cidr_blocks_until_accepted_by_a_named_person(tmp_path):
    eng = eng_with(tmp_path, good_scope(inScopeCidrs=["192.168.1.0/24"], inScopeHosts=["192.168.1.1"]))
    assert "targets.placeholder" in ids(run_check(eng))
    eng2 = eng_with(tmp_path / "b", good_scope(inScopeCidrs=["192.168.1.0/24"]),
                    proposals=[{"kind": "initialScope", "value": "192.168.1.0/24", "status": "ACCEPTED",
                                "decidedBy": "Pat Example"}])
    assert "targets.placeholder" not in ids(run_check(eng2))


def test_pending_proposals_warn_but_do_not_block(tmp_path):
    eng = eng_with(tmp_path, good_scope(), proposals=[{"kind": "addCidr", "value": "192.168.20.0/24", "status": "PENDING"}])
    res = run_check(eng)
    it = next(i for i in res["items"] if i["id"] == "targets.pending")
    assert it["severity"] == "warn" and it["params"]["count"] == 1 and res["ready"] is True


def test_bad_exclusion_blocks(tmp_path):
    res = run_check(eng_with(tmp_path, good_scope(outOfScope=["192.168.10.0/99"])))
    assert "exclusions.invalid" in ids(res)


@pytest.mark.parametrize("window,rule", [
    ({}, "window.missing"),
    ({"start": "2026-12-05T08:00:00", "end": "2026-12-06T08:00:00"}, "window.zone"),
    ({"start": "2026-12-06T08:00:00Z", "end": "2026-12-05T08:00:00Z"}, "window.order"),
    ({"start": "2026-12-01T00:00:00Z", "end": "2027-01-15T00:00:00Z"}, "window.too_long"),
    ({"start": "2026-11-01T00:00:00Z", "end": "2026-11-02T00:00:00Z"}, "window.ended"),
    ({"start": "2026-12-20T00:00:00Z", "end": "2026-12-21T00:00:00Z"}, "window.not_started"),
    ({"start": "2026-12-05T00:00:00Z", "end": "2026-12-06T00:00:00Z", "blackouts": [{"start": "x", "end": "y"}]},
     "window.blackout"),
])
def test_window_rules(tmp_path, window, rule):
    assert rule in ids(run_check(eng_with(tmp_path, good_scope(window=window))))


def test_closed_window_only_warns_for_a_plan(tmp_path):
    eng = eng_with(tmp_path, good_scope(window={"start": "2026-11-01T00:00:00Z", "end": "2026-11-02T00:00:00Z"}))
    res = run_check(eng, {"planOnly": True})
    assert "window.ended" not in ids(res)
    assert any(i["id"] == "window.ended" and i["severity"] == "warn" for i in res["items"])


def test_retention_expired_blocks(tmp_path):
    eng = eng_with(tmp_path, good_scope())
    (eng / "retention.json").write_text(json.dumps({"destroyBy": "2026-01-01"}), encoding="utf-8")
    assert "retention" in ids(run_check(eng))


def test_tier2_needs_admin_and_tasks(tmp_path):
    eng = eng_with(tmp_path, good_scope())
    res = run_check(eng, {"tier": 2})
    assert {"tier2.admin", "tier2.tasks"} <= ids(res)
    res = run_check(eng, {"tier": 2, "adminName": "Pat Example", "approveTasks": ["T2-EXAMPLE-01"]})
    assert not ({"tier2.admin", "tier2.tasks"} & ids(res))
    # a plan approves nothing, so it is not blocked by missing approvals
    assert not ({"tier2.admin", "tier2.tasks"} & ids(run_check(eng, {"tier": 2, "planOnly": True})))


def test_tier3_needs_flags_two_people_ticket_rollback_and_tasks(tmp_path):
    gov = {"enabled": True, "socNotified": True, "isolatedOrHardenedTargetConfirmed": False}
    eng = eng_with(tmp_path, good_scope(tier3Governance=gov))
    run = {"tier": 3, "adminName": "Pat Example", "cisoName": "pat.example", "changeTicket": "CHG-ADHOC-1",
           "rollbackPlan": "", "approveTasks": ["T2-EXAMPLE-01"], "approveTier3Tasks": []}
    res = run_check(eng, run)
    assert {"tier3.flags", "tier3.people", "tier3.tasks"} <= ids(res)
    flags = next(i for i in res["items"] if i["id"] == "tier3.flags")
    assert flags["params"]["missing"] == "isolatedOrHardenedTargetConfirmed"
    gov["isolatedOrHardenedTargetConfirmed"] = True
    eng2 = eng_with(tmp_path / "b", good_scope(tier3Governance=gov))
    run.update(cisoName="Sam Sample", changeTicket="CHG-2026-0042", rollbackPlan="Stop and restore", approveTier3Tasks=["T3-EXAMPLE-01"])
    assert not ({"tier3.flags", "tier3.people", "tier3.tasks"} & ids(run_check(eng2, run)))


def test_sudo_needs_the_scope_permission_too(tmp_path):
    eng = eng_with(tmp_path, good_scope(credentialedScope={"linux": {"authorized": True, "sudoAllowed": False}}))
    assert "sudo.not_allowed" in ids(run_check(eng, {"sshSudo": True}))
    assert "sudo.not_allowed" not in ids(run_check(eng, {"sshSudo": False}))
    eng2 = eng_with(tmp_path / "b", good_scope(credentialedScope={"linux": {"authorized": True, "sudoAllowed": True}}))
    assert "sudo.not_allowed" not in ids(run_check(eng2, {"sshSudo": True}))


def test_check_never_writes(tmp_path):
    eng = eng_with(tmp_path, good_scope())
    before = {p.name: p.read_bytes() for p in eng.iterdir()}
    run_check(eng, {"tier": 3, "sshSudo": True})
    assert {p.name: p.read_bytes() for p in eng.iterdir()} == before


def test_every_rule_and_group_has_catalog_text():
    for rule, (group, panel, _focus) in R.RULES.items():
        assert "ready." + rule in CATALOG, rule
        assert "ready.lbl." + group in CATALOG, group
        assert panel
    for g in R.GROUP_ORDER:
        assert "ready.lbl." + g in CATALOG


def test_catalog_params_match_item_params(tmp_path):
    """Every {placeholder} in a ready.* text is a param the item really carries (no raw braces on screen)."""
    import re
    eng = eng_with(tmp_path, good_scope(inScopeCidrs=["203.0.113.0/24"], outOfScope=["x/1"],
                                         window={"start": "2026-12-01T00:00:00Z", "end": "2027-01-15T00:00:00Z"}))
    res = run_check(eng, {"tier": 3})
    for it in res["items"]:
        if it["ok"]:
            continue
        need = set(re.findall(r"\{([a-z_]+)\}", CATALOG[it["key"]]))
        assert need <= set(it["params"]), (it["id"], need, it["params"])


@pytest.mark.parametrize("value,kind", [("192.168.10.0/24", "cidr"), ("192.168.10.5", "host"), ("nas.local", "host"),
                                        ("*.example.org", "domain")])
def test_classify_target(value, kind):
    assert R.classify_target(value) == kind


def test_approver_rules():
    assert approver_issue("") == "empty"
    assert approver_issue("REPLACE ME") == "placeholder"
    assert approver_issue("Security Administrator") == "placeholder"
    assert approver_issue("a\x00b") == "invalid"
    assert approver_issue("---") == "invalid"
    assert approver_issue("Pat Example") is None
    assert same_approver("Pat.Example", "pat  example") and not same_approver("Pat Example", "Sam Sample")
