# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""RINGS: maintenance windows (time-zone aware), ring assignment, the
auto-patch decision table incl. never-auto-touch, snapshot steps, auto-rollback,
promotion rules, KEV-emergency consumption and the hash-chained audit log."""
import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from axoltek.patch import rings
from axoltek.patch.rings import (
    MaintenanceWindow,
    Ring,
    assign_ring,
    build_rollout_plan,
    decide_auto_patch,
    load_kev_emergency,
    load_ring_config,
    plan_from_engagement,
    preflight_snapshot_step,
    promotion_decision,
    resolve_tz,
    rollback_decision,
)
from axoltek.remediation import catalogue as cat_mod
from axoltek.remediation.assets import is_never_auto_touch, never_auto_touch_reasons
from axoltek.remediation.audit import read_audit, verify_chain
from axoltek.remediation.catalogue import argv_sha256, load_catalogue, sign_catalogue
from axoltek.trust.keys import generate_keypair

FIX = Path(__file__).parent / "fixtures" / "remediate"
# Wednesday 2026-11-18 03:00 UTC
IN_WINDOW = datetime(2026, 11, 18, 3, 0, tzinfo=timezone.utc)
OUT_WINDOW = datetime(2026, 11, 18, 12, 0, tzinfo=timezone.utc)


def _cfg(allowed=("workstation",)):
    return load_ring_config({
        "windows": [{"name": "default", "timezone": "UTC", "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
                     "start": "02:00", "duration_minutes": 180}],
        "auto_patch": {"allowed_asset_classes": list(allowed)},
    })


# ---------------------------------------------------------------- windows / tz
def test_resolve_tz_offsets_and_unknown():
    assert resolve_tz("UTC") == timezone.utc
    assert resolve_tz("+12:00").utcoffset(None) == timedelta(hours=12)
    assert resolve_tz("UTC-05:30").utcoffset(None) == timedelta(hours=-5, minutes=-30)
    assert resolve_tz("+15:00") is None
    assert resolve_tz("Not/AZone") is None


def test_window_open_closed_and_midnight_crossing():
    w = MaintenanceWindow("w", "UTC", ["wed"], "23:00", 120)
    assert w.is_open(datetime(2026, 11, 18, 23, 30, tzinfo=timezone.utc))[0]
    # 00:30 Thursday is still inside Wednesday's window
    assert w.is_open(datetime(2026, 11, 19, 0, 30, tzinfo=timezone.utc))[0]
    assert not w.is_open(datetime(2026, 11, 19, 1, 0, tzinfo=timezone.utc))[0]
    assert not w.is_open(datetime(2026, 11, 18, 22, 59, tzinfo=timezone.utc))[0]


def test_window_timezone_aware_fixed_offset():
    # 02:00-04:00 at UTC+13 (NZDT) on Wednesday == Tuesday 13:00-15:00 UTC
    w = MaintenanceWindow("nz", "+13:00", ["wed"], "02:00", 120)
    assert w.is_open(datetime(2026, 11, 17, 13, 30, tzinfo=timezone.utc))[0]
    assert not w.is_open(datetime(2026, 11, 18, 2, 30, tzinfo=timezone.utc))[0]


def test_window_iana_zone_if_available():
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo("Pacific/Auckland")
    except Exception:
        w = MaintenanceWindow("nz", "Pacific/Auckland", ["wed"], "02:00", 120)
        ok, why = w.is_open(datetime(2026, 11, 17, 13, 30, tzinfo=timezone.utc))
        assert not ok and "tzdata" in why  # fail safe: closed
        return
    w = MaintenanceWindow("nz", "Pacific/Auckland", ["wed"], "02:00", 120)
    assert w.is_open(datetime(2026, 11, 17, 13, 30, tzinfo=timezone.utc))[0]


def test_window_validation_and_next_open():
    with pytest.raises(ValueError):
        MaintenanceWindow("bad", "UTC", ["wed"], "25:00", 60)
    with pytest.raises(ValueError):
        MaintenanceWindow("bad", "UTC", ["someday"], "01:00", 60)
    with pytest.raises(ValueError):
        MaintenanceWindow("bad", "UTC", ["wed"], "01:00", 0)
    w = MaintenanceWindow("w", "UTC", ["sat"], "01:00", 60)
    nxt = w.next_open(IN_WINDOW)
    assert nxt.weekday() == 5 and nxt.hour == 1
    with pytest.raises(ValueError):
        w.is_open(datetime(2026, 11, 18, 3, 0))  # naive datetime refused


# ---------------------------------------------------------------- never-auto-touch
@pytest.mark.parametrize("asset, cls", [
    ({"roles": ["Domain Controller"]}, "domain_controller"),
    ({"class": "dc"}, "domain_controller"),
    ({"tags": ["veeam", "prod"]}, "backup"),
    ({"role": "backup server"}, "backup"),
    ({"class": "hypervisor"}, "hypervisor"),
    ({"tags": ["ESXi"]}, "hypervisor"),
    ({"type": "Hyper-V host"}, "hypervisor"),
    ({"tags": ["OT", "line-2"]}, "ot"),
    ({"class": "scada"}, "ot"),
    ({"never_auto_touch": True}, "explicit"),
])
def test_never_auto_touch_detection(asset, cls):
    assert cls in never_auto_touch_reasons(asset)


@pytest.mark.parametrize("asset", [
    {"class": "workstation", "tags": ["hotel", "robotics", "pilot"]},
    {"hostname": "dcache-01", "class": "workstation"},  # "dc" only as a whole token
    {"class": "server", "roles": ["web"]},
    {},
])
def test_never_auto_touch_negatives(asset):
    assert not is_never_auto_touch(asset)


# ---------------------------------------------------------------- decision table
WS = {"hostname": "ws-01", "class": "workstation", "os": "Windows 11"}
SRV = {"hostname": "web-01", "class": "server", "os": "Debian 12"}
DC = {"hostname": "dc-01", "class": "workstation", "roles": ["domain controller"]}
BK = {"hostname": "bk-01", "class": "workstation", "tags": ["backup"]}
HV = {"hostname": "esx-01", "class": "workstation", "tags": ["esxi"]}
OT = {"hostname": "plc", "class": "workstation", "tags": ["ot"]}


@pytest.mark.parametrize("item, asset, now, allowed, mode, tier", [
    ({"kev": True}, WS, IN_WINDOW, ("workstation",), "auto_eligible", 2),
    ({"severity": "Critical"}, WS, IN_WINDOW, ("workstation",), "auto_eligible", 2),
    ({"severity": "high"}, WS, IN_WINDOW, ("workstation",), "approval_required", 2),
    ({"kev": True}, WS, OUT_WINDOW, ("workstation",), "approval_required", 2),
    ({"kev": True}, WS, IN_WINDOW, (), "approval_required", 2),
    ({"kev": True}, SRV, IN_WINDOW, ("workstation",), "approval_required", 2),
    ({"kev": True}, DC, IN_WINDOW, ("workstation",), "approval_required", 3),
    ({"kev": True}, BK, IN_WINDOW, ("workstation",), "approval_required", 3),
    ({"kev": True}, HV, IN_WINDOW, ("workstation",), "approval_required", 3),
    ({"kev": True}, OT, IN_WINDOW, ("workstation",), "approval_required", 3),
    ({"kev_date_added": "2026-11-15"}, WS, IN_WINDOW, ("workstation",), "auto_eligible", 2),
])
def test_auto_patch_decision_table(item, asset, now, allowed, mode, tier):
    d = decide_auto_patch(item, asset, _cfg(allowed), now)
    assert d["mode"] == mode, d
    assert d["required_tier"] == tier, d


def test_tier3_entry_never_auto():
    d = decide_auto_patch({"kev": True}, WS, _cfg(), IN_WINDOW, entry_tier=3)
    assert d["mode"] == "approval_required" and d["required_tier"] == 3


def test_default_policy_allows_nothing_automatically():
    d = decide_auto_patch({"kev": True}, WS, rings.default_config(), IN_WINDOW)
    assert d["mode"] == "approval_required"


def test_missing_window_is_closed():
    cfg = _cfg()
    d = decide_auto_patch({"kev": True}, dict(WS, maintenance_window="nope"), cfg, IN_WINDOW)
    assert d["mode"] == "approval_required" and not d["checks"]["window_open"]


# ---------------------------------------------------------------- rings
def test_ring_assignment():
    cfg = rings.default_config()
    assert assign_ring({"tags": ["pilot"]}, cfg).name == "pilot"
    assert assign_ring({"tags": ["broad"]}, cfg).name == "broad"
    assert assign_ring({"ring": "pilot", "tags": ["broad"]}, cfg).name == "pilot"
    assert assign_ring({}, cfg).name == "prod"  # most conservative default
    custom = load_ring_config({"rings": [
        {"name": "canary", "order": 0, "classes": ["kiosk"]},
        {"name": "rest", "order": 1}]})
    assert assign_ring({"class": "kiosk"}, custom).name == "canary"
    assert assign_ring({"class": "server"}, custom).name == "rest"


def test_load_ring_config_from_missing_path_returns_defaults(tmp_path):
    cfg = load_ring_config(tmp_path / "nope.json")
    assert [r.name for r in cfg.rings] == ["pilot", "broad", "prod"]
    assert cfg.policy.allowed_asset_classes == []


# ---------------------------------------------------------------- snapshot step
def test_snapshot_steps_per_platform():
    s = preflight_snapshot_step({"hostname": "ws", "os": "Windows 11"}, IN_WINDOW)
    assert s["method"] == "restore_point" and "Checkpoint-Computer" in s["argv"][-1]
    s = preflight_snapshot_step({"hostname": "srv", "os": "Windows Server 2022"}, IN_WINDOW)
    assert s["method"] == "vm" and s["hook"] == "vm_snapshot" and "argv" not in s
    s = preflight_snapshot_step({"hostname": "l", "os": "Debian", "snapshot": "lvm", "lv_path": "/dev/vg0/root"}, IN_WINDOW)
    assert s["argv"][:2] == ["lvcreate", "--snapshot"] and s["restore_argv"][0] == "lvconvert"
    s = preflight_snapshot_step({"hostname": "l", "snapshot": "lvm", "lv_path": "/dev/vg0/root; rm -rf /"}, IN_WINDOW)
    assert s.get("blocked") and "argv" not in s
    s = preflight_snapshot_step({"hostname": "l", "snapshot": "btrfs"}, IN_WINDOW)
    assert s["argv"][0] == "btrfs"
    s = preflight_snapshot_step({"hostname": "m", "os": "macOS 15"}, IN_WINDOW)
    assert s["argv"] == ["tmutil", "localsnapshot"]
    for step in (s,):
        assert step["execution"] == "hitl"


# ---------------------------------------------------------------- rollback / promotion
def test_auto_rollback_on_failed_postcheck(tmp_path):
    rb = ["apt-get", "install", "-y", "--allow-downgrades", "openssh-server=1"]
    h = argv_sha256(rb)
    assert rollback_decision({"exit_code": 0, "postcheck_passed": True}, h, rb)["action"] == "none"
    d = rollback_decision({"exit_code": 0, "postcheck_passed": False, "asset": "web-01"}, h, rb, engagement_dir=tmp_path,
                          now=IN_WINDOW)
    assert d["action"] == "rollback" and d["argv"] == rb
    assert rollback_decision({"exit_code": 1, "postcheck_passed": True}, h, rb)["action"] == "rollback"
    assert rollback_decision({"exit_code": 0}, h, rb)["action"] == "rollback"  # missing post-check = failed
    assert rollback_decision({"postcheck_passed": False}, "0" * 64, rb)["action"] == "manual_rollback"
    assert rollback_decision({"postcheck_passed": False}, h, None)["action"] == "manual_rollback"
    assert read_audit(tmp_path / "patch" / "rings-audit.jsonl")[0]["event"] == "rollback_decision"


def test_promotion_rules():
    r = Ring("pilot", 0, soak_hours=24, min_success_rate=1.0, max_failures=0)
    start = IN_WINDOW - timedelta(hours=30)
    ok = promotion_decision(r, [{"state": "succeeded"}] * 3, start, IN_WINDOW)
    assert ok["promote"] and not ok["halt"]
    assert not promotion_decision(r, [{"state": "succeeded"}] * 3, IN_WINDOW - timedelta(hours=2), IN_WINDOW)["promote"]
    bad = promotion_decision(r, [{"state": "succeeded"}, {"state": "rolled_back"}], start, IN_WINDOW)
    assert not bad["promote"] and bad["halt"]
    assert not promotion_decision(r, [{"state": "succeeded"}, {"state": "pending"}], start, IN_WINDOW)["promote"]
    assert not promotion_decision(r, [], start, IN_WINDOW)["promote"]
    broad = Ring("broad", 1, soak_hours=0, min_success_rate=0.5, max_failures=1)
    assert promotion_decision(broad, [{"state": "succeeded"}, {"state": "failed"}], start, IN_WINDOW)["promote"]


# ---------------------------------------------------------------- KEV + plan
def _engagement(tmp_path, with_kev=True, ring_cfg=None):
    eng = tmp_path / "eng"
    (eng / "assets").mkdir(parents=True)
    (eng / "intel").mkdir()
    shutil.copyfile(FIX / "inventory.json", eng / "assets" / "inventory.json")
    if with_kev:
        shutil.copyfile(FIX / "kev-emergency.json", eng / "intel" / "kev-emergency.json")
    if ring_cfg is not None:
        (eng / "patch").mkdir()
        (eng / "patch" / "rings.json").write_text(json.dumps(ring_cfg), encoding="utf-8")
    return eng


def test_kev_emergency_absent_is_not_assessed(tmp_path):
    eng = _engagement(tmp_path, with_kev=False)
    k = load_kev_emergency(eng)
    assert k == {"assessed": False, "items": [], "reason": "Not assessed (no intel/kev-emergency.json)"}
    plan = plan_from_engagement(eng, now=IN_WINDOW)
    assert plan["summary"]["items"] == 0 and plan["kev_emergency"]["assessed"] is False


def test_kev_emergency_corrupt_never_crashes(tmp_path):
    eng = _engagement(tmp_path, with_kev=False)
    (eng / "intel" / "kev-emergency.json").write_text("{bad", encoding="utf-8")
    assert load_kev_emergency(eng)["assessed"] is False


def test_kev_emergency_only_open_items(tmp_path):
    eng = _engagement(tmp_path)
    k = load_kev_emergency(eng)
    assert k["assessed"] and len(k["items"]) == 3
    assert all(i["kev"] for i in k["items"])


def test_plan_from_engagement_signed_catalogue(tmp_path):
    priv, pub = generate_keypair()
    cpath = tmp_path / "remediation-commands.json"
    shutil.copyfile(cat_mod.DEFAULT_CATALOGUE_PATH, cpath)
    sign_catalogue(cpath, priv)
    cat = load_catalogue(cpath, public_keys=[pub])
    eng = _engagement(tmp_path, ring_cfg={
        "windows": [{"name": "default", "timezone": "UTC", "days": ["wed"], "start": "02:00", "duration_minutes": 180}],
        "auto_patch": {"allowed_asset_classes": ["workstation"]}})
    plan = plan_from_engagement(eng, catalogue=cat, now=IN_WINDOW)
    items = {i["asset"]: i for r in plan["rings"] for i in r["items"]}
    assert items["ws-01"]["decision"]["mode"] == "auto_eligible"
    assert items["ws-01"]["decision"]["ring"] == "pilot"
    assert items["dc-01"]["decision"]["mode"] == "approval_required"
    assert items["dc-01"]["decision"]["required_tier"] == 3
    assert items["web-01"]["decision"]["ring"] == "broad"
    steps = items["web-01"]["steps"]
    assert steps[0]["kind"] == "snapshot" and steps[0]["method"] == "lvm"
    kinds = [s["kind"] for s in steps]
    assert kinds.index("command") < kinds.index("postcheck") < kinds.index("rollback")
    cmd = next(s for s in steps if s["kind"] == "command")
    assert cmd["argv_sha256"] == argv_sha256(cmd["argv"])
    assert plan["summary"]["never_auto_touch"] == 1
    assert (eng / "patch" / "rollout-plan.json").exists()
    ok, why = verify_chain(eng / "patch" / "rings-audit.jsonl")
    assert ok, why


def test_unsigned_catalogue_blocks_plan_items(tmp_path):
    cpath = tmp_path / "remediation-commands.json"
    shutil.copyfile(cat_mod.DEFAULT_CATALOGUE_PATH, cpath)
    cat = load_catalogue(cpath, public_keys=[generate_keypair()[1]])
    eng = _engagement(tmp_path)
    plan = plan_from_engagement(eng, catalogue=cat, now=IN_WINDOW, write=False)
    items = {i["asset"]: i for r in plan["rings"] for i in r["items"]}
    assert items["ws-01"]["decision"]["mode"] == "blocked"
    assert "unsigned" in items["ws-01"]["decision"]["reasons"][0]


def test_remediation_map_applies_human_chosen_entry(tmp_path):
    priv, pub = generate_keypair()
    cpath = tmp_path / "remediation-commands.json"
    shutil.copyfile(cat_mod.DEFAULT_CATALOGUE_PATH, cpath)
    sign_catalogue(cpath, priv)
    cat = load_catalogue(cpath, public_keys=[pub])
    eng = _engagement(tmp_path)
    (eng / "patch").mkdir(exist_ok=True)
    (eng / "patch" / "remediation-map.json").write_text(json.dumps({
        "CVE-2026-0002|dc-01": {"entry_id": "win-smb-signing-audit", "params": {}}}), encoding="utf-8")
    plan = plan_from_engagement(eng, catalogue=cat, now=IN_WINDOW, write=False)
    dc = next(i for r in plan["rings"] for i in r["items"] if i["asset"] == "dc-01")
    assert dc["entry_id"] == "win-smb-signing-audit"
    assert dc["decision"]["required_tier"] == 3


def test_bad_params_block_item(tmp_path):
    priv, pub = generate_keypair()
    cpath = tmp_path / "remediation-commands.json"
    shutil.copyfile(cat_mod.DEFAULT_CATALOGUE_PATH, cpath)
    sign_catalogue(cpath, priv)
    cat = load_catalogue(cpath, public_keys=[pub])
    plan = build_rollout_plan([{"asset": "ws-01", "kev": True, "entry_id": "pkg-winget-upgrade",
                                "params": {"package": "x; calc"}}],
                              [WS], cfg=_cfg(), catalogue=cat, now=IN_WINDOW)
    item = plan["rings"][-1]["items"][0]
    assert item["decision"]["mode"] == "blocked"
    assert not any(s.get("kind") == "command" for s in item["steps"])


def test_audit_chain_detects_tamper(tmp_path):
    from axoltek.remediation.audit import append_audit
    p = tmp_path / "a.jsonl"
    for i in range(3):
        append_audit(p, "e", {"i": i}, now=IN_WINDOW)
    assert verify_chain(p)[0]
    lines = p.read_text(encoding="utf-8").splitlines()
    lines[1] = lines[1].replace('"i":1', '"i":9')
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, why = verify_chain(p)
    assert not ok and "line 3" in why


def test_wrong_shape_inputs_never_crash(tmp_path):
    eng = _engagement(tmp_path)
    (eng / "intel" / "kev-emergency.json").write_text("[1, 2]", encoding="utf-8")
    assert load_kev_emergency(eng)["assessed"] is False
    eng2 = _engagement(tmp_path / "b")
    (eng2 / "patch").mkdir(parents=True, exist_ok=True)
    (eng2 / "patch" / "remediation-map.json").write_text("[]", encoding="utf-8")
    (eng2 / "patch" / "rings.json").write_text('{"rings": [{"bogus": 1}]}', encoding="utf-8")
    plan = plan_from_engagement(eng2, now=IN_WINDOW)
    assert "ring_config_error" in plan
    assert plan["summary"]["auto_eligible"] == 0  # defaults: empty allow-list


def test_kev_emergency_skips_items_no_longer_detected(tmp_path):
    # Integration pass (WS-intel request 7): still_detected: false items are history only.
    eng = tmp_path / "eng"
    (eng / "intel").mkdir(parents=True)
    (eng / "intel" / "kev-emergency.json").write_text(json.dumps({"items": [
        {"cve": "CVE-2099-0001", "asset": "10.0.0.1", "state": "open", "still_detected": False},
        {"cve": "CVE-2099-0002", "asset": "10.0.0.2", "state": "open", "still_detected": True},
        {"cve": "CVE-2099-0003", "asset": "10.0.0.3", "state": "open"},
    ]}), encoding="utf-8")
    k = load_kev_emergency(eng)
    assert [i["cve"] for i in k["items"]] == ["CVE-2099-0002", "CVE-2099-0003"]
