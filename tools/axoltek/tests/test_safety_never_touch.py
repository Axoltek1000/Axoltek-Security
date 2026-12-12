# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Shared never-auto-touch classifier (axoltek.safety.never_touch) and every lane that delegates to it.

Regression tests for the cross-lane review: containment accepted "domain-controller",
neverAutoTouch, "vmware-esxi", "Domain Controller (AD DS)", "backup-server", "ot-ics" and
"VMware ESXi host"; patch rings auto-patched dc01 / esxi01 with class "server" and ignored the
KEV item's own never_auto_touch flag; deception planned decoys on \\\\backup01 and dc01.
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from axoltek.deception import register as reg
from axoltek.intel.inventory_products import is_never_auto_touch as intel_nat
from axoltek.patch.rings import decide_auto_patch, default_config, load_kev_emergency
from axoltek.remediation.assets import is_never_auto_touch, never_auto_touch_reasons
from axoltek.response import containment, governance
from axoltek.safety.never_touch import classify, classify_location, location_host, never_touch_flagged

BS = chr(92)
FIX = Path(__file__).resolve().parent / "fixtures" / "respond"

POSITIVES = [
    ({"role": "domain-controller"}, "domain_controller"),
    ({"role": "Domain Controller (AD DS)"}, "domain_controller"),
    ({"class": "DomainController"}, "domain_controller"),
    ({"hostname": "dc01"}, "domain_controller"),
    ({"hostname": "nyc-dc-02.corp.example.internal"}, "domain_controller"),
    ({"name": "addc01"}, "domain_controller"),
    ({"class": "backup-server"}, "backup"),
    ({"name": "veeam-proxy"}, "backup"),
    ({"hostname": "backup01"}, "backup"),
    ({"tags": ["vmware-esxi"]}, "hypervisor"),
    ({"role": "VMware ESXi host"}, "hypervisor"),
    ({"hostname": "esxi01", "class": "server"}, "hypervisor"),
    ({"name": "prodesxi7"}, "hypervisor"),
    ({"type": "Hyper-V host"}, "hypervisor"),
    ({"hostname": "pve2"}, "hypervisor"),
    ({"tags": ["Nutanix AHV"]}, "hypervisor"),
    ({"name": "vcenter.corp.example.internal"}, "hypervisor"),
    ({"class": "ot-ics"}, "ot"),
    ({"name": "line4-plc-07"}, "ot"),
    ({"name": "hmi-panel-2"}, "ot"),
    ({"role": "SCADA historian"}, "ot"),
    ({"tags": {"zone": "OT"}}, "ot"),
]


@pytest.mark.parametrize("asset, cls", POSITIVES)
def test_classifier_positives(asset, cls):
    assert cls in classify(asset)
    assert cls in never_auto_touch_reasons(asset)
    assert intel_nat(asset) is True


@pytest.mark.parametrize("asset", [
    {"hostname": "dcache-node"},
    {"hostname": "graphics-01", "notes": "Not exposed"},
    {"class": "workstation", "tags": ["hotel", "robotics", "pilot"]},
    {"hostname": "web01.corp.example.internal", "class": "server", "roles": ["web"]},
    {"hostname": "srv-app1"},
    {"hostname": "db01"},
    {"hostname": "k8s-node-1"},
    {},
    None,
])
def test_classifier_negatives(asset):
    assert classify(asset) == []
    assert governance.never_touch_class(asset) is None


@pytest.mark.parametrize("flags", [
    {"neverAutoTouch": True}, {"never_auto_touch": True}, {"neverTouch": True}, {"never_touch": True},
    {"neverIsolate": True}, {"never_isolate": "yes"}, {"NeverAutoTouch": "true"}, {"never-auto-touch": 1},
])
def test_every_flag_spelling(flags):
    asset = {"hostname": "srv-app1", **flags}
    assert never_touch_flagged(asset)
    assert classify(asset)[0] == "explicit"
    assert is_never_auto_touch(asset)
    assert intel_nat(asset)
    assert governance.never_touch_class(asset) == "operator_flagged"


@pytest.mark.parametrize("flags", [{"neverAutoTouch": False}, {"never_auto_touch": "no"}, {"neverIsolate": 0}])
def test_false_flags_do_not_flag(flags):
    assert not never_touch_flagged({"hostname": "srv-app1", **flags})


# ---------------------------------------------------------------- governance / containment
@pytest.mark.parametrize("asset, cls", [
    ({"hostname": "srv-app1", "role": "domain-controller"}, "domain_controller"),
    ({"hostname": "srv-app1", "neverAutoTouch": True}, "operator_flagged"),
    ({"hostname": "srv-app1", "tags": ["vmware-esxi"]}, "hypervisor"),
    ({"hostname": "srv-app1", "role": "Domain Controller (AD DS)"}, "domain_controller"),
    ({"hostname": "srv-app1", "class": "backup-server"}, "backup_server"),
    ({"hostname": "srv-app1", "class": "ot-ics"}, "ot"),
    ({"hostname": "srv-app1", "role": "VMware ESXi host"}, "hypervisor"),
])
def test_governance_never_touch_class_regressions(asset, cls):
    assert governance.never_touch_class(asset) == cls


def test_containment_refuses_review_repro_assets():
    if not (FIX / "containment-request.sample.json").is_file():
        pytest.skip("respond fixtures not present")
    scope = json.loads((FIX / "scope.sample.json").read_text(encoding="utf-8"))
    now = datetime(2026, 11, 18, 12, 0, tzinfo=timezone.utc)
    for asset in ({"hostname": "srv-app1", "role": "domain-controller"},
                  {"hostname": "srv-app1", "neverAutoTouch": True},
                  {"hostname": "srv-app1", "tags": ["vmware-esxi"]},
                  {"hostname": "srv-app1", "class": "ot-ics"}):
        req = json.loads((FIX / "containment-request.sample.json").read_text(encoding="utf-8"))
        req["target_asset"] = asset
        res = containment.evaluate_request(req, scope=scope, execute=True, now=now)
        assert res["decision"] == "REFUSED"
        assert any("never-isolate" in h for h in res["hard_refusals"])


# ---------------------------------------------------------------- patch rings
def _cfg():
    cfg = default_config()
    cfg.policy.allowed_asset_classes = ["server"]
    return cfg


NOW = datetime(2026, 11, 18, 2, 30, tzinfo=timezone.utc)


@pytest.mark.parametrize("asset", [
    {"ip": "10.0.0.5", "hostname": "dc01", "class": "server"},
    {"ip": "10.0.0.6", "hostname": "esxi01", "class": "server"},
])
def test_rings_hostname_never_auto_touch(asset):
    item = {"cve": "CVE-2026-0001", "asset": asset["ip"], "kev": True}
    d = decide_auto_patch(item, asset, _cfg(), NOW)
    assert d["mode"] == "approval_required" and d["required_tier"] == 3
    assert d["checks"]["never_auto_touch"]


def test_rings_honours_kev_item_flag():
    asset = {"ip": "10.0.0.7", "hostname": "app07", "class": "server"}
    item = {"cve": "CVE-2026-0001", "asset": "10.0.0.7", "kev": True, "never_auto_touch": True}
    d = decide_auto_patch(item, asset, _cfg(), NOW)
    assert d["mode"] == "approval_required" and d["required_tier"] == 3
    assert "explicit" in d["checks"]["never_auto_touch"]


def test_rings_classifies_item_asset_key_without_inventory():
    item = {"cve": "CVE-2026-0001", "asset": "dc02", "kev": True}
    d = decide_auto_patch(item, {"class": "server"}, _cfg(), NOW)
    assert "domain_controller" in d["checks"]["never_auto_touch"]
    assert d["mode"] == "approval_required"


def test_load_kev_emergency_skips_synthetic_and_not_detected(tmp_path):
    eng = tmp_path / "eng"
    (eng / "intel").mkdir(parents=True)
    items = [
        {"cve": "CVE-1", "asset": "10.0.0.1", "state": "open"},
        {"cve": "CVE-2", "asset": "10.0.0.2", "state": "open", "still_detected": False},
        {"cve": "CVE-3", "asset": "10.0.0.3", "state": "open", "synthetic": "true"},
        {"cve": "CVE-4", "asset": "10.0.0.4", "state": "open", "synthetic": True},
        {"cve": "CVE-5", "asset": "10.0.0.5", "state": "open", "demo_mode": True},
    ]
    (eng / "intel" / "kev-emergency.json").write_text(json.dumps({"items": items}), encoding="utf-8")
    got = load_kev_emergency(eng)
    assert got["assessed"] is True
    assert [i["cve"] for i in got["items"]] == ["CVE-1"]
    assert {i["cve"] for i in load_kev_emergency(eng, include_synthetic=True)["items"]} == {"CVE-1", "CVE-3", "CVE-4", "CVE-5"}
    (eng / "intel" / "kev-emergency.json").write_text(
        json.dumps({"synthetic": True, "items": items[:1]}), encoding="utf-8")
    stamped = load_kev_emergency(eng)
    assert stamped["assessed"] is False and stamped["items"] == []


# ---------------------------------------------------------------- deception
def test_location_host_parsing():
    assert location_host(BS * 2 + "backup01" + BS + "share") == "backup01"
    assert location_host("//esxi01/share") == "esxi01"
    assert location_host("https://dc01.corp.example.internal/x") == "dc01.corp.example.internal"
    assert location_host("dc01") == "dc01"
    assert location_host("dc01:/srv/x") == "dc01"
    assert location_host("C:" + BS + "x" + BS + "y") == ""
    assert classify_location(BS * 2 + "fs01.corp.example.internal" + BS + "it$") == []


OWNER, APPROVER, ROUTE = "Aroha Ngata", "Ben Lee", "Sentinel rule DC-canary -> SOC on-call"


@pytest.mark.parametrize("kwargs", [
    {"params": {"path": BS * 2 + "backup01" + BS + "share" + BS + "passwords.xlsx"}},
    {"params": {"path": BS * 2 + "fs01.corp.example.internal" + BS + "it$" + BS + "creds.txt"}, "location": "dc01"},
    {"params": {"path": "//esxi-mgmt01/vol/creds.txt"}},
])
def test_deception_refuses_never_touch_locations(tmp_path, kwargs):
    with pytest.raises(reg.DeceptionError, match="never-auto-touch"):
        reg.plan_token(tmp_path, "canary_file", kwargs["params"], owner=OWNER, approver=APPROVER,
                       alert_route=ROUTE, location=kwargs.get("location", ""),
                       now=datetime(2026, 11, 18, tzinfo=timezone.utc), write=False)


def test_deception_still_plans_on_ordinary_file_server(tmp_path):
    e = reg.plan_token(tmp_path, "canary_file",
                       {"path": BS * 2 + "fs01.corp.example.internal" + BS + "it$" + BS + "creds.txt"},
                       owner=OWNER, approver=APPROVER, alert_route=ROUTE,
                       location=BS * 2 + "fs01.corp.example.internal" + BS + "it$",
                       now=datetime(2026, 11, 18, tzinfo=timezone.utc) + timedelta(0), write=False)
    assert e["status"] == "planned"


# ---------------------------------------------------------------- verifier round 2 regressions
GLUED_NAMES = [
    ("PRODPLC01", "ot"), ("LINEPLC7", "ot"), ("plcline3", "ot"), ("lineplc07", "ot"), ("plcline4", "ot"),
    ("CORPHMI2", "ot"), ("linehmi3", "ot"), ("hmipanel2", "ot"), ("corpbms01", "ot"), ("bmsctl01", "ot"),
    ("fieldrtu5", "ot"), ("rtugw01", "ot"), ("prodplcline7", "ot"),
    ("xenhost01", "hypervisor"), ("XENAPP01", "hypervisor"), ("prodvcsa01", "hypervisor"),
    ("hostxenapp01", "hypervisor"), ("esxhost01", "hypervisor"),
    ("vbrproxy", "backup"), ("vbrproxy01", "backup"), ("labvbrnyc7", "backup"),
    ("HQDC01", "domain_controller"), ("CORPDC01", "domain_controller"), ("SRVDC01", "domain_controller"),
    ("NYCDC02", "domain_controller"), ("WINDC01", "domain_controller"),
]
_GOV_CLASS = {"backup": "backup_server"}


@pytest.mark.parametrize("name, cls", GLUED_NAMES)
def test_glued_hostnames_every_lane(name, cls):
    """Legacy containment name regexes caught these; the shared classifier must too, in every lane."""
    assert cls in classify(name)
    assert governance.never_touch_class(name) == _GOV_CLASS.get(cls, cls)
    host = {"hostname": name, "class": "server"}
    assert cls in never_auto_touch_reasons(host)
    assert intel_nat(host) is True
    d = decide_auto_patch({"cve": "CVE-2026-0001", "asset": "10.0.0.9", "kev": True},
                          {"ip": "10.0.0.9", **host}, _cfg(), NOW)
    assert d["mode"] == "approval_required" and cls in d["checks"]["never_auto_touch"]


def test_glued_hostname_refused_by_containment():
    if not (FIX / "containment-request.sample.json").is_file():
        pytest.skip("respond fixtures not present")
    scope = json.loads((FIX / "scope.sample.json").read_text(encoding="utf-8"))
    now = datetime(2026, 11, 18, 12, 0, tzinfo=timezone.utc)
    for name in ("PRODPLC01", "linehmi3", "xenhost01", "vbrproxy", "HQDC01"):
        req = json.loads((FIX / "containment-request.sample.json").read_text(encoding="utf-8"))
        req["target_asset"] = {"hostname": name}
        res = containment.evaluate_request(req, scope=scope, execute=True, now=now)
        assert res["decision"] == "REFUSED", name


@pytest.mark.parametrize("asset", [
    {"Hostname": "dc01"}, {"HostName": "dc01"}, {"Role": "domain controller"}, {"ROLE": "Domain Controller"},
    {"assetRole": "domain controller"}, {"computer": "dc01"}, {"attributes": {"role": "domain controller"}},
    {"Attributes": {"DNSHostName": "dc01.corp.example.internal"}},
])
def test_key_case_and_nesting(asset):
    assert "domain_controller" in classify(asset)
    assert governance.never_touch_class(asset) == "domain_controller"


@pytest.mark.parametrize("asset", [
    {"flags": {"neverAutoTouch": True}}, {"neverAutoTouch": [True]}, {"never_isolate": ["yes"]},
    {"meta": {"inner": {"NEVER-TOUCH": "true"}}},
])
def test_nested_and_list_flags(asset):
    assert never_touch_flagged(asset)
    assert classify({"hostname": "srv-app1", **asset})[0] == "explicit"
    assert governance.never_touch_class({"hostname": "srv-app1", **asset}) == "operator_flagged"


def test_empty_list_flag_is_not_set():
    assert not never_touch_flagged({"neverAutoTouch": []})
    assert not never_touch_flagged({"neverAutoTouch": [False, "no"]})


def test_opaque_identifiers_are_not_classified():
    import random
    import string
    import uuid as _uuid
    rnd = random.Random(1)
    for _ in range(2000):
        a = {"id": str(_uuid.UUID(int=rnd.getrandbits(128), version=4)), "hostname": "web01", "class": "workstation"}
        assert classify(a) == [], a
        assert governance.never_touch_class(a) is None, a
        inst = "i-0" + "".join(rnd.choice("0123456789abcdef") for _ in range(16))
        assert classify({"id": inst, "hostname": "web01"}) == [], inst
        desk = "DESKTOP-" + "".join(rnd.choice(string.ascii_uppercase + string.digits) for _ in range(7))
        assert classify(desk) == [], desk
        assert governance.never_touch_class(desk) is None, desk
    for name in ("DESKTOP-PH4J1DC", "DESKTOP-5BK4HOJ", "DESKTOP-PLC3AWD", "EC2AMAZ-4BDC7A2",
                 "9e6083fc-dc25-47eb-8a1b-0123456789ab", "i-0fea94ee0dc57ad9e"):
        assert classify(name) == [], name
        assert governance.never_touch_class(name) is None, name
    # A real DC name in a default-name domain suffix is still caught.
    assert "domain_controller" in classify("dc01.corp.example.internal")


@pytest.mark.parametrize("asset", [
    {"hostname": "app01", "description": "HashiCorp Vault client"},
    {"hostname": "web01", "os": "Windows 11", "products": [{"name": "Microsoft Hyper-V"}]},
    {"hostname": "mail01", "products": [{"vendor": "veeam", "product": "agent"}]},
    {"hostname": "ws02", "software": ["Veeam Agent for Microsoft Windows", "VMware vSphere Client"]},
    {"hostname": "ws03", "notes": "user hot desk, dc power supply"},
])
def test_free_text_and_products_negatives(asset):
    assert classify(asset) == []


@pytest.mark.parametrize("asset, cls", [
    ({"hostname": "srv9", "products": [{"vendor": "veeam", "product": "Backup & Replication"}]}, "backup"),
    ({"hostname": "srv8", "os": "Windows Server 2022", "products": [{"name": "Microsoft Hyper-V"}]}, "hypervisor"),
    ({"hostname": "srv7", "description": "Primary domain controller for corp"}, "domain_controller"),
    # The KEV lane always matched "backup" inside notes; kept (lean towards excluding).
    ({"hostname": "ws01", "notes": "no backup agent installed"}, "backup"),
])
def test_free_text_and_products_positives(asset, cls):
    assert cls in classify(asset)


@pytest.mark.parametrize("loc, host, cls", [
    (BS * 2 + "." + BS + "UNC" + BS + "dc01" + BS + "c$" + BS + "x.txt", "dc01", "domain_controller"),
    (BS * 2 + "?" + BS + "UNC" + BS + "esxi01" + BS + "x", "esxi01", "hypervisor"),
    ("file:////dc01/sysvol", "dc01", "domain_controller"),
    ("file://dc01/sysvol", "dc01", "domain_controller"),
    ("/mnt/backup01/share", "", "backup"),
    ("/net/esxi01/vmfs", "", "hypervisor"),
    (BS * 2 + "10.0.0.9" + BS + "veeam-repo" + BS + "x.txt", "10.0.0.9", "backup"),
    ("dc01" + BS + "C$" + BS + "temp", "dc01", "domain_controller"),
])
def test_location_forms(loc, host, cls):
    assert location_host(loc) == host
    assert cls in classify_location(loc)


@pytest.mark.parametrize("loc", [
    BS * 2 + "." + BS + "UNC" + BS + "dc01" + BS + "c$" + BS + "x.txt",
    "file:////dc01/sysvol",
    "/mnt/backup01/share",
    "/net/esxi01/vmfs",
    BS * 2 + "10.0.0.9" + BS + "veeam-repo" + BS + "x.txt",
    "dc01" + BS + "C$" + BS + "temp",
])
def test_deception_refuses_location_forms(tmp_path, loc):
    with pytest.raises(reg.DeceptionError, match="never-auto-touch"):
        reg.plan_token(tmp_path, "canary_file", {"path": loc}, owner=OWNER, approver=APPROVER,
                       alert_route=ROUTE, now=datetime(2026, 11, 18, tzinfo=timezone.utc), write=False)
