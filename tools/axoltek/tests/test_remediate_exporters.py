# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""R-4 / R-5 exporters and change tickets: golden files, REVIEW-BEFORE-RUN
banner everywhere, argv-only Ansible, CSV formula-injection protection, SLA
due dates, Tier-3 approver fields."""
import csv
import io
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from axoltek.remediation.catalogue import load_catalogue
from axoltek.remediation.exporters import (
    export_ansible,
    export_aws_scp,
    export_azure_policy,
    export_gpo_baseline,
    export_wsus,
)
from axoltek.remediation.tickets import build_change_ticket, due_date, export_tickets

GOLDEN = Path(__file__).parent / "fixtures" / "remediate" / "golden"
NOW = datetime(2026, 11, 18, 3, 0, tzinfo=timezone.utc)
REGEN = os.environ.get("AXOLTEK_REGEN_GOLDEN") == "1"

ITEMS = [
    {"id": "REM-0001", "title": "Firefox KEV CVE-2026-0001", "asset": "ws-01", "asset_os": "windows",
     "entry_id": "pkg-winget-upgrade", "params": {"package": "Mozilla.Firefox", "previous_version": "131.0.2"},
     "severity": "critical", "kev": True, "cve": "CVE-2026-0001", "due_by": "2026-11-21T00:00:00+00:00",
     "kb": None, "ring": "pilot", "finding_id": "F-0101"},
    {"id": "REM-0002", "title": "OpenSSH KEV CVE-2026-0003", "asset": "web-01", "asset_os": "debian",
     "entry_id": "pkg-apt-upgrade", "params": {"package": "openssh-server", "previous_version": "1:9.2p1-2+deb12u3"},
     "severity": "high", "kev": True, "cve": "CVE-2026-0003", "sla_hours": 72, "ring": "broad", "finding_id": "F-0102"},
    {"id": "REM-0003", "title": "MySQL app user holds FILE", "asset": "db-01", "asset_os": "debian",
     "entry_id": "mysql-file-privilege-revoke", "params": {"db_user": "app_web", "db_host": "10.0.0.%"},
     "severity": "high", "kev": False, "finding_id": "F-0103"},
    {"id": "REM-0004", "title": "Windows CU", "asset": "srv-02", "kb": "KB5046617", "cve": "CVE-2026-0005",
     "severity": "critical", "ring": "prod", "due_by": "2026-11-25T00:00:00+00:00"},
    {"id": "REM-0005", "title": "=HYPERLINK(\"http://evil\")", "asset": "srv-03", "kb": "KB5046617",
     "cve": "CVE-2026-0006", "severity": "medium", "ring": "prod", "due_by": "2026-11-24T00:00:00+00:00"},
    {"id": "REM-0006", "title": "bad kb", "asset": "srv-04", "kb": "KB123; drop"},
]


@pytest.fixture(scope="module")
def cat():
    return load_catalogue(public_keys=[])  # shipped catalogue; signature state irrelevant for exports


def _norm(text: str) -> str:
    # catalogue hash / signature state change whenever the catalogue is edited or signed
    return re.sub(r"# Catalogue version .*", "# Catalogue version <normalised>", text)


def _golden(name: str, actual: str):
    p = GOLDEN / name
    if REGEN or not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(actual, encoding="utf-8", newline="\n")
        if not REGEN:
            pytest.fail(f"golden file {name} was missing and has been created; re-run")
    expected = p.read_text(encoding="utf-8")
    assert actual == expected, f"golden mismatch for {name} (set AXOLTEK_REGEN_GOLDEN=1 to update after review)"


# ---------------------------------------------------------------- ansible
def test_ansible_golden(cat):
    _golden("ansible-playbook.yml", _norm(export_ansible(ITEMS, cat, now=NOW)))


def test_ansible_is_argv_only_and_gated(cat):
    y = export_ansible(ITEMS, cat, now=NOW)
    assert y.startswith("# ====")
    assert "REVIEW-BEFORE-RUN - DO NOT EXECUTE AUTOMATICALLY" in y
    assert "axoltek_review_ack: false" in y and "ansible.builtin.assert" in y
    assert "ansible.builtin.shell" not in y and "win_shell" not in y and "raw:" not in y
    assert "ansible.windows.win_command" in y  # ws-01 is Windows
    assert "rescue:" in y
    assert '"apt-get", "install", "-y", "--allow-downgrades", "openssh-server=1:9.2p1-2+deb12u3"' in y
    assert "# Skipped items" in y  # KB-only items have no catalogue entry


def test_ansible_refuses_hostile_hostnames_and_params(cat):
    y = export_ansible([{"id": "X", "asset": "web-01\n- hosts: all", "entry_id": "pkg-apt-upgrade",
                         "params": {"package": "openssh-server"}},
                        {"id": "Y", "asset": "web-02", "entry_id": "pkg-apt-upgrade",
                         "params": {"package": "x;id"}}], cat, now=NOW)
    assert "- hosts: all" not in y.replace("#   ", "")
    assert "hosts:" not in y
    assert y.count("Skipped") == 1 and "X:" in y and "Y:" in y


# ---------------------------------------------------------------- GPO / Intune
def test_gpo_baseline_golden(cat):
    out = export_gpo_baseline(cat, now=NOW)
    _golden("gpo-baseline.json", json.dumps({**out["json"], "catalogue_version": "<n>"}, indent=2) + "\n")
    _golden("gpo-baseline.reg", out["reg"].replace("\r\n", "\n"))
    ids = {s["entry_id"] for s in out["json"]["settings"]}
    assert {"win-smb-signing-enforce", "win-ldap-signing-enforce", "win-ntlmv1-disable-enforce"} <= ids
    assert out["reg"].startswith("Windows Registry Editor Version 5.00")
    smb = next(s for s in out["json"]["settings"] if s["entry_id"] == "win-smb-signing-enforce")
    assert smb["data"] == "1" and smb["rollback_data"] == "0"


# ---------------------------------------------------------------- Azure / AWS
def test_azure_policy_golden_and_stage_effects():
    a = export_azure_policy("audit", now=NOW)
    _golden("azure-policy-audit.json", json.dumps(a, indent=2) + "\n")
    e = export_azure_policy("enforce", now=NOW)
    for d in a["policyDefinitions"]:
        assert d["properties"]["parameters"]["effect"]["defaultValue"] == "Audit"
    for d in e["policyDefinitions"]:
        assert d["properties"]["parameters"]["effect"]["defaultValue"] == "Deny"
    assert "REVIEW-BEFORE-RUN" in a["_banner"]
    with pytest.raises(ValueError):
        export_azure_policy("yolo")
    with pytest.raises(ValueError):
        export_azure_policy("audit", controls=["nope"])


def test_aws_scp_golden_and_validation():
    s = export_aws_scp(exempt_role_arns=["arn:aws:iam::123456789012:role/BreakGlass"], now=NOW)
    _golden("aws-scp.json", json.dumps(s, indent=2) + "\n")
    assert all(st["Effect"] == "Deny" for st in s["policy"]["Statement"])
    with pytest.raises(ValueError):
        export_aws_scp(exempt_role_arns=["*"])
    with pytest.raises(ValueError):
        export_aws_scp(controls=["allow-everything"])


# ---------------------------------------------------------------- WSUS
def test_wsus_golden_and_safety():
    w = export_wsus(ITEMS, now=NOW)
    _golden("wsus-approvals.csv", w["csv"])
    rows = list(csv.DictReader(io.StringIO(w["csv"])))
    assert len(rows) == 1 and rows[0]["KB"] == "KB5046617"
    assert rows[0]["Deadline"] == "2026-11-24T00:00:00+00:00"  # earliest due date wins
    assert rows[0]["Assets"] == "2" and rows[0]["Review"] == "REVIEW-BEFORE-RUN"
    assert w["json"]["rejected_kb"] == ["KB123; drop"]


# ---------------------------------------------------------------- tickets
def test_due_date_rules():
    assert due_date({"due_by": "2026-11-21T00:00:00Z"}, NOW) == "2026-11-21T00:00:00+00:00"
    assert due_date({"sla_hours": 72}, NOW) == "2026-11-21T03:00:00+00:00"
    assert due_date({"kev": True}, NOW) == "2026-11-21T03:00:00+00:00"
    assert due_date({"severity": "critical"}, NOW) == "2026-11-25T03:00:00+00:00"
    assert due_date({"severity": "low"}, NOW) == "2027-05-17T03:00:00+00:00"


def test_ticket_fields_and_tier3(cat):
    t = build_change_ticket(ITEMS[0], cat, approvers={"requester": "op", "technical_approver": "ta"}, now=NOW)
    assert t["review_banner"] == "REVIEW-BEFORE-RUN"
    assert t["change_type"] == "emergency" and t["due_by"] == "2026-11-21T00:00:00+00:00"
    assert "Rollback argv: winget install" in t["rollback_plan"]
    assert t["argv_sha256"] and "ciso_approver" not in t
    dc = build_change_ticket({"asset": "dc-01", "entry_id": "win-smb-signing-audit", "severity": "high"}, cat,
                             asset={"hostname": "dc-01", "roles": ["domain controller"]}, now=NOW)
    assert dc["tier"] == 3 and "ciso_approver" in dc and "change_ticket_ref" in dc
    pu = build_change_ticket({"asset": "corp", "entry_id": "ad-protected-users-add",
                              "params": {"account": "adm-x"}}, cat, now=NOW)
    assert pu["tier"] == 3
    bad = build_change_ticket({"asset": "x", "entry_id": "pkg-apt-upgrade", "params": {"package": "a;b"}}, cat, now=NOW)
    assert bad["argv_sha256"] is None and any("could not be rendered" in s for s in bad["implementation_plan"])


@pytest.mark.parametrize("system", ["jira", "servicenow", "thehive"])
def test_ticket_exports_golden(cat, system):
    out = export_tickets(ITEMS[:3] + [ITEMS[4]], cat, system=system,
                         approvers={"requester": "Ops Lead", "technical_approver": "Sys Admin",
                                    "change_approver": "CAB"}, now=NOW)
    _golden(f"tickets-{system}.csv", out["csv"])
    body = json.loads(json.dumps(out["json"]))
    if system == "jira":
        for iss in body["issueUpdates"]:
            iss["axoltek"]["catalogue_version"] = "<n>"
    _golden(f"tickets-{system}.json", json.dumps(body, indent=2) + "\n")
    assert "REVIEW-BEFORE-RUN" in out["csv"] and "REVIEW-BEFORE-RUN" in json.dumps(out["json"])
    # formula injection neutralised: no cell may start with = + - @
    for row in csv.reader(io.StringIO(out["csv"])):
        for cell in row:
            assert not cell[:1] in ("=", "+", "@"), cell
            assert not (cell[:1] == "-" and cell[1:2] != "-"), cell


def test_ticket_unknown_system(cat):
    with pytest.raises(ValueError):
        export_tickets(ITEMS[:1], cat, system="email", now=NOW)


def test_ansible_neutralises_jinja_in_untrusted_item_id(cat):
    y = export_ansible([{"id": "{{ lookup('pipe','id') }}{% raw %}", "asset": "web-01",
                         "entry_id": "pkg-apt-upgrade",
                         "params": {"package": "openssh-server", "previous_version": "1.0"}}], cat, now=NOW)
    assert "{{" not in y and "{%" not in y and "hosts:" in y
