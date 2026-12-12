# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""patch/hardening_rules: declarative rule engine, grouped F-HARDEN findings, check results, licensing.

Offline and deterministic. Host-config data is SYNTHETIC and built in-test (RFC 5737 documentation
addresses); no network, no hosts, no secrets.
"""
import copy
import json
import re
from pathlib import Path

import pytest

from axoltek.guard import check_results as CR
from axoltek.patch import hardening_rules as H

REPO = Path(__file__).resolve().parents[3]
RULES_DIR = REPO / "data" / "hardening"
RUN_ID = "20261128T050000Z-0a1b2c"

# A fully hardened Windows client: every shipped Windows rule passes on these facts.
WIN_GOOD = {
    "os.family": "windows", "os.installation_type": "Client", "os.is_dc": False, "os.build": 22631,
    "updates.rebootRequired": False, "updates.autoEnabled": True,
    "defender.realtime": True, "defender.sigAgeDays": 1, "defender.tamperProtected": True,
    "bitlocker.osVolumeProtected": True, "smb1.serverEnabled": False, "smb.serverSigningRequired": True,
    "llmnr.disabled": True,
    "firewall.domain.enabled": True, "firewall.private.enabled": True, "firewall.public.enabled": True,
    "firewall.domain.inboundBlock": True, "firewall.private.inboundBlock": True,
    "firewall.public.inboundBlock": True,
    "laps.mode": "windows", "rdp.enabled": True, "rdp.nla": True, "ps.scriptBlockLogging": True,
    "ps.v2Present": False, "localAdmins.nonDefaultCount": 1, "localAdmins.nonDefault": ["EXAMPLE\\helpdesk"],
    "wdigest.useLogonCredential": False, "lsa.runAsPPL": True, "lsa.lmCompatibilityLevel": 5,
    "uac.enabled": True, "spooler.running": True, "eventlog.securityMaxSizeKB": 196608,
}
LNX_GOOD = {
    "os.family": "linux", "os.id": "ubuntu", "updates.rebootRequired": False, "updates.autoEnabled": True,
    "kernel.rebootPending": False, "kernel.aslr": 2, "net.ipForward": False, "net.legacyServicesListening": [],
    "ssh.permitRootLogin": "no", "ssh.passwordAuthentication": False, "ssh.permitEmptyPasswords": False,
    "fw.active": "ufw", "accounts.uid0Count": 1, "accounts.uid0NonRoot": [], "perms.shadowWorldReadable": False,
    "perms.passwdWorldWritable": False, "perms.sshdConfigWorldWritable": False, "mac.enabled": True,
    "audit.auditdActive": True, "time.synchronized": True,
}


def _host(ip, collector, facts, **kw):
    h = {"ip": ip, "collector": collector, "run_id": RUN_ID, "collected_at": "2026-11-28T04:00:00Z",
         "reach_status": "ok", "facts": facts, "not_collected": []}
    h.update(kw)
    return h


def _eng(tmp_path, hosts, sub=None):
    eng = tmp_path / "eng"
    d = eng / "assets" / sub if sub else eng / "assets"
    d.mkdir(parents=True, exist_ok=True)
    (eng / "findings").mkdir(exist_ok=True)
    (d / "host-config.json").write_text(json.dumps(
        {"schema": "axoltek.host-config/1", "generated_at": "2026-11-28T04:00:00Z", "hosts": hosts}),
        encoding="utf-8")
    return eng


def _rule(test, applies=None, rid="AXH-WIN-900", platform="windows"):
    r = {"id": rid, "platform": platform, "severity": "Medium", "title": "Synthetic rule",
         "what": "w", "why": "y", "fix": "f", "verify": "v", "test": test,
         "refs": {"cis": [], "msBaseline": [], "verified": False}}
    if applies is not None:
        r["applies"] = applies
    return r


def _doc(rules, platform="windows"):
    return {"schema": H.SCHEMA, "license": "Apache-2.0", "provenance": "Synthetic test rules.",
            "platform": platform, "rules": rules}


def _parse(path):
    out = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        k, v = line.split(":", 1)
        out[k.strip()] = v.strip()
    return out


@pytest.fixture(scope="module")
def rules():
    return H.load_rules()


# ------------------------------------------------------------------------------------ operators

@pytest.mark.parametrize("cond,facts,expected", [
    ({"fact": "laps.mode", "op": "eq", "value": "none"}, {"laps.mode": "none"}, "fail"),
    ({"fact": "laps.mode", "op": "eq", "value": "none"}, {"laps.mode": "windows"}, "pass"),
    ({"fact": "laps.mode", "op": "ne", "value": "windows"}, {"laps.mode": "legacy"}, "fail"),
    ({"fact": "laps.mode", "op": "in", "value": ["none", "legacy"]}, {"laps.mode": "legacy"}, "fail"),
    ({"fact": "laps.mode", "op": "not_in", "value": ["windows"]}, {"laps.mode": "windows"}, "pass"),
    ({"fact": "defender.sigAgeDays", "op": "gt", "value": 7}, {"defender.sigAgeDays": 8}, "fail"),
    ({"fact": "defender.sigAgeDays", "op": "gt", "value": 7}, {"defender.sigAgeDays": 7}, "pass"),
    ({"fact": "defender.sigAgeDays", "op": "gte", "value": 7}, {"defender.sigAgeDays": 7}, "fail"),
    ({"fact": "lsa.lmCompatibilityLevel", "op": "lt", "value": 5}, {"lsa.lmCompatibilityLevel": 3}, "fail"),
    ({"fact": "lsa.lmCompatibilityLevel", "op": "lte", "value": 4}, {"lsa.lmCompatibilityLevel": 5}, "pass"),
    ({"fact": "uac.enabled", "op": "is_false"}, {"uac.enabled": False}, "fail"),
    ({"fact": "uac.enabled", "op": "is_true"}, {"uac.enabled": False}, "pass"),
    ({"fact": "uac.enabled", "op": "false"}, {"uac.enabled": False}, "fail"),      # alias
    ({"fact": "uac.enabled", "op": "true"}, {"uac.enabled": True}, "fail"),        # alias
    ({"fact": "uac.enabled", "op": "exists"}, {"uac.enabled": False}, "fail"),
    ({"fact": "uac.enabled", "op": "exists"}, {}, "pass"),
    ({"fact": "uac.enabled", "op": "missing"}, {}, "fail"),
    ({"fact": "localAdmins.nonDefault", "op": "count_gt", "value": 1}, {"localAdmins.nonDefault": ["a", "b"]}, "fail"),
    ({"fact": "localAdmins.nonDefault", "op": "count_gt", "value": 2}, {"localAdmins.nonDefault": ["a", "b"]}, "pass"),
])
def test_operators(cond, facts, expected):
    r = _rule(H._norm_cond(cond))
    assert H.evaluate(r, facts) == expected


def test_missing_fact_is_not_evaluated_never_fail():
    r = _rule({"fact": "smb1.serverEnabled", "op": "is_true"})
    assert H.evaluate(r, {}) == "not_evaluated"
    assert H.evaluate(r, {"smb1.serverEnabled": None}) == "not_evaluated"


@pytest.mark.parametrize("cond,facts", [
    ({"fact": "uac.enabled", "op": "is_false"}, {"uac.enabled": 0}),            # int is not a bool
    ({"fact": "defender.sigAgeDays", "op": "gt", "value": 7}, {"defender.sigAgeDays": "30"}),
    ({"fact": "defender.sigAgeDays", "op": "gt", "value": 7}, {"defender.sigAgeDays": True}),
    ({"fact": "laps.mode", "op": "eq", "value": "none"}, {"laps.mode": 0}),
    ({"fact": "localAdmins.nonDefault", "op": "count_gt", "value": 0}, {"localAdmins.nonDefault": "abc"}),
])
def test_wrong_type_is_not_evaluated(cond, facts):
    assert H.evaluate(_rule(cond), facts) == "not_evaluated"


def test_any_all_groups_and_missing_member():
    any_r = _rule({"any": [{"fact": "firewall.domain.enabled", "op": "is_false"},
                           {"fact": "firewall.public.enabled", "op": "is_false"}]})
    assert H.evaluate(any_r, {"firewall.domain.enabled": True, "firewall.public.enabled": False}) == "fail"
    assert H.evaluate(any_r, {"firewall.domain.enabled": True, "firewall.public.enabled": True}) == "pass"
    # contract 3.9: any referenced test fact missing -> not evaluated
    assert H.evaluate(any_r, {"firewall.domain.enabled": True}) == "not_evaluated"
    all_r = _rule({"all": [{"fact": "rdp.enabled", "op": "is_true"}, {"fact": "rdp.nla", "op": "is_false"}]})
    assert H.evaluate(all_r, {"rdp.enabled": True, "rdp.nla": False}) == "fail"
    assert H.evaluate(all_r, {"rdp.enabled": False, "rdp.nla": False}) == "pass"


def test_applies():
    r = _rule({"fact": "spooler.running", "op": "is_true"}, applies={"fact": "os.is_dc", "op": "is_true"})
    assert H.evaluate(r, {"os.is_dc": False, "spooler.running": True}) == "not_applicable"
    assert H.evaluate(r, {"os.is_dc": True, "spooler.running": True}) == "fail"
    assert H.evaluate(r, {"spooler.running": True}) == "not_evaluated"     # cannot tell if it applies


# ------------------------------------------------------------------------------------ validation

def test_shipped_rules_load_and_cover_contract_ids(rules):
    ids = [r["id"] for r in rules]
    assert ids == sorted(ids, key=lambda i: (i[:7] != "AXH-WIN", i))
    assert [i for i in ids if i.startswith("AXH-WIN-")] == [f"AXH-WIN-{n:03d}" for n in range(1, 22)]
    assert [i for i in ids if i.startswith("AXH-LNX-")] == [f"AXH-LNX-{n:03d}" for n in range(1, 17)]


def test_shipped_rules_only_use_contract_fact_keys(rules):
    for r in rules:
        known = H.facts_for_platform(r["platform"])
        for cond in [r["test"]] + ([r["applies"]] if r.get("applies") else []):
            leaves = cond.get("all") or cond.get("any") or [cond]
            for leaf in leaves:
                assert leaf["fact"] in known, (r["id"], leaf["fact"])


def test_contract_fact_tables_match_windows_collector():
    from axoltek.patch import win_inventory
    assert set(win_inventory.WINDOWS_FACT_KEYS) == set(H.COMMON_FACTS) | set(H.WINDOWS_FACTS)


def test_contract_fact_tables_cover_linux_collector():
    from axoltek.patch import linux_ssh
    emitted = {k for keys in linux_ssh._FACT_KEYS.values() for k in keys}
    assert emitted <= set(H.COMMON_FACTS) | set(H.LINUX_FACTS)


@pytest.mark.parametrize("mutate,needle", [
    (lambda r: r["test"].update(fact="no.such.fact"), "unknown fact"),
    (lambda r: r["test"].update(fact="ssh.permitRootLogin"), "unknown fact"),     # Linux key in a Windows rule
    (lambda r: r["test"].update(op="regex"), "unknown op"),
    (lambda r: r["test"].update(value=1), "takes no value"),
    (lambda r: r.update(id="AXH-LNX-001"), "prefix"),
    (lambda r: r.update(id="WIN-1"), "id must"),
    (lambda r: r.update(severity="Severe"), "severity"),
    (lambda r: r.update(title="x" * 91), "title"),
    (lambda r: r.update(fix="x" * 401), "fix"),
    (lambda r: r.update(script="rm -rf /"), "unexpected keys"),
    (lambda r: r["refs"]["cis"].append({"benchmark": "B", "version": "1", "id": "1.2", "text": "x"}), "exactly"),
    (lambda r: r["refs"]["cis"].append({"benchmark": "B", "version": "1", "id": "1.2a"}), "section number"),
    (lambda r: r["refs"]["msBaseline"].append({"baseline": "B", "setting": "x"}), "exactly"),
    (lambda r: r["refs"].pop("verified"), "verified"),
    (lambda r: r.update(test={"any": [{"all": [{"fact": "uac.enabled", "op": "is_true"}]}]}), "nested"),
    (lambda r: r.update(test={"fact": "defender.sigAgeDays", "op": "gt", "value": "7"}), "number"),
    (lambda r: r.update(test={"fact": "uac.enabled", "op": "count_gt", "value": 1}), "list fact"),
])
def test_validate_rejects(mutate, needle):
    r = _rule({"fact": "uac.enabled", "op": "is_false"})
    mutate(r)
    probs = H.validate_rules(_doc([r]))
    assert probs and any(needle in p for p in probs), probs


def test_validate_rejects_bad_file_level_fields_and_duplicates():
    r = _rule({"fact": "uac.enabled", "op": "is_false"})
    assert any("duplicate" in p for p in H.validate_rules(_doc([r, copy.deepcopy(r)])))
    for key in ("schema", "license", "provenance"):
        d = _doc([r])
        d.pop(key)
        assert H.validate_rules(d), key


def test_load_rules_raises_on_bad_file(tmp_path):
    bad = _doc([_rule({"fact": "no.such", "op": "is_true"})])
    (tmp_path / "windows.json").write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(ValueError):
        H.load_rules(tmp_path)


# ------------------------------------------------------------------------------------ licensing

def _rule_files():
    files = sorted(RULES_DIR.glob("*.json"))
    assert {f.name for f in files} == {"windows.json", "linux.json"}
    return [(f, json.loads(f.read_text(encoding="utf-8"))) for f in files]


def test_licensing_file_fields():
    for f, doc in _rule_files():
        assert doc["license"] == "Apache-2.0", f.name
        assert isinstance(doc.get("provenance"), str) and "original axoltek" in doc["provenance"].lower(), f.name
        assert "no benchmark text" in doc["provenance"].lower(), f.name
        assert doc["schema"] == "axoltek.hardening-rules/1"


def test_licensing_refs_are_ids_only_and_unverified():
    cis_id = re.compile(r"^\d+(\.\d+){0,6}$")
    for f, doc in _rule_files():
        for r in doc["rules"]:
            refs = r["refs"]
            assert set(refs) <= {"cis", "msBaseline", "verified"}, r["id"]
            assert refs["verified"] is False, r["id"]                    # owner decision 2
            for c in refs.get("cis", []):
                assert set(c) == {"benchmark", "version", "id"}, r["id"]
                assert cis_id.match(c["id"]), (r["id"], c["id"])
            for m in refs.get("msBaseline", []):
                assert set(m) == {"baseline", "setting_id"}, r["id"]
                assert " " not in m["setting_id"], (r["id"], m)           # an identifier, not a sentence


def test_licensing_text_lengths_and_shape():
    for f, doc in _rule_files():
        for r in doc["rules"]:
            assert H.RULE_ID_RE.match(r["id"]), r["id"]
            assert len(r["title"]) <= 90 and not r["title"].endswith("."), r["id"]
            assert not re.search(r"\b(shall|should|must)\b", r["title"], re.I), r["id"]
            for k in ("title", "what", "why", "fix", "verify"):
                assert 0 < len(r[k]) <= 400, (r["id"], k)


def test_reuse_covers_rule_files():
    text = (REPO / "REUSE.toml").read_text(encoding="utf-8")
    assert '"data/**"' in text


def test_rule_files_have_no_personal_data():
    blob = "\n".join(f.read_text(encoding="utf-8") for f in RULES_DIR.glob("*.json"))
    assert not re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", blob)
    # rule text (not the CIS section ids, which can look like dotted quads) carries no IP address
    for _f, doc in _rule_files():
        for r in doc["rules"]:
            text = " ".join(r[k] for k in ("title", "what", "why", "fix", "verify"))
            assert not re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text), r["id"]


def test_every_shipped_rule_is_mapped_in_check_control_map(rules):
    doc = json.loads((REPO / "data" / "check-control-map.json").read_text(encoding="utf-8-sig"))
    for r in rules:
        assert r["id"] in doc["mappings"], r["id"]


# ------------------------------------------------------------------------------------ shipped rule behaviour

def test_good_hosts_pass_every_rule(rules):
    hosts = [_host("192.0.2.10", "winrm", dict(WIN_GOOD)), _host("192.0.2.20", "ssh", dict(LNX_GOOD))]
    res = H.evaluate_hosts(rules, hosts)
    for r in rules:
        b = res[r["id"]]
        expected_ip = "192.0.2.10" if r["platform"] == "windows" else "192.0.2.20"
        assert b["fail"] == [], r["id"]
        assert b["not_evaluated"] == [], r["id"]          # every shipped rule really evaluates
        assert sorted(b["pass"] + b["not_applicable"]) == [expected_ip], r["id"]
        if r["id"] == "AXH-WIN-017":       # server-only rule on a client
            assert b["not_applicable"] == ["192.0.2.10"]
        elif r["id"] == "AXH-WIN-018":     # DC-only rule on a member computer
            assert b["not_applicable"] == ["192.0.2.10"]


_ALL = None
_DC_FALSE = {"fact": "os.is_dc", "op": "is_false"}
# One row per contract 3.9 table entry: (id, severity, applies, minimal facts that must FAIL the rule).
_CONTRACT_TABLE = [
    ("AXH-WIN-001", "High", _ALL, {"defender.realtime": False}),
    ("AXH-WIN-002", "Medium", _ALL, {"defender.sigAgeDays": 8}),
    ("AXH-WIN-003", "Medium", _ALL, {"defender.tamperProtected": False}),
    ("AXH-WIN-004", "High", _ALL, {"smb1.serverEnabled": True}),
    ("AXH-WIN-005", "Medium", {"fact": "os.installation_type", "op": "eq", "value": "Client"},
     {"bitlocker.osVolumeProtected": False}),
    ("AXH-WIN-006", "Medium", _ALL, {"llmnr.disabled": False}),
    ("AXH-WIN-007", "High", _ALL, {"firewall.public.enabled": False}),
    ("AXH-WIN-008", "Medium", _ALL, {"firewall.private.inboundBlock": False}),
    ("AXH-WIN-009", "Medium", _DC_FALSE, {"laps.mode": "none"}),
    ("AXH-WIN-010", "High", _ALL, {"rdp.enabled": True, "rdp.nla": False}),
    ("AXH-WIN-011", "Low", _ALL, {"ps.scriptBlockLogging": False}),
    ("AXH-WIN-012", "Medium", _ALL, {"ps.v2Present": True}),
    ("AXH-WIN-013", "Medium", _DC_FALSE, {"localAdmins.nonDefaultCount": 3}),
    ("AXH-WIN-014", "High", _ALL, {"wdigest.useLogonCredential": True}),
    ("AXH-WIN-015", "Medium", _ALL, {"lsa.runAsPPL": False}),
    ("AXH-WIN-016", "Medium", _ALL, {"lsa.lmCompatibilityLevel": 4}),
    ("AXH-WIN-017", "Medium", {"fact": "os.installation_type", "op": "in", "value": ["Server", "Server Core"]},
     {"os.installation_type": "Server", "smb.serverSigningRequired": False}),
    ("AXH-WIN-018", "High", {"fact": "os.is_dc", "op": "is_true"}, {"os.is_dc": True, "spooler.running": True}),
    ("AXH-WIN-019", "High", _ALL, {"uac.enabled": False}),
    ("AXH-WIN-020", "Low", _ALL, {"updates.rebootRequired": True}),
    ("AXH-WIN-021", "Low", _ALL, {"eventlog.securityMaxSizeKB": 20480}),
    ("AXH-LNX-001", "High", _ALL, {"ssh.permitRootLogin": "yes"}),
    ("AXH-LNX-002", "Medium", _ALL, {"ssh.passwordAuthentication": True}),
    ("AXH-LNX-003", "Critical", _ALL, {"ssh.permitEmptyPasswords": True}),
    ("AXH-LNX-004", "Medium", _ALL, {"fw.active": "none"}),
    ("AXH-LNX-005", "Low", _ALL, {"updates.autoEnabled": False}),
    ("AXH-LNX-006", "Low", _ALL, {"updates.rebootRequired": True}),
    ("AXH-LNX-007", "Medium", _ALL, {"kernel.rebootPending": True}),
    ("AXH-LNX-008", "High", _ALL, {"accounts.uid0Count": 2}),
    ("AXH-LNX-009", "Critical", _ALL, {"perms.shadowWorldReadable": True}),
    ("AXH-LNX-010", "Low", _ALL, {"mac.enabled": False}),
    ("AXH-LNX-011", "Low", _ALL, {"audit.auditdActive": False}),
    ("AXH-LNX-012", "Low", _ALL, {"net.ipForward": True}),
    ("AXH-LNX-013", "Medium", _ALL, {"kernel.aslr": 1}),
    ("AXH-LNX-014", "High", _ALL, {"net.legacyServicesListening": ["telnet"]}),
    ("AXH-LNX-015", "Low", _ALL, {"time.synchronized": False}),
    ("AXH-LNX-016", "Critical", _ALL, {"perms.sshdConfigWorldWritable": True}),
]


def test_contract_table_has_one_row_per_shipped_rule(rules):
    assert [row[0] for row in _CONTRACT_TABLE] == [r["id"] for r in rules]


@pytest.mark.parametrize("rid,severity,applies,bad", _CONTRACT_TABLE, ids=[row[0] for row in _CONTRACT_TABLE])
def test_shipped_rule_matches_contract_and_fails_on_bad_value(rules, rid, severity, applies, bad):
    rule = {r["id"]: r for r in rules}[rid]
    assert rule["severity"] == severity
    assert rule.get("applies") == applies
    good = WIN_GOOD if rule["platform"] == "windows" else LNX_GOOD
    assert H.evaluate(rule, dict(good, **bad)) == "fail"


def test_platform_isolation(rules):
    # updates.rebootRequired is shared: a Linux host must never appear in the Windows rule and vice versa.
    hosts = [_host("192.0.2.10", "winrm", dict(WIN_GOOD, **{"updates.rebootRequired": True})),
             _host("192.0.2.20", "ssh", dict(LNX_GOOD))]
    res = H.evaluate_hosts(rules, hosts)
    assert res["AXH-WIN-020"]["fail"] == ["192.0.2.10"]
    assert res["AXH-LNX-006"]["fail"] == [] and res["AXH-LNX-006"]["pass"] == ["192.0.2.20"]
    assert "192.0.2.20" not in sum(res["AXH-WIN-020"].values(), [])


def test_platform_from_collector_when_os_family_missing(rules):
    facts = dict(LNX_GOOD)
    facts.pop("os.family")
    res = H.evaluate_hosts(rules, [_host("192.0.2.20", "ssh+sudo", dict(facts, **{"fw.active": "none"}))])
    assert res["AXH-LNX-004"]["fail"] == ["192.0.2.20"]


# ------------------------------------------------------------------------------------ findings + check results

def _bad_windows_fleet(n):
    hosts = []
    for i in range(n):
        f = dict(WIN_GOOD)
        f["smb1.serverEnabled"] = True                 # every host fails AXH-WIN-004
        if i == 0:
            f["wdigest.useLogonCredential"] = True     # one host fails AXH-WIN-014
        hosts.append(_host(f"198.51.100.{i + 1}", "winrm", f))
    return hosts


def test_one_grouped_finding_per_failed_rule(tmp_path):
    eng = _eng(tmp_path, _bad_windows_fleet(12))
    res = H.write_hardening_findings(str(eng), run_id=RUN_ID)
    assert res["counts"]["failed_rules"] == 2 and len(res["written_findings"]) == 2
    files = sorted((eng / "findings").glob("f-harden-*.md"))
    assert [p.name for p in files] == ["f-harden-01-rule_AXH-WIN-004.md", "f-harden-02-rule_AXH-WIN-014.md"]
    f = _parse(files[0])
    assert f["id"] == "F-HARDEN-01" and f["check_id"] == "AXH-WIN-004"
    assert f["asset_key"] == "rule:AXH-WIN-004" and f["workstream"] == "endpoint"
    assert f["confidence"] == "confirmed (credentialed)" and f["match_source"] == "hardening-rules"
    assert f["status"] == "candidate" and f["severity"] == "High"
    assert f["assets"].endswith("(+2 more)") and f["assets"].count(",") == 9
    for i in range(1, 13):                                   # full host list in evidence
        assert re.search(rf"198\.51\.100\.{i}(,|$|;)", f["evidence"]), i
    assert RUN_ID in f["evidence"] and "assets/host-config.json" in f["evidence"]
    assert "(unverified cross-reference)" in f["framework_refs"]
    # Rule text passes through; facts (local admin names) never appear in findings.
    assert "helpdesk" not in "\n".join(p.read_text(encoding="utf-8") for p in files)
    # parses as a normal finding
    from axoltek.report.model import parse_finding_markdown
    parsed = parse_finding_markdown(files[0])
    assert parsed and parsed["asset_key"] == "rule:AXH-WIN-004"


def test_severity_order_and_numbering(tmp_path):
    hosts = [_host("192.0.2.20", "ssh", dict(LNX_GOOD, **{"perms.shadowWorldReadable": True,
                                                          "audit.auditdActive": False,
                                                          "ssh.permitRootLogin": "yes"}))]
    eng = _eng(tmp_path, hosts)
    H.write_hardening_findings(str(eng), run_id=RUN_ID)
    names = sorted(p.name for p in (eng / "findings").glob("f-harden-*.md"))
    assert names == ["f-harden-01-rule_AXH-LNX-009.md", "f-harden-02-rule_AXH-LNX-001.md",
                     "f-harden-03-rule_AXH-LNX-011.md"]


def test_check_results_written_and_sealed(tmp_path, rules):
    hosts = _bad_windows_fleet(2)
    hosts[1]["facts"].pop("lsa.runAsPPL")                    # one host cannot be read for AXH-WIN-015
    eng = _eng(tmp_path, hosts)
    H.write_hardening_findings(str(eng), run_id=RUN_ID)
    recs = [r for r in CR.load_check_results(eng) if r["collector"] == "hardening_rules"]
    by_id = {r["check_id"]: r for r in recs}
    assert set(by_id) == {r["id"] for r in rules}
    assert by_id["AXH-WIN-004"]["result"] == "fail"
    assert by_id["AXH-WIN-004"]["failed_asset_keys"] == ["rule:AXH-WIN-004"]
    assert by_id["AXH-WIN-004"]["targets_total"] == 2 and by_id["AXH-WIN-004"]["targets_ok"] == 2
    assert by_id["AXH-WIN-001"]["result"] == "pass"
    assert by_id["AXH-WIN-001"]["passed_asset_keys"] == ["rule:AXH-WIN-001"]
    # partly unread: still "pass" for coverage, but never offered to the lifecycle as fixed
    assert by_id["AXH-WIN-015"]["result"] == "pass" and by_id["AXH-WIN-015"]["passed_asset_keys"] == []
    assert by_id["AXH-WIN-015"]["targets_ok"] == 1 and by_id["AXH-WIN-015"]["note"] == "harden.note_partial"
    assert by_id["AXH-WIN-018"]["result"] == "n/a"              # no domain controllers
    assert by_id["AXH-LNX-001"]["result"] == "skipped"          # no Linux hosts at all
    assert by_id["AXH-LNX-001"]["note"] == "harden.note_no_platform_hosts"
    snap = eng / "evidence" / "check-results" / f"{RUN_ID}__hardening_rules.jsonl"
    assert snap.is_file()
    assert CR.verify_check_results(eng)["unanchored"] == 0


def test_all_unread_rule_is_skipped(tmp_path):
    f = dict(WIN_GOOD)
    f.pop("lsa.runAsPPL")
    eng = _eng(tmp_path, [_host("192.0.2.10", "winrm", f)])
    H.write_hardening_findings(str(eng), run_id=RUN_ID)
    rec = {r["check_id"]: r for r in CR.load_check_results(eng)}["AXH-WIN-015"]
    assert rec["result"] == "skipped" and rec["targets_ok"] == 0 and rec["note"] == "harden.note_not_evaluated"


def test_unreachable_host_creates_no_finding(tmp_path):
    eng = _eng(tmp_path, [_host("192.0.2.10", "winrm", {}, reach_status="timeout")])
    res = H.write_hardening_findings(str(eng), run_id=RUN_ID)
    assert res["findings"] == [] and not list((eng / "findings").glob("f-harden-*.md"))
    assert res["results"]["AXH-WIN-004"]["not_evaluated"] == ["192.0.2.10"]


def test_rerun_replaces_old_findings_and_leaves_others(tmp_path):
    eng = _eng(tmp_path, _bad_windows_fleet(1))
    (eng / "findings" / "f-eol-01-x.md").write_text("id: F-EOL-01\ntitle: other writer\n", encoding="utf-8")
    H.write_hardening_findings(str(eng), run_id=RUN_ID)
    assert len(list((eng / "findings").glob("f-harden-*.md"))) == 2
    _eng(tmp_path, [_host("198.51.100.1", "winrm", dict(WIN_GOOD))])       # fixed
    H.write_hardening_findings(str(eng), run_id="20261128T060000Z-0a1b2d")
    assert not list((eng / "findings").glob("f-harden-*.md"))
    assert (eng / "findings" / "f-eol-01-x.md").exists()


def test_no_host_config_keeps_findings_and_records_skipped(tmp_path, rules):
    eng = _eng(tmp_path, _bad_windows_fleet(1))
    H.write_hardening_findings(str(eng), run_id=RUN_ID)
    (eng / "assets" / "host-config.json").unlink()
    res = H.write_hardening_findings(str(eng), run_id="20261128T060000Z-0a1b2d")
    assert res["note_key"] == "harden.note_no_hosts" and res["findings"] == []
    assert len(list((eng / "findings").glob("f-harden-*.md"))) == 2          # not silently removed
    recs = [r for r in CR.load_check_results(eng) if r["run_id"] == "20261128T060000Z-0a1b2d"]
    assert len(recs) == len(rules) and {r["result"] for r in recs} == {"skipped"}


def test_distributed_layout_and_duplicate_collectors(tmp_path, rules):
    eng = _eng(tmp_path, [_host("192.0.2.10", "winrm", dict(WIN_GOOD))], sub="collector-a")
    other = eng / "assets" / "collector-b"
    other.mkdir(parents=True)
    (other / "host-config.json").write_text(json.dumps({"schema": "axoltek.host-config/1", "hosts": [
        _host("192.0.2.11", "winrm", dict(WIN_GOOD, **{"uac.enabled": False}))]}), encoding="utf-8")
    res = H.write_hardening_findings(str(eng), run_id=RUN_ID)
    assert res["hosts"] == ["192.0.2.10", "192.0.2.11"]
    assert res["results"]["AXH-WIN-019"]["fail"] == ["192.0.2.11"]


def test_bad_run_id_and_bad_rules_touch_nothing(tmp_path):
    eng = _eng(tmp_path, _bad_windows_fleet(1))
    with pytest.raises(ValueError, match="run_id"):
        H.write_hardening_findings(str(eng), run_id="not-a-run")
    bad = tmp_path / "rules"
    bad.mkdir()
    (bad / "windows.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="rule files invalid"):
        H.write_hardening_findings(str(eng), rules_dir=bad)
    assert not list((eng / "findings").glob("f-harden-*.md"))
    assert not (eng / "evidence" / "check-results.jsonl").exists()
    assert H.main([str(eng), "--rules-dir", str(bad)]) == 1


@pytest.mark.parametrize("present", [(), ("windows.json",), ("linux.json",)])
def test_missing_rule_files_raise_and_keep_findings(tmp_path, present):
    hosts = _bad_windows_fleet(1) + [_host("192.0.2.20", "ssh", dict(LNX_GOOD, **{"ssh.permitRootLogin": "yes"}))]
    eng = _eng(tmp_path, hosts)
    H.write_hardening_findings(str(eng), run_id=RUN_ID)
    before = sorted(p.name for p in (eng / "findings").glob("f-harden-*.md"))
    assert len(before) == 3
    rdir = tmp_path / "partial-rules"
    rdir.mkdir()
    for name in present:
        (rdir / name).write_bytes((RULES_DIR / name).read_bytes())
    with pytest.raises(ValueError, match="missing"):
        H.load_rules(rdir)
    with pytest.raises(ValueError):
        H.write_hardening_findings(str(eng), rules_dir=rdir, run_id="20261128T060000Z-0a1b2d")
    assert sorted(p.name for p in (eng / "findings").glob("f-harden-*.md")) == before
    assert not [r for r in CR.load_check_results(eng) if r["run_id"] == "20261128T060000Z-0a1b2d"]


def test_newest_entry_per_host_decides_not_worst(tmp_path, rules):
    old = _host("192.0.2.5", "ssh", dict(LNX_GOOD, **{"ssh.permitRootLogin": "yes"}),
                collected_at="2026-11-01T00:00:00Z")
    new = _host("192.0.2.5", "ssh+sudo", dict(LNX_GOOD, **{"ssh.permitRootLogin": "no"}),
                collected_at="2026-11-28T00:00:00Z")
    res = H.evaluate_hosts(rules, [old, new])
    assert res["AXH-LNX-001"]["fail"] == [] and res["AXH-LNX-001"]["pass"] == ["192.0.2.5"]
    # the reverse (newer read is the failing one) still fails
    old2 = dict(old, facts=dict(LNX_GOOD), collected_at="2026-11-01T00:00:00Z")
    new2 = dict(new, facts=dict(LNX_GOOD, **{"ssh.permitRootLogin": "yes"}))
    assert H.evaluate_hosts(rules, [new2, old2])["AXH-LNX-001"]["fail"] == ["192.0.2.5"]
    # the newer entry could not read the setting: the older entry that did read it decides
    unread = dict(LNX_GOOD)
    unread.pop("ssh.permitRootLogin")
    new3 = dict(new, facts=unread)
    assert H.evaluate_hosts(rules, [old, new3])["AXH-LNX-001"]["fail"] == ["192.0.2.5"]
    # equal timestamps: worst wins
    tie = dict(new, facts=dict(LNX_GOOD), collected_at=old["collected_at"])
    assert H.evaluate_hosts(rules, [tie, old])["AXH-LNX-001"]["fail"] == ["192.0.2.5"]
    # end to end: stale failing entry does not keep the finding open
    eng = _eng(tmp_path, [old, new])
    H.write_hardening_findings(str(eng), run_id=RUN_ID)
    assert not list((eng / "findings").glob("f-harden-*AXH-LNX-001*.md"))


def test_platform_without_hosts_keeps_its_findings(tmp_path):
    lnx = _host("192.0.2.20", "ssh", dict(LNX_GOOD, **{"ssh.permitRootLogin": "yes"}))
    eng = _eng(tmp_path, _bad_windows_fleet(1) + [lnx])
    H.write_hardening_findings(str(eng), run_id=RUN_ID)
    first = {_parse(p)["check_id"] for p in (eng / "findings").glob("f-harden-*.md")}
    assert first == {"AXH-WIN-004", "AXH-WIN-014", "AXH-LNX-001"}
    lnx_before = _parse(next((eng / "findings").glob("f-harden-*AXH-LNX-001*.md")))
    # run 2: only Windows host-config (Linux collector folder gone / not synced), Windows host fixed for 014
    fixed = _bad_windows_fleet(1)
    fixed[0]["facts"]["wdigest.useLogonCredential"] = False
    _eng(tmp_path, fixed)
    res = H.write_hardening_findings(str(eng), run_id="20261128T060000Z-0a1b2d")
    files = sorted((eng / "findings").glob("f-harden-*.md"))
    parsed = [_parse(p) for p in files]
    assert {f["check_id"] for f in parsed} == {"AXH-WIN-004", "AXH-LNX-001"}
    assert [f["id"] for f in parsed] == ["F-HARDEN-01", "F-HARDEN-02"]
    lnx_after = next(f for f in parsed if f["check_id"] == "AXH-LNX-001")
    assert {k: v for k, v in lnx_after.items() if k != "id"} == {k: v for k, v in lnx_before.items() if k != "id"}
    assert res["counts"]["carried_findings"] == 1
    rec = {r["check_id"]: r for r in CR.load_check_results(eng)
           if r["run_id"] == "20261128T060000Z-0a1b2d"}["AXH-LNX-001"]
    assert rec["result"] == "skipped" and rec["passed_asset_keys"] == []


def test_evidence_names_host_config_hash(tmp_path):
    from axoltek.guard.evidence import sha256_file
    eng = _eng(tmp_path, _bad_windows_fleet(1))
    H.write_hardening_findings(str(eng), run_id=RUN_ID)
    f = _parse(next((eng / "findings").glob("f-harden-01-*.md")))
    digest = sha256_file(eng / "assets" / "host-config.json")
    assert f"assets/host-config.json sha256:{digest}" in f["evidence"]
    rec = {r["check_id"]: r for r in CR.load_check_results(eng)}["AXH-WIN-004"]
    assert rec["evidence_rel_paths"] == ["assets/host-config.json"]


def test_invalid_host_ids_are_ignored(tmp_path):
    f = dict(WIN_GOOD, **{"uac.enabled": False})
    eng = _eng(tmp_path, [_host("192.0.2.10\nid: F-EVIL", "winrm", f), _host("192.0.2.12", "winrm", f)])
    res = H.write_hardening_findings(str(eng), run_id=RUN_ID)
    assert res["hosts"] == ["192.0.2.12"]
    text = "\n".join(p.read_text(encoding="utf-8") for p in (eng / "findings").glob("f-harden-*.md"))
    assert "F-EVIL" not in text


def test_cli(tmp_path, capsys):
    eng = _eng(tmp_path, _bad_windows_fleet(1))
    assert H.main([str(eng)]) == 0
    assert "2 finding(s)" in capsys.readouterr().out
    assert H.main(["--validate-only"]) == 0
    assert H.main([str(tmp_path / "missing")]) == 2


def test_i18n_note_keys_exist():
    from axoltek.i18n import CATALOG
    for k in ("harden.note_done", "harden.note_no_hosts", "harden.note_bad_rules", "harden.note_bad_run_id",
              "harden.note_partial", "harden.note_not_evaluated", "harden.note_no_platform_hosts",
              "harden.section_title", "harden.unverified_ref"):
        assert k in CATALOG, k
