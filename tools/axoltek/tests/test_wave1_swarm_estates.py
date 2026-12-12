# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Adaptive defence on three realistic, synthetic estates (tools/tests/fixtures/swarm/).

Each estate is an engagement folder whose ``assets/inventory.json`` has the exact shape ConvertTo-Findings
writes (a list of hosts with ``ports``, ``services`` such as ``"443/https (nginx 1.25.3)"``, ``class``,
``notes`` and ``evidence``):

* ``home``               8 devices on a home network (router, PCs, printer, NAS, TV, camera, small server)
* ``small-business-ad``  an office with Active Directory; the domain controller must never be contacted
* ``mid-size-cloud``     12 internet-facing cloud services (load balancers, API, database, mail, CI)

The run uses fakes only (probe, SafeScan runner, ownership, KEV list): nothing touches the network or the
operating system. The blackboard of each run is compared with a golden file after removing everything that
changes between runs (time stamps, run ids, record ids, hash links and evidence hashes).

To refresh the golden files after an intended behaviour change (developers only, never part of normal use):
set the environment variable UPDATE_SWARM_GOLDEN=1 for one pytest run of this file, then review the diff.
"""

import json
import os
import shutil
from pathlib import Path

import pytest

from axoltek.agent.loop import normalize_inventory
from axoltek.intel.cisa_kev import CisaKevCatalog
from axoltek.swarm.blackboard import load_records, verify_blackboard
from axoltek.swarm.executors import Executors
from axoltek.swarm.orchestrator import Conductor, RunConfig

FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "swarm"
ESTATES = ["home", "small-business-ad", "mid-size-cloud"]
KEV = {"vulnerabilities": [{"cveID": "CVE-2099-0001", "vendorProject": "Example", "product": "Thing"},
                           {"cveID": "CVE-2099-0002", "vendorProject": "Example", "product": "Thing"}]}
STABLE = ("cycle", "kind", "role", "status", "action_id", "asset", "tier", "risk", "human_action", "producer")


def _probe(pinned_ip, port, probe_type, payload, hostname, timeout_s):
    meta = {"version": "TLSv1.3"} if probe_type == "TLS-Cert" else {}
    return {"ok": True, "status": "OK", "target": pinned_ip, "pinned_ip": pinned_ip, "port": port,
            "probe_type": probe_type, "banner": "example service", "metadata": meta}


def _safescan(argv, stdin, timeout, should_stop):
    return 0, "Nmap done: 1 IP address (1 host up)", ""


def _run(tmp_path, estate):
    e = tmp_path / estate
    shutil.copytree(FIXTURES / estate, e, ignore=shutil.ignore_patterns("golden-*.json"))
    c = Conductor(e, RunConfig(), executors=Executors(probe_fn=_probe, safescan_run=_safescan),
                  kev_catalog=CisaKevCatalog.from_dict(KEV), cache_dir=tmp_path / "cache",
                  ownership_check=lambda ip: True, anchor=False)
    rc = c.run()
    recs, err = load_records(e)
    assert err is None or not err, err
    return e, c, rc, recs


def _strip(rec):
    out = {k: rec.get(k) for k in STABLE}
    out["msg"] = rec.get("msg")
    out["why"] = rec.get("why")
    data = dict(rec.get("data") or {})
    for k in ("taken_at", "written_at", "at", "ts", "started_at", "finished_at", "run_id", "evidence_ids"):
        data.pop(k, None)
    out["data"] = data
    out["cites"] = len(rec.get("cites") or [])
    out["evidence"] = len(rec.get("evidence_ids") or [])
    return out


def _golden(estate):
    return FIXTURES / estate / "golden-blackboard.json"


def test_fixtures_have_the_convertto_findings_shape():
    for estate in ESTATES:
        inv = json.loads((FIXTURES / estate / "assets" / "inventory.json").read_text(encoding="utf-8"))
        assert isinstance(inv, list) and inv, estate                       # top-level list, like Write-JsonArray
        for h in inv:
            assert set(h) == {"ip", "hostname", "ports", "services", "class", "notes", "evidence"}, h
            assert h["ports"] == sorted(h["ports"]) and all(isinstance(p, int) for p in h["ports"])
            assert all("/" in s for s in h["services"])
            assert not h["ip"].startswith("192.168.")                      # synthetic ranges only
    assert len(json.loads((FIXTURES / "home" / "assets" / "inventory.json").read_text())) == 8


@pytest.mark.parametrize("estate", ESTATES)
def test_real_shaped_inventory_gives_hypotheses_and_checks(tmp_path, estate):
    """Regression guard: a ConvertTo-Findings inventory must never silently give 0 hypotheses / 0 checks."""
    raw = json.loads((FIXTURES / estate / "assets" / "inventory.json").read_text(encoding="utf-8"))
    hosts = normalize_inventory(raw)
    assert len(hosts) == len(raw) and all(h["ports"] for h in hosts)
    e, c, rc, recs = _run(tmp_path, estate)
    assert rc == 0, c.stop_reason
    hyps = c.loop.formulate_hypotheses({"inventory": raw}) if c.loop is not None else []
    assert len(hyps) > 0, "real-shaped inventory produced 0 hypotheses"
    scout = [r for r in recs if r["role"] == "scout" and r["kind"] == "intent"]
    assert scout, "no Scout steps from a real-shaped inventory"
    assert c.executors.calls, "no read-only check ran"
    assert verify_blackboard(e)["ok"]


def test_domain_controller_is_never_contacted(tmp_path):
    e, c, rc, recs = _run(tmp_path, "small-business-ad")
    assert rc == 0
    dc = "10.20.0.10"
    assert not [x for x in c.executors.calls if x["target"] == dc]
    for r in recs:
        if r["asset"] == dc and r["kind"] in ("intent", "outcome"):
            raise AssertionError(f"automatic step for the domain controller: {r['action_id']}")
    # the KEV-listed file server gets a fix plan and a ticket, the patch itself is only recommended
    assert (e / "swarm" / "tickets").is_dir() and list((e / "swarm" / "plans").glob("*.md"))
    rec = [r for r in recs if r["action_id"] == "AUTO-PATCH"]
    assert rec and rec[0]["status"] == "RECOMMENDED" and rec[0]["human_action"] == "NONE"


@pytest.mark.parametrize("estate", ESTATES)
def test_blackboard_matches_golden(tmp_path, estate):
    _e, _c, rc, recs = _run(tmp_path, estate)
    assert rc == 0
    got = [_strip(r) for r in recs]
    path = _golden(estate)
    if os.environ.get("UPDATE_SWARM_GOLDEN") == "1":
        path.write_text(json.dumps(got, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    want = json.loads(path.read_text(encoding="utf-8"))
    assert len(got) == len(want), (len(got), len(want))
    for i, (g, w) in enumerate(zip(got, want)):
        assert g == w, (estate, i, g, w)


def test_two_runs_are_identical_after_normalising(tmp_path):
    a = [_strip(r) for r in _run(tmp_path / "a", "home")[3]]
    b = [_strip(r) for r in _run(tmp_path / "b", "home")[3]]
    assert a == b
