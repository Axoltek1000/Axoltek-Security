# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Tests for distributed scanning: chain verify, scope split, bundle sign/verify, aggregate.

A test helper writes evidence chains in the EXACT guard format (compact JSON per line,
prevEntrySha256 = SHA-256 of the previous line's text), so these exercise the same shape the real
guard produces (independently confirmed against the repo's own engagement/evidence-manifest.jsonl).
"""

import hashlib
import json
from pathlib import Path

import pytest

from axoltek.distributed import aggregate, bundle, chain_verify, scope_split
from axoltek.trust.keys import generate_keypair, save_keypair


def _sha_text(t: str) -> str:
    return hashlib.sha256(t.encode("utf-8")).hexdigest().lower()


def _sha_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest().lower()


def build_collector_engagement(root: Path, collector_id: str, cidrs, hosts, n_entries=3,
                               engagement_id="ENG-TEST", with_finding=True) -> Path:
    """Create a guard-format engagement dir: scope.json, evidence files + hash-chained manifest,
    one finding. Returns root."""
    (root / "evidence").mkdir(parents=True, exist_ok=True)
    (root / "assets").mkdir(parents=True, exist_ok=True)
    (root / "findings").mkdir(parents=True, exist_ok=True)

    scope = {
        "engagement": engagement_id, "engagementId": engagement_id,
        "companyName": "ACME", "authorizedBy": "Jane Admin",
        "inScopeCidrs": cidrs, "inScopeHosts": hosts, "maxRatePps": 1000,
    }
    (root / "scope.json").write_text(json.dumps(scope, indent=2), encoding="utf-8")

    # evidence files + chained manifest
    lines = []
    prev_text = ""
    for i in range(1, n_entries + 1):
        art = root / "evidence" / f"scan_{collector_id}_{i}.txt"
        art.write_text(f"collector {collector_id} evidence {i}\n", encoding="utf-8")
        entry = {
            "schema": "axoltek.evidence/v1", "seq": i,
            "timestamp": "2026-11-08T12:00:0%dZ" % (i % 10),
            "taskId": f"T1-SVC-{collector_id}-{i}", "tier": 1, "tool": "nmap",
            "target": (cidrs + hosts)[0] if (cidrs + hosts) else "10.0.0.1",
            "command": "nmap -sV", "exitCode": 0, "durationSec": 0.5,
            "file": f"evidence/scan_{collector_id}_{i}.txt", "sha256": _sha_file(art),
            "outputs": [{"file": f"evidence/scan_{collector_id}_{i}.txt", "sha256": _sha_file(art)}],
            "prevEntrySha256": (prev_text and _sha_text(prev_text)) or "",
        }
        line = json.dumps(entry, separators=(",", ":"))
        lines.append(line)
        prev_text = line
    (root / "evidence" / "evidence-manifest.jsonl").write_text(
        "".join(l + "\n" for l in lines), encoding="utf-8")

    if with_finding:
        (root / "findings" / "F-TEST-01.md").write_text(
            "id: F-TEST-01\n"
            f"title: Finding from {collector_id}\n"
            "severity: High\n"
            "workstream: Internal Network\n"
            "cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\n",
            encoding="utf-8")
    return root


# ---------------------------------------------------------------- chain_verify

def test_chain_intact(tmp_path):
    eng = build_collector_engagement(tmp_path / "c", "a", ["10.10.0.0/24"], [])
    res = chain_verify.verify_chain(eng / "evidence" / "evidence-manifest.jsonl", engagement_root=eng)
    assert res.intact, res.errors + res.file_errors
    assert res.entry_count == 3
    assert res.chain_head_sha256


def test_chain_broken_link_detected(tmp_path):
    eng = build_collector_engagement(tmp_path / "c", "a", ["10.10.0.0/24"], [])
    mf = eng / "evidence" / "evidence-manifest.jsonl"
    lines = mf.read_text(encoding="utf-8").splitlines()
    e = json.loads(lines[1]); e["prevEntrySha256"] = "deadbeef"
    lines[1] = json.dumps(e, separators=(",", ":"))
    mf.write_text("\n".join(lines) + "\n", encoding="utf-8")
    res = chain_verify.verify_chain(mf, engagement_root=eng)
    assert not res.intact
    assert any("broken link" in e for e in res.errors)


def test_chain_file_tamper_detected(tmp_path):
    eng = build_collector_engagement(tmp_path / "c", "a", ["10.10.0.0/24"], [])
    (eng / "evidence" / "scan_a_2.txt").write_text("TAMPERED", encoding="utf-8")
    res = chain_verify.verify_chain(eng / "evidence" / "evidence-manifest.jsonl", engagement_root=eng)
    assert not res.intact
    assert any(fe["status"] == "TAMPERED" for fe in res.file_errors)


def test_chain_missing_manifest_is_intact_empty(tmp_path):
    res = chain_verify.verify_chain(tmp_path / "nope.jsonl")
    assert res.intact and res.entry_count == 0


# ---------------------------------------------------------------- scope_split

def _master(collectors):
    return {
        "schema": "axoltek.distributed-scope/1", "engagementId": "ENG-X", "companyName": "ACME",
        "authorizedBy": "Jane", "inScopeCidrs": ["10.0.0.0/16"], "inScopeHosts": ["10.0.5.9"],
        "outOfScope": ["10.0.0.1"], "maxRatePps": 2000, "collectors": collectors,
    }


def test_scope_split_contained_ok(tmp_path):
    m = _master([
        {"id": "ca", "site": "S1", "inScopeCidrs": ["10.0.10.0/24"], "inScopeHosts": []},
        {"id": "cb", "site": "S2", "inScopeCidrs": ["10.0.20.0/24"], "inScopeHosts": ["10.0.5.9"]},
    ])
    out = scope_split.split_master(m)
    assert len(out) == 2
    _, sa = out[0]
    assert sa["inScopeCidrs"] == ["10.0.10.0/24"]
    assert sa["outOfScope"] == ["10.0.0.1"]  # inherited
    assert sa["maxRatePps"] == 2000


def test_scope_split_refuses_widening(tmp_path):
    m = _master([{"id": "ca", "inScopeCidrs": ["192.168.0.0/24"], "inScopeHosts": []}])
    with pytest.raises(scope_split.ScopeSplitError):
        scope_split.split_master(m)


def test_scope_split_refuses_broader_prefix(tmp_path):
    # /8 is broader than the master /16 → must be refused
    m = _master([{"id": "ca", "inScopeCidrs": ["10.0.0.0/8"], "inScopeHosts": []}])
    with pytest.raises(scope_split.ScopeSplitError):
        scope_split.split_master(m)


def test_scope_split_refuses_leading_zero(tmp_path):
    m = _master([{"id": "ca", "inScopeCidrs": ["010.0.10.0/24"], "inScopeHosts": []}])
    with pytest.raises(scope_split.ScopeSplitError):
        scope_split.split_master(m)


# ---------------------------------------------------------------- bundle

def _keypair(tmp_path, cid):
    priv, pub = generate_keypair()
    pk = tmp_path / f"{cid}.key"
    pub_p = tmp_path / f"{cid}.pub"
    save_keypair(priv, pub, pk, pub_p)
    return pk, pub_p


def test_bundle_sign_verify_roundtrip(tmp_path):
    eng = build_collector_engagement(tmp_path / "eng", "ca", ["10.0.10.0/24"], [])
    pk, pub = _keypair(tmp_path, "ca")
    bpath = bundle.export_bundle(eng, "ca", tmp_path / "out", site="S1", private_key_path=pk)
    res = bundle.verify_bundle(bpath, {"ca": pub}, tmp_path / "ex")
    assert res.ok, res.errors
    assert res.collector_id == "ca"
    assert res.chain["intact"]


def test_bundle_unknown_collector_rejected(tmp_path):
    eng = build_collector_engagement(tmp_path / "eng", "ca", ["10.0.10.0/24"], [])
    pk, pub = _keypair(tmp_path, "ca")
    bpath = bundle.export_bundle(eng, "ca", tmp_path / "out", private_key_path=pk)
    res = bundle.verify_bundle(bpath, {"OTHER": pub}, tmp_path / "ex")
    assert not res.ok
    assert any("not pinned" in e for e in res.errors)


def test_bundle_wrong_key_rejected(tmp_path):
    eng = build_collector_engagement(tmp_path / "eng", "ca", ["10.0.10.0/24"], [])
    pk, _ = _keypair(tmp_path, "ca")
    _, other_pub = _keypair(tmp_path, "evil")
    bpath = bundle.export_bundle(eng, "ca", tmp_path / "out", private_key_path=pk)
    res = bundle.verify_bundle(bpath, {"ca": other_pub}, tmp_path / "ex")
    assert not res.ok
    assert any("signature" in e.lower() or "fingerprint" in e.lower() for e in res.errors)


def test_bundle_tampered_evidence_rejected(tmp_path):
    """Repack a bundle with a tampered evidence file but the original signed manifest."""
    eng = build_collector_engagement(tmp_path / "eng", "ca", ["10.0.10.0/24"], [])
    pk, pub = _keypair(tmp_path, "ca")
    bpath = bundle.export_bundle(eng, "ca", tmp_path / "out", private_key_path=pk)
    # extract, tamper, re-tar
    import tarfile
    ex = tmp_path / "unp"; ex.mkdir()
    with tarfile.open(bpath, "r:gz") as t:
        t.extractall(ex, filter="data")
    (ex / "evidence" / "scan_ca_1.txt").write_text("EVIL", encoding="utf-8")
    bad = tmp_path / "bad.tgz"
    with tarfile.open(bad, "w:gz") as t:
        for p in sorted(ex.rglob("*")):
            if p.is_file():
                t.add(p, arcname=p.relative_to(ex).as_posix())
    res = bundle.verify_bundle(bad, {"ca": pub}, tmp_path / "ex2")
    assert not res.ok
    # either the content digest or the chain file re-hash catches it
    assert any("bundleSha256" in e or "chain" in e.lower() for e in res.errors)


def test_bundle_unsigned_rejected_by_default(tmp_path):
    eng = build_collector_engagement(tmp_path / "eng", "ca", ["10.0.10.0/24"], [])
    _, pub = _keypair(tmp_path, "ca")
    bpath = bundle.export_bundle(eng, "ca", tmp_path / "out")  # no key → unsigned
    res = bundle.verify_bundle(bpath, {"ca": pub}, tmp_path / "ex")
    assert not res.ok
    assert any("unsigned" in e for e in res.errors)


# ---------------------------------------------------------------- aggregate

def _trust_file(tmp_path, mapping):
    tf = tmp_path / "collectors.trust.json"
    tf.write_text(json.dumps({
        "schema": "axoltek.collector-trust/1",
        "collectors": [{"id": cid, "pubkey": str(pub)} for cid, pub in mapping.items()],
    }), encoding="utf-8")
    return tf


def test_two_collector_aggregate_unified_report(tmp_path):
    enga = build_collector_engagement(tmp_path / "ea", "collector-a", ["10.0.10.0/24"], [])
    engb = build_collector_engagement(tmp_path / "eb", "collector-b", ["10.0.20.0/24"], ["10.0.5.9"])
    pka, puba = _keypair(tmp_path, "collector-a")
    pkb, pubb = _keypair(tmp_path, "collector-b")
    ba = bundle.export_bundle(enga, "collector-a", tmp_path / "out", site="HQ", private_key_path=pka)
    bb = bundle.export_bundle(engb, "collector-b", tmp_path / "out", site="DC", private_key_path=pkb)
    tf = _trust_file(tmp_path, {"collector-a": puba, "collector-b": pubb})

    merged = tmp_path / "merged"
    result = aggregate.aggregate_bundles([ba, bb], tf, merged, build_report=True)

    assert len(result["accepted"]) == 2
    assert not result["quarantined"]
    # merged aggregate chain intact & covers all source entries (3 + 3)
    assert result["summary"]["aggregateChain"]["intact"]
    assert result["summary"]["aggregateChain"]["entries"] == 6
    # preserved per-collector chains verbatim
    assert (merged / "evidence" / "collectors" / "collector-a" / "evidence-manifest.jsonl").exists()
    assert (merged / "evidence" / "collectors" / "collector-b" / "evidence-manifest.jsonl").exists()
    # one unified report model produced over the merged dir
    model = json.loads((merged / "report" / "report-model.json").read_text(encoding="utf-8"))
    assert model["schema"] == "axoltek.report-model/1"
    assert model["findings_summary"]["total"] == 2  # one finding per collector
    cov_cidrs = set(model["coverage"]["in_scope_cidrs"])
    assert {"10.0.10.0/24", "10.0.20.0/24"} <= cov_cidrs
    assert model["distributed"]["aggregate"] is True
    assert len(model["distributed"]["collectors"]) == 2


def test_aggregate_render_html_produces_report_and_keeps_distributed(tmp_path):
    """render_html=True emits posture-report.html + .md and the distributed facts survive the
    renderer's own report-model.json rewrite (injected LAST)."""
    pytest.importorskip("jinja2")
    pytest.importorskip("jsonschema")
    pytest.importorskip("cryptography")

    enga = build_collector_engagement(tmp_path / "ea", "collector-a", ["10.0.10.0/24"], [])
    engb = build_collector_engagement(tmp_path / "eb", "collector-b", ["10.0.20.0/24"], ["10.0.5.9"])
    pka, puba = _keypair(tmp_path, "collector-a")
    pkb, pubb = _keypair(tmp_path, "collector-b")
    ba = bundle.export_bundle(enga, "collector-a", tmp_path / "out", site="HQ", private_key_path=pka)
    bb = bundle.export_bundle(engb, "collector-b", tmp_path / "out", site="DC", private_key_path=pkb)
    tf = _trust_file(tmp_path, {"collector-a": puba, "collector-b": pubb})

    merged = tmp_path / "merged"
    result = aggregate.aggregate_bundles([ba, bb], tf, merged, build_report=True, render_html=True)

    assert result["renderWarning"] is None, result["renderWarning"]
    html_p = Path(result["reportHtml"])
    md_p = Path(result["reportMd"])
    assert html_p.exists() and html_p.stat().st_size > 0
    assert md_p.exists() and md_p.stat().st_size > 0
    # distributed facts re-injected AFTER the renderer rewrote report-model.json
    model = json.loads((merged / "report" / "report-model.json").read_text(encoding="utf-8"))
    assert model["distributed"]["aggregate"] is True
    assert len(model["distributed"]["collectors"]) == 2


def test_aggregate_quarantines_tampered_bundle(tmp_path):
    enga = build_collector_engagement(tmp_path / "ea", "collector-a", ["10.0.10.0/24"], [])
    engb = build_collector_engagement(tmp_path / "eb", "collector-b", ["10.0.20.0/24"], [])
    pka, puba = _keypair(tmp_path, "collector-a")
    pkb, pubb = _keypair(tmp_path, "collector-b")
    ba = bundle.export_bundle(enga, "collector-a", tmp_path / "out", private_key_path=pka)
    bb = bundle.export_bundle(engb, "collector-b", tmp_path / "out", private_key_path=pkb)

    # tamper bundle b: repack with a modified evidence file
    import tarfile
    ex = tmp_path / "unp"; ex.mkdir()
    with tarfile.open(bb, "r:gz") as t:
        t.extractall(ex, filter="data")
    (ex / "evidence" / "scan_collector-b_1.txt").write_text("EVIL", encoding="utf-8")
    bb_bad = tmp_path / "b_bad.tgz"
    with tarfile.open(bb_bad, "w:gz") as t:
        for p in sorted(ex.rglob("*")):
            if p.is_file():
                t.add(p, arcname=p.relative_to(ex).as_posix())

    tf = _trust_file(tmp_path, {"collector-a": puba, "collector-b": pubb})
    merged = tmp_path / "merged"
    result = aggregate.aggregate_bundles([ba, bb_bad], tf, merged, build_report=True)

    accepted_ids = {a["collectorId"] for a in result["accepted"]}
    quarantined_ids = {q["collectorId"] for q in result["quarantined"]}
    assert "collector-a" in accepted_ids
    assert "collector-b" in quarantined_ids
    # the tampered collector's evidence is NOT merged
    assert not (merged / "evidence" / "collectors" / "collector-b").exists()
    # the unified report still builds from the one good collector
    model = json.loads((merged / "report" / "report-model.json").read_text(encoding="utf-8"))
    assert model["findings_summary"]["total"] == 1


# ---------------------------------------------------------------- scope_split: SSH host-key pin distribution (A3)

def _pin(host):
    import base64
    from axoltek.patch import ssh_hostkeys as hk
    body = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + hashlib.sha256(host.encode()).digest()
    b = base64.b64encode(body).decode()
    return {"host": host, "keyType": "ssh-ed25519", "key": b, "sha256": hk.fingerprint(b),
            "approvedAt": "2026-11-27T02:40:00Z", "approvedVia": "gui", "scanToken": "t", "replaces": None}


def _master_with_pins(tmp_path, pins):
    from axoltek.patch import ssh_hostkeys as hk
    m = _master([
        {"id": "ca", "site": "S1", "inScopeCidrs": ["10.0.10.0/24"], "inScopeHosts": []},
        {"id": "cb", "site": "S2", "inScopeCidrs": ["10.0.20.0/24"], "inScopeHosts": ["10.0.5.9"]},
    ])
    mdir = tmp_path / "master"
    mdir.mkdir()
    mp = mdir / "scope.master.json"
    mp.write_text(json.dumps(m), encoding="utf-8")
    if pins is not None:
        hk.write_pins(mdir, pins)
    return mp, mdir


def test_scope_split_distributes_pins_filtered_per_slice(tmp_path):
    from axoltek.patch import ssh_hostkeys as hk
    pins = [_pin("10.0.10.5"), _pin("10.0.20.7"), _pin("10.0.5.9"), _pin("10.0.30.1"), _pin("10.0.0.1")]
    mp, _ = _master_with_pins(tmp_path, pins)
    out = tmp_path / "out"
    res = {r["id"]: r for r in scope_split.write_slices(mp, out)}
    assert res["ca"]["pins"] == 1 and res["cb"]["pins"] == 2
    assert set(hk.load_pins(out / "ca")) == {"10.0.10.5"}
    assert set(hk.load_pins(out / "cb")) == {"10.0.20.7", "10.0.5.9"}          # 10.0.30.1 / outOfScope never
    for cid in ("ca", "cb"):
        assert hk.pins_integrity_issue(out / cid) is None                     # anchored in the slice's chain
        prov = json.loads((out / cid / scope_split.PINS_PROVENANCE_REL).read_text(encoding="utf-8"))
        assert prov["collector"] == cid and len(prov["master_pins_sha256"]) == 64
        res = chain_verify.verify_chain(out / cid / "evidence" / "evidence-manifest.jsonl", engagement_root=out / cid)
        assert res.intact, res


def test_scope_split_without_pins_unchanged(tmp_path):
    mp, _ = _master_with_pins(tmp_path, None)
    res = scope_split.write_slices(mp, tmp_path / "out")
    assert all(r["pins"] == 0 for r in res)
    assert not (tmp_path / "out" / "ca" / "credentialed").exists()


def test_scope_split_refuses_tampered_master_pins(tmp_path):
    mp, mdir = _master_with_pins(tmp_path, [_pin("10.0.10.5")])
    pf = mdir / "credentialed" / "ssh-host-keys.json"
    doc = json.loads(pf.read_text(encoding="utf-8"))
    evil = _pin("attacker")
    doc["pins"][0]["key"], doc["pins"][0]["sha256"] = evil["key"], evil["sha256"]
    pf.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(scope_split.ScopeSplitError):
        scope_split.write_slices(mp, tmp_path / "out")
    assert not (tmp_path / "out").exists()                                    # fail closed: nothing written


def _slice_scope(out, cid):
    return json.loads((out / cid / "scope.json").read_text(encoding="utf-8"))


def test_slice_scope_binds_pins_and_swapped_pins_are_refused(tmp_path):
    """Only scope.json is signed (New-CollectorScope.ps1); the slice's evidence manifest is not. A pin file
    swapped in transit together with a re-anchored manifest line must still be refused by the collector."""
    from axoltek.patch import ssh_hostkeys as hk
    mp, _ = _master_with_pins(tmp_path, [_pin("10.0.10.5"), _pin("10.0.20.7")])
    out = tmp_path / "out"
    scope_split.write_slices(mp, out)
    for cid in ("ca", "cb"):
        bound = _slice_scope(out, cid)["distributedCollector"][scope_split.PINS_BINDING_FIELD]
        assert bound == _sha_file(out / cid / scope_split.PINS_REL)
        assert hk.distributed_pins_binding(out / cid) == bound and hk.pins_integrity_issue(out / cid) is None
    # Attacker: replace the pin for 10.0.10.5 with their own key, re-anchored in the (unsigned) manifest.
    evil = _pin("attacker")
    evil["host"] = "10.0.10.5"
    hk.write_pins(out / "ca", [evil])
    assert hk.pins_integrity_issue(out / "ca")                         # refused: differs from the signed value
    # Deleting the bound pin file is refused as well (fail closed).
    (out / "cb" / scope_split.PINS_REL).unlink()
    assert hk.pins_integrity_issue(out / "cb")
    assert scope_split.PINS_BINDING_FIELD == hk.DISTRIBUTED_BINDING_FIELD


def test_resplit_without_pins_revokes_stale_slice_pins(tmp_path):
    from axoltek.patch import ssh_hostkeys as hk
    mp, mdir = _master_with_pins(tmp_path, [_pin("10.0.10.5")])
    out = tmp_path / "out"
    scope_split.write_slices(mp, out)
    assert set(hk.load_pins(out / "ca")) == {"10.0.10.5"}
    (mdir / "credentialed" / "ssh-host-keys.json").unlink()            # pin revoked on the master
    res = {r["id"]: r for r in scope_split.write_slices(mp, out)}
    assert res["ca"]["pins"] == 0
    assert hk.load_pins(out / "ca") == {}                              # nothing trusted any more
    assert hk.pins_integrity_issue(out / "ca") is None                 # the empty set is anchored and bound
    assert _slice_scope(out, "ca")["distributedCollector"][scope_split.PINS_BINDING_FIELD] == \
        _sha_file(out / "ca" / scope_split.PINS_REL)
    # cb never had pins: it stays unbound (that collector may approve its own keys).
    assert scope_split.PINS_BINDING_FIELD not in _slice_scope(out, "cb")["distributedCollector"]
    assert not (out / "cb" / "credentialed").exists()


# ---------------------------------------------------------------- central matching hook (unit D1)
# CREDENTIALED-DEPTH-DESIGN.md section 8: after the merge the aggregator runs host_vuln_match -> eol ->
# hardening_rules over the merged dir (offline). Steps are injected here so no intel data is needed.

def _two_bundles(tmp_path):
    enga = build_collector_engagement(tmp_path / "ea", "collector-a", ["10.0.10.0/24"], [])
    engb = build_collector_engagement(tmp_path / "eb", "collector-b", ["10.0.20.0/24"], [])
    # a credentialed-style asset file per collector, so the merged dir has assets/<cid>/...
    for eng, ip in ((enga, "10.0.10.5"), (engb, "10.0.20.7")):
        (eng / "assets" / "software-inventory.json").write_text(
            json.dumps({"hosts": [{"ip": ip, "collector": "linux_ssh"}]}), encoding="utf-8")
    pka, puba = _keypair(tmp_path, "collector-a")
    pkb, pubb = _keypair(tmp_path, "collector-b")
    ba = bundle.export_bundle(enga, "collector-a", tmp_path / "out", site="HQ", private_key_path=pka)
    bb = bundle.export_bundle(engb, "collector-b", tmp_path / "out", site="DC", private_key_path=pkb)
    tf = _trust_file(tmp_path, {"collector-a": puba, "collector-b": pubb})
    return [ba, bb], tf


def test_central_match_steps_default_order():
    assert [n for n, _ in aggregate.CENTRAL_MATCH_STEPS] == ["host_vuln_match", "eol", "hardening_rules"]


def test_central_match_runs_after_merge_in_order_and_isolates_failures(tmp_path):
    bundles, tf = _two_bundles(tmp_path)
    merged = tmp_path / "merged"
    calls = []

    def _hvm(m, cdir):
        # runs after the merge: both collectors' namespaced assets are already there
        seen = sorted(p.parent.name for p in Path(m).glob("assets/*/software-inventory.json"))
        calls.append(("host_vuln_match", seen, cdir))
        return {"note": "2 host(s) evaluated", "findings": [{"id": "F-VULN-CRED-01"}]}

    def _eol(m, cdir):
        calls.append(("eol", None, cdir))
        raise RuntimeError("boom")

    def _hard(m, cdir):
        calls.append(("hardening_rules", None, cdir))
        # what the real wrapper returns when its own module is absent from this build
        return {"_skipped": True, "note": "hardening check not available in this build"}

    steps = [("host_vuln_match", _hvm), ("eol", _eol), ("hardening_rules", _hard)]
    result = aggregate.aggregate_bundles(bundles, tf, merged, build_report=True, match_steps=steps,
                                         cache_dir=tmp_path / "cache")
    assert [c[0] for c in calls] == ["host_vuln_match", "eol", "hardening_rules"]
    assert calls[0][1] == ["collector-a", "collector-b"]
    assert all(c[2] == tmp_path / "cache" for c in calls)
    cm = result["centralMatching"]
    assert [s["step"] for s in cm] == ["host_vuln_match", "eol", "hardening_rules"]
    assert [s["ok"] for s in cm] == [True, False, None]
    assert cm[0]["findings"] == 1 and "RuntimeError" in cm[1]["note"]
    # a failing step never stops the report
    assert result["reportModel"] and (merged / "report" / "report-model.json").exists()
    summary = json.loads((merged / "evidence" / "aggregate-summary.json").read_text(encoding="utf-8"))
    assert summary["centralMatching"] == cm
    assert summary["aggregateChain"]["intact"] and summary["aggregateChain"]["entries"] == 6


def test_central_match_disabled_or_nothing_accepted_runs_no_step(tmp_path):
    bundles, tf = _two_bundles(tmp_path)
    calls = []
    steps = [("host_vuln_match", lambda m, c: calls.append(m) or {})]
    r = aggregate.aggregate_bundles(bundles, tf, tmp_path / "m1", build_report=False,
                                    central_match=False, match_steps=steps)
    assert calls == [] and r["centralMatching"] == []
    # every bundle quarantined (unknown collectors): nothing to match
    (tmp_path / "x").mkdir()
    tf_other = _trust_file(tmp_path / "x", {})
    r2 = aggregate.aggregate_bundles(bundles, tf_other, tmp_path / "m2", build_report=False, match_steps=steps)
    assert not r2["accepted"] and calls == [] and r2["centralMatching"] == []


def test_central_match_missing_dependency_is_a_failure_not_a_skip(tmp_path):
    """Only the step's own module being absent is a benign skip; any other missing module is a failure."""
    def _broken(m, cdir):
        raise ModuleNotFoundError("No module named 'somethirdparty'", name="somethirdparty")

    cm = aggregate.run_central_matching(tmp_path, steps=[("eol", _broken)])
    assert cm[0]["ok"] is False and "ModuleNotFoundError" in cm[0]["note"]

    own = ModuleNotFoundError("No module named 'axoltek.intel.eol'", name="axoltek.intel.eol")
    assert aggregate._skip_if_own_module_missing(own, "axoltek.intel.eol", "end-of-life check")["_skipped"] is True
    other = ModuleNotFoundError("No module named 'somethirdparty'", name="somethirdparty")
    with pytest.raises(ModuleNotFoundError):
        aggregate._skip_if_own_module_missing(other, "axoltek.intel.eol", "end-of-life check")


def test_central_match_real_wrapper_reraises_foreign_missing_module(tmp_path, monkeypatch):
    import builtins
    real_import = builtins.__import__

    def _fake(name, *a, **k):
        if name == "axoltek.intel.eol":
            raise ModuleNotFoundError("No module named 'somethirdparty'", name="somethirdparty")
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", _fake)
    cm = aggregate.run_central_matching(tmp_path, steps=[("eol", aggregate._step_eol)])
    monkeypatch.setattr(builtins, "__import__", real_import)
    assert cm[0]["ok"] is False


_CVE = "CVE-2099-0001"   # synthetic id; never a real advisory


def _cred_finding(ip: str, fid: str = "F-VULN-CRED-01") -> str:
    return (f"id: {fid}\ntitle: synthetic package vulnerable on {ip}\nseverity: High\ncheck_id: cve-on-host\n"
            f"asset_key: {ip}:{_CVE}\ncve: {_CVE}\nconfidence: confirmed (credentialed)\n"
            "match_source: osv:Debian:12\n")


def _bundles_with_cred_findings(tmp_path, ip_a: str, ip_b: str):
    enga = build_collector_engagement(tmp_path / "ea", "collector-a", ["10.0.10.0/24"], [], with_finding=False)
    engb = build_collector_engagement(tmp_path / "eb", "collector-b", ["10.0.20.0/24"], [], with_finding=False)
    for eng, ip in ((enga, ip_a), (engb, ip_b)):
        safe = f"{ip}_{_CVE}".replace(".", "_").replace(":", "_")
        (eng / "findings" / f"f-vuln-cred-01-{safe}.md").write_text(_cred_finding(ip), encoding="utf-8")
        (eng / "findings" / "f-vuln-01.md").write_text(
            f"id: F-VULN-01\ncheck_id: cve-on-host\nasset_key: {ip}:{_CVE}\ncve: {_CVE}\n"
            "confidence: potential (banner)\nassets: " + ip + " (synthetic product 1.0)\n", encoding="utf-8")
    pka, puba = _keypair(tmp_path, "collector-a")
    pkb, pubb = _keypair(tmp_path, "collector-b")
    ba = bundle.export_bundle(enga, "collector-a", tmp_path / "out", site="HQ", private_key_path=pka)
    bb = bundle.export_bundle(engb, "collector-b", tmp_path / "out", site="DC", private_key_path=pkb)
    return [ba, bb], _trust_file(tmp_path, {"collector-a": puba, "collector-b": pubb})


def _central_hvm(evaluated_ips, seen=None):
    """Fake central host_vuln_match: writes the status file + one unprefixed finding per evaluated ip."""
    def _step(m, cdir):
        fdir = Path(m) / "findings"
        if seen is not None:
            seen.extend(sorted(p.name for p in fdir.glob("f-vuln-[0-9]*.md")))
        hosts = [{"ip": ip, "evaluated_sources": ["osv:Debian:12"]} for ip in evaluated_ips]
        (Path(m) / "assets" / "host-vuln-status.json").write_text(json.dumps({"hosts": hosts}), encoding="utf-8")
        out = []
        for n, ip in enumerate(evaluated_ips, start=1):
            fid = f"F-VULN-CRED-{n:02d}"
            safe = f"{ip}_{_CVE}".replace(".", "_").replace(":", "_")
            (fdir / f"{fid.lower()}-{safe}.md").write_text(_cred_finding(ip, fid), encoding="utf-8")
            out.append({"id": fid})
        return {"note_key": "vulndata.match_done", "note": "done", "findings": out}
    return _step


def _surviving_keys(merged: Path):
    keys = []
    for p in sorted((merged / "findings").glob("*.md")):
        kv = aggregate._kv(p)
        if "f-vuln-cred" in p.name:
            keys.append((p.name, kv.get("asset_key")))
    return keys


def test_central_match_supersedes_collector_cred_copies_same_ip_cve(tmp_path):
    """Two collectors each carry an f-vuln-cred finding for the SAME ip:CVE (overlapping slices). After the
    central pass exactly one copy survives in merged/findings; collector copies are renamed, not deleted."""
    ip = "10.0.10.5"
    bundles, tf = _bundles_with_cred_findings(tmp_path, ip, ip)
    merged = tmp_path / "merged"
    seen = []
    steps = [("host_vuln_match", _central_hvm([ip], seen))]
    result = aggregate.aggregate_bundles(bundles, tf, merged, build_report=False, match_steps=steps)
    survivors = _surviving_keys(merged)
    assert [k for _n, k in survivors] == [f"{ip}:{_CVE}"], survivors
    assert not survivors[0][0].count("__")          # the central copy
    cm = result["centralMatching"][0]
    assert sorted(cm["supersededCollectorCopies"]) == sorted(
        n for n in (p.name[:-len(aggregate.SUPERSEDED_SUFFIX)]
                    for p in (merged / "findings").glob("*" + aggregate.SUPERSEDED_SUFFIX)))
    assert len(cm["supersededCollectorCopies"]) == 2
    # banner potentials of both collectors untouched (the report's supersede handles them) ...
    assert len(list((merged / "findings").glob("*__f-vuln-01.md"))) == 2
    # ... and the injected step only sees real files; the stage copies belong to the real wrapper
    assert not list((merged / "findings").glob(aggregate._STAGE_PREFIX + "*"))
    summary = json.loads((merged / "evidence" / "aggregate-summary.json").read_text(encoding="utf-8"))
    assert summary["centralMatching"][0]["supersededCollectorCopies"] == cm["supersededCollectorCopies"]


def test_central_match_keeps_collector_copies_for_hosts_not_evaluated(tmp_path):
    bundles, tf = _bundles_with_cred_findings(tmp_path, "10.0.10.5", "10.0.20.7")
    merged = tmp_path / "merged"
    steps = [("host_vuln_match", _central_hvm(["10.0.10.5"]))]   # no data centrally for 10.0.20.7
    aggregate.aggregate_bundles(bundles, tf, merged, build_report=False, match_steps=steps)
    survivors = _surviving_keys(merged)
    assert sorted(k for _n, k in survivors) == [f"10.0.10.5:{_CVE}", f"10.0.20.7:{_CVE}"]
    assert any(n.startswith("collector-b__") for n, _k in survivors)


def test_central_match_no_data_supersedes_nothing(tmp_path):
    bundles, tf = _bundles_with_cred_findings(tmp_path, "10.0.10.5", "10.0.10.5")
    merged = tmp_path / "merged"
    steps = [("host_vuln_match", lambda m, c: {"note_key": "vulndata.match_no_data", "findings": []}),
             ("eol", lambda m, c: {"note_key": "vulndata.eol_missing", "findings": []})]
    r = aggregate.aggregate_bundles(bundles, tf, merged, build_report=False, match_steps=steps)
    assert all(s["supersededCollectorCopies"] == [] for s in r["centralMatching"])
    assert len(_surviving_keys(merged)) == 2


def test_central_eol_and_hardening_supersede(tmp_path):
    merged = tmp_path / "m"
    (merged / "findings").mkdir(parents=True)
    f = merged / "findings"
    (f / "ca__f-eol-01-x.md").write_text("check_id: credentialed-eol\nasset_key: 10.0.0.1:eol:debian:10\n",
                                         encoding="utf-8")
    (f / "ca__f-eol-02-y.md").write_text("check_id: credentialed-eol\nasset_key: 10.0.0.9:eol:debian:10\n",
                                         encoding="utf-8")
    (f / "ca__f-harden-01-r.md").write_text("check_id: LNX-SSH-01\nasset_key: rule:LNX-SSH-01\n", encoding="utf-8")
    (f / "ca__f-harden-02-r.md").write_text("check_id: WIN-FW-01\nasset_key: rule:WIN-FW-01\n", encoding="utf-8")
    eol_res = {"note_key": "vulndata.eol_done", "hosts": [{"ip": "10.0.0.1"}]}
    assert aggregate.supersede_collector_copies(merged, "eol", eol_res) == ["ca__f-eol-01-x.md"]
    hard_res = {"note_key": "harden.note_done",
                "results": {"LNX-SSH-01": {"fail": ["10.0.0.1"], "pass": [], "not_evaluated": [],
                                           "not_applicable": []},
                            "WIN-FW-01": {"fail": [], "pass": [], "not_evaluated": [], "not_applicable": []}}}
    assert aggregate.supersede_collector_copies(merged, "hardening_rules", hard_res) == ["ca__f-harden-01-r.md"]
    assert sorted(p.name for p in f.glob("*.md")) == ["ca__f-eol-02-y.md", "ca__f-harden-02-r.md"]


def test_real_hvm_wrapper_stages_collector_banner_potentials(tmp_path, monkeypatch):
    """The real host_vuln_match wrapper exposes collector banner findings to the step's own unprefixed globs
    for the duration of the step only."""
    import axoltek.intel.host_vuln_match as hvm
    merged = tmp_path / "m"
    (merged / "findings").mkdir(parents=True)
    (merged / "findings" / "ca__f-vuln-01.md").write_text(
        f"source_collector: ca\nsite: HQ\nid: F-VULN-01\ncheck_id: cve-on-host\nasset_key: 10.0.0.1:{_CVE}\n"
        f"cve: {_CVE}\nconfidence: potential (banner)\nassets: 10.0.0.1 (synthetic product 1.0)\n",
        encoding="utf-8")
    seen = {}

    def _fake(engagement_dir, cache_dir=None, **k):
        seen["potentials"] = hvm._potential_findings(Path(engagement_dir))
        return {"note_key": "vulndata.match_no_inventory", "findings": []}

    monkeypatch.setattr(hvm, "write_host_vuln_findings", _fake)
    aggregate._step_host_vuln_match(str(merged), None)
    assert seen["potentials"] == {"10.0.0.1": [(_CVE, "synthetic product 1.0")]}
    assert sorted(p.name for p in (merged / "findings").iterdir()) == ["ca__f-vuln-01.md"]


def test_central_match_real_steps_keep_aggregate_chain_intact(tmp_path):
    """The real steps run offline over a merged dir without credentialed inventory: they record skipped
    check results, sealed onto the aggregate manifest, and the chain must still verify."""
    bundles, tf = _two_bundles(tmp_path)
    merged = tmp_path / "merged"
    result = aggregate.aggregate_bundles(bundles, tf, merged, build_report=False,
                                         cache_dir=tmp_path / "empty-cache")
    cm = result["centralMatching"]
    assert [s["step"] for s in cm] == ["host_vuln_match", "eol", "hardening_rules"]
    assert all(s["ok"] is True for s in cm), cm      # nothing to assess is a clean, recorded no-op
    chain = result["summary"]["aggregateChain"]
    assert chain["entries"] == 6
    assert chain["manifestEntries"] >= chain["entries"]
    res = chain_verify.verify_chain(merged / "evidence" / "evidence-manifest.jsonl",
                                    engagement_root=merged, check_files=False)
    assert res.intact, res.errors


# ---------------------------------------------------------------- credentialed slices (OD-12)

def _auth_master():
    import datetime as _dt
    now = _dt.datetime(2026, 11, 28, 3, 0, 0, tzinfo=_dt.timezone.utc)
    iso = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S+00:00")  # noqa: E731
    m = _master([{"id": "ca", "site": "S1", "inScopeCidrs": ["10.0.10.0/24"], "inScopeHosts": []}])
    m["window"] = {"start": iso(now - _dt.timedelta(hours=1)), "end": iso(now + _dt.timedelta(hours=8))}
    m["credentialedScope"] = {"domain": {"name": "corp.example.invalid", "authorized": True},
                              "linux": {"authorized": True, "sudoAllowed": False}}
    m["authorization"] = {
        "schema": "axoltek.authorization/1",
        "authorizer": {"name": "A. Example", "role": "IT Manager", "organisation": "Example Ltd"},
        "authority_basis": "owner", "delegation_ref": None,
        "signed_document": {"ref": "RoE-TEST-001", "sha256": "cd" * 32, "date": "2026-11-20"},
        "valid_from": iso(now - _dt.timedelta(days=1)), "valid_to": iso(now + _dt.timedelta(days=7)),
        "credentialed": {
            "windows": {"hosts": [], "cidrs": ["10.0.0.0/16"], "account_label": "svc-read", "method": "winrm-https"},
            "linux": {"hosts": [], "cidrs": ["10.0.0.0/16"], "account_label": "scan", "method": "ssh-agent"},
        },
        "third_party_systems": [], "aup_text_version": "2026-11",
        "recorded_by": "operator-1", "recorded_at": iso(now - _dt.timedelta(days=2)),
    }
    m["reporting"] = {"frameworks": ["nist-csf-2.0", "pci-dss-4.0.1"]}
    return m, now


def test_scope_split_inherits_authorization_and_reporting(tmp_path):
    import copy as _copy
    from axoltek.safety.cred_gate import CredentialGate
    m, now = _auth_master()
    original = _copy.deepcopy(m)
    direct = scope_split.derive_collector_scope(m, m["collectors"][0])
    (cid, sl), = scope_split.split_master(m)
    assert cid == "ca"
    for s in (direct, sl):
        assert s["authorization"] == original["authorization"]
        assert s["reporting"] == original["reporting"]
    assert m == original  # master untouched
    eng = tmp_path / "slice-ca"
    eng.mkdir()
    (eng / "scope.json").write_text(json.dumps(sl), encoding="utf-8")
    for kind in ("linux", "domain"):
        gate = CredentialGate(eng, kind, 2, resolver=lambda name: [], now_fn=lambda: now, environ={})
        why = gate.preflight()
        assert gate.refusal_code not in ("authorization", "not_authorized"), (kind, why)
        assert why is None, (kind, why)
