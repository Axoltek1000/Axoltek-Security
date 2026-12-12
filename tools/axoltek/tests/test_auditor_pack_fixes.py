# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Regression tests for the auditor evidence pack P1 fixes: optional report model / CLI call,
no invented control mappings, glob check-map keys, manifest path containment, the hash-chain
walk, and masked-vs-raw evidence manifest."""

import csv
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from axoltek.report import auditor_pack
from axoltek.report.auditor_pack import (
    build_auditor_pack_zip,
    build_control_index,
    build_control_index_full,
    load_check_control_map,
    resolve_check_mapping,
    reverify_evidence_manifest,
)

TOOLS = Path(__file__).resolve().parents[2]
REPO = TOOLS.parent
SAMPLE = REPO / "examples" / "sample-engagement"


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _engagement(tmp_path, disclosure=None):
    """Copy the sample engagement; optionally set reporting.credentialDisclosure."""
    eng = tmp_path / "eng"
    shutil.copytree(SAMPLE, eng)
    shutil.rmtree(eng / "report", ignore_errors=True)
    if disclosure is not None:
        scope = json.loads((eng / "scope.json").read_text(encoding="utf-8-sig"))
        scope.setdefault("reporting", {})["credentialDisclosure"] = disclosure
        (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    return eng


def _write_chain(eng: Path, entries):
    """Write a guard-style hash-chained evidence-manifest.jsonl (compact JSON lines)."""
    lines, prev = [], ""
    for i, e in enumerate(entries, start=1):
        rec = dict(e)
        rec["seq"] = i
        rec["prevEntrySha256"] = hashlib.sha256(prev.encode("utf-8")).hexdigest() if prev else ""
        line = json.dumps(rec, separators=(",", ":"))
        lines.append(line)
        prev = line
    p = eng / "evidence" / "evidence-manifest.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def _evidence(eng: Path, name: str, content: bytes) -> str:
    (eng / "evidence" / name).write_bytes(content)
    return f"evidence/{name}"


# ------------------------------------------------------------------ 1. signature / CLI
def test_pack_builds_without_report_model_from_persisted_model(tmp_path):
    eng = _engagement(tmp_path)
    (eng / "report").mkdir(exist_ok=True)
    model = {"findings": [{"id": "F-1", "title": "t", "check_id": "CHK-PASS-REUSE"}]}
    (eng / "report" / "report-model.json").write_text(json.dumps(model), encoding="utf-8")
    z = build_auditor_pack_zip(eng)
    with zipfile.ZipFile(z) as zf:
        idx = json.loads(zf.read("control-index.json"))
    assert {e["finding_id"] for e in idx["entries"]} == {"F-1"}


def test_pack_builds_model_when_none_persisted(tmp_path, monkeypatch):
    eng = _engagement(tmp_path)
    calls = {}

    def fake_build(engagement_dir, demo_mode=False, persist_lifecycle=True):
        calls["persist_lifecycle"] = persist_lifecycle
        return {"findings": []}

    import axoltek.report.model as model_mod
    monkeypatch.setattr(model_mod, "build_report_model", fake_build)
    z = build_auditor_pack_zip(eng, out_zip_path=tmp_path / "out.zip")
    assert z == tmp_path / "out.zip" and z.exists()
    assert calls == {"persist_lifecycle": False}


def test_cli_auditor_pack_subcommand_runs(tmp_path, monkeypatch, capsys):
    eng = _engagement(tmp_path)
    (eng / "report").mkdir(exist_ok=True)
    (eng / "report" / "report-model.json").write_text(json.dumps({"findings": []}), encoding="utf-8")
    out = tmp_path / "cli-pack.zip"
    from axoltek.report import cli
    monkeypatch.setattr(sys, "argv", ["axoltek-report", "auditor-pack", str(eng), "--out", str(out)])
    cli.main()
    assert out.exists()
    assert "Auditor evidence pack created" in capsys.readouterr().out


def test_module_main_entry_point_runs(tmp_path):
    # Run `python -m axoltek.report.auditor_pack` for real so a bad call in __main__ fails here.
    eng = _engagement(tmp_path)
    (eng / "report").mkdir(exist_ok=True)
    (eng / "report" / "report-model.json").write_text(json.dumps({"findings": []}), encoding="utf-8")
    out = tmp_path / "module-pack.zip"
    proc = subprocess.run(
        [sys.executable, "-m", "axoltek.report.auditor_pack", str(eng), "--out", str(out)],
        cwd=str(TOOLS), capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert out.exists() and zipfile.is_zipfile(out)
    assert "Auditor evidence pack created" in proc.stdout


# ------------------------------------------------------------------ 2. no invented mappings
@pytest.mark.parametrize("fid", ["F-bypass-01", "F-passive-dns", "F-pass-01", "F-encryption-x"])
def test_unmapped_findings_are_listed_not_invented(fid):
    model = {"findings": [{"id": fid, "title": "x", "workstream": "identity", "check_id": "CHK-NOPE"}]}
    res = build_control_index_full(model)
    assert res["entries"] == []
    assert [u["finding_id"] for u in res["unmapped_findings"]] == [fid]
    assert res["unmapped_findings"][0]["reason"] == "check_id not in check-control-map"
    assert build_control_index(model) == []


def test_finding_without_check_id_is_unmapped():
    res = build_control_index_full({"findings": [{"id": "F-9", "title": "y"}]})
    assert res["entries"] == [] and res["unmapped_findings"][0]["reason"] == "no check_id"


def test_pack_has_unmapped_section_and_csv_marker(tmp_path):
    eng = _engagement(tmp_path)
    model = {"findings": [
        {"id": "F-1", "title": "reuse", "check_id": "CHK-PASS-REUSE"},
        {"id": "F-bypass", "title": "odd", "check_id": "made-up-check"},
    ]}
    z = build_auditor_pack_zip(eng, model)
    with zipfile.ZipFile(z) as zf:
        idx = json.loads(zf.read("control-index.json"))
        rows = list(csv.DictReader(io.StringIO(zf.read("control-index.csv").decode("utf-8"))))
    assert [u["finding_id"] for u in idx["unmapped_findings"]] == ["F-bypass"]
    assert all(e["finding_id"] == "F-1" for e in idx["entries"])
    unmapped_rows = [r for r in rows if r["finding_id"] == "F-bypass"]
    assert len(unmapped_rows) == 1 and unmapped_rows[0]["framework"] == "UNMAPPED"
    # The invented NIST PR.DS-01 / ISO A.8.8 fallback must not appear for it.
    assert not any(r["finding_id"] == "F-bypass" and r["control_id"] in ("PR.DS-01", "A.8.8") for r in rows)


# ------------------------------------------------------------------ 3. glob check-map keys
def test_glob_keys_resolve_against_real_map():
    cmap = load_check_control_map()
    assert "vuln-osv-*" in cmap and "secret-gitleaks-*" in cmap
    key, controls = resolve_check_mapping("vuln-osv-GHSA-1234", cmap)
    assert key == "vuln-osv-*" and controls == cmap["vuln-osv-*"]["controls"]
    key, _ = resolve_check_mapping("secret-gitleaks-aws-access-key", cmap)
    assert key == "secret-gitleaks-*"
    rows = build_control_index({"findings": [{"id": "F-1", "check_id": "prowler-s3_bucket_public"}]}, cmap)
    assert rows, "glob key prowler-* should map"


def test_exact_beats_glob_and_longest_glob_wins():
    cmap = {
        "a-*": {"controls": {"X": ["short"]}},
        "a-b-*": {"controls": {"X": ["long"]}},
        "a-b-c": {"controls": {"X": ["exact"]}},
    }
    assert resolve_check_mapping("a-b-c", cmap) == ("a-b-c", {"X": ["exact"]})
    assert resolve_check_mapping("a-b-d", cmap) == ("a-b-*", {"X": ["long"]})
    assert resolve_check_mapping("a-z", cmap) == ("a-*", {"X": ["short"]})
    assert resolve_check_mapping("A-B-D", cmap) == (None, {})   # case-sensitive
    assert resolve_check_mapping("zzz", cmap) == (None, {})


# ------------------------------------------------------------------ 4. path containment
def test_traversal_and_absolute_paths_are_rejected_and_not_read(tmp_path, monkeypatch):
    eng = _engagement(tmp_path)
    outside = tmp_path / "secret.txt"
    outside.write_bytes(b"outside")
    good = _evidence(eng, "ok.txt", b"ok")
    _write_chain(eng, [
        {"rel_path": good, "sha256": _sha(b"ok")},
        {"rel_path": "../secret.txt", "sha256": _sha(b"outside")},
        {"rel_path": "evidence\\..\\..\\secret.txt", "sha256": _sha(b"outside")},
        {"rel_path": str(outside), "sha256": _sha(b"outside")},
        {"rel_path": "/etc/passwd", "sha256": "00"},
    ])
    opened = []
    real_open = open

    def spy_open(path, *a, **kw):
        opened.append(Path(path).name)
        return real_open(path, *a, **kw)

    monkeypatch.setattr("builtins.open", spy_open)
    ok, recs = reverify_evidence_manifest(eng)
    assert ok is False
    statuses = [r["status"] for r in recs]
    assert statuses == ["VERIFIED", "REJECTED", "REJECTED", "REJECTED", "REJECTED"]
    assert "secret.txt" not in opened and "passwd" not in opened


def test_nul_byte_path_is_rejected_and_pack_still_builds(tmp_path):
    # A NUL byte makes os.stat raise ValueError; it must be REJECTED, not abort the pack.
    eng = _engagement(tmp_path, disclosure="full")
    good = _evidence(eng, "ok.txt", b"ok")
    _write_chain(eng, [
        {"rel_path": good, "sha256": _sha(b"ok")},
        {"rel_path": "evidence/a\x00b", "sha256": "00"},
    ])
    ok, recs = reverify_evidence_manifest(eng)
    assert ok is False
    assert [r["status"] for r in recs] == ["VERIFIED", "REJECTED"]
    assert "NUL" in recs[1]["reason"]
    z = build_auditor_pack_zip(eng, {"findings": []})
    with zipfile.ZipFile(z) as zf:
        stmt = json.loads(zf.read("evidence-verification.json"))
    assert stmt["is_intact"] is False


def test_symlink_escaping_engagement_is_rejected(tmp_path):
    eng = _engagement(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"outside")
    link = eng / "evidence" / "link.txt"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted on this host")
    _write_chain(eng, [{"rel_path": "evidence/link.txt", "sha256": _sha(b"outside")}])
    ok, recs = reverify_evidence_manifest(eng)
    assert ok is False and recs[0]["status"] == "REJECTED"
    assert "outside" in recs[0]["reason"]


@pytest.mark.skipif(sys.platform != "win32", reason="directory junctions are Windows-only")
def test_junction_escaping_engagement_is_rejected(tmp_path):
    # Junctions need no symlink privilege, so containment-via-link is exercised on Windows too.
    import _winapi
    eng = _engagement(tmp_path)
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "loot.txt").write_bytes(b"loot")
    _winapi.CreateJunction(str(outside_dir), str(eng / "evidence" / "jdir"))
    _write_chain(eng, [{"rel_path": "evidence/jdir/loot.txt", "sha256": _sha(b"loot")}])
    ok, recs = reverify_evidence_manifest(eng)
    assert ok is False and recs[0]["status"] == "REJECTED"
    assert recs[0]["actual_sha256"] is None


# ------------------------------------------------------------------ 5. hash chain
def test_chain_result_in_pack_intact(tmp_path):
    eng = _engagement(tmp_path, disclosure="full")
    a = _evidence(eng, "a.txt", b"A")
    b = _evidence(eng, "b.txt", b"B")
    _write_chain(eng, [{"rel_path": a, "sha256": _sha(b"A")}, {"rel_path": b, "sha256": _sha(b"B")}])
    z = build_auditor_pack_zip(eng, {"findings": []})
    with zipfile.ZipFile(z) as zf:
        chain = json.loads(zf.read("chain-verification.json"))
        stmt = json.loads(zf.read("evidence-verification.json"))
    assert chain["intact"] is True and chain["entry_count"] == 2 and chain["chain_head_sha256"]
    assert stmt["chain_intact"] is True and stmt["is_intact"] is True
    assert stmt["chain_verification"]["entry_count"] == 2


def test_chain_break_is_reported(tmp_path):
    eng = _engagement(tmp_path, disclosure="full")
    a = _evidence(eng, "a.txt", b"A")
    b = _evidence(eng, "b.txt", b"B")
    p = _write_chain(eng, [{"rel_path": a, "sha256": _sha(b"A")}, {"rel_path": b, "sha256": _sha(b"B")}])
    lines = p.read_text(encoding="utf-8").splitlines()
    # Edit line 1 after the fact: file hashes still verify, but the link from line 2 breaks.
    first = json.loads(lines[0])
    first["note"] = "edited"
    lines[0] = json.dumps(first, separators=(",", ":"))
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    z = build_auditor_pack_zip(eng, {"findings": []})
    with zipfile.ZipFile(z) as zf:
        stmt = json.loads(zf.read("evidence-verification.json"))
    assert stmt["is_intact"] is True
    assert stmt["chain_intact"] is False
    assert any("broken link" in e for e in stmt["chain_verification"]["errors"])


# ------------------------------------------------------------------ 6. masked manifest
def _manifest_with_identity(eng: Path):
    ident = "bwayne_consultant"
    (eng / "assets").mkdir(exist_ok=True)
    (eng / "assets" / "ad-identity-posture.json").write_text(
        json.dumps({"kerberoastableAccounts": [ident]}), encoding="utf-8")
    a = _evidence(eng, "a.txt", b"A")
    _write_chain(eng, [{"rel_path": a, "sha256": _sha(b"A"), "args": f"-u {ident}"}])
    return ident


def test_masked_mode_omits_raw_manifest(tmp_path):
    eng = _engagement(tmp_path, disclosure="masked")
    ident = _manifest_with_identity(eng)
    z = build_auditor_pack_zip(eng, {"findings": []})
    with zipfile.ZipFile(z) as zf:
        names = zf.namelist()
        assert "evidence-manifest.jsonl" not in names
        assert "evidence-manifest.masked.jsonl" in names and "chain-verification.json" in names
        masked = zf.read("evidence-manifest.masked.jsonl").decode("utf-8")
        everything = "".join(zf.read(n).decode("utf-8", "replace") for n in names)
    assert ident not in masked and "ACCT-" in masked
    assert ident not in everything


def test_full_disclosure_ships_raw_manifest(tmp_path):
    eng = _engagement(tmp_path, disclosure="full")
    ident = _manifest_with_identity(eng)
    raw = (eng / "evidence" / "evidence-manifest.jsonl").read_bytes()
    z = build_auditor_pack_zip(eng, {"findings": []})
    with zipfile.ZipFile(z) as zf:
        names = zf.namelist()
        assert "evidence-manifest.masked.jsonl" not in names
        assert zf.read("evidence-manifest.jsonl") == raw
    assert ident.encode() in raw
