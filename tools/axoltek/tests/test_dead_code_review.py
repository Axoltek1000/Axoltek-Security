# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Dead-code review outcome (2026-12-04): smoke tests for the modules and scripts that were kept.

  * ``axoltek.cloud.ct_portals``: the offline CLI and the saved-export fetcher (injected, no network);
  * ``python -m axoltek.remediation tickets``: review-only ticket export that only writes files;
  * ``axoltek.distributed.demo``: the two-collector demo runs end to end in a temp folder;
  * ``tools/Invoke-RetentionEnforcement.ps1`` and ``tools/aggregator/Invoke-Aggregator.ps1``:
    PowerShell parse check plus a minimal run on synthetic data (skipped when pwsh is missing).

Every test blocks non-loopback network connections, so a regression that starts talking to the
internet fails here instead of passing silently.
"""
from __future__ import annotations

import csv
import io
import json
import os
import shutil
import socket
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[2]
REPO = TOOLS.parent
PWSH = shutil.which("pwsh")
RETENTION_PS1 = TOOLS / "Invoke-RetentionEnforcement.ps1"
AGGREGATOR_PS1 = TOOLS / "aggregator" / "Invoke-Aggregator.ps1"

_LOOPBACK = {"127.0.0.1", "::1", "localhost"}


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    real_connect = socket.socket.connect

    def guarded(self, address):
        host = address[0] if isinstance(address, tuple) else address
        if host not in _LOOPBACK:
            raise AssertionError(f"unexpected network connection to {address!r}")
        return real_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", guarded)


# ----------------------------------------------------------------------------------------------
# ct_portals: offline CLI + saved-export fetcher
# ----------------------------------------------------------------------------------------------

def _ct_engagement(tmp_path: Path, verify: bool = True) -> Path:
    from axoltek.ownership import verify as ov

    eng = tmp_path / "eng"
    eng.mkdir(parents=True)
    scope = {"inScopeDomains": ["example.org", "other.example"], "ownership": {"token": "axv-" + "b" * 32}}
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    if verify:
        tok = ov.scope_token(scope)
        rec = ov.verify_domain("example.org", tok, resolver=lambda name: [ov.expected_txt(tok)])
        ov.save_cache(eng, ov.merge_records(ov.load_cache(eng), [rec]))
    return eng


def _ct_export(tmp_path: Path) -> Path:
    records = [
        {"name_value": "portal.example.org\nold-vpn.example.org", "not_before": "2025-01-02T00:00:00",
         "issuer_name": "C=US, O=Example CA"},
        {"common_name": "*.example.org", "entry_timestamp": "2025-02-03"},
        {"hostname": "unrelated.test"},
        {"hostname": "mail.other.example"},          # domain without ownership proof
        "not-a-record",
    ]
    p = tmp_path / "ct-export.json"
    p.write_text(json.dumps(records), encoding="utf-8")
    return p


def test_ct_export_fetcher_filters_to_the_asked_domain(tmp_path):
    from axoltek.cloud.ct_portals import export_file_fetcher

    fetch = export_file_fetcher(_ct_export(tmp_path))
    hosts = {r["hostname"] for r in fetch("example.org")}
    assert hosts == {"portal.example.org", "old-vpn.example.org", "example.org"}
    assert {r["hostname"] for r in fetch("other.example")} == {"mail.other.example"}
    bad = tmp_path / "bad.json"
    bad.write_text('{"records": 5}', encoding="utf-8")
    with pytest.raises(ValueError):
        export_file_fetcher(bad)


def test_ct_injected_fetcher_is_never_called_for_unverified_domains(tmp_path):
    from axoltek.cloud.ct_portals import discover_ct_candidates

    eng = _ct_engagement(tmp_path)
    scope = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
    calls = []

    def fetcher(domain):
        calls.append(domain)
        return [{"hostname": "a.example.org"}, {"hostname": "a.other.example"}]

    doc = discover_ct_candidates(scope, eng, fetcher=fetcher, write=False)
    assert calls == ["example.org"]
    assert [c["hostname"] for c in doc["candidates"]] == ["a.example.org"]
    assert [r["domain"] for r in doc["refused"]] == ["other.example"]


def test_ct_cli_with_saved_export_writes_leads(tmp_path, capsys):
    from axoltek.cloud import ct_portals

    eng = _ct_engagement(tmp_path)
    assert ct_portals.main([str(eng), "--ct-export", str(_ct_export(tmp_path))]) == 0
    doc = json.loads((eng / "assets" / "ct-portal-candidates.json").read_text(encoding="utf-8"))
    assert doc["schema"] == ct_portals.SCHEMA and doc["status"] == "assessed"
    assert {c["hostname"] for c in doc["candidates"]} == {"portal.example.org", "old-vpn.example.org", "example.org"}
    assert all(c["verified_owner_domain"] == "example.org" for c in doc["candidates"])
    assert {r["domain"] for r in doc["refused"]} == {"other.example"}
    out = capsys.readouterr().out
    assert "status=assessed" in out and "leads only" in out


def test_ct_cli_without_export_or_proof_is_not_assessed(tmp_path, capsys):
    from axoltek.cloud import ct_portals

    eng = _ct_engagement(tmp_path, verify=False)
    assert ct_portals.main([str(eng), "--no-write"]) == 0
    assert not (eng / "assets").exists()
    assert "status=not_assessed" in capsys.readouterr().out
    # verified, but no export given: still nothing looked up
    eng2 = _ct_engagement(tmp_path / "v")
    assert ct_portals.main([str(eng2)]) == 0
    doc = json.loads((eng2 / "assets" / "ct-portal-candidates.json").read_text(encoding="utf-8"))
    assert doc["status"] == "not_assessed" and doc["candidates"] == []
    assert any("no CT fetcher" in r["reason"] for r in doc["refused"])


def test_ct_cli_input_errors(tmp_path, capsys):
    from axoltek.cloud import ct_portals

    assert ct_portals.main([str(tmp_path)]) == 2                       # no scope.json
    eng = _ct_engagement(tmp_path)
    assert ct_portals.main([str(eng), "--ct-export", str(tmp_path / "missing.json")]) == 2
    assert "cannot read the CT export" in capsys.readouterr().out


# ----------------------------------------------------------------------------------------------
# python -m axoltek.remediation tickets (review-only, writes files only)
# ----------------------------------------------------------------------------------------------

TICKET_ITEMS = [
    {"id": "REM-1", "title": "Update Firefox", "asset": "ws-01", "asset_os": "windows",
     "entry_id": "pkg-winget-upgrade", "params": {"package": "Mozilla.Firefox", "previous_version": "131.0.2"},
     "severity": "high", "kev": False, "cve": "CVE-2024-0001", "finding_id": "F-1"},
    {"id": "REM-2", "title": "=HYPERLINK(\"x\")", "asset": "srv-01", "severity": "medium"},   # no catalogue entry
]


@pytest.mark.parametrize("system", ["jira", "servicenow", "thehive"])
def test_tickets_cli_writes_review_only_files(tmp_path, capsys, system):
    from axoltek.remediation.catalogue import _main

    items = tmp_path / "items.json"
    items.write_text(json.dumps(TICKET_ITEMS), encoding="utf-8")
    out_dir = tmp_path / "report"
    assert _main(["tickets", "--items", str(items), "--system", system, "--out-dir", str(out_dir)]) == 0
    csv_text = (out_dir / f"tickets-{system}.csv").read_text(encoding="utf-8")
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(rows) == 2
    assert all(next(iter(r.values())) == "REVIEW-BEFORE-RUN" for r in rows)
    assert not any(str(v).startswith(("=", "+", "@")) for r in rows for v in r.values())   # no formula cells
    doc = json.loads((out_dir / f"tickets-{system}.json").read_text(encoding="utf-8"))
    assert "REVIEW" in doc["_banner"] and doc["generated_at"]
    assert sorted(p.name for p in out_dir.iterdir()) == [f"tickets-{system}.csv", f"tickets-{system}.json"]
    assert "nothing was sent anywhere" in capsys.readouterr().out


def test_tickets_cli_approvers_and_bad_input(tmp_path):
    from axoltek.remediation.catalogue import _main

    items = tmp_path / "items.json"
    items.write_text(json.dumps(TICKET_ITEMS[:1]), encoding="utf-8")
    appr = tmp_path / "approvers.json"
    appr.write_text(json.dumps({"requester": "Requester Example", "technical_approver": "Approver Example"}),
                    encoding="utf-8")
    assert _main(["tickets", "--items", str(items), "--out-dir", str(tmp_path / "o"),
                  "--approvers", str(appr)]) == 0
    row = next(csv.DictReader(io.StringIO((tmp_path / "o" / "tickets-jira.csv").read_text(encoding="utf-8"))))
    assert row["Requester"] == "Requester Example" and row["Technical Approver"] == "Approver Example"

    not_list = tmp_path / "obj.json"
    not_list.write_text('{"id": 1}', encoding="utf-8")
    assert _main(["tickets", "--items", str(not_list), "--out-dir", str(tmp_path / "x")]) == 2
    assert _main(["tickets", "--items", str(tmp_path / "missing.json"), "--out-dir", str(tmp_path / "x")]) == 2
    assert not (tmp_path / "x").exists()
    with pytest.raises(SystemExit):
        _main(["tickets", "--items", str(items), "--out-dir", str(tmp_path / "x"), "--system", "email"])


def test_tickets_cli_as_module(tmp_path):
    items = tmp_path / "items.json"
    items.write_text(json.dumps(TICKET_ITEMS[:1]), encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=str(TOOLS))
    r = subprocess.run([sys.executable, "-m", "axoltek.remediation", "tickets", "--items", str(items),
                        "--system", "thehive", "--out-dir", str(tmp_path / "r")],
                       capture_output=True, text=True, env=env, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "r" / "tickets-thehive.json").is_file()


# ----------------------------------------------------------------------------------------------
# axoltek.distributed.demo
# ----------------------------------------------------------------------------------------------

def test_distributed_demo_runs_offline(tmp_path, capsys):
    from axoltek.distributed import demo

    res = demo.run_demo(tmp_path / "demo")
    assert len(res["accepted"]) == 2 and len(res["quarantined"]) == 1
    assert res["quarantined"][0]["bundle"].endswith("TAMPERED.tgz")
    assert res["summary"]["aggregateChain"]["intact"] is True
    model = json.loads(Path(res["reportModel"]).read_text(encoding="utf-8"))
    assert model["findings_summary"]["total"] == 2
    assert sorted(model["coverage"]["in_scope_cidrs"]) == ["10.10.0.0/24", "10.20.0.0/24"]
    assert "Quarantined bundles" in capsys.readouterr().out


# ----------------------------------------------------------------------------------------------
# PowerShell scripts: parse check + minimal run on synthetic data
# ----------------------------------------------------------------------------------------------

def _pwsh(command: str, env_extra=None, timeout=180) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    # The scripts look for "python" on PATH; make it the interpreter running these tests.
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
    env.update(env_extra or {})
    return subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", command],
                          capture_output=True, text=True, encoding="utf-8", errors="replace",
                          env=env, timeout=timeout)


def _ps_quote(p: Path) -> str:
    return "'" + str(p).replace("'", "''") + "'"


@pytest.mark.skipif(not PWSH, reason="PowerShell 7 (pwsh) not available")
@pytest.mark.parametrize("script", [RETENTION_PS1, AGGREGATOR_PS1], ids=["retention", "aggregator"])
def test_ps_scripts_parse(script):
    r = _pwsh("$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
              f"{_ps_quote(script)}, [ref]$null, [ref]$e); "
              "if ($e) { $e | ForEach-Object { $_.ToString() }; exit 1 }; 'PARSE-OK'")
    assert r.returncode == 0 and "PARSE-OK" in r.stdout, r.stdout + r.stderr


def _retention_engagement(root: Path, name: str, destroy_by: datetime) -> Path:
    eng = root / name
    (eng / "evidence").mkdir(parents=True)
    (eng / "scope.json").write_text(json.dumps({"engagementId": name,
                                                "retention": {"destroyBy": destroy_by.isoformat()}}),
                                    encoding="utf-8")
    (eng / "evidence" / "capture.pcap").write_bytes(b"\x00" * 16)
    (eng / "evidence" / "notes.txt").write_text("keep", encoding="utf-8")
    return eng


@pytest.mark.skipif(not PWSH, reason="PowerShell 7 (pwsh) not available")
def test_retention_dry_run_deletes_nothing(tmp_path):
    now = datetime.now(timezone.utc)
    root = tmp_path / "engagements"
    old = _retention_engagement(root, "ENG-OLD", now - timedelta(days=3))
    new = _retention_engagement(root, "ENG-NEW", now + timedelta(days=30))
    # The script runs Python through "uv run <hash-locked deps> python ...". A function named uv
    # (functions win over programs on PATH) runs the same Python code with this interpreter
    # instead, so the test needs neither uv nor a network download.
    cmd = ("function global:uv { $i = [Array]::IndexOf($args, 'python'); "
           "& $env:AXT_TEST_PY @($args[($i + 1)..($args.Count - 1)]) }; "
           f"& {_ps_quote(RETENTION_PS1)} -EngagementsDir {_ps_quote(root)} -Operator 'test-operator'")
    r = _pwsh(cmd, {"AXT_TEST_PY": sys.executable})
    out = r.stdout + r.stderr
    assert r.returncode == 0, out
    assert "[DRY RUN]" in out
    assert "[EXPIRED]" in out and "ENG-OLD" in out and "1 files eligible" in out
    assert "[ACTIVE]" in out and "ENG-NEW" in out
    for eng in (old, new):                         # dry run: nothing deleted, no record written
        assert (eng / "evidence" / "capture.pcap").is_file()
        assert not (eng / "retention-destruction-record.json").exists()


@pytest.mark.skipif(not PWSH, reason="PowerShell 7 (pwsh) not available")
def test_aggregator_script_merges_a_signed_bundle(tmp_path):
    from axoltek.distributed import bundle
    from axoltek.distributed.demo import build_engagement
    from axoltek.trust.keys import generate_keypair, save_keypair

    eng = build_engagement(tmp_path / "collector-a", "collector-a", ["10.10.0.0/24"], [], "SITE-A")
    priv, pub = generate_keypair()
    keydir = tmp_path / "keys"
    keydir.mkdir()
    save_keypair(priv, pub, keydir / "collector.key", keydir / "collector.pub")
    bp = bundle.export_bundle(eng, "collector-a", tmp_path / "inbox", site="SITE-A",
                              private_key_path=keydir / "collector.key")
    trust = tmp_path / "collectors.trust.json"
    trust.write_text(json.dumps({"schema": "axoltek.collector-trust/1",
                                 "collectors": [{"id": "collector-a", "pubkey": str(keydir / "collector.pub")}]}),
                     encoding="utf-8")
    merged = tmp_path / "merged"
    r = _pwsh(f"& {_ps_quote(AGGREGATOR_PS1)} -TrustFile {_ps_quote(trust)} -MergedDir {_ps_quote(merged)} "
              f"-NoReport -NoCentralMatch -Bundles {_ps_quote(bp)}; exit $LASTEXITCODE")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Axoltek Aggregator" in r.stdout
    assert (merged / "evidence").is_dir()


# ----------------------------------------------------------------------------------------------
# Review follow-ups: relative demo folder, demo --help, plain exit 2 on bad input, retention enforce
# ----------------------------------------------------------------------------------------------

def test_distributed_demo_with_relative_workdir(tmp_path, monkeypatch, capsys):
    from axoltek.distributed import demo

    monkeypatch.chdir(tmp_path)
    assert demo.main(["wd"]) == 0                  # relative path: keys must not resolve to wd/wd/keys
    out = capsys.readouterr().out
    assert "DEMO PASSED" in out and "No such file" not in out
    res = demo.run_demo(Path("wd"))
    assert len(res["accepted"]) == 2 and len(res["quarantined"]) == 1
    assert res["quarantined"][0]["bundle"].endswith("TAMPERED.tgz")


def test_distributed_demo_help_creates_nothing(tmp_path, monkeypatch, capsys):
    from axoltek.distributed import demo

    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as exc:
        demo.main(["--help"])
    assert exc.value.code == 0
    assert "workdir" in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == []          # no folder named --help


def test_tickets_cli_bad_tier_and_missing_catalogue_exit_2(tmp_path, capsys):
    from axoltek.remediation.catalogue import _main

    items = tmp_path / "items.json"
    items.write_text(json.dumps([dict(TICKET_ITEMS[1], tier="x")]), encoding="utf-8")
    assert _main(["tickets", "--items", str(items), "--out-dir", str(tmp_path / "x")]) == 2
    assert "cannot build the tickets" in capsys.readouterr().out
    good = tmp_path / "good.json"
    good.write_text(json.dumps(TICKET_ITEMS[:1]), encoding="utf-8")
    assert _main(["tickets", "--items", str(good), "--out-dir", str(tmp_path / "x"),
                  "--catalogue", str(tmp_path / "no-such-catalogue.json")]) == 2
    assert "cannot build the tickets" in capsys.readouterr().out
    assert not (tmp_path / "x").exists()


def test_ct_cli_malformed_scope_json_exit_2(tmp_path, capsys):
    from axoltek.cloud import ct_portals

    eng = tmp_path / "eng"
    eng.mkdir()
    (eng / "scope.json").write_text("{not json", encoding="utf-8")
    assert ct_portals.main([str(eng), "--no-write"]) == 2
    assert "cannot read scope.json" in capsys.readouterr().out
    (eng / "scope.json").write_text("[1, 2]", encoding="utf-8")
    assert ct_portals.main([str(eng), "--no-write"]) == 2
    assert "must be a JSON object" in capsys.readouterr().out
    assert not (eng / "assets").exists()


_UV_SHIM = ("function global:uv { $i = [Array]::IndexOf($args, 'python'); "
            "& $env:AXT_TEST_PY @($args[($i + 1)..($args.Count - 1)]) }; ")


@pytest.mark.skipif(not PWSH, reason="PowerShell 7 (pwsh) not available")
def test_retention_enforce_purges_only_expired(tmp_path):
    now = datetime.now(timezone.utc)
    root = tmp_path / "engagements"
    old = _retention_engagement(root, "ENG-OLD", now - timedelta(days=3))
    new = _retention_engagement(root, "ENG-NEW", now + timedelta(days=30))
    r = _pwsh(_UV_SHIM + f"& {_ps_quote(RETENTION_PS1)} -EngagementsDir {_ps_quote(root)} "
              "-Operator 'test-operator' -DryRun:$false; exit $LASTEXITCODE", {"AXT_TEST_PY": sys.executable})
    out = r.stdout + r.stderr
    assert r.returncode == 0, out
    assert "[ENFORCE]" in out and "[PURGED]" in out and "ENG-OLD" in out
    assert not (old / "evidence" / "capture.pcap").exists()
    assert (old / "evidence" / "notes.txt").is_file()
    rec = json.loads((old / "retention-destruction-record.json").read_text(encoding="utf-8"))
    assert rec["engagement_id"] == "ENG-OLD" and rec["purged_files"] == ["evidence/capture.pcap"]
    assert rec["operator"] == "test-operator"
    assert (new / "evidence" / "capture.pcap").is_file()                 # active engagement untouched
    assert not (new / "retention-destruction-record.json").exists()


@pytest.mark.skipif(not PWSH, reason="PowerShell 7 (pwsh) not available")
def test_retention_enforce_reports_a_broken_engagement_and_continues(tmp_path):
    now = datetime.now(timezone.utc)
    root = tmp_path / "engagements"
    bad = root / "ENG-BAD"
    (bad / "evidence").mkdir(parents=True)
    (bad / "scope.json").write_text(json.dumps({"engagementId": "ENG-BAD", "retention": {"retentionDays": "x"}}),
                                    encoding="utf-8")
    (bad / "evidence" / "capture.pcap").write_bytes(b"\x00")
    old = _retention_engagement(root, "ENG-OLD", now - timedelta(days=3))
    r = _pwsh(_UV_SHIM + f"& {_ps_quote(RETENTION_PS1)} -EngagementsDir {_ps_quote(root)} "
              "-Operator 'test-operator' -DryRun:$false; exit $LASTEXITCODE", {"AXT_TEST_PY": sys.executable})
    out = r.stdout + r.stderr
    assert r.returncode == 1, out
    assert "[ERROR]" in out and "ENG-BAD" in out and "1 engagement(s) could not be processed" in out
    assert "[PURGED]" in out                                             # the other one was still handled
    assert not (old / "evidence" / "capture.pcap").exists()
    assert (old / "retention-destruction-record.json").is_file()
    assert (bad / "evidence" / "capture.pcap").is_file()
    assert "Nothing was deleted" not in out
