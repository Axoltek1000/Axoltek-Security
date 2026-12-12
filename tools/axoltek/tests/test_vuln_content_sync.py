# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""intel/vuln_content_sync: wiring of the MSRC / OSV / endoflife.date syncs, ecosystem discovery, status, CLI.

No network: the per-source ``sync`` functions are replaced with fakes (they have their own tests with fake
openers), and one test proves that a real ``osv.sync`` call goes only through the injected opener. All data is
SYNTHETIC (RFC 5737 addresses, made-up timestamps).
"""
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from axoltek import i18n
from axoltek.intel import eol, msrc, osv
from axoltek.intel import vuln_content_sync as vcs

NOW = datetime(2026, 11, 28, 3, 0, 0, tzinfo=timezone.utc)


def _now():
    return NOW


@pytest.fixture
def fakes(monkeypatch):
    calls = {}

    def f_msrc(cache_dir, *, months=24, opener=None, now_fn=None, **kw):
        calls["msrc"] = {"cache_dir": cache_dir, "months": months, "opener": opener}
        return {"ok": True, "note_key": "vulndata.msrc_ok", "note_params": {"months": 2, "records": 5},
                "records": 5, "months": ["2026-Nov", "2026-Oct"], "fetched_at": "2026-11-28T03:00:00Z",
                "error": None}

    def f_osv(cache_dir, ecosystems, *, opener=None, now_fn=None, **kw):
        calls["osv"] = {"ecosystems": list(ecosystems), "opener": opener}
        return {"ok": True, "fetched_at": "2026-11-28T03:00:00Z",
                "ecosystems": {e: {"ok": True, "note_key": "vulndata.osv_sync_ok", "records": 3,
                                   "file": "x.index.json", "error": None} for e in ecosystems}}

    def f_eol(cache_dir=None, *, opener=None, now_fn=None, **kw):
        calls["eol"] = {"opener": opener}
        return {"ok": True, "note_key": "vulndata.eol_sync_ok", "note_args": {"records": 7}, "records": 7,
                "fetched_at": "2026-11-28T03:00:00Z", "slugs_ok": ["windows"], "slugs_failed": [], "errors": {}}

    monkeypatch.setattr(msrc, "sync", f_msrc)
    monkeypatch.setattr(osv, "sync", f_osv)
    monkeypatch.setattr(eol, "sync", f_eol)
    return calls


def _inventory(eng: Path, hosts, sub=""):
    d = eng / "assets" / sub if sub else eng / "assets"
    d.mkdir(parents=True, exist_ok=True)
    (d / "software-inventory.json").write_text(json.dumps({"schema": "axoltek.software-inventory/1",
                                                           "hosts": hosts}), encoding="utf-8")


def _linux(ip, os_block):
    return {"ip": ip, "collector": "ssh", "collected_at": "2026-11-28T03:00:00Z", "reach_status": "ok",
            "os": dict({"family": "linux"}, **os_block), "packages": []}


def test_sync_all_sources(fakes, tmp_path):
    sentinel = object()
    res = vcs.sync(tmp_path, ecosystems=["Debian:12"], opener=sentinel, now_fn=_now, msrc_months=6)
    assert res["ok"] is True and res["note_key"] == vcs.NOTE_DONE
    assert res["note_args"] == {"ok": 3, "total": 3}
    assert res["results"]["msrc"]["records"] == 5 and fakes["msrc"]["months"] == 6
    assert res["results"]["osv"]["records"] == 3 and res["results"]["osv"]["requested"] == ["Debian:12"]
    assert res["results"]["eol"]["records"] == 7
    assert all(c["opener"] is sentinel for c in fakes.values())


def test_osv_without_ecosystems_is_not_ok(fakes, tmp_path):
    res = vcs.sync(tmp_path, sources=["osv"])
    r = res["results"]["osv"]
    assert r["ok"] is False and r["note_key"] == vcs.NOTE_NO_ECOSYSTEMS
    assert "osv" not in fakes


def test_implicit_osv_without_ecosystems_is_skipped_not_failed(fakes, tmp_path):
    """Default "all sources" with no Linux releases: OSV is skipped and left out of the tally."""
    res = vcs.sync(tmp_path, now_fn=_now)
    r = res["results"]["osv"]
    assert r["ok"] is True and r.get("skipped") is True and r["note_key"] == vcs.NOTE_NO_ECOSYSTEMS
    assert res["ok"] is True and res["note_args"] == {"ok": 2, "total": 2}
    assert "osv" not in fakes
    explicit = vcs.sync(tmp_path, sources=list(vcs.SOURCES), now_fn=_now, osv_optional=False)
    assert explicit["ok"] is False and explicit["results"]["osv"]["ok"] is False


def test_auto_from_reads_only_ecosystem_names(fakes, tmp_path):
    eng = tmp_path / "eng"
    _inventory(eng, [_linux("192.0.2.10", {"id": "debian", "version_id": "12"}),
                     {"ip": "192.0.2.20", "collector": "winrm", "os": {"family": "windows"}, "packages": []}])
    _inventory(eng, [_linux("192.0.2.11", {"id": "ubuntu", "version_id": "22.04"}),
                     _linux("192.0.2.12", {"osv_ecosystem": "Debian:12"}),
                     _linux("192.0.2.13", {"id": "plan9", "version_id": "4"})], sub="collector-a")
    assert vcs.ecosystems_from_engagement(eng) == ["Debian:12", "Ubuntu:22.04:LTS"]
    res = vcs.sync(tmp_path / "cache", sources=["osv"], ecosystems=["Alpine:v3.19"], auto_from=eng)
    assert fakes["osv"]["ecosystems"] == ["Alpine:v3.19", "Debian:12", "Ubuntu:22.04:LTS"]
    assert res["results"]["osv"]["ok"] is True


def test_unknown_and_missing_sources(monkeypatch, tmp_path):
    monkeypatch.delattr(eol, "sync")
    res = vcs.sync(tmp_path, sources=["bogus", "eol"])
    assert res["results"]["bogus"]["note_key"] == vcs.NOTE_UNKNOWN_SOURCE
    assert res["results"]["eol"]["note_key"] == vcs.NOTE_UNAVAILABLE
    assert res["ok"] is False


def test_failing_source_does_not_stop_others(fakes, monkeypatch, tmp_path):
    def boom(*a, **k):
        raise RuntimeError("synthetic failure")
    monkeypatch.setattr(msrc, "sync", boom)
    res = vcs.sync(tmp_path, sources=["msrc", "eol"])
    assert res["results"]["msrc"]["ok"] is False and res["results"]["msrc"]["note_key"] == vcs.NOTE_FAILED
    assert res["results"]["eol"]["ok"] is True
    assert res["note_args"] == {"ok": 1, "total": 2}


def test_msrc_months_clamped(fakes, tmp_path):
    vcs.sync(tmp_path, sources=["msrc"], msrc_months=10_000)
    assert fakes["msrc"]["months"] == vcs.MAX_MSRC_MONTHS


def test_osv_freshness_stamp_only_when_registered(fakes, tmp_path):
    (tmp_path / "manifest.json").write_text(json.dumps({"sources": {"osv": {"license": "synthetic"}}}),
                                            encoding="utf-8")
    vcs.sync(tmp_path, sources=["osv"], ecosystems=["Debian:12"], now_fn=_now)
    man = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert man["sources"]["osv"]["fetched_at"] == "2026-11-28T03:00:00Z"
    assert man["sources"]["osv"]["license"] == "synthetic"
    other = tmp_path / "other"
    other.mkdir()
    (other / "manifest.json").write_text(json.dumps({"sources": {}}), encoding="utf-8")
    vcs.sync(other, sources=["osv"], ecosystems=["Debian:12"], now_fn=_now)
    assert "osv" not in json.loads((other / "manifest.json").read_text(encoding="utf-8"))["sources"]


def test_real_osv_sync_goes_only_through_injected_opener(tmp_path):
    seen = []

    def opener(req, timeout=None):
        seen.append(getattr(req, "full_url", str(req)))
        raise OSError("synthetic: no network in tests")

    res = vcs.sync(tmp_path, sources=["osv"], ecosystems=["Debian:12"], opener=opener, now_fn=_now)
    r = res["results"]["osv"]
    assert r["ok"] is False
    assert seen and all(u.startswith("https://osv-vulnerabilities.storage.googleapis.com/") for u in seen)
    assert not (tmp_path / "osv" / "debian-12.index.json").exists()


def test_status_reports_freshness(tmp_path):
    (tmp_path / "osv").mkdir()
    (tmp_path / "osv" / "manifest.json").write_text(json.dumps({
        "schema": "axoltek.osv-manifest/1",
        "ecosystems": {"Debian:12": {"file": "debian-12.index.json", "fetched_at": "2026-11-27T03:00:00Z",
                                     "records": 12}}}), encoding="utf-8")
    st = vcs.status(tmp_path, now_fn=_now)
    assert st["sources"]["msrc"]["status"] == "missing"
    assert st["sources"]["eol"]["status"] == "missing"
    eco = st["sources"]["osv"]["ecosystems"]["Debian:12"]
    assert eco["records"] == 12 and eco["age_hours"] == 24.0 and eco["status"] in ("fresh", "stale")


def test_cli(fakes, tmp_path, capsys):
    rc = vcs.main(["--msrc", "--months", "3", "--cache-dir", str(tmp_path)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True and list(out["results"]) == ["msrc"]
    assert fakes["msrc"]["months"] == 3
    rc = vcs.main(["--osv", "--ecosystems", "Debian:12, Ubuntu:22.04:LTS", "--cache-dir", str(tmp_path)])
    capsys.readouterr()
    assert rc == 0 and fakes["osv"]["ecosystems"] == ["Debian:12", "Ubuntu:22.04:LTS"]
    assert vcs.main(["--auto-from", str(tmp_path / "missing")]) == 2
    assert vcs.main(["--msrc", "--months", "0"]) == 2
    capsys.readouterr()
    assert vcs.main(["--status", "--cache-dir", str(tmp_path)]) == 0
    assert "sources" in json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    rc = vcs.main(["--cache-dir", str(tmp_path)])  # no flags = all sources; no ecosystems -> osv skipped, ok
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["results"]["osv"]["skipped"] is True and set(fakes) == {"msrc", "osv", "eol"}
    rc = vcs.main(["--osv", "--cache-dir", str(tmp_path)])  # explicit --osv without ecosystems -> failure
    capsys.readouterr()
    assert rc == 1


def test_catalog_keys_exist():
    for name in dir(vcs):
        val = getattr(vcs, name)
        if isinstance(val, str) and val.startswith("vulndata."):
            assert val in i18n.CATALOG, val
