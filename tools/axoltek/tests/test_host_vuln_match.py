# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""intel/host_vuln_match: credentialed inventory -> host-vuln-status + F-VULN-CRED findings.

Offline only. Every feed (MSRC index, OSV records, NVD rules) and every host below is SYNTHETIC and built
in-test from dicts: RFC 5737 addresses, CVE ids in the unused 2099 range, made-up package versions.
"""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from axoltek import i18n
from axoltek.guard import check_results
from axoltek.intel import host_vuln_match as hvm
from axoltek.intel import osv
from axoltek.intel.cpe_match import NvdIndex

NOW = datetime(2026, 11, 28, 3, 0, 0, tzinfo=timezone.utc)
RUN = "20261128T030000Z-a1b2c3"
LINUX_IP = "192.0.2.10"
WIN_IP = "192.0.2.20"
SHA = "a" * 64


def _now():
    return NOW


# ------------------------------------------------------------------ synthetic content

def _osv_records(eco="Debian:12"):
    def rec(rid, cve, pkg, events, severity="high"):
        return {"id": rid, "aliases": [cve] if cve else [],
                "database_specific": {"severity": severity},
                "affected": [{"package": {"ecosystem": eco, "name": pkg},
                              "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}
    return [
        # fix available, installed is older -> vulnerable
        rec("DSA-9001-1", "CVE-2099-0001", "openssh", [{"introduced": "0"}, {"fixed": "1:9.2p1-2+deb12u3"}]),
        rec("DSA-9002-1", "CVE-2099-0002", "openssh", [{"introduced": "0"}, {"fixed": "1:9.2p1-2+deb12u3"}],
            severity="medium"),
        # no vendor fix yet, LOW severity: must still become a finding (owner decision 7)
        rec("DEBIAN-CVE-2099-0003", "CVE-2099-0003", "libfoo", [{"introduced": "0"}], severity="low"),
        # installed is at the fixed version -> patched (authoritative)
        rec("DSA-9004-1", "CVE-2099-0004", "openssl", [{"introduced": "0"}, {"fixed": "3.0.11-1~deb12u2"}]),
    ]


def _osv_index():
    return osv.build_index(_osv_records(), "Debian:12", now_fn=_now)


def _msrc_index():
    return {"schema": "axoltek.msrc-index/1", "built": "2026-11-27T22:00:00Z", "months": ["2099-Nov"],
            "products": {"90001": "Windows 11 Version 23H2 for x64-based Systems"},
            "cves": {
                "CVE-2099-1001": {"title": "synthetic", "severity": "Critical", "cvss": 9.8, "exploited": True,
                                  "fixes": [{"pid": "90001", "kb": "5099001", "fixedBuild": "10.0.22631.4460",
                                             "supersedes": None, "month": "2099-Nov"}]},
                "CVE-2099-1002": {"title": "synthetic", "severity": "Important", "cvss": 7.0, "exploited": False,
                                  "fixes": [{"pid": "90001", "kb": "5099001", "fixedBuild": "10.0.22631.4460",
                                             "supersedes": None, "month": "2099-Nov"}]},
                "CVE-2099-1003": {"title": "synthetic", "severity": "Important", "cvss": 7.5, "exploited": False,
                                  "fixes": [{"pid": "90001", "kb": "5098001", "fixedBuild": "10.0.22631.3000",
                                             "supersedes": None, "month": "2099-Oct"}]},
            }}


def _nvd():
    return NvdIndex({
        # "platforms": [] = the NVD configuration names no platform restriction (applies on Windows).
        "7-zip:7-zip": [{"cve": "CVE-2099-2001", "baseSeverity": "HIGH", "versionEndExcluding": "24.07",
                         "platforms": []}],
        "notepad-plus-plus:notepad++": [{"cve": "CVE-2099-2002", "baseSeverity": "MEDIUM",
                                         "versionEndExcluding": "8.6.5"}],
        "videolan:vlc_media_player": [{"cve": "CVE-2099-2003", "baseSeverity": "HIGH",
                                       "versionEndExcluding": "3.0.18"}],
        "mozilla:firefox": [{"cve": "CVE-2099-2004", "baseSeverity": "HIGH"}],  # unbounded: cannot decide
        # Linux packages must never be matched against NVD, even when a rule would hit.
        "openbsd:openssh": [{"cve": "CVE-2099-9999", "baseSeverity": "CRITICAL", "versionEndExcluding": "99.0"}],
    })


def _linux_host(**over):
    h = {"ip": LINUX_IP, "hostname": "web01", "collector": "ssh", "run_id": RUN,
         "collected_at": "2026-11-28T03:01:12Z", "reach_status": "ok",
         "os": {"family": "linux", "id": "debian", "version_id": "12", "codename": "bookworm",
                "osv_ecosystem": "Debian:12", "pkg_format": "dpkg", "kernel_running": "6.1.0-18-amd64", "win": None},
         "packages": [
             {"name": "openssh-server", "source_name": "openssh", "version": "1:9.2p1-2+deb12u1",
              "source_version": "1:9.2p1-2+deb12u1", "arch": "amd64", "origin": "dpkg", "publisher": None},
             {"name": "libfoo1", "source_name": "libfoo", "version": "1.0-1", "source_version": "1.0-1",
              "arch": "amd64", "origin": "dpkg", "publisher": None},
             {"name": "openssl", "source_name": "openssl", "version": "3.0.11-1~deb12u2",
              "source_version": "3.0.11-1~deb12u2", "arch": "amd64", "origin": "dpkg", "publisher": None},
         ], "hotfixes": [], "rejected": 0, "truncated": False, "error": None}
    h.update(over)
    return h


def _win_host(packages=None, **over):
    h = {"ip": WIN_IP, "hostname": "ws05", "collector": "winrm", "run_id": RUN,
         "collected_at": "2026-11-28T02:51:40Z", "reach_status": "ok",
         "os": {"family": "windows", "id": "windows", "version_id": "10.0.22631", "osv_ecosystem": None,
                "pkg_format": "msi", "kernel_running": None,
                "win": {"product_name": "Windows 10 Enterprise", "product_family": "Windows 11",
                        "display_version": "23H2", "current_build": 22631, "ubr": 4000, "edition_id": "Enterprise",
                        "installation_type": "Client", "arch": "x64", "is_dc": False}},
         "packages": packages if packages is not None else [
             {"name": "7-Zip 23.01 (x64)", "version": "23.01", "origin": "hklm64", "publisher": "Igor Pavlov"},
             {"name": "Notepad++ (64-bit x64)", "version": "8.6.2", "origin": "hkcu", "publisher": "Notepad++ Team"},
             {"name": "VLC media player", "version": "3.0.20", "origin": "hklm64", "publisher": "VideoLAN"},
             {"name": "Mozilla Firefox (x64 en-US)", "version": "127.0", "origin": "hklm64", "publisher": "Mozilla"},
         ],
         "hotfixes": ["KB5098001"], "rejected": 0, "truncated": False, "error": None}
    h.update(over)
    return h


def _write_inventory(eng: Path, hosts, sub=""):
    d = eng / "assets" / sub if sub else eng / "assets"
    d.mkdir(parents=True, exist_ok=True)
    (d / "software-inventory.json").write_text(json.dumps(
        {"schema": "axoltek.software-inventory/1", "generated_at": "2026-11-28T03:00:00Z", "hosts": hosts}),
        encoding="utf-8")


def _inject(osv_index="default"):
    idx = _osv_index() if osv_index == "default" else osv_index
    return {"msrc_index": _msrc_index(), "osv_loader": (lambda eco: idx if idx and eco == idx.get("ecosystem") else None),
            "kev": set(), "epss": {}}


def _read_findings(eng: Path):
    out = []
    for p in sorted((eng / "findings").glob("f-vuln-cred-*.md")):
        kv = {}
        for line in p.read_text(encoding="utf-8").splitlines():
            k, _, v = line.partition(": ")
            kv[k] = v
        out.append((p, kv))
    return out


@pytest.fixture
def eng(tmp_path):
    e = tmp_path / "eng"
    (e / "assets").mkdir(parents=True)
    return e


def _run(eng, tmp_path, **kw):
    inject = kw.pop("inject", None) or _inject()
    return hvm.write_host_vuln_findings(str(eng), cache_dir=tmp_path / "cache", nvd_index=kw.pop("nvd", _nvd()),
                                        now_fn=_now, run_id=kw.pop("run_id", RUN), **inject, **kw)


# ------------------------------------------------------------------ Linux (OSV)

def test_linux_fix_and_nofix_findings_and_status(eng, tmp_path):
    _write_inventory(eng, [_linux_host()])
    res = _run(eng, tmp_path)
    assert res["note_key"] == hvm.NOTE_DONE
    found = {kv["match_source"] + "|" + kv["fixed_version"]: kv for _p, kv in _read_findings(eng)}
    assert len(found) == 2
    fix = found["osv:Debian:12|1:9.2p1-2+deb12u3"]
    assert fix["check_id"] == "cve-on-host"
    assert fix["confidence"] == "confirmed (credentialed)"
    assert fix["cve"] in ("CVE-2099-0001", "CVE-2099-0002")
    assert fix["asset_key"] == f"{LINUX_IP}:{fix['cve']}"
    other = {"CVE-2099-0001", "CVE-2099-0002"} - {fix["cve"]}
    assert fix["related_cves"] == other.pop()
    assert fix["installed_version"] == "1:9.2p1-2+deb12u1"
    assert fix["kb"] == "n/a"
    assert fix["status"] == "candidate"
    nofix = found["osv:Debian:12|none (no vendor fix yet)"]
    assert nofix["cve"] == "CVE-2099-0003"
    assert nofix["severity"] == "Low"  # low severity still produces a finding (OD-7)
    assert "no vendor fix yet" in nofix["title"]
    # host-vuln-status
    doc = json.loads((eng / "assets" / "host-vuln-status.json").read_text(encoding="utf-8"))
    assert doc["schema"] == "axoltek.host-vuln-status/1"
    host = doc["hosts"][0]
    assert host["ip"] == LINUX_IP and host["evaluated_sources"] == ["osv:Debian:12"]
    assert host["source_notes"] == {"osv:Debian:12": None}
    assert host["cves"]["CVE-2099-0004"]["status"] == "patched"
    assert host["cves"]["CVE-2099-0004"]["authoritative"] is True
    assert host["cves"]["CVE-2099-0004"]["origin"] == "dpkg"
    assert host["collected_at"] == "2026-11-28T03:01:12Z"
    assert "osv:Debian:12" in doc["content_as_of"]


def test_linux_never_matched_against_nvd(eng, tmp_path):
    _write_inventory(eng, [_linux_host()])
    res = hvm.match_engagement(eng, cache_dir=tmp_path / "cache", nvd_index=_nvd(), now_fn=_now, **_inject())
    host = res["status"]["hosts"][0]
    assert "CVE-2099-9999" not in host["cves"]
    assert hvm.NVD_SOURCE not in host["evaluated_sources"]
    assert hvm.NVD_SOURCE not in host["source_notes"]
    assert all(e["source"] != hvm.NVD_SOURCE for e in host["cves"].values())
    assert all(g["source"] != hvm.NVD_SOURCE for g in res["groups"])


def _potential(eng, ip, cve, n=1, product="x"):
    fdir = eng / "findings"
    fdir.mkdir(exist_ok=True)
    (fdir / f"f-vuln-{n:02d}-{ip.replace('.', '_')}_{cve}.md").write_text("\n".join([
        f"id: F-VULN-{n:02d}", f"cve: {cve}", "check_id: cve-on-host", f"asset_key: {ip}:{cve}",
        "confidence: potential", f"assets: {ip} ({product})"]) + "\n", encoding="utf-8")


def test_check_results_recorded_and_sealed(eng, tmp_path):
    _write_inventory(eng, [_linux_host()])
    _potential(eng, LINUX_IP, "CVE-2099-0004")   # a key the lifecycle knows -> reported as passed
    _run(eng, tmp_path)
    recs = [r for r in check_results.load_check_results(eng) if r["check_id"] == "cve-on-host"]
    assert recs and recs[-1]["result"] == "fail"
    rec = recs[-1]
    assert rec["collector"] == "host_vuln_match"
    assert f"{LINUX_IP}:CVE-2099-0004" in rec["passed_asset_keys"]
    assert len(rec["failed_asset_keys"]) == 2
    assert rec["targets_total"] == 1 and rec["targets_ok"] == 1
    assert (eng / "evidence" / "check-results" / f"{RUN}__host_vuln_match.jsonl").is_file()


def test_missing_osv_data_writes_note_and_keeps_old_findings(eng, tmp_path):
    _write_inventory(eng, [_linux_host()])
    fdir = eng / "findings"
    fdir.mkdir()
    old = fdir / "f-vuln-cred-01-192_0_2_10_CVE-2099-0001.md"
    old.write_text("id: F-VULN-CRED-01\n", encoding="utf-8")
    res = _run(eng, tmp_path, inject=_inject(osv_index=None))
    assert res["note_key"] == hvm.NOTE_NO_DATA
    assert old.exists()
    host = json.loads((eng / "assets" / "host-vuln-status.json").read_text(encoding="utf-8"))["hosts"][0]
    assert host["evaluated_sources"] == []
    assert host["source_notes"]["osv:Debian:12"] == "vulndata.osv_missing"
    assert host["osv_ecosystem"] == "Debian:12"
    rec = [r for r in check_results.load_check_results(eng) if r["check_id"] == "cve-on-host"][-1]
    assert rec["result"] == "skipped"


def test_potential_banner_cve_explained_not_installed(eng, tmp_path):
    _write_inventory(eng, [_linux_host()])
    fdir = eng / "findings"
    fdir.mkdir()
    (fdir / "f-vuln-01-192_0_2_10_CVE-2099-3001.md").write_text("\n".join([
        "id: F-VULN-01", "cve: CVE-2099-3001", "check_id: cve-on-host",
        f"asset_key: {LINUX_IP}:CVE-2099-3001", "confidence: potential",
        f"assets: {LINUX_IP} (apache http server 2.4.49)"]) + "\n", encoding="utf-8")
    _run(eng, tmp_path)
    host = json.loads((eng / "assets" / "host-vuln-status.json").read_text(encoding="utf-8"))["hosts"][0]
    e = host["cves"]["CVE-2099-3001"]
    assert e["status"] == "not_installed" and e["authoritative"] is False
    assert e["source"] == "osv:Debian:12"
    # the potential finding itself is never touched by this writer
    assert (fdir / "f-vuln-01-192_0_2_10_CVE-2099-3001.md").exists()


def test_evidence_pointer_uses_command_record(eng, tmp_path):
    _write_inventory(eng, [_linux_host()])
    run_dir = eng / "evidence" / "credentialed" / RUN
    run_dir.mkdir(parents=True)
    (run_dir / "commands.jsonl").write_text(json.dumps({
        "schema": "axoltek.credentialed-command/1", "host": LINUX_IP, "command_id": "pkg.dpkg",
        "stdout_sha256": SHA, "output_file": "192_0_2_10/pkg.dpkg.txt"}) + "\n", encoding="utf-8")
    _run(eng, tmp_path)
    for _p, kv in _read_findings(eng):
        assert kv["evidence"] == f"evidence/credentialed/{RUN}/192_0_2_10/pkg.dpkg.txt sha256:{SHA}"


def test_rerun_is_idempotent_and_leaves_potential_files(eng, tmp_path):
    _write_inventory(eng, [_linux_host()])
    fdir = eng / "findings"
    fdir.mkdir()
    pot = fdir / "f-vuln-01-x.md"
    pot.write_text("id: F-VULN-01\n", encoding="utf-8")
    _run(eng, tmp_path)
    first = sorted(p.name for p, _ in _read_findings(eng))
    _run(eng, tmp_path)
    second = sorted(p.name for p, _ in _read_findings(eng))
    assert first == second and len(first) == 2
    assert pot.exists()


def test_primary_cve_unique_per_host(eng, tmp_path):
    # Two source packages listing the same CVE: the second group must not reuse the primary.
    recs = _osv_records() + [{
        "id": "DSA-9005-1", "aliases": ["CVE-2099-0001"], "database_specific": {"severity": "low"},
        "affected": [{"package": {"ecosystem": "Debian:12", "name": "libfoo"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0-2"}]}]}]}]
    idx = osv.build_index(recs, "Debian:12", now_fn=_now)
    _write_inventory(eng, [_linux_host()])
    _run(eng, tmp_path, inject=_inject(osv_index=idx))
    keys = [kv["asset_key"] for _p, kv in _read_findings(eng)]
    assert len(keys) == len(set(keys)) == 3
    assert all(k.startswith(LINUX_IP + ":CVE-2099-") for k in keys)


# ------------------------------------------------------------------ Windows (MSRC + NVD apps)

def test_windows_msrc_and_app_findings(eng, tmp_path):
    _write_inventory(eng, [_win_host()])
    res = _run(eng, tmp_path)
    assert res["note_key"] == hvm.NOTE_DONE
    by_src = {}
    for _p, kv in _read_findings(eng):
        by_src.setdefault(kv["match_source"], []).append(kv)
    msrc_f = by_src["msrc"][0]
    assert msrc_f["kb"] == "KB5099001"
    assert msrc_f["cve"] == "CVE-2099-1001"  # exploited + highest CVSS is primary
    assert msrc_f["confidence"] == "confirmed (credentialed)"
    assert msrc_f["severity"] == "Critical"
    apps = {kv["assets"]: kv for kv in by_src["nvd-credentialed"]}
    seven = next(v for k, v in apps.items() if "7-Zip" in k)
    assert seven["confidence"] == "confirmed (credentialed)"  # exact mapping + HKLM
    assert seven["cve"] == "CVE-2099-2001" and seven["fixed_version"] == "24.07"
    npp = next(v for k, v in apps.items() if "Notepad++" in k)
    assert npp["confidence"] == "likely (credentialed version)"  # HKCU is never confirmed
    host = json.loads((eng / "assets" / "host-vuln-status.json").read_text(encoding="utf-8"))["hosts"][0]
    assert host["evaluated_sources"] == ["msrc", "nvd-credentialed"]
    assert host["cves"]["CVE-2099-1003"]["status"] == "patched"  # build above the October fix
    vlc = host["cves"]["CVE-2099-2003"]
    assert vlc["status"] == "patched" and vlc["authoritative"] is True and vlc["origin"] == "hklm64"
    assert host["cves"]["CVE-2099-2004"]["status"] == "unknown"  # unbounded NVD rule never decides
    assert host["cves"]["CVE-2099-2002"]["authoritative"] is False


def test_hkcu_never_patched_or_authoritative(eng, tmp_path):
    pk = [{"name": "VLC media player", "version": "3.0.20", "origin": "hkcu", "publisher": "VideoLAN"},
          {"name": "7-Zip 23.01 (x64)", "version": "23.01", "origin": "hkcu", "publisher": "Igor Pavlov"}]
    _write_inventory(eng, [_win_host(packages=pk)])
    res = hvm.match_engagement(eng, cache_dir=tmp_path / "cache", nvd_index=_nvd(), now_fn=_now, **_inject())
    cves = res["status"]["hosts"][0]["cves"]
    for cve in ("CVE-2099-2001", "CVE-2099-2003"):
        assert cves[cve]["origin"] == "hkcu"
        assert cves[cve]["status"] != "patched"
        assert cves[cve]["authoritative"] is False
    assert all(not k.endswith("CVE-2099-2003") for k in res["passed_asset_keys"])


def test_nvd_missing_note_for_windows_apps(eng, tmp_path):
    _write_inventory(eng, [_win_host()])
    res = hvm.match_engagement(eng, cache_dir=tmp_path / "cache", nvd_index=NvdIndex({}), now_fn=_now, **_inject())
    host = res["status"]["hosts"][0]
    assert host["source_notes"]["nvd-credentialed"] == "vulndata.nvd_missing"
    assert host["evaluated_sources"] == ["msrc"]


def test_msrc_missing_index_is_noted(eng, tmp_path):
    _write_inventory(eng, [_win_host(packages=[])])
    inj = dict(_inject(), msrc_index=None)
    res = hvm.match_engagement(eng, cache_dir=tmp_path / "cache", nvd_index=_nvd(), now_fn=_now, **inj)
    host = res["status"]["hosts"][0]
    assert host["source_notes"]["msrc"] == "vulndata.msrc_missing"
    assert host["evaluated_sources"] == []


# ------------------------------------------------------------------ inventory handling

def test_distributed_layout_latest_collected_at_wins(eng, tmp_path):
    old = _linux_host(collected_at="2026-11-20T00:00:00Z",
                      packages=[{"name": "openssh-server", "source_name": "openssh", "version": "1:9.2p1-2+deb12u3",
                                 "source_version": "1:9.2p1-2+deb12u3", "origin": "dpkg"}])
    _write_inventory(eng, [old], sub="collector-a")
    _write_inventory(eng, [_linux_host()], sub="collector-b")
    hosts = hvm.credentialed_hosts(eng)
    assert len(hosts) == 1 and hosts[0]["collected_at"] == "2026-11-28T03:01:12Z"
    _run(eng, tmp_path)
    assert len(_read_findings(eng)) == 2


def test_unreached_and_non_credentialed_hosts(eng, tmp_path):
    _write_inventory(eng, [_linux_host(reach_status="auth_failed", packages=[]),
                           _win_host(ip="not-an-ip"), _win_host(ip="192.0.2.30", collector="nmap")])
    res = hvm.match_engagement(eng, cache_dir=tmp_path / "cache", nvd_index=_nvd(), now_fn=_now, **_inject())
    hosts = res["status"]["hosts"]
    assert [h["ip"] for h in hosts] == [LINUX_IP]
    assert hosts[0]["notes"] == [hvm.NOTE_NOT_REACHED] and hosts[0]["cves"] == {}
    assert res["groups"] == []


def test_no_inventory_is_quiet_noop(eng, tmp_path):
    res = _run(eng, tmp_path)
    assert res["note_key"] == hvm.NOTE_NO_INVENTORY
    assert not (eng / "assets" / "host-vuln-status.json").exists()
    assert not (eng / "findings").exists() or not list((eng / "findings").glob("*.md"))


def test_bad_run_id_refused(eng, tmp_path):
    _write_inventory(eng, [_linux_host()])
    res = _run(eng, tmp_path, run_id="../evil")
    assert res["note_key"] == hvm.NOTE_BAD_RUN_ID
    assert not (eng / "assets" / "host-vuln-status.json").exists()


def test_no_target_or_network_contact(eng, tmp_path, monkeypatch):
    import socket
    import subprocess

    def boom(*a, **k):
        raise AssertionError("host_vuln_match must not open sockets or run processes")
    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    _write_inventory(eng, [_linux_host(), _win_host()])
    res = _run(eng, tmp_path)
    assert res["note_key"] == hvm.NOTE_DONE


# ------------------------------------------------------------------ data files, helpers, CLI

def test_windows_cpe_map_data_is_valid():
    raw = json.loads(hvm.WINDOWS_CPE_PATH.read_text(encoding="utf-8"))
    allowed = set(raw["normalisers"])
    assert len(raw["entries"]) >= 30
    for e in raw["entries"]:
        re.compile(e["match"]["display_name_re"])
        if e["match"].get("publisher_re"):
            re.compile(e["match"]["publisher_re"])
        assert e["version_normaliser"] in allowed
        assert isinstance(e["exact"], bool) and e["vendor"] and e["product"]
    assert len(hvm.load_windows_cpe_map()) == len(raw["entries"])


def test_cpe_distro_map_data_is_valid():
    m = hvm.load_cpe_distro_map()
    assert "openbsd:openssh" in m and m["apache:http_server"]["dpkg"] == ["apache2"]
    for key, fmts in m.items():
        assert set(fmts) <= {"dpkg", "rpm", "apk"}, key


@pytest.mark.parametrize("ver,norm,name,expected", [
    ("23.01", "dotted", None, "23.01"),
    ("7.01.0", "dotted2", None, "7.01"),
    ("2.45.1.windows.1", "dotted3", None, "2.45.1"),
    ("3.12.4150.0", "from_name", "Python 3.12.4 (64-bit)", "3.12.4"),
    ("abc", "dotted", None, None),
    ("1.0", "bogus", None, None),
])
def test_normalise_version(ver, norm, name, expected):
    assert hvm.normalise_version(ver, norm, name) == expected


def test_firefox_esr_maps_before_firefox():
    m = hvm.load_windows_cpe_map()
    esr = hvm.map_windows_app({"name": "Mozilla Firefox ESR (x64 en-US)", "version": "115.12.0",
                               "publisher": "Mozilla"}, m)
    assert esr["product"] == "firefox_esr"
    assert hvm.map_windows_app({"name": "Totally Unknown App", "version": "1.0", "publisher": "X"}, m) is None


def test_catalog_keys_exist():
    for name in dir(hvm):
        val = getattr(hvm, name)
        if isinstance(val, str) and val.startswith("vulndata."):
            assert val in i18n.CATALOG, val


def test_rematch_engagement_runs_all_steps_offline(eng, tmp_path):
    _write_inventory(eng, [_linux_host()])
    r = hvm.rematch_engagement(eng, cache_dir=tmp_path / "cache")
    assert [s["step"] for s in r["steps"]] == ["vuln_correlate", "host_vuln_match", "eol", "hardening_rules"]
    assert r["note_key"] in (hvm.REMATCH_DONE, hvm.REMATCH_PARTIAL)
    hv = next(s for s in r["steps"] if s["step"] == "host_vuln_match")
    assert hv["ok"] is True


def test_supersede_merges_and_rules_out(eng, tmp_path):
    """End to end with report/supersede: a potential banner CVE that OSV shows patched is ruled out; one
    that OSV shows vulnerable is merged into the credentialed finding."""
    from axoltek.report import supersede
    from axoltek.report.model import parse_finding_markdown
    fdir = eng / "findings"
    fdir.mkdir()
    for n, cve in ((1, "CVE-2099-0004"), (2, "CVE-2099-0002")):
        (fdir / f"f-vuln-0{n}-x.md").write_text("\n".join([
            f"id: F-VULN-0{n}", "title: t", "severity: High", f"cve: {cve}", "check_id: cve-on-host",
            f"asset_key: {LINUX_IP}:{cve}", "confidence: potential", "assets: x (banner)",
            "evidence: banner"]) + "\n", encoding="utf-8")
    _write_inventory(eng, [_linux_host()])
    _run(eng, tmp_path)
    found = [parse_finding_markdown(p) for p in sorted(fdir.glob("*.md"))]
    out, info = supersede.apply_supersede(found, eng)
    ids = {f["id"] for f in out}
    assert "F-VULN-01" not in ids and "F-VULN-02" not in ids
    assert [d["id"] for d in info["disproved_findings"]] == ["F-VULN-01"]
    assert any(f.get("merged_from") == "F-VULN-02" for f in out)


def test_main_cli(eng, tmp_path, capsys):
    assert hvm.main([str(tmp_path / "missing")]) == 2
    _write_inventory(eng, [_linux_host()])
    assert hvm.main([str(eng), "--cache-dir", str(tmp_path / "cache")]) == 0
    assert "host_vuln_match:" in capsys.readouterr().out


# ------------------------------------------------------------------ review regressions (B6-host-match)

def _apps_only(eng, tmp_path, packages, nvd_rules):
    _write_inventory(eng, [_win_host(packages=packages)])
    inj = dict(_inject(), msrc_index=None)
    return hvm.match_engagement(eng, cache_dir=tmp_path / "cache", nvd_index=NvdIndex(nvd_rules), now_fn=_now,
                                **inj)


def test_cve_shared_by_two_products_keeps_vulnerable_finding(eng, tmp_path):
    """One CVE under firefox (installed 120.0: affected) and thunderbird (128.0: outside the range): the CVE must
    stay vulnerable, give a finding and never become an authoritative patched/passed key."""
    cve = "CVE-2099-4001"
    rules = {"mozilla:firefox": [{"cve": cve, "baseSeverity": "HIGH", "versionEndExcluding": "125.0", "platforms": []}],
             "mozilla:thunderbird": [{"cve": cve, "baseSeverity": "HIGH", "versionEndExcluding": "125.0",
                                      "platforms": []}]}
    pk = [{"name": "Mozilla Firefox (x64 en-US)", "version": "120.0", "origin": "hklm64", "publisher": "Mozilla"},
          {"name": "Mozilla Thunderbird (x64 en-US)", "version": "128.0", "origin": "hklm64", "publisher": "Mozilla"}]
    _potential(eng, WIN_IP, cve)
    assert hvm.map_windows_app(pk[1], hvm.load_windows_cpe_map())["product"] == "thunderbird"
    res = _apps_only(eng, tmp_path, pk, rules)
    e = res["status"]["hosts"][0]["cves"][cve]
    assert e["status"] == "vulnerable" and e["package"] == "mozilla:firefox"
    assert f"{WIN_IP}:{cve}" not in res["passed_asset_keys"]
    groups = [g for g in res["groups"] if g["kind"] == "app"]
    assert [g["package"] for g in groups] == ["mozilla:firefox"]
    assert groups[0]["asset_key"] == f"{WIN_IP}:{cve}"


def test_merge_cves_ranks_status_and_ands_patched_authority():
    dst = {"CVE-2099-1": {"status": "vulnerable", "authoritative": False, "source": "a"},
           "CVE-2099-2": {"status": "patched", "authoritative": True, "source": "a"},
           "CVE-2099-3": {"status": "patched", "authoritative": True, "source": "a"}}
    hvm._merge_cves(dst, {"CVE-2099-1": {"status": "patched", "authoritative": True, "source": "b"},
                          "CVE-2099-2": {"status": "patched", "authoritative": False, "source": "b"},
                          "CVE-2099-3": {"status": "vulnerable", "authoritative": True, "source": "b"}})
    assert dst["CVE-2099-1"]["status"] == "vulnerable"
    assert dst["CVE-2099-2"]["status"] == "patched" and dst["CVE-2099-2"]["authoritative"] is False
    assert dst["CVE-2099-3"]["status"] == "vulnerable" and dst["CVE-2099-3"]["source"] == "b"


def test_passed_keys_limited_to_known_keys_and_survive_large_hosts(eng, tmp_path):
    """More than KEYS_CAP authoritatively patched CVEs on each of two hosts: only keys the lifecycle knows are
    listed, so the second host's relevant key is still reported."""
    n = check_results.KEYS_CAP + 50
    recs = [{"id": f"DSA-{i}-1", "aliases": [f"CVE-2098-{i:05d}"], "database_specific": {"severity": "low"},
             "affected": [{"package": {"ecosystem": "Debian:12", "name": "openssl"},
                           "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.0-1"}]}]}]}
            for i in range(n)]
    idx = osv.build_index(recs, "Debian:12", now_fn=_now)
    second = "192.0.2.11"
    _write_inventory(eng, [_linux_host(), _linux_host(ip=second)])
    _potential(eng, second, f"CVE-2098-{n - 1:05d}")
    res = _run(eng, tmp_path, inject=_inject(osv_index=idx))
    assert res["note_key"] == hvm.NOTE_DONE
    host2 = next(h for h in json.loads((eng / "assets" / "host-vuln-status.json").read_text(encoding="utf-8"))["hosts"]
                 if h["ip"] == second)
    assert sum(1 for e in host2["cves"].values() if e["status"] == "patched") > check_results.KEYS_CAP
    rec = [r for r in check_results.load_check_results(eng) if r["check_id"] == "cve-on-host"][-1]
    assert rec["passed_asset_keys"] == [f"{second}:CVE-2098-{n - 1:05d}"]


def test_triage_and_ipv6_keys_count_as_known(eng):
    lc = eng / "lifecycle"
    lc.mkdir()
    (lc / "triage.json").write_text(json.dumps({"findings": {"abc": {
        "state": "open", "check_id": "cve-on-host", "asset_key": f"{LINUX_IP}:CVE-2099-0004"}}}), encoding="utf-8")
    assert hvm._known_cve_keys(eng) == {LINUX_IP: {f"{LINUX_IP}:CVE-2099-0004"}}
    assert hvm._ip_cve_from_key("2001:db8::1:CVE-2099-0001:pkg") == ("2001:db8::1", "CVE-2099-0001")


def test_missing_source_for_one_host_keeps_its_earlier_findings(eng, tmp_path):
    """Run 1: Debian 12 and Debian 11 indexed. Run 2: the Debian 11 index is gone; that host's findings stay."""
    old_ip = "192.0.2.12"
    d11 = _linux_host(ip=old_ip, os={"family": "linux", "id": "debian", "version_id": "11", "codename": "bullseye",
                                      "osv_ecosystem": "Debian:11", "pkg_format": "dpkg", "win": None})
    _write_inventory(eng, [_linux_host(), d11])
    idx12 = _osv_index()
    idx11 = osv.build_index(_osv_records("Debian:11"), "Debian:11", now_fn=_now)
    both = {"Debian:12": idx12, "Debian:11": idx11}
    _run(eng, tmp_path, inject=dict(_inject(), osv_loader=lambda eco: both.get(eco)))
    first = {kv["asset_key"] for _p, kv in _read_findings(eng)}
    assert len(first) == 4 and sum(k.startswith(old_ip + ":") for k in first) == 2
    res = _run(eng, tmp_path, inject=dict(_inject(), osv_loader=lambda eco: idx12 if eco == "Debian:12" else None))
    second = _read_findings(eng)
    assert {kv["asset_key"] for _p, kv in second} == first
    assert res["carried_forward"] == 2
    ids = [kv["id"] for _p, kv in second]
    assert len(set(ids)) == 4 and all(i.startswith("F-VULN-CRED-") for i in ids)
    for p, kv in second:   # file name and id agree after renumbering
        assert p.name.startswith(kv["id"].lower() + "-")
    rec = [r for r in check_results.load_check_results(eng) if r["check_id"] == "cve-on-host"][-1]
    assert rec["failed_asset_keys"] and all(k.startswith(LINUX_IP + ":") for k in rec["failed_asset_keys"])


def test_platform_excluded_rule_skipped_and_unknown_platform_is_likely(eng, tmp_path):
    rules = {"mozilla:firefox": [
        {"cve": "CVE-2099-5001", "baseSeverity": "HIGH", "versionEndExcluding": "125.0", "platforms": ["google:android"]},
        {"cve": "CVE-2099-5002", "baseSeverity": "HIGH", "versionEndExcluding": "125.0"},          # no platform info
        {"cve": "CVE-2099-5003", "baseSeverity": "HIGH", "versionEndExcluding": "125.0",
         "platforms": ["microsoft:windows"]}]}
    pk = [{"name": "Mozilla Firefox (x64 en-US)", "version": "120.0", "origin": "hklm64", "publisher": "Mozilla"}]
    res = _apps_only(eng, tmp_path, pk, rules)
    cves = res["status"]["hosts"][0]["cves"]
    assert "CVE-2099-5001" not in cves   # Android-only rule never applies to a Windows host
    assert cves["CVE-2099-5002"]["status"] == "vulnerable" and cves["CVE-2099-5002"]["authoritative"] is False
    assert cves["CVE-2099-5003"]["authoritative"] is True
    g = next(g for g in res["groups"] if g["kind"] == "app")
    assert g["confidence"] == hvm.CONF_LIKELY   # one CVE without platform info keeps the group at likely
    res2 = _apps_only(eng, tmp_path, pk, {"mozilla:firefox": [rules["mozilla:firefox"][2]]})
    assert next(g for g in res2["groups"] if g["kind"] == "app")["confidence"] == hvm.CONF_CONFIRMED


def test_cpe_escaped_index_key_matches(eng, tmp_path):
    """nvd_build keeps the CPE 2.3 escaping: notepad++ is indexed as notepad\\+\\+."""
    rules = {"notepad-plus-plus:notepad\\+\\+": [{"cve": "CVE-2099-6001", "baseSeverity": "MEDIUM",
                                                  "versionEndExcluding": "8.6.5", "platforms": []}]}
    pk = [{"name": "Notepad++ (64-bit x64)", "version": "8.6.2", "origin": "hklm64", "publisher": "Notepad++ Team"}]
    res = _apps_only(eng, tmp_path, pk, rules)
    e = res["status"]["hosts"][0]["cves"]["CVE-2099-6001"]
    assert e["status"] == "vulnerable" and e["authoritative"] is True


def test_extra_hkcu_copy_does_not_downgrade_hklm_vulnerable(eng, tmp_path):
    pk = [{"name": "7-Zip 22.00", "version": "22.00", "origin": "hkcu", "publisher": "Igor Pavlov"},
          {"name": "7-Zip 23.01 (x64)", "version": "23.01", "origin": "hklm64", "publisher": "Igor Pavlov"}]
    res = _apps_only(eng, tmp_path, pk, {"7-zip:7-zip": [{"cve": "CVE-2099-2001", "baseSeverity": "HIGH",
                                                          "versionEndExcluding": "24.07", "platforms": []}]})
    e = res["status"]["hosts"][0]["cves"]["CVE-2099-2001"]
    assert e["status"] == "vulnerable" and e["authoritative"] is True and e["origin"] == "hklm64"
    assert next(g for g in res["groups"] if g["kind"] == "app")["confidence"] == hvm.CONF_CONFIRMED


def test_rematch_missing_hardening_module_is_skipped_not_done(eng, tmp_path, monkeypatch):
    import sys
    import axoltek.patch as patch_pkg
    monkeypatch.delattr(patch_pkg, "hardening_rules", raising=False)
    monkeypatch.setitem(sys.modules, "axoltek.patch.hardening_rules", None)
    _write_inventory(eng, [_linux_host()])
    r = hvm.rematch_engagement(eng, cache_dir=tmp_path / "cache")
    hard = next(s for s in r["steps"] if s["step"] == "hardening_rules")
    assert hard["ok"] is None and hard["skipped"] is True
    assert hard["note_key"] == hvm.NOTE_HARDENING_UNAVAILABLE
    assert r["note_key"] == hvm.REMATCH_PARTIAL
