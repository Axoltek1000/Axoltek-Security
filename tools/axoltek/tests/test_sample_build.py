# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The public sample report: its build guards, its privacy scan and the shipped files.

The sample is built only from the made-up examples/sample-engagement folder (tools/Build-SampleReport.ps1).
These tests never read or write a real engagement folder.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from axoltek.report import sample_build
from axoltek.report.map import generate_world_map_svg
from axoltek.report.model import _load_external_exposure

REPO = Path(__file__).resolve().parents[3]
SAMPLE = REPO / "examples" / "sample-engagement"
DOCS_SAMPLES = REPO / "docs" / "samples"


def test_privacy_scan_allows_sample_ranges_and_flags_others(tmp_path):
    ok = tmp_path / "ok.html"
    ok.write_text("10.50.20.15 192.0.2.80 198.51.100.23 203.0.113.10/32 127.0.0.1 version 1.2.3.4567", encoding="utf-8")
    assert sample_build.privacy_scan([ok]) == []
    bad = tmp_path / "bad.json"
    bad.write_text('{"ip": "172.16.5.9"}', encoding="utf-8")
    problems = sample_build.privacy_scan([bad])
    assert len(problems) == 1 and "outside the sample ranges" in problems[0]


def test_privacy_scan_never_echoes_a_matched_name(tmp_path):
    f = tmp_path / "x.md"
    f.write_text("built on WORKSTATION-ZETA by someone", encoding="utf-8")
    problems = sample_build.privacy_scan([f], extra_needles=["WORKSTATION-ZETA"])
    assert len(problems) == 1
    assert "WORKSTATION-ZETA" not in problems[0] and "not shown" in problems[0]


def test_github_runner_account_is_not_an_identity_value_only_on_github(monkeypatch):
    # GitHub-hosted runners log in as the fixed public account "runner" ("runneradmin" on Windows); the report
    # text uses "runner" as an ordinary word. Off GitHub Actions the same account name is still a needle.
    for key in ("COMPUTERNAME", "USERNAME", "USERDOMAIN", "LOGNAME", "USER"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("USER", "runner")
    monkeypatch.setenv("COMPUTERNAME", "WORKSTATION-ZETA")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    needles = sample_build._local_identity_needles()
    assert "runner" not in needles and "WORKSTATION-ZETA" in needles
    assert str(Path.home()) in needles
    monkeypatch.delenv("GITHUB_ACTIONS")
    assert "runner" in sample_build._local_identity_needles()


def test_build_refuses_a_folder_without_scope_and_the_real_engagement(tmp_path, monkeypatch):
    with pytest.raises(SystemExit):
        sample_build.build_sample(tmp_path, sample_build.DEFAULT_NOW)
    fake_repo = tmp_path / "repo"
    eng = fake_repo / "engagement"
    eng.mkdir(parents=True)
    (eng / "scope.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(sample_build, "REPO_ROOT", fake_repo)
    with pytest.raises(SystemExit, match="real engagement"):
        sample_build.build_sample(eng, sample_build.DEFAULT_NOW)


def test_frozen_clock_is_undone():
    import datetime as dt
    from axoltek.report import model
    real = model.datetime
    undo = sample_build.freeze_clock(sample_build._parse_now("2001-02-03T04:05:06+00:00"))
    try:
        assert model.datetime.now(dt.timezone.utc) == dt.datetime(2001, 2, 3, 4, 5, 6, tzinfo=dt.timezone.utc)
        assert isinstance(dt.datetime(2020, 1, 1), model.datetime)
    finally:
        sample_build.unfreeze_clock(undo)
    assert model.datetime is real


def test_external_exposure_keeps_only_known_keys_and_drops_synthetic(tmp_path):
    (tmp_path / "assets").mkdir()
    rows = {"public_services": [{"ip": "203.0.113.10", "port": 443, "service": "vpn", "secret": "x",
                                 "nested": {"a": 1}}],
            "cloud_regions": [{"provider": "aws", "region": "eu-central-1", "resources": 4}],
            "other": [1]}
    p = tmp_path / "assets" / "external-exposure.json"
    p.write_text(json.dumps(rows), encoding="utf-8")
    out = _load_external_exposure(tmp_path)
    assert set(out) == {"public_services", "cloud_regions"}
    assert out["public_services"] == [{"ip": "203.0.113.10", "port": 443, "service": "vpn"}]
    assert out["cloud_regions"][0]["region"] == "eu-central-1"
    rows["synthetic"] = True
    p.write_text(json.dumps(rows), encoding="utf-8")
    assert _load_external_exposure(tmp_path) == {"public_services": [], "cloud_regions": []}
    p.write_text("not json", encoding="utf-8")
    assert _load_external_exposure(tmp_path) == {"public_services": [], "cloud_regions": []}


def test_call_home_map_without_vantage_draws_no_made_up_origin():
    svg = generate_world_map_svg([])
    assert "not geolocated" in svg
    with_vantage = generate_world_map_svg([], assessor_lat=48.1, assessor_lon=11.6)
    assert "not geolocated" not in with_vantage


@pytest.mark.parametrize("name", ["axoltek-sample-posture-report.html", "axoltek-sample-posture-report.pdf",
                                  "sample-report-preview.webp", "sample-report-preview-dark.webp"])
def test_shipped_sample_files_exist(name):
    f = DOCS_SAMPLES / name
    assert f.is_file() and f.stat().st_size > 10_000


def test_shipped_sample_html_is_the_sample_and_clean(monkeypatch):
    html_doc = (DOCS_SAMPLES / "axoltek-sample-posture-report.html").read_bytes()
    assert html_doc == (SAMPLE / "report" / "posture-report.html").read_bytes()
    # Addresses only here: the build itself checks the names of the computer it ran on (a test machine's
    # account name could be an ordinary word that the report happens to contain).
    monkeypatch.setattr(sample_build, "_local_identity_needles", lambda: [])
    assert sample_build.privacy_scan([DOCS_SAMPLES / "axoltek-sample-posture-report.html",
                                      SAMPLE / "report" / "report-model.json"]) == []
    text = html_doc.decode("utf-8")
    assert "<script src=" not in text and "cdn." not in text.lower()
    # frozen clock: the model was generated at the fixed build time, in UTC
    model = json.loads((SAMPLE / "report" / "report-model.json").read_text(encoding="utf-8"))
    assert str(model.get("generated_at", "")).startswith(sample_build.DEFAULT_NOW[:10])
    assert not re.search(r"T\d\d:\d\d:\d\d(?:\.\d+)?[+-](?!00:00)\d\d:\d\d", text)


def test_shipped_webp_previews_carry_no_metadata():
    for name in ("sample-report-preview.webp", "sample-report-preview-dark.webp"):
        d = (DOCS_SAMPLES / name).read_bytes()
        assert d[:4] == b"RIFF" and d[8:12] == b"WEBP"
        assert b"EXIF" not in d and b"XMP " not in d
