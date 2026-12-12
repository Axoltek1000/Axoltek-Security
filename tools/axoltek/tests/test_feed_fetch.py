# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""intel/feed_fetch: safe downloader, zip limits and feed validators.

Offline only: every download goes through an injected fake opener; all feed content is synthetic
and built in the test (no vendor data).
"""
import gzip
import hashlib
import io
import json
import shutil
import os
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import pytest

from axoltek.intel import feed_fetch as ff
from axoltek.intel.feed_fetch import FeedError

TOOLS = Path(__file__).resolve().parents[2]
EOL_HOST = {"endoflife.date"}
URL = "https://endoflife.date/api/v1/products/example-os/"


# ----------------------------------------------------------------------------- helpers

class FakeResp:
    def __init__(self, body: bytes, *, url: str = URL, code: int = 200, headers=None, fail_after=None):
        self._buf = io.BytesIO(body)
        self._url = url
        self._code = code
        self.headers = headers or {}
        self.closed = False
        self._fail_after = fail_after

    def read(self, n=-1):
        if self._fail_after is not None and self._buf.tell() >= self._fail_after:
            raise OSError("connection reset")
        return self._buf.read(n)

    def geturl(self):
        return self._url

    def getcode(self):
        return self._code

    def close(self):
        self.closed = True


class FakeOpener:
    def __init__(self, resp=None, exc=None):
        self.resp = resp
        self.exc = exc
        self.requests = []

    def __call__(self, req, timeout=None):
        self.requests.append(req)
        if self.exc is not None:
            raise self.exc
        return self.resp


@pytest.fixture(autouse=True)
def _no_rate_limit_state():
    ff._LAST_REQUEST.clear()
    yield
    ff._LAST_REQUEST.clear()


def _eol_body():
    return json.dumps({"schema_version": "1.2.0", "result": {"name": "example-os", "releases": [
        {"name": "9", "isEol": False, "eolFrom": "2032-05-31"},
        {"name": "8", "isEol": True, "eolFrom": "2020-01-01"}]}}).encode()


def _fetch(tmp_path, body, *, validator=None, max_bytes=1_000_000, **resp_kw):
    dest = tmp_path / "eol" / "example.json"
    opener = FakeOpener(FakeResp(body, **resp_kw))
    out = ff.fetch(URL, dest, allowed_hosts=EOL_HOST, max_bytes=max_bytes, validator=validator,
                   opener=opener, rate_limit_s=0)
    return dest, opener, out


def _no_temp_left(dest: Path):
    return not list(dest.parent.glob(dest.name + ".download-*.tmp"))


def _zip(path: Path, members, compression=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(path, "w", compression=compression) as zf:
        for name, obj in members:
            data = obj if isinstance(obj, (bytes, str)) else json.dumps(obj)
            zf.writestr(name, data)
    return path


def _osv(i, eco="Debian:12"):
    return {"id": f"DSA-{9000 + i}-1", "aliases": [f"CVE-2099-{1000 + i}"],
            "affected": [{"package": {"ecosystem": eco, "name": "examplepkg"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0-2"}]}]}]}


# ----------------------------------------------------------------------------- URL / host rules

@pytest.mark.parametrize("url", [
    "http://endoflife.date/api/x.json",            # plain HTTP
    "ftp://endoflife.date/x.json",
    "https://evil.example.invalid/x.json",         # host not allow-listed
    "https://endoflife.date.evil.example.invalid/x.json",
    "https://user:pw@endoflife.date/x.json",       # embedded credentials
    "https://endoflife.date:8443/x.json",          # odd port
    "",
])
def test_refused_urls_never_contact_opener(tmp_path, url):
    opener = FakeOpener(FakeResp(b"{}"))
    with pytest.raises(FeedError):
        ff.fetch(url, tmp_path / "x.json", allowed_hosts=EOL_HOST, max_bytes=100, opener=opener, rate_limit_s=0)
    assert opener.requests == []


def test_allowed_hosts_table_matches_contract():
    assert ff.ALLOWED_HOSTS == {"msrc": {"api.msrc.microsoft.com"},
                                "osv": {"osv-vulnerabilities.storage.googleapis.com"},
                                "eol": {"endoflife.date"}, "nvd": {"nvd.nist.gov"},
                                "epss": {"epss.cyentia.com", "epss.empiricalsecurity.com"}}
    assert ff.USER_AGENT == "Axoltek-Intel-Sync/1.0"


# ----------------------------------------------------------------------------- download

def test_happy_path_writes_atomically_with_fixed_user_agent(tmp_path):
    body = _eol_body()
    dest, opener, out = _fetch(tmp_path, body, validator=ff.validate_eol)
    assert dest.read_bytes() == body
    assert out["sha256"] == hashlib.sha256(body).hexdigest() and out["bytes"] == len(body)
    assert out["url"] == URL
    req = opener.requests[0]
    assert req.get_header("User-agent") == "Axoltek-Intel-Sync/1.0"
    assert opener.resp.closed
    assert _no_temp_left(dest)


def test_caller_headers_cannot_override_ua_or_send_credentials(tmp_path):
    dest = tmp_path / "x.json"
    opener = FakeOpener(FakeResp(_eol_body()))
    ff.fetch(URL, dest, allowed_hosts=EOL_HOST, max_bytes=10_000, opener=opener, rate_limit_s=0,
             headers={"User-Agent": "spoof", "Authorization": "Bearer x", "Cookie": "a=b",
                      "Accept": "application/json"})
    req = opener.requests[0]
    assert req.get_header("User-agent") == "Axoltek-Intel-Sync/1.0"
    assert req.get_header("Authorization") is None and req.get_header("Cookie") is None
    assert req.get_header("Accept") == "application/json"


def test_redirect_landing_off_allowlist_is_refused_and_old_file_kept(tmp_path):
    dest = tmp_path / "eol" / "example.json"
    dest.parent.mkdir(parents=True)
    dest.write_text("OLD", encoding="utf-8")
    opener = FakeOpener(FakeResp(_eol_body(), url="https://evil.example.invalid/x.json"))
    with pytest.raises(FeedError, match="allow-list"):
        ff.fetch(URL, dest, allowed_hosts=EOL_HOST, max_bytes=10_000, opener=opener, rate_limit_s=0)
    assert dest.read_text(encoding="utf-8") == "OLD"
    assert _no_temp_left(dest)


def test_redirect_handler_checks_every_hop():
    h = ff._AllowListRedirectHandler(EOL_HOST)
    req = urllib.request.Request(URL)
    ok = h.redirect_request(req, None, 302, "Found", {}, "https://endoflife.date/api/other.json")
    assert ok is not None and ok.full_url == "https://endoflife.date/api/other.json"
    for bad in ("https://evil.example.invalid/x", "http://endoflife.date/x"):
        with pytest.raises(urllib.error.HTTPError, match="redirect refused"):
            h.redirect_request(req, None, 302, "Found", {}, bad)


def test_redirect_refusal_from_opener_becomes_feed_error(tmp_path):
    exc = urllib.error.HTTPError("https://evil.example.invalid/", 302, "redirect refused: x", {}, None)
    with pytest.raises(FeedError, match="HTTP 302"):
        ff.fetch(URL, tmp_path / "x.json", allowed_hosts=EOL_HOST, max_bytes=100,
                 opener=FakeOpener(exc=exc), rate_limit_s=0)


def test_content_length_over_cap_refused(tmp_path):
    with pytest.raises(FeedError, match="cap"):
        _fetch(tmp_path, b"x" * 10, max_bytes=100, headers={"Content-Length": "5000"})


def test_streamed_size_cap_aborts_and_keeps_old_file(tmp_path):
    dest = tmp_path / "eol" / "example.json"
    dest.parent.mkdir(parents=True)
    dest.write_text("OLD", encoding="utf-8")
    opener = FakeOpener(FakeResp(b"a" * 300_000))  # no Content-Length header
    with pytest.raises(FeedError, match="exceeded"):
        ff.fetch(URL, dest, allowed_hosts=EOL_HOST, max_bytes=100_000, opener=opener, rate_limit_s=0)
    assert dest.read_text(encoding="utf-8") == "OLD"
    assert _no_temp_left(dest)


def test_validator_reject_keeps_old_file_and_cleans_temp(tmp_path):
    dest = tmp_path / "eol" / "example.json"
    dest.parent.mkdir(parents=True)
    dest.write_text("OLD", encoding="utf-8")
    portal = b"<html><body>Please log in to the hotel Wi-Fi</body></html>"
    opener = FakeOpener(FakeResp(portal))
    with pytest.raises(FeedError, match="eol"):
        ff.fetch(URL, dest, allowed_hosts=EOL_HOST, max_bytes=10_000, validator=ff.validate_eol,
                 opener=opener, rate_limit_s=0)
    assert dest.read_text(encoding="utf-8") == "OLD"
    assert _no_temp_left(dest)


def test_validator_crash_is_wrapped_and_cache_kept(tmp_path):
    def boom(_p):
        raise KeyError("bug")
    dest = tmp_path / "x.json"
    dest.write_text("OLD", encoding="utf-8")
    with pytest.raises(FeedError, match="validation failed"):
        ff.fetch(URL, dest, allowed_hosts=EOL_HOST, max_bytes=10_000, validator=boom,
                 opener=FakeOpener(FakeResp(_eol_body())), rate_limit_s=0)
    assert dest.read_text(encoding="utf-8") == "OLD"


@pytest.mark.parametrize("kw,match", [
    ({"code": 503}, "status 503"),
    ({"fail_after": 0}, "interrupted"),
])
def test_bad_status_or_broken_stream(tmp_path, kw, match):
    with pytest.raises(FeedError, match=match):
        _fetch(tmp_path, _eol_body(), **kw)
    assert _no_temp_left(tmp_path / "eol" / "example.json")


def test_network_error_and_empty_body(tmp_path):
    with pytest.raises(FeedError, match="download failed"):
        ff.fetch(URL, tmp_path / "x.json", allowed_hosts=EOL_HOST, max_bytes=100,
                 opener=FakeOpener(exc=urllib.error.URLError("offline")), rate_limit_s=0)
    with pytest.raises(FeedError, match="empty"):
        _fetch(tmp_path, b"")


def test_rate_limit_spaces_requests_to_one_host(tmp_path, monkeypatch):
    clock = {"t": 100.0}
    sleeps = []
    monkeypatch.setattr(ff, "_monotonic", lambda: clock["t"])
    monkeypatch.setattr(ff, "_sleep", lambda s: sleeps.append(s))
    for _ in range(2):
        ff.fetch(URL, tmp_path / "x.json", allowed_hosts=EOL_HOST, max_bytes=10_000,
                 opener=FakeOpener(FakeResp(_eol_body())), rate_limit_s=1.0)
        clock["t"] += 0.25
    assert len(sleeps) == 1 and abs(sleeps[0] - 0.75) < 1e-9


# ----------------------------------------------------------------------------- zip reading

def test_iter_zip_json_reads_without_extracting(tmp_path):
    z = _zip(tmp_path / "all.zip", [(f"DSA-{9000 + i}-1.json", _osv(i)) for i in range(3)]
             + [("ALSA-2099:0001.json", _osv(9, "AlmaLinux:9"))])
    before = set(os.listdir(tmp_path))
    out = list(ff.iter_zip_json(z))
    assert [n for n, _ in out][-1] == "ALSA-2099:0001.json"
    assert all(isinstance(o, dict) for _, o in out)
    assert set(os.listdir(tmp_path)) == before  # nothing written next to the archive


@pytest.mark.parametrize("name", ["../evil.json", "dir/x.json", "..\\evil.json", "/abs.json",
                                  "C:\\x.json", "x.txt", "evil.json/", "a b.json"])
def test_zip_unsafe_member_names_reject_archive(tmp_path, name):
    z = _zip(tmp_path / "all.zip", [("ok.json", _osv(1)), (name, _osv(2))])
    with pytest.raises(FeedError, match="name refused"):
        list(ff.iter_zip_json(z))


def test_zip_member_count_cap(tmp_path):
    z = _zip(tmp_path / "all.zip", [(f"R-{i}.json", _osv(i)) for i in range(5)])
    with pytest.raises(FeedError, match="members"):
        list(ff.iter_zip_json(z, max_members=4))


def test_zip_member_size_and_total_caps(tmp_path):
    z = _zip(tmp_path / "all.zip", [(f"R-{i}.json", _osv(i)) for i in range(3)], compression=zipfile.ZIP_STORED)
    with pytest.raises(FeedError, match="over the"):
        list(ff.iter_zip_json(z, max_member_bytes=50))
    with pytest.raises(FeedError, match="total"):
        list(ff.iter_zip_json(z, max_total_bytes=500))


def test_zip_bomb_ratio_rejected(tmp_path):
    bomb = dict(_osv(1), pad=" " * 400_000)
    z = _zip(tmp_path / "all.zip", [("R-1.json", bomb)])
    with pytest.raises(FeedError, match="ratio"):
        list(ff.iter_zip_json(z))


def test_zip_invalid_json_member_is_counted_not_fatal(tmp_path):
    z = _zip(tmp_path / "all.zip", [("R-1.json", _osv(1)), ("R-2.json", b"{not json")])
    stats = {}
    out = list(ff.iter_zip_json(z, stats=stats))
    assert len(out) == 1 and stats == {"members": 2, "invalid_json": 1}


def test_not_a_zip(tmp_path):
    p = tmp_path / "all.zip"
    p.write_bytes(b"<html>portal</html>")
    with pytest.raises(FeedError, match="zip"):
        list(ff.iter_zip_json(p))


# ----------------------------------------------------------------------------- validators

def test_validate_osv_zip(tmp_path):
    ff.validate_osv_zip(_zip(tmp_path / "ok.zip", [("R-1.json", _osv(1))]))
    with pytest.raises(FeedError, match="no valid OSV record"):
        ff.validate_osv_zip(_zip(tmp_path / "bad.zip", [("R-1.json", {"id": "X"})]))


def test_validate_msrc(tmp_path):
    good = {"DocumentTracking": {"Identification": {"ID": {"Value": "2099-Jan"}}},
            "ProductTree": {"FullProductName": [{"ProductID": "1", "Value": "Example OS"}]},
            "Vulnerability": []}
    p = tmp_path / "m.json"
    p.write_text(json.dumps(good), encoding="utf-8")
    ff.validate_msrc(p)
    for broken in ({k: v for k, v in good.items() if k != "Vulnerability"},
                   dict(good, ProductTree={}), dict(good, DocumentTracking=None), []):
        p.write_text(json.dumps(broken), encoding="utf-8")
        with pytest.raises(FeedError, match="msrc"):
            ff.validate_msrc(p)
    p.write_text("<html>error</html>", encoding="utf-8")
    with pytest.raises(FeedError, match="not valid JSON"):
        ff.validate_msrc(p)


@pytest.mark.parametrize("doc", [
    [{"cycle": "22.04", "eol": "2032-04-01"}],                                        # legacy list
    {"result": {"releases": [{"name": "9", "isEol": False, "eolFrom": None}]}},       # v1 product
    {"result": [{"name": "example-os", "releases": [{"name": "9", "isEol": True}]}]},  # v1 full dump
])
def test_validate_eol_accepts_known_shapes(tmp_path, doc):
    p = tmp_path / "e.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    ff.validate_eol(p)


@pytest.mark.parametrize("doc", [[], {}, {"result": {"releases": [{"foo": 1}]}}, "text", [{"cycle": "1"}]])
def test_validate_eol_rejects(tmp_path, doc):
    p = tmp_path / "e.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(FeedError, match="eol"):
        ff.validate_eol(p)


def _nvd_gz(path: Path, doc) -> Path:
    path.write_bytes(gzip.compress(json.dumps(doc).encode()))
    return path


def test_validate_nvd(tmp_path):
    ok = _nvd_gz(tmp_path / "nvdcve-2.0-2099.json.gz", {"format": "NVD_CVE", "vulnerabilities": []})
    ff.validate_nvd(ok)
    with pytest.raises(FeedError, match="vulnerabilities"):
        ff.validate_nvd(_nvd_gz(tmp_path / "b.json.gz", {"format": "NVD_CVE"}))
    portal = tmp_path / "c.json.gz"
    portal.write_bytes(b"<html>login</html>")
    with pytest.raises(FeedError, match="not a gzip"):
        ff.validate_nvd(portal)
    trunc = tmp_path / "d.json.gz"
    trunc.write_bytes(ok.read_bytes()[:12])
    with pytest.raises(FeedError, match="corrupt"):
        ff.validate_nvd(trunc)
    with pytest.raises(FeedError, match="decompressed size"):
        ff.validate_nvd(ok, max_decompressed=10)


# ----------------------------------------------------------------------------- CLI

def test_cli_validate_exit_codes(tmp_path, capsys):
    ok = _nvd_gz(tmp_path / "ok.json.gz", {"vulnerabilities": []})
    assert ff.main(["--validate", "nvd", str(ok)]) == 0
    line = json.loads(capsys.readouterr().out.strip())
    assert line["ok"] is True and line["sha256"] == hashlib.sha256(ok.read_bytes()).hexdigest()
    bad = tmp_path / "bad.json.gz"
    bad.write_bytes(b"nope")
    assert ff.main(["--validate", "nvd", str(bad)]) == 1
    assert json.loads(capsys.readouterr().out.strip())["ok"] is False
    assert ff.main(["--validate", "nope", str(bad)]) == 2


def test_cli_record_fetch(tmp_path, capsys):
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "manifest.json").write_text(json.dumps({"schema": "axoltek.intel-cache/1", "sources": {
        "msrc": {"file": "msrc/index.json", "license": "x"},
        "nvd": {"file": "nvd/product-index.json", "license": "y"}}}), encoding="utf-8")
    rc = ff.main(["--record-fetch", "nvd", "nvd/product-index.json", "--cache-dir", str(cache),
                  "--sha256", "ab" * 32, "--records", "3"])
    assert rc == 0
    m = json.loads((cache / "manifest.json").read_text(encoding="utf-8"))
    assert m["sources"]["nvd"]["file"] == "nvd/product-index.json"
    assert m["sources"]["nvd"]["fetched_at"] and m["sources"]["nvd"]["records"] == 3
    assert m["sources"]["nvd"]["snapshot_sha256"] == "ab" * 32
    assert m["sources"]["nvd"]["license"] == "y"
    assert m["sources"]["msrc"]["license"] == "x"  # additive
    for bad in (["--record-fetch", "nvd", "../escape.json"], ["--record-fetch", "NVD;x", "a.json"]):
        assert ff.main(bad + ["--cache-dir", str(cache)]) == 2


def test_cli_record_fetch_refuses_unregistered_feed(tmp_path, capsys):
    """A feed id that is not already a manifest source (with licence labels) is never created."""
    cache = tmp_path / "cache"
    cache.mkdir()
    original = json.dumps({"schema": "axoltek.intel-cache/1", "sources": {
        "endoflife": {"file": "eol/index.json", "license": "MIT"}}})
    (cache / "manifest.json").write_text(original, encoding="utf-8")
    # e.g. a sync recording under its source name 'eol' instead of the manifest key 'endoflife'
    assert ff.main(["--record-fetch", "eol", "eol/index.json", "--cache-dir", str(cache)]) == 2
    assert "not registered" in json.loads(capsys.readouterr().out.strip())["error"]
    assert (cache / "manifest.json").read_text(encoding="utf-8") == original
    # no manifest at all: refused too (nothing to attach licence labels to)
    empty = tmp_path / "empty"
    empty.mkdir()
    assert ff.main(["--record-fetch", "nvd", "nvd/product-index.json", "--cache-dir", str(empty)]) == 2
    assert not (empty / "manifest.json").exists()


def test_cli_record_fetch_corrupt_manifest_is_not_replaced(tmp_path, capsys):
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "manifest.json").write_text('{"schema": "axoltek.intel-cache/1", "sources": {"nvd": {', encoding="utf-8")
    assert ff.main(["--record-fetch", "nvd", "nvd/product-index.json", "--cache-dir", str(cache)]) == 2
    assert (cache / "manifest.json").read_text(encoding="utf-8").endswith('{"nvd": {')


def test_cli_record_fetch_nvd_on_real_manifest_keeps_licence_fields(tmp_path, capsys):
    """What Update-Utilities -UpdateCveFeed does after a real NVD sync, on a copy of the shipped manifest."""
    cache = tmp_path / "cache"
    cache.mkdir()
    shutil.copy(TOOLS.parent / "data" / "intel-cache" / "manifest.json", cache / "manifest.json")
    rc = ff.main(["--record-fetch", "nvd", "nvd/product-index.json", "--cache-dir", str(cache),
                  "--sha256", "cd" * 32, "--source-url", "https://nvd.nist.gov/feeds/json/cve/2.0"])
    assert rc == 0
    m = json.loads((cache / "manifest.json").read_text(encoding="utf-8"))
    nvd = m["sources"]["nvd"]
    assert nvd["fetched_at"] and nvd["snapshot_sha256"] == "cd" * 32
    for sid, src in m["sources"].items():
        for key in ("license", "attribution", "terms_url", "redistribution", "seed"):
            assert src.get(key), (sid, key)
        if src["redistribution"] == "runtime-only":
            assert src["seed"] in ("synthetic", "none"), sid
    assert not list(cache.glob("*.tmp"))


# ----------------------------------------------------------------------------- CLI --fetch

def _cli_fetch(argv, resp):
    opener = FakeOpener(resp)
    return ff.main(argv, opener=opener), opener


def test_cli_fetch_nvd_success(tmp_path, capsys):
    body = gzip.compress(json.dumps({"vulnerabilities": []}).encode())
    url = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2099.json.gz"
    dest = tmp_path / "raw" / "nvdcve-2.0-2099.json.gz"
    rc, opener = _cli_fetch(["--fetch", "nvd", url, str(dest)], FakeResp(body, url=url))
    assert rc == 0
    out = json.loads(capsys.readouterr().out.strip())
    assert out["ok"] is True and out["sha256"] == hashlib.sha256(body).hexdigest()
    assert dest.read_bytes() == body and _no_temp_left(dest)
    assert opener.requests[0].get_header("User-agent") == ff.USER_AGENT


def test_cli_fetch_refusals_keep_previous_copy(tmp_path, capsys):
    url = "https://nvd.nist.gov/feeds/json/cve/2.0/x.json.gz"
    dest = tmp_path / "x.json.gz"
    dest.write_bytes(b"previous")
    good = gzip.compress(json.dumps({"vulnerabilities": []}).encode())
    cases = [
        (["--fetch", "nvd", "http://nvd.nist.gov/x.json.gz", str(dest)], FakeResp(good, url=url)),
        (["--fetch", "nvd", "https://user:pw@nvd.nist.gov/x.json.gz", str(dest)], FakeResp(good, url=url)),
        (["--fetch", "nvd", "https://nvd.nist.gov:8443/x.json.gz", str(dest)], FakeResp(good, url=url)),
        # redirect landed off the allow-list
        (["--fetch", "nvd", url, str(dest)], FakeResp(good, url="https://mirror.example.invalid/x.json.gz")),
        # captive portal page served with HTTP 200
        (["--fetch", "nvd", url, str(dest)], FakeResp(b"<html>login</html>", url=url)),
        # over the cap according to Content-Length
        (["--fetch", "nvd", url, str(dest)],
         FakeResp(good, url=url, headers={"Content-Length": str(ff.MAX_BYTES["nvd"] + 1)})),
    ]
    for argv, resp in cases:
        rc, _ = _cli_fetch(argv, resp)
        assert rc == 1, argv
        assert json.loads(capsys.readouterr().out.strip())["ok"] is False
        assert dest.read_bytes() == b"previous" and _no_temp_left(dest)
    rc, opener = _cli_fetch(["--fetch", "nope", url, str(dest)], FakeResp(good, url=url))
    assert rc == 2 and not opener.requests


def _epss_gz(text: str) -> bytes:
    return gzip.compress(text.encode())


def test_validate_epss(tmp_path):
    ok = tmp_path / "epss.csv.gz"
    ok.write_bytes(_epss_gz("#model_version:v2099.01.01,score_date:2099-01-01T00:00:00+0000\n"
                            "cve,epss,percentile\nCVE-2099-0001,0.5,0.9\n"))
    ff.validate_epss(ok)
    for name, data in (("a", b"<html>portal</html>"), ("b", _epss_gz("hello,world\n1,2\n"))):
        p = tmp_path / f"{name}.gz"
        p.write_bytes(data)
        with pytest.raises(FeedError, match="epss"):
            ff.validate_epss(p)
    assert "epss.cyentia.com" in ff.ALLOWED_HOSTS["epss"]


def test_validate_nvd_accepts_utf8_bom(tmp_path):
    p = tmp_path / "bom.json.gz"
    p.write_bytes(gzip.compress(b"\xef\xbb\xbf" + json.dumps({"vulnerabilities": []}).encode()))
    ff.validate_nvd(p)


def test_module_entry_point_runs(tmp_path):
    ok = _nvd_gz(tmp_path / "ok.json.gz", {"vulnerabilities": []})
    env = dict(os.environ, PYTHONPATH=str(TOOLS))
    r = subprocess.run([sys.executable, "-m", "axoltek.intel.feed_fetch", "--validate", "nvd", str(ok)],
                       capture_output=True, text=True, env=env, timeout=120)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip())["ok"] is True


# ----------------------------------------------------------------------------- Update-Utilities.ps1

UPDATE_PS = TOOLS / "Update-Utilities.ps1"


def test_update_utilities_text_contract():
    raw = UPDATE_PS.read_bytes()
    assert all(b < 128 for b in raw) and not raw.startswith(b"\xef\xbb\xbf")
    ps = raw.decode("ascii")
    for p in ("[switch]$UpdateVulnContent", "[string]$VulnSources", "[string]$OsvEcosystems",
              "[string]$EngagementDir", "[int]$MsrcMonths = 24"):
        assert p in ps
    # -UpdateCveFeed: every download (NVD and EPSS) goes through feed_fetch --fetch (HTTPS, allow-listed
    # redirects, size cap, temp file + validator + atomic replace); no WebClient in that block.
    cve = ps.split("if ($UpdateCveFeed) {", 1)[1].split("# 0c. Runtime-only", 1)[0]
    assert "WebClient" not in cve and "DownloadFile" not in cve
    assert "-m axoltek.intel.feed_fetch --fetch $feed $url $dest" in ps
    assert 'Invoke-SafeFeedFetch $py "nvd"' in cve and 'Invoke-SafeFeedFetch $py "epss"' in cve
    assert "IsDefaultPort" in cve and "UserInfo" in cve
    assert "--record-fetch nvd" in cve
    assert "(Join-Path $rawDir $f)); $ok++" not in ps  # the old unvalidated direct download is gone
    # exit chaining: one script-level code, set by failing steps, returned by every exit path
    assert "$overallExit = 0" in ps and ps.rstrip().endswith("exit $overallExit")
    assert "$overallExit = $vulnExit" in ps
    assert "if (($ok -eq 0 -and $rejected -gt 0) -or -not $built) { $overallExit = 1 }" in ps
    assert "{ exit 0 }" not in ps and "exit $vulnExit" not in ps
    # -UpdateVulnContent only passes arguments to the Python module
    assert '"axoltek.intel.vuln_content_sync"' in ps and "& $py @pyArgs" in ps
    assert "WebClient" not in ps.split("if ($UpdateVulnContent) {", 1)[1].split("# 1. Update Nuclei", 1)[0]
    # exit chaining includes the new switch
    assert "-not $UpdateCveFeed -and -not $UpdateVulnContent) { exit $overallExit }" in ps
    assert "-not $UpgradeTool -and -not $UpdateVulnContent) { exit $overallExit }" in ps


@pytest.mark.parametrize("exe", ["pwsh", "powershell"])
def test_update_utilities_parses(exe):
    path = shutil.which(exe)
    if not path:
        pytest.skip(f"{exe} not available")
    ps = ("$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile("
          f"'{UPDATE_PS}',[ref]$t,[ref]$e); $e.Count")
    out = subprocess.run([path, "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True, text=True,
                         timeout=120)
    assert out.stdout.strip().splitlines()[-1] == "0", out.stdout + out.stderr


@pytest.mark.parametrize("args", [
    ["-UpdateVulnContent", "-VulnSources", "msrc,bogus"],
    ["-UpdateVulnContent", "-VulnSources", ","],
    ["-UpdateVulnContent", "-VulnSources", "osv", "-OsvEcosystems", "Debian:12;calc"],
    ["-UpdateVulnContent", "-VulnSources", "eol", "-MsrcMonths", "0"],
    ["-UpdateVulnContent", "-VulnSources", "osv", "-EngagementDir", "no-such-folder-example"],
    ["-UpdateCveFeed", "-NvdFeedBase", "http://nvd.nist.gov/feeds"],
    ["-UpdateCveFeed", "-NvdFeedBase", "https://evil.example.invalid/feeds"],
])
def test_update_utilities_refuses_bad_arguments_before_any_download(args, tmp_path):
    path = shutil.which("pwsh")
    if not path:
        pytest.skip("pwsh not available")
    # Every case is refused by argument checks that run before any network or Python call.
    r = subprocess.run([path, "-NoProfile", "-NonInteractive", "-File", str(UPDATE_PS)] + args,
                       capture_output=True, text=True, timeout=120, cwd=str(tmp_path))
    assert r.returncode == 2, r.stdout + r.stderr
    assert "[REFUSED]" in r.stdout
