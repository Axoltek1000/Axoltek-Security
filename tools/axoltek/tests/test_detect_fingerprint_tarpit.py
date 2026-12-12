# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Detect lane: FP (AI-scanner fingerprinting) and TARPIT (generate-only templates).
Offline; fixtures and tmp_path only."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from axoltek.detections import scanner_fingerprint as fp
from axoltek.detections import tarpit

FIX = Path(__file__).parent / "fixtures" / "detect" / "fp"


def _ids(client):
    return {s["id"] for s in client["signals"]}


def test_combined_log_flags_scanner_and_error_iteration_not_human():
    res = fp.fingerprint_logs([FIX / "access_combined.log"])
    by = {c["client"]: c for c in res["clients"]}
    assert set(by) == {"198.51.100.66", "203.0.113.77"}  # 192.0.2.10 (browser user) not flagged
    nuclei = by["198.51.100.66"]
    assert {"ua_scanner", "path_enumeration", "burst"} <= _ids(nuclei) and nuclei["confidence_label"] == "high"
    agent = by["203.0.113.77"]
    assert {"ua_library", "iterates_on_errors", "error_heavy"} <= _ids(agent)
    for c in res["clients"]:
        assert c["detection_only"] is True and c["counter_ids"] == ["C01", "C04"] and c["mandiant_layer"] == 1
    assert res["source_files"] == ["access_combined.log"]


def test_ja4_signals_from_json_proxy_log():
    res = fp.fingerprint_logs([FIX / "proxy.jsonl"])
    assert [c["client"] for c in res["clients"]] == ["203.0.113.90"]
    c = res["clients"][0]
    assert {"ua_tls_mismatch", "ja4h_non_browser"} <= _ids(c)
    assert c["ja4"] == ["t13d190900_9dc949149365_97f8aa674fd9"] and res["summary"]["ja4_present"]


def test_ja4_watchlist_hit_labelled_unverified():
    reqs = fp.parse_access_log(FIX / "aws_waf.jsonl")
    watch = [{"ja4": "t13d311100_e8f1e7e78f70_1f22a2ca17c4", "label": "test fingerprint", "weight": 0.6,
              "verification": "U"}]
    res = fp.fingerprint_requests(reqs, ja4_watchlist=watch, ua_patterns=fp.load_ua_patterns())
    sig = [s for s in res["clients"][0]["signals"] if s["id"] == "ja4_watchlist"][0]
    assert "(unverified)" in sig["detail"] and sig["verification"] == "U"


def test_aws_waf_and_iis_parsers():
    waf = fp.parse_access_log(FIX / "aws_waf.jsonl")
    assert len(waf) == 70 and waf[0].ip == "198.51.100.99" and waf[0].status == 404
    assert waf[0].ua == "Go-http-client/1.1" and waf[0].ja4.startswith("t13d")
    iis = fp.parse_access_log(FIX / "iis_w3c.log")
    assert len(iis) == 25 and iis[0].ua.startswith("sqlmap/") and iis[0].query == "id=0%27"
    res = fp.fingerprint_requests(iis)
    assert "ua_scanner" in _ids(res["clients"][0])


def test_json_array_and_azure_records(tmp_path):
    f = tmp_path / "afd.json"
    rows = [{"time": f"2026-11-17T10:00:{i:02d}Z", "properties": {"clientIP": "198.51.100.5", "requestUri":
             f"https://www.example.test/p{i}", "httpStatusCode": "404", "userAgent": "aiohttp/3.9"}} for i in range(5)]
    f.write_text(json.dumps(rows), encoding="utf-8")
    reqs = fp.parse_access_log(f)
    assert len(reqs) == 5 and reqs[0].status == 404 and reqs[0].path == "/p0"
    g = tmp_path / "afd.jsonl"
    g.write_text(json.dumps({"records": rows}) + "\n", encoding="utf-8")
    assert len(fp.parse_access_log(g)) == 5


def test_min_confidence_and_missing_data(tmp_path):
    res = fp.fingerprint_logs([FIX / "access_combined.log"], min_confidence=0.95)
    assert [c["client"] for c in res["clients"]] == ["198.51.100.66"]
    assert fp.parse_access_log(tmp_path / "missing.log") == []
    assert fp.load_ua_patterns(tmp_path / "missing.json") == []
    assert fp.load_ja4_watchlist(tmp_path / "missing.json") == []
    assert fp.load_ja4_watchlist() == []  # ships empty on purpose
    assert len(fp.load_ua_patterns()) >= 20


def test_write_fingerprints(tmp_path):
    res = fp.fingerprint_logs([FIX / "iis_w3c.log"])
    out = fp.write_fingerprints(res, tmp_path)
    assert out == tmp_path / "findings" / "ai-scanner-fingerprints.json"
    assert json.loads(out.read_text(encoding="utf-8"))["summary"]["flagged_clients"] == 1


# ---------------------------------------------------------------------------
# TARPIT
# ---------------------------------------------------------------------------

def _params(**kw):
    base = dict(hosts=["www.example.test"], owned_infra_confirmed=True, paths=["/login", "/api/"],
                exempt_cidrs=["10.0.0.0/8"])
    base.update(kw)
    return tarpit.TarpitParams(**base)


def test_tarpit_generates_all_templates_with_banner(tmp_path):
    out = tarpit.generate_tarpit_configs(_params(), tmp_path / "t")
    assert set(out) == {"nginx_limit_req.conf", "caddy_rate_limit.caddyfile", "azure_waf_rate_rule.json",
                        "aws_wafv2_rate_rule.json", "REVIEW-BEFORE-DEPLOY.txt"}
    for name, content in out.items():
        assert tarpit.REVIEW_BANNER in content, name
        assert (tmp_path / "t" / name).read_text(encoding="utf-8") == content
    assert "limit_req_dry_run on;" in out["nginx_limit_req.conf"]
    assert "10.0.0.0/8 1;" in out["nginx_limit_req.conf"]
    assert "not remote_ip 10.0.0.0/8" in out["caddy_rate_limit.caddyfile"]
    az = json.loads(out["azure_waf_rate_rule.json"])
    assert az["customRule"]["ruleType"] == "RateLimitRule" and az["customRule"]["action"] == "Log"
    assert az["customRule"]["matchConditions"][1]["negationConditon"] is True
    aws = json.loads(out["aws_wafv2_rate_rule.json"])
    assert aws["Rule"]["Action"] == {"Count": {}}
    assert aws["Rule"]["Statement"]["RateBasedStatement"]["Limit"] == 60
    assert len(aws["Rule"]["Statement"]["RateBasedStatement"]["ScopeDownStatement"]["OrStatement"]["Statements"]) == 2
    assert "rollback" in out["nginx_limit_req.conf"].lower() and az["axoltek_rollback"]


def test_tarpit_block_mode():
    out = tarpit.generate_tarpit_configs(_params(mode="block", paths=["/"], exempt_cidrs=[], rate_per_minute=5))
    assert "limit_req_dry_run" not in out["nginx_limit_req.conf"]
    assert "delay=10" in out["nginx_limit_req.conf"]
    aws = json.loads(out["aws_wafv2_rate_rule.json"])
    assert aws["Rule"]["Action"] == {"Block": {}}
    assert aws["Rule"]["Statement"]["RateBasedStatement"]["Limit"] == 10  # AWS minimum
    assert "ByteMatchStatement" in aws["Rule"]["Statement"]["RateBasedStatement"]["ScopeDownStatement"]
    assert json.loads(out["azure_waf_rate_rule.json"])["customRule"]["action"] == "Block"


@pytest.mark.parametrize("kw", [
    {"owned_infra_confirmed": False},
    {"hosts": []},
    {"hosts": ["evil.example.test; include /etc/passwd"]},
    {"paths": ["/x { return 200; }"]},
    {"paths": ["/../etc"]},
    {"paths": ["nolead"]},
    {"exempt_cidrs": ["10.0.0.0/33"]},
    {"rate_per_minute": 0},
    {"burst": -1},
    {"mode": "deploy"},
    {"zone": "bad zone"},
    {"rule_name": "x;y"},
    {"priority": 0},
])
def test_tarpit_rejects_unsafe_parameters(kw):
    with pytest.raises(tarpit.TarpitConfigError):
        tarpit.generate_tarpit_configs(_params(**kw))


def test_tarpit_module_has_no_deploy_or_network_code():
    src = Path(tarpit.__file__).read_text(encoding="utf-8")
    for forbidden in ("subprocess", "socket", "urllib", "requests", "boto3", "azure.", "os.system"):
        assert forbidden not in src, forbidden


def test_tarpit_owned_infra_flag_must_be_real_true():
    for flag in ("false", "yes", 1):
        with pytest.raises(tarpit.TarpitConfigError):
            tarpit.generate_tarpit_configs(tarpit.TarpitParams(hosts=["app.example.test"],
                                                               owned_infra_confirmed=flag))


def test_tarpit_aws_search_string_matches_lowercase_transform():
    out = tarpit.generate_tarpit_configs(tarpit.TarpitParams(hosts=["app.example.test"], owned_infra_confirmed=True,
                                                             paths=["/Login"]))
    rule = json.loads(out["aws_wafv2_rate_rule.json"])
    bm = rule["Rule"]["Statement"]["RateBasedStatement"]["ScopeDownStatement"]["ByteMatchStatement"]
    assert bm["SearchString"] == "/login"
