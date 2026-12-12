# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Ownership verification (roadmap OWN, release blocker): classification, DNS TXT / .well-known /
reverse-zone / cloud-tenant proofs, the 30-day cache and the guard-equivalent decision.

Every resolver and fetcher is injected: these tests never touch the network or a real host.
"""
import json
import socket
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from axoltek.ownership import verify as ov
from axoltek.ownership.verify import (
    OwnershipRecord,
    check_target,
    expected_txt,
    generate_token,
    is_public_cidr,
    is_public_ip,
    load_cache,
    record_cloud_tenant,
    required_record_hint,
    save_cache,
    token_sha256,
    verify_domain,
    verify_ip_block,
    verify_scope,
    verify_well_known,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "guard"
TOKEN = "axv-0123456789abcdef0123456789abcdef"
NOW = datetime(2026, 11, 18, 9, 0, 0, tzinfo=timezone.utc)


def fake_resolver(records):
    """name -> list of TXT strings; anything else resolves to nothing."""
    calls = []

    def _resolve(name):
        calls.append(name)
        return list(records.get(name, []))

    _resolve.calls = calls
    return _resolve


def fake_fetcher(pages):
    calls = []

    def _fetch(url, timeout):
        calls.append(url)
        return pages.get(url)

    _fetch.calls = calls
    return _fetch


def no_network(*_a, **_k):  # pragma: no cover - only hit if a test forgets to inject
    raise AssertionError("test attempted a real network/DNS call")


class NetworkGuard(unittest.TestCase):
    """Fail loudly if any code path falls back to real sockets."""

    def setUp(self):
        patches = [
            mock.patch.object(socket, "getaddrinfo", side_effect=no_network),
            mock.patch.object(socket, "create_connection", side_effect=no_network),
            mock.patch.object(ov, "default_txt_resolver", side_effect=no_network),
            mock.patch.object(ov, "default_fetcher", side_effect=no_network),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)


class TestClassification(NetworkGuard):
    def test_private_and_special_ranges_are_not_public(self):
        for ip in ("10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
                   "192.0.2.10", "198.51.100.1", "203.0.113.5", "198.18.0.1", "224.0.0.1", "255.255.255.255",
                   "0.0.0.0", "::1", "fe80::1", "fd00::1", "2001:db8::1", "::ffff:10.0.0.1"):
            self.assertFalse(is_public_ip(ip), ip)

    def test_global_addresses_are_public(self):
        for ip in ("8.8.8.8", "100.128.0.1", "1.1.1.1", "2606:4700::1111", "::ffff:8.8.8.8"):
            self.assertTrue(is_public_ip(ip), ip)

    def test_cidr_public_unless_inside_one_non_global_range(self):
        self.assertFalse(is_public_cidr("10.20.0.0/16"))
        self.assertFalse(is_public_cidr("192.168.50.0/24"))
        self.assertTrue(is_public_cidr("100.128.0.0/24"))
        # straddles CGNAT and global space: fail closed (public)
        self.assertTrue(is_public_cidr("100.64.0.0/9"))

    def test_token_format_and_hash(self):
        tok = generate_token()
        self.assertRegex(tok, r"^axv-[0-9a-f]{32}$")
        self.assertNotEqual(tok, generate_token())
        self.assertEqual(expected_txt(TOKEN), "axoltek-verify=" + TOKEN)
        # value shared with tools/tests/Test-GuardArgs.ps1 (cross-language check)
        self.assertEqual(token_sha256(TOKEN), "f075f863bb0fc8056a1962b62c830e745ddf6ddaddd74d922817ff1cc55c31f8")

    def test_reverse_zone_and_blocks(self):
        self.assertEqual(ov.reverse_zone(ov._net("203.0.113.0/24")), "113.0.203.in-addr.arpa")
        self.assertEqual([str(b) for b in ov.blocks_24("100.128.0.7/32")], ["100.128.0.0/24"])
        self.assertEqual(len(ov.blocks_24("100.128.0.0/22")), 4)
        with self.assertRaises(ValueError):
            ov.blocks_24("100.0.0.0/12")


class TestProofs(NetworkGuard):
    def test_domain_txt_on_underscore_label(self):
        r = fake_resolver({"_axoltek-verify.example.org": [expected_txt(TOKEN)]})
        rec = verify_domain("Example.ORG.", TOKEN, r, NOW)
        self.assertTrue(rec.verified)
        self.assertEqual(rec.subject, "example.org")
        self.assertEqual(rec.kind, "domain")
        self.assertEqual(rec.tokenSha256, token_sha256(TOKEN))
        self.assertEqual(rec.verifiedAt, "2026-11-18T09:00:00Z")
        self.assertEqual(rec.expiresAt, "2026-12-18T09:00:00Z")

    def test_domain_txt_on_apex_and_wildcard_input(self):
        r = fake_resolver({"example.org": ["v=spf1 -all", expected_txt(TOKEN)]})
        self.assertTrue(verify_domain("*.example.org", TOKEN, r, NOW).verified)

    def test_domain_wrong_or_partial_token_fails(self):
        for val in (expected_txt("axv-ffffffffffffffffffffffffffffffff"), TOKEN, expected_txt(TOKEN) + "x"):
            r = fake_resolver({"_axoltek-verify.example.org": [val]})
            rec = verify_domain("example.org", TOKEN, r, NOW)
            self.assertFalse(rec.verified, val)
            self.assertIn("not found", rec.evidence)

    def test_resolver_errors_are_a_failed_proof(self):
        def boom(_name):
            raise OSError("SERVFAIL")
        self.assertFalse(verify_domain("example.org", TOKEN, boom, NOW).verified)

    def test_well_known_https_then_http(self):
        f = fake_fetcher({"http://www.example.org/.well-known/axoltek-verify.txt": "\n" + TOKEN + "\n"})
        rec = verify_well_known("www.example.org", TOKEN, f, NOW)
        self.assertTrue(rec.verified)
        self.assertEqual(rec.kind, "host")
        self.assertEqual(f.calls[0], "https://www.example.org/.well-known/axoltek-verify.txt")

    def test_well_known_accepts_txt_form_and_rejects_other_body(self):
        ok = fake_fetcher({"https://h.example.org/.well-known/axoltek-verify.txt": expected_txt(TOKEN)})
        self.assertTrue(verify_well_known("h.example.org", TOKEN, ok, NOW).verified)
        bad = fake_fetcher({"https://h.example.org/.well-known/axoltek-verify.txt": "<html>" + TOKEN + "</html>"})
        self.assertFalse(verify_well_known("h.example.org", TOKEN, bad, NOW).verified)

    def test_ip_block_needs_every_reverse_zone(self):
        zones = {f"_axoltek-verify.{i}.128.100.in-addr.arpa": [expected_txt(TOKEN)] for i in (0, 1, 2)}
        r = fake_resolver(zones)
        self.assertFalse(verify_ip_block("100.128.0.0/22", TOKEN, r, NOW).verified)  # .3 missing
        zones["3.128.100.in-addr.arpa"] = [expected_txt(TOKEN)]
        rec = verify_ip_block("100.128.0.0/22", TOKEN, fake_resolver(zones), NOW)
        self.assertTrue(rec.verified)
        self.assertEqual(rec.subject, "100.128.0.0/22")
        self.assertEqual(rec.kind, "ipblock")

    def test_ip_block_broader_than_16_refused(self):
        rec = verify_ip_block("100.0.0.0/12", TOKEN, fake_resolver({}), NOW)
        self.assertFalse(rec.verified)
        self.assertIn("/16", rec.evidence)

    def test_cloud_tenant_match(self):
        ok = record_cloud_tenant("AWS", "123456789012", " 123456789012 ", TOKEN, "Jane Operator", NOW)
        self.assertTrue(ok.verified)
        self.assertEqual(ok.subject, "aws:123456789012")
        self.assertEqual(ok.recordedBy, "Jane Operator")
        self.assertFalse(record_cloud_tenant("aws", "123456789012", "999", TOKEN, "Jane", NOW).verified)
        self.assertFalse(record_cloud_tenant("aws", "123456789012", "123456789012", TOKEN, "", NOW).verified)
        self.assertFalse(record_cloud_tenant("aws", "123456789012", "", TOKEN, "Jane", NOW).verified)

    def test_observe_cloud_identity_uses_fixed_read_only_command(self):
        seen = []

        def runner(cmd, **_kw):
            seen.append(cmd)
            return mock.Mock(stdout="123456789012\n")

        self.assertEqual(ov.observe_cloud_identity("aws", runner), "123456789012")
        self.assertEqual(seen[0][:3], ["aws", "sts", "get-caller-identity"])
        self.assertEqual(ov.observe_cloud_identity("unknown-cloud", runner), "")


class TestCacheAndScope(NetworkGuard):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.eng = Path(self.tmp.name)

    def test_missing_or_corrupt_cache_is_empty(self):
        self.assertEqual(load_cache(self.eng)["records"], [])
        p = self.eng / "ownership" / "ownership-verification.json"
        p.parent.mkdir(parents=True)
        p.write_text("{not json", encoding="utf-8")
        self.assertEqual(load_cache(self.eng)["records"], [])

    def test_save_and_merge_keep_valid_success(self):
        good = verify_domain("example.org", TOKEN, fake_resolver({"example.org": [expected_txt(TOKEN)]}), NOW)
        save_cache(self.eng, ov.merge_records(load_cache(self.eng), [good]))
        bad = verify_domain("example.org", TOKEN, fake_resolver({}), NOW)
        cache = ov.merge_records(load_cache(self.eng), [bad])
        self.assertEqual(len(cache["records"]), 2)
        self.assertTrue(any(r["verified"] for r in cache["records"]))
        again = ov.merge_records(cache, [bad])
        self.assertEqual(len(again["records"]), 2)  # failures replace failures
        raw = json.loads((self.eng / "ownership" / "ownership-verification.json").read_text(encoding="utf-8"))
        self.assertEqual(raw["schema"], "axoltek.ownership/v1")
        self.assertTrue(raw["updatedAt"].endswith("Z"))

    def test_verify_scope_contacts_only_scope_subjects(self):
        scope = json.loads((FIXTURES / "scope-public.json").read_text(encoding="utf-8"))
        r = fake_resolver({
            "_axoltek-verify.0.128.100.in-addr.arpa": [expected_txt(TOKEN)],
            "_axoltek-verify.example.org": [expected_txt(TOKEN)],
        })
        f = fake_fetcher({"https://portal.example.net/.well-known/axoltek-verify.txt": TOKEN})
        recs = verify_scope(scope, self.eng, r, f, NOW)
        by = {(x.kind, x.subject): x.verified for x in recs}
        self.assertTrue(by[("ipblock", "100.128.0.0/24")])
        self.assertTrue(by[("domain", "example.org")])
        self.assertTrue(by[("host", "portal.example.net")])
        self.assertFalse(by[("ipblock", "100.128.9.9/32")])
        # private ranges are never queried
        self.assertFalse(any("168.192" in n or "10.in-addr" in n for n in r.calls))
        # only scope names/addresses were fetched
        for url in f.calls:
            self.assertTrue(url.split("/")[2] in ("portal.example.net", "100.128.9.9"), url)
        cache = load_cache(self.eng)
        self.assertGreaterEqual(len(cache["records"]), 4)

    def test_verify_scope_requires_token(self):
        with self.assertRaises(ValueError):
            verify_scope({"inScopeCidrs": ["100.128.0.0/24"]}, self.eng, fake_resolver({}), fake_fetcher({}), NOW)

    def test_ensure_token_writes_scope_once(self):
        p = self.eng / "scope.json"
        p.write_text(json.dumps({"engagement": "x", "inScopeCidrs": ["10.0.0.0/24"]}), encoding="utf-8")
        tok, created = ov.ensure_token(p)
        self.assertTrue(created)
        self.assertRegex(tok, r"^axv-[0-9a-f]{32}$")
        data = json.loads(p.read_text(encoding="utf-8"))
        self.assertEqual(data["ownership"]["token"], tok)
        self.assertEqual(data["inScopeCidrs"], ["10.0.0.0/24"])
        self.assertEqual(ov.ensure_token(p), (tok, False))


class TestDecision(NetworkGuard):
    def cache_with(self, *recs, age_days=1, token=TOKEN):
        out = []
        for subject, kind in recs:
            at = NOW - timedelta(days=age_days)
            out.append(OwnershipRecord(subject, kind, "x", True, ov._iso(at), ov._iso(at + timedelta(days=30)),
                                       token_sha256(token)).to_dict())
        return {"schema": ov.SCHEMA, "records": out}

    scope = {"ownership": {"token": TOKEN}}

    def test_private_targets_need_nothing_at_any_tier(self):
        for tier in (1, 2, 3):
            for t in ("10.0.0.5", "192.168.1.0/24", "http://172.16.0.4:8080/", "192.0.2.10"):
                d = check_target(t, {}, {"records": []}, now=NOW, tier=tier)
                self.assertTrue(d.ok, (t, tier))
                self.assertFalse(d.public)

    def test_private_name(self):
        d = check_target("nas.home.arpa", {}, {"records": []}, now=NOW, resolved_ips=["192.168.1.20"])
        self.assertTrue(d.ok)

    def test_public_ip_without_token(self):
        d = check_target("100.128.0.10", {}, {"records": []}, now=NOW)
        self.assertFalse(d.ok)
        self.assertIn("ownership.token", d.reason)
        self.assertIn("NewToken", d.hint)

    def test_public_ip_covered_by_block(self):
        cache = self.cache_with(("100.128.0.0/24", "ipblock"))
        self.assertTrue(check_target("100.128.0.10", self.scope, cache, now=NOW).ok)
        self.assertTrue(check_target("https://100.128.0.10:8443/x", self.scope, cache, now=NOW).ok)
        d = check_target("100.128.1.10", self.scope, cache, now=NOW)
        self.assertFalse(d.ok)
        self.assertIn("_axoltek-verify.1.128.100.in-addr.arpa", d.hint)
        self.assertIn(expected_txt(TOKEN), d.hint)

    def test_public_cidr_needs_every_24(self):
        cache = self.cache_with(("100.128.4.0/24", "ipblock"), ("100.128.5.0/24", "ipblock"))
        self.assertTrue(check_target("100.128.4.0/23", self.scope, cache, now=NOW).ok)
        self.assertFalse(check_target("100.128.4.0/22", self.scope, cache, now=NOW).ok)

    def test_expired_and_wrong_token_records_do_not_count(self):
        old = self.cache_with(("100.128.0.0/24", "ipblock"), age_days=31)
        self.assertFalse(check_target("100.128.0.10", self.scope, old, now=NOW).ok)
        other = self.cache_with(("100.128.0.0/24", "ipblock"), token="axv-ffffffffffffffffffffffffffffffff")
        self.assertFalse(check_target("100.128.0.10", self.scope, other, now=NOW).ok)
        future = self.cache_with(("100.128.0.0/24", "ipblock"), age_days=-1)
        self.assertFalse(check_target("100.128.0.10", self.scope, future, now=NOW).ok)
        unverified = self.cache_with(("100.128.0.0/24", "ipblock"))
        unverified["records"][0]["verified"] = False
        self.assertFalse(check_target("100.128.0.10", self.scope, unverified, now=NOW).ok)

    def test_public_name_domain_proof_covers_subdomains_only(self):
        cache = self.cache_with(("example.org", "domain"))
        ips = ["100.128.7.7"]
        self.assertTrue(check_target("https://shop.example.org/", self.scope, cache, now=NOW, resolved_ips=ips).ok)
        self.assertTrue(check_target("example.org", self.scope, cache, now=NOW, resolved_ips=ips).ok)
        d = check_target("badexample.org", self.scope, cache, now=NOW, resolved_ips=ips)
        self.assertFalse(d.ok)
        self.assertIn("_axoltek-verify.badexample.org", d.hint)

    def test_host_proof_covers_that_host_only(self):
        cache = self.cache_with(("portal.example.net", "host"))
        ips = ["100.128.7.8"]
        self.assertTrue(check_target("portal.example.net", self.scope, cache, now=NOW, resolved_ips=ips).ok)
        self.assertFalse(check_target("api.example.net", self.scope, cache, now=NOW, resolved_ips=ips).ok)

    def test_name_with_any_public_address_is_public(self):
        d = check_target("mixed.example.org", self.scope, {"records": []}, now=NOW, resolved_ips=["10.0.0.1", "100.128.7.9"])
        self.assertFalse(d.ok)
        self.assertTrue(d.public)

    def test_unresolvable_name_fails_closed(self):
        d = check_target("gone.example.org", self.scope, {"records": []}, now=NOW, address_resolver=lambda n: [])
        self.assertFalse(d.ok)
        self.assertIn("does not resolve", d.reason)

    def test_cloud_targets(self):
        cache = self.cache_with(("aws:123456789012", "cloud"))
        self.assertTrue(check_target("aws:123456789012", self.scope, cache, now=NOW, kind="cloud").ok)
        d = check_target("aws:210987654321", self.scope, cache, now=NOW, kind="cloud")
        self.assertFalse(d.ok)
        self.assertIn("RecordCloud", d.hint)
        self.assertFalse(check_target("aws;rm -rf", self.scope, cache, now=NOW, kind="cloud").ok)

    def test_path_and_image_targets_need_no_proof(self):
        self.assertTrue(check_target("C:/repo", {}, {"records": []}, kind="path").ok)
        self.assertTrue(check_target("alpine:3.20", {}, {"records": []}, kind="image").ok)

    def test_hint_for_large_block_mentions_other_zones(self):
        self.assertIn("more /24 zone", required_record_hint("100.128.0.0/22", TOKEN))
        self.assertIn("broader than /16", required_record_hint("100.0.0.0/12", TOKEN))


class TestCli(NetworkGuard):
    def test_cli_check_and_status(self):
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d)
            scope = eng / "scope.json"
            scope.write_text(json.dumps({"ownership": {"token": TOKEN}, "inScopeCidrs": ["100.128.0.0/24"]}), encoding="utf-8")
            with mock.patch("builtins.print") as pr:
                self.assertEqual(ov.main(["check", "--scope", str(scope), "--target", "100.128.0.10"]), 2)
                self.assertIn("REFUSED", " ".join(str(c.args[0]) for c in pr.call_args_list))
            rec = OwnershipRecord("100.128.0.0/24", "ipblock", "dns-txt-reverse", True,
                                  ov._iso(datetime.now(timezone.utc)), "", token_sha256(TOKEN))
            save_cache(eng, {"records": [rec.to_dict()]})
            with mock.patch("builtins.print"):
                self.assertEqual(ov.main(["check", "--scope", str(scope), "--target", "100.128.0.10"]), 0)
                self.assertEqual(ov.main(["status", "--scope", str(scope)]), 0)
                self.assertEqual(ov.main(["record-cloud", "--scope", str(scope), "--cloud-target", "aws:1",
                                          "--observed", "1", "--recorded-by", "Jane"]), 0)
            self.assertTrue(any(r["kind"] == "cloud" for r in load_cache(eng)["records"]))


if __name__ == "__main__":
    unittest.main()
