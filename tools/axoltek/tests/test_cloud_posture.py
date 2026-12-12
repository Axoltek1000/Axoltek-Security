# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Tests for cloud/hybrid read-only posture discovery (Phase 5): gating, per-provider rules,
finding generation, and the no-secret-leak invariant. No live cloud; executor is injected."""
import json
import tempfile
import unittest
from pathlib import Path

from axoltek.cloud import cloud_posture as cp


def _mk_eng(td, providers=("aws",)):
    eng = Path(td)
    (eng / "assets").mkdir(parents=True, exist_ok=True)
    scope = {"authorizedBy": "Jane Smith",
             "credentialedScope": {"cloudTenants": [{"provider": p} for p in providers]}}
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    return eng


def _mock_executor(signals_by_provider):
    def ex(provider):
        if provider not in signals_by_provider:
            return {"error": "not probed"}
        return {"raw": signals_by_provider[provider]}
    return ex


ALL_CREDS = lambda provider: True


class RuleTests(unittest.TestCase):
    def test_aws_root_mfa_and_keys(self):
        f = cp.collect_cloud(["aws"], executor=_mock_executor(
            {"aws": {"SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1,
                                    "Users": 10, "MFADevices": 3}}}))
        checks = {x["check"] for x in f}
        self.assertIn("aws-root-mfa", checks)
        self.assertIn("aws-root-access-keys", checks)
        self.assertIn("aws-users-without-mfa", checks)
        self.assertTrue(all(x["provider"] == "aws" for x in f))

    def test_aws_clean(self):
        f = cp.collect_cloud(["aws"], executor=_mock_executor(
            {"aws": {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0,
                                    "Users": 5, "MFADevices": 5}}}))
        self.assertEqual(f, [])

    def test_entra_and_gcp_rules(self):
        f = cp.collect_cloud(["entra", "gcp"], executor=_mock_executor({
            "entra": {"securityDefaultsEnabled": False, "globalAdminCount": 8},
            "gcp": {"primitiveOwnerCount": 2, "publicBuckets": 1},
        }))
        checks = {x["check"] for x in f}
        self.assertIn("entra-no-baseline-mfa", checks)
        self.assertIn("entra-too-many-global-admins", checks)
        self.assertIn("gcp-primitive-owner", checks)
        self.assertIn("gcp-public-buckets", checks)

    def test_executor_error_is_safe(self):
        f = cp.collect_cloud(["aws"], executor=lambda p: {"error": "aws CLI not installed"})
        self.assertEqual(f, [])


class GatingTests(unittest.TestCase):
    def test_tier1_skips(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            res = cp.write_cloud_findings(str(eng), tier=1, executor=_mock_executor({}), creds_present_fn=ALL_CREDS)
            self.assertEqual(res["findings"], [])
            self.assertIn("Tier 2", res["note"])

    def test_no_authorized_tenant_skips(self):
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td); (eng / "assets").mkdir()
            (eng / "scope.json").write_text(json.dumps({"authorizedBy": "x"}), encoding="utf-8")
            res = cp.write_cloud_findings(str(eng), tier=2, executor=_mock_executor({}), creds_present_fn=ALL_CREDS)
            self.assertEqual(res["findings"], [])
            self.assertIn("no authorized cloud", res["note"])

    def test_authorized_but_no_creds_skips(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td, providers=("aws",))
            res = cp.write_cloud_findings(str(eng), tier=2, executor=_mock_executor({"aws": {}}),
                                          creds_present_fn=lambda p: False)
            self.assertEqual(res["findings"], [])
            self.assertIn("no credentials", res["note"])

    def test_stop_flag_aborts(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td); (eng / "STOP").write_text("x", encoding="utf-8")
            res = cp.write_cloud_findings(str(eng), tier=2, executor=_mock_executor({}), creds_present_fn=ALL_CREDS)
            self.assertIn("STOP", res["note"])

    def test_only_credentialed_providers_run(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td, providers=("aws", "gcp"))
            ex_calls = []
            def ex(p):
                ex_calls.append(p)
                return {"raw": {"SummaryMap": {"AccountMFAEnabled": 0}} if p == "aws" else {}}
            res = cp.write_cloud_findings(str(eng), tier=2, executor=ex, creds_present_fn=lambda p: p == "aws")
            self.assertEqual(ex_calls, ["aws"])  # gcp authorized but no creds -> never probed
            self.assertIn("skipped (no creds): ['gcp']", res["note"])


class WriteTests(unittest.TestCase):
    def test_writes_f_cloud_findings(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td, providers=("aws",))
            res = cp.write_cloud_findings(str(eng), tier=2, creds_present_fn=ALL_CREDS,
                executor=_mock_executor({"aws": {"SummaryMap": {"AccountMFAEnabled": 0}}}))
            self.assertTrue(res["findings"])
            md = list((eng / "findings").glob("f-cloud-*.md"))
            self.assertTrue(md)
            text = md[0].read_text(encoding="utf-8")
            self.assertIn("workstream: cloud", text)
            self.assertIn("confidence: confirmed (credentialed read-only)", text)

    def test_no_secret_leak(self):
        # A secret-shaped value must never reach a finding file (findings are built from rules, not creds).
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td, providers=("aws",))
            cp.write_cloud_findings(str(eng), tier=2, creds_present_fn=ALL_CREDS,
                executor=_mock_executor({"aws": {"SummaryMap": {"AccountMFAEnabled": 0},
                                                 "secret": "AKIA-SECRET-XYZ"}}))
            for p in (eng / "findings").glob("*.md"):
                self.assertNotIn("AKIA-SECRET-XYZ", p.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
