# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Tests for the credentialed Windows/domain patch scan (Phase 4): safety gating, finding
generation from mocked remote reads, unreachable-host handling, and the no-secret-leak invariant."""
import datetime
import json
import os
import tempfile
import unittest
from pathlib import Path

import pytest

from axoltek.patch import remote_patch

_FAKE_PWSH = str(Path(os.path.abspath(os.sep)) / "synthetic-ps" / "pwsh.exe")


@pytest.fixture(autouse=True)
def _absolute_powershell(monkeypatch, request):
    """Executor tests mock _run_capped; give them a fixed absolute PowerShell path so they do not depend
    on PowerShell being installed (the discovery itself is tested in PowerShellDiscoveryTests)."""
    if request.node.get_closest_marker("real_ps_discovery") is None and "Discovery" not in request.node.nodeid:
        monkeypatch.setattr(remote_patch, "_find_powershell", lambda *a, **k: [_FAKE_PWSH])


def _open_window(hours_before=1, hours_after=24):
    now = datetime.datetime.now(datetime.timezone.utc)
    f = "%Y-%m-%dT%H:%M:%S+00:00"
    return {"start": (now - datetime.timedelta(hours=hours_before)).strftime(f),
            "end": (now + datetime.timedelta(hours=hours_after)).strftime(f)}


def _auth_record(windows_cidrs=("10.0.0.0/24",), windows_hosts=(), **overrides):
    """A complete, valid synthetic authorization record [OD-12] (RFC 1918 / example.invalid data only)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    f = "%Y-%m-%dT%H:%M:%S+00:00"
    rec = {
        "schema": "axoltek.authorization/1",
        "authorizer": {"name": "A. Example", "role": "IT Manager", "organisation": "Example Ltd",
                       "contact": "it@example.invalid"},
        "authority_basis": "owner",
        "delegation_ref": None,
        "signed_document": {"ref": "RoE-TEST-001", "sha256": "ab" * 32, "date": now.strftime("%Y-%m-%d")},
        "valid_from": (now - datetime.timedelta(hours=2)).strftime(f),
        "valid_to": (now + datetime.timedelta(hours=48)).strftime(f),
        "credentialed": {"windows": {"hosts": list(windows_hosts), "cidrs": list(windows_cidrs),
                                     "account_label": "svc-read", "method": "winrm-https"}},
        "third_party_systems": [],
        "aup_text_version": "2026-11",
        "recorded_by": "operator-1",
        "recorded_at": (now - datetime.timedelta(hours=3)).strftime(f),
    }
    rec.update(overrides)
    return rec


def _mk_eng(td, authorized=True, tier_ok_inv=True, window=None, authorization="valid"):
    eng = Path(td)
    (eng / "assets").mkdir(parents=True, exist_ok=True)
    inv = [{"ip": "10.0.0.10", "class": "dc"}, {"ip": "10.0.0.11", "class": "pc"},
           {"ip": "10.0.0.9", "class": "printer"}] if tier_ok_inv else []
    (eng / "assets" / "inventory.json").write_text(json.dumps(inv), encoding="utf-8")
    scope = {"authorizedBy": "Jane Smith", "inScopeCidrs": ["10.0.0.0/24"],
             "window": window if window is not None else _open_window()}
    if authorized:
        scope["credentialedScope"] = {"domain": {"name": "corp.example.com", "authorized": True}}
    if authorization == "valid":
        scope["authorization"] = _auth_record()
    elif authorization is not None:
        scope["authorization"] = authorization
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    return eng


CREDS = {"user": "svc-scan", "password": "SECRET-PW-123", "domain": "CORP"}


def _mock_executor_factory(recorder=None):
    old = (datetime.date.today() - datetime.timedelta(days=200)).isoformat()
    def ex(host, creds):
        if recorder is not None:
            recorder.append((host, creds))
        if host == "10.0.0.11":
            return {"host": host, "error": "WinRM unreachable"}
        return {"host": host, "osCaption": "Windows Server 2019", "osVersion": "10.0.17763",
                "hotfixCount": 50, "lastHotfix": "KB5000001", "lastInstalledOn": old,
                "pendingUpdates": 12}
    return ex


class GatingTests(unittest.TestCase):
    def test_tier1_skips(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            res = remote_patch.write_remote_patch_findings(str(eng), tier=1, executor=_mock_executor_factory(), creds=CREDS)
            self.assertEqual(res["findings"], [])
            self.assertIn("Tier 2", res["note"])

    def test_unauthorized_skips(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td, authorized=False)
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_mock_executor_factory(), creds=CREDS)
            self.assertEqual(res["findings"], [])
            self.assertIn("not switched on", res["note"])

    def test_no_creds_skips(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            old = dict(os.environ)
            for k in ("AXOLTEK_CRED_USER", "AXOLTEK_CRED_PASS", "AXOLTEK_CRED_DOMAIN"):
                os.environ.pop(k, None)
            try:
                res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_mock_executor_factory(), creds=None)
            finally:
                os.environ.clear(); os.environ.update(old)
            self.assertEqual(res["findings"], [])
            self.assertIn("credentials", res["note"])


class CollectionTests(unittest.TestCase):
    def test_findings_and_reachability(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            rec = []
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2,
                                                           executor=_mock_executor_factory(rec), creds=CREDS)
            # Only Windows hosts (dc, pc) targeted - not the printer.
            targeted = {h for h, _ in rec}
            self.assertEqual(targeted, {"10.0.0.10", "10.0.0.11"})
            # dc is stale(200d) + 12 pending -> 2 findings; pc is unreachable -> 0.
            self.assertEqual(len(res["findings"]), 2)
            self.assertIn("1/2 host(s) reachable", res["note"])
            md = list((eng / "findings").glob("f-patch-remote-*.md"))
            self.assertEqual(len(md), 2)
            text = "\n".join(p.read_text(encoding="utf-8") for p in md)
            self.assertIn("confidence: confirmed (credentialed)", text)
            self.assertIn("workstream: patch", text)

    def test_no_secret_leak(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            remote_patch.write_remote_patch_findings(str(eng), tier=2,
                                                     executor=_mock_executor_factory(), creds=CREDS)
            # The password must never appear in any finding, scope.json, or environment profile.
            for p in (eng / "findings").glob("*.md"):
                self.assertNotIn("SECRET-PW-123", p.read_text(encoding="utf-8"))
            self.assertNotIn("SECRET-PW-123", (eng / "scope.json").read_text(encoding="utf-8"))
            # ...nor in ANY file the run wrote (evidence, assets, check results, activity log).
            written = [p for p in eng.rglob("*") if p.is_file()]
            self.assertTrue(any("evidence" in p.parts for p in written))
            for p in written:
                self.assertNotIn(b"SECRET-PW-123", p.read_bytes(), str(p))

    def test_no_secret_leak_when_remote_echoes_password(self):
        pw = CREDS["password"]
        old = (datetime.date.today() - datetime.timedelta(days=200)).isoformat()

        def echo_in_error(host, creds):
            return {"host": host, "error": "Access is denied for password " + creds["password"]}

        def echo_in_caption(host, creds):
            return {"host": host, "osCaption": "Windows Server " + creds["password"], "osVersion": "10.0",
                    "hotfixCount": 1, "lastHotfix": "KB" + creds["password"], "lastInstalledOn": old,
                    "pendingUpdates": 12}

        for ex in (echo_in_error, echo_in_caption):
            with self.subTest(executor=ex.__name__), tempfile.TemporaryDirectory() as td:
                eng = _mk_eng(td)
                res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=ex, creds=CREDS)
                written = [p for p in eng.rglob("*") if p.is_file()]
                self.assertTrue((eng / "assets" / "remote-patch-results.json").exists())
                for p in written:
                    self.assertNotIn(pw.encode(), p.read_bytes(), str(p))
                self.assertNotIn(pw, json.dumps(res, default=str))
                rp = json.loads((eng / "assets" / "remote-patch-results.json").read_text(encoding="utf-8"))
                if ex is echo_in_error:
                    self.assertTrue(all(h["reach_status"] == "error" for h in rp["hosts"]))
                else:
                    self.assertTrue(any("[redacted" in h["osCaption"] for h in rp["hosts"]))
                    self.assertTrue(any(f["check"] == "credentialed-pending-updates" for f in res["findings"]))


class PowerShellExecutorTests(unittest.TestCase):
    def test_password_on_stdin_not_env_or_argv(self):
        from unittest import mock
        calls = []

        def fake_run(argv, **kw):
            calls.append((argv, kw))
            return mock.Mock(stdout='{"osBuild": "17763"}', stderr="")
        old = dict(os.environ)
        os.environ["AXOLTEK_CRED_PASS"] = CREDS["password"]   # as the runner sets it for this process
        try:
            with mock.patch.object(remote_patch, "_run_capped", side_effect=fake_run):
                out = remote_patch._powershell_executor("10.0.0.10", CREDS)
        finally:
            os.environ.clear(); os.environ.update(old)
        self.assertEqual(out["osBuild"], "17763")
        argv, kw = calls[0]
        self.assertEqual(kw["input"], CREDS["password"] + "\n")
        self.assertNotIn("AXOLTEK_CRED_PASS", kw["env"])
        self.assertNotIn(CREDS["password"], " ".join(argv))
        self.assertNotIn(CREDS["password"], json.dumps(kw["env"]))
        self.assertEqual(kw["env"]["AXOLTEK_TARGET_HOST"], "10.0.0.10")
        self.assertTrue(argv[-1].startswith(remote_patch._STDIN_CRED_PREFIX))
        self.assertIn("OpenStandardInput()", argv[-1])
        self.assertNotIn("PSModulePath", kw["env"])


class RunRobustnessTests(unittest.TestCase):
    def test_bad_run_id_refused_before_any_contact(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            rec = []
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_mock_executor_factory(rec),
                                                           creds=CREDS, run_id="run-1")
            self.assertEqual(rec, [])
            self.assertEqual(res.get("refusal"), "run_id")
            self.assertIn("refused", res["note"])
            self.assertFalse((eng / "evidence").exists())

    def test_executor_exception_still_seals_and_anchors(self):
        from axoltek.guard.check_results import load_check_results
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)

            def boom(host, creds):
                raise RuntimeError("transport blew up")
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=boom, creds=CREDS)
            self.assertIn("0/2 host(s) reachable", res["note"])
            kinds = [json.loads(x)["kind"] for x in
                     (eng / "evidence" / "evidence-manifest.jsonl").read_text(encoding="utf-8").splitlines() if x]
            self.assertIn("credentialed_commands", kinds)
            by = {r["check_id"]: r for r in load_check_results(eng)}
            self.assertEqual(by["credentialed-os-patch-age"]["result"], "error")

    def test_gate_closing_before_first_host_is_skipped_not_error(self):
        from axoltek.guard.check_results import load_check_results
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            end = datetime.datetime.fromisoformat(json.loads((eng / "scope.json").read_text(encoding="utf-8"))
                                                  ["window"]["end"])
            clock = [datetime.datetime.now(datetime.timezone.utc)]

            class ClosingGate(remote_patch.CredentialGate):
                def anchor(self, run_id):
                    digest = super().anchor(run_id)
                    clock[0] = end + datetime.timedelta(minutes=1)   # window closes right after preflight
                    return digest
            rec = []
            from unittest import mock
            with mock.patch.object(remote_patch, "CredentialGate", ClosingGate):
                res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_mock_executor_factory(rec),
                                                               creds=CREDS, now_fn=lambda: clock[0])
            self.assertEqual(rec, [])
            self.assertTrue(all(h["reach_status"] == "not_contacted" for h in res["hosts"]))
            by = {r["check_id"]: r for r in load_check_results(eng)}
            self.assertEqual(by["credentialed-os-patch-age"]["result"], "skipped")
            self.assertEqual(by["credentialed-pending-updates"]["result"], "skipped")


class SafetyTests(unittest.TestCase):
    def test_strict_authorized_rejects_non_true(self):
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td); (eng / "assets").mkdir()
            (eng / "assets" / "inventory.json").write_text(json.dumps([{"ip": "10.0.0.10", "class": "dc"}]), encoding="utf-8")
            # authorized is the STRING "false" (truthy) - must NOT authorize.
            (eng / "scope.json").write_text(json.dumps(
                {"inScopeCidrs": ["10.0.0.0/24"], "credentialedScope": {"domain": {"authorized": "false"}},
                 "window": _open_window(), "authorization": _auth_record()}), encoding="utf-8")
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_mock_executor_factory(), creds=CREDS)
            self.assertEqual(res["findings"], [])
            self.assertIn("not switched on", res["note"])

    def test_out_of_scope_host_excluded(self):
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td); (eng / "assets").mkdir()
            inv = [{"ip": "10.0.0.10", "class": "dc"}, {"ip": "192.168.99.5", "class": "pc"}]
            (eng / "assets" / "inventory.json").write_text(json.dumps(inv), encoding="utf-8")
            (eng / "scope.json").write_text(json.dumps(
                {"inScopeCidrs": ["10.0.0.0/24"], "window": _open_window(),
                 "credentialedScope": {"domain": {"authorized": True}},
                 # The record also covers 192.168.99.0/24: scope alone must still keep that host out.
                 "authorization": _auth_record(windows_cidrs=("10.0.0.0/24", "192.168.99.0/24"))}),
                encoding="utf-8")
            rec = []
            remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_mock_executor_factory(rec), creds=CREDS)
            # Only the in-scope 10.0.0.10 is contacted; the 192.168.99.5 host is never touched.
            self.assertEqual({h for h, _ in rec}, {"10.0.0.10"})

    def test_stop_flag_aborts(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            (eng / "STOP").write_text("stop", encoding="utf-8")
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_mock_executor_factory(), creds=CREDS)
            self.assertEqual(res["findings"], [])
            self.assertIn("STOP", res["note"])

    def test_non_ipv4_host_refused_by_default_executor(self):
        # The real executor must refuse a non-IPv4 target (injection guard) without spawning anything.
        r = remote_patch._powershell_executor("10.0.0.1'; calc; #", CREDS)
        self.assertIn("error", r)
        self.assertIn("IPv4", r["error"])


class GuardParityTests(unittest.TestCase):
    """GUARD-03: the credentialed collector enforces the guard's name exclusions, testing window,
    blackouts, scope.stopFlagPath and retention, and re-checks them before each host."""

    def _scope(self, eng):
        return json.loads((eng / "scope.json").read_text(encoding="utf-8"))

    def _save(self, eng, scope):
        (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")

    def test_outofscope_hostname_excluded_by_resolution(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            s = self._scope(eng); s["outOfScope"] = ["dc01.corp.local"]; self._save(eng, s)
            rec = []
            res = remote_patch.write_remote_patch_findings(
                str(eng), tier=2, executor=_mock_executor_factory(rec), creds=CREDS,
                resolver=lambda n: ["10.0.0.10"] if n == "dc01.corp.local" else [])
            self.assertNotIn("10.0.0.10", {h for h, _ in rec})   # the excluded DC is never contacted
            self.assertEqual({h for h, _ in rec}, {"10.0.0.11"})
            self.assertNotIn("refused", res["note"])

    def test_unresolvable_outofscope_name_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            s = self._scope(eng); s["outOfScope"] = ["gone.corp.local"]; self._save(eng, s)
            rec = []

            def boom(_n):
                raise OSError("nxdomain")
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_mock_executor_factory(rec),
                                                           creds=CREDS, resolver=boom)
            self.assertEqual(rec, [])
            self.assertIn("could not be resolved", res["note"])

    def test_missing_or_expired_window_refuses(self):
        for window in ({}, {"start": "2020-01-01T00:00:00+00:00", "end": "2020-01-02T00:00:00+00:00"},
                       {"start": "2020-01-01T00:00:00", "end": "2099-01-02T00:00:00"}):
            with tempfile.TemporaryDirectory() as td:
                eng = _mk_eng(td, window=window)
                rec = []
                res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_mock_executor_factory(rec),
                                                               creds=CREDS)
                self.assertEqual(rec, [], window)
                self.assertIn("refused", res["note"])

    def test_blackout_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            w = _open_window()
            w["blackouts"] = [dict(_open_window(1, 1), reason="change freeze")]
            eng = _mk_eng(td, window=w)
            rec = []
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_mock_executor_factory(rec), creds=CREDS)
            self.assertEqual(rec, [])
            self.assertIn("blackout", res["note"])

    def test_scope_stop_flag_path_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            flag = Path(td) / "external-stop.flag"
            flag.write_text("stop", encoding="utf-8")
            s = self._scope(eng); s["stopFlagPath"] = str(flag); self._save(eng, s)
            rec = []
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_mock_executor_factory(rec), creds=CREDS)
            self.assertEqual(rec, [])
            self.assertIn("STOP", res["note"])

    def test_retention_ended_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            (eng / "retention.json").write_text(json.dumps({"destroyBy": "2020-01-01"}), encoding="utf-8")
            rec = []
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_mock_executor_factory(rec), creds=CREDS)
            self.assertEqual(rec, [])
            self.assertIn("retention", res["note"])

    def test_window_rechecked_before_each_host(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            w = self._scope(eng)["window"]
            end = datetime.datetime.fromisoformat(w["end"])
            clock = [datetime.datetime.now(datetime.timezone.utc)]
            rec = []
            base = _mock_executor_factory(rec)

            def ex(host, creds):
                out = base(host, creds)
                clock[0] = end + datetime.timedelta(minutes=1)   # the window closes after the first host
                return out
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=ex, creds=CREDS,
                                                           now_fn=lambda: clock[0])
            self.assertEqual(len(rec), 1)
            self.assertIn("1/2 host(s) reachable", res["note"])


class AuthorizationRecordTests(unittest.TestCase):
    """OD-12: the credentialed collector refuses without a valid authorization record that covers the
    target, and chains the record's sha256 into the evidence manifest before the first contact."""

    def _run(self, eng, rec=None):
        rec = [] if rec is None else rec
        res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_mock_executor_factory(rec),
                                                       creds=CREDS)
        return res, rec

    def test_missing_record_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            res, rec = self._run(_mk_eng(td, authorization=None))
            self.assertEqual(rec, [])
            self.assertIn("refused", res["note"])
            self.assertIn("authorization record", res["note"])
            self.assertFalse((Path(td) / "evidence").exists())

    def test_placeholder_record_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            bad = _auth_record()
            bad["authorizer"]["name"] = "REPLACE - client approver"
            res, rec = self._run(_mk_eng(td, authorization=bad))
            self.assertEqual(rec, [])
            self.assertIn("REPLACE", res["note"])

    def test_expired_record_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            bad = _auth_record(valid_from="2020-01-01T00:00:00+00:00", valid_to="2020-01-02T00:00:00+00:00")
            res, rec = self._run(_mk_eng(td, authorization=bad))
            self.assertEqual(rec, [])
            self.assertIn("valid_to", res["note"])

    def test_delegated_without_ref_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            res, rec = self._run(_mk_eng(td, authorization=_auth_record(authority_basis="delegated")))
            self.assertEqual(rec, [])
            self.assertIn("delegation_ref", res["note"])

    def test_record_without_windows_section_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            bad = _auth_record()
            bad["credentialed"] = {"linux": {"hosts": [], "cidrs": ["10.0.0.0/24"], "method": "ssh-agent"}}
            res, rec = self._run(_mk_eng(td, authorization=bad))
            self.assertEqual(rec, [])
            self.assertIn("windows", res["note"])

    def test_target_not_covered_is_not_contacted(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td, authorization=_auth_record(windows_cidrs=(), windows_hosts=("10.0.0.10",)))
            res, rec = self._run(eng)
            self.assertEqual({h for h, _ in rec}, {"10.0.0.10"})   # 10.0.0.11 is in scope but not authorised
            self.assertEqual([r["ip"] for r in res["refused_hosts"]], ["10.0.0.11"])

    def test_record_hash_anchored_before_contact(self):
        from axoltek.safety.authorization import record_sha256
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            res, _ = self._run(eng)
            scope = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
            lines = [json.loads(x) for x in
                     (eng / "evidence" / "evidence-manifest.jsonl").read_text(encoding="utf-8").splitlines() if x]
            kinds = [x["kind"] for x in lines]
            self.assertEqual(kinds[0], "authorization_record")          # first entry of the run
            self.assertEqual(lines[0]["sha256"], record_sha256(scope["authorization"]))
            self.assertEqual(res["authorization_sha256"], lines[0]["sha256"])
            self.assertIn("credentialed_collect", kinds)
            self.assertIn("credentialed_commands", kinds)
            self.assertIn("check_results", kinds)
            self.assertIn(f"credentialed run {res['run_id']}: authorization record sha256 {lines[0]['sha256']}",
                          (eng / "activity-log.md").read_text(encoding="utf-8"))

    def test_check_results_and_assets_written(self):
        from axoltek.guard.check_results import load_check_results
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            res, _ = self._run(eng)
            by = {r["check_id"]: r for r in load_check_results(eng)}
            self.assertEqual(by["credentialed-os-patch-age"]["result"], "fail")
            self.assertEqual(by["credentialed-os-patch-age"]["failed_asset_keys"], ["10.0.0.10"])
            self.assertEqual(by["credentialed-pending-updates"]["targets_total"], 2)
            self.assertEqual(by["credentialed-pending-updates"]["targets_ok"], 1)
            rp = json.loads((eng / "assets" / "remote-patch-results.json").read_text(encoding="utf-8"))
            st = {h["ip"]: h["reach_status"] for h in rp["hosts"]}
            self.assertEqual(st, {"10.0.0.10": "ok", "10.0.0.11": "error"})
            self.assertTrue(all(h["collector"] == "winrm" and h["run_id"] == res["run_id"] for h in rp["hosts"]))


class CredsEnvTests(unittest.TestCase):
    def test_creds_from_env(self):
        old = dict(os.environ)
        os.environ["AXOLTEK_CRED_USER"] = "svc"; os.environ["AXOLTEK_CRED_PASS"] = "pw"
        os.environ["AXOLTEK_CRED_DOMAIN"] = "CORP"
        try:
            c = remote_patch._creds_from_env()
        finally:
            os.environ.clear(); os.environ.update(old)
        self.assertEqual(c["user"], "svc")
        self.assertEqual(c["domain"], "CORP")

    def test_creds_from_env_missing(self):
        old = dict(os.environ)
        for k in ("AXOLTEK_CRED_USER", "AXOLTEK_CRED_PASS"):
            os.environ.pop(k, None)
        try:
            self.assertIsNone(remote_patch._creds_from_env())
        finally:
            os.environ.clear(); os.environ.update(old)


# ---------------------------------------------------------------------------------------------------
# A2 windows depth: probe-aware executor (patch / inventory / config), assets, evidence, safety.
# ---------------------------------------------------------------------------------------------------

_FIX = Path(__file__).parent / "fixtures" / "winrm"


def _fx(name):
    return json.loads((_FIX / name).read_text(encoding="utf-8"))


def _probe_executor(calls=None, unreachable=("10.0.0.11",), mutate=None):
    """Mock executor(host, creds, probe_id): DC 10.0.0.10 gets the DC fixtures, others the workstation ones."""
    old = (datetime.date.today() - datetime.timedelta(days=200)).isoformat()

    def ex(host, creds, probe_id):
        if calls is not None:
            calls.append((host, probe_id))
        if host in unreachable:
            return {"host": host, "error": "unreachable"}
        dc = host == "10.0.0.10"
        if probe_id == "patch":
            out = dict(_fx("patch.json"), lastInstalledOn=old)
        elif probe_id == "inventory":
            out = _fx("inventory-dc.json" if dc else "inventory.json")
        else:
            out = _fx("config-dc.json" if dc else "config.json")
        if mutate:
            out = mutate(host, probe_id, out, creds)
        out["host"] = host
        return out
    return ex


def _load(eng, name):
    return json.loads((eng / "assets" / name).read_text(encoding="utf-8"))


class WindowsDepthTests(unittest.TestCase):
    def test_all_probes_per_host_assets_and_evidence(self):
        from axoltek.guard.check_results import load_check_results
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            calls = []
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_probe_executor(calls,
                                                           unreachable=()), creds=CREDS)
            self.assertEqual(calls, [("10.0.0.10", "patch"), ("10.0.0.10", "inventory"), ("10.0.0.10", "config"),
                                     ("10.0.0.11", "patch"), ("10.0.0.11", "inventory"), ("10.0.0.11", "config")])
            self.assertEqual(res["probes"], ["patch", "inventory", "config"])
            inv = {h["ip"]: h for h in _load(eng, "software-inventory.json")["hosts"]}
            self.assertEqual(_load(eng, "software-inventory.json")["schema"], "axoltek.software-inventory/1")
            ws = inv["10.0.0.11"]
            self.assertEqual((ws["collector"], ws["run_id"], ws["reach_status"]), ("winrm", res["run_id"], "ok"))
            self.assertEqual(ws["os"]["win"]["product_family"], "Windows 11")
            self.assertEqual(ws["hostname"], "WS05")
            self.assertEqual(ws["rejected"], 3)
            self.assertIn("KB5044285", ws["hotfixes"])
            self.assertEqual({p["origin"] for p in ws["packages"]}, {"hklm64", "hklm32", "hkcu"})
            self.assertIs(inv["10.0.0.10"]["os"]["win"]["is_dc"], True)
            cfg = {h["ip"]: h for h in _load(eng, "host-config.json")["hosts"]}
            self.assertEqual(_load(eng, "host-config.json")["schema"], "axoltek.host-config/1")
            self.assertEqual(cfg["10.0.0.11"]["facts"]["localAdmins.count"], 3)
            self.assertIs(cfg["10.0.0.11"]["sudo_used"], False)
            self.assertNotIn("localAdmins.count", cfg["10.0.0.10"]["facts"])       # DC: skipped
            self.assertIs(cfg["10.0.0.10"]["facts"]["os.is_dc"], True)
            rp = {h["ip"]: h for h in _load(eng, "remote-patch-results.json")["hosts"]}
            self.assertEqual(rp["10.0.0.11"]["osBuild"], "22631")
            # One commands.jsonl line per probe per host; probe scripts stored once per run.
            run_dir = eng / "evidence" / "credentialed" / res["run_id"]
            lines = [json.loads(x) for x in (run_dir / "commands.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(lines), 6)
            from axoltek.patch.win_inventory import probe_sha256
            for ln in lines:
                pid = ln["command_id"].split(".", 1)[1]
                self.assertEqual(ln["command"], f"probe:{pid} sha256:{probe_sha256(pid)}")
                self.assertTrue((run_dir / ln["output_file"]).exists())
            for pid in ("patch", "inventory", "config"):
                self.assertTrue((run_dir / "probes" / f"{pid}.ps1").exists())
            by = {r["check_id"]: r for r in load_check_results(eng)}
            ci = by["credentialed-inventory"]
            self.assertEqual(ci["result"], "pass")
            self.assertEqual(ci["passed_asset_keys"], ["10.0.0.10", "10.0.0.11"])
            self.assertEqual(ci["failed_asset_keys"], [])
            self.assertIn("assets/software-inventory.json", ci["evidence_rel_paths"])
            # Findings carry match_source and the hashed evidence file.
            text = "\n".join(p.read_text(encoding="utf-8") for p in (eng / "findings").glob("f-patch-remote-*.md"))
            self.assertIn("match_source: winrm-patch", text)
            self.assertRegex(text, r"evidence/credentialed/\S+/10_0_0_10/winrm\.patch\.txt sha256:[0-9a-f]{64}")

    def test_unreachable_host_gets_entries_with_error_class(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_probe_executor(), creds=CREDS)
            inv = {h["ip"]: h for h in _load(eng, "software-inventory.json")["hosts"]}
            self.assertEqual(inv["10.0.0.11"]["reach_status"], "error")
            self.assertEqual(inv["10.0.0.11"]["packages"], [])
            self.assertEqual(inv["10.0.0.11"]["error"], "unreachable")
            cfg = {h["ip"]: h for h in _load(eng, "host-config.json")["hosts"]}
            self.assertEqual(cfg["10.0.0.11"]["facts"], {})
            self.assertIn("1/2 host(s) reachable", res["note"])

    def test_keyword_executor_supported(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            calls = []
            base = _probe_executor(calls, unreachable=())

            def ex(host, creds, *, probe_id):
                return base(host, creds, probe_id)
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=ex, creds=CREDS)
            self.assertEqual(len(calls), 6)
            self.assertEqual(res["probes"], ["patch", "inventory", "config"])

    def test_probe_selection_and_unknown_probe_refused(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            calls = []
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_probe_executor(calls),
                                                           creds=CREDS, probes=("config",))
            self.assertEqual({p for _, p in calls}, {"config"})
            self.assertTrue((eng / "assets" / "host-config.json").exists())
            self.assertFalse((eng / "assets" / "software-inventory.json").exists())
            self.assertFalse((eng / "assets" / "remote-patch-results.json").exists())
            self.assertEqual(res["findings"], [])
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            calls = []
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_probe_executor(calls),
                                                           creds=CREDS, probes=("patch", "shell"))
            self.assertEqual(calls, [])
            self.assertEqual(res["refusal"], "probes")
            self.assertFalse((eng / "evidence").exists())

    def test_legacy_executor_collects_patch_only(self):
        from axoltek.guard.check_results import load_check_results
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_mock_executor_factory(),
                                                           creds=CREDS)
            self.assertEqual(res["probes"], ["patch"])
            self.assertIn("not collected: inventory, config", res["note"])
            self.assertFalse((eng / "assets" / "software-inventory.json").exists())
            self.assertFalse((eng / "assets" / "host-config.json").exists())
            by = {r["check_id"]: r for r in load_check_results(eng)}
            self.assertEqual(by["credentialed-inventory"]["result"], "skipped")

    def test_merge_keeps_other_collectors_entries(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            other = {"schema": "axoltek.software-inventory/1", "generated_at": "2026-11-28T00:00:00Z",
                     "hosts": [{"ip": "10.0.0.11", "collector": "ssh", "collected_at": "2026-11-28T00:00:00Z",
                                "packages": []},
                               {"ip": "10.0.0.50", "collector": "ssh", "collected_at": "2026-11-28T00:00:00Z",
                                "packages": []}]}
            (eng / "assets" / "software-inventory.json").write_text(json.dumps(other), encoding="utf-8")
            ex = _probe_executor(unreachable=())
            remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=ex, creds=CREDS)
            remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=ex, creds=CREDS)   # re-run
            hosts = _load(eng, "software-inventory.json")["hosts"]
            keys = sorted((h["ip"], h["collector"]) for h in hosts)
            self.assertEqual(keys, [("10.0.0.10", "winrm"), ("10.0.0.11", "ssh"), ("10.0.0.11", "winrm"),
                                    ("10.0.0.50", "ssh")])

    def test_window_closing_mid_host_stops_remaining_probes(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            end = datetime.datetime.fromisoformat(json.loads((eng / "scope.json").read_text(encoding="utf-8"))
                                                  ["window"]["end"])
            clock = [datetime.datetime.now(datetime.timezone.utc)]
            calls = []
            base = _probe_executor(calls, unreachable=())

            def ex(host, creds, probe_id):
                out = base(host, creds, probe_id)
                if probe_id == "patch":
                    clock[0] = end + datetime.timedelta(minutes=1)   # window closes after the first probe
                return out
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=ex, creds=CREDS,
                                                           now_fn=lambda: clock[0])
            self.assertEqual(calls, [("10.0.0.10", "patch")])
            st = {h["ip"]: h for h in res["hosts"]}
            self.assertEqual(st["10.0.0.10"]["probes"], {"patch": "ok", "inventory": "not_contacted",
                                                         "config": "not_contacted"})
            self.assertEqual(st["10.0.0.11"]["reach_status"], "not_contacted")
            inv = {h["ip"]: h for h in _load(eng, "software-inventory.json")["hosts"]}
            self.assertEqual(inv["10.0.0.10"]["reach_status"], "not_contacted")
            self.assertEqual(inv["10.0.0.10"]["error"], "not_contacted")
            # The asset carries the error CLASS, never the raw gate text (which can name a local STOP-flag path).
            rp = {h["ip"]: h for h in _load(eng, "remote-patch-results.json")["hosts"]}
            self.assertEqual(rp["10.0.0.11"]["error"], "not_contacted")
            self.assertIsNone(rp["10.0.0.10"]["error"])

    def test_no_secret_leak_across_all_outputs(self):
        pw = CREDS["password"]

        def echo(host, probe_id, out, creds):
            p = creds["password"]
            if probe_id == "inventory":
                out["apps"].append({"n": "App " + p, "v": "1.0", "p": "Pub " + p, "o": "hklm64"})
                out["os"]["productName"] = "Windows " + p
            elif probe_id == "config":
                out.setdefault("laMembers", []).append({"n": "WS05\\" + p, "rid500": False, "da": False})
                out["spooler"] = p
            else:
                out["osCaption"] = "Windows " + p
            out["note_" + p] = p          # even as a key
            return out
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2,
                                                           executor=_probe_executor(mutate=echo, unreachable=()),
                                                           creds=CREDS)
            written = [p for p in eng.rglob("*") if p.is_file()]
            self.assertTrue(any(p.name == "software-inventory.json" for p in written))
            self.assertTrue(any(p.name == "host-config.json" for p in written))
            for p in written:
                self.assertNotIn(pw.encode(), p.read_bytes(), str(p))
            self.assertNotIn(pw, json.dumps(res, default=str))
            lines = [json.loads(x) for x in (eng / "evidence" / "credentialed" / res["run_id"] / "commands.jsonl")
                     .read_text(encoding="utf-8").splitlines()]
            self.assertTrue(all(ln.get("secret_redacted") for ln in lines))

    def test_default_executor_uses_record_method(self):
        from unittest import mock
        argvs = []

        def fake_run(argv, **kw):
            argvs.append((argv, kw))
            return mock.Mock(stdout='{"osBuild": "17763"}', stderr="")
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)          # the synthetic record's windows method is winrm-https
            with mock.patch.object(remote_patch, "_run_capped", side_effect=fake_run):
                remote_patch.write_remote_patch_findings(str(eng), tier=2, creds=CREDS)
        self.assertEqual(len(argvs), 6)
        for argv, kw in argvs:
            self.assertIn("-Authentication Negotiate -UseSSL", argv[-1])
            self.assertEqual(kw["input"], CREDS["password"] + "\n")
            self.assertNotIn(CREDS["password"], " ".join(argv))


class PowerShellExecutorProbeTests(unittest.TestCase):
    def _run(self, stdout="{}", stderr="", **kw):
        from unittest import mock
        calls = []

        def fake_run(argv, **k):
            calls.append((argv, k))
            return mock.Mock(stdout=stdout, stderr=stderr)
        with mock.patch.object(remote_patch, "_run_capped", side_effect=fake_run):
            out = remote_patch._powershell_executor("10.0.0.10", CREDS, **kw)
        return out, calls

    def test_probe_and_method_in_command(self):
        from axoltek.patch.win_inventory import PROBES
        for method, auth in (("winrm-negotiate", "-Authentication Negotiate"),
                             ("winrm-kerberos", "-Authentication Kerberos"),
                             ("winrm-https", "-Authentication Negotiate -UseSSL")):
            for pid in ("patch", "inventory", "config"):
                _, calls = self._run(probe_id=pid, method=method)
                cmd = calls[0][0][-1]
                self.assertIn(auth, cmd)
                self.assertIn(PROBES[pid], cmd)
                for bad in ("CredSSP", "TrustedHosts", "Authentication Basic", "AllowUnencrypted", "Set-Item",
                            "WSMan:"):
                    self.assertNotIn(bad, cmd)
                self.assertNotIn(CREDS["password"], cmd)

    def test_unknown_probe_or_method_refused_without_spawning(self):
        out, calls = self._run(probe_id="shell")
        self.assertEqual((out["error"], calls), ("unknown_probe", []))
        out, calls = self._run(method="winrm-credssp")
        self.assertEqual((out["error"], calls), ("method_not_allowed", []))
        out, calls = self._run(method="winrm-basic")
        self.assertEqual((out["error"], calls), ("method_not_allowed", []))

    def test_error_classes(self):
        cases = (
            ("The WinRM client cannot process the request ... the destination machine must be added to the "
             "TrustedHosts configuration setting.", "winrm_trust_required"),
            ("Access is denied.", "auth_failed"),
            ("WinRM cannot complete the operation. Verify that the specified computer name is valid",
             "unreachable"),
            ("something odd", "remote_error"),
        )
        for stderr, cls in cases:
            out, _ = self._run(stdout="", stderr=stderr)
            self.assertEqual(out["error"], cls, stderr)
            self.assertLessEqual(len(out["stderr_excerpt"]), 200)
        out, _ = self._run(stdout="not json")
        self.assertEqual(out["error"], "unparseable_output")
        out, _ = self._run(stdout="[1, 2]")
        self.assertEqual(out["error"], "unparseable_output")

    def test_non_ipv4_refused_for_every_probe(self):
        for pid in ("patch", "inventory", "config"):
            r = remote_patch._powershell_executor("host.example.invalid", CREDS, probe_id=pid)
            self.assertIn("IPv4", r["error"])



class ReviewFixTests(unittest.TestCase):
    """A2 review fixes: stale finding cleanup, deterministic numbering, fail-closed method, caps."""

    @staticmethod
    def _patched(days_by_host, pending=0):
        def mutate(host, probe_id, out, creds):
            if probe_id == "patch":
                out["lastInstalledOn"] = (datetime.date.today()
                                          - datetime.timedelta(days=days_by_host.get(host, 0))).isoformat()
                out["pendingUpdates"] = pending
            return out
        return _probe_executor(unreachable=(), mutate=mutate)

    def test_rerun_with_patched_hosts_removes_stale_findings(self):
        from axoltek.guard.check_results import load_check_results
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=_probe_executor(unreachable=()),
                                                     creds=CREDS)
            self.assertEqual(len(list((eng / "findings").glob("f-patch-remote-*.md"))), 4)
            other = eng / "findings" / "f-vuln-cred-01-10_0_0_10.md"      # another writer's file: untouched
            other.write_text("id: F-VULN-CRED-01\n", encoding="utf-8")
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=self._patched({}),
                                                           creds=CREDS)
            self.assertEqual(res["findings"], [])
            self.assertEqual(list((eng / "findings").glob("f-patch-remote-*.md")), [])
            self.assertTrue(other.exists())
            by = {r["check_id"]: r for r in load_check_results(eng) if r["run_id"] == res["run_id"]}
            self.assertEqual(by["credentialed-os-patch-age"]["result"], "pass")

    def test_finding_numbering_is_severity_desc_then_asset_key(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            # 10.0.0.10 is iterated first but is only High; 10.0.0.11 is Critical.
            res = remote_patch.write_remote_patch_findings(
                str(eng), tier=2, executor=self._patched({"10.0.0.10": 100, "10.0.0.11": 200}), creds=CREDS)
            got = []
            for p in sorted((eng / "findings").glob("f-patch-remote-*.md")):
                kv = dict(ln.split(": ", 1) for ln in p.read_text(encoding="utf-8").splitlines())
                got.append((kv["id"], kv["severity"], kv["asset_key"]))
            self.assertEqual(got, [("F-PATCH-REMOTE-01", "Critical", "10.0.0.11"),
                                   ("F-PATCH-REMOTE-02", "High", "10.0.0.10")])
            self.assertEqual([f["host"] for f in res["findings"]], ["10.0.0.11", "10.0.0.10"])
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            remote_patch.write_remote_patch_findings(
                str(eng), tier=2, executor=self._patched({"10.0.0.10": 200, "10.0.0.11": 200}), creds=CREDS)
            names = sorted(p.name for p in (eng / "findings").glob("f-patch-remote-*.md"))
            self.assertEqual(names, ["f-patch-remote-01-10_0_0_10_credentialed-os-patch-age.md",
                                     "f-patch-remote-02-10_0_0_11_credentialed-os-patch-age.md"])

    def test_executor_with_defaulted_third_param_is_legacy(self):
        seen = []

        def ex(host, creds, timeout=60.0):
            seen.append(timeout)
            return {"host": host, "osBuild": "22631"}
        self.assertEqual(remote_patch._executor_mode(ex), "legacy")
        self.assertEqual(remote_patch._executor_mode(lambda h, c, p: {}), "positional")
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            res = remote_patch.write_remote_patch_findings(str(eng), tier=2, executor=ex, creds=CREDS)
        self.assertEqual(res["probes"], ["patch"])
        self.assertEqual(seen, [60.0, 60.0])

    def test_unknown_record_method_fails_closed(self):
        from unittest import mock
        calls = []

        def fake_run(argv, **kw):
            calls.append(argv)
            return mock.Mock(stdout='{"osBuild": "17763"}', stderr="")
        # Simulate drift between preflight's accepted methods and the executor's table.
        drifted = {k: v for k, v in remote_patch._AUTH_ARGS.items() if k != "winrm-https"}
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)          # the record's method is winrm-https
            with mock.patch.object(remote_patch, "_AUTH_ARGS", drifted), \
                    mock.patch.object(remote_patch, "_run_capped", side_effect=fake_run):
                res = remote_patch.write_remote_patch_findings(str(eng), tier=2, creds=CREDS)
            self.assertEqual(calls, [])
            self.assertTrue(all(h["reach_status"] == "error" for h in res["hosts"]))
            rp = {h["ip"]: h for h in _load(eng, "remote-patch-results.json")["hosts"]}
            self.assertEqual(rp["10.0.0.10"]["error"], "method_not_allowed")

    def test_remote_values_capped_in_findings(self):
        def mutate(host, probe_id, out, creds):
            if probe_id == "patch":
                out["osCaption"] = "Windows " + "W" * 5000
                out["lastHotfix"] = "KB1; " + "x" * 5000
                out["lastInstalledOn"] = (datetime.date.today() - datetime.timedelta(days=200)).isoformat()
            return out
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            remote_patch.write_remote_patch_findings(
                str(eng), tier=2, executor=_probe_executor(unreachable=(), mutate=mutate), creds=CREDS)
            files = list((eng / "findings").glob("f-patch-remote-*.md"))
            self.assertTrue(files)
            for p in files:
                kv = dict(ln.split(": ", 1) for ln in p.read_text(encoding="utf-8").splitlines())
                for k in ("title", "description", "evidence"):
                    self.assertLessEqual(len(kv[k]), 300, k)
                if kv["check_id"] == "credentialed-os-patch-age":
                    self.assertIn("last hotfix unknown on", kv["evidence"])
                    self.assertRegex(kv["evidence"], r"sha256:[0-9a-f]{64}")
                    self.assertNotIn("x" * 50, kv["evidence"])

    def test_missing_apps_collected_flag_is_an_error_not_empty_inventory(self):
        from axoltek.guard.check_results import load_check_results

        def mutate(host, probe_id, out, creds):
            if probe_id == "inventory":
                out.pop("appsCollected", None)
                out["apps"] = []
            return out
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            res = remote_patch.write_remote_patch_findings(
                str(eng), tier=2, executor=_probe_executor(unreachable=(), mutate=mutate), creds=CREDS)
            inv = {h["ip"]: h for h in _load(eng, "software-inventory.json")["hosts"]}
            for ip in ("10.0.0.10", "10.0.0.11"):
                self.assertEqual(inv[ip]["reach_status"], "error")
                self.assertEqual(inv[ip]["error"], "unparseable_output")
            by = {r["check_id"]: r for r in load_check_results(eng) if r["run_id"] == res["run_id"]}
            self.assertEqual(by["credentialed-inventory"]["result"], "error")
            self.assertEqual(by["credentialed-inventory"]["passed_asset_keys"], [])

    def test_executor_cap_exceeded_is_unparseable(self):
        from unittest import mock
        with mock.patch.object(remote_patch, "_run_capped",
                               return_value=mock.Mock(stdout='{"osBuild": "1"', stderr="", cap_exceeded=True)):
            out = remote_patch._powershell_executor("10.0.0.10", CREDS, probe_id="inventory")
        self.assertEqual(out["error"], "unparseable_output")

    def test_run_capped_kills_child_past_cap(self):
        import sys
        env = dict(os.environ)
        big = remote_patch._run_capped(
            [sys.executable, "-c", "import sys\nwhile True: sys.stdout.write('x' * 65536)"],
            input="", env=env, timeout=30, cap=256 * 1024)
        self.assertTrue(big.cap_exceeded)
        self.assertLessEqual(len(big.stdout), 256 * 1024)
        echo = remote_patch._run_capped(
            [sys.executable, "-c", "import sys; l = sys.stdin.readline(); sys.stdout.write('{\"n\": %d}' % len(l))"],
            input="abc\n", env=env, timeout=30)
        self.assertFalse(echo.cap_exceeded)
        self.assertEqual(json.loads(echo.stdout), {"n": 4})
        with self.assertRaises(remote_patch.subprocess.TimeoutExpired):
            remote_patch._run_capped([sys.executable, "-c", "import time; time.sleep(30)"],
                                     input="", env=env, timeout=1)



class PowerShellDiscoveryTests(unittest.TestCase):
    """The password goes to the PowerShell child's stdin, so the binary must never be one planted in the
    working directory, never a relative path and never a bare name (CreateProcess search order)."""

    def _tree(self, td):
        root = Path(td) / "Windows"
        winps = root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        winps.parent.mkdir(parents=True)
        winps.write_bytes(b"")
        cwd = Path(td) / "work"
        cwd.mkdir()
        planted = cwd / "pwsh.exe"
        planted.write_bytes(b"")
        (cwd / "powershell.exe").write_bytes(b"")
        return root, winps, cwd, planted

    def test_pwsh_planted_in_cwd_is_never_chosen(self):
        with tempfile.TemporaryDirectory() as td:
            root, winps, cwd, planted = self._tree(td)
            got = remote_patch._find_powershell(lambda n: str(cwd / (n + ".exe")), system_root=str(root),
                                                cwd=str(cwd))
            self.assertEqual(got, [str(winps)])
            sub = cwd / "bin"
            sub.mkdir()
            (sub / "pwsh.exe").write_bytes(b"")
            got = remote_patch._find_powershell(lambda n: str(sub / "pwsh.exe"), system_root="", cwd=str(cwd))
            self.assertEqual(got, [])

    def test_relative_and_bare_names_refused(self):
        with tempfile.TemporaryDirectory() as td:
            _root, _winps, cwd, _planted = self._tree(td)
            for w in (lambda n: n, lambda n: "." + os.sep + n + ".exe", lambda n: None):
                self.assertEqual(remote_patch._find_powershell(w, system_root="", cwd=str(cwd)), [])

    def test_order_pwsh_then_windows_powershell(self):
        with tempfile.TemporaryDirectory() as td:
            root, winps, cwd, _planted = self._tree(td)
            pw = Path(td) / "PowerShell" / "7" / "pwsh.exe"
            pw.parent.mkdir(parents=True)
            pw.write_bytes(b"")
            got = remote_patch._find_powershell(lambda n: str(pw) if n == "pwsh" else None,
                                                system_root=str(root), cwd=str(cwd))
            self.assertEqual(got, [str(pw), str(winps)])

    def test_safe_which_skips_cwd_and_relative_path_entries(self):
        with tempfile.TemporaryDirectory() as td:
            _root, _winps, cwd, _planted = self._tree(td)
            good = Path(td) / "PowerShell" / "7"
            good.mkdir(parents=True)
            exe = "pwsh.exe" if os.name == "nt" else "pwsh"
            (good / exe).write_bytes(b"")
            under = cwd / "bin"
            under.mkdir()
            (under / exe).write_bytes(b"")
            path_env = os.pathsep.join([".", "bin", str(cwd), str(under), str(good)])
            got = remote_patch._safe_which("pwsh", path_env=path_env, cwd=str(cwd))
            self.assertEqual(got, str(good / exe))
            self.assertIsNone(remote_patch._safe_which("pwsh", path_env=os.pathsep.join([".", str(cwd)]),
                                                       cwd=str(cwd)))

    def test_default_discovery_uses_safe_which(self):
        with tempfile.TemporaryDirectory() as td:
            root, winps, cwd, _planted = self._tree(td)
            from unittest import mock
            with mock.patch.dict(os.environ, {"PATH": os.pathsep.join([".", str(cwd)])}):
                got = remote_patch._find_powershell(system_root=str(root), cwd=str(cwd))
            self.assertEqual(got, [str(winps)])

    def test_child_env_drops_password_and_psmodulepath(self):
        env = remote_patch._ps_child_env("u", "10.0.0.10", environ={
            "AXOLTEK_CRED_PASS": "x", "PSModulePath": "y", "psmodulepath": "z", "KEEP": "1"})
        self.assertEqual(env, {"KEEP": "1", "AXOLTEK_CRED_USER": "u", "AXOLTEK_TARGET_HOST": "10.0.0.10"})

    def test_executor_launches_absolute_path_and_fails_closed_without_one(self):
        from unittest import mock
        calls = []

        def fake_run(argv, **kw):
            calls.append(argv)
            return mock.Mock(stdout='{"osBuild": "17763"}', stderr="")
        with mock.patch.object(remote_patch, "_find_powershell", return_value=[]),                 mock.patch.object(remote_patch, "_run_capped", side_effect=fake_run):
            out = remote_patch._powershell_executor("10.0.0.10", {"user": "u", "password": "p"})
        self.assertEqual(out["error"], "no_powershell")
        self.assertEqual(calls, [])
        with mock.patch.object(remote_patch, "_find_powershell", return_value=[_FAKE_PWSH]),                 mock.patch.object(remote_patch, "_run_capped", side_effect=fake_run):
            remote_patch._powershell_executor("10.0.0.10", {"user": "u", "password": "p"})
        self.assertEqual(calls[0][0], _FAKE_PWSH)
        self.assertTrue(os.path.isabs(calls[0][0]))


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------- one-host sign-in test (GUI "Test on one computer")

def _tree(eng):
    return {p.relative_to(eng).as_posix(): p.read_bytes() for p in eng.rglob("*") if p.is_file()}


class WindowsLoginTestTests(unittest.TestCase):
    def _ex(self, calls, result=None):
        def ex(host, creds, probe_id):
            calls.append((host, probe_id))
            if result is not None:
                return dict(result, host=host)
            return {"host": host, "osCaption": "Windows Server 2019", "osVersion": "10.0.17763",
                    "hotfixCount": 50, "lastHotfix": "KB5000001", "lastInstalledOn": "2026-11-01",
                    "pendingUpdates": 0}
        return ex

    def test_one_patch_probe_no_assets_findings_or_check_results(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            before = _tree(eng)
            calls = []
            res = remote_patch.test_windows_login(str(eng), "10.0.0.10", tier=2, executor=self._ex(calls),
                                                  creds=CREDS, resolver=lambda n: [])
            self.assertTrue(res["ok"])
            self.assertEqual((res["reach_status"], res["error_class"], res["message_key"]), ("ok", None, "cred.test.ok"))
            self.assertEqual(calls, [("10.0.0.10", "patch")])
            after = _tree(eng)
            self.assertEqual(after["assets/inventory.json"], before["assets/inventory.json"])
            for name in ("remote-patch-results.json", "software-inventory.json", "host-config.json"):
                self.assertFalse((eng / "assets" / name).exists(), name)
            self.assertFalse((eng / "findings").exists())
            self.assertFalse(any(k.startswith("evidence/check-results") for k in after))
            lines = [json.loads(l) for l in (eng / "evidence" / "credentialed" / res["run_id"] / "commands.jsonl")
                     .read_text(encoding="utf-8").splitlines() if l]
            self.assertEqual([l["command_id"] for l in lines], ["winrm.patch"])
            for data in after.values():
                self.assertNotIn(b"SECRET-PW-123", data)

    def test_refusals_contact_nothing(self):
        calls = []
        with tempfile.TemporaryDirectory() as td:
            res = remote_patch.test_windows_login(str(_mk_eng(td)), "10.0.0.10", tier=1, executor=self._ex(calls),
                                                  creds=CREDS, resolver=lambda n: [])
            self.assertEqual((res["ok"], res["refusal_code"], res["message_key"]), (False, "tier", "cred.test.refused"))
        with tempfile.TemporaryDirectory() as td:
            res = remote_patch.test_windows_login(str(_mk_eng(td, authorization=None)), "10.0.0.10", tier=2,
                                                  executor=self._ex(calls), creds=CREDS, resolver=lambda n: [])
            self.assertEqual(res["refusal_code"], "authorization")
        with tempfile.TemporaryDirectory() as td:
            res = remote_patch.test_windows_login(str(_mk_eng(td)), "192.168.50.5", tier=2,
                                                  executor=self._ex(calls), creds=CREDS, resolver=lambda n: [])
            self.assertEqual((res["refusal_code"], res["message_key"]), ("host", "cred.test.host_refused"))
        with tempfile.TemporaryDirectory() as td:
            old = dict(os.environ)
            for k in ("AXOLTEK_CRED_USER", "AXOLTEK_CRED_PASS", "AXOLTEK_CRED_DOMAIN"):
                os.environ.pop(k, None)
            try:
                res = remote_patch.test_windows_login(str(_mk_eng(td)), "10.0.0.10", tier=2,
                                                      executor=self._ex(calls), creds=None, resolver=lambda n: [])
            finally:
                os.environ.clear(); os.environ.update(old)
            self.assertEqual((res["refusal_code"], res["message_key"]), ("credentials", "cred.test.no_credentials"))
        self.assertEqual(calls, [])

    def test_failed_sign_in_reports_error_class(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk_eng(td)
            calls = []
            res = remote_patch.test_windows_login(str(eng), "10.0.0.10", tier=2,
                                                  executor=self._ex(calls, {"error": "auth_failed"}),
                                                  creds=CREDS, resolver=lambda n: [])
            self.assertEqual((res["ok"], res["reach_status"], res["error_class"], res["message_key"]),
                             (False, "auth_failed", "auth_failed", "cred.winrm.auth_failed"))
            self.assertEqual(calls, [("10.0.0.10", "patch")])
            self.assertFalse((eng / "assets" / "remote-patch-results.json").exists())
