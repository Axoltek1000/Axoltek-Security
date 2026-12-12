# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""guard/check_results: the axoltek.check-result/1 record, live append, per-run sealing into the
evidence manifest, loading (incl. distributed layouts), latest-per-check merging and verification."""
import datetime
import json
import re
import tempfile
import unittest
from pathlib import Path

from axoltek.guard import check_results as CR
from axoltek.guard.evidence import sha256_file

UTC = datetime.timezone.utc
T0 = datetime.datetime(2026, 11, 28, 3, 0, 0, tzinfo=UTC)
RUN1 = "20261128T030000Z-a1b2c3"
RUN2 = "20261129T030000Z-0f1e2d"


def _rec(check="credentialed-os-patch-age", run=RUN1, collector="winrm", result="pass", ts=T0, **kw):
    base = dict(result=result, targets_total=2, targets_ok=2, passed_asset_keys=["10.0.0.10"],
                evidence_rel_paths=["assets/remote-patch-results.json"], ts=ts)
    base.update(kw)
    return CR.make_record(check, run, collector, **base)


class RecordTests(unittest.TestCase):
    def test_new_run_id_format(self):
        rid = CR.new_run_id(T0)
        self.assertRegex(rid, r"^\d{8}T\d{6}Z-[0-9a-f]{6}$")
        self.assertTrue(rid.startswith("20261128T030000Z-"))
        self.assertNotEqual(CR.new_run_id(T0), CR.new_run_id(T0))
        local = datetime.datetime(2026, 11, 28, 16, 0, tzinfo=datetime.timezone(datetime.timedelta(hours=13)))
        self.assertTrue(CR.new_run_id(local).startswith("20261128T030000Z-"))

    def test_make_record_shape(self):
        r = _rec(note="  two\nlines  ")
        self.assertEqual(r["schema"], "axoltek.check-result/1")
        self.assertEqual(r["ts"], "2026-11-28T03:00:00Z")
        self.assertEqual(r["note"], "two lines")
        self.assertEqual(set(r), {"schema", "check_id", "run_id", "ts", "collector", "collector_version", "result",
                                  "targets_total", "targets_ok", "passed_asset_keys", "failed_asset_keys",
                                  "evidence_rel_paths", "note"})

    def test_make_record_rejects_bad_fields(self):
        bad = [
            dict(result="ok"), dict(targets_ok=3), dict(targets_total=-1, targets_ok=0),
            dict(evidence_rel_paths=["../outside.txt"]), dict(evidence_rel_paths=["C:/abs.txt"]),
        ]
        for kw in bad:
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                _rec(**kw)
        for kw in (dict(check="bad id with spaces"), dict(run="not-a-run-id"), dict(collector="bad/collector")):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                _rec(**kw)

    def test_caps(self):
        r = _rec(passed_asset_keys=[f"k{i}" for i in range(CR.KEYS_CAP + 50)], note="x" * 500)
        self.assertEqual(len(r["passed_asset_keys"]), CR.KEYS_CAP)
        self.assertEqual(len(r["note"]), CR.NOTE_MAX)


class AppendLoadSealTests(unittest.TestCase):
    def test_append_and_load(self):
        with tempfile.TemporaryDirectory() as td:
            n = CR.append_check_results(td, [_rec(), _rec(check="credentialed-pending-updates")])
            self.assertEqual(n, 2)
            got = CR.load_check_results(td)
            self.assertEqual({r["check_id"] for r in got}, {"credentialed-os-patch-age", "credentialed-pending-updates"})

    def test_append_is_all_or_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            broken = dict(_rec(), result="maybe")
            with self.assertRaises(ValueError):
                CR.append_check_results(td, [_rec(), broken])
            self.assertFalse((Path(td) / CR.LIVE_REL).exists())

    def test_convenience_append_check_result(self):
        with tempfile.TemporaryDirectory() as td:
            r = CR.append_check_result(td, "credentialed-inventory", RUN1, 3, 2, "pass",
                                       ["assets/software-inventory.json"], "winrm", "1.0.0",
                                       passed_asset_keys=["10.0.0.10", "10.0.0.11"], ts=T0)
            self.assertEqual(r["collector_version"], "1.0.0")
            self.assertEqual(CR.load_check_results(td), [r])

    def test_load_drops_invalid_lines_and_dedupes_snapshots(self):
        with tempfile.TemporaryDirectory() as td:
            CR.append_check_results(td, [_rec()])
            live = Path(td) / CR.LIVE_REL
            with open(live, "a", encoding="utf-8") as f:
                f.write("not json\n{\"schema\": \"other\"}\n\n")
            sha = CR.seal_run(td, RUN1, "winrm")
            self.assertIsNotNone(sha)
            # Distributed layout: a collector's sealed snapshot copied into a sub-folder.
            sub = Path(td) / CR.SNAPSHOT_DIR_REL / "collectors" / "c1"
            sub.mkdir(parents=True)
            other = _rec(collector="ssh", check="credentialed-inventory", run=RUN2)
            (sub / f"{RUN2}__ssh.jsonl").write_text(json.dumps(other) + "\n", encoding="utf-8")
            got = CR.load_check_results(td)
            self.assertEqual(len(got), 2)
            self.assertEqual({r["collector"] for r in got}, {"winrm", "ssh"})

    def test_seal_run_anchors_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            CR.append_check_results(td, [_rec(), _rec(run=RUN2), _rec(collector="ssh")])
            sha = CR.seal_run(td, RUN1, "winrm")
            snap = Path(td) / CR.SNAPSHOT_DIR_REL / f"{RUN1}__winrm.jsonl"
            self.assertEqual(sha256_file(snap), sha)
            lines = [json.loads(x) for x in snap.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(lines), 1)
            self.assertEqual((lines[0]["run_id"], lines[0]["collector"]), (RUN1, "winrm"))
            mf = [json.loads(x) for x in
                  (Path(td) / "evidence" / "evidence-manifest.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertEqual(mf[-1]["kind"], "check_results")
            self.assertEqual(mf[-1]["sha256"], sha)
            self.assertEqual(mf[-1]["rel_path"], f"evidence/check-results/{RUN1}__winrm.jsonl")
            self.assertIsNone(CR.seal_run(td, "20200101T000000Z-000000", "winrm"))
            with self.assertRaises(ValueError):
                CR.seal_run(td, "../x", "winrm")

    def test_seal_run_without_live_file(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(CR.seal_run(td, RUN1, "winrm"))

    def test_verify_check_results(self):
        with tempfile.TemporaryDirectory() as td:
            CR.append_check_results(td, [_rec(), _rec(run=RUN2)])
            CR.seal_run(td, RUN1, "winrm")
            self.assertEqual(CR.verify_check_results(td), {"lines": 2, "anchored": 1, "unanchored": 1})
            CR.seal_run(td, RUN2, "winrm")
            self.assertEqual(CR.verify_check_results(td), {"lines": 2, "anchored": 2, "unanchored": 0})
            # Tampering with a sealed snapshot un-anchors its lines.
            snap = Path(td) / CR.SNAPSHOT_DIR_REL / f"{RUN2}__winrm.jsonl"
            snap.write_text(snap.read_text(encoding="utf-8").replace('"pass"', '"fail"'), encoding="utf-8")
            self.assertEqual(CR.verify_check_results(td)["unanchored"], 1)


class LatestTests(unittest.TestCase):
    def test_latest_per_collector_then_worst_wins(self):
        recs = [
            _rec(collector="winrm", result="fail", ts=T0, failed_asset_keys=["10.0.0.11"], passed_asset_keys=[]),
            _rec(collector="winrm", result="pass", ts=T0 + datetime.timedelta(days=1), run=RUN2),
            _rec(collector="ssh", result="error", ts=T0, passed_asset_keys=[], targets_ok=0),
        ]
        m = CR.latest_by_check(recs)["credentialed-os-patch-age"]
        self.assertEqual(m["result"], "error")              # winrm's latest is pass; ssh says error -> error
        self.assertEqual(sorted(m["collectors"]), ["ssh", "winrm"])
        self.assertEqual(m["targets_total"], 4)
        self.assertEqual(m["run_id"], RUN2)

    def test_fail_beats_everything(self):
        order = ["n/a", "skipped", "pass", "error", "fail"]
        for i, worse in enumerate(order):
            for better in order[:i]:
                recs = [_rec(collector="a", result=better, passed_asset_keys=[], targets_ok=0),
                        _rec(collector="b", result=worse, passed_asset_keys=[], targets_ok=0)]
                self.assertEqual(CR.latest_by_check(recs)["credentialed-os-patch-age"]["result"], worse)

    def test_passed_fingerprints(self):
        from axoltek.lifecycle.store import fingerprint
        with tempfile.TemporaryDirectory() as td:
            CR.append_check_results(td, [
                _rec(collector="winrm", passed_asset_keys=["10.0.0.10", "10.0.0.12"]),
                _rec(collector="ssh", result="fail", passed_asset_keys=[], failed_asset_keys=["10.0.0.12"]),
            ])
            fps = CR.passed_fingerprints(td)
            self.assertEqual(fps, {fingerprint("credentialed-os-patch-age", "10.0.0.10")})

    def test_module_constants(self):
        self.assertEqual(CR.RESULTS, ("pass", "fail", "error", "skipped", "n/a"))
        self.assertEqual(CR.LIVE_REL, "evidence/check-results.jsonl")
        self.assertTrue(re.match(r"^evidence/", CR.SNAPSHOT_DIR_REL))


if __name__ == "__main__":
    unittest.main()
