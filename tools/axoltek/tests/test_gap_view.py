# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""governance/gap_view: per-framework gap view status rules and honesty rules
(docs/CREDENTIALED-DEPTH-DESIGN.md 2.21, 3.13, section 7) and the report-model wiring.

Synthetic catalogues + check map live in tests/fixtures/compliance/gap_view/; no network, no hosts.
"""
import datetime
import json
import re
import tempfile
import unittest
from pathlib import Path

from axoltek.governance import crosswalk as X
from axoltek.governance import gap_view as GV
from axoltek.guard import check_results as CR

FIX = Path(__file__).resolve().parent / "fixtures" / "compliance" / "gap_view"
UTC = datetime.timezone.utc
T0 = datetime.datetime(2026, 11, 28, 3, 0, 0, tzinfo=UTC)
RUN1 = "20261128T030000Z-a1b2c3"
RUN2 = "20261128T040000Z-0f1e2d"
CDE_IP = "10.0.40.10"
OTHER_IP = "10.0.50.5"
SCOPE = {"inScopeHosts": [CDE_IP, OTHER_IP], "inScopeCidrs": ["10.0.40.0/24", "10.0.50.0/24"],
         "reporting": {"frameworks": ["PCI-DSS-4.0.1"], "cde": {"hosts": [CDE_IP]}}}

# Contract 7.2: never in gap-view output or CATALOG strings (negated disclaimers aside).
FORBIDDEN = [r"\bmet\b", r"compliant", r"certified", r"certificate", r"attestation", r"SOC 2 report",
             r"ASV scan", r"\bSoA\b", r"tamper-proof", r"forensically sound", r"court-admissible"]


def _cats():
    return X.load_catalogues(FIX / "controls")


def _cmap():
    return X.load_check_map(FIX / "check-control-map.json")


def _rec(check, result, run=RUN1, collector="unit", passed=(), failed=(), evidence=(), ts=T0):
    return CR.make_record(check, run, collector, result=result, targets_total=2, targets_ok=2,
                          passed_asset_keys=list(passed), failed_asset_keys=list(failed),
                          evidence_rel_paths=list(evidence), ts=ts)


def _finding(fid, check_id, sev="High", asset_key=OTHER_IP, **kw):
    f = {"id": fid, "title": "t", "check_id": check_id, "asset_key": asset_key,
         "severity_normalized": sev}
    f.update(kw)
    return f


def _view(findings=(), results=(), framework="TEST-FW", cde=None, evidence_index=None):
    model = {"findings": list(findings)}
    return GV.build_gap_view(model, framework, catalogues=_cats(), check_map=_cmap(),
                             check_results=list(results), evidence_index=evidence_index, cde=cde)


def _rows(view):
    return {r["control_id"]: r for r in view["rows"]}


class StatusRuleTests(unittest.TestCase):
    def test_no_check_results_means_coverage_unknown_never_no_gap(self):
        v = _view()
        rows = _rows(v)
        self.assertEqual(rows["T.1"]["status"], "coverage_unknown")
        self.assertEqual(rows["T.2"]["status"], "coverage_unknown")
        self.assertEqual(rows["T.5"]["status"], "not_assessed")       # no direct mapping at all
        self.assertFalse(v["check_results_present"])
        self.assertIn("gap.caveat_no_check_results", v["caveat_keys"])
        self.assertNotIn("no_gap_observed", {r["status"] for r in v["rows"]})
        self.assertEqual(rows["T.1"]["status_key"], "gap.status_coverage_unknown")

    def test_not_assessable_never_becomes_gap_or_no_gap(self):
        # T.3 is assessable "no" yet (synthetically) mapped directly to chk-scan.
        for results, findings in (([_rec("chk-scan", "fail")], [_finding("F-1", "chk-scan")]),
                                  ([_rec("chk-scan", "pass")], []), ([], [])):
            row = _rows(_view(findings, results))["T.3"]
            self.assertEqual(row["status"], "not_assessable")
            self.assertEqual(row["related"], [])
            self.assertEqual(row["finding_ids"], [])
            self.assertIsNone(row["max_severity"])
            self.assertEqual(row["related_finding_ids"], [f["id"] for f in findings])

    def test_finding_maps_directly_to_gap_observed(self):
        rows = _rows(_view([_finding("F-2", "chk-scan", sev="Medium"), _finding("F-1", "chk-scan", sev="Critical")]))
        self.assertEqual(rows["T.1"]["status"], "gap_observed")
        self.assertEqual(rows["T.1"]["finding_ids"], ["F-1", "F-2"])
        self.assertEqual(rows["T.1"]["max_severity"], "Critical")
        self.assertIn("chk-scan", rows["T.1"]["direct_check_ids"])

    def test_fail_result_is_gap(self):
        self.assertEqual(_rows(_view(results=[_rec("chk-scan", "fail")]))["T.1"]["status"], "gap_observed")

    def test_pass_on_scan_control_is_no_gap_observed(self):
        rows = _rows(_view(results=[_rec("chk-scan", "pass"), _rec("chk-scan-2", "pass")]))
        self.assertEqual(rows["T.1"]["status"], "no_gap_observed")
        self.assertEqual(rows["T.1"]["status_key"], "gap.status_no_gap_observed")
        self.assertEqual(rows["T.10"]["status"], "no_gap_observed")

    def test_pass_with_error_on_scan_control_is_not_assessed(self):
        rows = _rows(_view(results=[_rec("chk-scan", "pass"), _rec("chk-scan-2", "error")]))
        self.assertEqual(rows["T.1"]["status"], "not_assessed")

    def test_pass_on_partial_control_is_partial_evidence(self):
        rows = _rows(_view(results=[_rec("chk-partial", "pass")]))
        self.assertEqual(rows["T.2"]["status"], "partial_evidence")

    def test_only_skipped_or_na_is_not_assessed(self):
        for res in ("skipped", "n/a", "error"):
            rows = _rows(_view(results=[_rec("chk-partial", res)]))
            self.assertEqual(rows["T.2"]["status"], "not_assessed", res)

    def test_latest_result_wins(self):
        rows = _rows(_view(results=[_rec("chk-scan", "fail", run=RUN1, ts=T0),
                                    _rec("chk-scan", "pass", run=RUN2, ts=T0 + datetime.timedelta(hours=1))]))
        self.assertEqual(rows["T.1"]["status"], "no_gap_observed")

    def test_closed_and_not_evaluated_findings_are_not_gaps(self):
        rows = _rows(_view([_finding("F-1", "chk-scan", lifecycle_state="false_positive"),
                            _finding("F-2", "chk-scan", lifecycle_state="retest_passed"),
                            _finding("F-3-NOT-EVALUATED", "chk-scan"),
                            _finding("F-4", "chk-scan", evidence_only="true")]))
        self.assertEqual(rows["T.1"]["status"], "coverage_unknown")
        self.assertEqual(rows["T.1"]["finding_ids"], [])

    def test_glob_and_override_precedence(self):
        rows = _rows(_view([_finding("F-1", "AXH-001")]))
        self.assertEqual(rows["T.6"]["status"], "gap_observed")
        self.assertNotEqual(rows["T.7"]["status"], "gap_observed")
        rows = _rows(_view([_finding("F-2", "AXH-002")]))
        self.assertEqual(rows["T.7"]["status"], "gap_observed")
        self.assertNotEqual(rows["T.6"]["status"], "gap_observed")

    def test_deprecated_hidden_and_ref_verify_flagged(self):
        rows = _rows(_view())
        self.assertNotIn("T.8", rows)
        self.assertEqual(rows["T.9"]["ref_note_key"], "gap.ref_to_verify")
        self.assertIsNone(rows["T.1"]["ref_note_key"])

    def test_unmapped_findings_listed(self):
        v = _view([_finding("F-9", "no-such-check"), {"id": "F-8", "title": "x"}, _finding("F-1", "chk-scan")])
        self.assertEqual(v["unmapped_finding_ids"], ["F-8", "F-9"])


class HonestyTests(unittest.TestCase):
    def test_hub_inherited_evidence_never_changes_status(self):
        base = _rows(_view())["T.5"]
        rows = _rows(_view([_finding("F-1", "chk-hub")], [_rec("chk-hub", "fail")]))
        self.assertEqual(rows["T.5"]["status"], base["status"])
        self.assertEqual(rows["T.5"]["status"], "not_assessed")
        rel = rows["T.5"]["related"]
        self.assertEqual([r["check_id"] for r in rel], ["chk-hub"])
        self.assertEqual(rel[0]["via_hub"], ["PR.PS-01"])
        self.assertEqual(rel[0]["basis"], "inherited")
        self.assertEqual(rel[0]["label_key"], "gap.related_via_hub")
        self.assertEqual(rows["T.5"]["finding_ids"], [])

    def test_no_hub_inheritance_when_catalogue_disallows(self):
        v = _view([_finding("F-1", "chk-hub")], [_rec("chk-hub", "fail")], framework="PCI-DSS-4.0.1")
        self.assertTrue(all(r["related"] == [] for r in v["rows"]))

    def test_supporting_mapping_never_sets_status(self):
        rows = _rows(_view(results=[_rec("chk-scan", "fail")]))
        self.assertIn(rows["T.4"]["status"], ("not_assessed",))
        self.assertEqual(rows["T.4"]["supporting_check_ids"], ["chk-scan"])
        # assurance: "supporting" demotes the whole controls block.
        rows = _rows(_view([_finding("F-1", "chk-supporting-only")], [_rec("chk-supporting-only", "fail")]))
        self.assertEqual(rows["T.1"]["status"], "coverage_unknown")
        self.assertIn("chk-supporting-only", rows["T.1"]["supporting_check_ids"])

    def test_technical_coverage_pct(self):
        # Assessable scan/partial rows in TEST-FW (T.8 hidden): T.1 T.2 T.4 T.5 T.6 T.7 T.9 T.10 = 8.
        v = _view(results=[_rec("chk-scan", "pass"), _rec("chk-partial", "pass")])
        tested = sum(1 for r in v["rows"] if r["status"] in ("gap_observed", "partial_evidence", "no_gap_observed"))
        self.assertEqual(tested, 3)   # T.1, T.2, T.9; T.10 needs chk-scan-2 -> coverage_unknown
        self.assertEqual(v["summary"]["technical_coverage_pct"], 38)   # 3 / 8
        self.assertEqual(v["summary"]["technical_coverage_label_key"], "gap.coverage_label")
        self.assertEqual(sum(v["summary"][s] for s in GV.STATUSES), len(v["rows"]))

    def test_coverage_pct_null_without_assessable_rows(self):
        cats = {"ONLY-ORG": {"title": "x", "version": "1", "attribution": "", "verify_items": [],
                             "allow_hub_inheritance": True, "aliases": {},
                             "controls": {"O.1": {"id": "O.1", "title": "Org", "assessable": "no", "hub_refs": []}}}}
        v = GV.build_gap_view({}, "ONLY-ORG", catalogues=cats, check_map=_cmap(), check_results=[])
        self.assertIsNone(v["summary"]["technical_coverage_pct"])
        self.assertEqual(v["summary"]["not_assessable"], 1)

    def test_labels_attribution_and_pci_caveats(self):
        v = _view(framework="PCI-DSS-4.0.1")
        self.assertEqual(v["schema"], "axoltek.gap-view/1")
        self.assertEqual(v["label"], X.ALIGNMENT_LABEL)
        self.assertTrue(v["attribution"])
        for k in ("gap.caveat_not_audit", "gap.caveat_pci_not_asv", "gap.caveat_pci_not_qsa"):
            self.assertIn(k, v["caveat_keys"])
        self.assertNotIn("gap.caveat_pci_not_asv", _view()["caveat_keys"])

    def test_unknown_framework_is_unavailable_not_a_crash(self):
        v = _view(framework="NOPE")
        self.assertFalse(v["available"])
        self.assertEqual(v["rows"], [])
        self.assertIn("gap.framework_unavailable", v["caveat_keys"])

    def test_no_overclaim_words_in_output_or_catalog(self):
        from axoltek.i18n import CATALOG
        views = [_view([_finding("F-1", "chk-scan")], [_rec("chk-partial", "pass")]),
                 _view(framework="PCI-DSS-4.0.1", cde=GV.resolve_cde(SCOPE))]
        blob = json.dumps(views).replace(X.ALIGNMENT_LABEL, "")
        texts = [blob] + [v for k, v in CATALOG.items() if k.startswith("gap.") and k != "gap.alignment_label"]
        for text in texts:
            for pat in FORBIDDEN:
                self.assertIsNone(re.search(pat, text, flags=re.IGNORECASE if pat != r"\bSoA\b" else 0),
                                  f"{pat!r} in {text[:120]!r}")

    def test_every_status_key_is_in_catalog(self):
        from axoltek.i18n import CATALOG
        for key in list(GV.STATUS_KEYS.values()) + [GV.COVERAGE_LABEL_KEY, GV.REF_VERIFY_KEY, GV.RELATED_LABEL_KEY,
                                                    "gap.caveat_not_audit", "gap.caveat_pci_not_asv",
                                                    "gap.caveat_pci_not_qsa", "gap.caveat_no_check_results",
                                                    "gap.caveat_cde_none", "gap.framework_unavailable",
                                                    "gap.caveat_check_results_unreadable",
                                                    "gap.alignment_label"]:
            self.assertIn(key, CATALOG)


class CdeTests(unittest.TestCase):
    def test_no_cde_host_means_out_of_cde_scope(self):
        v = _view([_finding("F-1", "chk-scan", asset_key=CDE_IP)], framework="PCI-DSS-4.0.1")
        rows = _rows(v)
        self.assertEqual(rows["P.1"]["status"], "out_of_cde_scope")
        self.assertEqual(rows["P.2"]["status"], "gap_observed")
        self.assertIn("gap.caveat_cde_none", v["caveat_keys"])
        self.assertEqual(v["summary"]["technical_coverage_pct"], 100)   # P.1 excluded from the denominator

    def test_only_findings_on_cde_hosts_count(self):
        cde = GV.resolve_cde(SCOPE)
        self.assertTrue(cde["present"])
        rows = _rows(_view([_finding("F-1", "chk-scan", asset_key=f"{OTHER_IP}:CVE-2026-0001")],
                           framework="PCI-DSS-4.0.1", cde=cde))
        self.assertEqual(rows["P.1"]["status"], "coverage_unknown")
        self.assertEqual(rows["P.2"]["status"], "gap_observed")
        rows = _rows(_view([_finding("F-2", "chk-scan", asset_key=f"{CDE_IP}:CVE-2026-0001")],
                           framework="PCI-DSS-4.0.1", cde=cde))
        self.assertEqual(rows["P.1"]["status"], "gap_observed")
        self.assertEqual(rows["P.1"]["finding_ids"], ["F-2"])

    def test_only_results_on_cde_hosts_count(self):
        cde = GV.resolve_cde(SCOPE)
        rows = _rows(_view(results=[_rec("chk-scan", "pass", passed=[OTHER_IP])], framework="PCI-DSS-4.0.1", cde=cde))
        self.assertEqual(rows["P.1"]["status"], "not_assessed")
        self.assertEqual(rows["P.2"]["status"], "no_gap_observed")
        rows = _rows(_view(results=[_rec("chk-scan", "pass", passed=[CDE_IP, OTHER_IP])],
                           framework="PCI-DSS-4.0.1", cde=cde))
        self.assertEqual(rows["P.1"]["status"], "no_gap_observed")
        rows = _rows(_view(results=[_rec("chk-scan", "fail", failed=[OTHER_IP])], framework="PCI-DSS-4.0.1", cde=cde))
        self.assertEqual(rows["P.1"]["status"], "not_assessed")
        self.assertEqual(rows["P.2"]["status"], "gap_observed")

    def test_merged_fail_off_cde_with_cde_pass_reads_from_cde_keys(self):
        # latest_by_check merges collectors (worst wins): the record says "fail", but only the
        # non-CDE host failed and the CDE host passed. The CDE row reads the CDE host only.
        cde = GV.resolve_cde(SCOPE)
        rows = _rows(_view(results=[_rec("chk-scan", "fail", passed=[CDE_IP], failed=[OTHER_IP])],
                           framework="PCI-DSS-4.0.1", cde=cde))
        self.assertEqual(rows["P.1"]["status"], "no_gap_observed")
        self.assertEqual(rows["P.1"]["check_results"][0]["result"], "fail")
        self.assertEqual(rows["P.1"]["check_results"][0]["cde_result"], "pass")
        self.assertEqual(rows["P.2"]["status"], "gap_observed")
        self.assertNotIn("cde_result", rows["P.2"]["check_results"][0])
        # Two collectors merged the same way.
        rows = _rows(_view(results=[_rec("chk-scan", "pass", collector="a", passed=[CDE_IP]),
                                    _rec("chk-scan", "fail", collector="b", failed=[OTHER_IP])],
                           framework="PCI-DSS-4.0.1", cde=cde))
        self.assertEqual(rows["P.1"]["status"], "no_gap_observed")
        self.assertEqual(rows["P.2"]["status"], "gap_observed")
        # A fail on the CDE host is a gap even when the overall record is otherwise mixed.
        rows = _rows(_view(results=[_rec("chk-scan", "fail", passed=[OTHER_IP], failed=[CDE_IP])],
                           framework="PCI-DSS-4.0.1", cde=cde))
        self.assertEqual(rows["P.1"]["status"], "gap_observed")
        self.assertEqual(rows["P.1"]["check_results"][0]["cde_result"], "fail")

    def test_cde_host_must_be_in_scope(self):
        scope = {"inScopeHosts": [OTHER_IP], "reporting": {"cde": {"hosts": ["10.9.9.9"], "cidrs": ["10.8.0.0/16"]}}}
        self.assertFalse(GV.resolve_cde(scope)["present"])
        scope["reporting"]["cde"]["cidrs"] = ["10.0.50.0/28"]
        self.assertTrue(GV.resolve_cde(scope)["present"])

    def test_legacy_tagged_inscope_host_object_is_read(self):
        scope = {"inScopeHosts": [{"host": CDE_IP, "tags": ["cde"]}, OTHER_IP]}
        cde = GV.resolve_cde(scope)
        self.assertTrue(cde["present"])
        self.assertEqual(cde["hosts"], [CDE_IP])
        self.assertEqual(GV.resolve_cde({"inScopeHosts": [CDE_IP]})["present"], False)


class EvidenceTests(unittest.TestCase):
    def test_evidence_verification_counted(self):
        idx = {"assets/host-vuln-status.json": {"sha256": "a" * 64, "verification": "VERIFIED"},
               "assets/host-config.json": {"sha256": "b" * 64, "verification": "TAMPERED"}}
        rows = _rows(_view([_finding("F-1", "chk-scan", evidence="see assets/host-config.json sha256:" + "b" * 64)],
                           [_rec("chk-scan", "fail", evidence=["assets/host-vuln-status.json", "assets/other.json"])],
                           evidence_index=idx))
        ev = {e["rel_path"]: e for e in rows["T.1"]["evidence"]}
        self.assertEqual(ev["assets/host-vuln-status.json"]["verification"], "VERIFIED")
        self.assertEqual(ev["assets/host-config.json"]["verification"], "TAMPERED")
        self.assertEqual(ev["assets/other.json"]["verification"], "NOT_IN_MANIFEST")
        self.assertEqual(rows["T.1"]["evidence_present"], 1)
        self.assertEqual(rows["T.1"]["check_results"][0]["result"], "fail")

    def test_evidence_index_from_real_manifest(self):
        import hashlib
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td)
            (eng / "assets").mkdir()
            (eng / "evidence").mkdir()
            data = b'{"synthetic": "fixture"}\n'
            (eng / "assets" / "host-vuln-status.json").write_bytes(data)
            lines = [{"rel_path": "assets\\host-vuln-status.json", "sha256": hashlib.sha256(data).hexdigest()},
                     {"rel_path": "../x", "sha256": "c" * 64},
                     {"rel_path": "assets/missing.json", "sha256": "d" * 64}]
            (eng / "evidence" / "evidence-manifest.jsonl").write_text(
                "".join(json.dumps(x) + "\n" for x in lines), encoding="utf-8")
            idx = GV.evidence_index_from_manifest(eng)
            self.assertEqual(idx["assets/host-vuln-status.json"]["verification"], "VERIFIED")
            self.assertEqual(idx["assets/host-vuln-status.json"]["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(idx["../x"]["verification"], "REJECTED")
            self.assertEqual(idx["assets/missing.json"]["verification"], "MISSING")
            self.assertEqual(GV.evidence_index_from_manifest(Path(td) / "nope"), {})


class SelectionTests(unittest.TestCase):
    AVAIL = ["ISO-27001-2022", "PCI-DSS-4.0.1", "NIST-CSF-2.0"]

    def test_cli_beats_scope_and_unknown_keys_dropped(self):
        scope = {"reporting": {"frameworks": ["ISO-27001-2022", "../../etc/passwd", "NOPE"]}}
        self.assertEqual(GV.selected_frameworks(scope, available=self.AVAIL), ["ISO-27001-2022"])
        self.assertEqual(GV.selected_frameworks(scope, cli=["PCI-DSS-4.0.1"], available=self.AVAIL), ["PCI-DSS-4.0.1"])
        self.assertEqual(GV.selected_frameworks(scope, cli="PCI-DSS-4.0.1,NIST-CSF-2.0", available=self.AVAIL),
                         ["PCI-DSS-4.0.1", "NIST-CSF-2.0"])
        self.assertEqual(GV.selected_frameworks({}, available=self.AVAIL), [])

    def test_dropped_keys_are_sanitised_and_capped_on_stderr(self):
        import contextlib
        import io
        err = io.StringIO()
        keys = ["\x1b[31mEVIL\x1b[0m", "line\n[report] fake"] + [f"K{i:02d}" for i in range(30)]
        with contextlib.redirect_stderr(err):
            GV.selected_frameworks({}, cli=keys, available=self.AVAIL)
        out = err.getvalue()
        self.assertNotIn("\x1b", out)
        self.assertEqual(out.count("\n"), 1)
        self.assertIn("??31mEVIL??0m", out)
        self.assertIn("(+12 more)", out)

    def test_resolve_frameworks_order(self):
        self.assertEqual(GV.resolve_frameworks({}, available=self.AVAIL), ([], "none"))
        self.assertEqual(GV.resolve_frameworks({}, org_profile_id="home", available=self.AVAIL),
                         (["NIST-CSF-2.0"], "org_profile"))
        # An explicit empty list in scope means "no gap views", even with an org profile.
        self.assertEqual(GV.resolve_frameworks({"reporting": {"frameworks": []}}, org_profile_id="home",
                                               available=self.AVAIL), ([], "scope"))
        self.assertEqual(GV.resolve_frameworks({"reporting": {"frameworks": ["ISO-27001-2022"]}},
                                               cli=["PCI-DSS-4.0.1"], available=self.AVAIL), (["PCI-DSS-4.0.1"], "cli"))
        self.assertEqual(GV.profile_frameworks("no-such-profile", available=self.AVAIL), [])

    def test_read_org_profile_id(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(GV.read_org_profile_id(td))
            (Path(td) / "org-profile.json").write_text(json.dumps({"profile": "smb"}), encoding="utf-8")
            self.assertEqual(GV.read_org_profile_id(td), "smb")
            (Path(td) / "org-profile.json").write_text(json.dumps({"profile": "../x"}), encoding="utf-8")
            self.assertIsNone(GV.read_org_profile_id(td))

    def test_list_frameworks(self):
        out = GV.list_frameworks(FIX / "controls")
        self.assertEqual([f["key"] for f in out], ["PCI-DSS-4.0.1", "NIST-CSF-2.0"])
        self.assertEqual(out[0]["counts"], {"total": 2, "scan": 2, "partial": 0, "no": 0})


class ShippedDataTests(unittest.TestCase):
    """Smoke test against the shipped catalogues and check map (no engagement data)."""

    def test_every_offered_framework_builds(self):
        cats = X.load_catalogues()
        findings = [_finding("F-1", "cve-on-host", asset_key=f"{OTHER_IP}:CVE-2026-0001")]
        views = GV.build_gap_views({"findings": findings}, [k for k in GV.GAP_VIEW_FRAMEWORKS if k in cats],
                                   catalogues=cats, check_results=[])
        self.assertTrue(views)
        for v in views:
            for r in v["rows"]:
                self.assertIn(r["status"], GV.STATUSES)
                if r["assessable"] == "no":
                    self.assertEqual(r["status"], "not_assessable")
                    self.assertEqual(r["related"], [])
                self.assertNotEqual(r["status"], "no_gap_observed")   # no check results recorded


class ModelWiringTests(unittest.TestCase):
    def test_attach_gap_views_reads_scope_and_check_results(self):
        from axoltek.report.model import attach_gap_views
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td)
            CR.append_check_results(eng, [_rec("cve-on-host", "pass", passed=[OTHER_IP],
                                               evidence=["assets/host-vuln-status.json"])])
            scope = {"inScopeHosts": [OTHER_IP], "reporting": {"frameworks": ["ISO-27001-2022", "BOGUS"]}}
            model = {"findings": []}
            attach_gap_views(model, eng, scope)
            self.assertEqual(model["selected_frameworks"], ["ISO-27001-2022"])
            self.assertEqual(model["frameworks_selected"], ["ISO-27001-2022"])
            self.assertEqual(model["frameworks_selected_source"], "scope")
            self.assertEqual(len(model["check_results"]), 1)
            self.assertEqual(len(model["gap_views"]), 1)
            gv = model["gap_views"][0]
            self.assertEqual(gv["framework"], "ISO-27001-2022")
            self.assertTrue(gv["check_results_present"])
            self.assertNotIn("section_errors", model)

    def test_attach_gap_views_defaults_to_org_profile_and_cli_override(self):
        from axoltek.report.model import attach_gap_views
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td)
            (eng / "org-profile.json").write_text(json.dumps({"profile": "home"}), encoding="utf-8")
            model = {"findings": []}
            attach_gap_views(model, eng, {})
            self.assertEqual(model["selected_frameworks"], ["NIST-CSF-2.0"])
            self.assertEqual(model["frameworks_selected_source"], "org_profile")
            self.assertEqual(model["check_results"], [])
            self.assertFalse(model["gap_views"][0]["check_results_present"])
            model = {"findings": []}
            attach_gap_views(model, eng, {}, frameworks=["PCI-DSS-4.0.1"])
            self.assertEqual(model["selected_frameworks"], ["PCI-DSS-4.0.1"])
            self.assertIn("gap.caveat_cde_none", model["gap_views"][0]["caveat_keys"])

    def test_synthetic_check_results_dropped_outside_demo_mode(self):
        from axoltek.report.model import attach_gap_views
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td)
            real = _rec("cve-on-host", "pass", passed=[OTHER_IP])
            fake = dict(_rec("cve-on-host", "fail", run=RUN2, failed=[OTHER_IP]), synthetic=True)
            CR.append_check_results(eng, [real, fake])
            model = {"findings": []}
            attach_gap_views(model, eng, {}, frameworks=["ISO-27001-2022"])
            self.assertEqual([r["run_id"] for r in model["check_results"]], [RUN1])
            model = {"findings": []}
            attach_gap_views(model, eng, {}, frameworks=["ISO-27001-2022"], demo_mode=True)
            self.assertEqual(sorted(r["run_id"] for r in model["check_results"]), [RUN1, RUN2])

    def test_unreadable_check_results_get_distinct_caveat(self):
        from unittest import mock
        from axoltek.report.model import attach_gap_views

        def boom(_eng):
            raise OSError("synthetic read failure")
        with tempfile.TemporaryDirectory() as td, \
                mock.patch("axoltek.guard.check_results.load_check_results", boom):
            model = {"findings": []}
            attach_gap_views(model, td, {}, frameworks=["ISO-27001-2022"])
            gv = model["gap_views"][0]
            self.assertIn("gap.caveat_check_results_unreadable", gv["caveat_keys"])
            self.assertNotIn("gap.caveat_no_check_results", gv["caveat_keys"])
            self.assertTrue(any(e.startswith("check_results:") for e in model["section_errors"]))

    def test_build_report_model_passes_cli_frameworks(self):
        from axoltek.report.model import build_report_model
        with tempfile.TemporaryDirectory() as td:
            m = build_report_model(td, persist_lifecycle=False, frameworks=["ISO-27001-2022"])
            self.assertEqual(m["gap_views"][0]["framework"], "ISO-27001-2022")
            self.assertEqual(m["frameworks_selected_source"], "cli")
            self.assertEqual(m["selected_frameworks"], ["ISO-27001-2022"])

    def test_no_frameworks_no_views(self):
        from axoltek.report.model import attach_gap_views
        with tempfile.TemporaryDirectory() as td:
            model = {"findings": []}
            attach_gap_views(model, td, {})
            self.assertEqual(model["gap_views"], [])
            self.assertEqual(model["frameworks_selected_source"], "none")


if __name__ == "__main__":
    unittest.main()
