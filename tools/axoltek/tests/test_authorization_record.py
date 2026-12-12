# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""safety/authorization: the scope.json ``authorization`` record [OD-12] - validation rules, coverage,
third-party consent, canonical hashing, anchoring and the masked summary. Synthetic data only."""
import copy
import datetime
import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path

from axoltek.i18n import CATALOG
from axoltek.safety import authorization as A

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 11, 28, 3, 0, 0, tzinfo=UTC)


def _valid():
    return {
        "schema": "axoltek.authorization/1",
        "authorizer": {"name": "A. Example", "role": "IT Manager", "organisation": "Example Ltd",
                       "contact": "it@example.invalid"},
        "authority_basis": "owner",
        "delegation_ref": None,
        "signed_document": {"ref": "RoE-TEST-014", "sha256": "0f" * 32, "date": "2026-11-20"},
        "valid_from": "2026-11-21T09:00:00+13:00",
        "valid_to": "2026-12-05T17:00:00+13:00",
        "credentialed": {
            "windows": {"hosts": ["10.0.10.5"], "cidrs": ["10.0.20.0/24"], "account_label": "svc-read",
                        "method": "winrm-https"},
            "linux": {"hosts": [], "cidrs": ["10.0.30.0/24"], "account_label": "scan", "method": "ssh-agent"},
        },
        "third_party_systems": [
            {"system": "Hosted ERP", "owner": "Vendor Example", "hosts": ["10.0.30.9"], "cidrs": [],
             "consent_ref": "VEND-CONSENT-7"},
            {"system": "Managed NAS", "owner": "MSP Example", "hosts": [], "cidrs": ["10.0.30.64/28"],
             "consent_ref": ""},
        ],
        "aup_text_version": "2026-11",
        "recorded_by": "operator-1",
        "recorded_at": "2026-11-20T15:02:11+13:00",
    }


def _keys(rec, now=NOW):
    return [k for k, _ in A.validate_record_keys(rec, now)]


class ValidationTests(unittest.TestCase):
    def test_valid_record(self):
        self.assertEqual(A.validate_record(_valid(), NOW), [])

    def test_missing_or_not_a_dict(self):
        for rec in (None, {}, [], "signed", 1):
            self.assertEqual(_keys(rec), ["cred.auth.missing"], rec)

    def test_placeholder_anywhere(self):
        for path in (("authorizer", "organisation"), ("signed_document", "ref"), ("recorded_by",)):
            rec = _valid()
            cur = rec
            for k in path[:-1]:
                cur = cur[k]
            cur[path[-1]] = "REPLACE - fill in"
            self.assertIn("cred.auth.placeholder", _keys(rec), path)
        rec = _valid()
        rec["third_party_systems"][0]["consent_ref"] = "REPLACE"
        self.assertIn("cred.auth.placeholder", _keys(rec))
        # Case-sensitive token: ordinary words containing "replace" in lower case are fine.
        rec = _valid()
        rec["signed_document"]["ref"] = "replacement-letter-2"
        self.assertEqual(_keys(rec), [])

    def test_required_fields(self):
        for f in A.RECORD_FIELDS_REQUIRED:
            rec = _valid()
            rec.pop(f)
            self.assertIn(("cred.auth.field_missing", {"field": f}), A.validate_record_keys(rec, NOW), f)

    def test_authorizer_subfields(self):
        for f in ("name", "role", "organisation"):
            rec = _valid()
            rec["authorizer"][f] = "  "
            self.assertIn(("cred.auth.field_missing", {"field": f"authorizer.{f}"}), A.validate_record_keys(rec, NOW))
        rec = _valid()
        rec["authorizer"].pop("contact")
        self.assertEqual(_keys(rec), [])   # contact is optional

    def test_basis_and_delegation(self):
        rec = _valid()
        rec["authority_basis"] = "manager"
        self.assertIn("cred.auth.basis_invalid", _keys(rec))
        rec["authority_basis"] = "delegated"
        self.assertIn("cred.auth.delegation_ref", _keys(rec))
        rec["delegation_ref"] = "   "
        self.assertIn("cred.auth.delegation_ref", _keys(rec))
        rec["delegation_ref"] = "MSA-2026-3 clause 4"
        self.assertEqual(_keys(rec), [])

    def test_signed_document(self):
        for field, bad in (("sha256", "0F" * 32), ("sha256", "abc"), ("date", "20/11/2026"), ("date", "2026-02-30")):
            rec = _valid()
            rec["signed_document"][field] = bad
            self.assertIn(("cred.auth.field_invalid", {"field": f"signed_document.{field}"}),
                          A.validate_record_keys(rec, NOW), (field, bad))
        rec = _valid()
        rec["signed_document"]["ref"] = ""
        self.assertIn(("cred.auth.field_missing", {"field": "signed_document.ref"}), A.validate_record_keys(rec, NOW))

    def test_validity(self):
        rec = _valid()
        rec["valid_from"] = "2026-11-21T09:00:00"   # zone-less
        self.assertIn(("cred.auth.field_invalid", {"field": "valid_from"}), A.validate_record_keys(rec, NOW))
        rec = _valid()
        rec["valid_to"] = rec["valid_from"]
        self.assertIn("cred.auth.validity_order", _keys(rec))
        self.assertIn("cred.auth.expired", _keys(_valid(), datetime.datetime(2026, 12, 6, tzinfo=UTC)))
        self.assertIn("cred.auth.not_yet_valid", _keys(_valid(), datetime.datetime(2026, 11, 1, tzinfo=UTC)))
        # valid_to is exclusive, valid_from inclusive
        vt = datetime.datetime.fromisoformat("2026-12-05T17:00:00+13:00")
        vf = datetime.datetime.fromisoformat("2026-11-21T09:00:00+13:00")
        self.assertIn("cred.auth.expired", _keys(_valid(), vt))
        self.assertEqual(_keys(_valid(), vf), [])

    def test_platform_lists_and_methods(self):
        rec = _valid()
        rec["credentialed"]["windows"]["hosts"] = ["10.0.10.300"]
        self.assertIn(("cred.auth.field_invalid", {"field": "credentialed.windows.hosts"}),
                      A.validate_record_keys(rec, NOW))
        rec = _valid()
        rec["credentialed"]["linux"]["cidrs"] = ["not-a-cidr"]
        self.assertIn(("cred.auth.field_invalid", {"field": "credentialed.linux.cidrs"}),
                      A.validate_record_keys(rec, NOW))
        rec = _valid()
        rec["credentialed"]["linux"]["method"] = "ssh-password"      # OD-3: no passwords for Linux
        self.assertIn("cred.auth.method_invalid", _keys(rec))
        rec = _valid()
        rec["credentialed"]["windows"]["method"] = "winrm-basic"     # OD-13: no Basic
        self.assertIn("cred.auth.method_invalid", _keys(rec))

    def test_third_parties(self):
        rec = _valid()
        rec["third_party_systems"][0].pop("owner")
        self.assertIn(("cred.auth.third_party_invalid", {"index": 1}), A.validate_record_keys(rec, NOW))
        rec = _valid()
        rec["third_party_systems"] = "none"
        self.assertIn(("cred.auth.field_invalid", {"field": "third_party_systems"}), A.validate_record_keys(rec, NOW))

    def test_problems_never_echo_values(self):
        rec = _valid()
        rec["authorizer"]["name"] = "REPLACE Secret-Looking-Value-123"
        rec["signed_document"]["sha256"] = "Secret-Looking-Value-456"
        rec["valid_from"] = "Secret-Looking-Value-789"
        for msg in A.validate_record(rec, NOW):
            self.assertNotIn("Secret-Looking-Value", msg)
        issue = A.record_issue({"authorization": rec}, "windows", NOW)
        self.assertNotIn("Secret-Looking-Value", issue)

    def test_all_keys_exist_in_catalog(self):
        src = Path(A.__file__).read_text(encoding="utf-8")
        used = set(re.findall(r'"(cred\.auth\.[a-z0-9_]+)"', src))
        self.assertTrue(used)
        for k in used:
            self.assertIn(k, CATALOG, k)


class RecordIssueTests(unittest.TestCase):
    def test_platform_coverage(self):
        scope = {"authorization": _valid()}
        self.assertIsNone(A.record_issue(scope, "windows", NOW))
        self.assertIsNone(A.record_issue(scope, "linux", NOW))
        del scope["authorization"]["credentialed"]["linux"]
        self.assertIn("linux", A.record_issue(scope, "linux", NOW))
        self.assertIsNone(A.record_issue(scope, "windows", NOW))
        self.assertIsNotNone(A.record_issue(scope, "cloud", NOW))

    def test_empty_platform_refused(self):
        scope = {"authorization": _valid()}
        scope["authorization"]["credentialed"]["linux"] = {"hosts": [], "cidrs": [], "method": "ssh-key"}
        self.assertIsNotNone(A.record_issue(scope, "linux", NOW))

    def test_missing_record(self):
        self.assertIn("No authorization record", A.record_issue({}, "windows", NOW))
        self.assertIsNotNone(A.record_issue("not a scope", "windows", NOW))


class CoverageTests(unittest.TestCase):
    def test_target_covered(self):
        rec = _valid()
        self.assertTrue(A.target_covered(rec, "windows", "10.0.10.5"))
        self.assertTrue(A.target_covered(rec, "windows", "10.0.20.77"))
        self.assertFalse(A.target_covered(rec, "windows", "10.0.30.5"))   # linux range only
        self.assertTrue(A.target_covered(rec, "linux", "10.0.30.5"))
        self.assertFalse(A.target_covered(rec, "linux", "10.0.10.5"))
        self.assertFalse(A.target_covered(rec, "windows", "not-an-ip"))
        self.assertFalse(A.target_covered({}, "windows", "10.0.10.5"))
        self.assertFalse(A.target_covered(None, "windows", "10.0.10.5"))

    def test_third_party_refusal(self):
        rec = _valid()
        self.assertIsNone(A.third_party_refusal(rec, "10.0.30.9"))        # consent recorded
        self.assertIsNotNone(A.third_party_refusal(rec, "10.0.30.70"))    # inside the un-consented /28
        self.assertIsNone(A.third_party_refusal(rec, "10.0.30.5"))        # not a third-party system


class HashAndAnchorTests(unittest.TestCase):
    def test_canonical_hash_is_key_order_independent(self):
        rec = _valid()
        shuffled = json.loads(json.dumps(rec, sort_keys=False))
        reordered = dict(reversed(list(shuffled.items())))
        self.assertEqual(A.record_sha256(rec), A.record_sha256(reordered))
        self.assertEqual(A.record_sha256(rec), hashlib.sha256(A.canonical_record_bytes(rec)).hexdigest())
        changed = copy.deepcopy(rec)
        changed["valid_to"] = "2026-12-05T17:00:01+13:00"
        self.assertNotEqual(A.record_sha256(rec), A.record_sha256(changed))

    def test_canonical_bytes_format(self):
        b = A.canonical_record_bytes({"b": 1, "a": "é"})
        self.assertEqual(b, '{"a":"é","b":1}'.encode("utf-8"))

    def test_anchor_record(self):
        with tempfile.TemporaryDirectory() as td:
            rec = _valid()
            digest = A.anchor_record(td, rec, "20261128T030000Z-a1b2c3")
            p = Path(td) / "evidence" / "credentialed" / "20261128T030000Z-a1b2c3" / "authorization-record.json"
            self.assertEqual(p.read_bytes(), A.canonical_record_bytes(rec))
            self.assertEqual(digest, A.record_sha256(rec))
            line = json.loads((Path(td) / "evidence" / "evidence-manifest.jsonl").read_text(encoding="utf-8"))
            self.assertEqual(line["kind"], "authorization_record")
            self.assertEqual(line["rel_path"],
                             "evidence/credentialed/20261128T030000Z-a1b2c3/authorization-record.json")
            self.assertEqual(line["sha256"], digest)

    def test_anchor_rejects_bad_run_id(self):
        with tempfile.TemporaryDirectory() as td:
            for bad in ("../../x", "a/b", "a\\b", "", "..", None):
                with self.assertRaises(ValueError):
                    A.anchor_record(td, _valid(), bad)
            self.assertFalse((Path(td) / "evidence").exists())


class PresetShapeTests(unittest.TestCase):
    """Shipped Tier-2/3 scope presets and the runner's scope.example.json carry the record SHAPE with
    REPLACE placeholders: inert (refused) as shipped, valid once a human fills in every placeholder."""

    REPO = Path(__file__).resolve().parents[3]

    def _files(self):
        files = sorted((self.REPO / "scopes").glob("tier2-*.scope.json")) + \
            sorted((self.REPO / "scopes").glob("tier3-*.scope.json")) + [self.REPO / "tools/runner/scope.example.json"]
        self.assertGreaterEqual(len(files), 7)
        return files

    def test_presets_refused_as_shipped(self):
        for p in self._files():
            scope = json.loads(p.read_text(encoding="utf-8-sig"))
            self.assertIn("authorization", scope, p.name)
            for plat in ("windows", "linux"):
                issue = A.record_issue(scope, plat, NOW)
                self.assertIsNotNone(issue, p.name)
                self.assertIn("REPLACE", issue)

    def test_filled_preset_shape_validates(self):
        filled_values = {
            ("authorizer", "name"): "A. Example", ("authorizer", "role"): "IT Manager",
            ("authorizer", "organisation"): "Example Ltd", ("authority_basis",): "owner",
            ("signed_document", "ref"): "RoE-1", ("signed_document", "sha256"): "ab" * 32,
            ("signed_document", "date"): "2026-11-20", ("valid_from",): "2026-11-21T09:00:00+13:00",
            ("valid_to",): "2026-12-05T17:00:00+13:00", ("aup_text_version",): "2026-11",
            ("recorded_by",): "operator-1", ("recorded_at",): "2026-11-20T15:00:00+13:00",
            ("credentialed", "windows", "account_label"): "svc-read",
            ("credentialed", "windows", "method"): "winrm-https",
            ("credentialed", "linux", "account_label"): "scan", ("credentialed", "linux", "method"): "ssh-agent",
        }
        for p in self._files():
            rec = json.loads(p.read_text(encoding="utf-8-sig"))["authorization"]
            for path, v in filled_values.items():
                cur = rec
                for k in path[:-1]:
                    cur = cur[k]
                cur[path[-1]] = v
            rec["credentialed"]["windows"]["cidrs"] = ["10.0.20.0/24"]
            rec["credentialed"]["linux"]["cidrs"] = ["10.0.30.0/24"]
            self.assertEqual(A.validate_record(rec, NOW), [], p.name)
            self.assertIsNone(A.record_issue({"authorization": rec}, "linux", NOW), p.name)


class SummaryTests(unittest.TestCase):
    def test_summary_masks_personal_data(self):
        s = A.record_summary(_valid())
        dumped = json.dumps(s)
        self.assertNotIn("A. Example", dumped)
        self.assertNotIn("example.invalid", dumped)
        self.assertEqual(s["authorizer"], {"role": "IT Manager", "organisation": "Example Ltd"})
        self.assertEqual(s["platforms"]["windows"], {"hosts": 1, "cidrs": 1, "method": "winrm-https"})
        self.assertEqual(s["third_party_systems"], 2)
        self.assertEqual(s["sha256"], A.record_sha256(_valid()))

    def test_summary_unmasked_shows_name_never_contact(self):
        s = A.record_summary(_valid(), mask=False)
        self.assertEqual(s["authorizer"]["name"], "A. Example")
        self.assertNotIn("example.invalid", json.dumps(s))

    def test_summary_absent(self):
        self.assertEqual(A.record_summary(None), {"present": False})


if __name__ == "__main__":
    unittest.main()
