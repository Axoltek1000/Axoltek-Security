# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Auditor evidence pack v2 (``axoltek.auditor-pack/2``; contract docs/CREDENTIALED-DEPTH-DESIGN.md 2.23, 3.14).

Covers the layout, manifest + optional Ed25519 signature, deterministic zip, CSV formula escaping and BOM,
masking rules (raw manifest omitted when masked, masked evidence names), evidence copies, path safety,
framework / language options, the CLI, and the honesty wording ("tamper-evident" only). All engagements are
synthetic and built in a temporary folder; nothing touches the network or a real host.
"""

import csv
import hashlib
import io
import json
import re
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from axoltek.i18n import CATALOG, translator
from axoltek.legal import LEGAL_ATTRIBUTION
from axoltek.report import auditor_pack as AP
from axoltek.report.auditor_pack import (
    MANIFEST_NAME,
    PACK_SCHEMA,
    SIGNATURE_NAME,
    build_auditor_pack,
    build_auditor_pack_zip,
    csv_safe,
    verify_pack,
)

FIXED_NOW = datetime(2026, 11, 28, 1, 2, 3, tzinfo=timezone.utc)
HOSTNAME = "synthhost-alpha"            # synthetic; must be masked in masked mode
ACCOUNT = "svc_synthetic_backup"        # synthetic; must be masked in masked mode
AUTH_NAME = "Test Authoriser Person"    # synthetic; never in a masked pack
AUTH_CONTACT = "it-contact@example.invalid"
FORBIDDEN = re.compile(r"tamper-proof|forensically sound|court-admissible", re.IGNORECASE)
CLAIMS = re.compile(r"\b(compliant|certified)\b", re.IGNORECASE)

REQUIRED = [
    "README.md", "README.html", MANIFEST_NAME,
    "01-scope-and-authorization/authorization-record.json",
    "01-scope-and-authorization/authorization-record.html",
    "01-scope-and-authorization/scope-summary.json",
    "02-methodology.md", "02-methodology.html", "03-limitations.md",
    "04-control-evidence-matrix.csv", "04-control-evidence-matrix.json", "04-control-evidence-matrix.html",
    "06-findings.csv", "06-unmapped-findings.csv", "07-evidence-verification.json",
    "08-chain-of-custody.md", "08-chain-of-custody.json", "09-attributions-and-notices.md", "report-model.json",
]


def _now():
    return FIXED_NOW


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _write_chain(eng: Path, entries):
    lines, prev = [], ""
    for i, e in enumerate(entries, start=1):
        rec = dict(e)
        rec["seq"] = i
        rec["prevEntrySha256"] = hashlib.sha256(prev.encode("utf-8")).hexdigest() if prev else ""
        line = json.dumps(rec, separators=(",", ":"))
        lines.append(line)
        prev = line
    p = eng / "evidence" / "evidence-manifest.jsonl"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def _auth_record(doc_path=None, doc_sha=None):
    rec = {
        "schema": "axoltek.authorization/1",
        "authorizer": {"name": AUTH_NAME, "role": "IT Lead", "organisation": "Example Org", "contact": AUTH_CONTACT},
        "authority_basis": "owner", "delegation_ref": None,
        "signed_document": {"ref": "ROE-TEST-1", "sha256": doc_sha or "0" * 64, "date": "2026-11-20"},
        "valid_from": "2026-11-21T09:00:00+00:00", "valid_to": "2026-12-05T17:00:00+00:00",
        "credentialed": {"linux": {"hosts": ["192.0.2.10"], "cidrs": [], "account_label": "scan", "method": "ssh-key"}},
        "third_party_systems": [], "aup_text_version": "2026-11",
        "recorded_by": "operator-test", "recorded_at": "2026-11-20T10:00:00+00:00",
    }
    if doc_path:
        rec["signed_document"]["path"] = doc_path
    return rec


def make_engagement(tmp_path: Path, *, disclosure="masked", authorization=True, evidence=True,
                    frameworks=None) -> Path:
    eng = tmp_path / "eng"
    (eng / "evidence").mkdir(parents=True)
    (eng / "assets").mkdir()
    (eng / "report").mkdir()
    scope = {
        "engagementId": "ENG-SYNTH-01",
        "window": {"start": "2026-11-21T09:00:00Z", "end": "2026-12-05T17:00:00Z"},
        "inScopeCidrs": ["192.0.2.0/24"], "inScopeHosts": [], "inScopeDomains": [], "outOfScope": ["198.51.100.0/24"],
        "reporting": {"credentialDisclosure": disclosure},
        "credentialedScope": {"linux": {"sudoAllowed": False, "password": "must-not-leak"}},
    }
    if frameworks is not None:
        scope["reporting"]["frameworks"] = frameworks
    if authorization:
        scope["authorization"] = _auth_record()
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    (eng / "assets" / "inventory.json").write_text(json.dumps([{"ip": "192.0.2.10", "hostname": HOSTNAME}]),
                                                   encoding="utf-8")
    (eng / "assets" / "ad-identity-posture.json").write_text(json.dumps({"kerberoastableAccounts": [ACCOUNT]}),
                                                             encoding="utf-8")
    if evidence:
        a = f"collector output for {HOSTNAME} user {ACCOUNT}\n".encode("utf-8")
        b = b"\x00\x01\x02binary\xff"
        (eng / "evidence" / f"scan-{HOSTNAME}.txt").write_bytes(a)
        (eng / "evidence" / "capture.bin").write_bytes(b)
        _write_chain(eng, [
            {"rel_path": f"evidence/scan-{HOSTNAME}.txt", "sha256": _sha(a), "args": f"-h {HOSTNAME}"},
            {"rel_path": "evidence/capture.bin", "sha256": _sha(b)},
        ])
    return eng


def _model():
    return {
        "engagement_id": "ENG-SYNTH-01", "authorized_by": AUTH_NAME,
        "findings": [
            {"id": "F-VULN-CRED-01", "title": f"=HYPERLINK(\"x\") on {HOSTNAME}", "check_id": "cve-on-host",
             "severity_normalized": "High", "confidence": "confirmed (credentialed)",
             "evidence": f"evidence/scan-{HOSTNAME}.txt", "affected": "192.0.2.10"},
            {"id": "F-ODD-01", "title": "@SUM(1)", "check_id": "made-up-check-id", "severity_normalized": "Low"},
            {"id": "F-NOCHK-01", "title": "+cmd|' /C calc'!A0", "severity_normalized": "Medium"},
        ],
        "check_results": [
            {"schema": "axoltek.check-result/1", "check_id": "cve-on-host", "run_id": "20261128T000000Z-abcdef",
             "collector": "synthetic-collector", "result": "fail", "targets_total": 1, "targets_ok": 1,
             "ts": "2026-11-28T00:00:00Z", "failed_asset_keys": ["192.0.2.10:CVE-2026-0001"]},
        ],
    }


def _zip(res):
    return zipfile.ZipFile(res["zip"])


def _all_text(zf):
    return {n: zf.read(n).decode("utf-8", "replace") for n in zf.namelist()}


def _csv_rows(data: bytes):
    assert data.startswith(b"\xef\xbb\xbf"), "CSV must be UTF-8 with BOM"
    return list(csv.reader(io.StringIO(data.decode("utf-8-sig"))))


# ------------------------------------------------------------------ layout + manifest
def test_layout_manifest_and_verify(tmp_path):
    eng = make_engagement(tmp_path)
    res = build_auditor_pack(eng, _model(), now_fn=_now)
    assert res["zip"] == eng / "report" / "auditor-evidence-pack.zip" and res["dir"] is None
    with _zip(res) as zf:
        names = zf.namelist()
        for n in REQUIRED:
            assert n in names, n
        man = json.loads(zf.read(MANIFEST_NAME))
    assert man["schema"] == PACK_SCHEMA == "axoltek.auditor-pack/2"
    assert man["generated_at"] == "2026-11-28T01:02:03Z"
    assert man["language"] == "en" and man["masking_mode"] == "masked"
    assert man["integrity_label"] == "tamper-evident"
    assert man["frameworks"] == list(AP.DEFAULT_PACK_FRAMEWORKS)
    for fw in man["frameworks"]:
        assert f"05-readiness/{fw}.csv" in names and f"05-readiness/{fw}.html" in names
    listed = {f["path"] for f in man["files"]}
    assert listed == set(names) - {MANIFEST_NAME}
    assert all(len(f["sha256"]) == 64 and f["bytes"] >= 0 for f in man["files"])
    assert {c["framework"] for c in man["catalogues"]} == set(man["frameworks"])
    assert all(c["sha256"] and len(c["sha256"]) == 64 for c in man["catalogues"])
    assert man["check_map"]["sha256"] and man["check_map"]["version"]
    assert man["pack_sha256"] == res["pack_sha256"]
    assert man["engagement_manifest_head_sha256"]
    v = verify_pack(res["zip"])
    assert v["ok"] and v["pack_sha256_ok"] and v["signature"] == "absent"
    assert names == sorted(names)


def test_deterministic_output(tmp_path):
    eng = make_engagement(tmp_path)
    a = build_auditor_pack(eng, _model(), out=tmp_path / "a.zip", now_fn=_now)
    b = build_auditor_pack(eng, _model(), out=tmp_path / "b.zip", now_fn=_now)
    assert (tmp_path / "a.zip").read_bytes() == (tmp_path / "b.zip").read_bytes()
    assert a["pack_sha256"] == b["pack_sha256"]
    with zipfile.ZipFile(tmp_path / "a.zip") as zf:
        assert all(i.date_time == (1980, 1, 1, 0, 0, 0) for i in zf.infolist())
        assert not any(i.filename.startswith("/") or ".." in i.filename.split("/") or "\\" in i.filename
                       for i in zf.infolist())


def test_dir_output_matches_zip_and_verifies(tmp_path):
    eng = make_engagement(tmp_path)
    res = build_auditor_pack(eng, _model(), out=tmp_path / "p.zip", out_dir=tmp_path / "unzipped", now_fn=_now)
    assert res["dir"] == tmp_path / "unzipped"
    with _zip(res) as zf:
        for n in zf.namelist():
            assert (tmp_path / "unzipped" / n).read_bytes() == zf.read(n)
    assert verify_pack(tmp_path / "unzipped")["ok"]


def test_tampered_pack_is_detected(tmp_path):
    eng = make_engagement(tmp_path)
    res = build_auditor_pack(eng, _model(), out=tmp_path / "p.zip", out_dir=tmp_path / "d", now_fn=_now)
    (tmp_path / "d" / "06-findings.csv").write_bytes(b"edited")
    (tmp_path / "d" / "extra.txt").write_text("x", encoding="utf-8")
    v = verify_pack(tmp_path / "d")
    assert not v["ok"] and v["mismatched"] == ["06-findings.csv"] and v["unlisted"] == ["extra.txt"]


# ------------------------------------------------------------------ CSV safety
@pytest.mark.parametrize("cell,expected", [
    ("=1+1", "'=1+1"), ("+1", "'+1"), ("-1", "'-1"), ("@SUM(A1)", "'@SUM(A1)"), ("\tx", "'\tx"),
    ("\rx", "'\rx"), ("plain", "plain"), (None, ""), (5, "5"), (["a", "b"], "a;b"), ("a=b", "a=b"),
])
def test_csv_safe(cell, expected):
    assert csv_safe(cell) == expected


def test_csv_files_have_bom_and_no_live_formulas(tmp_path):
    eng = make_engagement(tmp_path)
    res = build_auditor_pack(eng, _model(), now_fn=_now)
    with _zip(res) as zf:
        csv_names = [n for n in zf.namelist() if n.endswith(".csv") and n != "control-index.csv"]
        assert "06-findings.csv" in csv_names and "04-control-evidence-matrix.csv" in csv_names
        for n in csv_names:
            for row in _csv_rows(zf.read(n)):
                for cell in row:
                    assert not cell.startswith(("=", "+", "-", "@", "\t", "\r")), (n, cell)
        frows = _csv_rows(zf.read("06-findings.csv"))
        legacy = list(csv.reader(io.StringIO(zf.read("control-index.csv").decode("utf-8"))))
    assert frows[0] == AP.FINDINGS_FIELDS
    titles = {r[0]: r[1] for r in frows[1:]}
    assert titles["F-ODD-01"] == "'@SUM(1)" and titles["F-NOCHK-01"].startswith("'+cmd")
    assert titles["F-VULN-CRED-01"].startswith("'=HYPERLINK")
    for row in legacy[1:]:
        assert not row[3].startswith(("=", "+", "-", "@"))


def test_unmapped_findings_listed(tmp_path):
    eng = make_engagement(tmp_path)
    res = build_auditor_pack(eng, _model(), now_fn=_now)
    with _zip(res) as zf:
        rows = _csv_rows(zf.read("06-unmapped-findings.csv"))
        frows = _csv_rows(zf.read("06-findings.csv"))
    assert rows[0] == AP.UNMAPPED_FIELDS
    assert {r[0] for r in rows[1:]} == {"F-ODD-01", "F-NOCHK-01"}
    mapped = {r[0]: r[7] for r in frows[1:]}
    assert mapped == {"F-VULN-CRED-01": "yes", "F-ODD-01": "no", "F-NOCHK-01": "no"}


# ------------------------------------------------------------------ matrix + readiness
def test_matrix_rows_and_readiness_banner(tmp_path):
    eng = make_engagement(tmp_path)
    res = build_auditor_pack(eng, _model(), frameworks=["ISO-27001-2022", "PCI-DSS-4.0.1"], now_fn=_now)
    with _zip(res) as zf:
        names = zf.namelist()
        mj = json.loads(zf.read("04-control-evidence-matrix.json"))
        mcsv = _csv_rows(zf.read("04-control-evidence-matrix.csv"))
        rd = _csv_rows(zf.read("05-readiness/ISO-27001-2022.csv"))
        rd_html = zf.read("05-readiness/ISO-27001-2022.html").decode("utf-8")
    assert not any(n.startswith("05-readiness/SOC2") for n in names)
    assert mj["frameworks"] == ["ISO-27001-2022", "PCI-DSS-4.0.1"]
    assert mcsv[0] == AP.MATRIX_FIELDS
    a88 = [r for r in mj["rows"] if r["framework"] == "ISO-27001-2022" and r["control_id"] == "A.8.8"]
    assert len(a88) == 1
    row = a88[0]
    assert row["status"] == "gap_observed" and row["basis"] == "direct"
    assert "cve-on-host" in row["check_ids"] and "F-VULN-CRED-01" in row["finding_ids"]
    assert row["max_severity"] == "High"
    # not_assessable controls never get a gap / no-gap status
    for r in mj["rows"]:
        if r["assessable"] == "no":
            assert r["status"] == "not_assessable"
    banner = CATALOG["pack.readiness_banner"]
    assert rd[0] == [banner] and rd[1] == ["ISO-27001-2022"]
    header = rd[2]
    assert header[-4:] == [CATALOG["pack.col_applicable"], CATALOG["pack.col_justification"],
                           CATALOG["pack.col_impl_status"], CATALOG["pack.col_owner"]]
    assert all(r[-4:] == ["", "", "", ""] for r in rd[3:])
    assert "NOT a Statement of Applicability" in rd_html


def test_unknown_framework_and_language_rejected(tmp_path):
    eng = make_engagement(tmp_path)
    with pytest.raises(ValueError):
        build_auditor_pack(eng, _model(), frameworks=["ISO-27001-2022", "../etc/passwd"], now_fn=_now)
    with pytest.raises(ValueError):
        build_auditor_pack(eng, _model(), lang="xx", now_fn=_now)


def test_frameworks_from_scope(tmp_path):
    eng = make_engagement(tmp_path, frameworks=["SOC2-TSC"])
    res = build_auditor_pack(eng, _model(), now_fn=_now)
    assert res["frameworks"] == ["SOC2-TSC"]


# ------------------------------------------------------------------ language
REPO_CONTROLS = Path(__file__).resolve().parents[3] / "data" / "controls"
ISO = "ISO-27001-2022"


def _raw_iso_controls():
    """{id: entry} straight from data/controls/iso-27001-2022.json (independent of crosswalk code)."""
    doc = json.loads((REPO_CONTROLS / "iso-27001-2022.json").read_text(encoding="utf-8"))
    return {c["id"]: c for c in doc["controls"]}


def test_language_spanish_chrome_and_english_ids(tmp_path):
    # Uses the real, shipped Spanish ISO sidecar. That sidecar currently covers every ISO control, so
    # the hook below is expected never to run for a sidecar-covered control; the hook fallback itself
    # is covered by the isolated tests further down (fake sidecar via DEFAULT_CONTROLS_DIR).
    hook_calls = []

    def hook(text, lang):
        hook_calls.append(text)
        return f"[{lang}] {text}"

    eng = make_engagement(tmp_path)
    res = build_auditor_pack(eng, _model(), lang="es", frameworks=[ISO], title_translate_fn=hook, now_fn=_now)
    t = translator("es")
    with _zip(res) as zf:
        readme = zf.read("README.md").decode("utf-8")
        man = json.loads(zf.read(MANIFEST_NAME))
        mcsv = _csv_rows(zf.read("04-control-evidence-matrix.csv"))
        rd = _csv_rows(zf.read("05-readiness/ISO-27001-2022.csv"))
        notices = zf.read("09-attributions-and-notices.md").decode("utf-8")
    assert man["language"] == "es"
    assert t("report.translation_notice") in readme
    assert rd[0] == [t("pack.readiness_banner")]
    assert "title_es" in mcsv[0]
    i_id, i_en, i_es = mcsv[0].index("control_id"), mcsv[0].index("title_en"), mcsv[0].index("title_es")
    a88 = [r for r in mcsv[1:] if r[i_id] == "A.8.8"][0]
    # The reviewed Spanish sidecar (data/controls/i18n/es/) supplies the title; it wins over the
    # translate hook. The expected values are read straight from the data files (not via the
    # crosswalk helpers the code under test also uses), so a wrong ID resolution cannot hide.
    es_doc = json.loads((REPO_CONTROLS / "i18n" / "es" / "iso-27001-2022.json").read_text(encoding="utf-8"))
    en_controls = _raw_iso_controls()
    es_title = es_doc["A.8.8"]["title"]
    en_title = en_controls["A.8.8"]["title"]
    assert es_title and en_title and es_title != en_title      # a real Spanish sidecar entry exists
    assert a88[i_en] == en_title                                # canonical English title kept
    assert a88[i_es] == es_title
    assert not a88[i_es].startswith("[es]")
    assert en_title not in hook_calls                           # sidecar-covered: hook never consulted
    # Control IDs stay English / canonical in every row of the matrix and of the readiness sheet.
    en_res = build_auditor_pack(make_engagement(tmp_path / "en"), _model(), frameworks=[ISO], now_fn=_now)
    with _zip(en_res) as zf:
        en_csv = _csv_rows(zf.read("04-control-evidence-matrix.csv"))
        en_rd = _csv_rows(zf.read("05-readiness/ISO-27001-2022.csv"))
    en_ids = [r[en_csv[0].index("control_id")] for r in en_csv[1:]]
    assert [r[i_id] for r in mcsv[1:]] == en_ids and "A.8.8" in en_ids
    assert set(en_ids) <= set(en_controls)               # IDs are catalogue IDs, not just "same as en"
    assert [r[0] for r in rd[3:]] == [r[0] for r in en_rd[3:]] == en_ids
    rd_a88 = [r for r in rd if r and r[0] == "A.8.8"]
    assert rd_a88 and rd_a88[0][1] == es_title
    assert LEGAL_ATTRIBUTION in notices


# ---- isolated sidecar tests: a fake Spanish sidecar via crosswalk.DEFAULT_CONTROLS_DIR ------------
def _use_fake_sidecar(tmp_path, monkeypatch, entries):
    """Point the crosswalk at a temp copy of the real catalogues plus a hand-written es ISO sidecar."""
    from axoltek.governance import crosswalk as X
    d = tmp_path / "controls"
    (d / "i18n" / "es").mkdir(parents=True)
    for f in REPO_CONTROLS.glob("*.json"):
        (d / f.name).write_bytes(f.read_bytes())
    (d / "i18n" / "es" / "iso-27001-2022.json").write_text(json.dumps(entries), encoding="utf-8")

    def _clear():
        X._cached.cache_clear()
        X._cached_catalogues.cache_clear()
        X.clear_i18n_cache()

    monkeypatch.setattr(X, "DEFAULT_CONTROLS_DIR", d)
    _clear()
    return _clear


def _es_matrix_titles(tmp_path, hook):
    res = build_auditor_pack(make_engagement(tmp_path), _model(), lang="es", frameworks=[ISO],
                             title_translate_fn=hook, now_fn=_now)
    with _zip(res) as zf:
        m = _csv_rows(zf.read("04-control-evidence-matrix.csv"))
        rd = _csv_rows(zf.read("05-readiness/ISO-27001-2022.csv"))
    i_id, i_en, i_es = m[0].index("control_id"), m[0].index("title_en"), m[0].index("title_es")
    matrix = {r[i_id]: (r[i_en], r[i_es]) for r in m[1:]}
    readiness = {r[0]: r[1] for r in rd[3:]}
    return matrix, readiness


@pytest.fixture()
def fake_es_sidecar(tmp_path, monkeypatch):
    """Fake sidecar with A.8.8 only; returns (other_id, other_en_title) for a control it leaves out."""
    en_controls = _raw_iso_controls()
    other = next(c for c, e in en_controls.items()
                 if c != "A.8.8" and e.get("title") and not e.get("deprecated"))
    clear = _use_fake_sidecar(tmp_path, monkeypatch, {"A.8.8": {"title": "Título falso de prueba"}})
    yield other, en_controls[other]["title"]
    clear()


def test_spanish_sidecar_wins_and_hook_fills_gaps(tmp_path, fake_es_sidecar):
    other, other_en = fake_es_sidecar
    calls = []

    def hook(text, lang):
        calls.append((text, lang))
        return f"[{lang}] {text}"

    matrix, readiness = _es_matrix_titles(tmp_path / "p", hook)
    assert matrix["A.8.8"][1] == "Título falso de prueba"           # sidecar wins over the hook
    assert matrix["A.8.8"][0] != "Título falso de prueba"            # title_en stays English
    assert matrix[other] == (other_en, f"[es] {other_en}")           # no sidecar entry: hook used
    assert (other_en, "es") in calls
    assert all(text != matrix["A.8.8"][0] for text, _ in calls)      # hook not consulted for A.8.8
    # Readiness sheet: sidecar text where present, English otherwise (the hook is matrix-only).
    assert readiness["A.8.8"] == "Título falso de prueba"
    assert readiness[other] == other_en


@pytest.mark.parametrize("hook", [
    pytest.param(lambda text, lang: (_ for _ in ()).throw(RuntimeError("boom")), id="raises"),
    pytest.param(lambda text, lang: "", id="empty"),
    pytest.param(None, id="no-hook"),
])
def test_spanish_hook_failure_falls_back_to_english(tmp_path, fake_es_sidecar, hook):
    other, other_en = fake_es_sidecar
    matrix, _ = _es_matrix_titles(tmp_path / "p", hook)
    assert matrix[other] == (other_en, other_en)                     # English repeated, pack still built
    assert matrix["A.8.8"][1] == "Título falso de prueba"


def test_english_pack_has_no_lang_title_column(tmp_path):
    eng = make_engagement(tmp_path)
    res = build_auditor_pack(eng, _model(), frameworks=["ISO-27001-2022"], now_fn=_now)
    with _zip(res) as zf:
        header = _csv_rows(zf.read("04-control-evidence-matrix.csv"))[0]
    assert not any(h.startswith("title_") and h != "title_en" for h in header)


# ------------------------------------------------------------------ masking
def test_masked_mode_hides_identities_and_raw_manifest(tmp_path):
    eng = make_engagement(tmp_path, disclosure="masked")
    res = build_auditor_pack(eng, _model(), include_evidence=True, now_fn=_now)
    assert res["masked"] is True
    with _zip(res) as zf:
        names = zf.namelist()
        texts = _all_text(zf)
        man = json.loads(zf.read(MANIFEST_NAME))
        model = json.loads(zf.read("report-model.json"))
    assert "evidence-manifest.jsonl" not in names
    assert "evidence-manifest.masked.jsonl" in names
    for n, text in texts.items():
        for secret in (HOSTNAME, ACCOUNT, AUTH_NAME, AUTH_CONTACT, "must-not-leak"):
            assert secret.lower() not in text.lower(), (n, secret)
        assert HOSTNAME not in n
    assert model["authorized_by"] == "(masked)"
    copied = [n for n in names if n.startswith("evidence/")]
    assert copied == ["evidence/scan-HOST-01.txt"]
    assert "HOST-01" in texts["evidence/scan-HOST-01.txt"] and "ACCT-01" in texts["evidence/scan-HOST-01.txt"]
    reasons = {e["path"]: e["reason"] for e in man["evidence_excluded"]}
    assert "binary" in reasons["evidence/capture.bin"]
    assert verify_pack(res["zip"])["ok"]


def test_full_disclosure_ships_raw_manifest_and_binaries(tmp_path):
    eng = make_engagement(tmp_path, disclosure="full")
    raw = (eng / "evidence" / "evidence-manifest.jsonl").read_bytes()
    res = build_auditor_pack(eng, _model(), include_evidence=True, now_fn=_now)
    with _zip(res) as zf:
        names = zf.namelist()
        assert zf.read("evidence-manifest.jsonl") == raw
        assert "evidence-manifest.masked.jsonl" not in names
        assert zf.read("evidence/capture.bin") == (eng / "evidence" / "capture.bin").read_bytes()
        assert f"evidence/scan-{HOSTNAME}.txt" in names
        man = json.loads(zf.read(MANIFEST_NAME))
        custody = json.loads(zf.read("08-chain-of-custody.json"))
    assert man["masking_mode"] == "full" and custody["generated_by"] == "operator-test"


def test_no_evidence_folder_without_flag(tmp_path):
    eng = make_engagement(tmp_path)
    res = build_auditor_pack(eng, _model(), now_fn=_now)
    with _zip(res) as zf:
        assert not any(n.startswith("evidence/") for n in zf.namelist())
        assert json.loads(zf.read(MANIFEST_NAME))["evidence_included"] is False


def test_tampered_or_escaping_evidence_not_copied(tmp_path):
    eng = make_engagement(tmp_path, disclosure="full", evidence=False)
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"outside")
    (eng / "evidence" / "ok.txt").write_bytes(b"ok")
    (eng / "evidence" / "bad.txt").write_bytes(b"changed")
    _write_chain(eng, [
        {"rel_path": "evidence/ok.txt", "sha256": _sha(b"ok")},
        {"rel_path": "evidence/bad.txt", "sha256": _sha(b"original")},
        {"rel_path": "../outside.txt", "sha256": _sha(b"outside")},
    ])
    res = build_auditor_pack(eng, _model(), include_evidence=True, now_fn=_now)
    with _zip(res) as zf:
        copied = sorted(n for n in zf.namelist() if n.startswith("evidence/"))
        stmt = json.loads(zf.read("07-evidence-verification.json"))
    assert copied == ["evidence/ok.txt"]
    assert stmt["is_intact"] is False and stmt["integrity_label"] == "tamper-evident"
    assert {d["status"] for d in stmt["discrepancies"]} == {"TAMPERED", "REJECTED"}


# ------------------------------------------------------------------ verification / chain
def test_chain_walk_in_pack(tmp_path):
    eng = make_engagement(tmp_path)
    res = build_auditor_pack(eng, _model(), now_fn=_now)
    with _zip(res) as zf:
        stmt = json.loads(zf.read("07-evidence-verification.json"))
    assert stmt["chain_intact"] is True and stmt["chain_verification"]["entry_count"] == 2
    p = eng / "evidence" / "evidence-manifest.jsonl"
    lines = p.read_text(encoding="utf-8").splitlines()
    first = json.loads(lines[0])
    first["note"] = "edited"
    lines[0] = json.dumps(first, separators=(",", ":"))
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    res = build_auditor_pack(eng, _model(), now_fn=_now)
    with _zip(res) as zf:
        stmt = json.loads(zf.read("07-evidence-verification.json"))
    assert stmt["chain_intact"] is False


# ------------------------------------------------------------------ scope / authorisation
def test_authorization_summary_masked(tmp_path):
    eng = make_engagement(tmp_path)
    res = build_auditor_pack(eng, _model(), now_fn=_now)
    with _zip(res) as zf:
        rec = json.loads(zf.read("01-scope-and-authorization/authorization-record.json"))
        scope = json.loads(zf.read("01-scope-and-authorization/scope-summary.json"))
        lim = zf.read("03-limitations.md").decode("utf-8")
    from axoltek.safety.authorization import record_sha256
    assert rec["record_summary"]["present"] is True
    assert rec["record_sha256"] == record_sha256(_auth_record())
    assert "name" not in rec["record_summary"]["authorizer"]
    assert scope["credentialed_scope"] == {"linux": {"sudoAllowed": False}}
    assert scope["out_of_scope"] == ["198.51.100.0/24"]
    assert "linux: 1 hosts" in lim


def test_missing_authorization_record_is_stated(tmp_path):
    eng = make_engagement(tmp_path, authorization=False)
    res = build_auditor_pack(eng, _model(), now_fn=_now)
    with _zip(res) as zf:
        html_text = zf.read("01-scope-and-authorization/authorization-record.html").decode("utf-8")
        rec = json.loads(zf.read("01-scope-and-authorization/authorization-record.json"))
    assert rec["record_summary"] == {"present": False}
    assert CATALOG["pack.scope_record_missing"] in html_text


def _set_auth(eng: Path, record):
    scope = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
    scope["authorization"] = record
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")


def test_authorization_document_inclusion_rules(tmp_path):
    eng = make_engagement(tmp_path)
    doc = b"%PDF-1.4 synthetic signed rules of engagement"
    (eng / "docs").mkdir()
    (eng / "docs" / "roe.pdf").write_bytes(doc)
    entry = "01-scope-and-authorization/signed-authorization-document.pdf"

    _set_auth(eng, _auth_record("docs/roe.pdf", _sha(doc)))
    res = build_auditor_pack(eng, _model(), include_authorization_doc=True, now_fn=_now)
    with _zip(res) as zf:
        assert zf.read(entry) == doc
    res = build_auditor_pack(eng, _model(), now_fn=_now)          # flag off -> not included
    with _zip(res) as zf:
        assert entry not in zf.namelist()

    _set_auth(eng, _auth_record("docs/roe.pdf", "1" * 64))         # hash mismatch -> refused
    res = build_auditor_pack(eng, _model(), include_authorization_doc=True, now_fn=_now)
    with _zip(res) as zf:
        assert entry not in zf.namelist()
        assert CATALOG["pack.scope_doc_mismatch"] in zf.read("01-scope-and-authorization/authorization-record.json").decode()

    (tmp_path / "outside.pdf").write_bytes(doc)                    # traversal -> refused
    _set_auth(eng, _auth_record("../outside.pdf", _sha(doc)))
    res = build_auditor_pack(eng, _model(), include_authorization_doc=True, now_fn=_now)
    with _zip(res) as zf:
        assert not any(n.startswith("01-scope-and-authorization/signed-") for n in zf.namelist())


# ------------------------------------------------------------------ path safety
def test_refuses_output_inside_evidence(tmp_path):
    eng = make_engagement(tmp_path)
    with pytest.raises(ValueError):
        build_auditor_pack(eng, _model(), out=eng / "evidence" / "p.zip", now_fn=_now)
    with pytest.raises(ValueError):
        build_auditor_pack(eng, _model(), out_dir=eng / "evidence" / "pack", now_fn=_now)


@pytest.mark.parametrize("name", ["../x", "/abs", "a\\b", "a/../b", "", "C:x", "a//b", "a\x00b"])
def test_unsafe_entry_names_rejected(name):
    with pytest.raises(ValueError):
        AP._safe_entry_name(name)


# ------------------------------------------------------------------ signing
def _keypair(tmp_path):
    from axoltek.trust import keys as K
    priv, pub = K.generate_keypair()
    pem = tmp_path / "pack-signing.pem"
    pem.write_bytes(K.export_private_key_pem(priv))
    return priv, pub, pem


def test_signed_pack_verifies_and_detects_tamper(tmp_path):
    from axoltek.trust import keys as K
    eng = make_engagement(tmp_path)
    priv, pub, _pem = _keypair(tmp_path)
    res = build_auditor_pack(eng, _model(), out=tmp_path / "s.zip", out_dir=tmp_path / "sd", sign=True,
                             signing_key=priv, now_fn=_now)
    assert res["signed"] is True
    with _zip(res) as zf:
        env = json.loads(zf.read(SIGNATURE_NAME))
        man_bytes = zf.read(MANIFEST_NAME)
        readme = zf.read("README.md").decode("utf-8")
    assert env["algorithm"] == "Ed25519" and env["signed_sha256"] == _sha(man_bytes)
    assert env["key_fingerprint"] == K.key_fingerprint(pub)
    assert CATALOG["pack.readme_signature_present"] in readme
    v = verify_pack(res["zip"], public_key=pub)
    assert v["ok"] and v["signature"] == "valid"
    other_priv, other_pub = K.generate_keypair()
    assert verify_pack(res["zip"], public_key=other_pub)["signature"] == "invalid"
    # Edit the manifest in the unzipped copy: the signature no longer verifies.
    mp = tmp_path / "sd" / MANIFEST_NAME
    mp.write_bytes(mp.read_bytes().replace(b'"language": "en"', b'"language": "fr"'))
    assert verify_pack(tmp_path / "sd", public_key=pub)["signature"] == "invalid"


def test_sign_requires_key(tmp_path):
    eng = make_engagement(tmp_path)
    with pytest.raises(ValueError):
        build_auditor_pack(eng, _model(), sign=True, now_fn=_now)


def test_signed_pack_is_deterministic(tmp_path):
    eng = make_engagement(tmp_path)
    priv, _pub, pem = _keypair(tmp_path)
    build_auditor_pack(eng, _model(), out=tmp_path / "a.zip", sign=True, signing_key=priv, now_fn=_now)
    build_auditor_pack(eng, _model(), out=tmp_path / "b.zip", sign=True, signing_key=pem, now_fn=_now)
    assert (tmp_path / "a.zip").read_bytes() == (tmp_path / "b.zip").read_bytes()


# ------------------------------------------------------------------ wording
def test_honesty_wording(tmp_path):
    eng = make_engagement(tmp_path)
    res = build_auditor_pack(eng, _model(), include_evidence=True, now_fn=_now)
    with _zip(res) as zf:
        texts = _all_text(zf)
    for n, text in texts.items():
        assert not FORBIDDEN.search(text), n
    assert "tamper-evident" in texts["README.md"] and "tamper-evident" in texts[MANIFEST_NAME]
    for n in ("README.md", "README.html", "02-methodology.md", "03-limitations.md", "08-chain-of-custody.md",
              "04-control-evidence-matrix.html", "05-readiness/ISO-27001-2022.html"):
        assert not CLAIMS.search(texts[n]), n
    for k in (k for k in CATALOG if k.startswith("pack.")):
        assert not FORBIDDEN.search(CATALOG[k]), k


def test_html_is_escaped_and_script_free(tmp_path):
    eng = make_engagement(tmp_path, disclosure="full")
    model = _model()
    model["findings"][0]["check_id"] = "cve-on-host"
    model["check_results"][0]["collector"] = "x<script>alert(1)</script>"
    res = build_auditor_pack(eng, model, now_fn=_now)
    with _zip(res) as zf:
        for n in zf.namelist():
            if n.endswith(".html"):
                text = zf.read(n).decode("utf-8")
                assert "<script" not in text.lower(), n
                assert "Content-Security-Policy" in text
        assert "&lt;script&gt;" in zf.read("02-methodology.html").decode("utf-8")


# ------------------------------------------------------------------ wrapper + CLI
def test_zip_wrapper_still_returns_path(tmp_path):
    eng = make_engagement(tmp_path)
    z = build_auditor_pack_zip(eng, _model(), out_zip_path=tmp_path / "w.zip")
    assert z == tmp_path / "w.zip" and zipfile.is_zipfile(z)
    with zipfile.ZipFile(z) as zf:
        assert MANIFEST_NAME in zf.namelist() and "control-index.json" in zf.namelist()


def test_cli_all_options(tmp_path, monkeypatch, capsys):
    eng = make_engagement(tmp_path)
    (eng / "report" / "report-model.json").write_text(json.dumps(_model()), encoding="utf-8")
    _priv, pub, pem = _keypair(tmp_path)
    out = tmp_path / "cli.zip"
    from axoltek.report import cli
    monkeypatch.delenv("AXOLTEK_KEY_PASSPHRASE", raising=False)
    monkeypatch.setattr(sys, "argv", ["axoltek-report", "auditor-pack", str(eng), "--out", str(out),
                                      "--dir", str(tmp_path / "cli-dir"), "--frameworks", "PCI-DSS-4.0.1",
                                      "--lang", "fr", "--include-evidence", "--sign", "--signing-key", str(pem)])
    cli.main()
    text = capsys.readouterr().out
    assert "Auditor evidence pack created" in text and "(signed)" in text
    v = verify_pack(out, public_key=pub)
    assert v["ok"] and v["signature"] == "valid"
    with zipfile.ZipFile(out) as zf:
        man = json.loads(zf.read(MANIFEST_NAME))
        assert man["frameworks"] == ["PCI-DSS-4.0.1"] and man["language"] == "fr"
        assert any(n.startswith("evidence/") for n in zf.namelist())
    assert (tmp_path / "cli-dir" / MANIFEST_NAME).is_file()


@pytest.mark.parametrize("extra", [["--frameworks", "NOPE-1"], ["--lang", "xx"], ["--sign"]])
def test_cli_bad_options_exit_2(tmp_path, monkeypatch, extra):
    eng = make_engagement(tmp_path)
    (eng / "report" / "report-model.json").write_text(json.dumps(_model()), encoding="utf-8")
    from axoltek.report import cli
    monkeypatch.setattr(sys, "argv", ["axoltek-report", "auditor-pack", str(eng), "--out",
                                      str(tmp_path / "x.zip")] + extra)
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2
    assert not (tmp_path / "x.zip").exists()


# ------------------------------------------------------------------ review fixes (C6 follow-up)
def _snapshot(eng: Path):
    return {p.relative_to(eng).as_posix(): p.read_bytes() for p in sorted(eng.rglob("*")) if p.is_file()}


@pytest.mark.parametrize("where", ["eng", "report", "parent"])
def test_out_dir_cannot_overwrite_engagement_files(tmp_path, where):
    eng = make_engagement(tmp_path, disclosure="full")
    (eng / "report" / "report-model.json").write_text(json.dumps(_model()), encoding="utf-8")
    before = _snapshot(eng)
    target = {"eng": eng, "report": eng / "report", "parent": eng.parent}[where]
    with pytest.raises(ValueError):
        build_auditor_pack(eng, None, out=tmp_path / "x.zip", out_dir=target, include_evidence=True, now_fn=_now)
    assert _snapshot(eng) == before
    assert not (tmp_path / "x.zip").exists()


def test_out_dir_rules_inside_engagement_and_non_empty(tmp_path):
    eng = make_engagement(tmp_path)
    # The dedicated folder under report/ is allowed (new or empty).
    res = build_auditor_pack(eng, _model(), out_dir=eng / "report" / "auditor-pack-1", now_fn=_now)
    assert verify_pack(res["dir"])["ok"]
    # Re-using it (now not empty) is refused, so stale files never mix in.
    with pytest.raises(ValueError):
        build_auditor_pack(eng, _model(), out_dir=eng / "report" / "auditor-pack-1", now_fn=_now)
    # Any other folder inside the engagement is refused.
    for bad in (eng / "assets" / "pack", eng / "report" / "other", eng / "report" / "auditor-pack-1" / "sub"):
        with pytest.raises(ValueError):
            build_auditor_pack(eng, _model(), out_dir=bad, out=tmp_path / "y.zip", now_fn=_now)
    # A non-empty folder outside the engagement is refused too.
    stale = tmp_path / "stale"
    stale.mkdir()
    (stale / "old.txt").write_text("old", encoding="utf-8")
    with pytest.raises(ValueError):
        build_auditor_pack(eng, _model(), out=tmp_path / "z.zip", out_dir=stale, now_fn=_now)
    # The zip may not sit inside the unzipped folder.
    with pytest.raises(ValueError):
        build_auditor_pack(eng, _model(), out=tmp_path / "d2" / "p.zip", out_dir=tmp_path / "d2", now_fn=_now)


@pytest.mark.parametrize("rel", ["scope.json", "report/report-model.json", "pack.zip", "assets/p.zip"])
def test_zip_out_cannot_overwrite_engagement_files(tmp_path, rel):
    eng = make_engagement(tmp_path)
    before = _snapshot(eng)
    with pytest.raises(ValueError):
        build_auditor_pack(eng, _model(), out=eng / rel, now_fn=_now)
    assert _snapshot(eng) == before


SSID_Q = 'Synth "Quoted" Net'
HOST_AMP = "Synth's & Co"


def _escaped_forms(value: str):
    import html as _html
    forms = {value, json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1],
             _html.escape(value, quote=True), _html.escape(value, quote=False),
             _html.escape(value, quote=True).replace("&#x27;", "&#39;")}
    return {f for f in forms if f}


def test_masking_covers_json_and_html_escaped_identities(tmp_path):
    eng = make_engagement(tmp_path, disclosure="masked")
    (eng / "assets" / "host-posture.json").write_text(json.dumps({"wifiSsid": SSID_Q, "hostname": HOST_AMP}),
                                                      encoding="utf-8")
    scope = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
    scope["inScopeHosts"] = [HOST_AMP]
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    ev = json.dumps({"ssid": SSID_Q, "host": HOST_AMP}).encode("utf-8")
    (eng / "evidence" / "wifi.json").write_bytes(ev)
    page = ("<p>" + SSID_Q.replace('"', "&quot;") + "</p>").encode("utf-8")
    (eng / "evidence" / "page.html").write_bytes(page)
    _write_chain(eng, [{"rel_path": "evidence/wifi.json", "sha256": _sha(ev), "note": "ssid " + SSID_Q},
                       {"rel_path": "evidence/page.html", "sha256": _sha(page)}])
    model = _model()
    model["findings"][0]["title"] = f"Weak Wi-Fi on {SSID_Q} at {HOST_AMP}"
    model["host"] = {"ssid": SSID_Q}
    model["check_results"][0]["collector"] = HOST_AMP
    res = build_auditor_pack(eng, model, include_evidence=True, now_fn=_now)
    with _zip(res) as zf:
        texts = _all_text(zf)
    leaks = [(n, f) for n, text in texts.items() for v in (SSID_Q, HOST_AMP) for f in _escaped_forms(v)
             if f.lower() in text.lower()]
    assert not leaks, leaks
    assert "SSID-01" in texts["report-model.json"]
    assert "evidence/wifi.json" in texts and "evidence/page.html" in texts
    assert verify_pack(res["zip"])["ok"]


def test_stripped_signature_fails_with_pinned_key(tmp_path):
    eng = make_engagement(tmp_path)
    priv, pub, _pem = _keypair(tmp_path)
    res = build_auditor_pack(eng, _model(), out=tmp_path / "s.zip", sign=True, signing_key=priv, now_fn=_now)
    stripped = tmp_path / "stripped.zip"
    with zipfile.ZipFile(res["zip"]) as src, zipfile.ZipFile(stripped, "w") as dst:
        for n in src.namelist():
            if n != SIGNATURE_NAME:
                dst.writestr(n, src.read(n))
    v = verify_pack(stripped, public_key=pub)
    assert v["ok"] is False and v["signature"] == "missing"
    # The manifest itself says "signed": true, so even without a pinned key the missing .sig fails.
    v = verify_pack(stripped)
    assert v["ok"] is False and v["signature"] == "missing"


def test_embedded_key_is_never_reported_as_trusted(tmp_path):
    from axoltek.trust import keys as K
    eng = make_engagement(tmp_path)
    priv, pub, _pem = _keypair(tmp_path)
    res = build_auditor_pack(eng, _model(), out=tmp_path / "s.zip", out_dir=tmp_path / "sd", sign=True,
                             signing_key=priv, now_fn=_now)
    v = verify_pack(res["zip"])
    assert v["ok"] and v["signature"] == "valid-embedded-key-unverified" and v["key_trusted"] is False
    v = verify_pack(res["zip"], public_key=pub)
    assert v["ok"] and v["signature"] == "valid" and v["key_trusted"] is True
    # An attacker edits the manifest, recomputes pack_sha256 and re-signs with their own key.
    mp = tmp_path / "sd" / MANIFEST_NAME
    man = json.loads(mp.read_bytes())
    man["masking_mode"] = "full"
    man["pack_sha256"] = AP._pack_sha256(man["files"], man)
    new_bytes = AP._json_bytes(man, AP._identity)
    mp.write_bytes(new_bytes)
    evil, _evil_pub = K.generate_keypair()
    (tmp_path / "sd" / SIGNATURE_NAME).write_bytes(AP._signature_envelope(new_bytes, evil))
    v = verify_pack(tmp_path / "sd")
    assert v["signature"] == "valid-embedded-key-unverified" and v["key_trusted"] is False
    assert v["key_fingerprint"] != K.key_fingerprint(pub)
    pinned = verify_pack(tmp_path / "sd", public_key=pub)
    assert pinned["signature"] == "invalid" and pinned["ok"] is False


def test_signed_sha256_mismatch_is_invalid(tmp_path):
    eng = make_engagement(tmp_path)
    priv, pub, _pem = _keypair(tmp_path)
    build_auditor_pack(eng, _model(), out=tmp_path / "s.zip", out_dir=tmp_path / "sd", sign=True,
                       signing_key=priv, now_fn=_now)
    sp = tmp_path / "sd" / SIGNATURE_NAME
    env = json.loads(sp.read_bytes())
    env["signed_sha256"] = "0" * 64
    sp.write_text(json.dumps(env), encoding="utf-8")
    assert verify_pack(tmp_path / "sd", public_key=pub)["signature"] == "invalid"


def test_pack_sha256_covers_manifest_statements(tmp_path):
    eng = make_engagement(tmp_path)
    build_auditor_pack(eng, _model(), out=tmp_path / "p.zip", out_dir=tmp_path / "d", now_fn=_now)
    mp = tmp_path / "d" / MANIFEST_NAME
    man = json.loads(mp.read_bytes())
    assert AP._pack_sha256(man["files"], man) == man["pack_sha256"]
    man["masking_mode"] = "full"
    man["evidence_excluded"] = []
    mp.write_text(json.dumps(man, indent=2), encoding="utf-8")
    v = verify_pack(tmp_path / "d")
    assert v["ok"] is False and v["pack_sha256_ok"] is False


def _dir_pack_with_manifest(tmp_path, manifest_obj):
    d = tmp_path / "bad"
    d.mkdir()
    (d / MANIFEST_NAME).write_text(json.dumps(manifest_obj), encoding="utf-8")
    (d / "a.txt").write_text("a", encoding="utf-8")
    return d


@pytest.mark.parametrize("manifest_obj", [
    [{"path": "a.txt", "sha256": "x"}],
    {"files": [{"path": "a.txt"}], "pack_sha256": "x"},
    {"files": [{"sha256": "x"}], "pack_sha256": "x"},
    {"files": "nope"},
    {"files": [7, None, {"path": 3, "sha256": []}]},
    "just a string",
])
def test_verify_pack_malformed_manifest_never_raises(tmp_path, manifest_obj):
    v = verify_pack(_dir_pack_with_manifest(tmp_path, manifest_obj))
    assert v["ok"] is False


def test_verify_pack_rejects_hostile_zip_members(tmp_path):
    import warnings
    eng = make_engagement(tmp_path)
    res = build_auditor_pack(eng, _model(), out=tmp_path / "p.zip", now_fn=_now)
    for i, (name, data) in enumerate([("../escape.txt", b"x"), ("README.md", b"dup")]):
        bad = tmp_path / f"bad{i}.zip"
        with zipfile.ZipFile(res["zip"]) as src, zipfile.ZipFile(bad, "w") as dst:
            for n in src.namelist():
                dst.writestr(n, src.read(n))
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")  # zipfile warns on a duplicate name
                dst.writestr(name, data)
        v = verify_pack(bad)
        assert v["ok"] is False and "error" in v
    junk = tmp_path / "junk.zip"
    junk.write_bytes(b"not a zip")
    assert verify_pack(junk)["ok"] is False


def test_verify_pack_member_limits(tmp_path, monkeypatch):
    eng = make_engagement(tmp_path)
    res = build_auditor_pack(eng, _model(), out=tmp_path / "p.zip", now_fn=_now)
    monkeypatch.setattr(AP, "PACK_VERIFY_MAX_MEMBERS", 3)
    assert verify_pack(res["zip"])["ok"] is False
    monkeypatch.setattr(AP, "PACK_VERIFY_MAX_MEMBERS", 10000)
    monkeypatch.setattr(AP, "PACK_VERIFY_MAX_MEMBER_BYTES", 10)
    assert verify_pack(res["zip"])["ok"] is False


def test_evidence_changed_after_verification_is_excluded(tmp_path, monkeypatch):
    eng = make_engagement(tmp_path, disclosure="full", evidence=False)
    (eng / "evidence" / "ok.txt").write_bytes(b"ok")
    (eng / "evidence" / "swap.txt").write_bytes(b"original")
    _write_chain(eng, [{"rel_path": "evidence/ok.txt", "sha256": _sha(b"ok")},
                       {"rel_path": "evidence/swap.txt", "sha256": _sha(b"original")}])
    real_read = Path.read_bytes

    def swapped(self):  # the file changes between the verification hash and the copy
        return b"swapped later" if self.name == "swap.txt" else real_read(self)

    monkeypatch.setattr(Path, "read_bytes", swapped)
    res = build_auditor_pack(eng, _model(), include_evidence=True, now_fn=_now)
    monkeypatch.setattr(Path, "read_bytes", real_read)
    with _zip(res) as zf:
        names = zf.namelist()
        man = json.loads(zf.read(MANIFEST_NAME))
        stmt = json.loads(zf.read("07-evidence-verification.json"))
    assert "evidence/ok.txt" in names and "evidence/swap.txt" not in names
    assert {"path": "evidence/swap.txt", "reason": "changed after verification"} in man["evidence_excluded"]
    assert all(r["status"] == "VERIFIED" for r in stmt["records"])


def test_alignment_label_translated_in_readme_and_matrix_banner(tmp_path):
    # The human-readable banners follow the pack language; the manifest's machine "label" field stays English.
    from axoltek.governance import gap_view as GV
    fr = translator("fr")("gap.alignment_label")
    assert fr and fr != GV.ALIGNMENT_LABEL
    res = build_auditor_pack(make_engagement(tmp_path), _model(), lang="fr", frameworks=[ISO], now_fn=_now)
    with _zip(res) as zf:
        readme_md = zf.read("README.md").decode("utf-8-sig")
        readme_html = zf.read("README.html").decode("utf-8-sig")
        matrix = zf.read("04-control-evidence-matrix.html").decode("utf-8-sig")
        manifest = json.loads(zf.read("00-pack-manifest.json"))
    assert GV.ALIGNMENT_LABEL not in readme_md and GV.ALIGNMENT_LABEL not in readme_html
    assert GV.ALIGNMENT_LABEL not in matrix
    assert manifest["label"] == GV.ALIGNMENT_LABEL
