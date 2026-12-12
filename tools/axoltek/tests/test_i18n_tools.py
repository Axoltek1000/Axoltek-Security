# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""axoltek.i18n_tools: stale-key detection and its ratchet, the per-locale worklist, the translation
header stamp (must match tests/test_user_docs_i18n.py exactly) and the generated skill GUI-label tables.

Offline and deterministic. Every write goes to a pytest temporary folder (the repository root is
monkeypatched); the real repository files are only read.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
for _p in (str(_HERE.parents[1]), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from axoltek import i18n  # noqa: E402
from axoltek import i18n_tools as T  # noqa: E402
import test_user_docs_i18n as DT  # noqa: E402  (the docs test's own header helpers)

HEX12 = re.compile(r"^[0-9a-f]{12}$")


# ------------------------------------------------------------------------------------- stale keys
def test_compute_stale_rules():
    old_en = {"a": "Old A", "b": "Same B", "c": "Old C", "d": "Old D", "e": "Old E"}
    new_en = {"a": "New A", "b": "Same B", "c": "New C", "d": "New D", "e": "New E", "n": "Brand new"}
    old_raw = {"a": "Vieux A", "b": "Même B", "c": "Vieux C", "d": "Vieux D", "e": "Vieux E"}
    cur_raw = {"a": "Vieux A",          # English changed, translation untouched -> stale
               "b": "Même B",           # English unchanged -> not stale
               "c": "Nouveau C",        # re-translated after the change -> not stale
               "d": "New D",            # equals the new English: an 'identical' gap, not stale
               # "e" deleted -> a missing key, not stale
               "n": "Tout neuf"}        # new key -> never stale
    out = T.compute_stale(old_en, new_en, old_raw, cur_raw)
    assert set(out) == {"a"}
    assert out["a"] == {"source": T.sha12_text("Old A"), "value": T.sha12_text("Vieux A")}


def test_catalog_at_reads_an_old_revision_without_touching_the_tree():
    if shutil.which("git") is None or not (T.REPO / ".git").exists():
        pytest.skip("git checkout not available")
    probe = subprocess.run(["git", "-C", str(T.REPO), "cat-file", "-e", "a22b777^{commit}"],
                           capture_output=True, check=False)
    if probe.returncode != 0:
        pytest.skip("revision a22b777 not in this clone")
    old = T.catalog_at("a22b777")
    assert len(old) > 1000 and "report.what_means" in old
    assert len(old) < len(i18n.CATALOG)          # the catalog grew since then
    assert "axoltek.i18n" in sys.modules and sys.modules["axoltek.i18n"] is i18n


def test_write_stale_merges_and_keeps_other_sections(tmp_path):
    gaps = tmp_path / "_known_gaps.json"
    gaps.write_text(json.dumps({"_comment": "x", "fr": {"k1": ["missing"]}}), encoding="utf-8")
    n = T.write_stale({"fr": {"k2": {"source": "0" * 12, "value": "1" * 12}}}, "abc123", gaps)
    doc = json.loads(gaps.read_text(encoding="utf-8"))
    assert n == 1 and doc["fr"] == {"k1": ["missing"]} and doc["_comment"] == "x"
    assert doc["_stale"]["fr"] == {"k2": {"source": "0" * 12, "value": "1" * 12}}
    assert "abc123" in doc["_stale"]["_comment"]
    T.write_stale({}, "def456", gaps)                       # an empty run keeps earlier entries
    assert json.loads(gaps.read_text(encoding="utf-8"))["_stale"]["fr"]["k2"]


def test_recorded_stale_entries_are_well_formed_and_still_stale():
    """Ratchet: an entry must name a CATALOG key whose translation is still the recorded one and whose
    English is no longer the text it was translated from. Re-translating a key means removing its entry."""
    sec = T.known_gaps().get(T.STALE_SECTION) or {}
    assert isinstance(sec, dict)
    problems = []
    for lang, entries in sec.items():
        if lang.startswith("_"):
            continue
        if lang not in T.LANGS:
            problems.append(f"unknown locale {lang}")
            continue
        raw = T.load_locale_raw(lang)
        for key, rec in entries.items():
            if key not in i18n.CATALOG:
                problems.append(f"{lang}/{key}: not a CATALOG key")
                continue
            if not (isinstance(rec, dict) and HEX12.match(str(rec.get("source")))
                    and HEX12.match(str(rec.get("value")))):
                problems.append(f"{lang}/{key}: needs source and value sha12")
                continue
            if not T._has_text(raw.get(key)):
                problems.append(f"{lang}/{key}: translation is gone - remove the _stale entry")
            elif T.sha12_text(raw[key]) != rec["value"]:
                problems.append(f"{lang}/{key}: re-translated - remove the _stale entry")
            if rec["source"] == T.sha12_text(i18n.CATALOG[key]):
                problems.append(f"{lang}/{key}: English matches the recorded source - not stale")
    assert not problems, problems


# --------------------------------------------------------------------------------------- worklist
def test_every_missing_key_is_recorded_in_known_gaps():
    wl = T.worklist()
    assert set(wl) == set(T.LANGS)
    unrecorded = {lang: d["unrecorded_missing"][:10] for lang, d in wl.items() if d["unrecorded_missing"]}
    assert not unrecorded, unrecorded


def test_worklist_shape_and_counts():
    wl = T.worklist()
    for lang, d in wl.items():
        for k in ("missing", "stale", "untranslated_identical", "review_candidates"):
            assert d["counts"][k] == len(d[k]), (lang, k)
            assert all(key in i18n.CATALOG for key in d[k]), (lang, k)
        raw = T.load_locale_raw(lang)
        assert all(not T._has_text(raw.get(k)) for k in d["missing"])
        assert all(raw.get(k) == i18n.CATALOG[k] for k in d["untranslated_identical"])
        assert d["counts"]["catalog"] == len(i18n.CATALOG)


def test_worklist_cli(capsys, tmp_path):
    out = tmp_path / "wl.json"
    assert T.main(["worklist", "--out", str(out)]) == 0
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert set(doc) == set(T.LANGS) and "counts" in doc["fr"]
    assert "missing" in capsys.readouterr().out


# ------------------------------------------------------------------------------------------ stamp
def test_stamp_header_matches_the_docs_test_exactly():
    src = "docs/user/en/reports.md"
    sha = T.sha12_file(T.REPO / src)
    out = T.stamp_text("# Rapports\n\nTexte.\n", "fr", src, sha, "machine")
    lines = out.split("\n")
    assert lines[0] == DT.expected_header("fr", "reports", "machine")
    assert DT.HEADER_RE.match(lines[0])
    assert tuple(lines[1:3]) == DT.SPDX
    assert DT.sha12(T.REPO / src) == sha              # same hashing as the docs test


def test_stamp_text_replaces_an_old_header_and_keeps_reviewer():
    old = ("<!-- translation: lang=de source=QUICKSTART.md source-sha256=000000000000 status=reviewed "
           "reviewed-by=Alex -->\n" + "\n".join(DT.SPDX) + "\n# Schnellstart\n")
    out = T.stamp_text(old, "de", "QUICKSTART.md", "abcdefabcdef")
    m = DT.HEADER_RE.match(out.split("\n")[0])
    assert m and m.group("sha") == "abcdefabcdef" and m.group("status") == "reviewed" and m.group("by") == "Alex"
    assert out.count(DT.SPDX[0]) == 1 and out.endswith("# Schnellstart\n")
    machine = T.stamp_text(old, "de", "QUICKSTART.md", "abcdefabcdef", "machine")
    assert DT.HEADER_RE.match(machine.split("\n")[0]).group("by") == ""   # machine: no reviewer


def test_stamp_text_moves_misplaced_spdx_lines():
    body = "# Titre\n" + DT.SPDX[0] + "\n" + DT.SPDX[1] + "\nTexte\n"
    out = T.stamp_text(body, "fr", "docs/user/en/reports.md", "a" * 12, "machine").split("\n")
    assert tuple(out[1:3]) == DT.SPDX and out[3] == "# Titre" and out.count(DT.SPDX[0]) == 1


def test_stamp_cli_on_docs_and_skill_files(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "docs/user/en").mkdir(parents=True)
    (repo / "docs/user/fr").mkdir(parents=True)
    (repo / "docs/user/en/reports.md").write_text("# Reports\r\n\r\nText.\r\n", encoding="utf-8",
                                                     newline="")       # CRLF source: hashed as LF
    (repo / "QUICKSTART.md").write_text("# Quickstart\n", encoding="utf-8")
    (repo / "docs/user/fr/reports.md").write_text("# Rapports\n", encoding="utf-8")
    (repo / "docs/user/fr/quickstart.md").write_text("# Démarrage\n", encoding="utf-8")
    sk = repo / "plugins/p1/skills/s1"
    (sk / "i18n").mkdir(parents=True)
    (sk / "SKILL.md").write_text("---\nname: s1\n---\nBody\n", encoding="utf-8")
    (sk / "i18n/ja.md").write_text("本文\n", encoding="utf-8")
    monkeypatch.setattr(T, "REPO", repo)
    files = [repo / "docs/user/fr/reports.md", repo / "docs/user/fr/quickstart.md", sk / "i18n/ja.md"]
    assert T.main(["stamp"] + [str(f) for f in files]) == 0
    h0 = files[0].read_text(encoding="utf-8").split("\n")[0]
    assert h0 == T.header_line("fr", "docs/user/en/reports.md",
                               T.sha12_text("# Reports\n\nText.\n"), T._review_status("fr"))
    assert "source=QUICKSTART.md " in files[1].read_text(encoding="utf-8").split("\n")[0]
    assert "source=plugins/p1/skills/s1/SKILL.md " in files[2].read_text(encoding="utf-8").split("\n")[0]
    assert T.stamp(files[0]) is False                    # idempotent
    stray = repo / "docs/user/en/reports.md"
    assert T.main(["stamp", str(stray)]) == 1            # an English source is not a translation


# ----------------------------------------------------------------------------------- skill labels
def test_skill_label_keys_finds_label_keys_and_help_ids():
    cat = {"gui.card_scope": "01 · Scope", "gui.btn_run": "Run", "help.scope.title": "Scope help"}
    md = "Open **Scope** (`gui.card_scope`, help id `scope`) then `gui.btn_run`; also `scope.json`."
    assert T.skill_label_keys(md, cat) == ["gui.card_scope", "help.scope.title", "gui.btn_run"]


def test_skill_labels_regenerates_tables(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    sk = repo / "plugins/p1/skills/s1"
    (sk / "i18n").mkdir(parents=True)
    (sk / "SKILL.md").write_text("Press **Run** (`gui.btn_run`) and `gui.card_scope`.\n", encoding="utf-8")
    tr = sk / "i18n/fr.md"
    tr.write_text("# Titre\n\nTexte.\n", encoding="utf-8")
    other = repo / "plugins/p1/skills/s2"
    other.mkdir(parents=True)
    (other / "SKILL.md").write_text("`gui.btn_run`\n", encoding="utf-8")   # no i18n folder: never created
    monkeypatch.setattr(T, "REPO", repo)
    raw = T.load_locale_raw("fr")
    assert T.skill_labels("fr", check=True) == [tr]
    assert tr.read_text(encoding="utf-8") == "# Titre\n\nTexte.\n"        # --check does not write
    assert T.skill_labels("fr") == [tr]
    text = tr.read_text(encoding="utf-8")
    block = text[text.index(T.LABELS_START):text.index(T.LABELS_END)]
    want_run = raw.get("gui.btn_run") or i18n.CATALOG["gui.btn_run"]
    assert f"| `gui.btn_run` |" in block and T._cell(want_run) in block
    assert block.index("gui.btn_run") < block.index("gui.card_scope")
    assert T.skill_labels("fr") == []                                       # idempotent
    assert T.main(["skill-labels", "fr", "--check"]) == 0
    assert not (other / "i18n").exists()
    tr.write_text(text.replace(T._cell(want_run), "WRONG"), encoding="utf-8")
    assert T.main(["skill-labels", "fr", "--check"]) == 1
    assert T.main(["skill-labels", "xx"]) == 2


def test_label_table_falls_back_to_english_like_the_gui():
    cat = {"k.one": "One <b>bold</b> | pipe", "k.two": "Two"}
    table = T.label_table(["k.one", "k.two"], "de", cat, {"k.two": "Zwei"})
    assert "| `k.one` | One bold \\| pipe | One bold \\| pipe |" in table
    assert "| `k.two` | Two | Zwei |" in table
    assert table.startswith(T.LABELS_START) and table.endswith(T.LABELS_END)


def test_existing_skill_label_tables_are_current():
    for lang in T.LANGS:
        assert T.skill_labels(lang, check=True) == [], lang


# ----------------------------------------------------------------------------------- data strings
def test_data_strings_counts():
    d = T.data_strings()
    iso = d["controls"]["iso-27001-2022.json"]
    assert iso["translatable"] and iso["strings"] == iso["titles"] + iso["assess_notes"] > 0
    assert len(iso["items"]) == iso["controls"]
    cis = d["controls"]["cis-v8.json"]
    assert cis["translatable"] is True and cis["strings"] == 13 and set(cis["translated_titles"]) == set(T.LANGS)
    win = d["hardening"]["windows.json"]
    assert win["strings"] == win["rules"] * 5 and set(win["translated_fields"]) == set(T.LANGS)
    assert d["totals"]["strings_per_locale"] == (sum(e["strings"] for e in d["controls"].values())
                                                 + sum(e["strings"] for e in d["hardening"].values()))
