# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Translation maintenance helpers (design-F section 2, phase P4). Offline; reads and writes repository
files only.

Run from ``tools/`` (or with ``tools/`` on ``PYTHONPATH``)::

    python -m axoltek.i18n_tools worklist [--json] [--out FILE]
    python -m axoltek.i18n_tools stale --since REV [--write]
    python -m axoltek.i18n_tools stamp FILE [FILE ...] [--status machine|reviewed|native]
    python -m axoltek.i18n_tools skill-labels LANG|all [--check]
    python -m axoltek.i18n_tools data-strings [--out FILE]

* ``worklist``: per locale, the CATALOG keys that are missing, stale (English changed after the
  translation was made) or still identical to English, with counts.
* ``stale --since REV``: compares the English catalog at git revision REV (``git show``, read-only) with
  the current one. A key whose English text changed while its translation stayed as it was at REV is
  stale. ``--write`` records it in ``locales/_meta/_known_gaps.json`` under the ``_stale`` section as
  ``{lang: {key: {"source": <sha12 of the English the translation was made from>, "value": <sha12 of the
  translation>}}}``. tests/test_i18n_tools.py enforces the ratchet: once a translation changes, its
  entry must be removed.
* ``stamp``: writes or refreshes the first-line translation header of a translated user doc
  (``docs/user/<lang>/<page>.md``) or skill file (``plugins/<p>/skills/<s>/i18n/<lang>.md``) exactly
  as tests/test_user_docs_i18n.py expects, and makes sure the two SPDX comment lines follow it.
* ``skill-labels``: regenerates the GUI label table (between ``<!-- labels:start -->`` and
  ``<!-- labels:end -->``) in every existing ``plugins/**/i18n/<lang>.md`` from the locale file, for the
  label keys and help ids its English SKILL.md names. It never creates i18n files.
* ``data-strings``: the English control-catalogue and hardening-rule strings to translate into the
  per-locale sidecars (data/controls/i18n/, data/hardening/i18n/), with counts and current coverage.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

TOOLS = Path(__file__).resolve().parents[1]
REPO = TOOLS.parent
LOCALES = TOOLS / "axoltek" / "locales"
META = LOCALES / "_meta"
KNOWN_GAPS = META / "_known_gaps.json"
REVIEW_STATUS = META / "REVIEW-STATUS.json"
IDENTICAL_OK = META / "_identical_ok.json"
LANGS = ("de", "es", "fr", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant")
STATUSES = ("machine", "reviewed", "native")
STALE_SECTION = "_stale"

USER_DOCS = REPO / "docs" / "user"
ROOT_PAGES = {"quickstart": "QUICKSTART.md", "install": "INSTALL.md"}
# REUSE-IgnoreStart
SPDX = ("<!-- SPDX-License-Identifier: Apache-2.0 -->",
        "<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->")
# REUSE-IgnoreEnd
HEADER_RE = re.compile(r"^<!-- translation: lang=(?P<lang>\S+) source=(?P<source>\S+) "
                       r"source-sha256=(?P<sha>[0-9a-f]{12}) status=(?P<status>\S+) "
                       r"reviewed-by=(?P<by>.*?) -->$")
LABELS_START = "<!-- labels:start -->"
LABELS_END = "<!-- labels:end -->"
_BACKTICK_RE = re.compile(r"`([A-Za-z0-9_.-]+)`")
_HELP_ID_RE = re.compile(r"help id\s+`([a-z0-9][a-z0-9_.-]*)`", re.I)
_TAG_RE = re.compile(r"<[^>]+>")
# Keys whose wording is legal, consent, authorisation or Tier-3 governance: translate faithfully and list
# them in REVIEW-STATUS.json "flagged" for native review (design-F section 2).
REVIEW_KEY_RE = re.compile(r"(legal|consent|licen[cs]e|aup|acceptable_use|authori[sz]|disclaimer|privacy|"
                           r"tier3|tier_3|terms|liabil|warrant|cla\b|binding|attest|certif)", re.I)


# ------------------------------------------------------------------------------------------ basics
def norm(text: str) -> str:
    """Text as hashed and compared: LF line endings, no BOM (same as tests/test_user_docs_i18n.py)."""
    return text.replace("\r\n", "\n").replace("\r", "\n").lstrip("﻿")


def sha12_text(text: str) -> str:
    return hashlib.sha256(norm(text).encode("utf-8")).hexdigest()[:12]


def sha12_file(path: Path) -> str:
    return sha12_text(path.read_text(encoding="utf-8"))


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _dump_json(path: Path, doc: Any) -> None:
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def catalog() -> Dict[str, str]:
    from axoltek import i18n
    return dict(i18n.CATALOG)


def load_locale_raw(lang: str, locales_dir: Path = LOCALES) -> Dict[str, Any]:
    """The locale file exactly as written (never load_catalog, which fills gaps with English)."""
    p = locales_dir / f"{lang}.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}


def known_gaps(path: Path = KNOWN_GAPS) -> Dict[str, Any]:
    return _load_json(path) if path.is_file() else {}


def _identical_ok(lang: str) -> Dict[str, str]:
    doc = _load_json(IDENTICAL_OK) if IDENTICAL_OK.is_file() else {}
    out = dict(doc.get("*") or {})
    out.update(doc.get(lang) or {})
    return out


def _allowed_identical(key: str, allowed: Dict[str, str]) -> bool:
    return key in allowed or any(p.endswith("*") and key.startswith(p[:-1]) for p in allowed)


def _has_text(v: Any) -> bool:
    return isinstance(v, str) and bool(v.strip())


# ------------------------------------------------------------------------------------- stale keys
def _git_show(rev: str, rel: str) -> Optional[str]:
    """File content at ``rev`` (read-only ``git show``), or None when it did not exist there."""
    try:
        res = subprocess.run(["git", "-C", str(REPO), "show", f"{rev}:{rel}"], capture_output=True,
                             check=False, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    return res.stdout.decode("utf-8")


def catalog_at(rev: str) -> Dict[str, str]:
    """English CATALOG (core keys plus locales/en.json extras) as it was at git revision ``rev``.

    The old i18n.py is imported from a private temporary folder (never from the working tree)."""
    src = _git_show(rev, "tools/axoltek/i18n.py")
    if src is None:
        raise ValueError(f"tools/axoltek/i18n.py not found at {rev}")
    en = _git_show(rev, "tools/axoltek/locales/en.json")
    with tempfile.TemporaryDirectory(prefix="axoltek-i18n-") as tmp:
        d = Path(tmp)
        (d / "locales").mkdir()
        (d / "i18n_old.py").write_text(src, encoding="utf-8")
        if en is not None:
            (d / "locales" / "en.json").write_text(en, encoding="utf-8")
        mod_name = "_axoltek_i18n_at_" + re.sub(r"\W", "_", rev)
        spec = importlib.util.spec_from_file_location(mod_name, d / "i18n_old.py")
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        return dict(mod.CATALOG)


def compute_stale(old_en: Dict[str, str], new_en: Dict[str, str], old_raw: Dict[str, Any],
                  cur_raw: Dict[str, Any]) -> Dict[str, Dict[str, str]]:
    """``{key: {"source", "value"}}`` for one locale: the English text changed between the two catalogs,
    the translation exists now and is exactly what it was before the change (nobody re-translated it),
    and it is not simply the new English text. Keys new in ``new_en`` are never stale (they are missing)."""
    out: Dict[str, Dict[str, str]] = {}
    for key, en in new_en.items():
        old = old_en.get(key)
        if old is None or old == en:
            continue
        val = cur_raw.get(key)
        if not _has_text(val) or val == en or old_raw.get(key) != val:
            continue
        out[key] = {"source": sha12_text(old), "value": sha12_text(val)}
    return out


def stale_since(rev: str) -> Dict[str, Dict[str, Dict[str, str]]]:
    old_en = catalog_at(rev)
    new_en = catalog()
    out = {}
    for lang in LANGS:
        old_txt = _git_show(rev, f"tools/axoltek/locales/{lang}.json")
        old_raw = json.loads(old_txt) if old_txt else {}
        out[lang] = compute_stale(old_en, new_en, old_raw, load_locale_raw(lang))
    return out


def write_stale(found: Dict[str, Dict[str, Dict[str, str]]], rev: str, path: Path = KNOWN_GAPS) -> int:
    """Merge ``found`` into the ``_stale`` section of _known_gaps.json; returns the number recorded."""
    doc = known_gaps(path)
    sec = dict(doc.get(STALE_SECTION) or {})
    sec["_comment"] = (
        "Stale translations: the English text changed after these were translated (detected with "
        "'python -m axoltek.i18n_tools stale --since <rev>'). Shape: {lang: {key: {source: sha12 of the "
        "English the translation was made from, value: sha12 of the translation}}}. Re-translate the key, "
        "then remove its entry; tests/test_i18n_tools.py fails while a changed translation is still listed. "
        f"Last detection: since {rev}.")
    total = 0
    for lang in LANGS:
        cur = dict(sec.get(lang) or {})
        cur.update(found.get(lang) or {})
        if cur:
            sec[lang] = {k: cur[k] for k in sorted(cur)}
            total += len(cur)
        else:
            sec.pop(lang, None)
    doc[STALE_SECTION] = sec
    _dump_json(path, doc)
    return total


def stale_entries(lang: str, gaps: Optional[Dict[str, Any]] = None,
                  raw: Optional[Dict[str, Any]] = None) -> List[str]:
    """Recorded stale keys of ``lang`` whose translation is still the one recorded (not yet redone)."""
    gaps = gaps if gaps is not None else known_gaps()
    raw = raw if raw is not None else load_locale_raw(lang)
    rec = (gaps.get(STALE_SECTION) or {}).get(lang) or {}
    return sorted(k for k, v in rec.items()
                  if isinstance(v, dict) and _has_text(raw.get(k)) and sha12_text(raw[k]) == v.get("value"))


# --------------------------------------------------------------------------------------- worklist
def worklist() -> Dict[str, Dict[str, Any]]:
    """Per locale: missing, stale and untranslated-identical keys, review candidates and counts."""
    cat = catalog()
    gaps = known_gaps()
    out: Dict[str, Dict[str, Any]] = {}
    for lang in LANGS:
        raw = load_locale_raw(lang)
        allowed = _identical_ok(lang)
        missing = sorted(k for k in cat if not _has_text(raw.get(k)))
        identical = sorted(k for k, en in cat.items()
                           if _has_text(raw.get(k)) and raw[k] == en and not _allowed_identical(k, allowed))
        stale = [k for k in stale_entries(lang, gaps, raw) if k in cat]
        recorded = gaps.get(lang) or {}
        unrecorded = sorted(k for k in missing if "missing" not in (recorded.get(k) or []))
        todo = set(missing) | set(stale) | set(identical)
        review = sorted(k for k in todo if REVIEW_KEY_RE.search(k))
        out[lang] = {
            "missing": missing, "stale": stale, "untranslated_identical": identical,
            "review_candidates": review, "unrecorded_missing": unrecorded,
            "counts": {"missing": len(missing), "stale": len(stale), "untranslated_identical": len(identical),
                       "review_candidates": len(review), "unrecorded_missing": len(unrecorded),
                       "total_to_translate": len(todo), "catalog": len(cat)},
        }
    return out


# ------------------------------------------------------------------------------------------ stamp
def source_for(path: Path) -> Tuple[str, str]:
    """``(lang, source path relative to the repository)`` for a translated user doc or skill file."""
    p = Path(path).resolve()
    try:
        rel = p.relative_to(REPO.resolve()).as_posix()
    except ValueError:
        raise ValueError(f"{path}: not inside the repository") from None
    m = re.fullmatch(r"docs/user/([A-Za-z-]+)/([a-z0-9-]+)\.md", rel)
    if m and m.group(1) in LANGS:
        page = m.group(2)
        return m.group(1), ROOT_PAGES.get(page, f"docs/user/en/{page}.md")
    m = re.fullmatch(r"(plugins/[^/]+/skills/[^/]+)/i18n/([A-Za-z-]+)\.md", rel)
    if m and m.group(2) in LANGS:
        return m.group(2), f"{m.group(1)}/SKILL.md"
    raise ValueError(f"{rel}: not a translated user doc (docs/user/<lang>/<page>.md) or skill file "
                     "(plugins/<p>/skills/<s>/i18n/<lang>.md)")


def _review_status(lang: str) -> str:
    try:
        st = (_load_json(REVIEW_STATUS).get(lang) or {}).get("status")
    except (OSError, ValueError):
        st = None
    return st if st in STATUSES else "machine"


def header_line(lang: str, source_rel: str, sha: str, status: str, reviewed_by: str = "") -> str:
    return (f"<!-- translation: lang={lang} source={source_rel} source-sha256={sha} status={status} "
            f"reviewed-by={reviewed_by} -->")


def stamp_text(text: str, lang: str, source_rel: str, sha: str, status: Optional[str] = None) -> str:
    """``text`` with a fresh translation header on line 1 and the SPDX lines on lines 2-3."""
    lines = norm(text).split("\n")
    m = HEADER_RE.match(lines[0]) if lines else None
    old_status, old_by = (m.group("status"), m.group("by").strip()) if m else (None, "")
    if m:
        lines = lines[1:]
    st = status or old_status or _review_status(lang)
    if st not in STATUSES:
        raise ValueError(f"status {st!r} must be one of {STATUSES}")
    by = "" if st == "machine" else old_by
    if tuple(lines[:2]) != SPDX:
        head = [ln for ln in lines[:4] if ln not in SPDX]      # drop misplaced SPDX lines near the top
        lines = list(SPDX) + head + lines[4:]
    return "\n".join([header_line(lang, source_rel, sha, st, by)] + lines)


def stamp(path: Path, status: Optional[str] = None) -> bool:
    """Write the header into ``path``; True when the file changed."""
    lang, src = source_for(path)
    src_path = REPO / src
    if not src_path.is_file():
        raise ValueError(f"{path}: English source {src} does not exist")
    old = Path(path).read_text(encoding="utf-8")
    new = stamp_text(old, lang, src, sha12_file(src_path), status)
    if new == norm(old) and "\r" not in old and not old.startswith("﻿"):
        return False
    Path(path).write_text(new, encoding="utf-8", newline="\n")
    return True


# ----------------------------------------------------------------------------------- skill labels
def skill_label_keys(skill_md: str, cat: Optional[Dict[str, str]] = None) -> List[str]:
    """CATALOG keys a SKILL.md names, in order of first use: backticked label keys plus
    ``help.<id>.title`` for every "help id `<id>`" mention."""
    cat = cat if cat is not None else catalog()
    hits: List[Tuple[int, str]] = []
    for m in _BACKTICK_RE.finditer(skill_md):
        if m.group(1) in cat:
            hits.append((m.start(), m.group(1)))
    for m in _HELP_ID_RE.finditer(skill_md):
        k = f"help.{m.group(1)}.title"
        if k in cat:
            hits.append((m.start(), k))
    seen: List[str] = []
    for _, k in sorted(hits):
        if k not in seen:
            seen.append(k)
    return seen


def _cell(s: str) -> str:
    s = html.unescape(_TAG_RE.sub("", s))
    return " ".join(s.split()).replace("|", "\\|")


def label_table(keys: Iterable[str], lang: str, cat: Optional[Dict[str, str]] = None,
                raw: Optional[Dict[str, Any]] = None) -> str:
    """The marker-delimited table: key, English text, the text the GUI shows in ``lang``."""
    from axoltek.i18n import LANGUAGES
    cat = cat if cat is not None else catalog()
    raw = raw if raw is not None else load_locale_raw(lang)
    rows = [LABELS_START,
            "<!-- Generated by: python -m axoltek.i18n_tools skill-labels " + lang + " (do not edit by hand) -->",
            f"| Key | English | {LANGUAGES.get(lang, lang)} |", "|---|---|---|"]
    for k in keys:
        shown = raw[k] if _has_text(raw.get(k)) else cat[k]   # what the GUI really shows (English fallback)
        rows.append(f"| `{k}` | {_cell(cat[k])} | {_cell(shown)} |")
    rows.append(LABELS_END)
    return "\n".join(rows)


def apply_label_table(text: str, table: str) -> str:
    text = norm(text)
    i, j = text.find(LABELS_START), text.find(LABELS_END)
    if i != -1 and j != -1 and j > i:
        return text[:i] + table + text[j + len(LABELS_END):]
    return text.rstrip("\n") + "\n\n" + table + "\n"


def skill_i18n_files(lang: str) -> List[Tuple[Path, Path]]:
    """``[(SKILL.md, i18n/<lang>.md)]`` for every skill that already has that translation file."""
    out = []
    for skill in sorted((REPO / "plugins").glob("*/skills/*/SKILL.md")):
        tr = skill.parent / "i18n" / f"{lang}.md"
        if tr.is_file():
            out.append((skill, tr))
    return out


def skill_labels(lang: str, check: bool = False) -> List[Path]:
    """Regenerate (or with ``check`` only detect) out-of-date label tables; returns the files affected."""
    if lang not in LANGS:
        raise ValueError(f"unknown language {lang!r} (expected one of {', '.join(LANGS)})")
    cat = catalog()
    raw = load_locale_raw(lang)
    changed = []
    for skill, tr in skill_i18n_files(lang):
        keys = skill_label_keys(skill.read_text(encoding="utf-8"), cat)
        old = tr.read_text(encoding="utf-8")
        new = apply_label_table(old, label_table(keys, lang, cat, raw))
        if new != old:
            changed.append(tr)
            if not check:
                tr.write_text(new, encoding="utf-8", newline="\n")
    return changed


# ----------------------------------------------------------------------------------- data strings
def data_strings() -> Dict[str, Any]:
    """English strings to translate into the control and hardening sidecars, with counts and the
    current per-locale coverage."""
    from axoltek.governance import crosswalk as X
    from axoltek.patch import hardening_rules as H
    cats = X.load_catalogues()
    controls: Dict[str, Any] = {}
    for fw, cat in sorted(cats.items(), key=lambda kv: kv[1]["file"]):
        live = {cid: c for cid, c in cat["controls"].items()}
        titles = sum(1 for c in live.values() if c.get("title"))
        notes = sum(1 for c in live.values() if c.get("assess_note"))
        ok = X.catalogue_translatable(cat)
        entry: Dict[str, Any] = {
            "framework": fw, "translatable": ok, "title_policy": cat.get("title_policy"),
            "controls": len(live), "titles": titles, "assess_notes": notes,
            "strings": (titles + notes) if ok else 0,
            "characters": sum(len(c.get("title") or "") + len(c.get("assess_note") or "")
                              for c in live.values()) if ok else 0,
            "sidecar": f"data/controls/i18n/<lang>/{Path(cat['file']).stem}.json",
        }
        if not ok:
            entry["reason"] = ("official short names of another publisher; titles stay as published"
                               if cat.get("title_policy") else
                               "no own-words title_policy; titles stay English until the catalogue is "
                               "rewritten in Axoltek's own words")
        else:
            cov = {}
            for lang in LANGS:
                side = X._load_control_sidecar(X._dir_key(None), lang, cat["file"])
                cov[lang] = sum(1 for cid in live if (side.get(cid) or {}).get("title"))
            entry["translated_titles"] = cov
            entry["items"] = {cid: {f: c[f] for f in X.SIDECAR_FIELDS if c.get(f)} for cid, c in live.items()}
        controls[cat["file"]] = entry
    rules: Dict[str, Any] = {}
    try:
        all_rules = H.load_rules()
    except ValueError:
        all_rules = []
    for name in H.RULE_FILES:
        platform = Path(name).stem
        rs = [r for r in all_rules if r.get("platform") == platform]
        fields = ("title",) + H.TEXT_FIELDS
        cov = {}
        for lang in LANGS:
            side = H._load_rule_sidecar(str(H.RULES_DIR), lang, platform)
            cov[lang] = sum(len(side.get(r["id"]) or {}) for r in rs)
        rules[name] = {"rules": len(rs), "fields": list(fields), "strings": len(rs) * len(fields),
                       "characters": sum(len(r[f]) for r in rs for f in fields),
                       "sidecar": f"data/hardening/i18n/<lang>/{name}", "translated_fields": cov,
                       "items": {r["id"]: {f: r[f] for f in fields} for r in rs}}
    total = sum(e["strings"] for e in controls.values()) + sum(e["strings"] for e in rules.values())
    return {"schema": "axoltek.i18n-data-strings/1", "locales": list(LANGS),
            "controls": controls, "hardening": rules,
            "totals": {"strings_per_locale": total, "strings_all_locales": total * len(LANGS)}}


# ------------------------------------------------------------------------------------------- CLI
def _write_or_print(doc: Any, out: Optional[str]) -> None:
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if out:
        Path(out).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {out}")
    else:
        sys.stdout.write(text)


def main(argv: Optional[List[str]] = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except Exception:
        pass
    ap = argparse.ArgumentParser(prog="python -m axoltek.i18n_tools",
                                 description="Translation maintenance: worklist, stale keys, doc headers, skill labels.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("worklist", help="missing / stale / identical keys per locale")
    w.add_argument("--json", action="store_true", help="print the full key lists as JSON")
    w.add_argument("--out", default=None, help="write the JSON worklist to this file")
    s = sub.add_parser("stale", help="keys whose English changed since a git revision")
    s.add_argument("--since", required=True, help="git revision the translations were made against")
    s.add_argument("--write", action="store_true", help="record them in locales/_meta/_known_gaps.json")
    st = sub.add_parser("stamp", help="write the translation header of translated docs / skill files")
    st.add_argument("files", nargs="+")
    st.add_argument("--status", choices=STATUSES, default=None,
                    help="header status (default: keep the current one, else REVIEW-STATUS.json)")
    sl = sub.add_parser("skill-labels", help="regenerate GUI label tables in plugins/**/i18n/<lang>.md")
    sl.add_argument("lang", help="locale code, or 'all'")
    sl.add_argument("--check", action="store_true", help="only report out-of-date tables (exit 1 if any)")
    ds = sub.add_parser("data-strings", help="control / hardening strings to translate")
    ds.add_argument("--out", default=None, help="write the JSON to this file")
    args = ap.parse_args(argv)

    if args.cmd == "worklist":
        wl = worklist()
        if args.json or args.out:
            _write_or_print({lang: {k: v for k, v in d.items()} for lang, d in wl.items()}, args.out)
        if not args.json:
            print(f"{'lang':8} {'missing':>8} {'stale':>6} {'identical':>9} {'review':>7} {'unrecorded':>10}")
            for lang, d in wl.items():
                c = d["counts"]
                print(f"{lang:8} {c['missing']:>8} {c['stale']:>6} {c['untranslated_identical']:>9} "
                      f"{c['review_candidates']:>7} {c['unrecorded_missing']:>10}")
        return 0
    if args.cmd == "stale":
        try:
            found = stale_since(args.since)
        except ValueError as exc:
            print(f"stale: {exc}", file=sys.stderr)
            return 2
        for lang in LANGS:
            print(f"{lang:8} {len(found.get(lang) or {}):>5} stale")
        if args.write:
            print(f"recorded {write_stale(found, args.since)} stale entr(ies) in {KNOWN_GAPS.name}")
        return 0
    if args.cmd == "stamp":
        rc = 0
        for f in args.files:
            try:
                print(f"{'stamped' if stamp(Path(f), args.status) else 'unchanged'}: {f}")
            except (OSError, ValueError) as exc:
                print(f"stamp: {exc}", file=sys.stderr)
                rc = 1
        return rc
    if args.cmd == "skill-labels":
        langs = list(LANGS) if args.lang == "all" else [args.lang]
        changed: List[Path] = []
        try:
            for lang in langs:
                changed += skill_labels(lang, check=args.check)
        except ValueError as exc:
            print(f"skill-labels: {exc}", file=sys.stderr)
            return 2
        for p in changed:
            print(f"{'out of date' if args.check else 'updated'}: {p.relative_to(REPO).as_posix()}")
        if not changed:
            print("label tables up to date")
        return 1 if (args.check and changed) else 0
    if args.cmd == "data-strings":
        _write_or_print(data_strings(), args.out)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
