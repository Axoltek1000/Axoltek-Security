# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""docs/CONFIGURATION.md must list every ``AXOLTEK_*`` name used under ``tools/`` and ``data/``.

Three checks, all on the files in this repository (no network, no environment reads):

The scan covers code and configuration files under ``tools/``, configuration templates under ``data/`` (for
example ``data/alerting/alerting.template.json``, whose ``urlEnv`` / ``tokenEnv`` keys name environment
variables the alert service reads) and the root launchers ``easy-*.ps1/.sh/.bat``.

1. Every ``AXOLTEK_*`` name that appears in one of those files appears somewhere in
   docs/CONFIGURATION.md (a table row, the "fixed on purpose" notes or the "Names that are not environment
   variables" list).
2. Every name on a line that reads or sets the environment (``os.environ``, ``getenv``, ``env.get(...)``,
   ``$env:``, ``${NAME:-...}``, ``*_ENV = "..."`` constants and similar) has its own table row, unless the page
   lists it under "Names that are not environment variables".
3. Every name in a table row is still used somewhere in that code (no stale rows).

Names are compared without leading or trailing underscores, so the template placeholder
``__AXOLTEK_SCRIPT_HASH__`` and the prefix ``AXOLTEK_CRED_*`` are treated as ``AXOLTEK_SCRIPT_HASH`` and
``AXOLTEK_CRED``. The extraction helpers are also tested on small synthetic strings.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, Iterable, Set, Tuple

TOOLS = Path(__file__).resolve().parents[2]
REPO = TOOLS.parent
DATA = REPO / "data"
DOC = REPO / "docs" / "CONFIGURATION.md"
SELF = Path(__file__).resolve()

# Code and configuration files only. Markdown under tools/ is documentation, and logs or caches are not code.
CODE_SUFFIXES = {".py", ".ps1", ".psm1", ".psd1", ".sh", ".bat", ".cmd", ".mjs", ".js", ".json", ".j2",
                 ".html", ".tmpl", ".iss", ".yml", ".yaml", ".in"}
SKIP_DIRS = {"__pycache__", "node_modules", ".pytest_cache"}

# A name ends in a letter or digit, so a trailing "_" (prefix) or "__" (placeholder) is not part of it.
NAME_RE = re.compile(r"AXOLTEK_[A-Za-z0-9_]*[A-Za-z0-9]")
# A line that reads, sets or names an environment variable.
ENV_HINT_RE = re.compile(
    r"environ|getenv|setenv|delenv|\$env:|Env:|\$\{?AXOLTEK_|%AXOLTEK_|\benv\b|\w+_ENV\b|\w+Env\b",
    re.IGNORECASE)
NOT_ENV_HEADING = "## Names that are not environment variables"


def names_in(text: str) -> Set[str]:
    return set(NAME_RE.findall(text))


def env_names_in(text: str) -> Set[str]:
    out: Set[str] = set()
    for line in text.splitlines():
        if "AXOLTEK_" in line and ENV_HINT_RE.search(line):
            out |= names_in(line)
    return out


def doc_names(doc_text: str) -> Tuple[Set[str], Set[str], Set[str]]:
    """(all names on the page, names in a table row, names in the 'not environment variables' section)."""
    table: Set[str] = set()
    exempt: Set[str] = set()
    in_exempt = False
    for line in doc_text.splitlines():
        if line.startswith("## "):
            in_exempt = line.strip() == NOT_ENV_HEADING
        if in_exempt:
            exempt |= names_in(line)
        elif line.lstrip().startswith("|"):
            table |= names_in(line)
    return names_in(doc_text), table, exempt


def iter_code_files(root: Path) -> Iterable[Path]:
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in CODE_SUFFIXES:
            continue
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if p.resolve() == SELF:
            continue
        yield p


def scan_code(root: Path) -> Tuple[Dict[str, Set[str]], Dict[str, Set[str]]]:
    """({name: files using it}, {name: files that read or set it as an environment variable})."""
    used: Dict[str, Set[str]] = {}
    env: Dict[str, Set[str]] = {}
    for p in iter_code_files(root):
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if "AXOLTEK_" not in text:
            continue
        rel = p.relative_to(REPO).as_posix()
        for n in names_in(text):
            used.setdefault(n, set()).add(rel)
        for n in env_names_in(text):
            env.setdefault(n, set()).add(rel)
    return used, env


def scan_all() -> Tuple[Dict[str, Set[str]], Dict[str, Set[str]]]:
    """scan_code over tools/ and data/, plus the root launchers (easy-*.ps1/.sh/.bat), merged."""
    used, env = scan_code(TOOLS)
    extra_used, extra_env = scan_code(DATA) if DATA.is_dir() else ({}, {})
    for p in sorted(REPO.glob("easy-*")):
        if not p.is_file() or p.suffix.lower() not in CODE_SUFFIXES:
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        rel = p.relative_to(REPO).as_posix()
        for n in names_in(text):
            extra_used.setdefault(n, set()).add(rel)
        for n in env_names_in(text):
            extra_env.setdefault(n, set()).add(rel)
    for src, dst in ((extra_used, used), (extra_env, env)):
        for n, files in src.items():
            dst.setdefault(n, set()).update(files)
    return used, env


def _fmt(missing: Dict[str, Set[str]]) -> str:
    return "\n".join(f"  {n}: {', '.join(sorted(files)[:4])}" for n, files in sorted(missing.items()))


# ---- the real check over tools/, data/ and the launchers ---------------------------------------------------------------------------

def test_every_axoltek_name_in_code_is_on_the_page():
    used, _env = scan_all()
    assert used, "found no AXOLTEK_ names under tools/ or data/ (scanner broken?)"
    all_doc, _table, _exempt = doc_names(DOC.read_text(encoding="utf-8"))
    missing = {n: f for n, f in used.items() if n not in all_doc}
    assert not missing, ("These AXOLTEK_ names are used under tools/ or data/ but not listed in docs/CONFIGURATION.md "
                         "(add a table row, or list them under 'Names that are not environment variables'):\n"
                         + _fmt(missing))


def test_every_environment_variable_has_a_table_row():
    _used, env = scan_all()
    assert env, "found no environment reads of AXOLTEK_ names (scanner broken?)"
    _all, table, exempt = doc_names(DOC.read_text(encoding="utf-8"))
    missing = {n: f for n, f in env.items() if n not in table and n not in exempt}
    assert not missing, ("These AXOLTEK_ environment variables are read or set under tools/ or data/ but have no table "
                         "row in docs/CONFIGURATION.md:\n" + _fmt(missing))


def test_no_stale_table_rows():
    used, _env = scan_all()
    _all, table, _exempt = doc_names(DOC.read_text(encoding="utf-8"))
    stale = sorted(n for n in table if n not in used)
    assert not stale, ("docs/CONFIGURATION.md has table rows for AXOLTEK_ names no code under tools/ or data/ "
                       "uses any more (remove or update them): " + ", ".join(stale))


# ---- the helpers on synthetic text (deterministic) --------------------------------------------------------

def test_names_in_strips_prefix_and_placeholder_underscores():
    text = 'x = "__AXOLTEK_DEMO_HASH__"; # stray AXOLTEK_DEMO_* vars; os.environ.get("AXOLTEK_DEMO_ONE")'
    assert names_in(text) == {"AXOLTEK_DEMO_HASH", "AXOLTEK_DEMO", "AXOLTEK_DEMO_ONE"}


def test_env_names_detects_common_read_and_set_forms():
    samples = {
        'v = os.environ.get("AXOLTEK_DEMO_A", "")': "AXOLTEK_DEMO_A",
        "v = os.getenv('AXOLTEK_DEMO_B')": "AXOLTEK_DEMO_B",
        'user = env.get("AXOLTEK_DEMO_C")': "AXOLTEK_DEMO_C",
        'PUBKEY_ENV = "AXOLTEK_DEMO_D"': "AXOLTEK_DEMO_D",
        "$t = $env:AXOLTEK_DEMO_E": "AXOLTEK_DEMO_E",
        'home="${AXOLTEK_DEMO_F:-$HOME/x}"': "AXOLTEK_DEMO_F",
        "Remove-Item Env:AXOLTEK_DEMO_G": "AXOLTEK_DEMO_G",
        'k = self.env.get(str(o.get("keyEnv") or "AXOLTEK_DEMO_H"))': "AXOLTEK_DEMO_H",
        "monkeypatch.setenv('AXOLTEK_DEMO_I', '1')": "AXOLTEK_DEMO_I",
        "set X=%AXOLTEK_DEMO_J%": "AXOLTEK_DEMO_J",
    }
    for line, name in samples.items():
        assert env_names_in(line) == {name}, line
    assert env_names_in('html = html.replace("__AXOLTEK_DEMO_LOGO__", tag)') == set()
    assert env_names_in('const AXOLTEK_DEMO_MENUS = [1, 2];') == set()


def test_env_key_in_a_json_template_counts_as_an_environment_read():
    line = '"webhook": { "urlEnv": "AXOLTEK_DEMO_URL", "tokenEnv": "AXOLTEK_DEMO_TOKEN" }'
    assert env_names_in(line) == {"AXOLTEK_DEMO_URL", "AXOLTEK_DEMO_TOKEN"}


def test_doc_names_separates_tables_and_the_not_env_section():
    doc = "\n".join([
        "# Configuration",
        "Prose mentions AXOLTEK_DEMO_PROSE.",
        "## Operator settings",
        "| Variable | Purpose |",
        "|---|---|",
        "| `AXOLTEK_DEMO_ROW` | demo |",
        NOT_ENV_HEADING,
        "- `AXOLTEK_DEMO_CONST`: a constant.",
        "| `AXOLTEK_DEMO_NOT_A_ROW` | listed in the exempt section |",
        "## Files that hold configuration",
        "| `x.json` | AXOLTEK_DEMO_FILE_ROW |",
    ])
    all_names, table, exempt = doc_names(doc)
    assert table == {"AXOLTEK_DEMO_ROW", "AXOLTEK_DEMO_FILE_ROW"}
    assert exempt == {"AXOLTEK_DEMO_CONST", "AXOLTEK_DEMO_NOT_A_ROW"}
    assert "AXOLTEK_DEMO_PROSE" in all_names and not ({"AXOLTEK_DEMO_PROSE"} & (table | exempt))
