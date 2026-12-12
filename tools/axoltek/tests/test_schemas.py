# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The two data contracts in data/ hold for every file the repository ships.

* data/scope.schema.json: every scope preset (scopes/), the sample engagement, the runner example and every
  in-repo test fixture scope. Fixtures are found by name, so a new fixture that drifts from the contract fails
  here instead of silently teaching tests a scope shape the product never accepts.
* data/findings.schema.json: the front matter (``key: value`` lines) of every sample finding. Read with
  utf-8-sig, because findings written by Windows PowerShell 5.1 carry a BOM.

Validation uses the pinned ``jsonschema`` from tools/axoltek/requirements.txt (Draft 2020-12, as the schemas
declare). This is a test-time check only: runtime enforcement of the scope contract is a later milestone."""

import json
import re
from pathlib import Path

import jsonschema
import pytest

REPO = Path(__file__).resolve().parents[3]
SCOPE_SCHEMA = REPO / "data" / "scope.schema.json"
FINDINGS_SCHEMA = REPO / "data" / "findings.schema.json"
SAMPLE_ENG = REPO / "examples" / "sample-engagement"
_SKIP_DIRS = {".venv", "node_modules", "__pycache__", ".git", ".pytest_cache"}

# Files that are named like findings but are deliberately NOT finding records: the swarm estates carry a bare
# "CVE hint" (title / cve / asset) that the Hardener reads, without id or severity.
FINDINGS_EXPECTED_INVALID = {
    "tools/tests/fixtures/swarm/mid-size-cloud/findings/F-0.md",
    "tools/tests/fixtures/swarm/small-business-ad/findings/F-0.md",
}


def _load_schema(path):
    schema = json.loads(path.read_text(encoding="utf-8"))
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema)


def _rel(p):
    return p.resolve().relative_to(REPO).as_posix()


def _walk(root, match):
    if not root.is_dir():
        return []
    out = []
    for p in root.rglob("*"):
        if p.is_file() and not (_SKIP_DIRS & set(p.relative_to(root).parts)) and match(p):
            out.append(p)
    return out


def _scope_files():
    found = []
    for top in ("scopes", "examples", "tools"):
        found += _walk(REPO / top, lambda p: p.suffix == ".json" and "scope" in p.name.lower()
                       and "schema" not in p.name.lower())
    return sorted(set(found), key=_rel)


def _finding_files():
    found = []
    for top in ("examples", "tools"):
        found += _walk(REPO / top, lambda p: p.suffix == ".md" and p.parent.name in ("findings", "fx_findings"))
    return sorted(set(found), key=_rel)


def _errors(validator, doc):
    return sorted(f"{'/'.join(str(x) for x in e.absolute_path) or '<root>'}: {e.message}"
                  for e in validator.iter_errors(doc))


_KV = re.compile(r"^([a-z_][a-z0-9_]*):[ \t]*(.*)$")


def parse_front_matter(text, schema):
    """``key: value`` lines (first occurrence wins), typed only where the schema says boolean."""
    props = schema.get("properties", {})
    out = {}
    for line in text.splitlines():
        m = _KV.match(line)
        if not m or m.group(1) in out:
            continue
        key, val = m.group(1), m.group(2).strip()
        typ = props.get(key, {}).get("type")
        if typ == "boolean" and val.lower() in ("true", "false"):
            out[key] = val.lower() == "true"
        else:
            out[key] = val
    return out


SCOPES = _scope_files()
FINDINGS = _finding_files()


# --------------------------------------------------------------------------------------------- scope ---
def test_scope_schema_is_a_valid_schema():
    _load_schema(SCOPE_SCHEMA)


def test_scope_inventory_covers_presets_sample_and_fixtures():
    rel = {_rel(p) for p in SCOPES}
    presets = {_rel(p) for p in (REPO / "scopes").glob("*.json")}
    assert len(presets) >= 8 and presets <= rel
    assert "examples/sample-engagement/scope.json" in rel
    for fx in ("tools/tests/fixtures/swarm/home/scope.json",
               "tools/tests/fixtures/swarm/mid-size-cloud/scope.json",
               "tools/tests/fixtures/swarm/small-business-ad/scope.json",
               "tools/axoltek/tests/fixtures/guard/scope-public.json",
               "tools/axoltek/tests/fixtures/respond/scope.sample.json",
               "tools/axoltek/tests/fixtures/discovery/eng_fixture/fx_scope.json"):
        assert fx in rel, fx


@pytest.mark.parametrize("path", SCOPES, ids=_rel)
def test_every_shipped_scope_matches_the_schema(path):
    v = _load_schema(SCOPE_SCHEMA)
    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    assert _errors(v, doc) == []


@pytest.mark.parametrize("drop", ["engagement", "authorizedBy", "window", "inScopeCidrs", "inScopeHosts",
                                  "inScopeDomains", "outOfScope"])
def test_scope_schema_refuses_a_missing_required_key(drop):
    v = _load_schema(SCOPE_SCHEMA)
    doc = json.loads((SAMPLE_ENG / "scope.json").read_text(encoding="utf-8-sig"))
    assert _errors(v, doc) == []
    doc.pop(drop)
    assert any(drop in e for e in _errors(v, doc))


@pytest.mark.parametrize("patch", [
    {"window": {"start": "2026-01-01T00:00:00Z"}},                                  # no end
    {"window": {"start": "a", "end": "b", "blackouts": [{"start": "a", "end": "b", "x": 1}]}},
    {"maxRatePps": 0},
    {"recommendedTier": 4},
    {"inScopeCidrs": "10.0.0.0/8"},                                                 # not a list
    {"reporting": {"credentialDisclosure": "plaintext"}},
    {"authorization": {"schema": "axoltek.authorization/2"}},
    {"cde": {"hosts": [], "unknown": True}},
])
def test_scope_schema_refuses_bad_values(patch):
    v = _load_schema(SCOPE_SCHEMA)
    doc = json.loads((SAMPLE_ENG / "scope.json").read_text(encoding="utf-8-sig"))
    doc.update(patch)
    assert _errors(v, doc)


# ------------------------------------------------------------------------------------------ findings ---
def test_findings_schema_is_a_valid_schema():
    _load_schema(FINDINGS_SCHEMA)


def test_findings_inventory_includes_the_sample_engagement_and_boms():
    rel = {_rel(p) for p in FINDINGS}
    sample = sorted((SAMPLE_ENG / "findings").glob("*.md"))
    assert len(sample) >= 21 and {_rel(p) for p in sample} <= rel
    # the BOM case is really exercised (PowerShell 5.1 writes one)
    assert sum(1 for p in sample if p.read_bytes()[:3] == b"\xef\xbb\xbf") >= 1
    assert FINDINGS_EXPECTED_INVALID <= rel


@pytest.mark.parametrize("path", FINDINGS, ids=_rel)
def test_every_shipped_finding_matches_the_schema(path):
    v = _load_schema(FINDINGS_SCHEMA)
    doc = parse_front_matter(path.read_text(encoding="utf-8-sig"), v.schema)
    errs = _errors(v, doc)
    if _rel(path) in FINDINGS_EXPECTED_INVALID:
        assert errs, "expected-invalid fixture now validates: remove it from FINDINGS_EXPECTED_INVALID"
        assert any("'id' is a required property" in e for e in errs)
    else:
        assert errs == [], errs
        assert "\ufeff" not in "".join(doc)                  # utf-8-sig: no BOM glued to the first key


def test_bom_is_stripped_before_parsing():
    v = _load_schema(FINDINGS_SCHEMA)
    raw = "\ufeffid: F-0001\ntitle: Example\nseverity: High\n"
    assert _errors(v, parse_front_matter(raw.encode("utf-8").decode("utf-8-sig"), v.schema)) == []
    # read as plain utf-8 the BOM sticks to "id" and the record loses its id: the schema catches it
    assert _errors(v, parse_front_matter(raw, v.schema))


@pytest.mark.parametrize("text", [
    "title: Example\nseverity: High\n",                                    # no id
    "id: F-0001\nseverity: High\n",                                        # no title
    "id: F-0001\ntitle: Example\n",                                        # no severity
    "id: f-0001\ntitle: Example\nseverity: High\n",                        # id pattern
    "id: F-0001\ntitle: \nseverity: High\n",                               # empty title
    "id: F-0001\ntitle: Example\nseverity: Severe\n",                      # severity enum
    "id: F-0001\ntitle: Example\nseverity: High\nstatus: fixed-maybe\n",   # status enum
    "id: F-0001\ntitle: Example\nseverity: High\nsynthetic: yes\n",        # not a boolean
])
def test_findings_schema_refuses_bad_records(text):
    v = _load_schema(FINDINGS_SCHEMA)
    assert _errors(v, parse_front_matter(text, v.schema))
