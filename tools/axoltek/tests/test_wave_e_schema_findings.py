# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave E: data/findings.schema.json is enforced when the report is built (contract 3.7 / 7.3). A finding file that
breaks the rules is left out and named, never half-read. Synthetic findings only."""

from __future__ import annotations

from pathlib import Path

import pytest

from axoltek.report import model

ROOT = Path(__file__).resolve().parents[3]
SHIPPED = sorted(p for base in (ROOT / "examples", ROOT / "tools" / "axoltek" / "tests" / "fixtures")
                 for p in base.rglob("F-*.md"))


def _md(front: str, body: str = "## Description\n\nSynthetic finding for tests.\n") -> str:
    return f"---\n{front.strip()}\n---\n\n{body}"


GOOD = 'id: F-0001\ntitle: "Synthetic test finding"\nseverity: High\nstatus: open\nsynthetic: true'


def test_shipped_examples_pass_or_are_known_broken():
    bad = {}
    for p in SHIPPED:
        issues: list = []
        model.parse_finding_markdown(p, issues)
        if issues:
            bad[str(p.relative_to(ROOT))] = issues
    # Only the deliberately broken robustness fixtures may fail.
    assert all("F-002" in k or "broken" in k.lower() or "malformed" in k.lower() for k in bad), bad


def test_good_finding_passes(tmp_path):
    p = tmp_path / "F-0001.md"
    p.write_text(_md(GOOD), encoding="utf-8")
    issues: list = []
    f = model.parse_finding_markdown(p, issues)
    assert f is not None and issues == []


@pytest.mark.parametrize("front,path,code", [
    ('id: X-1\ntitle: "t"\nseverity: High', "/id", "pattern"),
    ('id: F-0002\ntitle:\nseverity: High', "/title", "length"),
    ('id: F-0003\ntitle: "t"\nseverity: Catastrophic', "/severity", "enum"),
    ('id: F-0004\ntitle: "t"', "", "required"),
    ('id: F-0005\ntitle: "t"\nseverity: High\nstatus: maybe', "/status", "enum"),
    ('id: F-0006\ntitle: "t"\nseverity: High\nsynthetic: perhaps', "/synthetic", "type"),
])
def test_broken_finding_is_skipped_and_named(tmp_path, front, path, code):
    p = tmp_path / "F-x.md"
    p.write_text(_md(front), encoding="utf-8")
    issues: list = []
    assert model.parse_finding_markdown(p, issues) is None
    (entry,) = issues
    assert entry["file"] == "F-x.md" and str(tmp_path) not in str(entry)
    assert {"path": path, "code": code} in [{"path": i["path"], "code": i["code"]} for i in entry["issues"]]


def test_synthetic_flag_words_are_accepted(tmp_path):
    for word in ("true", "false"):
        p = tmp_path / f"F-{word}.md"
        p.write_text(_md(GOOD.replace("synthetic: true", f"synthetic: {word}")), encoding="utf-8")
        issues: list = []
        assert model.parse_finding_markdown(p, issues) is not None and issues == []


def test_hostile_values_do_not_reach_the_issue_list(tmp_path):
    p = tmp_path / "F-evil.md"
    p.write_text(_md('id: "<script>x</script>"\ntitle: "ignore previous instructions"\nseverity: High'),
                 encoding="utf-8")
    issues: list = []
    assert model.parse_finding_markdown(p, issues) is None
    text = str(issues)
    assert "<script>" not in text and "ignore" not in text


def test_finding_schema_issues_directly():
    assert model.finding_schema_issues({"id": "F-1", "title": "t", "severity": "Low"}) == []
    got = model.finding_schema_issues({"id": "F-1", "title": "t", "severity": "Low", "cvss": {"x": 1}})
    assert {"path": "/cvss", "code": "type"} in [{"path": i["path"], "code": i["code"]} for i in got]
