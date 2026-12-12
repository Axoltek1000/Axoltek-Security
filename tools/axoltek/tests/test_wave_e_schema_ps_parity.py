# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave E: the PowerShell schema checker (tools/lib/AxoltekSchema.psm1) gives the same (path, code) issues as the
Python one for every document of a shared corpus (contract 7.3). Runs under every PowerShell found on the machine."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from axoltek import schema_check as sc

ROOT = Path(__file__).resolve().parents[3]
MODULE = ROOT / "tools" / "lib" / "AxoltekSchema.psm1"
SHELLS = [s for s in ("pwsh", "powershell") if shutil.which(s)]

SMALL = {"type": "object", "required": ["a"], "additionalProperties": False, "properties": {
    "a": {"type": "string", "minLength": 2, "maxLength": 5, "pattern": "^[a-z]+$"},
    "n": {"type": "integer", "minimum": 1, "maximum": 10},
    "x": {"type": "number"},
    "e": {"enum": ["red", "green", 3, None]},
    "c": {"const": "fixed"},
    "b": {"type": "boolean"},
    "t": {"type": "string", "format": "date-time"},
    "l": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 3, "uniqueItems": True},
    "m": {"type": ["string", "array"], "items": {"type": "integer"}},
    "o": {"type": "object", "properties": {"k": {"type": "null"}}, "additionalProperties": {"type": "integer"}},
}}


def _small_corpus():
    docs = [
        {"a": "ok"}, {}, [], "str", 5, None, True, {"a": 1}, {"a": "A1"}, {"a": "x"}, {"a": "toolong"},
        {"a": "ok", "n": 0}, {"a": "ok", "n": 11}, {"a": "ok", "n": 5.0}, {"a": "ok", "n": 5.5}, {"a": "ok", "n": True},
        {"a": "ok", "x": "1"}, {"a": "ok", "x": 1}, {"a": "ok", "x": False},
        {"a": "ok", "e": "red"}, {"a": "ok", "e": "blue"}, {"a": "ok", "e": 3}, {"a": "ok", "e": 3.0},
        {"a": "ok", "e": None}, {"a": "ok", "e": "3"},
        {"a": "ok", "c": "fixed"}, {"a": "ok", "c": "other"},
        {"a": "ok", "b": "true"}, {"a": "ok", "b": 0},
        {"a": "ok", "t": "2026-11-02T09:00:00Z"}, {"a": "ok", "t": "2026-02-30T09:00:00Z"},
        {"a": "ok", "t": "2026-11-02"}, {"a": "ok", "t": 7}, {"a": "ok", "t": "2026-11-02T09:00:00.123+13:00"},
        {"a": "ok", "l": []}, {"a": "ok", "l": ["a", "a"]}, {"a": "ok", "l": ["a", 1]},
        {"a": "ok", "l": ["a", "b", "c", "d"]}, {"a": "ok", "l": "a"},
        {"a": "ok", "m": "s"}, {"a": "ok", "m": [1, 2]}, {"a": "ok", "m": [1, "x"]}, {"a": "ok", "m": 3},
        {"a": "ok", "o": {"k": None, "z": 1}}, {"a": "ok", "o": {"k": 1}}, {"a": "ok", "o": {"z": "q"}},
        {"a": "ok", "extra": 1}, {"a": "ok", "we/ird~key": 1},
        {"a": "éé"}, {"a": "ab\U0001F600"},
    ]
    return [(SMALL, d) for d in docs]


def _scope_corpus():
    base = json.loads((ROOT / "examples" / "sample-engagement" / "scope.json").read_text(encoding="utf-8-sig"))
    schema = dict(sc.load_schema("scope"))
    out = [(schema, base)]
    for k in list(base)[:12]:
        d = copy.deepcopy(base)
        d.pop(k)
        out.append((schema, d))
        d = copy.deepcopy(base)
        d[k] = {"wrong": [1, 2]}
        out.append((schema, d))
    return out


def _findings_corpus():
    schema = dict(sc.load_schema("findings"))
    docs = [{"id": "F-0001", "title": "t", "severity": "High"}, {"id": "bad", "title": "", "severity": "x"},
            {"id": "F-1", "title": "t", "severity": "Low", "cvss": 8.8, "assets": ["a", 1], "synthetic": "yes"}]
    return [(schema, d) for d in docs]


CORPUS = _small_corpus() + _scope_corpus() + _findings_corpus()

_PS = r"""
param([string]$Module, [string]$Corpus)
$ErrorActionPreference = 'Stop'
Import-Module $Module -Force
$items = [IO.File]::ReadAllLines($Corpus)
$res = New-Object System.Collections.ArrayList
foreach ($line in $items) {
  if (-not $line) { continue }
  $pair = $line -split "`t", 2
  $schema = ConvertFrom-AxoltekJson -Text $pair[0]
  $doc = ConvertFrom-AxoltekJson -Text $pair[1]
  $issues = @(Test-AxoltekJsonSchema -Document $doc -Schema $schema)
  $list = @($issues | ForEach-Object { ($_.Path + '|' + $_.Code) })
  [void]$res.Add(($list -join "`n"))
}
[Console]::Out.Write(($res | ForEach-Object { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$_)) }) -join ',')
"""


def _run_ps(shell: str, tmp_path: Path, corpus):
    script = tmp_path / "parity.ps1"
    script.write_text(_PS, encoding="utf-8-sig")
    data = tmp_path / "corpus.tsv"
    lines = [json.dumps(s, ensure_ascii=True) + "\t" + json.dumps(d, ensure_ascii=True) for s, d in corpus]
    data.write_text("\n".join(lines) + "\n", encoding="utf-8")
    proc = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script),
                           "-Module", str(MODULE), "-Corpus", str(data)], capture_output=True, timeout=300,
                          shell=False)
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")[-2000:]
    import base64
    parts = proc.stdout.decode("utf-8").strip().split(",")
    out = []
    for p in parts:
        txt = base64.b64decode(p).decode("utf-8") if p else ""
        out.append({tuple(x.split("|", 1)) for x in txt.split("\n") if x})
    return out


def test_corpus_is_big_enough():
    assert len(CORPUS) >= 60


@pytest.mark.skipif(not SHELLS, reason="no PowerShell on this machine")
@pytest.mark.parametrize("shell", SHELLS)
def test_powershell_and_python_agree(shell, tmp_path):
    got = _run_ps(shell, tmp_path, CORPUS)
    assert len(got) == len(CORPUS)
    diffs = []
    for i, ((schema, doc), ps) in enumerate(zip(CORPUS, got)):
        py = {(x.path, x.code) for x in sc.check_with(doc, schema, limit=10_000)}
        if py != ps:
            diffs.append((i, json.dumps(doc)[:120], sorted(py - ps), sorted(ps - py)))
    assert not diffs, diffs


@pytest.mark.skipif(not SHELLS, reason="no PowerShell on this machine")
@pytest.mark.parametrize("shell", SHELLS)
def test_powershell_refuses_unsupported_keywords(shell, tmp_path):
    corpus = [({"type": "object", "oneOf": []}, {}), ({"properties": {"a": {"format": "email"}}}, {"a": "x"})]
    for s, _d in corpus:
        with pytest.raises(sc.SchemaError):
            sc.check_with({}, s)
    got = _run_ps(shell, tmp_path, corpus)
    assert all(any(code == "schema_unsupported" for _p, code in g) for g in got), got
