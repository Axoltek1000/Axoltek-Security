# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave E: data/scope.schema.json is enforced at runtime (contract 3.7 / 7.3). Every shipped scope sample passes; a
scope that breaks the rules refuses every request of the run (fail closed)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from axoltek import schema_check as sc
from axoltek.guard.broker import ActionProposal, BrokerVerdict, GuardBroker, RiskClass

ROOT = Path(__file__).resolve().parents[3]
SAMPLES = [ROOT / "examples" / "sample-engagement" / "scope.json",
           ROOT / "tools" / "runner" / "scope.example.json",
           ROOT / "tools" / "axoltek" / "tests" / "fixtures" / "guard" / "scope-public.json",
           ROOT / "tools" / "axoltek" / "tests" / "fixtures" / "respond" / "scope.sample.json",
           *sorted((ROOT / "tools" / "tests" / "fixtures" / "swarm").glob("*/scope.json"))]


def _load(p: Path):
    return json.loads(p.read_text(encoding="utf-8-sig"))


def _good():
    return _load(ROOT / "examples" / "sample-engagement" / "scope.json")


@pytest.mark.parametrize("path", [p for p in SAMPLES if p.is_file()], ids=lambda p: p.parent.name + "/" + p.name)
def test_every_shipped_scope_sample_passes(path):
    assert sc.check(_load(path), "scope") == ()


def test_demo_live_scope_passes(tmp_path):
    from axoltek.swarm import fixtures_live as fl
    doc = fl.write_live_scope(tmp_path / "eng")
    assert sc.check(doc, "scope") == ()


def test_shipped_schemas_use_only_supported_keywords():
    for name in sc.SCHEMA_FILES:
        assert sc.load_schema(name)


@pytest.mark.parametrize("mutate,code", [
    (lambda d: (d.pop("engagementId", None), d.pop("engagement", None)), "required"),   # both names: a scope may carry both
    (lambda d: d.__setitem__("inScopeCidrs", "192.0.2.0/24"), "type"),
    (lambda d: d.__setitem__("tier", 99), None),
    (lambda d: d.__setitem__("surpriseField", 1), None),
])
def test_broken_scope_gives_pointer_and_code(mutate, code):
    d = _good()
    mutate(d)
    issues = sc.check(d, "scope")
    if code is None:
        return                                           # schema may or may not restrict this one; no crash
    assert issues and any(i.code == code for i in issues)
    for i in issues:
        assert i.code in sc.ISSUE_CODES and i.message_key == "schema.issue." + i.code
        assert i.path == "" or i.path.startswith("/")


def test_enforce_raises_with_message_key():
    d = _good()
    d["inScopeCidrs"] = 7
    with pytest.raises(sc.SchemaError) as e:
        sc.enforce(d, "scope")
    assert e.value.code == "invalid" and e.value.message_key == "schema.scope.invalid"
    assert e.value.first(1)[0]["path"] == "/inScopeCidrs"


def test_issue_list_is_bounded_and_sorted():
    schema = {"type": "array", "items": {"type": "integer"}}
    issues = sc.check_with(["x"] * 500, schema)
    assert len(issues) == sc.MAX_ISSUES
    assert list(issues) == sorted(issues, key=lambda i: (i.path, i.code))


@pytest.mark.parametrize("bad", [{"type": "object", "oneOf": []}, {"$ref": "#/x"}, {"format": "email"},
                                 {"properties": {"a": {"anyOf": []}}}, {"items": {"if": {}}}, {"patternProperties": {}}])
def test_unsupported_keywords_are_refused_not_ignored(bad):
    with pytest.raises(sc.SchemaError) as e:
        sc.check_with({}, bad)
    assert e.value.code == "schema_unsupported"


def test_unknown_schema_name_is_missing():
    with pytest.raises(sc.SchemaError) as e:
        sc.check({}, "nope")
    assert e.value.code == "schema_missing" and e.value.message_key == "schema.schema_missing"


@pytest.mark.parametrize("v,ok", [("2026-11-02T09:00:00Z", True), ("2026-11-02T09:00:00.5+13:00", True),
                                  ("2026-02-30T09:00:00Z", False), ("2026-11-02 09:00:00Z", False),
                                  ("2026-11-02T09:00:00", False), ("2026-11-02T25:00:00Z", False),
                                  ("2026-11-02T09:00:00+24:00", False), (20261102, False)])
def test_date_time_format(v, ok):
    assert sc.is_date_time(v) is ok


def _broker(tmp_path, doc) -> GuardBroker:
    eng = tmp_path / "eng"
    eng.mkdir(parents=True, exist_ok=True)
    (eng / "scope.json").write_text(json.dumps(doc), encoding="utf-8")
    return GuardBroker(eng)


def test_broker_refuses_every_request_on_a_broken_scope(tmp_path):
    d = _good()
    d["inScopeCidrs"] = "not a list"
    b = _broker(tmp_path, d)
    for rc in (RiskClass.R0, RiskClass.R1):
        r = b.evaluate_proposal(ActionProposal(id="P1", tool="t", target="192.0.2.10", args={}, risk_class=rc))
        assert r.verdict == BrokerVerdict.REJECTED_SCOPE and r.reason.startswith("schema.scope.invalid")
        assert "/inScopeCidrs" in r.reason
    assert b.scope_cache["inScopeCidrs"] == []


def test_broker_accepts_a_good_scope(tmp_path):
    b = _broker(tmp_path, _good())
    assert b.schema_refusal() is None
    r = b.evaluate_proposal(ActionProposal(id="P1", tool="t", target="x", args={}, risk_class=RiskClass.R0))
    assert r.verdict == BrokerVerdict.APPROVED


def test_broker_refuses_when_the_schema_cannot_be_read(tmp_path, monkeypatch):
    monkeypatch.setattr(sc, "load_schema", lambda name: (_ for _ in ()).throw(sc.SchemaError(name, code="schema_missing")))
    b = _broker(tmp_path, _good())
    assert b.schema_refusal() == "schema.schema_missing"


def test_broker_audits_the_violation(tmp_path):
    d = copy.deepcopy(_good())
    d["inScopeCidrs"] = 1
    b = _broker(tmp_path, d)
    log = list((b.engagement_dir).rglob("*.jsonl"))
    text = "".join(p.read_text(encoding="utf-8") for p in log)
    assert "schema_violation" in text and "/inScopeCidrs" in text
