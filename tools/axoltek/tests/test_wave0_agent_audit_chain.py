# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 0: ai-decisions.jsonl chain checker (shared contract with the GUI badge)."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from axoltek.agent.audit_chain import chain_head, main, verify_chain
from axoltek.agent.loop import AIDecisionRecord, append_ai_decision

CONTRACT_KEYS = {"ok", "entries", "broken_at", "reason"}


def _rec(i, **kw):
    base = dict(id=f"DEC-{i}", timestamp="2026-12-05T00:00:00+00:00", model="none", role="guard",
                prompt_sha256="", input_refs=[], proposal={"n": i}, gate_verdict="APPROVED",
                human_action="AUTO_TIER1", producer="deterministic")
    base.update(kw)
    return AIDecisionRecord(**base)


def _log(tmp_path, n=4):
    for i in range(n):
        append_ai_decision(tmp_path, _rec(i))
    return tmp_path / "ai-decisions.jsonl"


def _lines(p):
    return [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _write_lines(p, lines):
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_intact_chain_ok_and_contract_shape(tmp_path):
    p = _log(tmp_path, 5)
    res = verify_chain(p)
    assert set(res) == CONTRACT_KEYS
    assert res == {"ok": True, "entries": 5, "broken_at": None, "reason": "ok"}
    # engagement folder is accepted too
    assert verify_chain(tmp_path)["ok"] is True


def test_missing_and_empty(tmp_path):
    assert verify_chain(tmp_path / "nope.jsonl") == {"ok": False, "entries": 0, "broken_at": None, "reason": "missing"}
    assert verify_chain(tmp_path)["reason"] == "missing"
    (tmp_path / "ai-decisions.jsonl").write_text("\n\n  \n", encoding="utf-8")
    assert verify_chain(tmp_path) == {"ok": False, "entries": 0, "broken_at": None, "reason": "empty"}


def test_edited_middle_entry_detected(tmp_path):
    p = _log(tmp_path, 4)
    lines = _lines(p)
    obj = json.loads(lines[1])
    obj["gate_verdict"] = "REJECTED_SCOPE"
    lines[1] = json.dumps(obj, ensure_ascii=False)
    _write_lines(p, lines)
    res = verify_chain(p)
    assert res["ok"] is False and res["reason"] == "prev_mismatch" and res["broken_at"] == 3
    assert res["entries"] == 2


def test_deleted_entry_detected(tmp_path):
    p = _log(tmp_path, 4)
    lines = _lines(p)
    del lines[1]
    _write_lines(p, lines)
    res = verify_chain(p)
    assert res["reason"] == "prev_mismatch" and res["broken_at"] == 2


def test_deleted_first_entry_detected(tmp_path):
    p = _log(tmp_path, 3)
    _write_lines(p, _lines(p)[1:])
    res = verify_chain(p)
    assert res["reason"] == "prev_mismatch" and res["broken_at"] == 1


def test_forged_inserted_entry_detected(tmp_path):
    """A forged entry that links correctly to its predecessor still breaks the next link."""
    p = _log(tmp_path, 3)
    lines = _lines(p)
    forged = _rec(99, human_action='APPROVED_BY:["Nobody"]').to_dict()
    forged["prev_entry_sha256"] = hashlib.sha256(lines[0].encode("utf-8")).hexdigest()
    lines.insert(1, json.dumps(forged))
    _write_lines(p, lines)
    res = verify_chain(p)
    assert res["ok"] is False and res["reason"] == "prev_mismatch" and res["broken_at"] == 3


def test_reordered_entries_detected(tmp_path):
    p = _log(tmp_path, 4)
    lines = _lines(p)
    lines[1], lines[2] = lines[2], lines[1]
    _write_lines(p, lines)
    assert verify_chain(p)["reason"] == "prev_mismatch"


def test_tail_edit_and_full_rewrite_need_expected_head(tmp_path):
    p = _log(tmp_path, 3)
    head = chain_head(p)
    assert verify_chain(p, expected_head=head)["ok"] is True
    # edit the last entry: the chain itself still links ...
    lines = _lines(p)
    obj = json.loads(lines[-1])
    obj["human_action"] = 'APPROVED_BY:["Someone"]'
    lines[-1] = json.dumps(obj, ensure_ascii=False)
    _write_lines(p, lines)
    assert verify_chain(p)["ok"] is True
    # ... but not against the anchored head
    res = verify_chain(p, expected_head=head)
    assert res == {"ok": False, "entries": 3, "broken_at": 3, "reason": "hash_mismatch"}


def test_full_forged_rewrite_detected_with_head(tmp_path):
    p = _log(tmp_path, 3)
    head = chain_head(p)
    p.unlink()
    for i in range(3):
        append_ai_decision(tmp_path, _rec(i, gate_verdict="REJECTED_POLICY"))
    assert verify_chain(p)["ok"] is True
    assert verify_chain(p, expected_head=head)["reason"] == "hash_mismatch"


@pytest.mark.parametrize("bad", ["not json at all", "[1, 2, 3]", '{"id": "x"}', '{"prev_entry_sha256": 5}'])
def test_parse_errors(tmp_path, bad):
    p = _log(tmp_path, 2)
    lines = _lines(p) + [bad]
    _write_lines(p, lines)
    res = verify_chain(p)
    assert res["ok"] is False and res["reason"] == "parse_error" and res["broken_at"] == 3


def test_bad_utf8_is_parse_error(tmp_path):
    p = tmp_path / "ai-decisions.jsonl"
    p.write_bytes(b'{"prev_entry_sha256": ""}\n\xff\xfe\xfa\n')
    assert verify_chain(p)["reason"] == "parse_error"


def test_size_cap_fails_closed(tmp_path):
    p = _log(tmp_path, 5)
    res = verify_chain(p, max_bytes=50)
    assert res == {"ok": False, "entries": 0, "broken_at": None, "reason": "too_large"}
    assert verify_chain(p, max_entries=2)["reason"] == "too_large"


@pytest.mark.parametrize("weird", [None, 12345, b"\x00\x01", "", "\x00bad", object()])
def test_never_raises(weird):
    res = verify_chain(weird)
    assert set(res) == CONTRACT_KEYS and res["ok"] is False


def test_crlf_line_endings_verify(tmp_path):
    p = _log(tmp_path, 3)
    raw = p.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    p.write_bytes(raw)
    assert verify_chain(p)["ok"] is True


def test_unicode_line_separators_stay_one_record(tmp_path):
    """U+2028 / U+0085 inside a field must not split a record (writer escapes them)."""
    append_ai_decision(tmp_path, _rec(0, proposal={"banner": "a b\u0085c d"}))
    append_ai_decision(tmp_path, _rec(1))
    res = verify_chain(tmp_path)
    assert res == {"ok": True, "entries": 2, "broken_at": None, "reason": "ok"}
    first = json.loads(_lines(tmp_path / "ai-decisions.jsonl")[0])
    assert first["proposal"]["banner"] == "a b\u0085c d"


def test_gui_style_records_without_producer_verify(tmp_path):
    rec = AIDecisionRecord(id="DEC-HUMAN-1", timestamp="t", model="human:operator", role="operator",
                           prompt_sha256="", input_refs=[], proposal={"id": "P"}, gate_verdict="APPROVED",
                           human_action='APPROVED_BY:["Security Lead"]')
    append_ai_decision(tmp_path, rec)
    append_ai_decision(tmp_path, _rec(1))
    assert verify_chain(tmp_path)["ok"] is True


def test_cli_exit_codes(tmp_path, capsys):
    _log(tmp_path, 2)
    assert main([str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and len(out["head"]) == 64
    assert main([str(tmp_path / "missing.jsonl")]) == 1
    assert json.loads(capsys.readouterr().out)["reason"] == "missing"
    assert main([]) == 2


def test_cli_module_entry_point(tmp_path):
    _log(tmp_path, 2)
    tools_dir = Path(__file__).resolve().parents[2]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(tools_dir) + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run([sys.executable, "-m", "axoltek.agent.audit_chain", str(tmp_path)],
                          capture_output=True, text=True, env=env, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["reason"] == "ok"
