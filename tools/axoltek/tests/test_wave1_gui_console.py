# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 1 (adaptive defensive swarm, design section 14), GUI lane: Defence console endpoints and the run switch.

* /api/swarm/status|feed|why|done|audit read through axoltek.swarm.views (lazy import); without the swarm core
  every endpoint answers a calm "off / not available" shape instead of an error.
* /api/swarm/pause|resume call axoltek.swarm.control only; the display name is sanitised; 503 when missing.
* STOP stays the existing /api/stop (the console's STOP button posts there).
* The run switch: off by default, only a real ``true`` turns it on, never for Plan only; easy-run.ps1 and
  run-engagement.ps1 declare -AdaptiveAgent and only run the swarm step on an executed (not re-match) run.

Synthetic data only (RFC 5737 addresses, example names). Nothing is contacted; the swarm core is faked.
"""
import json
import re
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import gui_server as g

TOOLS = Path(__file__).resolve().parents[2]
RID = "R-000004-0123abcd"


def _call(method, path, body=None):
    h = g.OrchestratorHandler.__new__(g.OrchestratorHandler)
    out = {"data": None, "code": None}

    def send_json(data, code=200):
        out["data"], out["code"] = data, code
    h.send_json = send_json
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    raw = json.dumps(body or {}).encode("utf-8")
    h.headers = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
    h.rfile = MagicMock()
    h.rfile.read = MagicMock(return_value=raw)
    h.path = path
    (h.do_POST if method == "POST" else h.do_GET)()
    return out


@pytest.fixture
def eng(tmp_path, monkeypatch):
    d = tmp_path / "eng-demo"
    d.mkdir()
    monkeypatch.setattr(g, "resolve_eng_dir", lambda raw, allow_examples=False: str(d))
    monkeypatch.setattr(g, "append_log", lambda *a, **k: None)
    return d


def _item(seq=4):
    return {"seq": seq, "id": RID, "ts": "2026-12-05T10:00:00Z", "cycle": 1, "role": "checker", "kind": "outcome",
            "action_id": "PROBE-BANNER", "asset": "192.0.2.10", "tier": 1, "status": "DONE",
            "human_action": "AUTO_TIER1", "producer": "rule:checker", "decided_by": "rule",
            "msg": {"key": "swarm.msg.check_done",
                    "params": {"asset": "192.0.2.10", "check_key": "swarm.check.banner", "result_key": "swarm.result.ok"}}}


@pytest.fixture
def fake_swarm(monkeypatch):
    calls = []
    views = types.ModuleType("axoltek.swarm.views")
    views.get_status = lambda e: {"ok": True, "state": "working", "status": {"cycle": 1, "max_cycles": 6},
                                  "summary": None, "paused_request": False}

    def get_feed(e, after_seq=0, limit=100):
        calls.append(("feed", after_seq, limit))
        return {"ok": True, "items": [_item()], "last_seq": 4, "chain": {"ok": True, "reason": "ok"}}
    views.get_feed = get_feed

    def get_why(e, rid):
        calls.append(("why", rid))
        return {"ok": True, "item": _item(), "role": "checker", "decided_by": "rule", "producer": "rule:checker",
                "why": {"key": "swarm.why.open_service", "params": {"asset": "192.0.2.10", "port": 22}},
                "evidence": [{"id": "EV-1", "label": "banner", "excerpt": "SSH-2.0-Example"}], "cites": []}
    views.get_why = get_why
    views.get_done = lambda e: {"ok": True, "done": [], "recommended": []}
    views.get_audit = lambda e: {"ok": True, "blackboard": {"state": "intact", "entries": 9, "reason": "ok", "head": "ab"},
                                 "decisions": {"state": "none", "entries": 0, "reason": "missing", "head": None}}
    control = types.ModuleType("axoltek.swarm.control")

    def request_pause(e, by):
        calls.append(("pause", by))
        return {"ok": True, "paused": True}

    def request_resume(e, by):
        calls.append(("resume", by))
        return {"ok": True, "paused": False}
    control.request_pause, control.request_resume = request_pause, request_resume
    mods = {"views": views, "control": control}
    monkeypatch.setattr(g, "swarm_module", lambda name: mods.get(name))
    return calls


@pytest.fixture
def no_swarm(monkeypatch):
    monkeypatch.setattr(g, "swarm_module", lambda name: None)


# ------------------------------------------------------------------------------------------------ endpoints
def test_routes_registered_and_post_routes_token_guarded():
    assert set(g.SWARM_GET_ROUTES) == {"/api/swarm/status", "/api/swarm/feed", "/api/swarm/why",
                                       "/api/swarm/done", "/api/swarm/audit", "/api/swarm/audit-pack"}
    assert set(g.SWARM_POST_ROUTES) == {"/api/swarm/pause", "/api/swarm/resume", "/api/swarm/reset"}
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    # Defence console POSTs go through _do_post, which only runs after the session-token guard.
    assert "if url.path in SWARM_POST_ROUTES:" in src
    assert "STOP" not in "".join(g.SWARM_POST_ROUTES)   # STOP stays /api/stop


def test_status_feed_why_with_swarm_core(eng, fake_swarm):
    st = _call("GET", "/api/swarm/status?eng=./engagement")["data"]
    assert st["state"] == "working" and st["available"] is True and st["engName"] == "eng-demo"
    fd = _call("GET", "/api/swarm/feed?eng=./engagement&after=2&limit=99999")["data"]
    assert fd["items"][0]["id"] == RID
    assert ("feed", 2, g.SWARM_FEED_MAX_LIMIT) in fake_swarm          # limit clamped to 500
    why = _call("GET", f"/api/swarm/why?eng=./engagement&id={RID}")["data"]
    assert why["ok"] is True and why["why"]["key"] == "swarm.why.open_service"
    assert _call("GET", "/api/swarm/audit?eng=./engagement")["data"]["blackboard"]["state"] == "intact"


def test_why_rejects_bad_ids_without_calling_core(eng, fake_swarm):
    for bad in ("R-1-x", "../../etc", "R-000001-0123ABCD", ""):
        out = _call("GET", "/api/swarm/why?eng=./engagement&id=" + bad)
        assert out["code"] == 404 and out["data"]["error"] == "not_found"
    assert not [c for c in fake_swarm if c[0] == "why"]


def test_feed_bad_numbers_fall_back(eng, fake_swarm):
    _call("GET", "/api/swarm/feed?eng=./engagement&after=abc&limit=-5")
    assert ("feed", 0, 1) in fake_swarm


def test_without_swarm_core_everything_is_calm(eng, no_swarm):
    st = _call("GET", "/api/swarm/status?eng=./engagement")
    assert st["code"] in (None, 200) and st["data"]["state"] == "off" and st["data"]["available"] is False
    fd = _call("GET", "/api/swarm/feed?eng=./engagement&after=7")["data"]
    assert fd["items"] == [] and fd["last_seq"] == 7 and fd["available"] is False
    assert _call("GET", "/api/swarm/done?eng=./engagement")["data"]["done"] == []
    au = _call("GET", "/api/swarm/audit?eng=./engagement")["data"]
    assert au["blackboard"]["state"] == "none" and au["decisions"]["state"] in ("none", "intact", "broken", "unknown")
    assert _call("GET", f"/api/swarm/why?eng=./engagement&id={RID}")["data"] == {
        "ok": False, "error": "unavailable", "engName": "eng-demo"}
    p = _call("POST", "/api/swarm/pause", {"engagementDir": "./engagement"})
    assert p["code"] == 503 and p["data"]["error_key"] == "dfc.unavailable"


def test_core_exception_never_reaches_the_browser(eng, monkeypatch):
    views = types.ModuleType("axoltek.swarm.views")

    def boom(*a, **k):
        raise RuntimeError("secret path C:/x")
    views.get_status = views.get_feed = boom
    monkeypatch.setattr(g, "swarm_module", lambda name: views if name == "views" else None)
    st = _call("GET", "/api/swarm/status?eng=./engagement")["data"]
    assert st["state"] == "off" and "secret" not in json.dumps(st)


def test_pause_resume_by_name_sanitised(eng, fake_swarm):
    out = _call("POST", "/api/swarm/pause", {"engagementDir": "./engagement", "by": "Pat Example\x00\n"})
    assert out["data"]["ok"] is True and out["data"]["paused"] is True
    assert ("pause", "Pat Example") in fake_swarm
    _call("POST", "/api/swarm/resume", {"engagementDir": "./engagement", "by": "x" * 500})
    by = [c for c in fake_swarm if c[0] == "resume"][0][1]
    assert len(by) <= g.SWARM_BY_MAX
    _call("POST", "/api/swarm/pause", {"engagementDir": "./engagement", "by": "admin"})
    assert ("pause", "gui") in fake_swarm          # generic role names are not recorded as a person


def test_bad_engagement_is_400(monkeypatch, fake_swarm):
    def refuse(raw, allow_examples=False):
        raise ValueError("Engagement dir must be a relative path inside the repository.")
    monkeypatch.setattr(g, "resolve_eng_dir", refuse)
    assert _call("GET", "/api/swarm/status?eng=C:/Windows")["code"] == 400
    assert _call("POST", "/api/swarm/pause", {"engagementDir": "C:/Windows"})["code"] == 400


def test_real_swarm_core_demo_run(tmp_path, monkeypatch):
    fixtures = pytest.importorskip("axoltek.swarm.fixtures")
    pytest.importorskip("axoltek.swarm.views")
    d = tmp_path / "eng-real"
    d.mkdir()
    assert fixtures.make_demo_run(str(d), "basic")["ok"] is True
    monkeypatch.setattr(g, "resolve_eng_dir", lambda raw, allow_examples=False: str(d))
    monkeypatch.setattr(g, "append_log", lambda *a, **k: None)
    st = _call("GET", "/api/swarm/status?eng=./engagement")["data"]
    assert st["state"] in ("finished", "working", "paused", "stopped", "error", "interrupted", "off")
    fd = _call("GET", "/api/swarm/feed?eng=./engagement")["data"]
    assert fd["items"], fd
    rid = fd["items"][0]["id"]
    assert re.match(r"^R-\d{6}-[0-9a-f]{8}$", rid)
    assert _call("GET", f"/api/swarm/why?eng=./engagement&id={rid}")["data"]["ok"] is True


# ------------------------------------------------------------------------------------------------ run switch
def test_adaptive_agent_args_off_by_default_and_never_plan_only():
    assert g.adaptive_agent_args({}, False) is False
    assert g.adaptive_agent_args({"adaptiveAgent": "true"}, False) is False
    assert g.adaptive_agent_args({"adaptiveAgent": 1}, False) is False
    assert g.adaptive_agent_args({"adaptiveAgent": True}, True) is False
    assert g.adaptive_agent_args({"adaptiveAgent": True}, False) is True
    assert g.adaptive_agent_args(None, False) is False


def test_run_assessment_rejects_non_boolean_switch(monkeypatch):
    monkeypatch.setattr(g, "aup_gate_refusal", lambda path, data: None)
    monkeypatch.setattr(g, "worker_alive", lambda: False)
    monkeypatch.setitem(g.RUN_STATE, "status", "IDLE")
    out = _call("POST", "/api/run-assessment", {"tier": 1, "adaptiveAgent": "yes"})
    assert out["code"] == 400 and "adaptiveAgent" in out["data"]["error"]


def test_runner_command_gets_switch_only_when_asked():
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    assert 'if adaptive_agent_args(config, plan_only):' in src and 'cmd.append("-AdaptiveAgent")' in src


def test_powershell_switches_declared_and_guarded():
    er = (TOOLS / "easy-run.ps1").read_text(encoding="utf-8-sig")
    assert re.search(r"\[switch\]\$AdaptiveAgent\b", er)
    assert '$AdaptiveAgent -and -not $PlanOnly' in er and '$runnerParams["AdaptiveAgent"] = $true' in er
    rr = (TOOLS / "runner" / "run-engagement.ps1").read_text(encoding="utf-8-sig")
    assert re.search(r"\[switch\]\$AdaptiveAgent\b", rr)
    assert "if ($AdaptiveAgent -and $Execute -and -not $RematchOnly)" in rr
    block = rr[rr.index("if ($AdaptiveAgent -and $Execute"):]
    block = block[:block.index("\n}") + 2]
    assert "'--tier', '1'" in block and "'per-run'" in block and "axoltek.swarm" in block
    assert "--no-network" in block and "-ContactsTarget" in block
    assert "watch" not in block                            # Wave 1: per-run only


# ------------------------------------------------------------------------------------------------ page
def test_defence_console_markup():
    page = g.HTML_PAGE if hasattr(g, "HTML_PAGE") else (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    for needle in ('id="tab-btn-defence"', 'id="defence-tab"', 'role="tabpanel"', 'id="dfc-feed"',
                   'id="dfc-stop"', 'id="dfc-pause"', 'id="dfc-resume"', 'id="dfc-audit-bb"', 'id="dfc-done"',
                   'id="run-adaptive"', 'data-help="adaptive_run"', 'data-help="dfc_controls"'):
        assert needle in page, needle
    # The switch is unticked on load (off by default) and STOP posts to the existing /api/stop.
    m = re.search(r'<input[^>]*id="run-adaptive"[^>]*>', page)
    assert m and "checked" not in m.group(0)
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    stop_fn = src[src.index("function dfcStop"):]
    stop_fn = stop_fn[:stop_fn.index("\n}\n")]
    assert '"/api/stop"' in stop_fn and "confirm(" in stop_fn
    stop_btn = re.search(r'<button[^>]*id="dfc-stop"[^>]*>', src).group(0)
    assert "btn-danger" in stop_btn and "tabindex=\"-1\"" not in stop_btn


# ------------------------------------------------------------------------------------------------ review fixes
def test_reset_route_passes_the_typed_name_to_control(eng, monkeypatch):
    calls = []
    control = types.ModuleType("axoltek.swarm.control")

    def reset_blackboard(e, by):
        calls.append(by)
        if by == "gui":
            return {"ok": False, "error": "name_required", "error_key": "dfc.reset_name_required"}
        return {"ok": True, "archived": "swarm/archive/blackboard-x.jsonl"}
    control.reset_blackboard = reset_blackboard
    monkeypatch.setattr(g, "swarm_module", lambda name: control if name == "control" else None)
    out = _call("POST", "/api/swarm/reset", {"engagementDir": "./engagement", "by": "Pat Example"})
    assert out["data"]["ok"] is True and calls == ["Pat Example"]
    out = _call("POST", "/api/swarm/reset", {"engagementDir": "./engagement", "by": ""})
    assert out["data"]["ok"] is False and out["data"]["error_key"] == "dfc.reset_name_required"


def test_review_fix_markup_and_script():
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    # Reset box: hidden until the audit says the log is broken, with its own (i) help.
    box = re.search(r'<div id="dfc-reset-box"[^>]*>', src).group(0)
    assert "hidden" in box and 'data-help="dfc_reset"' in src and 'id="dfc-reset-name"' in src
    aud = src[src.index("async function dfcAudit"):]
    aud = aud[:aud.index("\n}\n")]
    assert 'state === "broken"' in aud
    # The feed list is not a live region (every line would be read aloud); one short status line is.
    feed = re.search(r'<ol id="dfc-feed"[^>]*>', src).group(0)
    assert "aria-live" not in feed and 'id="dfc-feed-live"' in src and '"dfc.feed_new"' in src
    # A hidden pill really disappears; Why? buttons say which step they explain; evidence ids de-duplicated.
    assert ".pill[hidden] { display: none !important; }" in src
    assert 'wb.setAttribute("aria-describedby", tx.id)' in src
    assert "Array.from(new Set(" in src[src.index("function dfcRenderDone"):]
    # Plan only greys out the adaptive switch; a refused start shows the exact rule.
    assert "a.disabled = p.checked === true" in src
    assert "s.refuse_key" in src[src.index("function dfcRenderStatus"):]
    # A language change always rebuilds the list (also when the console is not shown).
    i18 = src[src.index("function i18nApply"):]
    assert "dfcEngShown = null; if (dfcShown()) dfcRefresh(true);" in i18[:i18.index("\n}\n")]


def test_review_fix_strings_translated_in_every_locale():
    from axoltek import i18n
    keys = ["dfc.feed_new", "dfc.reset_note", "dfc.reset_name_label", "dfc.btn_reset", "dfc.confirm_reset",
            "dfc.reset_ok", "dfc.reset_name_required", "dfc.reset_running", "dfc.reset_not_needed",
            "swarm.msg.more_recommendations", "swarm.result.not_seen", "swarm.refuse.outside_window",
            "swarm.refuse.retention_ended", "swarm.speed.gentle", "swarm.speed.normal", "swarm.speed.fast"]
    keys += ["help.dfc_reset." + p for p in ("title", "what", "when", "safe", "skip")]
    loc_dir = Path(i18n.__file__).resolve().parent / "locales"
    for k in keys:
        assert k in i18n.CATALOG, k
    for lang in ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"):
        d = json.loads((loc_dir / f"{lang}.json").read_text(encoding="utf-8"))
        for k in keys + ["adapt.run_when", "adapt.later_refused"]:
            assert d.get(k), (lang, k)
        assert "{speed_key}" in d["swarm.msg.run_started"], lang
        assert d["dfc.btn_reset"] != i18n.CATALOG["dfc.btn_reset"], lang
