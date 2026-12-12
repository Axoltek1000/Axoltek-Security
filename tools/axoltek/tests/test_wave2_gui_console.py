# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 2 (adaptive defence: local AI in the loop), GUI lane: Defence AI settings, model check, presence and the
run parameters.

* /api/swarm/ai/settings|evaluate and /api/swarm/presence[/clear] go through axoltek.swarm (lazy import) only;
  without the swarm core every read is a calm "not available" answer and every change is a 503 with a key.
* Settings changes are type-checked strictly, an unreadable AI policy never allows AI, errors carry
  ``dai.api.<error>`` keys; nothing is ever guessed.
* A run a person started in the app always passes -AdaptiveAi/-AdaptiveSpeed/-AdaptiveAttended, built from the
  saved settings through write_run_config; any failure means "-AdaptiveAi off" and the run still starts.
* The page: AI-written scripts are disabled on Gentle; the presence heartbeat is 30 s, stops after 10 minutes
  without mouse or keyboard, and is cleared when the page is hidden or closed.

Synthetic data only (example model names, RFC 5737 addresses). Nothing is contacted; the swarm core is faked
(and the real one is exercised only with tmp folders and no network).
"""
import json
import re
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import gui_server as g

TOOLS = Path(__file__).resolve().parents[2]
MODEL = "example-model:3b"
LOGS = []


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
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(g, "resolve_eng_dir", lambda raw, allow_examples=False: str(d))
    monkeypatch.setattr(g, "user_state_dir", lambda: str(state))
    monkeypatch.setattr(g, "report_ai_installed_models", lambda base_url=None: [MODEL, "other-model:1b"])
    LOGS.clear()
    monkeypatch.setattr(g, "append_log", lambda line, *a, **k: LOGS.append(line))
    return d


class FakeCore:
    """Fake lane A modules (contract section 3) that record their calls."""

    def __init__(self):
        self.calls = []
        self.policy = "unrestricted"
        self.validate = {"ok": True}
        self.present = False
        self.write_ok = True
        self.gate = {"passed": False, "evaluated_at": None, "reason_key": "swarm.eval.gate_missing"}
        self.start = {"ok": True, "job_id": "job-0001"}
        self.mods = {}
        ai = types.ModuleType("axoltek.swarm.ai_config")
        ai.normalize_settings = self.normalize
        ai.engagement_policy_id = lambda e: self.policy
        ai.validate_settings = self.validate_settings
        ai.effective = self.effective
        ai.write_run_config = self.write_run_config
        prov = types.ModuleType("axoltek.swarm.providers")
        prov.list_model_choices = self.choices
        ev = types.ModuleType("axoltek.swarm.eval")
        ev.load_results = lambda state_dir: {MODEL: {"status": "passed", "evaluated_at": "2026-12-05T10:00:00Z",
                                                     "roles": {"triage": {"status": "passed", "score": 0.9,
                                                                          "baseline": 0.7},
                                                               "scripter": {"status": "failed"}}},
                                             "<bad name>": {"status": "passed"}}
        ev.start_evaluation = self.start_evaluation
        ev.evaluation_status = lambda job: ({"ok": True, "state": "running", "progress": {"done": 3, "total": 10}}
                                            if job == "job-0001" else
                                            {"ok": True, "state": "done", "progress": {"done": 10, "total": 10},
                                             "result": None, "gate": {"passed": True, "reason_key": None,
                                                                      "secret": "x"}}
                                            if job == "job-0002" else {"ok": False})
        ev.cancel_evaluation = lambda job: self._rec(("cancel", job), {"ok": job == "job-0001"})
        ev.release_gate = lambda state_dir=None: self._rec(("gate", state_dir is not None), self.gate)
        ctl = types.ModuleType("axoltek.swarm.control")
        ctl.mark_present = lambda e, by="gui": self._rec(("present", by), {"ok": True, "at": "2026-12-05T10:00:00Z"})
        ctl.clear_presence = lambda e: self._rec(("clear",), {"ok": True})
        ctl.owner_present = lambda e, **k: self.present
        self.mods = {"ai_config": ai, "providers": prov, "eval": ev, "control": ctl}

    def _rec(self, call, res):
        self.calls.append(call)
        return res

    @staticmethod
    def normalize(raw):
        s = {"ai": "off", "speed": "gentle", "models": {r: "" for r in g.DAI_ROLES}, "scripts": False,
             "cloud": {"explanations": False}}
        if isinstance(raw, dict):
            for k in ("ai", "speed", "scripts"):
                if k in raw:
                    s[k] = raw[k]
            s["models"].update(raw.get("models") or {})
            s["cloud"].update(raw.get("cloud") or {})
        return s

    def validate_settings(self, raw, *, installed, policy_id, eval_results, saved=None):
        self.calls.append(("validate", policy_id, tuple(installed or ())))
        return dict(self.validate, settings=raw) if self.validate.get("ok") else self.validate

    def effective(self, settings, *, policy_id, installed, eval_results, attended=True, present=True):
        self.calls.append(("effective", attended, present))
        return {"ai": settings["ai"], "roles": {}, "scripts": {"on": False, "reason_key": "swarm.scripts.off_setting"},
                "cloud": {"explanations": False}}

    def write_run_config(self, e, settings, *, by, policy_id, installed, eval_results, ollama_url,
                         scripts_unattended=False):
        self.calls.append(("write", by, policy_id, ollama_url))
        if not self.write_ok:
            return {"ok": False, "error": "io_error"}
        return {"ok": True, "ai": settings["ai"], "speed": settings["speed"], "scripts": settings["scripts"]}

    def choices(self, policy_id, installed, eval_results):
        self.calls.append(("choices", policy_id))
        return {"roles": {r: [{"model": MODEL, "eligible": r == "triage", "status": "passed",
                               "reason_key": None, "recommended": r == "triage"}] for r in g.DAI_ROLES},
                "cloud": {"explanations": {"available": False, "reason_key": "swarm.ai.off"}}}

    def start_evaluation(self, model, state_dir, *, policy_id, ollama_url, record=False):
        self.calls.append(("start", model, policy_id, ollama_url) + (("record",) if record else ()))
        return self.start


@pytest.fixture
def core(monkeypatch):
    c = FakeCore()
    monkeypatch.setattr(g, "swarm_module", lambda name: c.mods.get(name))
    return c


@pytest.fixture
def no_core(monkeypatch):
    monkeypatch.setattr(g, "swarm_module", lambda name: None)


def _settings(**kw):
    s = {"engagementDir": "./engagement", "ai": "local", "speed": "normal",
         "models": {"triage": MODEL, "scout": "", "scribe": "", "scripter": ""}, "scripts": False,
         "cloud": {"explanations": False}}
    s.update(kw)
    return s


# ------------------------------------------------------------------------------------------------ routes
def test_routes_are_separate_and_token_guarded():
    assert set(g.SWARM_AI_GET_ROUTES) == {"/api/swarm/ai/settings", "/api/swarm/ai/evaluate"}
    assert set(g.SWARM_AI_POST_ROUTES) == {"/api/swarm/ai/settings", "/api/swarm/ai/evaluate",
                                           "/api/swarm/ai/evaluate/cancel", "/api/swarm/presence",
                                           "/api/swarm/presence/clear"}
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    assert "if url.path in SWARM_AI_POST_ROUTES:" in src
    a = src.index("def _do_post")
    assert src.index("SWARM_AI_POST_ROUTES", a) > a          # dispatched only inside the token-guarded POST path


# ------------------------------------------------------------------------------------------------ settings
def test_get_settings_with_core(eng, core):
    d = _call("GET", "/api/swarm/ai/settings?eng=./engagement")["data"]
    assert d["ok"] is True and d["available"] is True and d["engName"] == "eng-demo"
    assert d["settings"]["ai"] == "off" and d["settings"]["scripts"] is False      # off by default
    assert d["choices"]["roles"]["triage"][0]["model"] == MODEL
    assert d["installedModels"] == [MODEL, "other-model:1b"] and d["ollamaOnline"] is True
    assert d["releaseGate"] == {"passed": False, "evaluated_at": None, "reason_key": "swarm.eval.gate_missing",
                                "source": "release"}
    assert ("gate", True) in core.calls                     # the local (recorded) release check is looked at too
    assert list(d["evalResults"]) == [MODEL]                                       # bad model names dropped
    assert d["evalResults"][MODEL]["roles"]["triage"] == {"status": "passed", "score": 0.9, "baseline": 0.7}
    assert d["evalResults"][MODEL]["roles"]["scout"] == {"status": "untested"}
    assert d["policyReadable"] is True and d["evalAvailable"] is True
    assert ("effective", True, False) in core.calls                                # attended, present from control


def test_without_core_everything_is_calm_and_off(eng, no_core):
    d = _call("GET", "/api/swarm/ai/settings?eng=./engagement")
    assert d["code"] is None or d["code"] == 200
    d = d["data"]
    assert d["ok"] is True and d["available"] is False and d["settings"]["ai"] == "off"
    assert d["releaseGate"]["passed"] is False and d["policyReadable"] is False and d["evalAvailable"] is False
    for path, body in (("/api/swarm/ai/settings", _settings()), ("/api/swarm/ai/evaluate", {"model": MODEL}),
                       ("/api/swarm/presence", {}), ("/api/swarm/presence/clear", {}),
                       ("/api/swarm/ai/evaluate/cancel", {"job": "job-0001"})):
        out = _call("POST", path, dict(body, engagementDir="./engagement"))
        assert out["code"] == 503 and out["data"]["error_key"] == "dai.api.unavailable", path


def test_save_settings_validates_and_persists(eng, core):
    out = _call("POST", "/api/swarm/ai/settings", _settings())
    assert out["code"] == 200 and out["data"]["ok"] is True
    assert out["data"]["settings"]["ai"] == "local" and out["data"]["settings"]["models"]["triage"] == MODEL
    assert ("validate", "unrestricted", (MODEL, "other-model:1b")) in core.calls
    doc = json.loads(Path(g.gui_settings_path()).read_text(encoding="utf-8"))
    assert doc["swarmAi"]["ai"] == "local" and doc["swarmAi"]["updatedAt"]
    assert any("Defence AI settings changed" in line for line in LOGS)
    again = _call("GET", "/api/swarm/ai/settings?eng=./engagement")["data"]
    assert again["settings"]["speed"] == "normal"


@pytest.mark.parametrize("bad", [
    {"ai": "cloud"}, {"ai": True}, {"speed": "turbo"}, {"scripts": "true"}, {"scripts": 1},
    {"models": {"triage": "bad name with spaces"}}, {"models": {"hacker": MODEL}}, {"models": []},
    {"cloud": {"explanations": "yes"}}, {"cloud": {"other": True}}, {"models": {"triage": 3}},
])
def test_bad_values_are_refused_without_calling_core(eng, core, bad):
    out = _call("POST", "/api/swarm/ai/settings", _settings(**bad))
    assert out["code"] == 400 and out["data"]["error_key"] == "dai.api.bad_value"
    assert not [c for c in core.calls if c[0] == "validate"]


@pytest.mark.parametrize("err,code", [("model_not_installed", 409), ("eval_failed", 409), ("eval_untested", 409),
                                      ("policy_blocked", 409), ("bad_value", 400), ("weird_error", 400)])
def test_core_refusals_map_to_keys(eng, core, err, code):
    core.validate = {"ok": False, "error": err, "field": "models.triage"}
    out = _call("POST", "/api/swarm/ai/settings", _settings())
    key = err if err != "weird_error" else "bad_value"
    assert out["code"] == code and out["data"]["error_key"] == f"dai.api.{key}"
    assert out["data"]["field"] == "models.triage"
    assert not Path(g.gui_settings_path()).exists()                       # nothing saved on a refusal


def test_unreadable_policy_never_allows_ai(eng, core):
    core.policy = None
    out = _call("POST", "/api/swarm/ai/settings", _settings())
    assert out["code"] == 409 and out["data"]["error_key"] == "dai.api.policy_blocked"
    # switching everything off still works (never blocked)
    off = _settings(ai="off", models={"triage": "", "scout": "", "scribe": "", "scripter": ""})
    assert _call("POST", "/api/swarm/ai/settings", off)["data"]["ok"] is True
    assert _call("POST", "/api/swarm/ai/evaluate", {"engagementDir": "x", "model": MODEL})["code"] == 409


def test_stale_saved_models_never_block_switching_off_with_the_real_core(eng, monkeypatch):
    """A model saved for two jobs, then the local AI service goes away and the policy cannot be read: Off,
    Fixed rules for one job and a speed change must all still save (the real validate_settings)."""
    import importlib
    ac = importlib.import_module("axoltek.swarm.ai_config")
    real = {"ai_config": ac}
    monkeypatch.setattr(g, "swarm_module", lambda name: real.get(name))
    monkeypatch.setattr(g, "dai_eval_results", lambda: {})
    monkeypatch.setattr(g, "report_ai_installed_models", lambda *a, **k: None)      # service not running
    g.save_dai_settings({"ai": "local", "speed": "normal", "scripts": True,
                         "models": {"triage": MODEL, "scout": MODEL, "scribe": "", "scripter": ""},
                         "cloud": {"explanations": False}})
    monkeypatch.setattr(g, "dai_policy_id", lambda e: None)                       # policy unreadable too
    both = {"triage": MODEL, "scout": MODEL, "scribe": "", "scripter": ""}
    speed = _call("POST", "/api/swarm/ai/settings", _settings(speed="gentle", scripts=True, models=both))
    assert speed["data"]["ok"] is True, speed
    rules = _call("POST", "/api/swarm/ai/settings", _settings(speed="gentle", models=dict(both, triage="")))
    assert rules["data"]["ok"] is True, rules
    off = _call("POST", "/api/swarm/ai/settings", _settings(ai="off", speed="gentle", models=dict(both, triage="")))
    assert off["data"]["ok"] is True and g.dai_saved_settings()["ai"] == "off"
    # Switching AI back on with the stale model is refused (fail closed).
    on = _call("POST", "/api/swarm/ai/settings", _settings(models=both))
    assert on["code"] == 409 and on["data"]["ok"] is False


def test_save_failure_is_reported(eng, core, monkeypatch):
    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(g, "write_private_file", boom)
    out = _call("POST", "/api/swarm/ai/settings", _settings())
    assert out["code"] == 500 and out["data"]["error_key"] == "dai.api.save_failed"


def test_field_names_are_never_echoed_unchecked(eng, core):
    core.validate = {"ok": False, "error": "bad_value", "field": "<script>"}
    out = _call("POST", "/api/swarm/ai/settings", _settings())
    assert "field" not in out["data"]


def test_normalize_falls_back_to_off(no_core):
    assert g.dai_normalize({"ai": "local", "scripts": True}) == g.DAI_DEFAULT


# ------------------------------------------------------------------------------------------------ model check
def test_model_check_round_trip(eng, core):
    out = _call("POST", "/api/swarm/ai/evaluate", {"engagementDir": "./engagement", "model": MODEL})
    assert out["code"] == 200 and out["data"] == {"ok": True, "job": "job-0001", "model": MODEL, "record": False}
    start = [c for c in core.calls if c[0] == "start"][0]
    assert start[1] == MODEL and start[2] == "unrestricted" and start[3].startswith("http://127.0.0.1")
    st = _call("GET", "/api/swarm/ai/evaluate?job=job-0001")["data"]
    assert st["state"] == "running" and st["progress"] == {"done": 3, "total": 10}
    assert _call("GET", "/api/swarm/ai/evaluate?job=nope")["code"] == 404
    assert _call("GET", "/api/swarm/ai/evaluate?job=../../x y")["code"] == 404
    assert _call("POST", "/api/swarm/ai/evaluate/cancel", {"job": "job-0001"})["data"]["ok"] is True
    assert ("cancel", "job-0001") in core.calls


def test_model_check_can_record_the_release_check(eng, core):
    """Gap: the owner completes decision 3 from the GUI (no console): record=True reaches lane A."""
    out = _call("POST", "/api/swarm/ai/evaluate", {"engagementDir": "./engagement", "model": MODEL, "record": True})
    assert out["code"] == 200 and out["data"]["record"] is True
    start = [c for c in core.calls if c[0] == "start"][0]
    assert start[1:3] == (MODEL, "unrestricted") and start[-1] == "record"
    assert _call("POST", "/api/swarm/ai/evaluate", {"model": MODEL, "record": "yes"})["code"] == 400
    st = _call("GET", "/api/swarm/ai/evaluate?job=job-0002")["data"]
    assert st["state"] == "done" and st["gate"] == {"passed": True}          # only the plain pass/fail reaches the page


def test_release_gate_local_source_passes_through(eng, core):
    core.gate = {"passed": True, "evaluated_at": "2026-12-05T10:00:00Z", "reason_key": None, "source": "local"}
    d = _call("GET", "/api/swarm/ai/settings?eng=./engagement")["data"]
    assert d["releaseGate"]["passed"] is True and d["releaseGate"]["source"] == "local"
    core.gate = {"passed": True, "evaluated_at": None, "reason_key": None, "source": "<script>"}
    assert _call("GET", "/api/swarm/ai/settings?eng=./engagement")["data"]["releaseGate"]["source"] == "release"


def test_too_many_models_error_key(eng, core):
    core.validate = {"ok": False, "error": "too_many_models", "field": "models"}
    out = _call("POST", "/api/swarm/ai/settings", _settings())
    assert out["code"] == 409 and out["data"]["error_key"] == "dai.api.too_many_models"


@pytest.mark.parametrize("err,code", [("busy", 409), ("not_loopback", 409), ("policy_blocked", 409),
                                      ("bad_value", 400), ("something", 400)])
def test_model_check_refusals(eng, core, err, code):
    core.start = {"ok": False, "error": err}
    out = _call("POST", "/api/swarm/ai/evaluate", {"engagementDir": "./engagement", "model": MODEL})
    assert out["code"] == code and out["data"]["error_key"].startswith("dai.api.")


def test_model_check_bad_model_or_job_id(eng, core):
    assert _call("POST", "/api/swarm/ai/evaluate", {"model": "a b"})["code"] == 400
    core.start = {"ok": True, "job_id": "../evil"}
    assert _call("POST", "/api/swarm/ai/evaluate", {"model": MODEL})["code"] == 503


# ------------------------------------------------------------------------------------------------ presence
def test_presence_round_trip(eng, core):
    out = _call("POST", "/api/swarm/presence", {"engagementDir": "./engagement", "by": "Pat Example"})
    assert out["data"]["ok"] is True and out["data"]["present"] is True
    assert ("present", "Pat Example") in core.calls
    out = _call("POST", "/api/swarm/presence/clear", {"engagementDir": "./engagement"})
    assert out["data"] == {"ok": True, "present": False, "engName": "eng-demo"}
    assert ("clear",) in core.calls
    assert not [x for x in LOGS if "presence" in x.lower()]          # heartbeats are never logged


def test_presence_with_real_core_is_away_after_clear(tmp_path, monkeypatch):
    control = pytest.importorskip("axoltek.swarm.control")
    d = tmp_path / "eng-real"
    d.mkdir()
    monkeypatch.setattr(g, "resolve_eng_dir", lambda raw, allow_examples=False: str(d))
    monkeypatch.setattr(g, "append_log", lambda *a, **k: None)
    assert control.owner_present(str(d)) is False                         # never present by default
    assert _call("POST", "/api/swarm/presence", {"engagementDir": "x"})["data"]["present"] is True
    assert control.owner_present(str(d)) is True
    _call("POST", "/api/swarm/presence/clear", {"engagementDir": "x"})
    assert control.owner_present(str(d)) is False


# ------------------------------------------------------------------------------------------------ run parameters
def test_adaptive_ai_args_from_saved_settings(eng, core, monkeypatch):
    monkeypatch.setattr(g, "easy_run_supports", lambda p: True)
    argv, used = g.adaptive_ai_args(str(eng), "Pat Example")
    assert argv == ["-AdaptiveAi", "off", "-AdaptiveSpeed", "gentle", "-AdaptiveAttended"]
    assert used == {"ai": "off", "speed": "gentle"}
    assert ("write", "Pat Example", "unrestricted", g.dai_ollama_url()) in core.calls
    _call("POST", "/api/swarm/ai/settings", _settings())
    argv, used = g.adaptive_ai_args(str(eng))
    assert argv[:4] == ["-AdaptiveAi", "local", "-AdaptiveSpeed", "normal"] and argv[-1] == "-AdaptiveAttended"


def test_adaptive_ai_args_failure_means_off(eng, core, monkeypatch):
    monkeypatch.setattr(g, "easy_run_supports", lambda p: True)
    _call("POST", "/api/swarm/ai/settings", _settings())
    core.write_ok = False
    argv, used = g.adaptive_ai_args(str(eng))
    assert argv[:2] == ["-AdaptiveAi", "off"] and used["ai"] == "off"
    assert any("fixed rules only" in x for x in LOGS)


def test_adaptive_ai_args_without_core_or_old_runner(eng, no_core, monkeypatch):
    monkeypatch.setattr(g, "easy_run_supports", lambda p: True)
    assert g.adaptive_ai_args(str(eng))[0][:2] == ["-AdaptiveAi", "off"]
    monkeypatch.setattr(g, "easy_run_supports", lambda p: False)
    assert g.adaptive_ai_args(str(eng)) == ([], None)


def test_runner_command_adds_ai_args_only_with_the_adaptive_switch():
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    a = src.index('cmd.append("-AdaptiveAgent")')
    block = src[a:a + 600]
    assert "adaptive_ai_args(eng_dir" in block and "cmd.extend(ai_argv)" in block
    pre = src[src.rindex("\n", 0, a - 200):a]
    assert "adaptive_agent_args(config, plan_only)" in src[a - 400:a] or "adaptive_agent_args" in pre


def test_powershell_parameters_declared_and_passed():
    er = (TOOLS / "easy-run.ps1").read_text(encoding="utf-8-sig")
    assert re.search(r"\[ValidateSet\('off',\s*'local'\)\]\s*\[string\]\$AdaptiveAi\s*=\s*'off'", er)
    assert re.search(r"\[ValidateSet\('gentle',\s*'normal',\s*'fast'\)\]\s*\[string\]\$AdaptiveSpeed\s*=\s*'gentle'", er)
    assert re.search(r"\[switch\]\$AdaptiveAttended\b", er)
    block = er[er.index("$AdaptiveAgent -and -not $PlanOnly"):]
    block = block[:block.index("\n}") + 2]
    assert '$runnerParams["AdaptiveAi"] = $AdaptiveAi' in block and '$runnerParams["AdaptiveAttended"]' in block
    rr = (TOOLS / "runner" / "run-engagement.ps1").read_text(encoding="utf-8-sig")
    assert re.search(r"\[ValidateSet\('off',\s*'local'\)\]\s*\[string\]\$AdaptiveAi\s*=\s*'off'", rr)
    assert re.search(r"\[switch\]\$AdaptiveAttended\b", rr)
    block = rr[rr.index("if ($AdaptiveAgent -and $Execute"):]
    block = block[:block.index("\n}") + 2]
    assert "'--ai', $AdaptiveAi" in block and "'--speed', $AdaptiveSpeed" in block and "'--attended'" in block
    assert "'--tier', '1'" in block and "watch" not in block
    for text in (er, rr):                                   # Advanced-only: documented as set by the app
        assert re.search(r"\.PARAMETER AdaptiveAi\s+Advanced", text)


def test_sim_launcher_passes_the_ai_switches():
    src = (TOOLS / "tests" / "e2e" / "gui_sim_launcher.py").read_text(encoding="utf-8")
    assert "AdaptiveAi={ai_mode}" in src and '"--ai", ai_mode' in src and '"--speed", ai_speed' in src
    assert '"--no-network"' in src


# ------------------------------------------------------------------------------------------------ page
def _page():
    return (TOOLS / "gui_server.py").read_text(encoding="utf-8")


def _js():
    src = _page()
    a = src.index("function daiReason")
    return src[src.rindex("var daiState", 0, a):src.index("let cachedPresets = [];", a)]


def test_markup_controls_and_help():
    src = _page()
    card = src[src.index('id="dai-card"'):src.index('id="dai-eval-card"')]
    for i in ("dai-ai", "dai-speed", "dai-scripts", "dai-cloud-expl", "dai-presence", "dai-effective"):
        assert f'id="{i}"' in card, i
    for r in g.DAI_ROLES:
        assert f'id="dai-model-{r}"' in card
    for h in ("dai_settings", "dai_ai", "dai_speed", "dai_models", "dai_scripts", "dai_cloud"):
        assert f'data-help="{h}"' in card, h
    assert not re.search(r'id="dai-(scripts|cloud-expl)"[^>]*\bchecked\b', card)        # off by default
    assert '<option value="off"' in card and not re.search(r'<option value="local"[^>]*selected', card)
    ev = src[src.index('id="dai-eval-card"'):]
    ev = ev[:ev.index('id="dai-gate"') + 200]
    for i in ("dai-eval-model", "dai-eval-start", "dai-eval-cancel", "dai-eval-table", "dai-gate"):
        assert f'id="{i}"' in ev, i
    assert 'data-help="dai_eval"' in ev and 'data-help="dai_gate"' in ev
    row = src[src.index('id="run-adaptive-row"'):]
    row = row[:row.index('id="run-adaptive-default"') + 300]
    assert not re.search(r'id="run-adaptive"[^>]*\bchecked\b', row)                       # never ticked in HTML


def test_js_scripts_disabled_on_gentle_and_never_sent():
    js = _js()
    assert 'const gentle = sp.value === "gentle";' in js
    # also greyed out (but still untickable) without a usable model for Writing check scripts (review issue 12)
    assert "sc.disabled = !avail || gentle || !local || (!scripterOk && !sc.checked);" in js
    assert "sc.checked = s.scripts === true && !gentle;" in js
    assert 'body.scripts = byId("dai-scripts").checked === true && body.speed !== "gentle" && body.ai === "local";' in js


def test_js_presence_heartbeat_rules():
    js = _js()
    assert "DAI_HEARTBEAT_MS = 30000" in js and "DAI_IDLE_MS = 10 * 60 * 1000" in js
    assert 'document.visibilityState === "visible"' in js
    assert re.search(r'addEventListener\("visibilitychange".*daiPresenceClear\(\)', js)
    assert re.search(r'addEventListener\("pagehide".*daiPresenceClear\(\)', js)
    assert "keepalive: true" in js and '"/api/swarm/presence/clear"' in js
    assert 's.speed !== "gentle"' in js[js.index("function daiPresenceWanted"):js.index("function daiActive")]
    tick = js[js.index("async function daiPresenceTick"):js.index("async function daiPresenceClear")]
    assert "daiActive()" in tick and "daiPresenceWanted()" in tick


def test_js_run_default_only_when_gate_passed():
    js = _js()
    fn = js[js.index("function daiApplyRunDefault"):]
    fn = fn[:fn.index("\n}") + 2]
    assert "passed" in fn and "daiRunTouched" in fn and "releaseGate" in fn


def test_js_feed_restarts_when_the_run_changes():
    # A new run (e.g. the AI demo run after a fixed-rule run) numbers its feed from 1 again; the console must
    # show it from the top instead of waiting for numbers above the old run's last line.
    # The body lives in dfcRefreshOnce; dfcRefresh only queues calls made while one is running (so a refresh asked
    # for during a refresh is run afterwards instead of being dropped).
    src = _page()
    fn = src[src.index("async function dfcRefreshOnce("):]
    fn = fn[:fn.index("\n}") + 2]
    assert "let reset = eng !== dfcEngShown;" in fn and "if (reset) dfcRunShown = null;" in fn
    assert "if (runId && dfcRunShown && runId !== dfcRunShown) reset = true;" in fn
    assert fn.index("dfcRunShown = runId") < fn.index('"/api/swarm/feed"')


def test_js_refresh_while_busy_is_queued_not_dropped():
    # Regression (M3 review, E2E S15): a refresh asked for while one was running used to return at once, so the
    # console stayed "off" with an empty feed after the run started. It must now run once more afterwards.
    src = _page()
    fn = src[src.index("async function dfcRefresh(force)"):]
    fn = fn[:fn.index("\n}") + 2]
    busy = fn[fn.index("if (dfcBusy)"):]
    busy = busy[:busy.index("dfcBusy = true")]
    assert "return dfcAgain.p" in busy and "return;" not in busy
    assert "dfcAgainForce = dfcAgainForce || !!force" in busy
    assert "finally" in fn and "dfcBusy = false" in fn
    assert "dfcRefresh(f).then(next.done, next.done)" in fn
    assert "await dfcRefreshOnce(force)" in fn


def test_js_ai_text_marked_english_and_source_labels():
    src = _page()
    assert 'lang="en"' in src[src.index("dfc-why-ai") - 2000:src.index("dfc-why-ai") + 3000] or \
        "setAttribute(\"lang\", \"en\")" in src
    for k in ("dfc.src_ai", "dfc.src_rule", "dfc.src_fallback"):
        assert f'key = "{k}"' in src, k
