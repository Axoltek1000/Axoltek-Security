# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 3 gap review, GUI lane.

* "Create the operator key" in the Tier-2 policy wizard calls /api/trust/init-keys with guiCreate: true, so a
  GUI-only owner can create the engagement's signing key with a typed passphrase and then sign t2-policy.json.
  That mode needs a real name, a passphrase of at least 10 characters (never an unencrypted key), never
  rotates an existing key and needs a readable scope (which is signed at once). Every refusal has an error_key.
* The "Needs your OK" card shows a translated "list is full" note at the cap, and the phone-link box says plainly
  that setting up the second person / alert service from the app comes in a later version.

Synthetic data only (example names, RFC 5737 addresses); keys live in pytest's tmp folder, never ~/.axoltek.
"""
import json
import re
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import gui_server as g
from axoltek.i18n import CATALOG

TOOLS = Path(__file__).resolve().parents[2]
REPO = TOOLS.parent
LOCALES = ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant")
HELP_PARTS = ("title", "what", "when", "safe", "skip")
FIRST = "Alex Example"
PASS = "example passphrase for tests"
LOGS = []
DRAFT = {"operator": FIRST, "days": 7, "classes": {"PROBE-HTTP-GET": {"mode": "ask", "limit": 3}},
         "targets": ["192.0.2.0/28"]}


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
    fa = pytest.importorskip("axoltek.swarm.fixtures_approvals")
    d = tmp_path / "eng-demo"
    d.mkdir()
    (d / "scope.json").write_text(json.dumps(fa.DEMO_SCOPE, indent=2), encoding="utf-8")
    keys = tmp_path / "keys"
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(g, "resolve_eng_dir", lambda raw, allow_examples=False: str(d))
    monkeypatch.setattr(g, "operator_keys_dir", lambda: str(keys))
    monkeypatch.setattr(g, "user_state_dir", lambda: str(state))
    monkeypatch.setattr(g, "scope_run_busy", lambda: False)
    LOGS.clear()
    monkeypatch.setattr(g, "append_log", lambda line, *a, **k: LOGS.append(line))
    return d, keys


def _create(**over):
    body = {"engagementDir": "local:eng-demo", "passphrase": PASS, "signerName": FIRST, "guiCreate": True}
    body.update(over)
    return _call("POST", "/api/trust/init-keys", body)


@pytest.mark.parametrize("over,key,code", [
    ({"signerName": ""}, "t2w.api.name_required", 400),
    ({"signerName": "admin"}, "t2w.api.name_required", 400),
    ({"passphrase": "short"}, "t2w.api.key_pass_short", 400),
    ({"passphrase": "", "allowUnencryptedKey": True}, "t2w.api.key_pass_short", 400),
    ({"passphrase": 12345678901}, "t2w.api.passphrase_required", 400),
])
def test_gui_create_refusals_write_nothing(eng, over, key, code):
    d, keys = eng
    r = _create(**over)
    assert r["code"] == code and r["data"]["error_key"] == key, r
    assert not (d / "operator.pub").exists() and not keys.exists()


def test_gui_create_needs_a_scope(eng):
    d, keys = eng
    (d / "scope.json").unlink()
    r = _create()
    assert r["code"] == 409 and r["data"]["error_key"] == "t2w.api.key_no_scope"
    assert not (d / "operator.pub").exists()


def test_gui_create_refused_while_a_run_is_busy(eng, monkeypatch):
    d, _ = eng
    monkeypatch.setattr(g, "scope_run_busy", lambda: True)
    r = _create()
    assert r["code"] == 409 and r["data"]["error_key"] == "t2w.api.key_busy"
    assert not (d / "operator.pub").exists()


def test_gui_create_then_sign_policy_end_to_end(eng):
    """The whole GUI-only path: create the key, the wizard turns on, sign t2-policy.json with the same passphrase."""
    pytest.importorskip("axoltek.trust.t2policy")
    d, keys = eng
    r = _call("GET", "/api/swarm/policy?eng=x")
    assert r["data"]["choices"]["signed_engagement"] is False
    r = _create()
    assert r["code"] == 200 and r["data"]["ok"] and r["data"]["encrypted"] is True, r
    assert (d / "operator.pub").is_file() and (d / "scope.json.sig").is_file()
    assert "scope.json" in r["data"]["signedFiles"]
    assert len(list(keys.glob("operator-*.key"))) == 1
    blob = json.dumps(r["data"]) + "\n".join(LOGS)
    assert PASS not in blob
    assert any("Operator key created" in line and FIRST in line for line in LOGS)
    # the private key file is encrypted with the passphrase (the passphrase text is not in it)
    assert PASS.encode() not in next(keys.glob("operator-*.key")).read_bytes()
    r = _call("GET", "/api/swarm/policy?eng=x")
    assert r["data"]["choices"]["signed_engagement"] is True
    r = _call("POST", "/api/trust/sign", {"filename": "t2-policy.json", "draft": DRAFT, "signerName": FIRST,
                                          "passphrase": "wrong passphrase here"})
    assert r["code"] == 403 and r["data"]["error_key"] == "t2w.api.key_locked"
    r = _call("POST", "/api/trust/sign", {"filename": "t2-policy.json", "draft": DRAFT, "signerName": FIRST,
                                          "passphrase": PASS})
    assert r["code"] == 200 and r["data"]["summary"]["state"] == "valid", r
    assert PASS not in json.dumps(r["data"]) + "\n".join(LOGS)


def test_gui_create_never_rotates_or_stores_unencrypted(eng):
    d, keys = eng
    assert _create()["code"] == 200
    before = (d / "operator.pub").read_bytes()
    r = _create(rotate=True, allowUnencryptedKey=True)
    assert r["code"] == 409 and r["data"]["error_key"] == "t2w.api.key_exists"
    assert (d / "operator.pub").read_bytes() == before and len(list(keys.glob("*.key"))) == 1


def test_plain_api_keeps_its_old_behaviour(eng):
    """Without guiCreate the Advanced API is unchanged (error text plus an additive error_key)."""
    d, _ = eng
    r = _call("POST", "/api/trust/init-keys", {"engagementDir": "x"})
    assert r["code"] == 400 and "passphrase is required" in r["data"]["error"]
    assert r["data"]["error_key"] == "t2w.api.passphrase_required"
    r = _call("POST", "/api/trust/init-keys", {"engagementDir": "x", "passphrase": "abc", "signerName": "Operator"})
    assert r["code"] == 200 and (d / "operator.pub").exists()


# ------------------------------------------------------------------------------------------------- page ---
def _page():
    return g.HTML_PAGE if hasattr(g, "HTML_PAGE") else (TOOLS / "gui_server.py").read_text(encoding="utf-8")


def test_wizard_has_the_create_key_control_with_help():
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    box = src[src.index('id="t2w-keybox"'):src.index('id="t2w-box"')]
    for want in ('id="t2w-key-name"', 'id="t2w-key-pass"', 'id="t2w-key-pass2"', 'data-onclick="t2wCreateKey()"',
                 'data-help="t2w_key"', 'data-i18n="t2w.key_warn"', 'type="password"'):
        assert want in box, want
    fn = src[src.index("async function t2wCreateKey()"):src.index("async function t2wRevoke()")]
    assert '"/api/trust/init-keys"' in fn and "guiCreate: true" in fn
    assert "allowUnencryptedKey" not in fn and "rotate" not in fn
    assert fn.count('p1.value = ""') >= 1 and "clear();" in fn       # passphrase fields always emptied
    assert 'kb.hidden = signed' in src


def test_need_operator_key_points_to_the_control_in_every_language():
    en = CATALOG["t2w.need_operator_key"]
    assert CATALOG["t2w.key_btn"] in en
    for lang in LOCALES:
        data = json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
        assert data["t2w.key_btn"] in data["t2w.need_operator_key"], lang


NEW_KEYS = ["t2w.key_title", "t2w.key_intro", "t2w.key_warn", "t2w.key_lbl_pass", "t2w.key_lbl_pass2", "t2w.key_btn",
            "t2w.key_name_required", "t2w.key_pass_short", "t2w.key_pass_mismatch", "t2w.key_confirm",
            "t2w.key_created", "t2w.api.key_bad_engagement", "t2w.api.key_pass_short", "t2w.api.key_no_scope",
            "t2w.api.key_busy", "t2w.api.key_exists", "t2w.api.key_create_failed",
            "apr.queue_full"] + [f"help.t2w_key.{p}" for p in HELP_PARTS]


@pytest.mark.parametrize("lang", LOCALES)
def test_new_strings_are_really_translated(lang):
    data = json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
    for k in NEW_KEYS:
        assert k in CATALOG and data.get(k), (lang, k)
        assert data[k] != CATALOG[k], (lang, k)
        assert set(re.findall(r"\{[a-z_]+\}", data[k])) == set(re.findall(r"\{[a-z_]+\}", CATALOG[k])), (lang, k)


def test_key_warning_says_the_scope_becomes_signed():
    w = CATALOG["t2w.key_warn"].lower()
    assert "signed" in w and "scope" in w and "no longer changes" in w
    assert "catalogue" not in CATALOG["help.t2w_key.what"].lower()     # plain words; not the fix-command key
    assert "fix commands" in CATALOG["help.t2w_key.what"]


def test_queue_full_note_and_alerts_link_in_page():
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    assert 'id="apr-full"' in src and '"apr.queue_full"' in src and "open < capN" in src and "d.open_cards" in src
    # Wave 4: the "comes in a later version" note became a link to the Alerts and second person panel
    assert '"alr.btn_open"' in src and "alrOpenPanel()" in src and 'later(); return d;' in src


def test_contract_records_the_fixes():
    c = (REPO / "docs" / "dev" / "SWARM-WAVE3-CONTRACT.md").read_text(encoding="utf-8")
    assert "key creation stays the owner's ceremony (owner decision 6)" not in c
    assert "agent/loop.py` itself does not write to\nthe queue" not in c
    assert "queue_hitl=True" in c and "tier2_check" in c
    d = (REPO / "docs" / "DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md").read_text(encoding="utf-8")
    wave3 = d[d.index("### Wave 3"):d.index("### Wave 4")]
    assert "credential audit" in wave3.lower() and "deferred" in wave3.lower()


def test_open_cards_matches_the_cap_rule(tmp_path):
    """The "list is full" note uses open_cards: approved cards still waiting to run take a place, exactly as in
    propose (which refuses with queue_full at the same moment)."""
    fa = pytest.importorskip("axoltek.swarm.fixtures_approvals")
    from axoltek.swarm import hitl_queue
    from axoltek.trust.tickets import SessionSigner
    e = tmp_path / "eng"
    e.mkdir()
    fa._ensure_scope(e)

    def prop(i):
        ip = "192.0.2.%d" % (60 + i)
        return hitl_queue.propose(e, run_id="r-%d" % i, source="swarm", action_id="PROBE-HTTP-GET", asset=ip,
                                  args={"port": 80, "probe_type": "HTTP-GET"}, tier=2, risk="R2",
                                  approval_path="person", executable=True, not_executable_key=None,
                                  card=fa._card("PROBE-HTTP-GET", ip, 80, "open_service", "person"))
    first = prop(0)
    assert first["ok"]
    d = hitl_queue.decide(e, first["card_id"], "APPROVE", approver=FIRST, signer=SessionSigner.generate())
    assert d["ok"]
    added = 1
    while True:
        r = prop(added)
        if not r["ok"]:
            break
        added += 1
    assert r["error"] == "queue_full" and added == hitl_queue.PENDING_CAP
    v = hitl_queue.list_items(e, signer_key_id=None)
    assert v["open_cards"] == hitl_queue.PENDING_CAP and v["pending_cards"] == hitl_queue.PENDING_CAP - 1