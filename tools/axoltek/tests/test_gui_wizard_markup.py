# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""G2-gui-wizard (P3): markup and page-script checks for the "Look inside your computers" credentialed wizard,
the framework selector and the auditor evidence pack in tools/gui_server.py, plus the two read-only views the
wizard reads (/api/vuln-content/status, /api/cred/results) and the permission-template link.

Static checks: every i18n key / help id used is in CATALOG (help with all five parts), no inline event handlers
(CSP), unique ids, every data-onclick / data-onchange names a defined function, stepper and live-region ARIA,
labelled form fields, 24x24 targets, sudo off by default, CHANGED server identities never tickable, secrets
emptied from the page after dispatch. The pure helpers (address parsing, time-zone instants) run under node when
it is available. Synthetic data only (RFC 5737 addresses); no host is contacted.
"""
import ast
import collections
import io
import json
import re
import shutil
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import gui_server as gs
from axoltek.i18n import CATALOG

TOOLS = Path(gs.__file__).resolve().parent


LANGS9 = ("es", "fr", "de", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant")


def _assert_translated_everywhere(keys):
    """Translation gate closed (no _known_gaps.json): every key has a real translation in all 9 locales."""
    assert not (TOOLS / "axoltek" / "locales" / "_meta" / "_known_gaps.json").exists()
    for lang in LANGS9:
        raw = json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
        for key in keys:
            assert isinstance(raw.get(key), str) and raw[key].strip(), (lang, key)
REPO = TOOLS.parent
HELP_PARTS = ("title", "what", "when", "safe", "skip")
G2_HELP_IDS = {"cred.wizard", "cred.permission", "cred.authrecord", "cred.windows_depth", "cred.linux",
               "cred.hostkeys", "cred.sudo", "cred.review", "vulndata", "cred.results", "frameworks", "auditorpack",
               "cred.workgroup"}


def _page():
    tree = ast.parse((TOOLS / "gui_server.py").read_text(encoding="utf-8"))
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str) \
                and n.value.value.startswith("<!DOCTYPE html>"):
            return n.value.value
    raise AssertionError("page template not found")


PAGE = _page()
MARKUP = re.sub(r"<style\b.*?</style>", "", re.sub(r"<script\b.*?</script>", "", PAGE, flags=re.S), flags=re.S)


def _between(text, start, end):
    i = text.index(start)
    return text[i: text.index(end, i)]


ENV = _between(PAGE, '<div class="card" id="env-card">', "<!-- One-click security-tool installer")
FW = _between(PAGE, '<section class="fw-sec" id="fw-section"', "</section>")
REGION = ENV + FW
JS = _between(PAGE, '// ---- G2-gui-wizard (P3): "Look inside', "// ---- end G2-gui-wizard (page script) ----")


def _js_function(name):
    start = PAGE.index(f"function {name}(")
    nxt = re.search(r"\n(?:async )?function \w+\(", PAGE[start + 10:])
    return PAGE[start: start + 10 + (nxt.start() if nxt else len(PAGE))]


# ------------------------------------------------------------------------------------------ i18n + help

def test_every_wizard_i18n_key_is_in_the_catalog():
    used = set(re.findall(r'data-i18n(?:-init|-html|-ph|-title|-aria)?="([^"]+)"', REGION))
    used |= set(re.findall(r'\bt\("([a-z0-9_.]+)"', JS)) | set(re.findall(r'\btf\("([a-z0-9_.]+)"', JS))
    used |= set(re.findall(r'\[\s*"((?:gui|cred)\.[a-z0-9_.]+)",\s*"', JS))
    used |= set(re.findall(r'"(wiz\.(?:pack|fw|cw)_[a-z0-9_]+)"', JS))
    # The key prefix completed at run time ("wiz.cw_fix_" + class) is checked in test_dynamic_keys_resolve.
    used -= {"wiz.cw_fix_"}
    # Count-aware texts: tfn("base", n, ...) reads base_one / base_other (picked by Intl.PluralRules).
    plural = set(re.findall(r'\btfn\("([a-z0-9_.]+)"', JS))
    used -= plural
    used |= {b + sfx for b in plural for sfx in ("_one", "_other")}
    assert len(used) > 150
    missing = sorted(k for k in used if k not in CATALOG)
    assert not missing, missing


def test_dynamic_keys_resolve():
    # cwGo: wiz.cw_s<n>_short; cwFixHint: wiz.cw_fix_*; cwReachText: cred.reach.* / cred.winrm.*.
    for n in range(1, 6):
        assert f"wiz.cw_s{n}_short" in CATALOG
    for cls in ("auth_failed", "hostkey_mismatch", "hostkey_unpinned", "timeout", "unreachable", "no_client",
                "sudo_password_required", "sudo_not_allowed", "cap_exceeded", "remote_error", "stopped",
                "not_attempted", "generic"):
        assert f"wiz.cw_fix_{cls}" in CATALOG, cls
    for cls in ("auth_failed", "unreachable", "timeout", "winrm_trust_required", "no_powershell"):
        assert f"wiz.cw_fix_win_{cls}" in CATALOG and f"cred.winrm.{cls}" in CATALOG, cls
    for reach in ("ok", "auth_failed", "hostkey_mismatch", "hostkey_unpinned", "timeout", "unreachable", "stopped"):
        assert f"cred.reach.{reach}" in CATALOG


def test_every_wizard_help_slot_has_all_five_parts():
    ids = set(re.findall(r'data-help="([^"]+)"', REGION))
    assert G2_HELP_IDS <= ids
    for hid in ids:
        for part in HELP_PARTS:
            val = CATALOG.get(f"help.{hid}.{part}")
            assert isinstance(val, str) and val.strip(), f"help.{hid}.{part}"


def test_new_keys_are_translated_for_all_nine_locales():
    _assert_translated_everywhere(("wiz.cw_title", "wiz.fw_title", "wiz.pack_build", "help.cred.hostkeys.safe",
                                   "wiz.cw_fix_generic"))


def test_wording_never_claims_certification_or_compliance():
    text = " ".join(v for k, v in CATALOG.items() if k.startswith(("wiz.fw_", "wiz.pack_", "help.frameworks.",
                                                                   "help.auditorpack.")))
    assert not re.search(r"\b(compliant|certified|tamper[- ]?proof|forensically sound|court[- ]admissible)\b", text, re.I)
    assert "not a certification" in CATALOG["wiz.fw_intro"]
    assert "tamper-evident" in CATALOG["wiz.pack_intro"]


# ------------------------------------------------------------------------------------------ CSP + structure

def test_no_inline_event_handlers_anywhere_in_the_page_markup():
    assert not re.findall(r"<[^>]*\son[a-z]+\s*=", MARKUP)
    assert "javascript:" not in REGION.lower()


def test_ids_are_unique():
    ids = collections.Counter(re.findall(r'\sid="([^"]+)"', MARKUP))
    dups = [k for k, v in ids.items() if v > 1]
    assert not dups, dups
    for must in ("env-domain-authorize", "env-linux-authorize", "env-linux-sudo", "env-cred-user", "env-cred-pass",
                 "env-domain-name", "cw-stepper", "cw-hk-table", "cw-res-table", "fw-list", "pack-build"):
        assert ids[must] == 1, must


def test_every_handler_names_a_defined_function():
    specs = re.findall(r'data-on(?:click|change)="([A-Za-z_$][\w$]*)\(', REGION)
    assert len(specs) > 30
    for name in set(specs):
        assert re.search(r"\n(?:async )?function " + re.escape(name) + r"\(", PAGE), name
    # wireHandler only accepts a named function with an optional numeric / quoted literal argument.
    for spec in re.findall(r'data-on(?:click|change)="([^"]+)"', REGION):
        assert re.fullmatch(r"[A-Za-z_$][\w$]*\((?:\d+|'[\w-]*')?\)", spec), spec


def test_stepper_semantics():
    btns = re.findall(r'<button[^>]*class="cw-step-btn"[^>]*>', ENV)
    assert len(btns) == 5
    assert sum('aria-current="step"' in b for b in btns) == 1
    for n in range(1, 6):
        assert f'aria-controls="cw-step-{n}"' in ENV
        sec = re.search(r'<section class="cw-step" id="cw-step-%d" data-step="%d" aria-labelledby="cw-step-%d-h"([^>]*)>'
                        % (n, n, n), ENV)
        assert sec, n
        assert (" hidden" in sec.group(1)) == (n != 1)
        assert re.search(r'<h3 id="cw-step-%d-h" tabindex="-1">' % n, ENV)
    assert 'id="cw-step-live" class="cw-sr" aria-live="polite"' in ENV
    assert 'aria-label="Setup steps" data-i18n-aria="wiz.cw_steps_aria"' in ENV
    # focus management + keyboard: cwGo moves focus to the step heading; arrow keys move between steps.
    go = _js_function("cwGo")
    assert 'h.focus()' in go and 'aria-current", "step"' in go
    keys = _js_function("cwStepperKeys")
    assert "ArrowRight" in keys and "ArrowLeft" in keys and "Home" in keys and "End" in keys


def test_status_lines_are_live_regions():
    for sid in ("cw-perm-status", "cw-auth-status", "cw-auth-hash-status", "cw-win-test-result", "cw-lin-test-result",
                "cw-ks-status", "cw-pin-status", "cw-sudo-status", "cw-vuln-status", "cw-res-status", "fw-status",
                "pack-status", "cw-agent-status", "cw-ssh-client", "cw-create-status"):
        tag = re.search(r'<[a-z]+ id="%s"[^>]*>' % re.escape(sid), REGION)
        assert tag, sid
        assert 'role="status"' in tag.group(0) and 'aria-live="polite"' in tag.group(0), sid


def test_form_fields_have_labels():
    labelled = set(re.findall(r'<label[^>]*\sfor="([^"]+)"', REGION))
    wrapped = REGION  # inputs inside a <label class="cw-check"> are labelled by their wrapper
    for m in re.finditer(r"<(input|select|textarea)\b([^>]*)>", REGION):
        attrs = m.group(2)
        fid = re.search(r'\sid="([^"]+)"', attrs)
        assert fid, m.group(0)
        fid = fid.group(1)
        if fid in labelled or "aria-label" in attrs:
            continue
        before = wrapped[:m.start()]
        assert before.rfind("<label") > before.rfind("</label>"), f"{fid} has no label"


def test_targets_are_at_least_24px():
    css = _between(PAGE, "/* G2 (P3):", "@media (prefers-reduced-motion")
    assert re.search(r"\.cw-step-btn \{[^}]*min-height: 32px", css)
    assert re.search(r"\.cw-actions \.btn, \.cw-copy \{[^}]*min-height: 32px", css)
    assert re.search(r"\.cw-check \{[^}]*min-height: 28px", css)
    assert re.search(r"\.cw-link \{[^}]*min-height: 24px", css)


# ------------------------------------------------------------------------------------------ safety in the page

def test_sudo_is_off_by_default_and_a_confirmed_opt_in():
    """Confirmed opt-in, saved to scope, and re-checked by the server against scope sudoAllowed."""
    tag = re.search(r'<input type="checkbox" id="env-linux-sudo"[^>]*>', ENV).group(0)
    assert "checked" not in tag
    changed = _js_function("cwSudoChanged")
    # ticking asks first; Cancel unticks and saves nothing
    assert changed.index('confirm(t("wiz.cw_sudo_confirm"') < changed.index("cwSavePermission()")
    assert "el.checked = false;" in changed
    # a failed save puts the box back, so the run payload never carries an unsaved sudo choice
    after_save = changed[changed.index("cwSavePermission()"):]
    assert "if (!d.ok)" in after_save and "el.checked = !el.checked" in after_save and "cwRenderSudoers()" in after_save
    assert "wiz.cw_sudo_confirm" in CATALOG
    collect = _js_function("collectCredentialedScope")
    assert 'sudoAllowed: !!(byId("env-linux-sudo")' in collect       # scope half
    # run-flag half: the per-run toggle in "Ready to run?", which is only shown when the scope allows sudo
    fields = _js_function("cwSshFields")
    assert 'byId("run-sudo-row"), rs = byId("run-sudo")' in fields
    assert "sshSudo: !!(rs && rs.checked && rsRow && !rsRow.hidden)" in fields
    assert re.search(r'<input type="checkbox" id="run-sudo"(?![^>]*checked)[^>]*>', _page())
    assert "delete f.sshSudo" in _js_function("cwTestLinux")      # the sign-in test never uses sudo


def test_changed_identity_is_never_tickable():
    render = _js_function("cwRenderHostkeys")
    assert 'if (r.status === "new" && r.sha256)' in render         # only NEW rows get a checkbox
    assert 'r.status === "changed"' in render and "cwReplacePin(i)" in render
    save = _js_function("cwSavePins")
    assert 'r.status === "new"' in save                               # a ticked CHANGED row can never be sent
    replace = _js_function("cwReplacePin")
    assert replace.count("confirm(") == 2 and "cwPostPins([" in replace and ", true)" in replace
    trust_all = _js_function("cwTrustAllNew")
    assert "confirm(" in trust_all and "input.cw-trust" in trust_all


def test_secrets_are_emptied_from_the_page_after_dispatch():
    for sid in ("env-cred-pass", "pack-pass"):
        tag = re.search(r'<input id="%s"[^>]*>' % sid, PAGE).group(0)
        assert 'type="password"' in tag, sid
    win = _js_function("cwTestWindows")
    assert win.index('passEl.value = ""') < win.index('cwFetch("/api/cred/test"')
    assert 'body.credPass = ""' in win
    pack = _js_function("packBuild")
    assert pack.index('pp.value = ""') < pack.index('cwFetch("/api/auditor-pack/build"')
    after = _js_function("cwAfterDispatch")
    assert '"env-cred-pass", "pack-pass"' in after
    assert "cwAfterDispatch()" in _js_function("startAssessment")
    # The Linux path has no password field at all and only ever sends a key NAME.
    assert not re.search(r'id="cw-ssh-pass', ENV)
    fields = _js_function("cwSshFields")
    assert "sshKeyName" in fields and "sshKeyPath" not in fields
    # The document is fingerprinted in the page and never uploaded.
    hashdoc = _js_function("cwHashDoc")
    assert 'crypto.subtle.digest("SHA-256"' in hashdoc and "fetch(" not in hashdoc and 'inp.value = ""' in hashdoc


def test_authorization_record_shape_matches_the_contract():
    save = _js_function("cwSaveAuth")
    for field in ("authorizer:", "authority_basis:", "delegation_ref:", "signed_document:", "valid_from:",
                  "valid_to:", "credentialed:", "third_party_systems:", "recorded_by:", "account_label:", "method:"):
        assert field in save, field
    assert "/^[0-9a-f]{64}$/" in save
    assert "replaceExisting = true" in save and "gui.api.auth_exists" in save
    from axoltek.safety.authorization import WINDOWS_METHODS, LINUX_METHODS
    win_opts = re.findall(r'<option value="([^"]+)"', _between(ENV, 'id="cw-auth-win-method"', "</select>"))
    lin_opts = re.findall(r'<option value="([^"]+)"', _between(ENV, 'id="cw-auth-lin-method"', "</select>"))
    assert set(win_opts) == set(WINDOWS_METHODS) and set(lin_opts) == set(LINUX_METHODS)
    assert 'href="/legal/authorization-credentialed-access.md"' in ENV


def test_sudo_placeholder_is_filled_from_the_collector_allow_list():
    from axoltek.patch import linux_commands as LC
    assert "const CW_SUDO = __CW_SUDO_JSON__;" in JS
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    assert 'html.replace("__CW_SUDO_JSON__", g2_sudo_json())' in src
    data = json.loads(gs.g2_sudo_json().replace("<\\/", "</"))
    assert LC.sudoers_snippet("axoltek-scan") == "axoltek-scan ALL=(root) NOPASSWD: " + data["tail"]
    assert [c["id"] for c in data["commands"]] == list(LC.SUDO_ALLOWLIST)
    # each listed command has its plain-language purpose on the page
    for cid in LC.SUDO_ALLOWLIST:
        assert 'data-i18n="cred.cmd.%s"' % cid.replace(".", "_") in ENV, cid


# ------------------------------------------------------------------------------------------ pure helpers (node)

_NODE = shutil.which("node")


@pytest.mark.skipif(_NODE is None, reason="node not available")
def test_address_parsing_and_instants_under_node(tmp_path):
    js = "\n".join(_js_function(n) for n in ("cwIpv4", "cwSplitTargets", "cwInstant"))
    js += """
const out = {
  ip: [cwIpv4("192.0.2.10"), cwIpv4("192.0.2.256"), cwIpv4("192.0.2"), cwIpv4("192.0.2.01"), cwIpv4("a.b.c.d")],
  split: cwSplitTargets("192.0.2.10, 198.51.100.0/24\\n192.0.2.10 bogus 203.0.113.0/33"),
  inst: cwInstant("2026-12-01T09:30"),
  empty: cwInstant("")
};
console.log(JSON.stringify(out));
"""
    f = tmp_path / "g2.js"
    f.write_text(js, encoding="utf-8")
    r = subprocess.run([_NODE, str(f)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["ip"] == [True, False, False, False, False]
    assert out["split"] == {"hosts": ["192.0.2.10"], "cidrs": ["198.51.100.0/24"], "bad": ["bogus", "203.0.113.0/33"]}
    assert re.fullmatch(r"2026-12-01T09:30:00[+-]\d\d:\d\d", out["inst"]), out["inst"]
    assert out["empty"] == ""


# ------------------------------------------------------------------------------------------ read-only views

def _get(path, eng):
    h = gs.OrchestratorHandler.__new__(gs.OrchestratorHandler)
    h.path = path
    out = {}
    h.send_json = lambda data, code=200: out.update(data=data, code=code)
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    h.headers = {}
    h.wfile = io.BytesIO()
    with patch("gui_server.resolve_eng_dir", return_value=str(eng)):
        h.do_GET()
    return out


def test_cred_results_returns_only_reach_classes(tmp_path):
    eng = tmp_path / "eng"
    (eng / "assets").mkdir(parents=True)
    (eng / "assets" / "software-inventory.json").write_text(json.dumps({"schema": "axoltek.software-inventory/1", "hosts": [
        {"ip": "192.0.2.20", "hostname": "srv-example", "collector": "ssh", "reach_status": "auth_failed",
         "error": "auth_failed", "packages": [{"name": "openssl", "version": "3.0.0"}], "collected_at": "2026-11-28T01:00:00Z"},
        {"ip": "192.0.2.21", "collector": "ssh+sudo", "reach_status": "ok", "error": None, "packages": []},
        {"ip": "not-an-ip", "collector": "ssh", "reach_status": "ok"},
        {"ip": "192.0.2.22", "collector": "telnet", "reach_status": "ok"},
        {"ip": "192.0.2.23", "collector": "ssh", "reach_status": "<script>", "error": "Permission denied (publickey)"},
    ]}), encoding="utf-8")
    (eng / "assets" / "remote-patch-results.json").write_text(json.dumps({"hosts": [
        {"ip": "192.0.2.5", "collector": "winrm", "reach_status": "not_contacted", "error": None, "osCaption": "x"},
    ]}), encoding="utf-8")
    out = _get("/api/cred/results?eng=x", eng)
    assert out["code"] == 200 and out["data"]["ok"] is True
    hosts = out["data"]["hosts"]
    assert [(h["ip"], h["platform"], h["collector"], h["reachStatus"]) for h in hosts] == [
        ("192.0.2.20", "linux", "ssh", "auth_failed"), ("192.0.2.21", "linux", "ssh+sudo", "ok"),
        ("192.0.2.23", "linux", "ssh", "error"), ("192.0.2.5", "windows", "winrm", "not_attempted")]
    raw = json.dumps(out["data"])
    for leak in ("openssl", "srv-example", "Permission denied", "<script>", "osCaption"):
        assert leak not in raw
    assert hosts[2]["errorClass"] is None


def test_cred_results_without_assets_is_empty(tmp_path):
    out = _get("/api/cred/results?eng=x", tmp_path)
    assert out["data"] == {"ok": True, "hosts": [], "count": 0}


def test_vuln_status_hides_the_local_cache_path(tmp_path, monkeypatch):
    from axoltek.intel import vuln_content_sync as VCS
    fake = {"checked_at": "2026-11-28T00:00:00Z", "cache_dir": str(tmp_path / "private" / "cache"),
            "sources": {"msrc": {"present": True, "status": "fresh", "as_of": "2026-11-27T00:00:00Z", "age_hours": 24.0,
                                 "file": str(tmp_path / "x.json")},
                        "osv": {"present": False, "status": "missing", "as_of": None, "age_hours": None,
                                "ecosystems": {"Debian:12": {"status": "stale", "fetched_at": "2026-11-20T00:00:00Z",
                                                             "age_hours": 192.0, "records": 3}}},
                        "eol": {"present": False, "status": "missing", "as_of": None, "age_hours": None}}}
    monkeypatch.setattr(VCS, "status", lambda *a, **k: fake)
    out = _get("/api/vuln-content/status", tmp_path)
    assert out["data"]["ok"] is True
    assert str(tmp_path) not in json.dumps(out["data"])
    assert out["data"]["sources"]["msrc"]["status"] == "fresh"
    assert out["data"]["sources"]["osv"]["ecosystems"]["Debian:12"]["records"] == 3


def test_vuln_status_and_results_are_read_only_routes():
    assert gs.G1_GET_ROUTES["/api/vuln-content/status"] is gs.g2_get_vuln_status
    assert gs.G1_GET_ROUTES["/api/cred/results"] is gs.g2_get_cred_results
    assert "/api/vuln-content/status" not in gs.AUP_GATED_POST_PATHS


def test_permission_template_is_served_from_the_fixed_allow_list():
    assert gs.LEGAL_DOCS["authorization-credentialed-access.md"] == ("docs", "templates",
                                                                     "authorization-credentialed-access.md")
    assert (REPO / "docs" / "templates" / "authorization-credentialed-access.md").is_file()


# ------------------------------------------------------------------------------------------ review fixes (G2)

_DISPLAY_CLASSES = ("cw-actions", "btn", "cw-check", "cw-grid", "fw-list", "cw-stepper", "cw-step-btn", "cw-num")


def test_hidden_works_on_elements_whose_class_sets_display():
    css = _between(PAGE, "/* G2 (P3):", "@media (prefers-reduced-motion")
    assert "#env-card [hidden], #fw-section [hidden] { display: none !important; }" in css
    # every element in the wizard / pack region that starts hidden is covered by that rule
    hidden = [m.group(0) for m in re.finditer(r"<[a-z]+\b[^>]*\shidden\b[^>]*>", REGION)]
    assert len(hidden) >= 10
    styled = [h for h in hidden if any(re.search(r'class="[^"]*\b%s\b' % c, h) for c in _DISPLAY_CLASSES)]
    assert any('id="cw-hk-actions"' in h for h in styled) and any('id="pack-download"' in h for h in styled)
    for h in hidden:
        assert h in ENV or h in FW, h


def test_download_before_build_explains_itself():
    dl = _js_function("packDownload")
    assert 'if (!cwPackFile) { cwSet("pack-status", t("wiz.pack_build_first"' in dl
    assert "wiz.pack_build_first" in CATALOG


def test_copy_feedback_is_visible_as_well_as_announced():
    copy = _js_function("cwCopy")
    assert "function cwCopy(id, statusId)" in copy
    assert "cwSet(sid, msg, ok ? \"ok\" : \"bad\")" in copy and "live.textContent = msg" in copy
    mapping = re.search(r"const CW_COPY_STATUS = (\{[^}]*\});", JS).group(1)
    targets = json.loads(mapping)
    ids = set(re.findall(r"data-onclick=\"cwCopy\('([\w-]+)'\)\"", ENV))
    assert ids == set(targets) == {"cw-pubkey", "cw-akline", "cw-adm-cmd", "cw-sudoers",
                                  "prep-setupTarget", "prep-trustLocal", "prep-cleanupTarget", "prep-cleanupLocal"}
    for sid in targets.values():
        tag = re.search(r'<[a-z]+ id="%s"[^>]*>' % sid, ENV).group(0)
        assert "cw-sr" not in tag and 'class="cw-status"' in tag, sid


def test_engagement_change_resets_wizard_state():
    refresh = _js_function("cwRefresh")
    assert "if (cwLastEng !== null && cwLastEng !== eng) cwResetEngagement();" in refresh
    reset = _js_function("cwResetEngagement")
    for needle in ("cwScan = null", "cwPackFile = null", "cwRenderHostkeys()", 'hide("pack-download")', 'hide("cw-create-out")'):
        assert needle in reset, needle
    for sid in ("cw-ks-status", "cw-pin-status", "cw-win-test-result", "cw-lin-test-result", "pack-status", "cw-auth-status"):
        assert '"%s"' % sid in reset, sid
    for fid in ("cw-auth-name", "cw-auth-docsha", "cw-auth-win-hosts", "cw-auth-lin-hosts", "env-cred-pass", "pack-pass"):
        assert '"%s"' % fid in reset, fid
    assert 'cw-3p-list' in reset


def test_secrets_cleared_even_when_the_run_request_fails():
    start = _js_function("startAssessment")
    body = start[start.index("const clearSecretFields"):]
    clear = body[:body.index("};") + 2]
    assert 'byId("env-cred-pass").value = ""' in clear and "cwAfterDispatch()" in clear
    req = body[body.index('fetch("/api/run-assessment"'):]
    # the fetch sits in try { } catch { wipe payload; rethrow } finally { clearSecretFields() }
    assert req.index('payload.credPass = ""; payload.cloudCreds = null;') < req.index("throw e;")
    assert req.index("throw e;") < req.index("finally { clearSecretFields(); }")
    assert req.index("finally { clearSecretFields(); }") < req.index("const resendCopy")


def test_vuln_download_refreshes_itself():
    dl = _js_function("cwVulnDownload")
    assert "setInterval(" in dl and "10000" in dl and "15 * 60 * 1000" in dl
    assert 'fetch("/api/status"' in dl and "s.maintenance" in dl and "clearInterval(cwVulnTimer)" in dl
    for k in ("wiz.cw_vuln_started_hint", "wiz.cw_vuln_done", "wiz.cw_vuln_slow"):
        assert k in dl and k in CATALOG, k


def test_language_switch_redraws_js_text_without_new_requests():
    assert '"cwRelabel", "adfRerender", "wrRerender", "wzRerender"]' in _between(PAGE, "const LANG_RERENDER = [", ";")
    relabel = _js_function("cwRelabel")
    for fn in ("cwRenderDetected()", "cwRenderAuth()", "cwRenderResults()", "fwRender(true)", "cwRenderVuln()",
               "cwRenderHostkeys()", "cwRenderReview()", "cwShowSudoState()", "cwUpdatePill()"):
        assert fn in relabel, fn
    assert "fetch(" not in relabel and "cwFetch(" not in relabel
    for fn in ("cwRenderAuth", "cwRenderResults", "fwRender", "cwRenderVuln", "cwRenderDetected"):
        assert "fetch(" not in _js_function(fn), fn
    # a redraw keeps the user's ticks
    assert "ticked.has(String(i))" in _js_function("cwRenderHostkeys")
    assert "new Set(fwSelected())" in _js_function("fwRender")


def test_step1_save_buttons_are_distinct():
    # The ticks save themselves (UAT): no separate "Save which computers" button next to the auto-save hint.
    assert 'id="cw-perm-save"' not in ENV
    assert 'data-i18n="wiz.cw_perm_save_hint"' in ENV
    assert 'id="cw-auth-save"' in ENV


def test_skipped_hosts_are_not_shown_as_failures():
    res = _js_function("cwRenderResults")
    assert 'CW_SKIP_STATES.includes(r.reachStatus) ? "cw-st-skip"' in res
    assert 'const CW_SKIP_STATES = ["not_attempted", "stopped", "skipped_untrusted", "not_in_record"];' in PAGE
    assert re.search(r"\.cw-st-skip \{[^}]*var\(--muted\)", PAGE)


def test_rebuilt_boxes_are_not_live_regions():
    for bid in ("cw-auth-summary", "cw-review"):
        tag = re.search(r'<div id="%s"[^>]*>' % bid, ENV).group(0)
        assert "aria-live" not in tag, bid


def test_agent_key_label_is_honest():
    assert "ssh-add" in CATALOG["wiz.cw_agent_key"]
    assert "ssh-add -l" in CATALOG["wiz.cw_agent_key_hint"]
    assert 'aria-describedby="cw-agent-key-hint"' in ENV


def test_review_fix_keys_are_translated():
    _assert_translated_everywhere(("wiz.cw_sudo_confirm", "wiz.pack_build_first", "wiz.cw_vuln_started_hint",
                                   "wiz.cw_vuln_done", "wiz.cw_vuln_slow", "wiz.cw_perm_save_hint",
                                   "wiz.cw_agent_key_hint"))


# ------------------------------------------------------------------------------------------ P3 UX fixes

def test_wizard_order_and_plain_refusal_hints():
    # the Linux sign-in test sits in step 3, after the identity check it depends on
    body3 = ENV[ENV.index('<div id="cw-3-body">'):ENV.index('id="cw-step-4"')]
    assert 'id="cw-lin-test-host"' in body3 and 'id="cw-lin-test-result"' in body3
    assert body3.index('id="cw-pin-status"') < body3.index('id="cw-lin-test-host"')
    body2b = ENV[ENV.index('<div id="cw-2b"'):ENV.index('id="cw-step-3"')]
    assert "cw-lin-test-host" not in body2b
    # step 2a leads with the plain sentence; the administrator wording sits inside "What will be read"
    body2a = ENV[ENV.index('<div id="cw-2a"'):ENV.index('<div id="cw-2b"')]
    # (W5: the workgroup box has its own certificate <details> earlier; "What will be read" is the one meant here)
    reads = body2a.rindex("<details", 0, body2a.index('data-i18n="wiz.cw_win_reads"'))
    assert body2a.index('data-i18n="wiz.cw_win_account_plain"') < reads
    assert reads < body2a.index('data-i18n-html="gui.env_domain_help"')
    # refusals point to the step that fixes them, not to "is the computer switched on"
    hint = _js_function("cwRefusalHint")
    for code, key in (("window", "wiz.cw_fix_window"), ("not_authorized", "wiz.cw_fix_not_authorized"),
                      ("host_unpinned", "wiz.cw_fix_hostkey_unpinned")):
        assert f'code === "{code}"' in hint and key in hint and key in CATALOG
    assert "cwRefusalHint(d.refusal_code)" in _js_function("cwShowTest")
    assert "cwRefusalHint(d.refusal_code)" in _js_function("cwKeyscan")


def test_step1_ticks_are_saved_and_kept():
    assert "await cwSavePermission()" in _js_function("cwPlatformChanged")
    go = _js_function("cwGo")
    assert "cwStep === 1 && n !== 1" in go and "cwPermissionDirty()" in go
    assert "__ENV_EXTRA__.credentialedScope = d.credentialedScope" in _js_function("cwSavePermission")
    refresh = _js_function("cwRefresh")
    assert "const engChanged = cwLastEng !== eng;" in refresh
    assert refresh.index("if (engChanged) {") < refresh.index('setCb("env-linux-authorize"')
    assert "cwHideHomeNote()" in refresh and "cwHideHomeNote()" in _js_function("cwPlatformChanged")


def test_results_reload_after_a_run_and_readable_dates():
    fin = _js_function("finishRun")
    assert fin.index("renderSummary(data)") < fin.index("cwLoadResults()")
    # Dates in the GUI language (or the browser's regional variant of it, so the summary matches the date inputs).
    assert "new Intl.DateTimeFormat(cwDateLocale()" in _js_function("cwWhen")
    assert "tutLang()" in _js_function("cwDateLocale")
    assert "cwWhen(s.valid_from)" in _js_function("cwRenderAuthBox")
    assert "cwWhen(s.valid_from)" in _js_function("cwRenderReview")
    assert 'tf("wiz.pack_frameworks"' in _js_function("packBuild")


def test_ux_fix_keys_are_translated():
    keys = ("cred.gate.window_missing", "cred.gate.window_expired", "gui.api.window_needed", "gui.api.keyscan_refused",
            "gui.api.pack_no_results", "wiz.pack_frameworks", "wiz.cw_fix_window", "wiz.cw_fix_not_authorized",
            "wiz.cw_fix_authorization", "wiz.cw_win_account_plain", "guide.g1_skip", "guide.g2_use")
    for key in keys:
        assert key in CATALOG, key
    _assert_translated_everywhere(keys)
    assert "Credentialed & Cloud" not in CATALOG["guide.g1_skip"] + CATALOG["guide.g2_use"]
    assert "Tier 2" in CATALOG["guide.g2_use"]


# ------------------------------------------------------------------------------------------ UAT fixes (2026-12)

def test_uat_step5_run_control_and_secondary_trust_all():
    step5 = ENV[ENV.index('id="cw-step-5"'):ENV.index('id="cw-results"')]
    assert 'id="cw-run"' in step5 and 'data-onclick="cwRunFromWizard()"' in step5 and "btn-primary" in step5
    assert "startAssessment()" in _js_function("cwRunFromWizard")      # same path, same AUTHORIZED confirmation
    acts = ENV[ENV.index('id="cw-hk-actions"'):ENV.index('id="cw-pin-status"')]
    assert re.search(r'class="cw-linkbtn" data-onclick="cwTrustAllNew\(\)"', acts)
    assert acts.index("cwSavePins()") < acts.index("cwTrustAllNew()")
    assert "confirm(" in _js_function("cwTrustAllNew")


def test_uat_pack_panel_and_hub():
    assert 'id="pack-note"' in PAGE
    assert "fwTicksChanged()" in _js_function("fwRender") and "packUpdate()" in _js_function("fwTicksChanged")
    pu = _js_function("packUpdate")
    assert "btn.disabled = !has" in pu and "d.packDefault" in pu and "fwTitles(" in pu
    pb = _js_function("packBuild")
    assert pb.index("fwDirty()") < pb.index('"/api/auditor-pack/build"') and "await fwSave()" in pb
    assert 'data-onclick="delivGoPack()"' in PAGE and 'data-onclick="delivGoAudience()"' in PAGE
    for gone in ("Zero TODOs", "SVG radar chart"):
        assert gone not in CATALOG["gui.deliv_html_desc2"] + CATALOG["gui.deliv_md_desc2"]


def test_uat_progress_line_and_folded_console():
    assert re.search(r'<details id="console-details"[^>]*>\s*<summary data-i18n="gui.console_details">', PAGE)
    assert 'id="run-progress"' in PAGE and "runProgressFeed(lines)" in _js_function("appendConsoleLines")
    assert "[cred-progress] " in _js_function("runProgressFeed")
