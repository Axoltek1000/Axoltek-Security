# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""W5 (owner decision 2026-12-04): Windows computers that are NOT on a domain (workgroup, local accounts).

Covers the account-name rules, the PowerShell argument building (Negotiate over HTTPS only; never TrustedHosts,
CredSSP, Basic, unencrypted traffic or a certificate-check skip), the error mapping (certificate problems,
access denied / remote UAC), the scope join type (strict whitelist, fail-closed gate) and the GUI endpoints.
Synthetic data only (192.0.2.0/24, example.invalid); nothing is contacted: the PowerShell child is mocked."""
import datetime
import io
import json
from pathlib import Path
from unittest import mock
from unittest.mock import MagicMock, patch

import pytest

import gui_server as gs
from axoltek.i18n import CATALOG
from axoltek.patch import remote_patch as rp

UTC = datetime.timezone.utc
F = "%Y-%m-%dT%H:%M:%S+00:00"
IP, IP2 = "192.0.2.14", "192.0.2.15"
PW = "SYNTHETIC-WG-PASSWORD-9"
FAKE_PWSH = str(Path("/").resolve() / "synthetic-ps" / "pwsh.exe")
LANGS = ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant")
LOCALES = Path(__file__).resolve().parents[1] / "locales"


def _record(method="winrm-https"):
    now = datetime.datetime.now(UTC).replace(microsecond=0)
    return {
        "schema": "axoltek.authorization/1",
        "authorizer": {"name": "A. Example", "role": "Owner", "organisation": "Example household"},
        "authority_basis": "owner", "delegation_ref": None,
        "signed_document": {"ref": "RoE-WG-001", "sha256": "ef" * 32, "date": now.strftime("%Y-%m-%d")},
        "valid_from": (now - datetime.timedelta(days=1)).strftime(F),
        "valid_to": (now + datetime.timedelta(days=7)).strftime(F),
        "credentialed": {"windows": {"hosts": [IP, IP2], "cidrs": [], "account_label": "scan", "method": method}},
        "third_party_systems": [], "aup_text_version": "2026-11", "recorded_by": "operator-1",
        "recorded_at": (now - datetime.timedelta(days=2)).strftime(F),
    }


def _eng(tmp_path, join_type="workgroup", method="winrm-https", name="eng"):
    eng = tmp_path / name
    (eng / "assets").mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(UTC).replace(microsecond=0)
    dom = {"name": "", "authorized": True}
    if join_type is not None:
        dom["joinType"] = join_type
    scope = {"authorizedBy": "A. Example (owner)", "inScopeCidrs": ["192.0.2.0/24"],
             "window": {"start": (now - datetime.timedelta(hours=1)).strftime(F),
                        "end": (now + datetime.timedelta(hours=8)).strftime(F)},
             "credentialedScope": {"domain": dom}, "authorization": _record(method)}
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    (eng / "assets" / "inventory.json").write_text(json.dumps([{"ip": IP, "class": "pc"}]), encoding="utf-8")
    return eng


def _run_executor(stdout='{"osBuild": "26100"}', stderr="", **kw):
    calls = []

    def fake_run(argv, **k):
        calls.append((argv, k))
        return mock.Mock(stdout=stdout, stderr=stderr, cap_exceeded=False)
    with mock.patch.object(rp, "_find_powershell", lambda *a, **k: [FAKE_PWSH]), \
            mock.patch.object(rp, "_run_capped", side_effect=fake_run):
        out = rp._powershell_executor(kw.pop("host", IP), kw.pop("creds", {"user": "axoltek-scan", "password": PW,
                                                                         "domain": ""}), **kw)
    return out, calls


# ------------------------------------------------------------------------------------ account names

@pytest.mark.parametrize("raw, expected", [
    ("axoltek-scan", "axoltek-scan"),
    (".\\axoltek-scan", "axoltek-scan"),             # "this computer": no domain part, the target checks its own
    ("PC-01\\axoltek-scan", "PC-01\\axoltek-scan"),
    ("  PC-01\\scan user  ", "PC-01\\scan user"),
])
def test_workgroup_account_forms(raw, expected):
    assert rp.windows_account(raw, "corp.example.invalid", "workgroup") == (expected, None)


@pytest.mark.parametrize("raw", ["", "scan@example.invalid", "MicrosoftAccount\\a@example.invalid", "a\\b\\c",
                                 "PC 01\\scan", "TOO-LONG-COMPUTER-NAME\\scan", "x" * 21, "...", "sc;an",
                                 "sc\nan", "PC-01\\", "-PC\\scan"])
def test_workgroup_account_refused(raw):
    assert rp.windows_account(raw, "", "workgroup") == (None, "account_format")


def test_domain_account_unchanged_and_unknown_join_type_refused():
    assert rp.windows_account("svc", "CORP", "domain") == ("CORP\\svc", None)
    assert rp.windows_account("svc@corp.example.invalid", "CORP", "domain") == ("svc@corp.example.invalid", None)
    assert rp.windows_account("CORP\\svc", "OTHER", "domain") == ("CORP\\svc", None)
    assert rp.windows_account("svc", "", "Workgroup") == (None, "join_type_invalid")


# ------------------------------------------------------------------------------------ argument building

FORBIDDEN_IN_COMMAND = ("TrustedHosts", "CredSSP", "Authentication Basic", "-Authentication Basic", "AllowUnencrypted",
                        "SkipCACheck", "SkipCNCheck", "SkipRevocationCheck", "SessionOption", "New-PSSessionOption",
                        "Set-Item", "WSMan:", "LocalAccountTokenFilterPolicy", "Kerberos")


@pytest.mark.parametrize("probe_id", ["patch", "inventory", "config"])
def test_workgroup_command_is_negotiate_over_https_only(probe_id):
    out, calls = _run_executor(probe_id=probe_id, method="winrm-https", join_type="workgroup",
                               creds={"user": ".\\axoltek-scan", "password": PW, "domain": "CORP"})
    assert out.get("error") is None and len(calls) == 1
    argv, kw = calls[0]
    cmd = argv[-1]
    assert "-Authentication Negotiate -UseSSL" in cmd
    for bad in FORBIDDEN_IN_COMMAND:
        assert bad not in cmd, bad
    assert PW not in " ".join(argv)                         # the password is never on the command line
    assert kw["input"] == PW + "\n"                          # ... only on stdin
    assert "AXOLTEK_CRED_PASS" not in kw["env"]
    assert kw["env"]["AXOLTEK_CRED_USER"] == "axoltek-scan"  # local account; the domain field is ignored
    assert kw["env"]["AXOLTEK_TARGET_HOST"] == IP


def test_static_auth_table_and_prefix_never_weaken_tls():
    for v in list(rp._AUTH_ARGS.values()) + [rp._STDIN_CRED_PREFIX]:
        for bad in ("TrustedHosts", "CredSSP", "Basic", "AllowUnencrypted", "SkipCACheck", "SkipCNCheck",
                    "SessionOption"):
            assert bad not in v
    assert rp.WORKGROUP_METHODS == ("winrm-https",)
    assert rp.JOIN_TYPES == ("domain", "workgroup")


@pytest.mark.parametrize("method", ["winrm-negotiate", "winrm-kerberos"])
def test_workgroup_refuses_non_https_without_spawning(method):
    out, calls = _run_executor(method=method, join_type="workgroup")
    assert (out["error"], calls) == ("workgroup_needs_https", [])


@pytest.mark.parametrize("join_type", ["", "WORKGROUP", None, "local", 1])
def test_invalid_join_type_refused_without_spawning(join_type):
    out, calls = _run_executor(method="winrm-https", join_type=join_type)
    assert (out["error"], calls) == ("join_type_invalid", [])


def test_bad_account_refused_without_spawning():
    out, calls = _run_executor(method="winrm-https", join_type="workgroup",
                               creds={"user": "scan@example.invalid", "password": PW, "domain": ""})
    assert (out["error"], calls) == ("account_format", [])


def test_domain_command_unchanged():
    out, calls = _run_executor(method="winrm-negotiate", creds={"user": "svc", "password": PW, "domain": "CORP"})
    assert out.get("error") is None
    assert "-Authentication Negotiate" in calls[0][0][-1] and "-UseSSL" not in calls[0][0][-1]
    assert calls[0][1]["env"]["AXOLTEK_CRED_USER"] == "CORP\\svc"


# ------------------------------------------------------------------------------------ error mapping

CERT_UNTRUSTED = ("Connecting to remote server 192.0.2.14 failed with the following error message : The server "
                  "certificate on the destination computer (192.0.2.14:5986) has the following errors: The SSL "
                  "certificate is signed by an unknown certificate authority.")
CERT_NAME = ("The server certificate on the destination computer (192.0.2.14:5986) has the following errors: The SSL "
             "certificate contains a common name (CN) that does not match the hostname.")
CERT_EXPIRED = ("The server certificate on the destination computer (192.0.2.14:5986) has the following errors: The "
                "SSL certificate is expired.")
DENIED = "Connecting to remote server 192.0.2.14 failed with the following error message : Access is denied."


@pytest.mark.parametrize("stderr, join_type, cls", [
    (CERT_UNTRUSTED, "workgroup", "cert_untrusted"),
    (CERT_UNTRUSTED, "domain", "cert_untrusted"),
    (CERT_NAME, "workgroup", "cert_name_mismatch"),
    (CERT_UNTRUSTED + " " + CERT_NAME, "workgroup", "cert_name_mismatch"),
    (CERT_EXPIRED, "workgroup", "cert_invalid"),
    (DENIED, "workgroup", "access_denied"),
    (DENIED, "domain", "auth_failed"),                       # domain behaviour unchanged
    ("Logon failure: unknown user name or bad password.", "workgroup", "auth_failed"),
    ("The WinRM client cannot process the request ... TrustedHosts ...", "workgroup", "winrm_trust_required"),
    ("WinRM cannot complete the operation. Verify that the specified computer name is valid", "workgroup",
     "unreachable"),
])
def test_error_classes(stderr, join_type, cls):
    assert rp._classify_winrm_error(stderr, join_type) == cls
    out, _ = _run_executor(stdout="", stderr=stderr, method="winrm-https",
                           join_type=join_type if join_type == "workgroup" else "domain",
                           creds={"user": "scan", "password": PW, "domain": ""})
    assert out["error"] == cls


def test_every_error_class_has_plain_text_and_a_fix_in_every_language():
    new = ("cert_untrusted", "cert_name_mismatch", "cert_invalid", "access_denied", "account_format",
           "workgroup_needs_https", "join_type_invalid")
    assert set(new) <= set(rp.ERROR_CLASSES)
    keys = [f"cred.winrm.{c}" for c in new] + [f"wiz.cw_fix_win_{c}" for c in new] + [
        "cred.gate.workgroup_needs_https", "cred.gate.join_type_invalid", "wiz.cw_fix_workgroup_method",
        "wiz.cw_fix_join_type"] + [f"help.cred.workgroup.{p}" for p in ("title", "what", "when", "safe", "skip")]
    for k in keys:
        assert CATALOG.get(k), k
    for lang in LANGS:
        loc = json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8"))
        for k in keys:
            assert loc.get(k) and loc[k] != CATALOG[k], (lang, k)
    # plain language: the access-denied fix names the remote-UAC situation and never tells the user to weaken it
    fix = CATALOG["wiz.cw_fix_win_access_denied"]
    assert "Remote Management Users" in fix and "never changes" in fix
    assert "LocalAccountTokenFilterPolicy" not in " ".join(CATALOG[k] for k in keys)


# ------------------------------------------------------------------------------------ scope + gate

def test_join_type_from_scope():
    assert rp.windows_join_type({}) == "domain"
    assert rp.windows_join_type({"credentialedScope": {"domain": {"authorized": True}}}) == "domain"
    assert rp.windows_join_type({"credentialedScope": {"domain": {"joinType": "workgroup"}}}) == "workgroup"
    assert rp.windows_join_type({"credentialedScope": {"domain": {"joinType": "domain"}}}) == "domain"
    for bad in ("Workgroup", "", None, 1, ["workgroup"]):
        assert rp.windows_join_type({"credentialedScope": {"domain": {"joinType": bad}}}) is None


def _capture_default_executor(monkeypatch, result=None):
    seen = []

    def fake(host, creds, timeout=60.0, probe_id="patch", method="", join_type="domain"):
        seen.append({"host": host, "probe_id": probe_id, "method": method, "join_type": join_type,
                     "user": creds.get("user")})
        return dict(result or {"osBuild": "26100", "lastInstalledOn": "", "pendingUpdates": 0}, host=host)
    monkeypatch.setattr(rp, "_powershell_executor", fake)
    return seen


def test_login_test_passes_workgroup_join_type(tmp_path, monkeypatch):
    seen = _capture_default_executor(monkeypatch)
    eng = _eng(tmp_path)
    res = rp.test_windows_login(str(eng), IP, tier=2, creds={"user": "axoltek-scan", "password": PW, "domain": ""})
    assert res["ok"] is True, res
    assert seen == [{"host": IP, "probe_id": "patch", "method": "winrm-https", "join_type": "workgroup",
                     "user": "axoltek-scan"}]


def test_workgroup_with_non_https_record_refused_before_contact(tmp_path, monkeypatch):
    seen = _capture_default_executor(monkeypatch)
    eng = _eng(tmp_path, method="winrm-negotiate")
    res = rp.test_windows_login(str(eng), IP, tier=2, creds={"user": "scan", "password": PW, "domain": ""})
    assert (res["ok"], res["refusal_code"], res["reach_status"]) == (False, "workgroup_method", "not_contacted")
    run = rp.write_remote_patch_findings(str(eng), tier=2, creds={"user": "scan", "password": PW, "domain": ""})
    assert run["refusal"] == "workgroup_method" and not run["findings"]
    assert seen == []


def test_invalid_join_type_in_scope_fails_closed(tmp_path, monkeypatch):
    seen = _capture_default_executor(monkeypatch)
    eng = _eng(tmp_path, join_type="WORKGROUP")
    res = rp.test_windows_login(str(eng), IP, tier=2, creds={"user": "scan", "password": PW, "domain": ""})
    assert (res["ok"], res["refusal_code"]) == (False, "join_type")
    assert rp.write_remote_patch_findings(str(eng), tier=2, creds={"user": "scan", "password": PW})["refusal"] \
        == "join_type"
    assert seen == []


def test_bad_account_refused_before_contact(tmp_path, monkeypatch):
    seen = _capture_default_executor(monkeypatch)
    eng = _eng(tmp_path)
    creds = {"user": "scan@example.invalid", "password": PW, "domain": ""}
    res = rp.test_windows_login(str(eng), IP, tier=2, creds=creds)
    assert (res["ok"], res["error_class"], res["reach_status"]) == (False, "account_format", "not_contacted")
    assert rp.write_remote_patch_findings(str(eng), tier=2, creds=creds)["refusal"] == "credentials"
    assert seen == []
    assert not (eng / "evidence").exists() or not list((eng / "evidence").rglob("commands.jsonl"))


def test_workgroup_host_not_in_record_is_refused(tmp_path, monkeypatch):
    seen = _capture_default_executor(monkeypatch)
    eng = _eng(tmp_path)
    res = rp.test_windows_login(str(eng), "192.0.2.99", tier=2, creds={"user": "scan", "password": PW})
    assert (res["ok"], res["refusal_code"]) == (False, "host")
    assert seen == []


def test_full_run_passes_join_type_to_every_probe(tmp_path, monkeypatch):
    seen = _capture_default_executor(monkeypatch)
    eng = _eng(tmp_path)
    run = rp.write_remote_patch_findings(str(eng), tier=2, creds={"user": "scan", "password": PW, "domain": "X"})
    assert run.get("refusal") is None, run
    assert [s["probe_id"] for s in seen] == ["patch", "inventory", "config"]
    assert all(s["join_type"] == "workgroup" and s["method"] == "winrm-https" for s in seen)


def test_domain_scope_still_domain(tmp_path, monkeypatch):
    seen = _capture_default_executor(monkeypatch)
    eng = _eng(tmp_path, join_type=None)
    rp.test_windows_login(str(eng), IP, tier=2, creds={"user": "svc", "password": PW, "domain": "CORP"})
    assert seen and seen[0]["join_type"] == "domain"


# ------------------------------------------------------------------------------------ GUI: scope + endpoints

def test_sanitize_keeps_only_exact_workgroup():
    s = gs.sanitize_credentialed_scope
    assert s({"domain": {"authorized": True, "joinType": "workgroup", "name": "corp.example.invalid"}}) == \
        {"domain": {"name": "", "authorized": True, "joinType": "workgroup"}}
    assert s({"domain": {"authorized": True, "joinType": "domain", "name": "corp.example.invalid"}}) == \
        {"domain": {"name": "corp.example.invalid", "authorized": True}}
    for bad in ("Workgroup", "WORKGROUP", True, ["workgroup"], "workgroup "):
        assert "joinType" not in s({"domain": {"authorized": True, "joinType": bad}})["domain"]
    assert s({"domain": {"authorized": "true", "joinType": "workgroup"}}) == {}


def _handler(path, body):
    h = gs.OrchestratorHandler.__new__(gs.OrchestratorHandler)
    h.path = path
    out = {"data": None, "code": None}

    def send_json(data, code=200):
        out["data"], out["code"] = data, code
    h.send_json = send_json
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    raw = json.dumps(body).encode("utf-8")
    h.headers = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
    h.rfile = MagicMock()
    h.rfile.read = MagicMock(return_value=raw)
    h.wfile = io.BytesIO()
    h.send_response = lambda code, message=None: out.__setitem__("code", code)
    h.send_header = lambda k, v: None
    h.end_headers = lambda: None
    return h, out


def _post(path, body, eng):
    h, out = _handler(path, body)
    with patch("gui_server.resolve_eng_dir", return_value=str(eng)):
        h.do_POST()
    return out


@pytest.fixture
def _idle():
    keep, maint = dict(gs.RUN_STATE), dict(gs.MAINT)
    gs.RUN_STATE.update(status="IDLE", thread=None, process=None)
    gs.MAINT.update(name=None, proc=None)
    yield
    gs.RUN_STATE.clear()
    gs.RUN_STATE.update(keep)
    gs.MAINT.clear()
    gs.MAINT.update(maint)


def test_permission_endpoint_saves_and_validates_join_type(tmp_path, _idle):
    eng = _eng(tmp_path, join_type=None)
    out = _post("/api/cred/permission", {"engagementDir": str(eng), "credentialedScope": {
        "domain": {"authorized": True, "name": "ignored.example.invalid", "joinType": "workgroup"}}}, eng)
    assert out["code"] == 200 and out["data"]["ok"] is True
    saved = json.loads((eng / "scope.json").read_text(encoding="utf-8"))["credentialedScope"]["domain"]
    assert saved == {"name": "", "authorized": True, "joinType": "workgroup"}
    out = _post("/api/cred/permission", {"engagementDir": str(eng), "credentialedScope": {
        "domain": {"authorized": True, "joinType": "WORKGROUP"}}}, eng)
    assert out["code"] == 400
    assert json.loads((eng / "scope.json").read_text(encoding="utf-8"))["credentialedScope"]["domain"] == saved
    out = _post("/api/cred/permission", {"engagementDir": str(eng), "credentialedScope": {
        "domain": {"authorized": True, "name": "corp.example.invalid", "joinType": "domain"}}}, eng)
    assert out["code"] == 200
    assert json.loads((eng / "scope.json").read_text(encoding="utf-8"))["credentialedScope"]["domain"] == \
        {"name": "corp.example.invalid", "authorized": True}


def test_hydrate_scope_keeps_workgroup(tmp_path):
    eng = _eng(tmp_path, join_type=None)
    cfg = {"credentialedScope": {"domain": {"authorized": True, "name": "", "joinType": "workgroup"}}}
    try:
        gs.hydrate_scope_file(str(eng), cfg, 2)
    except Exception:  # noqa: BLE001 - other hydrate steps may need a full engagement; the whitelist runs first
        pass
    dom = json.loads((eng / "scope.json").read_text(encoding="utf-8"))["credentialedScope"]["domain"]
    assert dom.get("joinType") == "workgroup"


def test_cred_test_endpoint_workgroup_end_to_end(tmp_path, monkeypatch, _idle):
    seen = _capture_default_executor(monkeypatch, {"error": "cert_untrusted"})
    eng = _eng(tmp_path)
    out = _post("/api/cred/test", {"engagementDir": str(eng), "platform": "windows", "host": IP, "tier": 2,
                                   "credUser": "PC-01\\axoltek-scan", "credPass": PW, "credDomain": ""}, eng)
    d = out["data"]
    assert d["ok"] is False and d["error_class"] == "cert_untrusted"
    assert d["message_key"] == "cred.winrm.cert_untrusted"
    assert seen[0]["join_type"] == "workgroup" and seen[0]["user"] == "PC-01\\axoltek-scan"
    assert PW not in json.dumps(d)


# ------------------------------------------------------------------------------------ GUI markup

def _page():
    return Path(gs.__file__).read_text(encoding="utf-8")


def test_wizard_has_join_choice_and_never_auto_changes_windows_settings():
    src = _page()
    assert 'id="cw-join-domain" value="domain" checked data-onchange="cwJoinChanged()"' in src
    assert 'id="cw-join-workgroup" value="workgroup" data-onchange="cwJoinChanged()"' in src
    assert 'data-help="cred.workgroup"' in src
    for key in ("wiz.cw_join_legend", "wiz.cw_join_domain", "wiz.cw_join_workgroup", "wiz.cw_wg_intro",
                "wiz.cw_wg_https", "wiz.cw_wg_cert_title", "wiz.cw_wg_cert_1", "wiz.cw_wg_cert_5",
                "wiz.cw_wg_admin_note"):
        assert f'data-i18n="{key}"' in src and key in CATALOG
    # the page never offers to skip certificate checks or to change TrustedHosts / remote UAC
    for bad in ("SkipCACheck", "SkipCNCheck", "LocalAccountTokenFilterPolicy", "Set-Item WSMan"):
        assert bad not in src
    # the workgroup run and test never send the domain name
    assert 'credDomain: cwJoin() === "workgroup" ? ""' in src
    assert 'payload.credDomain = cwJoin() === "workgroup" ? ""' in src


# ---------------------------------------------------------------- W5 review: setup from the GUI, safe commands
DOCS = Path(__file__).resolve().parents[3] / "docs" / "user"
ALL_LANGS = ("en",) + LANGS


def _section(lang):
    found = gs.user_guide_section(lang, "workgroup-setup")
    assert found and found[0] == lang
    return found[1]


def test_wizard_links_the_setup_and_cleanup_commands():
    src = _page()
    assert 'data-i18n="wiz.cw_wg_cert_0"' in src and 'data-i18n="wiz.cw_wg_cmds_btn"' in src
    assert 'id="cw-wg-cmds" data-onclick="cwOpenWorkgroupCommands()"' in src
    assert "function cwOpenWorkgroupCommands()" in src and '"/user-guide/"' in src
    assert src.index('data-i18n="wiz.cw_wg_cert_0"') < src.index('data-i18n="wiz.cw_wg_cert_1"')
    for key in ("wiz.cw_wg_cert_0", "wiz.cw_wg_cmds_btn", "wiz.cw_wg_cmds_hint"):
        assert key in CATALOG
        for lang in LANGS:
            val = json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8")).get(key)
            assert val and val != CATALOG[key], (lang, key)
    # Every certificate fix text and the last wizard step point at the button (in the reader's language).
    for lang in ("en",) + LANGS:
        cat = CATALOG if lang == "en" else json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8"))
        btn = cat["wiz.cw_wg_cmds_btn"]
        for key in ("wiz.cw_wg_cert_0", "wiz.cw_fix_win_cert_untrusted", "wiz.cw_fix_win_cert_name_mismatch",
                    "wiz.cw_fix_win_cert_invalid"):
            assert btn in cat[key], (lang, key)


def _get(path, cookie=True):
    import email.message
    inst = gs.OrchestratorHandler.__new__(gs.OrchestratorHandler)
    inst.path = path
    inst._guard = MagicMock(return_value=True)
    inst._has_session_cookie = MagicMock(return_value=cookie)
    for name in ("send_error", "send_json", "send_response", "send_header", "end_headers"):
        setattr(inst, name, MagicMock())
    inst.wfile = io.BytesIO()
    inst.headers = email.message.Message()
    inst.do_GET()
    return inst


def test_user_guide_route_is_cookie_gated_allowlisted_and_shows_commands():
    assert _get("/user-guide/en/workgroup-setup", cookie=False).send_error.call_args.args[0] == 403
    ok = _get("/user-guide/de/workgroup-setup")
    ok.send_response.assert_called_with(200)
    body = ok.wfile.getvalue().decode()
    headers = {c.args[0]: c.args[1] for c in ok.send_header.call_args_list}
    assert "default-src 'none'" in headers["Content-Security-Policy"] and "<script" not in body.lower()
    de = json.loads((LOCALES / "de.json").read_text(encoding="utf-8"))
    assert '<html lang="de">' in body and de["wiz.cw_wg_cmds_hint"] in body
    assert body.count("<pre") == 3 and "New-SelfSignedCertificate" in body and "Disable-PSRemoting -Force" in body
    assert '<html lang="en">' in _get("/user-guide/xx/workgroup-setup").wfile.getvalue().decode()
    for bad in ("/user-guide/en/../../LEGAL.md", "/user-guide/en/credentialed-collection", "/user-guide/en/",
                "/user-guide/en/workgroup-setup.md", "/user-guide/en/step2-linux"):
        assert _get(bad).send_error.call_args.args[0] == 404, bad


def test_rendered_code_is_escaped_and_never_executes():
    out = gs.render_device_guide("```powershell\n<script>alert(1)</script> & \"x\"\n```\n", "en", title="<t>")
    assert "<script>alert" not in out and "&lt;script&gt;" in out and "<title>&lt;t&gt;</title>" in out


@pytest.mark.parametrize("lang", ALL_LANGS)
def test_guide_commands_are_safe_in_every_language(lang):
    sec = _section(lang)
    blocks = sec.split("```powershell\n")[1:]
    assert len(blocks) == 3
    setup, imp, cleanup = (b.split("```", 1)[0] for b in blocks)
    # Certificate: not a CA, server authentication only, key not exportable, 30 days.
    assert '"2.5.29.19={critical}{text}ca=false"' in setup and '"2.5.29.37={text}1.3.6.1.5.5.7.3.1"' in setup
    assert "-KeyExportPolicy NonExportable" in setup and "AddDays(30)" in setup
    # The earlier state and the thumbprint are saved for the clean-up.
    assert "Export-Clixml" in setup and "$state.Thumbprint = $cert.Thumbprint" in setup
    # Clean-up removes by thumbprint only, never by subject or by "all HTTPS listeners".
    assert "Where-Object Subject" not in cleanup and '"Transport=HTTPS"' not in cleanup
    assert "CertificateThumbprint -eq $state.Thumbprint" in cleanup
    assert r'Remove-Item "Cert:\LocalMachine\My\$($state.Thumbprint)"' in cleanup
    assert r"Remove-Item Cert:\CurrentUser\Root\THUMBPRINT" in cleanup
    # Remote management goes back to how it was.
    for step in ("Disable-PSRemoting -Force", "Stop-Service WinRM", "Set-Service WinRM -StartupType $state.StartType",
                 'Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*"', "-Transport HTTP -Address *"):
        assert step in cleanup, step
    assert "Downloads" in imp and r"Cert:\CurrentUser\Root" in imp
    # Never weakens anything.
    for bad in ("TrustedHosts =", r"Set-Item WSMan:\localhost\Client", "AllowUnencrypted", "CredSSP", "Basic $true",
                "SkipCACheck", "SkipCNCheck"):
        assert bad not in setup + cleanup, bad
    # The prose explains what -SkipNetworkProfileCheck opens (outside the code blocks).
    assert "`-SkipNetworkProfileCheck`" in sec and "`5985`" in sec
