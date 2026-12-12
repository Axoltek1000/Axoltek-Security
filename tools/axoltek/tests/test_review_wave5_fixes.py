# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Regression tests for the wave-5 review findings (web, debug, supply-chain, UX/a11y/i18n).

Each test names the finding it pins (WEB-1, DBG-04, SC-06 ...). Guard findings GUARD-01/02/04 are
covered by tools/tests/Test-GuardArgs.ps1 and tools/tests/test-guard-args.sh; GUARD-03 by
test_remote_patch.py."""
from __future__ import annotations

import ast
import io
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest

HERE = Path(__file__).resolve().parent
TOOLS = HERE.parents[1]
REPO = TOOLS.parent
sys.path.insert(0, str(HERE))


# ---------------------------------------------------------------------------
# WEB-1: slow-body peers cannot hold every alert-intake worker slot
# ---------------------------------------------------------------------------

class _SlowReader:
    """read1 returns one byte per call; every call advances a fake monotonic clock by 1 s."""

    def __init__(self, clock):
        self.clock = clock
        self.calls = 0

    def read1(self, n):
        self.calls += 1
        self.clock[0] += 1.0
        return b"a"


class _Sock:
    def __init__(self):
        self.t = 10.0

    def gettimeout(self):
        return self.t

    def settimeout(self, v):
        self.t = v


def test_prefetch_body_enforces_an_overall_deadline():
    from axoltek.alerting.service import prefetch_body
    clock = [0.0]
    rd, sock = _SlowReader(clock), _Sock()
    with pytest.raises(TimeoutError):
        prefetch_body({"Content-Length": "1000"}, rd, sock, 8192, deadline=3.0, mono=lambda: clock[0])
    assert rd.calls <= 4                      # stopped at the deadline, not after 1000 trickled bytes
    assert sock.t == 10.0                     # the per-connection timeout is restored


def test_prefetch_body_never_reads_requests_that_are_rejected_unread():
    from axoltek.alerting.service import prefetch_body

    class Boom:
        def read1(self, n):
            raise AssertionError("must not read")

    for hdrs in ({"Content-Length": "999999"}, {"Transfer-Encoding": "chunked"}, {}, {"Content-Length": "x"}):
        reader = prefetch_body(hdrs, Boom(), _Sock(), 8192)
        assert reader(10) == b""


def test_slow_body_peer_does_not_starve_genuine_requests(tmp_path):
    from test_alerting_service import _make
    w = _make(tmp_path, overrides={"service": {"publicBaseUrl": "http://127.0.0.1:8711", "workerCap": 1,
                                               "bodyReadDeadlineSeconds": 1.0,
                                               "rateLimit": {"perSourcePerMinute": 1000, "globalPerMinute": 5000}}})
    srv = w.svc.make_server("127.0.0.1", 0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    trickle = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        trickle.sendall(b"POST /v1/device-events HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\na")
        time.sleep(0.2)
        g = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            g.sendall(b"GET /v1/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            data = g.recv(4096)
        finally:
            g.close()
        assert data.startswith(b"HTTP/1.0 200") or data.startswith(b"HTTP/1.1 200"), data[:60]
        # the trickling peer is cut off by the overall deadline (408), not left holding a slot
        trickle.settimeout(5)
        resp = trickle.recv(4096)
        assert b" 408 " in resp.split(b"\r\n", 1)[0], resp[:60]
    finally:
        trickle.close()
        srv.shutdown()
        srv.server_close()


def test_connections_per_peer_are_capped(tmp_path):
    from test_alerting_service import _make
    w = _make(tmp_path)
    svc = w.svc
    taken = [svc.conn_enter("10.9.9.9") for _ in range(svc.max_conns_per_peer)]
    assert all(taken)
    assert svc.conn_enter("10.9.9.9") is False          # the next one from that peer is refused
    assert svc.conn_enter("10.9.9.8") is True           # other peers are unaffected
    svc.conn_exit("10.9.9.9")
    assert svc.conn_enter("10.9.9.9") is True


# ---------------------------------------------------------------------------
# WEB-3: alerting.json read-modify-write is locked; write_json never shares a temp file
# ---------------------------------------------------------------------------

def test_concurrent_provision_and_tofu_bind_lose_nothing(tmp_path):
    from axoltek.alerting import config as acfg
    from test_alerting_service import _make
    w = _make(tmp_path)
    base_key = w.key_hex
    errors = []

    def provision():
        try:
            for i in range(8):
                acfg.provision_device(w.eng, label=f"dev{i}")
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    def bind():
        try:
            for i in range(8):
                acfg.bind_device_id(w.eng, base_key, "a0b1c2d3e4f5")
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    ts = [threading.Thread(target=provision), threading.Thread(target=bind)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(30)
    assert not errors
    raw = json.loads(acfg.config_path(w.eng).read_text(encoding="utf-8"))
    assert len(raw["devices"]) == 9                                    # nothing overwritten
    assert [d for d in raw["devices"] if d["key_hex"] == base_key][0]["device_id"] == "a0b1c2d3e4f5"
    assert not list(acfg.config_path(w.eng).parent.glob("alerting.json*.tmp"))


def test_gui_rollback_removes_only_the_failed_key(tmp_path):
    from axoltek.alerting import config as acfg
    from test_alerting_service import _make
    w = _make(tmp_path)
    k2, _ = acfg.provision_device(w.eng, label="second")
    acfg.remove_device_key(w.eng, k2)
    keys = [d["key_hex"] for d in json.loads(acfg.config_path(w.eng).read_text(encoding="utf-8"))["devices"]]
    assert keys == [w.key_hex]


def test_write_json_uses_unique_temp_files(tmp_path):
    from axoltek.response import governance as gov
    target = tmp_path / "x.json"
    errs = []

    def writer(n):
        try:
            for i in range(30):
                gov.write_json(target, {"writer": n, "i": i})
        except Exception as exc:  # noqa: BLE001
            errs.append(exc)

    ts = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(30)
    assert not [e for e in errs if not isinstance(e, PermissionError)]  # Windows may refuse a replace race
    assert json.loads(target.read_text(encoding="utf-8"))["writer"] in range(4)   # never truncated
    assert not list(tmp_path.glob("*.tmp"))


# ---------------------------------------------------------------------------
# WEB-2 / SC-10: RF-panel keys never enter os.environ; children only get the consented key
# ---------------------------------------------------------------------------

def test_rf_llm_config_keeps_keys_out_of_the_process_environment(monkeypatch):
    from axoltek.rf.llm_assistant import WirelessLlmAssistant
    for k in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    a = WirelessLlmAssistant(bridge=MagicMock())
    a.configure_llm({"provider": "anthropic", "cloudConsent": True, "anthropic_api_key": "sk-ant-test-0001",
                     "openai_api_key": "sk-test-0002", "gemini_api_key": "gm-test-0003"})
    assert a.llm_config["anthropic_api_key"] == "sk-ant-test-0001"
    for k in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"):
        assert k not in os.environ


def test_scrub_ai_keys_keeps_only_the_consented_provider():
    import gui_server as g
    env = {"OPENAI_API_KEY": "o", "ANTHROPIC_API_KEY": "a", "GEMINI_API_KEY": "g", "GOOGLE_API_KEY": "gg", "PATH": "p"}
    out = g.scrub_ai_keys(dict(env), "anthropic")
    assert out == {"ANTHROPIC_API_KEY": "a", "PATH": "p"}
    assert g.scrub_ai_keys(dict(env), None) == {"PATH": "p"}


# ---------------------------------------------------------------------------
# DBG-02: every human HITL decision (and auto-timeout) lands in ai-decisions.jsonl
# ---------------------------------------------------------------------------

def _handler(path, body):
    import gui_server as g
    h = g.OrchestratorHandler.__new__(g.OrchestratorHandler)
    sent = {}

    def send_json(data, code=200):
        sent["data"], sent["code"] = data, code
    h.send_json = send_json
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    raw = json.dumps(body).encode("utf-8")
    h.headers = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
    h.rfile = MagicMock()
    h.rfile.read = MagicMock(return_value=raw)
    h.path = path
    h.do_POST()
    return sent


def _decisions(eng):
    p = Path(eng) / "ai-decisions.jsonl"
    return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()] if p.exists() else []


@pytest.mark.parametrize("decision,verdict", [("APPROVE", "APPROVED"), ("REJECT", "REJECTED_HUMAN"),
                                              ("SKIP", "REJECTED_HUMAN"), ("EDIT", "APPROVED")])
def test_hitl_decision_is_recorded_in_the_audit_trail(tmp_path, monkeypatch, decision, verdict):
    import gui_server as g
    from axoltek.gate import ast_validator
    monkeypatch.setattr(ast_validator.ScriptAstValidator, "validate",
                        lambda self, s, **kw: MagicMock(valid=True, violations=[], probes=[]))
    pid = f"PROP-W5-{decision}"
    # Wave 0: the record folder is resolved by the server (never from the proposal's eng_dir).
    monkeypatch.setattr(g, "hitl_engagement_dir", lambda: str(tmp_path))
    sent = _handler("/api/hitl/submit-proposal", {"id": pid, "tool": "Invoke-Tier2And3Validation.ps1",
                                                   "target": "10.50.20.10", "tier": 2, "risk_class": "R2",
                                                   "rationale": "test", "eng_dir": str(tmp_path)})
    assert sent["data"].get("ok") is True
    body = {"proposalId": pid, "decision": decision, "operator": "Security Lead"}
    if decision == "EDIT":
        body["edited_script"] = "Get-Date"
    sent = _handler("/api/hitl/decision", body)
    assert sent["data"].get("ok") is True, sent
    recs = _decisions(tmp_path)
    assert recs, "no ai-decisions.jsonl record was written"
    rec = recs[-1]
    blob = json.dumps(rec)
    assert decision in blob and verdict in blob
    g.PENDING_HITL_PROPOSALS.pop(pid, None)


def test_hitl_auto_timeout_is_recorded(tmp_path, monkeypatch):
    import gui_server as g
    pid = "PROP-W5-TIMEOUT"
    monkeypatch.setattr(g, "hitl_engagement_dir", lambda: str(tmp_path))   # Wave 0: server-side record folder
    with g.HITL_QUEUE_LOCK:
        g.PENDING_HITL_PROPOSALS[pid] = {"id": pid, "status": "PENDING", "target": "10.0.0.1",
                                         "created_at": time.time() - g.HITL_TIMEOUT_SECONDS - 5,
                                         "eng_dir": str(tmp_path)}
    g.sweep_expired_hitl()
    assert "AUTO_TIMEOUT_SKIP" in json.dumps(_decisions(tmp_path))


# ---------------------------------------------------------------------------
# DBG-03: subprocess output is decoded as UTF-8 / never lost to a cp1252 reader thread
# ---------------------------------------------------------------------------

def test_claude_cli_keeps_output_with_curly_quotes(monkeypatch):
    from axoltek.llm import claude_cli
    real_run = subprocess.run

    def fake_run(cmd, **kw):
        child = [sys.executable, "-c", "import sys; sys.stdout.buffer.write('ok \\u201dquoted\\u201d'.encode('utf-8'))"]
        return real_run(child, **kw)
    monkeypatch.setattr(claude_cli.subprocess, "run", fake_run)
    p = claude_cli.ClaudeCliProvider()
    p.bin_path = "claude"
    r = p.generate("hi")
    assert "\u201dquoted\u201d" in (r.text or ""), r.validation_error


def test_no_subprocess_text_call_can_drop_output():
    """Every text-mode subprocess call in tools/ sets errors= (and usually encoding=)."""
    bad = []
    for path in TOOLS.rglob("*.py"):
        rel = path.relative_to(TOOLS).as_posix()
        if "/tests/" in "/" + rel or rel.endswith("rf/device_bridge.py"):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        for n in ast.walk(tree):
            if isinstance(n, ast.Call):
                kws = {k.arg: k for k in n.keywords if k.arg}
                tt = kws.get("text") or kws.get("universal_newlines")
                if tt is not None and isinstance(tt.value, ast.Constant) and tt.value.value is True \
                        and "errors" not in kws:
                    bad.append(f"{rel}:{n.lineno}")
    assert not bad, bad


# ---------------------------------------------------------------------------
# DBG-04 / DBG-05 / DBG-06: compliance engines
# ---------------------------------------------------------------------------

def test_dsar_replacement_is_literal_and_csv_is_searched(tmp_path):
    from axoltek.compliance.dsar import DsarManager
    (tmp_path / "a.md").write_text("contact alice@example.com today\r\nline2\r\n", encoding="utf-8", newline="")
    (tmp_path / "export.csv").write_text("name,email\nAlice,alice@example.com\n", encoding="utf-8")
    res = DsarManager(tmp_path).erase_subject("alice@example.com", replacement=r"C:\redacted\x")
    assert res["ok"] is True and res["status"] == "complete"
    assert res["total_redactions"] == 2
    md = (tmp_path / "a.md").read_bytes()
    assert b"C:\\redacted\\x" in md and b"alice@example.com" not in md
    assert b"\r\n" in md                                   # newlines preserved byte-for-byte
    assert "alice@example.com" not in (tmp_path / "export.csv").read_text(encoding="utf-8")


def test_dsar_reports_partial_erasure_and_never_corrupts_non_utf8(tmp_path):
    from axoltek.compliance.dsar import DsarManager
    raw = "subject bob@example.org caf\u00e9".encode("cp1252")
    (tmp_path / "legacy.txt").write_bytes(raw)
    res = DsarManager(tmp_path).erase_subject("bob@example.org")
    assert res["ok"] is False and res["status"] == "partial"
    assert [f["file"] for f in res["failed_files"]] == ["legacy.txt"]
    assert (tmp_path / "legacy.txt").read_bytes() == raw   # untouched, reported for manual erasure
    assert res["receipt"]["status"] == "partial"


def test_dsar_never_overwrites_an_unreadable_receipt_log(tmp_path):
    from axoltek.compliance.dsar import DsarManager
    (tmp_path / "assets").mkdir()
    log = tmp_path / "assets" / "dsar-erasure-log.json"
    log.write_text("{not json", encoding="utf-8")
    (tmp_path / "n.md").write_text("carol@example.net", encoding="utf-8")
    res = DsarManager(tmp_path).erase_subject("carol@example.net")
    assert log.read_text(encoding="utf-8") == "{not json"
    assert res["log_file"] != "assets/dsar-erasure-log.json" and "log_note" in res


def test_pii_scan_engagement_runs(tmp_path):
    from axoltek.compliance.pii import PiiClassifier
    (tmp_path / "f.md").write_text("mail dave.smith@example.net from 10.20.30.40", encoding="utf-8")
    out = PiiClassifier().scan_engagement(tmp_path)   # raised NameError (os) before the fix
    assert "total_pii_records" in out and "tier_counts" in out


def test_retention_purges_nested_evidence_and_assets(tmp_path):
    from axoltek.compliance.retention import purge_engagement
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    (tmp_path / "scope.json").write_text(json.dumps({"engagementId": "ENG-N", "retention": {"destroyBy": past}}),
                                         encoding="utf-8")
    nested = tmp_path / "evidence" / "T2-wifi" / "capture.pcap"
    asset = tmp_path / "assets" / "raw" / "dump-unmasked.json"
    for f in (nested, asset):
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(b"x")
    res = purge_engagement(tmp_path)
    assert res["ok"] is True
    assert not nested.exists() and not asset.exists()
    assert set(res["purged_files"]) == {"evidence/T2-wifi/capture.pcap", "assets/raw/dump-unmasked.json"}


# ---------------------------------------------------------------------------
# SC-09 / SC-12: credential handling
# ---------------------------------------------------------------------------

def test_gemini_key_travels_in_a_header_not_the_url(monkeypatch):
    from axoltek.llm import cloud
    seen = {}

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"candidates": [{"content": {"parts": [{"text": "ok"}]}}]}).encode()

    def fake_urlopen(req, timeout=None):
        seen["url"], seen["headers"] = req.full_url, {k.lower(): v for k, v in req.header_items()}
        return Resp()
    monkeypatch.setattr(cloud.urllib.request, "urlopen", fake_urlopen)
    cloud.GeminiProvider(model_id="gemini/../x", api_key="AIza-test-key").generate("hi")
    assert "AIza-test-key" not in seen["url"] and "key=" not in seen["url"]
    assert seen["headers"].get("x-goog-api-key") == "AIza-test-key"
    assert "/models/gemini%2F..%2Fx:generateContent" in seen["url"]


def test_private_signing_key_is_owner_only(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from axoltek.trust import keys
    k = ed25519.Ed25519PrivateKey.generate()
    priv, pub = tmp_path / "opsign_private", tmp_path / "opsign_public"
    keys.save_keypair(k, k.public_key(), priv, pub)
    assert priv.exists() and pub.exists()
    assert not list(tmp_path.glob(".*.tmp"))
    if os.name == "nt":
        sddl = _dacl_sddl(priv)
        me = _current_user_sid()
        assert sddl.startswith("D:") and "P" in sddl[2:sddl.index("(")], sddl   # protected: nothing inherited
        aces = re.findall(r"\(([^)]*)\)", sddl)
        assert len(aces) == 1, sddl                                             # no SYSTEM, Administrators, logon...
        kind, flags, _rights, _obj, _inh, sid = aces[0].split(";")[:6]
        # SDDL may write a well-known account as a short alias (e.g. "LA" for the built-in Administrator, which
        # GitHub's Windows runners use), so compare the canonical S-1-... form.
        assert kind == "A" and "ID" not in flags and _canonical_sid(sid) == me, (sddl, me)   # the owner only
    else:
        assert (priv.stat().st_mode & 0o077) == 0


def _canonical_sid(text):
    """'LA', 'BA' or 'S-1-5-...' -> the S-1-... string (SDDL aliases resolved by Windows itself)."""
    import ctypes
    from ctypes import wintypes
    adv, k32 = ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    adv.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    psid = ctypes.c_void_p()
    assert adv.ConvertStringSidToSidW(text, ctypes.byref(psid)), text
    try:
        out = wintypes.LPWSTR()
        assert adv.ConvertSidToStringSidW(psid, ctypes.byref(out))
        try:
            return out.value
        finally:
            k32.LocalFree(ctypes.cast(out, ctypes.c_void_p))
    finally:
        k32.LocalFree(psid)


def _current_user_sid():
    import ctypes
    from ctypes import wintypes
    adv, k32 = ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    adv.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                        ctypes.POINTER(wintypes.DWORD)]
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    tok = wintypes.HANDLE()
    assert adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0008, ctypes.byref(tok))      # TOKEN_QUERY
    try:
        need = wintypes.DWORD()
        adv.GetTokenInformation(tok, 1, None, 0, ctypes.byref(need))                      # 1 = TokenUser
        buf = ctypes.create_string_buffer(need.value)
        assert adv.GetTokenInformation(tok, 1, buf, need, ctypes.byref(need))
        psid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]                       # TOKEN_USER.User.Sid
        out = wintypes.LPWSTR()
        assert adv.ConvertSidToStringSidW(psid, ctypes.byref(out))
        try:
            return out.value
        finally:
            k32.LocalFree(out)
    finally:
        k32.CloseHandle(tok)


def _dacl_sddl(path):
    import ctypes
    from ctypes import wintypes
    adv, k32 = ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    adv.GetNamedSecurityInfoW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD,
                                          ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
                                          ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    adv.GetNamedSecurityInfoW.restype = wintypes.DWORD
    adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR), ctypes.c_void_p]
    dacl, sd = ctypes.c_void_p(), ctypes.c_void_p()
    rc = adv.GetNamedSecurityInfoW(str(path), 1, 0x4, None, None, ctypes.byref(dacl), None, ctypes.byref(sd))
    assert rc == 0, rc                                                     # 1 = SE_FILE_OBJECT, 4 = DACL info
    try:
        out = wintypes.LPWSTR()
        assert adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 0x4, ctypes.byref(out), None)
        try:
            return out.value
        finally:
            k32.LocalFree(out)
    finally:
        k32.LocalFree(sd)


# ---------------------------------------------------------------------------
# SC-03 / SC-04 / SC-05 / SC-06: public release exporter
# ---------------------------------------------------------------------------

EXPORTER = (TOOLS / "Export-PublicRelease.ps1").read_text(encoding="utf-8")


def _ps_array(name):
    m = re.search(r"\$" + name + r"\s*=\s*@\((.*?)\)", EXPORTER, re.S)
    assert m, name
    return re.findall(r'"([^"]+)"', m.group(1))


def test_every_tracked_root_file_is_published_or_deliberately_excluded():
    try:
        out = subprocess.run(["git", "-C", str(REPO), "ls-files"], capture_output=True, text=True,
                             errors="replace", check=True, timeout=60).stdout
    except Exception:  # noqa: BLE001
        pytest.skip("git not available")
    # A tracked file already deleted from the working tree (pending commit) is not published.
    root_files = {ln for ln in out.splitlines() if ln and "/" not in ln and (REPO / ln).exists()}
    covered = set(_ps_array("allowlistFiles")) | set(_ps_array("excludedRootFiles"))
    covered.add("release-manifest.json")  # written by the exporter itself; tracked in the published repository
    assert root_files <= covered, sorted(root_files - covered)
    for must in (".gitignore", "easy-gui.bat", "easy-gui.sh", "easy-run.bat", "easy-run.sh"):
        assert must in _ps_array("allowlistFiles")
    # Tracked third-party licence texts (LICENSES/) are promised by THIRD-PARTY-NOTICES.md and read
    # by the pack builder, so the directory must publish.
    tracked_dirs = {ln.split("/", 1)[0] for ln in out.splitlines() if "/" in ln}
    if "LICENSES" in tracked_dirs:
        assert "LICENSES" in _ps_array("allowlistDirs")


def test_exporter_publishes_tracked_files_only_and_carries_no_plaintext_deny_list():
    assert "ls-files" in EXPORTER and "--exclude-standard" in EXPORTER          # SC-05
    assert "$auditResult.files" in EXPORTER                                     # copy == scanned list
    assert "'.ijfw'" in EXPORTER and "'build'" in EXPORTER                      # pruned at any depth
    assert "HASHED_TOKENS" in EXPORTER and "local_patterns_file" in EXPORTER     # SC-03
    assert "local_hashes_file" in EXPORTER                                      # digests stay local too
    assert not re.search(r"HASHED_TOKENS = \{\s*'[0-9a-f]{64}'", EXPORTER)    # no published digests
    assert not re.search(r"re\.compile\(r'\\b[A-Z][a-z]+\\b'\)", EXPORTER)       # no plain personal names
    assert "HARDWARE_MAC" in EXPORTER                                           # SC-04
    gi = (REPO / ".gitignore").read_text(encoding="utf-8")
    assert ".local-audit/" in gi


# ---------------------------------------------------------------------------
# DBG-01: Windows PowerShell 5.1 can parse the easy runner
# ---------------------------------------------------------------------------

def test_easy_run_is_ascii_only():
    data = (TOOLS / "easy-run.ps1").read_bytes()
    assert all(b < 0x80 for b in data), [i for i, b in enumerate(data) if b >= 0x80][:5]


# ---------------------------------------------------------------------------
# UX / A11Y / I18N (static checks on the served page source + catalog parity)
# ---------------------------------------------------------------------------

GUI = (TOOLS / "gui_server.py").read_text(encoding="utf-8")


def test_device_and_llm_pills_start_neutral_and_never_fake_values():
    assert "COM8 READY" not in GUI and "COM8 · ONLINE" not in GUI and "OLLAMA READY" not in GUI   # UX-01
    assert "rfStatusUnavailable" in GUI
    for fake in ('"482915"', '"FRI 14:30"', "|| -88", "|| 44}", 'dev.version || "2.2"'):            # UX-02
        assert fake not in GUI, fake
    assert "COM8" not in GUI                                                                        # UX-05


def test_dialogs_and_tabs_are_accessible():
    assert 'role="dialog" aria-modal="true" aria-labelledby="wz-title"' in GUI                      # A11Y-02
    assert 'axModalOpen("tutorialModal"' in GUI and 'axModalClose("tutorialModal")' in GUI          # A11Y-01
    assert 'axTrapTab(e, document.getElementById("setupWizardModal"))' in GUI
    assert 'aria-controls="wireless-security-tab"' in GUI and 'role="tabpanel"' in GUI              # A11Y-04
    for cid in ("rf-pair-mode", "rf-key-provider", "rf-tz", "rf-radio-station", "wizard-policy-select"):  # A11Y-03
        m = re.search(r'<select id="' + cid + r'"[^>]*>', GUI)
        assert m and ("aria-label" in m.group(0) or "data-i18n-aria" in m.group(0)), cid
    assert 'btn.setAttribute("aria-label", tip)' in GUI                                             # I18N-03
    assert "rec.lang = rfSpeechLang();" in GUI                                                     # I18N-04
    assert "UX-03" in GUI and "axoltek_tutorial_dismissed" in GUI                                    # UX-03


def test_new_ui_keys_exist_in_every_locale_with_identical_placeholders():
    from axoltek import i18n
    en = i18n.load_catalog("en")
    used = set(re.findall(r'\bt[f]?\("((?:dev|gui)\.[a-z0-9_]+)"', GUI))
    used |= set(re.findall(r'data-i18n(?:-init|-aria)?="((?:dev|gui)\.[a-z0-9_]+)"', GUI))
    missing_en = sorted(k for k in used if k not in en)
    assert not missing_en, missing_en
    ph = re.compile(r"\{[a-z_]+\}")
    for f in sorted((TOOLS / "axoltek" / "locales").glob("*.json")):
        if f.name == "en.json":
            continue
        cat = json.loads(f.read_text(encoding="utf-8"))
        for k in used:
            assert k in cat, (f.name, k)
            assert sorted(ph.findall(cat[k])) == sorted(ph.findall(en[k])), (f.name, k)
            assert "COM8" not in cat[k], (f.name, k)


@pytest.fixture(autouse=True)
def _legacy_in_memory_hitl(monkeypatch):
    """These tests cover the older in-memory approval list (the fallback while the Wave 3 file-based queue,
    axoltek.swarm.hitl_queue, is not installed). The queue path itself is covered by test_wave3_gui_console."""
    import gui_server as _gs
    real = _gs.swarm_module
    monkeypatch.setattr(_gs, "swarm_module", lambda name: None if name == "hitl_queue" else real(name))
