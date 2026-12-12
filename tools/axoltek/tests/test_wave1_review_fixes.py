# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 1 review fixes: regression tests (one or more per confirmed finding).

Synthetic engagement only (RFC 5737 addresses, example names). The probe and SafeScan runner are fakes,
ownership is a fake, host-name resolution is a fake; the only real processes are short-lived Python
test doubles (process-tree kill test) and the only real socket is a closed loopback port.
"""

import datetime as dt
import json
import os
import socket
import sys
import threading
import time

import pytest

from axoltek.intel.cisa_kev import CisaKevCatalog
from axoltek.swarm import control, views
from axoltek.swarm.blackboard import blackboard_path, load_records, verify_blackboard
from axoltek.swarm.executors import Executors, _default_safescan_run
from axoltek.swarm.explain import MESSAGE_KEYS, clean_text
from axoltek.swarm.orchestrator import MAX_RECOMMENDATIONS, Conductor, RunConfig
from _scope_fixture import valid_scope  # noqa: E402

KEV = {"vulnerabilities": [{"cveID": "CVE-2099-0001", "vendorProject": "Example", "product": "Thing"}]}
OPEN_WINDOW = {"start": "2000-01-01T00:00:00Z", "end": "2099-12-31T23:59:59Z"}


def make_eng(tmp_path, hosts, *, window=None, out_of_scope=None, findings=None, name="eng"):
    e = tmp_path / name
    (e / "assets").mkdir(parents=True)
    scope = {"engagementId": "ENG-EXAMPLE", "inScopeCidrs": ["192.0.2.0/24"], "inScopeHosts": [],
             "window": OPEN_WINDOW if window is None else window,
             "outOfScope": out_of_scope if out_of_scope is not None else []}
    (e / "scope.json").write_text(json.dumps(valid_scope(scope)), encoding="utf-8")
    (e / "assets" / "inventory.json").write_text(json.dumps({"hosts": hosts}), encoding="utf-8")
    if findings:
        (e / "findings").mkdir()
        for i, (asset, cve) in enumerate(findings):
            (e / "findings" / f"F-{i}.md").write_text(f"title: Example flaw\ncve: {cve}\nasset: {asset}\n",
                                                      encoding="utf-8")
    return e


class FakeProbe:
    def __init__(self, banner="example service", tls="TLSv1.3", ok=True, error="", on_call=None):
        self.banner, self.tls, self.ok, self.error, self.on_call = banner, tls, ok, error, on_call
        self.calls = []

    def __call__(self, pinned_ip, port, probe_type, payload, hostname, timeout_s):
        self.calls.append((pinned_ip, port, probe_type))
        if self.on_call:
            self.on_call(self)
        meta = {"version": self.tls} if probe_type == "TLS-Cert" else {}
        return {"ok": self.ok, "status": "OK" if self.ok else "FAILED", "target": pinned_ip, "pinned_ip": pinned_ip,
                "port": port, "probe_type": probe_type, "banner": self.banner, "metadata": meta,
                "error": self.error}


class FakeSafeScan:
    def __init__(self, out="Nmap done: 1 IP address", rc=0):
        self.out, self.rc = out, rc
        self.calls = []

    def __call__(self, argv, stdin, timeout, should_stop):
        self.calls.append(json.loads(stdin))
        return self.rc, self.out, ""


def conductor(e, tmp_path, probe=None, cfg=None, safescan=None, resolver=None, **kw):
    ex = Executors(probe_fn=probe or FakeProbe(), safescan_run=safescan or FakeSafeScan())
    return Conductor(e, cfg or RunConfig(), executors=ex, kev_catalog=CisaKevCatalog.from_dict(KEV),
                     cache_dir=tmp_path / "cache", ownership_check=lambda ip: True,
                     resolver=resolver or (lambda name: []), **kw)


def records(e):
    return load_records(e)[0]


def status(e):
    return json.loads((e / "swarm" / "status.json").read_text(encoding="utf-8"))


# ------------------------------------------------------------- window / blackout / retention ----
def test_expired_window_refuses_the_run_and_probes_nothing(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [23, 443, 80]}]
    e = make_eng(tmp_path, hosts, window={"start": "2020-01-01T00:00:00Z", "end": "2020-01-02T00:00:00Z"})
    probe = FakeProbe()
    c = conductor(e, tmp_path, probe=probe)
    assert c.run() == 2 and c.stop_reason == "refused"
    assert probe.calls == [] and c.executors.calls == []
    st = status(e)
    assert st["state"] == "stopped" and st["refuse_key"] == "swarm.refuse.outside_window"
    assert (e / "swarm" / "summary.json").is_file()


def test_missing_or_zoneless_window_fails_closed(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [23]}]
    e = make_eng(tmp_path, hosts, window={"start": "2020-01-01T00:00:00", "end": "2099-01-01T00:00:00"})
    probe = FakeProbe()
    assert conductor(e, tmp_path, probe=probe).run() == 2
    assert probe.calls == []


def test_closed_window_still_allows_an_offline_only_run(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [23]}]
    e = make_eng(tmp_path, hosts, window={"start": "2020-01-01T00:00:00Z", "end": "2020-01-02T00:00:00Z"})
    c = conductor(e, tmp_path, cfg=RunConfig(no_network=True))
    assert c.run() == 0 and c.executors.calls == []


def test_blackout_that_starts_mid_run_stops_all_device_contact(tmp_path):
    hosts = [{"ip": f"192.0.2.{i}", "hostname": f"h{i}.example.org", "ports": [8081]} for i in range(10, 15)]
    now = {"t": dt.datetime(2030, 6, 1, 10, 0, tzinfo=dt.timezone.utc)}
    blackout = {"start": "2030-06-01T11:00:00Z", "end": "2030-06-01T13:00:00Z", "reason": "change freeze"}
    e = make_eng(tmp_path, hosts, window=dict(OPEN_WINDOW, blackouts=[blackout]))

    def enter_blackout(_probe):
        now["t"] = dt.datetime(2030, 6, 1, 12, 0, tzinfo=dt.timezone.utc)

    probe = FakeProbe(on_call=enter_blackout)
    c = conductor(e, tmp_path, probe=probe, now_fn=lambda: now["t"])
    assert c.run() == 0                       # the offline part carries on; not an error, no breaker
    assert len(probe.calls) == 1               # nothing contacted after the blackout began
    refused = [r for r in records(e) if r["status"] == "REFUSED"]
    assert refused and refused[0]["data"]["reason_key"] == "swarm.refuse.outside_window"
    assert all(r["data"]["reason_key"] in ("swarm.refuse.outside_window", "swarm.refuse.no_network") for r in refused)
    assert c.warden.failures_in_row == 0


def test_retention_date_passed_refuses_even_offline(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [23]}]
    e = make_eng(tmp_path, hosts)
    (e / "retention.json").write_text(json.dumps({"destroyBy": "2001-01-01"}), encoding="utf-8")
    c = conductor(e, tmp_path, cfg=RunConfig(no_network=True))
    assert c.run() == 2 and status(e)["refuse_key"] == "swarm.refuse.retention_ended"


# ---------------------------------------------------------------------- host-name exclusions ----
def test_host_excluded_by_name_is_never_probed_nor_proposed(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [80]},
             {"ip": "192.0.2.20", "hostname": "files01.example.org", "ports": [80]},
             {"ip": "198.51.100.7", "hostname": "nas.lab.example.net", "ports": [80]}]
    e = make_eng(tmp_path, hosts, out_of_scope=["files01.example.org", "*.lab.example.net"])
    probe = FakeProbe()
    c = conductor(e, tmp_path, probe=probe)
    assert c.run() == 0
    assert {ip for ip, _p, _t in probe.calls} == {"192.0.2.10"}
    props = e / "scope-proposals.json"
    assert not props.exists() or json.loads(props.read_text())["proposals"] == []


def test_host_excluded_by_resolved_name_is_never_probed(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "", "ports": [80]},
             {"ip": "192.0.2.11", "hostname": "", "ports": [80]}]
    e = make_eng(tmp_path, hosts, out_of_scope=["printer.corp.test"])
    probe = FakeProbe()
    c = conductor(e, tmp_path, probe=probe, resolver=lambda n: ["192.0.2.11"] if n == "printer.corp.test" else [])
    assert c.run() == 0
    assert {ip for ip, _p, _t in probe.calls} == {"192.0.2.10"}


def test_unresolvable_excluded_name_fails_closed(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "", "ports": [80]}]
    e = make_eng(tmp_path, hosts, out_of_scope=["dc.corp.test"])

    def boom(name):
        raise OSError("no such host")

    probe = FakeProbe()
    conductor(e, tmp_path, probe=probe, resolver=boom).run()
    assert probe.calls == []


# ------------------------------------------------------------------- SafeScan process tree ----
@pytest.mark.skipif(sys.platform != "win32" and not hasattr(os, "killpg"), reason="needs process groups")
def test_stop_kills_the_whole_safescan_process_tree(tmp_path):
    from axoltek.swarm.runlock import pid_alive
    pid_file = tmp_path / "grandchild.pid"
    child = (
        "import subprocess, sys, time\n"
        "g = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"open(r'{pid_file}', 'w').write(str(g.pid))\n"
        "time.sleep(60)\n"
    )
    started = time.monotonic()

    def should_stop():
        return pid_file.exists() and time.monotonic() - started > 1.0

    rc, _out, err = _default_safescan_run([sys.executable, "-c", child], "", 30.0, should_stop)
    assert rc == -1 and err == "stopped"
    gpid = int(pid_file.read_text())
    deadline = time.monotonic() + 10
    while pid_alive(gpid) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert not pid_alive(gpid), "the grandchild (nmap's place) survived STOP"


# --------------------------------------------------------------------------- KEV verification ----
def test_kev_item_on_a_device_that_disappeared_is_not_verified_fixed(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [8081]},
             {"ip": "192.0.2.20", "hostname": "files01.example.org", "ports": [445]}]
    e = make_eng(tmp_path, hosts, findings=[("192.0.2.20", "CVE-2099-0001")])
    conductor(e, tmp_path, cfg=RunConfig(no_network=True)).run()
    assert any(r["kind"] == "fact" and r["data"].get("fact_key", "").startswith("kev|") for r in records(e))
    # run 2: the device is gone from the list and the finding file deleted; nothing was patched
    (e / "assets" / "inventory.json").write_text(json.dumps({"hosts": hosts[:1]}), encoding="utf-8")
    for f in (e / "findings").glob("*.md"):
        f.unlink()
    c2 = conductor(e, tmp_path, cfg=RunConfig(no_network=True))
    c2.run()
    run2 = [r for r in records(e) if r["run_id"] == c2.run_id and r["action_id"] == "KEV-FASTLANE"
            and r["role"] == "verifier"]
    assert run2, "the earlier KEV item should be re-checked"
    assert all(r["status"] != "VERIFIED_FIXED" for r in run2)
    assert run2[0]["data"]["result"] == "not_seen"
    assert run2[0]["msg"]["params"]["result_key"] == "swarm.result.not_seen"
    assert c2.ctx.counts["verified_fixed"] == 0


# -------------------------------------------------------------------- blackboard damage ----
def test_deleted_blackboard_is_damage_and_a_named_person_can_restart_it(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [8081]}]
    e = make_eng(tmp_path, hosts)
    assert conductor(e, tmp_path).run() == 0
    blackboard_path(e).unlink()
    c2 = conductor(e, tmp_path)
    assert c2.run() == 5 and c2.stop_reason == "chain_broken"
    assert not blackboard_path(e).exists()
    feed = views.get_feed(e)
    assert feed["chain"]["ok"] is False
    # recovery in the GUI: needs a real name, archives, then a new run works
    assert control.reset_blackboard(e, by="gui")["error"] == "name_required"
    out = control.reset_blackboard(e, by="Example Operator")
    assert out["ok"], out
    assert list((e / "swarm" / "archive").glob("reset-*.json"))
    assert "restarted by Example Operator" in (e / "activity-log.md").read_text(encoding="utf-8")
    assert conductor(e, tmp_path).run() == 0
    assert verify_blackboard(e)["ok"]
    assert control.reset_blackboard(e, by="Example Operator")["error"] == "not_needed"


def test_damaged_blackboard_is_archived_not_deleted(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [8081]}]
    e = make_eng(tmp_path, hosts)
    conductor(e, tmp_path).run()
    raw = blackboard_path(e).read_bytes()
    blackboard_path(e).write_bytes(raw.replace(b'"cycle":1', b'"cycle":7', 1))
    assert conductor(e, tmp_path).run() == 5
    out = control.reset_blackboard(e, by="Example Operator")
    assert out["ok"] and out["archived"].startswith("swarm/archive/blackboard-")
    assert (e / out["archived"]).read_bytes() == raw.replace(b'"cycle":1', b'"cycle":7', 1)


def test_live_view_ignores_a_record_still_being_written(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [8081]}]
    e = make_eng(tmp_path, hosts)
    conductor(e, tmp_path).run()
    with open(blackboard_path(e), "ab") as fh:
        fh.write(b'{"schema":"axoltek.swarm.record/1","seq":')          # half-written, no newline
    assert views.get_feed(e)["chain"]["ok"] is True
    assert verify_blackboard(e)["ok"] is False                         # the strict check still sees it


# ---------------------------------------------------------------------- secret masking ----
@pytest.mark.parametrize("raw", [
    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",
    "AKIAIOSFODNN7EXAMPLE key leaked",
    "password hunter2",
    "Cookie: session=abcdef0123456789",
    "Set-Cookie: PHPSESSID=abc123def; path=/",
    "http://admin:s3cret@192.0.2.5/",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
])
def test_secret_masking_covers_headers_keys_and_cookies(raw):
    out = clean_text(raw)
    for secret in ("eyJhbGciOiJIUzI1NiJ9", "AKIAIOSFODNN7EXAMPLE", "hunter2", "abcdef0123456789", "abc123def",
                   "s3cret"):
        assert secret not in out
    assert "[hidden]" in out


def test_ordinary_password_wording_is_kept():
    assert clean_text("Weak password policy on 192.0.2.10") == "Weak password policy on 192.0.2.10"


def test_why_excerpt_masks_secrets(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [8081]}]
    e = make_eng(tmp_path, hosts)
    conductor(e, tmp_path, probe=FakeProbe(banner="HTTP/1.1 200 OK Authorization: Bearer abcdefghijklmnop")).run()
    out = [r for r in records(e) if r["kind"] == "outcome" and r["action_id"] == "PROBE-BANNER"]
    why = views.get_why(e, out[0]["id"])
    text = json.dumps(why)
    assert "abcdefghijklmnop" not in text


# ------------------------------------------------------------ old TLS / plain-text re-checks ----
NMAP_OLD_TLS = """PORT    STATE SERVICE
443/tcp open  https
| ssl-enum-ciphers:
|   TLSv1.0:
|     ciphers:
|       TLS_RSA_WITH_AES_128_CBC_SHA (rsa 2048) - A
|   TLSv1.2:
|     ciphers:
|       TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (secp256r1) - A
|_  least strength: A
"""
NMAP_NEW_TLS = NMAP_OLD_TLS.replace("|   TLSv1.0:\n|     ciphers:\n|       TLS_RSA_WITH_AES_128_CBC_SHA (rsa 2048) - A\n", "")


def test_old_tls_is_found_by_the_tls_ciphers_profile_and_verified_fixed_later(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [443]}]
    e = make_eng(tmp_path, hosts)
    ss1 = FakeSafeScan(out=NMAP_OLD_TLS)
    conductor(e, tmp_path, safescan=ss1).run()
    assert any("ssl-enum-ciphers" in c["toolArgs"] for c in ss1.calls)
    first = [r for r in records(e) if r["kind"] == "outcome" and r["action_id"] == "SAFESCAN-T1-PROFILE"]
    assert first and first[0]["data"]["result"] == "issue_found" and first[0]["data"]["detail"] == "old_tls"
    c2 = conductor(e, tmp_path, safescan=FakeSafeScan(out=NMAP_NEW_TLS))
    c2.run()
    fixed = [r for r in records(e) if r["run_id"] == c2.run_id and r["status"] == "VERIFIED_FIXED"
             and r["action_id"] == "SAFESCAN-T1-PROFILE"]
    assert fixed


def test_plain_text_service_turned_off_is_verified_fixed_against_a_closed_loopback_port(tmp_path):
    from axoltek.gate.probes import dispatch_probe
    from axoltek.swarm.roles import connection_refused
    # a real refused connection on loopback (nothing listens on the port we just released)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    real = dispatch_probe(pinned_ip="127.0.0.1", port=port, probe_type="Banner", payload="", hostname="",
                          timeout_s=6.0)          # Windows retries a refused SYN for about 2 s
    real = real.to_dict() if hasattr(real, "to_dict") else dict(real)
    assert real["ok"] is False and connection_refused(real)

    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [23]}]
    e = make_eng(tmp_path, hosts)
    conductor(e, tmp_path, probe=FakeProbe(banner="telnet login:")).run()
    assert any(r["kind"] == "outcome" and r["data"].get("result") == "issue_found" for r in records(e))
    c2 = conductor(e, tmp_path, probe=FakeProbe(ok=False, error=real["error"]))
    c2.run()
    fixed = [r for r in records(e) if r["run_id"] == c2.run_id and r["status"] == "VERIFIED_FIXED"]
    assert fixed and fixed[0]["action_id"] == "PROBE-BANNER"


def test_no_answer_keeps_the_issue_on_the_recheck_list(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [23]}]
    e = make_eng(tmp_path, hosts)
    conductor(e, tmp_path, probe=FakeProbe(banner="telnet login:")).run()
    c2 = conductor(e, tmp_path, probe=FakeProbe(ok=False, error="timed out"))
    c2.run()
    from axoltek.swarm.roles import Verifier

    class Ctx:
        no_network = False
        previous_records = records(e)
        hosts = {"192.0.2.10": {}}

        @staticmethod
        def in_scope(ip):
            return True

        @staticmethod
        def never_touch(ip):
            return False

    assert [i.action_id for i in Verifier().intents(Ctx)] == ["PROBE-BANNER"]


# ------------------------------------------------------------------------------- PAUSE ----
def test_leftover_pause_from_an_earlier_run_does_not_hold_the_next_run(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [8081]}]
    e = make_eng(tmp_path, hosts)
    assert conductor(e, tmp_path).run() == 0
    assert control.request_pause(e, by="Example Operator")["ok"]        # bound to the finished run
    body = json.loads((e / "swarm" / "PAUSE").read_text())
    assert len(body["run_id"]) == 32
    started = time.monotonic()
    c = conductor(e, tmp_path, cfg=RunConfig(wall_clock_max_s=30))
    assert c.run() == 0 and c.stop_reason != "wall_clock"
    assert time.monotonic() - started < 15
    assert not any(r["msg"] and r["msg"]["key"] == "swarm.msg.paused" for r in records(e) if r["run_id"] == c.run_id)


def test_pause_for_the_current_run_holds_it(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [8081, 8082]}]
    e = make_eng(tmp_path, hosts)
    gate = threading.Event()
    probe = FakeProbe(on_call=lambda p: gate.wait(10) if len(p.calls) == 1 else None)
    c = conductor(e, tmp_path, probe=probe, cfg=RunConfig(pause_poll_s=0.05))
    seen = {}

    def operator():
        deadline = time.monotonic() + 10
        while not probe.calls and time.monotonic() < deadline:
            time.sleep(0.02)
        control.request_pause(e, by="Example Operator")
        gate.set()
        while time.monotonic() < deadline:
            try:
                if status(e).get("state") == "paused":
                    seen["calls"] = len(probe.calls)
                    break
            except (OSError, ValueError):
                pass
            time.sleep(0.02)
        control.request_resume(e, by="Example Operator")

    t = threading.Thread(target=operator)
    t.start()
    assert c.run() == 0
    t.join()
    assert seen.get("calls") == 1 and len(probe.calls) == 2


# ----------------------------------------------------------------------- recommendations ----
def test_recommendation_cap_is_reported_and_kev_fixes_are_never_dropped(tmp_path):
    hosts = [{"ip": f"192.0.2.{i}", "hostname": f"h{i}.example.org", "ports": [445, 389]} for i in range(10, 22)]
    e = make_eng(tmp_path, hosts, findings=[("192.0.2.10", "CVE-2099-0001")])
    c = conductor(e, tmp_path)
    c.run()
    recs = records(e)
    rec = [r for r in recs if r["status"] == "RECOMMENDED"]
    assert any(r["action_id"] in ("AUTO-PATCH", "CATALOGUE-T3-COMMAND") for r in rec)
    non_kev = [r for r in rec if not r["data"].get("cve")]
    assert len(non_kev) <= MAX_RECOMMENDATIONS
    more = [r for r in recs if r["msg"] and r["msg"]["key"] == "swarm.msg.more_recommendations"]
    assert more and int(more[0]["msg"]["params"]["count"]) == c.dropped_recommendations > 0
    # a dropped recommendation does not leave a "recommended" lesson behind
    recommended_lessons = [v for v in c.lessons.entries.values() if v["outcome"] == "recommended"
                           and v["run_id"] == c.run_id]
    assert len(recommended_lessons) == len(rec)


def test_never_touch_device_gets_tier3_recommendations_not_silence(tmp_path):
    hosts = [{"ip": "192.0.2.30", "hostname": "dc01.example.org", "role": "domain controller", "ports": [88, 389, 445]}]
    e = make_eng(tmp_path, hosts)
    c = conductor(e, tmp_path)
    assert c.run() == 0 and c.executors.calls == []
    rec = [r for r in records(e) if r["status"] == "RECOMMENDED" and r["asset"] == "192.0.2.30"]
    assert rec and all(r["tier"] == 3 for r in rec)
    assert any(r["action_id"] == "SAFESCAN-T1-PROFILE" and r["data"]["reason_key"] == "swarm.refuse.never_touch"
               for r in rec)


def test_kev_fix_without_a_device_is_a_recommendation_not_a_refusal(tmp_path):
    from axoltek.swarm.roles import Intent
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [8081]}]
    e = make_eng(tmp_path, hosts)
    c = conductor(e, tmp_path)
    gate = c.scope_gate  # noqa: F841  (constructed with the Conductor)
    from axoltek.swarm.warden import Warden
    w = Warden(e, broker=None, scope_gate=c.scope_gate)
    d = w.check("AUTO-PATCH", None, inventory_ips=set(), recommend_only=True)
    assert d.status == "RECOMMENDED" and d.tier >= 2
    assert w.failures_in_row == 0
    assert Intent("AUTO-PATCH", "hardener", asset=None, recommend_only=True).asset is None


# ------------------------------------------------------------------ status on every exit path ----
def test_cli_refusal_writes_status_and_summary(tmp_path):
    from axoltek.swarm.__main__ import main
    e = tmp_path / "eng"
    e.mkdir()
    assert main(["run", str(e), "--mode", "per-run"]) == 2          # no scope.json
    assert status(e)["stop_reason"] == "refused"
    assert (e / "swarm" / "summary.json").is_file()
    assert main(["run", str(e), "--mode", "watch"]) == 2
    assert json.loads((e / "swarm" / "summary.json").read_text())["exit_code"] == 2


def test_dead_run_with_a_stop_flag_shows_stopped(tmp_path):
    e = tmp_path / "eng"
    (e / "swarm").mkdir(parents=True)
    (e / "swarm" / "status.json").write_text(json.dumps({
        "schema": "axoltek.swarm.status/1", "run_id": "a" * 32, "pid": 999999, "state": "working",
        "heartbeat_at": "2026-01-01T00:00:00Z", "cycles_max": 6, "budget": {"wall_clock_max_s": 600}}))
    assert views.get_status(e)["state"] == "interrupted"
    (e / "STOP").write_text("stop")
    assert views.get_status(e)["state"] == "stopped"


def test_lessons_are_saved_after_every_step(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [8081]}]
    e = make_eng(tmp_path, hosts)
    seen = {}

    def peek(_p):
        p = e / "swarm" / "lessons.json"
        seen["saved_before_end"] = p.is_file()

    conductor(e, tmp_path, probe=FakeProbe(on_call=peek)).run()
    assert seen.get("saved_before_end")


# --------------------------------------------------------------------------- messages ----
def test_speed_is_a_translated_key_not_raw_english(tmp_path):
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [8081]}]
    e = make_eng(tmp_path, hosts)
    conductor(e, tmp_path, cfg=RunConfig(speed="fast", no_network=True)).run()
    started = [r for r in records(e) if r["msg"] and r["msg"]["key"] == "swarm.msg.run_started"]
    assert started[0]["msg"]["params"] == {"speed_key": "swarm.speed.fast"}
    for k in ("swarm.speed.gentle", "swarm.speed.normal", "swarm.speed.fast", "swarm.refuse.outside_window",
              "swarm.refuse.retention_ended", "swarm.result.not_seen", "swarm.msg.more_recommendations"):
        assert k in MESSAGE_KEYS


# ---------------------------------------------------------------------------- report ----
def test_report_names_the_run_date_and_a_later_refused_attempt(tmp_path):
    from axoltek.swarm.report_view import adaptive_section
    hosts = [{"ip": "192.0.2.10", "hostname": "web01.example.org", "ports": [8081]}]
    e = make_eng(tmp_path, hosts)
    conductor(e, tmp_path).run()
    sec = adaptive_section(e)
    assert sec["started_at"] and sec["later_attempt"] is None
    (e / "scope.json").unlink()
    assert conductor(e, tmp_path).run() == 2
    sec = adaptive_section(e)
    assert sec["later_attempt"] == "refused"
