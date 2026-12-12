# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 4 lane A: the scheduled light check (``schedule``) and the alert-service setup (``alert_setup``).

Only stand-ins are used: ``FakeTaskRunner`` instead of schtasks.exe and a recording ``send`` instead of a phone
channel. Nothing is registered with the operating system, no service is started and nothing is sent."""

import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from axoltek.swarm import alert_setup, schedule
from axoltek.swarm.fixtures import FakeTaskRunner, make_demo_alert_setup

NOW = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


def _eng(tmp_path):
    e = tmp_path / "eng"
    e.mkdir()
    (e / "scope.json").write_text(json.dumps({"engagementId": "ENG-EXAMPLE", "inScopeCidrs": ["192.0.2.0/24"]}),
                                  encoding="utf-8")
    return e


# -------------------------------------------------------------------------------------- schedule ----
@pytest.mark.parametrize("cadence", schedule.CADENCES)
def test_task_xml_content(tmp_path, cadence):
    e = _eng(tmp_path)
    b = schedule.build_task(e, python="C:\\Example Python\\python.exe", cadence=cadence, time="07:30")
    assert b["ok"]
    x = b["xml"]
    assert "<LogonType>InteractiveToken</LogonType>" in x and "<RunLevel>LeastPrivilege</RunLevel>" in x
    assert "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>" in x
    assert f"<ExecutionTimeLimit>PT{2 * 600}S</ExecutionTimeLimit>" in x
    assert "Password" not in x and "HighestAvailable" not in x and "S4U" not in x
    assert "--once" in x and "--attended" not in x and "--ticket-key-stdin" not in x
    assert "--speed gentle" in x and "--ai off" in x
    assert "<StartBoundary>2026-01-01T07:30:00</StartBoundary>" in x
    assert ("<ScheduleByDay>" in x) == (cadence == "daily")
    assert f"<WorkingDirectory>{schedule.TOOLS_DIR}" in x
    assert b["argv"][1:4] == ["-m", "axoltek.swarm", "watch"] and "--once" in b["argv"]
    assert re.fullmatch(r"\\Axoltek\\Watch-[0-9a-f]{8}", b["name"])
    assert b["argv_create"][:2] == ["schtasks.exe", "/Create"] and "/XML" in b["argv_create"]
    for argv in (b["argv_create"], b["argv_delete"], b["argv_query"]):
        assert "/RU" not in argv and "/RP" not in argv                         # never a stored password


def test_task_xml_escapes_paths(tmp_path):
    import xml.etree.ElementTree as ET
    e = tmp_path / "eng & x"
    e.mkdir()
    b = schedule.build_task(e, python="py<&>.exe", cadence="daily", time="23:59")
    root = ET.fromstring(b["xml"].split("\n", 1)[1])               # well-formed after escaping
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    assert root.find(".//t:Exec/t:Command", ns).text == "py<&>.exe"
    assert str(e) in root.find(".//t:Exec/t:Arguments", ns).text


@pytest.mark.parametrize("kw,err", [
    ({"cadence": "hourly", "time": "07:00"}, "bad_cadence"),
    ({"cadence": "daily", "time": "7:00"}, "bad_time"),
    ({"cadence": "daily", "time": "24:00"}, "bad_time"),
    ({"cadence": "daily", "time": "07:00; del"}, "bad_time"),
])
def test_bad_schedule_values(tmp_path, kw, err):
    runner = FakeTaskRunner(tmp_path / "outbox.jsonl")
    res = schedule.register(_eng(tmp_path), python="py", by="Alex Example", runner=runner, os_name="Windows", **kw)
    assert res == {"ok": False, "error": err} and runner.entries() == []


def test_register_status_unregister_with_fake_runner(tmp_path):
    e = _eng(tmp_path)
    runner = FakeTaskRunner(tmp_path / "outbox.jsonl")
    assert schedule.status(e, runner=runner)["registered"] is False
    res = schedule.register(e, python="py", cadence="weekly", time="06:15", by="Alex Example", runner=runner,
                            now=NOW, os_name="Windows")
    assert res["ok"] and res["name"] == schedule.task_name(e)
    xml = schedule.xml_path(e).read_bytes()
    assert xml[:2] in (b"\xff\xfe", b"\xfe\xff") and "InteractiveToken" in xml.decode("utf-16")
    rec = json.loads(schedule.json_path(e).read_text(encoding="utf-8"))
    assert rec["registered_by"] == "Alex Example" and rec["cadence"] == "weekly" and rec["time"] == "06:15"
    st = schedule.status(e, runner=runner)
    assert st["registered"] and st["registered_by"] == "Alex Example"
    assert schedule.unregister(e, runner=runner)["ok"]
    assert not schedule.json_path(e).exists() and not schedule.xml_path(e).exists()
    assert schedule.status(e, runner=runner)["registered"] is False
    assert schedule.unregister(e, runner=runner)["error"] == "not_registered"
    for ent in runner.entries():
        assert ent["argv"][0] == "schtasks.exe" and "/RP" not in ent["argv"]


def test_register_requires_a_runner_and_a_name(tmp_path):
    e = _eng(tmp_path)
    with pytest.raises(TypeError):
        schedule.register(e, python="py", cadence="daily", time="07:00", by="Alex Example")   # no default runner
    assert schedule.register(e, python="py", cadence="daily", time="07:00", by="Alex Example", runner=None,
                             os_name="Windows")["error"] == "runner_failed"
    runner = FakeTaskRunner(tmp_path / "o.jsonl")
    assert schedule.register(e, python="py", cadence="daily", time="07:00", by="  ", runner=runner,
                             os_name="Windows")["error"] == "name_required"
    assert schedule.register(e, python="py", cadence="daily", time="07:00", by="Alex Example", runner=runner,
                             os_name="Linux")["error"] == "unsupported_os"
    assert runner.entries() == []


def test_runner_failure_keeps_no_record(tmp_path):
    e = _eng(tmp_path)
    runner = FakeTaskRunner(tmp_path / "o.jsonl", fail=True)
    res = schedule.register(e, python="py", cadence="daily", time="07:00", by="Alex Example", runner=runner,
                            os_name="Windows")
    assert res["error"] == "runner_failed" and not schedule.json_path(e).exists()

    def boom(argv, timeout_s):
        raise OSError("no scheduler")
    assert schedule.register(e, python="py", cadence="daily", time="07:00", by="Alex Example", runner=boom,
                             os_name="Windows")["error"] == "runner_failed"


# ----------------------------------------------------------------------------------- alert setup ----
def test_template_created_without_placeholders(tmp_path):
    e = _eng(tmp_path)
    assert alert_setup.get_setup(e)["exists"] is False
    res = alert_setup.save_approver(e, slot="first", name="Alex Example", server_url="https://ntfy.example.org")
    assert res["ok"] and res["approver_id"] == "approver-first"
    raw = json.loads((e / "alerting.json").read_text(encoding="utf-8"))
    assert "REPLACE" not in json.dumps(raw)
    assert [a["id"] for a in raw["approvers"]] == ["approver-first"]
    ch = raw["channels"]["ntfy-approver-first"]
    assert ch["type"] == "ntfy" and ch["url"] == "https://ntfy.example.org" and len(ch["topic"]) >= 24
    assert "tokenEnv" not in ch
    assert raw.get("execution", {}).get("live") in (False, None)


def test_topic_never_in_get_setup_but_in_phone_setup(tmp_path):
    e = _eng(tmp_path)
    assert make_demo_alert_setup(e)["ok"]
    raw = json.loads((e / "alerting.json").read_text(encoding="utf-8"))
    topics = [c["topic"] for c in raw["channels"].values()]
    assert len(set(topics)) == 2
    setup = alert_setup.get_setup(e)
    text = json.dumps(setup)
    assert all(t not in text for t in topics)
    assert [a["name"] for a in setup["approvers"]] == ["Alex Example", "Sam Example"]
    assert setup["bind"] == "127.0.0.1" and setup["public_base_url_ok"] and setup["can_start"], setup["problems"]
    ps = alert_setup.phone_setup(e, "approver-first")
    assert ps["ok"] and ps["topic"] in topics and ps["server_url"] == "https://ntfy.example.org"
    assert alert_setup.phone_setup(e, "nobody")["error"] == "not_found"
    # Saving the same person again keeps the topic (the phone stays subscribed).
    again = alert_setup.save_approver(e, slot="first", name="Alex Example", server_url="https://ntfy.example.org")
    assert again["phone_setup"]["topic"] == ps["topic"]


@pytest.mark.parametrize("kw,err", [
    ({"slot": "third", "name": "Alex Example"}, "bad_slot"),
    ({"slot": "first", "name": "   "}, "name_required"),
    ({"slot": "first", "name": "admin"}, "not_real_name"),
    ({"slot": "first", "name": "Alex Example", "server_url": "http://ntfy.example.org"}, "bad_url"),
    ({"slot": "first", "name": "Alex Example", "server_url": "https://user:pw@ntfy.example.org"}, "bad_url"),
])
def test_save_approver_refusals(tmp_path, kw, err):
    e = _eng(tmp_path)
    assert alert_setup.save_approver(e, **kw)["error"] == err
    assert not (e / "alerting.json").exists()


def test_same_person_refused_and_nothing_changed(tmp_path):
    e = _eng(tmp_path)
    assert alert_setup.save_approver(e, slot="first", name="Alex Example")["ok"]
    before = (e / "alerting.json").read_text(encoding="utf-8")
    assert alert_setup.save_approver(e, slot="second", name="  alex   EXAMPLE ")["error"] == "same_person"
    assert json.loads((e / "alerting.json").read_text(encoding="utf-8")) == json.loads(before)


def test_carve_out_and_live_execution_never_changed(tmp_path):
    e = _eng(tmp_path)
    (e / "alerting.json").write_text(json.dumps({
        "schema": "axoltek.alerting-config/1", "approvers": [], "channels": {},
        "execution": {"live": True, "note": "set by a person"},
        "deception": {"autoResponse": {"enabled": True, "classes": ["decoy_hit"]}}}), encoding="utf-8")
    assert alert_setup.save_approver(e, slot="first", name="Alex Example")["ok"]
    assert alert_setup.save_approver(e, slot="second", name="Sam Example")["ok"]
    assert alert_setup.set_public_url(e, "https://alerts.example.org")["ok"]
    assert alert_setup.remove_approver(e, "approver-second")["ok"]
    raw = json.loads((e / "alerting.json").read_text(encoding="utf-8"))
    assert raw["execution"] == {"live": True, "note": "set by a person"}
    assert raw["deception"]["autoResponse"] == {"enabled": True, "classes": ["decoy_hit"]}
    assert "ntfy-approver-second" not in raw["channels"]
    assert alert_setup.remove_approver(e, "approver-second")["error"] == "not_found"


@pytest.mark.parametrize("url,ok", [
    ("https://alerts.example.org", True), ("http://127.0.0.1:8711", True), ("http://localhost:8711", True),
    ("http://192.168.1.10:8711", True), ("http://10.1.2.3", True),
    ("http://203.0.113.5:8711", False), ("http://198.51.100.7", False), ("ftp://example.org", False),
    ("https://user:pw@example.org", False), ("http://alerts.example.org", False), ("", False),
    ("https://exa mple.org", False),
])
def test_public_url_rules(url, ok):
    assert alert_setup.url_ok(url) is ok


def test_public_url_forces_loopback_bind(tmp_path):
    e = _eng(tmp_path)
    (e / "alerting.json").write_text(json.dumps({"schema": "axoltek.alerting-config/1",
                                                 "service": {"bind": "0.0.0.0", "allowNonLoopbackBind": True}}))
    assert alert_setup.set_public_url(e, "https://alerts.example.org/")["public_base_url"] == \
        "https://alerts.example.org"
    svc = json.loads((e / "alerting.json").read_text(encoding="utf-8"))["service"]
    assert svc["bind"] == "127.0.0.1" and svc["allowNonLoopbackBind"] is False
    assert alert_setup.set_public_url(e, "http://203.0.113.5")["error"] == "bad_url"


def test_service_argv_refuses_until_ready(tmp_path):
    e = _eng(tmp_path)
    r = alert_setup.service_argv(e, python="py")
    assert r["error"] == "not_ready" and r["problems"] == ["swarm.alertsetup.problem.no_approvers"]
    assert alert_setup.save_approver(e, slot="first", name="Alex Example")["ok"]
    r = alert_setup.service_argv(e, python="py")
    assert r["error"] == "not_ready" and r["problems"]
    assert all(p.startswith("swarm.alertsetup.problem.") for p in r["problems"])
    assert alert_setup.save_approver(e, slot="second", name="Sam Example")["ok"]
    assert alert_setup.set_public_url(e, "http://127.0.0.1:8711")["ok"]
    r = alert_setup.service_argv(e, python="py")
    assert r["ok"] and r["bind"] == "127.0.0.1" and r["argv"][1:4] == ["-m", "axoltek.alerting", "serve"]
    assert "--bind" not in r["argv"] and "0.0.0.0" not in r["argv"]


def test_send_test_uses_the_given_sender_only(tmp_path):
    e = _eng(tmp_path)
    assert make_demo_alert_setup(e)["ok"]
    sent = []

    def send(approver, msg):
        sent.append((approver["id"], msg))
        return True
    assert alert_setup.send_test(e, "approver-second", send=send) == {"ok": True}
    assert len(sent) == 1 and sent[0][0] == "approver-second"
    assert "TEST-" in json.dumps(sent[0][1])
    assert alert_setup.send_test(e, "approver-second", send=lambda a, m: False)["error"] == "send_failed"
    assert alert_setup.send_test(e, "nobody", send=send)["error"] == "not_found"
    assert len(sent) == 1


def test_problem_codes():
    assert alert_setup.problem_code("needs at least two distinct named approvers", 0) == "no_approvers"
    assert alert_setup.problem_code("needs at least two distinct named approvers", 1) == "one_approver"
    assert alert_setup.problem_code("something new") == "other"
