# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
""""Keep watching when the app is closed" (Wave 4, docs/dev/SWARM-WAVE4-CONTRACT.md 3.4).

Builds a Windows scheduled task that starts ONE light watch pass (``watch --speed gentle --once``) as the signed-in
user: ``InteractiveToken`` + ``LeastPrivilege`` (no stored password, no elevation), ``MultipleInstances IgnoreNew``
and an execution time limit of twice the gentle wall-clock cap.

Every call that would touch the operating system goes through the ``runner`` the caller passes in
(``(argv, timeout_s) -> (rc, stdout, stderr)``). There is **no default runner**: the GUI passes its own only after
the person confirmed, and tests always pass a fake. Nothing here registers a task on import or by itself.
"""

from __future__ import annotations

import hashlib
import html
import platform
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from axoltek.swarm import SWARM_DIRNAME
from axoltek.swarm.stateio import atomic_write, iso, now_utc, read_json
from axoltek.swarm.watch import WALL_CAP_S, watch_argv

Runner = Callable[[List[str], float], Tuple[int, str, str]]
CADENCES = ("daily", "weekly")
TASK_SCHEMA = "axoltek.swarm.watch-task/1"
SCHTASKS = "schtasks.exe"
RUNNER_TIMEOUT_S = 30.0
_TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
TOOLS_DIR = Path(__file__).resolve().parents[2]


def task_name(eng: Union[str, Path]) -> str:
    try:
        resolved = str(Path(eng).resolve())
    except OSError:
        resolved = str(Path(eng))
    return "\\Axoltek\\Watch-" + hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:8]


def xml_path(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / "watch-task.xml"


def json_path(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / "watch-task.json"


def _quote_win(arg: str) -> str:
    a = str(arg).replace('"', '')
    if a and not any(c in a for c in ' \t\\/&|<>^'):
        return a
    stripped = a.rstrip('\\')
    return '"' + stripped + '\\' * (2 * (len(a) - len(stripped))) + '"'


def _trigger_xml(cadence: str, time: str) -> str:
    start = f"2026-01-01T{time}:00"
    if cadence == "daily":
        sched = "      <ScheduleByDay>\n        <DaysInterval>1</DaysInterval>\n      </ScheduleByDay>\n"
    else:
        sched = ("      <ScheduleByWeek>\n        <DaysOfWeek>\n          <Sunday />\n        </DaysOfWeek>\n"
                 "        <WeeksInterval>1</WeeksInterval>\n      </ScheduleByWeek>\n")
    return (f"    <CalendarTrigger>\n      <StartBoundary>{start}</StartBoundary>\n      <Enabled>true</Enabled>\n"
            f"{sched}    </CalendarTrigger>\n")


def build_task(eng: Union[str, Path], *, python: str, cadence: str, time: str) -> Dict[str, Any]:
    if cadence not in CADENCES:
        return {"ok": False, "error": "bad_cadence"}
    if not isinstance(time, str) or not _TIME_RE.match(time):
        return {"ok": False, "error": "bad_time"}
    e = Path(eng)
    name = task_name(e)
    argv = watch_argv(e, python=python, speed="gentle", ai="off", once=True)
    args = " ".join(_quote_win(a) for a in argv[1:])
    limit_s = 2 * WALL_CAP_S["gentle"]
    x = html.escape
    xml = ('<?xml version="1.0" encoding="UTF-16"?>\n'
           '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
           '  <RegistrationInfo>\n'
           '    <Description>Axoltek adaptive defence: one light watch pass (local files only). '
           'It changes nothing on any device and runs no fixes.</Description>\n'
           '    <Author>Axoltek</Author>\n'
           '  </RegistrationInfo>\n'
           '  <Triggers>\n' + _trigger_xml(cadence, time) + '  </Triggers>\n'
           '  <Principals>\n'
           '    <Principal id="Author">\n'
           '      <LogonType>InteractiveToken</LogonType>\n'
           '      <RunLevel>LeastPrivilege</RunLevel>\n'
           '    </Principal>\n'
           '  </Principals>\n'
           '  <Settings>\n'
           '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n'
           '    <DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>\n'
           '    <StopIfGoingOnBatteries>true</StopIfGoingOnBatteries>\n'
           '    <AllowHardTerminate>true</AllowHardTerminate>\n'
           '    <StartWhenAvailable>true</StartWhenAvailable>\n'
           '    <Enabled>true</Enabled>\n'
           '    <Hidden>false</Hidden>\n'
           f'    <ExecutionTimeLimit>PT{limit_s}S</ExecutionTimeLimit>\n'
           '  </Settings>\n'
           '  <Actions Context="Author">\n'
           '    <Exec>\n'
           f'      <Command>{x(str(python), quote=True)}</Command>\n'
           f'      <Arguments>{x(args, quote=True)}</Arguments>\n'
           f'      <WorkingDirectory>{x(str(TOOLS_DIR), quote=True)}</WorkingDirectory>\n'
           '    </Exec>\n'
           '  </Actions>\n'
           '</Task>\n')
    xp = str(xml_path(e))
    return {"ok": True, "name": name, "xml": xml, "argv": argv,
            "argv_create": [SCHTASKS, "/Create", "/TN", name, "/XML", xp, "/F"],
            "argv_delete": [SCHTASKS, "/Delete", "/TN", name, "/F"],
            "argv_query": [SCHTASKS, "/Query", "/TN", name, "/XML"]}


def _run(runner: Runner, argv: List[str]) -> Tuple[bool, int]:
    try:
        rc, _out, _err = runner(list(argv), RUNNER_TIMEOUT_S)
        return True, int(rc)
    except Exception:
        return False, -1


def _is_windows(os_name: Optional[str]) -> bool:
    return (os_name or platform.system()) == "Windows"


def register(eng: Union[str, Path], *, python: str, cadence: str, time: str, by: str, runner: Runner,
             now: Optional[datetime] = None, os_name: Optional[str] = None) -> Dict[str, Any]:
    try:
        who = str(by or "").strip()
        if not who:
            return {"ok": False, "error": "name_required"}
        if not callable(runner):
            return {"ok": False, "error": "runner_failed"}
        built = build_task(eng, python=python, cadence=cadence, time=time)
        if not built.get("ok"):
            return built
        if not _is_windows(os_name):
            return {"ok": False, "error": "unsupported_os"}
        xp = xml_path(eng)
        xp.parent.mkdir(parents=True, exist_ok=True)
        xp.write_bytes(built["xml"].encode("utf-16"))
        ran, rc = _run(runner, built["argv_create"])
        if not ran or rc != 0:
            return {"ok": False, "error": "runner_failed"}
        atomic_write(json_path(eng), {"schema": TASK_SCHEMA, "name": built["name"], "cadence": cadence,
                                      "time": time, "registered_by": who[:80],
                                      "registered_at": iso(now_utc(now))})
        return {"ok": True, "name": built["name"], "cadence": cadence, "time": time}
    except Exception:
        return {"ok": False, "error": "io_error"}


def unregister(eng: Union[str, Path], *, runner: Runner) -> Dict[str, Any]:
    try:
        doc = read_json(json_path(eng))
        name = task_name(eng)
        if not callable(runner):
            return {"ok": False, "error": "runner_failed"}
        if doc is None:
            ran, rc = _run(runner, [SCHTASKS, "/Query", "/TN", name, "/XML"])
            if not ran or rc != 0:
                return {"ok": False, "error": "not_registered"}
        ran, rc = _run(runner, [SCHTASKS, "/Delete", "/TN", name, "/F"])
        if not ran or rc != 0:
            return {"ok": False, "error": "runner_failed"}
        for p in (json_path(eng), xml_path(eng)):
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass
        return {"ok": True}
    except Exception:
        return {"ok": False, "error": "io_error"}


def status(eng: Union[str, Path], *, runner: Runner) -> Dict[str, Any]:
    """Whether this app's task is registered. Windows is asked only when this app recorded a task for the
    engagement (``watch-task.json``): without that record nothing is run and the answer is "not registered"."""
    try:
        doc = read_json(json_path(eng)) or {}
        registered = False
        if doc and callable(runner):
            ran, rc = _run(runner, [SCHTASKS, "/Query", "/TN", task_name(eng), "/XML"])
            registered = ran and rc == 0
        return {"ok": True, "registered": bool(registered), "cadence": doc.get("cadence"), "time": doc.get("time"),
                "registered_by": doc.get("registered_by"), "registered_at": doc.get("registered_at")}
    except Exception:
        return {"ok": False, "error": "io_error"}
