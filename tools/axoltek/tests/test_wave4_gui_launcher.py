# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 4 seams of the TEST-ONLY E2E launcher (tools/tests/e2e/gui_sim_launcher.py): watch mode, the alert service
and the Windows task never start anything real in the simulation. With lane A's fakes the seams record to sandbox
files; without them the seams refuse. The simulated alert-service probe answers "running" only for the approvals demo
engagement or a child this GUI holds. Nothing is started, registered or contacted here.
"""
import errno
import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
LAUNCHER = REPO / "tools" / "tests" / "e2e" / "gui_sim_launcher.py"


def _load():
    spec = importlib.util.spec_from_file_location("gui_sim_launcher_w4_under_test", str(LAUNCHER))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


L = _load()


def _gui(child=None):
    return types.SimpleNamespace(WATCH_LAUNCH=None, ALERT_SVC_LAUNCH=None, WATCH_TASK_RUNNER=None,
                                 alr_gui_child=lambda eng: child)


def _lines(p):
    return [json.loads(ln) for ln in Path(p).read_text(encoding="utf-8").splitlines() if ln.strip()]


def test_fakes_are_installed_and_record_to_the_sandbox(tmp_path):
    pytest.importorskip("axoltek.swarm.fixtures_watch")
    gui = _gui()
    assert L.install_watch_fakes(gui, tmp_path) is True
    proc = gui.WATCH_LAUNCH(["python", "-m", "axoltek.swarm", "watch", "eng", "--speed", "gentle", "--ai", "off"])
    assert proc.poll() is None
    proc.terminate()
    gui.ALERT_SVC_LAUNCH(["python", "-m", "axoltek.alerting", "serve"])
    rc, _out, _err = gui.WATCH_TASK_RUNNER(["schtasks.exe", "/Query", "/TN", "Axoltek-test"], 5.0)
    assert isinstance(rc, int)
    watch = _lines(tmp_path / L.WATCH_OUTBOX)
    assert watch[0]["event"] == "launch" and "watch" in watch[0]["argv"]
    assert any(e.get("event") in ("terminate", "kill") for e in watch)
    assert _lines(tmp_path / L.ALERT_SVC_OUTBOX)[0]["argv"][-1] == "serve"
    assert _lines(tmp_path / L.TASK_OUTBOX)[0]["argv"][0] == "schtasks.exe"


def test_without_lane_a_fakes_the_seams_refuse(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "axoltek.swarm.fixtures_watch", None)     # import fails
    gui = _gui()
    assert L.install_watch_fakes(gui, tmp_path) is False
    for seam in (gui.WATCH_LAUNCH, gui.ALERT_SVC_LAUNCH):
        with pytest.raises(OSError) as ei:
            seam(["python", "-m", "axoltek.swarm", "watch"])
        assert ei.value.errno == errno.EACCES
    rc, _out, err = gui.WATCH_TASK_RUNNER(["schtasks.exe", "/Create"], 5.0)
    assert rc != 0 and "denied" in err.lower()
    assert not any(tmp_path.iterdir())                                          # nothing recorded, nothing made


def test_sim_alert_probe_is_narrow(tmp_path):
    assert L._sim_alert_service_running(_gui(), tmp_path / "approvals-demo") is True
    assert L._sim_alert_service_running(_gui(), tmp_path / "watch-demo") is False
    assert L._sim_alert_service_running(_gui(child={"proc": object()}), tmp_path / "watch-demo") is True

    def boom(eng):
        raise RuntimeError("x")
    g = _gui()
    g.alr_gui_child = boom
    assert L._sim_alert_service_running(g, tmp_path / "other") is False
