# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 5 seams of the TEST-ONLY E2E launcher (tools/tests/e2e/gui_sim_launcher.py): the fix catalogue key and the
script safety box live in the sandbox's home folder only, the safety box check runs through lane A's fakes (nothing is
started and nothing on this computer is changed) and "Do approved steps now" only records the catalogue argv. Without
lane A's fakes the safety box seams refuse. Nothing is started here.
"""
import errno
import importlib.util
import sys
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
LAUNCHER = REPO / "tools" / "tests" / "e2e" / "gui_sim_launcher.py"


def _load():
    spec = importlib.util.spec_from_file_location("gui_sim_launcher_w5_under_test", str(LAUNCHER))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


L = _load()


def _gui():
    return types.SimpleNamespace(CEREMONY_ROOT=None, SANDBOX_ROOT=None, SANDBOX_BACKENDS=None, SANDBOX_LAUNCH=None,
                                 APPLY_EXTRA_ARGV=None)


def test_seams_point_into_the_sandbox(tmp_path):
    pytest.importorskip("axoltek.swarm.fixtures_respond")
    gui = _gui()
    assert L.install_wave5_fakes(gui, tmp_path) is True
    for p in (gui.CEREMONY_ROOT, gui.SANDBOX_ROOT):
        assert Path(p).resolve().is_relative_to(tmp_path.resolve())
    assert gui.APPLY_EXTRA_ARGV == ["--exec-outbox", str(tmp_path / L.EXEC_OUTBOX)]
    assert set(gui.SANDBOX_BACKENDS) == {"job_object", "restricted_token", "network_broker_only", "no_write_outside"}
    res = gui.SANDBOX_LAUNCH({"shell": False}, work_dir=tmp_path / "w", broker_port=0)
    assert isinstance(res, dict) and gui.SANDBOX_LAUNCH.calls      # a recording double: nothing was started
    assert not any(tmp_path.iterdir())                             # nothing written by installing the seams


def test_safety_box_check_with_the_fakes_is_verified(tmp_path):
    os_sandbox = pytest.importorskip("axoltek.swarm.os_sandbox")
    gui = _gui()
    L.install_wave5_fakes(gui, tmp_path)
    r = os_sandbox.run_check(backends=gui.SANDBOX_BACKENDS, root=gui.SANDBOX_ROOT, launcher=gui.SANDBOX_LAUNCH,
                             broker_port=0)
    assert r["ok"] is True and r["state"] == "verified"


def test_without_lane_a_fakes_the_safety_box_refuses(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "axoltek.swarm.fixtures_respond", None)     # import fails
    gui = _gui()
    assert L.install_wave5_fakes(gui, tmp_path) is False
    assert gui.SANDBOX_BACKENDS == {}
    with pytest.raises(OSError) as ei:
        gui.SANDBOX_LAUNCH({}, work_dir=tmp_path, broker_port=0)
    assert ei.value.errno == errno.EACCES
    assert gui.CEREMONY_ROOT and Path(gui.CEREMONY_ROOT).resolve().is_relative_to(tmp_path.resolve())

def test_a_package_child_runs_its___main___main_without_runpy(tmp_path, monkeypatch):
    """"Do approved steps now" starts ``python -m axoltek.swarm`` (a package): the launcher calls the package's
    ``__main__.main()`` as an imported module (same patched seams), never runpy; a package without one is refused."""
    pkg = tmp_path / "w5pkg_example"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "__main__.py").write_text("import sys\n\ndef main():\n    return 7 if sys.argv[1:] == ['apply', 'x'] else 1\n",
                                     encoding="utf-8")
    bare = tmp_path / "w5pkg_bare"
    bare.mkdir()
    (bare / "__init__.py").write_text("", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    assert L.call_module_main("w5pkg_example", ["apply", "x"]) == 7
    assert L.call_module_main("w5pkg_bare", []) == L.EXIT_REFUSED
