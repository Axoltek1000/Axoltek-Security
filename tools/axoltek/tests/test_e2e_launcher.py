# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""tools/tests/e2e/gui_sim_launcher.py (TEST-ONLY simulated-hosts launcher, owner decision 8).

The launcher must refuse to run unless AXOLTEK_E2E_SANDBOX names a sub-folder of the system temp directory and
the engagement it drives is inside that sandbox; it must refuse before anything of the product is imported or
created. Its process guard must only let ``python -m axoltek.*`` children (re-routed through the launcher) and the
runner (replaced by the simulated runner) through, and its network guard allows loopback only. One end-to-end
check drives the production collectors against the fixture replayers. Synthetic data only; nothing is contacted.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
LAUNCHER = REPO / "tools" / "tests" / "e2e" / "gui_sim_launcher.py"
FIXTURES = REPO / "tools" / "tests" / "e2e" / "fixtures"


def _load():
    spec = importlib.util.spec_from_file_location("gui_sim_launcher_under_test", str(LAUNCHER))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


L = _load()


def _env_without_sandbox(**extra):
    env = {k: v for k, v in os.environ.items() if k != L.SANDBOX_ENV}
    env.update(extra)
    return env


def _run(args, env, timeout=120):
    return subprocess.run([sys.executable, str(LAUNCHER), *args], env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout, cwd=str(REPO / "tools"))


@pytest.fixture
def fake_temp(tmp_path):
    t = tmp_path / "systemp"
    t.mkdir()
    return t


# --------------------------------------------------------------------------- validate_sandbox

def test_refuses_when_env_var_missing_or_blank(fake_temp):
    for env in ({}, {L.SANDBOX_ENV: ""}, {L.SANDBOX_ENV: "   "}):
        with pytest.raises(L.SandboxRefusal, match="not set"):
            L.validate_sandbox(env, temp_dir=fake_temp)


def test_refuses_relative_path(fake_temp):
    with pytest.raises(L.SandboxRefusal, match="absolute"):
        L.validate_sandbox({L.SANDBOX_ENV: "axoltek-e2e-sandbox"}, temp_dir=fake_temp)


def test_refuses_control_characters(fake_temp):
    with pytest.raises(L.SandboxRefusal, match="control"):
        L.validate_sandbox({L.SANDBOX_ENV: str(fake_temp / "a\nb")}, temp_dir=fake_temp)


def test_refuses_the_temp_directory_itself(fake_temp):
    with pytest.raises(L.SandboxRefusal, match="sub-folder"):
        L.validate_sandbox({L.SANDBOX_ENV: str(fake_temp)}, temp_dir=fake_temp)


def test_refuses_a_path_outside_temp(fake_temp, tmp_path):
    outside = tmp_path / "elsewhere" / "sandbox"
    with pytest.raises(L.SandboxRefusal, match="inside the system temp"):
        L.validate_sandbox({L.SANDBOX_ENV: str(outside)}, temp_dir=fake_temp)


def test_refuses_dotdot_escape_from_temp(fake_temp):
    sneaky = str(fake_temp) + os.sep + ".." + os.sep + "escaped"
    with pytest.raises(L.SandboxRefusal, match="inside the system temp"):
        L.validate_sandbox({L.SANDBOX_ENV: sneaky}, temp_dir=fake_temp)


def test_refuses_the_repository_and_home(fake_temp):
    for p in (REPO, REPO / "tools", Path.home()):
        with pytest.raises(L.SandboxRefusal):
            L.validate_sandbox({L.SANDBOX_ENV: str(p)}, temp_dir=fake_temp)


def test_refuses_when_temp_is_a_filesystem_root():
    root = Path(os.path.abspath(os.sep))
    with pytest.raises(L.SandboxRefusal, match="filesystem root"):
        L.validate_sandbox({L.SANDBOX_ENV: str(root / "x")}, temp_dir=root)


def test_refuses_an_existing_file(fake_temp):
    f = fake_temp / "not-a-dir"
    f.write_text("x", encoding="utf-8")
    with pytest.raises(L.SandboxRefusal, match="not a directory"):
        L.validate_sandbox({L.SANDBOX_ENV: str(f)}, temp_dir=fake_temp)


def test_refuses_a_link_that_escapes_temp(fake_temp, tmp_path):
    target = tmp_path / "outside-target"
    target.mkdir()
    link = fake_temp / "link"
    try:
        os.symlink(str(target), str(link), target_is_directory=True)
    except (OSError, NotImplementedError):
        # Windows without the symlink privilege: a directory junction needs no privilege.
        if os.name != "nt" or subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)],
                                             capture_output=True).returncode != 0:
            pytest.skip("neither symlinks nor junctions can be created for this account")
    with pytest.raises(L.SandboxRefusal, match="inside the system temp"):
        L.validate_sandbox({L.SANDBOX_ENV: str(link)}, temp_dir=fake_temp)


def test_accepts_a_subfolder_of_temp(fake_temp):
    want = fake_temp / "axoltek-e2e-abc"
    got = L.validate_sandbox({L.SANDBOX_ENV: str(want)}, temp_dir=fake_temp)   # need not exist yet
    assert os.path.normcase(str(got)) == os.path.normcase(os.path.realpath(str(want)))
    want.mkdir()
    assert L.validate_sandbox({L.SANDBOX_ENV: str(want / "deeper" / ".." )}, temp_dir=fake_temp)


def test_default_temp_is_the_system_temp_dir():
    assert L.system_temp_dir() == Path(os.path.realpath(tempfile.gettempdir()))


# --------------------------------------------------------------------------- validate_engagement

def test_engagement_must_be_strictly_inside_the_sandbox(fake_temp, tmp_path):
    sb = fake_temp / "sb"
    (sb / "eng").mkdir(parents=True)
    assert L.validate_engagement(sb, sb / "eng")
    for bad in (sb, tmp_path / "other-eng", "relative/eng", "", None, str(sb / ".." / "x")):
        with pytest.raises(L.SandboxRefusal):
            L.validate_engagement(sb, bad)


def test_sim_engagement_location_is_inside_the_sandbox(fake_temp):
    sb = fake_temp / "sb"
    eng = L.engagement_dir(sb)
    assert L._within(eng, sb) and eng.name == L.ENGAGEMENT_SLUG


# --------------------------------------------------------------------------- whole-process refusals

def test_cli_refuses_without_sandbox_and_never_starts_the_gui():
    r = _run(["--new-instance", "--no-browser"], _env_without_sandbox())
    assert r.returncode == L.EXIT_REFUSED
    assert "REFUSED" in r.stderr
    assert "Sign-in link" not in r.stdout and "SIMPLE GUI" not in r.stdout


def test_cli_refuses_temp_root_and_outside_paths_without_creating_anything(tmp_path):
    outside = REPO / "tools" / "tests" / "e2e" / "_must_not_be_created"
    for value in (os.path.realpath(tempfile.gettempdir()), str(outside)):
        r = _run(["--prepare-only"], _env_without_sandbox(**{L.SANDBOX_ENV: value}))
        assert r.returncode == L.EXIT_REFUSED, r.stdout + r.stderr
        assert "REFUSED" in r.stderr
    assert not outside.exists()


def test_child_modes_refuse_without_sandbox():
    env = _env_without_sandbox()
    assert _run(["--child-module", "axoltek.intel.vuln_content_sync", "--", "--status"], env).returncode == \
        L.EXIT_REFUSED
    assert _run(["--sim-runner", "--", "-EngagementDir", "x", "-Tier", "2"], env).returncode == L.EXIT_REFUSED


def test_sim_runner_refuses_an_engagement_outside_the_sandbox(tmp_path):
    sb = Path(tempfile.mkdtemp(prefix="axoltek-e2e-test-"))
    try:
        eng = L.engagement_dir(sb)
        eng.mkdir(parents=True)
        (sb / "intel-cache").mkdir()
        (sb / L.CONFIG_NAME).write_text(json.dumps({"engagement": str(eng), "cache_dir": str(sb / "intel-cache"),
                                                    "sim_bin": str(sb / "sim-bin"), "fixtures": str(FIXTURES)}),
                                        encoding="utf-8")
        outside = tmp_path / "real-engagement"
        outside.mkdir()
        r = _run(["--sim-runner", "--", "-NoProfile", "-File", "easy-run.ps1", "-EngagementDir", str(outside),
                  "-Tier", "2"], _env_without_sandbox(**{L.SANDBOX_ENV: str(sb)}))
        assert r.returncode == L.EXIT_REFUSED, r.stdout + r.stderr
        assert "inside the E2E sandbox" in (r.stdout + r.stderr)
        assert not any(outside.iterdir())
        r = _run(["--child-module", "os", "--"], _env_without_sandbox(**{L.SANDBOX_ENV: str(sb)}))
        assert r.returncode == L.EXIT_REFUSED
    finally:
        L._rmtree(sb)


# --------------------------------------------------------------------------- process / network guards

def test_route_command_reroutes_python_axoltek_modules():
    out = L.route_command([sys.executable, "-u", "-m", "axoltek.intel.vuln_content_sync", "--msrc"])
    assert out[:3] == [sys.executable, str(LAUNCHER.resolve()), "--child-module"]
    assert out[3:] == ["axoltek.intel.vuln_content_sync", "--", "--msrc"]


def test_route_command_replaces_the_powershell_runner():
    out = L.route_command(["C:/pwsh/pwsh.exe", "-NoProfile", "-File", "C:/repo/tools/easy-run.ps1", "-Tier", "2"])
    assert out[2:4] == ["--sim-runner", "--"] and out[-2:] == ["-Tier", "2"]
    out = L.route_command(["pwsh", "-File", "/r/tools/runner/run-engagement.ps1", "-RematchOnly"])
    assert "--sim-runner" in out


@pytest.mark.parametrize("argv", [
    ["nmap", "-sV", "10.99.0.10"], ["pwsh", "-File", "C:/repo/tools/Invoke-EnvironmentGrounding.ps1"],
    [sys.executable, "some_script.py"], [sys.executable, "-m", "pip", "install", "x"],
    [sys.executable, "-c", "print(1)"], [sys.executable, "-m", "axoltek.x;rm"], ["winget", "install", "x"], []])
def test_route_command_refuses_everything_else(argv):
    with pytest.raises(FileNotFoundError):
        L.route_command(argv)


def test_route_command_refuses_shell_strings_and_allows_taskkill():
    with pytest.raises(FileNotFoundError):
        L.route_command("nmap 10.99.0.10")
    assert L.route_command(["taskkill", "/PID", "1", "/T", "/F"])[0] == "taskkill"


@pytest.mark.parametrize("host,ok", [("127.0.0.1", True), ("127.8.9.10", True), ("::1", True), ("[::1]", True),
                                     ("localhost", True), (None, True), ("10.99.0.10", False),
                                     ("api.msrc.microsoft.com", False), ("192.168.1.1", False),
                                     ("127.0.0.1.example.com", False)])
def test_loopback_classification(host, ok):
    assert L.is_loopback_host(host) is ok


def _run_snippet(code, env=None, timeout=120):
    """Run ``code`` in a fresh interpreter with the launcher loaded as ``L`` (guards are process-wide, so they are
    never installed in the pytest process itself). The snippet prints one JSON line last."""
    prelude = ("import importlib.util, json, os, socket, subprocess, sys, threading\n"
               f"spec = importlib.util.spec_from_file_location('L', {str(LAUNCHER)!r})\n"
               "L = importlib.util.module_from_spec(spec); spec.loader.exec_module(L)\n")
    r = subprocess.run([sys.executable, "-c", prelude + code], env=env or _env_without_sandbox(),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
                       cwd=str(REPO / "tools"))
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-3000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_socket_guard_blocks_non_loopback_and_keeps_loopback():
    out = _run_snippet(r'''
L.install_socket_guard()
res = {}
def attempt(name, fn):
    try:
        fn(); res[name] = "allowed"
    except Exception as e:  # noqa
        res[name] = "blocked" if "E2E sandbox" in str(e) else "other:" + type(e).__name__
attempt("connect", lambda: socket.create_connection(("10.99.0.10", 5986), timeout=0.5))
def raw():   # a numeric address never goes through getaddrinfo: only the connect guard stops this
    s = socket.socket(); s.settimeout(0.5)
    try:
        s.connect(("10.99.0.10", 5986))
    finally:
        s.close()
attempt("raw_connect", raw)
attempt("getaddrinfo", lambda: socket.getaddrinfo("example.invalid", 443))
attempt("gethostbyname", lambda: socket.gethostbyname("example.invalid"))
attempt("gethostbyaddr", lambda: socket.gethostbyaddr("10.99.0.10"))
attempt("udp_sendto", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("10.99.0.53", 53)))
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1); port = srv.getsockname()[1]
c = socket.create_connection(("127.0.0.1", port), timeout=2); a, _ = srv.accept()
c.sendall(b"ok"); a.settimeout(5); got = b""
while len(got) < 2:
    chunk = a.recv(2 - len(got))
    if not chunk:
        break
    got += chunk
res["loopback"] = got.decode(); c.close(); a.close(); srv.close()
res["hostname"] = socket.gethostname()
print(json.dumps(res))
''')
    kinds = ("connect", "raw_connect", "getaddrinfo", "gethostbyname", "gethostbyaddr", "udp_sendto")
    assert {k: out[k] for k in kinds} == dict.fromkeys(kinds, "blocked"), out
    assert out["loopback"] == "ok", out
    assert out["hostname"] == L.SIM_OPERATOR_HOST, out


def test_a_loopback_proxy_cannot_carry_requests_off_the_machine():
    """HTTP_PROXY / the registry proxy pointing at a local proxy must not forward a non-replayed request."""
    out = _run_snippet(r'''
import urllib.request
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1); port = srv.getsockname()[1]
seen = []
def serve():
    try:
        srv.settimeout(3); c, _ = srv.accept(); seen.append(c.recv(200).decode("latin-1"))
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok"); c.close()
    except Exception:
        pass
t = threading.Thread(target=serve, daemon=True); t.start()
L.install_socket_guard()
os.environ["HTTP_PROXY"] = os.environ["http_proxy"] = f"http://127.0.0.1:{port}"   # set AFTER the guard
os.environ.pop("NO_PROXY", None); os.environ.pop("no_proxy", None)   # like a registry proxy with no bypass list
try:
    urllib.request.urlopen("http://feeds.example.invalid/x", timeout=3).read(); result = "fetched"
except Exception as e:  # noqa
    result = "refused:" + type(e).__name__
t.join(4)
print(json.dumps({"result": result, "proxy_saw": len(seen), "proxies": urllib.request.getproxies()}))
''')
    assert out["result"].startswith("refused"), out
    assert out["proxy_saw"] == 0 and out["proxies"] == {}


def test_sandbox_environ_drops_proxies_and_real_path(fake_temp):
    sb = fake_temp / "sb"
    base = {"HTTP_PROXY": "http://127.0.0.1:8888", "https_proxy": "http://127.0.0.1:8888",
            "ALL_PROXY": "socks5://127.0.0.1:1080", "no_proxy": "corp.example", "PATH": os.pathsep.join(
                [str(Path.home() / ".local" / "bin"), str(Path.home() / "AppData" / "Roaming" / "npm")]),
            "USERNAME": "someone", "COMPUTERNAME": "SOMEPC"}
    env = L.sandbox_environ(sb, base)
    assert not [k for k in env if k.upper() in L.PROXY_VARS]
    assert env["NO_PROXY"] == "*"
    parts = env["PATH"].split(os.pathsep)
    assert parts[0] == str(sb / "sim-bin")
    assert not [p for p in parts if L._within(p, Path.home())], parts
    assert env["USERNAME"] == L.SIM_OPERATOR_USER and env["COMPUTERNAME"] == L.SIM_OPERATOR_HOST
    assert env["USERPROFILE"] == env["HOME"] == str(L.home_dir(sb))


def test_process_guard_routes_and_refuses_children():
    sb = Path(tempfile.mkdtemp(prefix="axoltek-e2e-test-"))   # no sim-config.json: a routed child must refuse
    try:
        out = _run_snippet(f"sb = L.Path({str(sb)!r})\n" + r'''
L.install_process_guard(sb)
res = {}
try:
    subprocess.run([sys.executable, "-c", "print('ran')"], capture_output=True); res["python_c"] = "ran"
except FileNotFoundError as e:
    res["python_c"] = "refused" if "E2E sandbox" in str(e) else "other"
try:
    subprocess.run(["nmap", "-sV", "10.99.0.10"], capture_output=True); res["nmap"] = "ran"
except FileNotFoundError as e:
    res["nmap"] = "refused" if "E2E sandbox" in str(e) else "other"
try:
    subprocess.run("echo hi", shell=True); res["shell"] = "ran"
except FileNotFoundError:
    res["shell"] = "refused"
try:
    os.system("echo hi"); res["os_system"] = "ran"
except OSError:
    res["os_system"] = "refused"
# python -m axoltek.* is re-run through the launcher, with the sandbox variable injected into an explicit env.
env = {k: v for k, v in os.environ.items() if k != L.SANDBOX_ENV}
r = subprocess.run([sys.executable, "-m", "axoltek.intel.vuln_content_sync", "--status"], env=env,
                   capture_output=True, text=True, timeout=120)
res["axoltek_rc"] = r.returncode
res["axoltek_routed"] = "has no " + L.CONFIG_NAME in r.stderr
print(json.dumps(res))
''')
    finally:
        L._rmtree(sb)
    assert out["python_c"] == out["nmap"] == out["shell"] == out["os_system"] == "refused", out
    # The launcher's --child-module mode answered (not "No module named"), and it saw AXOLTEK_E2E_SANDBOX.
    assert out["axoltek_rc"] == L.EXIT_REFUSED and out["axoltek_routed"], out


def test_sim_clock_is_fixed_and_keeps_isinstance():
    out = _run_snippet(r'''
import copy, datetime as d
real_cls = d.datetime
before = real_cls(2030, 1, 1, tzinfo=d.timezone.utc)
L.install_sim_clock()
from datetime import datetime, timezone
now = datetime.now(timezone.utc)
print(json.dumps({"now": now.isoformat(), "naive_year": datetime.now().year, "utc_date": str(datetime.utcnow().date()),
                  "isinstance_real": isinstance(before, datetime), "copy": str(copy.deepcopy(now))[:10],
                  "arith": str((now - d.timedelta(days=1)).date()), "today": str(L.sim_today())}))
''')
    assert out["now"].startswith(L.SIM_EPOCH.strftime("%Y-%m-%d")), out
    assert out["utc_date"] == out["today"] == L.SIM_EPOCH.date().isoformat()
    assert out["isinstance_real"] and out["copy"] == L.SIM_EPOCH.date().isoformat()
    assert out["arith"] == (L.SIM_EPOCH.date() - __import__("datetime").timedelta(days=1)).isoformat()


def test_sim_clock_is_shared_with_children(fake_temp):
    """Every process of one sandbox reads ONE simulated clock: a child (scan, runner) started later must not
    restart at SIM_EPOCH and run behind the GUI (a testing window the GUI opened "now" would not have started)."""
    import datetime as d
    sb = fake_temp / "sb-clock"
    t0 = L.sim_clock_start(sb, reset=True)
    assert (sb / L.CLOCK_NAME).is_file()
    assert L.sim_clock_start(sb) == t0                     # a child reads the GUI's start, it does not reset it
    earlier = t0 - d.timedelta(seconds=90)                  # the GUI started 90 s before this child
    (sb / L.CLOCK_NAME).write_text(json.dumps({"real_start": earlier.isoformat()}), encoding="utf-8")
    out = _run_snippet(r'''
import datetime as d
L.install_sim_clock(start=L.sim_clock_start(SB))
from datetime import datetime, timezone
print(json.dumps({"now": datetime.now(timezone.utc).isoformat()}))
'''.replace("SB", f"L.Path({str(sb)!r})"))
    now = d.datetime.fromisoformat(out["now"])
    assert now >= L.SIM_EPOCH + d.timedelta(seconds=89), out
    # A missing or unreadable clock file starts a fresh clock instead of failing.
    (sb / L.CLOCK_NAME).write_text("not json", encoding="utf-8")
    assert L.sim_clock_start(sb) > earlier


def test_resolver_maps_fixture_names_and_fails_closed(fake_temp):
    import socket
    sb = fake_temp / "sb"
    sb.mkdir()
    r = L.Replay(sb, {"sim_bin": str(sb / "sim-bin")})
    assert r.resolver("SIM-WS01") == ["10.99.0.10"] and r.resolver("sim-deb01.") == ["10.99.0.20"]
    with pytest.raises(socket.gaierror):
        r.resolver("fileserver.example.invalid")
    from axoltek.safety import cred_gate
    ips, problems = cred_gate.excluded_addresses({"outOfScope": ["sim-srv01", "unknown-host"]}, resolver=r.resolver)
    assert ips == {"10.99.0.11"} and len(problems) == 1


def test_identity_mask_scrubs_out_and_restores_in():
    # Synthetic identity only: the mask is tested with invented names, never the machine's own.
    if os.name == "nt":
        prof, sim_prof = r"C:\Users\alice-example", r"C:\Users" + "\\" + L.SIM_OPERATOR_USER
    else:
        prof, sim_prof = "/home/alice-example", "/home/" + L.SIM_OPERATOR_USER
    m = L.IdentityMask({"profile": prof, "user": "alice-example", "host": "ALICEPC"})
    data = {"dir": os.path.join(prof, "AppData", "Local", "Temp", "axoltek-e2e-x"),
            "tools": [os.path.join(prof, ".local", "bin", "claude.exe").replace("\\", "/")],
            "msg": "Signed in as ALICE-EXAMPLE on alicepc", "keep": "alice-examples and ALICEPC2 stay", "n": 3}
    out = m.scrub(data)
    flat = json.dumps(out)
    assert m.leaks(flat) == []
    assert out["dir"].startswith(sim_prof)
    assert out["tools"][0].startswith(sim_prof.replace("\\", "/"))
    assert out["msg"] == f"Signed in as {L.SIM_OPERATOR_USER} on {L.SIM_OPERATOR_HOST}"
    assert out["keep"] == data["keep"] and out["n"] == 3
    assert m.restore(out)["dir"] == data["dir"]
    assert m.leaks("C:/x/ALICEPC/y") == ["host"]


def test_validate_sandbox_refuses_a_temp_outside_the_platform_temp(fake_temp, tmp_path):
    want = fake_temp / "axoltek-e2e-abc"
    elsewhere = tmp_path / "platform-temp"
    elsewhere.mkdir()
    with pytest.raises(L.SandboxRefusal, match="platform's own temp"):
        L.validate_sandbox({L.SANDBOX_ENV: str(want)}, temp_dir=fake_temp, platform_temps=[elsewhere])
    assert L.validate_sandbox({L.SANDBOX_ENV: str(want)}, temp_dir=fake_temp, platform_temps=[fake_temp.parent])


def test_platform_temp_dirs_ignore_profile_environment_variables(tmp_path):
    """The platform temp bases come from the OS (process token / SystemRoot), so pointing USERPROFILE / HOME /
    LOCALAPPDATA at a folder does not make that folder's Temp acceptable."""
    fake = tmp_path / "fake-profile"
    out = _run_snippet("print(json.dumps([str(p) for p in L.platform_temp_dirs()]))",
                       env=_env_without_sandbox(USERPROFILE=str(fake), HOME=str(fake),
                                                LOCALAPPDATA=str(fake / "AppData" / "Local")))
    assert out and not any(L._within(p, fake) for p in out)
    if os.name == "nt":
        assert any(p.lower().endswith(os.path.join("appdata", "local", "temp")) for p in out)


def test_default_check_refuses_a_temp_redirected_into_the_profile(monkeypatch):
    """TEMP / TMP pointed at the real profile (or anywhere outside the platform temp folders) is refused by the
    default check. tempfile.tempdir is set directly (nothing is created on disk)."""
    base = (L.windows_profile_dir() if os.name == "nt" else None) or os.path.abspath(os.sep + "opt")
    fake_temp = os.path.join(base, "axoltek-e2e-redirected-temp")
    monkeypatch.setattr(tempfile, "tempdir", fake_temp)
    with pytest.raises(L.SandboxRefusal, match="platform's own temp"):
        L.validate_sandbox({L.SANDBOX_ENV: os.path.join(fake_temp, "sb")})
    assert not os.path.exists(fake_temp)


# --------------------------------------------------------------------------- fixtures stay synthetic

def test_fixture_hosts_are_synthetic():
    hosts = L.load_hosts()
    ips = [h["ip"] for h in hosts["windows"] + hosts["linux"]]
    assert ips and all(ip.startswith("10.99.0.") for ip in ips)
    assert "dummy" in hosts["dummy_password"] or "sim" in hosts["dummy_password"]
    text = "\n".join(p.read_text(encoding="utf-8") for p in FIXTURES.rglob("*.json"))
    assert "PRIVATE KEY" not in text
    assert "SYNTHETIC" in text


# --------------------------------------------------------------------------- end to end (replayers only)

def test_self_check_drives_production_collectors_against_the_replayers():
    """Build a real sandbox under the system temp dir and run the launcher's self-check: keyscan (new and changed
    host keys), pin approval, Linux and Windows test sign-ins (ok / changed key / rejected key / wrong password /
    unreachable), both credentialed collectors, the synthetic feed caches and a SIMULATED-watermarked report."""
    repo_cache = REPO / "data" / "intel-cache"

    def snapshot():
        return {str(p.relative_to(repo_cache)): p.stat().st_mtime_ns for p in repo_cache.rglob("*")}
    before = snapshot()
    sb = Path(tempfile.mkdtemp(prefix="axoltek-e2e-test-"))
    try:
        r = _run(["--self-check", "--fresh"], _env_without_sandbox(**{L.SANDBOX_ENV: str(sb)}), timeout=600)
        assert L.SUMMARY_MARKER in r.stdout, r.stdout[-3000:] + r.stderr[-3000:]
        summary = json.loads(r.stdout.split(L.SUMMARY_MARKER, 1)[1])
        checks = summary["self_check"]["checks"]
        assert all(checks.values()), {k: v for k, v in checks.items() if not v}
        assert r.returncode == 0
        assert L.SIM_MARK in summary["self_check"]["report_title"]
        # On the simulation clock the fixtures give exactly this finding set, whatever day the test runs.
        assert summary["self_check"]["finding_set"] == L.EXPECTED_SIM_FINDINGS
        # The GUI's JSON replies name neither the real account, machine nor profile, and PATH finds no real tools.
        assert summary["self_check"]["gui"] == {"leaks": [], "real_tool_paths": 0, "round_trip": True}
        assert summary["engagement_ref"] == "local:sim-engagement"
        # The repository's own intel cache was not written by the sandbox.
        assert snapshot() == before
    finally:
        L._rmtree(sb)
