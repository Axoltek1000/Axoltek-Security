# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Structural tests for the native-installer packaging kit (Phase 7 / roadmap #3). The installers
themselves are built per-OS with that OS's toolchain; here we verify the scaffolding is coherent."""
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PKG = REPO / "tools" / "packaging"


class LauncherTests(unittest.TestCase):
    def test_app_root_resolves_to_repo(self):
        sys.path.insert(0, str(PKG))
        import axoltek_launcher as L
        root = Path(L.app_root())
        self.assertTrue((root / "tools" / "gui_server.py").is_file(),
                        f"launcher app_root() -> {root} must contain tools/gui_server.py")


class FilesPresentTests(unittest.TestCase):
    def test_kit_files_exist(self):
        for rel in ("axoltek_launcher.py", "runtime-requirements.txt", "build-windows.ps1",
                    "build-deb.sh", "build-pkg.sh", "README.md", "windows/axoltek.iss"):
            self.assertTrue((PKG / rel).is_file(), f"missing packaging file: {rel}")

    def _requirements(self, path):
        """(requirement lines, {requirement: hash count}) of a hash-locked pip requirements file."""
        reqs, hashes, cur = [], {}, None
        for raw in path.read_text(encoding="utf-8").splitlines():
            ln = raw.strip()
            if not ln or ln.startswith("#"):
                continue
            if ln.startswith("--hash="):
                hashes[cur] = hashes.get(cur, 0) + 1
                continue
            cur = ln.rstrip("\\").strip().lower()
            reqs.append(cur)
        return reqs, hashes

    def test_runtime_requirements_sane(self):
        deps, hashes = self._requirements(PKG / "runtime-requirements.txt")
        names = [d.split("==")[0].split(">=")[0].split(";")[0].strip() for d in deps]
        self.assertIn("jinja2", names)
        self.assertIn("jsonschema", names)
        self.assertNotIn("pytest", names)   # dev-only must not be bundled
        self.assertTrue(all("==" in d for d in deps), "runtime deps should be pinned")
        # SC-01/SC-07: every requirement (incl. transitive ones) carries at least one sha256
        self.assertTrue(all(hashes.get(d, 0) >= 1 for d in deps), "every runtime dep must be hash-locked")
        self.assertIn("cffi", names)  # transitive deps of cryptography are locked too

    def test_runtime_requirements_clear_known_advisories(self):
        # SC-02: minimum versions that clear the jinja2 / cryptography advisories
        deps, _ = self._requirements(PKG / "runtime-requirements.txt")
        ver = {d.split("==")[0]: tuple(int(x) for x in d.split("==")[1].split(";")[0].strip().split(".")[:3])
               for d in deps if "==" in d}
        self.assertGreaterEqual(ver["jinja2"], (3, 1, 6))
        self.assertGreaterEqual(ver["cryptography"], (49, 0, 0))

    def test_dev_requirements_hash_locked_and_in_sync(self):
        dev, hashes = self._requirements(PKG.parent / "axoltek" / "requirements.txt")
        rt, _ = self._requirements(PKG / "runtime-requirements.txt")
        self.assertTrue(all(hashes.get(d, 0) >= 1 for d in dev), "every dev/CI dep must be hash-locked")
        self.assertTrue(set(rt) <= set(dev), "runtime pins must match tools/axoltek/requirements.txt")

    def test_installers_use_hash_locked_installs_and_public_export(self):
        win = (PKG / "build-windows.ps1").read_text(encoding="utf-8")
        self.assertIn("--require-hashes", win)
        self.assertIn("GetPipSha256", win)          # SC-07: get-pip.py verified before it runs
        self.assertIn("Export-PublicRelease.ps1", win)  # SC-08: staged from the leak-gated export
        for name in ("build-deb.sh", "build-pkg.sh"):
            src = (PKG / name).read_text(encoding="utf-8")
            self.assertIn("--require-hashes --only-binary=:all:", src, name)
            self.assertNotIn("pip install --upgrade pip", src, name)
            self.assertIn("Export-PublicRelease.ps1", src, name)


_BASH_PROBE_MARK = "axoltek-bash-ok"


def _is_wsl_shim(path):
    """System32\\bash.exe and the WindowsApps alias start WSL, which may have no distro installed."""
    p = str(path).replace("/", "\\").lower()
    return p.endswith("\\system32\\bash.exe") or "\\windowsapps\\" in p


def _bash_candidates():
    """Ordered bash candidates. On Windows, Git Bash first (via ``git --exec-path``, then the usual install
    folders); the WSL shims only last. Elsewhere: whatever ``bash`` PATH gives."""
    out = []
    if sys.platform == "win32":
        git = shutil.which("git")
        if git:
            try:
                r = subprocess.run([git, "--exec-path"], capture_output=True, text=True, timeout=15)
                if r.returncode == 0 and r.stdout.strip():
                    # <git>/mingw64/libexec/git-core -> <git>/bin/bash.exe (and <git>/usr/bin/bash.exe)
                    root = Path(r.stdout.strip()).parents[2]
                    out += [root / "bin" / "bash.exe", root / "usr" / "bin" / "bash.exe"]
            except (OSError, subprocess.SubprocessError, IndexError):
                pass
            # <git>/cmd/git.exe -> <git>/bin/bash.exe
            out.append(Path(git).resolve().parent.parent / "bin" / "bash.exe")
        for env in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
            base = os.environ.get(env)
            if base:
                out.append(Path(base) / "Git" / "bin" / "bash.exe")
        local = os.environ.get("LOCALAPPDATA")
        if local:
            out.append(Path(local) / "Programs" / "Git" / "bin" / "bash.exe")
    found = shutil.which("bash")
    if found:
        out.append(Path(found))
    seen, uniq = set(), []
    for c in out:
        key = str(c).lower()
        if key not in seen:
            seen.add(key)
            uniq.append(c)
    # Never prefer a WSL shim over a real bash.
    return [c for c in uniq if not _is_wsl_shim(c)] + [c for c in uniq if _is_wsl_shim(c)]


def _bash_works(path):
    """A bash is usable only if ``bash -c true`` runs, exits 0 and prints the marker (the WSL shim with no
    distribution prints an error and fails)."""
    try:
        r = subprocess.run([str(path), "-c", f"true && echo {_BASH_PROBE_MARK}"], capture_output=True,
                           timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and r.stdout.decode("utf-8", "replace").strip() == _BASH_PROBE_MARK


def resolve_bash(candidates=None, works=_bash_works):
    """First working bash, or None (callers skip with a clear reason)."""
    for c in (_bash_candidates() if candidates is None else candidates):
        if Path(c).is_file() and works(c):
            return Path(c)
    return None


class BashResolverTests(unittest.TestCase):
    def test_skips_broken_candidates_and_missing_files(self):
        here = Path(__file__)
        self.assertIsNone(resolve_bash([here], works=lambda p: False))
        self.assertIsNone(resolve_bash([here.with_name("no-such-bash.exe")], works=lambda p: True))
        self.assertEqual(resolve_bash([here.with_name("nope.exe"), here], works=lambda p: True), here)

    def test_wsl_shims_are_tried_last(self):
        self.assertTrue(_is_wsl_shim(r"C:\Windows\system32\bash.exe"))
        self.assertTrue(_is_wsl_shim(r"C:\Users\x\AppData\Local\Microsoft\WindowsApps\bash.exe"))
        self.assertFalse(_is_wsl_shim(r"C:\Program Files\Git\bin\bash.exe"))
        cands = _bash_candidates()
        shims = [i for i, c in enumerate(cands) if _is_wsl_shim(c)]
        real = [i for i, c in enumerate(cands) if not _is_wsl_shim(c)]
        if shims and real:
            self.assertLess(max(real), min(shims))


class ShellSyntaxTests(unittest.TestCase):
    _bash = None
    _resolved = False

    @classmethod
    def _get_bash(cls):
        if not cls._resolved:
            cls._bash, cls._resolved = resolve_bash(), True
        return cls._bash

    def _bash_n(self, name):
        bash = self._get_bash()
        if not bash:
            self.skipTest("no working bash found (Git Bash not installed and `bash -c true` failed for every "
                          "candidate, e.g. the WSL shim with no Linux distribution)")
        # Feed the script on stdin so the check does not depend on how this bash maps Windows paths.
        # Normalise CRLF (git autocrlf checkouts) so bash does not see stray carriage returns.
        src = (PKG / name).read_text(encoding="utf-8").replace("\r\n", "\n")
        # Bytes, not text mode: text-mode stdin on Windows would translate "\n" back to "\r\n".
        r = subprocess.run([str(bash), "-n"], input=src.encode("utf-8"), capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0,
                         f"{name} syntax error: {r.stderr.decode('utf-8', 'replace')}")

    def test_build_deb_sh_parses(self):
        self._bash_n("build-deb.sh")

    def test_build_pkg_sh_parses(self):
        self._bash_n("build-pkg.sh")


class IssSanityTests(unittest.TestCase):
    def test_iss_references_launcher(self):
        iss = (PKG / "windows" / "axoltek.iss").read_text(encoding="utf-8")
        self.assertIn("axoltek_launcher.py", iss)
        self.assertIn("[Setup]", iss)
        self.assertIn("OutputBaseFilename", iss)


if __name__ == "__main__":
    unittest.main()
