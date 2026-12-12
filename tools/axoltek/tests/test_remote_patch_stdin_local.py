# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Owner question 11: the WinRM password-over-stdin hand-off, checked against REAL PowerShell processes.

Local and non-remoting: the child runs remote_patch's own stdin/credential prefix (_STDIN_CRED_PREFIX),
its own child environment (_ps_child_env), its own launcher (_run_capped) and its own discovery
(_find_powershell), then reports a SHA-256 of the password it rebuilt from the PSCredential instead of
calling Invoke-Command. No network, no target, only dummy strings. Skips where no PowerShell exists.
"""
import hashlib
import json
import os

import pytest

from axoltek.patch import remote_patch

_PROBE = ("$pt=$cred.GetNetworkCredential().Password;"
          "$h=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash("
          "[Text.Encoding]::UTF8.GetBytes($pt))).Replace('-','').ToLower();"
          "[Console]::Out.Write((@{user=$cred.UserName;len=$pt.Length;sha=$h;"
          "ed=$PSVersionTable.PSEdition}|ConvertTo-Json -Compress))")

# Dummy values only: ASCII, non-ASCII (Latin-1, euro sign, CJK), quotes and PowerShell metacharacters,
# leading/trailing spaces.
_DUMMIES = [
    "dummy-Passw0rd!",
    "d\u00fcmmy-\u00e9\u00e8-\u20ac-\u65e5\u672c pass \"q\" 'x' $(y) `z ;",
    "  lead and trail  ",
]
_USER = "svc-dummy@lab.example"


def _shells():
    if os.name != "nt":
        return []
    found = remote_patch._find_powershell()
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    winps = os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    out = [p for p in found if os.path.basename(p).lower() == "pwsh.exe"][:1]
    if os.path.isfile(winps):
        out.append(winps)
    return out


SHELLS = _shells()


@pytest.mark.skipif(not SHELLS, reason="needs Windows PowerShell 5.1 and/or pwsh 7 on Windows")
@pytest.mark.parametrize("exe", SHELLS, ids=[os.path.basename(s) for s in SHELLS])
@pytest.mark.parametrize("dummy", _DUMMIES, ids=["ascii", "non_ascii", "spaces"])
def test_password_over_stdin_round_trips(exe, dummy):
    # A parent pwsh 7 PSModulePath must not leak into the child (5.1 cannot load 7's modules).
    env = remote_patch._ps_child_env(_USER, "192.0.2.10", environ={
        **os.environ, "PSModulePath": r"C:\Program Files\PowerShell\7\Modules", "AXOLTEK_CRED_PASS": dummy})
    assert "AXOLTEK_CRED_PASS" not in env and "PSModulePath" not in env
    r = remote_patch._run_capped([exe, "-NoProfile", "-NonInteractive", "-Command",
                                  remote_patch._STDIN_CRED_PREFIX + _PROBE],
                                 input=dummy + "\n", env=env, timeout=90)
    got = json.loads((r.stdout or "").strip() or "{}")
    assert got.get("user") == _USER, r.stderr[:300]
    assert got.get("len") == len(dummy)
    assert got.get("sha") == hashlib.sha256(dummy.encode("utf-8")).hexdigest()


def test_prefix_never_uses_console_in_decoding():
    # [Console]::In decodes with the OEM console code page in 5.1 and pwsh 7 (non-ASCII passwords broke).
    assert "[Console]::In" not in remote_patch._STDIN_CRED_PREFIX
    assert "OpenStandardInput" in remote_patch._STDIN_CRED_PREFIX
    assert "UTF8Encoding" in remote_patch._STDIN_CRED_PREFIX
