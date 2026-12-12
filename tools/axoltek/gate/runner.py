# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Isolated Sandbox Runner for PowerShell Discovery Scripts (Phase P4).

Design notes:
  - Spawns a dedicated pwsh child process with execution policy Bypass.
  - Pre-loads ProbeLibrary.ps1 into the runspace.
  - Enforces hard execution timeouts (30s default) to prevent hanging probes.
  - Strips ambient environment variables and sets guarded broker credentials.
  - Applies cryptographic evidence fencing and prompt-injection canary scanning.
  - Wave 0: script arguments (the target and port) are never pasted into script text. The caller
    passes ``script_args``; they are validated here, written to a JSON argument file and loaded in
    the child as the read-only variable ``$AxoltekArgs`` (``$AxoltekArgs.Target``, ``$AxoltekArgs.Port``).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


@dataclass
class ScriptExecutionResult:
    success: bool
    exit_code: int
    stdout: str
    stderr: str
    fenced_output: str
    injection_detected: bool
    elapsed_seconds: float
    error: str = ""
    # AI-3: F-INJECTION-PROBE finding from defense.fence_for_llm when the output carried injection
    # markers (C17). The caller persists it; nothing is executed because of it.
    injection_finding: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "exit_code": self.exit_code,
            "stdout_length": len(self.stdout),
            "stderr": self.stderr,
            "injection_detected": self.injection_detected,
            "elapsed_seconds": self.elapsed_seconds,
            "error": self.error,
            "injection_finding": self.injection_finding
        }


_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                          r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
#: The only keys a script argument file may carry.
SCRIPT_ARG_KEYS = ("Target", "Port")


class ScriptArgsError(ValueError):
    """Script arguments failed validation; the script is not run."""


def validate_script_args(script_args: Dict[str, Any]) -> Dict[str, Any]:
    """Return a clean copy of ``script_args`` or raise :class:`ScriptArgsError`.

    Target: an IP address or a plain host name (no spaces, quotes, $, `, ; or other script syntax).
    Port: a whole number from 1 to 65535.
    """
    if not isinstance(script_args, dict):
        raise ScriptArgsError("script arguments must be an object")
    extra = set(script_args) - set(SCRIPT_ARG_KEYS)
    if extra:
        raise ScriptArgsError(f"unexpected script argument(s): {sorted(extra)}")
    clean: Dict[str, Any] = {}
    if "Target" in script_args:
        t = script_args["Target"]
        if not isinstance(t, str) or not t:
            raise ScriptArgsError("Target must be a non-empty string")
        try:
            clean["Target"] = str(ipaddress.ip_address(t))
        except ValueError:
            if not _HOSTNAME_RE.fullmatch(t):
                raise ScriptArgsError("Target is not a valid IP address or host name")
            clean["Target"] = t
    if "Port" in script_args:
        p = script_args["Port"]
        if isinstance(p, bool) or not isinstance(p, int) or not (1 <= p <= 65535):
            raise ScriptArgsError("Port must be a whole number from 1 to 65535")
        clean["Port"] = p
    return clean


class ScriptSandboxRunner:
    """Manages the execution of validated discovery scripts in an isolated child process."""

    def __init__(
        self,
        engagement_dir: Union[str, Path],
        probe_library_path: Optional[Union[str, Path]] = None,
        default_timeout: float = 30.0,
        os_sandbox: Optional[Dict[str, Any]] = None,
        sandbox_api: Any = None
    ):
        self.engagement_dir = Path(engagement_dir).resolve()
        self.default_timeout = default_timeout
        # Wave 5 (docs/dev/SWARM-WAVE5-CONTRACT.md 3.7): optional OS-level limits. None = Wave 2 behaviour.
        # Each available backend adds its limits to the child launch; a backend that fails refuses the launch.
        self.os_sandbox = os_sandbox
        # The Windows API layer the real backends use (swarm.os_sandbox.sandboxed_run); injectable for tests.
        self.sandbox_api = sandbox_api

        if probe_library_path:
            self.probe_library_path = Path(probe_library_path).resolve()
        else:
            cur = Path(__file__).resolve()
            tools_dir = cur.parent.parent.parent
            self.probe_library_path = (tools_dir / "gate" / "ProbeLibrary.ps1").resolve()

    def execute_script(
        self,
        script_content: str,
        broker_port: int,
        broker_token: str,
        timeout: Optional[float] = None,
        script_args: Optional[Dict[str, Any]] = None
    ) -> ScriptExecutionResult:
        """Run script content inside child pwsh with ProbeLibrary loaded.

        ``script_args`` (optional) is validated and handed to the script through a JSON argument
        file as the read-only ``$AxoltekArgs``; invalid arguments mean the script is not run.
        """
        timeout_s = timeout or self.default_timeout
        t0 = time.time()

        clean_args: Optional[Dict[str, Any]] = None
        if script_args is not None:
            try:
                clean_args = validate_script_args(script_args)
            except ScriptArgsError as exc:
                return ScriptExecutionResult(
                    success=False, exit_code=-3, stdout="", stderr=str(exc), fenced_output="",
                    injection_detected=False, elapsed_seconds=0.0,
                    error=f"INVALID_SCRIPT_ARGS: {exc}"
                )

        # Ensure assets folder exists for temp script execution
        assets_dir = self.engagement_dir / "assets"
        assets_dir.mkdir(parents=True, exist_ok=True)
        tmp_id = secrets.token_hex(6)
        tmp_script = assets_dir / f".tmp_script_{tmp_id}.ps1"
        tmp_args = assets_dir / f".tmp_args_{tmp_id}.json"

        try:
            tmp_script.write_text(script_content, encoding="utf-8")
            if clean_args is not None:
                tmp_args.write_text(json.dumps(clean_args), encoding="utf-8")

            # Environment isolation
            env = {
                "AXOLTEK_BROKER_PORT": str(broker_port),
                "AXOLTEK_BROKER_TOKEN": str(broker_token),
                "AXOLTEK_ENGAGEMENT_DIR": str(self.engagement_dir),
                "PATH": os.environ.get("PATH", ""),
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", "C:\\Windows"),
                "TEMP": str(assets_dir),
                "TMP": str(assets_dir),
                "USERPROFILE": os.environ.get("USERPROFILE", ""),
                "HOME": os.environ.get("HOME", "")
            }

            probe_lib_str = str(self.probe_library_path).replace("'", "''")
            script_str = str(tmp_script).replace("'", "''")

            # Command that imports the probe library and invokes the script
            if clean_args is not None:
                args_str = str(tmp_args).replace("'", "''")
                pwsh_cmd = (
                    f". '{probe_lib_str}'; "
                    f"Set-Variable -Name AxoltekArgs -Option Constant,AllScope -Value "
                    f"(Get-Content -LiteralPath '{args_str}' -Raw -Encoding utf8 | ConvertFrom-Json); "
                    f"& '{script_str}'"
                )
            else:
                pwsh_cmd = f". '{probe_lib_str}'; & '{script_str}'"

            cmd = [
                "pwsh",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy", "Bypass",
                "-Command", pwsh_cmd
            ]

            run_kwargs: Dict[str, Any] = {
                "capture_output": True,
                "text": True, "errors": "replace",
                "timeout": timeout_s,
                "env": env,
                "check": False
            }
            if self.os_sandbox:
                for _name in sorted(self.os_sandbox):
                    _b = self.os_sandbox[_name]
                    if _b is not None and _b.available():
                        run_kwargs = _b.wrap(dict(run_kwargs))
                        if not isinstance(run_kwargs, dict) or run_kwargs.get("shell"):
                            raise RuntimeError("os sandbox backend refused the launch")
                for _k, _v in (("capture_output", True), ("text", True), ("timeout", timeout_s), ("check", False)):
                    run_kwargs[_k] = _v
            from axoltek.swarm.os_sandbox import SANDBOX_KW, sandboxed_run
            if run_kwargs.get(SANDBOX_KW):
                # Started suspended, limited (job object / low integrity / own work folder), then resumed.
                work_dir = assets_dir / f".sbx_{tmp_id}"
                proc = sandboxed_run(cmd, run_kwargs, api=self.sandbox_api, work_dir=work_dir)
            else:
                run_kwargs.pop(SANDBOX_KW, None)
                proc = subprocess.run(cmd, **run_kwargs)

            elapsed = time.time() - t0
            raw_stdout = proc.stdout
            raw_stderr = proc.stderr
            success = (proc.returncode == 0)

            # Prompt injection scan and fencing
            # AI-3 (WS-govern 4.3): categorised detection + neutralisation + nonce fence via fence_for_llm.
            # The legacy canary scan still applies, so detection can only widen.
            from axoltek.agent.defense import fence_for_llm, scan_prompt_injection_canary
            injection_matches = scan_prompt_injection_canary(raw_stdout)
            fx = fence_for_llm(raw_stdout or "", source="script-output")
            injection_detected = len(injection_matches) > 0 or fx["finding"] is not None
            fenced = fx["fenced"]

            return ScriptExecutionResult(
                success=success,
                exit_code=proc.returncode,
                stdout=raw_stdout,
                stderr=raw_stderr,
                fenced_output=fenced,
                injection_detected=injection_detected,
                elapsed_seconds=round(elapsed, 2),
                injection_finding=fx["finding"]
            )

        except subprocess.TimeoutExpired:
            elapsed = time.time() - t0
            return ScriptExecutionResult(
                success=False,
                exit_code=-1,
                stdout="",
                stderr="Script execution timed out",
                fenced_output="",
                injection_detected=False,
                elapsed_seconds=round(elapsed, 2),
                error=f"EXECUTION_TIMEOUT: Exceeded {timeout_s}s limit"
            )
        except Exception as e:
            elapsed = time.time() - t0
            return ScriptExecutionResult(
                success=False,
                exit_code=-2,
                stdout="",
                stderr=str(e),
                fenced_output="",
                injection_detected=False,
                elapsed_seconds=round(elapsed, 2),
                error=str(e)
            )
        finally:
            # Clean up temporary script and argument file
            for tmp in (tmp_script, tmp_args):
                try:
                    if tmp.exists():
                        tmp.unlink(missing_ok=True)
                except Exception:
                    pass
            try:
                import shutil
                shutil.rmtree(assets_dir / f".sbx_{tmp_id}", ignore_errors=True)
            except Exception:
                pass
