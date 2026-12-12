# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Injectable fakes for the Wave 2 lane A tests (TEST ONLY). Nothing here runs PowerShell, starts a
process, or touches the operating system: the AST gate and the script sandbox are replaced by fakes."""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional, Union

from axoltek.gate.ast_validator import AstValidationResult, AstViolation
from axoltek.gate.runner import ScriptExecutionResult

ROLES = ("triage", "scout", "scribe", "scripter")
MODEL = "example-model:8b"
_PROBE = re.compile(r"-Port\s+(\d+)\s+-ProbeType\s+'([A-Za-z-]+)'")


class FakeAst:
    """Stands in for the PowerShell AST gate. ``valid`` is a bool or ``callable(script) -> bool``."""

    def __init__(self, valid: Union[bool, Callable[[str], bool]] = True):
        self.valid = valid
        self.calls: List[str] = []

    def validate(self, script: str, allowed_targets: Optional[List[str]] = None) -> AstValidationResult:
        self.calls.append(script)
        ok = bool(self.valid(script)) if callable(self.valid) else bool(self.valid)
        m = _PROBE.search(script or "")
        probes = ([{"probeType": m.group(2), "port": int(m.group(1)), "target": "$AxoltekArgs.Target"}]
                  if (ok and m) else [])
        return AstValidationResult(valid=ok, violations=[] if ok else [AstViolation("FORBIDDEN_COMMAND", "not allowed")],
                                   script_content=script, probes=probes)


class FakeSandbox:
    """Stands in for the pwsh sandbox: records the call, returns a canned result."""

    def __init__(self, stdout: str = '{"banner": "example service"}', injection: bool = False, ok: bool = True):
        self.stdout, self.injection, self.ok = stdout, injection, ok
        self.calls: List[Dict[str, Any]] = []

    def execute_script(self, script_content: str, broker_port: int, broker_token: str, timeout: Any = None,
                       script_args: Optional[Dict[str, Any]] = None) -> ScriptExecutionResult:
        self.calls.append({"script": script_content, "args": script_args})
        return ScriptExecutionResult(success=self.ok, exit_code=0 if self.ok else 1, stdout=self.stdout, stderr="",
                                     fenced_output="", injection_detected=self.injection, elapsed_seconds=0.01)


def passed_eval(model: str = MODEL) -> Dict[str, Any]:
    return {model: {"status": "passed", "roles": {r: {"status": "passed", "score": 90.0} for r in ROLES}}}


def write_ai_config(eng: Any, *, speed: str = "normal", scripts: bool = True, model: str = MODEL,
                    url: str = "http://127.0.0.1:11434", policy_id: str = "unrestricted",
                    installed: Optional[List[str]] = None, roles: Any = ROLES) -> Dict[str, Any]:
    from axoltek.swarm.ai_config import write_run_config
    return write_run_config(eng, {"ai": "local", "speed": speed, "scripts": scripts,
                                  "models": {r: (model if r in roles else "") for r in ROLES}},
                            by="test", policy_id=policy_id, installed=[model] if installed is None else installed,
                            eval_results=passed_eval(model), ollama_url=url)
