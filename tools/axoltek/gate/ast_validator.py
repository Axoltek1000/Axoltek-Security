# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Static AST Allowlist Validator for AI-Authored Discovery Scripts (Phase P4).

Design notes:
  - Validates candidate PowerShell scripts ahead of execution.
  - Rejects .NET type literals, member invocation on types, Add-Type,
    dot-sourcing, Invoke-Expression, dynamic invocation, and unauthorized writes.
  - Employs System.Management.Automation.Language.Parser via Test-ScriptAst.ps1,
    with fast regex pre-screening for high-performance failure rejection.
  - Wave 0: FAILS CLOSED. When PowerShell 7, the checker scripts or a readable verdict are not
    available the script is refused (rule AST-00-GATE-UNAVAILABLE / AST-00-GATE-ERROR). The regex
    pre-screen can only ADD rejections; it is never a fallback that lets a script through.
  - Wave 0: literal probe arguments (AST-11-PROBE-ARGS, see Test-ProbeScript.ps1): -ProbeType,
    -Target and -Port must be literals; the target may also be $AxoltekArgs.Target, loaded by the
    sandbox runner from a validated JSON argument file.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


@dataclass
class AstViolation:
    rule: str
    message: str
    line: int = 0
    column: int = 0
    text: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AstValidationResult:
    valid: bool
    violations: List[AstViolation] = field(default_factory=list)
    script_content: str = ""
    #: The literal Invoke-GuardedProbe calls read from the syntax tree (only when valid):
    #: ``[{"probeType": str, "port": int, "target": str}]``; ``target`` is the literal or
    #: ``"$AxoltekArgs.Target"``. Risk and the broker binding are derived from this, never from text.
    probes: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "violations": [v.to_dict() for v in self.violations],
            "violation_count": len(self.violations),
            "probes": list(self.probes),
        }


# Fast in-process static patterns for immediate rejection
FAST_DENY_PATTERNS: List[Tuple[str, str, re.Pattern]] = [
    (
        "AST-04-CODE-COMPILATION",
        "Add-Type compilation is forbidden.",
        re.compile(r"\bAdd-Type\b", re.IGNORECASE)
    ),
    (
        "AST-03-DYNAMIC-INVOKE",
        "Invoke-Expression or iex dynamic execution is forbidden.",
        re.compile(r"\b(Invoke-Expression|iex)\b", re.IGNORECASE)
    ),
    (
        "AST-01-DOTNET-TYPE",
        "Direct .NET type literal reference is forbidden.",
        re.compile(r"\[(System\.[a-zA-Z0-9_\.]+|Convert|Activator|AppDomain)\]", re.IGNORECASE)
    ),
    (
        "AST-06-RAW-NETWORKING",
        "Direct networking cmdlet is forbidden.",
        re.compile(r"\b(Invoke-WebRequest|Invoke-RestMethod|Test-NetConnection|Resolve-DnsName|Start-BitsTransfer|iwr|irm|tnc)\b", re.IGNORECASE)
    ),
    (
        "AST-07-PROCESS-EXEC",
        "Process execution cmdlet or binary call is forbidden.",
        re.compile(r"\b(Start-Process|Invoke-Item|cmd\.exe|powershell\.exe|pwsh\.exe|saps)\b", re.IGNORECASE)
    ),
    (
        "AST-08-DOT-SOURCE",
        "Dot-sourcing external scripts is forbidden.",
        re.compile(r"(?:^|\n|\;)\s*\.\s+[\'\"\$a-zA-Z0-9_\.\/\\]+", re.IGNORECASE)
    ),
    (
        "AST-05-CONTROL-FILE-ACCESS",
        "Direct reference to control file is forbidden.",
        re.compile(r"\b(scope\.json|approvals\.json|operator\.key|t2-policy\.json|policy-usage\.json|hitl-decisions\.jsonl|hitl-queue\.jsonl|cosign\.json|ai-decisions\.jsonl|ai-config\.json|presence\.json|routes\.json|coverage\.json|watch\.json|watch\.stop|watch-state\.json|watch-task\.json|watcher\.json|watch\.lock)\b", re.IGNORECASE)
    )
]


#: Scripts larger than this are refused without parsing (discovery scripts are a few lines).
MAX_SCRIPT_CHARS = 64 * 1024
#: Upper bound for one checker run.
GATE_TIMEOUT_SECONDS = 30.0


def _gate_violation(rule: str, message: str) -> AstViolation:
    return AstViolation(rule=rule, message=message)


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


class ScriptAstValidator:
    """Evaluates candidate discovery scripts against the static AST allowlist (fail closed)."""

    def __init__(
        self,
        validator_script_path: Optional[Union[str, Path]] = None,
        pwsh_path: Optional[str] = None,
        probe_rule_script_path: Optional[Union[str, Path]] = None,
        timeout: float = GATE_TIMEOUT_SECONDS,
    ):
        cur = Path(__file__).resolve()
        # cur is .../tools/axoltek/gate/ast_validator.py
        tools_dir = cur.parent.parent.parent
        if validator_script_path:
            self.validator_script = Path(validator_script_path)
        else:
            self.validator_script = tools_dir / "gate" / "Test-ScriptAst.ps1"
        self.probe_rule_script = (Path(probe_rule_script_path) if probe_rule_script_path
                                  else cur.parent / "Test-ProbeScript.ps1")
        self._pwsh_override = pwsh_path
        self.timeout = timeout

    def _find_pwsh(self) -> Optional[str]:
        if self._pwsh_override is not None:
            cand = self._pwsh_override
            if os.path.isabs(cand):
                return cand if os.path.isfile(cand) else None
            return shutil.which(cand)
        return shutil.which("pwsh")

    def fast_prescreen(self, script_content: str) -> List[AstViolation]:
        """Rapid regex check for known-bad signatures. It can only reject, never approve."""
        violations = []
        for rule, msg, pat in FAST_DENY_PATTERNS:
            for match in pat.finditer(script_content):
                line_no = script_content[:match.start()].count("\n") + 1
                violations.append(AstViolation(
                    rule=rule,
                    message=msg,
                    line=line_no,
                    text=match.group(0)
                ))
        return violations

    def _refuse(self, script_content: str, rule: str, message: str) -> AstValidationResult:
        return AstValidationResult(valid=False, violations=[_gate_violation(rule, message)],
                                   script_content=script_content)

    def validate(self, script_content: str, allowed_targets: Optional[List[str]] = None) -> AstValidationResult:
        """Parse and validate a candidate script with the PowerShell 7 AST checker. Fails closed.

        ``allowed_targets``: when given, every literal ``-Target`` must be one of these values (the
        values of the validated JSON argument file the runner will load).
        """
        if not isinstance(script_content, str) or not script_content.strip():
            return AstValidationResult(
                valid=False,
                violations=[AstViolation(rule="EMPTY_SCRIPT", message="Script content is empty.")],
                script_content=script_content if isinstance(script_content, str) else ""
            )
        if len(script_content) > MAX_SCRIPT_CHARS:
            return self._refuse(script_content, "SCRIPT_TOO_LARGE",
                                f"Script is longer than {MAX_SCRIPT_CHARS} characters.")

        # 1. Regex pre-screen: an extra, cheaper way to say NO. It never says yes on its own.
        fast_violations = self.fast_prescreen(script_content)
        if fast_violations:
            return AstValidationResult(valid=False, violations=fast_violations, script_content=script_content)

        # 2. The real checker must be available, or the script is refused.
        pwsh = self._find_pwsh()
        if not pwsh:
            return self._refuse(script_content, "AST-00-GATE-UNAVAILABLE",
                                "PowerShell 7 is not available to check the script, so it is refused.")
        if not self.validator_script.exists() or not self.probe_rule_script.exists():
            return self._refuse(script_content, "AST-00-GATE-UNAVAILABLE",
                                "The script checker files are missing, so the script is refused.")

        tmp_dir = None
        try:
            tmp_dir = tempfile.mkdtemp(prefix="axoltek-astgate-")
            tmp_script = Path(tmp_dir) / "candidate.ps1"
            tmp_script.write_text(script_content, encoding="utf-8")
            cmd = [
                pwsh,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy", "Bypass",
                "-File", str(self.probe_rule_script),
                "-ScriptPath", str(tmp_script),
                "-BaseValidator", str(self.validator_script),
            ]
            if allowed_targets is not None:
                cmd += ["-AllowedTargetsJson", json.dumps([str(t) for t in allowed_targets])]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True, encoding="utf-8", errors="replace",
                timeout=self.timeout,
                check=False
            )
        except subprocess.TimeoutExpired:
            return self._refuse(script_content, "AST-00-GATE-ERROR",
                                "The script check took too long, so the script is refused.")
        except Exception as exc:
            return self._refuse(script_content, "AST-00-GATE-UNAVAILABLE",
                                f"The script checker could not run ({type(exc).__name__}), so the script is refused.")
        finally:
            if tmp_dir:
                shutil.rmtree(tmp_dir, ignore_errors=True)

        data = None
        for line in reversed((proc.stdout or "").strip().splitlines()):
            line = line.strip()
            if line.startswith("{"):
                try:
                    data = json.loads(line)
                except ValueError:
                    data = None
                break
        if (not isinstance(data, dict) or not isinstance(data.get("valid"), bool)
                or not isinstance(data.get("violations", []), list)):
            return self._refuse(script_content, "AST-00-GATE-ERROR",
                                "The script checker gave no readable verdict, so the script is refused.")

        violations = []
        for v in data.get("violations", []) or []:
            if not isinstance(v, dict):
                continue
            violations.append(AstViolation(
                rule=str(v.get("rule", "UNKNOWN")),
                message=str(v.get("message", "")),
                line=_as_int(v.get("line", 0)),
                column=_as_int(v.get("column", 0)),
                text=str(v.get("text", "") or "")
            ))
        valid = data["valid"] is True and not violations
        if not valid and not violations:
            violations.append(_gate_violation("AST-00-GATE-ERROR", "The script checker refused the script."))
        probes: List[Dict[str, Any]] = []
        if valid:
            raw_probes = data.get("probes", [])
            if isinstance(raw_probes, dict):   # ConvertTo-Json unwraps a one-element array
                raw_probes = [raw_probes]
            if not isinstance(raw_probes, list):
                return self._refuse(script_content, "AST-00-GATE-ERROR",
                                    "The script checker gave no readable probe list, so the script is refused.")
            for pr in raw_probes:
                if (not isinstance(pr, dict) or not isinstance(pr.get("probeType"), str)
                        or isinstance(pr.get("port"), bool) or not isinstance(pr.get("port"), int)
                        or not isinstance(pr.get("target"), str)):
                    return self._refuse(script_content, "AST-00-GATE-ERROR",
                                        "The script checker gave an unreadable probe entry, so the script is refused.")
                probes.append({"probeType": pr["probeType"], "port": pr["port"], "target": pr["target"]})
        return AstValidationResult(valid=valid, violations=violations, script_content=script_content,
                                   probes=probes)
