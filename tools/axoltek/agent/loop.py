# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Adaptive Agentic Discovery Loop & Cryptographic Decision Logger (Phase P3, Wave 0 safety fixes).

Design notes:
  - Iterative Observe -> Hypothesise -> Propose -> Gate -> Execute loop.
  - Append-only hash-chained decision audit log: engagement/ai-decisions.jsonl
    (checked by axoltek.agent.audit_chain.verify_chain).
  - Bounded by resource budget controllers and the loopback Guard Broker.

Wave 0 (docs/DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md section 14):
  - Reads the real inventory shape written by ConvertTo-Findings (``ports`` / ``services``; the older
    ``openPorts`` is still accepted).
  - Every decision record names who produced it (``producer``: ``deterministic``, ``template`` or
    ``model:<name>@<digest>``) and what a person did (``human_action``: ``AUTO_TIER1``,
    ``AUTO_POLICY:<policy sha>``, ``APPROVED_BY:[names]``, ``REJECTED``, ``SKIPPED``, ``EXPIRED`` or
    ``NONE``). Nothing is ever recorded as approved by a person unless a named person approved it.
  - Tier-2 policy use is counted persistently (gate/policy_usage.py), never assumed to be 0.
  - The broker server is always stopped again (finally) when the loop started it.
  - An exhausted budget stops the cycle cleanly with an audit record.
  - Token use is the provider-reported count; the deterministic path uses no tokens.
  - Sandbox output is saved as evidence; when it trips the prompt-injection check an F-INJECTION
    finding record is saved and the target is quarantined (later proposals for it need a person).
  - The AgentLoop is still NOT wired into runs (Wave 1).
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Union

from axoltek.agent.defense import create_injection_finding, scan_prompt_injection_canary
from axoltek.gate.ast_validator import ScriptAstValidator
from axoltek.gate.policy_gate import PROBE_RISK_MAP, PolicyGate
from axoltek.gate.policy_usage import PolicyUsageStore
from axoltek.gate.runner import ScriptExecutionResult, ScriptSandboxRunner
from axoltek.guard.broker import ActionProposal, BrokerVerdict, EvaluationResult, GuardBroker, RiskClass
from axoltek.guard.lock import FileLock
from axoltek.router.budgets import BudgetController, BudgetExhaustedError
from axoltek.router.roles import ModelRole, RoleRouter
from axoltek.trust.keys import canonical_json
from axoltek.trust.policy import Tier2Policy


# --- Honest labels ------------------------------------------------------------------------------

class Producer:
    """Who produced the content of a decision record."""
    DETERMINISTIC = "deterministic"   # fixed code rules (no model)
    TEMPLATE = "template"             # a fixed script template filled with validated values
    MODEL_PREFIX = "model:"           # model:<name>@<digest>, see axoltek.llm.providers.model_producer_label


class HumanAction:
    """What a person did about a decision. Never claims a human approval that did not happen."""
    NONE = "NONE"                     # no person involved, nothing auto-run (refused, or waiting)
    AUTO_TIER1 = "AUTO_TIER1"         # Tier 0/1 action the guard allows without a person
    AUTO_POLICY_PREFIX = "AUTO_POLICY:"
    APPROVED_BY_PREFIX = "APPROVED_BY:"
    REJECTED = "REJECTED"
    SKIPPED = "SKIPPED"
    EXPIRED = "EXPIRED"

    FIXED = frozenset({NONE, AUTO_TIER1, REJECTED, SKIPPED, EXPIRED})

    @staticmethod
    def auto_policy(policy_sha: str) -> str:
        sha = str(policy_sha or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError("AUTO_POLICY needs the signed policy's SHA-256")
        return HumanAction.AUTO_POLICY_PREFIX + sha

    @staticmethod
    def approved_by(names: Iterable[str]) -> str:
        """``APPROVED_BY:["Name One","Name Two"]``. Refuses an empty list or blank names."""
        cleaned: List[str] = []
        for n in names or []:
            s = " ".join(str(n or "").split())
            if not s:
                raise ValueError("an approver name is blank")
            if s.casefold() not in {c.casefold() for c in cleaned}:
                cleaned.append(s)
        if not cleaned:
            raise ValueError("APPROVED_BY needs at least one named person")
        return HumanAction.APPROVED_BY_PREFIX + json.dumps(cleaned, ensure_ascii=False)

    @staticmethod
    def is_valid(value: Any) -> bool:
        v = str(value or "")
        if v in HumanAction.FIXED:
            return True
        if v.startswith(HumanAction.AUTO_POLICY_PREFIX):
            return bool(re.fullmatch(r"[0-9a-f]{64}", v[len(HumanAction.AUTO_POLICY_PREFIX):]))
        if v.startswith(HumanAction.APPROVED_BY_PREFIX):
            try:
                names = json.loads(v[len(HumanAction.APPROVED_BY_PREFIX):])
            except ValueError:
                return False
            return (isinstance(names, list) and len(names) >= 1
                    and all(isinstance(n, str) and n.strip() for n in names))
        return False


# --- Decision log -------------------------------------------------------------------------------

@dataclass
class AIDecisionRecord:
    id: str
    timestamp: str
    model: str
    role: str
    prompt_sha256: str
    input_refs: List[str]
    proposal: Optional[Dict[str, Any]]
    gate_verdict: str
    human_action: str = HumanAction.NONE
    prev_entry_sha256: str = ""
    producer: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


#: Characters str.splitlines() treats as line breaks that json.dumps(ensure_ascii=False) leaves raw.
#: Escaping them keeps one record == one line for the writer and for audit_chain.verify_chain.
_LINE_BREAK_ESCAPES = {"\u0085": "\\u0085", " ": "\\u2028", " ": "\\u2029"}


def _one_line_json(obj: Dict[str, Any]) -> str:
    line = json.dumps(obj, ensure_ascii=False)
    for ch, esc in _LINE_BREAK_ESCAPES.items():
        if ch in line:
            line = line.replace(ch, esc)
    return line


def append_ai_decision(
    engagement_dir: Union[str, Path],
    record: AIDecisionRecord
) -> Path:
    """Append a decision record to ai-decisions.jsonl with SHA-256 hash chaining.

    Chain rule (verified by axoltek.agent.audit_chain.verify_chain): ``prev_entry_sha256`` is the
    SHA-256 of the UTF-8 bytes of the previous stripped, non-blank line ("" for the first entry).
    """
    eng = Path(engagement_dir)
    dec_file = eng / "ai-decisions.jsonl"
    lock_file = eng / "ai-decisions.jsonl.lock"

    from axoltek.agent.audit_anchor import AnchorTampered, anchored_position, record_decisions_head

    with FileLock(lock_file, timeout=5.0):
        prev_hash = ""
        lines: List[str] = []
        if dec_file.exists():
            lines = [ln.strip() for ln in dec_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if lines:
                prev_hash = hashlib.sha256(lines[-1].encode("utf-8")).hexdigest()

        # Move the out-of-folder anchor forward only while the log still matches it: a log that was
        # cut back or edited must stay visibly "changed", never be silently re-anchored.
        consistent = True
        try:
            pos = anchored_position(eng, "decisions", dec_file.name)
            if pos and pos["entries"] > 0:
                n = pos["entries"]
                consistent = (len(lines) >= n and
                              hashlib.sha256(lines[n - 1].encode("utf-8")).hexdigest() == pos["head"])
        except AnchorTampered:
            consistent = False

        record.prev_entry_sha256 = prev_hash
        line = _one_line_json(record.to_dict())

        with open(dec_file, "a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()

        if consistent:
            record_decisions_head(eng, len(lines) + 1, hashlib.sha256(line.encode("utf-8")).hexdigest())

    return dec_file


# --- Inventory reading --------------------------------------------------------------------------

_SERVICE_PORT_RE = re.compile(r"^\s*(\d{1,5})\s*/")


def _as_port(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        p = value
    elif isinstance(value, str) and value.strip().isdigit():
        p = int(value.strip())
    elif isinstance(value, dict):
        return _as_port(value.get("port"))
    else:
        return None
    return p if 1 <= p <= 65535 else None


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]  # PowerShell's ConvertTo-Json unwraps one-element arrays


def normalize_inventory(raw: Any) -> List[Dict[str, Any]]:
    """Normalise an inventory document into ``[{"ip", "hostname", "ports": [int], "services": [str]}]``.

    Accepts the ConvertTo-Findings shape (a list of hosts with ``ports`` and ``services`` such as
    ``"80/http (Apache httpd 2.4.57)"``), a ``{"hosts": [...]}`` wrapper, and the legacy ``openPorts``.
    Ports named only in ``services`` are picked up too. Bad entries are skipped.
    """
    if isinstance(raw, dict):
        raw = raw.get("hosts", [])
    out: List[Dict[str, Any]] = []
    for host in _as_list(raw):
        if not isinstance(host, dict):
            continue
        ip = host.get("ip") or host.get("target")
        if not isinstance(ip, str) or not ip.strip():
            continue
        ports: List[int] = []
        for key in ("ports", "openPorts"):
            for v in _as_list(host.get(key)):
                p = _as_port(v)
                if p is not None and p not in ports:
                    ports.append(p)
        services = [s for s in _as_list(host.get("services")) if isinstance(s, str)]
        for svc in services:
            m = _SERVICE_PORT_RE.match(svc)
            if m:
                p = _as_port(m.group(1))
                if p is not None and p not in ports:
                    ports.append(p)
        out.append({
            "ip": ip.strip(),
            "hostname": host.get("hostname") if isinstance(host.get("hostname"), str) else "",
            "ports": sorted(ports),
            "services": services,
        })
    return out


def _safe_id(text: str, limit: int = 80) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", str(text or ""))[:limit] or "x"


_WEB_PORTS = (80, 8080, 8000, 443, 8443)
_MAX_SAVED_STDOUT = 1024 * 1024
_MAX_SAVED_STDERR = 64 * 1024


class AgentLoop:
    """Agent observing evidence, formulating hypotheses, and submitting proposals to the gates."""

    def __init__(
        self,
        engagement_dir: Union[str, Path],
        broker: GuardBroker,
        router: RoleRouter,
        budgets: Optional[BudgetController] = None,
        policy: Optional[Tier2Policy] = None,
        ast_validator: Optional[ScriptAstValidator] = None,
        policy_gate: Optional[PolicyGate] = None,
        sandbox_runner: Optional[ScriptSandboxRunner] = None,
        usage_store: Optional[PolicyUsageStore] = None,
        attended_check: Optional[Callable[[], bool]] = None,
        queue_hitl: bool = False,
        tier2_check: Optional[Callable[[], bool]] = None,
        os_sandbox: Optional[Dict[str, Any]] = None,
    ):
        self.engagement_dir = Path(engagement_dir)
        #: Wave 3 (owner decisions 4 and 5, defence in depth): a signed Tier-2 policy may approve an R2 step
        #: only while this returns True (attended run AND the owner present right now). None, False or an
        #: exception: the policy is not used (and not counted); the step needs a person. Every caller that
        #: hands this loop a policy must therefore also say how presence is checked.
        self.tier2_check = tier2_check
        #: Wave 3 (opt-in): R2/R3 proposals that need a person go into the "Needs your OK" queue
        #: (swarm/hitl_queue.py, ``source: agent-loop``) and run only through the swarm consumer after a person
        #: approved them with a signed ticket. Off: NEEDS_HITL results are only logged, exactly as before.
        self.queue_hitl = bool(queue_hitl)
        self.queued_hitl: List[Dict[str, Any]] = []
        #: Wave 2 (owner decision 4): returns True only while the run is attended (started by a person in the
        #: GUI) on Normal/Fast AND the owner is at the app. None / False / an exception: a model-written
        #: script never auto-runs (NEEDS_HITL), exactly as before.
        self.attended_check = attended_check
        #: The last script run (result, evidence path) for the caller that dispatched it (swarm Scout).
        self.last_script_run: Optional[ScriptExecutionResult] = None
        self.last_script_evidence: Optional[str] = None
        #: The probe answers the broker itself served during the last script run (code-made, trusted).
        self.last_script_probes: List[Dict[str, Any]] = []
        self.broker = broker
        self.router = router
        self.budgets = budgets or BudgetController()
        self.usage_store = usage_store or PolicyUsageStore(self.engagement_dir)
        self.policy = policy
        self.ast_validator = ast_validator or ScriptAstValidator()
        self._policy_gate: Optional[PolicyGate] = None
        self._gate_auto = True
        if policy_gate is not None:
            self.policy_gate = policy_gate
        # Wave 5 (contract 3.7 / 8.1): the OS sandbox backends whose check passed on this computer are applied to
        # every AI-written script launch (job object, low-integrity token, own work folder). None = none.
        self.sandbox_runner = sandbox_runner or ScriptSandboxRunner(engagement_dir=engagement_dir,
                                                                    os_sandbox=os_sandbox or None)
        self.cycle_count = 0
        self.stop_reason: Optional[str] = None
        #: Targets whose evidence ever tripped the prompt-injection check in this engagement (loaded from
        #: the saved F-INJECTION records and QUARANTINED_INJECTION decisions): nothing about them auto-runs.
        self.quarantined_targets: Set[str] = set()
        #: True when the saved quarantine records could not be read: then NOTHING auto-runs (fail closed).
        self.quarantine_unreadable = False
        self.injection_findings: List[str] = []
        self._load_quarantine()

    # The policy gate follows the loop's policy (tests and callers swap ``loop.policy``).
    @property
    def policy_gate(self) -> PolicyGate:
        if self._policy_gate is None:
            self._policy_gate = PolicyGate(broker=self.broker, policy=self.policy, usage_store=self.usage_store,
                                           present_check=self._tier2_present_now)
            self._gate_auto = True
        if self._gate_auto:
            self._policy_gate.policy = self.policy  # an auto-created gate always uses the loop's policy
        return self._policy_gate

    @policy_gate.setter
    def policy_gate(self, gate: PolicyGate) -> None:
        if getattr(gate, "usage_store", None) is not None and gate.usage_store.engagement_dir.resolve() \
                != self.engagement_dir.resolve():
            gate.usage_store = self.usage_store
        # A supplied gate never gets a weaker presence rule than the loop's own: the loop's check always
        # applies, and a check the gate already had must say yes as well.
        own = getattr(gate, "present_check", None)
        if hasattr(gate, "present_check"):
            gate.present_check = (self._tier2_present_now if own is None
                                  else (lambda: self._tier2_present_now() and own() is True))
        self._policy_gate = gate

    def _tier2_present_now(self) -> bool:
        """True only while the caller's ``tier2_check`` says the run is attended and the owner is present."""
        check = self.tier2_check
        if check is None:
            return False
        try:
            return check() is True
        except Exception:
            return False
        self._gate_auto = False

    # -- labels ----------------------------------------------------------------------------------
    def configured_model_label(self, role: ModelRole) -> str:
        """``provider:model`` the router assigns to ``role`` (get_model returns (provider, model))."""
        try:
            provider, model_name = self.router.get_model(role)
        except Exception:
            return "none"
        from axoltek.llm.providers import is_test_only_provider
        if is_test_only_provider(provider):
            return "none"
        return f"{provider}:{model_name}"

    @staticmethod
    def _model_field(producer: str) -> str:
        """The record's ``model`` names a model only when one produced the content."""
        if producer.startswith(Producer.MODEL_PREFIX):
            return producer[len(Producer.MODEL_PREFIX):]
        return "none"

    def record_llm_usage(self, response: Any, elapsed_seconds: Optional[float] = None) -> Dict[str, Any]:
        """Charge a model call to the budget with the provider-reported token count.

        Returns ``{"tokens": int, "measured": bool, "producer": "model:<name>@<digest>"}``. When the
        provider did not report counts the length estimate is charged and ``measured`` is False.
        Raises BudgetExhaustedError like any other budget charge.
        """
        from axoltek.llm.providers import model_producer_label, response_token_usage
        tokens, measured = response_token_usage(response)
        info = {"tokens": tokens, "measured": measured, "producer": model_producer_label(response)}
        self.budgets.record_usage(tokens=tokens, elapsed_seconds=elapsed_seconds)
        return info

    # -- observe / hypothesise -------------------------------------------------------------------
    def observe(self) -> Dict[str, Any]:
        """Aggregate current engagement state and evidence."""
        assets_dir = self.engagement_dir / "assets"
        inv_path = assets_dir / "inventory.json"
        inventory: List[Dict[str, Any]] = []
        if inv_path.exists():
            try:
                inventory = normalize_inventory(json.loads(inv_path.read_text(encoding="utf-8-sig")))
            except Exception:
                inventory = []

        findings_dir = self.engagement_dir / "findings"
        finding_ids = []
        if findings_dir.exists():
            finding_ids = [p.name for p in findings_dir.glob("*.md")]

        return {
            "inventory": inventory,
            "finding_ids": finding_ids,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

    @staticmethod
    def _probe_type_for_port(port: int) -> str:
        return "HTTP-GET" if port in _WEB_PORTS else "Banner"

    def generate_discovery_script(self, target: str, port: int, hypothesis_id: str) -> str:
        """Fill the fixed discovery-script template.

        The target is NOT written into the script: the script reads ``$AxoltekArgs.Target``, which the
        sandbox runner loads from a validated JSON argument file. Only the validated port number, a
        probe type from a fixed list and a sanitised artifact name are written into the text.
        """
        p = _as_port(port)
        if p is None:
            raise ValueError("port must be a whole number from 1 to 65535")
        ptype = self._probe_type_for_port(p)
        artifact_name = f"scr-{_safe_id(hypothesis_id)}"
        return (
            "# Discovery probe (fixed template). The target comes from the validated argument file.\n"
            f"$probe = Invoke-GuardedProbe -Target $AxoltekArgs.Target -Port {p} -ProbeType '{ptype}'\n"
            "if ($probe.ok) {\n"
            "  $evidence = @{\n"
            "    target = $AxoltekArgs.Target\n"
            f"    port = {p}\n"
            f"    probe_type = '{ptype}'\n"
            "    status = $probe.status\n"
            "    banner = $probe.banner\n"
            "    latency_ms = $probe.latency_ms\n"
            "  } | ConvertTo-Json -Compress\n"
            f"  Write-ScriptEvidence -ArtifactName '{artifact_name}' -Content $evidence -Format 'json'\n"
            "}\n"
        )

    def formulate_hypotheses(self, state: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Formulate security gap hypotheses from discovered open ports (fixed rules, no model)."""
        hypotheses = []
        inventory = normalize_inventory(state.get("inventory", []))

        for host in inventory:
            ip = host["ip"]
            ports = host["ports"]
            sid = _safe_id(ip)

            if 445 in ports:
                hypotheses.append({
                    "id": f"HYP-SMB-{sid}",
                    "target": ip,
                    "kind": "catalog",
                    "producer": Producer.DETERMINISTIC,
                    "tool": "Invoke-SafeScan.ps1",
                    "args": {"Port": 445, "ScanType": "SMB-Signing"},
                    "risk_class": RiskClass.R1,
                    "tier": 1,
                    "rationale": f"Port 445 open on {ip}; verify SMB signing enforcement.",
                    "expected_evidence": f"evidence/smb-signing-{sid}.txt"
                })

            if 443 in ports:
                hypotheses.append({
                    "id": f"HYP-TLS-{sid}",
                    "target": ip,
                    "kind": "catalog",
                    "producer": Producer.DETERMINISTIC,
                    "tool": "Invoke-SafeScan.ps1",
                    "args": {"Port": 443, "ScanType": "TLS-Audit"},
                    "risk_class": RiskClass.R1,
                    "tier": 1,
                    "rationale": f"Port 443 open on {ip}; audit TLS cipher suites and certificates.",
                    "expected_evidence": f"evidence/tls-audit-{sid}.txt"
                })

            if 389 in ports or 88 in ports:
                hypotheses.append({
                    "id": f"HYP-AUTH-{sid}",
                    "target": ip,
                    "kind": "catalog",
                    "producer": Producer.DETERMINISTIC,
                    "tool": "Invoke-Tier2And3Validation.ps1",
                    "args": {"Task": "T2-CRED-AUDIT-01"},
                    "risk_class": RiskClass.R2,
                    "tier": 2,
                    "action_class": "smb-enumeration",
                    "rationale": f"Authentication infrastructure on {ip}; audit credential policies.",
                    "expected_evidence": f"evidence/cred-audit-{sid}.txt"
                })

            for cp in [p for p in ports if p not in (445, 443, 389, 88)]:
                hyp_id = f"HYP-SCR-{sid}-{cp}"
                ptype = self._probe_type_for_port(cp)
                rc, _ac = PROBE_RISK_MAP.get(ptype.upper(), (RiskClass.R2, "active-probe"))
                hypotheses.append({
                    "id": hyp_id,
                    "target": ip,
                    "kind": "script",
                    "producer": Producer.TEMPLATE,
                    "port": cp,
                    "tool": "pwsh",
                    "args": {"Port": cp},
                    "script_content": self.generate_discovery_script(ip, cp, hyp_id),
                    # Labels only: the policy gate re-derives the risk from the script itself.
                    "risk_class": rc,
                    "tier": 2 if rc == RiskClass.R2 else 1,
                    "rationale": f"Port {cp} open on {ip}; run a guarded {ptype} discovery probe.",
                    "expected_evidence": f"evidence/scripts/scr-{_safe_id(hyp_id)}.json"
                })

        return hypotheses

    # -- helpers ---------------------------------------------------------------------------------
    def _human_action_for(self, verdict: BrokerVerdict, policy_usage: Optional[Dict[str, Any]]) -> str:
        if verdict != BrokerVerdict.APPROVED:
            return HumanAction.NONE
        if policy_usage and policy_usage.get("policy_sha"):
            return HumanAction.auto_policy(policy_usage["policy_sha"])
        return HumanAction.AUTO_TIER1

    def _load_quarantine(self) -> None:
        """Rebuild the quarantine from what earlier runs saved (fail closed when it cannot be read)."""
        from axoltek.agent.audit_chain import iter_entries_reversed
        fdir = self.engagement_dir / "swarm" / "findings"
        try:
            files = sorted(fdir.glob("F-INJECTION-*.json")) if fdir.exists() else []
        except OSError:
            self.quarantine_unreadable = True
            files = []
        for f in files:
            try:
                doc = json.loads(f.read_text(encoding="utf-8"))
                tgt = doc.get("target") if isinstance(doc, dict) else None
                if not isinstance(tgt, str) or not tgt.strip():
                    raise ValueError("no target")
                self.quarantined_targets.add(tgt.strip())
            except Exception:
                self.quarantine_unreadable = True
        for rec in iter_entries_reversed(self.engagement_dir / "ai-decisions.jsonl"):
            if rec.get("gate_verdict") == "QUARANTINED_INJECTION":
                prop = rec.get("proposal")
                tgt = prop.get("quarantined_target") if isinstance(prop, dict) else None
                if isinstance(tgt, str) and tgt.strip():
                    self.quarantined_targets.add(tgt.strip())
                else:
                    self.quarantine_unreadable = True

    def is_quarantined(self, target: str) -> bool:
        return self.quarantine_unreadable or str(target or "").strip() in self.quarantined_targets

    def _quarantine_check(self, target: str, verdict: BrokerVerdict, reason: str):
        """A target whose evidence tripped the injection check never gets an automatic approval."""
        if verdict == BrokerVerdict.APPROVED and self.is_quarantined(target):
            return (BrokerVerdict.NEEDS_HITL,
                    "Evidence from this device contained text that tried to instruct the AI; "
                    "a person must decide (" + reason + ")")
        return verdict, reason

    @staticmethod
    def _is_fixed_producer(producer: str) -> bool:
        """Only fixed code rules and fixed templates count as not model-written; anything else
        (``model:...``, unknown or empty labels) is treated as model-written."""
        return producer in (Producer.DETERMINISTIC, Producer.TEMPLATE)

    def _attended_now(self) -> bool:
        check = self.attended_check
        if check is None:
            return False
        try:
            return check() is True
        except Exception:
            return False

    def _model_script_check(self, producer: str, verdict: BrokerVerdict, reason: str,
                            risk_class: Any = None, policy_usage: Any = None):
        """Owner decision 4 (2026-12-05): a model-written script runs on its own ONLY when it is AST-valid,
        read-only (R0/R1, no Tier-2 policy allowance involved) and the run is attended with the owner present
        (``attended_check``). Anything else, including a missing or failing check: a person must decide."""
        if verdict == BrokerVerdict.APPROVED and not self._is_fixed_producer(producer):
            low_risk = getattr(risk_class, "value", risk_class) in ("R0", "R1") and not policy_usage
            if low_risk and self._attended_now():
                return verdict, reason + " (AI-written script; owner present, attended run)"
            return (BrokerVerdict.NEEDS_HITL,
                    "This script was written by an AI model; a person must decide (" + reason + ")")
        return verdict, reason

    def _write_record(self, **kw: Any) -> None:
        kw.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
        append_ai_decision(self.engagement_dir, AIDecisionRecord(**kw))

    @staticmethod
    def _probe_binding(probes: List[Dict[str, Any]], hyp_target: str, target_ip: str) -> Set[tuple]:
        """The exact (target, port, probe type) set the gate approved; the broker refuses anything else."""
        targets_for_args = {t for t in (hyp_target, target_ip) if t}
        out: Set[tuple] = set()
        for pr in probes or []:
            ptype = str(pr.get("probeType") or "").upper()
            port = pr.get("port")
            tgt = str(pr.get("target") or "")
            names = targets_for_args if tgt == "$AxoltekArgs.Target" else {tgt}
            for name in names:
                out.add((name, int(port), ptype))
        return out

    def _run_sandboxed(self, hyp: Dict[str, Any], script_content: str, target_ip: str,
                       port: Optional[int], probes: Optional[List[Dict[str, Any]]] = None) -> ScriptExecutionResult:
        """Execute an approved script; the broker server is always stopped again if we started it.

        While the script runs, the broker is bound to exactly the probes the AST gate read from the
        script (target, port and probe type): a script cannot reach anything else through it.
        """
        started_here = getattr(self.broker, "_server", None) is None
        self.broker.probe_binding = self._probe_binding(probes or [], str(hyp.get("target") or ""), target_ip)
        probe_log: List[Dict[str, Any]] = []
        self.broker.probe_log = probe_log           # the code-made probe answers served during this run
        self.last_script_probes = probe_log
        try:
            broker_port = self.broker.start_server()
            args: Dict[str, Any] = {"Target": target_ip}
            if port is not None:
                args["Port"] = port
            return self.sandbox_runner.execute_script(
                script_content=script_content,
                broker_port=broker_port,
                broker_token=self.broker.token,
                script_args=args,
            )
        finally:
            self.broker.probe_binding = set()   # nothing is allowed between runs
            self.broker.probe_log = None
            if started_here:
                try:
                    self.broker.stop_server()
                except Exception:
                    pass

    def _persist_sandbox_output(self, hyp: Dict[str, Any], target: str,
                                run_res: ScriptExecutionResult) -> Optional[str]:
        """Save the script's output as evidence (anchored in the evidence manifest). Returns rel path."""
        from axoltek.guard.evidence import write_anchored
        stdout = run_res.stdout or ""
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        rel = f"evidence/scripts/sandbox-{_safe_id(hyp.get('id', 'script'))}-{stamp}-{secrets.token_hex(3)}.json"
        doc = {
            "schema": "axoltek.sandbox-output/1",
            "hypothesis_id": hyp.get("id"),
            "target": target,
            "exit_code": run_res.exit_code,
            "success": run_res.success,
            "elapsed_seconds": run_res.elapsed_seconds,
            "error": run_res.error,
            "injection_detected": run_res.injection_detected,
            "stdout_sha256": hashlib.sha256(stdout.encode("utf-8", "replace")).hexdigest(),
            "stdout_truncated": len(stdout) > _MAX_SAVED_STDOUT,
            "stdout": stdout[:_MAX_SAVED_STDOUT],
            "stderr": (run_res.stderr or "")[:_MAX_SAVED_STDERR],
        }
        try:
            write_anchored(self.engagement_dir, rel, json.dumps(doc, ensure_ascii=False, indent=2).encode("utf-8"),
                           kind="sandbox-output")
            return rel
        except Exception:
            return None

    def _raise_injection_finding(self, hyp: Dict[str, Any], target: str, run_res: ScriptExecutionResult,
                                 evidence_rel: Optional[str]) -> Optional[str]:
        """Save an F-INJECTION finding record, quarantine the target and log the decision."""
        from axoltek.guard.evidence import write_anchored
        finding = dict(run_res.injection_finding or create_injection_finding(
            scan_prompt_injection_canary(run_res.stdout or ""), target=target))
        finding.update({
            "target": target,
            "hypothesis_id": hyp.get("id"),
            "source_evidence": evidence_rel,
            "quarantined": True,
            "detected_at": datetime.now(timezone.utc).isoformat(),
        })
        self.quarantined_targets.add(target)
        rel = f"swarm/findings/F-INJECTION-{_safe_id(hyp.get('id', 'script'))}-{secrets.token_hex(4)}.json"
        saved: Optional[str] = None
        try:
            write_anchored(self.engagement_dir, rel,
                           json.dumps(finding, ensure_ascii=False, indent=2).encode("utf-8"), kind="f-injection")
            saved = rel
            self.injection_findings.append(rel)
        except Exception:
            saved = None
        self._write_record(
            id=f"DEC-INJ-{self.cycle_count:04d}-{secrets.token_hex(4)}",
            model="none",
            role="guard",
            prompt_sha256="",
            input_refs=[f"target:{target}"] + ([f"evidence:{evidence_rel}"] if evidence_rel else []),
            proposal={"id": hyp.get("id"), "finding_id": finding.get("id", "F-INJECTION-PROBE"),
                      "finding_file": saved, "quarantined_target": target},
            gate_verdict="QUARANTINED_INJECTION",
            human_action=HumanAction.NONE,
            producer=Producer.DETERMINISTIC,
        )
        return saved

    # -- gate ------------------------------------------------------------------------------------
    def evaluate_and_log(self, hyp: Dict[str, Any]) -> EvaluationResult:
        """Create a proposal from a hypothesis, evaluate it through the gates, and log the decision.

        Raises BudgetExhaustedError when the budget is already used up (run_cycle stops cleanly).
        """
        self.budgets.check_limits()
        t0 = time.time()
        try:
            if hyp.get("kind") == "script":
                return self._evaluate_script(hyp)
            return self._evaluate_catalog(hyp)
        finally:
            # The deterministic path uses no model tokens; only wall-clock time is charged.
            try:
                self.budgets.record_usage(tokens=0, elapsed_seconds=time.time() - t0)
            except BudgetExhaustedError:
                pass  # the next evaluate_and_log / run_cycle check stops the loop

    def _evaluate_script(self, hyp: Dict[str, Any]) -> EvaluationResult:
        target = str(hyp["target"])
        port = _as_port(hyp.get("port"))
        if hyp.get("script_content"):
            # A supplied script with no producer label is treated as model-written (fails closed).
            producer = str(hyp.get("producer") or "unlabelled")
            script_content = hyp["script_content"]
        else:
            producer = Producer.TEMPLATE      # the fixed template below, whatever the label claimed
            script_content = self.generate_discovery_script(target, port or 80, hyp["id"])
        script_sha = hashlib.sha256(script_content.encode("utf-8")).hexdigest()

        # 1. Static AST allowlist (fails closed). Literal targets must be the hypothesis target.
        ast_res = self.ast_validator.validate(script_content, allowed_targets=[target])
        if not ast_res.valid:
            v_msg = ast_res.violations[0].message if ast_res.violations else "AST violation"
            v_rule = ast_res.violations[0].rule if ast_res.violations else "AST_VIOLATION"
            self._write_record(
                id=f"DEC-AST-{self.cycle_count:04d}-{secrets.token_hex(4)}",
                model=self._model_field(producer),
                role="scripter",
                prompt_sha256=script_sha,
                input_refs=[f"target:{target}"],
                proposal={"id": hyp["id"], "kind": "script", "target": target, "script": script_content},
                gate_verdict=f"REJECTED_{v_rule}",
                human_action=HumanAction.NONE,
                producer=producer,
            )
            return EvaluationResult(
                proposal_id=hyp["id"],
                verdict=BrokerVerdict.REJECTED_POLICY,
                reason=f"Script failed AST allowlist: [{v_rule}] {v_msg}"
            )

        # The real AST gate always lists the probes of a valid script; a checker that gives no list for
        # a script that mentions the probe falls back to the conservative text reading.
        ast_probes: Optional[List[Dict[str, Any]]] = list(getattr(ast_res, "probes", None) or [])
        if not ast_probes and "guardedprobe" in script_content.lower():
            ast_probes = None

        # 2. Policy gate (risk derived from the AST probe list, never from raw text; Tier-2 policy use
        #    counted persistently). A quarantined target never uses up a policy allowance.
        gate_dec = self.policy_gate.evaluate_script(
            script_content=script_content,
            target=target,
            proposal_id=f"PROP-SCR-{hyp['id']}",
            probes=ast_probes,
            consume_policy=(not self.is_quarantined(target)) and self._is_fixed_producer(producer),
        )
        verdict, reason = self._quarantine_check(target, gate_dec.verdict, gate_dec.reason)
        verdict, reason = self._model_script_check(producer, verdict, reason, gate_dec.risk_class,
                                                   gate_dec.policy_usage)

        proposal_doc: Dict[str, Any] = {
            "id": hyp["id"],
            "kind": "script",
            "target": target,
            "risk_class": gate_dec.risk_class.value,
            "script": script_content,
        }
        if gate_dec.policy_usage and verdict == BrokerVerdict.APPROVED:
            proposal_doc["policy_usage"] = gate_dec.policy_usage
        self._write_record(
            id=f"DEC-SCR-{self.cycle_count:04d}-{secrets.token_hex(4)}",
            model=self._model_field(producer),
            role="scripter",
            prompt_sha256=script_sha,
            input_refs=[f"target:{target}"],
            proposal=proposal_doc,
            gate_verdict=verdict.value,
            human_action=self._human_action_for(verdict, proposal_doc.get("policy_usage")),
            producer=producer,
        )

        # 3. Approved -> run in the sandbox with the target passed through the argument file.
        self.last_script_run = None
        self.last_script_evidence = None
        self.last_script_probes = []
        if verdict == BrokerVerdict.APPROVED:
            run_res = self._run_sandboxed(hyp, script_content, gate_dec.target_ip or target, port,
                                          probes=ast_probes)
            evidence_rel = self._persist_sandbox_output(hyp, target, run_res)
            self.last_script_run = run_res
            self.last_script_evidence = evidence_rel
            if run_res.injection_detected:
                self._raise_injection_finding(hyp, target, run_res, evidence_rel)
                reason += " [WARNING: the output tried to instruct the AI; saved as F-INJECTION and quarantined]"

        return EvaluationResult(
            proposal_id=hyp["id"],
            verdict=verdict,
            reason=reason,
            pinned_ip=gate_dec.target_ip
        )

    def _evaluate_catalog(self, hyp: Dict[str, Any]) -> EvaluationResult:
        producer = str(hyp.get("producer") or Producer.DETERMINISTIC)
        proposal = ActionProposal(
            id=f"PROP-{self.cycle_count:04d}-{secrets.token_hex(4)}",
            tool=hyp["tool"],
            target=hyp["target"],
            args=hyp["args"],
            tier=hyp.get("tier", 1),
            risk_class=hyp.get("risk_class", RiskClass.R1),
            kind="catalog",
            hypothesis_id=hyp["id"],
            rationale=hyp["rationale"],
            expected_evidence=hyp.get("expected_evidence", "")
        )

        res = self.broker.evaluate_proposal(proposal)
        policy_usage: Optional[Dict[str, Any]] = None

        # NEEDS_HITL + a signed Tier-2 policy: check the policy with the REAL, persistent use count.
        # A quarantined target goes straight to a person without touching the policy counter.
        # Wave 3: the policy is used only in an attended run with the owner present (tier2_check); otherwise
        # it is not even counted and the step stays NEEDS_HITL for a person.
        if (res.verdict == BrokerVerdict.NEEDS_HITL and self.policy and proposal.tier == 2
                and not self.is_quarantined(proposal.target) and self._tier2_present_now()):
            action_cls = hyp.get("action_class", "smb-enumeration")
            if (callable(getattr(self.policy, "canonical_class", None))
                    and "T2-CRED-AUDIT" in json.dumps(hyp.get("args") or {}, default=str).upper()):
                # Wave 3: a version-2 policy names the credential check by its own class.
                action_cls = "cred-audit"
            allowed, pol_reason, usage = self.usage_store.check_and_consume(
                policy=self.policy,
                action_class=action_cls,
                target_ip=res.pinned_ip or proposal.target,
                tier=2,
            )
            if allowed:
                res.verdict = BrokerVerdict.APPROVED
                res.reason = f"Approved via signed policy ({pol_reason})"
                policy_usage = usage

        res.verdict, res.reason = self._quarantine_check(proposal.target, res.verdict, res.reason)

        proposal_doc = asdict(proposal)
        if policy_usage and res.verdict == BrokerVerdict.APPROVED:
            proposal_doc["policy_usage"] = policy_usage
        self._write_record(
            id=f"DEC-{self.cycle_count:04d}-{secrets.token_hex(4)}",
            model=self._model_field(producer),
            role="reasoner",
            prompt_sha256=hashlib.sha256(canonical_json(hyp)).hexdigest(),
            input_refs=[f"target:{proposal.target}"],
            proposal=proposal_doc,
            gate_verdict=res.verdict.value,
            human_action=self._human_action_for(res.verdict, proposal_doc.get("policy_usage")),
            producer=producer,
        )
        return res

    # -- cycle -----------------------------------------------------------------------------------
    def _record_stop(self, why: str) -> None:
        try:
            self._write_record(
                id=f"DEC-STOP-{self.cycle_count:04d}-{secrets.token_hex(4)}",
                model="none",
                role="guard",
                prompt_sha256="",
                input_refs=[],
                proposal={"stop_reason": why, "budget": self.budgets.get_summary()},
                gate_verdict="STOPPED_BUDGET",
                human_action=HumanAction.NONE,
                producer=Producer.DETERMINISTIC,
            )
        except Exception:
            pass

    def run_cycle(self) -> List[EvaluationResult]:
        """Execute one complete cycle of Observe -> Hypothesise -> Propose -> Gate.

        Requirement row 15 (WS-govern 4.2): the AI iteration runs inside agent_write_guard, so no code
        path in it can write, rename, truncate or remove scope.json, approvals.json, STOP, operator.pub
        or the other control files. Human approval happens outside this cycle (GUI / runner).
        An exhausted budget ends the cycle cleanly (``stop_reason`` + a STOPPED_BUDGET record); the
        broker server is always stopped again if this cycle started it.
        """
        from axoltek.trust.sandbox import agent_write_guard

        if self.stop_reason:
            return []   # already stopped (budget): later calls do nothing and write nothing more
        self.cycle_count += 1
        results: List[EvaluationResult] = []
        try:
            self.budgets.check_limits()
        except BudgetExhaustedError as exc:
            self.stop_reason = f"budget_exhausted:{getattr(exc, 'budget_type', 'budget')}"
            self._record_stop(self.stop_reason)
            return results
        server_was_running = getattr(self.broker, "_server", None) is not None
        try:
            with agent_write_guard(self.engagement_dir, actor="agent-loop"):
                state = self.observe()
                hypotheses = self.formulate_hypotheses(state)

                for hyp in hypotheses:
                    try:
                        self.budgets.check_limits()   # raises with the real budget type
                        res = self.evaluate_and_log(hyp)
                        results.append(res)
                        if self.queue_hitl and res.verdict == BrokerVerdict.NEEDS_HITL:
                            self._queue_for_person(hyp)
                    except BudgetExhaustedError as exc:
                        self.stop_reason = f"budget_exhausted:{getattr(exc, 'budget_type', 'budget')}"
                        self._record_stop(self.stop_reason)
                        break
        finally:
            if not server_was_running and getattr(self.broker, "_server", None) is not None:
                try:
                    self.broker.stop_server()
                except Exception:
                    pass

        return results

    def _queue_for_person(self, hyp: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Wave 3: put one R2/R3 proposal that needs a person into the approval queue (fixed mapping in
        hitl_queue.submit_external; labels can only raise the tier). Never raises."""
        try:
            rc = getattr(hyp.get("risk_class"), "value", hyp.get("risk_class"))
            if str(rc) not in ("R2", "R3"):
                return None
            args = dict(hyp.get("args") or {}) if isinstance(hyp.get("args"), dict) else {}
            if hyp.get("kind") == "script":
                port = hyp.get("port")
                ptype = self._probe_type_for_port(int(port)) if isinstance(port, int) else ""
                args = {"Port": port, "ProbeType": ptype}
            prop = {"id": f"{hyp.get('id')}-C{self.cycle_count:04d}", "tool": str(hyp.get("tool") or ""),
                    "target": str(hyp.get("target") or ""), "args": args, "tier": hyp.get("tier"),
                    "risk_class": str(rc), "action_class": hyp.get("action_class")}
            from axoltek.swarm import hitl_queue
            res = hitl_queue.submit_external(self.engagement_dir, prop)
            if isinstance(res, dict) and res.get("ok"):
                self.queued_hitl.append({"hypothesis_id": hyp.get("id"), "item_id": res.get("item_id"),
                                         "card_id": res.get("card_id")})
            return res
        except Exception:
            return None

    def summary(self) -> Dict[str, Any]:
        """Plain facts about this loop instance (for the run summary / GUI)."""
        return {
            "cycles": self.cycle_count,
            "stop_reason": self.stop_reason,
            "budget": self.budgets.get_summary(),
            "quarantined_targets": sorted(self.quarantined_targets),
            "injection_findings": list(self.injection_findings),
            "configured_models": {r.value: self.configured_model_label(r) for r in ModelRole},
        }
