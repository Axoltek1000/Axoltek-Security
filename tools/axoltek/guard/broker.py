# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Loopback Guard Broker & Pinned Socket Policy Enforcer (Phase P3 / K4).

Design notes:
  - Pinned IP resolution eliminates DNS rebinding windows (closes K4).
  - All AI-proposed actions pass through this broker before dispatch.
  - Enforces guard-owned per-action-class counters and rate caps in a locked state file.
  - Action risk classes:
      R0: Local read-only (auto)
      R1: In-scope passive network (auto)
      R2: Active validation (requires signed policy or HITL)
      R3: Tier-3 canary (strictly dual-human sign-off)
"""

from __future__ import annotations

import enum
import hashlib
import http.server
import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

from axoltek.guard.lock import FileLock, atomic_write_json, update_json_locked


class RiskClass(str, enum.Enum):
    R0 = "R0"  # Local read-only
    R1 = "R1"  # Passive network in-scope
    R2 = "R2"  # Active validation
    R3 = "R3"  # Intrusive / Tier-3 canary


class BrokerVerdict(str, enum.Enum):
    APPROVED = "APPROVED"
    NEEDS_HITL = "NEEDS_HITL"
    REJECTED_SCOPE = "REJECTED_SCOPE"
    REJECTED_RATE_LIMIT = "REJECTED_RATE_LIMIT"
    REJECTED_POLICY = "REJECTED_POLICY"
    REJECTED_STOP = "REJECTED_STOP"


@dataclass
class ActionProposal:
    id: str
    tool: str
    target: str
    args: Dict[str, Any]
    tier: int = 1
    risk_class: RiskClass = RiskClass.R1
    kind: str = "catalog"  # catalog | script
    hypothesis_id: str = ""
    rationale: str = ""
    expected_evidence: str = ""
    pinned_ip: Optional[str] = None
    timestamp: float = field(default_factory=time.time)


@dataclass
class EvaluationResult:
    proposal_id: str
    verdict: BrokerVerdict
    reason: str
    pinned_ip: Optional[str] = None
    rate_remaining: Optional[int] = None
    # AI-3 (requirement row 6): set on NEEDS_HITL results so the approval proposal is bound to the
    # SHA-256 of the exact argument vector by default (see proposal_args_vector / approval_binding).
    args_sha256: Optional[str] = None
    approval: Optional[Dict[str, Any]] = None


def proposal_args_vector(proposal: "ActionProposal") -> List[str]:
    """Canonical argument vector of a proposal for the approval hash.

    A list/tuple of arguments is used as-is. A dict of named parameters (the catalog form) is
    flattened in sorted key order as PowerShell-style ``-Name value`` pairs; list values repeat the
    value tokens, ``True`` becomes a bare switch and ``None``/``False`` are omitted.
    """
    args = proposal.args
    if isinstance(args, (list, tuple)):
        return [str(a) for a in args]
    out: List[str] = []
    if isinstance(args, dict):
        for key in sorted(args, key=str):
            val = args[key]
            if val is None or val is False:
                continue
            out.append(f"-{key}")
            if val is True:
                continue
            if isinstance(val, (list, tuple)):
                out.extend(str(v) for v in val)
            else:
                out.append(str(val))
    return out


def approval_binding(proposal: "ActionProposal", engagement_id: str = "") -> Dict[str, Any]:
    """Approval-proposal fields bound to one exact action (taskId/tool/target/argsSha256[/engagementId])."""
    from axoltek.guard.args_hash import approval_binding as _binding

    return _binding(engagement_id, proposal.id, proposal.tool, proposal.target, proposal_args_vector(proposal))


class GuardBroker:
    """Core loopback broker enforcing scope boundaries, pinned IPs, and rate caps."""

    def __init__(
        self,
        engagement_dir: Union[str, Path],
        port: int = 0,
        token: Optional[str] = None,
        counters_file: Optional[Union[str, Path]] = None,
        max_rate_per_class: Optional[Dict[str, int]] = None,
        ticket_verifier: Optional[Callable[[Any, str], Tuple[bool, str, int]]] = None,
        port_fallback: bool = False,
    ):
        self.engagement_dir = Path(engagement_dir)
        #: Wave 5: with a fixed ``port`` (the stable broker port the safety box firewall rule names), fall back
        #: to a free port when it is taken instead of failing (the rule then does not match: fail closed).
        self.port_fallback = bool(port_fallback)
        #: Wave 3: ``ticket_verifier(ticket, args_sha256) -> (ok, reason, tier)`` checks a person's signed
        #: ticket (swarm/consumer.py builds it from the stdin session key). None = no ticket is ever accepted.
        #: Tickets are accepted only in-process (the consumer); the HTTP ``/probe`` route never takes one.
        self.ticket_verifier = ticket_verifier
        self._used_tickets: set = set()
        self._auth_lock = threading.Lock()
        self.port = port
        self.token = token or secrets.token_hex(16)
        self.counters_file = (
            Path(counters_file)
            if counters_file
            else self.engagement_dir / "assets" / "broker-counters.json"
        )
        self.max_rate_per_class = max_rate_per_class or {
            "R0": 500,
            "R1": 200,
            "R2": 30,
            "R3": 5,
        }
        self.scope_cache: Dict[str, Any] = {}
        #: When not None, /probe serves ONLY these (target, port, PROBE-TYPE-UPPER) tuples: the probes the
        #: AST gate read from the approved script (set by the agent loop around each sandbox run).
        self.probe_binding: Optional[set] = None
        #: When a list, every probe answer the broker served is appended (set by the agent loop around each
        #: sandbox run); None otherwise.
        self.probe_log: Optional[list] = None
        self._server: Optional[http.server.ThreadingHTTPServer] = None
        self._server_thread: Optional[threading.Thread] = None
        self.load_scope()

    def load_scope(self) -> Dict[str, Any]:
        """Load inScopeCidrs, inScopeHosts, and outOfScope from scope.json."""
        scope_path = self.engagement_dir / "scope.json"
        if not scope_path.exists():
            self.scope_cache = {"inScopeCidrs": [], "inScopeHosts": [], "outOfScope": []}
            return self.scope_cache

        try:
            # utf-8-sig: Windows PowerShell 5 and the shipped sample write scope.json with a BOM.
            data = json.loads(scope_path.read_text(encoding="utf-8-sig"))
        except Exception:
            self.scope_cache = {"inScopeCidrs": [], "inScopeHosts": [], "outOfScope": []}
            return self.scope_cache

        # Wave E (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 3.7 / 7.3): data/scope.schema.json is binding. A scope
        # that breaks it (or a schema that cannot be read) refuses EVERY request of the run, fail closed.
        problem = self._schema_problem(data)
        if problem is not None:
            self.scope_cache = {"inScopeCidrs": [], "inScopeHosts": [], "outOfScope": [], "schema_error": problem}
            return self.scope_cache
        self.scope_cache = {
            "inScopeCidrs": data.get("inScopeCidrs", []),
            "inScopeHosts": data.get("inScopeHosts", []),
            "outOfScope": data.get("outOfScope", []),
            "engagementId": str(data.get("engagementId") or ""),
        }
        return self.scope_cache

    def _schema_problem(self, data: Any) -> Optional[Dict[str, Any]]:
        """None when ``data`` passes data/scope.schema.json; else ``{"key", "issues": [{path, code}] (first 5)}``."""
        try:
            from axoltek import schema_check
            issues = schema_check.check(data, "scope")
        except Exception as exc:
            code = getattr(exc, "code", "schema_missing")
            key = "schema." + code if code in ("schema_missing", "schema_unsupported") else "schema.schema_missing"
            return {"key": key, "issues": []}
        if not issues:
            return None
        try:
            schema_check.audit_violation(self.engagement_dir, "scope", issues)
        except Exception:
            pass
        return {"key": "schema.scope.invalid", "issues": [{"path": i.path, "code": i.code} for i in issues[:5]]}

    def schema_refusal(self) -> Optional[str]:
        """Plain refusal text when the loaded scope broke its schema (message key + the first five issues)."""
        prob = self.scope_cache.get("schema_error") if isinstance(self.scope_cache, dict) else None
        if not prob:
            return None
        parts = [f"{i.get('path') or '/'} {i.get('code')}" for i in prob.get("issues") or []]
        return str(prob.get("key")) + (": " + "; ".join(parts) if parts else "")

    def resolve_and_pin_ip(self, target: str) -> Optional[str]:
        """Resolve a host target to an IPv4 address and pin it to prevent DNS rebinding."""
        target = target.strip()
        # Direct IPv4 check
        try:
            ip = ipaddress.IPv4Address(target)
            return str(ip)
        except ValueError:
            pass

        # Hostname resolution
        try:
            infos = socket.getaddrinfo(target, None, socket.AF_INET, socket.SOCK_STREAM)
            if infos:
                return infos[0][4][0]
        except (socket.gaierror, OSError):
            pass

        return None

    def is_ip_in_scope(self, ip_str: str) -> bool:
        """Verify whether an IP address falls inside authorized scope and outside exclusions."""
        try:
            ip = ipaddress.IPv4Address(ip_str)
        except ValueError:
            return False

        # 1. Check outOfScope exclusions first (fails closed)
        for excl in self.scope_cache.get("outOfScope", []):
            try:
                if "/" in excl:
                    if ip in ipaddress.IPv4Network(excl, strict=False):
                        return False
                else:
                    if ip == ipaddress.IPv4Address(excl):
                        return False
            except ValueError:
                pass

        # 2. Check inScopeHosts
        for host in self.scope_cache.get("inScopeHosts", []):
            try:
                if ip == ipaddress.IPv4Address(host):
                    return True
            except ValueError:
                pass

        # 3. Check inScopeCidrs
        for cidr in self.scope_cache.get("inScopeCidrs", []):
            try:
                if ip in ipaddress.IPv4Network(cidr, strict=False):
                    return True
            except ValueError:
                pass

        return False

    def is_stopped(self) -> bool:
        """Check if emergency STOP marker exists."""
        stop_file = self.engagement_dir / "STOP"
        return stop_file.exists()

    def check_and_increment_counter(self, risk_class: str) -> Tuple[bool, int]:
        """Atomically increment per-action-class counter and check limit."""
        limit = self.max_rate_per_class.get(risk_class, 50)

        def _update(current: Optional[Dict[str, Any]]) -> Dict[str, Any]:
            cur = current or {"counts": {}, "last_reset": time.time()}
            counts = cur.setdefault("counts", {})
            val = counts.get(risk_class, 0)
            counts[risk_class] = val + 1
            return cur

        updated = update_json_locked(self.counters_file, _update, default={})
        current_count = updated["counts"].get(risk_class, 1)

        if current_count > limit:
            return False, 0
        return True, limit - current_count

    def evaluate_proposal(self, proposal: ActionProposal) -> EvaluationResult:
        """Evaluate action proposal against STOP, Scope, Rate limits, and Risk Classes."""
        # 1. STOP marker
        if self.is_stopped():
            return EvaluationResult(
                proposal_id=proposal.id,
                verdict=BrokerVerdict.REJECTED_STOP,
                reason="Emergency STOP signal is active"
            )

        # 1b. Wave E: a scope that breaks data/scope.schema.json refuses every request (fail closed).
        refusal = self.schema_refusal()
        if refusal is not None:
            return EvaluationResult(
                proposal_id=proposal.id,
                verdict=BrokerVerdict.REJECTED_SCOPE,
                reason=refusal
            )

        # 2. R0 local read-only actions
        if proposal.risk_class == RiskClass.R0:
            ok, remaining = self.check_and_increment_counter("R0")
            if not ok:
                return EvaluationResult(
                    proposal_id=proposal.id,
                    verdict=BrokerVerdict.REJECTED_RATE_LIMIT,
                    reason="R0 action rate cap exceeded"
                )
            return EvaluationResult(
                proposal_id=proposal.id,
                verdict=BrokerVerdict.APPROVED,
                reason="R0 local read-only action approved",
                rate_remaining=remaining
            )

        # 3. Scope and Pinned IP Resolution (Closes K4)
        pinned_ip = self.resolve_and_pin_ip(proposal.target)
        if not pinned_ip:
            return EvaluationResult(
                proposal_id=proposal.id,
                verdict=BrokerVerdict.REJECTED_SCOPE,
                reason=f"Target '{proposal.target}' could not be resolved to a valid IPv4 address"
            )

        proposal.pinned_ip = pinned_ip

        if not self.is_ip_in_scope(pinned_ip):
            return EvaluationResult(
                proposal_id=proposal.id,
                verdict=BrokerVerdict.REJECTED_SCOPE,
                reason=f"Resolved IP {pinned_ip} for target '{proposal.target}' is outside in-scope boundaries",
                pinned_ip=pinned_ip
            )

        # 4. Check action class limits
        rc_str = proposal.risk_class.value
        ok, remaining = self.check_and_increment_counter(rc_str)
        if not ok:
            return EvaluationResult(
                proposal_id=proposal.id,
                verdict=BrokerVerdict.REJECTED_RATE_LIMIT,
                reason=f"{rc_str} action rate limit exceeded",
                pinned_ip=pinned_ip
            )

        # 5. Risk Class Verdict
        if proposal.risk_class == RiskClass.R1:
            return EvaluationResult(
                proposal_id=proposal.id,
                verdict=BrokerVerdict.APPROVED,
                reason=f"R1 passive in-scope probe approved for {pinned_ip}",
                pinned_ip=pinned_ip,
                rate_remaining=remaining
            )

        # R2 requires Tier-2 policy or HITL
        if proposal.risk_class == RiskClass.R2:
            return self._with_binding(proposal, EvaluationResult(
                proposal_id=proposal.id,
                verdict=BrokerVerdict.NEEDS_HITL,
                reason=f"R2 active validation requires signed Tier-2 policy or operator approval",
                pinned_ip=pinned_ip,
                rate_remaining=remaining
            ))

        # R3 strictly dual-human sign-off
        return self._with_binding(proposal, EvaluationResult(
            proposal_id=proposal.id,
            verdict=BrokerVerdict.NEEDS_HITL,
            reason="R3 Tier-3 actions strictly require dual-human approval",
            pinned_ip=pinned_ip,
            rate_remaining=remaining
        ))

    def release_ticket(self, ticket_id: Any) -> None:
        """Forget that a ticket was used in this process, ONLY because its step did not run: the queue claim (the
        persistent "used" mark, written before anything runs) could not be saved. The next pass may try again."""
        with self._auth_lock:
            self._used_tickets.discard(ticket_id)

    def authorize(self, proposal: ActionProposal, *, args_sha256: str, ticket: Any = None) -> EvaluationResult:
        """``evaluate_proposal`` plus the Wave 3 human check, for R2 only.

        An R2 step is approved only with a Tier-2 ticket that verifies for ``args_sha256`` (the ticket's tier
        must equal the proposal's tier: exactly 2). R3 is never approved by a ticket in this release (Tier 3 is
        approval-only: a two-person ticket marks a card "approved for a later release" and unlocks nothing).
        Anything else keeps the plain verdict (NEEDS_HITL). STOP, scope and rate caps are checked first."""
        res = self.evaluate_proposal(proposal)
        if res.verdict != BrokerVerdict.NEEDS_HITL:
            return res
        rc = proposal.risk_class
        if rc != RiskClass.R2 or int(getattr(proposal, "tier", 0) or 0) != 2:
            return res
        with self._auth_lock:
            if ticket is not None and self.ticket_verifier is not None:
                tid = ticket.get("ticket_id") if isinstance(ticket, dict) else None
                if isinstance(tid, str) and tid not in self._used_tickets:
                    try:
                        ok, why, tier = self.ticket_verifier(ticket, str(args_sha256))
                    except Exception:
                        ok, why, tier = False, "malformed", 0
                    if ok and tier == 2 and ticket.get("tier") == 2:
                        self._used_tickets.add(tid)
                        res.verdict = BrokerVerdict.APPROVED
                        res.reason = f"{rc.value} approved by a person's signed ticket {tid}"
                        return res
        return res

    def _with_binding(self, proposal: ActionProposal, res: EvaluationResult) -> EvaluationResult:
        """Attach the argument-hash approval binding to a NEEDS_HITL result (bound approvals by default)."""
        try:
            eng_id = str(self.scope_cache.get("engagementId") or "") if isinstance(self.scope_cache, dict) else ""
            res.approval = approval_binding(proposal, eng_id)
            res.args_sha256 = res.approval.get("argsSha256")
        except Exception:
            # An argument that cannot be hashed (e.g. contains NUL) leaves the proposal unbound; the guard
            # then treats it as unbound (warned at Tier 2, refused at Tier 3).
            res.approval = None
            res.args_sha256 = None
        return res

    def start_server(self) -> int:
        """Start the loopback HTTP broker server on 127.0.0.1 in a daemon thread."""
        if self._server is not None:
            return self.port

        handler_cls = _create_broker_handler(self)
        try:
            self._server = _BrokerServer(("127.0.0.1", self.port), handler_cls)
        except OSError:
            if not (self.port_fallback and self.port):
                raise
            self._server = _BrokerServer(("127.0.0.1", 0), handler_cls)
        self.port = self._server.server_port
        self._server_thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._server_thread.start()
        return self.port

    def stop_server(self) -> None:
        """Shut down the loopback broker server cleanly."""
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
            self._server_thread = None


class _BrokerServer(http.server.ThreadingHTTPServer):
    """The broker's HTTP server: its port is never shared with another program (no address reuse; on Windows
    SO_EXCLUSIVEADDRUSE), so nothing else can listen on the stable broker port while the broker uses it."""

    allow_reuse_address = False
    daemon_threads = True

    def server_bind(self) -> None:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except OSError:
                pass
        super().server_bind()


# The hash-chained manifest writer lives in guard/evidence.py (shared with the credentialed collectors);
# re-exported here so existing imports (`from axoltek.guard.broker import append_evidence_manifest`) keep working.
from axoltek.guard.evidence import append_evidence_manifest  # noqa: E402,F401


#: Wave 3: the two R2 probe types a person's ticket can unlock (in-process only, through swarm/consumer.py).
PROBE_ACTION_IDS = {"HTTP-GET": "PROBE-HTTP-GET", "SMB-NEGOTIATE": "PROBE-SMB-NEGOTIATE"}


def _create_broker_handler(broker: GuardBroker):
    """Factory creating an HTTP request handler bound to a specific GuardBroker instance."""

    class BrokerHttpRequestHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            # Suppress default noisy stdlib logging
            pass

        def _send_json(self, status: int, data: Dict[str, Any]) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_auth(self) -> bool:
            auth = self.headers.get("Authorization", "").strip()
            if not auth.startswith("Bearer "):
                return False
            provided_token = auth[7:].strip()
            return secrets.compare_digest(provided_token, broker.token)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(200, {"ok": True, "port": broker.port})
            else:
                self._send_json(404, {"ok": False, "error": "Not Found"})

        def do_POST(self) -> None:
            if not self._check_auth():
                self._send_json(401, {"ok": False, "error": "Unauthorized: Invalid or missing broker token"})
                return

            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            try:
                data = json.loads(body)
            except Exception:
                self._send_json(400, {"ok": False, "error": "Invalid JSON body"})
                return

            if self.path == "/probe":
                target = str(data.get("target") or "").strip()
                port = int(data.get("port") or 0)
                probe_type = str(data.get("probe_type") or "Banner").strip()
                payload = str(data.get("payload") or "")
                timeout_ms = int(data.get("timeout_ms") or 5000)

                if not target or port <= 0 or port > 65535:
                    self._send_json(400, {"ok": False, "error": "Invalid target or port"})
                    return

                # Map probe type to risk class
                pt_upper = probe_type.upper()

                binding = broker.probe_binding
                if binding is not None and (target, port, pt_upper) not in binding:
                    self._send_json(403, {
                        "ok": False,
                        "status": "DENIED",
                        "verdict": BrokerVerdict.REJECTED_POLICY.value,
                        "error": "This probe is not one the approved script was checked for.",
                    })
                    return
                if pt_upper in ("BANNER", "HTTP-HEAD", "TLS-CERT"):
                    rc = RiskClass.R1
                else:
                    rc = RiskClass.R2

                proposal = ActionProposal(
                    id=f"PROP-PRB-{secrets.token_hex(4)}",
                    tool="broker-probe",
                    target=target,
                    args={"Port": port, "ProbeType": probe_type},
                    tier=1 if rc == RiskClass.R1 else 2,
                    risk_class=rc,
                    kind="script",
                    hypothesis_id="HYP-PROBE",
                    rationale=f"Brokered network probe {probe_type} on {target}:{port}"
                )

                # A ``ticket`` in the request body is ignored: approved steps run only in-process through the
                # swarm consumer (full gate chain: owner present, never-touch, window, quarantine). Over HTTP
                # an R2 probe always stays NEEDS_HITL.
                eval_res = broker.evaluate_proposal(proposal)
                if eval_res.verdict != BrokerVerdict.APPROVED:
                    self._send_json(200, {
                        "ok": False,
                        "status": "DENIED",
                        "verdict": eval_res.verdict.value,
                        "error": eval_res.reason,
                        "approval": eval_res.approval
                    })
                    return

                # Execute probe against pinned IP
                from axoltek.gate.probes import dispatch_probe
                pinned_ip = eval_res.pinned_ip or target
                probe_res = dispatch_probe(
                    pinned_ip=pinned_ip,
                    port=port,
                    probe_type=probe_type,
                    payload=payload,
                    hostname=target,
                    timeout_s=max(1.0, timeout_ms / 1000.0)
                )
                out = probe_res.to_dict()
                log = broker.probe_log
                if isinstance(log, list) and len(log) < 32:
                    # The caller (swarm Scout) classifies the step from THIS code-made answer, never from
                    # whatever the script chose to print.
                    log.append(dict(out))
                self._send_json(200, out)

            elif self.path == "/evidence":
                artifact = str(data.get("artifact") or "").strip()
                sha256 = str(data.get("sha256") or "").strip()
                kind = str(data.get("kind") or "ai_script").strip()

                if not artifact or not sha256:
                    self._send_json(400, {"ok": False, "error": "Missing artifact or sha256"})
                    return

                try:
                    append_evidence_manifest(broker.engagement_dir, artifact, sha256, kind=kind)
                    self._send_json(200, {"ok": True, "registered": True})
                except Exception as e:
                    self._send_json(500, {"ok": False, "error": str(e)})
            else:
                self._send_json(404, {"ok": False, "error": "Not Found"})

    return BrokerHttpRequestHandler


