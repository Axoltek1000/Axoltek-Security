# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 3 demo data and test doubles for the approval queue (docs/dev/SWARM-WAVE3-CONTRACT.md 3.6).

Synthetic data only: RFC 5737 documentation addresses and example names. Nothing here touches the network or
the operating system: the "phone" is a file (:class:`OutboxSender`), keys are throwaway and live only in memory
or inside the sandbox engagement folder (never ``~/.axoltek``). Tests, the report harness and the GUI sandbox only.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Union

from axoltek.swarm import hitl_queue

DEMO_SCOPE = {"engagementId": "example-eng", "inScopeCidrs": ["192.0.2.0/24"], "inScopeHosts": [],
              "window": {"start": "2000-01-01T00:00:00Z", "end": "2099-12-31T23:59:59Z"}, "outOfScope": []}
FIRST_PERSON = "Alex Example"
SECOND_PERSON = "Sam Example"


def _ensure_scope(e: Path) -> None:
    p = e / "scope.json"
    if not p.exists():
        p.write_text(json.dumps(DEMO_SCOPE, indent=2), encoding="utf-8")


# --------------------------------------------------------------------------------------- policy ---
def make_demo_policy(eng: Union[str, Path], *, classes: Optional[Dict[str, Dict[str, Any]]] = None,
                     targets: Optional[List[str]] = None, days: int = 7, operator: str = FIRST_PERSON,
                     now: Optional[datetime] = None, ceremony_root: Any = None) -> Dict[str, Any]:
    """A throwaway operator key (memory only), its ``operator.pub`` in the sandbox engagement, and a valid
    signed v2 policy. Returns the sign result plus the private key object for tests that need to re-sign."""
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from axoltek.trust.keys import export_public_key_pem
    from axoltek.trust import t2policy
    e = Path(eng)
    e.mkdir(parents=True, exist_ok=True)
    _ensure_scope(e)
    priv = ed25519.Ed25519PrivateKey.generate()
    (e / "operator.pub").write_bytes(export_public_key_pem(priv.public_key()))
    draft = {"operator": operator, "days": days,
             "classes": classes or {"PROBE-HTTP-GET": {"mode": "auto", "limit": 10},
                                    "PROBE-SMB-NEGOTIATE": {"mode": "ask", "limit": 5}},
             "targets": targets or ["192.0.2.0/28"]}
    v = t2policy.validate_draft(draft, eng=e, now=now, ceremony_root=ceremony_root)
    if not v.get("ok"):
        return {"ok": False, "error": v.get("error"), "private_key": priv}
    res = t2policy.sign_and_write(e, v["policy"], priv, now=now, ceremony_root=ceremony_root)
    res["private_key"] = priv
    return res


# ------------------------------------------------------------------------------------- alerting ---
def make_demo_alerting(eng: Union[str, Path], *, public_base_url: str = "https://alerts.example.org") -> Path:
    """``alerting.json`` with two example approvers on ntfy channels (nothing is sent by this function)."""
    from axoltek.alerting import config as acfg
    e = Path(eng)
    raw = {"service": {"publicBaseUrl": public_base_url},
           "channels": {"phone-a": {"type": "ntfy", "url": "https://ntfy.example.org", "topic": "a" * 24},
                        "phone-b": {"type": "ntfy", "url": "https://ntfy.example.org", "topic": "b" * 24}},
           "approvers": [{"id": "a1", "name": FIRST_PERSON, "channels": ["phone-a"]},
                         {"id": "a2", "name": SECOND_PERSON, "channels": ["phone-b"]}]}
    return acfg.save(e, raw)


class OutboxSender:
    """Test double for the phone channel: writes the (fixed-vocabulary) message to a sandbox file and sends
    nothing. Usable as ``cosign.request_cosign(..., send=OutboxSender(path))``."""

    def __init__(self, path: Union[str, Path], ok: bool = True):
        self.path = Path(path)
        self.ok = ok

    def __call__(self, approver: Mapping[str, Any], msg: Mapping[str, str]) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"to": str(approver.get("id", "")), "message": dict(msg)}) + "\n")
        return self.ok

    def messages(self) -> List[Dict[str, Any]]:
        if not self.path.exists():
            return []
        return [json.loads(x) for x in self.path.read_text(encoding="utf-8").splitlines() if x.strip()]


def _last_link(outbox: Union[str, Path, OutboxSender]) -> Optional[str]:
    box = outbox if isinstance(outbox, OutboxSender) else OutboxSender(outbox)
    msgs = box.messages()
    for m in reversed(msgs):
        link = (m.get("message") or {}).get("link") or ""
        if "/v1/cosign/" in link:
            return link
    return None


def confirm_cosign_from_outbox(eng: Union[str, Path], outbox: Union[str, Path, OutboxSender], name: str,
                               now: Optional[datetime] = None) -> str:
    """Simulated phone: open the last cosign link from the outbox (GET page, never confirms), then submit the
    form with ``name``. Returns the HTML of the answer page."""
    from axoltek.swarm import cosign
    link = _last_link(outbox)
    if not link:
        return ""
    token = link.rsplit("/v1/cosign/", 1)[1]
    page = cosign.render_get(eng, token, now=now)
    m = re.search(r'name="csrf" value="([0-9a-f]{64})"', page)
    csrf = m.group(1) if m else ""
    return cosign.confirm(eng, token, {"csrf": csrf, "typed_name": name}, now=now)


# ----------------------------------------------------------------------------------- demo queue ---
def _card(aid: str, asset: Optional[str], port: Any, why: str, path: str, cve: str = "") -> Dict[str, Any]:
    return hitl_queue.build_card(aid, asset, port=port, why=why, why_params={"cve": cve}, approval_path=path)


def make_demo_queue(eng: Union[str, Path], run_id: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """The "approvals" scenario queue: 1 ``person`` Tier-2 card, 1 ``policy_ask`` card, 1 batch of 3, 1 Tier-3
    ``two_people`` card (agent-loop R3 probe), 1 ``recommendation`` card (ceremony pending), 1 expired and
    1 done with ``APPROVED_BY``. The signer is a throwaway in-memory key (its tickets show "approve again" in a
    real GUI session, exactly like an older session's)."""
    from axoltek.trust.tickets import SessionSigner
    e = Path(eng)
    _ensure_scope(e)
    n = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    out: Dict[str, Any] = {}

    def prop(aid: str, asset: Optional[str], args: Dict[str, Any], tier: int, path: str, why: str,
             at: datetime, executable: bool = True, nek: Optional[str] = None, cve: str = "",
             rid: Optional[str] = None) -> Dict[str, Any]:
        return hitl_queue.propose(e, run_id=run_id if rid is None else rid, source="swarm", action_id=aid, asset=asset, args=args,
                                  tier=tier, risk="R3" if tier >= 3 else "R2", approval_path=path,
                                  executable=executable, not_executable_key=nek,
                                  card=_card(aid, asset, args.get("port"), why, path, cve), now=at)

    smb = {"port": 445, "probe_type": "SMB-NEGOTIATE"}
    web = {"port": 80, "probe_type": "HTTP-GET"}
    out["expired"] = prop("PROBE-SMB-NEGOTIATE", "192.0.2.40", smb, 2, "person", "open_service",
                          n - timedelta(hours=25))
    hitl_queue.expire(e, now=n)
    out["person"] = prop("PROBE-SMB-NEGOTIATE", "192.0.2.20", smb, 2, "person", "open_service", n)
    out["policy_ask"] = prop("PROBE-SMB-NEGOTIATE", "192.0.2.21", smb, 2, "policy_ask", "open_service", n)
    out["batch"] = [prop("PROBE-HTTP-GET", ip, web, 2, "person", "open_service", n)
                    for ip in ("192.0.2.11", "192.0.2.12", "192.0.2.13")]
    out["recommendation"] = prop("CATALOGUE-T2-COMMAND", "192.0.2.10", {"cve": "CVE-2099-0001"}, 2,
                                 "recommendation", "kev_listed", n, executable=False,
                                 nek="swarm.refuse.ceremony_pending", cve="CVE-2099-0001")
    out["two_people"] = hitl_queue.submit_external(
        e, {"id": "PROP-DEMO-R3", "tool": "pwsh", "target": "192.0.2.50",
            "args": {"ProbeType": "SMB-NEGOTIATE", "Port": 445}, "risk_class": "R3", "tier": 3}, now=n)
    done = prop("PROBE-HTTP-GET", "192.0.2.31", web, 2, "person", "open_service", n, rid=run_id + "-earlier")
    out["done"] = done
    signer = SessionSigner.generate()
    d = hitl_queue.decide(e, done["card_id"], "APPROVE", approver=FIRST_PERSON, signer=signer, now=n)
    if d.get("ok"):
        hitl_queue.claim(e, done["item_id"], d["ticket_ids"][0], now=n)
        hitl_queue.write_status(e, done["item_id"], "DONE", ticket_id=d["ticket_ids"][0], now=n)
    out["ok"] = all(isinstance(v, dict) and v.get("ok") for k, v in out.items() if k != "batch") \
        and all(b.get("ok") for b in out["batch"]) and bool(d.get("ok"))
    return out
