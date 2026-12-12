# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""H9: Axoltek's own safety check (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 3.7, "H9 check rules").

Axoltek can itself be a target. These checks look at how it is set up on THIS computer: who can reach the local model
server and the control panel, the encrypted secret store, how old the saved connection secrets are, whether the
allowed containment steps are wider than needed, whether every connection was tested recently, and whether two
approvers and a backup are ready with their phones.

What it never does: call a connector, a cloud service or the internet (the only network use is a short TCP connect
to this computer's own addresses and the loopback model server); return a secret, a prefix, a length or a hash of
one. The result holds check ids, states, message keys and plain numbers / labels only.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, Union

PathLike = Union[str, Path]
SCHEMA = "axoltek.swarm.selfcheck/1"
CHECKS = ("llm_bind", "llm_version", "gui_bind", "gui_token", "alert_bind", "vault", "cred_age",
          "scope_permissions", "connector_tests", "approvers")
STATES = ("ok", "attention", "problem", "unknown")
#: Seam: ``(address, port, timeout) -> accepted``. None = a real TCP connect (tests replace it).
PROBE: Optional[Callable[[str, int, float], bool]] = None
#: Seam: ``() -> version string or None`` for the loopback model server (tests replace it).
VERSION_PROBE: Optional[Callable[[], Optional[str]]] = None
#: Seam: ``() -> [non-loopback local addresses]`` (tests replace it).
ADDRESSES: Optional[Callable[[], List[str]]] = None
BASELINE_PATH = Path(__file__).resolve().parents[3] / "data" / "detections" / "live" / "selfcheck-baseline.json"
_RANK = {"ok": 0, "unknown": 1, "attention": 2, "problem": 3}
_FIX = {"llm_bind", "llm_version", "gui_bind", "gui_token", "alert_bind", "vault", "cred_age",
        "scope_permissions", "connector_tests", "approvers"}
_LABEL = re.compile(r"[^A-Za-z0-9 ._()-]")


def _now(now: Any) -> datetime:
    n = now if isinstance(now, datetime) and now.tzinfo is not None else datetime.now(timezone.utc)
    return n.astimezone(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _baseline() -> Dict[str, Any]:
    try:
        doc = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return {}


def _item(cid: str, state: str, params: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    st = state if state in STATES else "unknown"
    fix = f"wr.health.{cid}.fix" if st in ("attention", "problem") and cid in _FIX else None
    return {"id": cid, "state": st, "key": f"wr.health.{cid}.{st}", "params": dict(params or {}), "fix_key": fix}


# ------------------------------------------------------------------------------------- probes ---
def _tcp_probe(addr: str, port: int, timeout: float) -> bool:
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        return s.connect_ex((addr, int(port))) == 0
    except OSError:
        return False
    finally:
        s.close()


def _local_addresses() -> List[str]:
    """Non-loopback, non-link-local addresses of this computer (from its own name; no network lookup beyond it)."""
    out: List[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            a = info[4][0].split("%")[0]
            try:
                ip = ipaddress.ip_address(a)
            except ValueError:
                continue
            if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
                continue
            if str(ip) not in out:
                out.append(str(ip))
    except OSError:
        pass
    return out[:16]


def _ollama_version() -> Optional[str]:
    import urllib.request
    try:
        req = urllib.request.Request("http://127.0.0.1:11434/api/version", headers={"Accept": "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=1.0) as resp:
            doc = json.loads(resp.read(4096).decode("utf-8", "replace"))
        v = doc.get("version") if isinstance(doc, dict) else None
        return v if isinstance(v, str) else None
    except Exception:
        return None


def _vtuple(v: Any) -> Optional[Tuple[int, ...]]:
    m = re.match(r"^v?(\d{1,4})\.(\d{1,4})(?:\.(\d{1,4}))?", str(v or "").strip())
    if not m:
        return None
    return tuple(int(x or 0) for x in m.groups())


# ------------------------------------------------------------------------------------- checks ---
def _llm_bind(base: Mapping[str, Any]) -> Dict[str, Any]:
    addrs = (ADDRESSES or _local_addresses)()
    if not addrs:
        return _item("llm_bind", "unknown")
    ports = [p for p in base.get("llm_ports") or [11434] if isinstance(p, int) and 0 < p < 65536] or [11434]
    timeout = float(base.get("probe_timeout_s") or 0.3)
    probe = PROBE or _tcp_probe
    for a in addrs:
        for p in ports:
            try:
                if probe(a, p, timeout):
                    return _item("llm_bind", "problem", {"count": 1})
            except Exception:
                continue
    return _item("llm_bind", "ok")


def _llm_version(base: Mapping[str, Any]) -> Dict[str, Any]:
    minimum = str(base.get("ollama_min_version") or "")
    try:
        have = (VERSION_PROBE or _ollama_version)()
    except Exception:
        have = None
    hv, mv = _vtuple(have), _vtuple(minimum)
    if hv is None or mv is None:
        return _item("llm_version", "unknown")
    if hv < mv:
        return _item("llm_version", "attention", {"what": ".".join(str(x) for x in mv)})
    return _item("llm_version", "ok")


def _loopback(host: Any) -> bool:
    h = str(host or "").strip().lower()
    if h in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _gui(gui: Mapping[str, Any]) -> List[Dict[str, Any]]:
    bind = gui.get("bind") if isinstance(gui, Mapping) else None
    tb = gui.get("token_bytes") if isinstance(gui, Mapping) else None
    out = [_item("gui_bind", "ok" if bind is not None and _loopback(bind) else "problem")]
    if isinstance(tb, int) and not isinstance(tb, bool):
        out.append(_item("gui_token", "ok" if tb >= 32 else "problem"))
    else:
        out.append(_item("gui_token", "problem"))
    return out


def _alert_bind(eng: PathLike) -> Dict[str, Any]:
    try:
        if not (Path(eng) / "alerting.json").is_file():
            return _item("alert_bind", "ok")
        from axoltek.alerting import config as acfg
        cfg = acfg.load(eng)
    except Exception:
        return _item("alert_bind", "unknown")
    svc = cfg.get("service") or {}
    if _loopback(svc.get("bind") or "127.0.0.1"):
        return _item("alert_bind", "ok")
    prot = cfg.get("protected") or {}
    allow = [x for x in list(prot.get("approverNetworks") or []) + list(prot.get("allowList") or []) if x]
    return _item("alert_bind", "ok" if allow else "attention")


def _connectors(eng: PathLike) -> Dict[str, Any]:
    try:
        from axoltek.alerting import vault_bridge as vb
        return vb.list_connectors(eng)
    except Exception:
        return {"ok": False, "connectors": []}


def _vault(eng: PathLike) -> Dict[str, Any]:
    try:
        from axoltek.alerting import vault_bridge as vb
        st = vb.vault_status(eng).get("state")
    except Exception:
        st = None
    if st == "ready":
        return _item("vault", "ok")
    if st == "absent":
        return _item("vault", "attention")
    if st in ("unavailable", "damaged"):
        return _item("vault", "problem")
    return _item("vault", "unknown")


def _parse(v: Any) -> Optional[datetime]:
    try:
        from axoltek.detections.live.base import parse_ts
        return parse_ts(v)
    except Exception:
        return None


def _label(c: Mapping[str, Any]) -> str:
    return _LABEL.sub("", str(c.get("label") or c.get("kind") or "connection"))[:40] or "connection"


def _cred_age(eng: PathLike, conns: List[Mapping[str, Any]], days: int, now: datetime) -> Dict[str, Any]:
    old = []
    for c in conns:
        if not any((c.get("secrets_set") or {}).values()):
            continue
        at = _parse(c.get("updated_at")) or _parse(c.get("created_at"))
        if at is not None and now - at > timedelta(days=days):
            old.append(_label(c))
    if old:
        return _item("cred_age", "attention", {"count": len(old), "what": days, "labels": sorted(old)[:10]})
    return _item("cred_age", "ok", {"count": days})


def _connector_tests(conns: List[Mapping[str, Any]], max_days: int, now: datetime) -> Dict[str, Any]:
    bad = []
    for c in conns:
        lt = c.get("last_test") if isinstance(c.get("last_test"), Mapping) else None
        at = _parse(lt.get("at")) if lt else None
        if lt is None or lt.get("ok") is not True or at is None or now - at > timedelta(days=max_days):
            bad.append(_label(c))
    if bad:
        return _item("connector_tests", "attention", {"count": len(bad), "labels": sorted(bad)[:10]})
    return _item("connector_tests", "ok")


#: Which connector kinds can use each Active Defence permission (a permission none of them can use is unused).
_PERMISSION_KINDS = {
    "identity.disable": ("graph", "ad"), "identity.sessions": ("graph",), "identity.mfa": ("graph",),
    "mail.rules": ("graph",), "oauth.grants": ("graph",), "identity.service_principals": ("graph",),
    "cloud.keys": ("aws",), "network.block": ("windows_firewall", "linux_firewall", "opnsense"),
    "endpoint.isolate": ("defender", "windows_firewall", "linux_firewall", "opnsense"), "vpn.sessions": ("vpn",),
    "soar.webhook": ("webhook",),
}


def _scope_permissions(eng: PathLike, conns: List[Mapping[str, Any]]) -> Dict[str, Any]:
    try:
        scope = json.loads((Path(eng) / "scope.json").read_text(encoding="utf-8-sig"))
    except Exception:
        return _item("scope_permissions", "unknown")
    ad = scope.get("activeDefence") if isinstance(scope, dict) else None
    if not isinstance(ad, dict):
        return _item("scope_permissions", "ok", {"count": 0})
    perms = [p for p in ad.get("permissions") or [] if isinstance(p, str)]
    kinds = {str(c.get("kind")) for c in conns}
    wide = [p for p in perms if not (set(_PERMISSION_KINDS.get(p, ())) & kinds)]
    if wide:
        return _item("scope_permissions", "attention", {"count": len(wide)})
    return _item("scope_permissions", "ok", {"count": 0})


def _approvers(eng: PathLike) -> Dict[str, Any]:
    try:
        from axoltek.swarm import approver_devices as ad
        reg = ad.registered_approvers(eng)
        ready = {aid: v for aid, v in reg.items() if ad.approver_ready(eng, aid)}
    except Exception:
        return _item("approvers", "unknown")
    main = [a for a, v in ready.items() if v.get("slot") in ("first", "second")]
    backup = [a for a, v in ready.items() if str(v.get("slot") or "").startswith("backup")]
    if len(ready) < 2 or len(main) + len(backup) < 2:
        return _item("approvers", "problem", {"count": len(ready)})
    if not backup:
        return _item("approvers", "attention", {"count": len(ready)})
    return _item("approvers", "ok", {"count": len(ready)})


def _cred_age_days(eng: PathLike) -> int:
    try:
        from axoltek.detections.live.runner import settings_view
        v = settings_view(eng).get("cred_age_days")
        if isinstance(v, int) and 30 <= v <= 365:
            return v
    except Exception:
        pass
    return 90


# ----------------------------------------------------------------------------------------- API ---
def path(eng: PathLike) -> Path:
    from axoltek.swarm import SWARM_DIRNAME
    return Path(eng) / SWARM_DIRNAME / "selfcheck.json"


def run(eng: PathLike, *, gui: Mapping[str, Any], now: Any = None) -> Dict[str, Any]:
    """Run every check, store the result in ``<eng>/swarm/selfcheck.json`` and audit ``selfcheck_run``."""
    n = _now(now).replace(microsecond=0)
    base = _baseline()
    conns_doc = _connectors(eng)
    conns = [c for c in conns_doc.get("connectors") or [] if isinstance(c, Mapping)]
    checks: List[Dict[str, Any]] = []
    for fn in (lambda: [_llm_bind(base)], lambda: [_llm_version(base)], lambda: _gui(gui or {}),
               lambda: [_alert_bind(eng)], lambda: [_vault(eng)],
               lambda: [_cred_age(eng, conns, _cred_age_days(eng), n)],
               lambda: [_scope_permissions(eng, conns)],
               lambda: [_connector_tests(conns, int(base.get("connector_test_max_days") or 30), n)],
               lambda: [_approvers(eng)]):
        try:
            checks.extend(fn())
        except Exception:
            continue
    have = {c["id"] for c in checks}
    for cid in CHECKS:
        if cid not in have:
            checks.append(_item(cid, "unknown"))
    checks.sort(key=lambda c: CHECKS.index(c["id"]))
    overall = max((c["state"] for c in checks), key=lambda s: _RANK[s]) if checks else "unknown"
    out = {"ok": True, "schema": SCHEMA, "checked_at": _iso(n), "overall": overall, "checks": checks}
    try:
        from axoltek.swarm.stateio import replace_retry
        p = path(eng)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(f".selfcheck-{n.strftime('%H%M%S')}.tmp")
        tmp.write_text(json.dumps(out, indent=2, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
        replace_retry(tmp, p)
    except Exception:
        out["saved"] = False
    try:
        from axoltek.alerting import audit
        audit.append(eng, "selfcheck_run", {"overall": overall,
                                            "states": {c["id"]: c["state"] for c in checks}}, now=n)
    except Exception:
        pass
    return out


def last(eng: PathLike) -> Dict[str, Any]:
    """The stored result, or ``{"ok": True, "checks": [], "overall": "unknown"}``."""
    try:
        doc = json.loads(path(eng).read_text(encoding="utf-8"))
        if isinstance(doc, dict) and doc.get("schema") == SCHEMA and isinstance(doc.get("checks"), list) \
                and doc.get("overall") in STATES:
            return {"ok": True, "schema": SCHEMA, "checked_at": doc.get("checked_at"), "overall": doc["overall"],
                    "checks": [c for c in doc["checks"] if isinstance(c, dict) and c.get("id") in CHECKS
                               and c.get("state") in STATES]}
    except Exception:
        pass
    return {"ok": True, "checks": [], "overall": "unknown"}


__all__ = ["SCHEMA", "CHECKS", "STATES", "PROBE", "VERSION_PROBE", "ADDRESSES", "run", "last", "path"]
