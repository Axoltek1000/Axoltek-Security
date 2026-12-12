# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Patch rings, maintenance windows and the auto-patch policy (roadmap RINGS).

A pure planning / decision engine plus a hash-chained audit log. It NEVER
executes anything: every step it produces (snapshot, pre-check, dry-run,
command, post-check, rollback) is handed to the existing Tier-2
human-in-the-loop path, and catalogue commands are bound to their approval by
the SHA-256 of the exact argv (see axoltek.remediation.catalogue).

Locked decision (roadmap section 2, "Patching"):
  * HITL with staged rings (pilot -> broad -> prod), a pre-flight snapshot,
    automatic rollback when the post-check fails, and maintenance windows.
  * Automatic patching ONLY when ALL of these hold:
        (KEV or critical)  AND  asset class in the operator allow-list
        AND  inside the asset's maintenance window
        AND  the asset is NOT in the never-auto-touch class
             (domain controller, backup, hypervisor, OT).
    Anything else needs a named approval; never-auto-touch assets need Tier 3.
  * "auto_eligible" still runs through the HITL runner, using a signed Tier-2
    policy approval (trust/policy.py ``policy:<hash>``), never an LLM decision.

Inputs (all optional, absent => "not assessed", never a crash):
  <engagement>/intel/kev-emergency.json   (shared contract, intel lane)
  <engagement>/assets/inventory.json      (asset list)
  <engagement>/patch/rings.json           (operator ring / window / policy config)
Outputs:
  <engagement>/patch/rollout-plan.json
  <engagement>/patch/rings-audit.jsonl    (hash-chained)
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone, tzinfo
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from axoltek.remediation.assets import (
    asset_class,
    asset_key,
    asset_os,
    never_auto_touch_reasons,
)
from axoltek.remediation.audit import append_audit
from axoltek.safety.never_touch import classify as _nt_classify
from axoltek.safety.never_touch import never_touch_flagged as _nt_flagged

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_OFFSET_RE = re.compile(r"^(?:UTC|GMT)?([+-])(\d{1,2}):?(\d{2})$", re.I)
_HHMM_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_LV_RE = re.compile(r"^/dev/[A-Za-z0-9][A-Za-z0-9/_.+-]{0,127}$")
_SIZE_RE = re.compile(r"^[1-9][0-9]{0,4}[MGmg]$")
CRITICAL_SEVERITIES = {"critical"}

AUDIT_REL = Path("patch") / "rings-audit.jsonl"
PLAN_REL = Path("patch") / "rollout-plan.json"
CONFIG_REL = Path("patch") / "rings.json"
KEV_REL = Path("intel") / "kev-emergency.json"
MAP_REL = Path("patch") / "remediation-map.json"


# ---------------------------------------------------------------------------
# Time zones and maintenance windows
# ---------------------------------------------------------------------------
def resolve_tz(name: str) -> Optional[tzinfo]:
    """UTC, fixed offsets (+12:00, UTC-05:00) or an IANA name.

    Returns None when an IANA zone is unavailable (Windows without the tzdata
    package). Callers treat None as "window closed" - fail safe.
    """
    n = str(name or "").strip()
    if n.upper() in ("UTC", "Z", "GMT", "ETC/UTC"):
        return timezone.utc
    m = _OFFSET_RE.match(n)
    if m:
        sign = 1 if m.group(1) == "+" else -1
        hours, minutes = int(m.group(2)), int(m.group(3))
        if hours > 14 or minutes > 59:
            return None
        return timezone(sign * timedelta(hours=hours, minutes=minutes))
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(n)
    except Exception:
        return None


@dataclass
class MaintenanceWindow:
    name: str
    timezone: str = "UTC"
    days: List[str] = field(default_factory=lambda: list(DAYS))
    start: str = "02:00"
    duration_minutes: int = 180

    def __post_init__(self) -> None:
        if not _HHMM_RE.match(self.start):
            raise ValueError(f"window {self.name}: start must be HH:MM")
        self.days = [d.lower()[:3] for d in self.days]
        bad = [d for d in self.days if d not in DAYS]
        if bad:
            raise ValueError(f"window {self.name}: unknown day(s) {bad}")
        if not (0 < int(self.duration_minutes) <= 24 * 60):
            raise ValueError(f"window {self.name}: duration must be 1..1440 minutes")

    def _start_on(self, d: date, tz: tzinfo) -> datetime:
        hh, mm = (int(x) for x in self.start.split(":"))
        return datetime.combine(d, time(hh, mm), tzinfo=tz)

    def is_open(self, now: datetime) -> Tuple[bool, str]:
        if now.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        tz = resolve_tz(self.timezone)
        if tz is None:
            return False, f"time zone '{self.timezone}' unavailable (install tzdata); window treated as closed"
        local = now.astimezone(tz)
        dur = timedelta(minutes=int(self.duration_minutes))
        for back in (0, 1):  # a window that started yesterday may cross midnight
            d = local.date() - timedelta(days=back)
            if DAYS[d.weekday()] not in self.days:
                continue
            s = self._start_on(d, tz)
            if s <= local < s + dur:
                return True, f"inside window '{self.name}' ({s.isoformat()} + {self.duration_minutes} min)"
        return False, f"outside window '{self.name}'"

    def next_open(self, now: datetime) -> Optional[datetime]:
        tz = resolve_tz(self.timezone)
        if tz is None:
            return None
        if self.is_open(now)[0]:
            return now
        local = now.astimezone(tz)
        for ahead in range(0, 8):
            d = local.date() + timedelta(days=ahead)
            if DAYS[d.weekday()] not in self.days:
                continue
            s = self._start_on(d, tz)
            if s > local:
                return s
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "timezone": self.timezone, "days": self.days,
                "start": self.start, "duration_minutes": self.duration_minutes}


# ---------------------------------------------------------------------------
# Rings and policy
# ---------------------------------------------------------------------------
@dataclass
class Ring:
    name: str
    order: int
    window: str = "default"
    asset_keys: List[str] = field(default_factory=list)
    classes: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    soak_hours: int = 24
    min_success_rate: float = 1.0
    max_failures: int = 0

    def matches(self, asset: Dict[str, Any]) -> bool:
        if asset_key(asset) in self.asset_keys or str(asset.get("ip", "")) in self.asset_keys:
            return True
        if self.classes and asset_class(asset) in [c.lower() for c in self.classes]:
            return True
        tags = {str(t).lower() for t in (asset.get("tags") or [])}
        return bool(self.tags and tags & {t.lower() for t in self.tags})

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class AutoPatchPolicy:
    """Operator allow-list. Empty by default: nothing is auto-eligible until an
    operator names low-risk asset classes (e.g. ["workstation", "kiosk"])."""
    allowed_asset_classes: List[str] = field(default_factory=list)
    critical_severities: List[str] = field(default_factory=lambda: sorted(CRITICAL_SEVERITIES))

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


DEFAULT_RINGS = [
    Ring("pilot", 0, soak_hours=24, min_success_rate=1.0, max_failures=0, tags=["pilot", "ring:pilot"]),
    Ring("broad", 1, soak_hours=48, min_success_rate=0.95, max_failures=1, tags=["broad", "ring:broad"]),
    Ring("prod", 2, soak_hours=0, min_success_rate=0.95, max_failures=1, tags=["prod", "ring:prod"]),
]


@dataclass
class RingConfig:
    rings: List[Ring]
    windows: Dict[str, MaintenanceWindow]
    policy: AutoPatchPolicy

    def ring(self, name: str) -> Optional[Ring]:
        for r in self.rings:
            if r.name == name:
                return r
        return None

    def window_for(self, ring: Ring, asset: Optional[Dict[str, Any]] = None) -> Optional[MaintenanceWindow]:
        name = str((asset or {}).get("maintenance_window") or ring.window)
        return self.windows.get(name)


def default_config() -> RingConfig:
    return RingConfig(
        rings=[Ring(**r.to_dict()) for r in DEFAULT_RINGS],
        windows={"default": MaintenanceWindow("default", "UTC", list(DAYS), "02:00", 180)},
        policy=AutoPatchPolicy(),
    )


def load_ring_config(source: Optional[Union[str, Path, Dict[str, Any]]] = None) -> RingConfig:
    """Load operator config (dict or JSON path). Missing => defaults.

    Shape: {"rings":[{name,order,window,asset_keys,classes,tags,soak_hours,
    min_success_rate,max_failures}], "windows":[{name,timezone,days,start,
    duration_minutes}], "auto_patch":{"allowed_asset_classes":[...]}}
    """
    if source is None:
        return default_config()
    if isinstance(source, (str, Path)):
        p = Path(source)
        if not p.exists():
            return default_config()
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    else:
        data = source
    cfg = default_config()
    if data.get("rings"):
        cfg.rings = sorted((Ring(**r) for r in data["rings"]), key=lambda r: r.order)
    if data.get("windows"):
        cfg.windows = {w["name"]: MaintenanceWindow(**w) for w in data["windows"]}
    ap = data.get("auto_patch") or {}
    cfg.policy = AutoPatchPolicy(
        allowed_asset_classes=[str(c).lower() for c in ap.get("allowed_asset_classes", [])],
        critical_severities=[str(c).lower() for c in ap.get("critical_severities", sorted(CRITICAL_SEVERITIES))],
    )
    return cfg


def assign_ring(asset: Dict[str, Any], cfg: RingConfig) -> Ring:
    """Explicit asset['ring'] wins, then the first matching ring, else the last
    (most conservative = prod) ring."""
    explicit = str(asset.get("ring") or "").lower()
    if explicit:
        r = cfg.ring(explicit)
        if r:
            return r
    for r in cfg.rings:
        if r.matches(asset):
            return r
    return cfg.rings[-1]


# ---------------------------------------------------------------------------
# Auto-patch decision
# ---------------------------------------------------------------------------
def decide_auto_patch(
    item: Dict[str, Any],
    asset: Dict[str, Any],
    cfg: RingConfig,
    now: datetime,
    *,
    entry_tier: Optional[int] = None,
) -> Dict[str, Any]:
    """Decision table (see module docstring). Returns
    {"mode": "auto_eligible"|"approval_required", "required_tier": 2|3,
     "reasons": [...], "checks": {...}}."""
    reasons: List[str] = []
    nat = list(never_auto_touch_reasons(asset))
    # The intel lane (kev_fastlane) stamps its own never_auto_touch verdict on the item; it can
    # see facts the inventory record here may lack, so it is OR-ed in and can never be ignored.
    if (_nt_flagged(item) or bool(item.get("never_auto_touch"))) and "explicit" not in nat:
        nat.insert(0, "explicit")
    # The item's own asset key (hostname or ip) is classified too: a dc01 / esxi01 key with no
    # matching inventory record still blocks automation.
    for cls in _nt_classify({"name": item.get("asset")} if item.get("asset") else None):
        if cls not in nat:
            nat.append(cls)
    sev = str(item.get("severity", "")).lower()
    kev = bool(item.get("kev")) or bool(item.get("kev_date_added"))
    kev_or_critical = kev or sev in set(cfg.policy.critical_severities)
    cls = asset_class(asset)
    class_allowed = cls in set(cfg.policy.allowed_asset_classes)
    ring = assign_ring(asset, cfg)
    window = cfg.window_for(ring, asset)
    if window is None:
        window_open, wreason = False, f"no maintenance window named '{asset.get('maintenance_window') or ring.window}'"
    else:
        window_open, wreason = window.is_open(now)
    tier = 2
    if nat:
        tier = 3
        reasons.append("never-auto-touch asset (" + ", ".join(nat) + "): automation disabled, Tier-3 change ticket required")
    if entry_tier and entry_tier >= 3:
        tier = 3
        reasons.append("catalogue entry is Tier 3")
    if not kev_or_critical:
        reasons.append("not KEV and not critical")
    if not class_allowed:
        reasons.append(f"asset class '{cls}' is not in the auto-patch allow-list")
    if not window_open:
        reasons.append(wreason)
    auto = bool(kev_or_critical and class_allowed and window_open and not nat and tier < 3)
    if auto:
        reasons = ["KEV/critical on an allow-listed asset class inside its window: auto-eligible via signed Tier-2 policy (HITL runner)"]
    return {
        "mode": "auto_eligible" if auto else "approval_required",
        "required_tier": tier,
        "reasons": reasons,
        "checks": {
            "kev_or_critical": kev_or_critical,
            "asset_class": cls,
            "class_allowed": class_allowed,
            "window_open": window_open,
            "never_auto_touch": nat,
        },
        "ring": ring.name,
    }


# ---------------------------------------------------------------------------
# Pre-flight snapshot step
# ---------------------------------------------------------------------------
def preflight_snapshot_step(asset: Dict[str, Any], now: datetime) -> Dict[str, Any]:
    """Generate (never run) the pre-flight snapshot / restore-point step."""
    stamp = now.astimezone(timezone.utc).strftime("%Y%m%d%H%M")
    method = str(asset.get("snapshot") or "").lower()
    os_tok = asset_os(asset)
    if not method:
        method = {"windows": "restore_point", "macos": "apfs"}.get(os_tok, "vm")
    base = {"kind": "snapshot", "method": method, "execution": "hitl", "asset": asset_key(asset)}
    if method == "restore_point":
        base["argv"] = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                        "Checkpoint-Computer -Description 'Axoltek pre-patch' -RestorePointType MODIFY_SETTINGS"]
        base["notes"] = "Windows client restore point. Windows Server has no System Restore: use method 'vm'."
    elif method == "lvm":
        lv = str(asset.get("lv_path") or "")
        size = str(asset.get("snapshot_size") or "5G")
        if not _LV_RE.match(lv) or not _SIZE_RE.match(size):
            base.update({"blocked": True, "notes": "LVM snapshot needs a valid lv_path (/dev/vg/lv) and snapshot_size (e.g. 5G)."})
        else:
            base["argv"] = ["lvcreate", "--snapshot", "--name", f"axoltek-prepatch-{stamp}", "--size", size, lv]
            base["restore_argv"] = ["lvconvert", "--merge", f"{lv.rsplit('/', 1)[0]}/axoltek-prepatch-{stamp}"]
    elif method == "btrfs":
        base["argv"] = ["btrfs", "subvolume", "snapshot", "-r", "/", f"/.snapshots/axoltek-prepatch-{stamp}"]
        base["notes"] = "Read-only root snapshot; restore by booting into / promoting the snapshot."
    elif method == "snapper":
        base["argv"] = ["snapper", "create", "--type", "pre", "--description", "axoltek pre-patch", "--print-number"]
        base["notes"] = "Restore with 'snapper undochange <pre>..<post>' or snapper rollback."
    elif method == "apfs":
        base["argv"] = ["tmutil", "localsnapshot"]
        base["notes"] = "APFS local snapshot; restore from Recovery / Time Machine."
    else:
        base.update({"method": "vm", "hook": "vm_snapshot",
                     "notes": "Operator takes a hypervisor snapshot of this VM through their own tooling "
                              "(Axoltek never automates hypervisors). Record the snapshot id in the change ticket."})
    return base


# ---------------------------------------------------------------------------
# KEV emergency input (shared contract)
# ---------------------------------------------------------------------------
def _is_synthetic(obj: Any) -> bool:
    """Demo / synthetic provenance stamp (same rule as report.ai_readiness / report.model)."""
    if not isinstance(obj, dict):
        return False
    flag = str(obj.get("synthetic", "")).strip().lower() == "true"
    return flag or obj.get("demo_mode") is True or obj.get("demoMode") is True


def load_kev_emergency(engagement_dir: Union[str, Path], *, include_synthetic: bool = False) -> Dict[str, Any]:
    """Read <engagement>/intel/kev-emergency.json. Absent/invalid => not assessed.

    Only ``state: open`` items that are still detected are returned. Synthetic / demo-stamped
    data never drives a real patch plan: a stamped file is "not assessed" and stamped items are
    skipped, unless ``include_synthetic`` (demo runs only).
    """
    p = Path(engagement_dir) / KEV_REL
    if not p.exists():
        return {"assessed": False, "items": [], "reason": "Not assessed (no intel/kev-emergency.json)"}
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        return {"assessed": False, "items": [], "reason": f"Not assessed (kev-emergency.json unreadable: {exc})"}
    if not isinstance(data, dict):
        return {"assessed": False, "items": [], "reason": "Not assessed (kev-emergency.json is not an object with 'items')"}
    if _is_synthetic(data) and not include_synthetic:
        return {"assessed": False, "items": [], "reason": "Not assessed (kev-emergency.json is stamped synthetic/demo)"}
    items = [i for i in (data.get("items") or []) if isinstance(i, dict)]
    out = []
    for i in items:
        if str(i.get("state", "open")).lower() not in ("open",):
            continue
        if _is_synthetic(i) and not include_synthetic:
            continue
        # Items the intel engine no longer re-detects are kept for history only (still_detected: false):
        # never plan a patch for them (WS-intel request 7).
        if i.get("still_detected") is False:
            continue
        j = dict(i)
        j["kev"] = True
        j.setdefault("severity", "critical")
        out.append(j)
    return {"assessed": True, "items": out, "reason": ""}


def load_inventory(engagement_dir: Union[str, Path]) -> List[Dict[str, Any]]:
    p = Path(engagement_dir) / "assets" / "inventory.json"
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return []
    if isinstance(data, dict):
        data = data.get("assets") or data.get("hosts") or []
    return [a for a in data if isinstance(a, dict)]


def _find_asset(key: str, assets: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    for a in assets:
        if key and key in (asset_key(a), str(a.get("ip", "")), str(a.get("hostname", ""))):
            return a
    return {"asset_key": key or "unknown"}


# ---------------------------------------------------------------------------
# Rollout plan
# ---------------------------------------------------------------------------
def _catalogue_steps(item: Dict[str, Any], catalogue: Any) -> Tuple[List[Dict[str, Any]], Optional[int], Optional[str]]:
    """Render catalogue steps for an item with entry_id/params. Returns
    (steps, entry_tier, blocked_reason)."""
    from axoltek.remediation.catalogue import CatalogueError, render_entry

    entry_id = item.get("entry_id")
    if not entry_id or catalogue is None:
        return [{"kind": "guidance", "text": "No catalogue entry selected: follow the vendor advisory (Tier-1 guidance)."}], None, None
    try:
        r = render_entry(catalogue, entry_id, item.get("params") or {})
    except CatalogueError as exc:
        return [], None, str(exc)
    steps: List[Dict[str, Any]] = []
    if r.precheck:
        steps.append({"kind": "precheck", "argv": r.precheck})
    if r.dry_run:
        steps.append({"kind": "dry_run", "argv": r.dry_run})
    steps.append({"kind": "command", "argv": r.command, "argv_sha256": r.argv_sha256, "stdin": r.stdin})
    if r.postcheck:
        steps.append({"kind": "postcheck", "argv": r.postcheck})
    steps.append({"kind": "rollback", "on": "postcheck_failed", "method": r.rollback_method,
                  "argv": r.rollback, "argv_sha256": r.rollback_sha256, "notes": r.rollback_notes})
    blocked = None
    if not catalogue.tier2_allowed:
        blocked = "catalogue unsigned or invalid: " + catalogue.signature_reason
    elif r.rollback_method == "argv" and not r.rollback:
        blocked = "rollback could not be rendered (supply previous_version)"
    return steps, r.tier if not r.domain_wide else 3, blocked


def build_rollout_plan(
    items: Iterable[Dict[str, Any]],
    assets: Sequence[Dict[str, Any]],
    *,
    cfg: Optional[RingConfig] = None,
    catalogue: Any = None,
    now: Optional[datetime] = None,
    engagement_dir: Optional[Union[str, Path]] = None,
    write: bool = False,
) -> Dict[str, Any]:
    """Plan a staged rollout. ``items`` use the kev-emergency shape plus
    optional ``entry_id`` / ``params`` / ``severity``."""
    now = now or datetime.now(timezone.utc)
    cfg = cfg or default_config()
    by_ring: Dict[str, List[Dict[str, Any]]] = {r.name: [] for r in cfg.rings}
    for item in items:
        asset = _find_asset(str(item.get("asset", "")), assets)
        steps, entry_tier, blocked = _catalogue_steps(item, catalogue)
        decision = decide_auto_patch(item, asset, cfg, now, entry_tier=entry_tier)
        if blocked:
            decision["mode"] = "blocked"
            decision["reasons"].insert(0, blocked)
        ring = cfg.ring(decision["ring"]) or cfg.rings[-1]
        window = cfg.window_for(ring, asset)
        full_steps = [preflight_snapshot_step(asset, now)] + steps
        by_ring[ring.name].append({
            "asset": asset_key(asset),
            "cve": item.get("cve"),
            "product": item.get("product"),
            "entry_id": item.get("entry_id"),
            "due_by": item.get("due_by"),
            "decision": decision,
            "maintenance_window": window.to_dict() if window else None,
            "next_window_start": (window.next_open(now).isoformat() if window and window.next_open(now) else None),
            "steps": full_steps,
        })
    plan = {
        "generated_at": now.isoformat(),
        "review_banner": "REVIEW-BEFORE-RUN: this is a plan. Nothing executes without the Tier-2 HITL path.",
        "catalogue_signed": bool(getattr(catalogue, "signature_valid", False)),
        "rings": [{"name": r.name, "order": r.order, "soak_hours": r.soak_hours,
                   "min_success_rate": r.min_success_rate, "max_failures": r.max_failures,
                   "items": by_ring[r.name]} for r in cfg.rings],
        "summary": {
            "items": sum(len(v) for v in by_ring.values()),
            "auto_eligible": sum(1 for v in by_ring.values() for i in v if i["decision"]["mode"] == "auto_eligible"),
            "approval_required": sum(1 for v in by_ring.values() for i in v if i["decision"]["mode"] == "approval_required"),
            "blocked": sum(1 for v in by_ring.values() for i in v if i["decision"]["mode"] == "blocked"),
            "never_auto_touch": sum(1 for v in by_ring.values() for i in v if i["decision"]["checks"]["never_auto_touch"]),
        },
    }
    if engagement_dir is not None:
        append_audit(Path(engagement_dir) / AUDIT_REL, "plan_generated",
                     {"summary": plan["summary"], "catalogue_signed": plan["catalogue_signed"]}, now=now)
        if write:
            out = Path(engagement_dir) / PLAN_REL
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(plan, indent=2, ensure_ascii=False), encoding="utf-8")
    return plan


def plan_from_engagement(engagement_dir: Union[str, Path], *, catalogue: Any = None,
                         now: Optional[datetime] = None, write: bool = True) -> Dict[str, Any]:
    """Convenience: kev-emergency.json + inventory.json + patch/rings.json -> plan."""
    eng = Path(engagement_dir)
    kev = load_kev_emergency(eng)
    # Optional operator mapping: <engagement>/patch/remediation-map.json
    # {"<cve>|<asset>" or "<cve>": {"entry_id": "...", "params": {...}}}. Chosen by a
    # human, never by an LLM; parameters are still validated by the catalogue.
    mp = eng / MAP_REL
    mapping: Dict[str, Any] = {}
    if mp.exists():
        try:
            mapping = json.loads(mp.read_text(encoding="utf-8-sig")) or {}
        except (OSError, ValueError):
            mapping = {}
        if not isinstance(mapping, dict):
            mapping = {}
    for it in kev["items"]:
        m = mapping.get(f"{it.get('cve')}|{it.get('asset')}") or mapping.get(str(it.get("cve")))
        if isinstance(m, dict) and not it.get("entry_id"):
            it["entry_id"] = m.get("entry_id")
            it["params"] = m.get("params") or {}
    # A malformed operator rings.json falls back to the defaults (empty
    # auto-patch allow-list = most conservative) instead of crashing the run.
    cfg_error = None
    try:
        cfg = load_ring_config(eng / CONFIG_REL)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        cfg, cfg_error = default_config(), f"patch/rings.json invalid ({exc}); using defaults"
    plan = build_rollout_plan(kev["items"], load_inventory(eng), cfg=cfg,
                              catalogue=catalogue, now=now, engagement_dir=eng, write=write)
    if cfg_error:
        plan["ring_config_error"] = cfg_error
    plan["kev_emergency"] = {"assessed": kev["assessed"], "reason": kev["reason"]}
    return plan


# ---------------------------------------------------------------------------
# Post-check -> auto-rollback, and ring promotion
# ---------------------------------------------------------------------------
def rollback_decision(
    result: Dict[str, Any],
    approved_rollback_sha256: Optional[str] = None,
    rollback_argv: Optional[List[str]] = None,
    *,
    engagement_dir: Optional[Union[str, Path]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Decide whether the HITL runner must roll back after a step.

    Rollback is required when the command exit code is non-zero or the
    post-check failed / is missing. The rollback argv is only returned if it
    matches the SHA-256 bound into the original approval (``rollbackSha256``);
    otherwise a human must handle it.
    """
    from axoltek.remediation.catalogue import argv_sha256

    failed = (result.get("exit_code", 0) not in (0, None)) or (result.get("postcheck_passed") is not True)
    if not failed:
        out = {"action": "none", "reason": "post-check passed"}
    elif not rollback_argv:
        out = {"action": "manual_rollback", "reason": "post-check failed; no argv rollback (snapshot restore by operator)"}
    elif approved_rollback_sha256 and argv_sha256(rollback_argv) == approved_rollback_sha256:
        out = {"action": "rollback", "argv": list(rollback_argv), "argv_sha256": approved_rollback_sha256,
               "reason": "post-check failed; running the pre-approved rollback"}
    else:
        out = {"action": "manual_rollback", "reason": "post-check failed; rollback argv does not match the approved hash"}
    if engagement_dir is not None:
        append_audit(Path(engagement_dir) / AUDIT_REL, "rollback_decision",
                     {"asset": result.get("asset"), "entry_id": result.get("entry_id"), **{k: v for k, v in out.items() if k != "argv"}},
                     now=now)
    return out


def promotion_decision(
    ring: Ring,
    results: Sequence[Dict[str, Any]],
    ring_started_at: datetime,
    now: datetime,
    *,
    engagement_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Can the next ring start? results: [{"asset","state": succeeded|failed|rolled_back|pending}]"""
    reasons: List[str] = []
    total = len(results)
    states = [str(r.get("state", "pending")).lower() for r in results]
    failures = sum(1 for s in states if s in ("failed", "rolled_back"))
    pending = sum(1 for s in states if s == "pending")
    succeeded = sum(1 for s in states if s == "succeeded")
    rate = (succeeded / total) if total else 0.0
    halt = failures > ring.max_failures
    if total == 0:
        reasons.append("ring has no results yet")
    if pending:
        reasons.append(f"{pending} asset(s) still pending")
    if halt:
        reasons.append(f"{failures} failure(s) exceed max_failures={ring.max_failures}: halt rollout")
    if total and rate < ring.min_success_rate:
        reasons.append(f"success rate {rate:.2f} below {ring.min_success_rate:.2f}")
    soak_end = ring_started_at + timedelta(hours=ring.soak_hours)
    if now < soak_end:
        reasons.append(f"soak period not finished (until {soak_end.isoformat()})")
    promote = not reasons
    out = {"ring": ring.name, "promote": promote, "halt": halt, "success_rate": round(rate, 4),
           "failures": failures, "reasons": reasons or ["all promotion rules met"]}
    if engagement_dir is not None:
        append_audit(Path(engagement_dir) / AUDIT_REL, "promotion_decision", out, now=now)
    return out
