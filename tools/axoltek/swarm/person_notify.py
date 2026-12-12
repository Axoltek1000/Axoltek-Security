# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Tell the first person when an unattended pass left a card that needs them (design 5.1, Wave 4).

Watch passes (light, sweep, full, event-driven, and the one-shot pass of the Windows task) run with nobody at the
app. When such a pass leaves a **new** approval card waiting for a decision, the first person gets one short message
on their own phone channel from "Alerts and second person" (``alerting.json``, set up in the GUI).

The message is a Tier-1 notice built only by :func:`axoltek.alerting.notify.build_message`: engagement short id,
severity ``medium``, event class ``manual_action_required``, an ``EVT-`` id and **no link** (the decision is made in
the app). No device, address, name or card text is ever sent.

Fail-safe rules:

* no ``alerting.json`` or no first person with a channel: nothing is sent (``not_set_up``), the cards are still
  remembered so turning alerts on later does not send a burst for old cards;
* at most one message per ``MIN_GAP_S`` (cards that arrive meanwhile are told in the next message) and at most
  ``DAILY_CAP`` a day;
* the sender is injectable; tests always pass a fake (the default sends through the alert channel itself).

State lives in ``swarm/notify-state.json`` (card ids already told, last send time, today's count).
"""

from __future__ import annotations

import secrets
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Union

from axoltek.swarm import SWARM_DIRNAME
from axoltek.swarm.stateio import atomic_write, iso, now_utc, parse_ts, read_json

STATE_SCHEMA = "axoltek.swarm.notify-state/1"
MIN_GAP_S = 15 * 60
DAILY_CAP = 6
MAX_REMEMBERED = 500
SEVERITY = "medium"
EVENT_CLASS = "manual_action_required"
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

Sender = Callable[[Mapping[str, Any], Mapping[str, str]], Any]


def state_path(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / "notify-state.json"


def _first_person(cfg: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The first-slot approver (``approver-first``), else the first listed one, when it has a channel."""
    apps = [dict(a) for a in cfg.get("approvers") or [] if isinstance(a, Mapping) and a.get("channels")]
    for a in apps:
        if str(a.get("id") or "") == "approver-first":
            return a
    return apps[0] if apps else None


def _default_sender(eng: Union[str, Path], cfg: Mapping[str, Any]) -> Sender:
    from axoltek.swarm.cosign import _default_send
    return _default_send(eng, cfg)


#: Seam for tests (the test suite replaces it with a recording fake so nothing leaves the computer).
DEFAULT_SENDER_FACTORY: Callable[[Union[str, Path], Mapping[str, Any]], Sender] = _default_sender


def _load_state(eng: Union[str, Path]) -> Dict[str, Any]:
    doc = read_json(state_path(eng))
    if not isinstance(doc, dict) or doc.get("schema") != STATE_SCHEMA:
        doc = {"schema": STATE_SCHEMA, "told": [], "last_sent_at": None, "day": None, "sent_today": 0}
    if not isinstance(doc.get("told"), list):
        doc["told"] = []
    return doc


def notify_new_cards(eng: Union[str, Path], *, send: Optional[Sender] = None,
                     now: Optional[datetime] = None) -> Dict[str, Any]:
    """Send one notice when cards waiting for a person appeared since the last notice.

    Returns ``{"ok": True, "status": "none|sent|not_set_up|too_soon|daily_cap|send_failed", "new": int}``."""
    from axoltek.swarm import hitl_queue
    n = now_utc(now)
    try:
        current = hitl_queue.pending_card_ids(eng, now=n)
        st = _load_state(eng)
        told = set(map(str, st["told"]))
        new = [c for c in current if c not in told]
        if not new:
            # Forget cards that were decided or expired, so the file stays small.
            st["told"] = [c for c in st["told"] if c in set(current)][-MAX_REMEMBERED:]
            atomic_write(state_path(eng), st)
            return {"ok": True, "status": "none", "new": 0}
        day = n.strftime("%Y-%m-%d")
        if st.get("day") != day:
            st["day"], st["sent_today"] = day, 0
        last = parse_ts(st.get("last_sent_at"))
        if last is not None and (n - last).total_seconds() < MIN_GAP_S:
            return {"ok": True, "status": "too_soon", "new": len(new)}       # told in the next message
        status = "sent"
        from axoltek.alerting import config as acfg
        if not acfg.config_path(eng).is_file():
            status = "not_set_up"
        else:
            cfg = acfg.load(eng)
            person = _first_person(cfg)
            if person is None:
                status = "not_set_up"
            elif int(st.get("sent_today") or 0) >= DAILY_CAP:
                status = "daily_cap"
            else:
                from axoltek.alerting import notify
                evt = "EVT-" + "".join(secrets.choice(_ALPHABET) for _ in range(8))
                msg = notify.build_message(acfg.short_id(cfg), SEVERITY, EVENT_CLASS, evt)
                sender = send or DEFAULT_SENDER_FACTORY(eng, cfg)
                try:
                    ok = bool(sender(person, msg))
                except Exception:
                    ok = False
                if not ok:
                    return {"ok": True, "status": "send_failed", "new": len(new)}   # tried again next pass
                st["last_sent_at"] = iso(n)
                st["sent_today"] = int(st.get("sent_today") or 0) + 1
        if status == "daily_cap":
            return {"ok": True, "status": status, "new": len(new)}
        st["told"] = (list(st["told"]) + new)[-MAX_REMEMBERED:]
        atomic_write(state_path(eng), st)
        return {"ok": True, "status": status, "new": len(new)}
    except Exception:
        return {"ok": False, "status": "error", "new": 0}
