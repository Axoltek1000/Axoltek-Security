# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Axoltek v2.9.3 / v2.9.4 on-device acceptance checks (timing audit, section 6).

Runs the receive-only menu items on a connected Axoltek handheld over the USB serial link and
checks the run contract end to end:

    run_specs (default_ms) -> run_start {menu, sub} (expect_seq) -> poll run_status every 1 s
    until run.last.seq >= expect_seq -> elapsed >= 95 % of default_ms, outcome DONE or
    NOTHING FOUND, stop_why "" -> analysis_get(run.last.analysis_id) has the expected record
    type, a duration and a verdict.

Plus a negative check (run_stop 100 ms after the start must end with stop_why "rpc_run_stop")
and the fault rule: a run that ends ERROR is reported NOT EVALUATED, never as a pass.

Safety (enforced in code, not only documented):
  * ``--port`` is required. Ports that belong to other equipment can be listed in the
    AXOLTEK_REFUSED_PORTS environment variable (comma separated) or with ``--refuse-port``;
    a listed port is refused before anything is opened. The list is empty by default.
  * Only RECEIVE items are ever started. Transmit-class and protected items (the device's own
    transmit-class list, gui_server RF_TRANSMIT_SUBMENUS and RUN_START_PROTECTED) are refused
    before anything is sent, and only an allow-list of read / run-control commands is sent.
  * The pairing PIN comes from ``--pin`` or AXOLTEK_PAIR_PIN (the operator types it); without
    it the USB-only "AUTO" pairing is used. The PIN and any session token are never printed.

v2.9.4 Bluetooth mode: a BLE item started in normal mode (and a Wi-Fi / voice item started in
Bluetooth mode) answers ``{"restarting": true, "expect_seq": N, ...}`` and the device restarts.
The harness then closes the port, waits for the SAME port to come back (never another one, never
a refused port), pairs again, and follows run_status until run.last.seq >= N as usual. Stale lines from
the previous command are drained before every request, so a late reply is never read as the
answer to the next command.

Usage:
    python -m axoltek.rf.acceptance_v29 --port COMx [--refuse-port COMy] [--items 3/0,3/1] [--negative] [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

#: Environment variable listing ports this harness must never open (comma separated), for
#: example ports used by other serial equipment on the same workstation. Empty by default.
REFUSED_PORTS_ENV = "AXOLTEK_REFUSED_PORTS"

#: Ports added with --refuse-port for this process (in addition to the environment list).
_EXTRA_REFUSED: set = set()

#: Commands the harness may send. Nothing else ever leaves this process.
ALLOWED_COMMANDS = frozenset({
    "verify_pair_code", "run_specs", "run_start", "run_status", "run_stop", "analysis_list", "analysis_get",
})

#: v2.9.4: how long the harness waits for the device to come back after a mode restart.
RESTART_WAIT_S = 45.0
RESTART_SETTLE_S = 2.0
RESTART_POLL_S = 1.0

#: Mirrors firmware isTransmitClassItem() and gui_server.RF_TRANSMIT_SUBMENUS (menu -> subs).
#: BadBLE (3, 3) stays transmit-class by project decision even though it only scans.
TRANSMIT_ITEMS: Dict[int, Tuple[int, ...]] = {
    0: (2, 10), 1: (3, 4), 2: (2,), 3: (3,), 4: (1, 2, 3, 4, 5), 5: (0, 1),
}
#: Mirrors gui_server.RUN_START_PROTECTED (Factory Reset, Power Off).
PROTECTED_ITEMS: Dict[int, Tuple[int, ...]] = {8: (13, 14)}

#: Receive-only timed items: (menu, sub) -> (record type, label). Items that connect out
#: (WireGuard, Ask Ollama), probe a card with keys (MIFARE audit) or open a picker are left out.
RECEIVE_ITEMS: Dict[Tuple[int, int], Tuple[str, str]] = {
    (0, 0): ("wifi_scan", "Wi-Fi scan (3 passes)"),
    (0, 1): ("wifi_sniff", "Probe / EAPOL sniff"),
    (0, 3): ("wids", "Deauth / WIDS check"),
    (0, 5): ("lan", "LAN baseline sweep"),
    (0, 7): ("lan", "LAN devices sweep"),
    (0, 8): ("netdiag", "Net diagnostics"),
    (1, 1): ("subghz_activity", "Sub-GHz frequency hopper"),
    (1, 2): ("subghz", "Sub-GHz capture (listen)"),
    (2, 0): ("nfc", "NFC read"),
    (3, 0): ("ble", "BLE scan"),
    (3, 1): ("ble", "Tracker / skimmer scan"),
    (3, 2): ("nrf24", "nRF24 sweep"),
    (4, 0): ("ir", "IR capture"),
    (6, 1): ("audio", "dB(A) meter"),
    (7, 0): ("field_checkpoint", "Field walk checkpoint"),
    (8, 15): ("selftest", "Hardware self-test"),
}
#: Records the capture items write only when something was captured (NOTHING FOUND writes the
#: generic run record of the same type when the firmware arms one).
CAPTURE_ONLY_RECORDS = frozenset({"subghz", "nfc", "ir"})

GOOD_OUTCOMES = frozenset({"DONE", "NOTHING FOUND"})
ELAPSED_FRACTION = 0.95
#: v2.9.4 (task B): a "bounded" item's default_ms is an upper bound: it must finish its work
#: (run.last.completed true) within default_ms * BOUNDED_SLACK.
BOUNDED_SLACK = 1.1
#: Commands whose "id" field is a PARAMETER (record id), never the correlation id.
ID_IS_PARAMETER = frozenset({"analysis_get"})
POLL_S = 1.0
NEGATIVE_STOP_AFTER_S = 0.1
NEGATIVE_ITEM = (3, 0)


class AcceptanceRefused(RuntimeError):
    """A safety rule refused the request before anything was sent."""


# ---------------------------------------------------------------------------
# Pure logic (unit-tested without a device)
# ---------------------------------------------------------------------------

def _bare_port(port: Any) -> str:
    """Upper-case port name without the Win32 device-namespace prefix (so it compares by name)."""
    return re.sub(r"^\\\\[.?]\\", "", str(port or "").strip()).upper()


def refused_ports() -> frozenset:
    """Ports this harness refuses: AXOLTEK_REFUSED_PORTS plus any --refuse-port values."""
    raw = os.environ.get(REFUSED_PORTS_ENV, "")
    names = [x for x in re.split(r"[,;\s]+", raw) if x] + list(_EXTRA_REFUSED)
    return frozenset(b for b in (_bare_port(x) for x in names) if b)


def normalise_port(port: Any) -> str:
    """Return the port name, or raise AcceptanceRefused for a missing or refused port."""
    p = str(port or "").strip()
    if not p:
        raise AcceptanceRefused("--port is required (for example --port COM3 or --port /dev/ttyACM0)")
    bare = _bare_port(p)
    if bare in refused_ports():
        raise AcceptanceRefused(f"{bare} is refused: it is not the Axoltek device")
    return p


def is_transmit_or_protected(menu: int, sub: int) -> bool:
    return sub in TRANSMIT_ITEMS.get(menu, ()) or sub in PROTECTED_ITEMS.get(menu, ())


def check_item_allowed(menu: int, sub: int) -> Tuple[str, str]:
    """(record type, label) of an allowed receive item, or raise AcceptanceRefused."""
    if is_transmit_or_protected(menu, sub):
        raise AcceptanceRefused(f"item {menu}/{sub} transmits or is protected: never started by this harness")
    if (menu, sub) not in RECEIVE_ITEMS:
        raise AcceptanceRefused(f"item {menu}/{sub} is not a receive-only acceptance item")
    return RECEIVE_ITEMS[(menu, sub)]


def parse_items(text: Optional[str]) -> List[Tuple[int, int]]:
    """'3/0,3/1' -> [(3, 0), (3, 1)]; empty -> every receive item. Unknown / unsafe items raise."""
    if not text:
        return sorted(RECEIVE_ITEMS)
    out: List[Tuple[int, int]] = []
    for tok in str(text).split(","):
        tok = tok.strip()
        if not tok:
            continue
        m = re.fullmatch(r"(\d{1,2})[/.](\d{1,2})", tok)
        if not m:
            raise AcceptanceRefused(f"bad item '{tok}': use menu/sub, for example 3/0")
        item = (int(m.group(1)), int(m.group(2)))
        check_item_allowed(*item)
        if item not in out:
            out.append(item)
    return out


def check_command_allowed(payload: Dict[str, Any]) -> None:
    cmd = str((payload or {}).get("cmd") or "")
    if cmd not in ALLOWED_COMMANDS:
        raise AcceptanceRefused(f"command '{cmd}' is not on the acceptance allow-list")
    if cmd == "run_start":
        check_item_allowed(int(payload.get("menu", -1)), int(payload.get("sub", -1)))


def default_ms_for(specs: Dict[str, Any], menu: int, sub: int) -> int:
    """default_ms of one item from a run_specs reply (0 = self-ending)."""
    try:
        return int(specs["menus"][menu][sub].get("default_ms") or 0)
    except (KeyError, IndexError, TypeError, ValueError, AttributeError):
        return 0


def mode_for(specs: Dict[str, Any], menu: int, sub: int) -> str:
    """v2.9.4: "fixed" (must run >= default_ms), "bounded" (default_ms is an upper bound) or
    "until_capture" (default_ms is the listening window; DONE on the first capture may end early)."""
    try:
        m = str(specs["menus"][menu][sub].get("mode") or "")
    except (KeyError, IndexError, TypeError, AttributeError):
        m = ""
    return m if m in RUN_MODES else "fixed"


#: Run modes the firmware reports in run_specs / run_start (v2.9.4).
RUN_MODES = ("fixed", "bounded", "until_capture")


def reply_matches(obj: Any, cmd: str, req_id: Any = None, strict_id: bool = False) -> bool:
    """v2.9.4 (task B): True when ``obj`` is the reply to the request (cmd, req_id).

    Every reply of contract-2 firmware carries the request's ``cmd`` (or ``req_cmd`` when a
    handler answered under another name) and echoes the client ``id``. A line that carries
    another cmd / id is a late reply to an EARLIER command and is discarded. A reply without
    any cmd (older firmware) is accepted, as before. ``strict_id`` (set once the device has
    echoed an id, i.e. contract-2 firmware): a reply WITHOUT our id is stale too."""
    if not isinstance(obj, dict) or "evt" in obj:
        return False
    if req_id is not None and cmd not in ID_IS_PARAMETER:
        if "id" in obj:
            return obj.get("id") == req_id
        if strict_id:
            return False
    rc = obj.get("req_cmd") or obj.get("cmd")
    if rc is None:
        return True
    return rc == cmd or obj.get("cmd") == cmd


def record_type_for(specs: Dict[str, Any], menu: int, sub: int) -> Optional[str]:
    try:
        rt = specs["menus"][menu][sub].get("record_type")
        return str(rt) if rt else None
    except (KeyError, IndexError, TypeError, AttributeError):
        return None


def run_finished(status: Dict[str, Any], expect_seq: int) -> bool:
    """True once run_status shows the run that run_start announced has ended."""
    run = (status or {}).get("run") or {}
    last = run.get("last") or {}
    try:
        seq = int(last.get("seq") or 0)
    except (TypeError, ValueError):
        return False
    return seq >= int(expect_seq) and not run.get("active") and not (status or {}).get("pending_action")


def evaluate_run(default_ms: int, last: Dict[str, Any], expected_type: str,
                 record: Optional[Dict[str, Any]], *, expect_stop_why: str = "",
                 mode: Optional[str] = None, expect_seq: Optional[int] = None) -> List[str]:
    """Problems with one finished run (empty list = pass). Pure: no I/O.

    v2.9.4 (task B): ``mode`` "fixed" (default) needs elapsed >= 95 % of default_ms; "bounded"
    needs run.last.completed true and elapsed <= default_ms * 1.1 (default_ms is an upper bound,
    finishing early is correct). ``expect_seq``: run.last and the record must belong to the run
    that run_start announced (a record of another run is never accepted)."""
    problems: List[str] = []
    outcome = str(last.get("outcome") or "")
    stop_why = str(last.get("stop_why") or "")
    try:
        elapsed = int(last.get("elapsed_ms") or 0)
    except (TypeError, ValueError):
        elapsed = 0
    if expect_stop_why:
        if stop_why != expect_stop_why:
            problems.append(f"stop_why is '{stop_why}', expected '{expect_stop_why}'")
        return problems
    if outcome == "ERROR":
        problems.append(f"outcome ERROR ({last.get('reason') or 'no reason'}): NOT EVALUATED, not a pass")
    elif outcome not in GOOD_OUTCOMES:
        problems.append(f"outcome '{outcome}' is not DONE / NOTHING FOUND")
    if stop_why:
        problems.append(f"run was stopped early (stop_why '{stop_why}')")
    if expect_seq is not None:
        try:
            last_seq = int(last.get("seq") or 0)
        except (TypeError, ValueError):
            last_seq = 0
        if last_seq != int(expect_seq):
            problems.append(f"run.last is seq {last_seq}, not the run that was started (expect_seq {expect_seq})")
    if mode == "bounded":
        if outcome in GOOD_OUTCOMES and last.get("completed") is not True:
            problems.append("bounded item did not report completed=true (timed out or older firmware)")
        if default_ms <= 0:
            problems.append("bounded item has no default_ms (upper bound) in run_specs")
        elif elapsed > BOUNDED_SLACK * default_ms:
            problems.append(f"ran {elapsed} ms, more than {int(BOUNDED_SLACK * 100)} % of the {default_ms} ms bound")
    elif mode == "until_capture":
        # v2.9.4 review: a capture item stops on the first capture (DONE early is correct);
        # NOTHING FOUND means it listened for the whole window.
        if default_ms <= 0:
            problems.append("capture item reports default_ms 0 (listening window) in run_specs")
        elif outcome == "NOTHING FOUND" and elapsed < ELAPSED_FRACTION * default_ms:
            problems.append(f"listened {elapsed} ms, less than {int(ELAPSED_FRACTION * 100)} % of the "
                            f"{default_ms} ms window, and captured nothing")
        elif outcome == "DONE" and elapsed > BOUNDED_SLACK * default_ms:
            problems.append(f"ran {elapsed} ms, more than {int(BOUNDED_SLACK * 100)} % of the {default_ms} ms window")
    elif default_ms > 0 and outcome in GOOD_OUTCOMES and elapsed < ELAPSED_FRACTION * default_ms:
        problems.append(f"ran {elapsed} ms, less than {int(ELAPSED_FRACTION * 100)} % of {default_ms} ms")
    elif mode == "fixed" and default_ms <= 0:
        problems.append("timed item reports default_ms 0 in run_specs")
    if record is None:
        if not (expected_type in CAPTURE_ONLY_RECORDS and outcome == "NOTHING FOUND"):
            problems.append(f"no analysis record (expected type '{expected_type}')")
        return problems
    rtype = str(record.get("type") or "")
    if expect_seq is not None and record.get("run_seq") is not None:
        try:
            rec_seq = int(record.get("run_seq"))
        except (TypeError, ValueError):
            rec_seq = -1
        if rec_seq != int(expect_seq):
            problems.append(f"record {record.get('id')} belongs to run seq {rec_seq}, not {expect_seq}")
    if rtype != expected_type:
        problems.append(f"record type '{rtype}', expected '{expected_type}'")
    if record.get("duration_ms") is None and expected_type not in CAPTURE_ONLY_RECORDS:
        problems.append("record has no duration_ms")
    if not str(record.get("verdict") or "").strip():
        problems.append("record has no verdict")
    return problems


def fault_is_not_evaluated(record: Dict[str, Any]) -> bool:
    """The platform rule for a faulted run: an ERROR record becomes an Info "not evaluated"
    finding that says it is NOT a pass (never a clean result)."""
    from axoltek.rf.capture_findings import analysis_to_finding   # local import: pure module
    f = analysis_to_finding(record)
    return f["severity"] == "Info" and "not evaluated" in f["title"].lower() and "NOT a pass" in f["description"]


def redact(obj: Any) -> Any:
    """Copy of a device reply without secrets (session token, pairing code, keys)."""
    secret = re.compile(r"(token|pair_code|pin|key|secret|passphrase|password)", re.I)
    if isinstance(obj, dict):
        return {k: ("<redacted>" if secret.search(str(k)) else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


# ---------------------------------------------------------------------------
# Serial client (only used with a real device)
# ---------------------------------------------------------------------------

class SerialRpc:
    """Newline-delimited JSON-RPC over the USB serial link (115200 baud, DTR on, RTS off)."""

    def __init__(self, port: str, opener: Optional[Callable[..., Any]] = None) -> None:
        self.port = normalise_port(port)
        self._opener = opener
        self._ser: Any = None
        self._next_id = 0
        self._echoes_id = False          # v2.9.4: the firmware echoes our id (contract 2)

    def _open(self) -> Any:
        if self._opener is not None:
            return self._opener(self.port)
        import serial  # type: ignore
        ser = serial.Serial()
        ser.port = self.port
        ser.baudrate = 115200
        ser.timeout = 0.5
        ser.dtr = True
        ser.rts = False
        ser.open()
        return ser

    def __enter__(self) -> "SerialRpc":
        self._ser = self._open()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self) -> None:
        if self._ser is not None:
            try:
                self._ser.close()
            except Exception:
                pass
            finally:
                self._ser = None

    def reconnect(self, wait_s: float = RESTART_WAIT_S, sleep: Callable[[float], None] = time.sleep,
                  clock: Callable[[], float] = time.time) -> None:
        """v2.9.4: the device restarted (Bluetooth mode): wait for the SAME port to come back."""
        normalise_port(self.port)                        # still never a refused port
        self.close()
        sleep(RESTART_SETTLE_S)
        t0 = clock()
        last_exc: Optional[BaseException] = None
        while clock() - t0 < wait_s:
            try:
                self._ser = self._open()
                return
            except Exception as exc:                     # port not enumerated yet / busy
                last_exc = exc
                self._ser = None
                sleep(RESTART_POLL_S)
        raise TimeoutError(f"{self.port} did not come back within {wait_s:.0f} s after the restart"
                           + (f" ({type(last_exc).__name__})" if last_exc else ""))

    def _drain(self) -> None:
        """Drop lines left over from an earlier command (a late reply is never our answer)."""
        ser = self._ser
        try:
            if hasattr(ser, "reset_input_buffer"):
                ser.reset_input_buffer()
                return
            for _ in range(64):
                waiting = getattr(ser, "in_waiting", 0)
                if not waiting:
                    return
                ser.readline()
        except Exception:
            return

    def call(self, payload: Dict[str, Any], timeout_s: float = 4.0) -> Dict[str, Any]:
        """Send one request and return ITS reply. v2.9.4 (task B): the input is drained first,
        each request carries a correlation "id" (except where "id" is a parameter), and a line
        is only accepted when its cmd / id match (reply_matches); late replies to earlier
        commands are discarded instead of being read as this command's answer."""
        check_command_allowed(payload)
        cmd = payload["cmd"]
        req = dict(payload)
        req_id: Any = None
        if cmd not in ID_IS_PARAMETER:
            self._next_id += 1
            req_id = self._next_id
            req["id"] = req_id
        self._drain()
        self._ser.write((json.dumps(req, separators=(",", ":")) + "\n").encode("utf-8"))
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            raw = self._ser.readline()
            line = raw.decode("utf-8", errors="replace").strip() if raw else ""
            if not (line.startswith("{") and line.endswith("}")):
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if not isinstance(obj, dict) or "evt" in obj:
                continue          # unsolicited device event
            if reply_matches(obj, cmd, req_id, strict_id=self._echoes_id):
                if req_id is not None and obj.get("id") == req_id:
                    self._echoes_id = True
                return obj
            # else: a late reply to an earlier command: discarded
        raise TimeoutError(f"no reply to '{cmd}' within {timeout_s:.0f} s")


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def pair(rpc: SerialRpc, pin: Optional[str]) -> None:
    code = (pin or "").replace("-", "").strip() or "AUTO"
    resp = rpc.call({"cmd": "verify_pair_code", "code": code}, timeout_s=4.0)
    if not resp.get("gui_paired"):
        raise RuntimeError(f"pairing refused (status {resp.get('status')})")


def follow_restart(rpc: SerialRpc, reply: Dict[str, Any], pin: Optional[str],
                   sleep: Callable[[float], None] = time.sleep) -> Dict[str, Any]:
    """v2.9.4: after a {"restarting": true} reply: reconnect on the same port and pair again.
    Returns {"mode", "auto_run", "expect_seq"} for the report."""
    mode = str(reply.get("restart_mode") or ("ble" if reply.get("restarting_for_ble") else "normal"))
    rpc.reconnect(sleep=sleep)
    deadline = time.time() + 20.0
    while True:
        try:
            pair(rpc, pin)
            break
        except (TimeoutError, RuntimeError):
            if time.time() > deadline:
                raise
            sleep(RESTART_POLL_S)
    return {"mode": mode, "auto_run": reply.get("auto_run") is not False,
            "expect_seq": int(reply.get("expect_seq") or 0)}


def wait_finished(rpc: SerialRpc, expect_seq: int, limit_s: float,
                  sleep: Callable[[float], None] = time.sleep) -> Dict[str, Any]:
    deadline = time.time() + limit_s
    last_status: Dict[str, Any] = {}
    while time.time() < deadline:
        sleep(POLL_S)
        last_status = rpc.call({"cmd": "run_status"}, timeout_s=4.0)
        if run_finished(last_status, expect_seq):
            return last_status
    raise TimeoutError(f"run (expect_seq {expect_seq}) did not finish within {limit_s:.0f} s")


def fetch_record(rpc: SerialRpc, analysis_id: Optional[str]) -> Optional[Dict[str, Any]]:
    if not analysis_id:
        return None
    resp = rpc.call({"cmd": "analysis_get", "id": str(analysis_id)}, timeout_s=4.0)
    rec = resp.get("analysis")
    return rec if isinstance(rec, dict) else None


def run_item(rpc: SerialRpc, specs: Dict[str, Any], menu: int, sub: int,
             pin: Optional[str] = None, sleep: Callable[[float], None] = time.sleep) -> Dict[str, Any]:
    expected_type, label = check_item_allowed(menu, sub)
    expected_type = record_type_for(specs, menu, sub) or expected_type
    default_ms = default_ms_for(specs, menu, sub)
    mode = mode_for(specs, menu, sub)
    started = rpc.call({"cmd": "run_start", "menu": menu, "sub": sub}, timeout_s=4.0)
    if started.get("status") != "ok":
        return {"item": f"{menu}/{sub}", "label": label, "pass": False,
                "problems": [f"run_start refused: {started.get('status')} {started.get('run_kind', '')}".strip()]}
    expect_seq = int(started.get("expect_seq") or 0)
    default_ms = int(started.get("default_ms") or default_ms)
    if started.get("mode") in RUN_MODES:
        mode = str(started["mode"])
    restart: Optional[Dict[str, Any]] = None
    if started.get("restarting") is True:
        # v2.9.4: Bluetooth-mode restart; the device runs the item after it comes back.
        restart = follow_restart(rpc, started, pin, sleep=sleep)
        if not restart["auto_run"]:
            return {"item": f"{menu}/{sub}", "label": label, "pass": False, "restart": restart,
                    "problems": ["device restarted but did not start the item (auto_run false)"]}
    limit = max(60.0, default_ms / 1000.0 * 1.5 + 30.0)
    status = wait_finished(rpc, expect_seq, limit, sleep=sleep)
    last = (status.get("run") or {}).get("last") or {}
    record = fetch_record(rpc, last.get("analysis_id"))
    problems = evaluate_run(default_ms, last, expected_type, record, mode=mode,
                            expect_seq=expect_seq if expect_seq > 0 else None)
    result = {"item": f"{menu}/{sub}", "label": label, "default_ms": default_ms, "mode": mode,
              "completed": last.get("completed"), "seq": last.get("seq"), "expect_seq": expect_seq,
              "outcome": last.get("outcome"), "elapsed_ms": last.get("elapsed_ms"),
              "stop_why": last.get("stop_why"), "analysis_id": last.get("analysis_id"),
              "record_type": (record or {}).get("type"), "verdict": (record or {}).get("verdict"),
              "ble_mode": bool(status.get("ble_mode")), "pass": not problems, "problems": problems}
    if restart:
        result["restart"] = restart
    if last.get("outcome") == "ERROR" and record is not None:
        result["fault_reported_not_evaluated"] = fault_is_not_evaluated(record)
    return result


def run_negative(rpc: SerialRpc, sleep: Callable[[float], None] = time.sleep,
                 pin: Optional[str] = None) -> Dict[str, Any]:
    menu, sub = NEGATIVE_ITEM
    check_item_allowed(menu, sub)
    started = rpc.call({"cmd": "run_start", "menu": menu, "sub": sub}, timeout_s=4.0)
    expect_seq = int(started.get("expect_seq") or 0)
    if started.get("restarting") is True:
        follow_restart(rpc, started, pin, sleep=sleep)   # v2.9.4: BLE item restarts into BT mode first
    sleep(NEGATIVE_STOP_AFTER_S)
    rpc.call({"cmd": "run_stop"}, timeout_s=4.0)
    status = wait_finished(rpc, expect_seq, 30.0, sleep=sleep)
    last = (status.get("run") or {}).get("last") or {}
    problems = evaluate_run(0, last, RECEIVE_ITEMS[NEGATIVE_ITEM][0], None, expect_stop_why="rpc_run_stop")
    return {"item": f"{menu}/{sub}", "label": "run_stop after 100 ms", "stop_why": last.get("stop_why"),
            "pass": not problems, "problems": problems}


def run_acceptance(rpc: SerialRpc, items: Sequence[Tuple[int, int]], negative: bool,
                   pin: Optional[str], log: Callable[[str], None] = print) -> Dict[str, Any]:
    pair(rpc, pin)
    specs = rpc.call({"cmd": "run_specs"}, timeout_s=6.0)
    results: List[Dict[str, Any]] = []
    for menu, sub in items:
        log(f"-> {menu}/{sub} {RECEIVE_ITEMS[(menu, sub)][1]} (default {default_ms_for(specs, menu, sub)} ms)")
        try:
            res = run_item(rpc, specs, menu, sub, pin=pin)
        except (TimeoutError, RuntimeError) as exc:
            res = {"item": f"{menu}/{sub}", "label": RECEIVE_ITEMS[(menu, sub)][1], "pass": False,
                   "problems": [str(exc)]}
        log(f"   {'PASS' if res['pass'] else 'FAIL'} {res.get('outcome', '')} " + "; ".join(res["problems"]))
        results.append(res)
    if negative:
        try:
            res = run_negative(rpc, pin=pin)
        except (TimeoutError, RuntimeError) as exc:
            res = {"item": "negative", "label": "run_stop after 100 ms", "pass": False, "problems": [str(exc)]}
        log(f"   {'PASS' if res['pass'] else 'FAIL'} negative run_stop " + "; ".join(res["problems"]))
        results.append(res)
    return {"fw_version": specs.get("fw_version"), "results": results,
            "passed": sum(1 for r in results if r["pass"]), "total": len(results)}


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Axoltek v2.9.3 / v2.9.4 receive-only acceptance checks (serial).")
    ap.add_argument("--port", required=True, help="USB serial port of the Axoltek device (for example COM3 or /dev/ttyACM0)")
    ap.add_argument("--refuse-port", action="append", default=[], metavar="PORT",
                    help="a port used by other equipment that must never be opened (repeatable; "
                         "also read from AXOLTEK_REFUSED_PORTS)")
    ap.add_argument("--items", default="", help="comma list of menu/sub (default: every receive item)")
    ap.add_argument("--negative", action="store_true", help="also run the run_stop-at-100-ms check")
    ap.add_argument("--pin", default=None, help="pairing PIN shown on the device (or AXOLTEK_PAIR_PIN)")
    ap.add_argument("--json", default=None, help="write the results (no secrets) to this file")
    ap.add_argument("--list", action="store_true", help="list the receive items and exit (no port opened)")
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    _EXTRA_REFUSED.update(str(x) for x in (args.refuse_port or []) if str(x).strip())
    try:
        port = normalise_port(args.port)
        items = parse_items(args.items)
    except AcceptanceRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    if args.list:
        for (m, s), (rt, label) in sorted(RECEIVE_ITEMS.items()):
            print(f"{m}/{s}\t{rt}\t{label}")
        return 0
    pin = args.pin or os.environ.get("AXOLTEK_PAIR_PIN")
    with SerialRpc(port) as rpc:
        report = run_acceptance(rpc, items, args.negative, pin)
    print(f"{report['passed']}/{report['total']} checks passed (firmware {report.get('fw_version')})")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(redact(report), fh, indent=2)
    return 0 if report["passed"] == report["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
