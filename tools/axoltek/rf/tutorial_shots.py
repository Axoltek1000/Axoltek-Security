# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Capture the device-guide screenshots listed in docs/axoltek-tutorial/images/SHOTLIST.json.

Each SHOTLIST entry lists the steps that reach one screen (``run_stop``, ``ui_goto`` with
``run:false`` or, for receive-only items, ``run:true``, ``ui_input`` back/cancel and waits), a
``{"capture": true}`` marker, and ``after`` steps that restore the device. Frames are read with the
USB-serial-only ``screen_capture`` RPC (CRC-checked) and written as PNG files.

A frame the device flags ``"uniform": true``, or one that decodes to a single colour, is a FAILED
shot (no PNG is written): on boards whose panel cannot be read back it is a blank white frame, not
a screenshot. Set ``"allow_uniform": true`` on a SHOTLIST entry only when that screen really is one
colour.

Safety: only the step types above are accepted. ``ui_goto`` never starts transmit or protected items
(the firmware refuses them as well), ``ui_input`` is limited to back / cancel, and the device itself
refuses to capture while a PIN, password, API key or hotspot passphrase is on screen.

Run it only with the device plugged in by USB and with the operator present::

    python -m axoltek.rf.tutorial_shots --port COMx --shotlist docs/axoltek-tutorial/images/SHOTLIST.json \
        --out docs/axoltek-tutorial/images [--only start-controls-home.png ...]
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
import time
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional

_FILE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,80}\.png$")
ALLOWED_INPUTS = ("back", "cancel")
_PNG_SIG = bytes((0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A))


class ShotlistError(ValueError):
    """A SHOTLIST entry asks for something this runner will not do."""


def validate_step(step: Dict[str, Any]) -> None:
    if not isinstance(step, dict):
        raise ShotlistError("step must be an object")
    if "wait_ms" in step:
        ms = step["wait_ms"]
        if not isinstance(ms, int) or isinstance(ms, bool) or not 0 <= ms <= 60000:
            raise ShotlistError("wait_ms must be 0-60000")
        return
    if step.get("capture") is True:
        return
    rpc = step.get("rpc")
    if rpc == "run_stop":
        return
    if rpc == "ui_goto":
        for k in ("menu", "sub"):
            if not isinstance(step.get(k), int) or isinstance(step.get(k), bool):
                raise ShotlistError(f"ui_goto needs an integer {k}")
        if not isinstance(step.get("run", False), bool):
            raise ShotlistError("ui_goto run must be true or false")
        return
    if rpc == "ui_input":
        if step.get("input") not in ALLOWED_INPUTS:
            raise ShotlistError("ui_input is limited to back / cancel")
        return
    raise ShotlistError(f"unsupported step: {step!r}")


def png_single_colour(png: bytes) -> Optional[bool]:
    """True when an 8-bit RGB / RGBA PNG holds one colour only, False when it holds several,
    None when the bytes are not a PNG this helper can decode (never treated as uniform)."""
    try:
        if not isinstance(png, (bytes, bytearray)) or png[:8] != _PNG_SIG:
            return None
        pos, ihdr, idat = 8, None, bytearray()
        while pos + 8 <= len(png):
            length, tag = struct.unpack(">I4s", png[pos:pos + 8])
            body = png[pos + 8:pos + 8 + length]
            if tag == b"IHDR":
                ihdr = struct.unpack(">IIBBBBB", body)
            elif tag == b"IDAT":
                idat += body
            elif tag == b"IEND":
                break
            pos += 12 + length
        if ihdr is None:
            return None
        width, height, depth, ctype, _comp, _filt, interlace = ihdr
        if depth != 8 or ctype not in (2, 6) or interlace != 0 or width < 1 or height < 1:
            return None
        bpp = 3 if ctype == 2 else 4
        stride = width * bpp
        raw = zlib.decompress(bytes(idat))
        if len(raw) < height * (stride + 1):
            return None
        prev = bytearray(stride)
        first: Optional[bytes] = None
        for y in range(height):
            ftype = raw[y * (stride + 1)]
            line = bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)])
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                if ftype == 1:
                    line[i] = (line[i] + a) & 0xFF
                elif ftype == 2:
                    line[i] = (line[i] + b) & 0xFF
                elif ftype == 3:
                    line[i] = (line[i] + ((a + b) >> 1)) & 0xFF
                elif ftype == 4:
                    p = a + b - c
                    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                    pred = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                    line[i] = (line[i] + pred) & 0xFF
                elif ftype != 0:
                    return None
            if first is None:
                first = bytes(line[:bpp])
            if bytes(line) != first * width:
                return False
            prev = line
        return True
    except (zlib.error, struct.error, ValueError, IndexError):
        return None


def uniform_reason(capture: Dict[str, Any]) -> Optional[str]:
    """Why a capture must not be used as a screenshot, or None when it is a real frame."""
    src = capture.get("source")
    where = f" (source={src})" if src else ""
    if capture.get("uniform") is True:
        return "uniform_frame: device flagged uniform:true" + where
    if png_single_colour(capture.get("png") or b"") is True:
        return "uniform_frame: decoded image is a single colour" + where
    return None


def validate_shotlist(shotlist: Dict[str, Any]) -> List[Dict[str, Any]]:
    shots = shotlist.get("shots") if isinstance(shotlist, dict) else None
    if not isinstance(shots, list) or not shots:
        raise ShotlistError("SHOTLIST has no shots")
    seen = set()
    for s in shots:
        name = s.get("file") if isinstance(s, dict) else None
        if not isinstance(name, str) or not _FILE_RE.fullmatch(name):
            raise ShotlistError(f"bad file name: {name!r}")
        if name in seen:
            raise ShotlistError(f"duplicate file name: {name}")
        seen.add(name)
        if "allow_uniform" in s and not isinstance(s["allow_uniform"], bool):
            raise ShotlistError(f"{name}: allow_uniform must be true or false")
        # v2.9.7: a shot listed for a newer firmware that is not captured yet. The pages do not
        # reference it until the PNG exists (no broken image in the GUI or the markdown).
        if "pending_capture" in s and not isinstance(s["pending_capture"], bool):
            raise ShotlistError(f"{name}: pending_capture must be true or false")
        steps = s.get("steps") or []
        if sum(1 for st in steps if isinstance(st, dict) and st.get("capture") is True) != 1:
            raise ShotlistError(f"{name}: exactly one capture step is required")
        for st in list(steps) + list(s.get("after") or []):
            validate_step(st)
    return shots


def _do_step(bridge: Any, step: Dict[str, Any], sleep: Callable[[float], None]) -> Optional[Dict[str, Any]]:
    if "wait_ms" in step:
        sleep(step["wait_ms"] / 1000.0)
        return None
    if step.get("capture") is True:
        cap = bridge.capture_screen()
        cap = cap if isinstance(cap, dict) else {"png": cap}
        # v2.9.3 review: fail closed - a frame the device did not confirm as privacy-masked is never
        # used (older firmware, or privacy could not be applied to the screen on show).
        if cap.get("privacy_mode") is not True:
            raise PrivacyUnavailable("privacy_mode_unavailable: frame not confirmed as masked")
        return cap
    rpc = step["rpc"]
    if rpc == "run_stop":
        bridge.request_run_stop()
    elif rpc == "ui_goto":
        bridge._v29_rpc("ui_goto", {"menu": step["menu"], "sub": step["sub"], "run": bool(step.get("run", False))})
    elif rpc == "ui_input":
        bridge.send_rpc({"cmd": "ui_input", "input": step["input"]}, timeout_ms=3000, serial_only=True)
    return None


def run_shotlist(bridge: Any, shotlist: Dict[str, Any], out_dir: Path, only: Optional[Iterable[str]] = None,
                 sleep: Callable[[float], None] = time.sleep) -> Dict[str, Any]:
    """Capture every (or every ``only``) shot. Returns {"written": [...], "failed": [{file, error}]}.

    A uniform / single-colour frame is listed under ``failed`` and no PNG is written, unless the
    SHOTLIST entry sets ``"allow_uniform": true``."""
    shots = validate_shotlist(shotlist)
    wanted = set(only or [])
    # v2.9.3: screenshots never show the pairing PIN, LAN IP, SSIDs, MACs or card UIDs. Privacy mode
    # is switched on for the whole run (the firmware also turns it on for each screen_capture) and
    # always switched off again at the end, whatever happens.
    try:
        if not _set_privacy(bridge, True):
            # v2.9.3 review: fail closed - no screenshot is taken without privacy mode.
            return {"written": [], "failed": [{"file": s["file"], "error": "privacy_mode_unavailable"}
                                              for s in shots if not wanted or s["file"] in wanted]}
        return _run_shots(bridge, shots, wanted, out_dir, sleep)
    finally:
        _set_privacy(bridge, False)


class PrivacyUnavailable(RuntimeError):
    """The device did not confirm screenshot privacy mode."""


def _set_privacy(bridge: Any, on: bool) -> bool:
    """Switch the device's screenshot privacy mode (USB serial only). True only when the device
    confirmed the requested state (``privacy_mode`` in its reply)."""
    try:
        res = bridge._v29_rpc("privacy_mode", {"on": bool(on)})
    except Exception:
        return False
    if not isinstance(res, dict):
        return False
    # AxoltekDeviceBridge._v29_rpc wraps the device reply as {"ok", "action", "result": {...}};
    # accept the confirmation there or at the top level (fakes / older bridges). Still fail closed.
    inner = res.get("result") if isinstance(res.get("result"), dict) else res
    return inner.get("privacy_mode") is bool(on)


def _run_shots(bridge: Any, shots: List[Dict[str, Any]], wanted: set, out_dir: Path,
               sleep: Callable[[float], None]) -> Dict[str, Any]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written: List[str] = []
    failed: List[Dict[str, str]] = []
    for shot in shots:
        if wanted and shot["file"] not in wanted:
            continue
        cap: Optional[Dict[str, Any]] = None
        try:
            for step in shot["steps"]:
                got = _do_step(bridge, step, sleep)
                if got is not None:
                    cap = got
            png = (cap or {}).get("png")
            reason = uniform_reason(cap) if cap else None
            if not png:
                failed.append({"file": shot["file"], "error": "no frame"})
            elif reason and shot.get("allow_uniform") is not True:
                failed.append({"file": shot["file"], "error": reason})
            else:
                (out_dir / shot["file"]).write_bytes(png)
                written.append(shot["file"])
        except Exception as exc:  # report and carry on with the next shot
            failed.append({"file": shot["file"], "error": f"{type(exc).__name__}: {exc}"[:200]})
        finally:
            for step in shot.get("after") or []:
                try:
                    _do_step(bridge, step, sleep)
                except Exception:
                    pass
    return {"written": written, "failed": failed}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Capture the Axoltek device-guide screenshots over USB serial.")
    ap.add_argument("--port", required=True, help="USB serial port of the device (for example COM3 or /dev/ttyACM0)")
    ap.add_argument("--shotlist", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--only", nargs="*", default=None, help="capture only these file names")
    args = ap.parse_args(argv)
    if not re.fullmatch(r"COM\d{1,3}|/dev/tty[A-Za-z0-9._-]+", args.port):
        ap.error("--port must look like COM3 or /dev/ttyACM0")
    from axoltek.rf.device_bridge import AxoltekDeviceBridge
    bridge = AxoltekDeviceBridge(args.port)
    bridge.transport_mode = "usb"
    shotlist = json.loads(args.shotlist.read_text(encoding="utf-8"))
    res = run_shotlist(bridge, shotlist, args.out, only=args.only)
    print(json.dumps(res, indent=2))
    return 0 if not res["failed"] else 1


if __name__ == "__main__":
    sys.exit(main())
