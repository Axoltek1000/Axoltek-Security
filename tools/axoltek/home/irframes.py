# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Host-side IR frame helpers (device v2.9.6): a Python model of the device's frame SYNTHESIS
and of the frame STITCHING rules (the device firmware is proprietary, unpublished and not covered by the Apache License 2.0).

Used by the exporters (a decoded code written as raw timings for a format without that protocol)
and by tests/test_home_a1_ir_frames.py, which simulates the receiver on synthetic Daikin /
Mitsubishi / Panasonic climate frames.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

# Timing constants (us), the same as on the device.
C = {
    "IR_NEC_HDR_MARK": 9000, "IR_NEC_HDR_SPACE": 4500, "IR_NEC_BIT_MARK": 560, "IR_NEC_ONE_SPACE": 1690,
    "IR_NEC_ZERO_SPACE": 560, "IR_NEC_RPT_SPACE": 2250,
    "IR_SAMSUNG_HDR_MARK": 4500, "IR_SAMSUNG_HDR_SPACE": 4500, "IR_SAMSUNG_BIT_MARK": 560,
    "IR_SAMSUNG_ONE_SPACE": 1690, "IR_SAMSUNG_ZERO_SPACE": 560,
    "IR_SONY_HDR_MARK": 2400, "IR_SONY_SPACE": 600, "IR_SONY_ONE_MARK": 1200, "IR_SONY_ZERO_MARK": 600,
    "IR_KASEIKYO_HDR_MARK": 3456, "IR_KASEIKYO_HDR_SPACE": 1728, "IR_KASEIKYO_BIT_MARK": 432,
    "IR_KASEIKYO_ONE_SPACE": 1296, "IR_KASEIKYO_ZERO_SPACE": 432,
    "IR_RC5_T": 889, "IR_RC6_T": 444,
    "IR_LG_HDR_MARK": 8500, "IR_LG_HDR_SPACE": 4250, "IR_LG_BIT_MARK": 550, "IR_LG_ONE_SPACE": 1600,
    "IR_LG_ZERO_SPACE": 550,
    "IR_SHARP_BIT_MARK": 320, "IR_SHARP_ONE_SPACE": 1680, "IR_SHARP_ZERO_SPACE": 680,
    "IR_JVC_HDR_MARK": 8400, "IR_JVC_HDR_SPACE": 4200, "IR_JVC_BIT_MARK": 525, "IR_JVC_ONE_SPACE": 1575,
    "IR_JVC_ZERO_SPACE": 525,
    "IR_RCA_HDR_MARK": 4000, "IR_RCA_HDR_SPACE": 4000, "IR_RCA_BIT_MARK": 500, "IR_RCA_ONE_SPACE": 2000,
    "IR_RCA_ZERO_SPACE": 1000,
    "IR_DENON_BIT_MARK": 263, "IR_DENON_ONE_SPACE": 1841, "IR_DENON_ZERO_SPACE": 789,
    "IR_SYMPHONY_SHORT": 400, "IR_SYMPHONY_LONG": 1250,
    "IR_LEGO_MARK": 158, "IR_LEGO_START_SPACE": 1026, "IR_LEGO_ONE_SPACE": 553, "IR_LEGO_ZERO_SPACE": 263,
    "IR_MIN_EDGE_US": 50, "IR_TOL_PCT": 25, "IR_TOL_MIN_US": 150,
    "IR_CLIMATE_EDGES": 1536, "IR_STITCH_WINDOW_MS": 150, "IR_MAX_SECTIONS": 4, "IR_STITCH_MIN_EDGES": 6,
    # v2.9.6 review (capture robustness)
    "IR_STITCH_MAX_MS": 1500, "IR_LEADER_MIN_MARK_US": 2000, "IR_LEADER_WINDOW_MS": 60, "IR_STITCH_HDR_RATIO": 3,
    "IR_RX_BUSY_HOLD_MS": 40,
}


def _pd(v: int, nbits: int, mark: int, one: int, zero: int) -> List[int]:
    o: List[int] = []
    for b in range(nbits - 1, -1, -1):
        o += [mark, one if (v >> b) & 1 else zero]
    return o + [mark]


def _units(levels: List[int], t: int) -> List[int]:
    while levels and levels[0] == 0:
        levels = levels[1:]
    while levels and levels[-1] == 0:
        levels = levels[:-1]
    out, i = [], 0
    while i < len(levels):
        j = i
        while j < len(levels) and levels[j] == levels[i]:
            j += 1
        out.append((j - i) * t)
        i = j
    return out


def encode_frame(proto: str, bits: int, data: int, k: int = 0) -> List[int]:
    """Port of irEncodeFrame (frame k of a press; k > 0 = repeat variant)."""
    c = C
    if proto in ("NEC", "NECext"):
        if k > 0:
            return [c["IR_NEC_HDR_MARK"], c["IR_NEC_RPT_SPACE"], c["IR_NEC_BIT_MARK"]]
        return [c["IR_NEC_HDR_MARK"], c["IR_NEC_HDR_SPACE"]] + _pd(data, 32, c["IR_NEC_BIT_MARK"], c["IR_NEC_ONE_SPACE"], c["IR_NEC_ZERO_SPACE"])
    if proto == "Pioneer":
        w = data if bits <= 32 else ((data & 0xFFFFFFFF) if k & 1 else (data >> 32))
        return [c["IR_NEC_HDR_MARK"], c["IR_NEC_HDR_SPACE"]] + _pd(w, 32, c["IR_NEC_BIT_MARK"], c["IR_NEC_ONE_SPACE"], c["IR_NEC_ZERO_SPACE"])
    if proto == "Midea24":
        return [c["IR_NEC_HDR_MARK"], c["IR_NEC_HDR_SPACE"]] + _pd(data, 48, c["IR_NEC_BIT_MARK"], c["IR_NEC_ONE_SPACE"], c["IR_NEC_ZERO_SPACE"])
    if proto == "LG28":
        if k > 0:
            return [c["IR_LG_HDR_MARK"], c["IR_NEC_RPT_SPACE"], c["IR_LG_BIT_MARK"]]
        return [c["IR_LG_HDR_MARK"], c["IR_LG_HDR_SPACE"]] + _pd(data, bits, c["IR_LG_BIT_MARK"], c["IR_LG_ONE_SPACE"], c["IR_LG_ZERO_SPACE"])
    if proto == "JVC":
        hdr = [c["IR_JVC_HDR_MARK"], c["IR_JVC_HDR_SPACE"]] if k == 0 else []
        return hdr + _pd(data, bits, c["IR_JVC_BIT_MARK"], c["IR_JVC_ONE_SPACE"], c["IR_JVC_ZERO_SPACE"])
    if proto == "Samsung32":
        return [c["IR_SAMSUNG_HDR_MARK"], c["IR_SAMSUNG_HDR_SPACE"]] + _pd(data, bits, c["IR_SAMSUNG_BIT_MARK"], c["IR_SAMSUNG_ONE_SPACE"], c["IR_SAMSUNG_ZERO_SPACE"])
    if proto == "Kaseikyo48":
        return [c["IR_KASEIKYO_HDR_MARK"], c["IR_KASEIKYO_HDR_SPACE"]] + _pd(data, bits, c["IR_KASEIKYO_BIT_MARK"], c["IR_KASEIKYO_ONE_SPACE"], c["IR_KASEIKYO_ZERO_SPACE"])
    if proto == "RCA":
        return [c["IR_RCA_HDR_MARK"], c["IR_RCA_HDR_SPACE"]] + _pd(data, 24, c["IR_RCA_BIT_MARK"], c["IR_RCA_ONE_SPACE"], c["IR_RCA_ZERO_SPACE"])
    if proto in ("Sharp", "Denon"):
        v = data ^ 0x3FF if k & 1 else data
        if proto == "Sharp":
            return _pd(v, 15, c["IR_SHARP_BIT_MARK"], c["IR_SHARP_ONE_SPACE"], c["IR_SHARP_ZERO_SPACE"])
        return _pd(v, 15, c["IR_DENON_BIT_MARK"], c["IR_DENON_ONE_SPACE"], c["IR_DENON_ZERO_SPACE"])
    if proto == "Sony":
        o = [c["IR_SONY_HDR_MARK"]]
        for b in range(bits - 1, -1, -1):
            o += [c["IR_SONY_SPACE"], c["IR_SONY_ONE_MARK"] if (data >> b) & 1 else c["IR_SONY_ZERO_MARK"]]
        return o
    if proto == "Symphony":
        o: List[int] = []
        for b in range(11, -1, -1):
            one = (data >> b) & 1
            o.append(c["IR_SYMPHONY_LONG"] if one else c["IR_SYMPHONY_SHORT"])
            if b > 0:
                o.append(c["IR_SYMPHONY_SHORT"] if one else c["IR_SYMPHONY_LONG"])
        return o
    if proto == "LegoPF":
        return [c["IR_LEGO_MARK"], c["IR_LEGO_START_SPACE"]] + _pd(data, 16, c["IR_LEGO_MARK"], c["IR_LEGO_ONE_SPACE"], c["IR_LEGO_ZERO_SPACE"])
    if proto == "RC5":
        u: List[int] = []
        for b in range(14):
            one = (data >> (13 - b)) & 1
            u += [0, 1] if one else [1, 0]
        return _units(u, c["IR_RC5_T"])
    if proto in ("RC6", "RC6-32"):
        u = [1] * 6 + [0, 0] + [1, 0]
        if proto == "RC6":
            for b in range(20):
                one = (data >> (19 - b)) & 1
                if b == 3:
                    u += [one, one, 1 - one, 1 - one]
                else:
                    u += [1, 0] if one else [0, 1]
        else:
            for one in (1, 1, 0):                   # mode 6
                u += [1, 0] if one else [0, 1]
            u += [0, 0, 1, 1]                       # trailer 0 (double width)
            for b in range(32):
                one = (data >> (31 - b)) & 1
                u += [1, 0] if one else [0, 1]
        return _units(u, c["IR_RC6_T"])
    raise ValueError(f"no synthesis for {proto}")


# ---- IR01 stitching (ports) -------------------------------------------------------------------
def stitch_gap_us(prev_done_us: int, next_done_us: int, next_frame_us: int) -> int:
    gap = (next_done_us - next_frame_us) - prev_done_us
    return -1 if gap < 0 else gap


def stitch_joinable(gap_us: int) -> bool:
    return 0 <= gap_us <= C["IR_STITCH_WINDOW_MS"] * 1000


def stitch_append(acc: List[int], part: List[int], gap_us: int, acc_max: int) -> Optional[List[int]]:
    if not acc or not part or len(acc) % 2 == 0 or len(part) % 2 == 0:
        return None
    if len(acc) + 1 + len(part) > acc_max:
        return None
    g = min(max(gap_us, C["IR_MIN_EDGE_US"]), 65535)
    return acc + [g] + list(part)


def ir_match(us: int, exp: int) -> bool:
    tol = max(exp * C["IR_TOL_PCT"] // 100, C["IR_TOL_MIN_US"])
    return us + tol >= exp and us <= exp + tol


def stitch_is_repeat(first: List[int], part: List[int]) -> bool:
    """Port of irTeachRawMatch (IR_TEACH_RAW_EDGE_SLACK = 2, gaps >= IR_FRAME_END_GAP_US match)."""
    if len(first) < 6 or len(part) < 6 or abs(len(first) - len(part)) > 2:
        return False
    for a, b in zip(first, part):
        if a >= 5000 and b >= 5000:
            continue
        if not ir_match(b, a):
            return False
    return True


def median_mark(e: List[int]) -> int:
    """Port of irMedianMark (up to 33 marks sampled evenly)."""
    if not e:
        return 0
    marks = (len(e) + 1) // 2
    k = min(marks, 33)
    s = sorted(e[2 * ((i * marks) // k)] for i in range(k))
    return s[k // 2]


def stitch_header_like(first: List[int], part: List[int]) -> bool:
    """Port of irStitchHeaderLike: a joined section starts with a header mark."""
    if not first or not part:
        return False
    return part[0] >= C["IR_STITCH_HDR_RATIO"] * (median_mark(first) or 1)


def leader_like(e: List[int]) -> bool:
    """Port of irLeaderLike: a short, mark-ended section with a long mark."""
    if not e or len(e) >= C["IR_STITCH_MIN_EDGES"] or len(e) % 2 == 0:
        return False
    return any(e[i] >= C["IR_LEADER_MIN_MARK_US"] for i in range(0, len(e), 2))


def leader_joinable(gap_us: int) -> bool:
    return 0 <= gap_us <= C["IR_LEADER_WINDOW_MS"] * 1000


def _rx_sections(train: List[int], idle_us: int, rearm_us: int) -> List[Tuple[List[int], int, int]]:
    """RMT receiver model: sections end after `idle_us` of silence; the done callback fires then.
    The receive is one-shot and is re-armed `rearm_us` after each done callback: edges that started
    before that are lost (a mark in progress is recorded from the arm time). Returns
    [(edges, done_us, frame_us)]."""
    marks: List[Tuple[int, int]] = []              # (start, end) of every mark
    t = 0
    for i, d in enumerate(train):
        if i % 2 == 0:
            marks.append((t, t + d))
        t += d
    out: List[Tuple[List[int], int, int]] = []
    armed_at = 0
    i = 0
    while i < len(marks):
        while i < len(marks) and marks[i][1] <= armed_at:   # lost: before the receiver was armed
            i += 1
        if i >= len(marks):
            break
        sec = [(max(marks[i][0], armed_at), marks[i][1])]
        i += 1
        while i < len(marks) and marks[i][0] - sec[-1][1] < idle_us:
            sec.append(marks[i])
            i += 1
        edges: List[int] = []
        for k, (s, e) in enumerate(sec):
            if k:
                edges.append(s - sec[k - 1][1])
            edges.append(e - s)
        done = sec[-1][1] + idle_us
        out.append((edges, done, sec[-1][1] - sec[0][0]))
        armed_at = done + rearm_us
    return out


def simulate_rmt_capture_ex(train: List[int], idle_us: int, capture_edges: int = 1536,
                            listen_ms: int = 450, rearm_us: int = 1000, decodes: bool = False) -> Dict:
    """Model of captureIrSignal() (v2.9.6 review): leader prepend, header check, short repeat codes,
    quiet timer reset only by a join / repeat, absolute IR_STITCH_MAX_MS. Returns
    {edges, sections, gaps, frames_seen, cut}. `decodes` = the first section decodes (no stitching)."""
    secs = _rx_sections(train, idle_us, rearm_us)
    lead: List[int] = []
    lead_done = 0
    first = None
    k = 0
    for k, (e, done, fu) in enumerate(secs):
        if len(e) >= C["IR_STITCH_MIN_EDGES"]:
            first = (e, done, fu)
            break
        if leader_like(e):
            lead, lead_done = e, done
        else:
            lead = []
    if first is None:
        return {"edges": [], "sections": 0, "gaps": [], "frames_seen": 0, "cut": False}
    edges, done1, fu1 = list(first[0]), first[1], first[2]
    lead_gap = stitch_gap_us(lead_done, done1, fu1) if lead else -1
    if lead and (decodes or not leader_joinable(lead_gap)):
        lead = []
    first_edges = list(edges)
    gaps = [0]
    nsec, frames, cut = 1, 1, False
    if decodes:
        return {"edges": edges, "sections": 1, "gaps": gaps, "frames_seen": 1, "cut": False}
    acc_max = capture_edges - (len(lead) + 1 if lead else 0)
    max_sec = C["IR_MAX_SECTIONS"] - (1 if lead else 0)
    last_done, quiet, start = done1, done1, done1
    pend: List[int] = []
    pend_done = pend_fu = 0
    pend_counted, undo = False, 1
    for e, done, fu in secs[k + 1:]:
        if done - quiet > listen_ms * 1000 or done - start > C["IR_STITCH_MAX_MS"] * 1000:
            break
        if len(e) >= C["IR_STITCH_MIN_EDGES"]:
            gap = stitch_gap_us(last_done, done, fu)
            if stitch_is_repeat(first_edges, e):
                frames += 1
                quiet = done
            elif frames == 1 and stitch_joinable(gap):
                with_pend = bool(pend) and leader_joinable(stitch_gap_us(pend_done, done, fu))
                if not stitch_header_like(first_edges, e):
                    cut = True
                elif nsec + (2 if with_pend else 1) <= max_sec:
                    j: Optional[List[int]] = edges
                    g_pend, g_part = 0, gap
                    if with_pend:
                        g_pend = stitch_gap_us(last_done, pend_done, pend_fu)
                        g_part = stitch_gap_us(pend_done, done, fu)
                        j = stitch_append(edges, pend, g_pend, acc_max)
                    if j is not None:
                        j = stitch_append(j, e, g_part, acc_max)
                    if j is not None:
                        if with_pend:
                            gaps.append(g_pend)
                            nsec += 1
                            if pend_counted:
                                frames = undo
                        gaps.append(g_part)
                        nsec += 1
                        edges = j
                        quiet = done
            last_done = done
            pend, pend_counted = [], False
        elif e:
            pend_counted = False
            if nsec == 1 and len(e) >= 3:
                undo, pend_counted = frames, True
                frames += 1
                quiet = done
            if leader_like(e):
                pend, pend_done, pend_fu = e, done, fu
            else:
                pend = []
    if lead and not cut:
        j2 = stitch_append(lead, edges, lead_gap, capture_edges)
        if j2 is not None:
            edges = j2
            gaps = [0, lead_gap] + gaps[1:]
            nsec += 1
    if cut:
        return {"edges": [], "sections": 0, "gaps": [], "frames_seen": frames, "cut": True}
    return {"edges": edges, "sections": nsec, "gaps": gaps, "frames_seen": frames, "cut": False}


def simulate_rmt_capture(train: List[int], idle_us: int, capture_edges: int = 1536,
                         listen_ms: int = 450) -> Tuple[List[int], int, List[int]]:
    """(edges, sections, gaps_us) of simulate_rmt_capture_ex with an immediate (1 ms) re-arm.
    Stitching applies to frames that do not decode (climate) - the caller passes only such trains."""
    r = simulate_rmt_capture_ex(train, idle_us, capture_edges, listen_ms)
    return r["edges"], r["sections"], r["gaps"]
