# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Chunked profile upload to the device (home_put / ir_profile_install).

plan() turns a validated profile into the home_put RPC payloads; DeviceModel is a host model of the
device's acceptance rules used by the tests: sequential
chunks only, a wrong SHA-256 or a partial / out-of-order upload is rejected and discarded, and
the profile is validated again before it is installed. The upload never transmits anything.
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Dict, List, Optional

from . import schema

CHUNK_BYTES = 1024          # raw bytes per chunk (1368 base64 chars, under the device's 2048)
DEVICE_CHUNK_B64_MAX = 2048


def serialize(profile: Dict) -> bytes:
    return json.dumps(profile, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def plan(profile: Dict, chunk_bytes: int = CHUNK_BYTES) -> List[Dict]:
    schema.check_profile(profile)
    data = serialize(profile)
    if len(data) > schema.MAX_PROFILE_BYTES:
        raise schema.ProfileError([f"profile larger than {schema.MAX_PROFILE_BYTES} bytes"])
    digest = hashlib.sha256(data).hexdigest()
    path = f"/profiles/{profile['id']}.json"
    chunks = [data[i:i + chunk_bytes] for i in range(0, len(data), chunk_bytes)] or [b""]
    out = []
    for seq, c in enumerate(chunks):
        p = {"cmd": "home_put", "seq": seq, "last": seq == len(chunks) - 1,
             "chunk_b64": base64.b64encode(c).decode("ascii")}
        if seq == 0:
            p.update(path=path, size=len(data), sha256=digest)
        out.append(p)
    return out


class DeviceModel:
    """Host model of hrRpcPut (same status words)."""

    def __init__(self):
        self.installed: Dict[str, Dict] = {}
        self._reset()

    def _reset(self):
        self.active, self.id, self.size, self.seq, self.buf, self.want = False, "", 0, 0, b"", ""

    def put(self, p: Dict) -> Dict:
        seq = p.get("seq", -1)
        if seq == 0:
            self._reset()
            path = str(p.get("path", ""))
            if not (path.startswith("/profiles/") and path.endswith(".json")):
                return {"status": "bad_path"}
            self.id = path[10:-5]
            size = int(p.get("size", 0))
            if not 2 <= size <= schema.MAX_PROFILE_BYTES:
                return {"status": "bad_size"}
            self.want, self.size, self.active = str(p.get("sha256", "")), size, True
        elif not self.active or seq != self.seq:
            was = self.active
            self._reset()
            return {"status": "seq_out_of_order" if was else "no_upload"}
        chunk = p.get("chunk_b64", "")
        if len(chunk) > DEVICE_CHUNK_B64_MAX:
            self._reset()
            return {"status": "chunk_too_big"}
        try:
            data = base64.b64decode(chunk, validate=True)
        except ValueError:
            self._reset()
            return {"status": "bad_chunk"}
        if len(self.buf) + len(data) > self.size:
            self._reset()
            return {"status": "too_long"}
        self.buf += data
        self.seq += 1
        if not p.get("last"):
            return {"status": "ok", "next_seq": self.seq}
        if len(self.buf) != self.size:
            self._reset()
            return {"status": "partial_upload"}
        if hashlib.sha256(self.buf).hexdigest() != self.want:
            self._reset()
            return {"status": "sha256_mismatch"}
        try:
            prof = json.loads(self.buf)
        except ValueError:
            self._reset()
            return {"status": "bad_json"}
        if prof.get("id") != self.id:
            self._reset()
            return {"status": "id_mismatch"}
        errs = schema.validate_profile(prof)
        pid = self.id
        self._reset()
        if errs:
            return {"status": "invalid_profile", "reason": errs[0]}
        self.installed[pid] = prof
        return {"status": "ok", "installed": pid}


def install(send, profile: Dict) -> Dict:
    """Runs a planned upload through `send(payload) -> reply`; stops at the first refusal."""
    reply: Optional[Dict] = None
    for p in plan(profile):
        reply = send(p)
        if not isinstance(reply, dict) or reply.get("status") != "ok":
            return reply if isinstance(reply, dict) else {"status": "no_reply"}
    return reply or {"status": "no_reply"}
