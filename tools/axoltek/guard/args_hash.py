# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Approval argument-vector hash (roadmap AI-3, requirement row 6).

An approvals.json entry may carry ``argsSha256``: the SHA-256 of the EXACT argument vector the
operator approved. When it is present the scope guard (Invoke-SafeScan.ps1 / invoke-safescan.sh)
refuses a run whose caller-supplied ToolArgs hash differently, so an approval for
``nuclei -tags cve`` cannot be replayed for ``nuclei -tags cve,rce``.

Canonical form (identical in PowerShell, bash and Python): every argument encoded as UTF-8 and
followed by one NUL byte, concatenated in order; the digest is lower-case hex. Arguments cannot
contain NUL, so the encoding is unambiguous (``["a b"]`` and ``["a", "b"]`` differ). The hash
covers the arguments the CALLER passes, before the guard appends its own safety arguments
(rate caps, -etags, -ni, JSON output paths), so the value is stable across guard versions.

Not the catalogue hash: remediation catalogue approvals (``tool: remediation-catalogue``) carry
``argvSha256`` = SHA-256 of the canonical JSON of the argv list
(``axoltek.remediation.catalogue.argv_sha256``). The two schemes are intentionally separate and
must not be changed or mixed: stored approvals bind to each. ``catalogue.verify_approval`` refuses
a record that carries ``argsSha256`` but no ``argvSha256`` and names the right helper.

Usage::

    python -m axoltek.guard.args_hash -- -tags cve -etags dos,intrusive,fuzz,brute
    pwsh tools/runner/Get-ArgsSha256.ps1 -ToolArgs '-tags','cve'
"""
from __future__ import annotations

import hashlib
import sys
from typing import Iterable, Optional, Sequence


def args_sha256(args: Iterable[str]) -> str:
    """Canonical SHA-256 (hex) of an argument vector."""
    h = hashlib.sha256()
    for a in args:
        s = "" if a is None else str(a)
        if "\x00" in s:
            raise ValueError("arguments cannot contain NUL")
        h.update(s.encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()


def approval_binding(engagement_id: str, task_id: str, tool: str, target: str, args: Sequence[str]) -> dict:
    """Fields an approval entry should carry to be bound to one exact action (row 6)."""
    out = {"taskId": task_id, "tool": tool, "target": target, "argsSha256": args_sha256(args)}
    if engagement_id:
        out["engagementId"] = engagement_id
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--":
        argv = argv[1:]
    print(args_sha256(argv))
    return 0


if __name__ == "__main__":
    sys.exit(main())
