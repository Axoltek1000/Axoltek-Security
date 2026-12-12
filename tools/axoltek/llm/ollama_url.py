# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The address of the LOCAL Ollama model server, confined to this computer.

"Local AI" must mean local: report text is sent to the Ollama address, so an inherited ``OLLAMA_HOST``
that points at another machine must not quietly turn a local option into a network one. These helpers
accept only loopback addresses (127.0.0.0/8, ::1, localhost) and fall back to the default otherwise.
"""

from __future__ import annotations

import ipaddress
import os
from typing import Optional
from urllib.parse import urlsplit

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"


def loopback_ollama_url(value: Optional[str]) -> Optional[str]:
    """``value`` (``host``, ``host:port`` or ``http://host:port``) as an http URL if it is on this
    computer, else None. ``0.0.0.0`` (a listen-on-everything address) is not accepted."""
    raw = str(value or "").strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parts = urlsplit(raw)
        if parts.scheme not in ("http", "https") or parts.username or parts.password:
            return None
        host = (parts.hostname or "").strip().lower()
        port = parts.port or 11434
    except ValueError:
        return None
    if host == "localhost":
        ok = True
    else:
        try:
            ok = ipaddress.ip_address(host).is_loopback
        except ValueError:
            ok = False
    if not ok:
        return None
    shown = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{shown}:{port}"


def local_ollama_url(env: Optional[dict] = None) -> str:
    """The Ollama address from ``OLLAMA_HOST`` when it is a loopback address, else the default."""
    e = os.environ if env is None else env
    return loopback_ollama_url(e.get("OLLAMA_HOST")) or DEFAULT_OLLAMA_URL
