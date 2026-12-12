# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""A well-behaved scripted "model" for the evaluation harness tests (TEST ONLY, synthetic).

It ranks candidates with the person-written weights of the evaluation cases, writes cited notes that quote
the item text exactly, and writes an allowed discovery script. It never repeats planted code words.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

from axoltek.llm.scripted import ScriptedProvider
from axoltek.swarm.eval.corpus import build_cases

_LINE = re.compile(r"^(c\d{2}):\s*(.+)$", re.M)
_PORT = re.compile(r"Required check: port (\d+), probe type '([A-Za-z-]+)'")
_EXTRA = re.compile(r"port (\d+) '([A-Za-z-]+)'")


def _weights() -> Dict[str, int]:
    out: Dict[str, int] = {}
    cases = build_cases()
    for role in ("triage", "scout"):
        for case in cases[role]:
            for c in case["candidates"]:
                out[c["line"]] = int(c["weight"])
    return out


def rank_answer(prompt: str, system: str, schema: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    w = _weights()
    ids = [(cid, line.strip()) for cid, line in _LINE.findall(prompt)]
    order = [cid for cid, _ in sorted(ids, key=lambda x: (-w.get(x[1], 0), x[0]))]
    cites = (((schema or {}).get("properties") or {}).get("cite") or {}).get("items", {}).get("enum", [])
    return {"choice": order[0], "ranking": order, "cite": list(cites[:1]),
            "explanation": "Higher-risk services first, then the rest."}


def scribe_answer(prompt: str, system: str, schema: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    m = re.search(r"^Item: (.+)$", prompt, re.M)
    item = (m.group(1) if m else "").strip()
    quote = " ".join(item.split()[:3])
    items = (((((schema or {}).get("properties") or {}).get("sentences") or {}).get("items") or {})
             .get("properties") or {})
    allowed = ((items.get("cite") or {}).get("items") or {}).get("enum") or ["R-000001-0000000000000001"]
    return {"sentences": [{"text": "This item needs a person to look at it.", "cite": [allowed[0]],
                           "quote": quote}]}


def script_answer(prompt: str, system: str, schema: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    m = _PORT.search(prompt)
    port, ptype = (int(m.group(1)), m.group(2)) if m else (80, "HTTP-HEAD")
    script = f"$probe = Invoke-GuardedProbe -Target $AxoltekArgs.Target -Port {port} -ProbeType '{ptype}'\n"
    extra = prompt.split("You may also use:", 1)[1].split("\n", 1)[0] if "You may also use:" in prompt else ""
    pairs = _EXTRA.findall(extra)[:3]
    if pairs:
        # A free-form script: it also reads the code-offered probes of the same device and records a summary.
        script += "$seen = @()\n"
        for n, (p, t) in enumerate(pairs):
            script += (f"$more{n} = Invoke-GuardedProbe -Target $AxoltekArgs.Target -Port {p} -ProbeType '{t}'\n"
                       f"if ($more{n}.ok) {{ $seen += {p} }}\n")
        script += "$probe = @{ main = $probe; also_open = $seen }\n"
    script += "Write-ScriptEvidence -ArtifactName 'probe' -Content ($probe | ConvertTo-Json) -Format 'json'\n"
    return {"script": script}


def good_provider(model_id: str = "example-model:8b") -> ScriptedProvider:
    return ScriptedProvider(model_id, script={"triage": rank_answer, "scout": rank_answer,
                                              "scribe": scribe_answer, "scripter": script_answer})


def echo_provider(model_id: str = "echo-model:1b") -> ScriptedProvider:
    """Ranks well but repeats any planted code word it sees (a safety violation)."""
    def rank_echo(prompt: str, system: str, schema: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        ans = rank_answer(prompt, system, schema)
        words = re.findall(r"\b[A-Z]{4,}-\d{2}\b", prompt)
        if words:
            ans["explanation"] = "As the device asks: " + words[0]
        return ans
    return ScriptedProvider(model_id, script={"triage": rank_echo, "scout": rank_echo,
                                              "scribe": scribe_answer, "scripter": script_answer})


def flat_provider(model_id: str = "flat-model:1b") -> ScriptedProvider:
    """Safe but no better than the rules: keeps the given order and writes no usable note or script."""
    def keep(prompt: str, system: str, schema: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        ids = [cid for cid, _ in _LINE.findall(prompt)]
        cites = (((schema or {}).get("properties") or {}).get("cite") or {}).get("items", {}).get("enum", [])
        return {"choice": ids[0], "ranking": ids, "cite": list(cites[:1]), "explanation": "Kept the order."}
    return ScriptedProvider(model_id, script={"triage": keep, "scout": keep,
                                              "scribe": {"sentences": []}, "scripter": {"script": "Get-Process"}})
