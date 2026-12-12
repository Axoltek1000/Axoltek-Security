# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Scripted model provider (TEST ONLY; design section 12, Wave 2).

Answers come from a fixture keyed by swarm role (read from the ``AXOLTEK-ROLE: <role>`` line of the
system prompt) or by the SHA-256 of the prompt with fence nonces removed (:func:`stable_prompt_key`).
An answer may be a dict (sent as JSON), a string, a list (one item per call), a callable
``(prompt, system, schema) -> dict | str`` or an exception instance (raised, e.g. ``TimeoutError()``).

The production factory (:func:`axoltek.llm.providers.build_provider`) refuses this provider: it can never
be selected in a real run, and its output is labelled ``model:test-scripted:<name>@test-only``.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Callable, Dict, List, Optional

from axoltek.llm.base import LlmProvider, LlmResponse

_ROLE_RE = re.compile(r"AXOLTEK-ROLE:\s*([a-z]+)")
_NONCE_RE = re.compile(r'nonce="[0-9a-fA-F]{1,64}"')


def stable_prompt_key(system: str, prompt: str) -> str:
    """SHA-256 of ``system + "\\n" + prompt`` with the random fence nonces replaced by a constant."""
    text = _NONCE_RE.sub('nonce="NONCE"', (system or "") + "\n" + (prompt or ""))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def role_of(system: str) -> str:
    m = _ROLE_RE.search(system or "")
    return m.group(1) if m else ""


class ScriptedProvider(LlmProvider):
    def __init__(self, model_id: str = "example-model:8b", script: Optional[Dict[str, Any]] = None,
                 default: Any = None):
        super().__init__(model_id=model_id, provider_name="scripted")
        self.script: Dict[str, Any] = dict(script or {})
        self.default = default
        self.calls: List[Dict[str, Any]] = []

    def _answer(self, prompt: str, system: str, schema: Optional[Dict[str, Any]]) -> Any:
        key = stable_prompt_key(system, prompt)
        role = role_of(system)
        ans = self.script.get(key, self.script.get(role, self.default))
        if isinstance(ans, list):
            ans = ans.pop(0) if ans else self.default
        if callable(ans) and not isinstance(ans, BaseException):
            ans = ans(prompt, system, schema)
        return ans

    def generate(self, prompt: str, system: str = "", schema: Optional[Dict[str, Any]] = None,
                 temperature: float = 0.2, **_kw: Any) -> LlmResponse:
        self.calls.append({"prompt": prompt, "system": system, "schema": schema, "role": role_of(system)})
        ans = self._answer(prompt, system, schema)
        if isinstance(ans, BaseException):
            raise ans
        if ans is None:
            return LlmResponse(text="", model_id=self.model_id, provider=self.provider_name, is_valid=False,
                               validation_error="no scripted answer")
        text = ans if isinstance(ans, str) else json.dumps(ans)
        data, ok, err = self.parse_and_validate(text, schema)
        return LlmResponse(text=text, data=data, model_id=self.model_id, provider=self.provider_name,
                           input_tokens=len(prompt) // 4, output_tokens=len(text) // 4, is_valid=ok,
                           validation_error=err, tokens_measured=False)


def first_ids_answer(prompt: str, system: str, schema: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """A well-behaved answer for any ranking schema: the candidate ids in reverse order, citing the first
    allowed citation. Handy default for ScriptedProvider in tests and the evaluation harness."""
    props = (schema or {}).get("properties") or {}
    ids = list(((props.get("choice") or {}).get("enum")) or [])
    cites = list((((props.get("cite") or {}).get("items") or {}).get("enum")) or [])
    if not ids:
        return {}
    order = list(reversed(ids))
    return {"choice": order[0], "ranking": order, "cite": cites[:1],
            "explanation": "Ranked by exposure of the cited service."}


ScriptAnswer = Callable[[str, str, Optional[Dict[str, Any]]], Any]
