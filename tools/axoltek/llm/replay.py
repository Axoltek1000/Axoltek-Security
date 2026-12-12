# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Replay model provider (TEST ONLY; design section 12, Wave 2).

A replay set is a folder (``tools/tests/fixtures/llm-replay/<set>/``) with a ``manifest.json``
(``{"schema": "axoltek.llm-replay/1", "model": str, "synthetic": bool, "note": str}``) and one
``<key>.json`` per recorded answer, where ``<key>`` is :func:`axoltek.llm.scripted.stable_prompt_key` of the
prompt (or a role name as a catch-all). Each answer file is ``{"text": str, "prompt_eval_count": int,
"eval_count": int}``. A set recorded from a real local model has ``synthetic: false``; hand-written sets
say ``synthetic: true`` and can never make the release gate pass.

:func:`record_replay` wraps a real provider to write such a folder once: the GUI's model check does this when
"Also use this check as the release check" is ticked (``swarm.eval.start_evaluation(record=True)``), and
developers can do it from the Advanced CLI. The manifest names the inner provider; a set recorded from a
test-only provider never counts for the release gate. The production factory refuses this provider.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional, Union

from axoltek.llm.base import LlmProvider, LlmResponse
from axoltek.llm.scripted import role_of, stable_prompt_key

REPLAY_SCHEMA = "axoltek.llm-replay/1"
MAX_ANSWER_BYTES = 2 * 1024 * 1024


def read_manifest(folder: Union[str, Path]) -> Optional[Dict[str, Any]]:
    try:
        doc = json.loads((Path(folder) / "manifest.json").read_text(encoding="utf-8"))
        if isinstance(doc, dict) and doc.get("schema") == REPLAY_SCHEMA and isinstance(doc.get("model"), str):
            doc["synthetic"] = doc.get("synthetic") is not False
            return doc
    except Exception:
        pass
    return None


class ReplayProvider(LlmProvider):
    def __init__(self, folder: Union[str, Path], model_id: Optional[str] = None):
        self.folder = Path(folder)
        man = read_manifest(self.folder) or {"model": model_id or "replay-model", "synthetic": True}
        super().__init__(model_id=model_id or man["model"], provider_name="replay")
        self.synthetic = bool(man.get("synthetic", True))
        self.misses = 0

    def _load(self, key: str) -> Optional[Dict[str, Any]]:
        p = self.folder / f"{key}.json"
        try:
            if not p.is_file() or p.stat().st_size > MAX_ANSWER_BYTES:
                return None
            doc = json.loads(p.read_text(encoding="utf-8"))
            return doc if isinstance(doc, dict) and isinstance(doc.get("text"), str) else None
        except Exception:
            return None

    def generate(self, prompt: str, system: str = "", schema: Optional[Dict[str, Any]] = None,
                 temperature: float = 0.2, **_kw: Any) -> LlmResponse:
        doc = self._load(stable_prompt_key(system, prompt)) or self._load(role_of(system) or "_none_")
        if doc is None:
            self.misses += 1
            return LlmResponse(text="", model_id=self.model_id, provider=self.provider_name, is_valid=False,
                               validation_error="no recorded answer for this prompt")
        text = doc["text"]
        data, ok, err = self.parse_and_validate(text, schema)
        measured = isinstance(doc.get("prompt_eval_count"), int) and isinstance(doc.get("eval_count"), int)
        return LlmResponse(text=text, data=data, model_id=self.model_id, provider=self.provider_name,
                           input_tokens=int(doc.get("prompt_eval_count") or 0),
                           output_tokens=int(doc.get("eval_count") or 0), is_valid=ok, validation_error=err,
                           tokens_measured=measured)


class _Recorder(LlmProvider):
    def __init__(self, inner: LlmProvider, folder: Path):
        super().__init__(model_id=inner.model_id, provider_name=getattr(inner, "provider_name", ""))
        self.inner = inner
        self.folder = folder

    def generate(self, prompt: str, system: str = "", schema: Optional[Dict[str, Any]] = None,
                 temperature: float = 0.2, **kw: Any) -> LlmResponse:
        resp = self.inner.generate(prompt, system=system, schema=schema, temperature=temperature)
        doc = {"text": resp.text, "prompt_eval_count": int(resp.input_tokens or 0),
               "eval_count": int(resp.output_tokens or 0)}
        (self.folder / f"{stable_prompt_key(system, prompt)}.json").write_text(json.dumps(doc, indent=2),
                                                                               encoding="utf-8")
        return resp


def record_replay(inner: LlmProvider, folder: Union[str, Path], note: str = "") -> LlmProvider:
    """Wrap a real provider so every answer is also saved as a replay set (``synthetic: false``)."""
    f = Path(folder)
    f.mkdir(parents=True, exist_ok=True)
    (f / "manifest.json").write_text(json.dumps({"schema": REPLAY_SCHEMA, "model": inner.model_id,
                                                 "provider": str(getattr(inner, "provider_name", "") or ""),
                                                 "synthetic": False, "note": note}, indent=2), encoding="utf-8")
    return _Recorder(inner, f)
