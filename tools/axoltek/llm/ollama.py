# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Axoltek Ollama Provider
=======================
Local structured LLM execution via Ollama's /api/chat endpoint.
Supports JSON format constraints and enforces post-call schema validation.
"""

from __future__ import annotations

import json
import urllib.request
import urllib.error
from typing import Dict, Any, Optional

from axoltek.llm.base import LlmProvider, LlmResponse
from axoltek.llm.redaction import sanitize_error_text


class OllamaProvider(LlmProvider):
    def __init__(self, model_id: str = "qwen2.5-coder:7b", base_url: str = "http://127.0.0.1:11434", timeout: float = 60.0):
        super().__init__(model_id=model_id, provider_name="ollama")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _opener(self) -> urllib.request.OpenerDirector:
        """The opener for model-server calls. A loopback model server is ALWAYS reached directly, never via
        an inherited HTTP(S)_PROXY / system proxy: prompts carry engagement evidence and "local" must stay
        on this computer (a proxy would receive the whole prompt)."""
        from axoltek.llm.ollama_url import loopback_ollama_url
        if loopback_ollama_url(self.base_url):
            return urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return urllib.request.build_opener()

    def generate(
        self,
        prompt: str,
        system: str = "",
        schema: Optional[Dict[str, Any]] = None,
        temperature: float = 0.2,
        options: Optional[Dict[str, Any]] = None,
    ) -> LlmResponse:
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        # Caller-supplied generation options (e.g. num_predict, repeat_penalty) are merged
        # over the default temperature so callers can cap output length and penalise the
        # repetition loops small models fall into.
        opts: Dict[str, Any] = {"temperature": temperature}
        if options:
            opts.update(options)

        payload: Dict[str, Any] = {
            "model": self.model_id,
            "messages": messages,
            "stream": False,
            "options": opts,
        }

        # Ollama supports JSON Schema directly via the 'format' parameter
        if schema:
            payload["format"] = schema

        url = f"{self.base_url}/api/chat"
        req_data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=req_data,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "AxoltekPlatform/1.0"
            }
        )

        try:
            with self._opener().open(req, timeout=self.timeout) as resp:
                res_body = json.loads(resp.read().decode("utf-8"))
                raw_text = res_body.get("message", {}).get("content", "").strip()
                measured = isinstance(res_body.get("prompt_eval_count"), int) and isinstance(res_body.get("eval_count"), int)
                in_tok = res_body.get("prompt_eval_count", len(prompt) // 4)
                out_tok = res_body.get("eval_count", len(raw_text) // 4)
        except urllib.error.URLError as e:
            err_msg = sanitize_error_text(f"Ollama request error: {e}")
            return LlmResponse(
                text="",
                data=None,
                model_id=self.model_id,
                provider=self.provider_name,
                is_valid=False,
                validation_error=err_msg
            )
        except Exception as e:
            err_msg = sanitize_error_text(f"Ollama execution failed: {e}")
            return LlmResponse(
                text="",
                data=None,
                model_id=self.model_id,
                provider=self.provider_name,
                is_valid=False,
                validation_error=err_msg
            )

        # Strict post-call schema validation
        data, is_valid, val_err = self.parse_and_validate(raw_text, schema)
        return LlmResponse(
            text=raw_text,
            data=data,
            model_id=self.model_id,
            provider=self.provider_name,
            input_tokens=in_tok,
            output_tokens=out_tok,
            is_valid=is_valid,
            validation_error=val_err,
            tokens_measured=measured
        )

