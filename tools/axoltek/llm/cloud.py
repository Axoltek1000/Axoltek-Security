# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Axoltek Cloud LLM Providers
===========================
Anthropic, Google Gemini, and OpenAI structured API adapters.
Enforces post-call schema validation and secret redaction.
"""

from __future__ import annotations

import os
import json
import urllib.parse
import urllib.request
import urllib.error
from typing import Dict, Any, Optional

from axoltek.llm.base import LlmProvider, LlmResponse
from axoltek.llm.redaction import RedactionEngine, sanitize_error_text


class AnthropicProvider(LlmProvider):
    def __init__(self, model_id: str = "claude-3-7-sonnet-20250219", api_key: Optional[str] = None, timeout: float = 60.0):
        super().__init__(model_id=model_id, provider_name="anthropic")
        self.api_key = (api_key or os.environ.get("ANTHROPIC_API_KEY", "")).strip()
        self.timeout = timeout

    def generate(
        self,
        prompt: str,
        system: str = "",
        schema: Optional[Dict[str, Any]] = None,
        temperature: float = 0.2,
    ) -> LlmResponse:
        if not self.api_key:
            return LlmResponse(text="", is_valid=False, validation_error="Anthropic API key is not configured.", provider=self.provider_name)

        effective_prompt = prompt
        if schema:
            effective_prompt += f"\n\nYou MUST reply with valid JSON conforming to this schema:\n{json.dumps(schema)}"

        payload = {
            "model": self.model_id,
            "max_tokens": 4096,
            "messages": [{"role": "user", "content": effective_prompt}],
            "temperature": temperature
        }
        if system:
            payload["system"] = system

        req_data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=req_data,
            headers={
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
                "user-agent": "AxoltekPlatform/1.0"
            }
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                content = body.get("content", [])
                raw_text = "".join([c.get("text", "") for c in content if c.get("type") == "text"])
                usage = body.get("usage", {})
                measured = isinstance(usage.get("input_tokens"), int) and isinstance(usage.get("output_tokens"), int)
                in_tok = usage.get("input_tokens", len(prompt) // 4)
                out_tok = usage.get("output_tokens", len(raw_text) // 4)
        except Exception as e:
            err = sanitize_error_text(str(e), self.api_key)
            return LlmResponse(text="", is_valid=False, validation_error=err, provider=self.provider_name)

        data, is_valid, val_err = self.parse_and_validate(raw_text, schema)
        return LlmResponse(
            text=raw_text,
            data=data,
            model_id=self.model_id,
            provider=self.provider_name,
            input_tokens=in_tok,
            output_tokens=out_tok,
            tokens_measured=measured,
            is_valid=is_valid,
            validation_error=val_err
        )


class GeminiProvider(LlmProvider):
    def __init__(self, model_id: str = "gemini-2.0-flash", api_key: Optional[str] = None, timeout: float = 60.0):
        super().__init__(model_id=model_id, provider_name="gemini")
        self.api_key = (api_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY", "")).strip()
        self.timeout = timeout

    def generate(
        self,
        prompt: str,
        system: str = "",
        schema: Optional[Dict[str, Any]] = None,
        temperature: float = 0.2,
    ) -> LlmResponse:
        if not self.api_key:
            return LlmResponse(text="", is_valid=False, validation_error="Gemini API key is not configured.", provider=self.provider_name)

        parts = [{"text": prompt}]
        contents = [{"role": "user", "parts": parts}]
        payload: Dict[str, Any] = {
            "contents": contents,
            "generationConfig": {
                "temperature": temperature,
            }
        }
        if schema:
            payload["generationConfig"]["responseMimeType"] = "application/json"
            payload["generationConfig"]["responseSchema"] = schema
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}

        # SC-09: the key goes in a header, never the URL (proxies/egress logs record full URLs);
        # the model id is percent-encoded into the path.
        model = urllib.parse.quote(str(self.model_id), safe="")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        req_data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=req_data,
            headers={"Content-Type": "application/json", "x-goog-api-key": str(self.api_key)}
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                candidates = body.get("candidates", [])
                raw_text = ""
                if candidates:
                    parts = candidates[0].get("content", {}).get("parts", [])
                    raw_text = "".join([p.get("text", "") for p in parts])
                usage = body.get("usageMetadata", {})
                measured = isinstance(usage.get("promptTokenCount"), int) and isinstance(usage.get("candidatesTokenCount"), int)
                in_tok = usage.get("promptTokenCount", len(prompt) // 4)
                out_tok = usage.get("candidatesTokenCount", len(raw_text) // 4)
        except Exception as e:
            err = sanitize_error_text(str(e), self.api_key)
            return LlmResponse(text="", is_valid=False, validation_error=err, provider=self.provider_name)

        data, is_valid, val_err = self.parse_and_validate(raw_text, schema)
        return LlmResponse(
            text=raw_text,
            data=data,
            model_id=self.model_id,
            provider=self.provider_name,
            input_tokens=in_tok,
            output_tokens=out_tok,
            tokens_measured=measured,
            is_valid=is_valid,
            validation_error=val_err
        )


class OpenAiProvider(LlmProvider):
    def __init__(self, model_id: str = "gpt-4o", api_key: Optional[str] = None, timeout: float = 60.0):
        super().__init__(model_id=model_id, provider_name="openai")
        self.api_key = (api_key or os.environ.get("OPENAI_API_KEY", "")).strip()
        self.timeout = timeout

    def generate(
        self,
        prompt: str,
        system: str = "",
        schema: Optional[Dict[str, Any]] = None,
        temperature: float = 0.2,
    ) -> LlmResponse:
        if not self.api_key:
            return LlmResponse(text="", is_valid=False, validation_error="OpenAI API key is not configured.", provider=self.provider_name)

        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        payload: Dict[str, Any] = {
            "model": self.model_id,
            "messages": messages,
            "temperature": temperature
        }
        if schema:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "axoltek_response",
                    "strict": True,
                    "schema": schema
                }
            }

        req_data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            "https://api.openai.com/v1/chat/completions",
            data=req_data,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json"
            }
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                choices = body.get("choices", [])
                raw_text = choices[0].get("message", {}).get("content", "") if choices else ""
                usage = body.get("usage", {})
                measured = isinstance(usage.get("prompt_tokens"), int) and isinstance(usage.get("completion_tokens"), int)
                in_tok = usage.get("prompt_tokens", len(prompt) // 4)
                out_tok = usage.get("completion_tokens", len(raw_text) // 4)
        except Exception as e:
            err = sanitize_error_text(str(e), self.api_key)
            return LlmResponse(text="", is_valid=False, validation_error=err, provider=self.provider_name)

        data, is_valid, val_err = self.parse_and_validate(raw_text, schema)
        return LlmResponse(
            text=raw_text,
            data=data,
            model_id=self.model_id,
            provider=self.provider_name,
            input_tokens=in_tok,
            output_tokens=out_tok,
            tokens_measured=measured,
            is_valid=is_valid,
            validation_error=val_err
        )

