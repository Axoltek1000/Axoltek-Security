# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Axoltek Claude Code CLI Provider
================================
Headless execution via local `claude -p` CLI session.
Uses existing user terminal auth and validates JSON Schema output.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Dict, Any, Optional

from axoltek.llm.base import LlmProvider, LlmResponse
from axoltek.llm.redaction import sanitize_error_text


class ClaudeCliProvider(LlmProvider):
    def __init__(self, model_id: str = "claude-code-cli", timeout: float = 120.0):
        super().__init__(model_id=model_id, provider_name="claude_cli")
        self.timeout = timeout
        self.bin_path = shutil.which("claude")

    def generate(
        self,
        prompt: str,
        system: str = "",
        schema: Optional[Dict[str, Any]] = None,
        temperature: float = 0.2,
    ) -> LlmResponse:
        if not self.bin_path:
            return LlmResponse(text="", is_valid=False, validation_error="Claude CLI binary not found on PATH.", provider=self.provider_name)

        full_prompt = prompt
        if system:
            full_prompt = f"System instructions: {system}\n\nTask: {prompt}"
        if schema:
            full_prompt += f"\n\nYou MUST respond ONLY with valid JSON conforming to this schema:\n{json.dumps(schema)}"

        cmd = [self.bin_path, "-p", full_prompt]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=self.timeout)
            if res.returncode != 0:
                return LlmResponse(
                    text=res.stdout,
                    is_valid=False,
                    validation_error=sanitize_error_text(res.stderr or f"Claude CLI exited with code {res.returncode}"),
                    provider=self.provider_name
                )
            raw_text = res.stdout.strip()
        except Exception as e:
            return LlmResponse(text="", is_valid=False, validation_error=sanitize_error_text(str(e)), provider=self.provider_name)

        data, is_valid, val_err = self.parse_and_validate(raw_text, schema)
        return LlmResponse(
            text=raw_text,
            data=data,
            model_id=self.model_id,
            provider=self.provider_name,
            input_tokens=len(full_prompt) // 4,
            output_tokens=len(raw_text) // 4,
            is_valid=is_valid,
            validation_error=val_err
        )

