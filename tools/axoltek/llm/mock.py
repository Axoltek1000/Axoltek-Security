# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Axoltek Mock LLM Provider
=========================
Deterministic mock provider for unit testing, offline CI, and development.
"""

from __future__ import annotations

import json
from typing import Dict, Any, Optional, List

from axoltek.llm.base import LlmProvider, LlmResponse


class MockProvider(LlmProvider):
    def __init__(self, model_id: str = "mock-model:7b", canned_responses: Optional[List[str]] = None):
        super().__init__(model_id=model_id, provider_name="mock")
        self.canned_responses = list(canned_responses or [])
        self.call_history: List[Dict[str, Any]] = []

    def add_canned_response(self, text: str):
        self.canned_responses.append(text)

    def generate(
        self,
        prompt: str,
        system: str = "",
        schema: Optional[Dict[str, Any]] = None,
        temperature: float = 0.2,
    ) -> LlmResponse:
        self.call_history.append({
            "prompt": prompt,
            "system": system,
            "schema": schema,
            "temperature": temperature
        })

        if self.canned_responses:
            raw_text = self.canned_responses.pop(0)
        elif schema:
            # Synthesize valid dummy JSON matching schema required properties
            dummy: Dict[str, Any] = {}
            for req in schema.get("required", []):
                prop_type = schema.get("properties", {}).get(req, {}).get("type", "string")
                if prop_type == "string":
                    dummy[req] = f"mock_{req}"
                elif prop_type == "integer" or prop_type == "number":
                    dummy[req] = 1
                elif prop_type == "boolean":
                    dummy[req] = True
                elif prop_type == "array":
                    dummy[req] = []
                elif prop_type == "object":
                    dummy[req] = {}
            raw_text = json.dumps(dummy)
        else:
            raw_text = "Mock LLM evaluation output."

        data, is_valid, err = self.parse_and_validate(raw_text, schema)
        return LlmResponse(
            text=raw_text,
            data=data,
            model_id=self.model_id,
            provider=self.provider_name,
            input_tokens=len(prompt) // 4,
            output_tokens=len(raw_text) // 4,
            is_valid=is_valid,
            validation_error=err
        )

