# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Axoltek LLM Provider Base
=========================
Core abstraction and strict post-call JSON Schema validation.
All provider backends implement this interface and validate responses against schemas.
"""

from __future__ import annotations

import abc
import json
from dataclasses import dataclass, field
from typing import Dict, Any, Optional

try:
    import jsonschema
    HAS_JSONSCHEMA = True
except ImportError:
    HAS_JSONSCHEMA = False


@dataclass
class LlmResponse:
    text: str
    data: Optional[Dict[str, Any]] = None
    model_id: str = ""
    provider: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    is_valid: bool = True
    validation_error: Optional[str] = None
    #: True only when input/output token counts came from the provider itself (not a length estimate).
    tokens_measured: bool = False
    #: Content digest of the exact model build, when the provider reports one ("" = unknown).
    model_digest: str = ""


def validate_json_schema(instance: Any, schema: Dict[str, Any]) -> tuple[bool, Optional[str]]:
    """Validate data against JSON Schema."""
    if not schema:
        return True, None

    if HAS_JSONSCHEMA:
        try:
            jsonschema.validate(instance=instance, schema=schema)
            return True, None
        except jsonschema.ValidationError as e:
            return False, f"Schema validation error: {e.message} at path {list(e.path)}"
        except Exception as e:
            return False, f"Validation exception: {e}"

    # Fallback basic structural validation when jsonschema library is absent
    expected_type = schema.get("type")
    if expected_type == "object" and not isinstance(instance, dict):
        return False, f"Expected JSON object, got {type(instance).__name__}"
    if expected_type == "array" and not isinstance(instance, list):
        return False, f"Expected JSON array, got {type(instance).__name__}"

    if isinstance(instance, dict):
        required = schema.get("required", [])
        for req in required:
            if req not in instance:
                return False, f"Missing required property '{req}'"

    return True, None


class LlmProvider(abc.ABC):
    def __init__(self, model_id: str = "", provider_name: str = ""):
        self.model_id = model_id
        self.provider_name = provider_name

    @abc.abstractmethod
    def generate(
        self,
        prompt: str,
        system: str = "",
        schema: Optional[Dict[str, Any]] = None,
        temperature: float = 0.2,
    ) -> LlmResponse:
        """Generate response and validate against schema."""
        pass

    def parse_and_validate(self, raw_text: str, schema: Optional[Dict[str, Any]] = None) -> tuple[Optional[Dict[str, Any]], bool, Optional[str]]:
        """Extract JSON from raw text and validate against schema."""
        if not schema:
            return None, True, None

        cleaned = raw_text.strip()
        # Strip markdown fences if present
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            if lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            cleaned = "\n".join(lines).strip()

        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as e:
            return None, False, f"Invalid JSON response: {e}"

        valid, err = validate_json_schema(parsed, schema)
        return parsed, valid, err

