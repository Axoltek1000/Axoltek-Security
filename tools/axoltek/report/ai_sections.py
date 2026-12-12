# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Typed AI Narrative Sections & Citation Validator (report/ai-sections.json).

Design notes:
  - AI-authored narrative sections are stored as structured typed blocks
    (heading, paragraph, list, table, callout, claim).
  - Every assertion/claim must cite valid finding IDs or evidence references from
    the deterministic report-model.json.
  - The Citation Validator drops or prefixes unsupported claims with '[Hypothesis]',
    preventing LLM hallucination from masquerading as verified facts.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

VALID_BLOCK_TYPES = {"heading", "paragraph", "list", "table", "callout", "claim"}


def validate_block(block: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    """Validate the schema of a single typed block."""
    btype = block.get("type")
    if btype not in VALID_BLOCK_TYPES:
        return False, f"Invalid block type '{btype}'"

    if btype == "heading":
        if not block.get("text") or block.get("level") not in (1, 2, 3, 4):
            return False, "Heading requires 'text' (str) and 'level' (1..4)"
    elif btype == "paragraph":
        if not block.get("text"):
            return False, "Paragraph requires 'text' (str)"
    elif btype == "list":
        if not isinstance(block.get("items"), list):
            return False, "List requires 'items' (list of str)"
    elif btype == "table":
        if not isinstance(block.get("headers"), list) or not isinstance(block.get("rows"), list):
            return False, "Table requires 'headers' (list) and 'rows' (list of lists)"
    elif btype == "callout":
        if not block.get("text"):
            return False, "Callout requires 'text' (str)"
    elif btype == "claim":
        if not block.get("text"):
            return False, "Claim requires 'text' (str)"

    return True, None


def validate_and_sanitize_ai_sections(
    ai_doc: Dict[str, Any],
    report_model: Dict[str, Any]
) -> Tuple[Dict[str, Any], List[str]]:
    """Validate citations in AI sections against report-model.json.

    Returns:
        (sanitized_doc: dict, warnings: list[str])
    """
    warnings: List[str] = []
    known_finding_ids = {f["id"].upper(): f for f in report_model.get("findings", []) if "id" in f}

    sanitized = {
        "schema": "axoltek.ai-sections/1",
        "provider": ai_doc.get("provider", "local"),
        "model": ai_doc.get("model", "unknown"),
        "validated_at": datetime.now(timezone.utc).isoformat(),
        "sections": []
    }

    raw_sections = ai_doc.get("sections", [])
    if not isinstance(raw_sections, list):
        warnings.append("ai-sections document has invalid or missing 'sections' array")
        return sanitized, warnings

    for sec in raw_sections:
        sec_id = sec.get("id", "sec-unknown")
        sec_title = sec.get("title", "Narrative Section")
        valid_blocks = []

        for b in sec.get("blocks", []):
            is_valid, err = validate_block(b)
            if not is_valid:
                warnings.append(f"Section '{sec_id}': dropped invalid block ({err})")
                continue

            # Citation validation for claims
            if b.get("type") == "claim":
                cites = [str(x).upper() for x in b.get("cites_findings", [])]
                invalid_cites = [c for c in cites if c not in known_finding_ids]

                if invalid_cites:
                    warnings.append(
                        f"Section '{sec_id}' claim cites non-existent finding(s) {invalid_cites}; "
                        "marked as unverified hypothesis."
                    )
                    b = dict(b)
                    b["text"] = f"[Hypothesis - Unverified] {b['text']}"
                    b["unverified_citations"] = invalid_cites

            valid_blocks.append(b)

        sanitized["sections"].append({
            "id": sec_id,
            "title": sec_title,
            "blocks": valid_blocks
        })

    return sanitized, warnings


def save_ai_sections(ai_doc: Dict[str, Any], output_path: Union[str, Path]) -> Path:
    """Save ai-sections.json atomically."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.tmp-{os.getpid()}")

    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(ai_doc, f, indent=2)

    os.replace(tmp, target)
    return target

