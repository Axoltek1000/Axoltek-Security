# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Admin pack (G-1..G-5) and ai-adversary-defense plugin structure tests (govern lane)."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
TEMPLATES = ROOT / "docs" / "templates"
PLUGIN = ROOT / "plugins" / "ai-adversary-defense"
ROUTER = ROOT / "plugins" / "security-router" / "skills" / "using-the-security-playbook" / "SKILL.md"

POLICIES = [
    "ai-acceptable-use.md", "ai-agent-mcp-governance.md", "secrets-and-api-key-management.md",
    "privileged-access.md", "egress-policy.md", "vulnerability-sla-policy.md", "poc-handling-policy.md",
    "msp-rmm-third-party-access.md", "vulnerability-disclosure-policy.md",
]
TABLETOPS = [
    "tt1-machine-speed-agentic-intrusion.md", "tt2-llmjacking-invoice-shock.md", "tt3-poisoned-agent-config.md",
    "tt4-edge-nday-4-days.md", "tt5-helpdesk-vishing-deepfake-exec.md", "tt6-backup-server-prepositioning.md",
]
COMMS = [
    "staff-notification.md", "customer-notification.md", "regulator-notification.md", "board-briefing.md",
    "media-holding-statement.md", "deepfake-callback-protocol.md", "helpdesk-identity-verification.md",
    "clickfix-endpoint-controls-checklist.md",
]
NEW_SKILLS = ["agentic-threat-readiness", "ai-governance-admin-pack", "defender-ai-hardening"]


def _all_templates():
    return ([TEMPLATES / "policies" / p for p in POLICIES] + [TEMPLATES / "tabletops" / t for t in TABLETOPS]
            + [TEMPLATES / "comms" / c for c in COMMS] + [TEMPLATES / "ADMIN-PACK.md", TEMPLATES / "tabletops" / "README.md"])


@pytest.mark.parametrize("path", _all_templates(), ids=lambda p: p.name)
def test_template_exists_utf8_no_bom(path):
    assert path.exists(), path
    raw = path.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf"), f"{path.name} has a BOM"
    raw.decode("utf-8")


@pytest.mark.parametrize("path", [TEMPLATES / "policies" / p for p in POLICIES], ids=lambda p: p.name)
def test_policies_have_placeholders_and_alignment_note(path):
    text = path.read_text(encoding="utf-8")
    assert "[[ORG_NAME]]" in text
    assert re.search(r"[Aa]lignment, not certification", text)
    assert text.startswith("# ")


@pytest.mark.parametrize("path", [TEMPLATES / "tabletops" / t for t in TABLETOPS], ids=lambda p: p.name)
def test_tabletops_have_required_sections(path):
    text = path.read_text(encoding="utf-8")
    for heading in ("## Scenario", "## Objectives (measurable)", "## Injects", "## Facilitator notes",
                    "## Debrief prompts"):
        assert heading in text, f"{path.name} missing {heading}"
    injects = [ln for ln in text.splitlines() if ln.startswith("| T+")]
    assert len(injects) >= 5, f"{path.name} needs at least 5 timed injects"
    for ln in injects:
        # Each inject row must have exactly 3 cells (time, inject, questions): a stray "|" breaks the table.
        assert ln.count("|") == 4, f"{path.name}: malformed inject row: {ln}"
    assert re.search(r"Counter-matrix rows \| C\d\d", text)


def test_tabletop_readme_has_raci_and_scoring():
    text = (TEMPLATES / "tabletops" / "README.md").read_text(encoding="utf-8")
    assert "RACI" in text and "two distinct approvers" in text
    for t in TABLETOPS:
        assert t in text


@pytest.mark.parametrize("path", [TEMPLATES / "comms" / c for c in COMMS], ids=lambda p: p.name)
def test_comms_have_placeholders(path):
    text = path.read_text(encoding="utf-8")
    assert "[[" in text and "]]" in text


def test_security_txt_sample_has_required_fields():
    text = (TEMPLATES / "policies" / "security.txt.sample").read_text(encoding="utf-8")
    fields = {ln.split(":", 1)[0] for ln in text.splitlines() if ln and not ln.startswith("#")}
    assert {"Contact", "Expires"} <= fields
    assert text.isascii()


def test_admin_pack_index_lists_every_template():
    text = (TEMPLATES / "ADMIN-PACK.md").read_text(encoding="utf-8")
    for name in POLICIES + COMMS + ["security.txt.sample"]:
        assert name in text, name


def test_templates_contain_no_offensive_content():
    # Defence-only rule: no exploit code, payload generation or credential cracking how-to.
    banned = [r"msfvenom", r"meterpreter", r"mimikatz\s+sekurlsa", r"hashcat\s+-m", r"reverse\s+shell\s+payload"]
    for p in _all_templates():
        text = p.read_text(encoding="utf-8").lower()
        for pat in banned:
            assert not re.search(pat, text), f"{p.name} contains '{pat}'"


def test_plugin_manifest_matches_existing_structure():
    manifest = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert manifest["name"] == "ai-adversary-defense"
    assert manifest["$schema"].endswith("claude-code-plugin.json")
    assert re.match(r"^\d+\.\d+\.\d+$", manifest["version"])
    assert manifest["description"] and isinstance(manifest["keywords"], list)


@pytest.mark.parametrize("skill", NEW_SKILLS)
def test_plugin_skills_have_front_matter(skill):
    text = (PLUGIN / "skills" / skill / "SKILL.md").read_text(encoding="utf-8")
    assert text.startswith("---\n")
    front = text.split("---", 2)[1]
    assert re.search(rf"^name: {re.escape(skill)}$", front, re.M)
    assert "description:" in front


@pytest.mark.parametrize("skill", NEW_SKILLS)
def test_router_routes_new_skills(skill):
    assert f"`{skill}`" in ROUTER.read_text(encoding="utf-8")


def test_router_existing_rows_preserved():
    text = ROUTER.read_text(encoding="utf-8")
    for skill in ("scope-and-authorization", "ai-llm-and-agentic-posture", "posture-report-generator",
                  "incident-response-readiness"):
        assert f"`{skill}`" in text
