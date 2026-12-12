# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Workflow-safety rules (tools/ci/check_workflows.py) hold for every file in .github/workflows/.

The checker itself is also tested on small synthetic workflows, one per rule, so a rule cannot silently stop
matching. No network access and no third-party YAML parser.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "tools" / "ci" / "check_workflows.py"

_spec = importlib.util.spec_from_file_location("axoltek_check_workflows", SCRIPT)
cw = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
sys.modules[_spec.name] = cw  # dataclasses look the module up while the class is created
_spec.loader.exec_module(cw)

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"

GOOD = f"""\
name: good
on:
  pull_request:
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: read
      security-events: write
    steps:
      - name: Checkout
        uses: actions/checkout@{SHA} # v7.0.1
        with:
          persist-credentials: false
      - uses: ./local-action
      - name: Safe use of event data
        env:
          TITLE: ${{{{ github.event.pull_request.title }}}}
        run: |
          echo "$TITLE"
  call:
    uses: some/repo/.github/workflows/x.yml@{SHA} # v1.2.3
"""


def _rules(text: str) -> list[str]:
    return [f.rule for f in cw.check_text(text, "t.yml")]


def test_good_workflow_passes() -> None:
    assert cw.check_text(GOOD, "t.yml") == []


@pytest.mark.parametrize(
    "old,new,rule",
    [
        ("permissions:\n  contents: read\njobs:", "jobs:", "top-permissions"),
        ("permissions:\n  contents: read\njobs:", "permissions: write-all\njobs:", "top-permissions"),
        ("permissions:\n  contents: read\njobs:", "permissions:\n  contents: write\njobs:", "top-permissions"),
        ("  pull_request:\n", "  pull_request_target:\n", "no-prt"),
        (f"actions/checkout@{SHA} # v7.0.1", "actions/checkout@v4", "pinned-uses"),
        (f"actions/checkout@{SHA} # v7.0.1", f"actions/checkout@{SHA[:12]} # v7.0.1", "pinned-uses"),
        (f"actions/checkout@{SHA} # v7.0.1", f"actions/checkout@{SHA}", "pinned-uses"),
        ("          persist-credentials: false\n", "          fetch-depth: 1\n", "checkout-creds"),
        ("persist-credentials: false", "persist-credentials: true", "checkout-creds"),
        ('echo "$TITLE"', "echo ${{ github.event.pull_request.title }}", "script-injection"),
        ('echo "$TITLE"', "git checkout ${{ github.head_ref }}", "script-injection"),
        ("TITLE: ${{ github.event.pull_request.title }}", "TITLE: ${{ secrets.DEPLOY_KEY }}", "no-secrets"),
        ("    timeout-minutes: 10\n", "", "job-timeout"),
        # Privileged triggers besides pull_request_target.
        ("  pull_request:\n", "  workflow_run:\n", "no-prt"),
        ("  pull_request:\n", "  issue_comment:\n", "no-prt"),
        # Job-level write access outside the allow-list.
        ("      security-events: write\n", "      contents: write\n", "job-permissions"),
        ("    permissions:\n      contents: read\n      security-events: write\n",
         "    permissions: write-all\n", "job-permissions"),
        ("    permissions:\n      contents: read\n      security-events: write\n",
         "    permissions: { contents: write }\n", "job-permissions"),
        # Injection that hides from a naive "[^}]*" match, bracket access and whole-context dumps.
        ('echo "$TITLE"', "echo ${{ format('{0}', github.event.pull_request.title) }}", "script-injection"),
        ('echo "$TITLE"', "echo ${{ github['head_ref'] }}", "script-injection"),
        ('echo "$TITLE"', "echo '${{ toJSON(github) }}'", "script-injection"),
        # A shell comment inside run: is still substituted by GitHub.
        ('echo "$TITLE"', "# ${{ github.event.pull_request.body }}", "script-injection"),
        # A key-looking "env:" inside a run script is text, not an env block.
        ('echo "$TITLE"', "env:\n            X: ${{ github.event.pull_request.title }}", "script-injection"),
        # Secrets through bracket access, whole-context dumps and secrets: inherit.
        ("TITLE: ${{ github.event.pull_request.title }}", "TITLE: ${{ secrets['DEPLOY_KEY'] }}", "no-secrets"),
        ("TITLE: ${{ github.event.pull_request.title }}", "TITLE: ${{ toJSON(secrets) }}", "no-secrets"),
        (f"x.yml@{SHA} # v1.2.3\n", f"x.yml@{SHA} # v1.2.3\n    secrets: inherit\n", "no-secrets"),
        # Forms the line checks cannot see are refused.
        ("      - uses: ./local-action\n", "      - { uses: actions/checkout@v4 }\n", "unsupported-syntax"),
        ("      - uses: ./local-action\n", '      - "uses": actions/checkout@v4\n', "unsupported-syntax"),
    ],
)
def test_each_rule_fires(old: str, new: str, rule: str) -> None:
    assert old in GOOD, old
    assert rule in _rules(GOOD.replace(old, new, 1))


def test_inline_run_injection_and_comments_ignored() -> None:
    text = GOOD.replace(
        '        run: |\n          echo "$TITLE"\n',
        "        run: echo ${{ github.event.issue.body }}\n",
    )
    assert "script-injection" in _rules(text)
    # A comment that mentions the forbidden trigger is not a trigger.
    assert _rules(GOOD.replace("on:\n", "on:  # never pull_request_target here\n")) == []


def test_untrusted_expressions_allowed_in_env_if_and_group() -> None:
    text = GOOD.replace(
        "      - name: Safe use of event data\n",
        "      - name: Safe use of event data\n"
        "        if: ${{ github.event.pull_request.draft == false }}\n",
    ).replace(
        "permissions:\n  contents: read\njobs:",
        "permissions:\n  contents: read\nconcurrency:\n  group: ci-${{ github.event.pull_request.number }}\njobs:",
    )
    assert _rules(text) == []
    # github.event_name is not github.event.* (it is the trigger's name, not contributor text).
    assert _rules(GOOD.replace('echo "$TITLE"', 'echo "${{ github.event_name }}"')) == []


def test_checkout_without_persist_in_another_step_is_caught() -> None:
    # persist-credentials in a *different* step must not satisfy the checkout step.
    text = GOOD.replace("        with:\n          persist-credentials: false\n", "") + (
        "      - uses: actions/setup-python@" + SHA + " # v5.6.0\n"
        "        with:\n          persist-credentials: false\n"
    )
    assert "checkout-creds" in _rules(text)


def test_repository_workflows_are_safe() -> None:
    files = cw.workflow_files()
    assert files, "no workflow files found under .github/workflows"
    problems = cw.check_files(files)
    assert not problems, "workflow-safety problems:\n" + "\n".join(str(p) for p in problems)
