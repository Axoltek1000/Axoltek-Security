# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""LEGAL-2: every third-party dependency has an entry in data/legal/third-party-inventory.json.

The inventory backs docs/legal/LEGAL-REVIEW.md section 2. These tests fail when something new appears without a
reviewed entry (licence, whether it is redistributed, obligations, conflict status), and when an entry goes stale:
  - Python packages pinned in the three hash-locked manifests, and every third-party top-level import in tools/;
  - npm packages (package.json anywhere in the product, bare import specifiers in tools/**/*.mjs);
  - external tools in tools/tools.json and its commercial_reference_only list;
  - models in data/model-catalog.json (and their catalogue licence label, so a relabel forces a re-review);
  - PowerShell modules the code installs or imports, and GitHub Actions used by CI;
  - licence texts in LICENSES/ and vendored LICENSES folders under tools/.
"""
from __future__ import annotations

import ast
import json
import os
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
TOOLS = REPO / "tools"
INVENTORY_PATH = REPO / "data" / "legal" / "third-party-inventory.json"
INV = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))

PY_MANIFESTS = (
    "tools/axoltek/requirements.txt",
    "tools/packaging/runtime-requirements.txt",
    "tools/ci/ci-audit-requirements.txt",
)
CONFLICTS = {"none", "review", "restricted"}
# Directories that are never product code (virtual envs, caches, private or generated trees, test fixtures).
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache", "fixtures",
             "firmware", "docs-operator", "engagement", "graphify-out", "Utilities", ".ijfw", ".reset-receipts",
             ".local-audit"}


def _walk(root: Path, suffixes: tuple[str, ...]):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if name.endswith(suffixes):
                yield Path(dirpath) / name


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _names(section: str, key: str = "name") -> set[str]:
    return {e[key] for e in INV[section]}


# ---------------------------------------------------------------------------------------------- shape
def test_every_entry_states_licence_redistribution_obligations_and_conflict():
    assert INV["$comment"].startswith("SPDX-License-Identifier: Apache-2.0")
    assert INV["schema"] == "axoltek.third-party-inventory/1"
    assert set(INV["conflict_values"]) == CONFLICTS
    for section in ("python", "platform", "npm", "github_actions", "powershell_modules", "bundled_assets",
                    "external_tools", "commercial_reference_only", "models", "runtime_feeds"):
        assert isinstance(INV[section], list), section
        for e in INV[section]:
            label = f"{section}: {e.get('name') or e.get('id')}"
            assert isinstance(e.get("redistributed"), bool), label
            assert e.get("obligations", "").strip(), label
            assert e.get("conflict") in CONFLICTS, label
            if section not in ("commercial_reference_only", "models"):
                assert e.get("licence", "").strip(), label
            if section == "models":
                assert e.get("reviewed_licence", "").strip(), label


# ---------------------------------------------------------------------------------------------- python
def _pinned_packages() -> set[str]:
    pins: set[str] = set()
    for rel in PY_MANIFESTS:
        for line in (REPO / rel).read_text(encoding="utf-8").splitlines():
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)==", line)
            if m:
                pins.add(_norm(m.group(1)))
    return pins


def test_every_pinned_python_package_has_an_entry():
    pins = _pinned_packages()
    assert pins, "no pins parsed: manifest format changed?"
    have = {_norm(n) for n in _names("python")}
    missing = sorted(pins - have)
    assert not missing, f"add these packages to {INVENTORY_PATH.relative_to(REPO)} (python): {missing}"


def test_no_stale_python_entries():
    pins = _pinned_packages()
    stale = sorted(e["name"] for e in INV["python"] if e["scope"] != "optional" and _norm(e["name"]) not in pins)
    assert not stale, f"no longer pinned in any manifest; remove or mark optional: {stale}"


def test_redistributed_python_packages_are_the_installer_runtime_set():
    runtime = set()
    for line in (REPO / "tools/packaging/runtime-requirements.txt").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)==", line)
        if m:
            runtime.add(_norm(m.group(1)))
    redistributed = {_norm(e["name"]) for e in INV["python"] if e["redistributed"]}
    assert redistributed == runtime


def _local_module_names() -> set[str]:
    local = set()
    for p in _walk(TOOLS, (".py",)):
        local.add(p.stem)
        for parent in p.relative_to(TOOLS).parents:
            if parent.name:
                local.add(parent.name)
    # Test fixtures are skipped by _walk, but tests import helper modules that live in fixture folders.
    for tests_dir in (TOOLS / "axoltek" / "tests", TOOLS / "tests"):
        for p in tests_dir.rglob("*.py"):
            local.add(p.stem)
    return local


def test_every_third_party_import_in_tools_has_an_entry():
    std = set(getattr(sys, "stdlib_module_names", ())) | {"__future__"}
    assert std, "needs Python 3.10+ (sys.stdlib_module_names)"
    local = _local_module_names()
    declared = {n for e in INV["python"] for n in e.get("import_names", [])}
    unknown: dict[str, str] = {}
    for p in _walk(TOOLS, (".py",)):
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                mods = [node.module]
            for mod in mods:
                top = mod.split(".")[0]
                if top in std or top in local or top in declared:
                    continue
                unknown.setdefault(top, str(p.relative_to(REPO)))
    assert not unknown, ("third-party imports without an inventory entry (add to python with import_names): "
                         f"{unknown}")


# ---------------------------------------------------------------------------------------------- npm
def test_every_npm_dependency_has_an_entry():
    have = _names("npm")
    found: dict[str, str] = {}
    for p in _walk(REPO, ("package.json",)):
        data = json.loads(p.read_text(encoding="utf-8"))
        for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            for dep in (data.get(key) or {}):
                found.setdefault(dep, str(p.relative_to(REPO)))
    spec = re.compile(r"""(?:\bfrom\s+|\bimport\s*\(\s*|^\s*import\s+)["']([^"']+)["']""", re.M)
    for p in _walk(TOOLS, (".mjs", ".js")):
        for s in spec.findall(p.read_text(encoding="utf-8", errors="replace")):
            if s.startswith(("node:", ".", "/")):
                continue
            pkg = "/".join(s.split("/")[:2]) if s.startswith("@") else s.split("/")[0]
            found.setdefault(pkg, str(p.relative_to(REPO)))
    missing = {k: v for k, v in found.items() if k not in have}
    assert not missing, f"npm packages without an inventory entry: {missing}"


# ---------------------------------------------------------------------------------------------- tools
def _tools_json() -> dict:
    return json.loads((TOOLS / "tools.json").read_text(encoding="utf-8"))


def test_every_external_tool_has_an_entry_and_none_is_stale():
    catalogue = {t["id"]: t for t in _tools_json()["tools"]}
    entries = {e["id"]: e for e in INV["external_tools"] if e.get("source") == "tools/tools.json"}
    assert sorted(set(catalogue) - set(entries)) == [], "new tools in tools/tools.json need an inventory entry"
    assert sorted(set(entries) - set(catalogue)) == [], "inventory lists tools that tools/tools.json no longer has"
    for tid, e in entries.items():
        assert e["licence"] == catalogue[tid].get("license", ""), f"{tid}: licence changed in tools.json; re-review"
        assert e["redistributed"] is False, f"{tid}: external tools must never be bundled"


def test_copyleft_tools_are_never_marked_redistributed():
    for e in INV["external_tools"]:
        if re.search(r"\b(?:A|L)?GPL", e["licence"]):
            assert e["redistributed"] is False, e["id"]


def test_commercial_reference_only_list_matches():
    names = {c["name"] for c in _tools_json()["commercial_reference_only"]}
    assert names == _names("commercial_reference_only")


# ---------------------------------------------------------------------------------------------- models
def test_every_catalogue_model_has_a_reviewed_entry():
    catalogue = {m["id"]: m for m in json.loads((REPO / "data" / "model-catalog.json").read_text(encoding="utf-8"))["models"]}
    entries = {e["id"]: e for e in INV["models"]}
    assert sorted(set(catalogue) - set(entries)) == [], "new models in data/model-catalog.json need a licence review"
    assert sorted(set(entries) - set(catalogue)) == [], "inventory lists models the catalogue no longer has"
    for mid, e in entries.items():
        assert e["catalogue_licence"] == catalogue[mid].get("license"), f"{mid}: catalogue licence relabelled; re-review"
        assert e["redistributed"] is False, f"{mid}: model weights are never bundled"
        if e["licence_class"] in ("noncommercial", "research_only"):
            assert e["conflict"] == "restricted", mid


# ---------------------------------------------------------------------------------------------- PowerShell / CI
def test_every_powershell_module_has_an_entry():
    found: dict[str, str] = {}
    for t in _tools_json()["tools"]:
        for spec in (t.get("install") or {}).values():
            if isinstance(spec, dict) and spec.get("psmodule"):
                found.setdefault(spec["psmodule"], "tools/tools.json")
    guides = (TOOLS / "tool-install-guides.json").read_text(encoding="utf-8")
    for name in re.findall(r"Install-Module -Name ([A-Za-z][\w.-]*)", guides):
        found.setdefault(name, "tools/tool-install-guides.json")
    imp = re.compile(r"Import-Module\s+([A-Za-z][\w.-]*)")
    for p in _walk(TOOLS, (".py", ".ps1", ".psm1")):
        if "tests" in p.relative_to(TOOLS).parts:
            continue
        for name in imp.findall(p.read_text(encoding="utf-8", errors="replace")):
            found.setdefault(name, str(p.relative_to(REPO)))
    have = {e["name"].split(" ")[0] for e in INV["powershell_modules"]}
    missing = {k: v for k, v in found.items() if k not in have}
    assert not missing, f"PowerShell modules without an inventory entry: {missing}"


def test_every_github_action_has_an_entry():
    have = _names("github_actions")
    found = set()
    wf = REPO / ".github" / "workflows"
    for p in list(wf.glob("*.yml")) + list(wf.glob("*.yaml")):
        found |= set(re.findall(r"uses:\s*([\w.-]+/[\w.-]+)", p.read_text(encoding="utf-8")))
    assert not sorted(found - have), f"GitHub Actions without an inventory entry: {sorted(found - have)}"


# ---------------------------------------------------------------------------------------------- vendored data
def test_licence_texts_and_vendored_licence_folders_are_listed():
    texts = {p.name for p in (REPO / "LICENSES").iterdir() if p.is_file()}
    assert texts == set(INV["licence_texts"]), "LICENSES/ changed: update licence_texts in the inventory"
    asset_paths = {e["path"] for e in INV["bundled_assets"]}
    for dirpath, dirnames, _ in os.walk(TOOLS):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        if Path(dirpath).name == "LICENSES":
            rel = Path(dirpath).relative_to(REPO).as_posix()
            assert rel in asset_paths, f"vendored licence folder {rel} has no bundled_assets entry"


def test_bundled_asset_paths_exist():
    for e in INV["bundled_assets"]:
        assert (REPO / e["path"]).exists(), e["path"]
