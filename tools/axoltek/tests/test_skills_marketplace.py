# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Validator for the Claude Code skills marketplace shipped in this repo.

Layout checked:
  .claude-plugin/marketplace.json            marketplace 'axoltek', one entry per plugin
  plugins/<p>/.claude-plugin/plugin.json     plugin manifest
  plugins/<p>/skills/<s>/SKILL.md            YAML frontmatter (name, description) + SPDX comments
  plugins/security-router/skills/using-the-security-playbook/SKILL.md  routing table

Ramp mode: every problem found is a (check, item) pair. ``skills_known_issues.json`` lists the
pairs that fail today so the suite stays green. The test fails on any NEW pair, and also fails
when a listed pair no longer occurs, so the known-issues list can only shrink.
"""
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
TOOLS = REPO / "tools"
MARKETPLACE = REPO / ".claude-plugin" / "marketplace.json"
PLUGINS_DIR = REPO / "plugins"
KNOWN_ISSUES_FILE = Path(__file__).with_name("skills_known_issues.json")
ROUTER_SKILL = PLUGINS_DIR / "security-router" / "skills" / "using-the-security-playbook" / "SKILL.md"

LICENSE = "Apache-2.0"
ALLOWED_FRONTMATTER_KEYS = {"name", "description"}
NAME_RE = re.compile(r"^[a-z0-9-]{1,64}$")
MAX_DESCRIPTION = 1024
# REUSE-IgnoreStart
SPDX_LINES = (
    "<!-- SPDX-License-Identifier: Apache-2.0 -->",
    "<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->",
)
# REUSE-IgnoreEnd
# Credential-collection anti-patterns: a skill must never tell the agent to take a password on
# the command line or ask the human to paste one into the chat.
CREDENTIAL_PATTERNS = {
    "--password": re.compile(r"--password\b"),
    "-Password": re.compile(r"(?<![\w-])-Password\b"),
    "sshpass": re.compile(r"\bsshpass\b"),
    "paste your password": re.compile(r"paste your password", re.IGNORECASE),
}
PY_MODULE_RE = re.compile(r"\bpython3?(?:\.exe)?\s+-m\s+(axoltek(?:\.[A-Za-z_]\w*)*)")
MD_LINK_RE = re.compile(r"\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
FENCE_RE = re.compile(r"^(```|~~~).*?^\1", re.MULTILINE | re.DOTALL)
ROUTER_ROW_RE = re.compile(r"^\|.*\|\s*`([a-z0-9-]+)`\s*\|\s*$")


# --------------------------------------------------------------------------- helpers

def _parse_frontmatter(text):
    """Return (keys->value dict, body) for a SKILL.md, or (None, text) if there is none.

    Minimal YAML subset (PyYAML is not a dependency): top-level ``key: value`` lines, with
    indented continuation lines for block scalars (``>-``, ``>``, ``|``) folded with spaces.
    That is all the skill frontmatter uses; anything fancier would show up as a key problem.
    """
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, text
    try:
        end = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
    except StopIteration:
        return None, text
    data, key = {}, None
    for raw in lines[1:end]:
        m = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", raw)
        if m:
            key, value = m.group(1), m.group(2).strip()
            if value in (">", ">-", "|", "|-"):
                value = ""
            elif len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            data[key] = value
        elif key is not None and raw.strip():
            data[key] = (data[key] + " " + raw.strip()).strip()
    return data, "\n".join(lines[end + 1:])


def _skills():
    """All SKILL.md files, discovered on disk across every plugin dir (not just listed ones)."""
    return sorted(PLUGINS_DIR.glob("*/skills/*/SKILL.md"))


def _rel(path):
    return path.relative_to(REPO).as_posix()


def _repo_version():
    return (REPO / "VERSION").read_text(encoding="utf-8").strip()


# --------------------------------------------------------------------------- checks

def _check_marketplace(issues):
    try:
        market = json.loads(MARKETPLACE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        issues.add(("marketplace-parse", f"{_rel(MARKETPLACE)}: {exc}"))
        return
    version = _repo_version()
    if market.get("name") != "axoltek":
        issues.add(("marketplace-name", str(market.get("name"))))
    if market.get("version") != version:
        issues.add(("version", "marketplace"))
    if market.get("license") != LICENSE:
        issues.add(("license", "marketplace"))

    listed = set()
    for entry in market.get("plugins", []):
        name = entry.get("name", "")
        listed.add(name)
        if entry.get("version") != version:
            issues.add(("version", f"marketplace-entry:{name}"))
        source = entry.get("source", "")
        src_dir = (REPO / source).resolve()
        if not (isinstance(source, str) and source.startswith("./") and src_dir.is_dir()):
            issues.add(("source-exists", name))
            continue
        manifest = src_dir / ".claude-plugin" / "plugin.json"
        try:
            plugin = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            issues.add(("plugin-json-parse", name))
            continue
        if plugin.get("name") != name:
            issues.add(("plugin-name", name))
        if plugin.get("version") != version:
            issues.add(("version", f"plugin.json:{name}"))
        if plugin.get("license") != LICENSE:
            issues.add(("license", f"plugin.json:{name}"))

    # A plugin directory that the marketplace never lists is unreachable for users.
    for d in sorted(p for p in PLUGINS_DIR.iterdir() if p.is_dir()):
        if d.name not in listed:
            issues.add(("plugin-unlisted", d.name))


def _check_skills(issues):
    names = {}
    for skill in _skills():
        sdir = skill.parent
        item = _rel(sdir)
        text = skill.read_text(encoding="utf-8")
        fm, body = _parse_frontmatter(text)
        if fm is None:
            issues.add(("frontmatter-missing", item))
            continue
        extra = set(fm) - ALLOWED_FRONTMATTER_KEYS
        if extra:
            issues.add(("frontmatter-keys", f"{item}: {','.join(sorted(extra))}"))
        name = fm.get("name", "")
        if name != sdir.name:
            issues.add(("name-matches-dir", item))
        if not NAME_RE.match(name):
            issues.add(("name-format", item))
        names.setdefault(name, []).append(item)
        desc = fm.get("description", "")
        if not desc:
            issues.add(("description-empty", item))
        elif len(desc) > MAX_DESCRIPTION:
            issues.add(("description-length", item))
        # SPDX comment lines must follow the frontmatter (before the first heading).
        head = [ln.strip() for ln in body.lstrip("\n").splitlines()[:len(SPDX_LINES)]]
        if head != list(SPDX_LINES):
            issues.add(("spdx-header", item))
        _check_skill_content(issues, skill, text)
        _check_skill_i18n(issues, sdir)
    for name, where in names.items():
        if len(where) > 1:
            issues.add(("name-unique", name))


def _check_skill_content(issues, skill, text):
    item = _rel(skill.parent)
    for label, pattern in CREDENTIAL_PATTERNS.items():
        if pattern.search(text):
            issues.add(("credential-anti-pattern", f"{item}: {label}"))

    # 'python -m axoltek.X' must name a real module (tools/ is the import root).
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    for mod in sorted(set(PY_MODULE_RE.findall(text))):
        try:
            found = importlib.util.find_spec(mod) is not None
        except (ImportError, ValueError):
            found = False
        if not found:
            issues.add(("python-module", f"{item}: {mod}"))

    # Relative markdown links in the skill and any markdown it ships (e.g. templates/).
    for md in sorted(skill.parent.rglob("*.md")):
        prose = FENCE_RE.sub("", md.read_text(encoding="utf-8"))
        for target in MD_LINK_RE.findall(prose):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.IGNORECASE) or target.startswith("#"):
                continue  # URL scheme (https:, mailto:) or in-page anchor
            path = target.split("#", 1)[0]
            if path and not (md.parent / path).exists():
                issues.add(("relative-link", f"{_rel(md)}: {target}"))


def _check_skill_i18n(issues, sdir):
    """Future-proof: translated skill bodies live in skills/<s>/i18n/<lang>.md.

    SKILL.md itself is the English copy, so the folder holds one file per other supported
    GUI language (axoltek.i18n.LANGUAGES minus 'en', i.e. 9 files) and none may carry YAML
    frontmatter (only SKILL.md is loaded by Claude Code, so a second frontmatter is noise).
    """
    i18n = sdir / "i18n"
    if not i18n.is_dir():
        return
    from axoltek.i18n import LANGUAGES
    expected = {f"{code}.md" for code in LANGUAGES if code != "en"}
    present = {p.name for p in i18n.iterdir() if p.is_file()}
    item = _rel(sdir)
    if present != expected:
        issues.add(("i18n-files", item))
    for name in sorted(present & expected):
        if (i18n / name).read_text(encoding="utf-8").lstrip().startswith("---"):
            issues.add(("i18n-frontmatter", f"{item}/i18n/{name}"))


def _check_router(issues):
    """The router's table names every other skill exactly once, and only real skills."""
    rows = []
    for line in ROUTER_SKILL.read_text(encoding="utf-8").splitlines():
        m = ROUTER_ROW_RE.match(line.strip())
        if m:
            rows.append(m.group(1))
    # The router is the table's owner, so it does not route to itself.
    skills = {p.parent.name for p in _skills()} - {ROUTER_SKILL.parent.name}
    for name in sorted(set(rows)):
        if rows.count(name) > 1:
            issues.add(("router-duplicate", name))
        if name not in skills:
            issues.add(("router-unknown-skill", name))
    for name in sorted(skills - set(rows)):
        issues.add(("router-missing", name))


def collect_issues():
    issues = set()
    _check_marketplace(issues)
    _check_skills(issues)
    _check_router(issues)
    return issues


def _known_issues():
    data = json.loads(KNOWN_ISSUES_FILE.read_text(encoding="utf-8"))
    return {(entry["check"], entry["item"]) for entry in data["known_issues"]}


# --------------------------------------------------------------------------- tests

@pytest.fixture(scope="module")
def issues():
    return collect_issues()


def test_marketplace_parses_and_lists_plugins():
    market = json.loads(MARKETPLACE.read_text(encoding="utf-8"))
    assert market["name"] == "axoltek"
    assert market["plugins"], "marketplace lists no plugins"


def test_skill_inventory_is_discovered():
    # Count reported in -v/-s output for humans; the router covers everything but itself.
    skills = _skills()
    print(f"\nskills discovered: {len(skills)} across "
          f"{len({p.parents[2].name for p in skills})} plugins")
    assert ROUTER_SKILL in skills
    assert len(skills) > 1


def test_no_new_issues(issues):
    new = sorted(issues - _known_issues())
    assert not new, "new marketplace/skill issues (fix them, do not just list them):\n" + \
        "\n".join(f"  {c}: {i}" for c, i in new)


def test_known_issues_still_occur(issues):
    fixed = sorted(_known_issues() - issues)
    assert not fixed, (f"these known issues are fixed; delete them from {KNOWN_ISSUES_FILE.name}:\n"
                       + "\n".join(f"  {c}: {i}" for c, i in fixed))


def test_validator_catches_problems(tmp_path):
    """Self-test of the parsing helpers so a silently-broken validator cannot pass."""
    fm, body = _parse_frontmatter("---\nname: x\ndescription: >-\n  a\n  b\nextra: 1\n---\nbody\n")
    assert fm == {"name": "x", "description": "a b", "extra": "1"}
    assert body == "body"
    assert _parse_frontmatter("# no frontmatter")[0] is None
    assert CREDENTIAL_PATTERNS["-Password"].search("Connect -Password $p")
    assert not CREDENTIAL_PATTERNS["-Password"].search("Get-Password")
    assert PY_MODULE_RE.findall("run `python -m axoltek.gui` now") == ["axoltek.gui"]
    assert MD_LINK_RE.findall("see [t](templates/x.md#top) and [u](https://a)") == \
        ["templates/x.md#top", "https://a"]
