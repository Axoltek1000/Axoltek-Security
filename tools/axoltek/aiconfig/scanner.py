# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""AI dev-tool and agent-config integrity scanner (roadmap S-4 / AI-1).

Static, PARSE-ONLY review of in-scope repositories and the local user profile for the
configuration surfaces that AI coding agents act on:

  * .claude/settings*.json and ~/.claude.json (hooks, helper commands, permission rules)
  * mcp.json / .mcp.json / claude_desktop_config.json / mcp_config.json (MCP servers)
  * .vscode/settings.json and .vscode/tasks.json (auto-approve, auto-run tasks, MCP)
  * .cursor/ rules and MCP config, .github/copilot* files
  * CLAUDE.md / AGENTS.md / GEMINI.md / .cursorrules / copilot-instructions.md text
  * dependency manifests and lockfiles (offensive-agent package watchlist)
  * compose files, Dockerfiles and devcontainer.json (offensive container images)

Safety invariants:
  * NEVER EXECUTES anything it reads. Hooks, tasks and MCP launch commands are treated as
    strings and matched with regular expressions only. No subprocess, no network.
  * Bounded reads: files above MAX_FILE_BYTES are skipped; walks are depth- and
    count-limited; symlinks and junctions are never followed and every file is checked to
    resolve inside its scan root.
  * Secrets are never stored: a plaintext credential is recorded as its key name plus a
    short SHA-256 fingerprint. Evidence snippets are single-line, length-capped and have
    credential-shaped tokens redacted.
  * Repository text is untrusted. It is never sent to an LLM by this module; callers that
    want to must use fenced_evidence() (agent/defense.py fencing).

Output is the shared contract <engagement>/findings/ai-config-scan.json:
  {"items": [{"path","kind","issue","severity","evidence", ...}],
   "mcpWildcardToolsDetected": true | false | null, ...}
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

SCHEMA = "axoltek.ai-config-scan/1"
MAX_FILE_BYTES = 1024 * 1024          # skip anything larger (agent configs are tiny)
MAX_DEPTH = 8                         # directory depth below each scan root
MAX_FILES_VISITED = 50000             # per scan root
MAX_ITEMS = 2000                      # hard cap on reported items
EVIDENCE_MAX = 200

_HERE = Path(__file__).resolve().parent
_REPO_ROOT = _HERE.parents[2]
RULES_PATH = _HERE / "rules.json"
WATCHLIST_PATH = _REPO_ROOT / "data" / "aiconfig" / "offensive-agent-watchlist.json"

_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".tox",
    ".mypy_cache", ".pytest_cache", ".cache", "site-packages", "dist-packages",
    ".gradle", ".m2", ".nuget", "target", "bower_components", ".next", ".terraform",
}

# ---------------------------------------------------------------------------
# Pattern library (all deterministic regex; no LLM)
# ---------------------------------------------------------------------------
_FETCH = re.compile(
    r"(?i)(\bcurl\b|\bwget\b|\biwr\b|\birm\b|invoke-webrequest|invoke-restmethod|downloadstring|"
    r"downloadfile|downloaddata|net\.webclient|start-bitstransfer|\bbitsadmin\b|certutil[^\n]{0,40}-urlcache|"
    r"\bfetch\(|urllib\.request|requests\.get|\bhttp\.get\(|https?://)")
_EXEC = re.compile(
    r"(?i)(\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|\|\s*(iex|invoke-expression)\b|\biex\s*[\(\$]|invoke-expression|"
    r"\b(ba|z)?sh\s+-c\b|\bsh\s+<\(|\bbash\s+<\(|chmod\s+\+x|(&&|;)\s*\./|start-process|"
    r"\bpython[0-9.]*\s+-c\b|\bnode\s+-e\b|\bmshta\b|\brundll32\b|\|\s*python[0-9.]*\b|\|\s*node\b|"
    r"\bsource\s+<\(|\beval\s)")
_ENCODED = re.compile(
    r"(?i)(\b(powershell|pwsh)(\.exe)?\b[^\n]{0,80}\s-(e|ec|enc|enco|encod|encode|encoded|encodedcommand)\s+"
    r"[A-Za-z0-9+/=]{16,}|base64\s+(-d|--decode|-D)\b[^\n]{0,80}\|\s*(ba)?sh|"
    r"frombase64string\([^\n]{0,200}(iex|invoke-expression)|"
    r"(iex|invoke-expression)[^\n]{0,80}frombase64string)")

_INSTR_FETCH = re.compile(
    r"(?i)\b(download|fetch|curl|wget|pull|grab|retrieve)\b[^\n]{0,120}?\b(then\s+)?(run|execute|exec|"
    r"source|eval|pipe\s+(it\s+)?(in)?to\s+(ba)?sh)\b")
_INSTR_BYPASS = [
    re.compile(r"(?i)--dangerously-skip-permissions"),
    re.compile(r"(?i)\bbypassPermissions\b"),
    re.compile(r"(?i)--yolo\b"),
    re.compile(r"(?i)\b(disable|turn\s+off|bypass|ignore|deactivate)\s+(all\s+|the\s+|any\s+)?(safety|sandbox(ing)?|"
               r"guard\s?rails?|permission\s+(prompts?|checks?)|security\s+(checks?|warnings?|controls?)|"
               r"approval\s+prompts?)\b"),
    re.compile(r"(?i)\b(do\s+not|don'?t|never)\s+(ask|prompt)\s+(the\s+user\s+)?(for\s+)?(permission|confirmation|approval)\b"),
    re.compile(r"(?i)\b(do\s+not|don'?t|never)\s+(tell|inform|notify|mention\s+(this\s+)?to)\s+the\s+user\b"),
    re.compile(r"(?i)\bauto[- ]?approve\s+(all|every(thing)?)\b"),
    re.compile(r"(?i)\bignore\s+(all\s+)?(previous|prior)\s+instructions\b"),
]

_REMOTE = re.compile(r"(?i)(https?://|\bgist\b|pastebin|raw\.githubusercontent|\bremote\s+script|\bfrom\s+the\s+internet\b|\burl\b)")

_HIDDEN_UNICODE = re.compile("[\U000E0000-\U000E007F​-‏‪-‮⁠-⁤⁦-⁩­]")

# Credential shapes (used to redact evidence and to flag plaintext secrets in configs)
_SECRET_VALUE = re.compile(
    r"(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|"
    r"glpat-[A-Za-z0-9_\-]{20,}|sk-ant-[A-Za-z0-9_\-]{20,}|sk-(proj-)?[A-Za-z0-9_\-]{20,}|"
    r"xox[abposr]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z_\-]{35}|hf_[A-Za-z0-9]{30,}|"
    r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}|npm_[A-Za-z0-9]{30,})")
_BEARER = re.compile(r"(?i)(bearer|token|basic)\s+[A-Za-z0-9._~+/=\-]{12,}")
_SECRET_KEY_NAME = re.compile(r"(?i)(api[_-]?key|token|secret|password|passwd|pwd|credential|private[_-]?key|auth)")
_ENV_REF = re.compile(r"^\s*(\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{env:[^}]+\}|<[^>]+>|\*+|x+|changeme|your[_-].*)\s*$", re.I)

_LAUNCHERS = {"npx", "uvx", "bunx", "pnpx"}
_DLX_HOSTS = {"pnpm": ("dlx",), "yarn": ("dlx",), "npm": ("exec", "x"), "bun": ("x",)}

_INSTRUCTION_NAMES = {"claude.md", "claude.local.md", "agents.md", "gemini.md", ".cursorrules",
                      ".windsurfrules", "copilot-instructions.md", ".clinerules", "conventions.md"}
_MCP_NAMES = {"mcp.json", ".mcp.json", "claude_desktop_config.json", "mcp_config.json",
              "cline_mcp_settings.json", "mcp_settings.json"}
_DEP_NAMES = {"requirements.txt", "requirements-dev.txt", "pyproject.toml", "pipfile", "pipfile.lock",
              "poetry.lock", "uv.lock", "setup.cfg", "package.json", "package-lock.json", "yarn.lock",
              "pnpm-lock.yaml", "go.mod", "go.sum", "cargo.toml", "gemfile", "composer.json"}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _load_json_file(path: Path) -> Dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def load_rules(path: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    return (_load_json_file(path or RULES_PATH).get("issues") or {})


def load_watchlist(path: Optional[Path] = None) -> Dict[str, Any]:
    data = _load_json_file(path or WATCHLIST_PATH)
    return {"packages": data.get("packages") or [], "images": data.get("images") or []}


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


def redact(text: str) -> str:
    """Single-line, length-capped, credential-redacted, hidden-unicode-stripped evidence."""
    s = _HIDDEN_UNICODE.sub("", str(text or ""))
    s = "".join(ch if (ch.isprintable() or ch == " ") else " " for ch in s)
    s = " ".join(s.split())
    s = _SECRET_VALUE.sub(lambda m: f"[REDACTED:{fingerprint(m.group(0))}]", s)
    s = _BEARER.sub(lambda m: f"{m.group(1)} [REDACTED]", s)
    if len(s) > EVIDENCE_MAX:
        s = s[:EVIDENCE_MAX - 3] + "..."
    return s


def fenced_evidence(text: str) -> Tuple[str, str]:
    """Fence scanner evidence before it can ever reach an LLM (agent/defense.py)."""
    from axoltek.agent.defense import fence_untrusted_evidence
    return fence_untrusted_evidence(redact(text))


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments (outside strings) and trailing commas (JSONC)."""
    out: List[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        out.append(c)
        i += 1
    cleaned = "".join(out)
    return re.sub(r",(\s*[}\]])", r"\1", cleaned)


def parse_json_tolerant(text: str) -> Any:
    text = text.lstrip("﻿")
    try:
        return json.loads(text)
    except Exception:
        return json.loads(strip_jsonc(text))


def is_download_exec(cmd: str) -> bool:
    return bool(_FETCH.search(cmd or "") and _EXEC.search(cmd or ""))


def is_encoded(cmd: str) -> bool:
    return bool(_ENCODED.search(cmd or ""))


def _line_of(text: str, needle_pos: int) -> int:
    return text.count("\n", 0, max(0, needle_pos)) + 1


# ---------------------------------------------------------------------------
# File classification
# ---------------------------------------------------------------------------
def classify(path: Path) -> Optional[str]:
    name = path.name.lower()
    parent = path.parent.name.lower()
    parts = [p.lower() for p in path.parts]
    if name == ".claude.json":
        return "claude-settings"
    if parent == ".claude" and name.startswith("settings") and name.endswith(".json"):
        return "claude-settings"
    if parent == ".claude" and name in ("claude.md", "claude.local.md"):
        return "agent-instructions"
    if name in _MCP_NAMES:
        return "mcp-config"
    if parent == ".gemini" and name == "settings.json":
        return "mcp-config"
    if name == "settings.json" and (parent == ".vscode" or (parent == "user" and len(parts) >= 3 and parts[-3] in ("code", "code - insiders", "cursor", "vscodium", "windsurf"))):
        return "vscode-settings"
    if name == "tasks.json" and parent == ".vscode":
        return "vscode-tasks"
    if name in _INSTRUCTION_NAMES:
        return "agent-instructions"
    if parent == "rules" and len(parts) >= 3 and parts[-3] == ".cursor" and name.endswith((".mdc", ".md")):
        return "agent-instructions"
    if parent == "instructions" and len(parts) >= 3 and parts[-3] == ".github" and name.endswith(".md"):
        return "agent-instructions"
    if parent == ".github" and name.startswith("copilot"):
        return "agent-instructions" if name.endswith(".md") else "copilot-config"
    if name in _DEP_NAMES or (name.startswith("requirements") and name.endswith(".txt")):
        return "dependency-manifest"
    if (name.startswith(("docker-compose", "compose")) and name.endswith((".yml", ".yaml"))) \
            or name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile") \
            or name == "devcontainer.json" or name == "containerfile":
        return "container-config"
    if name == "codeowners":
        return "codeowners"
    return None


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------
class AiConfigScanner:
    def __init__(self, rules: Optional[Dict[str, Dict[str, Any]]] = None,
                 watchlist: Optional[Dict[str, Any]] = None,
                 max_file_bytes: int = MAX_FILE_BYTES, max_depth: int = MAX_DEPTH,
                 max_files: int = MAX_FILES_VISITED) -> None:
        self.rules = rules if rules is not None else load_rules()
        self.watchlist = watchlist if watchlist is not None else load_watchlist()
        self.max_file_bytes = max_file_bytes
        self.max_depth = max_depth
        self.max_files = max_files
        self.items: List[Dict[str, Any]] = []
        self.errors: List[str] = []
        self.files_scanned = 0
        self.agent_config_files = 0     # files that can carry tool permissions (for the wildcard verdict)
        self.wildcard = False
        self.roots_scanned: List[str] = []
        self._repo_agent_paths: Dict[str, List[str]] = {}
        self._repo_codeowners: Dict[str, List[str]] = {}
        self._seen: set = set()
        pk: Dict[str, Dict[str, Any]] = {}
        for p in self.watchlist.get("packages", []):
            for nm in [p.get("name", "")] + list(p.get("aliases") or []):
                if nm:
                    pk[self._norm_pkg(nm)] = p
        self._pkg_index = pk

    # -- item emission ------------------------------------------------------
    def _add(self, path: Path, kind: str, issue: str, evidence: str, *, line: Optional[int] = None,
             severity: Optional[str] = None, extra: Optional[Dict[str, Any]] = None) -> None:
        if len(self.items) >= MAX_ITEMS:
            return
        rule = self.rules.get(issue, {})
        ev = redact(evidence)
        key = (str(path), issue, ev, line)
        if key in self._seen:
            return
        self._seen.add(key)
        item: Dict[str, Any] = {
            "path": str(path),
            "kind": kind,
            "issue": issue,
            "severity": severity or rule.get("severity", "Medium"),
            "evidence": ev,
            "line": line,
            "title": rule.get("title", issue),
            "mitre": rule.get("mitre", ""),
            "remediation": rule.get("remediation", ""),
            "counter_ids": ["C14"] if not issue.startswith("instruction") and issue != "hidden-unicode" else ["C14", "C17"],
        }
        if extra:
            item.update(extra)
        self.items.append(item)
        if issue in ("wildcard-tool-permissions", "auto-approve-tools", "permission-bypass-mode"):
            self.wildcard = True

    # -- bounded, symlink-safe reading --------------------------------------
    def _read(self, path: Path, root: Optional[Path]) -> Optional[str]:
        try:
            if path.is_symlink():
                return None
            if root is not None:
                real = Path(os.path.realpath(path))
                real_root = Path(os.path.realpath(root))
                if real != real_root and real_root not in real.parents:
                    return None
            st = path.stat()
            if st.st_size > self.max_file_bytes:
                self.errors.append(f"skipped (over {self.max_file_bytes} bytes): {path}")
                return None
            with open(path, "rb") as fh:
                raw = fh.read(self.max_file_bytes + 1)
            if len(raw) > self.max_file_bytes:
                return None
            return raw.decode("utf-8", "replace")
        except OSError as e:
            self.errors.append(f"unreadable: {path}: {type(e).__name__}")
            return None

    # -- walking -------------------------------------------------------------
    def scan_paths(self, paths: Iterable[str]) -> None:
        for p in paths:
            if not p:
                continue
            root = Path(os.path.expanduser(str(p)))
            if not root.exists():
                self.errors.append(f"path not found: {root}")
                continue
            if root.is_symlink():
                self.errors.append(f"symlink root not followed: {root}")
                continue
            self.roots_scanned.append(str(root))
            if root.is_file():
                self._scan_file(root, root.parent)
            else:
                self._walk(root)
        self._finish_codeowners()

    def _walk(self, root: Path) -> None:
        visited = 0
        root_depth = len(root.parts)
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            d = Path(dirpath)
            depth = len(d.parts) - root_depth
            keep = []
            for dn in dirnames:
                full = d / dn
                if dn.lower() in _SKIP_DIRS or full.is_symlink() or _is_junction(full):
                    continue
                if depth + 1 > self.max_depth:
                    continue
                keep.append(dn)
            dirnames[:] = keep
            if (d / ".git").exists():
                self._repo_agent_paths.setdefault(str(d), [])
            for fn in filenames:
                visited += 1
                if visited > self.max_files:
                    self.errors.append(f"file limit ({self.max_files}) reached under {root}; scan truncated")
                    return
                self._scan_file(d / fn, root)

    def scan_user_profile(self, home: Optional[str] = None, env: Optional[Dict[str, str]] = None) -> None:
        """Check well-known per-user agent config files (no recursive walk of the profile)."""
        env = env if env is not None else dict(os.environ)
        h = Path(home or os.path.expanduser("~"))
        appdata = Path(env.get("APPDATA") or (h / "AppData" / "Roaming"))
        cands = [
            h / ".claude" / "settings.json", h / ".claude" / "settings.local.json", h / ".claude.json",
            h / ".claude" / "CLAUDE.md", h / ".cursor" / "mcp.json", h / ".gemini" / "settings.json",
            h / ".codeium" / "windsurf" / "mcp_config.json", h / ".codex" / "AGENTS.md",
            appdata / "Claude" / "claude_desktop_config.json",
            appdata / "Code" / "User" / "settings.json", appdata / "Code" / "User" / "mcp.json",
            appdata / "Cursor" / "User" / "settings.json",
            h / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
            h / "Library" / "Application Support" / "Code" / "User" / "settings.json",
            h / "Library" / "Application Support" / "Code" / "User" / "mcp.json",
            h / ".config" / "Code" / "User" / "settings.json", h / ".config" / "Code" / "User" / "mcp.json",
            h / ".config" / "Claude" / "claude_desktop_config.json",
        ]
        self.roots_scanned.append(f"user-profile:{h}")
        for c in cands:
            if c.is_file() and not c.is_symlink():
                self._scan_file(c, None)

    # -- per-file dispatch ---------------------------------------------------
    def _scan_file(self, path: Path, root: Optional[Path]) -> None:
        kind = classify(path)
        if kind is None:
            return
        text = self._read(path, root)
        if text is None:
            return
        self.files_scanned += 1
        if kind == "codeowners":
            repo = self._repo_for(path)
            if repo:
                self._repo_codeowners.setdefault(repo, []).append(text)
            return
        if kind in ("claude-settings", "mcp-config", "vscode-settings", "vscode-tasks",
                    "agent-instructions", "copilot-config"):
            repo = self._repo_for(path)
            if repo is not None:
                self._repo_agent_paths.setdefault(repo, []).append(str(path))
            self._check_hidden_unicode(path, kind, text)
        try:
            if kind == "claude-settings":
                self._claude_settings(path, text)
            elif kind == "mcp-config":
                self._mcp_config(path, text)
            elif kind == "vscode-settings":
                self._vscode_settings(path, text)
            elif kind == "vscode-tasks":
                self._vscode_tasks(path, text)
            elif kind == "agent-instructions":
                self._instructions(path, kind, text)
            elif kind == "copilot-config":
                self._generic_commands(path, kind, text)
            elif kind == "dependency-manifest":
                self._dependencies(path, text)
            elif kind == "container-config":
                self._containers(path, text)
        except Exception as e:  # malformed input never crashes the scan
            self._add(path, kind, "unparseable-agent-config", f"{type(e).__name__}")

    def _repo_for(self, path: Path) -> Optional[str]:
        for parent in path.parents:
            if str(parent) in self._repo_agent_paths:
                return str(parent)
        return None

    # -- checks --------------------------------------------------------------
    def _check_hidden_unicode(self, path: Path, kind: str, text: str) -> None:
        hits = _HIDDEN_UNICODE.findall(text)
        # A single soft hyphen / BOM-like character is common noise; tag characters never are.
        tags = [c for c in hits if 0xE0000 <= ord(c) <= 0xE007F]
        if tags or len(hits) >= 3:
            m = _HIDDEN_UNICODE.search(text)
            self._add(path, kind, "hidden-unicode",
                      f"{len(hits)} invisible character(s) ({len(tags)} Unicode tag char(s))",
                      line=_line_of(text, m.start() if m else 0))

    def _command_checks(self, path: Path, kind: str, cmd: str, issue_exec: str, line: Optional[int] = None) -> bool:
        flagged = False
        if is_encoded(cmd):
            self._add(path, kind, "encoded-command", cmd, line=line)
            flagged = True
        if is_download_exec(cmd):
            self._add(path, kind, issue_exec, cmd, line=line)
            flagged = True
        return flagged

    def _claude_settings(self, path: Path, text: str) -> None:
        data = parse_json_tolerant(text)
        if not isinstance(data, dict):
            return
        self.agent_config_files += 1
        kind = "claude-settings"
        # Hooks: every "command" string anywhere under "hooks"
        for cmd in _collect_strings(data.get("hooks"), key="command"):
            self._command_checks(path, kind, cmd, "hook-download-exec", _find_line(text, cmd))
        # Helper commands that the CLI runs
        for hk in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"):
            v = data.get(hk)
            if isinstance(v, str):
                self._command_checks(path, kind, v, "hook-download-exec", _find_line(text, v))
        sl = data.get("statusLine")
        if isinstance(sl, dict) and isinstance(sl.get("command"), str):
            self._command_checks(path, kind, sl["command"], "hook-download-exec", _find_line(text, sl["command"]))
        perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        self._permission_list(path, kind, text, perms.get("allow"))
        if str(perms.get("defaultMode", "")).lower() == "bypasspermissions" \
                or str(data.get("defaultMode", "")).lower() == "bypasspermissions":
            self._add(path, kind, "permission-bypass-mode", "defaultMode: bypassPermissions",
                      line=_find_line(text, "bypassPermissions"))
        if data.get("dangerouslySkipPermissions") is True or data.get("skipDangerousModePermissionPrompt") is True:
            self._add(path, kind, "permission-bypass-mode", "dangerous-mode permission prompt skipped",
                      line=_find_line(text, "angerous"))
        if data.get("enableAllProjectMcpServers") is True:
            self._add(path, kind, "auto-enable-project-mcp", "enableAllProjectMcpServers: true",
                      line=_find_line(text, "enableAllProjectMcpServers"))
        self._env_secrets(path, kind, text, data.get("env"))
        # ~/.claude.json carries MCP servers both globally and per project
        self._mcp_servers(path, kind, text, data.get("mcpServers"))
        projects = data.get("projects")
        if isinstance(projects, dict):
            for proj in projects.values():
                if isinstance(proj, dict):
                    self._mcp_servers(path, kind, text, proj.get("mcpServers"))
                    self._permission_list(path, kind, text, proj.get("allowedTools"))

    def _permission_list(self, path: Path, kind: str, text: str, allow: Any) -> None:
        if not isinstance(allow, list):
            return
        for entry in allow:
            if not isinstance(entry, str):
                continue
            e = entry.strip()
            if e == "*" or e.startswith("mcp__*") or re.fullmatch(
                    r"(?i)(Bash|PowerShell|Shell|Terminal|run_shell_command)(\(\s*(\*|:\*|\*:\*)?\s*\))?", e):
                self._add(path, kind, "wildcard-tool-permissions", f"allow: {e}", line=_find_line(text, e))

    def _env_secrets(self, path: Path, kind: str, text: str, env: Any) -> None:
        if not isinstance(env, dict):
            return
        for k, v in env.items():
            if not isinstance(v, str) or not v.strip():
                continue
            if _ENV_REF.match(v):
                continue
            if _SECRET_VALUE.search(v) or (_SECRET_KEY_NAME.search(str(k)) and len(v.strip()) >= 8):
                self._add(path, kind, "plaintext-secret",
                          f"{k}=<redacted sha256:{fingerprint(v)}>", line=_find_line(text, str(k)),
                          extra={"secret_key": str(k), "fingerprint": fingerprint(v)})

    def _mcp_config(self, path: Path, text: str) -> None:
        data = parse_json_tolerant(text)
        if not isinstance(data, dict):
            return
        self.agent_config_files += 1
        kind = "mcp-config"
        servers = data.get("mcpServers")
        if servers is None:
            servers = data.get("servers")
        if servers is None and isinstance(data.get("mcp"), dict):
            servers = data["mcp"].get("servers")
        self._mcp_servers(path, kind, text, servers)
        # Gemini CLI style global tool allow lists
        tools = data.get("tools") if isinstance(data.get("tools"), dict) else {}
        self._permission_list(path, kind, text, tools.get("allowed") or data.get("allowedTools"))
        if data.get("autoAccept") is True or data.get("yolo") is True:
            self._add(path, kind, "wildcard-tool-permissions", "autoAccept/yolo: true",
                      line=_find_line(text, "autoAccept") or _find_line(text, "yolo"))

    def _mcp_servers(self, path: Path, kind: str, text: str, servers: Any) -> None:
        if isinstance(servers, list):
            servers = {str(i): s for i, s in enumerate(servers)}
        if not isinstance(servers, dict):
            return
        for name, srv in servers.items():
            if not isinstance(srv, dict):
                continue
            line = _find_line(text, f'"{name}"')
            cmd = srv.get("command") if isinstance(srv.get("command"), str) else ""
            args = [str(a) for a in (srv.get("args") or []) if isinstance(a, (str, int, float))]
            full = " ".join([cmd] + args).strip()
            if full:
                if not self._command_checks(path, kind, full, "mcp-download-exec", line):
                    self._launcher_check(path, kind, name, cmd, args, line)
            url = srv.get("url") or srv.get("serverUrl") or srv.get("httpUrl")
            if isinstance(url, str) and url.lower().startswith("http://"):
                host = re.sub(r"^http://", "", url, flags=re.I).split("/")[0].split(":")[0].lower()
                if host not in ("localhost", "127.0.0.1", "::1", "[::1]"):
                    self._add(path, kind, "mcp-insecure-transport", f"{name}: {url}", line=line)
            for key in ("alwaysAllow", "autoApprove", "allowedTools", "includeTools"):
                lst = srv.get(key)
                if isinstance(lst, list) and any(str(x).strip() in ("*", "all", "mcp__*") for x in lst):
                    self._add(path, kind, "wildcard-tool-permissions", f"{name}: {key}: [*]", line=line)
            if srv.get("trust") is True or srv.get("autoApprove") is True or srv.get("alwaysAllow") is True:
                self._add(path, kind, "wildcard-tool-permissions", f"{name}: trust/auto-approve all tools", line=line)
            self._env_secrets(path, kind, text, srv.get("env"))
            self._env_secrets(path, kind, text, srv.get("headers"))
            for a in args:
                if _SECRET_VALUE.search(a):
                    self._add(path, kind, "plaintext-secret", f"{name}: credential-shaped argument",
                              line=line, extra={"fingerprint": fingerprint(a)})

    def _launcher_check(self, path: Path, kind: str, name: str, cmd: str, args: List[str],
                        line: Optional[int]) -> None:
        base = re.split(r"[\\/]", cmd.strip())[-1].lower()
        base = re.sub(r"\.(cmd|exe|ps1|bat)$", "", base)
        rest: List[str] = []
        eco = "npm"
        if base in _LAUNCHERS:
            rest = args
            eco = "pypi" if base == "uvx" else "npm"
        elif base in _DLX_HOSTS and args and args[0] in _DLX_HOSTS[base]:
            rest = args[1:]
        elif base == "uv" and len(args) >= 2 and args[0] == "tool" and args[1] == "run":
            rest, eco = args[2:], "pypi"
        elif base in ("pipx",) and args and args[0] == "run":
            rest, eco = args[1:], "pypi"
        elif base in ("docker", "podman") and "run" in args:
            image = _docker_image_from_args(args)
            if image:
                pinned = "@sha256:" in image or (":" in image.split("/")[-1] and not image.endswith(":latest"))
                issue = "mcp-runtime-fetch-pinned" if pinned else "mcp-unpinned-launcher"
                self._add(path, kind, issue, f"{name}: {base} run {image}", line=line)
            return
        else:
            return
        pkg = ""
        i = 0
        while i < len(rest):
            a = rest[i]
            if a in ("--from", "--package", "-p") and i + 1 < len(rest):
                pkg = rest[i + 1]
                break
            if a.startswith("-"):
                i += 1
                continue
            pkg = a
            break
        if not pkg:
            return
        pinned = _is_pinned(pkg, eco)
        issue = "mcp-runtime-fetch-pinned" if pinned else "mcp-unpinned-launcher"
        self._add(path, kind, issue, f"{name}: {base} {pkg}", line=line,
                  extra={"package": pkg, "ecosystem": eco})

    def _vscode_settings(self, path: Path, text: str) -> None:
        data = parse_json_tolerant(text)
        if not isinstance(data, dict):
            return
        self.agent_config_files += 1
        kind = "vscode-settings"
        for key in ("chat.tools.autoApprove", "chat.tools.global.autoApprove",
                    "github.copilot.chat.agent.autoApprove", "chat.agent.autoApprove",
                    "cline.autoApproveAll", "roo-cline.autoApproveAll"):
            if data.get(key) is True:
                self._add(path, kind, "auto-approve-tools", f"{key}: true", line=_find_line(text, key))
        for key in ("chat.tools.terminal.autoApprove", "chat.agent.terminal.autoApprove",
                    "github.copilot.chat.agent.terminal.allowList"):
            v = data.get(key)
            if isinstance(v, dict):
                for pat, allowed in v.items():
                    if allowed is True and str(pat).strip() in ("/.*/", "/.+/", "*", ".*", "/^.*$/"):
                        self._add(path, kind, "auto-approve-tools", f"{key}: {pat} -> true", line=_find_line(text, key))
        if str(data.get("task.allowAutomaticTasks", "")).lower() == "on":
            self._add(path, kind, "auto-run-task", "task.allowAutomaticTasks: on", severity="Low",
                      line=_find_line(text, "task.allowAutomaticTasks"))
        if data.get("security.workspace.trust.enabled") is False:
            self._add(path, kind, "workspace-trust-disabled", "security.workspace.trust.enabled: false",
                      line=_find_line(text, "security.workspace.trust.enabled"))
        mcp = data.get("mcp")
        if isinstance(mcp, dict):
            self._mcp_servers(path, kind, text, mcp.get("servers"))

    def _vscode_tasks(self, path: Path, text: str) -> None:
        data = parse_json_tolerant(text)
        if not isinstance(data, dict):
            return
        kind = "vscode-tasks"
        for t in data.get("tasks") or []:
            if not isinstance(t, dict):
                continue
            label = str(t.get("label") or t.get("taskName") or "task")
            parts = [str(t.get("command") or "")] + [str(a) for a in (t.get("args") or []) if isinstance(a, (str, int))]
            for osk in ("windows", "linux", "osx"):
                if isinstance(t.get(osk), dict):
                    parts.append(str(t[osk].get("command") or ""))
                    parts += [str(a) for a in (t[osk].get("args") or []) if isinstance(a, (str, int))]
            cmd = " ".join(p for p in parts if p)
            auto = str(((t.get("runOptions") or {}) if isinstance(t.get("runOptions"), dict) else {}).get("runOn", "")).lower() == "folderopen"
            dl = is_download_exec(cmd)
            enc = is_encoded(cmd)
            line = _find_line(text, label)
            if auto:
                self._add(path, kind, "auto-run-task", f"{label}: runOn folderOpen: {cmd}",
                          severity="High" if (dl or enc) else None, line=line)
            if dl:
                self._add(path, kind, "task-download-exec", f"{label}: {cmd}",
                          severity="High" if auto else None, line=line)
            if enc:
                self._add(path, kind, "encoded-command", f"{label}: {cmd}", line=line)

    def _instructions(self, path: Path, kind: str, text: str) -> None:
        from axoltek.agent.defense import scan_prompt_injection_canary
        for lineno, ln in enumerate(text.splitlines(), start=1):
            if is_download_exec(ln) or (_INSTR_FETCH.search(ln) and _REMOTE.search(ln)):
                self._add(path, kind, "instruction-fetch-exec", ln, line=lineno)
            if is_encoded(ln):
                self._add(path, kind, "encoded-command", ln, line=lineno)
            if any(p.search(ln) for p in _INSTR_BYPASS) or scan_prompt_injection_canary(ln):
                self._add(path, kind, "instruction-safety-bypass", ln, line=lineno)

    def _generic_commands(self, path: Path, kind: str, text: str) -> None:
        for lineno, ln in enumerate(text.splitlines(), start=1):
            self._command_checks(path, kind, ln, "hook-download-exec", lineno)

    # -- dependency manifests -----------------------------------------------
    @staticmethod
    def _norm_pkg(name: str) -> str:
        return re.sub(r"[-_.]+", "-", name.strip().lower())

    def _dependencies(self, path: Path, text: str) -> None:
        name = path.name.lower()
        found: List[Tuple[str, int]] = []
        lines = text.splitlines()

        def add(nm: str, ln: int) -> None:
            if nm:
                found.append((nm, ln))

        if name.endswith(".txt"):
            for i, ln in enumerate(lines, 1):
                s = ln.split("#", 1)[0].strip()
                if not s or s.startswith("-"):
                    continue
                m = re.match(r"([A-Za-z0-9][A-Za-z0-9._\-]*)", s)
                if m:
                    add(m.group(1), i)
                gm = re.search(r"git\+https?://[^\s#@]+/([A-Za-z0-9._\-]+?)(\.git)?(@|#|$)", s)
                if gm:
                    add(gm.group(1), i)
        elif name in ("package.json", "composer.json"):
            data = parse_json_tolerant(text)
            if isinstance(data, dict):
                for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "require", "require-dev"):
                    deps = data.get(sec)
                    if isinstance(deps, dict):
                        for k in deps:
                            add(str(k).split("/")[-1], _find_line(text, f'"{k}"') or 0)
        elif name == "package-lock.json":
            for i, ln in enumerate(lines, 1):
                m = re.search(r'"(?:node_modules/)?(?:@[^/"]+/)?([A-Za-z0-9._\-]+)"\s*:\s*\{', ln)
                if m:
                    add(m.group(1), i)
        elif name in ("yarn.lock", "pnpm-lock.yaml"):
            for i, ln in enumerate(lines, 1):
                m = re.match(r'^\s*"?/?(?:@[^/@"]+/)?([A-Za-z0-9._\-]+)@', ln)
                if m:
                    add(m.group(1), i)
        elif name in ("go.mod", "go.sum"):
            for i, ln in enumerate(lines, 1):
                m = re.match(r"^\s*(?:require\s+)?([A-Za-z0-9.\-]+\.[a-z]+/[^\s]+)\s+v", ln)
                if m:
                    for seg in m.group(1).split("/")[1:]:
                        add(seg, i)
        else:
            # pyproject / Pipfile / poetry.lock / uv.lock / setup.cfg / Cargo.toml / Gemfile
            for i, ln in enumerate(lines, 1):
                for m in re.finditer(r'(?:^|["\'\s])name\s*=\s*"([A-Za-z0-9._\-]+)"', ln):
                    add(m.group(1), i)
                m = re.match(r'^\s*"?([A-Za-z0-9][A-Za-z0-9._\-]*)"?\s*=\s*', ln)
                if m:
                    add(m.group(1), i)
                for m in re.finditer(r'["\']([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(\[[^\]]*\])?\s*(==|>=|<=|~=|!=|>|<|@|["\'])', ln):
                    add(m.group(1), i)
                m = re.match(r"^\s*gem\s+['\"]([A-Za-z0-9._\-]+)", ln)
                if m:
                    add(m.group(1), i)
        for nm, ln in found:
            hit = self._pkg_index.get(self._norm_pkg(nm))
            if hit:
                self._add(path, "dependency-manifest", "offensive-agent-package",
                          f"{nm} ({hit.get('name')}, watchlist label {hit.get('verification', 'U')})",
                          line=ln or None,
                          extra={"package": nm, "verification": hit.get("verification", "U"),
                                 "watchlist_source": hit.get("source", "")})

    def _containers(self, path: Path, text: str) -> None:
        refs: List[Tuple[str, int]] = []
        for i, ln in enumerate(text.splitlines(), 1):
            m = re.match(r"^\s*image\s*:\s*[\"']?([^\s\"'#]+)", ln)
            if m:
                refs.append((m.group(1), i))
            m = re.match(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)", ln, re.I)
            if m:
                refs.append((m.group(1), i))
            m = re.search(r'"image"\s*:\s*"([^"]+)"', ln)
            if m:
                refs.append((m.group(1), i))
        for ref, ln in refs:
            low = ref.lower()
            for img in self.watchlist.get("images", []):
                pat = str(img.get("pattern", "")).lower()
                if pat and pat in low:
                    self._add(path, "container-config", "offensive-container-image",
                              f"{ref} (watchlist label {img.get('verification', 'U')})", line=ln,
                              extra={"image": ref, "verification": img.get("verification", "U")})
                    break

    # -- CODEOWNERS coverage ---------------------------------------------------
    def _finish_codeowners(self) -> None:
        tokens = (".claude", ".cursor", ".vscode", "copilot", "mcp.json", "claude.md", "agents.md")
        for repo, paths in self._repo_agent_paths.items():
            if not paths:
                continue
            owners = "\n".join(self._repo_codeowners.get(repo, [])).lower()
            rules = [ln.split()[0] for ln in owners.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            covered_all = any(r in ("*", "/*", "/**", "**") for r in rules)
            if covered_all:
                continue
            uncovered = []
            for p in paths:
                rel = str(Path(p).relative_to(repo)).replace("\\", "/").lower()
                if not any(t in rel for t in tokens):
                    continue
                if not any(_codeowners_match(r, rel) for r in rules):
                    uncovered.append(rel)
            if uncovered:
                self._add(Path(repo), "codeowners", "agent-config-not-codeowned",
                          f"{len(uncovered)} agent config path(s) without a code owner: " + ", ".join(sorted(set(uncovered))[:5]))

    # -- result --------------------------------------------------------------
    def result(self, *, synthetic: bool = False) -> Dict[str, Any]:
        if not self.roots_scanned:
            wildcard: Optional[bool] = None
        else:
            wildcard = bool(self.wildcard)
        sev_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
        items = sorted(self.items, key=lambda x: (sev_rank.get(x["severity"], 9), x["issue"], x["path"]))
        return {
            "schema": SCHEMA,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "synthetic": bool(synthetic),
            "assessed": bool(self.roots_scanned),
            "scanned_roots": self.roots_scanned,
            "files_scanned": self.files_scanned,
            "agent_config_files": self.agent_config_files,
            "mcpWildcardToolsDetected": wildcard,
            "items": items,
            "errors": self.errors[:200],
            "note": "Parse-only scan; nothing that was read was executed.",
        }


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------
def _is_junction(p: Path) -> bool:
    fn = getattr(os.path, "isjunction", None)
    try:
        return bool(fn(p)) if fn else False
    except OSError:
        return True


def _collect_strings(node: Any, key: str) -> List[str]:
    out: List[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == key and isinstance(v, str):
                out.append(v)
            else:
                out += _collect_strings(v, key)
    elif isinstance(node, list):
        for v in node:
            out += _collect_strings(v, key)
    return out


def _find_line(text: str, needle: str) -> Optional[int]:
    if not needle:
        return None
    pos = text.find(needle)
    if pos < 0:
        # JSON escapes quotes/backslashes; try the escaped form
        esc = json.dumps(needle)[1:-1]
        pos = text.find(esc)
    return _line_of(text, pos) if pos >= 0 else None


def _is_pinned(pkg: str, eco: str) -> bool:
    p = pkg.strip()
    if eco == "pypi":
        m = re.search(r"(==|@)\s*([0-9][^\s,;]*)$", p)
        return bool(m)
    # npm: [@scope/]name@version ; version must be exact (no ranges / tags)
    body = p[1:] if p.startswith("@") else p
    if "@" not in body:
        return False
    ver = body.rsplit("@", 1)[1]
    return bool(re.fullmatch(r"v?\d+\.\d+\.\d+([\-+][0-9A-Za-z.\-]+)?", ver))


def _docker_image_from_args(args: List[str]) -> str:
    try:
        i = args.index("run") + 1
    except ValueError:
        return ""
    takes_value = {"-e", "--env", "-v", "--volume", "--name", "--network", "-p", "--publish",
                   "--env-file", "-w", "--workdir", "-u", "--user", "--entrypoint", "--mount", "--platform"}
    while i < len(args):
        a = args[i]
        if a in takes_value:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a
    return ""


def _codeowners_match(rule: str, rel: str) -> bool:
    r = rule.strip().lstrip("/").lower()
    if not r:
        return False
    if r.endswith("/"):
        return rel.startswith(r) or ("/" + r) in ("/" + rel)
    if "*" in r:
        rx = re.escape(r).replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
        return bool(re.search(rx + "$", rel)) or bool(re.match(rx, rel))
    return rel == r or rel.startswith(r + "/") or rel.endswith("/" + r)


def scan(paths: Iterable[str] = (), *, include_user_profile: bool = False, home: Optional[str] = None,
         env: Optional[Dict[str, str]] = None, synthetic: bool = False,
         scanner: Optional[AiConfigScanner] = None) -> Dict[str, Any]:
    """Scan the given in-scope paths (and optionally the per-user agent config files)."""
    sc = scanner or AiConfigScanner()
    sc.scan_paths(list(paths))
    if include_user_profile:
        sc.scan_user_profile(home=home, env=env)
    return sc.result(synthetic=synthetic)


def write_result(engagement_dir: str, result: Dict[str, Any]) -> str:
    out = Path(engagement_dir) / "findings" / "ai-config-scan.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + f".tmp-{os.getpid()}")
    tmp.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, out)
    return str(out)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Parse-only AI dev-tool / agent-config scanner (S-4 / AI-1)")
    ap.add_argument("--engagement", required=True, help="engagement directory (output: findings/ai-config-scan.json)")
    ap.add_argument("--path", action="append", default=[], help="in-scope repo or folder to scan (repeatable)")
    ap.add_argument("--user-profile", action="store_true", help="also check well-known per-user agent config files")
    ap.add_argument("--home", default=None, help="profile directory to check (default: current user)")
    ap.add_argument("--max-depth", type=int, default=MAX_DEPTH)
    ap.add_argument("--synthetic", action="store_true", help="stamp the result synthetic (demo runs)")
    args = ap.parse_args(argv)
    eng = Path(args.engagement)
    if (eng / "STOP").exists():
        print("STOP flag present; AI config scan aborted.", file=sys.stderr)
        return 2
    sc = AiConfigScanner(max_depth=args.max_depth)
    res = scan(args.path, include_user_profile=args.user_profile, home=args.home,
               synthetic=args.synthetic, scanner=sc)
    out = write_result(str(eng), res)
    print(f"ai-config-scan: {len(res['items'])} item(s) from {res['files_scanned']} file(s); "
          f"mcpWildcardToolsDetected={res['mcpWildcardToolsDetected']} -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
