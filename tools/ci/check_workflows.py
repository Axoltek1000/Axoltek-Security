# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Workflow-safety check for .github/workflows/*.yml (standard library only, no YAML parser needed).

Run from the repository root:

    python tools/ci/check_workflows.py            # checks .github/workflows/*.yml / *.yaml
    python tools/ci/check_workflows.py FILE ...   # checks the named files

Rules (each failure prints ``path:line: [rule] message``; exit code 1 if any rule fails):

  top-permissions   The workflow has a top-level ``permissions:`` block, and it grants no ``write`` access
                    (``write-all`` included). Jobs that need more ask for it in their own ``permissions:``.
  job-permissions   A job's own ``permissions:`` grants ``write`` only for the scopes in ``JOB_WRITE_ALLOWED``
                    (``security-events``, for CodeQL), never ``write-all``.
  no-prt            No privileged trigger: ``pull_request_target``, ``workflow_run`` or ``issue_comment``. They
                    run with the base repository's token and secrets while handling contributor input (fork code,
                    fork artifacts or comment text).
  pinned-uses       Every ``uses:`` of a remote action or reusable workflow is pinned to a full 40-hex commit
                    SHA and carries a ``# vX.Y.Z`` comment naming the release. Local ``./`` actions are allowed;
                    ``docker://`` images must be pinned by ``@sha256:`` digest.
  checkout-creds    Every ``actions/checkout`` step sets ``persist-credentials: false``.
  script-injection  A ``${{ }}`` expression that reads contributor-controlled text (``github.event.*``,
                    ``github.head_ref``, ``github[...]``, ``toJSON(github)``) may appear ONLY as the value of an
                    ``env:`` entry, in an ``if:`` condition or in a ``concurrency`` ``group:``. Anywhere else (a
                    ``run:`` script, including its shell comments; an action's ``with:`` input such as
                    ``github-script``'s ``script:``; ...) GitHub pastes the text into code. Pass it through
                    ``env:`` and use ``"$VAR"`` instead.
  no-secrets        No ``secrets`` context other than ``secrets.GITHUB_TOKEN`` (``secrets.X``, ``secrets['X']``,
                    ``toJSON(secrets)``) and no ``secrets: inherit``: the checks must work the same for fork pull
                    requests, which receive no secrets.
  job-timeout       Every job (except a job that calls a reusable workflow) sets ``timeout-minutes``.
  unsupported-syntax  ``uses`` / ``run`` / ``permissions`` / ``secrets`` written as a quoted key or inside a
                    flow mapping (``{ uses: ... }``). The line-based rules above cannot see those forms, so they
                    are refused rather than silently skipped.

The checker reads the files line by line. It relies on the usual block-style layout of GitHub workflow files
(``key: value`` mappings and ``- `` list items, two-space or larger indents), which every workflow in this
repository uses. Flow-style YAML (``{...}`` / ``[...]`` spanning a step) is not supported for steps.
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Sequence

REPO = Path(__file__).resolve().parents[2]
WORKFLOW_DIR = REPO / ".github" / "workflows"

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
VERSION_COMMENT_RE = re.compile(r"#\s*v\d+(\.\d+){0,2}\b")
# One ${{ ... }} expression. Non-greedy up to the first "}}", so "format('{0}', github.event.x)" is still seen.
EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
UNTRUSTED_RE = re.compile(
    r"\bgithub\s*\.\s*(?:event\b|head_ref\b)"        # github.event.*, github.head_ref
    r"|\bgithub\s*\["                                # github['event'], github['head_ref']
    r"|\(\s*github\s*\)"                             # toJSON(github), fromJSON(github) ...
    r"|\bgithub\s*\.\s*\*"                           # github.* object filters
)
SECRET_USE_RE = re.compile(r"\bsecrets\b(?P<tail>\s*\.\s*[A-Za-z0-9_]+|\s*\[[^\]]*\]|)")
KEY_RE = re.compile(r"^(?P<indent>\s*)(?P<dash>-\s+)?(?P<key>[A-Za-z0-9_\-]+)\s*:(?P<rest>.*)$")
# Keys whose value may hold contributor text: not code, never pasted into a script.
SAFE_EXPR_KEYS = {"if", "group"}
JOB_WRITE_ALLOWED = {"security-events"}
PRIVILEGED_TRIGGERS_RE = re.compile(r"\b(pull_request_target|workflow_run|issue_comment)\b")
# Forms the line rules cannot see: quoted keys and flow mappings naming a sensitive key.
HIDDEN_KEY_RE = re.compile(
    r"""^\s*(?:-\s+)?["'](?:uses|run|permissions|secrets|on|jobs|steps|env)["']\s*:"""
    r"""|[{,]\s*["']?(?:uses|run|permissions|secrets)["']?\s*:"""
)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    message: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: [{self.rule}] {self.message}"


def _strip_comment(text: str) -> str:
    """Remove a trailing YAML comment (a ``#`` at the start or after whitespace, outside quotes)."""
    quote: Optional[str] = None
    for i, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "#" and (i == 0 or text[i - 1] in " \t"):
            return text[:i].rstrip()
    return text.rstrip()


def _indent(text: str) -> int:
    return len(text) - len(text.lstrip(" "))


def _is_blank_or_comment(text: str) -> bool:
    s = text.strip()
    return not s or s.startswith("#")


def _unquote(value: str) -> str:
    v = value.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    return v


def _key_column(m: "re.Match[str]") -> int:
    """Column where the key itself starts (after any ``- `` list marker)."""
    return len(m.group("indent")) + len(m.group("dash") or "")


def _block_end(lines: Sequence[str], start: int, parent_col: int) -> int:
    """Index one past the last line of the block that starts after ``start`` and is indented > parent_col."""
    j = start + 1
    while j < len(lines):
        if not _is_blank_or_comment(lines[j]) and _indent(lines[j]) <= parent_col:
            break
        j += 1
    return j


def _step_bounds(lines: Sequence[str], idx: int, key_col: int) -> tuple[int, int]:
    """Bounds [start, end) of the list item (step) that contains the key on line ``idx`` at ``key_col``."""
    start = idx
    while start >= 0:
        line = lines[start]
        if not _is_blank_or_comment(line):
            m = KEY_RE.match(line)
            if m and m.group("dash") and _key_column(m) == key_col:
                break  # the "- " line that opens this step
            if _indent(line) < key_col:
                start = -1  # left the step without finding its "- " line
                break
        start -= 1
    if start < 0:  # not a list item: use the key's own block
        return idx, _block_end(lines, idx, key_col)
    dash_col = _indent(lines[start])
    end = start + 1
    while end < len(lines):
        if not _is_blank_or_comment(lines[end]) and _indent(lines[end]) <= dash_col:
            break
        end += 1
    return start, end


def check_text(text: str, path: str = "<workflow>") -> List[Finding]:
    """Return every rule violation in one workflow file's text."""
    findings: List[Finding] = []
    lines = text.splitlines()

    def add(i: int, rule: str, msg: str) -> None:
        findings.append(Finding(path, i + 1, rule, msg))

    # --- top-level keys -------------------------------------------------------------------------------------
    top_perm_idx: Optional[int] = None
    jobs_idx: Optional[int] = None
    for i, raw in enumerate(lines):
        if _is_blank_or_comment(raw) or _indent(raw) != 0:
            continue
        m = KEY_RE.match(raw)
        if not m:
            continue
        if m.group("key") == "permissions":
            top_perm_idx = i
        elif m.group("key") == "jobs":
            jobs_idx = i

    if top_perm_idx is None:
        add(0, "top-permissions", "no top-level 'permissions:' block (add 'permissions: contents: read')")
    else:
        inline = _strip_comment(KEY_RE.match(lines[top_perm_idx]).group("rest")).strip()
        body = [inline] if inline else [
            _strip_comment(lines[k]) for k in range(top_perm_idx + 1, _block_end(lines, top_perm_idx, 0))
        ]
        for k, entry in enumerate(body):
            if re.search(r"\bwrite(-all)?\b", entry):
                add(top_perm_idx + (0 if inline else k + 1), "top-permissions",
                    f"top-level permissions grant write access ({entry.strip()}); move it to the job that needs it")

    # --- block scalars (run: |, script: >-, ...): their lines are text, never keys ---------------------------
    scalar_owner: dict[int, int] = {}
    i = 0
    while i < len(lines):
        if i not in scalar_owner and not _is_blank_or_comment(lines[i]):
            m = KEY_RE.match(_strip_comment(lines[i]))
            if m and m.group("rest").strip()[:1] in ("|", ">"):
                for k in range(i + 1, _block_end(lines, i, _key_column(m))):
                    scalar_owner[k] = i
        i += 1

    def _col(k: int) -> int:
        m = KEY_RE.match(_strip_comment(lines[k]))
        return _key_column(m) if m else _indent(lines[k])

    def _parent_key(k: int) -> Optional[int]:
        """Nearest earlier key line (outside block scalars) whose key column is left of line k's."""
        col = _col(k)
        for j in range(k - 1, -1, -1):
            if j in scalar_owner or _is_blank_or_comment(lines[j]):
                continue
            m = KEY_RE.match(_strip_comment(lines[j]))
            if m and _key_column(m) < col:
                return j
        return None

    def _key_of(k: Optional[int]) -> str:
        if k is None:
            return ""
        m = KEY_RE.match(_strip_comment(lines[k]))
        return m.group("key") if m else ""

    # --- line rules -----------------------------------------------------------------------------------------
    for i, raw in enumerate(lines):
        # Inside a block scalar GitHub substitutes ${{ }} everywhere, shell comments included: keep the raw text.
        code = raw if i in scalar_owner else _strip_comment(raw)
        if not code.strip():
            continue

        # Contributor-controlled expressions: allowed only as env values, if: conditions and concurrency groups.
        exprs = [e.group(1) for e in EXPR_RE.finditer(code)]
        if any(UNTRUSTED_RE.search(e) for e in exprs):
            owner = scalar_owner.get(i)
            if owner is None:
                owner = i if KEY_RE.match(code) else _parent_key(i)
            safe = _key_of(owner) in SAFE_EXPR_KEYS or (
                owner is not None and _key_of(_parent_key(owner)) == "env"
            )
            if not safe:
                add(i, "script-injection",
                    "contributor-controlled expression (github.event.* / github.head_ref / github[...]) outside an "
                    "env: value or if: condition; pass it via env: and use \"$VAR\"")

        for e in exprs:
            for sm in SECRET_USE_RE.finditer(e):
                if re.sub(r"\s", "", sm.group("tail")) != ".GITHUB_TOKEN":
                    add(i, "no-secrets",
                        f"secrets context is used ({sm.group(0).strip()}); checks must not depend on repository secrets")

        if i in scalar_owner:
            continue

        if HIDDEN_KEY_RE.search(code):
            add(i, "unsupported-syntax",
                "quoted key or flow mapping hides uses/run/permissions/secrets from the line checks; use block style")

        trig = PRIVILEGED_TRIGGERS_RE.search(code)
        if trig:
            add(i, "no-prt", f"{trig.group(1)} is not allowed (it runs with the base repository's token and secrets)")

        m = KEY_RE.match(code)
        if not m:
            continue
        key = m.group("key")
        if key == "secrets" and _unquote(_strip_comment(m.group("rest"))) == "inherit":
            add(i, "no-secrets", "'secrets: inherit' passes every repository secret to the called workflow")

        if key == "permissions" and _indent(raw) > 0:
            inline = _strip_comment(m.group("rest")).strip()
            body = [(i, inline)] if inline else [
                (k, _strip_comment(lines[k])) for k in range(i + 1, _block_end(lines, i, _key_column(m)))
            ]
            for k, entry in body:
                if re.search(r"\bwrite-all\b", entry):
                    add(k, "job-permissions", "job permissions 'write-all' are not allowed")
                    continue
                pm = re.match(r"^\s*([A-Za-z\-]+)\s*:\s*['\"]?write['\"]?\s*$", entry)
                if pm and pm.group(1) not in JOB_WRITE_ALLOWED:
                    add(k, "job-permissions",
                        f"job asks for '{pm.group(1)}: write'; only {sorted(JOB_WRITE_ALLOWED)} may be write")
                elif inline and re.search(r"\bwrite\b", entry) and not pm:
                    for fm in re.finditer(r"([A-Za-z\-]+)\s*:\s*write\b", entry):
                        if fm.group(1) not in JOB_WRITE_ALLOWED:
                            add(k, "job-permissions", f"job asks for '{fm.group(1)}: write'")

        rest = m.group("rest").strip()

        if key == "uses":
            ref = _unquote(rest)
            if ref.startswith("./"):
                pass
            elif ref.startswith("docker://"):
                if "@sha256:" not in ref:
                    add(i, "pinned-uses", f"docker image '{ref}' is not pinned by @sha256: digest")
            else:
                target, _, pin = ref.partition("@")
                if not SHA_RE.match(pin):
                    add(i, "pinned-uses", f"'{ref}' is not pinned to a full 40-hex commit SHA")
                elif not VERSION_COMMENT_RE.search(raw[len(code):]):
                    add(i, "pinned-uses", f"'{target}' pin has no '# vX.Y.Z' release comment")
                if target.lower() == "actions/checkout" or target.lower().startswith("actions/checkout/"):
                    s, e = _step_bounds(lines, i, _key_column(m))
                    ok = any(re.match(r"^\s*persist-credentials\s*:\s*['\"]?false['\"]?\s*$",
                                      _strip_comment(lines[k])) for k in range(s, e))
                    if not ok:
                        add(i, "checkout-creds", "actions/checkout step does not set 'persist-credentials: false'")

    # --- per-job rules --------------------------------------------------------------------------------------
    if jobs_idx is None:
        add(0, "job-timeout", "no 'jobs:' block found")
    else:
        jobs_end = _block_end(lines, jobs_idx, 0)
        job_col: Optional[int] = None
        job_starts: List[int] = []
        for k in range(jobs_idx + 1, jobs_end):
            if _is_blank_or_comment(lines[k]):
                continue
            if job_col is None:
                job_col = _indent(lines[k])
            if _indent(lines[k]) == job_col and KEY_RE.match(lines[k]):
                job_starts.append(k)
        for n, js in enumerate(job_starts):
            je = job_starts[n + 1] if n + 1 < len(job_starts) else jobs_end
            child_col: Optional[int] = None
            has_timeout = calls_workflow = False
            for k in range(js + 1, je):
                if _is_blank_or_comment(lines[k]):
                    continue
                if child_col is None:
                    child_col = _indent(lines[k])
                if _indent(lines[k]) != child_col:
                    continue
                cm = KEY_RE.match(_strip_comment(lines[k]))
                if cm and not cm.group("dash"):
                    has_timeout |= cm.group("key") == "timeout-minutes"
                    calls_workflow |= cm.group("key") == "uses"
            if not has_timeout and not calls_workflow:
                name = KEY_RE.match(lines[js]).group("key")
                add(js, "job-timeout", f"job '{name}' has no 'timeout-minutes'")

    return findings


def workflow_files(root: Path = WORKFLOW_DIR) -> List[Path]:
    return sorted([*root.glob("*.yml"), *root.glob("*.yaml")])


def check_files(paths: Iterable[Path]) -> List[Finding]:
    out: List[Finding] = []
    for p in paths:
        try:
            rel = p.resolve().relative_to(REPO).as_posix()
        except ValueError:
            rel = str(p)
        out.extend(check_text(p.read_text(encoding="utf-8"), rel))
    return out


def main(argv: Sequence[str]) -> int:
    paths = [Path(a) for a in argv] if argv else workflow_files()
    if not paths:
        print("check_workflows: no workflow files found", file=sys.stderr)
        return 1
    findings = check_files(paths)
    for f in findings:
        print(f)
    print(f"check_workflows: {len(paths)} file(s), {len(findings)} problem(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
