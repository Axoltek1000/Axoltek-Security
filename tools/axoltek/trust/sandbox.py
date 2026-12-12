# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Axoltek Trust Boundary: Sandbox Boundary & Control File Permissions.

Design notes:
  - Control files (scope.json, approvals.json, operator.pub) must be protected
    from untrusted modification by AI subagents or background worker processes.
  - Implements filesystem ACL / read-only attribute protection.
  - Inspects execution identity and warns if AI tasks run with administrative privileges.
"""

from __future__ import annotations

import os
import platform
import re
import stat
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from axoltek.trust.keys import load_public_key, verify_control_file

CONTROL_FILENAMES = (
    "scope.json",
    "approvals.json",
    "operator.pub",
    "retention.json"
)


def is_admin_or_root() -> bool:
    """Check if the current process is running with root or administrative privileges."""
    if platform.system() == "Windows":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    else:
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False


def set_readonly(path: Union[str, Path], readonly: bool = True) -> None:
    """Set or unset the filesystem read-only flag on a file."""
    p = Path(path)
    if not p.exists():
        return

    current_mode = p.stat().st_mode
    if readonly:
        # Remove write permissions for user, group, others
        new_mode = current_mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)
    else:
        # Restore user write permission
        new_mode = current_mode | stat.S_IWUSR

    try:
        os.chmod(p, new_mode)
    except Exception:
        pass


def protect_control_files(engagement_dir: Union[str, Path]) -> List[Path]:
    """Apply read-only protection to all control files in the engagement folder.

    Returns the list of protected files.
    """
    eng_dir = Path(engagement_dir)
    protected = []

    for name in CONTROL_FILENAMES:
        target = eng_dir / name
        if target.exists():
            set_readonly(target, readonly=True)
            protected.append(target)

        # Also protect corresponding .sig file if it exists
        sig = eng_dir / (name + ".sig")
        if sig.exists():
            set_readonly(sig, readonly=True)
            protected.append(sig)

    return protected


def unprotect_control_file(file_path: Union[str, Path]) -> None:
    """Temporarily lift read-only protection so the operator/guard can commit an approved change."""
    set_readonly(file_path, readonly=False)


def verify_control_boundary(
    engagement_dir: Union[str, Path],
    require_signatures: bool = False
) -> Tuple[bool, List[str]]:
    """Audit the control files in an engagement directory.

    Checks:
      1. Presence of required files (e.g. scope.json).
      2. If operator.pub exists, verifies signatures on scope.json and approvals.json.
      3. Verifies that control files are not writable if enforce_readonly is expected.

    Returns:
        (is_compliant: bool, violations: List[str])
    """
    eng_dir = Path(engagement_dir)
    violations = []

    scope_path = eng_dir / "scope.json"
    if not scope_path.exists():
        violations.append("Missing required control file: scope.json")

    pub_path = eng_dir / "operator.pub"
    public_key = None
    if pub_path.exists():
        try:
            public_key = load_public_key(pub_path)
        except Exception as exc:
            violations.append(f"Invalid operator.pub key: {exc}")
    elif require_signatures:
        violations.append("Operator public key (operator.pub) not found; required for signed boundary")

    # If public key exists, verify signature on scope.json and approvals.json
    if public_key:
        for fname in ("scope.json", "approvals.json"):
            target = eng_dir / fname
            if target.exists():
                sig_file = eng_dir / (fname + ".sig")
                if not sig_file.exists():
                    if require_signatures:
                        violations.append(f"Missing cryptographic signature for {fname}")
                else:
                    valid, err = verify_control_file(target, public_key)
                    if not valid:
                        violations.append(f"Cryptographic signature check failed for {fname}: {err}")

    return len(violations) == 0, violations



# ---------------------------------------------------------------------------
# AI-3 / requirement row 15: technical control-file protection.
# ADDITIVE ONLY - the helpers above keep their exact behaviour.
#
# Rule: an agent / AI code path may never create, edit, rename, delete, truncate,
# chmod or link scope.json, approvals.json or STOP (nor the other control files
# and their .sig companions). Only a human (operator UI / CLI) changes them.
#
# Three layers, from strongest-in-process to OS level:
#   1. ``guard_agent_write`` / ``safe_agent_write_text``: explicit path guard for
#      agent code that writes files.
#   2. ``agent_write_guard()``: a context manager backed by a process-wide
#      ``sys.addaudithook`` hook. While active (per thread / task, via
#      contextvars) any open-for-write, os.remove/rename/replace/truncate/chmod/
#      link/symlink or shutil.rmtree touching a protected control file raises
#      ``ControlFileWriteDenied``, even if the agent code forgot to call (1).
#   3. ``plan_control_file_acl`` / ``apply_control_file_acl``: OS read-only
#      attribute plus an optional deny-write ACE for a *dedicated agent account*
#      (Windows icacls) or chmod 0444 (+ optional chattr +i as root) on POSIX.
#      Honest limit: an agent running as the same OS user as the file owner can
#      always re-grant itself write access; real isolation needs the agent to run
#      as a separate low-privilege account. The planner says so in its notes.
# ---------------------------------------------------------------------------

import contextlib as _contextlib
import contextvars as _contextvars
import subprocess as _subprocess
import sys as _sys
import threading as _threading
from typing import Any, Callable, Iterator

#: Swarm state files (Wave 1 carry-over, docs/dev/SWARM-WAVE1-CONTRACT.md section 1). An agent code path
#: may not write them, but they are NOT read-only control files (CONTROL_FILENAMES): their own writers
#: change them, and only ``policy-usage.json`` may be written inside the guard, through the narrow
#: :func:`guarded_writer` exemption used by ``gate/policy_usage.PolicyUsageStore``.
#:   * ``policy-usage.json``   persistent Tier-2 policy counters (hash-chained, PolicyUsageStore only)
#:   * ``hitl-decisions.jsonl`` decisions a named person made in the GUI
#:   * ``t2-policy.json``      the operator-signed Tier-2 policy
#:   * ``PAUSE``               the GUI's pause request (axoltek.swarm.control)
#:   * ``ai-config.json``      Wave 2: the AI settings snapshot the GUI writes at run launch (swarm/ai_config.py)
#:   * ``presence.json``       Wave 2: the owner-presence heartbeat the GUI writes (swarm/control.mark_present)
#:   * ``hitl-queue.jsonl``    Wave 3: the approval queue (hash-chained; written only through
#:                             axoltek.swarm.hitl_queue, which has its own guarded-writer exemption)
#:   * ``cosign.json``         Wave 3: phone-link second approvals (GUI and alert service only)
#:   Wave 4 (docs/dev/SWARM-WAVE4-CONTRACT.md section 2):
#:   * ``routes.json`` / ``coverage.json`` / ``watcher.json``  predicted routes, coverage grid, watcher counts
#:                             (written inside the guard only through their own module's guarded-writer exemption)
#:   * ``watch.json`` / ``watch-state.json`` / ``watch.lock``  the watch child's heartbeat, cursors and lock
#:   * ``watch.stop``          the GUI's "stop watching" request (axoltek.swarm.watch.request_stop)
#:   * ``watch-task.json``     the GUI-registered scheduled task record (axoltek.swarm.schedule)
SWARM_STATE_FILENAMES = ("policy-usage.json", "hitl-decisions.jsonl", "t2-policy.json", "PAUSE",
                         "ai-config.json", "presence.json", "hitl-queue.jsonl", "cosign.json",
                         "routes.json", "coverage.json", "watch.json", "watch.stop", "watch-state.json",
                         "watch-task.json", "watcher.json", "watch.lock",
                         # Wave 5: execution results, response packages index, decoy proposals, replay
                         "exec-results.jsonl", "decoys.json", "replay.json", "response-index.json",
                         # Wave C (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 2.0): live mode, settings, connector
                         # registry and vault, approver devices, plan approvals, seals, live runs, blocks, watches,
                         # and the escalation timer state (lane SEAL deviation, contract 10.1)
                         "live-mode.json", "defence-settings.json", "connectors.json", "vault-key.json",
                         "connectors.vault.json", "approver-devices.json", "device-approvals.json",
                         "session-seal.json", "handshake.json", "live-runs.jsonl", "blocks.json", "watchlist.json",
                         "escalation.json",
                         # M3 Wave D/E (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 2.0): war room, AI settings,
                         # heartbeats, live detectors and the self-check result
                         "warroom-index.json", "thread.jsonl", "warroom-links.json", "warroom-ai.json",
                         "heartbeats.json", "detect-state.json", "findings.jsonl", "detect-settings.json",
                         "driver-blocklist.json", "selfcheck.json")
#: Wave C: every path under ``<eng>/swarm/<dir>/`` for these directories is protected (vault, live plans and
#: snapshots, incident seals), whatever the file name. M3: the live detectors' folder and the AI rewording cache.
SWARM_PROTECTED_SUBDIRS = ("vault", "live", "incidents", "detect", "warroom-ai-cache")
#: Files the OS-level helpers (read-only attribute / ACL) protect: the control files and STOP.
ACL_PROTECTED_FILENAMES = tuple(sorted(set(CONTROL_FILENAMES) | {"STOP"}))
#: Files an agent may never write. ``STOP`` is the kill-switch flag file.
AGENT_PROTECTED_FILENAMES = tuple(sorted(set(CONTROL_FILENAMES) | {"STOP"} | set(SWARM_STATE_FILENAMES)))
#: The only protected names a :func:`guarded_writer` exemption can ever cover.
GUARDED_WRITER_FILENAMES = ("policy-usage.json", "hitl-queue.jsonl", "routes.json", "coverage.json", "watcher.json",
                            "exec-results.jsonl", "decoys.json", "replay.json", "response-index.json",
                            # Wave C: the live executor's own hash chain, block list and watch list
                            "live-runs.jsonl", "blocks.json", "watchlist.json",
                            # M3 Wave D/E: the war room's thread and index (cards: pattern below) and the live
                            # detectors' own files, each folder-bound and only for its one module
                            "thread.jsonl", "warroom-index.json", "warroom-links.json", "detect-state.json",
                            "findings.jsonl", "detect-settings.json", "driver-blocklist.json")
#: Wave C: plan files ``<eng>/swarm/live/plans/LP-<8hex>.json`` may be exempted too (exact pattern, exact
#: folder), only for the live executor. Seals, vault, approvals and devices can never be exempted.
GUARDED_WRITER_PLAN_RE = re.compile(r"^lp-[0-9a-f]{8}\.json$")
#: M3 Wave D: war-room card files ``<eng>/swarm/incidents/<INC>/cards/WC-<8hex>[.v<n>].json``, only for the war room.
GUARDED_WRITER_CARD_RE = re.compile(r"^wc-[0-9a-f]{8}(\.v\d{1,4})?\.json$")
#: An incident folder name (lower-cased by the folder check).
_INCIDENT_DIR_RE = re.compile(r"^inc-\d{8}-[0-9a-f]{8}$")
#: Suffixes of companion files that are protected with their parent control file.
AGENT_PROTECTED_SUFFIXES = (".sig",)

_WRITE_FLAG_MASK = (
    getattr(os, "O_WRONLY", 1) | getattr(os, "O_RDWR", 2) | getattr(os, "O_CREAT", 0x40)
    | getattr(os, "O_TRUNC", 0x200) | getattr(os, "O_APPEND", 0x8)
)


class ControlFileWriteDenied(PermissionError):
    """Raised when an agent / AI code path tries to modify a protected control file."""


def _strip_windows_quirks(name: str) -> str:
    """Normalise names Windows treats as identical: trailing dots/spaces, ADS suffix."""
    # NTFS alternate data stream: "scope.json:evil" or "scope.json::$DATA"
    if ":" in name:
        name = name.split(":", 1)[0]
    return name.rstrip(" .")


def _protected_base_name(name: str) -> Optional[str]:
    n = _strip_windows_quirks(name).lower()
    for suffix in AGENT_PROTECTED_SUFFIXES:
        if n.endswith(suffix):
            n = n[: -len(suffix)]
            break
    for protected in AGENT_PROTECTED_FILENAMES:
        if n == protected.lower():
            return protected
    return None


def is_protected_control_path(
    path: Union[str, Path, bytes, int],
    engagement_dir: Optional[Union[str, Path]] = None,
) -> bool:
    """Return True if ``path`` names (or is a link to) a protected control file.

    Matching is case-insensitive, ignores Windows trailing dots/spaces and NTFS
    alternate-data-stream suffixes, follows symlinks, and - when
    ``engagement_dir`` is given - also catches hard links / aliases that resolve
    to the same file as an existing control file there. File descriptors (int)
    cannot be resolved and return False.
    """
    if isinstance(path, int):
        return False
    if isinstance(path, bytes):
        try:
            path = os.fsdecode(path)
        except Exception:
            return False
    try:
        p = Path(str(path))
    except Exception:
        return False
    if _protected_base_name(p.name) or _under_swarm_protected_dir(p):
        return True
    try:
        resolved = Path(os.path.realpath(str(p)))
        if _protected_base_name(resolved.name) or _under_swarm_protected_dir(resolved):
            return True
        if _under_user_trust_root(resolved) or _under_read_only_data_dir(resolved):
            return True
    except (OSError, ValueError):
        resolved = p
    if engagement_dir is not None:
        eng = Path(engagement_dir)
        try:
            if p.exists():
                for name in AGENT_PROTECTED_FILENAMES:
                    for cand in (eng / name, eng / (name + ".sig")):
                        if cand.exists() and os.path.samefile(str(p), str(cand)):
                            return True
        except (OSError, ValueError):
            pass
    return False


def _under_swarm_protected_dir(p: Path) -> bool:
    """True when a ``swarm`` path component is directly followed by one of :data:`SWARM_PROTECTED_SUBDIRS` (case and
    Windows trailing-dot quirks ignored), i.e. ``<eng>/swarm/vault/...``, ``<eng>/swarm/live/...`` or
    ``<eng>/swarm/incidents/...``."""
    try:
        parts = [_strip_windows_quirks(x).lower() for x in p.parts]
    except Exception:
        return False
    for i in range(len(parts) - 2):
        if parts[i] == "swarm" and parts[i + 1] in SWARM_PROTECTED_SUBDIRS:
            return True
    return False


#: M3 Wave D/E (contract 8.4): rule and template folders of the repository that code only READS (card templates,
#: asset classes, event schemas, detector rules). An agent write under them is refused like a control file.
READ_ONLY_DATA_DIRS = ("data/warroom", "data/detections/live")
_REPO_ROOT = Path(__file__).resolve().parents[3]


def _under_read_only_data_dir(resolved: Path) -> bool:
    try:
        r = os.path.normcase(str(resolved))
        for rel in READ_ONLY_DATA_DIRS:
            root = os.path.normcase(os.path.realpath(str(_REPO_ROOT / rel)))
            if r == root or r.startswith(root.rstrip("\\/") + os.sep):
                return True
    except Exception:
        return False
    return False


def _user_trust_roots() -> List[str]:
    """Wave 5: the owner's catalogue-trust folder and the OS-sandbox check folder (per user profile)."""
    home = Path.home() / ".axoltek"
    return [os.path.normcase(os.path.realpath(str(home / "catalogue-trust"))),
            os.path.normcase(os.path.realpath(str(home / "sandbox")))]


def _under_user_trust_root(resolved: Path) -> bool:
    try:
        r = os.path.normcase(str(resolved))
        for root in _user_trust_roots():
            if r == root or r.startswith(root.rstrip("\\/") + os.sep):
                return True
    except Exception:
        return False
    return False


def guard_agent_write(
    path: Union[str, Path],
    engagement_dir: Optional[Union[str, Path]] = None,
    actor: str = "agent",
) -> Path:
    """Raise :class:`ControlFileWriteDenied` if ``actor`` may not write ``path``.

    Returns the path unchanged when the write is allowed, so call sites can use
    ``open(guard_agent_write(p), "w")``.
    """
    if is_protected_control_path(path, engagement_dir) and not _is_exempt_path(path):
        raise ControlFileWriteDenied(
            f"{actor} may not create or modify protected control file '{Path(str(path)).name}'. "
            "scope.json, approvals.json, STOP and the other control files are human-only; "
            "propose the change and wait for the operator (requirement row 15)."
        )
    return Path(str(path))


def safe_agent_write_text(
    path: Union[str, Path],
    text: str,
    engagement_dir: Optional[Union[str, Path]] = None,
    encoding: str = "utf-8",
    actor: str = "agent",
) -> Path:
    """Write ``text`` to ``path`` after :func:`guard_agent_write` allows it."""
    p = guard_agent_write(path, engagement_dir, actor=actor)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding=encoding, newline="\n") as fh:
        fh.write(text)
    return p


# --- Layer 2: audit-hook backed guard --------------------------------------

_GUARD_ACTIVE: "_contextvars.ContextVar[Optional[Dict[str, Any]]]" = _contextvars.ContextVar(
    "axoltek_agent_write_guard", default=None)
#: Exact (normalised, resolved) paths a :func:`guarded_writer` block may write inside the guard.
_EXEMPT_PATHS: "_contextvars.ContextVar[frozenset]" = _contextvars.ContextVar(
    "axoltek_guarded_writer_exempt", default=frozenset())


def _norm_real(path: Any) -> Optional[str]:
    try:
        p = os.fsdecode(path) if isinstance(path, bytes) else str(path)
        return os.path.normcase(os.path.realpath(p))
    except Exception:
        return None


def _is_exempt_path(path: Any) -> bool:
    allowed = _EXEMPT_PATHS.get()
    if not allowed or isinstance(path, int):
        return False
    key = _norm_real(path)
    return key is not None and key in allowed


#: The one module allowed to ask for each exemption (checked against the calling frame).
GUARDED_WRITER_CALLERS = {"policy-usage.json": frozenset({"axoltek.gate.policy_usage"}),
                          "hitl-queue.jsonl": frozenset({"axoltek.swarm.hitl_queue"}),
                          # Wave 4: each derived view file only through the one module that builds it
                          "routes.json": frozenset({"axoltek.swarm.pathfinder"}),
                          "coverage.json": frozenset({"axoltek.swarm.coverage"}),
                          "watcher.json": frozenset({"axoltek.swarm.watcher"}),
                          # Wave 5
                          "exec-results.jsonl": frozenset({"axoltek.swarm.exec_results"}),
                          "decoys.json": frozenset({"axoltek.swarm.decoy_keeper"}),
                          "replay.json": frozenset({"axoltek.swarm.replay"}),
                          "response-index.json": frozenset({"axoltek.swarm.responder"}),
                          # Wave C: the attended apply pass runs inside the swarm's guard; only the live
                          # executor records its runs, blocks, watches and (pattern below) plan files
                          "live-runs.jsonl": frozenset({"axoltek.swarm.live_executor"}),
                          "blocks.json": frozenset({"axoltek.swarm.live_executor"}),
                          "watchlist.json": frozenset({"axoltek.swarm.live_executor"}),
                          # M3 Wave D/E (contract 2.0)
                          "thread.jsonl": frozenset({"axoltek.swarm.warroom"}),
                          "warroom-index.json": frozenset({"axoltek.swarm.warroom"}),
                          "warroom-links.json": frozenset({"axoltek.swarm.warroom"}),
                          "detect-state.json": frozenset({"axoltek.detections.live.runner"}),
                          "findings.jsonl": frozenset({"axoltek.detections.live.runner"}),
                          "detect-settings.json": frozenset({"axoltek.detections.live.runner"}),
                          "driver-blocklist.json": frozenset({"axoltek.detections.live.runner"})}
#: Callers allowed for :data:`GUARDED_WRITER_PLAN_RE` names.
GUARDED_WRITER_PLAN_CALLERS = frozenset({"axoltek.swarm.live_executor"})
#: Callers allowed for :data:`GUARDED_WRITER_CARD_RE` names.
GUARDED_WRITER_CARD_CALLERS = frozenset({"axoltek.swarm.warroom"})
#: Folders (relative to the ``swarm`` folder, lower case) each Wave C name may live in; any other folder is refused.
#: ``"<inc>"`` stands for one incident folder (``INC-<date>-<8 hex>``).
_GUARDED_WRITER_DIRS = {"live-runs.jsonl": ("swarm",), "blocks.json": ("swarm", "live"),
                        "watchlist.json": ("swarm", "live"),
                        "thread.jsonl": ("swarm", "incidents", "<inc>"),
                        "warroom-index.json": ("swarm", "incidents"),
                        "warroom-links.json": ("swarm", "incidents", "<inc>"),
                        "detect-state.json": ("swarm", "detect"), "findings.jsonl": ("swarm", "detect"),
                        "detect-settings.json": ("swarm", "detect"), "driver-blocklist.json": ("swarm", "detect")}


def _guarded_name_ok(p: Path, name: str) -> bool:
    """True when ``name`` is an exemptable name in its one allowed folder (Wave C names are folder-bound)."""
    try:
        parts = [_strip_windows_quirks(x).lower() for x in Path(str(p)).parts]
    except Exception:
        return False
    if GUARDED_WRITER_PLAN_RE.fullmatch(name):
        return parts[-4:-1] == ["swarm", "live", "plans"]
    if GUARDED_WRITER_CARD_RE.fullmatch(name):
        return len(parts) >= 5 and parts[-5:-3] == ["swarm", "incidents"] and bool(_INCIDENT_DIR_RE.fullmatch(
            parts[-3])) and parts[-2] == "cards"
    want = _GUARDED_WRITER_DIRS.get(name)
    if want is not None:
        got = tuple(parts[-1 - len(want):-1])
        if len(got) != len(want):
            return False
        return all((w == "<inc>" and bool(_INCIDENT_DIR_RE.fullmatch(g))) or (w != "<inc>" and g == w)
                   for w, g in zip(want, got))
    return name in {n.lower() for n in GUARDED_WRITER_FILENAMES}
#: Inside a guarded_writer block only an atomic replace onto the exempted path is allowed (the
#: atomic_write_json pattern: write a temp file, then os.replace). Opening it for writing in place,
#: truncating, removing or chmod-ing it stay refused.
_EXEMPT_EVENTS = frozenset({"os.rename"})


def guarded_writer(path: Union[str, Path], writer: str):
    """Narrow exemption: inside this block (current thread / task only) exactly ``path`` may be
    REPLACED atomically even while :func:`agent_write_guard` is active.

    Only names in :data:`GUARDED_WRITER_FILENAMES` can be exempted (today: ``policy-usage.json``, used by
    ``gate/policy_usage.PolicyUsageStore``, which keeps its own hash chain and anchors), and only for the
    module listed in :data:`GUARDED_WRITER_CALLERS` (any other caller is refused: the ``writer`` string is
    just a label). Control files, ``STOP``, ``PAUSE``, ``t2-policy.json`` and ``hitl-decisions.jsonl`` can
    never be exempted: asking for one raises :class:`ControlFileWriteDenied`. Links that resolve to
    another protected file are refused too.
    """
    import sys as _sys
    try:
        caller = _sys._getframe(1).f_globals.get("__name__", "")
    except Exception:
        caller = ""
    p = Path(str(path))
    name = _strip_windows_quirks(p.name).lower()
    if GUARDED_WRITER_PLAN_RE.fullmatch(name):
        allowed_callers = GUARDED_WRITER_PLAN_CALLERS
    elif GUARDED_WRITER_CARD_RE.fullmatch(name):
        allowed_callers = GUARDED_WRITER_CARD_CALLERS
    else:
        allowed_callers = GUARDED_WRITER_CALLERS.get(name, frozenset())
    if caller not in allowed_callers:
        raise ControlFileWriteDenied(f"{writer} ({caller or 'unknown module'}) may not be exempted for '{p.name}'.")
    return _guarded_writer_block(path, writer)


@_contextlib.contextmanager
def _guarded_writer_block(path: Union[str, Path], writer: str) -> Iterator[None]:
    p = Path(str(path))
    name = _strip_windows_quirks(p.name).lower()
    if p.name.lower() != name or not _guarded_name_ok(p, name):
        raise ControlFileWriteDenied(f"{writer} cannot be exempted for '{p.name}'.")
    real = _norm_real(p)
    if real is None or os.path.basename(real).lower() != name or not _guarded_name_ok(Path(real), name):
        raise ControlFileWriteDenied(f"{writer} cannot be exempted for '{p.name}' (it resolves elsewhere).")
    token = _EXEMPT_PATHS.set(_EXEMPT_PATHS.get() | {real})
    try:
        yield
    finally:
        _EXEMPT_PATHS.reset(token)
_HOOK_LOCK = _threading.Lock()
_HOOK_INSTALLED = False
_REENTRY = _threading.local()


def _paths_for_event(event: str, args: Tuple[Any, ...]) -> List[Any]:
    if event == "open":
        path, mode, flags = (tuple(args) + (None, None, None))[:3]
        writing = False
        if isinstance(mode, str):
            writing = any(c in mode for c in "wax+")
        elif isinstance(flags, int):
            writing = bool(flags & _WRITE_FLAG_MASK)
        return [path] if writing else []
    if event in ("os.remove", "os.truncate", "os.chmod", "os.chflags", "os.lchflags",
                 "os.lchmod", "os.chown", "os.utime", "shutil.rmtree"):
        return [args[0]] if args else []
    if event in ("os.rename", "shutil.move"):
        # Moving a control file away is as bad as deleting it: check both ends.
        return list(args[:2])
    if event in ("shutil.copyfile", "shutil.copymode", "shutil.copystat", "shutil.copytree"):
        # Reading a control file is fine; only the destination is a write.
        return list(args[1:2])
    if event in ("os.link", "os.symlink"):
        return list(args[:2])
    if event == "os.rmdir":
        return [args[0]] if args else []
    return []


def _dir_holds_protected(path: Any) -> bool:
    try:
        p = Path(os.fsdecode(path) if isinstance(path, bytes) else str(path))
        if not p.is_dir():
            return False
        return any((p / n).exists() for n in AGENT_PROTECTED_FILENAMES) or (p / "swarm" / "PAUSE").exists()
    except Exception:
        return False


def _agent_audit_hook(event: str, args: Tuple[Any, ...]) -> None:
    state = _GUARD_ACTIVE.get()
    if state is None:
        return
    if getattr(_REENTRY, "busy", False):
        return
    _REENTRY.busy = True
    try:
        if state.get("deny_subprocess") and event in ("subprocess.Popen", "os.system", "os.exec",
                                                      "os.posix_spawn", "os.spawn", "os.startfile"):
            state["violations"].append({"event": event, "path": None})
            raise ControlFileWriteDenied(
                f"{state.get('actor', 'agent')} may not spawn processes inside agent_write_guard "
                f"(event {event}).")
        for target in _paths_for_event(event, args):
            if target is None:
                continue
            if event in _EXEMPT_EVENTS and _is_exempt_path(target):
                continue
            hit = is_protected_control_path(target, state.get("engagement_dir"))
            if not hit and event in ("shutil.rmtree", "os.rmdir", "shutil.move", "os.rename"):
                hit = _dir_holds_protected(target)
            if hit:
                state["violations"].append({"event": event, "path": str(target)})
                raise ControlFileWriteDenied(
                    f"{state.get('actor', 'agent')} blocked from '{event}' on protected control "
                    f"file '{target}' (requirement row 15: control files are human-only).")
    finally:
        _REENTRY.busy = False


def install_agent_write_hook() -> bool:
    """Install the process-wide audit hook once. Returns True when installed.

    Audit hooks cannot be removed; when no guard is active the hook returns
    immediately, so the cost outside ``agent_write_guard`` is negligible.
    """
    global _HOOK_INSTALLED
    with _HOOK_LOCK:
        if not _HOOK_INSTALLED:
            _sys.addaudithook(_agent_audit_hook)
            _HOOK_INSTALLED = True
    return _HOOK_INSTALLED


@_contextlib.contextmanager
def agent_write_guard(
    engagement_dir: Optional[Union[str, Path]] = None,
    actor: str = "agent",
    deny_subprocess: bool = False,
) -> Iterator[Dict[str, Any]]:
    """Run agent / AI code with control-file writes technically blocked.

    Usage::

        with agent_write_guard(engagement_dir, actor="ai-synthesis") as g:
            run_agent_step(...)
        g["violations"]  # list of blocked attempts (also raised as exceptions)

    The guard is scoped with ``contextvars``: it applies to the current thread /
    asyncio task and to threads that copy the context; other threads (e.g. the
    operator UI writing approvals.json) are unaffected.
    """
    install_agent_write_hook()
    state: Dict[str, Any] = {
        "engagement_dir": Path(engagement_dir) if engagement_dir is not None else None,
        "actor": actor,
        "deny_subprocess": bool(deny_subprocess),
        "violations": [],
    }
    token = _GUARD_ACTIVE.set(state)
    try:
        yield state
    finally:
        _GUARD_ACTIVE.reset(token)


def agent_write_guard_active() -> bool:
    """True when the current context runs inside :func:`agent_write_guard`."""
    return _GUARD_ACTIVE.get() is not None


# --- Layer 3: OS attribute / ACL helpers ------------------------------------

def protected_control_files(engagement_dir: Union[str, Path]) -> List[Path]:
    """Existing protected control files (and .sig companions) in ``engagement_dir``.

    Only the control files and STOP (:data:`ACL_PROTECTED_FILENAMES`): the swarm state files are written
    by their own writers and must never be made read-only.
    """
    eng = Path(engagement_dir)
    out: List[Path] = []
    for name in ACL_PROTECTED_FILENAMES:
        for cand in (eng / name, eng / (name + ".sig")):
            if cand.exists():
                out.append(cand)
    return out


def plan_control_file_acl(
    engagement_dir: Union[str, Path],
    agent_principal: Optional[str] = None,
    system: Optional[str] = None,
    use_immutable: bool = False,
) -> Dict[str, Any]:
    """Return the OS commands that would harden the control files (no execution).

    * Windows: ``attrib +R`` plus, when ``agent_principal`` (a dedicated agent
      account or SID) is given, ``icacls <file> /deny <principal>:(W,D,WDAC,WO)``.
    * POSIX: ``chmod 0444``; with ``use_immutable`` also ``chattr +i`` (Linux,
      root only) - documented as optional because it blocks the operator too until
      ``chattr -i``.
    """
    system = system or platform.system()
    files = protected_control_files(engagement_dir)
    commands: List[List[str]] = []
    notes: List[str] = []
    if system == "Windows":
        for f in files:
            commands.append(["attrib", "+R", str(f)])
            if agent_principal:
                commands.append(["icacls", str(f), "/deny", f"{agent_principal}:(W,D,WDAC,WO)"])
        if not agent_principal:
            notes.append("No agent_principal given: read-only attribute only. An agent running as "
                         "the operator's own account can clear it; run agents under a separate "
                         "low-privilege account and pass it as agent_principal.")
    else:
        for f in files:
            commands.append(["chmod", "0444", str(f)])
            if use_immutable:
                commands.append(["chattr", "+i", str(f)])
        if not use_immutable:
            notes.append("chmod 0444 only: the file owner can restore write access. Run agents as "
                         "a separate user, or use use_immutable=True (root, Linux) for chattr +i.")
    return {"system": system, "files": [str(f) for f in files], "commands": commands, "notes": notes}


def apply_control_file_acl(
    engagement_dir: Union[str, Path],
    agent_principal: Optional[str] = None,
    use_immutable: bool = False,
    dry_run: bool = True,
    runner: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Apply :func:`plan_control_file_acl`. ``dry_run`` defaults to True.

    ``runner`` is injectable (defaults to ``subprocess.run``) so tests never touch
    real ACLs. Refuses to run inside :func:`agent_write_guard`: hardening is an
    operator action, not an agent one.
    """
    if agent_write_guard_active():
        raise ControlFileWriteDenied("Control-file ACL changes are operator-only; refused inside agent_write_guard.")
    plan = plan_control_file_acl(engagement_dir, agent_principal=agent_principal, use_immutable=use_immutable)
    plan["dry_run"] = dry_run
    plan["results"] = []
    if dry_run:
        return plan
    # Always apply the portable read-only bit first (same as protect_control_files).
    protect_control_files(engagement_dir)
    run = runner or _subprocess.run
    for cmd in plan["commands"]:
        if cmd[0] in ("chmod", "attrib"):
            plan["results"].append({"cmd": cmd, "rc": 0, "via": "python"})
            continue
        try:
            proc = run(cmd, capture_output=True, text=True, errors="replace", check=False, shell=False)
            plan["results"].append({"cmd": cmd, "rc": getattr(proc, "returncode", None)})
        except (OSError, ValueError) as exc:
            plan["results"].append({"cmd": cmd, "rc": None, "error": str(exc)})
    return plan


def audit_control_file_protection(engagement_dir: Union[str, Path]) -> Dict[str, Any]:
    """Report which protected control files exist and whether they are write-protected."""
    eng = Path(engagement_dir)
    rows = []
    for name in ACL_PROTECTED_FILENAMES:
        target = eng / name
        if not target.exists():
            rows.append({"file": name, "exists": False, "readonly": None, "signed": None})
            continue
        mode = target.stat().st_mode
        readonly = not bool(mode & stat.S_IWUSR)
        rows.append({
            "file": name,
            "exists": True,
            "readonly": readonly,
            "signed": (eng / (name + ".sig")).exists(),
        })
    exposed = [r["file"] for r in rows if r["exists"] and not r["readonly"] and r["file"] != "STOP"]
    return {"files": rows, "writable_control_files": exposed, "compliant": not exposed}
