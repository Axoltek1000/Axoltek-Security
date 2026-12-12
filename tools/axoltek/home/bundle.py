# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Licence / provenance filter for shipped and shared profile bundles.

Rules:
  * Flipper-IRDB is CC0-1.0 EXCEPT content committed before commit 2319685. A Flipper-IRDB file is
    shippable only when its provenance says cc0_verified=true, i.e. the commit that CREATED the
    file is 2319685 or a descendant of it (classify_flipper_irdb_file / git_file_is_cc0 decide that
    from the user's local clone). Anything else is left out of shipped bundles.
  * IRDB (probonopd) data ("irdb-local") is never shipped, exported or shared.
  * User-supplied import files ("user-import": Pronto, LIRC, or a Flipper .ir left at the default
    source) have an unknown origin and stay local: never shipped or shared (only codes captured on
    the device, "learned", count as the user's own codes).
  * GPL-3.0-only sources ("flipper-fw") are excluded by default from public builds under
    Apache-2.0 (DEFAULT_EXCLUDED_LICENCES).
  * MIT community climate files ("smartir") ship with the MIT notice, without naming the project.
  * Home Assistant infrared-protocols code tables ("ha-irp", MIT) ship with the MIT notice.
  * tuya-local ("tuya-local", MIT) descriptors ship with their MIT notice; source_decision() applies
    the same allowlist to pack sources.
  * Any OTHER source (unknown, missing, misspelt, or LGPL/GPL) is rejected: shipping is an allowlist,
    never a fall-through. Third-party sources must also carry their licence and, for git sources,
    the commit they were taken from (library sets built by libcatalog.py always do).
  * Every profile must still pass schema.validate_profile.
"""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from . import schema

FLIPPER_IRDB_CC0_FROM = "2319685"

# Public Apache-2.0 builds exclude GPL-3.0-only by default.
DEFAULT_EXCLUDED_LICENCES: Tuple[str, ...] = ("GPL-3.0-only",)

NOTICES = {
    "flipper-irdb": "Contains infrared code files from Flipper-IRDB released under CC0-1.0 "
                    "(files created at or after commit 2319685 only).",
    "smartir": "Contains infrared code data derived from MIT-licensed community code files "
               "(MIT licence text included with the bundle).",
    "ha-irp": "Contains infrared code tables derived from Home Assistant infrared-protocols, "
              "MIT licence, Copyright (c) 2026 Home Assistant Team. "
              "Source: https://github.com/home-assistant-libs/infrared-protocols.",
    "tuya-local": "Contains device descriptors derived from tuya-local, MIT licence, Copyright (c) the tuya-local "
                  "contributors. Source: https://github.com/make-all/tuya-local.",
}
_OPT_IN_NOTICES = {
    "flipper-fw": "Contains infrared code files from the Flipper Zero firmware, licensed GPL-3.0-only. "
                  "Source: https://github.com/flipperdevices/flipperzero-firmware (assets/resources/infrared).",
}

# Known source -> licence mapping (including opt-in local sources excluded from public builds by default).
SOURCE_LICENCES = {
    "learned": "owner",
    "builtin": "Apache-2.0",
    "host-gen": "Apache-2.0",
    "axoltek-climate": "Apache-2.0",
    "flipper-fw": "GPL-3.0-only",
    "flipper-irdb": "CC0-1.0",
    "smartir": "MIT",
    "ha-irp": "MIT",
    "tuya-local": "MIT",
}

# Sources allowed in public shipped or shared bundles by default (excludes DEFAULT_EXCLUDED_LICENCES).
SHIPPABLE_SOURCES = {
    k: v for k, v in SOURCE_LICENCES.items() if v not in DEFAULT_EXCLUDED_LICENCES
}
THIRD_PARTY_SOURCES = ("flipper-irdb", "smartir", "ha-irp", "tuya-local")
_ALL_THIRD_PARTY_SOURCES = THIRD_PARTY_SOURCES + ("flipper-fw",)


def source_decision(
    src: object,
    licence: object,
    commit: object = None,
    exclude_licences: Iterable[str] = DEFAULT_EXCLUDED_LICENCES,
) -> Tuple[bool, str]:
    """Allowlist rule on its own, for data that is not a profile (pack sources).
    Unknown, missing, excluded-licence or misspelt sources are rejected; a third-party source must
    declare its own licence and the git commit it was taken from."""
    excluded = set(exclude_licences or ())
    if not isinstance(src, str) or src not in SOURCE_LICENCES or src in ("learned",):
        return False, f"source '{src}' is not on the pack allowlist"
    expected = SOURCE_LICENCES[src]
    if expected in excluded or (isinstance(licence, str) and licence in excluded):
        return False, f"licence '{expected}' is excluded from public builds"
    if src in _ALL_THIRD_PARTY_SOURCES:
        if licence != expected:
            return False, f"licence '{licence}' does not match source '{src}'"
        c = str(commit or "")
        if not (7 <= len(c) <= 40 and all(ch in "0123456789abcdef" for ch in c)):
            return False, f"source '{src}' without a git commit"
    elif licence not in (None, "", expected):
        return False, f"licence '{licence}' does not match source '{src}'"
    return True, expected


def classify_flipper_irdb_file(history: Sequence[str], is_descendant: Callable[[str, str], bool]) -> str:
    """history = commits that touched the file, oldest first. "cc0" when the creating commit is
    2319685 or a descendant of it, else "pre_cc0" (content predating the CC0 relicence)."""
    if not history:
        return "unknown"
    created = history[0]
    if created.startswith(FLIPPER_IRDB_CC0_FROM) or is_descendant(created, FLIPPER_IRDB_CC0_FROM):
        return "cc0"
    return "pre_cc0"


def git_file_is_cc0(repo: Path, relpath: str) -> Optional[bool]:  # pragma: no cover - needs a clone
    """Uses the user's local Flipper-IRDB git clone (never fetched by Axoltek)."""
    try:
        log = subprocess.run(["git", "-C", str(repo), "log", "--format=%H", "--reverse", "--follow", "--", relpath],
                             capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
                             check=True).stdout.split()
    except (OSError, subprocess.SubprocessError):
        return None

    def desc(commit: str, base: str) -> bool:
        r = subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", base, commit],
                           capture_output=True, timeout=60)
        return r.returncode == 0

    verdict = classify_flipper_irdb_file(log, desc)
    return None if verdict == "unknown" else verdict == "cc0"


def _git(repo: Path, *args: str, timeout: int = 600) -> str:  # pragma: no cover - thin wrapper
    return subprocess.run(["git", "-C", str(repo), "-c", "core.fsmonitor=false", *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout, check=True).stdout


def classify_irdb_tree(head: Dict[str, str], pre_paths: Set[str], pre_blobs: Set[str], renames: Dict[str, str],
                       created: Callable[[str], str], is_descendant: Callable[[str, str], bool]) -> Dict[str, Dict]:
    """v2.9.8 R1: whole-clone CC0 verdicts (pure; classify_irdb_clone feeds it from git).

    head        path -> blob id of every file at HEAD
    pre_paths   every path touched by a commit that is NOT 2319685 or a descendant of it
    pre_blobs   every blob id that appeared in such a commit
    renames     new path -> old path for renames / copies in descendant commits
    created     path -> the commit that created it (git log --follow, oldest)
    A file is "cc0" only when it is a .ir file outside _Converted_/, its path and content never
    existed before the cutoff (also not via rename / copy), and its creating commit descends from
    2319685 (merge-base --is-ancestor). Everything else is "excluded" with the reason."""
    res: Dict[str, Dict] = {}
    for path, blob in head.items():
        if not path.endswith(".ir"):
            continue
        why = ""
        if path.startswith("_Converted_/"):
            why = "converted (inherits irdb / unknown licence)"
        elif path in pre_paths:
            why = "path existed before 2319685"
        elif blob in pre_blobs:
            why = "content existed before 2319685"
        else:
            src, hops = renames.get(path), 0
            while src and hops < 32:
                if src in pre_paths:
                    why = "renamed / copied from a pre-2319685 file"
                    break
                src, hops = renames.get(src), hops + 1
        commit = ""
        if not why:
            commit = created(path)
            if not commit or not (commit.startswith(FLIPPER_IRDB_CC0_FROM) or is_descendant(commit, FLIPPER_IRDB_CC0_FROM)):
                why = "created before 2319685"
        res[path] = {"blob": blob, "cc0": not why, "reason": why, "created": commit}
    return res


def classify_irdb_clone(repo: Path) -> Dict[str, Dict]:  # pragma: no cover - needs a full-history clone
    """Runs classify_irdb_tree on a local Flipper-IRDB clone (full history; blob-less is fine)."""
    cut = _git(repo, "rev-parse", FLIPPER_IRDB_CC0_FROM + "^{commit}").strip()
    desc = set(_git(repo, "rev-list", "--ancestry-path", cut + "..HEAD").split()) | {cut}
    pre = [c for c in _git(repo, "rev-list", "HEAD").split() if c not in desc]
    pre_paths: Set[str] = set()
    pre_blobs: Set[str] = set()
    for i in range(0, len(pre), 400):
        for ln in _git(repo, "show", "-m", "--no-renames", "--raw", "--no-abbrev", "--format=", *pre[i:i + 400]).splitlines():
            if ln.startswith(":") and "\t" in ln:
                meta, path = ln.split("\t", 1)
                pre_paths.add(path)
                pre_blobs.update(b for b in meta.split()[2:4] if set(b) != {"0"})
    renames: Dict[str, str] = {}
    for ln in _git(repo, "log", "-M", "-C", "--diff-filter=RC", "--raw", "--no-abbrev", "--format=", "--ancestry-path",
                   cut + "..HEAD").splitlines():
        f = ln.split("\t")
        if ln.startswith(":") and len(f) == 3:
            renames[f[2]] = f[1]
    head = {}
    for ln in _git(repo, "ls-tree", "-r", "--full-tree", "HEAD").splitlines():
        meta, path = ln.split("\t", 1)
        head[path] = meta.split()[2]

    def created(path: str) -> str:
        h = _git(repo, "log", "--follow", "--format=%H", "--reverse", "--", path).split()
        return h[0] if h else ""

    def desc_of(commit: str, base: str) -> bool:
        return subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", base, commit],
                              capture_output=True, timeout=60).returncode == 0

    return classify_irdb_tree(head, pre_paths, pre_blobs, renames, created, desc_of)


def ship_decision(
    profile: Dict,
    exclude_licences: Iterable[str] = DEFAULT_EXCLUDED_LICENCES,
) -> Tuple[bool, str]:
    excluded = set(exclude_licences or ())
    prov = profile.get("provenance") if isinstance(profile.get("provenance"), dict) else {}
    src = prov.get("source")
    errs = schema.validate_profile(profile)
    if errs:
        return False, "invalid profile: " + "; ".join(errs[:2])
    if src == "irdb-local":
        return False, "IRDB data: local use only, never shipped or shared"
    if src == "flipper-irdb" and prov.get("cc0_verified") is not True:
        return False, "Flipper-IRDB file not verified as created at/after commit 2319685 (pre-CC0 content)"
    if src == "user-import":
        return False, "user-supplied file of unknown origin: local use only, never shipped or shared"
    if src in ("learned", "builtin"):
        lic = "user's own codes" if src == "learned" else (prov.get("licence") or SOURCE_LICENCES["builtin"])
        if lic in excluded:
            return False, f"licence '{lic}' is excluded from public builds"
        return True, lic
    if src not in SOURCE_LICENCES:
        return False, f"source '{src}' is not on the ship allowlist: local use only"
    expected = SOURCE_LICENCES[src]
    if expected in excluded or prov.get("licence") in excluded:
        return False, f"licence '{expected}' is excluded from public builds: local use only"
    if src in _ALL_THIRD_PARTY_SOURCES and prov.get("licence") not in (None, expected):
        return False, f"licence '{prov.get('licence')}' does not match source '{src}'"
    if prov.get("licence") not in (None, "", expected):
        return False, f"licence '{prov.get('licence')}' does not match source '{src}'"
    return True, prov.get("licence") or expected


def notice_for_source(src: Optional[str], include_opt_in: bool = False) -> Optional[str]:
    if not src:
        return None
    if src in NOTICES:
        return NOTICES[src]
    if include_opt_in and src in _OPT_IN_NOTICES:
        return _OPT_IN_NOTICES[src]
    return None


def shipped_bundle(
    profiles: List[Dict],
    exclude_licences: Iterable[str] = DEFAULT_EXCLUDED_LICENCES,
) -> Dict:
    """{"profiles": [...included...], "excluded": [{id, reason}], "notices": [...], "provenance": rows}."""
    excluded_set = set(exclude_licences or ())
    inc, exc, notices = [], [], []
    for p in profiles:
        ok, why = ship_decision(p, exclude_licences=excluded_set)
        if ok:
            inc.append(p)
            n = notice_for_source((p.get("provenance") or {}).get("source"), include_opt_in=not excluded_set)
            if n and n not in notices:
                notices.append(n)
        else:
            exc.append({"id": p.get("id"), "reason": why})
    return {
        "profiles": inc,
        "excluded": exc,
        "notices": notices,
        "provenance": provenance_rows(profiles, exclude_licences=excluded_set),
    }


def provenance_rows(
    profiles: List[Dict],
    exclude_licences: Iterable[str] = DEFAULT_EXCLUDED_LICENCES,
) -> List[Dict]:
    rows = []
    for p in profiles:
        prov = p.get("provenance") if isinstance(p.get("provenance"), dict) else {}
        ok, why = ship_decision(p, exclude_licences=exclude_licences)
        rows.append({"id": p.get("id"), "name": p.get("name"), "source": prov.get("source"),
                     "licence": prov.get("licence"), "commit": prov.get("commit", ""),
                     "shipped": ok, "reason": why})
    return rows
