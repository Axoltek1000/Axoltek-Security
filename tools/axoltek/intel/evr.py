# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Package-manager-aware version comparison (credentialed depth, design section 2.13).

The banner matcher in ``cpe_match.vcmp`` compares loose dotted versions. Credentialed
inventory needs the real ordering rules of each package manager, because distribution
backports live in the epoch and revision/release fields, and pre-releases use ``~``:

  * ``dpkg_cmp``     Debian / Ubuntu: ``[epoch:]upstream[-revision]``; ``~`` sorts before
                     everything (even the end of the string), letters sort before
                     non-letters, digit runs compare numerically.
  * ``rpm_vercmp``   one RPM version or release string (rpmvercmp, including ``~`` and the
                     ``^`` post-release marker of rpm >= 4.15).
  * ``rpm_evr_cmp``  ``[epoch:]version[-release]``; a missing epoch or ``(none)`` is 0. A
                     missing release sorts before any release (empty-string rule), which
                     keeps the order total.
  * ``apk_cmp``      Alpine: ``digits{.digits}[letter]{_suffix[N]}[~hash][-rN]`` with suffix
                     order ``_alpha < _beta < _pre < _rc < (none) < _cvs < _svn < _git <
                     _hg < _p``.
  * ``winbuild_cmp`` Windows builds such as ``10.0.22631.4460``: dotted integers, missing
                     trailing components count as 0.

Every comparator returns -1 / 0 / 1 and raises :class:`EvrParseError` (a ``ValueError``)
for input it cannot parse. :func:`compare` dispatches on an OSV ecosystem name or a package
format and never raises: it returns ``None`` for an unknown ecosystem or unparseable input,
so callers record "not evaluated" instead of guessing.

Pure stdlib, no I/O.
"""
from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Tuple

__all__ = [
    "EvrParseError",
    "dpkg_cmp",
    "rpm_vercmp",
    "rpm_evr_cmp",
    "apk_cmp",
    "winbuild_cmp",
    "comparator_for",
    "compare",
]

_MAX_LEN = 256


class EvrParseError(ValueError):
    """A version string could not be parsed under the requested ecosystem's rules."""


def _sign(n: int) -> int:
    return (n > 0) - (n < 0)


def _check_str(v: object, kind: str) -> str:
    if not isinstance(v, str):
        raise EvrParseError(f"{kind}: version must be a string, got {type(v).__name__}")
    s = v.strip()
    if not s:
        raise EvrParseError(f"{kind}: empty version")
    if len(s) > _MAX_LEN:
        raise EvrParseError(f"{kind}: version longer than {_MAX_LEN} characters")
    if any(c.isspace() for c in s) or not s.isascii() or not s.isprintable():
        raise EvrParseError(f"{kind}: whitespace or non-printable/non-ASCII character in {s!r}")
    return s


# --------------------------------------------------------------------------- dpkg

_DPKG_UPSTREAM_RE = re.compile(r"^[A-Za-z0-9.+~:-]+$")
_DPKG_REVISION_RE = re.compile(r"^[A-Za-z0-9.+~]+$")


def _parse_dpkg(v: object) -> Tuple[int, str, str]:
    s = _check_str(v, "dpkg")
    epoch = 0
    has_epoch = False
    if ":" in s:
        ep, s = s.split(":", 1)
        if not ep.isdigit():
            raise EvrParseError(f"dpkg: epoch {ep!r} is not a non-negative integer")
        epoch = int(ep)
        if epoch > 2**31 - 1:
            raise EvrParseError("dpkg: epoch too large")
        has_epoch = True
    if "-" in s:
        upstream, revision = s.rsplit("-", 1)
        if not revision:
            raise EvrParseError("dpkg: revision is empty")
        if not _DPKG_REVISION_RE.match(revision):
            raise EvrParseError(f"dpkg: invalid character in revision {revision!r}")
    else:
        upstream, revision = s, ""
    if not upstream:
        raise EvrParseError("dpkg: upstream version is empty")
    if not _DPKG_UPSTREAM_RE.match(upstream) or (":" in upstream and not has_epoch):
        raise EvrParseError(f"dpkg: invalid character in upstream version {upstream!r}")
    return epoch, upstream, revision


def _dpkg_order(c: str) -> int:
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    if c == "~":
        return -1
    return ord(c) + 256


def _dpkg_verrevcmp(a: str, b: str) -> int:
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        first_diff = 0
        while (i < la and not a[i].isdigit()) or (j < lb and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < la else 0
            bc = _dpkg_order(b[j]) if j < lb else 0
            if ac != bc:
                return _sign(ac - bc)
            i += 1
            j += 1
        while i < la and a[i] == "0":
            i += 1
        while j < lb and b[j] == "0":
            j += 1
        while i < la and j < lb and a[i].isdigit() and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < la and a[i].isdigit():
            return 1
        if j < lb and b[j].isdigit():
            return -1
        if first_diff:
            return _sign(first_diff)
    return 0


def dpkg_cmp(a: str, b: str) -> int:
    """Compare two Debian package versions (``dpkg --compare-versions`` semantics)."""
    ea, ua, ra = _parse_dpkg(a)
    eb, ub, rb = _parse_dpkg(b)
    if ea != eb:
        return _sign(ea - eb)
    rc = _dpkg_verrevcmp(ua, ub)
    if rc:
        return rc
    return _dpkg_verrevcmp(ra, rb)


# --------------------------------------------------------------------------- rpm

_RPM_FIELD_RE = re.compile(r"^[A-Za-z0-9._+~^]+$")


def _rpm_isalnum(c: str) -> bool:
    return c.isascii() and c.isalnum()


def _rpmvercmp(a: str, b: str) -> int:
    """rpmvercmp from librpm (rpmio/rpmvercmp.c), including ``~`` and ``^``."""
    if a == b:
        return 0
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        while i < la and not _rpm_isalnum(a[i]) and a[i] not in "~^":
            i += 1
        while j < lb and not _rpm_isalnum(b[j]) and b[j] not in "~^":
            j += 1
        ca = a[i] if i < la else ""
        cb = b[j] if j < lb else ""
        # Tilde: sorts before everything, including the end of the string.
        if ca == "~" or cb == "~":
            if ca != "~":
                return 1
            if cb != "~":
                return -1
            i += 1
            j += 1
            continue
        # Caret: sorts after the end of the string but before any other segment.
        if ca == "^" or cb == "^":
            if not ca:
                return -1
            if not cb:
                return 1
            if ca != "^":
                return 1
            if cb != "^":
                return -1
            i += 1
            j += 1
            continue
        if not (ca and cb):
            break
        si, sj = i, j
        if ca.isdigit():
            while i < la and a[i].isdigit():
                i += 1
            while j < lb and b[j].isdigit():
                j += 1
            isnum = True
        else:
            while i < la and a[i].isascii() and a[i].isalpha():
                i += 1
            while j < lb and b[j].isascii() and b[j].isalpha():
                j += 1
            isnum = False
        seg_a, seg_b = a[si:i], b[sj:j]
        if not seg_b:
            # Segment types differ: a numeric segment is newer than an alpha one.
            return 1 if isnum else -1
        if isnum:
            seg_a = seg_a.lstrip("0")
            seg_b = seg_b.lstrip("0")
            if len(seg_a) != len(seg_b):
                return 1 if len(seg_a) > len(seg_b) else -1
        if seg_a != seg_b:
            return 1 if seg_a > seg_b else -1
    ra = i < la
    rb = j < lb
    if not ra and not rb:
        return 0
    return 1 if ra else -1


def rpm_vercmp(a: str, b: str) -> int:
    """Compare one RPM version (or release) string with another (rpmvercmp)."""
    sa = _check_str(a, "rpm")
    sb = _check_str(b, "rpm")
    return _rpmvercmp(sa, sb)


def _parse_rpm_evr(v: object) -> Tuple[int, str, Optional[str]]:
    s = _check_str(v, "rpm")
    epoch = 0
    if ":" in s:
        ep, s = s.split(":", 1)
        if ep == "(none)" or ep == "":
            # rpm prints "(none)" for an absent %{EPOCH}; an empty epoch field means the same.
            epoch = 0
        elif ep.isdigit():
            epoch = int(ep)
        else:
            raise EvrParseError(f"rpm: epoch {ep!r} is not a non-negative integer or (none)")
    release: Optional[str] = None
    if "-" in s:
        s, release = s.rsplit("-", 1)
        if not release:
            raise EvrParseError("rpm: release is empty")
        if not _RPM_FIELD_RE.match(release):
            raise EvrParseError(f"rpm: invalid character in release {release!r}")
    if not s:
        raise EvrParseError("rpm: version is empty")
    if not _RPM_FIELD_RE.match(s):
        raise EvrParseError(f"rpm: invalid character in version {s!r}")
    return epoch, s, release


def rpm_evr_cmp(a: str, b: str) -> int:
    """Compare two ``[epoch:]version[-release]`` strings (epoch ``(none)`` == 0).

    A missing release sorts before any present release (rpmvercmp of the empty string),
    which keeps the ordering total and transitive.
    """
    ea, va, ra = _parse_rpm_evr(a)
    eb, vb, rb = _parse_rpm_evr(b)
    if ea != eb:
        return _sign(ea - eb)
    rc = _rpmvercmp(va, vb)
    if rc:
        return rc
    return _rpmvercmp(ra or "", rb or "")


# --------------------------------------------------------------------------- apk

_APK_SUFFIX_RANK: Dict[str, int] = {
    "alpha": 0, "beta": 1, "pre": 2, "rc": 3,
    # 4 = no suffix
    "cvs": 5, "svn": 6, "git": 7, "hg": 8, "p": 9,
}
_APK_NO_SUFFIX = 4
_APK_RE = re.compile(
    r"^(?P<nums>\d+(?:\.\d+)*)"
    r"(?P<letter>[a-z]?)"
    r"(?P<suffixes>(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)"
    r"(?:~[0-9a-f]+)?"
    r"(?:-r(?P<rev>\d+))?$"
)
_APK_SUFFIX_RE = re.compile(r"_(alpha|beta|pre|rc|cvs|svn|git|hg|p)(\d*)")


def _parse_apk(v: object) -> Tuple[List[str], str, List[Tuple[int, int]], int]:
    s = _check_str(v, "apk")
    m = _APK_RE.match(s)
    if not m:
        raise EvrParseError(f"apk: {s!r} is not a valid apk version")
    nums = m.group("nums").split(".")
    suffixes = [(_APK_SUFFIX_RANK[name], int(num or "0"))
                for name, num in _APK_SUFFIX_RE.findall(m.group("suffixes"))]
    rev = int(m.group("rev") or "0")
    return nums, m.group("letter"), suffixes, rev


def _apk_num_cmp(x: str, y: str, first: bool) -> int:
    # The first component is always an integer. Later components with a leading zero on
    # either side compare as decimal fractions (Gentoo/apk rule), otherwise as integers.
    if not first and (x.startswith("0") or y.startswith("0")):
        xs, ys = x.rstrip("0"), y.rstrip("0")
        if xs == ys:
            return 0
        return 1 if xs > ys else -1
    return _sign(int(x) - int(y))


def apk_cmp(a: str, b: str) -> int:
    """Compare two Alpine (apk) package versions."""
    na, la, sa, ra = _parse_apk(a)
    nb, lb, sb, rb = _parse_apk(b)
    for idx, (x, y) in enumerate(zip(na, nb)):
        rc = _apk_num_cmp(x, y, idx == 0)
        if rc:
            return rc
    if len(na) != len(nb):
        return 1 if len(na) > len(nb) else -1
    if la != lb:
        return 1 if la > lb else -1
    n = max(len(sa), len(sb))
    pad = (_APK_NO_SUFFIX, 0)
    for k in range(n):
        xa = sa[k] if k < len(sa) else pad
        xb = sb[k] if k < len(sb) else pad
        if xa != xb:
            return 1 if xa > xb else -1
    return _sign(ra - rb)


# --------------------------------------------------------------------------- Windows

_WINBUILD_RE = re.compile(r"^\d{1,10}(?:\.\d{1,10}){0,5}$")


def _parse_winbuild(v: object) -> Tuple[int, ...]:
    s = _check_str(v, "winbuild")
    if not _WINBUILD_RE.match(s):
        raise EvrParseError(f"winbuild: {s!r} is not a dotted numeric build")
    return tuple(int(p) for p in s.split("."))


def winbuild_cmp(a: str, b: str) -> int:
    """Compare dotted numeric Windows builds (``10.0.22631.4460``); missing parts are 0."""
    pa = _parse_winbuild(a)
    pb = _parse_winbuild(b)
    n = max(len(pa), len(pb))
    pa = pa + (0,) * (n - len(pa))
    pb = pb + (0,) * (n - len(pb))
    return (pa > pb) - (pa < pb)


# --------------------------------------------------------------------------- dispatch

# Keys are the lower-cased OSV ecosystem base name (text before the first ':') or a
# package-format name as used by the inventory "origin"/"pkg_format" fields.
_ECOSYSTEM_COMPARATORS: Dict[str, Callable[[str, str], int]] = {
    # dpkg family
    "dpkg": dpkg_cmp, "deb": dpkg_cmp, "debian": dpkg_cmp, "ubuntu": dpkg_cmp,
    # rpm family (OSV records RPM versions as [epoch:]version-release)
    "rpm": rpm_evr_cmp, "red hat": rpm_evr_cmp, "rocky linux": rpm_evr_cmp,
    "almalinux": rpm_evr_cmp, "suse": rpm_evr_cmp, "opensuse": rpm_evr_cmp,
    "openeuler": rpm_evr_cmp, "mageia": rpm_evr_cmp, "photon os": rpm_evr_cmp,
    "azure linux": rpm_evr_cmp, "fedora": rpm_evr_cmp, "centos": rpm_evr_cmp,
    "oracle linux": rpm_evr_cmp, "amazon linux": rpm_evr_cmp,
    # apk family
    "apk": apk_cmp, "alpine": apk_cmp, "wolfi": apk_cmp, "chainguard": apk_cmp,
    "minimos": apk_cmp, "alpaquita": apk_cmp, "bellsoft hardened containers": apk_cmp,
    # Windows builds (MSRC fixedBuild, registry build numbers)
    "windows": winbuild_cmp, "winbuild": winbuild_cmp, "msrc": winbuild_cmp,
    "msrc-build": winbuild_cmp,
}


def comparator_for(ecosystem: str) -> Optional[Callable[[str, str], int]]:
    """Return the comparator for an OSV ecosystem (``"Debian:12"``, ``"Ubuntu:22.04:LTS"``,
    ``"Alpine:v3.19"``, ``"Red Hat"``...) or a package format (``dpkg``/``rpm``/``apk``/
    ``windows``). ``None`` when the ecosystem is unknown."""
    if not isinstance(ecosystem, str):
        return None
    base = ecosystem.strip().split(":", 1)[0].strip().lower()
    if not base:
        return None
    return _ECOSYSTEM_COMPARATORS.get(base)


def compare(ecosystem: str, a: str, b: str) -> Optional[int]:
    """Compare ``a`` with ``b`` under ``ecosystem`` rules: -1 / 0 / 1, or ``None`` when the
    ecosystem is unknown or either version is unparseable. Never raises."""
    fn = comparator_for(ecosystem)
    if fn is None:
        return None
    try:
        return fn(a, b)
    except EvrParseError:
        return None
