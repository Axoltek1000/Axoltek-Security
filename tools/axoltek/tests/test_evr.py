# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Tests for package-manager-aware version comparison (axoltek.intel.evr).

Vector tables cover dpkg, rpm (rpmvercmp + EVR), apk and Windows builds, followed by
property tests (reflexivity, antisymmetry, transitivity) over every pair/triple drawn
from the vectors and a seeded random sample. Pure computation: no I/O, no network.
"""
import functools
import itertools
import random
import unittest

from axoltek.intel import evr
from axoltek.intel.evr import (EvrParseError, apk_cmp, comparator_for, compare, dpkg_cmp,
                               rpm_evr_cmp, rpm_vercmp, winbuild_cmp)

# (a, b, expected cmp(a, b))
DPKG_VECTORS = [
    ("1.0", "1.0", 0),
    ("1.0~rc1", "1.0", -1),
    ("1.0~rc1", "1.0~rc2", -1),
    ("1.0~rc1-1", "1.0-1", -1),
    ("1:1.0", "2.0", 1),
    ("0:1.0", "1.0", 0),
    ("2:0.1", "1:9.9", 1),
    ("1.0-1", "1.0-1ubuntu1", -1),
    ("1.0+dfsg-1", "1.0-1", 1),
    ("2.30-0ubuntu2.1", "2.30-0ubuntu2.10", -1),
    ("2.30-0ubuntu2.9", "2.30-0ubuntu2.10", -1),
    ("9.2p1-2+deb12u3", "9.2p1-2", 1),
    ("9.2p1-2+deb12u3", "9.2p1-2+deb12u4", -1),
    ("9.2p1-2+deb12u3", "9.3p1-1", -1),
    ("9.2p1-2+deb12u3", "9.2p1-2+deb12u3", 0),
    ("1.0", "1.0-0", 0),                 # empty revision == "0"
    ("1.0", "1.0-1", -1),
    ("1.0", "1.00", 0),                  # leading zeros in digit runs
    ("1.0", "1.0.0", -1),                # "." after end sorts later
    ("1.0~~", "1.0~", -1),               # ~~ < ~
    ("1.0~", "1.0", -1),
    ("1.0~~a", "1.0~~", 1),
    ("1.0~~", "1.0~~a", -1),
    ("1.0a", "1.0", 1),
    ("1.0a", "1.0+", -1),                # letters sort before non-letters
    ("1.0a", "1.0.", -1),
    ("1.0Z", "1.0a", -1),                # ASCII order among letters
    ("1.0+", "1.0.", -1),                # '+' (43) < '.' (46) among non-letters
    ("2.6.32-5", "2.6.32-41", -1),
    ("1:2.3.4-1~bpo12+1", "1:2.3.4-1", -1),
    ("7.88.1-10+deb12u5", "7.88.1-10+deb12u12", -1),
    ("3.0.11-1~deb12u2", "3.0.11-1", -1),
    ("1.2.3-1:2", "1.2.3-1", None),      # colon in revision: invalid
]

DPKG_INVALID = ["", "   ", "1.0 1", "abc:1.0", ":1.0", "1.0-", "-1", "1.0_1", "1:1.0-a_b",
                "1.0:1", "1.0é", "\t", "1.0\n2"]

RPM_VERCMP_VECTORS = [
    ("1.0", "1.0", 0),
    ("1.0", "2.0", -1),
    ("2.0.1", "2.0", 1),
    ("2.0.1a", "2.0.1", 1),
    ("5.5p1", "5.5p2", -1),
    ("5.5p10", "5.5p1", 1),
    ("10xyz", "10.1xyz", -1),
    ("xyz10", "xyz10.1", -1),
    ("xyz.4", "8", -1),
    ("8", "xyz.4", 1),
    ("5.5p1", "5.6p1", -1),
    ("6.0.rc1", "6.0", 1),
    ("10b2", "10a1", 1),
    ("10a2", "10b2", -1),
    ("1.0aa", "1.0a", 1),
    ("10.0001", "10.1", 0),              # leading zeros
    ("10.0001", "10.0039", -1),
    ("4.999.9", "5.0", -1),
    ("20101121", "20101122", -1),
    ("2_0", "2_0", 0),
    ("2.0", "2_0", 0),
    ("1.0a", "1.0.1", -1),               # alpha segment older than numeric
    ("1.0~rc1", "1.0", -1),
    ("1.0~rc1", "1.0~rc2", -1),
    ("1.0~rc1~git123", "1.0~rc1", -1),
    ("1.0^", "1.0", 1),
    ("1.0^post", "1.0", 1),
    ("1.0^", "1.0.1", -1),
    ("1.0^git1", "1.0^git2", -1),
    ("1.0^git1", "1.01", -1),
    ("1.0^20160101", "1.0.1", -1),
    ("1.0^20160101^git1", "1.0^20160101", 1),
    ("1.0~rc1^git1", "1.0~rc1", 1),
    ("1.0^git1~pre", "1.0^git1", -1),
    ("1.0~rc1^git1", "1.0", -1),
    ("el9_4", "el9", 1),
    ("3.el9_4", "3.el9", 1),
    ("3.el9", "3.el9_4", -1),
    ("1.el9", "1.el8", 1),
]

RPM_EVR_VECTORS = [
    ("1.0-1", "1.0-1", 0),
    ("(none):1.0-1", "1.0-1", 0),
    ("(none):1.0-1", "0:1.0-1", 0),
    ("1:1.0-1", "2.0-1", 1),
    ("0:2.0-1", "1:1.0-1", -1),
    ("1.0-1.el9", "1.0-1.el9_4", -1),
    ("1.0-3.el9", "1.0-10.el9", -1),
    ("1.0", "1.0-1", -1),                # release absent sorts first
    ("1.0", "1.0", 0),
    ("1:3.0.7-27.el9", "1:3.0.7-28.el9", -1),
    ("1:3.0.7-28.el9", "3.0.7-99.el9", 1),
    ("2.9.13-6.el9_4", "2.9.13-6.el9", 1),
    ("1.0~rc1-1", "1.0-1", -1),
    ("1.0^git1-1", "1.0-1", 1),
    ("0.9-1", "0.10-1", -1),
    ("1.01-1", "1.1-1", 0),
]

RPM_INVALID = ["", "1:", "x:1.0-1", "1.0-", "1.0 2", "1.0-1-2", "1:2:3", "1.0-1%", "é1"]

APK_VECTORS = [
    ("1.2.3", "1.2.3", 0),
    ("1.2.3_rc1", "1.2.3", -1),
    ("1.2.3", "1.2.3_p1", -1),
    ("1.2.3_rc1", "1.2.3_p1", -1),
    ("1.2.3-r0", "1.2.3-r1", -1),
    ("1.2.3", "1.2.3-r0", 0),
    ("1.2.3-r10", "1.2.3-r9", 1),
    ("1.2.3a", "1.2.3", 1),
    ("1.2.3a", "1.2.3b", -1),
    ("1.2.3a", "1.2.4", -1),
    ("1.2.3_alpha", "1.2.3_beta", -1),
    ("1.2.3_beta", "1.2.3_pre", -1),
    ("1.2.3_pre", "1.2.3_rc", -1),
    ("1.2.3_rc", "1.2.3_rc0", 0),
    ("1.2.3_rc1", "1.2.3_rc2", -1),
    ("1.2.3_p1", "1.2.3_p2", -1),
    ("1.2.3_git20240101", "1.2.3", 1),
    ("1.2.3_cvs", "1.2.3_svn", -1),
    ("1.2.3_hg", "1.2.3_p", -1),
    ("1.2.3_rc1-r5", "1.2.3-r0", -1),
    ("1.2.3_p1-r0", "1.2.3-r9", 1),
    ("1.2", "1.2.3", -1),
    ("1.10", "1.9", 1),
    ("1.01", "1.1", -1),                 # leading zero: fractional compare
    ("1.010", "1.01", 0),
    ("3.0.13-r0", "3.1.4-r0", -1),
    ("1.36.1-r15", "1.36.1-r2", 1),
    ("2.4.58-r0", "2.4.58_rc1-r0", 1),
    ("1.2.3_p1_p1", "1.2.3_p1", 1),
    ("1.2.3_rc1_p1", "1.2.3_rc1", 1),
    ("1.2.3_rc1_rc1", "1.2.3_rc1", -1),
    ("1.2.3~abc123-r0", "1.2.3-r0", 0),
]

APK_INVALID = ["", "v1.2.3", "1.2.3_foo", "1.2.3-r", "1.2.3-rx", "1.2.3AB", "1..2", ".1",
               "1.2.3 ", "1.2.3-r1-r2"]

WINBUILD_VECTORS = [
    ("10.0.22631.4460", "10.0.22631.446", 1),
    ("10.0.22631.4460", "10.0.22631.4460", 0),
    ("10.0.22631", "10.0.22631.0", 0),
    ("10.0.19045.5131", "10.0.22631.1", -1),
    ("6.3.9600", "10.0", -1),
    ("10.0.26100.2314", "10.0.26100.2033", 1),
    ("10.0.17763.6532", "10.0.17763.6532", 0),
    ("10", "9.9.9.9", 1),
]

WINBUILD_INVALID = ["", "10.0.x", "10..0", ".10", "10.", "10.0.22631.4460a", "KB5044284",
                    "10.0.0.0.0.0.0"]


def _check_vectors(tc, fn, vectors):
    for a, b, want in vectors:
        if want is None:
            continue
        with tc.subTest(a=a, b=b):
            tc.assertEqual(fn(a, b), want, f"{fn.__name__}({a!r}, {b!r})")
            tc.assertEqual(fn(b, a), -want, f"{fn.__name__}({b!r}, {a!r})")


def _vector_strings(vectors):
    out = []
    for a, b, want in vectors:
        if want is None:
            continue
        for v in (a, b):
            if v not in out:
                out.append(v)
    return out


class DpkgTests(unittest.TestCase):
    def test_vectors(self):
        _check_vectors(self, dpkg_cmp, DPKG_VECTORS)

    def test_invalid_raises(self):
        for v in DPKG_INVALID + ["1.2.3-1:2"]:
            with self.subTest(v=v):
                with self.assertRaises(EvrParseError):
                    dpkg_cmp(v, "1.0")
                with self.assertRaises(EvrParseError):
                    dpkg_cmp("1.0", v)

    def test_non_string_raises(self):
        for v in (None, 1, 1.0, b"1.0"):
            with self.subTest(v=v), self.assertRaises(EvrParseError):
                dpkg_cmp(v, "1.0")

    def test_error_is_value_error(self):
        self.assertTrue(issubclass(EvrParseError, ValueError))

    def test_colon_allowed_in_upstream_with_epoch(self):
        self.assertEqual(dpkg_cmp("1:2.0:1-1", "1:2.0-1"), 1)

    def test_upstream_starting_with_letter_is_tolerated(self):
        # dpkg only warns about this; comparison must still work.
        self.assertEqual(dpkg_cmp("a1.0", "b1.0"), -1)

    def test_surrounding_whitespace_trimmed(self):
        self.assertEqual(dpkg_cmp(" 1.0-1 ", "1.0-1"), 0)


class RpmTests(unittest.TestCase):
    def test_vercmp_vectors(self):
        _check_vectors(self, rpm_vercmp, RPM_VERCMP_VECTORS)

    def test_evr_vectors(self):
        _check_vectors(self, rpm_evr_cmp, RPM_EVR_VECTORS)

    def test_evr_invalid_raises(self):
        for v in RPM_INVALID:
            with self.subTest(v=v):
                with self.assertRaises(EvrParseError):
                    rpm_evr_cmp(v, "1.0-1")
                with self.assertRaises(EvrParseError):
                    rpm_evr_cmp("1.0-1", v)

    def test_vercmp_invalid_raises(self):
        for v in ("", " ", "1 0", None, "é"):
            with self.subTest(v=v), self.assertRaises(EvrParseError):
                rpm_vercmp(v, "1.0")

    def test_epoch_dominates(self):
        self.assertEqual(rpm_evr_cmp("1:0.1-1", "0:99-99"), 1)
        self.assertEqual(rpm_evr_cmp("(none):99-99", "1:0.1-1"), -1)

    def test_identical_strings_short_circuit(self):
        self.assertEqual(rpm_vercmp("abc", "abc"), 0)


class ApkTests(unittest.TestCase):
    def test_vectors(self):
        _check_vectors(self, apk_cmp, APK_VECTORS)

    def test_invalid_raises(self):
        for v in APK_INVALID:
            with self.subTest(v=v):
                if v.strip() and v != v.strip():
                    # surrounding whitespace is trimmed, so "1.2.3 " parses
                    self.assertEqual(apk_cmp(v, "1.2.3"), 0)
                    continue
                with self.assertRaises(EvrParseError):
                    apk_cmp(v, "1.2.3")
                with self.assertRaises(EvrParseError):
                    apk_cmp("1.2.3", v)

    def test_suffix_ladder(self):
        ladder = ["1.0_alpha", "1.0_beta", "1.0_pre", "1.0_rc", "1.0", "1.0_cvs", "1.0_svn",
                  "1.0_git", "1.0_hg", "1.0_p"]
        for lo, hi in zip(ladder, ladder[1:]):
            with self.subTest(lo=lo, hi=hi):
                self.assertEqual(apk_cmp(lo, hi), -1)


class WinbuildTests(unittest.TestCase):
    def test_vectors(self):
        _check_vectors(self, winbuild_cmp, WINBUILD_VECTORS)

    def test_invalid_raises(self):
        for v in WINBUILD_INVALID:
            with self.subTest(v=v), self.assertRaises(EvrParseError):
                winbuild_cmp(v, "10.0")


class DispatchTests(unittest.TestCase):
    def test_comparator_for_osv_ecosystems(self):
        cases = {
            "Debian": dpkg_cmp, "Debian:12": dpkg_cmp, "Ubuntu:22.04:LTS": dpkg_cmp,
            "Ubuntu:Pro:20.04:LTS": dpkg_cmp, "debian:11": dpkg_cmp,
            "Red Hat": rpm_evr_cmp, "Red Hat:enterprise_linux:9::baseos": rpm_evr_cmp,
            "Rocky Linux:9": rpm_evr_cmp, "AlmaLinux:9": rpm_evr_cmp, "SUSE": rpm_evr_cmp,
            "openSUSE": rpm_evr_cmp, "Photon OS:5.0": rpm_evr_cmp, "Mageia:9": rpm_evr_cmp,
            "Alpine": apk_cmp, "Alpine:v3.19": apk_cmp, "Wolfi": apk_cmp,
            "Chainguard": apk_cmp,
            "dpkg": dpkg_cmp, "rpm": rpm_evr_cmp, "apk": apk_cmp,
            "windows": winbuild_cmp, "msrc-build": winbuild_cmp, " Windows ": winbuild_cmp,
        }
        for eco, fn in cases.items():
            with self.subTest(eco=eco):
                self.assertIs(comparator_for(eco), fn)

    def test_comparator_for_unknown(self):
        for eco in ("", ":", "PyPI", "npm", "Maven", "Go", "crates.io", "nope", None, 5):
            with self.subTest(eco=eco):
                self.assertIsNone(comparator_for(eco))

    def test_compare_dispatch(self):
        self.assertEqual(compare("Debian:12", "1.0~rc1", "1.0"), -1)
        self.assertEqual(compare("Ubuntu:22.04:LTS", "2.30-0ubuntu2.10", "2.30-0ubuntu2.1"), 1)
        self.assertEqual(compare("Red Hat", "(none):1.0-1.el9_4", "1.0-1.el9"), 1)
        self.assertEqual(compare("Alpine:v3.19", "1.2.3-r1", "1.2.3-r1"), 0)
        self.assertEqual(compare("windows", "10.0.22631.4460", "10.0.22631.446"), 1)

    def test_compare_never_raises(self):
        self.assertIsNone(compare("Debian:12", "", "1.0"))
        self.assertIsNone(compare("Debian:12", None, "1.0"))
        self.assertIsNone(compare("Red Hat", "x:1.0", "1.0"))
        self.assertIsNone(compare("Alpine", "v1.0", "1.0"))
        self.assertIsNone(compare("windows", "10.0.x", "10.0"))
        self.assertIsNone(compare("PyPI", "1.0", "2.0"))
        self.assertIsNone(compare(None, "1.0", "2.0"))

    def test_public_api(self):
        for name in ("EvrParseError", "dpkg_cmp", "rpm_vercmp", "rpm_evr_cmp", "apk_cmp",
                     "winbuild_cmp", "comparator_for", "compare"):
            self.assertIn(name, evr.__all__)


class PropertyTests(unittest.TestCase):
    """Reflexivity, antisymmetry and transitivity over the vector strings."""

    SETS = [
        (dpkg_cmp, _vector_strings(DPKG_VECTORS) + ["1.0~~a", "1.0-0.1", "0.9", "1:0.1"]),
        (rpm_vercmp, _vector_strings(RPM_VERCMP_VECTORS)),
        (rpm_evr_cmp, _vector_strings(RPM_EVR_VECTORS) + ["2:0.1", "1.0^-1", "1.0~-1"]),
        (apk_cmp, _vector_strings(APK_VECTORS) + ["1.02", "1.002", "1.2.03", "1.2.3_p0"]),
        (winbuild_cmp, _vector_strings(WINBUILD_VECTORS)),
    ]

    def test_reflexive_and_antisymmetric(self):
        for fn, vals in self.SETS:
            for a in vals:
                self.assertEqual(fn(a, a), 0, f"{fn.__name__}({a!r}, {a!r})")
            for a, b in itertools.combinations(vals, 2):
                r = fn(a, b)
                self.assertIn(r, (-1, 0, 1))
                self.assertEqual(fn(b, a), -r, f"{fn.__name__} antisymmetry {a!r} {b!r}")

    def test_transitive_exhaustive(self):
        for fn, vals in self.SETS:
            for a, b, c in itertools.permutations(vals, 3):
                ab, bc = fn(a, b), fn(b, c)
                if ab <= 0 and bc <= 0:
                    ac = fn(a, c)
                    self.assertLessEqual(ac, 0, f"{fn.__name__}: {a!r}<={b!r}<={c!r} but not {a!r}<={c!r}")
                    if ab < 0 or bc < 0:
                        self.assertEqual(ac, -1, f"{fn.__name__}: strict chain {a!r} {b!r} {c!r}")

    def test_sorted_order_is_consistent(self):
        rng = random.Random(20261128)
        for fn, vals in self.SETS:
            for _ in range(25):
                sample = list(vals)
                rng.shuffle(sample)
                ordered = sorted(sample, key=functools.cmp_to_key(fn))
                for x, y in zip(ordered, ordered[1:]):
                    self.assertLessEqual(fn(x, y), 0, f"{fn.__name__}: {x!r} > {y!r} after sort")
                for x, y in zip(ordered, ordered[2:]):
                    self.assertLessEqual(fn(x, y), 0)

    def test_compare_agrees_with_comparator(self):
        eco = {dpkg_cmp: "Debian:12", rpm_evr_cmp: "Red Hat", apk_cmp: "Alpine:v3.20",
               winbuild_cmp: "windows"}
        for fn, vals in self.SETS:
            if fn not in eco:
                continue
            for a, b in itertools.product(vals, repeat=2):
                self.assertEqual(compare(eco[fn], a, b), fn(a, b))


if __name__ == "__main__":
    unittest.main()
