# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Guard lane data contracts: approval argument hash (AI-3), the defensive-tool policy shared by
both guards (S-2), the nuclei exploit-payload denylist (S-7) and the OAST wiring (row 17).

The guards themselves are exercised by tools/tests/Test-GuardArgs.ps1; these tests pin the data
files and the cross-language canonical forms so the PowerShell, bash and Python twins agree.
"""
import json
import re
import unittest
from pathlib import Path

from axoltek.guard.args_hash import approval_binding, args_sha256, main as args_main

REPO = Path(__file__).resolve().parents[3]
DEF_TOOLS = REPO / "data" / "guard" / "defensive-tools.json"
DENYLIST = REPO / "data" / "guard" / "nuclei-payload-denylist.json"
GUARD_PS1 = REPO / "tools" / "runner" / "Invoke-SafeScan.ps1"
GUARD_SH = REPO / "tools" / "runner" / "invoke-safescan.sh"
RUNNER = REPO / "tools" / "runner" / "run-engagement.ps1"


class TestArgsHash(unittest.TestCase):
    def test_known_vectors_shared_with_powershell(self):
        # Same literals as tools/tests/Test-GuardArgs.ps1 / Get-ArgsSha256.ps1 output
        self.assertEqual(args_sha256([]), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(args_sha256(["-dast"]), "66c16d65c5121d000a7e218bff5dbb6805b919f087b161b16ced6e440b8f8cdb")
        self.assertEqual(args_sha256(["--healthcheck"]), "0dc034b03ea82450b999d6075775e029a8c9fd73fbada46cb731a67261bf98d5")
        self.assertEqual(args_sha256(["filesystem", "--only-verified"]),
                         "b45f40e230f44fc4a23478e98c73f1f9b000e78c2342adbaaff4c1c6db4b1fa9")

    def test_argument_boundaries_matter(self):
        self.assertNotEqual(args_sha256(["a b"]), args_sha256(["a", "b"]))
        self.assertNotEqual(args_sha256(["ab"]), args_sha256(["a", "b"]))
        self.assertNotEqual(args_sha256(["-tags", "cve"]), args_sha256(["-tags", "cve,rce"]))
        self.assertNotEqual(args_sha256([""]), args_sha256([]))

    def test_unicode_is_utf8(self):
        import hashlib
        self.assertEqual(args_sha256(["café"]), hashlib.sha256("café".encode("utf-8") + b"\x00").hexdigest())

    def test_nul_refused(self):
        with self.assertRaises(ValueError):
            args_sha256(["a\x00b"])

    def test_binding_fields(self):
        b = approval_binding("ENG-1", "T2-X", "nuclei", "http://10.0.0.5", ["-dast"])
        self.assertEqual(b["argsSha256"], args_sha256(["-dast"]))
        self.assertEqual(b["engagementId"], "ENG-1")
        self.assertNotIn("engagementId", approval_binding("", "T2-X", "nuclei", "h", []))

    def test_cli(self):
        from unittest import mock
        with mock.patch("builtins.print") as pr:
            self.assertEqual(args_main(["--", "-dast"]), 0)
        pr.assert_called_once_with(args_sha256(["-dast"]))


class TestDefensiveToolPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads(DEF_TOOLS.read_text(encoding="utf-8"))
        cls.tools = cls.doc["tools"]

    def spec(self, name):
        s = self.tools[name]
        return self.tools[s["aliasOf"]] if "aliasOf" in s else s

    def test_schema_and_expected_tools(self):
        self.assertEqual(self.doc["schema"], "axoltek.guard.defensive-tools/v1")
        for t in ("gitleaks", "trufflehog", "pingcastle", "prowler", "scout", "scoutsuite", "testssl.sh",
                  "testssl", "trivy", "osv-scanner"):
            self.assertIn(t, self.tools)

    def test_every_spec_is_complete(self):
        keys = {"minTier", "platforms", "subcommands", "valueFlags", "multiValueFlags", "allowedFlags",
                "deniedFlags", "tier2Flags", "valueRules", "valueDenyRules", "requiredFlags", "autoAppend", "jsonOutput"}
        for name, s in self.tools.items():
            if "aliasOf" in s:
                self.assertIn(s["aliasOf"], self.tools)
                self.assertNotIn("aliasOf", self.tools[s["aliasOf"]], "alias chains are refused by the guard")
                continue
            self.assertTrue(keys.issubset(s), (name, keys - set(s)))
            self.assertGreaterEqual(s["minTier"], 1)
            self.assertTrue(s["subcommands"], name)
            for sub, v in s["subcommands"].items():
                self.assertNotEqual(sub, "", "use '(none)': Windows PowerShell 5.1 cannot read empty JSON keys")
                self.assertIn(v["targetKind"], ("network", "path", "image", "cloud"))
                self.assertRegex(v["targetVia"], r"^(positional|none|file-url|flag:--?[a-z][a-z0-9-]*)$")
            self.assertIn(s["jsonOutput"]["kind"], ("file", "dir", "stdout", "cwd"))
            self.assertTrue(set(s["multiValueFlags"]).issubset(s["valueFlags"]), name)
            for rx in list(s["valueRules"].values()) + list(s["valueDenyRules"].values()):
                re.compile(rx)
                self.assertNotIn("(?", rx, "bash ERE has no inline flags; the guards match case-insensitively")
            # one flag never both denied and expected
            self.assertFalse(set(s["deniedFlags"]) & set(s["requiredFlags"]), name)

    def test_no_live_secret_verification_at_tier1(self):
        lv = self.tools["trufflehog"]["liveVerification"]
        self.assertEqual(lv["disableFlag"], "no-verification")
        self.assertIn("only-verified", lv["requestFlags"])
        self.assertEqual(lv["scopeOptIn"], "liveSecretVerification")
        self.assertIn("verifier", self.tools["trufflehog"]["deniedFlags"])

    def test_remote_and_write_modes_are_not_allowlisted(self):
        self.assertFalse({"server", "client", "repo", "repository", "k8s", "kubernetes", "vm", "aws", "plugin",
                          "registry"} & set(self.spec("trivy")["subcommands"]))
        self.assertIn("server", self.spec("trivy")["deniedFlags"])
        self.assertFalse({"github", "gitlab", "s3", "gcs", "docker", "postman"} & set(self.spec("trufflehog")["subcommands"]))
        self.assertNotIn("fix", self.spec("osv-scanner")["subcommands"])
        self.assertNotIn("dashboard", self.spec("prowler")["subcommands"])
        for f in ("B", "output-bucket", "security-hub", "fixer", "shodan", "slack"):
            self.assertIn(f, self.spec("prowler")["deniedFlags"])
        for f in ("file", "iL", "mx", "proxy", "openssl"):
            self.assertIn(f, self.spec("testssl.sh")["deniedFlags"])
        self.assertIn("ip", self.spec("testssl.sh")["valueRules"])

    def test_parser_quirks_are_declared(self):
        # argparse abbreviations (--output-buck) / attached short values (-Bx) and kingpin '@file'
        # expansion would otherwise bypass deniedFlags; trufflehog has no redaction of its own
        for name in ("prowler", "scout"):
            self.assertIs(self.spec(name).get("argparse"), True, name)
        th = self.spec("trufflehog")
        self.assertIn("@", th.get("denyArgPrefixes", []))
        self.assertTrue({"Raw", "RawV2"}.issubset(th.get("redactOutputJsonFields", [])))
        for f in th.get("redactOutputJsonFields", []):
            self.assertRegex(f, r"^[A-Za-z0-9_]+$")

    def test_pingcastle_is_tier2_healthcheck_only(self):
        p = self.spec("pingcastle")
        self.assertEqual(p["minTier"], 2)
        self.assertEqual(p["platforms"], ["windows"])
        self.assertEqual(p["requiredFlags"], ["healthcheck"])
        self.assertIn("healthcheck", p["allowedFlags"])
        self.assertIn("server", p["deniedFlags"])

    def test_credentials_never_on_the_command_line(self):
        for name in ("trivy", "scout", "pingcastle"):
            denied = " ".join(self.spec(name)["deniedFlags"]).lower()
            self.assertTrue("password" in denied or "secret" in denied, name)


class TestNucleiDenylist(unittest.TestCase):
    def test_denylist_shape_and_key_entries(self):
        d = json.loads(DENYLIST.read_text(encoding="utf-8"))
        self.assertEqual(d["schema"], "axoltek.guard.nuclei-payload-denylist/v1")
        ids = {i.upper() for i in d["templateIds"]}
        for cve in ("CVE-2021-44228", "CVE-2022-22965", "CVE-2023-22515", "CVE-2024-1709", "CVE-2021-41773"):
            self.assertIn(cve, ids)
        self.assertTrue({"rce", "sqli", "lfi", "deserialization"}.issubset(set(d["tags"])))
        # tags the default Tier-1 runs select must stay usable (version detection only)
        for safe in ("cve", "exposure", "misconfig", "tech", "tls", "default-login", "vulnerability"):
            self.assertNotIn(safe, d["tags"])
        for rx in d["pathPatterns"]:
            self.assertTrue(re.search(rx, "http/rce/x.yaml"))
            self.assertFalse(re.search(rx, "http/cves/2021/CVE-2021-0001.yaml"))
        for i in d["templateIds"]:
            self.assertRegex(i, r"^[A-Za-z0-9._-]+$")


class TestGuardWiring(unittest.TestCase):
    """Static checks that both guards and the runner carry the lane's controls."""

    def test_powershell_guard(self):
        src = GUARD_PS1.read_text(encoding="utf-8")
        for needle in ("defensive-tools.json", "nuclei-payload-denylist.json", "ownership-verification.json",
                       "'oast.pro', 'oast.live', 'oast.site', 'oast.online', 'oast.fun', 'oast.me', 'interact.sh', 'interactsh.com'",
                       "argsSha256", "Get-ArgsSha256Hex", "APPROVAL-UNBOUND", "itoken"):
            self.assertIn(needle, src)
        self.assertTrue(all(ord(ch) < 128 for ch in src), "Invoke-SafeScan.ps1 must stay ASCII-only")

    def test_bash_guard(self):
        src = GUARD_SH.read_text(encoding="utf-8")
        for needle in ("defensive-tools.json", "nuclei-payload-denylist.json", "ownership-verification.json",
                       "oast.pro oast.live oast.site oast.online oast.fun oast.me interact.sh interactsh.com",
                       "argsSha256", "APPROVAL-UNBOUND"):
            self.assertIn(needle, src)

    def test_runner_never_uses_public_oast(self):
        src = RUNNER.read_text(encoding="utf-8")
        self.assertIn("$nucOast = @('-ni')", src)
        self.assertIn("'-iserver', $oastServer", src)
        self.assertIn("argsSha256", src)
        # both nuclei invocations carry the OAST arguments
        self.assertEqual(src.count("+ $nucSeverity + @($nucOast)"), 1)
        self.assertEqual(src.count("+ $nucSev + @($nucOastArgs)"), 1)


if __name__ == "__main__":
    unittest.main()
