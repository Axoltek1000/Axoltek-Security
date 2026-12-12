# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""patch/collector_evidence (CommandRecorder, host-asset writers, value whitelist) and the shared
guard/evidence manifest writer it builds on (moved out of guard/broker, which re-exports it).
Synthetic data only; secrets are sentinels that must never reach any written byte."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from axoltek.guard import evidence as EV
from axoltek.patch import collector_evidence as CE

RUN = "20261128T030000Z-a1b2c3"
SENTINEL_PW = "Sentinel-Pa55-XYZ"
SENTINEL_KEY = "C:\\Users\\scanner\\.ssh\\axoltek_scan_ed25519"


def _manifest(eng):
    p = Path(eng) / "evidence" / "evidence-manifest.jsonl"
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]


class EvidenceManifestTests(unittest.TestCase):
    def test_broker_reexports_same_function(self):
        from axoltek.guard import broker
        self.assertIs(broker.append_evidence_manifest, EV.append_evidence_manifest)

    def test_chain_and_schema_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            EV.append_evidence_manifest(td, "a.txt", "11" * 32)
            EV.append_evidence_manifest(td, "b.txt", "22" * 32, kind="credentialed_collect")
            raw = (Path(td) / EV.MANIFEST_REL).read_text(encoding="utf-8").splitlines()
            first, second = json.loads(raw[0]), json.loads(raw[1])
            self.assertEqual(set(first), {"schema", "rel_path", "sha256", "kind", "timestamp", "prevEntrySha256"})
            self.assertEqual(first["schema"], "axoltek.evidence/v1")
            self.assertEqual(first["kind"], "ai_script")
            self.assertEqual(first["prevEntrySha256"], "")
            self.assertEqual(second["prevEntrySha256"], hashlib.sha256(raw[0].encode("utf-8")).hexdigest())

    def test_chain_verifies_with_existing_verifier(self):
        from axoltek.distributed import chain_verify
        with tempfile.TemporaryDirectory() as td:
            for i in range(3):
                EV.write_anchored(td, f"evidence/x/{i}.txt", f"data {i}".encode(), "credentialed_collect")
            res = chain_verify.verify_chain(Path(td) / EV.MANIFEST_REL, engagement_root=td, check_files=True)
            self.assertIs(res.intact, True, res)

    def test_latest_entry_and_hash_helpers(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(EV.latest_entry(td, "ssh_hostkey_pins"))
            EV.append_evidence_manifest(td, "p1", "aa" * 32, kind="ssh_hostkey_pins")
            EV.append_evidence_manifest(td, "x", "bb" * 32, kind="other")
            EV.append_evidence_manifest(td, "p2", "cc" * 32, kind="ssh_hostkey_pins")
            self.assertEqual(EV.latest_entry(td, "ssh_hostkey_pins")["rel_path"], "p2")
            p = Path(td) / "f.bin"
            p.write_bytes(b"abc")
            self.assertEqual(EV.sha256_file(p), hashlib.sha256(b"abc").hexdigest())
            self.assertEqual(EV.sha256_bytes(b"abc"), hashlib.sha256(b"abc").hexdigest())

    def test_write_anchored_refuses_escape(self):
        with tempfile.TemporaryDirectory() as td:
            for bad in ("../x.txt", "/abs.txt", "C:/abs.txt", "a/../../x.txt", ""):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    EV.write_anchored(td, bad, b"x", "k")
            self.assertFalse((Path(td) / "evidence").exists())

    def test_write_anchored_atomic_and_normalised(self):
        with tempfile.TemporaryDirectory() as td:
            sha = EV.write_anchored(td, "evidence\\.\\sub\\f.txt", b"hello", "k")
            self.assertEqual((Path(td) / "evidence" / "sub" / "f.txt").read_bytes(), b"hello")
            self.assertEqual(_manifest(td)[-1]["rel_path"], "evidence/sub/f.txt")
            self.assertEqual(sha, hashlib.sha256(b"hello").hexdigest())
            leftovers = [p.name for p in (Path(td) / "evidence" / "sub").iterdir() if ".tmp-" in p.name]
            self.assertEqual(leftovers, [])


class CommandRecorderTests(unittest.TestCase):
    def _rec(self, td, **kw):
        return CE.CommandRecorder(td, "ssh", RUN, secrets=[SENTINEL_PW, SENTINEL_KEY], **kw)

    def test_host_dir_name(self):
        self.assertEqual(CE.host_dir_name("10.0.0.5"), "10_0_0_5")
        self.assertEqual(CE.host_dir_name("../etc"), "___etc")
        with self.assertRaises(ValueError):
            CE.host_dir_name("")

    def test_record_writes_file_jsonl_and_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            r = self._rec(td)
            line = r.record("10.0.30.5", "os.release", "LC_ALL=C cat /etc/os-release", sudo=False,
                            result={"exit": 0, "stdout": "ID=debian\nVERSION_ID=\"12\"\n", "truncated": False,
                                    "error": None, "stderr_excerpt": None}, duration_ms=12)
            out = Path(td) / "evidence" / "credentialed" / RUN / "10_0_30_5" / "os.release.txt"
            self.assertEqual(out.read_text(encoding="utf-8"), "ID=debian\nVERSION_ID=\"12\"\n")
            self.assertEqual(line["schema"], "axoltek.credentialed-command/1")
            self.assertEqual(line["output_file"], "10_0_30_5/os.release.txt")
            self.assertEqual(line["stdout_sha256"], hashlib.sha256(out.read_bytes()).hexdigest())
            self.assertEqual((line["exit"], line["sudo"], line["truncated"]), (0, False, False))
            self.assertNotIn("secret_redacted", line)
            jl = (Path(td) / r.run_dir_rel / "commands.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(json.loads(jl[0])["command_id"], "os.release")
            m = _manifest(td)[-1]
            self.assertEqual((m["kind"], m["sha256"]), ("credentialed_collect", line["stdout_sha256"]))
            self.assertEqual(m["rel_path"], f"evidence/credentialed/{RUN}/10_0_30_5/os.release.txt")

    def test_output_caps(self):
        with tempfile.TemporaryDirectory() as td:
            r = self._rec(td)
            big = "x" * (CE.OUTPUT_CAP_DEFAULT + 10)
            line = r.record("10.0.30.5", "cfg.passwd", "LC_ALL=C getent passwd", sudo=False,
                            result={"exit": 0, "stdout": big}, duration_ms=1)
            self.assertTrue(line["truncated"])
            self.assertEqual(line["stdout_bytes"], CE.OUTPUT_CAP_DEFAULT)
            line = r.record("10.0.30.5", "pkg.dpkg", "LC_ALL=C dpkg-query -W", sudo=False,
                            result={"exit": 0, "stdout": big}, duration_ms=1)
            self.assertFalse(line["truncated"])                       # pkg.* has the 8 MiB cap
            self.assertEqual(CE.output_cap("pkg.rpm"), CE.OUTPUT_CAP_PACKAGES)

    def test_winrm_inventory_has_package_cap_and_stays_parseable(self):
        # P2 open item A2: a ~1 MB, 3000-app WinRM inventory must not be cut at 512 KiB.
        self.assertEqual(CE.output_cap("winrm.inventory"), CE.OUTPUT_CAP_PACKAGES)
        self.assertEqual(CE.output_cap("winrm.config"), CE.OUTPUT_CAP_DEFAULT)
        apps = [{"name": f"Synthetic App {i:04d} " + "x" * 260, "version": f"1.{i}.0", "publisher": "Example"}
                for i in range(3000)]
        payload = {"appsCollected": True, "apps": apps}
        with tempfile.TemporaryDirectory() as td:
            line = self._rec(td).record("10.0.30.5", "winrm.inventory", "probe:inventory sha256:0", sudo=False,
                                        result={"exit": None, "stdout": payload}, duration_ms=1)
            self.assertGreater(line["stdout_bytes"], CE.OUTPUT_CAP_DEFAULT)
            self.assertFalse(line["truncated"])
            out = next(Path(td).rglob(line["output_file"].split("/")[-1]))
            self.assertEqual(len(json.loads(out.read_text(encoding="utf-8"))["apps"]), 3000)

    def test_stderr_excerpt_bounded(self):
        with tempfile.TemporaryDirectory() as td:
            line = self._rec(td).record("10.0.30.5", "cfg.listen", "LC_ALL=C ss -tulnH", sudo=False,
                                        result={"exit": 1, "stdout": "", "error": "remote_error",
                                                "stderr_excerpt": "e\n" * 500}, duration_ms=1)
            self.assertLessEqual(len(line["stderr_excerpt"]), CE.STDERR_EXCERPT_MAX)
            self.assertNotIn("\n", line["stderr_excerpt"])
            self.assertEqual(line["error_class"], "remote_error")

    def test_secret_in_output_is_redacted_everywhere(self):
        with tempfile.TemporaryDirectory() as td:
            r = self._rec(td)
            line = r.record("10.0.30.5", "cfg.sshd_main", f"LC_ALL=C cat /etc/ssh/sshd_config # {SENTINEL_PW}",
                            sudo=False, result={"exit": 1, "stdout": f"leak {SENTINEL_PW} here",
                                                "stderr_excerpt": f"Warning: identity file {SENTINEL_KEY.replace(chr(92), '/')}"},
                            duration_ms=1)
            self.assertTrue(line["secret_redacted"])
            r.record_probe_script("patch", f"$x = '{SENTINEL_PW}'")
            r.close()
            for p in Path(td).rglob("*"):
                if p.is_file():
                    data = p.read_bytes()
                    self.assertNotIn(SENTINEL_PW.encode(), data, str(p))
                    self.assertNotIn(SENTINEL_KEY.encode(), data, str(p))
                    self.assertNotIn(SENTINEL_KEY.replace("\\", "/").encode(), data, str(p))
            out = Path(td) / r.run_dir_rel / "10_0_30_5" / "cfg.sshd_main.txt"
            self.assertEqual(out.read_bytes(), CE.REDACTED)

    def test_dict_stdout_for_winrm_probes(self):
        with tempfile.TemporaryDirectory() as td:
            r = CE.CommandRecorder(td, "winrm", RUN, secrets=[SENTINEL_PW])
            line = r.record("10.0.10.5", "winrm.patch", "probe:patch sha256:" + "ab" * 32, sudo=False,
                            result={"exit": None, "stdout": {"osBuild": "22631", "pendingUpdates": 2}}, duration_ms=5)
            data = json.loads((Path(td) / r.run_dir_rel / "10_0_10_5" / "winrm.patch.txt").read_text(encoding="utf-8"))
            self.assertEqual(data["pendingUpdates"], 2)
            self.assertIsNone(line["exit"])

    def test_json_escaped_secrets_in_dict_payload_are_redacted(self):
        pw = 'pa"ss\\word-Sentinel'
        key = "C:\\fake\\scankeyfile"
        escaped = []
        for s in (pw, key):
            escaped += [s, json.dumps(s, ensure_ascii=False)[1:-1], json.dumps(s)[1:-1]]
        with tempfile.TemporaryDirectory() as td:
            r = CE.CommandRecorder(td, "winrm", RUN, secrets=[pw, key])
            line = r.record("10.0.10.5", "winrm.patch", "probe:patch sha256:" + "ab" * 32, sudo=False,
                            result={"exit": None, "stdout": {"error": "auth failed for " + pw, "path": key}},
                            duration_ms=5)
            self.assertTrue(line["secret_redacted"])
            r.close()
            for p in Path(td).rglob("*"):
                if p.is_file():
                    data = p.read_bytes()
                    for form in escaped:
                        self.assertNotIn(form.encode("utf-8"), data, f"{p}: {form!r}")
            out = Path(td) / r.run_dir_rel / "10_0_10_5" / "winrm.patch.txt"
            self.assertEqual(out.read_bytes(), CE.REDACTED)

    def test_secret_straddling_output_cap_is_redacted(self):
        with tempfile.TemporaryDirectory() as td:
            r = self._rec(td)
            pad = "x" * (CE.OUTPUT_CAP_DEFAULT - 4)
            line = r.record("10.0.30.5", "os.release", "LC_ALL=C cat /etc/os-release", sudo=False,
                            result={"exit": 0, "stdout": pad + SENTINEL_PW}, duration_ms=1)
            self.assertTrue(line["secret_redacted"])
            self.assertTrue(line["truncated"])
            out = Path(td) / r.run_dir_rel / "10_0_30_5" / "os.release.txt"
            self.assertEqual(out.read_bytes(), CE.REDACTED)
            self.assertNotIn(SENTINEL_PW[:4].encode(), out.read_bytes())

    def test_probe_script_once_per_run(self):
        with tempfile.TemporaryDirectory() as td:
            r = CE.CommandRecorder(td, "winrm", RUN)
            a = r.record_probe_script("patch", "Get-HotFix")
            b = r.record_probe_script("patch", "Get-HotFix")
            self.assertEqual(a, b)
            kinds = [m["kind"] for m in _manifest(td)]
            self.assertEqual(kinds.count("credentialed_probe_script"), 1)
            self.assertEqual((Path(td) / r.run_dir_rel / "probes" / "patch.ps1").read_text(encoding="utf-8"),
                             "Get-HotFix")

    def test_close_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            r = self._rec(td)
            self.assertIsNone(r.close())                              # nothing recorded
            r.record("10.0.30.5", "os.kernel", "LC_ALL=C uname -srm", sudo=False,
                     result={"exit": 0, "stdout": "Linux 6.1.0 x86_64"}, duration_ms=1)
            s1 = r.close()
            s2 = r.close()
            self.assertEqual(s1, s2)
            self.assertEqual([m["kind"] for m in _manifest(td)].count("credentialed_commands"), 1)
            self.assertEqual(s1, EV.sha256_file(Path(td) / r.run_dir_rel / "commands.jsonl"))

    def test_rejects_bad_ids(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                CE.CommandRecorder(td, "ssh", "../escape")
            with self.assertRaises(ValueError):
                CE.CommandRecorder(td, "bad collector", RUN)
            r = self._rec(td)
            for bad in ("../x", "a/b", "", "rm -rf"):
                with self.assertRaises(ValueError):
                    r.record("10.0.30.5", bad, "x", sudo=False, result={}, duration_ms=0)


class HostAssetTests(unittest.TestCase):
    def test_two_collectors_never_overwrite_each_other(self):
        with tempfile.TemporaryDirectory() as td:
            CE.write_host_asset(td, "software-inventory.json", "axoltek.software-inventory/1", "winrm",
                                [{"ip": "10.0.10.5", "packages": [{"name": "a"}]}])
            CE.write_host_asset(td, "software-inventory.json", "axoltek.software-inventory/1", "ssh",
                                [{"ip": "10.0.10.5", "packages": [{"name": "b"}]}, {"ip": "10.0.30.5"}])
            CE.write_host_asset(td, "software-inventory.json", "axoltek.software-inventory/1", "winrm",
                                [{"ip": "10.0.10.5", "packages": [{"name": "a2"}]}])
            doc = json.loads((Path(td) / "assets" / "software-inventory.json").read_text(encoding="utf-8"))
            self.assertEqual(doc["schema"], "axoltek.software-inventory/1")
            got = {(h["ip"], h["collector"]): h for h in doc["hosts"]}
            self.assertEqual(set(got), {("10.0.10.5", "winrm"), ("10.0.10.5", "ssh"), ("10.0.30.5", "ssh")})
            self.assertEqual(got[("10.0.10.5", "winrm")]["packages"], [{"name": "a2"}])
            self.assertEqual(got[("10.0.10.5", "ssh")]["packages"], [{"name": "b"}])

    def test_unknown_name_refused(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                CE.write_host_asset(td, "../scope.json", "x", "winrm", [])
            with self.assertRaises(ValueError):
                CE.load_host_assets(td, "scope.json")

    def test_load_merges_distributed_layout(self):
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td)
            CE.write_host_asset(td, "host-config.json", "axoltek.host-config/1", "winrm",
                                [{"ip": "10.0.10.5", "collected_at": "2026-11-27T00:00:00Z", "v": 1}])
            sub = eng / "assets" / "collector-b"
            sub.mkdir(parents=True)
            (sub / "host-config.json").write_text(json.dumps({"schema": "axoltek.host-config/1", "hosts": [
                {"ip": "10.0.10.5", "collector": "winrm", "collected_at": "2026-11-28T00:00:00Z", "v": 2},
                {"ip": "10.0.30.5", "collector": "ssh", "collected_at": "2026-11-28T00:00:00Z", "v": 3},
            ]}), encoding="utf-8")
            hosts = CE.load_host_assets(td, "host-config.json")
            by = {(h["ip"], h["collector"]): h["v"] for h in hosts}
            self.assertEqual(by, {("10.0.10.5", "winrm"): 2, ("10.0.30.5", "ssh"): 3})
            self.assertEqual(CE.load_host_assets(Path(td) / "nope", "host-config.json"), [])

    def test_sanitize_value(self):
        self.assertEqual(CE.sanitize_value("1:2.36-9+deb12u4", 64), "1:2.36-9+deb12u4")
        self.assertEqual(CE.sanitize_value("Microsoft Visual C++ 2015 (x64)", 128), "Microsoft Visual C++ 2015 (x64)")
        for bad in ("a;b", "$(id)", "x\ny", "<script>", "", None, "a" * 65):
            self.assertIsNone(CE.sanitize_value(bad, 64), bad)


if __name__ == "__main__":
    unittest.main()
