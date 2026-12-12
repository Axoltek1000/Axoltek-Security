# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Tests for patch/win_inventory: constant read-only WinRM probes (static safety assertions) and the
strict inventory / configuration parsers (contract 2.6, 3.2, 3.4.2). Synthetic fixtures only."""
import copy
import hashlib
import json
import re
import unittest
from pathlib import Path

from axoltek.patch import win_inventory as wi

FIX = Path(__file__).parent / "fixtures" / "winrm"


def _fx(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


class ProbeStaticTests(unittest.TestCase):
    def test_probe_ids_constant(self):
        self.assertEqual(wi.PROBE_IDS, ("patch", "inventory", "config"))
        self.assertEqual(set(wi.PROBES), set(wi.PROBE_IDS))

    def test_no_forbidden_tokens_in_any_probe(self):
        # Case-insensitive: PowerShell cmdlet names are case-insensitive too.
        for pid, text in wi.PROBES.items():
            low = text.lower()
            for tok in wi.FORBIDDEN_TOKENS:
                self.assertNotIn(tok.lower(), low, f"{tok!r} in probe {pid}")
            for tok in ("Win32_Product", "Set-", "New-Item", "Remove-", "Invoke-WebRequest", "Start-Process",
                        "Install-", "TrustedHosts", "CredSSP", "Invoke-Expression", "iex ", "Add-Content",
                        "Out-File", "Copy-Item", "Move-Item", "Rename-", "Stop-", "Restart-", "Update-",
                        "Get-WindowsOptionalFeature", "Invoke-Command", "-EncodedCommand", "DownloadString",
                        "Clear-", "Register-", "Unregister-", "Import-Module"):
                self.assertNotIn(tok.lower(), low, f"{tok!r} in probe {pid}")

    def test_probes_run_on_powershell_4(self):
        # Server 2012 R2 / 8.1 ship PowerShell 4.0: no ::new() constructor syntax (PS 5+), and the inventory
        # probe must report that its app collection actually ran.
        for pid, text in wi.PROBES.items():
            self.assertNotIn("::new(", text, pid)
        self.assertIn("New-Object System.Collections.ArrayList", wi.PROBES["inventory"])
        self.assertIn("appsCollected = $collected", wi.PROBES["inventory"])

    def test_only_allow_listed_cmdlets(self):
        allowed = {"Get-CimInstance", "Get-HotFix", "Sort-Object", "Select-Object", "New-Object",
                   "ConvertTo-Json", "Get-ItemProperty", "Get-ChildItem", "Get-MpComputerStatus", "Get-MpPreference",
                   "Where-Object", "Test-Path", "Get-NetFirewallProfile", "ForEach-Object", "Get-LocalGroupMember",
                   "Get-Service"}
        for pid, text in wi.PROBES.items():
            used = set(re.findall(r"\b([A-Z][a-z]+-[A-Z][A-Za-z]+)\b", text))
            self.assertLessEqual(used, allowed, f"unexpected cmdlet(s) in {pid}: {used - allowed}")

    def test_probes_start_silently_and_emit_json(self):
        for pid, text in wi.PROBES.items():
            self.assertTrue(text.strip().startswith("$ErrorActionPreference='SilentlyContinue'"), pid)
            self.assertIn("ConvertTo-Json -Compress", text.strip().splitlines()[-1], pid)
        for pid in ("inventory", "config"):
            self.assertTrue(wi.PROBES[pid].strip().endswith("ConvertTo-Json -Compress -Depth 4"), pid)

    def test_probes_take_no_interpolation(self):
        # Constant scriptblocks: no Python format placeholders and no reference to the target-host env var.
        for pid, text in wi.PROBES.items():
            self.assertNotIn("AXOLTEK_", text, pid)
            self.assertIsNone(re.search(r"\{[a-z_]+\}", text), pid)

    def test_probe_script_and_sha(self):
        for pid in wi.PROBE_IDS:
            self.assertEqual(wi.probe_sha256(pid), hashlib.sha256(wi.probe_script(pid).encode("utf-8")).hexdigest())
        with self.assertRaises(KeyError):
            wi.probe_script("shell")
        with self.assertRaises(KeyError):
            wi.probe_sha256("shell")

    def test_probe_scripts_fit_on_a_command_line(self):
        # The executor embeds the scriptblock in a -Command argument (Windows limit 32767 chars).
        for pid, text in wi.PROBES.items():
            self.assertLess(len(text), 12000, pid)

    def test_inventory_reads_loaded_hives_only_and_skips_system_components(self):
        t = wi.PROBES["inventory"]
        self.assertIn("Registry::HKEY_USERS", t)
        self.assertNotIn("reg load", t.lower())
        self.assertIn("SystemComponent", t)
        self.assertIn("ParentKeyName", t)
        self.assertIn("$cap = 3000", t)
        self.assertIn("-First 500", t)

    def test_config_skips_local_admins_on_dcs(self):
        t = wi.PROBES["config"]
        self.assertIn("$o.domainRole -lt 4", t)
        self.assertIn("Get-LocalGroupMember", t)
        self.assertIn("-First 100", t)


class ProductFamilyTests(unittest.TestCase):
    def test_win11_quirk(self):
        self.assertEqual(wi.windows_product_family(22631, "Windows 10 Enterprise", "Client"), "Windows 11")
        self.assertEqual(wi.windows_product_family(22000, "Windows 10 Pro", "Client"), "Windows 11")
        self.assertEqual(wi.windows_product_family(19045, "Windows 10 Pro", "Client"), "Windows 10")
        self.assertEqual(wi.windows_product_family(9600, "Windows 8.1 Pro", "Client"), "Windows 8.1")

    def test_server(self):
        self.assertEqual(wi.windows_product_family(20348, "Windows Server 2022 Standard", "Server"),
                         "Windows Server 2022")
        self.assertEqual(wi.windows_product_family(17763, "", "Server Core"), "Windows Server 2019")
        self.assertEqual(wi.windows_product_family(9600, "Windows Server 2012 R2 Datacenter", "Server"),
                         "Windows Server 2012 R2")


class ParseInventoryTests(unittest.TestCase):
    def test_fixture(self):
        out = wi.parse_inventory(_fx("inventory.json"))
        self.assertEqual(set(out), {"os", "hostname", "packages", "hotfixes", "rejected", "truncated"})
        osd = out["os"]
        self.assertEqual(osd["family"], "windows")
        self.assertEqual(osd["version_id"], "10.0.22631")
        self.assertEqual(osd["pkg_format"], "msi")
        win = osd["win"]
        self.assertEqual(win["product_name"], "Windows 10 Enterprise")
        self.assertEqual(win["product_family"], "Windows 11")          # ProductName quirk
        self.assertEqual(win["current_build"], 22631)
        self.assertEqual(win["ubr"], 4460)
        self.assertEqual(win["display_version"], "23H2")
        self.assertEqual(win["edition_id"], "Enterprise")
        self.assertEqual(win["installation_type"], "Client")
        self.assertEqual(win["arch"], "x64")
        self.assertIs(win["is_dc"], False)
        self.assertEqual(out["hostname"], "WS05")
        names = {p["name"]: p for p in out["packages"]}
        self.assertEqual(names["7-Zip 23.01 (x64)"]["origin"], "hklm64")
        self.assertEqual(names["Example PDF Reader"]["origin"], "hklm32")
        self.assertEqual(names["Example Chat Client"]["origin"], "hkcu")
        self.assertIsNone(names["No Version App"]["version"])
        self.assertIsNone(names["No Version App"]["publisher"])
        self.assertNotIn("Bad<script>Name", names)
        self.assertNotIn("Tool With Bad Version", names)
        self.assertNotIn("Unknown Origin App", names)
        self.assertEqual(out["rejected"], 3)
        self.assertFalse(out["truncated"])
        self.assertEqual(out["hotfixes"], ["KB5044285", "KB5043080", "KB5042099"])
        for p in out["packages"]:
            self.assertEqual(set(p), {"name", "source_name", "version", "source_version", "arch", "epoch",
                                      "release", "origin", "publisher"})

    def test_dc_fixture(self):
        out = wi.parse_inventory(_fx("inventory-dc.json"))
        self.assertIs(out["os"]["win"]["is_dc"], True)
        self.assertEqual(out["os"]["win"]["product_family"], "Windows Server 2022")

    def test_caps_and_truncation(self):
        raw = {"os": {}, "apps": [{"n": f"App {i}", "v": "1.0", "p": "", "o": "hklm64"} for i in range(3100)],
               "hotfixes": [f"KB{5000000 + i}" for i in range(700)]}
        out = wi.parse_inventory(raw)
        self.assertEqual(len(out["packages"]), wi.INVENTORY_CAP)
        self.assertTrue(out["truncated"])
        self.assertEqual(len(out["hotfixes"]), wi.HOTFIX_CAP)
        self.assertTrue(wi.parse_inventory({"apps": [], "appsTruncated": True})["truncated"])

    def test_length_caps_reject(self):
        out = wi.parse_inventory({"apps": [{"n": "A" * 129, "v": "1", "o": "hklm64"},
                                           {"n": "B", "v": "1" * 65, "o": "hklm64"}]})
        self.assertEqual(out["packages"], [])
        self.assertEqual(out["rejected"], 2)

    def test_single_object_apps_and_hotfix(self):
        out = wi.parse_inventory({"apps": {"n": "Solo", "v": "2.0", "o": "hklm64"}, "hotfixes": "KB5044285"})
        self.assertEqual([p["name"] for p in out["packages"]], ["Solo"])
        self.assertEqual(out["hotfixes"], ["KB5044285"])

    def test_garbage_input(self):
        for raw in (None, [], "x", {"os": "x", "apps": "x", "hotfixes": 5}):
            out = wi.parse_inventory(raw)
            self.assertEqual(out["packages"], [])
            self.assertEqual(out["hotfixes"], [])
            self.assertIsNone(out["os"]["win"]["current_build"])

    def test_strict_os_values(self):
        out = wi.parse_inventory({"os": {"productName": "Windows <b>", "displayVersion": "x" * 30,
                                         "currentBuild": True, "ubr": -1, "editionId": "Ent prise;",
                                         "installationType": "Workstation", "arch": "MIPS", "domainRole": 9,
                                         "hostname": "-bad"}})
        win = out["os"]["win"]
        for k in ("product_name", "display_version", "current_build", "ubr", "edition_id", "installation_type",
                  "arch", "is_dc", "product_family"):
            self.assertIsNone(win[k], k)
        self.assertIsNone(out["hostname"])

    def test_dedupe(self):
        app = {"n": "Dup", "v": "1.0", "o": "hklm64"}
        out = wi.parse_inventory({"apps": [app, dict(app), dict(app, o="hklm32")]})
        self.assertEqual(len(out["packages"]), 2)


class ParseConfigTests(unittest.TestCase):
    def test_fixture_workstation(self):
        inv = wi.parse_inventory(_fx("inventory.json"))
        out = wi.parse_config(_fx("config.json"), inv["os"])
        f = out["facts"]
        expect = {
            "os.family": "windows", "os.installation_type": "Client", "os.is_dc": False, "os.build": 22631,
            "os.ubr": 4460, "updates.rebootRequired": False, "updates.autoEnabled": True,
            "defender.realtime": True, "defender.sigAgeDays": 1, "defender.tamperProtected": True,
            "defender.serviceEnabled": True, "defender.asrBlockRuleCount": 3,
            "bitlocker.osVolumeProtected": True, "smb1.serverEnabled": False, "smb1.clientEnabled": False,
            "smb.serverSigningRequired": False, "llmnr.disabled": False,
            "firewall.domain.enabled": True, "firewall.private.enabled": True, "firewall.public.enabled": False,
            "firewall.domain.inboundBlock": True, "firewall.private.inboundBlock": True,
            "firewall.public.inboundBlock": False, "laps.mode": "windows", "rdp.enabled": True, "rdp.nla": True,
            "ps.scriptBlockLogging": True, "ps.moduleLogging": False, "ps.transcription": False,
            "ps.v2Present": False, "localAdmins.count": 3, "localAdmins.nonDefaultCount": 1,
            "localAdmins.nonDefault": ["WS05\\helpdesk-local"], "lsa.lmCompatibilityLevel": 5,
            "wdigest.useLogonCredential": False, "uac.enabled": True, "spooler.running": True,
            "time.serviceRunning": True, "eventlog.securityMaxSizeKB": 20480,
        }
        for k, v in expect.items():
            self.assertEqual(f.get(k), v, k)
        # RunAsPPL absent on a 22H2+ build: unknown, not "off".
        self.assertNotIn("lsa.runAsPPL", f)
        self.assertIn("lsa.runAsPPL", out["not_collected"])

    def test_only_contract_keys_and_types(self):
        for name in ("config.json", "config-dc.json"):
            out = wi.parse_config(_fx(name))
            self.assertLessEqual(set(out["facts"]), set(wi.WINDOWS_FACT_KEYS), name)
            self.assertLessEqual(set(out["not_collected"]), set(wi.WINDOWS_FACT_KEYS), name)
            self.assertFalse(set(out["facts"]) & set(out["not_collected"]), name)
            for k, v in out["facts"].items():
                self.assertIsInstance(v, (bool, int, str, list), k)

    def test_dc_skips_local_admins(self):
        out = wi.parse_config(_fx("config-dc.json"))
        f = out["facts"]
        self.assertIs(f["os.is_dc"], True)
        for k in ("localAdmins.count", "localAdmins.nonDefaultCount", "localAdmins.nonDefault"):
            self.assertNotIn(k, f)
            self.assertNotIn(k, out["not_collected"])      # skipped by design, not "could not read"
        self.assertIs(f["spooler.running"], True)
        # Even if a DC somehow returned members, they are ignored.
        raw = dict(_fx("config-dc.json"), laCount=2, laMembers=[{"n": "X\\y", "rid500": False, "da": False}])
        self.assertNotIn("localAdmins.count", wi.parse_config(raw)["facts"])

    def test_is_dc_from_inventory_when_config_lacks_role(self):
        raw = dict(_fx("config.json"), domainRole=None)
        inv = wi.parse_inventory(_fx("inventory-dc.json"))
        out = wi.parse_config(raw, inv["os"])
        self.assertIs(out["facts"]["os.is_dc"], True)
        self.assertNotIn("localAdmins.count", out["facts"])

    def test_strict_types(self):
        raw = dict(_fx("config.json"), mpRealtime="true", mpSigAge=True, asrBlockCount=-1, blProtection=2,
                   smb1Server="yes", rdpDeny=7, spooler="running!", lmCompat=9,
                   fw=[{"name": "Domain", "enabled": 1, "inbound": "Deny"}], psV2Version="2.0; x",
                   laCount="three", laMembers="x", secLogMax=-5, unknownKey=1)
        out = wi.parse_config(raw)
        for k in ("defender.realtime", "defender.sigAgeDays", "defender.asrBlockRuleCount",
                  "bitlocker.osVolumeProtected", "smb1.serverEnabled", "rdp.enabled", "spooler.running",
                  "lsa.lmCompatibilityLevel", "firewall.domain.enabled", "firewall.domain.inboundBlock",
                  "ps.v2Present", "localAdmins.count", "eventlog.securityMaxSizeKB"):
            self.assertNotIn(k, out["facts"], k)
            self.assertIn(k, out["not_collected"], k)
        self.assertNotIn("unknownKey", out["facts"])

    def test_absent_value_defaults(self):
        base = {"rebootRequired": True, "mrxsmb10Present": True, "currentBuild": "19045"}
        out = wi.parse_config(base)
        f = out["facts"]
        self.assertIs(f["llmnr.disabled"], False)            # policy absent = LLMNR on
        self.assertEqual(f["lsa.lmCompatibilityLevel"], 3)    # absent = 3
        self.assertIs(f["lsa.runAsPPL"], False)              # pre-22H2 build, absent = off
        self.assertIs(f["wdigest.useLogonCredential"], False)
        self.assertIs(f["ps.v2Present"], False)
        self.assertEqual(f["laps.mode"], "none")
        self.assertIs(f["updates.autoEnabled"], True)
        self.assertIs(f["updates.rebootRequired"], True)
        self.assertNotIn("smb1.serverEnabled", f)             # absent SMB1: OS-dependent -> not evaluated
        self.assertIn("smb1.serverEnabled", out["not_collected"])
        self.assertNotIn("smb1.clientEnabled", f)             # driver present, Start unreadable

    def test_values_that_fail(self):
        raw = dict(_fx("config.json"), smb1Server=1, mrxsmb10Present=True, mrxsmb10Start=3, llmnrMulticast=1,
                   lapsBackup=0, lapsLegacy=1, rdpNla=0, psV2Version="2.0", runAsPPL=0, wdigest=1,
                   enableLua=0, noAutoUpdate=1, spooler="Stopped")
        f = wi.parse_config(raw)["facts"]
        self.assertIs(f["smb1.serverEnabled"], True)
        self.assertIs(f["smb1.clientEnabled"], True)
        self.assertIs(f["llmnr.disabled"], False)
        self.assertEqual(f["laps.mode"], "legacy")
        self.assertIs(f["rdp.nla"], False)
        self.assertIs(f["ps.v2Present"], True)
        self.assertIs(f["lsa.runAsPPL"], False)
        self.assertIs(f["wdigest.useLogonCredential"], True)
        self.assertIs(f["uac.enabled"], False)
        self.assertIs(f["updates.autoEnabled"], False)
        self.assertIs(f["spooler.running"], False)

    def test_local_admin_names_whitelisted_and_capped(self):
        members = [{"n": f"WS05\\user{i}", "rid500": False, "da": False} for i in range(150)]
        members.insert(0, {"n": "bad<name>", "rid500": False, "da": False})
        raw = dict(_fx("config.json"), laCount=151, laMembers=members)
        f = wi.parse_config(raw)["facts"]
        self.assertEqual(f["localAdmins.count"], 151)
        self.assertEqual(f["localAdmins.nonDefaultCount"], 151)
        self.assertLessEqual(len(f["localAdmins.nonDefault"]), wi.LOCAL_ADMIN_CAP)
        self.assertNotIn("bad<name>", f["localAdmins.nonDefault"])

    def test_empty_or_garbage_output_is_not_evaluated(self):
        # A probe that returned nothing usable must not turn "absent" defaults into facts.
        for raw in (None, {}, [], {"foo": 1}):
            out = wi.parse_config(raw)
            self.assertEqual(out["facts"], {"os.family": "windows"}, raw)
            self.assertIn("llmnr.disabled", out["not_collected"])

    def test_input_not_mutated(self):
        raw = _fx("config.json")
        snap = copy.deepcopy(raw)
        wi.parse_config(raw)
        self.assertEqual(raw, snap)


if __name__ == "__main__":
    unittest.main()
