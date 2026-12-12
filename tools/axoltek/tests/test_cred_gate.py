# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""safety/cred_gate.CredentialGate: one decision table run for BOTH credentialed collector kinds
(``domain`` = Windows WinRM, ``linux`` = SSH) so the two collectors can never drift apart, plus the
per-host refusal table, the per-host/per-command re-check, the sudo double opt-in and anchoring.
Synthetic data only (RFC 1918 addresses, example.invalid names); no target is ever contacted."""
import base64
import copy
import datetime
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from axoltek.guard.evidence import write_anchored
from axoltek.safety import cred_gate
from axoltek.safety.authorization import record_sha256
from axoltek.safety.cred_gate import CredentialGate

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 11, 28, 3, 0, 0, tzinfo=UTC)
F = "%Y-%m-%dT%H:%M:%S+00:00"
KINDS = ("domain", "linux")
PIN_HOST = "10.0.0.10"


def _iso(dt):
    return dt.strftime(F)


def _record(**over):
    rec = {
        "schema": "axoltek.authorization/1",
        "authorizer": {"name": "A. Example", "role": "IT Manager", "organisation": "Example Ltd"},
        "authority_basis": "owner",
        "delegation_ref": None,
        "signed_document": {"ref": "RoE-TEST-001", "sha256": "cd" * 32, "date": "2026-11-20"},
        "valid_from": _iso(NOW - datetime.timedelta(days=1)),
        "valid_to": _iso(NOW + datetime.timedelta(days=7)),
        "credentialed": {
            "windows": {"hosts": [], "cidrs": ["10.0.0.0/24"], "account_label": "svc-read", "method": "winrm-https"},
            "linux": {"hosts": [], "cidrs": ["10.0.0.0/24"], "account_label": "scan", "method": "ssh-agent"},
        },
        "third_party_systems": [
            {"system": "Hosted app", "owner": "Vendor Example", "hosts": ["10.0.0.50"], "cidrs": [], "consent_ref": ""},
            {"system": "Hosted ERP", "owner": "Vendor Example", "hosts": ["10.0.0.60"], "cidrs": [],
             "consent_ref": "VEND-CONSENT-7"},
        ],
        "aup_text_version": "2026-11",
        "recorded_by": "operator-1",
        "recorded_at": _iso(NOW - datetime.timedelta(days=2)),
    }
    rec.update(over)
    return rec


def _scope():
    return {
        "authorizedBy": "A. Example (IT Manager)",
        "inScopeCidrs": ["10.0.0.0/24"],
        "outOfScope": ["10.0.0.200/29"],
        "window": {"start": _iso(NOW - datetime.timedelta(hours=1)), "end": _iso(NOW + datetime.timedelta(hours=8))},
        "credentialedScope": {"domain": {"name": "corp.example.invalid", "authorized": True},
                              "linux": {"authorized": True, "sudoAllowed": False}},
        "authorization": _record(),
    }


def _key_blob(seed: str) -> str:
    return base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + hashlib.sha256(seed.encode()).digest()).decode()


def _fingerprint(blob: str) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip("=")


def _write_pins(eng: Path, hosts=(PIN_HOST,), anchor=True):
    pins = []
    for h in hosts:
        blob = _key_blob(h)
        pins.append({"host": h, "keyType": "ssh-ed25519", "key": blob, "sha256": _fingerprint(blob),
                     "approvedAt": "2026-11-27T02:40:00Z", "approvedVia": "gui", "scanToken": "tok", "replaces": None})
    data = (json.dumps({"schema": "axoltek.ssh-pins/1", "pins": pins}, indent=2) + "\n").encode("utf-8")
    (eng / "credentialed").mkdir(parents=True, exist_ok=True)
    (eng / cred_gate.PINS_REL).write_bytes(data)
    if anchor:
        write_anchored(eng, "evidence/credentialed/pins/ssh-host-keys-0001.json", data, "ssh_hostkey_pins")


def _mk(td, scope=None, pins=True):
    eng = Path(td)
    if scope is not False:
        (eng / "scope.json").write_text(json.dumps(_scope() if scope is None else scope), encoding="utf-8")
    if pins:
        _write_pins(eng)
    return eng


def _fake_resolver(name):
    """Deterministic stand-in for DNS: 'gone.*' names do not resolve, everything else resolves to nothing."""
    if name.startswith("gone."):
        raise OSError("name does not resolve")
    return []


def _gate(eng, kind, tier=2, resolver=None, now=NOW, environ=None):
    return CredentialGate(eng, kind, tier, resolver=resolver or _fake_resolver, now_fn=lambda: now,
                          environ=environ or {})


def _set(path, value):
    """Mutator: set (or delete, with _DEL) scope[path...]. Path segments "KIND" / "PLATFORM" are replaced by
    the collector kind / its authorization platform, so one table row covers both collectors."""
    def f(scope, kind, platform):
        real = [kind if k == "KIND" else platform if k == "PLATFORM" else k for k in path]
        cur = scope
        for k in real[:-1]:
            cur = cur[k]
        if value is _DEL:
            cur.pop(real[-1], None)
        else:
            cur[real[-1]] = value
        return scope
    return f


_DEL = object()


def _ext_stop(scope, kind, platform):
    scope["stopFlagPath"] = "__EXT_STOP__"   # replaced with a real temp path that exists
    return scope


def _unresolvable(scope, kind, platform):
    scope["outOfScope"] = ["gone.example.invalid"]
    return scope


_NOSCOPE = "NOSCOPE"

# (case name, scope mutator(scope, kind, platform) or None, extra setup(eng) or None, tier, expected code)
DECISION_TABLE = [
    ("valid", None, None, 2, None),
    ("tier1", None, None, 1, "tier"),
    ("tier_not_int", None, None, "abc", "tier"),
    ("stop_file", None, lambda e: (e / "STOP").write_text("x", encoding="utf-8"), 2, "stop"),
    ("stop_flag_path", _ext_stop, None, 2, "stop"),
    ("scope_missing", _NOSCOPE, None, 2, "scope"),
    ("authorized_string_true", _set(["credentialedScope", "KIND", "authorized"], "true"), None, 2, "not_authorized"),
    ("authorized_string_false", _set(["credentialedScope", "KIND", "authorized"], "false"), None, 2,
     "not_authorized"),
    ("authorized_absent", _set(["credentialedScope", "KIND"], _DEL), None, 2, "not_authorized"),
    ("record_missing", _set(["authorization"], _DEL), None, 2, "authorization"),
    ("record_not_dict", _set(["authorization"], "signed"), None, 2, "authorization"),
    ("record_placeholder", _set(["authorization", "authorizer", "name"], "REPLACE - approver"), None, 2,
     "authorization"),
    ("record_expired", _set(["authorization", "valid_to"], _iso(NOW - datetime.timedelta(minutes=1))), None, 2,
     "authorization"),
    ("record_not_yet_valid", _set(["authorization", "valid_from"], _iso(NOW + datetime.timedelta(minutes=1))),
     None, 2, "authorization"),
    ("record_delegated_no_ref", _set(["authorization", "authority_basis"], "delegated"), None, 2, "authorization"),
    ("record_platform_missing", _set(["authorization", "credentialed", "PLATFORM"], _DEL), None, 2,
     "authorization"),
    ("record_platform_empty", _set(["authorization", "credentialed", "PLATFORM", "cidrs"], []), None, 2,
     "authorization"),
    ("window_missing", _set(["window"], _DEL), None, 2, "window"),
    ("window_expired", _set(["window"], {"start": "2020-01-01T00:00:00+00:00", "end": "2020-01-02T00:00:00+00:00"}),
     None, 2, "window"),
    ("window_zoneless", _set(["window"], {"start": "2026-11-27T00:00:00", "end": "2026-11-29T00:00:00"}), None, 2,
     "window"),
    ("blackout", _set(["window", "blackouts"], [
        {"start": _iso(NOW - datetime.timedelta(minutes=5)), "end": _iso(NOW + datetime.timedelta(minutes=5)),
         "reason": "change freeze"}]), None, 2, "window"),
    ("retention_past", None, lambda e: (e / "retention.json").write_text('{"destroyBy": "2020-01-01"}',
                                                                          encoding="utf-8"), 2, "retention"),
    ("outofscope_name_unresolvable", _unresolvable, None, 2, "exclusions"),
]


class DecisionTableTests(unittest.TestCase):
    """The same scope cases decide identically for the Windows and the Linux collector."""

    def _run_case(self, kind, mut, setup, tier):
        with tempfile.TemporaryDirectory() as td:
            if mut == _NOSCOPE:
                eng = _mk(td, scope=False)
            else:
                scope = _scope()
                if mut is not None:
                    scope = mut(scope, kind, cred_gate.PLATFORM_FOR_KIND[kind])
                if scope.get("stopFlagPath") == "__EXT_STOP__":
                    ext = Path(td) / "ext-stop.flag"
                    ext.write_text("stop", encoding="utf-8")
                    scope["stopFlagPath"] = str(ext)
                eng = _mk(td, scope=scope)
            if setup:
                setup(eng)
            g = _gate(eng, kind, tier=tier)
            why = g.preflight()
            return g.refusal_code, why

    def test_decision_table_both_kinds(self):
        for name, mut, setup, tier, expected in DECISION_TABLE:
            for kind in KINDS:
                with self.subTest(case=name, kind=kind):
                    code, why = self._run_case(kind, mut, setup, tier)
                    self.assertEqual(code, expected, f"{name}/{kind}: {why}")
                    if expected is None:
                        self.assertIsNone(why)
                    else:
                        self.assertTrue(why and isinstance(why, str))
                        self.assertFalse(why.startswith("cred."), why)   # a rendered sentence, not a raw key

    def test_kinds_decide_identically(self):
        for name, mut, setup, tier, _expected in DECISION_TABLE:
            codes = {kind: self._run_case(kind, mut, setup, tier)[0] for kind in KINDS}
            self.assertEqual(codes["domain"], codes["linux"], name)

    def test_unknown_kind_refused(self):
        with tempfile.TemporaryDirectory() as td:
            g = _gate(_mk(td), "cloud")
            self.assertIsNotNone(g.preflight())
            self.assertEqual(g.refusal_code, "kind")

    def test_linux_pin_store_tamper_refuses_only_linux(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk(td)
            p = eng / cred_gate.PINS_REL
            p.write_bytes(p.read_bytes().replace(b'"tok"', b'"tok2"'))   # live file no longer matches the anchor
            gl = _gate(eng, "linux")
            self.assertIsNotNone(gl.preflight())
            self.assertEqual(gl.refusal_code, "pins")
            self.assertIsNone(_gate(eng, "domain").preflight())

    def test_linux_without_pin_file_passes_preflight(self):
        with tempfile.TemporaryDirectory() as td:
            g = _gate(_mk(td, pins=False), "linux")
            self.assertIsNone(g.preflight())
            # ...but no host is contactable without a pin.
            self.assertIsNotNone(g.host_refusal(PIN_HOST))
            self.assertIsNone(g.host_refusal(PIN_HOST, require_pin=False))

    def test_pin_file_changed_after_preflight_is_not_trusted(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk(td)
            g = _gate(eng, "linux")
            self.assertIsNone(g.preflight())
            self.assertIsNone(g.host_refusal(PIN_HOST))
            # Swap in an unanchored pin file that adds 10.0.0.11 after preflight: host_refusal must keep
            # using the pins verified in preflight, so the new host stays refused.
            _write_pins(eng, hosts=(PIN_HOST, "10.0.0.11"), anchor=False)
            self.assertIn("identity has not been confirmed", g.host_refusal("10.0.0.11"))
            self.assertIsNone(g.host_refusal(PIN_HOST))
            # A fresh preflight sees the tampered file and refuses.
            g2 = _gate(eng, "linux")
            self.assertIsNotNone(g2.preflight())
            self.assertEqual(g2.refusal_code, "pins")

    def test_preflight_reads_pin_file_once_and_checks_those_bytes(self):
        """The full integrity check (manifest, signed slice binding, per-pin fingerprints) must run on the
        exact bytes the gate parses: one read, so a swap between two reads cannot pass."""
        from unittest import mock
        from axoltek.patch import ssh_hostkeys
        with tempfile.TemporaryDirectory() as td:
            eng = _mk(td)
            real_read = Path.read_bytes
            reads = []

            def counting_read(self):
                if self.name == "ssh-host-keys.json" and self.parent.name == "credentialed":
                    reads.append(1)
                return real_read(self)
            checked = []
            real_check = ssh_hostkeys.pins_integrity_issue_bytes

            def spy(e, raw, **kw):
                checked.append(raw)
                return real_check(e, raw, **kw)
            with mock.patch.object(Path, "read_bytes", counting_read), \
                    mock.patch.object(ssh_hostkeys, "pins_integrity_issue_bytes", side_effect=spy):
                g = _gate(eng, "linux")
                self.assertIsNone(g.preflight())
            self.assertEqual(len(reads), 1)
            self.assertEqual(checked, [(eng / cred_gate.PINS_REL).read_bytes()])
            self.assertEqual(set(g._pins), {PIN_HOST})

    def test_distributed_binding_is_enforced_on_the_parsed_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            scope = _scope()
            scope["distributedCollector"] = {"sshPinsSha256": "0" * 64}   # signed slice binds other pins
            eng = _mk(td, scope=scope)
            g = _gate(eng, "linux")
            self.assertIsNotNone(g.preflight())
            self.assertEqual(g.refusal_code, "pins")
            self.assertEqual(g._pins, {})


class HostRefusalTests(unittest.TestCase):
    TABLE = [
        ("10.0.0.10", None),                  # in scope, covered by the record (and pinned for linux)
        ("10.0.0.201", "out_of_scope"),       # inside the outOfScope /29
        ("192.168.5.5", "out_of_scope"),      # outside inScopeCidrs
        ("10.0.0.50", "third_party"),         # third-party system with no consent reference
        ("10.0.0.300", "not_ipv4"),
        ("10.0.0.10; whoami", "not_ipv4"),
        ("", "not_ipv4"),
    ]

    def test_host_table_both_kinds(self):
        for kind in KINDS:
            with tempfile.TemporaryDirectory() as td:
                g = _gate(_mk(td), kind)
                self.assertIsNone(g.preflight())
                for ip, expected in self.TABLE:
                    with self.subTest(kind=kind, ip=ip):
                        why = g.host_refusal(ip)
                        if expected is None:
                            self.assertIsNone(why)
                            self.assertTrue(g.host_allowed(ip))
                        else:
                            self.assertIsNotNone(why)
                            self.assertFalse(g.host_allowed(ip))

    def test_consented_third_party_allowed(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk(td)
            _write_pins(eng, hosts=(PIN_HOST, "10.0.0.60"))
            for kind in KINDS:
                g = _gate(eng, kind)
                self.assertIsNone(g.preflight())
                self.assertIsNone(g.host_refusal("10.0.0.60"), kind)

    def test_in_scope_but_not_covered_by_record(self):
        s = _scope()
        for plat in ("windows", "linux"):
            s["authorization"]["credentialed"][plat]["cidrs"] = []
            s["authorization"]["credentialed"][plat]["hosts"] = ["10.0.0.11"]
        with tempfile.TemporaryDirectory() as td:
            eng = _mk(td, scope=s)
            _write_pins(eng, hosts=(PIN_HOST, "10.0.0.11"))
            for kind in KINDS:
                g = _gate(eng, kind)
                self.assertIsNone(g.preflight())
                self.assertIn("authorization record", g.host_refusal(PIN_HOST))
                self.assertIsNone(g.host_refusal("10.0.0.11"))

    def test_resolved_outofscope_name_excluded(self):
        s = _scope()
        s["outOfScope"] = ["dc01.example.invalid"]
        with tempfile.TemporaryDirectory() as td:
            eng = _mk(td, scope=s)
            for kind in KINDS:
                g = _gate(eng, kind, resolver=lambda n: [PIN_HOST] if n == "dc01.example.invalid" else [])
                self.assertIsNone(g.preflight())
                self.assertIsNotNone(g.host_refusal(PIN_HOST))

    def test_linux_requires_pin_domain_does_not(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk(td)
            gl, gd = _gate(eng, "linux"), _gate(eng, "domain")
            self.assertIsNone(gl.preflight())
            self.assertIsNone(gd.preflight())
            self.assertIn("identity has not been confirmed", gl.host_refusal("10.0.0.11"))
            self.assertIsNone(gl.host_refusal("10.0.0.11", require_pin=False))
            self.assertIsNone(gd.host_refusal("10.0.0.11"))

    def test_host_refusal_before_preflight(self):
        with tempfile.TemporaryDirectory() as td:
            g = _gate(_mk(td), "domain")
            self.assertIsNotNone(g.host_refusal(PIN_HOST))


class RecheckTests(unittest.TestCase):
    def test_check_before_preflight_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNotNone(_gate(_mk(td), "domain").check())

    def test_check_catches_stop_window_and_valid_to(self):
        for kind in KINDS:
            with tempfile.TemporaryDirectory() as td:
                eng = _mk(td)
                clock = [NOW]
                g = CredentialGate(eng, kind, 2, resolver=lambda n: [], now_fn=lambda: clock[0], environ={})
                self.assertIsNone(g.preflight())
                self.assertIsNone(g.check())
                (eng / "STOP").write_text("x", encoding="utf-8")
                self.assertIn("STOP", g.check())
                (eng / "STOP").unlink()
                clock[0] = NOW + datetime.timedelta(hours=9)        # past window.end
                self.assertIn("window", g.check())

    def test_check_catches_record_valid_to_inside_window(self):
        s = _scope()
        s["authorization"]["valid_to"] = _iso(NOW + datetime.timedelta(hours=1))
        with tempfile.TemporaryDirectory() as td:
            eng = _mk(td, scope=s)
            clock = [NOW]
            g = CredentialGate(eng, "domain", 2, resolver=lambda n: [], now_fn=lambda: clock[0])
            self.assertIsNone(g.preflight())
            clock[0] = NOW + datetime.timedelta(hours=2)            # window still open, record expired
            self.assertIn("valid_to", g.check())


class SudoTests(unittest.TestCase):
    def test_double_opt_in(self):
        cases = [(True, "1", True), (True, None, False), (False, "1", False), ("true", "1", False),
                 (True, "yes", False), (None, "1", False)]
        for allowed, env, expected in cases:
            s = _scope()
            if allowed is None:
                s["credentialedScope"]["linux"].pop("sudoAllowed")
            else:
                s["credentialedScope"]["linux"]["sudoAllowed"] = allowed
            environ = {} if env is None else {"AXOLTEK_SSH_SUDO": env}
            with self.subTest(allowed=allowed, env=env):
                self.assertEqual(cred_gate.sudo_enabled(s, environ), expected)
                with tempfile.TemporaryDirectory() as td:
                    eng = _mk(td, scope=s)
                    self.assertEqual(_gate(eng, "linux", environ=environ).sudo, expected)
                    self.assertFalse(_gate(eng, "domain", environ=environ).sudo)


class AnchorTests(unittest.TestCase):
    def test_anchor_requires_preflight(self):
        with tempfile.TemporaryDirectory() as td:
            g = _gate(_mk(td), "domain", tier=1)
            g.preflight()
            with self.assertRaises(RuntimeError):
                g.anchor("20261128T030000Z-a1b2c3")

    def test_anchor_writes_snapshot_manifest_and_log(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk(td, pins=False)
            g = _gate(eng, "domain")
            self.assertIsNone(g.preflight())
            digest = g.anchor("20261128T030000Z-a1b2c3")
            self.assertEqual(digest, record_sha256(_scope()["authorization"]))
            snap = eng / "evidence" / "credentialed" / "20261128T030000Z-a1b2c3" / "authorization-record.json"
            self.assertEqual(hashlib.sha256(snap.read_bytes()).hexdigest(), digest)
            last = json.loads((eng / "evidence" / "evidence-manifest.jsonl").read_text(encoding="utf-8").splitlines()[-1])
            self.assertEqual((last["kind"], last["sha256"]), ("authorization_record", digest))
            self.assertIn(f"authorization record sha256 {digest}", (eng / "activity-log.md").read_text(encoding="utf-8"))

    def test_anchor_rejects_path_traversal_run_id(self):
        with tempfile.TemporaryDirectory() as td:
            g = _gate(_mk(td, pins=False), "domain")
            self.assertIsNone(g.preflight())
            for bad in ("../x", "a/b", "..", ""):
                with self.assertRaises(ValueError):
                    g.anchor(bad)


class ReexportTests(unittest.TestCase):
    def test_remote_patch_reexports_old_names(self):
        from axoltek.patch import remote_patch
        self.assertIs(remote_patch.window_issue, cred_gate.window_issue)
        self.assertIs(remote_patch.stop_issue, cred_gate.stop_issue)
        self.assertIs(remote_patch.retention_issue, cred_gate.retention_issue)
        self.assertIs(remote_patch.excluded_addresses, cred_gate.excluded_addresses)
        self.assertIs(remote_patch._ip_in_scope, cred_gate.ip_in_scope)
        self.assertIs(remote_patch._default_resolver, cred_gate.default_resolver)

    def test_load_scope_tolerates_bad_files(self):
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td)
            self.assertEqual(cred_gate.load_scope(eng), {})
            (eng / "scope.json").write_text("[1,2]", encoding="utf-8")
            self.assertEqual(cred_gate.load_scope(eng), {})
            (eng / "scope.json").write_bytes(b"\xef\xbb\xbf" + json.dumps({"a": 1}).encode())
            self.assertEqual(cred_gate.load_scope(eng), {"a": 1})

    def test_scope_is_not_mutated(self):
        with tempfile.TemporaryDirectory() as td:
            eng = _mk(td)
            before = (eng / "scope.json").read_bytes()
            g = _gate(eng, "linux")
            g.preflight()
            g.host_refusal(PIN_HOST)
            self.assertEqual((eng / "scope.json").read_bytes(), before)
            self.assertEqual(copy.deepcopy(g.scope), json.loads(before))


if __name__ == "__main__":
    unittest.main()
