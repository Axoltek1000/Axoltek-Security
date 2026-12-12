# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Linux firewall connector: one nft set with native element timeouts, reached over OpenSSH (3.5.1, deviation 13).

* The ssh argv is built by :func:`build_argv` from **exactly** the option list of
  :func:`axoltek.patch.ssh_exec.build_argv` (a test compares them) minus ``-n`` and the allow-listed command id,
  which is replaced by one fixed remote command:
  ``sudo -n /usr/sbin/nft add element inet axoltek axoltek_block { <ip> timeout <N>m }`` /
  ``... delete element ...`` / ``... list set inet axoltek axoltek_block``. ``<ip>`` comes from ``ipaddress`` and
  ``<N>`` is an int, so the remote shell never sees a value it could interpret.
* The host key is pinned: before the first ssh call of a run the executor scans the host key through the runner,
  compares it with the connector's ``host_key_pin`` and writes a run-private known_hosts file
  (:func:`write_pinned_known_hosts`); ``StrictHostKeyChecking=yes`` then refuses any other key.
* The private key stays in the SSH agent (``IdentitiesOnly=yes`` with the ``.pub`` half); nothing goes in the vault.
* nft also expires the element by itself (``timeout <N>m``), so the block ends even when this computer is off.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

from axoltek.alerting.connectors.base import Step, rc_out
from axoltek.alerting.connectors.graph import _no, _ok, _phase_keys
from axoltek.alerting.executor import ExecutorError, StepResult

NFT = "sudo -n /usr/sbin/nft"
SET = "inet axoltek axoltek_block"
TEST_VERB = "linux_firewall.block_ip"
#: vault host_key_type values -> ssh_exec.HOSTKEY_ALGORITHMS keys / ssh-keyscan key types
_KEY_TYPE = {"ssh-ed25519": "ssh-ed25519", "ecdsa-sha2-nistp256": "ecdsa-sha2-nistp256",
             "ecdsa-sha2-nistp384": "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521": "ecdsa-sha2-nistp521",
             "rsa-sha2-256": "ssh-rsa", "rsa-sha2-512": "ssh-rsa", "ssh-rsa": "ssh-rsa"}


def add_command(ip: str, minutes: int) -> str:
    a = str(ipaddress.IPv4Address(ip))
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not 1 <= minutes <= 1440:
        raise ExecutorError("timeout is not valid")
    return f"{NFT} add element {SET} {{ {a} timeout {int(minutes)}m }}"


def delete_command(ip: str) -> str:
    return f"{NFT} delete element {SET} {{ {ipaddress.IPv4Address(ip)} }}"


def list_command() -> str:
    return f"{NFT} list set {SET}"


def _key_type(settings: Mapping[str, Any]) -> str:
    kt = _KEY_TYPE.get(str(settings.get("host_key_type", "")))
    if kt is None:
        raise ExecutorError("host key type is not valid")
    return kt


def build_argv(ssh_path: str, settings: Mapping[str, Any], known_hosts: str, remote_command: str) -> List[str]:
    """``ssh_exec.build_argv`` options minus ``-n`` and the command id, then ``remote_command``. RAISES."""
    from axoltek.patch import ssh_exec
    base = ssh_exec.build_argv(ssh_path, user=str(settings.get("user", "")), ip=str(settings.get("host", "")),
                               known_hosts=Path(known_hosts), host_key_type=_key_type(settings),
                               command_id="os.kernel", agent_public_key=Path(str(settings.get("agent_public_key", ""))))
    if "-n" not in base[:6] or base[-3] != "--":
        raise ExecutorError("unexpected ssh option list")
    out = list(base)
    out.remove("-n")
    out[-1] = remote_command
    return out


def keyscan_argv(keyscan_path: str, host: str) -> List[str]:
    from axoltek.patch import ssh_hostkeys
    if str(ipaddress.IPv4Address(host)) != host:
        raise ExecutorError("host is not valid")
    return ssh_hostkeys.keyscan_argv(keyscan_path, host)


def write_pinned_known_hosts(scan_output: str, settings: Mapping[str, Any], path: str) -> bool:
    """Write a known_hosts file with the scanned key ONLY when its fingerprint equals ``host_key_pin``."""
    from axoltek.patch import ssh_hostkeys
    try:
        host = str(settings.get("host", ""))
        pin = str(settings.get("host_key_pin", ""))
        want = _key_type(settings)
        for k in ssh_hostkeys.parse_keyscan(scan_output, host):
            if k.get("keyType") == want and k.get("sha256") == pin.rstrip("="):
                p = Path(path)
                p.parent.mkdir(parents=True, exist_ok=True)
                ssh_hostkeys.write_known_hosts({host: k}, [host], p)
                return True
    except Exception:
        return False
    return False


def _target(verb_id: str, params: Mapping[str, Any]) -> str:
    ip = params.get("host_ip") if verb_id.startswith("network.") else params.get("ip")
    if not isinstance(ip, str) or str(ipaddress.IPv4Address(ip)) != ip:
        raise ExecutorError("address is not valid")
    return ip


def _step(name: str, connector: Any, ctx: Mapping[str, Any], remote: str, template: str,
          *, changes: bool = False) -> Step:
    ssh = (ctx.get("tool_paths") or {}).get("ssh")
    if not ssh:
        raise ExecutorError("ssh client was not found")
    argv = build_argv(ssh, connector.settings, str(ctx.get("known_hosts") or ""), remote)
    return Step(kind="argv", name=name, argv=tuple(argv), tool="ssh", template=template,
                host=str(connector.settings.get("host", "")), changes=changes)


def steps(verb_id: str, phase: str, params: Mapping[str, Any], connector: Any, ctx: Mapping[str, Any]) -> List[Step]:
    lst = _step("list", connector, ctx, list_command(), "nft.list_set")
    if phase in ("test", "precheck", "verify", "read"):
        return [lst]
    ip = _target(verb_id, params)
    if phase == "execute":
        if verb_id in ("linux_firewall.block_ip", "network.isolate_host"):
            return [_step("add", connector, ctx, add_command(ip, params["ttl_minutes"]), "nft.add_element",
                          changes=True)]
        return [_step("delete", connector, ctx, delete_command(ip), "nft.delete_element", changes=True)]
    raise ExecutorError("phase is not available for this verb")


def element_present(output: str, ip: str) -> Optional[bool]:
    """True / False when the set listing could be read, None otherwise."""
    if "axoltek_block" not in output or "flags timeout" not in output:
        return None
    return re.search(r"(?<![0-9.])" + re.escape(ip) + r"(?![0-9.])", output) is not None


def parse(verb_id: str, phase: str, results: Mapping[str, Any], params: Mapping[str, Any],
          ctx: Dict[str, Any]) -> StepResult:
    ok_key, no_key = _phase_keys(phase)
    if phase == "test":
        rc, out = rc_out(results.get("list"))
        good = rc == 0 and "axoltek_block" in out
        return _ok(ok_key, observed={"reachable": True}) if good else _no(no_key, observed={"rc": rc})
    block = verb_id in ("linux_firewall.block_ip", "network.isolate_host")
    if phase == "execute":
        rc, _ = rc_out(results.get("add" if block else "delete"))
        return _ok(ok_key, changed=True) if rc == 0 else _no(no_key, changed=False, observed={"rc": rc})
    rc, out = rc_out(results.get("list"))
    present = element_present(out, _target(verb_id, params)) if rc == 0 else None
    if present is None:
        return _no(no_key, observed={"rc": rc})
    obs = {"present": present}
    if phase == "read":
        return _ok(ok_key, observed={**obs, "counter_move": not present})
    if phase == "precheck":
        return _ok(ok_key, observed=obs) if (not present or not block) else _no(no_key, observed=obs)
    return _ok(ok_key, observed=obs) if present is block else _no(no_key, observed=obs)
