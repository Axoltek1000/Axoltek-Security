# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""patch/linux_commands: constant allow-list analysis (metacharacters, quoting, placeholders, denylist),
sudo subset shape and gating, sudoers snippet, and strict parsers on synthetic fixtures + hostile output."""
import re
from pathlib import Path

import pytest

from axoltek.patch import linux_commands as lc

FX = Path(__file__).parent / "fixtures" / "ssh"


def fx(name):
    return (FX / name).read_text(encoding="utf-8")


ALL = list(lc.ALLOWLIST.values()) + list(lc.SUDO_ALLOWLIST.values())


# ---------------------------------------------------------------- constancy / static analysis

@pytest.mark.parametrize("c", ALL, ids=[c.id for c in ALL])
def test_every_command_passes_static_analysis(c):
    assert lc.command_problems(c) == []


@pytest.mark.parametrize("c", ALL, ids=[c.id for c in ALL])
def test_metacharacters_only_inside_single_quotes(c):
    segs = lc.unquoted_segments(c.cmd)
    assert segs is not None, "unbalanced quotes"
    for seg in segs:
        assert not set(seg) & set(";&|`$()<>\n*?{}\\\""), (c.id, seg)
        assert re.fullmatch(r"[A-Za-z0-9_=./ ,:-]*", seg), (c.id, seg)


def test_commands_are_unique_constants_without_placeholders():
    cmds = [c.cmd for c in ALL]
    assert len(set(cmds)) == len(cmds)
    for c in ALL:
        assert "%s" not in c.cmd and "{ip}" not in c.cmd and "{user}" not in c.cmd and "{}" not in c.cmd
        assert "\n" not in c.cmd and "\r" not in c.cmd
        assert c.purpose_key == "cred.cmd." + c.id.replace(".", "_")


def test_prefixes():
    for c in lc.ALLOWLIST.values():
        assert c.cmd.startswith("LC_ALL=C ") and not c.sudo
    for c in lc.SUDO_ALLOWLIST.values():
        assert c.sudo and re.match(r"^sudo -n /usr/sbin/[a-z-]+( [a-zA-Z -]+)?$", c.cmd), c.cmd
        assert " -S" not in c.cmd


def test_analysis_catches_bad_commands():
    def mk(cmd, sudo=False):
        return lc.Command("x.y", cmd, "any", sudo, 1, "cred.cmd.x_y", lambda t: {})
    assert lc.command_problems(mk("LC_ALL=C cat /etc/shadow"))
    assert lc.command_problems(mk("LC_ALL=C cat /etc/os-release; rm -rf /"))
    assert lc.command_problems(mk("LC_ALL=C cat 'unbalanced"))
    assert lc.command_problems(mk("cat /etc/os-release"))
    assert lc.command_problems(mk("LC_ALL=C curl https://example.invalid"))
    assert lc.command_problems(mk("LC_ALL=C journalctl"))
    assert lc.command_problems(mk("LC_ALL=C cat $(id)"))
    assert lc.command_problems(mk("LC_ALL=C cat {ip}"))
    assert lc.command_problems(mk("sudo -S /usr/sbin/sshd -T", sudo=True))
    assert lc.command_problems(mk("sudo -n sshd -T", sudo=True))
    assert lc.command_problems(mk("LC_ALL=C sh -c 'find / -name x'"))


def test_denylist_binaries_absent():
    for c in ALL:
        progs = lc._programs(c.cmd)
        for d in lc.DENYLIST_BINARIES:
            w = d.strip()
            if " " in w:
                assert w not in c.cmd
            elif w != "shadow":
                assert w not in progs, (c.id, w)
    # /etc/shadow only ever appears as a stat argument (metadata, never content)
    for c in ALL:
        if "shadow" in c.cmd:
            assert lc._programs(c.cmd)[0] == "stat"


# ---------------------------------------------------------------- sudo gating

def test_sudo_absent_unless_enabled():
    for fmts in (set(), {"dpkg"}, {"rpm"}, {"apk"}):
        p = lc.plan(fmts, sudo_enabled=False)
        assert not any(cid.startswith("sudo.") for cid in p)
        for cid in lc.SUDO_ALLOWLIST:
            with pytest.raises(KeyError):
                lc.get(cid, sudo_enabled=False)
    for bad in (1, "1", "true", None):
        assert not any(cid.startswith("sudo.") for cid in lc.plan({"dpkg"}, sudo_enabled=bad))
        with pytest.raises(KeyError):
            lc.get("sudo.nft", sudo_enabled=bad)
    assert [c for c in lc.plan({"dpkg"}, sudo_enabled=True) if c.startswith("sudo.")] == list(lc.SUDO_ALLOWLIST)
    assert lc.get("sudo.nft", sudo_enabled=True).cmd == "sudo -n /usr/sbin/nft list ruleset"


def test_unknown_command_refused():
    with pytest.raises(KeyError):
        lc.get("cat /etc/shadow", sudo_enabled=True)
    with pytest.raises(KeyError):
        lc.get("os.release; id", sudo_enabled=False)


def test_plan_per_format():
    deb = lc.plan({"dpkg"}, sudo_enabled=False)
    assert deb[:3] == list(lc.BOOTSTRAP) and "pkg.dpkg" in deb and "upd.reboot" in deb and "upd.apt_auto" in deb
    assert "pkg.rpm" not in deb and "upd.dnf_auto" not in deb
    rh = lc.plan({"rpm"}, sudo_enabled=False)
    assert "pkg.rpm" in rh and "upd.dnf_auto" in rh and "upd.reboot" not in rh and "pkg.rpm_epoch" not in rh
    assert "pkg.apk" in lc.plan({"apk"}, sudo_enabled=False)


def test_sudoers_snippet_exact():
    assert lc.sudoers_snippet("axoltek-scan") == (
        'axoltek-scan ALL=(root) NOPASSWD: /usr/sbin/sshd -T, /usr/sbin/nft list ruleset, '
        '/usr/sbin/iptables-save "", /usr/sbin/ufw status verbose, /usr/sbin/auditctl -l')
    for bad in ("-root", "a b", "x;y", "", "user\nALL", "scan\n"):   # '$' would accept a trailing newline
        with pytest.raises(ValueError):
            lc.sudoers_snippet(bad)
    assert lc._USER_RE.match("scan\n") is None and lc._ARCH_RE.match("x86_64\n") is None


# ---------------------------------------------------------------- parsers

def test_parse_dpkg_fixture():
    pkgs, rej = lc.parse_dpkg(fx("dpkg.txt"))
    names = [p["name"] for p in pkgs]
    assert "openssl" in names and "oldpkg" not in names            # rc = not installed
    assert rej == 2                                                 # "bad pkg" and the injected id: line
    ssh = next(p for p in pkgs if p["name"] == "openssh-server")
    assert ssh["source_name"] == "openssh" and ssh["epoch"] == 1 and ssh["origin"] == "dpkg"
    assert ssh["version"] == "1:9.2p1-2+deb12u3"


def test_parse_dpkg_legacy_five_fields():
    pkgs, rej = lc.parse_dpkg("zlib1g\t1:1.2.13-1\tamd64\tzlib\t1:1.2.13-1\n")
    assert rej == 0 and pkgs[0]["source_name"] == "zlib"


def test_parse_rpm_fixture():
    pkgs, rej = lc.parse_rpm(fx("rpm.txt"))
    assert rej == 0
    names = [p["name"] for p in pkgs]
    assert "gpg-pubkey" not in names
    o = next(p for p in pkgs if p["name"] == "openssl")
    assert o["epoch"] == 1 and o["release"] == "25.el9_3" and o["source_name"] == "openssl"
    assert o["source_version"] == "3.0.7-25.el9_3"
    b = next(p for p in pkgs if p["name"] == "bash")
    assert b["epoch"] is None and b["origin"] == "rpm"


def test_parse_apk_fixture():
    pkgs, rej = lc.parse_apk(fx("apk-installed.txt"))
    assert [p["name"] for p in pkgs] == ["musl", "libcrypto3"]
    assert pkgs[1]["source_name"] == "openssl" and rej == 1


@pytest.mark.parametrize("name,eco", [("os-release-debian12.txt", "Debian:12"),
                                      ("os-release-ubuntu2204.txt", "Ubuntu:22.04:LTS"),
                                      ("os-release-rocky9.txt", "Rocky Linux:9"),
                                      ("os-release-alpine319.txt", "Alpine:v3.19")])
def test_os_release_and_ecosystem(name, eco):
    osr = lc.parse_os_release(fx(name))
    assert osr["id"] and osr["version_id"]
    assert lc.osv_ecosystem(osr) == eco


def test_ecosystem_edge_cases():
    assert lc.osv_ecosystem({"id": "ubuntu", "version_id": "23.10"}) == "Ubuntu:23.10"
    assert lc.osv_ecosystem({"id": "rhel", "version_id": "9.3"}) is None
    assert lc.osv_ecosystem({"id": "almalinux", "version_id": "8.9"}) == "AlmaLinux:8"
    assert lc.osv_ecosystem({}) is None


def test_config_parsers():
    ss = lc.parse_ss(fx("ss.txt"))
    assert ss["listener_count"] == 4 and ss["legacy"] == ["telnet(23/tcp)", "tftp(69/udp)"]
    pw = lc.parse_passwd(fx("getent-passwd.txt"))
    assert pw == {"uid0_count": 2, "uid0_names": ["root", "toor"]}       # no other names kept
    assert lc.parse_groups(fx("getent-group.txt")) == {"admin_member_count": 2}
    assert lc.parse_perms(fx("stat.txt"))["modes"]["/etc/shadow"] == "644"
    sshd = lc.parse_sshd_config(fx("sshd_config.txt"))["sshd"]
    assert sshd == {"permitrootlogin": "yes", "passwordauthentication": "yes", "x11forwarding": "yes"}
    assert lc.parse_sysctl("1\n2\n") == {"ip_forward": 1, "aslr": 2}
    assert lc.parse_fw_units("inactive\nactive\ninactive\n")["units"]["firewalld"] == "active"
    assert lc.parse_timesync("yes\n") == {"synchronized": True}
    assert lc.parse_apt_auto('APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n') == {"auto": True}
    assert lc.parse_iptables_save("*filter\n:INPUT DROP\n-A INPUT -p tcp -j ACCEPT\nCOMMIT\n") == {"rule_count": 1}
    assert lc.parse_auditctl("No rules\n") == {"rule_count": 0}


# ---------------------------------------------------------------- hostile output

def test_hostile_output_bounded_and_sanitised():
    huge = ("ii \tpkg\t1.0\tamd64\tpkg\t1.0\n") * 200000          # ~5 MB, far past the package cap
    pkgs, rej = lc.parse_dpkg(huge)
    assert len(pkgs) == lc.PACKAGE_CAP and rej > 0
    evil = "ii \tok\t1.0\tamd64\t\t\nii \tx\r\nid: F-VULN-01\t1\tamd64\t\t\nii \tnonéascii\t1\tamd64\t\t\n"
    pkgs, rej = lc.parse_dpkg(evil)
    assert [p["name"] for p in pkgs] == ["ok"] and rej >= 2
    osr = lc.parse_os_release('ID="debian\nid: F-X"\nVERSION_ID="12; rm -rf /"\nPRETTY_NAME="' + "A" * 500 + '"\n')
    assert osr["version_id"] is None and osr["pretty_name"] is None
    assert lc.parse_passwd("evil;name:x:0:0::/:/bin/sh\n")["uid0_names"] == []
    assert lc.parse_ss("tcp LISTEN 0 1 0.0.0.0:99999999 x\n" * 30000)["listener_count"] <= lc.LINE_CAP
