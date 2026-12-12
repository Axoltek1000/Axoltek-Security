# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""SC-09: the pre-publication leak audit must catch personal identifiers even when they are encoded,
split, in UTF-16, inside image metadata or in git metadata.

The maintainer's real identifiers are NEVER written here: they live only as salted SHA-256 digests and
regexes in the git-ignored .local-audit/ deny-list (a short name or a /24 can be brute-forced from a
digest, so even digests stay out of the published tree). These tests drive the exact scanner code that
tools/Export-PublicRelease.ps1 runs, with SYNTHETIC probe tokens, so any regression in the scanner fails
on every clone, and the full-tree checks run wherever the local deny-list exists."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
EXPORTER = ROOT / "tools" / "Export-PublicRelease.ps1"
SALT = "axoltek-leak-v1:"
PROBE = "qzvprobename"          # synthetic, not a real identifier
PROBE_MAC_PREFIX = "0a:bb:cc"    # synthetic vendor prefix


def _digest(token: str) -> str:
    return hashlib.sha256((SALT + token.lower()).encode("utf-8")).hexdigest()


def _audit_code(repo: Path, patterns: Path, hashes: Path) -> str:
    src = EXPORTER.read_text(encoding="utf-8")
    m = re.search(r'\$pyAuditCode = @"\r?\n(.*?)\r?\n"@', src, re.S)
    assert m, "embedded audit code not found in Export-PublicRelease.ps1"
    code = m.group(1)
    subs = {
        "$repoRoot": str(repo),
        "$allowDirsJson": json.dumps(["docs"]),
        "$allowFilesJson": json.dumps([]),
        "$excludeJson": json.dumps([]),
        "$runtimeNamesJson": json.dumps([]),
        "$runtimeKeepJson": json.dumps([]),
        "$localPatternsFile": str(patterns),
        "$localHashesFile": str(hashes),
    }
    # longest names first so $repoRoot never clobbers a longer variable
    for k in sorted(subs, key=len, reverse=True):
        code = code.replace(k, subs[k])
    assert not re.search(r"\$[A-Za-z]", code), "unsubstituted PowerShell variable in the audit code"
    return code


def _png(text_chunks=()):
    def chunk(typ, body):
        return struct.pack(">I", len(body)) + typ + body + struct.pack(">I", zlib.crc32(typ + body) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    out = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
    for typ, body in text_chunks:
        out += chunk(typ, body)
    return out + chunk(b"IDAT", zlib.compress(b"\x00\x00")) + chunk(b"IEND", b"")


def _jpeg_with_exif(payload: bytes) -> bytes:
    app1 = b"Exif\x00\x00" + payload
    return b"\xff\xd8" + b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + b"\xff\xd9"


@pytest.fixture()
def probe_repo(tmp_path):
    repo = tmp_path / "repo"
    docs = repo / "docs"
    docs.mkdir(parents=True)
    files = {
        "plain.md": f"contact {PROBE} for access\n",
        "url.md": "see https://example.com/?u=%71zvprobename\n",
        "escaped.json": '{"owner": "\\u0071zvprobename"}\n',
        "split.py": f'X = "{PROBE[:4]}" + "{PROBE[4:]}"\n',
        "ssid.md": f"Wi-Fi {PROBE.upper()}_Guest broadcasts\n",
        "mac.md": f"bssid {PROBE_MAC_PREFIX}:xx:xx:xx seen\n",
        "regex.md": "build host qzv-rx-probe-01\n",
        "html.md": "name &#113;zvprobename here\n",
        "clean.md": "nothing personal here\n",
        "fixture.py": 'AWS_KEY = "AKIA" + "EXAMPLE000000009"\n',
    }
    for name, text in files.items():
        (docs / name).write_text(text, encoding="utf-8")
    (docs / "utf16.txt").write_bytes(f"user {PROBE} here".encode("utf-16"))
    (docs / "meta.png").write_bytes(_png([(b"tEXt", b"Author\x00" + PROBE.encode())]))
    (docs / "zmeta.png").write_bytes(_png([(b"zTXt", b"Comment\x00\x00" + zlib.compress(PROBE.encode()))]))
    (docs / "plain.png").write_bytes(_png())
    (docs / "photo.jpg").write_bytes(_jpeg_with_exif(b"MM\x00*" + b"\x00" * 16))
    patterns = tmp_path / "leak-patterns.txt"
    patterns.write_text("# synthetic\nPROBE_RX\tqzv-?rx-?probe\n", encoding="utf-8")
    hashes = tmp_path / "leak-hashes.txt"
    hashes.write_text(f"{_digest(PROBE)}\tPROBE_NAME\n{_digest(PROBE_MAC_PREFIX)}\tPROBE_MAC\n", encoding="utf-8")
    return repo, patterns, hashes


def _run_audit(repo, patterns, hashes):
    code = _audit_code(repo, patterns, hashes)
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    proc = subprocess.run([sys.executable, "-"], input=code.encode("utf-8"), capture_output=True,
                          cwd=str(repo), env=env, timeout=120)
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    return json.loads(proc.stdout.decode("utf-8").strip().splitlines()[-1])


def test_scanner_catches_encoded_split_and_metadata_forms(probe_repo):
    result = _run_audit(*probe_repo)
    by_file = {}
    for iss in result["issues"]:
        by_file.setdefault(iss["file"], set()).add(iss["rule"])
    for name in ("plain.md", "url.md", "escaped.json", "split.py", "ssid.md", "html.md", "utf16.txt",
                 "meta.png", "zmeta.png"):
        assert "PROBE_NAME" in by_file.get("docs/" + name, set()), name
    assert "PROBE_MAC" in by_file.get("docs/mac.md", set())
    assert "LOCAL:PROBE_RX" in by_file.get("docs/regex.md", set())
    assert "IMAGE_EXIF_METADATA" in by_file.get("docs/photo.jpg", set())
    for name in ("clean.md", "plain.png", "fixture.py"):
        assert "docs/" + name not in by_file, (name, by_file.get("docs/" + name))


def _box(typ: bytes, body: bytes) -> bytes:
    return struct.pack(">I", 8 + len(body)) + typ + body


def _mp4(udta: bytes = b"", mdat: bytes = b"\x00" * 64) -> bytes:
    ftyp = _box(b"ftyp", b"isom\x00\x00\x02\x00isomiso2mp41")
    trak = _box(b"trak", _box(b"tkhd", b"\x00" * 84) +
                _box(b"mdia", _box(b"hdlr", b"\x00" * 8 + b"vide" + b"\x00" * 12 + b"VideoHandler\x00")))
    moov = _box(b"moov", _box(b"mvhd", b"\x00" * 100) + trak + (_box(b"udta", udta) if udta else b""))
    return ftyp + moov + _box(b"free", b"") + _box(b"mdat", mdat)


def test_video_metadata_is_scanned_but_compressed_frames_are_not(probe_repo, tmp_path):
    repo, patterns, hashes = probe_repo
    docs = repo / "docs"
    for p in list(docs.iterdir()):
        p.unlink()
    # chance byte runs inside compressed frames that happen to spell a deny-list word must not block
    noise = b"\x01\x9f" + PROBE.encode() + b"\x00\xfe qzv-rx-probe \x00" + bytes(range(256))
    (docs / "clean.mp4").write_bytes(_mp4(udta=_box(b"\xa9too", b"\x00\x08\x00\x00Lavf62"), mdat=noise))
    # a personal identifier in the metadata (comment, XMP) blocks, and a recorded location blocks
    (docs / "comment.mp4").write_bytes(_mp4(udta=_box(b"\xa9cmt", b"\x00\x0c\x00\x00shot by " + PROBE.encode())))
    (docs / "xmp.mov").write_bytes(_mp4(udta=_box(b"XMP_", b"<x:xmpmeta>qzv-rx-probe</x:xmpmeta>")))
    (docs / "located.m4v").write_bytes(_mp4(udta=_box(b"\xa9xyz", b"\x00\x11\x15\xc7+12.3456-098.7654/")))
    # a file that is not ISO base media cannot be inspected: refused (fail closed)
    (docs / "fake.mp4").write_bytes(b"not a video at all " + PROBE.encode())
    (docs / "truncated.mp4").write_bytes(_mp4()[:-10])
    result = _run_audit(repo, patterns, hashes)
    by_file = {}
    for iss in result["issues"]:
        by_file.setdefault(iss["file"], set()).add(iss["rule"])
    assert "docs/clean.mp4" not in by_file, by_file.get("docs/clean.mp4")
    assert "docs/clean.mp4" in result["unscanned"]
    assert "PROBE_NAME" in by_file.get("docs/comment.mp4", set())
    assert "LOCAL:PROBE_RX" in by_file.get("docs/xmp.mov", set())
    assert "VIDEO_LOCATION_METADATA" in by_file.get("docs/located.m4v", set())
    assert by_file.get("docs/fake.mp4") == {"UNSCANNABLE_BINARY"}
    assert by_file.get("docs/truncated.mp4") == {"UNSCANNABLE_BINARY"}
    blob = json.dumps(result["issues"]).lower()
    assert PROBE not in blob and "qzv-rx-probe" not in blob


def test_scanner_never_echoes_personal_matches(probe_repo):
    result = _run_audit(*probe_repo)
    blob = json.dumps(result["issues"]).lower()
    assert PROBE not in blob and "qzv-rx-probe" not in blob and PROBE_MAC_PREFIX not in blob


# ---------------------------------------------------------------------------------------------------
# Whole-repository checks that need no private data (run on every clone)
# ---------------------------------------------------------------------------------------------------
_PNG_OK_CHUNKS = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"iCCP", b"sRGB", b"gAMA", b"cHRM",
                  b"pHYs", b"bKGD", b"sBIT"}


def _tracked_files():
    if shutil.which("git") and (ROOT / ".git").exists():
        out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--cached", "--others",
                              "--exclude-standard"], capture_output=True, check=True).stdout
        return [ROOT / p for p in out.decode("utf-8", "replace").split("\0") if p]
    return [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts]


def test_published_images_carry_no_text_or_exif_metadata():
    bad = []
    for fp in _tracked_files():
        name = fp.name.lower()
        if not fp.is_file() or not name.endswith((".png", ".jpg", ".jpeg", ".webp")):
            continue
        d = fp.read_bytes()
        if d[:8] == b"\x89PNG\r\n\x1a\n":
            i = 8
            while i + 8 <= len(d):
                ln = int.from_bytes(d[i:i + 4], "big"); typ = d[i + 4:i + 8]
                if typ not in _PNG_OK_CHUNKS:
                    bad.append((fp.relative_to(ROOT).as_posix(), typ.decode("latin1")))
                i += 12 + ln
        elif d[:2] == b"\xff\xd8":
            if b"Exif\x00\x00" in d[:65536] or b"http://ns.adobe.com/xap" in d[:65536]:
                bad.append((fp.relative_to(ROOT).as_posix(), "EXIF/XMP"))
        elif d[:4] == b"RIFF" and d[8:12] == b"WEBP":
            if b"EXIF" in d[12:4096] or b"XMP " in d[12:4096]:
                bad.append((fp.relative_to(ROOT).as_posix(), "EXIF/XMP"))
    assert not bad, f"strip image metadata before publishing: {bad[:10]}"


_CONSUMER_MAIL = re.compile(r"@(?:gmail|googlemail|hotmail|outlook|live|yahoo|icloud|me|proton(?:mail)?)\.",
                            re.I)


@pytest.mark.skipif(not ((ROOT / ".git").exists() and shutil.which("git")), reason="no git metadata")
def test_git_identity_is_not_a_personal_mailbox():
    cfg = subprocess.run(["git", "-C", str(ROOT), "config", "--local", "--get", "user.email"],
                         capture_output=True, text=True).stdout.strip()
    assert not _CONSUMER_MAIL.search(cfg)
    log = subprocess.run(["git", "-C", str(ROOT), "log", "--all", "--format=%ae%n%ce"],
                         capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    assert not [ln for ln in log.splitlines() if _CONSUMER_MAIL.search(ln)]


# ---------------------------------------------------------------------------------------------------
# Maintainer machine: the real deny-list over the whole published set, commit metadata included
# ---------------------------------------------------------------------------------------------------
def _local_hashes():
    path = Path(os.environ.get("AXOLTEK_LEAK_HASHES_FILE") or (ROOT / ".local-audit" / "leak-hashes.txt"))
    out = {}
    if path.is_file():
        for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "\t" in ln and not ln.startswith("#"):
                d, _, label = ln.partition("\t")
                if re.fullmatch(r"[0-9a-f]{64}", d.strip()):
                    out[d.strip()] = label.strip()
    return out


@pytest.mark.skipif(not _local_hashes(), reason="maintainer deny-list (.local-audit) not present")
@pytest.mark.skipif(not ((ROOT / ".git").exists() and shutil.which("git")), reason="no git metadata")
def test_commit_metadata_has_no_personal_identifier():
    hashes = _local_hashes()
    log = subprocess.run(["git", "-C", str(ROOT), "log", "--all", "--format=%an %ae %cn %ce%n%B"],
                         capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    cfg = subprocess.run(["git", "-C", str(ROOT), "config", "--local", "--list"],
                         capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    hits = set()
    for text in (log, cfg):
        for w in re.findall(r"[A-Za-z0-9_]+", text):
            for part in {w, *w.split("_")}:
                label = hashes.get(_digest(part))
                if label:
                    hits.add(label)
    assert not hits, f"personal identifiers in git metadata (categories only): {sorted(hits)}"


@pytest.mark.skipif(not _local_hashes(), reason="maintainer deny-list (.local-audit) not present")
@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh not available")
def test_public_release_audit_passes_with_local_deny_list():
    proc = subprocess.run(["pwsh", "-NoProfile", "-File", str(EXPORTER), "-AuditOnly"], capture_output=True,
                          text=True, encoding="utf-8", errors="replace", timeout=900, cwd=str(ROOT))
    tail = "\n".join(ln for ln in proc.stdout.splitlines() if "[!]" in ln)
    assert proc.returncode == 0, tail or proc.stderr[-2000:]
