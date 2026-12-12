# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors

<#
.SYNOPSIS
  Audits and exports a clean, publication-ready repository package for the public community release.

.DESCRIPTION
  Performs an allowlist-based export of source code, plugins, documentation, synthetic examples, the
  intel-cache seed, scopes and control data. Runs a high-sensitivity leak scanner over EXACTLY the set
  of files that would be published (the allowlist minus the exclusions), verifying:
    - Zero private customer data or live engagement artifacts.
    - Zero local Windows usernames or personal user paths (C:\Users\<name>\).
    - Zero personal host/SSID/name traces (real home host, SSID, maintainer's personal name).
    - Zero real/private LAN addresses outside synthetic ranges.
    - Zero absolute file:// URLs, API keys, tokens, or private SSH keys.
  Strictly excludes (never published):
    - Git history (.git), external binaries (Utilities/), live engagement data (engagement/),
      device firmware (firmware/ -- proprietary and unpublished, not covered by the
      Apache License 2.0), private audit notes (docs/audit-*.md),
      internal dev/handover/roadmap docs, the heavy NVD raw feed (data/intel-cache/nvd/), caches,
      build output, local tool state (.ijfw/, graphify-out/, .reset-receipts/, .claude/).

.PARAMETER Destination
  Target directory for the clean release export (default: artifacts/public-release-preview).

.PARAMETER AuditOnly
  Executes the leak scanner across the would-be-published set without copying files.

.PARAMETER Force
  Overwrites destination directory if it already exists.

.EXAMPLE
  ./Export-PublicRelease.ps1 -AuditOnly
  ./Export-PublicRelease.ps1 -Destination ./artifacts/release-rc1 -Force
#>
[CmdletBinding()]
param(
  [string]$Destination,
  [switch]$AuditOnly = $false,
  [switch]$Force = $false
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $Destination) {
  $Destination = Join-Path $repoRoot "artifacts/public-release-preview"
}

$destPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)

Write-Host "=======================================================================" -ForegroundColor Cyan
Write-Host "  Axoltek Pre-Publication Audit & Clean Release Exporter" -ForegroundColor Cyan
Write-Host "=======================================================================" -ForegroundColor Cyan
Write-Host "Source Root:      $repoRoot" -ForegroundColor Gray
Write-Host "Target Preview:   $destPath" -ForegroundColor Gray
Write-Host "Audit Only:       $($AuditOnly.ToString())" -ForegroundColor Gray
Write-Host ""

# ---------------------------------------------------------------------------
# Step 1: Allowlist Directory and File Selection (single source of truth,
#         shared by both the scanner and the exporter below).
# ---------------------------------------------------------------------------
# LICENSES/ holds the SPDX licence texts (Apache-2.0, MIT, CC0-1.0, CC-BY-4.0, the brand-assets
# LicenseRef and data LicenseRefs) that REUSE.toml, THIRD-PARTY-NOTICES.md and tools/axoltek/home/pack.py
# rely on: it must publish.
$allowlistDirs = @("tools", "plugins", "docs", "examples", "data", "scopes", ".github", ".claude-plugin", "LICENSES")
$allowlistFiles = @(
  "LICENSE", "NOTICE", "DISCLAIMER.md", "CLA.md", "TRADEMARKS.md",
  "THIRD-PARTY-NOTICES.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md",
  "GOVERNANCE.md", "SUPPORT.md",
  "SECURITY.md", "README.md", "QUICKSTART.md", "INSTALL.md",
  "VERSION", "REUSE.toml", "pyproject.toml",
  # SC-06: .gitignore keeps community users' engagement/ output out of their own commits, and the
  # README's double-click launchers must ship.
  ".gitignore", "easy-gui.bat", "easy-gui.ps1", "easy-gui.sh", "easy-run.bat", "easy-run.sh"
)
# Root files that are deliberately NOT published (internal agent/dev instructions; both are also
# git-ignored and untracked for the public release). Every tracked root file must be in
# $allowlistFiles or here (enforced by the test suite).
$excludedRootFiles = @("CLAUDE.md", "AGENTS.md")
# An allowlisted root file that does not exist would silently drop out of the release (for example
# VERSION, which the installer builders read), so a missing one is a hard error.
$missingRootFiles = @($allowlistFiles | Where-Object { -not (Test-Path -LiteralPath (Join-Path $repoRoot $_) -PathType Leaf) })
if ($missingRootFiles.Count -gt 0) {
  Write-Host ("Release blocked: allowlisted root file(s) missing: {0}" -f ($missingRootFiles -join ', ')) -ForegroundColor Red
  exit 1
}
# Licence gate (Apache-2.0): LICENSE must be the Apache License 2.0 text, NOTICE must name the licence and
# carry the attribution line, and LICENSES/Apache-2.0.txt must be present for REUSE.
$licenceProblems = @()
$licenseText = Get-Content -LiteralPath (Join-Path $repoRoot "LICENSE") -Raw -Encoding UTF8
if ($licenseText -notmatch 'Apache License' -or $licenseText -notmatch 'Version 2\.0, January 2004') {
  $licenceProblems += "LICENSE is not the Apache License 2.0 text"
}
$noticeText = Get-Content -LiteralPath (Join-Path $repoRoot "NOTICE") -Raw -Encoding UTF8
if ($noticeText -notmatch 'Apache License, Version 2\.0' -or $noticeText -notmatch 'SPDX-License-Identifier: Apache-2\.0') {
  $licenceProblems += "NOTICE does not name the Apache License, Version 2.0 (SPDX Apache-2.0)"
}
if ($noticeText -notmatch [regex]::Escape('Based on Axoltek (axoltek.net) - Apache-2.0 - https://github.com/axoltek/axoltek')) {
  $licenceProblems += "NOTICE does not carry the attribution line"
}
if (-not (Test-Path -LiteralPath (Join-Path $repoRoot "LICENSES/Apache-2.0.txt") -PathType Leaf)) {
  $licenceProblems += "LICENSES/Apache-2.0.txt is missing"
}
if ($licenceProblems.Count -gt 0) {
  Write-Host ("Release blocked: {0}" -f ($licenceProblems -join '; ')) -ForegroundColor Red
  exit 1
}

# Relative subpaths (posix form) that are inside an allowlisted dir but must NEVER publish.
# Defence in depth: these paths are no longer tracked (firmware docs moved to the private firmware
# repository, internal notes to the git-ignored docs-operator/), but they must never publish even
# if a copy reappears.
$excludeRelPaths = @(
  "data/intel-cache/nvd",            # heavy raw NVD feed (synced post-install)
  "data/intel-cache/msrc",           # runtime-only MSRC CVRF cache (third-party data, never redistributed)
  "data/intel-cache/osv",            # runtime-only OSV.dev cache (third-party data, never redistributed)
  "data/intel-cache/eol",            # runtime-only endoflife.date cache (fetched at runtime)
  "data/intel-cache/advisories",     # runtime-only advisory index + raw copies (publisher terms)
  # Device firmware documents (proprietary and unpublished; not covered by the Apache License 2.0)
  "docs/AXOLTEK-DEVICE-v2.8.md",
  "docs/BT-AUDIO-SPEC.md",
  "docs/DEVICE-2.4-UPGRADE-RUNBOOK.md",
  "docs/DEVICE-INTERACTION-AUDIT.md",
  "docs/smart-home-assist-design.md",
  "docs/smart-home-universal-library.md",
  # Internal maintainer notes, roadmaps, UAT records, audits and reviews
  "docs/HANDOVER.md",
  "docs/IP-REVIEW.md",
  "docs/PLATFORM-ROADMAP-SCOPE.md",
  "docs/ROADMAP-requirements.md",
  "docs/ROADMAP-AI-ADVERSARY-DEFENSE.md",
  "docs/SECURITY-HISTORY-CLEANUP.md",
  "docs/UAT-RESULTS-2026-11-06.md",
  "docs/UAT-RESULTS-2026-11-07.md",
  "docs/audit-2026-10-30.md",
  "docs/research",                   # internal research digests (contain unverified claims)
  "docs/integration",                # internal lane integration notes (AI-adversary defence build)
  # Local agent-tool state (auto-generated per developer machine; not project documentation)
  "tools/CLAUDE.md",
  "tools/AGENTS.md"
)

# Runtime engagement artefact folders (respond lane: deception registers, DB privilege raw output,
# replay plans, response decisions) never publish when they appear OUTSIDE the source packages.
$runtimeDirNames = @("deception", "dbpriv", "replay", "response")
$runtimeDirKeep  = @("tools/axoltek/deception", "tools/axoltek/dbpriv", "tools/axoltek/replay",
                     "tools/axoltek/response", "data/response")
# Private key material never publishes (public keys such as data/keys/*.pub and catalogue .sig files do).
$privateKeyPatterns = @("*.key", "*.pem", "*.pfx", "*.p12")

# ---------------------------------------------------------------------------
# Step 2: High-Sensitivity Leak & Secret Scanner (over the published set only)
# ---------------------------------------------------------------------------
Write-Host ">> Executing High-Sensitivity Leak Scanner (published set only)..." -ForegroundColor Yellow

$allowDirsJson  = ($allowlistDirs  | ConvertTo-Json -Compress)
$allowFilesJson = ($allowlistFiles | ConvertTo-Json -Compress)
$excludeJson    = ($excludeRelPaths | ConvertTo-Json -Compress)
$runtimeNamesJson = ($runtimeDirNames | ConvertTo-Json -Compress)
$runtimeKeepJson  = ($runtimeDirKeep | ConvertTo-Json -Compress)
# SC-03: the maintainer's own deny-list lives in a LOCAL, git-ignored file (never published). Override
# the location with AXOLTEK_LEAK_PATTERNS_FILE. Salted digests also stay local (AXOLTEK_LEAK_HASHES_FILE).
$localPatternsFile = if ($env:AXOLTEK_LEAK_PATTERNS_FILE) { $env:AXOLTEK_LEAK_PATTERNS_FILE } else { Join-Path $repoRoot ".local-audit/leak-patterns.txt" }
$localHashesFile = if ($env:AXOLTEK_LEAK_HASHES_FILE) { $env:AXOLTEK_LEAK_HASHES_FILE } else { Join-Path $repoRoot ".local-audit/leak-hashes.txt" }

$pyAuditCode = @"
import os, re, sys, json, hashlib, subprocess
from pathlib import Path

repo_root = Path(r'$repoRoot')
allow_dirs  = json.loads(r'''$allowDirsJson''')
allow_files = json.loads(r'''$allowFilesJson''')
exclude_rel = set(p.lower() for p in json.loads(r'''$excludeJson'''))
runtime_names = set(p.lower() for p in json.loads(r'''$runtimeNamesJson'''))
runtime_keep = [p.lower() for p in json.loads(r'''$runtimeKeepJson''')]

local_patterns_file = Path(r'$localPatternsFile')
local_hashes_file = Path(r'$localHashesFile')

# Hard-fail leak signatures that must never appear ANYWHERE in the published set (including tests).
# SC-03: the published scanner must not itself publish the identifiers it guards, so the maintainer's
# personal tokens are compared as salted SHA-256 digests against hashed words (and hashed IPv4 /24
# prefixes). Both the digests and the plain-text regexes live in local, git-ignored files.
LEAK_SALT = 'axoltek-leak-v1:'
HASHED_TOKENS = {}
# The digests themselves are private too (a /24 or a short name can be brute-forced from a digest),
# so they live in a git-ignored file next to the regex deny-list: <sha256 hex><TAB>RULE_NAME per line.
if local_hashes_file.is_file():
    for raw in local_hashes_file.read_text(encoding='utf-8', errors='replace').splitlines():
        ln = raw.strip()
        if not ln or ln.startswith('#') or '\t' not in ln:
            continue
        digest, _, label = ln.partition('\t')
        if re.fullmatch(r'[0-9a-f]{64}', digest.strip()):
            HASHED_TOKENS[digest.strip()] = label.strip() or 'PRIVATE_TOKEN'
WORD_RE = re.compile(r'[A-Za-z0-9_]+')
IPV4_PREFIX_RE = re.compile(r'(?<![0-9.])(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}(?![0-9])')
_hash_cache = {}

def hashed_hit(token):
    t = token.lower()
    if t not in _hash_cache:
        _hash_cache[t] = HASHED_TOKENS.get(hashlib.sha256((LEAK_SALT + t).encode('utf-8')).hexdigest())
    return _hash_cache[t]

# SC-09: a personal token must not slip past the scanner just because it is encoded or split.
# Every line is also checked in its URL-decoded, JSON/JS-unescaped, HTML-unescaped and
# string-concatenation-joined forms, and words are also split on '_' (an SSID such as X_Guest).
import html as _html, urllib.parse as _urlparse
_U_ESC = re.compile(r'\\u([0-9a-fA-F]{4})')
_X_ESC = re.compile(r'\\x([0-9a-fA-F]{2})')
_CONCAT = re.compile(r'''["']\s*\+?\s*["']''')

def line_variants(line, join_concat=True):
    yield line
    if '%' in line:
        try:
            yield _urlparse.unquote(line)
        except Exception:
            pass
    if '\\u' in line or '\\x' in line:
        yield _X_ESC.sub(lambda m: chr(int(m.group(1), 16)), _U_ESC.sub(lambda m: chr(int(m.group(1), 16)), line))
    if '&' in line:
        yield _html.unescape(line)
    if join_concat and ('"' in line or "'" in line) and _CONCAT.search(line):
        yield _CONCAT.sub('', line)

def hashed_line_hit(text):
    for w in WORD_RE.findall(text):
        hit = hashed_hit(w)
        if hit:
            return hit
        if '_' in w:
            for part in w.split('_'):
                if part and hashed_hit(part):
                    return hashed_hit(part)
    for pm in IPV4_PREFIX_RE.finditer(text):
        hit = hashed_hit(pm.group(1))
        if hit:
            return hit
    # hardware vendor prefix (first three octets, normalised to aa:bb:cc) of any MAC-shaped value,
    # so a locally-administered or partially masked BSSID of a private network is still caught
    for mm in MAC_PREFIX_RE.finditer(text):
        hit = hashed_hit(':'.join(mm.group(i) for i in (1, 2, 3)))
        if hit:
            return hit
    return None

def read_text_any(fp):
    raw = fp.read_bytes()
    if raw[:2] in (b'\xff\xfe', b'\xfe\xff') or (raw and raw.count(b'\x00') > len(raw) // 4):
        enc = 'utf-16-be' if raw[:2] == b'\xfe\xff' or (len(raw) > 1 and raw[0] == 0) else 'utf-16-le'
        return raw.decode(enc, errors='ignore').lstrip('\ufeff')
    return raw.decode('utf-8', errors='ignore')

def image_metadata_text(fp):
    # Images publish without a pixel scan, but their embedded TEXT metadata (PNG tEXt/zTXt/iTXt/eXIf,
    # JPEG APP1 EXIF/XMP and COM, WebP EXIF/XMP) is extracted and scanned like any text file.
    import zlib
    d = fp.read_bytes()
    out, exif = [], False
    if d[:8] == b'\x89PNG\r\n\x1a\n':
        i = 8
        while i + 8 <= len(d):
            ln = int.from_bytes(d[i:i + 4], 'big'); typ = d[i + 4:i + 8]; body = d[i + 8:i + 8 + ln]
            if typ == b'tEXt':
                out.append(body.replace(b'\x00', b' '))
            elif typ == b'zTXt':
                k = body.find(b'\x00')
                try:
                    out.append(body[:k] + b' ' + zlib.decompress(body[k + 2:]))
                except Exception:
                    out.append(body)
            elif typ == b'iTXt':
                k = body.find(b'\x00'); flag = body[k + 1:k + 2]
                rest = body[k + 3:]; parts = rest.split(b'\x00', 2)
                txt = parts[2] if len(parts) == 3 else rest
                if flag == b'\x01':
                    try:
                        txt = zlib.decompress(txt)
                    except Exception:
                        pass
                out.append(body[:k] + b' ' + txt)
            elif typ == b'eXIf':
                exif = True; out.append(body)
            i += 12 + ln
    elif d[:2] == b'\xff\xd8':
        i = 2
        while i + 4 <= len(d) and d[i] == 0xFF:
            marker = d[i + 1]
            if marker in (0xD9, 0xDA):
                break
            ln = int.from_bytes(d[i + 2:i + 4], 'big'); body = d[i + 4:i + 2 + ln]
            if marker == 0xE1:
                exif = exif or body.startswith(b'Exif'); out.append(body)
            elif marker == 0xFE:
                out.append(body)
            i += 2 + ln
    elif d[:4] == b'RIFF' and d[8:12] == b'WEBP':
        i = 12
        while i + 8 <= len(d):
            typ = d[i:i + 4]; ln = int.from_bytes(d[i + 4:i + 8], 'little'); body = d[i + 8:i + 8 + ln]
            if typ in (b'EXIF', b'XMP '):
                exif = exif or typ == b'EXIF'; out.append(body)
            i += 8 + ln + (ln & 1)
    text = '\n'.join(b.decode('utf-8', errors='ignore') + '\n' + b.decode('utf-16-le', errors='ignore')
                     for b in out)
    return text, exif

# Video (ISO base media: MP4 / M4V / MOV). The compressed frames in 'mdat' are not text: reading them as text
# only produces chance matches of short deny-list words, while frame content is no more scanned than image
# pixels are. What IS scanned is every metadata box (user data, meta/ilst/keys, XMP/uuid, handler names, the
# sample description), and any location box (GPS) blocks like image EXIF does. A file that does not parse as
# ISO base media is refused (fail closed).
VIDEO_META_EXT = ('.mp4', '.m4v', '.mov')
BMFF_CONTAINERS = {b'moov', b'trak', b'mdia', b'minf', b'dinf', b'stbl', b'edts', b'moof', b'traf', b'mvex',
                   b'mfra', b'meco', b'sinf', b'schi'}
BMFF_METADATA = {b'udta', b'meta', b'uuid', b'XMP_', b'hdlr', b'ilst', b'keys', b'cprt', b'stsd'}
BMFF_LOCATION = (b'\xa9xyz', b'loci', b'location.iso6709', b'com.apple.quicktime.location')

def video_metadata_text(fp):
    d = fp.read_bytes()
    if d[4:8] != b'ftyp':
        raise ValueError('not an ISO base media file')
    out = []

    def walk(start, end, depth):
        i = start
        while i + 8 <= end:
            size = int.from_bytes(d[i:i + 4], 'big'); typ = d[i + 4:i + 8]; hdr = 8
            if size == 1:
                size = int.from_bytes(d[i + 8:i + 16], 'big'); hdr = 16
            elif size == 0:
                size = end - i
            if size < hdr or i + size > end or depth > 12:
                raise ValueError('malformed box')
            if typ in BMFF_METADATA:
                out.append(d[i + hdr:i + size])
            elif typ in BMFF_CONTAINERS:
                walk(i + hdr, i + size, depth + 1)
            i += size
        if i != end and d[i:end].strip(b'\x00'):
            raise ValueError('trailing bytes after the last box')

    walk(0, len(d), 0)
    blob = b'\n'.join(out)
    located = any(tag in blob for tag in BMFF_LOCATION[:2]) or any(tag in blob.lower() for tag in BMFF_LOCATION[2:])
    text = '\n'.join(b.decode('utf-8', errors='ignore') + '\n' + b.decode('utf-16-le', errors='ignore')
                     for b in out)
    return text, located

# PDF: refused everywhere EXCEPT the public sample report (docs/samples/, built by tools/Build-SampleReport.ps1
# from the made-up sample engagement). There every Flate stream is inflated and scanned with the raw bytes,
# active content (JavaScript, launch actions, embedded files, forms) is refused, the text layer is decoded and
# scanned when PyMuPDF is installed, and the HTML the PDF was printed from must publish next to it (that HTML is
# scanned as text, so the PDF text is covered even without PyMuPDF). A file that does not parse is refused.
PDF_ALLOWED_PREFIXES = ('docs/samples/',)
PDF_ACTIVE = re.compile(rb'/(?:JavaScript|JS|Launch|EmbeddedFile|EmbeddedFiles|RichMedia|XFA|AcroForm|SubmitForm|ImportData|GoToR|GoToE)\b')
_PDF_STREAM = re.compile(rb'stream\r?\n')

def pdf_decoded_text(fp):
    import zlib
    d = fp.read_bytes()
    if not d.startswith(b'%PDF-'):
        raise ValueError('not a PDF')
    parts, i = [], 0
    while True:
        m = _PDF_STREAM.search(d, i)
        if not m:
            parts.append(d[i:]); break
        end = d.find(b'endstream', m.end())
        if end < 0:
            raise ValueError('unterminated stream')
        head = d[i:m.start()]
        parts.append(head)
        body = d[m.end():end]
        if b'/FlateDecode' in head[-600:]:
            try:
                body = zlib.decompressobj().decompress(body)
            except zlib.error:
                raise ValueError('stream does not inflate')
        parts.append(body)
        i = end + len(b'endstream')
    blob = b'\n'.join(parts)
    active = bool(PDF_ACTIVE.search(blob))
    text = blob.decode('latin-1')
    layer = None
    try:
        import pymupdf as _pm  # optional: decodes the glyph-encoded text layer
        doc = _pm.open(str(fp))
        layer = '\n'.join(pg.get_text() for pg in doc) + '\n' + json.dumps(doc.metadata or {}) + '\n' + (doc.get_xml_metadata() or '')
        doc.close()
    except ImportError:
        layer = None
    return text, layer, active

def scan_blob(rp, text, shown):
    # decoded binary content: personal deny-list, salted digests, credentials and hardware MACs, never echoed
    for line in text.splitlines():
        for v in line_variants(line, join_concat=False):
            for rule, pat in list(LEAK_PATTERNS.items()) + list(CRED_PATTERNS.items()):
                m = pat.search(v)
                if m and m.group(0) not in WHITELIST_TOKENS:
                    issues.append({'file': rp, 'line': 0, 'rule': rule, 'matched': shown})
            hit = hashed_line_hit(v)
            if hit:
                issues.append({'file': rp, 'line': 0, 'rule': hit, 'matched': shown})
        for mm in MAC_RE.finditer(line):
            if real_mac(mm):
                issues.append({'file': rp, 'line': 0, 'rule': 'HARDWARE_MAC', 'matched': '<MAC address>'})
                break

LEAK_PATTERNS = {}
if local_patterns_file.is_file():
    for raw in local_patterns_file.read_text(encoding='utf-8', errors='replace').splitlines():
        ln = raw.strip()
        if not ln or ln.startswith('#'):
            continue
        name, _, rx = ln.partition('\t') if '\t' in ln else ('LOCAL_PATTERN', '', ln)
        try:
            LEAK_PATTERNS['LOCAL:' + name.strip()] = re.compile(rx.strip(), re.IGNORECASE)
        except re.error:
            print('local leak pattern ignored (invalid regex): ' + name.strip(), file=sys.stderr)

# SC-04: a real hardware MAC (universally administered, unicast) ties the repo to a physical device.
MAC_RE = re.compile(r'(?<![0-9A-Fa-f:-])([0-9A-Fa-f]{2})([:-])(?:[0-9A-Fa-f]{2}\2){4}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])')
MAC_ALLOW = {'00:00:00:00:00:00', '00:1a:2b:3c:4d:5e'}  # all-zero + the canonical synthetic fixture value
MAC_ALLOW_PREFIX = ('00:00:5e:00:53:',)                  # RFC 7042 documentation range
MAC_PREFIX_RE = re.compile(r'(?<![0-9A-Fa-f])([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-][0-9A-Fa-fxX*]{2}')

def real_mac(m):
    first = int(m.group(1), 16)
    mac = m.group(0).lower().replace('-', ':')
    if first & 0x03:          # multicast or locally administered (02:.., aa:..): not a vendor identity
        return False
    return mac not in MAC_ALLOW and not mac.startswith(MAC_ALLOW_PREFIX)
# Hard-fail everywhere EXCEPT inside test fixtures, which legitimately carry synthetic
# dummy keys and fake user paths (a C:\Users\<persona>\ path, sk-ant-...dummy, etc.).
CRED_PATTERNS = {
    'API_SECRET':       re.compile(r'\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b'),
    'PRIVATE_SSH_KEY':  re.compile(r'-----BEGIN (?:RSA|OPENSSH|EC|DSA|PGP) PRIVATE KEY-----'),
    'LOCAL_USER_PATH':  re.compile(r'[cC]:[\\/][uU]sers[\\/][A-Za-z0-9_.-]+[\\/]'),
    'ABS_FILE_URL':     re.compile(r'file:///[A-Za-z]:[\\/][Uu]sers[\\/]'),
}
# Advisory only (common doc placeholder; surfaced but not a hard fail).
ADVISORY_PATTERNS = {
    'GENERIC_PRIVATE_IP': re.compile(r'\b192\.168\.1\.\d{1,3}\b'),
}
# Synthetic/example values that are legitimately published.
WHITELIST_TOKENS = {
    'example.com', 'axoltek.net', '127.0.0.1', '::1', '0.0.0.0',
    '10.50.20.15', '10.50.30.15', '198.51.100.23', '203.0.113.88',
}
WHITELIST_SUBSTR = ('192.168.1.0/24',)  # the canonical RFC1918 placeholder /24

def rel(p):
    return os.path.relpath(p, repo_root).replace('\\', '/')

def is_excluded(relpath):
    rl = relpath.lower()
    if any(rl == e or rl.startswith(e + '/') for e in exclude_rel):
        return True
    # runtime engagement folders outside the source packages are dropped by the exporter too
    parts = rl.split('/')
    for i, part in enumerate(parts[:-1]):
        if part in runtime_names:
            prefix = '/'.join(parts[:i + 1])
            if not any(prefix == k or prefix.startswith(k + '/') for k in runtime_keep):
                return True
    return False

# SC-05: local tool state, build output and engagement data never publish, at ANY depth.
PRUNE_DIRS = {'__pycache__', '.pytest_cache', '.git', '.ijfw', '.claude', 'engagement', 'engagements',
              'build', 'dist', 'graphify-out', '.reset-receipts', '.ruff_cache', 'node_modules', '.local-audit'}
# Never published (not copied, not scanned): caches, temp files, logs, private audit notes.
DROP_EXT = ('.pyc', '.tmp', '.log')
# Tracked test fixtures that ARE log files (parser inputs for the detect tests). They are synthetic,
# scanned like any other text file, and must publish or the public test suite fails.
KEEP_LOG_PREFIXES = ('tools/axoltek/tests/fixtures/',)
# Binary types the text scanner cannot inspect. Archives/executables are refused outright (they
# could carry anything); images, fonts and videos publish but are reported as unscanned (their embedded
# metadata is still scanned: IMAGE_META_EXT / VIDEO_META_EXT).
BLOCK_BINARY_EXT = ('.exe', '.dll', '.so', '.dylib', '.zip', '.gz', '.tgz', '.7z', '.tar', '.whl',
                    '.msi', '.jar', '.bin', '.pdf')
UNSCANNED_OK_EXT = ('.png', '.jpg', '.jpeg', '.gif', '.ico', '.woff', '.woff2', '.ttf')
# Pixels are not scanned, but the text metadata embedded in these image types is (SC-09).
IMAGE_META_EXT = ('.png', '.jpg', '.jpeg', '.webp')
# v2.9.8 review: shipped DATA blobs the text scanner cannot read. Each is allowed only at this exact
# path, with this magic and this exact SHA-256 (rebuilding the universal-remote library means re-pinning
# here after libdata.check(); a test keeps the pin equal to the file). Anything else stays blocked.
PINNED_DATA_BLOBS = {
    'tools/axoltek/home/data/universal/all.bin': ('AXLB', '27a0dc4ca772fd54d41b035c1e6035134b9ce21679628e9ec876318e469d3667'),
}

def skip_file(name, relpath):
    if name.lower().startswith('audit-'):
        return True
    if name.lower().endswith(DROP_EXT):
        if not (name.lower().endswith('.log') and relpath.lower().startswith(KEEP_LOG_PREFIXES)):
            return True
    parts = relpath.lower().split('/')
    if any(p in PRUNE_DIRS for p in parts[:-1]):
        return True
    return False

def candidate_paths():
    # Published set = tracked files + new untracked files that are NOT git-ignored (never the
    # working tree wholesale), so ignored agent state / build output can never ride along.
    try:
        out = subprocess.run(['git', '-C', str(repo_root), 'ls-files', '-z', '--cached', '--others',
                              '--exclude-standard'], capture_output=True, check=True, timeout=120).stdout
        rels = sorted({r for r in out.decode('utf-8', errors='replace').split('\0') if r})
        return [r for r in rels if (repo_root / r).is_file()], 'git'
    except Exception:
        rels = []
        for f in allow_files:
            if (repo_root / f).is_file():
                rels.append(f)
        for d in allow_dirs:
            base = repo_root / d
            if not base.is_dir():
                continue
            for root, dirs, files in os.walk(base):
                dirs[:] = [x for x in dirs if x.lower() not in PRUNE_DIRS]
                for name in files:
                    rels.append(rel(Path(root) / name))
        return sorted(set(rels)), 'walk'

def in_allowlist(rp):
    top = rp.split('/', 1)[0]
    if '/' not in rp:
        return rp in allow_files
    return top in allow_dirs

def gather():
    rels, source = candidate_paths()
    print('candidate source: ' + source, file=sys.stderr)
    for rp in rels:
        if not in_allowlist(rp):
            continue
        if is_excluded(rp) or skip_file(rp.rsplit('/', 1)[-1], rp):
            continue
        yield repo_root / rp

def is_test_file(relpath):
    parts = relpath.lower().split('/')
    name = parts[-1]
    return 'tests' in parts or name.startswith('test_') or name.endswith('_test.py')

issues, advisories, scanned, published, unscanned = [], [], 0, [], []

def scan_metadata_text(rp, meta, shown):
    # embedded media metadata: every personal-deny-list regex and salted digest, never echoed
    for v in line_variants(meta):
        for rule, pat in LEAK_PATTERNS.items():
            if pat.search(v):
                issues.append({'file': rp, 'line': 0, 'rule': rule, 'matched': shown})
        hit = hashed_line_hit(v)
        if hit:
            issues.append({'file': rp, 'line': 0, 'rule': hit, 'matched': shown})

for fp in gather():
    rp = rel(fp)
    published.append(rp)
    if fp.name.lower().endswith(('.key', '.pem', '.pfx', '.p12')):
        issues.append({'file': rp, 'line': 0, 'rule': 'PRIVATE_KEY_FILE', 'matched': fp.name[:48]})
        continue
    if rp in PINNED_DATA_BLOBS:
        magic, want = PINNED_DATA_BLOBS[rp]
        blob = fp.read_bytes()
        if blob[:len(magic)] != magic.encode('ascii') or hashlib.sha256(blob).hexdigest() != want:
            issues.append({'file': rp, 'line': 0, 'rule': 'PINNED_BLOB_MISMATCH', 'matched': fp.name[:48]})
        else:
            unscanned.append(rp)
        continue
    if fp.name.lower().endswith('.pdf') and rp.lower().startswith(PDF_ALLOWED_PREFIXES):
        try:
            ptext, player, pactive = pdf_decoded_text(fp)
        except Exception:
            issues.append({'file': rp, 'line': 0, 'rule': 'UNSCANNABLE_BINARY', 'matched': fp.name[:48]})
            continue
        if pactive:
            issues.append({'file': rp, 'line': 0, 'rule': 'PDF_ACTIVE_CONTENT', 'matched': '<script/action/attachment/form>'})
        src_html = fp.with_suffix('.html')
        if not src_html.is_file():
            issues.append({'file': rp, 'line': 0, 'rule': 'PDF_WITHOUT_SCANNED_SOURCE', 'matched': src_html.name[:48]})
        scan_blob(rp, ptext, '<pdf content>')
        if player is not None:
            scan_blob(rp, player, '<pdf text layer>')
        else:
            advisories.append({'file': rp, 'line': 0, 'rule': 'PDF_TEXT_LAYER_VIA_HTML',
                               'matched': 'text layer covered by ' + src_html.name[:48] + ' (install PyMuPDF to decode it too)'})
        unscanned.append(rp)
        continue
    if fp.name.lower().endswith(BLOCK_BINARY_EXT):
        issues.append({'file': rp, 'line': 0, 'rule': 'UNSCANNABLE_BINARY', 'matched': fp.name[:48]})
        continue
    if fp.name.lower().endswith(UNSCANNED_OK_EXT + IMAGE_META_EXT):
        unscanned.append(rp)
        if fp.name.lower().endswith(IMAGE_META_EXT):
            try:
                meta, has_exif = image_metadata_text(fp)
            except Exception:
                meta, has_exif = '', False
            if has_exif:
                # camera/phone EXIF can carry GPS, device serials and owner names: strip before publishing
                issues.append({'file': rp, 'line': 0, 'rule': 'IMAGE_EXIF_METADATA', 'matched': '<EXIF block>'})
            scan_metadata_text(rp, meta, '<image metadata>')
        continue
    if fp.name.lower().endswith(VIDEO_META_EXT):
        try:
            meta, located = video_metadata_text(fp)
        except Exception:
            issues.append({'file': rp, 'line': 0, 'rule': 'UNSCANNABLE_BINARY', 'matched': fp.name[:48]})
            continue
        unscanned.append(rp)
        if located:
            # a recorded location (GPS) ties the video to a place: strip it before publishing
            issues.append({'file': rp, 'line': 0, 'rule': 'VIDEO_LOCATION_METADATA', 'matched': '<location box>'})
        scan_metadata_text(rp, meta, '<video metadata>')
        continue
    scanned += 1
    test_file = is_test_file(rp)
    try:
        content = read_text_any(fp)
    except Exception:
        continue
    active = dict(LEAK_PATTERNS)
    if not test_file:
        active.update(CRED_PATTERNS)
    for idx, line in enumerate(content.splitlines(), 1):
        if any(w in line for w in WHITELIST_SUBSTR):
            line_adv = re.sub(r'192\.168\.1\.0/24', '', line)
        else:
            line_adv = line
        variants = list(line_variants(line))
        # synthetic credential fixtures are deliberately split ("AKIA" + "EXAMPLE...") so they never form a
        # real-looking key; the joined form is therefore checked against the personal deny-list only
        cred_variants = list(line_variants(line, join_concat=False))
        for rule, pat in active.items():
            for v in (variants if rule.startswith('LOCAL:') else cred_variants):
                m = pat.search(v)
                if m and m.group(0) not in WHITELIST_TOKENS:
                    # personal deny-list hits are not echoed (the report itself must not re-leak them)
                    shown = '<personal identifier>' if rule.startswith('LOCAL:') else m.group(0)[:48]
                    issues.append({'file': rp, 'line': idx, 'rule': rule, 'matched': shown})
                    break
        hit_rule = None
        for v in variants:
            hit_rule = hashed_line_hit(v)
            if hit_rule:
                break
        if hit_rule:
            # the matched text is NOT echoed (the report itself must not re-leak it)
            issues.append({'file': rp, 'line': idx, 'rule': hit_rule, 'matched': '<personal identifier>'})
        for mm in MAC_RE.finditer(line):
            if real_mac(mm):
                issues.append({'file': rp, 'line': idx, 'rule': 'HARDWARE_MAC', 'matched': '<MAC address>'})
                break
        for rule, pat in ADVISORY_PATTERNS.items():
            m = pat.search(line_adv)
            if m and m.group(0) not in WHITELIST_TOKENS:
                advisories.append({'file': rp, 'line': idx, 'rule': rule, 'matched': m.group(0)[:48]})

print(json.dumps({'files_scanned': scanned, 'issues': issues, 'advisories': advisories,
                  'files': published, 'unscanned': unscanned,
                  'local_patterns': len([k for k in LEAK_PATTERNS if k.startswith('LOCAL:')])}))
"@

$env:PYTHONPATH = Join-Path $repoRoot "tools"
$auditJson = $pyAuditCode | python -
$auditResult = $auditJson | ConvertFrom-Json

Write-Host ("   Scanned {0} published files for leak signatures." -f $auditResult.files_scanned) -ForegroundColor Gray
if ($auditResult.local_patterns -gt 0) {
  Write-Host ("   Local deny-list: {0} pattern(s) from {1}" -f $auditResult.local_patterns, $localPatternsFile) -ForegroundColor Gray
}
if (@($auditResult.unscanned).Count -gt 0) {
  Write-Host ("   [i] {0} image/font/video file(s) publish with only their metadata scanned (binary content)." -f @($auditResult.unscanned).Count) -ForegroundColor DarkGray
}

if ($auditResult.advisories.Count -gt 0) {
  Write-Host ("   [i] {0} advisory match(es) (generic placeholders -- review, not a hard fail):" -f $auditResult.advisories.Count) -ForegroundColor DarkGray
  foreach ($adv in $auditResult.advisories) {
    Write-Host ("       {0}:{1} [{2}] -> {3}" -f $adv.file, $adv.line, $adv.rule, $adv.matched) -ForegroundColor DarkGray
  }
}

if ($auditResult.issues.Count -gt 0) {
  Write-Warning ("Leak Scanner identified {0} BLOCKING leak(s):" -f $auditResult.issues.Count)
  foreach ($iss in $auditResult.issues) {
    Write-Host ("   [!] {0}:{1} [{2}] -> {3}" -f $iss.file, $iss.line, $iss.rule, $iss.matched) -ForegroundColor Red
  }
  if ($AuditOnly) {
    Write-Host ""
    Write-Host "Audit FAILED: blocking leaks must be scrubbed before release." -ForegroundColor Red
    exit 1
  }
  throw "Release blocked: leak scanner found $($auditResult.issues.Count) blocking leak(s). Scrub and re-run."
} else {
  Write-Host "   [PASS] Zero blocking leaks in the published set." -ForegroundColor Green
}

if ($AuditOnly) {
  Write-Host ""
  Write-Host "Audit completed. Skipping file export (-AuditOnly specified)." -ForegroundColor Cyan
  return
}

# ---------------------------------------------------------------------------
# Step 3: Clean Export Generation
# ---------------------------------------------------------------------------
if (Test-Path $destPath) {
  if (-not $Force) {
    throw "Destination '$destPath' already exists. Use -Force to overwrite."
  }
  Remove-Item -Path $destPath -Recurse -Force
}

New-Item -ItemType Directory -Path $destPath -Force | Out-Null
Write-Host ">> Copying allowlisted release tree to $destPath..." -ForegroundColor Yellow

# SC-05: copy EXACTLY the file list the scanner approved (tracked + non-ignored files under the
# allowlist), never whole directory trees from disk, so ignored agent state or build output cannot
# ride along. Scan set == publish set by construction.
foreach ($relFile in @($auditResult.files)) {
  $srcFile = Join-Path $repoRoot ($relFile -replace '/', [IO.Path]::DirectorySeparatorChar)
  $dstFile = Join-Path $destPath ($relFile -replace '/', [IO.Path]::DirectorySeparatorChar)
  $dstDir = Split-Path -Parent $dstFile
  if (-not (Test-Path -LiteralPath $dstDir)) { New-Item -ItemType Directory -Path $dstDir -Force | Out-Null }
  Copy-Item -LiteralPath $srcFile -Destination $dstFile -Force
}

# Remove excluded subpaths that live inside an allowlisted dir.
foreach ($ex in $excludeRelPaths) {
  $exPath = Join-Path $destPath ($ex -replace '/', [IO.Path]::DirectorySeparatorChar)
  if (Test-Path $exPath) { Remove-Item -Path $exPath -Recurse -Force }
}

# Runtime engagement folders outside the source packages (see $runtimeDirNames).
$destPosixRoot = $destPath.TrimEnd([char]92, '/')
Get-ChildItem -Path $destPath -Directory -Recurse -Force -ErrorAction SilentlyContinue |
  Where-Object { $runtimeDirNames -contains $_.Name.ToLowerInvariant() } |
  ForEach-Object {
    $rtDir = $_
    $relDir = ($rtDir.FullName.Substring($destPosixRoot.Length)).TrimStart([char]92, '/').Replace([string][char]92, '/').ToLowerInvariant()
    $keep = @($runtimeDirKeep | Where-Object { $relDir -eq $_ -or $relDir.StartsWith($_ + '/') })
    if ($keep.Count -eq 0) {
      if (Test-Path -LiteralPath $rtDir.FullName) { Remove-Item -LiteralPath $rtDir.FullName -Recurse -Force }
    }
  }

# Clean unwanted artifacts from destination
$purgePatterns = @("*.pyc", "*.tmp", "*.log", "audit-*.md", "__pycache__", ".pytest_cache") + $privateKeyPatterns
$keepLogRoot = Join-Path $destPath ("tools/axoltek/tests/fixtures" -replace '/', [IO.Path]::DirectorySeparatorChar)
foreach ($pat in $purgePatterns) {
  Get-ChildItem -Path $destPath -Filter $pat -Recurse -Force -ErrorAction SilentlyContinue |
    Where-Object { -not ($pat -eq "*.log" -and $_.FullName.StartsWith($keepLogRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) } |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}

# Belt-and-suspenders: never let these top-level trees survive if somehow copied.
foreach ($stray in @("Utilities", "engagement", "firmware", ".ijfw", "graphify-out", ".reset-receipts", "docs-operator",
                    ".local-audit", "Microsoft", ".ruff_cache", ".claude")) {
  $sp = Join-Path $destPath $stray
  if (Test-Path $sp) { Remove-Item -Path $sp -Recurse -Force }
}

# Self-check: every file the scanner approved must still be in the export after the purges above
# (catches a purge pattern that silently drops a tracked file the published tests need).
$lostFiles = @(@($auditResult.files) | Where-Object {
  -not (Test-Path -LiteralPath (Join-Path $destPath ($_ -replace '/', [IO.Path]::DirectorySeparatorChar)) -PathType Leaf)
} | Where-Object {
  $leaf = ($_ -split '/')[-1]
  # Files the purge removes on purpose (private keys) are not "lost".
  -not (@($privateKeyPatterns | Where-Object { $leaf -like $_ }).Count -gt 0)
} | Where-Object {
  $p = $_
  -not (@($excludeRelPaths | Where-Object { $p -eq $_ -or $p.StartsWith($_ + '/') }).Count -gt 0)
})
if ($lostFiles.Count -gt 0) {
  throw ("Export incomplete: {0} approved file(s) missing from the export: {1}" -f $lostFiles.Count, (($lostFiles | Select-Object -First 10) -join ', '))
}
Write-Host ("   [PASS] Export self-check: all {0} approved files present." -f @($auditResult.files).Count) -ForegroundColor Green

# ---------------------------------------------------------------------------
# Step 4: Generate Release Manifest with SHA-256 Checksums
# ---------------------------------------------------------------------------
Write-Host ">> Generating release-manifest.json with SHA-256 digests..." -ForegroundColor Yellow

$manifestFiles = @()
$exportedFiles = Get-ChildItem -Path $destPath -File -Recurse | Where-Object { $_.Name -ne "release-manifest.json" }

foreach ($f in $exportedFiles) {
  $stream = [System.IO.File]::OpenRead($f.FullName)
  $sha = [System.Security.Cryptography.SHA256]::Create()
  $hashBytes = $sha.ComputeHash($stream)
  $stream.Close()
  $stream.Dispose()
  $hexHash = ($hashBytes | ForEach-Object { "{0:x2}" -f $_ }) -join ""

  $manifestFiles += @{
    path = ($f.FullName.Substring($destPath.Length)).TrimStart('\', '/')
    sha256 = $hexHash
    size_bytes = $f.Length
  }
}

$manifest = @{
  release_version = "1.0.0-rc1"
  exported_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  total_files = $manifestFiles.Count
  files = $manifestFiles
}

$manifestJson = ConvertTo-Json $manifest -Depth 4
$manifestPath = Join-Path $destPath "release-manifest.json"
[System.IO.File]::WriteAllText($manifestPath, $manifestJson, [System.Text.Encoding]::UTF8)

Write-Host ("   Exported {0} clean files with SHA-256 signatures." -f $manifestFiles.Count) -ForegroundColor Green
Write-Host "=======================================================================" -ForegroundColor Cyan
Write-Host "Clean release preview ready for operator inspection at:" -ForegroundColor Cyan
Write-Host "  $destPath" -ForegroundColor White
Write-Host "=======================================================================" -ForegroundColor Cyan
