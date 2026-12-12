#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
# Build the Linux .deb installer for the Axoltek platform (roadmap #3). Run on Debian/Ubuntu with
# dpkg-deb. Installs the platform under /opt/axoltek, depends on system python3 + powershell, and
# creates an /usr/bin/axoltek-gui launcher and a desktop entry. Runtime Python deps are installed
# into a per-install venv by the postinst (no network needed at package-build time).
#
# Usage: tools/packaging/build-deb.sh [VERSION]   (default: ../../VERSION; the build refuses without it)
set -euo pipefail

pkg_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$pkg_dir/../.." && pwd)"
version="${1:-}"
if [ -z "$version" ]; then
  # VERSION is the single product version (tests check it equals axoltek.__version__); never guess one.
  [ -f "$repo/VERSION" ] || { echo "VERSION file not found at $repo/VERSION (refusing to build with a guessed version)." >&2; exit 1; }
  version="$(tr -d '[:space:]' < "$repo/VERSION")"
  [ -n "$version" ] || { echo "VERSION file is empty (refusing)." >&2; exit 1; }
fi
arch="all"
build="$pkg_dir/build/deb"
root="$build/axoltek_${version}_${arch}"
appdir="$root/opt/axoltek"
out="${OUTDIR:-$repo/dist}"

command -v dpkg-deb >/dev/null || { echo "dpkg-deb not found (run on Debian/Ubuntu)."; exit 1; }

echo "[1/4] Staging platform files under $appdir ..."
rm -rf "$build"; mkdir -p "$appdir" "$root/DEBIAN" "$root/usr/bin" "$root/usr/share/applications" "$out"
# SC-08: stage from the leak-gated public export (AXOLTEK_EXPORT_DIR, or run the exporter with pwsh),
# never from the raw working tree. AXOLTEK_ALLOW_WORKTREE=1 is for local test builds only.
src="${AXOLTEK_EXPORT_DIR:-}"
if [ -z "$src" ]; then
  if command -v pwsh >/dev/null 2>&1; then
    src="$build/public-export"
    pwsh -NoProfile -File "$repo/tools/Export-PublicRelease.ps1" -Destination "$src" -Force
  elif [ "${AXOLTEK_ALLOW_WORKTREE:-0}" = "1" ]; then
    echo "WARNING: staging from the working tree (local test build only; do not distribute)." >&2
    src="$repo"
  else
    echo "pwsh not found: run tools/Export-PublicRelease.ps1 and set AXOLTEK_EXPORT_DIR to its output." >&2; exit 1
  fi
fi
[ -d "$src/tools" ] || { echo "public export at $src is missing tools/ (refusing)." >&2; exit 1; }
for item in tools scopes docs examples; do if [ -d "$src/$item" ]; then cp -r "$src/$item" "$appdir/"; fi; done
# Data: every catalogue, policy and schema under data/; the heavy NVD feed (intel-cache/nvd/) and the runtime-only
# vulnerability-content caches (intel-cache/msrc|osv|eol|advisories/: third-party data, never redistributed) are synced post-install.
if [ -d "$src/data" ]; then
  cp -R "$src/data" "$appdir/"
  rm -rf "$appdir/data/intel-cache/nvd" "$appdir/data/intel-cache/msrc" "$appdir/data/intel-cache/osv" "$appdir/data/intel-cache/eol" "$appdir/data/intel-cache/advisories"
fi
find "$appdir" -type d \( -name __pycache__ -o -name tests -o -name .pytest_cache \) -prune -exec rm -rf {} + 2>/dev/null || true
cp "$pkg_dir/runtime-requirements.txt" "$appdir/"
# Legal files (LICENSE Apache-2.0, NOTICE, DISCLAIMER.md): the runtime wheels are installed on the target machine and
# keep their own licence files in the venv's dist-info folders.
python3 "$pkg_dir/collect_licenses.py" --src "$src" --app "$appdir" || { echo "staging the legal files failed (refusing)." >&2; exit 1; }

echo "[2/4] Writing control + maintainer scripts ..."
cat > "$root/DEBIAN/control" <<EOF
Package: axoltek
Version: $version
Section: admin
Priority: optional
Architecture: $arch
Depends: python3 (>= 3.10), python3-venv, python3-pip
Recommends: powershell, nmap
Maintainer: Axoltek <security@axoltek.net>
Description: Axoltek Security Posture & Purple-Team Platform
 Local web GUI that orchestrates authorized security assessments and writes
 plain-language reports. Runs entirely on the operator's machine.
EOF

# postinst builds a per-install venv with the runtime deps (offline if pip cache present).
cat > "$root/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
python3 -m venv /opt/axoltek/venv
/opt/axoltek/venv/bin/pip --version >/dev/null
# SC-07: hash-locked (every package incl. transitive deps), wheels only; no unpinned pip self-upgrade.
/opt/axoltek/venv/bin/pip install --require-hashes --only-binary=:all: -r /opt/axoltek/runtime-requirements.txt
exit 0
EOF
cat > "$root/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
rm -rf /opt/axoltek/venv /opt/axoltek/tools/__pycache__
exit 0
EOF
chmod 0755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm"

echo "[3/4] Launcher + desktop entry ..."
cat > "$root/usr/bin/axoltek-gui" <<'EOF'
#!/bin/sh
exec /opt/axoltek/venv/bin/python /opt/axoltek/tools/packaging/axoltek_launcher.py "$@"
EOF
chmod 0755 "$root/usr/bin/axoltek-gui"
cat > "$root/usr/share/applications/axoltek.desktop" <<EOF
[Desktop Entry]
Name=Axoltek Security Platform
Comment=Local security posture & purple-team GUI
Exec=/usr/bin/axoltek-gui
Terminal=false
Type=Application
Categories=Security;Network;
EOF

echo "[4/4] Building .deb ..."
dpkg-deb --root-owner-group --build "$root" "$out/axoltek_${version}_${arch}.deb"
# P3 (SSDF PS.2.1): checksum file, plus a detached signature when AXOLTEK_GPG_KEY names a signing key.
( cd "$out" && sha256sum "axoltek_${version}_${arch}.deb" > "SHA256SUMS-deb.txt" )
if [ -n "${AXOLTEK_GPG_KEY:-}" ]; then
  gpg --batch --yes --armor --local-user "$AXOLTEK_GPG_KEY" --detach-sign "$out/SHA256SUMS-deb.txt"
else
  echo "WARNING: SHA256SUMS-deb.txt is not signed (set AXOLTEK_GPG_KEY for a release build)."
fi
echo "Done: $out/axoltek_${version}_${arch}.deb"
