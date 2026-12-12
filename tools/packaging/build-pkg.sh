#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
# Build the macOS .pkg installer for the Axoltek platform (roadmap #3). Run on macOS with pkgbuild
# (Xcode command-line tools). Installs the platform under /usr/local/axoltek, depends on a system
# python3, and creates a /usr/local/bin/axoltek-gui launcher. Runtime Python deps go into a per-
# install venv via the package postinstall script.
#
# Usage: tools/packaging/build-pkg.sh [VERSION]   (default: ../../VERSION; the build refuses without it)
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
build="$pkg_dir/build/pkg"
payload="$build/payload"
scripts="$build/scripts"
appdir="$payload/usr/local/axoltek"
out="${OUTDIR:-$repo/dist}"
identifier="net.axoltek.platform"

command -v pkgbuild >/dev/null || { echo "pkgbuild not found (run on macOS with Xcode CLT)."; exit 1; }

echo "[1/3] Staging payload under $appdir ..."
rm -rf "$build"; mkdir -p "$appdir" "$scripts" "$payload/usr/local/bin" "$out"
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
for item in tools scopes docs examples; do if [ -d "$src/$item" ]; then cp -R "$src/$item" "$appdir/"; fi; done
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

cat > "$payload/usr/local/bin/axoltek-gui" <<'EOF'
#!/bin/sh
exec /usr/local/axoltek/venv/bin/python /usr/local/axoltek/tools/packaging/axoltek_launcher.py "$@"
EOF
chmod 0755 "$payload/usr/local/bin/axoltek-gui"

echo "[2/3] postinstall (per-install venv) ..."
cat > "$scripts/postinstall" <<'EOF'
#!/bin/sh
set -e
PY="$(command -v python3 || true)"
[ -n "$PY" ] || { echo "python3 is required (install from python.org or Homebrew)"; exit 1; }
"$PY" -m venv /usr/local/axoltek/venv
/usr/local/axoltek/venv/bin/pip --version >/dev/null
# SC-07: hash-locked (every package incl. transitive deps), wheels only; no unpinned pip self-upgrade.
/usr/local/axoltek/venv/bin/pip install --require-hashes --only-binary=:all: -r /usr/local/axoltek/runtime-requirements.txt
exit 0
EOF
chmod 0755 "$scripts/postinstall"

echo "[3/3] Building .pkg ..."
# P3 (SSDF PS.2.1): sign with a Developer ID Installer identity when AXOLTEK_PKG_SIGN_IDENTITY is set.
sign_args=()
if [ -n "${AXOLTEK_PKG_SIGN_IDENTITY:-}" ]; then
  sign_args=(--sign "$AXOLTEK_PKG_SIGN_IDENTITY")
else
  echo "WARNING: building an UNSIGNED .pkg (set AXOLTEK_PKG_SIGN_IDENTITY for a release build)."
fi
pkgbuild --root "$payload" --scripts "$scripts" --identifier "$identifier" \
  --version "$version" --install-location "/" ${sign_args[@]+"${sign_args[@]}"} "$out/Axoltek-$version.pkg"
( cd "$out" && shasum -a 256 "Axoltek-$version.pkg" > "SHA256SUMS-pkg.txt" )
echo "Done: $out/Axoltek-$version.pkg"
