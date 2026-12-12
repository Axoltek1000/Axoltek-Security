#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
# Turnkey Linux/macOS launcher for the Axoltek Security Posture Platform.
# Opens the Axoltek app (GUI) by default. --console (or any console-runner parameter such as -Tier 2)
# runs the PowerShell console runner instead (advanced use).
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

case "${1:-}" in
    ""|--gui|-gui)
        [ $# -gt 0 ] && shift
        for py in python3 python; do
            # Require a working Python 3.8+ (a stub or Python 2 must not be picked).
            if command -v "$py" >/dev/null 2>&1 && "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
                exec "$py" "$DIR/gui_server.py" "$@"
            fi
        done
        # Never fall through to a command-line assessment run when the GUI was requested.
        echo "The Axoltek app needs Python 3.8+ and none was found on PATH (install python3, then re-run)." >&2
        exit 1 ;;
    --console|-console)
        shift ;;
esac

echo "======================================================================="
echo "    AXOLTEK SECURITY POSTURE & PURPLE-TEAM PLATFORM - CONSOLE RUNNER    "
echo "======================================================================="
echo ""

if command -v pwsh >/dev/null 2>&1; then
    pwsh -NoProfile -File "$DIR/easy-run.ps1" "$@"
else
    echo "PowerShell (pwsh) is not installed."
    echo "To run the automated suite with full reporting & radar charts on Linux/macOS:"
    echo "  Ubuntu/Debian: sudo apt-get install -y powershell"
    echo "  macOS:         brew install powershell"
    echo ""
    echo "Nothing was run: the assessment workflow needs PowerShell 7 (pwsh)."
    echo "(The bash scope guard tools/runner/invoke-safescan.sh is a per-command guard, not a replacement for this workflow.)"
    exit 1
fi
