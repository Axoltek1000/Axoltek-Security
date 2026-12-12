#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
# Opens the Axoltek app (GUI) by default. --console (or any console-runner parameter such as -Tier 2)
# runs the PowerShell console runner instead (advanced use).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

case "${1:-}" in
    ""|--gui|-gui)
        # easy-gui.sh never starts the console runner, so this cannot loop back here.
        [ $# -gt 0 ] && shift
        exec bash "$SCRIPT_DIR/easy-gui.sh" "$@" ;;
    --console|-console)
        shift ;;
esac

if command -v pwsh >/dev/null 2>&1; then
    exec pwsh -NoProfile -ExecutionPolicy Bypass -File "$SCRIPT_DIR/tools/easy-run.ps1" "$@"
elif [ -f "$SCRIPT_DIR/tools/easy-run.sh" ]; then
    # tools/easy-run.sh --console explains how to install PowerShell 7 and exits non-zero; it never runs a scan itself.
    exec bash "$SCRIPT_DIR/tools/easy-run.sh" --console "$@"
else
    echo "Neither pwsh nor tools/easy-run.sh could be found." >&2
    exit 1
fi
