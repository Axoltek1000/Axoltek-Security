#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "======================================================================="
echo "  AXOLTEK SECURITY POSTURE & PURPLE-TEAM PLATFORM - LAUNCHING GUI   "
echo "======================================================================="
echo ""

# Use the first interpreter that actually runs Python 3.8+ (ThreadingHTTPServer); "python" may be Python 2.
PY=""
for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1 \
       && "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
        PY="$cand"
        break
    fi
done

if [ -n "$PY" ]; then
    # UX-14: the server picks a free port itself and prints the real URL and private sign-in link.
    echo "Starting the Web GUI with $PY - this terminal shows its URL and private sign-in link."
    rc=0
    "$PY" tools/gui_server.py "$@" || rc=$?
    if [ "$rc" -eq 2 ]; then
        # The app was already open: the browser now shows it (signed in again). Not an error.
        echo "The app was already open. Your browser now shows it. You can close this window."
        exit 0
    fi
    if [ "$rc" -ne 0 ]; then
        echo "The GUI did not start, or stopped with an error (exit code $rc). Read the messages above." >&2
    fi
    exit "$rc"
fi

echo "The Web GUI needs Python 3.8 or later, and none was found on PATH." >&2
echo "Install it with your package manager (e.g. 'sudo apt install python3' or 'brew install python')." >&2
# The Axoltek app needs Python. This launcher never starts the console runner instead (no loop back into
# easy-run.sh, and nobody ends up typing approvals into a terminal by surprise).
echo "After installing Python, run easy-gui.sh (or easy-run.sh) again." >&2
exit 1
