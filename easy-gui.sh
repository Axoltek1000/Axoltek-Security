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

# Self-healing Python: tools/ensure-python-env.ps1 (needs PowerShell 7, `pwsh`) finds a Python 3.11+ that has the
# report packages or builds a private one (.venv-axoltek) from a tested Python (3.11-3.13), downloading one with
# uv if needed. Its messages go to the terminal; it prints the interpreter path on stdout. Without pwsh, or if it
# finds nothing, the plain discovery below runs as before.
PY=""
if command -v pwsh >/dev/null 2>&1 && [ -f tools/ensure-python-env.ps1 ]; then
    ENSURED="$(pwsh -NoProfile -File tools/ensure-python-env.ps1 | tail -n 1)" || ENSURED=""
    if [ -n "$ENSURED" ] && [ -x "$ENSURED" ]; then
        PY="$ENSURED"
        # Scripts the GUI starts call a bare `python`: make it this interpreter.
        PATH="$(dirname "$PY"):$PATH"
        export PATH
    fi
fi

# Use the first interpreter that actually runs Python 3.8+ (ThreadingHTTPServer); "python" may be Python 2.
for cand in python3 python; do
    [ -n "$PY" ] && break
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
