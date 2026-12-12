# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Cross-platform entry point for the native installers (roadmap #3).

The platform is a repository of Python + PowerShell + data that the GUI orchestrates, so the
installers ship the whole tree plus a bundled/declared Python runtime and start the REAL
tools/gui_server.py (whose REPO_DIR = parent of tools/ then resolves correctly). This launcher
just puts <root>/tools on sys.path, sets the working directory to the app root, and runs
gui_server.main() - which binds the local web server and opens the browser.

Install layout (all platforms): <app-root>/tools/..., <app-root>/scopes, <app-root>/data, ...
This file lives at <app-root>/tools/packaging/axoltek_launcher.py.
"""
import os
import sys


def app_root() -> str:
    here = os.path.dirname(os.path.abspath(__file__))        # <root>/tools/packaging
    return os.path.abspath(os.path.join(here, "..", ".."))   # <root>


def main() -> int:
    root = app_root()
    tools_dir = os.path.join(root, "tools")
    if not os.path.isfile(os.path.join(tools_dir, "gui_server.py")):
        sys.stderr.write(f"Axoltek: gui_server.py not found under {tools_dir}; the installation looks incomplete.\n")
        return 2
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    try:
        os.chdir(root)
    except OSError:
        pass
    import gui_server
    gui_server.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
